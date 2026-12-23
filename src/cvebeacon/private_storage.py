"""Checked private files for operation locks, history and logs."""

from __future__ import annotations

import os
from pathlib import Path
import stat

from .errors import StateError
from .watch.directories import ensure_private_directory


def private_directory(path: Path, *, owner_only: bool = False, create: bool = True) -> None:
    if os.name == "nt":
        from .windows_private import private_directory as windows_directory
        windows_directory(path, owner_only=owner_only, create=create)
        return
    if create:
        existing = path.absolute()
        while not existing.exists() and not existing.is_symlink():
            existing = existing.parent
        _check_directory_chain(existing)
        ensure_private_directory(path)
    _check_directory_chain(path)
    if owner_only:
        details = path.lstat()
        if (details.st_uid != os.geteuid()
                or stat.S_IMODE(details.st_mode) & 0o077):
            raise StateError(
                "operation storage directory must be owner-only: "
                f"{path}; chmod go-rwx {path}"
            )


def _check_directory_chain(path: Path) -> None:
    current = path.absolute()
    while True:
        details = current.lstat()
        if not stat.S_ISDIR(details.st_mode):
            raise StateError("operation storage directory must not be a symlink")
        if current.parent == current:
            break
        current = current.parent


def _expected_links(details, linked_to):
    if linked_to is None:
        return details.st_nlink == 1
    # A client restore can leave exactly the live and archived names.
    return details.st_nlink == 2 and os.path.samestat(details, linked_to.lstat())


def validate_file(descriptor: int, path: Path,
                  *, owner_only: bool = True, linked_to: Path | None = None) -> os.stat_result:
    details = os.fstat(descriptor)
    current = path.lstat()
    if (not stat.S_ISREG(details.st_mode) or not _expected_links(details, linked_to)
            or not stat.S_ISREG(current.st_mode)
            or getattr(current, "st_file_attributes", 0) & 0x400
            or (current.st_dev, current.st_ino) != (details.st_dev, details.st_ino)):
        raise StateError(f"operation storage must be a regular file without links: {path}")
    if not owner_only:
        return details
    if os.name == "posix":
        if details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) & 0o077:
            raise StateError("operation storage file must be owner-only")
    else:
        from .windows_private import validate_handle
        import msvcrt
        validate_handle(msvcrt.get_osfhandle(descriptor))
    return details


def private_file(path: Path, *, create: bool = False, exclusive: bool = False,
                 readonly: bool = False, owner_only: bool = True,
                 share_delete: bool = False, share_write: bool = True,
                 linked_to: Path | None = None) -> int:
    """Open without following links; new files are private unless relaxed."""
    if linked_to is not None and (not readonly or create or linked_to == path):
        raise StateError("unexpected linked file operation")
    try:
        current = path.lstat()
    except FileNotFoundError:
        pass
    else:
        # Reject links before opening too: closing any descriptor of a live
        # SQLite inode would release this process's POSIX record locks.
        if not stat.S_ISREG(current.st_mode) or not _expected_links(current, linked_to):
            raise StateError(f"operation storage must be a regular file without links: {path}")
    if os.name == "nt":
        from .windows_private import open_file
        descriptor = open_file(
            path, create=create, exclusive=exclusive, readonly=readonly,
            owner_only=owner_only, share_delete=share_delete, share_write=share_write,
        )
    else:
        flags = (os.O_RDONLY if readonly else os.O_RDWR) | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            descriptor = os.open(
                path,
                flags | (os.O_CREAT | os.O_EXCL if create else 0),
                0o600 if owner_only else 0o666,
            )
            created = create
        except FileExistsError:
            if exclusive:
                raise
            descriptor = os.open(path, flags)
            created = False
    try:
        if os.name == "posix" and created and owner_only:
            os.fchmod(descriptor, 0o600)
        validate_file(descriptor, path, owner_only=owner_only, linked_to=linked_to)
        return descriptor
    except BaseException:
        if os.name == "posix":
            from .watch.users import _retain_database_descriptor
            details = os.fstat(descriptor)
            if _retain_database_descriptor(descriptor, (details.st_dev, details.st_ino), None):
                raise
        os.close(descriptor)
        raise
