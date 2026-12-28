"""Read installed program folders and retire one verified installation."""
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import sys

from . import update_transaction, updater as u

UNAVAILABLE = "Installed versions are available only with the native updater."
UNCLEAR = "The update history or current version is unclear. Ask an administrator to check the installation."
INTERRUPTED = "A removal stopped. Ask an administrator to inspect the .removing- folder under releases before retrying."


def _mounts():
    # st_dev alone misses bind mounts, including individual files.
    with open("/proc/self/mountinfo", "rb") as stream:
        mounts = {Path(os.fsdecode(re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]),
                                          line.split()[4]))) for line in stream}
    if Path("/") not in mounts:
        raise u.UpdateError(UNCLEAR)
    return mounts


def _measure(folder, mounts):
    """Bind the review to these entries, without following virtualenv links."""
    digest = hashlib.sha256()
    size = 0
    metadata = []
    owner = folder.parent.stat().st_uid
    # Every visit to Updates walks all versions. Plain strings keep that short.
    root = os.fspath(folder)
    mounts = {os.fspath(p) for p in mounts}
    stack = [root]
    while stack:
        path = stack.pop()
        info = os.lstat(path)
        link = stat.S_ISLNK(info.st_mode)
        # venv copies the mode of the activate scripts from Python's own templates, which can
        # be group or world writable. Only a writable directory lets others change the tree.
        if path in mounts or info.st_uid != owner or (stat.S_ISDIR(info.st_mode) and info.st_mode & 0o022):
            raise u.UpdateError("mounted or unprotected program files")
        size += info.st_blocks * 512
        relative = path[len(root) + 1:]
        if stat.S_ISDIR(info.st_mode):
            children = sorted(os.listdir(path))
            if path == root and children != [".venv"]:
                raise u.UpdateError("unexpected release contents")
            stack.extend(os.path.join(path, name) for name in children)
            if re.fullmatch(r"\.venv/lib(?:64)?/python3\.\d+t?/site-packages/cvebeacon-.*\.dist-info", relative):
                metadata.append(os.path.basename(path))
        elif info.st_nlink != 1 or not (link or stat.S_ISREG(info.st_mode)):
            raise u.UpdateError("unexpected program file")
        identity = (folder.name, relative, info.st_ino, info.st_ctime_ns, info.st_mode,
                    info.st_size, info.st_blocks, os.readlink(path) if link else None)
        digest.update(repr(identity).encode("utf-8", "surrogateescape"))
    return size, digest.hexdigest() if metadata == [f"cvebeacon-{folder.name}.dist-info"] else None


def _history(prefix):
    records = {}
    archive = prefix / "transactions"
    if archive not in prefix.iterdir():
        return records
    u.protected(archive, directory=True)
    for path in archive.iterdir():
        if path.name.startswith(".update-"):
            continue  # A stopped updater can leave its temporary file.
        u.protected(path)
        record = update_transaction.read_record(archive, filename=path.name)
        if not record or path.name != record["id"] + ".json" or record["phase"] != "complete":
            raise u.UpdateError(UNCLEAR)
        if record["result"] == "rolled-back":
            continue
        name, when = record["new"], u.status_time(record)
        # After a manual return the same version can be installed again. The newest record counts.
        other = u.status_time(records[name]) if name in records else None
        if (not when or when == other
                or (record["result"] == "adopted" and (record["kind"] != "adopt" or name != record["old"]))
                or (record["result"] == "updated" and (record["kind"] != "apply" or not record["snapshot_ready"]
                    or u.release_version(name) <= u.release_version(record["old"])))):
            raise u.UpdateError(UNCLEAR)
        if not other or when > other:
            records[name] = record
    return records


def _pending(config_path, prefix):
    return (any(p.name == u.JOURNAL for p in prefix.iterdir())
            or any(p.name == u.REQUEST for p in Path(config_path).parent.iterdir()))


def inventory(config_path):
    rows = []
    try:
        prefix = update_transaction.installation_prefix()
        if u.unsupported_reason() or not prefix or not (prefix / "current").is_symlink():
            return rows, UNAVAILABLE
        releases = u.protected(prefix / "releases", directory=True)
        current = (prefix / "current").resolve(strict=True)
        if (current.parent != releases or current.name != u.installed_version("cvebeacon")
                or (current / ".venv").resolve(strict=True) != Path(sys.prefix).resolve(strict=True)):
            return rows, UNCLEAR
        folders = list(releases.iterdir())
        mounts = _mounts()
        warning = None
        if any(p.name.startswith(".removing-") for p in folders):
            warning = INTERRUPTED
        elif _pending(config_path, prefix):
            warning = "An update or request is pending. Wait for it to finish."
        try:
            records = _history(prefix)
        except u.OPERATION_ERRORS:
            records, warning = {}, warning or UNCLEAR
        previous = records.get(current.name, {}).get("old")
        candidates = (p for p in folders if u.diagnostic_version(p.name) and stat.S_ISDIR(p.lstat().st_mode))
        for folder in sorted(candidates, key=lambda p: u.release_version(p.name), reverse=True):
            name = folder.name
            env = folder / ".venv"
            if folder in mounts or env in mounts:
                continue
            try:
                size, identity = _measure(folder, mounts) if stat.S_ISDIR(env.lstat().st_mode) else (None, None)
            except FileNotFoundError:
                continue
            except u.OPERATION_ERRORS:
                size = identity = None
            older = u.release_version(name) < u.release_version(current.name)
            if previous is None and older and identity:
                previous = name
            date = u.status_time(records.get(name, {})) or datetime.fromtimestamp(folder.stat().st_mtime, timezone.utc)
            role = "Older" if older and identity else "Kept"
            role = "Current" if folder == current else "Previous" if name == previous else role
            rows.append(dict(version=name, date=date.date().isoformat(), bytes=size,
                             role=role, release_id=identity if role == "Older" else None))
        if {current.name, previous} - {None} - {row["version"] for row in rows}:
            warning = warning or UNCLEAR
        if warning:
            for row in rows:
                row["release_id"] = None
        return rows, warning
    except (*u.OPERATION_ERRORS, RuntimeError, IndexError, OverflowError):
        return [], UNCLEAR


def selected(config_path, version):
    rows, _ = inventory(config_path)
    return next((row for row in rows if row["version"] == version and row["release_id"]), None)


def remove(worker, request):
    """Called only while holding the same exclusive lock as apply and recover."""
    policy = worker.policy
    row = selected(policy.config, request.version)
    if (not row or row["release_id"] != request.release_id
            or update_transaction.installation_prefix() != policy.prefix or _pending(policy.config, policy.prefix)):
        raise u.UpdateError(UNCLEAR)
    folder = policy.prefix / "releases" / row["version"]
    # Hide the whole tree from launchers before the first unlink. Never resume
    # deletion from an incomplete tree whose contents can no longer be proved.
    private = folder.with_name(".removing-" + folder.name)
    private.mkdir(mode=0o700)
    u.sync_directory(folder.parent)
    folder.rename(private / folder.name)
    u.sync_directory(private)
    u.sync_directory(folder.parent)
    shutil.rmtree(private)
    u.sync_directory(folder.parent)
