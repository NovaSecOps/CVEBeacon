"""Atomic publication with a bounded wait for brief Windows readers."""

import os
import time


class PublicationTimeout(PermissionError):
    """An atomic replacement stayed blocked beyond its bounded wait."""

    def __init__(self):
        super().__init__(
            "Atomic publication could not complete within 2 seconds; "
            "close open readers, check write access and the read-only attribute, and retry"
        )


def replace_file(source, destination):
    # Python's Windows replace does not use POSIX rename semantics even when
    # a reader shares deletion. Wait briefly for readers to close their handles.
    retry_windows(os.replace, source, destination)


def retry_windows(operation, *args, sharing_only=False, **kwargs):
    """Wait for brief Windows conflicts. Readers retry only sharing or lock violations."""
    if os.name != "nt":
        return operation(*args, **kwargs)
    deadline = time.monotonic() + 2.0
    while True:
        try:
            return operation(*args, **kwargs)
        except OSError as exc:
            if sharing_only:
                if getattr(exc, "winerror", None) not in (32, 33):
                    raise
            elif not isinstance(exc, PermissionError):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PublicationTimeout() from exc
            time.sleep(min(0.05, remaining))
