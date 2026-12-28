"""Private account audit exports for the dashboard and command line."""

from contextlib import ExitStack, contextmanager, suppress
import csv
from datetime import date, datetime, timezone
from io import TextIOWrapper
import json
import os
from shutil import copyfileobj
from tempfile import TemporaryFile

from .errors import ConfigurationError, StateError
from .private_storage import private_file
from .watch.chain import decoded_row
from .xlsx_safety import neutralize_formula


@contextmanager
def _output(path):
    fd = private_file(path, create=True, exclusive=True)
    identity = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as target:
            yield target
    except BaseException:
        # A partial CSV could look complete. Never remove a replacement file.
        with suppress(OSError):
            if identity.st_ino and os.path.samestat(identity, path.lstat()):
                path.unlink()
        raise


def export_audit(users, start, end, kind, *, actor=None, path=None):
    try:
        if (kind not in ("csv", "json") or start > end
                or any(date.fromisoformat(day).isoformat() != day for day in (start, end))):
            raise ValueError
    except ValueError:
        raise ConfigurationError("Choose CSV or JSON. Enter UTC dates as YYYY-MM-DD, earlier date first.") from None

    # Release the database snapshot before recording the export or serving a slow download.
    with ExitStack() as stack:
        payload = stack.enter_context(TemporaryFile())
        text = TextIOWrapper(payload, encoding="utf-8", newline="")
        with users.audit_snapshot() as (db, broken):
            _write(text, db, broken, start, end, kind)
        text.detach()
        payload.seek(0)
        if path is not None:
            target = stack.enter_context(_output(path))
        users.record_action("audit_export", username=actor or "cli", actor=actor,
                            detail=f"{kind}:{start}:{end}")
        if path is None:
            stack.pop_all()
            return payload
        copyfileobj(payload, target)


def _write(output, db, broken, start, end, kind):
    fields = ("id", "at", "action", "username", "actor", "os_account", "host")
    if kind == "csv":
        writer = csv.writer(output)
        writer.writerow(fields)
    else:
        header = {"from": start, "to": end, "timezone": "UTC",
                  "verified": broken is None, "broken_at": broken}
        output.write(json.dumps(header)[:-1] + ', "rows": [\n')
    previous, contiguous, separator = "", False, ""
    rows = db.execute("SELECT id,at,action,username,actor,os_account,host,chain "
                      "FROM cb_user_audit ORDER BY id")
    for raw in rows:
        try:
            stamp = datetime.fromisoformat(raw["at"])
            if stamp.tzinfo is None:
                raise ValueError
            day = stamp.astimezone(timezone.utc).date().isoformat()
        except (ValueError, TypeError, OverflowError):
            raise StateError("Cannot determine the UTC day of an audit row. Check the audit log.") from None
        if not start <= day <= end:
            previous, contiguous = raw["chain"], False
            continue
        row = decoded_row(raw)
        if row is None or (kind == "json" and not isinstance(previous, str)):
            raise StateError("Cannot export an unreadable audit row. Run users verify.")
        if kind == "csv":
            writer.writerow(neutralize_formula(row[key]) for key in fields)
        else:
            if row["actor"] is None:
                del row["actor"]
            if not contiguous:
                row["previous"] = previous
            output.write(separator + json.dumps(row, ensure_ascii=False))
            separator = ",\n"
        previous, contiguous = row["chain"], True
    if not isinstance(previous, str):
        raise StateError("Cannot record the export after an unreadable audit checksum. Run users verify.")
    if kind == "json":
        output.write("\n]}\n")
