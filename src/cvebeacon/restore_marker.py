"""The durable boundary between a restore and ordinary application work."""

import json
import os
from pathlib import Path
import shlex
import subprocess

from .errors import CVEBeaconError
from .private_storage import private_file

MARKER = ".restore-pending"
KEPT = "restore-kept"
ROOTS = ("inventories", "web-assets", "web-inventory")


def present(data):
    try:
        (data / MARKER).lstat()
    except FileNotFoundError:
        return False
    except OSError:
        pass  # An inaccessible marker is a fence too.
    return True


def _valid_staging(entry):
    from .backup import STAGING_FILE

    if isinstance(entry, str):
        return STAGING_FILE.fullmatch(entry)
    return (isinstance(entry, list) and len(entry) == 3 and STAGING_FILE.fullmatch(entry[0])
            and all(type(n) is int for n in entry[1:]) and entry[2] != 0)


def pending_restore(config):
    from . import backup

    path = config.database_path.parent / MARKER
    try:
        with os.fdopen(private_file(path, readonly=True, share_delete=True), "rb") as stream:
            record = json.loads(stream.read(backup.MAX_MANIFEST + 1), object_pairs_hook=backup._unique_pairs)
        roots = record["roots"]
        staged = record.get("staged", {})
        if (all(backup.BACKUP_ID.fullmatch(record[key]) for key in ("backup", "safety"))
                and type(record["managed"]) is bool and isinstance(roots, dict)
                and set(roots) == (set(ROOTS) if record["managed"] else set())
                and all(v is None or isinstance(v, list) and len(v) == 2 and v[1]
                        and all(type(n) is int for n in v) for v in roots.values())
                and record["skip"] in ([], ["jobs", "users"])
                and isinstance(staged, dict)
                and all(Path(p).is_absolute() and "\0" not in p and _valid_staging(entry)
                        for p, entry in staged.items())
                and isinstance(record["absent"], list)
                and all(Path(p).is_absolute() and "\0" not in p for p in [record["store"], *record["absent"]])
                and backup._valid_hash(record["manifest"])):
            return record
    except FileNotFoundError:
        if not present(path.parent):
            return None
    except (OSError, ValueError, TypeError, KeyError, RecursionError, CVEBeaconError):
        pass
    return {"unreadable": True}


def command(config, *args):
    argv = ["cvebeacon"]
    if config.config_path.absolute() != Path.cwd() / "cvebeacon.toml":
        argv.extend(["--config", str(config.config_path.absolute())])
    argv.extend(args)
    return subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)


def manual(config, record, reason):
    data = config.database_path.parent
    kept = data / KEPT
    store = Path(record.get("store") or config.backup.directory or data / "backups")
    safety = record.get("safety")
    if not safety:
        try:
            from .backup import BACKUP_ID
            candidates = [p.name for p in kept.iterdir() if BACKUP_ID.fullmatch(p.name)]
            if len(candidates) == 1:
                safety = candidates[0]
        except OSError:
            pass
    identifier = safety or "SAFETY_ID"
    paths = ", ".join(f"{kept / identifier / role} to {data / role}" for role in ROOTS)
    again = "" if record.get("unreadable") else (
        "Correct this first and run " + command(config, "backup", "restore", identifier) + " again. If that cannot work: ")
    return (f"{reason}. {again}Stop writers. Locate the matching pre-restore safety backup at {store / identifier} "
            f"and kept folder at {kept / identifier}. Return missing copies to these paths. "
            f"Put the original folders back where applicable ({paths}), moving replacements aside first. "
            "Also move aside any of these folders that has no original in the kept folder. "
            f"Check that the configured backup directory points to {store}. "
            f"Only once the folders are in place, remove {data / MARKER} by hand, then run "
            + command(config, "backup", "restore", identifier, "--no-managed"))


def warning(config):
    return describe(config, pending_restore(config))


def describe(config, record):
    if not record:
        return ""
    if record.get("unreadable"):
        return manual(config, record, "The restore marker is unreadable")
    scope = [] if record["managed"] else ["--no-managed"]
    note = " A new command-line restore also replaces saved accounts and job history." if record["skip"] else ""
    return "A restore did not finish." + note + " Run it again: " + command(
        config, "backup", "restore", record["backup"], *scope)
