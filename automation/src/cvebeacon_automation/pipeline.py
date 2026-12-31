"""One-shot fail-closed orchestration through unchanged lower-layer boundaries."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import replace
from inspect import signature
from pathlib import Path
import sys
import tempfile

from cvebeacon import restore_marker
from cvebeacon.config import load_config as load_core
from cvebeacon.errors import CVEBeaconError, InventoryValidationError
from cvebeacon.inventory import load_inventory
from cvebeacon_extensions import contract
from cvebeacon_extensions.contract import ExtensionError, manifest_path, read_bytes, read_snapshot
from cvebeacon_extensions.merge import merge_snapshots

from .common import AutomationError, atomic, directory, lock, now, publish_pair, regular
from .config import Config, input_paths
from .health import save, status
from .process import run
from .staging import current_snapshot

_TRACK_MISSING_INPUTS = "missing_inputs" in signature(merge_snapshots).parameters
_INPUT_ERRORS = (AutomationError, ExtensionError, InventoryValidationError, OSError)
_STALE_INPUT = "snapshot is stale or has invalid future timestamps"


def collect(config, source):
    if source.kind == "ssh":
        from .remote.ssh import collect_ssh
        return collect_ssh(config, source)
    elif source.kind in {"registry", "kubernetes"}:
        from .registry.acquire import collect_source
        return collect_source(config, source)


def core_scan(config: Config, *, partial_inventory=False) -> int:
    command = [sys.executable, "-I", "-m", "cvebeacon", "--config", str(config.core_config), "scan"]
    if partial_inventory:
        command.append("--partial-inventory")
    code, _ = run(command, timeout=config.core_timeout, limit=1024 * 1024,
                  extra_env=config.core_env, cwd=config.state_dir)
    return code


@contextmanager
def _run_health(config):
    """Keep the saved status running until the last notification has settled."""
    previous = status(config.state_dir)
    state = dict(version=1, status="running", started_at=now(), ended_at=None, core_exit=None,
                 sources={}, failures=[], consecutive_failures=previous.get("consecutive_failures", 0))
    save(config.state_dir, state)
    try:
        yield state, previous
    except BaseException:
        state["status"] = "interrupted"
        state["failures"].append("pipeline_interrupted")
        raise
    finally:
        state["ended_at"] = now()
        failures = state["consecutive_failures"]
        state["consecutive_failures"] = 0 if state["status"] == "operational" else min(failures + 1, 10**9)
        save(config.state_dir, state)


def _check_input(filename, source, entry):
    snapshot = read_snapshot(filename, max_age_seconds=source.max_age_seconds, allow_partial=source.allow_partial)
    manifest = snapshot.manifest
    if manifest["source_id"] != source.id:
        raise AutomationError("source_identity_mismatch")
    entry.update(status="using_previous" if entry.get("collection") == "failed" else manifest["status"],
                 snapshot_status=manifest["status"], observed_at=manifest["observed_at"],
                 generated_at=manifest["generated_at"])


def _input_failure(state, source, exc):
    category = "source_invalid"
    if isinstance(exc, FileNotFoundError):
        category = "source_missing"
    elif str(exc) == _STALE_INPUT:
        category = "source_stale_or_future"
    state["sources"][source.id].update(status="stale_missing_or_invalid", failure_category=category)
    state["failures"].append(category + ":" + source.id)


def _drop_unavailable(inputs, state, *, missing=()):
    """Apply one cutoff to every source and account for files lost during merge."""
    cutoff = contract.utc_now()
    failed = []
    for path, source in inputs.items():
        entry = state["sources"][source.id]
        age = (cutoff - contract.timestamp(entry["observed_at"])).total_seconds()
        if age > source.max_age_seconds or contract.timestamp(entry["generated_at"]) > cutoff:
            _input_failure(state, source, ExtensionError(_STALE_INPUT))
        elif path in missing:
            _input_failure(state, source, FileNotFoundError())
        else:
            continue
        failed.append(path)
    if any(inputs[path].required for path in failed) or len(failed) == len(inputs):
        raise AutomationError("required_inventory_unavailable")
    for path in failed:
        del inputs[path]
    return bool(failed)


def _legacy_missing(inputs, candidate, manifest, max_age):
    """Extensions 0.7.0 combines missing files and upstream omissions in one list."""
    omissions = set(manifest["omissions"])
    suspects = {path for path, source in inputs.items() if source.id in omissions}
    if not suspects or "missing-input" not in omissions:
        return set()
    # A missing input adds both its name and "missing-input". Accept those
    # labels as upstream only when declared and the source demonstrably took
    # part. Identical records from different inputs coalesce during a merge.
    rows = {row["asset_id"]: row for row in read_snapshot(
        candidate, allow_partial=True, max_age_seconds=max_age).records}
    declared, owners, missing = set(), {}, set()
    for path, source in inputs.items():
        try:
            snapshot = read_snapshot(path, allow_partial=source.allow_partial, max_age_seconds=max_age)
        except FileNotFoundError:
            missing.add(path)
            continue
        if snapshot.manifest["source_id"] != source.id:
            missing.add(path)
            continue
        declared.update(snapshot.manifest["omissions"])
        for row in snapshot.records:
            key = row["asset_id"]
            if rows.get(key) != row:
                missing.add(path)
            else:
                owners[key] = path if key not in owners else None
    proven = set(owners.values())
    return missing | {path for path in suspects if path not in proven
                      or inputs[path].id not in declared or "missing-input" not in declared}


def _publish_current(config, core, state, inputs, candidate):
    """Exclude expired sources before checking conflicts and again before publishing."""
    while True:
        _drop_unavailable(inputs, state)
        max_age = max(source.max_age_seconds for source in inputs.values())
        missing = set()
        try:
            manifest = merge_snapshots(
                list(inputs), candidate, source_id="automation-merged",
                expected_sources=[source.id for source in config.sources],
                max_age_seconds=max_age, allow_partial=True,
                **({"missing_inputs": missing} if _TRACK_MISSING_INPUTS else {}),
            )
            if not _TRACK_MISSING_INPUTS:
                missing = _legacy_missing(inputs, candidate, manifest, max_age)
        except _INPUT_ERRORS:
            if not _TRACK_MISSING_INPUTS:
                # A merge with no surviving records cannot return an omissions list.
                for path, source in inputs.items():
                    try:
                        read_snapshot(path, allow_partial=source.allow_partial, max_age_seconds=max_age)
                    except FileNotFoundError:
                        missing.add(path)
                    except _INPUT_ERRORS:
                        pass  # Keep the original merge error.
            # An optional source can expire while merging and cause a conflict.
            # Retry only on a strictly smaller set. All survivors must validate again.
            if not _drop_unavailable(inputs, state, missing=missing):
                raise
            continue
        load_inventory(replace(core.inventory, path=candidate, web_snapshots=False))
        pair = read_bytes(candidate), read_bytes(manifest_path(candidate), 65536)
        if not _drop_unavailable(inputs, state, missing=missing):
            publish_pair(config.inventory_path, *pair)
            return bool(manifest["omissions"])


def run_pipeline(config: Config, *, scanner=None) -> int:
    directory(config.state_dir)
    with lock(config.state_dir / "automation.lock"), ExitStack() as resources, _run_health(config) as (state, previous):
        code = 2
        try:
            core = load_core(config.core_config)
            if restore_marker.present(core.database_path.parent):
                raise AutomationError("core_restore_unfinished")
            output_pair = {config.inventory_path, manifest_path(config.inventory_path)}
            protected = input_paths(config) | {core.database_path}
            if output_pair & protected:
                raise AutomationError("pipeline_path_collision")
            # Different configs/state directories must still serialize shared outputs/DBs.
            for resource in sorted({config.inventory_path.resolve(), core.database_path.resolve()}, key=str):
                resources.enter_context(lock(resource.with_name(resource.name + ".automation.lock")))
            # Core configuration is explicit; never patch its identity/config semantics.
            if (
                core.inventory is None
                or core.inventory.path != config.inventory_path
                or core.inventory.format not in {"auto", "json"}
            ):
                raise AutomationError("core_inventory_configuration_mismatch")
            owned_state = {config.state_dir / name for name in ("health.json", "notification-ledger.sqlite3", "automation.lock", "notifications.lock")}
            if core.database_path in output_pair | input_paths(config) | owned_state or core.database_path.is_relative_to(config.staging_dir):
                raise AutomationError("core_state_path_collision")
            for destination in (config.inventory_path, manifest_path(config.inventory_path)):
                if destination.exists() or destination.is_symlink():
                    regular(destination)
            accepted = []
            required_failed = False
            for source in config.sources:
                entry = dict(required=source.required, status="pending")
                prior = previous.get("sources", {}).get(source.id, {})
                if "last_collection_success" in prior:
                    entry["last_collection_success"] = prior["last_collection_success"]
                state["sources"][source.id] = entry
                try:
                    outcome = collect(config, source)
                    if source.kind in {"ssh", "registry", "kubernetes"}:
                        entry["last_collection_success"] = now()
                        entry["collection"] = "success"
                        if isinstance(outcome, dict):
                            entry.update((key, outcome[key]) for key in ("generation", "images") if key in outcome)
                except _INPUT_ERRORS:
                    entry["collection"] = "failed"
                    state["failures"].append("collection_failure:" + source.id)
                    if source.required:
                        required_failed = True
                try:
                    filename = source.snapshot if source.kind == "snapshot" else current_snapshot(config.staging_dir, source.id)
                    _check_input(filename, source, entry)
                    # Private copies prevent a concurrent upload/replacement changing merge inputs.
                    accepted.append((filename, source))
                except _INPUT_ERRORS as exc:
                    _input_failure(state, source, exc)
                    required_failed |= source.required
            if required_failed or not accepted:
                raise AutomationError("required_inventory_unavailable")
            directory(config.inventory_path.parent)
            with tempfile.TemporaryDirectory(prefix=".pipeline-", dir=config.state_dir) as scratch:
                inputs = {}
                for index, (filename, source) in enumerate(accepted):
                    private = Path(scratch) / f"source-{index}.json"
                    try:
                        atomic(private, read_bytes(filename))
                        atomic(manifest_path(private), read_bytes(manifest_path(filename), 65536))
                        # The copy may have changed or expired since the first read.
                        _check_input(private, source, state["sources"][source.id])
                    except _INPUT_ERRORS as exc:
                        _input_failure(state, source, exc)
                        if source.required:
                            raise
                        continue
                    inputs[private] = source
                partial = _publish_current(config, core, state, inputs, Path(scratch) / "merged.json")
            code = scanner(config) if scanner else core_scan(config, partial_inventory=partial)
            state["core_exit"] = code
            if code != 0:
                state["failures"].append("core_scan_coverage_warning" if code == 4 else "core_scan_failure")
            if config.notifications:
                from .notifications.service import dispatch
                result = dispatch(config, core.database_path, core)
                state["notifications"] = result
                if result["unhealthy"]:
                    state["failures"].append("notification_failure")
            if config.discovery:
                from .discovery.nmap import run_jobs
                state["discovery"] = run_jobs(config)
                if any(item["status"] not in {"success", "disabled"} for item in state["discovery"].values()):
                    state["failures"].append("discovery_failure")
            if code == 0 and state["failures"]:
                code = 5
            state["status"] = "operational" if code == 0 else "coverage_warning" if code == 4 else "degraded" if code == 5 else "failed"
        except (AutomationError, ExtensionError, CVEBeaconError, OSError, ValueError) as exc:
            state["status"] = "skipped_locked" if isinstance(exc, AutomationError) and exc.category == "locked" else "failed"
            state["failures"].append(exc.category if isinstance(exc, AutomationError) else "pipeline_validation_failure")
            code = 75 if isinstance(exc, AutomationError) and exc.category == "locked" else 2
        if config.operations.get("enabled") and config.notifications and state["status"] in {"operational", "coverage_warning", "degraded", "failed"}:
            from .notifications.service import operational
            try:
                state["operations"] = operational(config, state, previous)
                if state["operations"].get("unhealthy", False):
                    state["failures"].append("operational_notification_failure")
            except (AutomationError, OSError, ValueError):
                state["operations"] = {"version": 1, "unhealthy": True, "error": "operational_notification_failure"}
                state["failures"].append("operational_notification_failure")
            if code == 0 and state["operations"]["unhealthy"]:
                code, state["status"] = 5, "degraded"
        return code
