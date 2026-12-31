"""Explicit commands; no dynamic Python plugins or embedded scheduler."""

import argparse
import json
from pathlib import Path
import sys

from cvebeacon_extensions.contract import ExtensionError
from cvebeacon.errors import CVEBeaconError
from .common import AutomationError


def parser():
    result = argparse.ArgumentParser(prog="cvebeacon-auto")
    result.add_argument("--config", default="cvebeacon-automation.toml")
    commands = result.add_subparsers(dest="command", required=True)
    pipeline = commands.add_parser("run", help="one-shot collection, merge, core scan and notification pipeline")
    pipeline.add_argument("--accept-coverage-warning", action="store_true",
                          help="allow a completed Core exit 4 to continue a container job; health remains coverage_warning")
    collector = commands.add_parser("collect", help="refresh one configured source without scanning or resolving notification secrets")
    collector.add_argument("source")
    for name in ("status", "doctor"):
        child = commands.add_parser(name, help="separate operational health JSON")
        child.add_argument("--json", action="store_true", help="JSON is also the default")
        child.add_argument("--max-age-seconds", type=int,
                           help="exit 4 unless the run completed within this many seconds")
    notify = commands.add_parser("notify", help="independent additional delivery channels")
    notify_commands = notify.add_subparsers(dest="notify_command", required=True)
    notify_commands.add_parser("run")
    notify_commands.add_parser("status")
    test = notify_commands.add_parser("test", help="send an explicitly labelled test")
    test.add_argument("channel")
    ingest = commands.add_parser("ingest", help="isolated receiver and verified HTTPS snapshot push")
    ingest_commands = ingest.add_subparsers(dest="ingest_command", required=True)
    ingest_commands.add_parser("serve", help="use a receiver-only configuration")
    push = ingest_commands.add_parser("push")
    push.add_argument("snapshot", type=Path)
    push.add_argument("--endpoint", required=True)
    credentials = push.add_mutually_exclusive_group(required=True)
    credentials.add_argument("--secret-env")
    credentials.add_argument("--secret-file", type=Path)
    push.add_argument("--ca-file", type=Path)
    push.add_argument("--timeout", type=int, default=15)
    push.add_argument("--max-age-seconds", type=int, default=86400)
    discovery = commands.add_parser("discover", help="run explicitly authorized low-trust discovery jobs")
    discovery.add_argument("--json", action="store_true")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "ingest":
            if args.ingest_command == "serve":
                from .ingest.server import load_ingest_config, serve
                serve(load_ingest_config(args.config))
                return 0
            from .ingest.client import push
            from .common import Secret
            reference = {"env": args.secret_env} if args.secret_env else {"file": str(args.secret_file)}
            result = push(args.snapshot, args.endpoint, Secret.parse(reference, Path.cwd()), ca_file=args.ca_file,
                          timeout=args.timeout, max_age_seconds=args.max_age_seconds)
            print(json.dumps(result, sort_keys=True))
            return 0
        from .config import load_config
        config = load_config(args.config)
        if args.command in {"notify", "discover", "collect"}:
            from .common import lock
            with lock(config.state_dir / "automation.lock"):
                if args.command == "collect":
                    from .pipeline import collect
                    from .common import write_json, now
                    source = next((item for item in config.sources if item.id == args.source), None)
                    if source is None or source.kind not in {"ssh", "registry", "kubernetes"}:
                        raise AutomationError("collector_source_unavailable")
                    record = {"version": 1, "source_id": source.id, "started_at": now(), "status": "failed"}
                    try:
                        outcome = collect(config, source)
                        record.update(status="success", last_collection_success=now())
                        if isinstance(outcome, dict):
                            record.update((key, outcome[key]) for key in ("generation", "images") if key in outcome)
                    finally:
                        record["ended_at"] = now()
                        write_json(config.state_dir / ("collection-" + source.id + ".json"), record)
                    result, code = record, 0
                elif args.command == "discover":
                    from .discovery.nmap import run_jobs
                    result = run_jobs(config)
                    code = 0 if all(item["status"] in {"success", "disabled"} for item in result.values()) else 5
                else:
                    from .notifications import service
                    if args.notify_command == "status":
                        result, code = service.delivery_status(config), 0
                    elif args.notify_command == "test":
                        result = service.test_channel(config, args.channel)
                        code = 0 if not result.get("unhealthy", False) else 5
                    else:
                        from cvebeacon import restore_marker
                        from cvebeacon.config import load_config as load_core
                        core = load_core(config.core_config)
                        if restore_marker.present(core.database_path.parent):
                            raise AutomationError("core_restore_unfinished")
                        result = service.dispatch(config, core.database_path, core)
                        code = 0 if not result["unhealthy"] else 5
                print(json.dumps(result, sort_keys=True, indent=2))
                return code
        if args.command == "run":
            from .pipeline import run_pipeline
            code = run_pipeline(config)
            if code == 4 and args.accept_coverage_warning:
                print("Core scan completed with coverage warning; review automation health and Core reports.", file=sys.stderr)
                return 0
            return code
        from .health import report
        value = report(config.state_dir, max_age_seconds=args.max_age_seconds)
        print(json.dumps(value, sort_keys=True, indent=2))
        recent = args.max_age_seconds is None or value["freshness"] == "fresh"
        return 0 if value["status"] == "operational" and recent else 4
    except AutomationError as exc:
        print("automation error: " + exc.category, file=sys.stderr)
        return 75 if exc.category == "locked" else 2
    except (ExtensionError, CVEBeaconError, OSError, ValueError):
        # External strings, secret values, URLs and absolute paths never cross this boundary.
        print("automation error: configuration, state or operation rejected", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("automation cancelled", file=sys.stderr)
        return 130
