#!/usr/bin/env python3
"""Measure CVEBeacon on synthetic local data, entirely offline.

The script drives the real product code paths with in-process fake transports
and temporary SQLite databases. It never opens a network connection or a real
source endpoint. Requires POSIX with the resource module. Each invocation
shares a new private temporary directory across its measurement processes.
Use a trusted temporary parent. The optional result directory must be new,
with an existing parent. Directory paths must not contain links or '..'.
Web and dashboard measurements require Extensions.

Examples:
    python tools/perf_profile.py
    python tools/perf_profile.py --scenario watch --mode timing
    python tools/perf_profile.py --scenario watch --mode profile --watch-profile-rows 2 --result-dir out
"""
from __future__ import annotations

import argparse
import cProfile
import gc
import io
import json
import multiprocessing
import os
import pstats
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import tracemalloc
from concurrent.futures import Future, ProcessPoolExecutor
from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from importlib.util import find_spec
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING, Any, Callable, Iterator
from unittest.mock import patch

if TYPE_CHECKING:
    from cvebeacon.config import AppConfig

try:
    import resource
except ImportError:
    resource = None


def _block_network() -> None:
    def blocked(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("network access is disabled during profiling")

    socket.socket.connect = socket.socket.connect_ex = blocked
    socket.socket.sendto = socket.getfqdn = blocked
    socket.create_connection = socket.getaddrinfo = socket.getnameinfo = blocked
    socket.gethostbyname = socket.gethostbyname_ex = socket.gethostbyaddr = blocked


WATCH_ROWS = 450_000
WATCH_BATCH = 2_000
WATCH_MEMORY_ROWS = 20_000
CORPUS_ROWS = 450_000
SCAN_SIZES = (10_000, 100_000)
WEB_SITES = 200
CLIENT = "Synthetic Client"
FIXED_NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
DASHBOARD_PAGES = (
    ("Home", "/"),
    ("Findings", "/findings"),
    ("CVE explorer", "/watch/cves?q=Synthetic"),
    ("Assets", "/assets"),
    ("Web assets overview", f"/web-assets?client={CLIENT.replace(' ', '%20')}"),
)
SCENARIO_ORDER = ("watch", "scan", "web", "dashboard", "reports")
TRANSPORT_OVERHEAD = (
    "Measurements include fake transport payload construction and json.dumps encoding. "
    "JSON and product self times include encoding alongside response decoding."
)


# --------------------------------------------------------------------------
# Measurement helpers


def _rss_bytes() -> int | None:
    """Current resident set size, using /proc when available."""
    try:
        with open("/proc/self/statm", encoding="ascii") as handle:
            pages = int(handle.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        # ru_maxrss is a lifetime high-water mark, not a current reading.
        return None


class RssSampler:
    """Sample process RSS while an operation runs and keep the peak."""

    def __init__(self, interval: float = 0.01) -> None:
        self.interval = interval
        self.baseline: int | None = None
        self.peak: int | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._sample, daemon=True)

    def _record(self) -> None:
        current = _rss_bytes()
        if current is not None and self.peak is not None:
            self.peak = max(self.peak, current)

    def _sample(self) -> None:
        while not self._stop.wait(self.interval):
            self._record()

    def __enter__(self) -> "RssSampler":
        self.baseline = self.peak = _rss_bytes()
        if self.baseline is not None:
            self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self.baseline is not None:
            self._stop.set()
            self._thread.join()
            self._record()

    def report(self) -> dict[str, Any]:
        if self.baseline is None or self.peak is None:
            return {}
        return {
            "rss_scope": "Whole process sampled during the pass, including retained setup memory.",
            "rss_baseline_bytes": self.baseline,
            "rss_baseline_mib": round(self.baseline / 2**20, 1),
            "peak_rss_bytes": self.peak,
            "peak_rss_mib": round(self.peak / 2**20, 1),
        }


def _timed(call: Callable[[], Any]) -> tuple[Any, float, float]:
    wall0, cpu0 = time.perf_counter(), time.process_time()
    value = call()
    return value, time.perf_counter() - wall0, time.process_time() - cpu0


def _call_under_profiler(call: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
    """Run one action under cProfile only (tracemalloc is a separate pass)."""
    profiler = cProfile.Profile()
    wall0, cpu0 = time.perf_counter(), time.process_time()
    profiler.enable()
    try:
        value = call()
    finally:
        wall = time.perf_counter() - wall0
        cpu = time.process_time() - cpu0
        profiler.disable()
    stats = pstats.Stats(profiler)
    analysis = _analyse_profile(stats)
    analysis.update(wall_s=round(wall, 4), cpu_s=round(cpu, 4))
    return value, analysis


def _call_with_tracemalloc(call: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
    """Run one action only to measure Python allocation peak with tracemalloc."""
    gc.collect()
    tracemalloc.start()
    try:
        wall, cpu = time.perf_counter(), time.process_time()
        value = call()
        wall, cpu = time.perf_counter() - wall, time.process_time() - cpu
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return value, {
        "wall_s": round(wall, 4),
        "cpu_s": round(cpu, 4),
        "tracemalloc_peak_bytes": int(peak),
        "tracemalloc_current_bytes": int(current),
        "tracemalloc_peak_mib": round(peak / 2**20, 2),
    }


def _source_location(filename: str, line: int, name: str) -> str:
    if "/" in name or "\\" in name:
        return "<function>"
    if filename in ("~", "<built-in>", "") or name.startswith("<"):
        return name
    return f"{PureWindowsPath(filename).name}:{line}({name})"


def _category(filename: str, name: str) -> str:
    text = f"{filename} {name}".casefold()
    if "perf_profile.py" in text:
        return "harness"
    if "cprofile" in text or "pstats" in text or "_lsprof" in text:
        return "profiler"
    if "sqlite3" in text or "_sqlite3" in text:
        return "sqlite"
    if "jinja2" in text or "flask/templating" in text or "render_template" in text:
        return "template"
    if "json/" in text or "json.decoder" in text or "json.encoder" in text or (
        filename == "~" and ("json" in name.casefold())
    ):
        return "json"
    if filename == "~" and (
        "sleep" in name.casefold() or "socket" in name.casefold() or "select" in name.casefold()
    ):
        return "wait"
    if "socket" in text or "ssl" in text or "urllib" in text or "httpcore" in text or "httpx" in text:
        return "wait"
    return "python"


def _analyse_profile(stats: pstats.Stats, *, limit: int = 15) -> dict[str, Any]:
    entries = []
    categories: dict[str, float] = {}
    total_self = 0.0
    harness_self = 0.0
    for (filename, line, name), values in stats.stats.items():
        calls, _calls2, self_time, cumulative = values[:4]
        if not isinstance(calls, int):
            continue
        category = _category(filename, name)
        if category == "profiler":
            continue
        entries.append(
            {
                "filename": filename,
                "line": line,
                "name": name,
                "category": category,
                "self_s": self_time,
                "cum_s": cumulative,
            }
        )
        categories[category] = categories.get(category, 0.0) + self_time
        total_self += self_time
        if category == "harness":
            harness_self += self_time
    product_entries = [entry for entry in entries if entry["category"] != "harness"]
    product_entries.sort(key=lambda entry: (entry["cum_s"], entry["self_s"]), reverse=True)
    top = []
    for rank, entry in enumerate(product_entries[:limit], 1):
        top.append(
            {
                "rank": rank,
                "function": _source_location(entry["filename"], entry["line"], entry["name"]),
                "category": entry["category"],
                "cumulative_s": round(entry["cum_s"], 4),
                "cumulative_pct": round(100.0 * entry["cum_s"] / max(total_self, 1e-9), 2),
                "self_s": round(entry["self_s"], 4),
                "self_pct": round(100.0 * entry["self_s"] / max(total_self, 1e-9), 2),
            }
        )
    product_self = total_self - harness_self
    shares = {
        key: round(100.0 * value / max(product_self, 1e-9), 2)
        for key, value in categories.items()
        if key not in {"harness", "profiler"}
    }
    return {
        "top": top,
        "self_times_s": {key: round(value, 4) for key, value in sorted(categories.items())},
        "product_self_s": round(product_self, 4),
        "harness_self_s": round(harness_self, 4),
        "category_share_pct": shares,
    }


# --------------------------------------------------------------------------
# Synthetic watch source and scan source


def _nvd_raw(identifier: str, index: int, *, updated: bool = False) -> dict[str, Any]:
    vendor = f"Vendor{index // 100:05d}"
    product = f"Product{index:06d}"
    return {
        "id": identifier,
        "vulnStatus": "Published",
        "published": "2026-01-01T00:00:00.000",
        "lastModified": "2026-02-02T00:00:00.000" if updated else "2026-01-02T00:00:00.000",
        "descriptions": [
            {
                "lang": "en",
                "value": f"Synthetic description {index} " + ("u" if updated else "x") * 100,
            }
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "baseScore": 9.8,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "version": "3.1",
                    },
                    "source": "nvd@nist.gov",
                }
            ]
        },
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}],
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": f"cpe:2.3:a:{vendor.lower()}:{product.lower()}:*:*:*:*:*:*:*:*",
                            }
                        ],
                    }
                ]
            }
        ],
        "references": [{"url": f"https://example.com/{index}", "tags": ["Patch"]}],
    }


def _cve_payload(identifier: str, index: int, *, updated: bool = False) -> dict[str, Any]:
    vendor = f"vendor{index // 100:05d}"
    product = f"product{index:06d}"
    return {
        "id": identifier,
        "vulnStatus": "Published",
        "published": "2026-01-01T00:00:00.000",
        "lastModified": "2026-02-02T00:00:00.000" if updated else "2026-01-02T00:00:00.000",
        "descriptions": [{"lang": "en", "value": f"Synthetic scan match {index}"}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "cvssData": {
                        "baseScore": 9.8,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "version": "3.1",
                    },
                    "source": "nvd@nist.gov",
                }
            ]
        },
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
                            }
                        ],
                    }
                ]
            }
        ],
        "references": [{"url": f"https://example.com/{index}"}],
    }


class WatchSimulation:
    """In-process transport for watch sync producing NVD-shaped records."""

    def __init__(self, rows: int = WATCH_ROWS, *, updated: bool = False) -> None:
        self.rows = rows
        self.updated = updated
        self.requests = 0
        self.index: dict[str, int] = {}

    def close(self) -> None:
        pass

    def nvd_windows(self, start: datetime, end: datetime) -> tuple[tuple[datetime, datetime], ...]:
        from cvebeacon.watch import feeds as watch_feeds

        self.index = {}
        count = (self.rows + WATCH_BATCH - 1) // WATCH_BATCH
        base = datetime(2025, 1, 1, tzinfo=timezone.utc)
        windows = []
        for index in range(count):
            window_start = base + timedelta(days=index)
            window_end = window_start + timedelta(days=1)
            self.index[watch_feeds.iso_timestamp(window_start)] = index
            windows.append((window_start, window_end))
        return tuple(windows)

    def get_json(self, url: str, *, source: str | None = None, params: dict | None = None,
                 **_: Any) -> Any:
        self.requests += 1
        index = self.index[params["lastModStartDate"]]
        start = index * WATCH_BATCH
        rows = [
            {"cve": _nvd_raw(f"CVE-2026-{row:07d}", row, updated=self.updated)}
            for row in range(start, min(self.rows, start + WATCH_BATCH))
        ]
        payload = {
            "resultsPerPage": len(rows),
            "startIndex": 0,
            "totalResults": len(rows),
            "timestamp": "2026-01-03T00:00:00.000",
            "vulnerabilities": rows,
        }
        # Decode the synthetic response body just as HttpClient does.
        return json.loads(json.dumps(payload))

    def fetch_window(self, http: Any, *, start: datetime, end: datetime,
                     api_key: str | None = None, interval: float = 0) -> Any:
        from cvebeacon.watch import feeds as watch_feeds

        payload = self.get_json(
            "synthetic://nvd", params={"lastModStartDate": watch_feeds.iso_timestamp(start)}
        )
        records = tuple(
            watch_feeds.parse_nvd_cve(item["cve"])
            for item in payload["vulnerabilities"]
        )
        return watch_feeds.NVDWindowFeed(records, 1, end)


def _write_watch_config(root: Path, watch_db: Path, state_db: Path) -> Path:
    path = root / "config.toml"
    path.write_text(
        "[state]\n"
        f'database = "{state_db.name}"\n'
        "[watch]\n"
        "enabled = true\n"
        f'database = "{watch_db.name}"\n'
        'sources = ["nvd"]\n'
        'initial = "full"\n'
        "overlap_minutes = 15\n"
        "[sources]\n"
        "minimum_request_interval = 0.001\n",
        encoding="utf-8",
        newline="\n",
    )
    return path


def _watch_counts(watch_db: Path) -> dict[str, int]:
    with closing(sqlite3.connect(watch_db.as_uri() + "?mode=ro", uri=True)) as db:
        return {
            table: int(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
            for table in ("watch_cve", "watch_view", "watch_touched", "watch_explorer_metrics")
        }


def run_watch_pass(root: Path, *, rows: int = WATCH_ROWS, profile: bool = False,
                   memory: bool = False) -> dict[str, Any]:
    from cvebeacon.config import load_config
    from cvebeacon.watch import feeds as watch_feeds
    from cvebeacon.watch import sync as watch_sync
    from cvebeacon.watch.store import WatchStore

    root.mkdir(mode=0o700)
    watch_db = root / "watch.db"
    state_db = root / "state.db"
    config_path = _write_watch_config(root, watch_db, state_db)
    config = load_config(config_path)
    simulation = WatchSimulation(rows)

    def sync() -> None:
        report = watch_sync.sync_watch(config, simulation, assume_yes=True)
        if report.cancelled or report.failures:
            raise RuntimeError("synthetic watch sync did not complete")

    def action() -> dict[str, Any]:
        with patch.object(watch_feeds, "nvd_windows", simulation.nvd_windows), patch.object(
            watch_feeds, "fetch_nvd_window", simulation.fetch_window
        ), redirect_stdout(io.StringIO()):
            _, insert_wall, insert_cpu = _timed(sync)
            store = WatchStore(config.watch.database)
            store.set_metadata(
                {
                    "nvd_cursor": (
                        datetime(2025, 1, 1, tzinfo=timezone.utc) - timedelta(minutes=30)
                    ).isoformat()
                }
            )
            simulation.updated = True
            _, update_wall, update_cpu = _timed(sync)
        counts = _watch_counts(watch_db)
        if counts["watch_cve"] != rows:
            raise RuntimeError(f"watch fixture has {counts['watch_cve']} rows, expected {rows}")
        return {
            "insert_wall_s": insert_wall,
            "insert_cpu_s": insert_cpu,
            "update_wall_s": update_wall,
            "update_cpu_s": update_cpu,
            "requests": simulation.requests,
            "counts": counts,
            "db_bytes": sum(
                path.stat().st_size
                for path in root.glob("watch.db*")
                if path.is_file()
            ),
        }

    if profile:
        gc.collect()
        result, analysis = _call_under_profiler(action)
        result["profile"] = analysis
        result["profile_rows"] = rows
    elif memory:
        gc.collect()
        result, analysis = _call_with_tracemalloc(action)
        result["memory"] = analysis
        result["memory_rows"] = rows
    else:
        gc.collect()
        with RssSampler() as sampler:
            result, wall, cpu = _timed(action)
        result.update(wall_s=wall, cpu_s=cpu, **sampler.report())
    result["transport_overhead"] = TRANSPORT_OVERHEAD
    return result


# --------------------------------------------------------------------------
# Scan simulation


class ScanSimulation:
    """In-process NVD/EUVD/CVE List transport backed by a synthetic corpus."""

    def __init__(self, corpus_ids: list[str]) -> None:
        self.corpus = corpus_ids
        self.requests = 0
        self.by_product: dict[str, int] = {}

    def close(self) -> None:
        pass

    def _identifier(self, index: int) -> str:
        return self.corpus[index % len(self.corpus)]

    def get_json(self, url: str, *, source: str | None = None, params: dict | None = None,
                 headers: dict | None = None, minimum_interval: float = 0, **_: Any) -> Any:
        self.requests += 1
        values = params or {}
        payload: dict[str, Any]
        if "keywordSearch" in values:
            vendor, product = values["keywordSearch"].split(" ", 1)
            index = int(product[7:]) if product.startswith("Product") and product[7:].isdigit() else 0
            self.by_product[product.casefold()] = index
            cpe = f"cpe:2.3:a:{vendor.lower()}:{product.lower()}:*:*:*:*:*:*:*:*"
            payload = {
                "resultsPerPage": 1,
                "startIndex": 0,
                "totalResults": 1,
                "products": [
                    {
                        "cpe": {
                            "cpeName": cpe,
                            "deprecated": False,
                            "titles": [{"lang": "en", "title": f"{vendor} {product}"}],
                        }
                    }
                ],
            }
        elif "cpeName" in values:
            cpe = values["cpeName"]
            parts = cpe.split(":")
            vendor, product = parts[3], parts[4]
            index = int(product[7:]) if product.startswith("product") and product[7:].isdigit() else 0
            identifier = self._identifier(index)
            payload = {
                "resultsPerPage": 1,
                "startIndex": 0,
                "totalResults": 1,
                "vulnerabilities": [{"cve": _cve_payload(identifier, index)}],
            }
        elif source == "euvd":
            product = values.get("product", "")
            index = int(product[7:]) if product.startswith("Product") and product[7:].isdigit() else 0
            identifier = self._identifier(index)
            items = [
                {
                    "id": f"EUVD-{index}",
                    "aliases": [identifier],
                    "description": "Synthetic EUVD",
                    "datePublished": "2026-01-01",
                    "dateUpdated": "2026-01-02",
                    "baseScore": 9.0,
                    "baseScoreVector": "CVSS:3.1/AV:N",
                    "baseScoreVersion": "3.1",
                }
            ]
            payload = {"total": len(items), "items": items}
        elif source == "cve_list":
            identifier = str(url).rsplit("/", 1)[-1].removesuffix(".json")
            payload = {
                "dataVersion": "5.1",
                "cveMetadata": {
                    "cveId": identifier,
                    "state": "PUBLISHED",
                    "datePublished": "2026-01-01T00:00:00Z",
                    "dateUpdated": "2026-01-02T00:00:00Z",
                },
                "containers": {
                    "cna": {
                        "providerMetadata": {
                            "shortName": "Example CNA",
                            "dateUpdated": "2026-01-02T00:00:00Z",
                        },
                        "descriptions": [{"lang": "en", "value": "Synthetic official"}],
                        "metrics": [],
                        "affected": [{"vendor": "vendor", "product": "product"}],
                    }
                },
            }
        else:
            raise AssertionError(f"unexpected synthetic source request {url} {source} {params}")
        return json.loads(json.dumps(payload))


def _load_corpus(work: Path, rows: int = CORPUS_ROWS) -> tuple[list[str], str]:
    """Load the CVE id corpus from the watch store when present."""
    watch_db = work / "watch" / "watch.db"
    if watch_db.parent.exists():
        with closing(sqlite3.connect(watch_db.as_uri() + "?mode=ro", uri=True)) as db:
            identifiers = [
                row[0]
                for row in db.execute(
                    "SELECT cve_id FROM watch_cve ORDER BY cve_id LIMIT ?", (rows,)
                )
            ]
        if len(identifiers) != rows:
            raise RuntimeError("incomplete watch corpus")
        return identifiers, "watch store"
    return [f"CVE-2026-{index:07d}" for index in range(rows)], "generated index"


def _inventory_lines(rows: int) -> Iterator[str]:
    yield "asset_id,vendor,product,version,client,category,system_id\n"
    for index in range(rows):
        yield (
            f"asset{index:07d},Vendor{index // 100:05d},Product{index:06d},1.0,"
            f"Client{index % 20:02d},Server,SRV-{index % 500:03d}\n"
        )


def _scan_config(root: Path, rows: int) -> AppConfig:
    from cvebeacon.config import AppConfig, InventoryConfig, SourceConfig, WatchConfig

    inventory = root / "inventory.csv"
    with inventory.open("x", encoding="utf-8", newline="\n") as handle:
        handle.writelines(_inventory_lines(rows))
    return AppConfig(
        config_path=root / "config.toml",
        inventory=InventoryConfig(path=inventory),
        database_path=root / "state.db",
        output_dir=root / "reports",
        sources=SourceConfig(
            osv_enabled=False,
            nvd_enabled=True,
            cve_enabled=True,
            euvd_enabled=True,
            cisa_kev_enabled=False,
            eu_kev_enabled=False,
            epss_enabled=False,
            vulncheck_enabled=False,
            minimum_request_interval=0.001,
        ),
        watch=WatchConfig(enabled=False),
        managed_inventory=False,
    )


def run_scan_pass(root: Path, rows: int, *, work: Path, profile: bool = False,
                  memory: bool = False) -> dict[str, Any]:
    from cvebeacon.engine import QueryEngine
    from cvebeacon.inventory import load_inventory
    from cvebeacon.state import StateStore

    root.mkdir(mode=0o700)
    config = _scan_config(root, rows)
    store = StateStore(config.database_path)
    store.initialize()
    known = store.latest_findings()
    corpus_ids, corpus_source = _load_corpus(work)
    simulation = ScanSimulation(corpus_ids)

    def action() -> dict[str, Any]:
        assets, load_wall, load_cpu = _timed(lambda: load_inventory(config.inventory))
        engine = QueryEngine(config, http=simulation)
        try:
            results, match_wall, match_cpu = _timed(
                lambda: engine.scan(assets, known_findings=known)
            )
        finally:
            engine.close()

        def write() -> tuple[str, list[int]]:
            attempt = store.start_scan()
            run_id, events = store.record_scan(results, channels=(), attempt_id=attempt)
            store.finish_scan(attempt, successful=True)
            return run_id, events

        (run_id, events), write_wall, write_cpu = _timed(write)
        with closing(sqlite3.connect(config.database_path)) as db:
            status, asset_count, finding_count, coverage_unknown = db.execute(
                "SELECT status,asset_count,finding_count,coverage_unknown_count FROM runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
        return {
            "load_wall_s": load_wall,
            "load_cpu_s": load_cpu,
            "match_wall_s": match_wall,
            "match_cpu_s": match_cpu,
            "write_wall_s": write_wall,
            "write_cpu_s": write_cpu,
            "assets": len(results),
            "findings": sum(len(result.findings) for result in results),
            "events": len(events),
            "requests": simulation.requests,
            "run_status": status,
            "run_asset_count": asset_count,
            "run_finding_count": finding_count,
            "run_coverage_unknown_count": coverage_unknown,
            "db_bytes": config.database_path.stat().st_size,
            "corpus_source": corpus_source,
            "corpus_rows": len(corpus_ids),
        }

    if profile:
        gc.collect()
        result, analysis = _call_under_profiler(action)
        result["profile"] = analysis
        result["profile_rows"] = rows
    elif memory:
        gc.collect()
        result, analysis = _call_with_tracemalloc(action)
        result["memory"] = analysis
        result["memory_rows"] = rows
    else:
        gc.collect()
        with RssSampler() as sampler:
            result, wall, cpu = _timed(action)
        result.update(wall_s=wall, cpu_s=cpu, **sampler.report())
    if (
        result["run_status"] != "completed" or result["run_coverage_unknown_count"]
        or result["run_asset_count"] != rows or result["run_finding_count"] != rows
    ):
        raise RuntimeError("incomplete synthetic scan")
    result["transport_overhead"] = TRANSPORT_OVERHEAD
    return result


def _scan_root(work: Path, rows: int) -> Path:
    return work / ("scan100" if rows == SCAN_SIZES[-1] else f"scan{rows}")


def ensure_scan_fixture(work: Path, rows: int) -> Path:
    root = _scan_root(work, rows)
    if not root.exists():
        run_scan_pass(root, rows, work=work)
    state_db = root / "state.db"
    with closing(sqlite3.connect(state_db.as_uri() + "?mode=ro", uri=True)) as db:
        runs = db.execute(
            "SELECT status,asset_count,finding_count,coverage_unknown_count,"
            "(SELECT count(*) FROM scan_assets WHERE run_id=runs.run_id),"
            "(SELECT count(*) FROM scan_findings WHERE run_id=runs.run_id) FROM runs"
        ).fetchall()
    if runs != [("completed", rows, rows, 0, rows, rows)]:
        raise RuntimeError("invalid synthetic scan fixture")
    with (root / "inventory.csv").open(encoding="utf-8") as handle:
        if any(handle.readline() != line for line in _inventory_lines(rows)) or handle.readline():
            raise RuntimeError("invalid synthetic inventory")
    return root


# --------------------------------------------------------------------------
# Dashboard


def _dashboard_config(work: Path) -> AppConfig:
    from cvebeacon.config import AppConfig, InventoryConfig, SourceConfig, WatchConfig

    scan_root = ensure_scan_fixture(work, SCAN_SIZES[-1])
    watch_root = work / "watch"
    if not watch_root.exists():
        run_watch_pass(watch_root, rows=WATCH_ROWS)
    elif _watch_counts(watch_root / "watch.db")["watch_cve"] != WATCH_ROWS:
        raise RuntimeError("invalid synthetic watch fixture")
    cfg_path = scan_root / "config.toml"
    return AppConfig(
        config_path=cfg_path,
        inventory=InventoryConfig(path=scan_root / "inventory.csv"),
        database_path=scan_root / "state.db",
        output_dir=work / "dashboard-reports",
        sources=SourceConfig(
            osv_enabled=False,
            nvd_enabled=True,
            cve_enabled=True,
            euvd_enabled=True,
            cisa_kev_enabled=False,
            eu_kev_enabled=False,
            epss_enabled=False,
            vulncheck_enabled=False,
            minimum_request_interval=0.001,
        ),
        watch=WatchConfig(enabled=True, database=watch_root / "watch.db", sources=("nvd",)),
        managed_inventory=False,
    )


def _validate_web_fixture(allowlist: Path, output: Path) -> None:
    from cvebeacon.dashboard_web import _review_metadata
    from cvebeacon.web_inventory import decode_json, read_bytes, read_web_snapshot
    from cvebeacon_extensions.web import load_allowlist

    sites = load_allowlist(allowlist, client=CLIENT, now=FIXED_NOW)
    assets, manifest = read_web_snapshot(output, preserve_client=True)
    review = output.with_name(output.name + ".review.json")
    products, _, run = _review_metadata(decode_json(read_bytes(review)), CLIENT)
    if (
        len(sites.assets) != WEB_SITES or not products or not run
        or manifest["status"] != "success" or manifest["source_id"] != "synthetic-web"
        or any(asset.client != CLIENT for asset in assets)
        or run.get("status") != "success" or run.get("fetched_count") != WEB_SITES
        or not run.get("snapshot_updated")
        or run.get("saved_snapshot_generated_at") != manifest["generated_at"]
        or run.get("inventory_sync", {}).get("allowlist") != sites.revision
    ):
        raise RuntimeError("invalid synthetic web fixture")


def ensure_web_fixture(work: Path) -> tuple[Path, Path]:
    root = work / "web"
    allowlist = root / "allowlist.json"
    output = root / "snapshot.json"
    if not root.exists():
        run_web_pass(root)
    else:
        _validate_web_fixture(allowlist, output)
    return allowlist, output


def _attach_web_fixture(config: AppConfig, work: Path) -> None:
    from cvebeacon.web_assets import paths as web_paths
    from cvebeacon.web_inventory import read_bytes

    allowlist, output = ensure_web_fixture(work)
    allow_path, output_path = web_paths(config, CLIENT)
    files = [(allowlist, allow_path)]
    for suffix in ("", ".manifest.json", ".review.json"):
        files.append((
            output.with_name(output.name + suffix),
            output_path.with_name(output_path.name + suffix),
        ))
    reuse = any(target.exists() for _, target in files)
    for source, target in files:
        data = read_bytes(source)
        if reuse:
            if read_bytes(target) != data:
                raise RuntimeError("dashboard fixture differs from synthetic source")
        else:
            with target.open("xb") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(data)


def run_dashboard_pass(work: Path, *, profile: bool = False, memory: bool = False) -> dict[str, Any]:
    from cvebeacon.dashboard import create_app

    config = _dashboard_config(work)
    _attach_web_fixture(config, work)
    if profile or memory:
        # Cold renders plus the cached Home repeat.
        requests = [(label, url, False) for label, url in DASHBOARD_PAGES]
        requests.append(("Home", "/", True))
    else:
        requests = [(label, url, repeat) for label, url in DASHBOARD_PAGES for repeat in (False, True)]
    outcomes: list[dict[str, Any]] = []

    def request(label: str, url: str, repeat: bool) -> None:
        response, wall, cpu = _timed(lambda: client.get(url))
        with closing(response):
            if response.status_code != 200:
                raise RuntimeError(f"unexpected dashboard status {response.status_code}")
            if url.startswith("/web-assets") and b"saved inventory record" not in response.data:
                raise RuntimeError("dashboard did not render the synthetic web snapshot")
            if not (profile or memory):
                outcomes.append({
                    "page": label,
                    "repeat": repeat,
                    "status": response.status_code,
                    "bytes": len(response.data),
                    "wall_s": round(wall, 4),
                    "cpu_s": round(cpu, 4),
                })

    def action() -> None:
        for label, url, repeat in requests:
            request(label, url, repeat)

    app = create_app(config)
    try:
        client = app.test_client()
        if profile or memory:
            gc.collect()
            mode = "profile" if profile else "memory"
            measure = _call_under_profiler if profile else _call_with_tracemalloc
            _, analysis = measure(action)
            return {
                mode: analysis,
                f"{mode}_pages": [
                    {"page": label, "repeat": repeat, "url": url}
                    for label, url, repeat in requests
                ],
            }
        with RssSampler() as sampler:
            action()
    finally:
        app.extensions["dashboard_jobs"].shutdown()
    return {
        "requests": outcomes,
        "wall_s": round(sum(item["wall_s"] for item in outcomes), 4),
        "cpu_s": round(sum(item["cpu_s"] for item in outcomes), 4),
        **sampler.report(),
    }


# --------------------------------------------------------------------------
# Reports


def _build_results_pass(work: Path, *, rows: int) -> list[Any]:
    from cvebeacon.engine import QueryEngine
    from cvebeacon.inventory import load_inventory

    root = Path(tempfile.mkdtemp(prefix="report-results-", dir=work))
    config = _scan_config(root, rows)
    corpus_ids, _ = _load_corpus(work)
    simulation = ScanSimulation(corpus_ids)
    assets = load_inventory(config.inventory)
    engine = QueryEngine(config, http=simulation)
    try:
        return engine.scan(assets)
    finally:
        engine.close()


def run_reports_pass(work: Path, *, profile: bool = False, memory: bool = False,
                     profile_rows: int = 10_000, memory_rows: int = 1_000) -> dict[str, Any]:
    from cvebeacon.reporting import write_xlsx
    from cvebeacon.stix import export_stix

    stix_rows = SCAN_SIZES[0] if memory else SCAN_SIZES[-1]
    source = ensure_scan_fixture(work, stix_rows) / "state.db"
    rows = memory_rows if memory else profile_rows if profile else SCAN_SIZES[-1]
    results = _build_results_pass(work, rows=rows)
    output_dir = Path(tempfile.mkdtemp(prefix="reports-", dir=work))
    # Include committed WAL pages and give each export its own creation ledger.
    state_db = output_dir / "state.db"
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as db:
        with closing(sqlite3.connect(state_db)) as copy:
            db.backup(copy)

    def action() -> dict[str, Any]:
        xlsx_path = output_dir / "findings.xlsx"
        _, xlsx_wall, xlsx_cpu = _timed(lambda: write_xlsx(results, xlsx_path))
        stix_path = output_dir / "bundle.json"
        _, stix_wall, stix_cpu = _timed(lambda: export_stix(state_db, stix_path))
        return {
            "xlsx_rows": len(results),
            "xlsx_findings": sum(len(result.findings) for result in results),
            "xlsx_wall_s": xlsx_wall,
            "xlsx_cpu_s": xlsx_cpu,
            "xlsx_bytes": xlsx_path.stat().st_size,
            "stix_wall_s": stix_wall,
            "stix_cpu_s": stix_cpu,
            "stix_bytes": stix_path.stat().st_size,
        }

    if profile:
        gc.collect()
        result, analysis = _call_under_profiler(action)
        result["profile"] = analysis
        result["profile_rows"] = rows
    elif memory:
        gc.collect()
        result, analysis = _call_with_tracemalloc(action)
        result["memory"] = analysis
        result["memory_rows"] = rows
        result["memory_stix_rows"] = stix_rows
    else:
        gc.collect()
        with RssSampler() as sampler:
            result, wall, cpu = _timed(action)
        result.update(wall_s=wall, cpu_s=cpu, **sampler.report())
    result["stix_rows"] = stix_rows
    return result


# --------------------------------------------------------------------------
# Web detection


class VirtualClock:
    """Advance time immediately for no-sleep profile and tracemalloc passes."""

    def __init__(self) -> None:
        self.value = 0.0

    def monotonic(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += max(0.0, seconds)


class WebResolver:
    def resolve(self, hostname: str, port: int) -> tuple[str, ...]:
        return ("93.184.216.34",)


class InlineExecutor:
    """Run submitted callables in the main thread for an undistorted cProfile."""

    def __init__(self, max_workers: int | None = None, *args: Any, **kwargs: Any) -> None:
        self._closed = False

    def submit(self, function: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future:
        future: Future = Future()
        if self._closed:
            future.cancel()
            return future
        try:
            future.set_result(function(*args, **kwargs))
        except BaseException as exc:  # noqa: BLE001 - mirror executor failure delivery
            future.set_exception(exc)
        return future

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        self._closed = True


class InlineResolverPool:
    """Resolve synchronously in the main thread for an undistorted cProfile."""

    def __init__(self, workers: int = 1) -> None:
        pass

    def resolve(self, resolver: Any, hostname: str, port: int, deadline: float,
                clock: Callable[[], float]) -> tuple[str, ...]:
        return resolver.resolve(hostname, port)

    def close(self) -> None:
        pass


class WebTransport:
    """Offline transport matching the extension tests' fake transport."""

    def __init__(self) -> None:
        self.calls = 0

    def fetch(self, endpoint: Any, address: str, *, ca_bundle: Any, deadline: float,
              user_agent: str, **_: Any) -> Any:
        from cvebeacon_extensions.web import _Response

        self.calls += 1
        if endpoint.path == "/robots.txt":
            return _Response(200, {"content-type": ("text/plain",)}, b"User-agent: *\nDisallow:\n")
        if endpoint.path == "/favicon.ico":
            return _Response(404, {"content-type": ("text/plain",)}, b"")
        if endpoint.path.endswith(".js"):
            return _Response(200, {"content-type": ("application/javascript",)}, b"window.jQuery=jQuery;")
        body = (
            b'<!doctype html><html><head><meta name="generator" content="WordPress 6.7.1">'
            b'<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>'
            b"</head><body>synthetic fixture</body></html>"
        )
        headers = {
            "content-type": ("text/html; charset=utf-8",),
            "server": ("nginx/1.25.3",),
            "x-powered-by": ("PHP/8.3.12",),
            "set-cookie": ("PHPSESSID=synthetic; Path=/",),
        }
        return _Response(200, headers, body)


def _web_allowlist(path: Path, sites: int) -> None:
    assets = [
        {
            "hostname": f"site{index:03d}.example.com",
            "scheme": "https",
            "port": 443,
            "path": "/",
            "authorized_by": "Security Team",
            "authorized_at": "2026-11-01T00:00:00Z",
            "expires_at": "2027-11-01T00:00:00Z",
        }
        for index in range(sites)
    ]
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        os.fchmod(handle.fileno(), 0o600)
        json.dump({"client": CLIENT, "assets": assets}, handle)


def run_web_pass(root: Path, *, profile: bool = False, memory: bool = False) -> dict[str, Any]:
    from cvebeacon_extensions import web as web_extension
    from cvebeacon_extensions.web import detect_web

    root.mkdir(mode=0o700)
    allowlist = root / "allowlist.json"
    output = root / "snapshot.json"
    _web_allowlist(allowlist, WEB_SITES)
    transport = WebTransport()

    def action() -> dict[str, Any]:
        virtual = VirtualClock()
        patches = (
            (
                patch.object(web_extension, "ThreadPoolExecutor", InlineExecutor),
                patch.object(web_extension, "_ResolverPool", InlineResolverPool),
            )
            if profile
            else ()
        )
        timing_options = (
            {"clock": virtual.monotonic, "sleep": virtual.sleep}
            if (profile or memory)
            else {}
        )
        with redirect_stdout(io.StringIO()):
            if patches:
                with patches[0], patches[1]:
                    manifest = detect_web(
                        allowlist,
                        output,
                        client=CLIENT,
                        source_id="synthetic-web",
                        allow_partial=True,
                        resolver=WebResolver(),
                        transport=transport,
                        now=lambda: FIXED_NOW,
                        host_interval=0,
                        max_workers=8,
                        **timing_options,
                    )
            else:
                manifest = detect_web(
                    allowlist,
                    output,
                    client=CLIENT,
                    source_id="synthetic-web",
                    allow_partial=True,
                    resolver=WebResolver(),
                    transport=transport,
                    now=lambda: FIXED_NOW,
                    host_interval=0,
                    max_workers=8,
                    **timing_options,
                )
        if manifest is None:
            raise RuntimeError("synthetic web detection produced no manifest")
        review = output.with_name(output.name + ".review.json")
        detail = json.loads(review.read_text(encoding="utf-8"))
        return {
            "sites": WEB_SITES,
            "requests": transport.calls,
            "products": len(detail.get("products", ())),
            "review_entries": len(detail.get("reviews", ())),
            "status": detail.get("run", {}).get("status"),
            "snapshot_bytes": output.stat().st_size,
            "review_bytes": review.stat().st_size,
        }

    if profile:
        gc.collect()
        result, analysis = _call_under_profiler(action)
        result["profile"] = analysis
    elif memory:
        gc.collect()
        result, analysis = _call_with_tracemalloc(action)
        result["memory"] = analysis
    else:
        gc.collect()
        with RssSampler() as sampler:
            result, wall, cpu = _timed(action)
        result.update(wall_s=wall, cpu_s=cpu, **sampler.report())
    _validate_web_fixture(allowlist, output)
    return result


# --------------------------------------------------------------------------
# Scenario runners


def run_scenario(scenario: str, work: Path, mode: str, args: argparse.Namespace) -> dict[str, Any]:
    if scenario == "watch":
        root = work / ("watch" if mode == "timing" else f"watch-{mode}")
        if mode == "memory":
            # Tracemalloc is measured on a streaming subset: memory is per window
            # and does not grow with total row count.
            return run_watch_pass(
                root,
                rows=min(WATCH_MEMORY_ROWS, WATCH_ROWS),
                memory=True,
            )
        return run_watch_pass(
            root,
            rows=args.watch_profile_rows if mode == "profile" else WATCH_ROWS,
            profile=(mode == "profile"),
        )
    if scenario == "scan":
        cases: dict[str, Any] = {}
        for rows in SCAN_SIZES:
            root = _scan_root(work, rows) if mode == "timing" else work / f"scan{rows}-{mode}"
            cases[str(rows)] = run_scan_pass(
                root,
                rows,
                work=work,
                profile=(mode == "profile"),
                memory=(mode == "memory"),
            )
        return {"cases": cases}
    if scenario == "web":
        root = work / ("web" if mode == "timing" else f"web-{mode}")
        return run_web_pass(root, profile=(mode == "profile"), memory=(mode == "memory"))
    if scenario == "dashboard":
        return run_dashboard_pass(work, profile=(mode == "profile"), memory=(mode == "memory"))
    if scenario == "reports":
        return run_reports_pass(
            work,
            profile=(mode == "profile"),
            memory=(mode == "memory"),
            profile_rows=args.profile_reports_rows,
            memory_rows=args.memory_reports_rows,
        )
    raise ValueError(scenario)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, "Invalid profiling arguments. See --help.\n")


def _open_directory(path: Path, *, create: bool = False) -> int:
    """Open each component without following links, optionally creating the leaf."""
    if ".." in path.parts or (create and not path.name):
        raise ValueError("invalid directory")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(".", flags)
    try:
        for index, part in enumerate(path.parts):
            if create and index == len(path.parts) - 1:
                os.mkdir(part, mode=0o700, dir_fd=directory)
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        return directory
    except BaseException:
        os.close(directory)
        raise


def _write_result(directory: int, name: str, text: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text + "\n")


def _measure(scenario: str, mode: str, work: Path, args: argparse.Namespace) -> dict[str, Any]:
    _block_network()
    # Only the parent publishes output. Product diagnostics can include paths.
    os.environ.clear()
    os.environ["TMPDIR"] = str(work)
    with open(os.devnull, "w", encoding="utf-8") as sink, redirect_stdout(sink), redirect_stderr(sink):
        return run_scenario(scenario, work, mode, args)


def _run(args: argparse.Namespace, work: Path, directory: int | None) -> str:
    scenarios = SCENARIO_ORDER if args.scenario == "all" else (args.scenario,)
    modes = ("timing", "profile", "memory") if args.mode == "all" else (args.mode,)
    results: dict[str, Any] = {name: {} for name in scenarios}
    for scenario in scenarios:
        for mode in modes:
            print(f"[perf] {scenario} {mode} ...", file=sys.stderr, flush=True)
            # A fresh interpreter per pass, sharing only this invocation's fixtures.
            context = multiprocessing.get_context("spawn")
            with ProcessPoolExecutor(max_workers=1, mp_context=context) as pool:
                result = pool.submit(_measure, scenario, mode, work, args).result()
            results[scenario][mode] = result
            if directory is not None:
                payload = {"scenario": scenario, "mode": mode, "result": result}
                text = json.dumps(payload, indent=2, sort_keys=True)
                _write_result(directory, f"{scenario}-{mode}.json", text)
    summary = json.dumps({"results": results}, indent=2, sort_keys=True)
    if directory is not None:
        _write_result(directory, "summary.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    _block_network()
    parser = _Parser(prog="perf_profile.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("--scenario", choices=("all", *SCENARIO_ORDER), default="all")
    parser.add_argument("--mode", choices=("all", "timing", "profile", "memory"), default="all")
    parser.add_argument("--result-dir", type=Path, help="create a new directory for the result JSON")
    parser.add_argument("--profile-reports-rows", type=int, default=10_000)
    parser.add_argument("--memory-reports-rows", type=int, default=1_000)
    parser.add_argument("--watch-profile-rows", type=int, default=WATCH_ROWS)
    args = parser.parse_args(argv)
    if min(args.profile_reports_rows, args.memory_reports_rows, args.watch_profile_rows) < 1:
        parser.error("sample sizes must be positive")
    if os.name != "posix" or resource is None:
        print("Profiling requires POSIX with the resource module.", file=sys.stderr)
        return 2

    directory = None
    try:
        if args.scenario in {"all", "web", "dashboard"} and find_spec("cvebeacon_extensions") is None:
            raise ImportError
        temp = os.getenv("TMPDIR") or os.getenv("TEMP") or os.getenv("TMP")
        base = Path(temp or tempfile.gettempdir()).absolute()
        os.close(_open_directory(base))
        with tempfile.TemporaryDirectory(prefix="cvebeacon-perf-", dir=base) as scratch:
            if args.result_dir is not None:
                directory = _open_directory(args.result_dir, create=True)
            summary = _run(args, Path(scratch), directory)
        print(summary)
        return 0
    except ImportError:
        print("Missing profiling dependency. Web and dashboard require Extensions.", file=sys.stderr)
    except FileExistsError:
        print("Profiling requires a new output directory and files.", file=sys.stderr)
    except (Exception, KeyboardInterrupt):
        print("Profiling failed. Check temporary storage, output paths and prerequisites.", file=sys.stderr)
    finally:
        if directory is not None:
            os.close(directory)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
