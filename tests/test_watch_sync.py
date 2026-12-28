from __future__ import annotations

import json
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from functools import partial

import httpx
import pytest
from watch_support import NOW, epss_gzip, mock_client, nvd_cve, nvd_page, write_config

from cvebeacon import cli
from cvebeacon.config import HttpConfig
from cvebeacon.errors import SourceError
from cvebeacon.http import HttpClient, Throttle
from cvebeacon.sources.euvd import SEARCH_URL
from cvebeacon.sources.kev import CISA_URL, EU_URL
from cvebeacon.sources.nvd import CVE_URL
from cvebeacon.watch import delivery, feeds, store as watch_store, sync as watch_sync
from cvebeacon.watch.feeds import iso_timestamp, nvd_windows
from cvebeacon.watch.records import KEVFields, WatchRecord
from cvebeacon.watch.store import WatchStore
from cvebeacon.watch.sync import FULL_HISTORY_START, SourceSummary, SyncReport, sync_watch

EPSS_FILE_PREFIX = "https://epss.empiricalsecurity.com/"
WEBHOOK = """
[watch.channels.hook]
type = "webhook"
url = "https://example.test/hook"
"""


@pytest.fixture(autouse=True)
def _small_epss_files(monkeypatch):
    monkeypatch.setattr(feeds, "EPSS_MIN_ROWS", 1, raising=False)


def handler_for(*, nvd=None, euvd=None, cisa=None, eu=None, epss=None):
    def handler(request):
        url = str(request.url)
        for prefix, callback in (
            (CVE_URL, nvd),
            (SEARCH_URL, euvd),
            (CISA_URL, cisa),
            (EU_URL, eu),
            (EPSS_FILE_PREFIX, epss),
        ):
            if url.startswith(prefix):
                if callback is None:
                    raise AssertionError(f"unexpected request to {prefix}")
                return callback(request)
        raise AssertionError(f"unexpected URL {url}")

    return handler


def run(config, handler, *, now=NOW, **kwargs):
    with mock_client(handler) as http:
        return sync_watch(config, http, clock=lambda: now, **kwargs)


def metadata(config) -> dict[str, str]:
    return WatchStore(config.watch.database).metadata()


def epss_row(identifier: str = "CVE-2026-0001") -> dict[str, str]:
    return {"cve": identifier, "epss": "0.5", "percentile": "0.9"}


def cisa_item(identifier: str = "CVE-2026-0001", **overrides) -> dict:
    value = {
        "cveID": identifier,
        "dateAdded": "2026-11-03",
        "dueDate": "2026-11-20",
        "requiredAction": "Apply updates",
        "knownRansomwareCampaignUse": "Known",
    }
    value.update(overrides)
    return value


def euvd_item(identifier: str = "EUVD-2026-1", cve: str = "CVE-2026-0001", **overrides) -> dict:
    value = {
        "id": identifier,
        "aliases": cve,
        "baseScore": 7.5,
        "baseScoreVersion": "3.1",
        "baseScoreVector": "CVSS:3.1/X",
    }
    value.update(overrides)
    return value


def euvd_history(count: int, first: date, days: int) -> list[dict]:
    """Build ``count`` items spread evenly across ``days`` update dates."""
    items = []
    for index in range(count):
        day = first + timedelta(days=index * days // count)
        items.append(
            euvd_item(
                f"EUVD-{index}",
                cve=f"CVE-2026-{index:05d}",
                dateUpdated=f"{day.isoformat()}T00:00:00",
            )
        )
    return items


class EUVDFake:
    """A static EUVD search index with an optional per-run request cap.

    Requests beyond the cap fail with HTTP 403 for the rest of that run, which
    models an upstream host that throttles after a fixed amount of traffic.
    """

    def __init__(self, items: list[dict], *, limit: int | None = None) -> None:
        self.items = items
        self.limit = limit
        self.start_run()

    def start_run(self) -> None:
        self.requests = 0
        self.pages: list[int] = []
        # The index is static within a run. Tests can reorder or replace rows between runs.
        self.window = None

    def __call__(self, request):
        self.requests += 1
        if self.limit is not None and self.requests > self.limit:
            return httpx.Response(403)
        params = dict(request.url.params)
        start = date.fromisoformat(params["fromUpdatedDate"])
        end = date.fromisoformat(params["toUpdatedDate"])
        if self.window != (start, end):
            self.matching = [
                item for item in self.items
                if start <= date.fromisoformat(item["dateUpdated"][:10]) < end
            ]
            self.window = start, end
        matching = self.matching
        page = int(params["page"])
        size = int(params["size"])
        self.pages.append(page)
        return httpx.Response(
            200,
            json={
                "total": len(matching),
                "items": matching[page * size : (page + 1) * size],
            },
        )


def euvd_split_progress(config) -> tuple[date, date, int, int, int]:
    """Order saved first-child, page, verification and continuation work."""
    meta = metadata(config)
    cursor = date.fromisoformat(meta["euvd_cursor"])
    resume = meta.get("euvd_page_cursor")
    if resume:
        payload = json.loads(resume)
        start = date.fromisoformat(payload["start"])
        end = date.fromisoformat(payload["end"])
        rank = 2 if payload.get("phase") == "verify" else 1
        return cursor, start, rank, -(end - start).days, payload["page"]
    pending = meta.get("euvd_next_window")
    if pending:
        payload = json.loads(pending)
        start = date.fromisoformat(payload["start"])
        end = date.fromisoformat(payload["end"])
        return cursor, start, 0, -(end - start).days, 0
    return cursor, cursor, -1, 0, 0


def stored_euvd_ids(config) -> set[str]:
    with WatchStore(config.watch.database)._connect() as db:
        return {row[0] for row in db.execute("SELECT euvd_id FROM watch_euvd_item")}


def test_baseline_stores_cursors_and_no_history(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="baseline")

    def no_request(request):
        raise AssertionError("baseline must not query public sources")

    report = run(config, handler_for(nvd=no_request, euvd=no_request))
    assert report.baseline is True
    assert not report.failures
    assert [summary.source for summary in report.summaries] == ["nvd", "euvd"]
    assert all(summary.requests == 0 for summary in report.summaries)
    stored = metadata(config)
    assert stored["nvd_cursor"] == NOW.isoformat()
    assert stored["euvd_cursor"] == "2026-11-03"
    assert stored["initialized_at"] == NOW.isoformat()
    assert "epss_file_day" not in stored
    assert WatchStore(config.watch.database).status()["rows"] == 0
    assert "nvd: no request" in watch_sync.watch_status(config.watch)


def test_backfill_mode_reads_the_configured_number_of_days(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    nvd_dates: list[str] = []
    euvd_dates: list[dict[str, str]] = []

    def nvd_request(request):
        nvd_dates.append(dict(request.url.params)["lastModStartDate"])
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def euvd_request(request):
        euvd_dates.append(dict(request.url.params))
        return httpx.Response(200, json={"total": 0, "items": []})

    report = run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert nvd_dates == [iso_timestamp(NOW - timedelta(days=7))]
    assert euvd_dates[0]["fromUpdatedDate"] == "2026-10-27"
    assert euvd_dates[0]["toUpdatedDate"] == "2026-11-04"
    assert report.summaries[0].new == 1
    assert WatchStore(config.watch.database).status()["rows"] == 1
    assert metadata(config)["nvd_cursor"] == NOW.isoformat()


def test_full_mode_requires_confirmation_before_any_request(tmp_path, capsys):
    config = write_config(tmp_path, initial="full")

    def no_request(request):
        raise AssertionError("cancelled full history must not query sources")

    report = run(
        config,
        handler_for(nvd=no_request),
        assume_yes=False,
        confirm=lambda message: False,
    )
    assert report.cancelled is True
    assert report.summaries == ()
    output = capsys.readouterr().out
    assert "several hours" in output
    assert "NVD window(s)" in output
    assert "4,200 EUVD requests" in output
    assert "1 EPSS file per day" in output
    assert "at least 2 hour(s) of pacing" in output
    assert metadata(config).get("nvd_cursor") is None


def test_full_mode_with_confirmation_walks_consecutive_windows(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="full")
    nvd_starts: list[str] = []
    euvd_dates: list[dict[str, str]] = []

    def nvd_request(request):
        nvd_starts.append(dict(request.url.params)["lastModStartDate"])
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        euvd_dates.append(dict(request.url.params))
        return httpx.Response(200, json={"total": 0, "items": []})

    def unexpected_confirm(message):
        raise AssertionError("--yes must skip the confirmation")

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request),
        assume_yes=True,
        confirm=unexpected_confirm,
    )
    assert not report.cancelled
    assert nvd_starts[0] == "1999-01-01T00:00:00.000Z"
    assert len(nvd_starts) == len(nvd_windows(FULL_HISTORY_START, NOW))
    assert euvd_dates[0]["fromUpdatedDate"] == "1999-01-01"
    assert metadata(config)["nvd_cursor"] == NOW.isoformat()


def test_later_runs_reapply_the_overlap_minutes(tmp_path):
    config = write_config(tmp_path)
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": (NOW - timedelta(hours=1)).isoformat(),
            "initialized_at": NOW.isoformat(),
        }
    )
    starts: list[str] = []

    def nvd_request(request):
        starts.append(dict(request.url.params)["lastModStartDate"])
        return httpx.Response(200, json=nvd_page([]))

    run(config, handler_for(nvd=nvd_request))
    assert starts == [iso_timestamp(NOW - timedelta(hours=1, minutes=15))]


def test_euvd_cursor_is_read_in_days(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-01",
            "initialized_at": NOW.isoformat(),
        }
    )
    euvd_dates: list[dict[str, str]] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        euvd_dates.append(dict(request.url.params))
        return httpx.Response(200, json={"total": 0, "items": []})

    run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert euvd_dates[0]["fromUpdatedDate"] == "2026-11-01"
    assert euvd_dates[0]["toUpdatedDate"] == "2026-11-04"
    assert metadata(config)["euvd_cursor"] == "2026-11-03"


def test_committed_touches_survive_a_later_nvd_failure(tmp_path):
    config = write_config(tmp_path, sources=("nvd",))
    store = WatchStore(config.watch.database, clock=lambda: NOW)
    store.record_baseline(
        nvd_cursor=(NOW - timedelta(days=200)).isoformat(),
        initialized_at=(NOW - timedelta(days=200)).isoformat(),
    )
    calls: list[dict[str, str]] = []

    def interrupted(request):
        calls.append(dict(request.url.params))
        if len(calls) == 1:
            raw = nvd_cve(lastModified=(NOW - timedelta(days=100)).isoformat())
            return httpx.Response(200, json=nvd_page([raw]))
        return httpx.Response(503)

    partial_run = run(config, handler_for(nvd=interrupted))
    assert partial_run.failures == ("nvd",)
    assert partial_run.touched_ids == ("CVE-2026-0001",)
    assert partial_run.summaries == (
        SourceSummary("nvd", requests=2, records=1, new=1, error="nvd: HTTP 503"),
    )
    assert store.view("CVE-2026-0001") is not None
    assert store.pending_evaluations(10) == ("CVE-2026-0001",)
    assert store.metadata()["nvd_cursor"] == (
        NOW - timedelta(days=80, minutes=15)
    ).isoformat()

    resumed: list[dict[str, str]] = []

    def resumed_nvd(request):
        resumed.append(dict(request.url.params))
        return httpx.Response(200, json=nvd_page([]))

    report = run(config, handler_for(nvd=resumed_nvd))
    assert not report.failures
    assert report.touched_ids == ()
    assert resumed[0]["lastModStartDate"] == iso_timestamp(
        NOW - timedelta(days=80, minutes=30)
    )
    assert store.pending_evaluations(10) == ("CVE-2026-0001",)
    store.acknowledge(["CVE-2026-0001"])
    assert store.pending_evaluations(10) == ()


def test_nvd_failure_preserves_its_cursor_but_euvd_advances(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    cursor = (NOW - timedelta(hours=1)).isoformat()
    store.set_metadata({"nvd_cursor": cursor, "initialized_at": NOW.isoformat()})
    requested: list[str] = []

    def failing_nvd(request):
        requested.append(str(request.url))
        return httpx.Response(500)

    report = run(config, handler_for(nvd=failing_nvd, euvd=EUVDFake([])))
    assert report.failures == ("nvd",)
    assert len(requested) == 1
    stored = metadata(config)
    assert stored["nvd_cursor"] == cursor
    assert stored["euvd_cursor"] == NOW.date().isoformat()
    assert stored["sync_euvd_success_at"] == NOW.isoformat()
    assert WatchStore(config.watch.database).status()["rows"] == 0


def test_failed_nvd_window_replaces_last_sync_status_until_recovery(tmp_path):
    config = write_config(tmp_path, initial="backfill")
    healthy = handler_for(nvd=lambda request: httpx.Response(200, json=nvd_page([])))
    run(config, healthy)
    failed_at = NOW + timedelta(hours=1)
    report = run(config, handler_for(nvd=lambda request: httpx.Response(503)), now=failed_at)
    assert report.failures == ("nvd",)
    assert not report.initial_complete
    failed = metadata(config)
    assert failed["last_sync_at"] == failed_at.isoformat()
    assert failed["last_sync_failures"] == "nvd"
    assert failed["sync_nvd_error"]
    assert failed["sync_nvd_success_at"] == failed["nvd_cursor"] == NOW.isoformat()

    recovered_at = failed_at + timedelta(hours=1)
    run(config, healthy, now=recovered_at)
    recovered = metadata(config)
    assert recovered["last_sync_failures"] == recovered["sync_nvd_error"] == ""
    assert recovered["sync_nvd_success_at"] == recovered["nvd_cursor"] == recovered_at.isoformat()
    assert "nvd: OK" in watch_sync.watch_status(config.watch)


def watch_command(monkeypatch, config, handler, clock):
    monkeypatch.setattr(cli, "HttpClient", lambda _: mock_client(handler))
    monkeypatch.setattr(watch_sync, "sync_watch", partial(sync_watch, clock=clock))
    monkeypatch.setattr(watch_store, "WatchStore", partial(WatchStore, clock=clock))
    monkeypatch.setattr(delivery, "deliver_pending", partial(delivery.deliver_pending, clock=clock))

    def command(*args):
        return cli.main(["--config", str(config.config_path), *args])

    return command


def test_interrupted_split_import_holds_manual_digest_until_resume(tmp_path, monkeypatch):
    config = write_config(tmp_path, initial="backfill", channels=WEBHOOK, extra="""
[[watch.rules]]
name = "critical"
condition = { cvss_min = 9 }
channels = ["hook"]
""")
    monkeypatch.setattr(feeds, "NVD_PAGE_SIZE", 1)
    receipts = []
    pages = iter([nvd_page([nvd_cve()], total=2), nvd_page([nvd_cve()]), None,
                  nvd_page([nvd_cve("CVE-2026-0002")])])

    def handler(request):
        if request.url.host == "example.test":
            receipts.append(json.loads(request.content)["events"])
            return httpx.Response(200, json={})
        page = next(pages)
        if page is None:
            raise KeyboardInterrupt
        return httpx.Response(200, json=page)

    command = watch_command(monkeypatch, config, handler, lambda: NOW)
    assert command("watch", "sync") == 130
    meta = metadata(config)
    assert meta["initial_mode"] == "backfill" and "initialized_at" not in meta
    assert not meta.get("sync_nvd_error")
    assert command("watch", "evaluate", "--all", "--yes") == 0
    assert command("watch", "notify") == 0
    assert not receipts
    assert command("watch", "run") == 0
    assert command("watch", "notify") == 0
    assert len(receipts) == 1
    assert sorted(event["cve_id"] for event in receipts[0]) == ["CVE-2026-0001", "CVE-2026-0002"]


def test_clock_rollback_cannot_release_an_outage_digest(tmp_path, monkeypatch):
    config = write_config(tmp_path, initial="backfill", channels=WEBHOOK, extra="""
[[watch.rules]]
name = "critical"
condition = { cvss_min = 9 }
channels = ["hook"]
""")
    receipts = []

    def handler(request):
        if request.url.host == "example.test":
            receipts.extend(json.loads(request.content)["events"])
            return httpx.Response(200, json={})
        if now == NOW + timedelta(hours=1):
            return httpx.Response(503)
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    command = watch_command(monkeypatch, config, handler, lambda: now)
    now = NOW
    assert command("watch", "sync") == 0
    now += timedelta(hours=1)
    assert command("watch", "run") == 2 and not receipts
    now = NOW - timedelta(hours=1)
    assert command("watch", "run") == 2
    meta = metadata(config)
    assert meta["sync_nvd_requests"] == "0" and meta["sync_nvd_error"]
    assert meta["nvd_cursor"] == meta["sync_nvd_success_at"] == NOW.isoformat()
    assert not receipts and "initial_evaluated_at" not in meta
    now = NOW + timedelta(hours=2)
    assert command("watch", "run") == 0
    assert [event["initial"] for event in receipts] == [True]
    assert not metadata(config)["sync_nvd_error"]


def test_clock_rollback_does_not_finish_a_split_first_import(tmp_path, monkeypatch):
    config = write_config(tmp_path, initial="backfill", backfill_days=1)
    monkeypatch.setattr(feeds, "NVD_PAGE_SIZE", 1)
    replies = iter([httpx.Response(200, json=nvd_page([nvd_cve()], total=2)),
                    httpx.Response(200, json=nvd_page([nvd_cve()])), httpx.Response(503)])
    with pytest.raises(SourceError, match="503"):
        run(config, handler_for(nvd=lambda _: next(replies)))
    boundary = NOW - timedelta(hours=12)
    assert metadata(config)["nvd_cursor"] == boundary.isoformat()
    with pytest.raises(SourceError, match="nvd"):
        run(config, handler_for(), now=boundary)
    meta = metadata(config)
    assert "initialized_at" not in meta and meta["sync_nvd_error"]
    assert meta["nvd_cursor"] == boundary.isoformat()
    starts = []

    def resume(request):
        starts.append(request.url.params["lastModStartDate"])
        return httpx.Response(200, json=nvd_page([]))

    assert not run(config, handler_for(nvd=resume)).failures
    assert starts == [iso_timestamp(boundary)]
    assert metadata(config)["initialized_at"] == NOW.isoformat()


def test_a_starting_point_ahead_of_the_clock_is_not_shown_as_checked(tmp_path, monkeypatch, capsys):
    from cvebeacon import dashboard

    config = write_config(tmp_path, sources=("nvd", "euvd", "cisa_kev"), inventory=False)
    sources = handler_for(
        nvd=lambda _: httpx.Response(200, json=nvd_page([])), euvd=EUVDFake([]),
        cisa=lambda _: httpx.Response(200, json={"count": 0, "vulnerabilities": []}),
    )
    command = watch_command(monkeypatch, config, sources, lambda: now)
    ahead = now = NOW + timedelta(days=2)
    assert command("watch", "run") == 0
    now = NOW
    assert command("watch", "run") == 2
    assert capsys.readouterr().err.count("Check the system clock") == 1
    meta = metadata(config)
    assert meta["last_sync_failures"] == "nvd,euvd"
    assert meta["nvd_cursor"] == ahead.isoformat() and meta["euvd_cursor"] == ahead.date().isoformat()
    client = dashboard.create_app(config).test_client()
    page = client.get("/watch").text
    assert page.count("Check the system clock") == 2 and page.count(">OK<") == 1
    assert "Could not update NVD, EUVD" in client.get("/").text
    now = ahead + timedelta(hours=1)
    assert command("watch", "run") == 0
    assert metadata(config)["last_sync_failures"] == ""


def test_a_lookup_saved_while_the_clock_was_ahead_is_not_stuck(tmp_path, monkeypatch):
    rule = """
[[watch.rules]]
name = "both"
condition = { all = [{ cvss_min = 7 }, { kev = "any" }] }
channels = ["hook"]
"""
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"), inventory=False, channels=WEBHOOK, extra=rule)
    catalog, sent, outage = [], [], False

    def nvd(request):
        if outage:
            return httpx.Response(503)
        found = [nvd_cve("CVE-2020-0001")] if "cveId" in request.url.params else []
        return httpx.Response(200, json=nvd_page(found))

    sources = handler_for(nvd=nvd, cisa=lambda _: httpx.Response(
        200, json={"count": len(catalog), "vulnerabilities": catalog}))

    def handler(request):
        if request.url.host != "example.test":
            return sources(request)
        sent.extend(event["cve_id"] for event in json.loads(request.content)["events"])
        return httpx.Response(200, json={})

    command = watch_command(monkeypatch, config, handler, lambda: now)
    now = NOW
    assert command("watch", "run") == 0
    catalog.append(cisa_item("CVE-2020-0001", dateAdded="2026-11-03"))
    now, outage = NOW + timedelta(days=60), True
    assert command("watch", "run") == 2
    now, outage = NOW + timedelta(hours=1), False
    assert command("watch", "run") == 0
    assert sent == ["CVE-2020-0001"]


def test_three_day_nvd_outage_delivers_each_change_on_its_day(tmp_path, monkeypatch, capsys):
    config = write_config(
        tmp_path, initial="backfill", inventory=False, channels=WEBHOOK,
        sources=("nvd", "cisa_kev", "eu_kev", "euvd", "epss"),
        extra="""
[[watch.rules]]
name = "escalations"
condition = { cvss_min = 9 }
events = ["kev_added", "epss_increase"]
channels = ["hook"]
""",
    )
    ids = ("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
    receipts, starts = [], []

    def nvd(request):
        starts.append(request.url.params["lastModStartDate"])
        if 1 <= day <= 3:
            return httpx.Response(503)
        return httpx.Response(200, json=nvd_page([nvd_cve(key) for key in ids]))

    def handler(request):
        if request.url.host == "example.test":
            for event in json.loads(request.content)["events"]:
                receipts.append((day, event["cve_id"], event["kind"], event["initial"]))
                assert event["created_at"] == now.isoformat()
            return httpx.Response(200, json={})
        return sources(request)

    command = watch_command(monkeypatch, config, handler, lambda: now)
    history = []
    for day in range(6):
        now = NOW + timedelta(days=day)
        cisa = [cisa_item(ids[0], dateAdded="2026-11-04")] if day >= 1 else []
        eu = [
            {"cveId": ids[1], "dateAdded": "2026-11-05", "sources": ["eukev_kev"]}
        ] if day >= 2 else []
        scores = epss_gzip([(ids[2], 0.65 if day >= 3 else 0.05, 0.9)], score_date=now.date())
        sources = handler_for(
            nvd=nvd, euvd=EUVDFake([]),
            cisa=lambda _: httpx.Response(200, json={"count": len(cisa), "vulnerabilities": cisa}),
            eu=lambda _: httpx.Response(200, json=eu),
            epss=lambda _: httpx.Response(200, content=scores),
        )
        failed = 1 <= day <= 3
        code = command("run") if day == 2 else command("watch", "run")
        assert code == (2 if failed else 0)
        assert capsys.readouterr().err == ("error: nvd: HTTP 503\n" if failed else "")
        history.append(metadata(config))

    assert receipts == [
        (1, ids[0], "kev_added", False),
        (2, ids[1], "kev_added", False),
        (3, ids[2], "epss_increase", False),
    ]
    assert len(WatchStore(config.watch.database).events()) == 3
    assert starts[1:5] == [iso_timestamp(NOW - timedelta(minutes=15))] * 4
    for day, changed in enumerate(("cisa_kev", "eu_kev", "epss"), start=1):
        meta = history[day]
        assert meta["last_sync_failures"] == "nvd"
        assert meta["sync_nvd_success_at"] == meta["nvd_cursor"] == NOW.isoformat()
        for source in ("cisa_kev", "eu_kev", "epss", "euvd"):
            assert meta[f"sync_{source}_success_at"] == (NOW + timedelta(days=day)).isoformat()
            assert meta[f"sync_{source}_changed"] == ("1" if source == changed else "0")
    assert history[4]["last_sync_failures"] == ""
    assert history[4]["sync_nvd_changed"] == "0"


def test_nvd_outage_defers_due_kev_and_euvd_lookups_without_backoff(tmp_path, capsys):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev", "eu_kev", "euvd"))
    run(config, handler_for())
    store = WatchStore(config.watch.database)
    # One catalog lookup is due again. The EUVD trigger arrives during the outage.
    store.replace_kev("cisa", {"CVE-2026-0001": KEVFields("2026-11-03")})
    store.sync_lookups(["cisa_kev"], initial_window_start="2026-11-03", now=NOW)
    store.lookup_failed("CVE-2026-0001", error="missing", now=NOW)
    now = NOW + timedelta(hours=1)
    previous, = store.due_lookups(now=now)
    calls = []

    def nvd(request):
        key = request.url.params.get("cveId")
        calls.append(key)
        if not recovered:
            return httpx.Response(503)
        return httpx.Response(200, json=nvd_page([nvd_cve(key)] if key else []))

    sources = handler_for(
        nvd=nvd,
        cisa=lambda _: httpx.Response(200, json={"count": 1, "vulnerabilities": [cisa_item()]}),
        eu=lambda _: httpx.Response(500),
        euvd=lambda _: httpx.Response(200, json={"total": 1, "items": [
            euvd_item(cve="CVE-2026-0002", exploitedSince="2026-11-03")
        ]}),
    )
    recovered = False
    with httpx.Client(transport=httpx.MockTransport(sources)) as client:
        http = HttpClient(HttpConfig(retries=2), client=client, sleep=lambda _: None)
        report = sync_watch(config, http, clock=lambda: now)
    assert report.failures == ("nvd", "eu_kev")
    assert report.summaries[0].requests == 3
    assert report.summaries[0].lookup_failures == 0
    assert calls == [None] * 3
    kept, added = store.due_lookups(now=now)
    assert kept == previous
    assert (added.cve_id, added.attempts, added.last_error) == ("CVE-2026-0002", 0, None)
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    status = capsys.readouterr().out
    assert "nvd: failed" in status and "eu_kev: failed" in status
    assert "cisa_kev: OK" in status and "euvd: OK" in status

    recovered = True
    assert run(config, sources, now=now + timedelta(minutes=1)).failures == ("eu_kev",)
    assert calls[3:] == [None, "CVE-2026-0001", "CVE-2026-0002"]
    assert store.status()["lookups"] == 0


@pytest.mark.parametrize("mode", ["backfill", "full"])
def test_nvd_outage_keeps_open_history_digest_until_recovery(tmp_path, monkeypatch, mode):
    monkeypatch.setenv("SLACK_URL", "https://hooks.slack.com/services/TEST/TEST/TEST")
    config = write_config(
        tmp_path, initial=mode, sources=("nvd", "cisa_kev"),
        channels=WEBHOOK + """
[watch.channels.slack]
type = "slack"
webhook_url_env = "SLACK_URL"
""",
        extra="""
[[watch.rules]]
name = "critical"
condition = { cvss_min = 9 }
channels = ["hook", "slack"]
""",
    )
    store = WatchStore(config.watch.database)
    receipts, digests = [], []

    def handler(request):
        if request.url.host == "example.test":
            receipts.extend(json.loads(request.content)["events"])
            return httpx.Response(200, json={})
        if request.url.host == "hooks.slack.com":
            digests.append(json.loads(request.content)["text"])
            return httpx.Response(200, content=b"ok")
        if str(request.url).startswith(CISA_URL):
            return httpx.Response(200, json={"count": 0, "vulnerabilities": []})
        if failed:
            return httpx.Response(503)
        last = request.url.params["lastModEndDate"] == iso_timestamp(NOW)
        return httpx.Response(200, json=nvd_page([nvd_cve()] if last else []))

    command = watch_command(monkeypatch, config, handler, lambda: now)
    now, failed = NOW, True
    assert command("watch", "run", "--yes") == 2
    assert "initialized_at" not in store.metadata()
    assert "sync_cisa_kev_at" not in store.metadata()
    assert not store.events()

    failed = False
    assert command("watch", "sync", "--yes") == 0
    assert "initial_sync_completed_at" in store.metadata()
    now, failed = NOW + timedelta(hours=1), True
    assert command("watch", "run") == 2
    assert "initial_evaluated_at" not in store.metadata()
    assert command("watch", "evaluate", "--all", "--yes") == 0
    assert command("watch", "notify") == 0
    assert not receipts and not digests
    assert "initial_evaluated_at" not in store.metadata()

    now, failed = NOW + timedelta(hours=2), False
    assert command("watch", "run") == 0
    assert store.metadata()["initial_evaluated_at"] == now.isoformat()
    assert [event["initial"] for event in receipts] == [True]
    assert len(digests) == 1 and "initial summary: 1 CVE" in digests[0]


@pytest.mark.parametrize("args", [("watch", "run"), ("run",)])
def test_nvd_outage_delivers_earlier_window_and_delivery_failure_wins(tmp_path, monkeypatch, capsys, args):
    config = write_config(
        tmp_path, channels=WEBHOOK, inventory=False,
        extra="""
[[watch.rules]]
name = "critical"
condition = { cvss_min = 9 }
channels = ["hook"]
""",
    )
    store = WatchStore(config.watch.database)
    start = (NOW - timedelta(days=200)).isoformat()
    store.record_baseline(nvd_cursor=start, initialized_at=start)
    windows, receipts = [], []

    def handler(request):
        if request.url.host == "example.test":
            receipts.extend(json.loads(request.content)["events"])
            return httpx.Response(500)
        windows.append(request.url.params["lastModStartDate"])
        if len(windows) == 1:
            stamp = (NOW - timedelta(days=100)).isoformat()
            return httpx.Response(200, json=nvd_page([nvd_cve(published=stamp, lastModified=stamp)]))
        return httpx.Response(503)

    command = watch_command(monkeypatch, config, handler, lambda: NOW)
    assert command(*args) == 3
    assert capsys.readouterr().err == "error: nvd: HTTP 503\n"
    assert len(windows) == 2
    assert [(item["kind"], item["initial"]) for item in receipts] == [("match", False)]
    assert store.pending_evaluations(10) == ()


def test_nvd_outage_uses_stored_score_status_and_backlog_cutoff(tmp_path, monkeypatch, capsys):
    config = write_config(
        tmp_path, sources=("nvd", "cisa_kev", "epss"),
        extra="""
[[watch.rules]]
name = "high-risk"
condition = { all = [{cvss_min = 9}, {any = [{kev = "cisa"}, {epss_min = 0.35}]}] }
events = ["match", "kev_added", "rejected"]
channels = ["soc-email"]
""",
    )
    store = WatchStore(config.watch.database, clock=lambda: NOW)
    store.record_baseline(nvd_cursor=NOW.isoformat(), initialized_at=NOW.isoformat())
    listed, old, rejected = "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"
    records = [nvd_cve(listed), nvd_cve(old), nvd_cve(rejected, vulnStatus="Rejected")]
    store.upsert_nvd([feeds.parse_nvd_cve(row) for row in records], catalogs=config.watch.sources)
    store.replace_epss([(old, 0.3, 0.9, NOW.date())])
    assert not store.evaluate_touched(config.watch.rules, catalogs=config.watch.sources).events
    now = NOW + timedelta(days=1)
    items = [cisa_item(key, dateAdded=now.date().isoformat()) for key in (listed, rejected)]
    sources = handler_for(
        nvd=lambda _: httpx.Response(503) if failed else httpx.Response(200, json=nvd_page(records)),
        cisa=lambda _: httpx.Response(200, json={"count": 2, "vulnerabilities": items}),
        epss=lambda _: httpx.Response(200, content=epss_gzip([(old, 0.4, 0.9)], score_date=now.date())),
    )
    command = watch_command(monkeypatch, config, sources, lambda: now)
    failed = True
    assert command("watch", "sync") == 2
    assert capsys.readouterr().err == "error: nvd: HTTP 503\n"
    assert store.metadata()["sync_epss_changed"] == "1"
    assert not store.events()
    assert set(store.pending_evaluations(10)) == {listed, old, rejected}
    assert command("watch", "run") == 2
    assert {(e.cve_id, e.kind, e.initial) for e in store.events()} == {
        (listed, "match", False), (old, "match", True),
    }

    failed = False
    records[0]["vulnStatus"] = "Rejected"
    assert command("watch", "run") == 0
    assert command("watch", "run") == 0
    assert [(e.cve_id, e.kind) for e in store.events()] == [
        (listed, "rejected"), (old, "match"), (listed, "match"),
    ]


def test_nvd_api_key_environment_is_used(tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "secret")
    config = write_config(tmp_path, initial="backfill")
    seen: list[str | None] = []

    def nvd_request(request):
        seen.append(request.headers.get("apiKey"))
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    run(config, handler_for(nvd=nvd_request))
    assert seen == ["secret"]


def test_cisa_kev_is_downloaded_once_and_overwrites_kev_rows(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"), initial="backfill")
    kev_requests: list[str] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def cisa_request(request):
        kev_requests.append(str(request.url))
        return httpx.Response(
            200, json={"count": 1, "vulnerabilities": [cisa_item()]}
        )

    report = run(config, handler_for(nvd=nvd_request, cisa=cisa_request))
    assert len(kev_requests) == 1
    status = WatchStore(config.watch.database).status()
    assert status["rows"] == 1
    assert status["cisa_kev"] == 1
    summary = next(item for item in report.summaries if item.source == "cisa_kev")
    assert summary.requests == 1
    assert summary.changed == 1
    view = WatchStore(config.watch.database).view(
        "CVE-2026-0001", catalogs=("nvd", "cisa_kev")
    )
    assert view.cisa_kev_added == "2026-11-03"


def test_kev_unknown_to_nvd_is_fetched_and_applied_in_the_same_run(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "cisa_kev", "eu_kev"), initial="backfill"
    )
    cisa_catalog = [cisa_item("CVE-2026-0002", dateAdded="2026-11-02")]
    eu_catalog = [
        {"cveId": "CVE-2026-0002", "dateAdded": "2026-11-03", "sources": ["eukev_kev"]}
    ]
    looked_up: list[str] = []

    def nvd_request(request):
        params = dict(request.url.params)
        if params.get("cveId"):
            looked_up.append(params["cveId"])
            return httpx.Response(200, json=nvd_page([nvd_cve(params["cveId"])]))
        return httpx.Response(200, json=nvd_page([]))

    def cisa_request(request):
        return httpx.Response(
            200, json={"count": len(cisa_catalog), "vulnerabilities": cisa_catalog}
        )

    def eu_request(request):
        return httpx.Response(200, json=eu_catalog)

    handler = handler_for(nvd=nvd_request, cisa=cisa_request, eu=eu_request)
    first = run(config, handler)
    assert not first.failures
    assert looked_up == ["CVE-2026-0002"]
    view = WatchStore(config.watch.database).view(
        "CVE-2026-0002", catalogs=("nvd", "cisa_kev", "eu_kev")
    )
    assert (
        view.cisa_kev_added,
        view.cisa_kev_due,
        view.cisa_required_action,
        view.cisa_ransomware,
        view.eu_kev_added,
    ) == ("2026-11-02", "2026-11-20", "Apply updates", "Known", "2026-11-03")

    second = run(config, handler, now=NOW + timedelta(minutes=3))
    assert all(summary.new == 0 for summary in second.summaries)
    assert all(summary.changed == 0 for summary in second.summaries)


def test_catalog_replaces_cisa_kev_and_the_view_follows(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"), initial="backfill")
    cve = nvd_cve(
        cisaExploitAdd="2026-11-01",
        cisaActionDue="2026-11-20",
        cisaRequiredAction="Apply updates",
    )

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([cve]))

    def cisa_request(request):
        return httpx.Response(200, json={"count": 0, "vulnerabilities": []})

    handler = handler_for(nvd=nvd_request, cisa=cisa_request)
    first = run(config, handler)
    second = run(config, handler, now=NOW + timedelta(minutes=3))
    assert not first.failures
    assert all(summary.changed == 0 for summary in second.summaries)
    store = WatchStore(config.watch.database)
    assert store.view("CVE-2026-0001", catalogs=("nvd", "cisa_kev")).cisa_kev_added is None
    # NVD's own fields are still stored in its raw table.
    with store._connect() as db:
        row = db.execute(
            "SELECT cisa_kev_added FROM watch_cve WHERE cve_id='CVE-2026-0001'"
        ).fetchone()
    assert row["cisa_kev_added"] == "2026-11-01"


def test_daily_epss_file_is_loaded_once_and_updates_the_view(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "epss"), initial="backfill")
    requested: list[str] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def epss_request(request):
        requested.append(str(request.url))
        return httpx.Response(
            200,
            content=epss_gzip([("CVE-2026-0001", "0.42", "0.88")]),
        )

    handler = handler_for(nvd=nvd_request, epss=epss_request)
    first = run(config, handler)
    assert len(requested) == 1
    assert "2026-11-03" in requested[0]
    view = WatchStore(config.watch.database).view("CVE-2026-0001", catalogs=config.watch.sources)
    assert (view.epss, view.epss_percentile) == (0.42, 0.88)
    assert metadata(config)["epss_file_day"] == "2026-11-03"

    second = run(config, handler, now=NOW + timedelta(hours=1))
    assert len(requested) == 1
    assert second.summaries[-1].requests == 0
    assert second.summaries[-1].changed == 0

    third = run(config, handler, now=NOW + timedelta(days=1))
    assert len(requested) == 2
    assert "2026-11-04" in requested[1]


def test_sync_reports_new_then_unchanged(tmp_path):
    config = write_config(tmp_path, initial="backfill")

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    handler = handler_for(nvd=nvd_request)
    first = run(config, handler)
    second = run(config, handler, now=NOW + timedelta(minutes=30))
    assert (first.summaries[0].new, first.summaries[0].changed) == (1, 0)
    assert (second.summaries[0].new, second.summaries[0].changed) == (0, 0)


@pytest.mark.parametrize("source", ["euvd", "cisa_kev", "eu_kev", "epss"])
def test_optional_source_failure_exits_four_and_keeps_nvd_data(
    tmp_path, monkeypatch, capsys, source
):
    config = write_config(tmp_path, sources=("nvd", source), initial="backfill")

    def handler(request):
        if str(request.url).startswith(CVE_URL):
            return httpx.Response(200, json=nvd_page([nvd_cve()]))
        return httpx.Response(500)

    monkeypatch.setattr(cli, "HttpClient", lambda http_config: mock_client(handler))
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 4
    output = capsys.readouterr().out
    assert source in output
    assert "failed" in output
    stored_status = WatchStore(config.watch.database).status()
    assert stored_status["rows"] == 1
    stored_meta = metadata(config)
    assert stored_meta["nvd_cursor"]
    assert "initialized_at" in stored_meta
    if source == "euvd":
        assert stored_meta["euvd_cursor"] == stored_meta["initial_window_start"]


def test_nvd_failure_exits_two_and_commits_nothing(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, initial="backfill")

    def handler(request):
        return httpx.Response(500)

    monkeypatch.setattr(cli, "HttpClient", lambda http_config: mock_client(handler))
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 2
    assert "nvd" in capsys.readouterr().err
    stored = metadata(config)
    assert "nvd_cursor" not in stored
    assert "initialized_at" not in stored
    assert WatchStore(config.watch.database).status()["rows"] == 0


def test_watch_commands_never_load_the_inventory(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, initial="backfill")

    def forbidden(*args, **kwargs):
        raise AssertionError("watch commands must not load the inventory")

    monkeypatch.setattr(cli, "load_inventory", forbidden)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    monkeypatch.setattr(
        cli, "HttpClient", lambda http_config: mock_client(handler_for(nvd=nvd_request))
    )
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 0
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    assert "Stored CVEs: 1" in capsys.readouterr().out
    assert not (config.config_path.parent / "state.db").exists()


def test_full_confirmation_guard_through_the_cli(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, initial="full")

    def forbidden(request):
        raise AssertionError("cancelled full history must not query sources")

    monkeypatch.setattr(cli, "HttpClient", lambda http_config: mock_client(forbidden))
    monkeypatch.setattr("builtins.input", lambda message: "n")
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 1
    output = capsys.readouterr().out
    assert "cancelled" in output
    assert "several hours" in output


def test_watch_status_reports_cursors_rows_and_signals(tmp_path, capsys):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-03",
            "initialized_at": NOW.isoformat(),
        }
    )
    store.upsert_nvd(
        [
            WatchRecord(
                cve_id="CVE-2026-0001",
                status="published",
                ssvc_exploitation="active",
            )
        ]
    )
    store.replace_kev(
        "cisa",
        {
            "CVE-2026-0001": KEVFields("2026-11-03"),
            "CVE-2026-9999": KEVFields("2026-11-04"),
        },
        catalogs=("nvd", "cisa_kev"),
    )
    store.replace_epss([("CVE-2026-0001", 0.5, 0.9, date(2026, 11, 3))])
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    output = capsys.readouterr().out
    assert f"database: {config.watch.database}" in output
    assert "nvd: not checked" in output
    assert "schema version: 10" in output
    assert f"nvd cursor: {NOW.isoformat()}" in output
    assert "euvd cursor: 2026-11-03" in output
    assert "epss score date: 2026-11-03" in output
    assert "Stored CVEs: 1" in output
    assert "euvd items: 0" in output
    assert "KEV catalog entries: CISA 2, EU 0" in output
    assert "Stored CVEs in KEV: 1 (CISA 1, EU Unknown (list off))" in output
    assert "with active SSVC: 1" in output
    assert "with EPSS: 1" in output
    assert "lookups pending/backing off: 0" in output


@pytest.mark.parametrize("command", [["watch", "status"], ["watch", "sync"]])
def test_watch_commands_refuse_a_disabled_configuration(tmp_path, capsys, command):
    config = write_config(tmp_path, enabled=False)
    assert cli.main(["--config", str(config.config_path), *command]) == 2
    assert "watch mode is disabled" in capsys.readouterr().err


def test_full_sync_twice_reports_no_changes(tmp_path):
    config = write_config(
        tmp_path,
        sources=("nvd", "euvd", "cisa_kev", "eu_kev", "epss"),
        initial="full",
    )

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def euvd_request(request):
        return httpx.Response(
            200,
            json={"total": 1, "items": [euvd_item(exploitedSince="2026-11-01")]},
        )

    def cisa_request(request):
        return httpx.Response(
            200, json={"count": 1, "vulnerabilities": [cisa_item()]}
        )

    def eu_request(request):
        return httpx.Response(
            200,
            json=[
                {
                    "cveId": "CVE-2026-0001",
                    "dateAdded": "2026-11-04",
                    "sources": ["eukev_kev"],
                }
            ],
        )

    def epss_request(request):
        return httpx.Response(
            200, content=epss_gzip([("CVE-2026-0001", "0.5", "0.9")])
        )

    handler = handler_for(
        nvd=nvd_request,
        euvd=euvd_request,
        cisa=cisa_request,
        eu=eu_request,
        epss=epss_request,
    )
    first = run(config, handler, assume_yes=True)
    assert not first.failures
    second = run(config, handler, now=NOW + timedelta(minutes=3))
    assert all(summary.changed == 0 for summary in second.summaries)
    assert all(summary.new == 0 for summary in second.summaries)
    assert second.touched_ids == ()


def test_first_euvd_failure_resumes_from_the_intended_start(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    dates: list[str] = []
    failed = [False]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        dates.append(dict(request.url.params)["fromUpdatedDate"])
        if not failed[0]:
            failed[0] = True
            return httpx.Response(500)
        return httpx.Response(200, json={"total": 0, "items": []})

    first = run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert first.failures == ("euvd",)
    assert metadata(config)["euvd_cursor"] == "2026-10-27"

    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request),
        now=NOW + timedelta(days=1),
    )
    assert not second.failures
    assert dates == ["2026-10-27", "2026-10-27"]


def test_full_history_resumes_from_the_cursor_without_confirming_again(tmp_path):
    config = write_config(tmp_path, initial="full")
    starts: list[str] = []

    def failing_nvd(request):
        starts.append(dict(request.url.params)["lastModStartDate"])
        if len(starts) == 2:
            return httpx.Response(500)
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    with pytest.raises(SourceError):
        run(config, handler_for(nvd=failing_nvd), assume_yes=True)

    first_window_end = nvd_windows(FULL_HISTORY_START, NOW)[0][1]
    stored = metadata(config)
    assert stored["nvd_cursor"] == first_window_end.isoformat()
    assert stored["initial_mode"] == "full"
    assert "initialized_at" not in stored
    assert "initial_complete" not in stored

    resumed: list[str] = []

    def resumed_nvd(request):
        resumed.append(dict(request.url.params)["lastModStartDate"])
        return httpx.Response(200, json=nvd_page([]))

    def unexpected_confirm(message):
        raise AssertionError("a resumed initial run must not ask for confirmation")

    report = run(
        config,
        handler_for(nvd=resumed_nvd),
        assume_yes=False,
        confirm=unexpected_confirm,
    )
    assert report.cancelled is False
    assert resumed[0] == iso_timestamp(first_window_end)
    completed = metadata(config)
    assert "initial_complete" not in completed
    assert "initialized_at" in completed


def test_local_clock_ahead_is_capped_by_the_nvd_timestamp(tmp_path):
    config = write_config(tmp_path, initial="backfill")

    def nvd_request(request):
        return httpx.Response(
            200,
            json={**nvd_page([]), "timestamp": "2026-11-03T10:00:00.000Z"},
        )

    run(config, handler_for(nvd=nvd_request))
    assert metadata(config)["nvd_cursor"] == "2026-11-03T10:00:00+00:00"


def test_a_long_gap_prints_a_warning_and_still_syncs(tmp_path, capsys):
    config = write_config(tmp_path)
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": (NOW - timedelta(days=200)).isoformat(),
            "initialized_at": NOW.isoformat(),
        }
    )

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    report = run(config, handler_for(nvd=nvd_request))
    assert not report.failures
    assert "more than 120 days old" in capsys.readouterr().out


def test_nvd_sync_splits_a_large_window_before_one_hour(monkeypatch, tmp_path):
    monkeypatch.setattr(feeds, "NVD_PAGE_SIZE", 4)
    config = write_config(tmp_path, initial="backfill", backfill_days=1)
    windows: list[tuple[datetime, datetime]] = []

    def nvd_request(request):
        params = dict(request.url.params)
        start = datetime.fromisoformat(params["lastModStartDate"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(params["lastModEndDate"].replace("Z", "+00:00"))
        windows.append((start, end))
        if end - start > timedelta(hours=1):
            return httpx.Response(
                200,
                json=nvd_page(
                    [nvd_cve(f"CVE-2026-{index}") for index in range(5)], total=5
                ),
            )
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    report = run(config, handler_for(nvd=nvd_request))
    assert not report.failures
    assert windows[0][1] - windows[0][0] > timedelta(hours=1)
    assert any(end - start <= timedelta(hours=1) for start, end in windows)
    assert metadata(config)["nvd_cursor"] == NOW.isoformat()


def test_euvd_long_ranges_commit_the_cursor_after_each_chunk(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "euvd"), initial="backfill", backfill_days=60
    )
    dates: list[str] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        dates.append(dict(request.url.params)["fromUpdatedDate"])
        return httpx.Response(200, json={"total": 0, "items": []})

    report = run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert not report.failures
    assert dates == ["2026-09-04", "2026-10-04", "2026-11-03"]
    assert metadata(config)["euvd_cursor"] == "2026-11-03"


def test_euvd_resumes_from_the_last_committed_chunk(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "euvd"), initial="backfill", backfill_days=60
    )
    dates: list[str] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def failing_euvd(request):
        dates.append(dict(request.url.params)["fromUpdatedDate"])
        if len(dates) == 2:
            return httpx.Response(500)
        return httpx.Response(200, json={"total": 0, "items": []})

    first = run(config, handler_for(nvd=nvd_request, euvd=failing_euvd))
    assert first.failures == ("euvd",)
    assert metadata(config)["euvd_cursor"] == "2026-10-03"

    def resumed_euvd(request):
        dates.append(dict(request.url.params)["fromUpdatedDate"])
        return httpx.Response(200, json={"total": 0, "items": []})

    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=resumed_euvd),
        now=NOW + timedelta(hours=1),
    )
    assert not second.failures
    # The completed chunk's successor is continued without replaying its last
    # day; catch-up has not reached today yet.
    assert dates[2] == "2026-10-04"
    assert metadata(config)["euvd_cursor"] == "2026-11-03"


def test_euvd_retries_a_throttled_page_after_a_success(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    sleeps: list[float] = []
    pages: list[int] = []
    blocked = [True]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        pages.append(page)
        if page == 0:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [euvd_item(f"EUVD-{index}") for index in range(100)],
                },
            )
        if blocked[0]:
            blocked[0] = False
            return httpx.Response(403)
        return httpx.Response(
            200, json={"total": 101, "items": [euvd_item("EUVD-100")]}
        )

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request),
        sleep=sleeps.append,
    )
    assert not report.failures
    assert pages == [0, 1, 1]
    assert sleeps == [60.0]
    summary = next(item for item in report.summaries if item.source == "euvd")
    assert summary.requests == 3
    assert summary.throttled == 1
    assert summary.throttle_wait == 60
    assert metadata(config)["euvd_cursor"] == "2026-11-03"


def test_euvd_honors_retry_after_on_a_429(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    sleeps: list[float] = []
    blocked = [True]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        if page == 0:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [euvd_item(f"EUVD-{index}") for index in range(100)],
                },
            )
        if blocked[0]:
            blocked[0] = False
            return httpx.Response(429, headers={"Retry-After": "30"})
        return httpx.Response(
            200, json={"total": 101, "items": [euvd_item("EUVD-100")]}
        )

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request),
        sleep=sleeps.append,
    )
    assert not report.failures
    assert sleeps == [30.0]
    summary = next(item for item in report.summaries if item.source == "euvd")
    assert summary.throttled == 1
    assert summary.throttle_wait == 30


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("not-a-date", [60.0]),
        (" ", [60.0]),
        ("", [60.0]),
        ("nan", [60.0]),
        ("inf", [60.0]),
        ("-inf", [60.0]),
        ("1e999", [60.0]),
        ("9" * 400, [60.0]),
        ("1" + "0" * 100, [240.0]),
        ("120", [120.0]),
        ("0", [0.0]),
        ("Wed, 21 Oct 2015 07:28:00 GMT", [0.0]),
        ("Sun, 06 Nov 2094 08:49:37 GMT", [240.0]),
    ],
)
def test_euvd_retry_after_values(header, expected, tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    sleeps: list[float] = []
    blocked = [True]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        if page == 0:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [euvd_item(f"EUVD-{index}") for index in range(100)],
                },
            )
        if blocked[0]:
            blocked[0] = False
            return httpx.Response(429, headers={"Retry-After": header})
        return httpx.Response(
            200, json={"total": 101, "items": [euvd_item("EUVD-100")]}
        )

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request),
        sleep=sleeps.append,
    )
    assert not report.failures
    assert sleeps == expected


def test_euvd_gives_up_after_the_throttle_budget_and_resumes(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "euvd"), initial="backfill", backfill_days=60
    )
    sleeps: list[float] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def throttled_euvd(request):
        if dict(request.url.params)["fromUpdatedDate"] == "2026-09-04":
            return httpx.Response(200, json={"total": 0, "items": []})
        return httpx.Response(403)

    first = run(
        config,
        handler_for(nvd=nvd_request, euvd=throttled_euvd),
        sleep=sleeps.append,
    )
    assert first.failures == ("euvd",)
    assert sleeps == [60.0, 120.0, 240.0, 180.0]
    assert metadata(config)["euvd_cursor"] == "2026-10-03"
    summary = next(item for item in first.summaries if item.source == "euvd")
    assert summary.requests == 6
    assert summary.throttled == 4
    assert summary.throttle_wait == 600

    dates: list[str] = []

    def resumed_euvd(request):
        dates.append(dict(request.url.params)["fromUpdatedDate"])
        return httpx.Response(200, json={"total": 0, "items": []})

    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=resumed_euvd),
        now=NOW + timedelta(hours=1),
    )
    assert not second.failures
    # The saved successor window is read next; the cursor day is not replayed
    # while catch-up is still in progress.
    assert dates == ["2026-10-04", "2026-11-03"]
    assert "2026-09-04" not in dates
    assert metadata(config)["euvd_cursor"] == "2026-11-03"


def test_euvd_large_window_makes_progress_across_throttled_runs(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-10-05",
            "initialized_at": NOW.isoformat(),
        }
    )
    fake = EUVDFake(euvd_history(25_000, date(2026, 10, 5), 30), limit=60)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    previous: tuple[date, date, int, int, int] | None = None
    report = None
    failed_runs = 0
    for run_number in range(20):
        fake.start_run()
        report = run(
            config,
            handler_for(nvd=nvd_request, euvd=fake),
            now=NOW + timedelta(minutes=run_number),
            sleep=lambda _: None,
        )
        current = euvd_split_progress(config)
        assert report.failures in ((), ("euvd",))
        if not report.failures:
            break
        if previous is not None:
            assert current > previous, (run_number, previous, current)
        else:
            # A usable throttled run must have committed a page or a successor.
            assert current[2] >= 0, current
        failed_runs += 1
        previous = current
    else:
        pytest.fail("EUVD history did not converge")
    assert failed_runs > 0
    assert report is not None and not report.failures
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    status = WatchStore(config.watch.database).status(catalogs=("nvd", "euvd"))
    assert status["euvd_items"] == 25_000


def test_euvd_single_large_day_makes_progress_across_throttled_runs(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-03",
            "initialized_at": NOW.isoformat(),
        }
    )
    fake = EUVDFake(euvd_history(25_000, date(2026, 11, 3), 1), limit=60)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    previous: tuple[date, date, int, int, int] | None = None
    report = None
    failed_runs = 0
    for run_number in range(20):
        fake.start_run()
        report = run(
            config,
            handler_for(nvd=nvd_request, euvd=fake),
            now=NOW + timedelta(minutes=run_number),
            sleep=lambda _: None,
        )
        current = euvd_split_progress(config)
        assert report.failures in ((), ("euvd",))
        if not report.failures:
            break
        if previous is not None:
            assert current > previous, (run_number, previous, current)
        else:
            # A usable throttled run must have committed a page or a successor.
            assert current[2] >= 0, current
        failed_runs += 1
        previous = current
    else:
        pytest.fail("a single EUVD day did not converge")
    assert failed_runs > 0
    assert report is not None and not report.failures
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    status = WatchStore(config.watch.database).status(catalogs=("nvd", "euvd"))
    assert status["euvd_items"] == 25_000


def test_euvd_progress_ranks_a_started_successor_after_the_saved_one(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-02",
            "initialized_at": NOW.isoformat(),
        }
    )
    items = [
        euvd_item(
            f"EUVD-a-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-11-02T00:00:00",
        )
        for index in range(100)
    ]
    items.extend(
        euvd_item(
            f"EUVD-b-{index}",
            cve=f"CVE-2027-{index:05d}",
            dateUpdated="2026-11-03T00:00:00",
        )
        for index in range(12_000)
    )
    fake = EUVDFake(items, limit=2)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    previous: tuple[date, date, int, int, int] | None = None
    saw_saved_successor = False
    saw_started_successor = False
    report = None
    failed_runs = 0
    for run_number in range(400):
        fake.start_run()
        report = run(
            config,
            handler_for(nvd=nvd_request, euvd=fake),
            now=NOW + timedelta(minutes=run_number),
            sleep=lambda _: None,
        )
        current = euvd_split_progress(config)
        if previous is not None:
            assert current > previous, (run_number, previous, current)
        else:
            # A saved successor is usable progress, not finished work.
            assert current[2] >= 0, current
        previous = current

        meta = metadata(config)
        page_cursor = meta.get("euvd_page_cursor")
        pending = meta.get("euvd_next_window")
        if page_cursor:
            if json.loads(page_cursor)["start"] == "2026-11-03":
                saw_started_successor = True
        elif pending and json.loads(pending) == {
            "start": "2026-11-03",
            "end": "2026-11-03",
        }:
            saw_saved_successor = True
        if not report.failures:
            break
        failed_runs += 1
    else:
        pytest.fail("a saved EUVD successor did not converge")
    assert failed_runs > 1
    assert saw_saved_successor
    assert saw_started_successor
    assert report is not None and not report.failures
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""
    assert len(stored_euvd_ids(config)) == 12_100


def test_euvd_reorder_across_resume_keeps_an_older_page_item(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-03",
            "initialized_at": NOW.isoformat(),
        }
    )
    items = [
        euvd_item(
            f"EUVD-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-11-03T00:00:00",
        )
        for index in range(300)
    ]
    fake = EUVDFake(items, limit=2)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    first = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        sleep=lambda _: None,
    )
    assert first.failures == ("euvd",)
    assert json.loads(metadata(config)["euvd_page_cursor"])["page"] == 2

    # Move an identifier read on page 0 to the end of the same unchanged window.
    fake.items.append(fake.items.pop(50))
    fake.limit = 100
    fake.start_run()
    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        now=NOW + timedelta(minutes=1),
        sleep=lambda _: None,
    )
    assert not second.failures
    assert stored_euvd_ids(config) == {f"EUVD-{index}" for index in range(300)}
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""
    with WatchStore(config.watch.database)._connect() as db:
        assert db.execute("SELECT COUNT(*) FROM watch_euvd_item").fetchone()[0] == 300
        assert db.execute("SELECT COUNT(*) FROM watch_euvd_scan").fetchone()[0] == 0


def test_euvd_same_total_replacement_across_resume_is_verified(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-03",
            "initialized_at": NOW.isoformat(),
        }
    )
    items = [
        euvd_item(
            f"EUVD-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-11-03T00:00:00",
        )
        for index in range(300)
    ]
    fake = EUVDFake(items, limit=2)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    first = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        sleep=lambda _: None,
    )
    assert first.failures == ("euvd",)

    # Replace an already-read item so the total and every resumed page look
    # consistent. Only re-reading the earlier pages can expose the gap.
    del fake.items[50]
    fake.items.append(
        euvd_item(
            "EUVD-replacement",
            cve="CVE-2026-99998",
            dateUpdated="2026-11-03T00:00:00",
        )
    )
    fake.limit = 100
    fake.start_run()
    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        now=NOW + timedelta(minutes=1),
        sleep=lambda _: None,
    )
    assert not second.failures
    expected = {item["id"] for item in fake.items}
    stored = stored_euvd_ids(config)
    assert expected <= stored
    assert "EUVD-200" in stored
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""
    with WatchStore(config.watch.database)._connect() as db:
        # The replaced item is retained as stale history; the current set is complete.
        assert db.execute("SELECT COUNT(*) FROM watch_euvd_item").fetchone()[0] == 301


def test_euvd_busy_day_at_the_cap_still_reaches_the_next_day(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-02",
            "initialized_at": NOW.isoformat(),
        }
    )
    items = euvd_history(25_000, date(2026, 11, 2), 1)
    items.append(
        euvd_item(
            "EUVD-sentinel",
            cve="CVE-2026-99999",
            dateUpdated="2026-11-03T00:00:00",
        )
    )
    fake = EUVDFake(items, limit=50)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    previous: tuple[date, date, int, int, int] | None = None
    failed_runs = 0
    report = None
    saw_exact_cap_state = False
    for run_number in range(15):
        fake.start_run()
        report = run(
            config,
            handler_for(nvd=nvd_request, euvd=fake),
            now=NOW + timedelta(minutes=run_number),
            sleep=lambda _: None,
        )
        current = euvd_split_progress(config)
        if not report.failures:
            break
        if previous is not None:
            assert current > previous, (run_number, previous, current)
        else:
            # A usable throttled run must have committed a page or a successor.
            assert current[2] >= 0, current
        failed_runs += 1
        previous = current

        meta = metadata(config)
        pending = meta.get("euvd_next_window")
        if (
            meta["euvd_cursor"] == "2026-11-02"
            and meta["euvd_page_cursor"] == ""
            and pending
        ):
            saved = json.loads(pending)
            if saved == {"start": "2026-11-03", "end": "2026-11-03"}:
                # The last verification page of the busy day used request 50
                # exactly. The successor is saved but its sentinel is unread.
                assert len(fake.pages) == 50
                with WatchStore(config.watch.database)._connect() as db:
                    assert (
                        db.execute(
                            "SELECT COUNT(*) FROM watch_euvd_scan"
                        ).fetchone()[0]
                        == 0
                    )
                assert "EUVD-sentinel" not in stored_euvd_ids(config)
                saw_exact_cap_state = True
    else:
        pytest.fail("a historical busy EUVD day did not finish")
    assert failed_runs > 0
    assert saw_exact_cap_state
    assert report is not None and not report.failures
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""
    expected = {f"EUVD-{index}" for index in range(25_000)} | {"EUVD-sentinel"}
    assert stored_euvd_ids(config) == expected


def test_euvd_one_request_per_run_nested_split_stays_durable(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-10-03",
            "initialized_at": NOW.isoformat(),
        }
    )
    items = [
        euvd_item(
            f"EUVD-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-10-04T00:00:00",
        )
        for index in range(10_001)
    ]
    marker_day = date(2026, 10, 5)
    markers = []
    while marker_day <= date(2026, 11, 3):
        markers.append(
            euvd_item(
                f"EUVD-day-{marker_day.isoformat()}",
                cve=f"CVE-2026-{9000 + len(markers):05d}",
                dateUpdated=f"{marker_day.isoformat()}T00:00:00",
            )
        )
        marker_day += timedelta(days=1)
    items.extend(markers)
    fake = EUVDFake(items, limit=1)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    previous = euvd_split_progress(config)
    report = None
    failed_runs = 0
    for run_number in range(400):
        fake.start_run()
        report = run(
            config,
            handler_for(nvd=nvd_request, euvd=fake),
            now=NOW + timedelta(minutes=run_number),
            sleep=lambda _: None,
        )
        current = euvd_split_progress(config)
        assert current > previous, (run_number, previous, current)
        previous = current
        if not report.failures:
            break
        failed_runs += 1
    else:
        pytest.fail("a one-request-per-run EUVD catch-up did not finish")
    assert failed_runs > 0
    assert report is not None and not report.failures
    expected = {f"EUVD-{index}" for index in range(10_001)}
    expected.update(item["id"] for item in markers)
    assert stored_euvd_ids(config) == expected
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""
    assert metadata(config)["euvd_next_window"] == ""


def test_euvd_split_clears_a_stale_page_cursor_and_ledger(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-10-03",
            "euvd_page_cursor": json.dumps(
                {
                    "start": "2026-10-03",
                    "end": "2026-11-01",
                    "page": 0,
                    "total": 0,
                    "size": feeds.EUVD_PAGE_SIZE,
                    "phase": "scan",
                    "verify": 0,
                }
            ),
            "initialized_at": NOW.isoformat(),
        }
    )
    items = [
        euvd_item(
            f"EUVD-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-10-04T00:00:00",
        )
        for index in range(10_001)
    ]
    fake = EUVDFake(items, limit=1)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        sleep=lambda _: None,
    )
    assert report.failures == ("euvd",)
    stored = metadata(config)
    assert stored["euvd_page_cursor"] == ""
    pending = json.loads(stored["euvd_next_window"])
    assert pending["start"] == "2026-10-03"
    assert pending["end"] < "2026-11-01"
    with WatchStore(config.watch.database)._connect() as db:
        assert db.execute("SELECT COUNT(*) FROM watch_euvd_scan").fetchone()[0] == 0


@pytest.mark.parametrize("legacy", [True, False])
def test_euvd_legacy_or_resized_page_cursor_restarts_safely(tmp_path, legacy):
    cursor_page = 2
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    items = [
        euvd_item(
            f"EUVD-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-11-03T00:00:00",
        )
        for index in range(300)
    ]
    payload = {
        "start": "2026-11-03",
        "end": "2026-11-03",
        "page": cursor_page,
        "total": 300,
    }
    if legacy:
        payload["ids"] = [item["id"] for item in items[200:300]]
    else:
        payload.update({"size": 50, "phase": "scan", "verify": 0})
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-03",
            "euvd_page_cursor": json.dumps(payload),
            "initialized_at": NOW.isoformat(),
        }
    )
    fake = EUVDFake(items)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        sleep=lambda _: None,
    )
    assert not report.failures
    assert fake.pages[0] == 0
    assert stored_euvd_ids(config) == {f"EUVD-{index}" for index in range(300)}
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""


def test_euvd_growth_across_resume_restarts_and_keeps_every_item(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-03",
            "initialized_at": NOW.isoformat(),
        }
    )
    items = [
        euvd_item(
            f"EUVD-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-11-03T00:00:00",
        )
        for index in range(300)
    ]
    fake = EUVDFake(items, limit=2)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    first = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        sleep=lambda _: None,
    )
    assert first.failures == ("euvd",)
    for index in range(300, 310):
        fake.items.append(
            euvd_item(
                f"EUVD-{index}",
                cve=f"CVE-2026-{index:05d}",
                dateUpdated="2026-11-03T00:00:00",
            )
        )
    fake.limit = 100
    fake.start_run()
    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        now=NOW + timedelta(minutes=1),
        sleep=lambda _: None,
    )
    assert not second.failures
    assert stored_euvd_ids(config) == {f"EUVD-{index}" for index in range(310)}
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""


def test_euvd_shrink_across_resume_restarts_and_keeps_every_current_item(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-03",
            "initialized_at": NOW.isoformat(),
        }
    )
    items = [
        euvd_item(
            f"EUVD-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-11-03T00:00:00",
        )
        for index in range(300)
    ]
    fake = EUVDFake(items, limit=2)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    first = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        sleep=lambda _: None,
    )
    assert first.failures == ("euvd",)
    del fake.items[150:]
    fake.limit = 100
    fake.start_run()
    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        now=NOW + timedelta(minutes=1),
        sleep=lambda _: None,
    )
    assert not second.failures
    assert stored_euvd_ids(config) >= {f"EUVD-{index}" for index in range(150)}
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""


def test_euvd_cancellation_during_verification_resumes(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-03",
            "initialized_at": NOW.isoformat(),
        }
    )
    items = [
        euvd_item(
            f"EUVD-{index}",
            cve=f"CVE-2026-{index:05d}",
            dateUpdated="2026-11-03T00:00:00",
        )
        for index in range(300)
    ]
    fake = EUVDFake(items, limit=2)

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    first = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        sleep=lambda _: None,
    )
    assert first.failures == ("euvd",)

    def cancel(_seconds):
        raise KeyboardInterrupt

    fake.limit = 1
    fake.start_run()
    with pytest.raises(KeyboardInterrupt):
        run(
            config,
            handler_for(nvd=nvd_request, euvd=fake),
            now=NOW + timedelta(minutes=1),
            sleep=cancel,
        )
    resume = json.loads(metadata(config)["euvd_page_cursor"])
    assert resume["phase"] == "verify"
    assert resume["page"] == 0

    fake.limit = None
    fake.start_run()
    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=fake),
        now=NOW + timedelta(minutes=2),
        sleep=lambda _: None,
    )
    assert not second.failures
    assert stored_euvd_ids(config) == {f"EUVD-{index}" for index in range(300)}
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["euvd_page_cursor"] == ""


def test_eu_kev_success_then_first_euvd_403_fails_without_backoff(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "euvd", "eu_kev"), initial="backfill"
    )
    sleeps: list[float] = []
    order: list[str] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def eu_request(request):
        order.append("eu_kev")
        return httpx.Response(200, json=[])

    def denied(request):
        order.append("euvd")
        return httpx.Response(403)

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=denied, eu=eu_request),
        sleep=sleeps.append,
    )
    assert order == ["eu_kev", "euvd"]
    assert sleeps == []
    assert report.failures == ("euvd",)
    euvd_summary = next(item for item in report.summaries if item.source == "euvd")
    assert euvd_summary.requests == 1
    assert euvd_summary.throttled == 0
    eu_summary = next(item for item in report.summaries if item.source == "eu_kev")
    assert eu_summary.error is None


def test_eu_kev_success_keeps_the_shared_euvd_wait_budget(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "euvd", "eu_kev"), initial="backfill"
    )
    sleeps: list[float] = []
    blocked = [True]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def eu_request(request):
        return httpx.Response(200, json=[])

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        if page == 0:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [euvd_item(f"EUVD-{index}") for index in range(100)],
                },
            )
        if blocked[0]:
            blocked[0] = False
            return httpx.Response(403)
        return httpx.Response(
            200, json={"total": 101, "items": [euvd_item("EUVD-100")]}
        )

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request, eu=eu_request),
        sleep=sleeps.append,
    )
    assert not report.failures
    assert sleeps == [60.0]
    summary = next(item for item in report.summaries if item.source == "euvd")
    assert summary.throttled == 1
    assert summary.throttle_wait == 60


def test_euvd_total_change_within_a_run_restarts_and_succeeds(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    calls: list[int] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        calls.append(page)
        if len(calls) == 1:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [
                        euvd_item(f"EUVD-{index}") for index in range(100)
                    ],
                },
            )
        if len(calls) == 2:
            return httpx.Response(200, json={"total": 100, "items": []})
        return httpx.Response(
            200,
            json={
                "total": 1,
                "items": [euvd_item("EUVD-1", cve="CVE-2026-0001")],
            },
        )

    report = run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert not report.failures
    assert calls == [0, 1, 0]
    assert "EUVD-1" in stored_euvd_ids(config)
    assert metadata(config)["euvd_cursor"] == "2026-11-03"


def test_euvd_completed_catchup_rereads_the_cursor_day(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2026-11-01",
            "initialized_at": NOW.isoformat(),
        }
    )
    starts: list[str] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        starts.append(dict(request.url.params)["fromUpdatedDate"])
        return httpx.Response(200, json={"total": 0, "items": []})

    first = run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert not first.failures
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request),
        now=NOW + timedelta(hours=1),
    )
    assert not second.failures
    assert starts[-1] == "2026-11-03"


def test_eu_kev_is_fetched_before_the_euvd_backfill(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "euvd", "eu_kev"), initial="backfill"
    )
    order: list[str] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def eu_request(request):
        order.append("eu_kev")
        return httpx.Response(
            200,
            json=[
                {
                    "cveId": "CVE-2026-0001",
                    "sources": ["eukev_kev"],
                    "dateAdded": "2026-10-01",
                }
            ],
        )

    def euvd_request(request):
        order.append("euvd")
        if int(request.url.params["page"]) == 0:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [euvd_item(f"EUVD-{index}") for index in range(100)],
                },
            )
        return httpx.Response(403)

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request, eu=eu_request),
        sleep=lambda _: None,
    )
    assert order[0] == "eu_kev"
    assert order.count("eu_kev") == 1
    assert order[1:] == ["euvd"] * (len(order) - 1)
    assert report.failures == ("euvd",)
    eu_summary = next(item for item in report.summaries if item.source == "eu_kev")
    assert eu_summary.error is None
    assert eu_summary.records == 1
    status = WatchStore(config.watch.database).status(catalogs=("nvd", "eu_kev"))
    assert status["eu_kev"] == 1


def test_watch_status_shows_euvd_page_progress(tmp_path, capsys):
    config = write_config(tmp_path, sources=("nvd", "euvd"))
    store = WatchStore(config.watch.database)
    store.set_metadata(
        {
            "nvd_cursor": NOW.isoformat(),
            "euvd_cursor": "2024-08-01",
            "euvd_page_cursor": json.dumps(
                {
                    "start": "2024-08-02",
                    "end": "2024-08-31",
                    "page": 37,
                    "total": 24_065,
                    "size": feeds.EUVD_PAGE_SIZE,
                    "phase": "scan",
                    "verify": 0,
                }
            ),
            "initialized_at": NOW.isoformat(),
        }
    )
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    output = capsys.readouterr().out
    assert (
        "euvd cursor: 2024-08-01 "
        "(scanning 2024-08-02..2024-08-31, page 38 of 241)"
    ) in output

    store.set_metadata(
        {
            "euvd_page_cursor": json.dumps(
                {
                    "start": "2024-08-05",
                    "end": "2024-09-03",
                    "page": 0,
                    "total": 0,
                    "size": feeds.EUVD_PAGE_SIZE,
                    "phase": "scan",
                    "verify": 0,
                }
            )
        }
    )
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    output = capsys.readouterr().out
    assert (
        "euvd cursor: 2024-08-01 "
        "(scanning 2024-08-05..2024-09-03, page 1 (total not yet known))"
    ) in output
    assert "page 1 of 1" not in output

    store.set_metadata(
        {
            "euvd_page_cursor": json.dumps(
                {
                    "start": "2024-08-02",
                    "end": "2024-08-31",
                    "page": 5,
                    "total": 4_000,
                    "size": feeds.EUVD_PAGE_SIZE,
                    "phase": "verify",
                    "verify": 40,
                }
            )
        }
    )
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    output = capsys.readouterr().out
    assert (
        "euvd cursor: 2024-08-01 "
        "(verifying 2024-08-02..2024-08-31, page 6 of 40)"
    ) in output

    store.set_metadata(
        {
            "euvd_page_cursor": "",
            "euvd_next_window": json.dumps(
                {"start": "2024-09-01", "end": "2024-09-30"}
            ),
        }
    )
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    output = capsys.readouterr().out
    assert "euvd cursor: 2024-08-01 (next 2024-09-01..2024-09-30)" in output


def test_throttle_give_up_reports_every_request():
    calls: list[int] = []

    def handler(request):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [euvd_item(f"EUVD-{index}") for index in range(100)],
                },
            )
        return httpx.Response(403)

    http = mock_client(handler)
    throttle = Throttle(sleep=lambda _: None)
    feeds.fetch_euvd_page(
        http,
        start=date(2026, 11, 1),
        end=date(2026, 11, 2),
        page=0,
        throttle=throttle,
    )
    with pytest.raises(SourceError) as caught:
        feeds.fetch_euvd_page(
            http,
            start=date(2026, 11, 1),
            end=date(2026, 11, 2),
            page=1,
            throttle=throttle,
        )
    assert caught.value.status_code == 403
    assert caught.value.requests == 5
    assert len(calls) == 6


def test_malformed_success_does_not_enable_throttling():
    def handler(request):
        return httpx.Response(200, content=b"not json")

    http = mock_client(handler)
    throttle = Throttle(sleep=lambda _: None)
    with pytest.raises(SourceError):
        http.get_json(
            "https://example.invalid/api",
            source="euvd",
            throttle=throttle,
        )
    assert throttle.succeeded is False


def test_first_euvd_403_fails_without_backoff(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    sleeps: list[float] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def denied(request):
        return httpx.Response(403)

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=denied),
        sleep=sleeps.append,
    )
    assert report.failures == ("euvd",)
    assert sleeps == []
    summary = next(item for item in report.summaries if item.source == "euvd")
    assert summary.requests == 1
    assert summary.throttled == 0
    assert metadata(config)["euvd_cursor"] == "2026-10-27"


def test_eu_kev_403_after_a_host_success_still_backs_off():
    calls: list[int] = []

    def handler(request):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(200, json=[])
        return httpx.Response(403)

    http = mock_client(handler)
    throttle = Throttle(sleep=lambda _: None)
    http.get_json(EU_URL, source="eu_kev", throttle=throttle)
    with pytest.raises(SourceError) as caught:
        feeds.fetch_kev(http, eu=True, throttle=throttle)
    assert caught.value.status_code == 403
    assert throttle.count == 4
    assert throttle.waited == 600


def test_eu_kev_only_403_fails_without_prior_host_success(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "eu_kev"), initial="backfill")
    sleeps: list[float] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def denied(request):
        return httpx.Response(403)

    report = run(
        config,
        handler_for(nvd=nvd_request, eu=denied),
        sleep=sleeps.append,
    )
    assert report.failures == ("eu_kev",)
    assert sleeps == []
    summary = next(item for item in report.summaries if item.source == "eu_kev")
    assert summary.requests == 1
    assert summary.throttled == 0


def test_cancellation_during_backoff_keeps_committed_chunks(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "euvd"), initial="backfill", backfill_days=60
    )

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        if dict(request.url.params)["fromUpdatedDate"] == "2026-09-04":
            return httpx.Response(200, json={"total": 0, "items": []})
        return httpx.Response(403)

    def cancel(_seconds):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run(
            config,
            handler_for(nvd=nvd_request, euvd=euvd_request),
            sleep=cancel,
        )
    assert metadata(config)["euvd_cursor"] == "2026-10-03"


def test_sync_output_reports_throttling(capsys):
    cli._print_sync_report(
        SyncReport(
            summaries=(
                SourceSummary(
                    "euvd",
                    requests=3,
                    records=1,
                    throttled=2,
                    throttle_wait=180,
                ),
            )
        )
    )
    assert (
        "euvd: 3 request(s), 1 record(s), 0 new, 0 changed, "
        "throttled 2x, waited 180s"
    ) in capsys.readouterr().out


def test_invalid_euvd_metric_fails_the_step_without_advancing_the_cursor(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def euvd_request(request):
        return httpx.Response(
            200,
            json={
                "total": 1,
                "items": [euvd_item(baseScore=42)],
            },
        )

    report = run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert report.failures == ("euvd",)
    assert metadata(config)["euvd_cursor"] == "2026-10-27"
    assert WatchStore(config.watch.database).view("CVE-2026-0001").euvd_id is None


def test_nvd_only_sync_accepts_kev_corrections(tmp_path):
    config = write_config(tmp_path, sources=("nvd",), initial="backfill")
    payload = [
        nvd_cve(
            cisaExploitAdd="2026-11-01",
            cisaActionDue="2026-11-20",
            cisaRequiredAction="Old action",
        )
    ]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page(payload))

    run(config, handler_for(nvd=nvd_request))
    payload[0] = nvd_cve(
        cisaExploitAdd="2026-11-01",
        cisaActionDue="2026-11-30",
        cisaRequiredAction="Corrected action",
        lastModified="2026-11-03T12:30:00.000",
    )
    second = run(config, handler_for(nvd=nvd_request), now=NOW + timedelta(hours=1))
    summary = next(item for item in second.summaries if item.source == "nvd")
    assert summary.changed == 1
    view = WatchStore(config.watch.database).view("CVE-2026-0001")
    assert (view.cisa_kev_due, view.cisa_required_action) == (
        "2026-11-30",
        "Corrected action",
    )


def test_kev_withdrawal_clears_catalog_rows_and_the_view(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "cisa_kev", "eu_kev"), initial="backfill"
    )
    cisa_items = [cisa_item()]
    eu_items = [{"cveId": "CVE-2026-0001", "dateAdded": "2026-11-04"}]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def cisa_request(request):
        return httpx.Response(
            200, json={"count": len(cisa_items), "vulnerabilities": cisa_items}
        )

    def eu_request(request):
        return httpx.Response(200, json=eu_items)

    handler = handler_for(nvd=nvd_request, cisa=cisa_request, eu=eu_request)
    run(config, handler)
    store = WatchStore(config.watch.database)

    def empty_nvd(request):
        return httpx.Response(200, json=nvd_page([]))

    def empty_cisa(request):
        return httpx.Response(200, json={"count": 0, "vulnerabilities": []})

    def empty_eu(request):
        return httpx.Response(200, json=[])

    second = run(
        config,
        handler_for(nvd=empty_nvd, cisa=empty_cisa, eu=empty_eu),
        now=NOW + timedelta(hours=1),
    )
    assert not second.failures
    view = store.view("CVE-2026-0001", catalogs=("nvd", "cisa_kev", "eu_kev"))
    assert (view.cisa_kev_added, view.eu_kev_added) == (None, None)


def test_non_alert_euvd_is_visible_as_soon_as_nvd_inserts_the_cve(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="baseline")

    def no_request(request):
        raise AssertionError("baseline must not query public sources")

    run(config, handler_for(nvd=no_request, euvd=no_request))
    looked_up: list[str] = []

    def nvd_without_the_cve(request):
        params = dict(request.url.params)
        if params.get("cveId"):
            looked_up.append(params["cveId"])
            raise AssertionError("a non-exploited EUVD update is not fetched early")
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        return httpx.Response(
            200,
            json={"total": 1, "items": [euvd_item(cve="CVE-2026-9999")]},
        )

    run(
        config,
        handler_for(nvd=nvd_without_the_cve, euvd=euvd_request),
        now=NOW + timedelta(days=1),
    )
    assert looked_up == []

    def nvd_with_the_cve(request):
        return httpx.Response(200, json=nvd_page([nvd_cve("CVE-2026-9999")]))

    def empty_euvd(request):
        return httpx.Response(200, json={"total": 0, "items": []})

    run(
        config,
        handler_for(nvd=nvd_with_the_cve, euvd=empty_euvd),
        now=NOW + timedelta(days=2),
    )
    view = WatchStore(config.watch.database).view(
        "CVE-2026-9999", catalogs=("nvd", "euvd")
    )
    assert view.euvd_id == "EUVD-2026-1"
    assert any(entry.provider == "euvd" for entry in view.cvss)


def test_exploited_euvd_for_an_unknown_cve_is_fetched_from_nvd(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="baseline")

    def no_request(request):
        raise AssertionError("baseline must not query public sources")

    run(config, handler_for(nvd=no_request, euvd=no_request))
    looked_up: list[str] = []

    def nvd_request(request):
        params = dict(request.url.params)
        if params.get("cveId"):
            looked_up.append(params["cveId"])
            return httpx.Response(200, json=nvd_page([nvd_cve(params["cveId"])]))
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        return httpx.Response(
            200,
            json={
                "total": 1,
                "items": [
                    euvd_item(
                        cve="CVE-2026-9999",
                        exploitedSince="Nov 3, 2026, 12:00:00 AM",
                    )
                ],
            },
        )

    report = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request),
        now=NOW + timedelta(days=1),
    )
    assert not report.failures
    assert looked_up == ["CVE-2026-9999"]
    view = WatchStore(config.watch.database).view(
        "CVE-2026-9999", catalogs=("nvd", "euvd")
    )
    assert (view.euvd_id, view.euvd_exploited_since) == (
        "EUVD-2026-1",
        "Nov 3, 2026, 12:00:00 AM",
    )


def test_kev_additions_before_the_baseline_are_not_looked_up(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"), initial="baseline")

    def no_request(request):
        raise AssertionError("baseline must not query public sources")

    run(config, handler_for(nvd=no_request, cisa=no_request))
    assert metadata(config)["initial_window_start"] == "2026-11-03"
    looked_up: list[str] = []

    def nvd_request(request):
        params = dict(request.url.params)
        if params.get("cveId"):
            looked_up.append(params["cveId"])
            return httpx.Response(200, json=nvd_page([nvd_cve(params["cveId"])]))
        return httpx.Response(200, json=nvd_page([]))

    def cisa_request(request):
        return httpx.Response(
            200,
            json={
                "count": 2,
                "vulnerabilities": [
                    {"cveID": "CVE-2026-0001", "dateAdded": "2026-10-01"},
                    {"cveID": "CVE-2026-0002", "dateAdded": "2026-11-03"},
                ],
            },
        )

    run(
        config,
        handler_for(nvd=nvd_request, cisa=cisa_request),
        now=NOW + timedelta(days=1),
    )
    assert looked_up == ["CVE-2026-0002"]
    with WatchStore(config.watch.database)._connect() as db:
        identifiers = {row[0] for row in db.execute("SELECT cve_id FROM watch_cve")}
    assert identifiers == {"CVE-2026-0002"}


def test_lookups_fetch_at_most_twenty_five_oldest_first(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"))

    def no_request(request):
        raise AssertionError("baseline must not query public sources")

    run(config, handler_for(nvd=no_request, cisa=no_request))
    catalog = [
        {"cveID": f"CVE-2026-{1000 + index}", "dateAdded": "2026-11-03"}
        for index in range(30)
    ]
    looked_up: list[str] = []

    def nvd_request(request):
        params = dict(request.url.params)
        if params.get("cveId"):
            looked_up.append(params["cveId"])
            return httpx.Response(200, json=nvd_page([nvd_cve(params["cveId"])]))
        return httpx.Response(200, json=nvd_page([]))

    def cisa_request(request):
        return httpx.Response(
            200, json={"count": len(catalog), "vulnerabilities": catalog}
        )

    report = run(
        config,
        handler_for(nvd=nvd_request, cisa=cisa_request),
        now=NOW + timedelta(hours=1),
    )
    assert not report.failures
    assert len(looked_up) == 25
    assert looked_up[0] == "CVE-2026-1000"
    assert looked_up[-1] == "CVE-2026-1024"
    assert WatchStore(config.watch.database).status()["lookups"] == 5


def test_failed_lookups_back_off_without_resetting_the_catalog(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"), initial="baseline")

    def no_request(request):
        raise AssertionError("baseline must not query public sources")

    run(config, handler_for(nvd=no_request, cisa=no_request))
    catalog = [cisa_item("CVE-2026-9999", dateAdded="2026-11-03")]

    def nvd_request(request):
        if dict(request.url.params).get("cveId"):
            return httpx.Response(500)
        return httpx.Response(200, json=nvd_page([]))

    def cisa_request(request):
        return httpx.Response(
            200, json={"count": len(catalog), "vulnerabilities": catalog}
        )

    handler = handler_for(nvd=nvd_request, cisa=cisa_request)
    first = run(config, handler, now=NOW + timedelta(minutes=1))
    assert not first.failures
    summary = next(item for item in first.summaries if item.source == "nvd")
    assert summary.lookup_failures == 1
    assert summary.requests == 2
    assert WatchStore(config.watch.database).status()["lookups"] == 1

    # Before the backoff expires no lookup is attempted.
    second = run(config, handler, now=NOW + timedelta(minutes=30))
    assert next(item for item in second.summaries if item.source == "nvd").requests == 1
    assert next(item for item in second.summaries if item.source == "nvd").lookup_failures == 0

    # After it expires the unchanged catalog does not reset the attempt count.
    third = run(config, handler, now=NOW + timedelta(hours=2))
    assert next(item for item in third.summaries if item.source == "nvd").lookup_failures == 1
    with WatchStore(config.watch.database)._connect() as db:
        row = db.execute(
            "SELECT attempts FROM watch_lookup WHERE cve_id='CVE-2026-9999'"
        ).fetchone()
    assert row["attempts"] == 2


def test_epss_downward_crossing_updates_the_view(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "epss"), initial="backfill")
    requested: list[str] = []
    content = {
        "2026-11-03": epss_gzip([("CVE-2026-0001", "0.8", "0.99")], score_date=date(2026, 11, 3)),
        "2026-11-04": epss_gzip([("CVE-2026-0001", "0.05", "0.2")], score_date=date(2026, 11, 4)),
    }

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()] if not requested else []))

    def epss_request(request):
        requested.append(str(request.url))
        day = "2026-11-04" if "2026-11-04" in str(request.url) else "2026-11-03"
        return httpx.Response(200, content=content[day])

    handler = handler_for(nvd=nvd_request, epss=epss_request)
    run(config, handler)
    second = run(config, handler, now=NOW + timedelta(days=1))
    assert not second.failures
    view = WatchStore(config.watch.database).view("CVE-2026-0001", catalogs=config.watch.sources)
    assert (view.epss, view.epss_date) == (0.05, "2026-11-04")
    assert "CVE-2026-0001" in second.touched_ids


def test_epss_missing_score_removes_the_previous_value(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "epss"), initial="backfill")
    contents = {
        "2026-11-03": epss_gzip([("CVE-2026-0001", "0.8", "0.99")], score_date=date(2026, 11, 3)),
        "2026-11-04": epss_gzip([("CVE-2026-0002", "0.2", "0.5")], score_date=date(2026, 11, 4)),
    }
    calls = [0]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()] if calls[0] == 0 else []))

    def epss_request(request):
        day = "2026-11-04" if "2026-11-04" in str(request.url) else "2026-11-03"
        return httpx.Response(200, content=contents[day])

    handler = handler_for(nvd=nvd_request, epss=epss_request)
    run(config, handler)
    calls[0] += 1
    second = run(config, handler, now=NOW + timedelta(days=1))
    assert not second.failures
    view = WatchStore(config.watch.database).view("CVE-2026-0001", catalogs=config.watch.sources)
    assert view.epss is None
    assert "CVE-2026-0001" in second.touched_ids


def test_bad_epss_file_keeps_the_previous_table_and_retries(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "epss"), initial="backfill")
    good = epss_gzip([("CVE-2026-0001", "0.8", "0.99")], score_date=date(2026, 11, 3))
    requested = [0]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def epss_request(request):
        requested[0] += 1
        if requested[0] == 2:
            return httpx.Response(200, content=b"broken")
        return httpx.Response(200, content=good)

    handler = handler_for(nvd=nvd_request, epss=epss_request)
    run(config, handler)
    failing = run(config, handler, now=NOW + timedelta(days=1))
    assert failing.failures == ("epss",)
    assert WatchStore(config.watch.database).view("CVE-2026-0001", catalogs=config.watch.sources).epss == 0.8
    assert metadata(config)["epss_file_day"] == "2026-11-03"

    retried = run(config, handler, now=NOW + timedelta(days=1, hours=1))
    assert not retried.failures
    assert requested[0] == 3


def test_epss_403_falls_back_and_records_the_file_day(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "epss"), initial="backfill")
    requested: list[str] = []
    nvd_calls = [0]
    published = [False]
    yesterday = epss_gzip(
        [("CVE-2026-0001", "0.2", "0.5")], score_date="2026-11-02"
    )
    today = epss_gzip(
        [("CVE-2026-0001", "0.4", "0.7")], score_date="2026-11-03"
    )

    def nvd_request(request):
        nvd_calls[0] += 1
        return httpx.Response(
            200, json=nvd_page([nvd_cve()] if nvd_calls[0] == 1 else [])
        )

    def epss_request(request):
        url = str(request.url)
        requested.append(url)
        if "2026-11-03" in url:
            if published[0]:
                return httpx.Response(200, content=today)
            return httpx.Response(403)
        return httpx.Response(200, content=yesterday)

    handler = handler_for(nvd=nvd_request, epss=epss_request)
    first = run(config, handler)
    assert not first.failures
    assert len(requested) == 2
    assert metadata(config)["epss_file_day"] == "2026-11-02"
    assert WatchStore(config.watch.database).view("CVE-2026-0001", catalogs=config.watch.sources).epss == 0.2

    # Yesterday's file is already loaded, so only today is probed again.
    second = run(config, handler, now=NOW + timedelta(hours=1))
    assert not second.failures
    assert len(requested) == 3
    assert metadata(config)["epss_file_day"] == "2026-11-02"

    published[0] = True
    third = run(config, handler, now=NOW + timedelta(hours=2))
    assert not third.failures
    assert len(requested) == 4
    assert metadata(config)["epss_file_day"] == "2026-11-03"
    assert WatchStore(config.watch.database).view("CVE-2026-0001", catalogs=config.watch.sources).epss == 0.4

    fourth = run(config, handler, now=NOW + timedelta(hours=3))
    assert not fourth.failures
    assert len(requested) == 4


def test_too_few_epss_rows_keeps_the_previous_table(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds, "EPSS_MIN_ROWS", 5)
    config = write_config(tmp_path, sources=("nvd", "epss"), initial="backfill")
    store = WatchStore(config.watch.database, clock=lambda: NOW)
    store.record_baseline(
        nvd_cursor=(NOW - timedelta(minutes=5)).isoformat(),
        initialized_at=NOW.isoformat(),
    )
    store.upsert_nvd([WatchRecord("CVE-2026-0001", "published")])
    store.replace_epss(
        [("CVE-2026-0001", 0.8, 0.9, date(2026, 11, 2))]
    )

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def epss_request(request):
        return httpx.Response(
            200,
            content=epss_gzip(
                [("CVE-2026-0001", "0.1", "0.2")], score_date="2026-11-03"
            ),
        )

    report = run(
        config, handler_for(nvd=nvd_request, epss=epss_request)
    )
    assert report.failures == ("epss",)
    assert store.view("CVE-2026-0001", catalogs=config.watch.sources).epss == 0.8
    assert store.status()["epss_rows"] == 1
    assert store.metadata()["epss_file_day"] == "2026-11-02"


def test_corrupt_epss_deflate_is_an_optional_cli_failure(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, sources=("nvd", "epss"), initial="backfill")
    store = WatchStore(config.watch.database, clock=lambda: NOW)
    store.record_baseline(
        nvd_cursor=(NOW - timedelta(minutes=5)).isoformat(),
        initialized_at=NOW.isoformat(),
    )
    store.upsert_nvd([WatchRecord("CVE-2026-0001", "published")])
    store.replace_epss(
        [("CVE-2026-0001", 0.8, 0.9, date(2026, 11, 2))]
    )
    corrupt = bytearray(epss_gzip([("CVE-2026-0001", 0.4, 0.8)]))
    corrupt[10] = 0x07

    def handler(request):
        if str(request.url).startswith(CVE_URL):
            return httpx.Response(200, json=nvd_page([]))
        return httpx.Response(200, content=bytes(corrupt))

    monkeypatch.setattr(cli, "HttpClient", lambda http_config: mock_client(handler))
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 4
    output = capsys.readouterr().out
    assert "nvd:" in output
    assert "epss:" in output
    assert "failed" in output
    assert store.view("CVE-2026-0001", catalogs=config.watch.sources).epss == 0.8
    assert store.metadata()["epss_file_day"] == "2026-11-02"


def test_a_backward_clock_does_not_regress_cursors_or_reload_epss(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "euvd", "epss"), initial="backfill"
    )
    euvd_dates: list[dict[str, str]] = []
    epss_urls: list[str] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def euvd_request(request):
        euvd_dates.append(dict(request.url.params))
        return httpx.Response(200, json={"total": 0, "items": []})

    def epss_request(request):
        epss_urls.append(str(request.url))
        return httpx.Response(
            200,
            content=epss_gzip(
                [("CVE-2026-0001", "0.5", "0.9")], score_date="2026-11-03"
            ),
        )

    handler = handler_for(
        nvd=nvd_request, euvd=euvd_request, epss=epss_request
    )
    first = run(config, handler)
    assert not first.failures
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["epss_file_day"] == "2026-11-03"

    euvd_dates.clear()
    epss_urls.clear()
    backward = run(config, handler, now=NOW - timedelta(days=3))
    assert backward.failures == ("nvd", "euvd")
    assert euvd_dates == []
    assert epss_urls == []
    assert metadata(config)["euvd_cursor"] == "2026-11-03"
    assert metadata(config)["epss_file_day"] == "2026-11-03"

    forward = run(config, handler, now=NOW + timedelta(hours=1))
    assert not forward.failures
    assert len(euvd_dates) == 1
    assert epss_urls == []


def test_euvd_duplicate_page_does_not_commit_the_cursor(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    catalog = [
        {
            "id": f"EUVD-2026-{index}",
            "aliases": f"CVE-2026-{1000 + index}",
            "dateUpdated": "Nov 1, 2026, 12:00:00 PM",
        }
        for index in range(101)
    ]
    pages: list[int] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        pages.append(page)
        items = catalog[:100] if page == 0 else [catalog[99]]
        return httpx.Response(200, json={"total": 101, "items": items})

    report = run(
        config, handler_for(nvd=nvd_request, euvd=euvd_request)
    )
    assert report.failures == ("euvd",)
    assert pages == [0, 1] * 3
    assert metadata(config)["euvd_cursor"] == "2026-10-27"
    with WatchStore(config.watch.database)._connect() as db:
        # Pages committed before the duplicate are retained; the repeated page
        # and its unread successors are not, and the cursor never advances.
        stored = {
            row["euvd_id"]
            for row in db.execute("SELECT euvd_id FROM watch_euvd_item")
        }
        assert stored == {f"EUVD-2026-{index}" for index in range(100)}

    second = run(
        config,
        handler_for(nvd=nvd_request, euvd=euvd_request),
        now=NOW + timedelta(hours=1),
    )
    assert second.failures == ("euvd",)
    assert metadata(config)["euvd_cursor"] == "2026-10-27"
    with WatchStore(config.watch.database)._connect() as db:
        assert (
            db.execute("SELECT COUNT(*) FROM watch_euvd_item").fetchone()[0]
            == 100
        )


def test_euvd_large_chunks_split_and_commit_each_subchunk(tmp_path):
    config = write_config(
        tmp_path,
        sources=("nvd", "euvd"),
        initial="backfill",
        backfill_days=60,
    )
    requested: list[tuple[str, str]] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        params = dict(request.url.params)
        requested.append(
            (params["fromUpdatedDate"], params["toUpdatedDate"])
        )
        if params["fromUpdatedDate"] == "2026-09-04":
            if params["toUpdatedDate"] == "2026-10-04":
                return httpx.Response(
                    200,
                    json={
                        "total": 10_001,
                        "items": [
                            {"id": f"EUVD-parent-{index}"}
                            for index in range(100)
                        ],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "total": 1,
                    "items": [
                        {
                            "id": "EUVD-left",
                            "aliases": "CVE-2026-0001",
                            "dateUpdated": "Nov 1, 2026, 12:00:00 PM",
                        }
                    ],
                },
            )
        return httpx.Response(500)

    report = run(
        config, handler_for(nvd=nvd_request, euvd=euvd_request)
    )
    assert report.failures == ("euvd",)
    assert requested == [
        ("2026-09-04", "2026-10-04"),
        ("2026-09-04", "2026-09-19"),
        ("2026-09-19", "2026-10-04"),
    ]
    assert metadata(config)["euvd_cursor"] == "2026-09-18"
    with WatchStore(config.watch.database)._connect() as db:
        identifiers = {
            row[0] for row in db.execute("SELECT euvd_id FROM watch_euvd_item")
        }
    assert identifiers == {"EUVD-left"}


def test_successful_retry_counts_every_attempt():
    calls: list[str] = []

    def handler(request):
        calls.append(str(request.url))
        if len(calls) == 1:
            return httpx.Response(503)
        return httpx.Response(200, json=nvd_page([]))

    http = HttpClient(
        HttpConfig(retries=2, backoff_seconds=0),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep=lambda _: None,
    )
    feed = feeds.fetch_nvd_window(
        http,
        start=datetime(2026, 11, 1, tzinfo=timezone.utc),
        end=datetime(2026, 11, 2, tzinfo=timezone.utc),
    )
    assert len(calls) == 2
    assert feed.requests == 2
    assert http.requests == 2


def test_later_page_exhaustion_counts_every_get_in_the_summary(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    pages: list[int] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        pages.append(page)
        if page == 0:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [
                        {"id": f"EUVD-{index}"} for index in range(100)
                    ],
                },
            )
        return httpx.Response(503)

    http = HttpClient(
        HttpConfig(retries=2, backoff_seconds=0),
        client=httpx.Client(
            transport=httpx.MockTransport(
                handler_for(nvd=nvd_request, euvd=euvd_request)
            )
        ),
        sleep=lambda _: None,
    )
    report = sync_watch(config, http, clock=lambda: NOW)
    assert report.failures == ("euvd",)
    assert pages == [0, 1, 1, 1]
    summary = next(item for item in report.summaries if item.source == "euvd")
    assert summary.requests == 4


def test_enabling_cisa_catalog_refreshes_a_stale_view(tmp_path):
    base = write_config(tmp_path, sources=("nvd",), initial="backfill")
    raw = nvd_cve(
        cisaExploitAdd="2026-11-01",
        cisaActionDue="2026-11-20",
        cisaRequiredAction="Apply",
    )

    def only_nvd(request):
        return httpx.Response(200, json=nvd_page([raw]))

    run(base, handler_for(nvd=only_nvd))
    store = WatchStore(base.watch.database)
    old = store.view("CVE-2026-0001")
    assert old.cisa_kev_added == "2026-11-01"

    config = replace(
        base, watch=replace(base.watch, sources=("nvd", "cisa_kev"))
    )

    def with_empty_catalog(request):
        if str(request.url).startswith(CISA_URL):
            return httpx.Response(
                200, json={"count": 0, "vulnerabilities": []}
            )
        return httpx.Response(200, json=nvd_page([raw]))

    report = run(config, handler_for(nvd=with_empty_catalog, cisa=with_empty_catalog), now=NOW + timedelta(hours=1))
    assert not report.failures
    assert "CVE-2026-0001" in report.touched_ids
    new = store.view("CVE-2026-0001", catalogs=config.watch.sources)
    assert old.cisa_kev_added == "2026-11-01" and new.cisa_kev_added is None
    assert old.fingerprint() != new.fingerprint()
    with store._connect() as db:
        persisted = db.execute(
            "SELECT fingerprint FROM watch_view WHERE cve_id='CVE-2026-0001'"
        ).fetchone()[0]
    assert persisted == new.fingerprint()


def test_disabling_cisa_catalog_restores_nvd_fields_and_touches(tmp_path):
    config = write_config(
        tmp_path, sources=("nvd", "cisa_kev"), initial="backfill"
    )
    raw = nvd_cve(
        cisaExploitAdd="2026-11-01",
        cisaActionDue="2026-11-20",
        cisaRequiredAction="Apply",
    )

    def handler(request):
        if str(request.url).startswith(CISA_URL):
            return httpx.Response(
                200, json={"count": 0, "vulnerabilities": []}
            )
        return httpx.Response(200, json=nvd_page([raw]))

    run(
        config,
        handler_for(nvd=handler, cisa=handler),
    )
    store = WatchStore(config.watch.database)
    assert store.view("CVE-2026-0001", catalogs=config.watch.sources).cisa_kev_added is None

    disabled = replace(
        config, watch=replace(config.watch, sources=("nvd",))
    )
    report = run(
        disabled,
        handler_for(nvd=handler),
        now=NOW + timedelta(hours=1),
    )
    assert not report.failures
    assert "CVE-2026-0001" in report.touched_ids
    view = store.view("CVE-2026-0001")
    assert view.cisa_kev_added == "2026-11-01"


def test_a_failed_later_euvd_page_reports_the_source_and_requests(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    pages: list[int] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        pages.append(page)
        if page == 0:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [
                        {"id": f"EUVD-{index}", "aliases": f"CVE-2026-{1000 + index}"}
                        for index in range(100)
                    ],
                },
            )
        return httpx.Response(500)

    report = run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert report.failures == ("euvd",)
    summary = next(item for item in report.summaries if item.source == "euvd")
    assert summary.requests == 2
    assert pages == [0, 1]


def test_failed_lookups_do_not_fail_the_run_or_exit_code(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"), initial="baseline")

    def no_request(request):
        raise AssertionError("baseline must not query public sources")

    run(config, handler_for(nvd=no_request, cisa=no_request))
    catalog = [cisa_item("CVE-2026-9999", dateAdded="2026-11-03")]

    def nvd_request(request):
        if dict(request.url.params).get("cveId"):
            return httpx.Response(500)
        return httpx.Response(200, json=nvd_page([]))

    def cisa_request(request):
        return httpx.Response(
            200, json={"count": len(catalog), "vulnerabilities": catalog}
        )

    monkeypatch.setattr(
        cli,
        "HttpClient",
        lambda http_config: mock_client(
            handler_for(nvd=nvd_request, cisa=cisa_request)
        ),
    )
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 0
    output = capsys.readouterr().out
    assert "1 lookup(s) failed" in output
    assert cli.main(["--config", str(config.config_path), "watch", "status"]) == 0
    assert "lookups pending/backing off: 1" in capsys.readouterr().out


def test_full_confirmation_eof_is_cancelled(tmp_path, monkeypatch, capsys):
    config = write_config(tmp_path, initial="full")

    def eof(message):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 1
    assert "cancelled" in capsys.readouterr().out


def test_full_confirmation_does_not_wait_without_a_terminal(
    tmp_path, monkeypatch, capsys
):
    config = write_config(tmp_path, initial="full")

    class NotATerminal:
        def isatty(self):
            return False

    def unexpected_input(message):
        raise AssertionError("full history must not prompt without a terminal")

    monkeypatch.setattr("sys.stdin", NotATerminal())
    monkeypatch.setattr("builtins.input", unexpected_input)
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 1
    output = capsys.readouterr().out
    assert "full history requires confirmation" in output
    assert "watch sync --yes" in output
    assert "cancelled" in output


def test_changing_nvd_totals_fail_without_advancing_the_cursor(tmp_path):
    config = write_config(tmp_path, initial="backfill")
    calls: list[int] = []

    def nvd_request(request):
        start = int(dict(request.url.params)["startIndex"])
        calls.append(start)
        if start == 0:
            return httpx.Response(200, json=nvd_page([nvd_cve()], total=2))
        return httpx.Response(200, json=nvd_page([], start=1, total=1))

    with pytest.raises(SourceError, match="unstable pagination"):
        run(config, handler_for(nvd=nvd_request))
    assert calls == [0, 1] * 3
    assert "nvd_cursor" not in metadata(config)


def test_changing_euvd_totals_fail_without_advancing_the_cursor(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")
    pages: list[int] = []

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([]))

    def euvd_request(request):
        page = int(dict(request.url.params)["page"])
        pages.append(page)
        if page == 0:
            return httpx.Response(
                200,
                json={
                    "total": 101,
                    "items": [
                        {"id": f"EUVD-{index}", "aliases": f"CVE-2026-{1000 + index}"}
                        for index in range(100)
                    ],
                },
            )
        return httpx.Response(200, json={"total": 100, "items": []})

    report = run(config, handler_for(nvd=nvd_request, euvd=euvd_request))
    assert report.failures == ("euvd",)
    assert pages == [0, 1] * 3
    assert metadata(config)["euvd_cursor"] == "2026-10-27"


def test_backfill_bounds_lookups_to_the_initial_window(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"), initial="backfill")
    catalog = [cisa_item("CVE-2026-0001", dateAdded="2026-10-01")]
    looked_up: list[str] = []

    def nvd_request(request):
        params = dict(request.url.params)
        if params.get("cveId"):
            looked_up.append(params["cveId"])
            return httpx.Response(200, json=nvd_page([nvd_cve(params["cveId"])]))
        return httpx.Response(200, json=nvd_page([]))

    def cisa_request(request):
        return httpx.Response(
            200, json={"count": len(catalog), "vulnerabilities": catalog}
        )

    handler = handler_for(nvd=nvd_request, cisa=cisa_request)
    run(config, handler)
    assert metadata(config)["initial_window_start"] == "2026-10-27"
    assert looked_up == []

    catalog.append(cisa_item("CVE-2026-0002", dateAdded="2026-11-02"))
    run(config, handler, now=NOW + timedelta(hours=1))
    assert looked_up == ["CVE-2026-0002"]


def test_full_mode_never_looks_up_kev_cves(tmp_path):
    config = write_config(tmp_path, sources=("nvd", "cisa_kev"), initial="full")

    def nvd_request(request):
        if dict(request.url.params).get("cveId"):
            raise AssertionError("full mode must not fetch KEV lookups")
        return httpx.Response(200, json=nvd_page([]))

    def cisa_request(request):
        return httpx.Response(
            200,
            json={"count": 1, "vulnerabilities": [cisa_item("CVE-2026-9999")]},
        )

    report = run(
        config,
        handler_for(nvd=nvd_request, cisa=cisa_request),
        assume_yes=True,
    )
    assert not report.failures
    assert metadata(config)["initial_mode"] == "full"
    assert metadata(config)["initial_window_start"] == "1999-01-01"
    assert WatchStore(config.watch.database).status()["lookups"] == 0


def test_initial_evaluation_is_marked_only_once(tmp_path):
    config = write_config(
        tmp_path,
        initial="backfill",
        extra="""
[[watch.rules]]
name = "critical"
condition = { cvss_min = 9 }
channels = ["soc-email"]
""",
    )

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    handler = handler_for(nvd=nvd_request)
    first = run(config, handler)
    assert first.initial_evaluation is True
    store = WatchStore(config.watch.database)
    store.evaluate_touched(
        config.watch.rules,
        catalogs=config.watch.sources,
        initial=first.initial_evaluation,
    )
    second = run(config, handler, now=NOW + timedelta(hours=1))
    assert second.initial_evaluation is False
    assert all(event.initial for event in store.events())


def test_rule_epss_thresholds_reach_the_sync_touched_set(tmp_path):
    config = write_config(
        tmp_path,
        sources=("nvd", "epss"),
        initial="backfill",
        extra="""
[[watch.rules]]
name = "epss-watch"
condition = { epss_min = 0.3 }
channels = ["soc-email"]
""",
    )

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def epss_request(request):
        score = "0.4" if "2026-11-04" in str(request.url) else "0.2"
        day = "2026-11-04" if score == "0.4" else "2026-11-03"
        return httpx.Response(200, content=epss_gzip([epss_row() | {"epss": score}], score_date=day))

    handler = handler_for(nvd=nvd_request, epss=epss_request)
    first = run(config, handler)
    assert not first.failures
    assert "CVE-2026-0001" in first.touched_ids
    WatchStore(config.watch.database).acknowledge(first.touched_ids)

    second = run(config, handler, now=NOW + timedelta(days=1))
    assert not second.failures
    assert second.touched_ids == ("CVE-2026-0001",)
    result = WatchStore(config.watch.database).evaluate_touched(
        config.watch.rules, catalogs=config.watch.sources
    )
    assert result.by_kind == (("match", 1),)


def test_unknown_euvd_score_versions_are_ignored_and_counted(
    tmp_path, monkeypatch, capsys
):
    config = write_config(tmp_path, sources=("nvd", "euvd"), initial="backfill")

    def nvd_request(request):
        return httpx.Response(
            200,
            json=nvd_page([nvd_cve("CVE-2026-0001"), nvd_cve("CVE-2026-0002")]),
        )

    def euvd_request(request):
        return httpx.Response(
            200,
            json={
                "total": 2,
                "items": [
                    {
                        "id": "EUVD-2026-8",
                        "aliases": "CVE-2026-0001",
                        "baseScore": 0.0,
                        "baseScoreVersion": None,
                        "baseScoreVector": None,
                    },
                    {
                        "id": "EUVD-2026-9",
                        "aliases": "CVE-2026-0002",
                        "baseScore": 5.0,
                        "baseScoreVersion": "9.9",
                    },
                ],
            },
        )

    monkeypatch.setattr(
        cli,
        "HttpClient",
        lambda http_config: mock_client(
            handler_for(nvd=nvd_request, euvd=euvd_request)
        ),
    )
    assert cli.main(["--config", str(config.config_path), "watch", "sync"]) == 0
    output = capsys.readouterr().out
    euvd_line = next(line for line in output.splitlines() if line.startswith("euvd:"))
    assert euvd_line.endswith(", 1 score(s) ignored")
    store = WatchStore(config.watch.database)
    view1 = store.view("CVE-2026-0001", catalogs=("nvd", "euvd"))
    view2 = store.view("CVE-2026-0002", catalogs=("nvd", "euvd"))
    assert view1.euvd_id == "EUVD-2026-8"
    assert view2.euvd_id == "EUVD-2026-9"
    assert not any(entry.provider == "euvd" for entry in view1.cvss)
    assert not any(entry.provider == "euvd" for entry in view2.cvss)


def test_first_sync_with_a_failed_source_keeps_the_initial_window_open(tmp_path):
    config = write_config(
        tmp_path,
        sources=("nvd", "euvd"),
        initial="backfill",
        extra="""
[[watch.rules]]
name = "critical"
condition = { cvss_min = 9 }
channels = ["soc-email"]
""",
    )
    euvd_failed = [False]

    def nvd_request(request):
        return httpx.Response(200, json=nvd_page([nvd_cve()]))

    def euvd_request(request):
        if not euvd_failed[0]:
            euvd_failed[0] = True
            return httpx.Response(500)
        return httpx.Response(200, json={"total": 0, "items": []})

    handler = handler_for(nvd=nvd_request, euvd=euvd_request)
    store = WatchStore(config.watch.database, clock=lambda: NOW)
    first = run(config, handler)
    assert first.failures == ("euvd",)
    assert first.initial_evaluation is True
    store.evaluate_touched(
        config.watch.rules,
        catalogs=config.watch.sources,
        initial=first.initial_evaluation,
        complete=not first.failures,
    )
    assert "initial_evaluated_at" not in store.metadata()
    assert all(event.initial for event in store.events())

    second = run(config, handler, now=NOW + timedelta(hours=1))
    assert not second.failures
    assert second.initial_evaluation is True
    store.evaluate_touched(
        config.watch.rules,
        catalogs=config.watch.sources,
        initial=second.initial_evaluation,
        complete=not second.failures,
    )
    assert "initial_evaluated_at" in store.metadata()


@pytest.mark.parametrize("mode", ["backfill", "full"])
@pytest.mark.parametrize("failure", ["euvd", "cisa_kev", "epss", "interrupt"])
def test_evaluate_all_requires_a_failure_free_initial_sync(
    tmp_path, mode, failure
):
    optional = "euvd" if failure == "interrupt" else failure
    config = write_config(
        tmp_path,
        sources=("nvd", optional),
        initial=mode,
        extra="""
[[watch.rules]]
name = "critical"
condition = { cvss_min = 9 }
channels = ["soc-email"]
""",
    )
    if mode == "full":
        # Only the final NVD window remains; the EUVD history is still pending.
        store = WatchStore(config.watch.database, clock=lambda: NOW)
        store.set_metadata(
            {
                "initial_mode": "full",
                "initial_window_start": FULL_HISTORY_START.date().isoformat(),
                "nvd_cursor": (NOW - timedelta(days=1)).isoformat(),
                "euvd_cursor": FULL_HISTORY_START.date().isoformat(),
            }
        )

    def interrupted(request):
        raise KeyboardInterrupt()

    def failed(request):
        return httpx.Response(500)

    handler = handler_for(
        nvd=lambda request: httpx.Response(200, json=nvd_page([nvd_cve()])),
        euvd=interrupted if failure == "interrupt" else failed,
        cisa=failed,
        epss=failed,
    )
    with mock_client(handler) as http:
        if failure == "interrupt":
            with pytest.raises(KeyboardInterrupt):
                sync_watch(config, http, clock=lambda: NOW)
        else:
            report = sync_watch(config, http, clock=lambda: NOW)
            assert report.failures == (failure,)

    store = WatchStore(config.watch.database, clock=lambda: NOW)
    assert "initialized_at" in store.metadata()
    assert "initial_sync_completed_at" not in store.metadata()
    result = store.evaluate_all(
        config.watch.rules, catalogs=config.watch.sources, initial=True
    )
    assert "initial_evaluated_at" not in store.metadata()
    assert result.initial_sync_pending is True


@pytest.mark.parametrize("source", ["euvd", "cisa_kev"])
def test_recovered_initial_source_keeps_matches_initial(tmp_path, source):
    condition = '{ vendor = ["acme"] }' if source == "euvd" else '{ kev = "any" }'
    config = write_config(
        tmp_path,
        sources=("nvd", source),
        initial="backfill",
        extra=f"""
[[watch.rules]]
name = "source-match"
condition = {condition}
channels = ["soc-email"]
""",
    )
    failed = [True]

    def euvd_request(request):
        if failed[0]:
            return httpx.Response(500)
        return httpx.Response(
            200,
            json={
                "total": 1,
                "items": [
                    euvd_item(
                        enisaIdVendor=[{"vendor": {"name": "acme"}}]
                    )
                ],
            },
        )

    def cisa_request(request):
        if failed[0]:
            return httpx.Response(500)
        return httpx.Response(
            200, json={"count": 1, "vulnerabilities": [cisa_item()]}
        )

    handler = handler_for(
        nvd=lambda request: httpx.Response(200, json=nvd_page([nvd_cve()])),
        euvd=euvd_request,
        cisa=cisa_request,
    )
    with mock_client(handler) as http:
        first = sync_watch(config, http, clock=lambda: NOW)
    assert first.failures == (source,)
    assert first.initial_evaluation is True

    store = WatchStore(config.watch.database, clock=lambda: NOW)
    store.evaluate_all(
        config.watch.rules, catalogs=config.watch.sources, initial=True
    )
    assert not store.events()
    assert "initial_sync_completed_at" not in store.metadata()

    failed[0] = False
    with mock_client(handler) as http:
        second = sync_watch(config, http, clock=lambda: NOW + timedelta(hours=1))
    assert not second.failures
    assert second.initial_evaluation is True
    assert "initial_sync_completed_at" in store.metadata()
    store.evaluate_touched(
        config.watch.rules,
        catalogs=config.watch.sources,
        initial=second.initial_evaluation,
        complete=not second.failures,
    )
    events = store.events()
    assert [(event.cve_id, event.kind, event.initial) for event in events] == [
        ("CVE-2026-0001", "match", True)
    ]


def test_run_help_only_promises_enabled_watch():
    assert "Watch if enabled" in " ".join(cli._parser().format_help().split())
