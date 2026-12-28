"""Synchronise the watch database from public sources."""

from __future__ import annotations

import json
import sys
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Callable, Mapping

from ..config import AppConfig, WatchConfig
from ..errors import CVEBeaconError, SourceError, StateError
from ..http import HttpClient, Throttle
from . import feeds
from . import cve_list
from .records import EPSS_BANDS
from .rules import rule_epss_thresholds
from .store import WatchStore

FULL_HISTORY_START = datetime(1999, 1, 1, tzinfo=timezone.utc)
NVD_REQUEST_ESTIMATE = 400
EUVD_REQUEST_ESTIMATE = 4200
LOOKUP_LIMIT = 25
LONG_GAP = timedelta(days=feeds.NVD_WINDOW_DAYS)
CLOCK_BEHIND = "not checked. The last check is dated in the future. Check the system clock."


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class SourceSummary:
    source: str
    requests: int = 0
    records: int = 0
    new: int = 0
    changed: int = 0
    ignored: int = 0
    lookup_failures: int = 0
    error: str | None = None
    throttled: int = 0
    throttle_wait: float = 0.0


@dataclass(frozen=True, slots=True)
class SyncReport:
    summaries: tuple[SourceSummary, ...] = ()
    cancelled: bool = False
    baseline: bool = False
    touched_ids: tuple[str, ...] = ()
    initial_evaluation: bool = False

    @property
    def failures(self) -> tuple[str, ...]:
        return tuple(summary.source for summary in self.summaries if summary.error)

    @property
    def initial_complete(self) -> bool:
        """CVE List initialization is independent of the existing window."""
        return not any(source != "cve_list" for source in self.failures)


def _record_sync_status(
    store: WatchStore, summaries: tuple[SourceSummary, ...], at: datetime
) -> None:
    """Store one bounded summary of the last sync per source.

    The dashboard reads these keys through ``WatchStore.status`` so it does not
    need a second history table or a query over per-run logs.
    """
    values = {
        "last_sync_at": at.isoformat(),
        "last_sync_failures": ",".join(
            summary.source for summary in summaries if summary.error
        ),
    }
    for summary in summaries:
        prefix = f"sync_{summary.source}"
        values[f"{prefix}_at"] = at.isoformat()
        values[f"{prefix}_requests"] = str(summary.requests)
        values[f"{prefix}_records"] = str(summary.records)
        values[f"{prefix}_new"] = str(summary.new)
        values[f"{prefix}_changed"] = str(summary.changed)
        if not summary.error and summary.requests:
            values[f"{prefix}_success_at"] = at.isoformat()
        values[f"{prefix}_error"] = str(summary.error)[:500] if summary.error else ""
    store.set_metadata(values)


def _clock_value(clock: Callable[[], datetime]) -> datetime:
    value = clock()
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _require_enabled(watch: WatchConfig) -> None:
    if not watch.enabled:
        raise CVEBeaconError("watch mode is disabled; set [watch] enabled = true")


def _cursor_time(value: str | None) -> datetime:
    if not value:
        raise StateError("watch database has no NVD cursor")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise StateError("watch database has an invalid NVD cursor") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _cursor_date(value: str | None) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise StateError("watch database has an invalid EUVD cursor") from exc


def _stored_date(value: str | None, label: str) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise StateError(f"watch database has an invalid {label}") from exc


@dataclass(frozen=True, slots=True)
class _EUVDResume:
    start: date
    end: date
    page: int
    total: int
    phase: str = "scan"
    verify: int = 0
    restart: bool = False


def _euvd_resume(value: str | None) -> _EUVDResume | None:
    """Read the page-level EUVD cursor, or None when there is none.

    A cursor without the current page size and phase is restarted from the
    window's first page. Interpreting an old offset at the current page size
    could skip items.
    """
    if not value:
        return None
    try:
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError("not an object")
        start = date.fromisoformat(payload["start"])
        end = date.fromisoformat(payload["end"])
        page = payload["page"]
        total = payload["total"]
        if type(page) is not int or type(total) is not int:
            raise ValueError("invalid offsets")
        if page < 0 or total < 0 or start > end:
            raise ValueError("invalid range")
        size = payload.get("size")
        phase = payload.get("phase")
        if (
            type(size) is not int
            or size != feeds.EUVD_PAGE_SIZE
            or phase not in ("scan", "verify")
        ):
            return _EUVDResume(start, end, 0, total, "scan", 0, restart=True)
        pages = (total + size - 1) // size
        if page > max(pages - 1, 0):
            raise ValueError("invalid page")
        if phase == "scan":
            return _EUVDResume(start, end, page, total)
        verify = payload.get("verify")
        if type(verify) is not int or verify <= 0 or verify > pages:
            raise ValueError("invalid verification boundary")
        if page >= verify:
            raise ValueError("invalid page")
        return _EUVDResume(start, end, page, total, "verify", verify)
    except (KeyError, TypeError, ValueError) as exc:
        raise StateError("watch database has an invalid EUVD page cursor") from exc


def _euvd_resume_value(
    start: date,
    end: date,
    page: int,
    total: int,
    phase: str = "scan",
    verify: int = 0,
) -> str:
    return json.dumps(
        {
            "start": start.isoformat(),
            "end": end.isoformat(),
            "page": page,
            "total": total,
            "size": feeds.EUVD_PAGE_SIZE,
            "phase": phase,
            "verify": verify,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _euvd_window(value: str | None) -> tuple[date, date] | None:
    """Read the successor window saved when an earlier window completed."""
    if not value:
        return None
    try:
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError("not an object")
        start = date.fromisoformat(payload["start"])
        end = date.fromisoformat(payload["end"])
        if start > end:
            raise ValueError("invalid range")
    except (KeyError, TypeError, ValueError) as exc:
        raise StateError("watch database has an invalid EUVD pending window") from exc
    return start, end


def _euvd_window_value(start: date, end: date) -> str:
    return json.dumps(
        {"start": start.isoformat(), "end": end.isoformat()},
        sort_keys=True,
        separators=(",", ":"),
    )


def _split_chunk(
    pending: list[tuple[date, date]], start: date, end: date
) -> tuple[date, date]:
    """Queue the two halves of a window, earlier half first, and return it."""
    middle = start + timedelta(days=(end - start).days // 2)
    pending.append((middle + timedelta(days=1), end))
    pending.append((start, middle))
    return start, middle


def _confirm_full_history(
    start: datetime,
    now: datetime,
    *,
    assume_yes: bool,
    confirm: Callable[[str], bool],
    interval: float,
) -> bool:
    windows = feeds.nvd_windows(start, now)
    hours = (
        NVD_REQUEST_ESTIMATE * interval
        + EUVD_REQUEST_ESTIMATE * feeds.EUVD_MIN_INTERVAL
    ) / 3600
    print(
        f"full history: {len(windows)} NVD window(s), roughly {NVD_REQUEST_ESTIMATE}+ NVD "
        f"requests and roughly {EUVD_REQUEST_ESTIMATE:,} EUVD requests"
    )
    print("full history also downloads 1 EPSS file per day")
    print(
        "full history takes several hours and uses a lot of bandwidth "
        f"(at least {hours:.0f} hour(s) of pacing at the current NVD interval)"
    )
    if assume_yes:
        return True
    if confirm is _confirm:
        try:
            interactive = sys.stdin.isatty()
        except (AttributeError, ValueError):
            interactive = False
        if not interactive:
            print(
                "full history requires confirmation: run 'cvebeacon watch sync "
                "--yes' once first, or pass --yes."
            )
            return False
    return confirm("Synchronise the full NVD history? [y/N] ")


def _confirm(message: str) -> bool:
    try:
        return input(message).strip().casefold() in {"y", "yes"}
    except EOFError:
        return False


def _sync_cve_list(config, http, store, now, initial_mode=None):
    before = http.requests
    try:
        records, new, changed, identifiers = cve_list.sync(http, store, config.watch, now, initial_mode=initial_mode)
    except SourceError as exc:
        return SourceSummary("cve_list", http.requests - before, error=str(exc)), ()
    return SourceSummary("cve_list", http.requests - before, records, new, changed), identifiers


def sync_watch(
    config: AppConfig,
    http: HttpClient,
    *,
    assume_yes: bool = False,
    clock: Callable[[], datetime] = _utc_now,
    confirm: Callable[[str], bool] = _confirm,
    sleep: Callable[[float], None] = time.sleep,
    cve_list_initial: str | None = None,
) -> SyncReport:
    watch = config.watch
    _require_enabled(watch)
    store = WatchStore(watch.database, clock=clock)
    metadata = store.metadata()
    now = _clock_value(clock)
    today = now.date()
    first_run = "initialized_at" not in metadata
    if cve_list_initial is not None:
        if cve_list_initial not in {"baseline", "backfill", "full"}:
            raise StateError("invalid CVE List initial mode")
        if cve_list_initial != "baseline" and not (assume_yes or confirm("Import CVE List history, including its full archive download? [y/N] ")):
            return SyncReport(cancelled=True)
    stored_mode = metadata.get("initial_mode")
    mode = stored_mode or (watch.initial if first_run else "baseline")
    initial_evaluation = (
        metadata.get("initial_mode") in ("backfill", "full")
        and "initial_evaluated_at" not in metadata
    ) or (first_run and mode in ("backfill", "full"))
    interval = config.sources.minimum_request_interval
    catalogs = tuple(watch.sources)
    policy_touched = store.apply_view_policy(catalogs)

    if first_run and stored_mode is None and watch.initial == "baseline":
        store.record_baseline(
            nvd_cursor=now.isoformat(),
            initialized_at=now.isoformat(),
            euvd_cursor=today.isoformat() if "euvd" in watch.sources else None,
            initial_window_start=today.isoformat(),
        )
        cve_summary, identifiers = (_sync_cve_list(config,http,store,now,cve_list_initial)
                                    if "cve_list" in watch.sources else (None,()))
        report = SyncReport(
            summaries=tuple(cve_summary if source == "cve_list" else SourceSummary(source) for source in watch.sources),
            touched_ids=identifiers,
            baseline=True,
        )
        _record_sync_status(store, report.summaries, now)
        return report

    initial_run = first_run
    if initial_run:
        if mode == "baseline":
            store.record_baseline(
                nvd_cursor=now.isoformat(),
                initialized_at=now.isoformat(),
                euvd_cursor=today.isoformat() if "euvd" in watch.sources else None,
                initial_window_start=today.isoformat(),
            )
            cve_summary, identifiers = (_sync_cve_list(config,http,store,now,cve_list_initial)
                                        if "cve_list" in watch.sources else (None,()))
            report = SyncReport(
                summaries=tuple(cve_summary if source == "cve_list" else SourceSummary(source) for source in watch.sources),
                touched_ids=identifiers,
                baseline=True,
            )
            _record_sync_status(store, report.summaries, now)
            return report
        resumed = metadata.get("nvd_cursor") is not None
        if resumed:
            nvd_start = _cursor_time(metadata.get("nvd_cursor"))
        elif mode == "backfill":
            nvd_start = now - timedelta(days=watch.backfill_days)
        else:
            nvd_start = FULL_HISTORY_START
            if not _confirm_full_history(
                nvd_start,
                now,
                assume_yes=assume_yes,
                confirm=confirm,
                interval=interval,
            ):
                return SyncReport(cancelled=True)
        intended_euvd_start = (
            today - timedelta(days=watch.backfill_days)
            if mode == "backfill"
            else FULL_HISTORY_START.date()
        )
        euvd_start = _cursor_date(metadata.get("euvd_cursor")) or intended_euvd_start
        nvd_end = now
        initialized_at = now.isoformat()
    else:
        nvd_start = _cursor_time(metadata.get("nvd_cursor")) - timedelta(
            minutes=watch.overlap_minutes
        )
        nvd_end = now
        euvd_start = _cursor_date(metadata.get("euvd_cursor")) or today
        initialized_at = metadata.get("initialized_at") or now.isoformat()

    initial_window_start = _stored_date(
        metadata.get("initial_window_start"), "initial window start"
    )
    if initial_window_start is None:
        initial_date = _cursor_time(
            metadata.get("initialized_at") or initialized_at
        ).date()
        if mode == "backfill":
            initial_window_start = initial_date - timedelta(days=watch.backfill_days)
        elif mode == "full":
            initial_window_start = FULL_HISTORY_START.date()
        else:
            initial_window_start = initial_date
    lookup_since = None if mode == "full" else initial_window_start.isoformat()
    cursor_value = metadata.get("nvd_cursor")
    if cursor_value and now - _cursor_time(cursor_value) > LONG_GAP:
        print(
            "warning: the NVD cursor is more than 120 days old; "
            "catching up in bounded windows"
        )

    api_key = config.nvd_api_key()
    nvd_error: str | None = None
    nvd_records = nvd_new = nvd_changed = 0
    lookup_failures = 0
    touched: set[str] = set(policy_touched)
    summaries: list[SourceSummary] = []
    if "cve_list" in watch.sources:
        summary, identifiers = _sync_cve_list(config,http,store,now,cve_list_initial)
        summaries.append(summary)
        touched.update(identifiers)
    nvd_before = http.requests
    pending_windows = list(reversed(feeds.nvd_windows(nvd_start, nvd_end)))
    if not pending_windows:
        # The saved cursor is ahead of the clock, so nothing was checked.
        error = SourceError("nvd", CLOCK_BEHIND)
        nvd_error = str(error)
        if initial_run:
            _record_sync_status(store, (SourceSummary("nvd", error=nvd_error), *summaries), now)
            raise error
    first_commit = True
    while pending_windows:
        window_start, window_end = pending_windows.pop()
        try:
            feed = feeds.fetch_nvd_window(
                http,
                start=window_start,
                end=window_end,
                api_key=api_key,
                interval=interval,
            )
        except SourceError as exc:
            # Keep completed windows. Only the first NVD import must stop here.
            nvd_error = str(exc)
            failed = SourceSummary(
                "nvd", http.requests - nvd_before, nvd_records, nvd_new, nvd_changed,
                error=nvd_error,
            )
            _record_sync_status(store, (failed, *summaries), now)
            if initial_run:
                raise
            break
        if feed.split:
            middle = window_start + (window_end - window_start) / 2
            pending_windows.append((middle, window_end))
            pending_windows.append((window_start, middle))
            continue
        window_cursor = window_end
        if feed.timestamp is not None:
            window_cursor = min(window_end, feed.timestamp)
        meta = {"nvd_cursor": window_cursor.isoformat()}
        if first_commit and initial_run:
            meta["initial_mode"] = mode
            meta["initial_window_start"] = initial_window_start.isoformat()
            if "euvd" in watch.sources and "euvd_cursor" not in metadata:
                meta["euvd_cursor"] = intended_euvd_start.isoformat()
        first_commit = False
        if initial_run and not pending_windows:
            meta["initialized_at"] = initialized_at
        counts = store.upsert_nvd(feed.records, meta=meta, catalogs=catalogs)
        nvd_records += len(feed.records)
        nvd_new += counts.new
        nvd_changed += counts.changed
        touched.update(counts.touched_ids)

    nvd_requests = http.requests - nvd_before

    throttle = Throttle(sleep=sleep)

    # The EU KEV dump is a single request. Fetch it before the long EUVD
    # backfill so that EUVD paging cannot exhaust the shared throttle budget
    # and starve it for the rest of the run.
    if "eu_kev" in watch.sources:
        eu_before = http.requests
        eu_throttled_before = throttle.count
        eu_waited_before = throttle.waited
        try:
            eu = feeds.fetch_kev(http, eu=True, throttle=throttle)
        except SourceError as exc:
            summaries.append(
                SourceSummary(
                    "eu_kev",
                    http.requests - eu_before,
                    error=str(exc),
                    throttled=throttle.count - eu_throttled_before,
                    throttle_wait=throttle.waited - eu_waited_before,
                )
            )
        else:
            counts = store.replace_kev("eu", eu, catalogs=catalogs)
            touched.update(counts.touched_ids)
            summaries.append(
                SourceSummary(
                    "eu_kev",
                    http.requests - eu_before,
                    len(eu),
                    counts.new,
                    counts.changed,
                    throttled=throttle.count - eu_throttled_before,
                    throttle_wait=throttle.waited - eu_waited_before,
                )
            )

    if "euvd" in watch.sources:
        euvd_before = http.requests
        euvd_throttled_before = throttle.count
        euvd_waited_before = throttle.waited
        euvd_records = euvd_new = euvd_changed = euvd_ignored = 0
        euvd_error: str | None = None

        # The 403 heuristic is per source. A successful EU KEV request must not
        # turn the first EUVD 403 into a ten-minute wait; the wait counters stay
        # shared so the host budget is unchanged.
        throttle.succeeded = False

        euvd_cursor = _cursor_date(metadata.get("euvd_cursor"))
        resume = _euvd_resume(metadata.get("euvd_page_cursor"))
        pending_window = _euvd_window(metadata.get("euvd_next_window"))
        if resume is not None and euvd_cursor is not None and resume.end < euvd_cursor:
            # The committed cursor is already past this window.
            store.replace_euvd_items(
                (),
                meta={"euvd_page_cursor": "", "euvd_next_window": ""},
                scan_reset=True,
            )
            resume = None
            pending_window = None
        if resume is not None:
            if pending_window is not None:
                # The page cursor describes the same catch-up; rebuilding the
                # later windows from its end covers the successor too.
                store.set_metadata({"euvd_next_window": ""})
            pending_window = None
        elif (
            pending_window is not None
            and euvd_cursor is not None
            and pending_window[1] < euvd_cursor
        ):
            store.set_metadata({"euvd_next_window": ""})
            pending_window = None
        if resume is None:
            store.clear_euvd_scan()

        if resume is not None:
            windows = [(resume.start, resume.end)]
            windows.extend(feeds.euvd_chunks(resume.end + timedelta(days=1), today))
        elif pending_window is not None:
            windows = [pending_window]
            windows.extend(
                feeds.euvd_chunks(pending_window[1] + timedelta(days=1), today)
            )
        else:
            windows = list(feeds.euvd_chunks(euvd_start, today))
            if not windows:
                euvd_error = str(SourceError("euvd", CLOCK_BEHIND))
        pending_chunks = list(reversed(windows))

        def add_euvd_counts(feed, counts) -> None:
            nonlocal euvd_records, euvd_new, euvd_changed, euvd_ignored
            euvd_records += len(feed.updates)
            euvd_new += counts.new
            euvd_changed += counts.changed
            euvd_ignored += feed.ignored
            touched.update(counts.touched_ids)

        def finish_euvd_window(end: date) -> tuple[dict[str, str], date]:
            cursor_day = end if euvd_cursor is None else max(euvd_cursor, end)
            meta = {
                "euvd_cursor": cursor_day.isoformat(),
                "euvd_page_cursor": "",
            }
            if pending_chunks:
                # Persist the unread successor with the completed window. A
                # following request can be throttled; the next run must not
                # replay this window's last day from the inclusive cursor.
                meta["euvd_next_window"] = _euvd_window_value(*pending_chunks[-1])
            else:
                meta["euvd_next_window"] = ""
            return meta, cursor_day

        while pending_chunks:
            chunk_start, chunk_end = pending_chunks.pop()
            saved = (
                resume
                if resume is not None
                and (resume.start, resume.end) == (chunk_start, chunk_end)
                else None
            )
            resume = None
            page = 0
            pinned_total: int | None = None
            ledger: set[str] = set()
            verify_pages = 0
            restarts = 0
            mode = "scan"
            restart_saved = False
            if saved is not None and saved.phase == "verify":
                ledger = store.euvd_scan_ids()
                if len(ledger) == saved.total:
                    mode = "verify"
                    page = saved.page
                    pinned_total = saved.total
                    verify_pages = saved.verify
                else:
                    restart_saved = True
            elif saved is not None and not saved.restart:
                ledger = store.euvd_scan_ids()
                if len(ledger) == saved.page * feeds.EUVD_PAGE_SIZE:
                    mode = "scan"
                    page = saved.page
                    pinned_total = saved.total
                    verify_pages = saved.page
                else:
                    restart_saved = True
            elif saved is not None:
                restart_saved = True
            if restart_saved:
                ledger = set()
                store.replace_euvd_items(
                    (),
                    meta={
                        "euvd_page_cursor": _euvd_resume_value(
                            chunk_start, chunk_end, 0, 0
                        ),
                        "euvd_next_window": "",
                    },
                    scan_reset=True,
                )

            def restart_scan() -> bool:
                nonlocal restarts, page, pinned_total, verify_pages
                restarts += 1
                if restarts >= feeds.EUVD_ATTEMPTS:
                    return False
                page = 0
                pinned_total = None
                verify_pages = 0
                ledger.clear()
                store.replace_euvd_items(
                    (),
                    meta={
                        "euvd_page_cursor": _euvd_resume_value(
                            chunk_start, chunk_end, 0, 0
                        ),
                        "euvd_next_window": "",
                    },
                    scan_reset=True,
                )
                return True

            while mode in ("scan", "verify"):
                if mode == "scan":
                    try:
                        feed = feeds.fetch_euvd_page(
                            http,
                            start=chunk_start,
                            end=chunk_end,
                            page=page,
                            throttle=throttle,
                        )
                    except SourceError as exc:
                        euvd_error = str(exc)
                        break
                    if page == 0:
                        pinned_total = feed.total
                        if (
                            feed.total > feeds.EUVD_SPLIT_TOTAL
                            and chunk_end > chunk_start
                        ):
                            first = _split_chunk(
                                pending_chunks, chunk_start, chunk_end
                            )
                            # Save the first child before reading it. A run that
                            # ends after this probe must not repeat it or lose
                            # the earlier dates; later windows rebuild from the
                            # child end and therefore cover the second half.
                            store.replace_euvd_items(
                                (),
                                meta={
                                    "euvd_next_window": _euvd_window_value(*first),
                                    "euvd_page_cursor": "",
                                },
                                scan_reset=True,
                            )
                            mode = "split"
                            break
                    elif feed.total != pinned_total:
                        if not restart_scan():
                            euvd_error = "source returned unstable pagination"
                            break
                        continue
                    page_ids = [update.euvd_id for update in feed.updates]
                    if len(set(page_ids)) != len(page_ids) or any(
                        identifier in ledger for identifier in page_ids
                    ):
                        if not restart_scan():
                            euvd_error = "source returned unstable pagination"
                            break
                        continue
                    if (page + 1) * feeds.EUVD_PAGE_SIZE >= pinned_total:
                        ledger.update(page_ids)
                        if len(ledger) != pinned_total:
                            if not restart_scan():
                                euvd_error = "source returned unstable pagination"
                                break
                            continue
                        if verify_pages:
                            meta = {
                                "euvd_page_cursor": _euvd_resume_value(
                                    chunk_start,
                                    chunk_end,
                                    0,
                                    pinned_total,
                                    "verify",
                                    verify_pages,
                                ),
                                "euvd_next_window": "",
                            }
                            counts = store.replace_euvd_items(
                                feed.updates,
                                meta=meta,
                                catalogs=catalogs,
                                scan_page=page,
                            )
                            add_euvd_counts(feed, counts)
                            mode = "verify"
                            page = 0
                            continue
                        meta, cursor_day = finish_euvd_window(chunk_end)
                        counts = store.replace_euvd_items(
                            feed.updates,
                            meta=meta,
                            catalogs=catalogs,
                            scan_complete=True,
                        )
                        add_euvd_counts(feed, counts)
                        euvd_cursor = cursor_day
                        mode = "done"
                        break
                    meta = {
                        "euvd_page_cursor": _euvd_resume_value(
                            chunk_start,
                            chunk_end,
                            page + 1,
                            pinned_total,
                        ),
                        "euvd_next_window": "",
                    }
                    counts = store.replace_euvd_items(
                        feed.updates,
                        meta=meta,
                        catalogs=catalogs,
                        scan_page=page,
                    )
                    add_euvd_counts(feed, counts)
                    ledger.update(page_ids)
                    page += 1
                else:
                    try:
                        feed = feeds.fetch_euvd_page(
                            http,
                            start=chunk_start,
                            end=chunk_end,
                            page=page,
                            throttle=throttle,
                        )
                    except SourceError as exc:
                        euvd_error = str(exc)
                        break
                    if feed.total != pinned_total:
                        if not restart_scan():
                            euvd_error = "source returned unstable pagination"
                            break
                        mode = "scan"
                        continue
                    page_ids = {update.euvd_id for update in feed.updates}
                    if page_ids != store.euvd_scan_page_ids(page):
                        if not restart_scan():
                            euvd_error = "source returned unstable pagination"
                            break
                        mode = "scan"
                        continue
                    if page + 1 >= verify_pages:
                        if len(ledger) != pinned_total:
                            if not restart_scan():
                                euvd_error = "source returned unstable pagination"
                                break
                            mode = "scan"
                            continue
                        meta, cursor_day = finish_euvd_window(chunk_end)
                        counts = store.replace_euvd_items(
                            feed.updates,
                            meta=meta,
                            catalogs=catalogs,
                            scan_complete=True,
                        )
                        add_euvd_counts(feed, counts)
                        euvd_cursor = cursor_day
                        mode = "done"
                        break
                    meta = {
                        "euvd_page_cursor": _euvd_resume_value(
                            chunk_start,
                            chunk_end,
                            page + 1,
                            pinned_total,
                            "verify",
                            verify_pages,
                        ),
                        "euvd_next_window": "",
                    }
                    counts = store.replace_euvd_items(
                        feed.updates, meta=meta, catalogs=catalogs
                    )
                    add_euvd_counts(feed, counts)
                    page += 1
            if euvd_error:
                break
        summaries.append(
            SourceSummary(
                "euvd",
                http.requests - euvd_before,
                euvd_records,
                euvd_new,
                euvd_changed,
                ignored=euvd_ignored,
                error=euvd_error,
                throttled=throttle.count - euvd_throttled_before,
                throttle_wait=throttle.waited - euvd_waited_before,
            )
        )

    store.prune_euvd(now=now)

    if "cisa_kev" in watch.sources:
        cisa_before = http.requests
        try:
            cisa = feeds.fetch_kev(http)
        except SourceError as exc:
            summaries.append(
                SourceSummary(
                    "cisa_kev", http.requests - cisa_before, error=str(exc)
                )
            )
        else:
            counts = store.replace_kev("cisa", cisa, catalogs=catalogs)
            touched.update(counts.touched_ids)
            summaries.append(
                SourceSummary(
                    "cisa_kev",
                    http.requests - cisa_before,
                    len(cisa),
                    counts.new,
                    counts.changed,
                )
            )

    store.sync_lookups(
        [source for source in watch.sources if source in ("cisa_kev", "eu_kev")],
        initial_window_start=lookup_since,
        now=now,
        include_euvd="euvd" in watch.sources,
    )
    lookup_before = http.requests
    # Keep new triggers queued without spending attempts during an outage.
    lookups = () if nvd_error else store.due_lookups(now=now, limit=LOOKUP_LIMIT)
    for row in lookups:
        try:
            result = feeds.fetch_nvd_cve(
                http, row.cve_id, api_key=api_key, interval=interval
            )
        except SourceError as exc:
            store.lookup_failed(row.cve_id, error=str(exc), now=now)
            lookup_failures += 1
            continue
        counts = store.upsert_nvd([result.record], catalogs=catalogs)
        nvd_records += 1
        nvd_new += counts.new
        nvd_changed += counts.changed
        touched.update(counts.touched_ids)

    nvd_requests += http.requests - lookup_before

    summaries.insert(
        0,
        SourceSummary(
            "nvd",
            nvd_requests,
            nvd_records,
            nvd_new,
            nvd_changed,
            lookup_failures=lookup_failures,
            error=nvd_error,
        ),
    )

    if "epss" in watch.sources:
        epss_before = http.requests
        epss_records = epss_changed = 0
        epss_error: str | None = None
        stored_day = _stored_date(metadata.get("epss_file_day"), "EPSS file day")
        if stored_day is None or stored_day < today:
            counter = [0]
            fallback = stored_day is None or stored_day < today - timedelta(days=1)
            thresholds = set(EPSS_BANDS)
            thresholds.update(rule_epss_thresholds(watch.rules))
            try:
                result = store.replace_epss(
                    feeds.fetch_epss_daily(
                        http,
                        today=today,
                        counter=counter,
                        fallback=fallback,
                    ),
                    thresholds=thresholds,
                )
            except SourceError as exc:
                if not fallback and exc.status_code in (403, 404):
                    pass
                else:
                    epss_error = str(exc)
            else:
                epss_records = result.rows
                epss_changed = len(result.changed_ids)
                touched.update(result.changed_ids)
        summaries.append(
            SourceSummary(
                "epss",
                http.requests - epss_before,
                epss_records,
                changed=epss_changed,
                error=epss_error,
            )
        )

    report = SyncReport(
        summaries=tuple(summaries),
        touched_ids=tuple(sorted(touched)),
        initial_evaluation=initial_evaluation,
    )
    if initial_evaluation and report.initial_complete:
        store.set_metadata({"initial_sync_completed_at": now.isoformat()})
    _record_sync_status(store, report.summaries, now)
    return report


def euvd_progress(metadata: Mapping[str, str]) -> str:
    """Describe the stored EUVD page or successor-window progress."""
    cursor_value = metadata.get("euvd_cursor")
    resume = _euvd_resume(metadata.get("euvd_page_cursor"))
    if resume is not None and (
        cursor_value is None or resume.end.isoformat() >= cursor_value
    ):
        if resume.phase == "verify":
            action = "verifying"
            progress = f"page {resume.page + 1} of {resume.verify}"
        else:
            action = "scanning"
            if resume.total:
                pages = (
                    resume.total + feeds.EUVD_PAGE_SIZE - 1
                ) // feeds.EUVD_PAGE_SIZE
                progress = f"page {resume.page + 1} of {pages}"
            else:
                # A restarted scan has no pinned total until its first page
                # succeeds; do not present a wide window as one page.
                progress = f"page {resume.page + 1} (total not yet known)"
        return (
            f"{action} {resume.start.isoformat()}..{resume.end.isoformat()}, "
            f"{progress}"
        )
    pending = _euvd_window(metadata.get("euvd_next_window"))
    if pending is not None and (
        cursor_value is None or pending[1].isoformat() >= cursor_value
    ):
        return f"next {pending[0].isoformat()}..{pending[1].isoformat()}"
    return ""


def kev_counts(status, sources):
    """Keep positive NVD evidence when the CISA list is off. An unread list is unknown, not zero."""
    def count(name):
        matches = status[f"{name}_watched"]
        if f"{name}_kev" not in sources:
            return f"{matches or 'Unknown'} (list off)"
        synced = status.get("meta", {}).get(f"sync_{name}_kev_success_at")
        return matches if matches or status[f"{name}_kev"] or synced else "Unknown (not synced yet)"

    lists = f"CISA {count('cisa')}, EU {count('eu')}"
    return status["any_watched"] or ("Unknown" if "Unknown" in lists else 0), lists


BASELINE_MESSAGE = ("Starting point set. Later runs look for changes. "
                    "Zero requests means Watch did not contact that source.")


def last_sync_was_baseline(meta: Mapping[str, str]) -> bool:
    return (meta.get("initial_mode") == "baseline" and bool(meta.get("initialized_at"))
            and meta["initialized_at"] == meta.get("last_sync_at"))


def watch_status(watch: WatchConfig) -> str:
    _require_enabled(watch)
    store = WatchStore(watch.database)
    status = store.status(catalogs=watch.sources)
    meta = status["meta"]
    total, lists = kev_counts(status, watch.sources)
    euvd_cursor = f"euvd cursor: {meta.get('euvd_cursor', 'not set')}"
    if "euvd" in watch.sources:
        progress = euvd_progress(meta)
        if progress:
            euvd_cursor += f" ({progress})"
    cve_list_cursor = f"cve_list cursor: {meta.get('cve_list_cursor', 'not set')}"
    if "cve_list" in watch.sources:
        cve_list_cursor += (
            f" (initial {meta.get('cve_list_initial_mode', 'not set')}, "
            f"start {meta.get('cve_list_start', 'not set')}"
            f"{', pending' if meta.get('cve_list_initial_pending') == '1' else ''})"
        )
    lines = [
        f"database: {status['database']}",
        f"schema version: {meta.get('schema_version', 'unknown')}",
        f"nvd cursor: {meta.get('nvd_cursor', 'not set')}",
        euvd_cursor,
        cve_list_cursor,
        f"epss score date: {status['epss_date'] or 'not set'}",
        f"Stored CVEs: {status['rows']}",
        f"euvd items: {status['euvd_items']}",
        f"KEV catalog entries: CISA {status['cisa_kev']}, EU {status['eu_kev']}",
        f"Stored CVEs in KEV: {total} ({lists})",
        f"with active SSVC: {status['active_ssvc']}",
        f"with EPSS: {status['epss_rows']}",
        f"lookups pending/backing off: {status['lookups']}",
        f"reported to clients: {status['reported']}",
    ]
    for source in watch.sources:
        prefix = f"sync_{source}"
        if not meta.get("last_sync_at") or meta.get(f"{prefix}_at") != meta["last_sync_at"]:
            result = "not checked"
        elif meta.get(f"{prefix}_error"):
            result = "failed"
        else:
            result = "OK" if meta.get(f"{prefix}_requests") != "0" else "no request"
        lines.append(f"{source}: {result}")
    if last_sync_was_baseline(meta):
        lines.append(BASELINE_MESSAGE)
    for row in store.delivery_status(channel.name for channel in watch.channels):
        lines.append(
            f"channel {row.channel}: Waiting {row.pending}, "
            f"failed {row.failed} ({row.given_up} given up), "
            f"Unsure {row.ambiguous}, sending {row.sending}, last success "
            f"{row.last_success or 'never'}"
        )
    return "\n".join(lines)
