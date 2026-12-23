from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta

import pytest

from cvebeacon.watch import store as storage
from cvebeacon.watch.feeds import parse_nvd_cve
from cvebeacon.watch.records import CVSSEntry, EUVDUpdate, KEVFields, WatchRecord
from cvebeacon.watch.rules import parse_rules
from cvebeacon.watch.store import StepCounts, WatchStore
from watch_support import NOW, nvd_cve


CATALOGS = ("nvd", "cve_list", "euvd", "cisa_kev", "eu_kev", "epss")
RULES = parse_rules([{"name": "critical", "condition": {"cvss_min": 9}, "channels": ["soc"]}])
A, B, C, D = (f"CVE-2026-{i:04d}" for i in range(1, 5))


class RowStore(WatchStore):
    """Reference implementation of the single-record write loop."""

    def upsert_nvd(self, records, *, meta=None, catalogs=()):
        self.initialize()
        now = self._clock().isoformat()
        written, new, changed = [], [], []
        unchanged = 0
        with self.transaction() as db:
            for record in records:
                key = (record.cve_id,)
                origin = db.execute("DELETE FROM watch_origin WHERE cve_id=?", key).rowcount
                old = self._row(db, record.cve_id)
                content = storage._nvd_content(record)
                if old is None:
                    columns = ("cve_id", *content, "first_seen", "updated_at")
                    marks = ",".join("?" for _ in columns)
                    db.execute(f"INSERT INTO watch_cve({','.join(columns)}) VALUES ({marks})",
                               (*key, *content.values(), now, now))
                    outcome = "new"
                elif all(old[k] == v for k, v in content.items()):
                    outcome = "unchanged"
                else:
                    assignments = ",".join(f"{k}=?" for k in content)
                    db.execute(f"UPDATE watch_cve SET {assignments},updated_at=? WHERE cve_id=?",
                               (*content.values(), now, *key))
                    outcome = "changed"
                db.execute("DELETE FROM watch_lookup WHERE cve_id=?", key)
                db.execute("DELETE FROM watch_source_check WHERE cve_id=? AND source='nvd'", key)
                if outcome == "unchanged" and not origin:
                    unchanged += 1
                    continue
                written.append(record.cve_id)
                (new if outcome == "new" else changed).append(record.cve_id)
            views = self._refresh_views(db, written, catalogs, now)
            queued = self._mark_touched(db, written, now)
            if meta:
                self._set_meta(db, meta)
        return StepCounts(views.new, views.changed, unchanged, tuple(new), tuple(changed), queued)


def snapshot(store):
    with store.read() as db:
        return {
            name: sorted((tuple(row) for row in db.execute(f'SELECT * FROM "{name}"')), key=repr)
            for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }


def pages():
    a, b, c, d = (parse_nvd_cve(nvd_cve(key)) for key in (A, B, C, D))
    older = replace(a, last_modified="2026-10-01", description="Earlier", cvss=())
    return (
        (b, a, b, older, a, WatchRecord(C, "published")),
        (a, replace(b, status="rejected"), c, d, d),
        (replace(a, description="Revised"), d, replace(d, ssvc_exploitation="active"), d),
    )


def seed(store):
    store.apply_view_policy(CATALOGS)
    official = {
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": A, "state": "PUBLISHED", "dateUpdated": NOW.isoformat()},
        "containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 7.5}}]}},
    }
    store.upsert_cve_list([official], catalogs=CATALOGS)
    store.upsert_discovered("eu_kev", WatchRecord(C, "reserved"), payload={}, catalogs=CATALOGS)
    score = CVSSEntry("euvd", "euvd", "3.1", 8.0)
    store.replace_euvd_items([
        EUVDUpdate((A, B), "EUVD-2026-1", None, score),
        EUVDUpdate((A,), "EUVD-2026-2", "2026-11-02", replace(score, score=7.1)),
    ], catalogs=CATALOGS)
    store.upsert_euvd_cve(B, [], catalogs=CATALOGS)
    store.replace_kev("cisa", {B: KEVFields("2026-11-01")}, catalogs=CATALOGS)
    store.replace_kev("eu", {C: KEVFields("2026-11-02")}, catalogs=CATALOGS)
    store.replace_epss([(B, 0.05, 0.3, NOW.date())])
    with store.transaction() as db:
        db.execute("INSERT INTO watch_lookup VALUES (?,1,?,NULL)", (B, NOW.isoformat()))
        for source in ("nvd", "euvd"):
            db.execute("INSERT INTO watch_source_check VALUES (?,?,0,?,NULL)", (B, source, NOW.isoformat()))


@pytest.mark.parametrize("batch_size", [2, 500])
def test_mixed_pages_match_row_store(tmp_path, monkeypatch, batch_size):
    monkeypatch.setattr(storage, "NVD_BATCH", batch_size)
    expected = RowStore(tmp_path / "reference.db", clock=lambda: now)
    actual = WatchStore(tmp_path / "batch.db", clock=lambda: now)
    now = NOW
    for store in (expected, actual):
        seed(store)
    for page in pages():
        now += timedelta(days=1)
        options = dict(meta={"nvd_cursor": now.isoformat()}, catalogs=CATALOGS)
        assert actual.upsert_nvd(iter(page), **options) == expected.upsert_nvd(page, **options)
        assert snapshot(actual) == snapshot(expected)
        for store in (expected, actual):
            store.replace_kev("cisa", {A: KEVFields(now.date().isoformat())}, catalogs=CATALOGS)
            store.replace_epss([(B, 0.95, 0.99, now.date())])
            store.evaluate_touched(RULES, catalogs=CATALOGS, limit=1)
        assert snapshot(actual) == snapshot(expected)
    assert len(actual.events()) >= 3


def test_interrupted_batch_rolls_back_whole_window(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "NVD_BATCH", 2)
    store = WatchStore(tmp_path / "watch.db", clock=lambda: NOW)
    seed(store)
    before = snapshot(store)
    batches = []
    write = store._write_nvd_batch

    def observe(db, batch, *args):
        result = write(db, batch, *args)
        batches.append(len(batch))
        return result

    monkeypatch.setattr(store, "_write_nvd_batch", observe)

    def interrupted():
        yield from pages()[0][:3]
        assert batches == [2]
        raise InterruptedError

    with pytest.raises(InterruptedError):
        store.upsert_nvd(interrupted(), meta={"nvd_cursor": NOW.isoformat()}, catalogs=CATALOGS)
    assert snapshot(store) == before


def test_equal_scores_keep_their_json_representation(tmp_path):
    records = [
        WatchRecord(key, "published", cvss=(CVSSEntry("nvd", "nvd", "3.1", score),))
        for key, score in zip((A, B, C, D), (9, 9.0, 0.0, -0.0))
    ]
    expected = RowStore(tmp_path / "reference.db", clock=lambda: NOW)
    actual = WatchStore(tmp_path / "batch.db", clock=lambda: NOW)
    assert actual.upsert_nvd(records) == expected.upsert_nvd(records)
    assert snapshot(actual) == snapshot(expected)


def test_resume_at_each_window_and_evaluation_commit(tmp_path):
    windows = pages()
    cursors = [(NOW + timedelta(days=i)).isoformat() for i in range(len(windows))]

    def resume(store):
        cursor = store.metadata().get("nvd_cursor")
        start = cursors.index(cursor) + 1 if cursor else 0
        for page, end in zip(windows[start:], cursors[start:]):
            store.upsert_nvd(page, meta={"nvd_cursor": end}, catalogs=CATALOGS)
        store.evaluate_touched(RULES, catalogs=CATALOGS, limit=1)

    def run(store, stop=None):
        transaction = store.transaction
        commits = 0

        @contextmanager
        def interrupt(**kwargs):
            nonlocal commits
            with transaction(**kwargs) as db:
                yield db
            commits += 1
            if commits == stop:
                raise InterruptedError

        store.transaction = interrupt
        resume(store)
        return commits

    expected = RowStore(tmp_path / "expected.db", clock=lambda: NOW)
    seed(expected)
    commits = run(expected)
    assert commits > len(windows)
    final = snapshot(expected)
    for boundary in range(1, commits + 1):
        store = WatchStore(tmp_path / f"{boundary}.db", clock=lambda: NOW)
        seed(store)
        with pytest.raises(InterruptedError):
            run(store, boundary)
        reopened = WatchStore(store.path, clock=lambda: NOW)
        resume(reopened)
        assert snapshot(reopened) == final


def test_page_reads_are_batched(tmp_path, monkeypatch):
    store = WatchStore(tmp_path / "watch.db", clock=lambda: NOW)
    store.apply_view_policy(("nvd",))
    records = [parse_nvd_cve(nvd_cve(f"CVE-2026-{i:04d}")) for i in range(32)]
    reads = []
    connect = store._connect

    def traced(**kwargs):
        db = connect(**kwargs)
        db.set_trace_callback(lambda sql: reads.append(sql) if sql.startswith("SELECT") else None)
        return db

    monkeypatch.setattr(store, "_connect", traced)
    store.upsert_nvd(records, catalogs=("nvd",))
    assert len(reads) < len(records)


def test_text_update_repairs_a_view_left_behind_by_an_interrupted_refresh(tmp_path):
    store = WatchStore(tmp_path / "watch.db", clock=lambda: NOW)
    store.apply_view_policy(CATALOGS)
    record = parse_nvd_cve(nvd_cve(A))
    store.upsert_nvd([record], catalogs=CATALOGS)
    # A single-CVE refresh saves the catalog row before it updates the view.
    with store.transaction() as db:
        db.execute("INSERT INTO watch_kev VALUES (?,?,?,?,?,?)", ("cisa", A, "2026-01-02", None, None, None))
    counts = store.upsert_nvd([replace(record, description="New")], catalogs=CATALOGS)
    assert (counts.changed, counts.touched_ids) == (1, (A,))
    with store.transaction() as db:
        stored = db.execute("SELECT fingerprint FROM watch_view WHERE cve_id=?", (A,)).fetchone()[0]
    assert stored == store.view(A, catalogs=CATALOGS).fingerprint()


def test_unescaped_cpes_do_not_need_substitution(monkeypatch):
    from cvebeacon.sources import nvd

    def unexpected(value):
        pytest.fail("unescaped field reached the escape parser")

    monkeypatch.setattr(nvd, "_unescape", unexpected)
    fields = ("a", "vendor", "product", "", "*", "*", "*", "*", "*", "*", "")
    assert nvd.split_cpe23("cpe:2.3:" + ":".join(fields)) == fields
