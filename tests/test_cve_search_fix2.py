"""Preserve the original FTS5 search behavior without copying legacy text."""
import re
import sqlite3
from contextlib import closing
from itertools import product

import pytest

from cvebeacon.watch.records import WatchRecord
from cvebeacon.watch.store import WatchStore
from test_cve_explorer import official
from test_cve_fix1 import schema_seven

ID = 'CVE-2026-10001'


@pytest.mark.parametrize('migrate',[False,True])
@pytest.mark.parametrize('query,expected', [('Spring execution',1), ('execution spr',1), ('ring',0), ('cafe',1), ('foo_bar',1), ('absent',0)])
def test_legacy_nvd_search_preserves_fts_tokens(tmp_path,query,expected,migrate):
    path=tmp_path/'watch.db'
    schema_seven(path)
    with sqlite3.connect(path) as db:
        db.execute('UPDATE watch_cve SET description=?',('Spring Framework remote code execution café foo_bar',))
    store=WatchStore(path)
    if migrate:
        store.initialize()
    assert store.search(query=query).total == expected
    assert store.metadata()['schema_version'] == ('10' if migrate else '7')


def test_search_terms_can_span_enabled_providers(tmp_path):
    store=WatchStore(tmp_path/'watch.db')
    store.upsert_nvd([WatchRecord(ID,'published',description='Spring Framework')])
    store.upsert_cve_list([official(description='remote execution')])
    assert store.search(query='Spring execution').total == 1
    assert store.search(query='Spring execution',catalogs=('nvd',)).total == 0


@pytest.mark.parametrize('text,query',[('foo bar','foo_bar'),('cafe','café'),('foo barista','foo_bar'),('CAFÉ noir','cafe')])
def test_nvd_search_uses_exact_sqlite_tokenization(tmp_path,text,query):
    store=WatchStore(tmp_path/'watch.db')
    store.upsert_nvd([WatchRecord(ID,'published',description=text)])
    assert store.search(query=query).total==1


def test_plain_prefix_skips_candidate_inserts(tmp_path, monkeypatch):
    store = WatchStore(tmp_path / "watch.db")
    store.upsert_nvd([
        WatchRecord(f"CVE-2026-{10000+i}", "published", description=text)
        for i, text in enumerate(("Mix42ed", "a MIX42", "one\nmix42!", "no match"))
    ])
    connect = sqlite3.connect
    inserts = []

    def traced(path, *args, **kwargs):
        db = connect(path, *args, **kwargs)
        if path == ":memory:":
            db.set_trace_callback(inserts.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", traced)
    result = store.search(query="mIx42")
    assert result.fts and result.total == 3
    assert not any(sql.startswith("INSERT INTO candidate VALUES") for sql in inserts)


@pytest.mark.parametrize("providers", [False, True])
def test_generated_prefix_pages_match_sqlite(tmp_path, providers):
    store = WatchStore(tmp_path / "watch.db")
    texts = {
        f"CVE-2026-{10000+i}": left + word + " ending"
        for i, (left, word) in enumerate(product(
            ("", "in ", "x\n", "x.", "x_", "x-", "x", "42", "é", "x\t"),
            ("FoO42", "foo_bar", "CAFÉ", "cafe", "42foo", "aFoo foo", "foo-barn"),
        ))
    }
    store.upsert_nvd([WatchRecord(key, "published", description=text) for key, text in texts.items()])
    extra = {key: "Provider only" for key in list(texts)[::3]}
    store.upsert_cve_list([official(key, description=text) for key, text in extra.items()])
    catalogs = ("nvd", "cve_list") if providers else ("nvd",)
    order = [row.cve_id for row in store.search(catalogs=catalogs, limit=100).records]
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE VIRTUAL TABLE expected USING fts5(id UNINDEXED, text)")
        db.executemany("INSERT INTO expected VALUES (?,?)", (
            (key, (extra.get(key, "") if providers else "") + "\n" + text)
            for key, text in texts.items()
        ))
        for query in ("f", "FoO", "foo42", "42", "42f", "cafe", "café", "foo_bar", "bar",
                      "oo", "foo-bar", "foo ending", "provider", "only foo", "absent"):
            expression = " AND ".join(f'"{term}"*' for term in re.findall(r"\w+", query))
            rows = db.execute("SELECT id FROM expected WHERE expected MATCH ?", (expression,))
            matches = {row[0] for row in rows}
            ids = [key for key in order if key in matches]
            for offset in range(0, len(ids) + 10, 10):
                result = store.search(query=query, catalogs=catalogs, limit=10, offset=offset)
                assert result.fts and result.total == len(ids), query
                assert [row.cve_id for row in result.records] == ids[offset:offset+10], query


@pytest.mark.parametrize("migrate", [False, True])
def test_missing_fts_module_keeps_literal_search(tmp_path, monkeypatch, migrate):
    path = tmp_path / "watch.db"
    schema_seven(path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE watch_cve SET description='Spring Framework café foo_bar 100%'")
    store = WatchStore(path)
    if migrate:
        store.initialize()
    connect = sqlite3.connect

    class NoFTS(sqlite3.Connection):
        def execute(self, sql, *args):
            if "USING fts5" in sql:
                raise sqlite3.OperationalError("no such module: fts5")
            return super().execute(sql, *args)

    monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: connect(*a, factory=NoFTS, **kw))
    for query in ("ring", "SPR", "cafe", "café", "foo_bar", "foo bar", "100%", "Spring café"):
        result = store.search(query=query)
        assert not result.fts
        assert result == store.search(query=query, use_fts=False)
    assert store.search(query="ring").total == 1
    assert store.search(query="cafe").total == 0
