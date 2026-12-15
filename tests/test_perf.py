from datetime import datetime, timezone

from core import perf
from core.schema import NormalizedEvent
from database import db

T0 = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)


def mk(tmp_path, name="p.db"):
    conn = db.connect(tmp_path / name)
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "T")
    return conn, inv


def add_file(conn, inv, sha, source, n):
    fid = db.register_file(conn, inv, f"{sha}.log", sha, 1, source)
    db.insert_events(conn, inv, fid, [NormalizedEvent(timestamp=T0, source_type=source, event_type="x", description="d",
                                                      raw_evidence="r", source_file=f"{sha}.log", source_line=i + 1, tz_assumed=(i % 2 == 0))
                                      for i in range(n)])
    conn.execute("UPDATE evidence_files SET events_parsed = ? WHERE id = ?", (n, fid))
    conn.commit()
    return fid


def test_cache_is_reused_then_invalidated_by_new_evidence(tmp_path):
    conn, inv = mk(tmp_path)
    add_file(conn, inv, "a", "dns", 4)
    calls = []

    def build():
        calls.append(1)
        return {"n": len(calls)}

    assert perf.cached(conn, inv, "k", {"x": 1}, build) == {"n": 1}
    assert perf.cached(conn, inv, "k", {"x": 1}, build) == {"n": 1}
    assert len(calls) == 1
    assert perf.cached(conn, inv, "k", {"x": 2}, build) == {"n": 2}          # different parameters
    add_file(conn, inv, "b", "apache", 2)                                      # new evidence changes the stamp
    assert perf.cached(conn, inv, "k", {"x": 1}, build)["n"] == 3
    perf._MEM.clear()                                                          # survives a restart: read back from the table
    assert perf.cached(conn, inv, "k", {"x": 1}, build)["n"] == 3 and len(calls) == 3


def test_in_memory_copies_are_never_cached():
    import sqlite3
    wc = sqlite3.connect(":memory:")
    calls = []
    perf.cached(wc, 1, "k", {}, lambda: calls.append(1) or {})
    perf.cached(wc, 1, "k", {}, lambda: calls.append(1) or {})
    assert len(calls) == 2


def test_summary_matches_the_data(tmp_path):
    conn, inv = mk(tmp_path)
    add_file(conn, inv, "a", "dns", 4)
    add_file(conn, inv, "b", "apache", 2)
    s = perf.summary(conn, inv)
    assert s["total"] == 6 and [x["source"] for x in s["sources"]] == ["dns", "apache"]
    assert s["sources"][0]["events"] == 4 and s["sources"][0]["tz"] == 2 and s["sources"][0]["files"] == 1
    assert s["event_types"] == ["x"] and s["hours"] == [["2026-10-12T10", 6]]


def test_other_investigations_do_not_share_results(tmp_path):
    conn, inv = mk(tmp_path)
    other = db.get_or_create_investigation(conn, "U")
    add_file(conn, inv, "a", "dns", 3)
    add_file(conn, other, "b", "apache", 5)
    assert perf.summary(conn, inv)["total"] == 3 and perf.summary(conn, other)["total"] == 5
def test_stamp_is_per_investigation_and_stable(tmp_path):
    conn, inv = mk(tmp_path)
    other = db.get_or_create_investigation(conn, "U")
    add_file(conn, inv, "a", "dns", 3)
    before = perf.stamp(conn, inv)
    assert perf.stamp(conn, inv) == before
    add_file(conn, other, "b", "apache", 5)
    assert perf.stamp(conn, inv) == before          # another investigation does not invalidate this one
    add_file(conn, inv, "c", "vpn", 2)
    assert perf.stamp(conn, inv) != before


def test_incremental_summary(tmp_path):
    c, inv = mk(tmp_path)
    add_file(c, inv, "a", "dns", 3)
    assert perf.summary(c, inv)["total"] == 3
    add_file(c, inv, "b", "apache", 2)
    sql = []
    c.set_trace_callback(sql.append)
    assert perf.summary(c, inv)["hours"] == [["2026-10-12T10", 5]]
    assert len([q for q in sql if "GROUP BY s,t,h" in q]) == 1
    c.execute("DELETE FROM evidence_files WHERE sha256='a'")
    c.commit()
    assert perf.summary(c, inv)["total"] == 2
    c.close()


def test_cold_rollup_uses_file_index(tmp_path):
    c, inv = mk(tmp_path)
    add_file(c, inv, "a", "dns", 2)
    add_file(c, inv, "b", "apache", 3)
    c.execute("CREATE INDEX idx_events_inv_src_type ON events(investigation_id,source_type,event_type)")
    queries = []
    c.set_trace_callback(queries.append)
    assert perf.summary(c, inv)["total"] == 5
    c.set_trace_callback(None)
    sql = next(q for q in queries if "GROUP BY s,t,h" in q)
    assert any("evidence_file_id=?" in r[3] for r in c.execute("EXPLAIN QUERY PLAN " + sql))
    c.close()
