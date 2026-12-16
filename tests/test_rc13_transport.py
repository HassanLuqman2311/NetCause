from datetime import datetime, timedelta, timezone

import pytest

from core.correlation import fetch_relationships, run_correlation
from database import db


def data(build_db, conflict):
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    def row(kind, s, **kwargs):
        extra = dict(src_port=4321, dst_port=80, proto="TCP", uid="same")
        extra.update(kwargs)
        return start+timedelta(seconds=s), "zeek", kind, "192.0.2.1", None, extra

    rows = [row("flow", 0, duration_s=2), row("http_request", .25, proto=""),
            row("http_request", 2), row("http_request", 2.001)]
    if conflict == "overlap":
        rows.append(row("flow", 0, duration_s=3))
    if conflict == "uid":
        rows[1][-1]["uid"] = "different"
    c, inv = build_db(rows)
    c.execute("UPDATE events SET destination_ip='192.0.2.2'")
    if conflict != "same_file":
        fid = db.register_file(c, inv, "app.log", "app", 0, "zeek")
        c.execute("UPDATE events SET evidence_file_id=? WHERE event_type='http_request'", (fid,))
    if conflict == "host":
        c.execute("UPDATE events SET host='other' WHERE event_type='flow'")
    c.commit()
    return c, inv


@pytest.mark.parametrize("conflict", [None, "overlap", "uid", "same_file", "host"])
def test_transport_session_bounds_and_ambiguity(build_db, conflict):
    c, inv = data(build_db, conflict)
    def links(**opts):
        run = run_correlation(c, inv, reuse=True, rules=opts)
        return {(r["event_a_id"], r["event_b_id"]) for r in fetch_relationships(c, run["run_id"])}
    assert not links()
    assert not links(zeek_sessions=1, session_check=0)
    assert not links(zeek_sessions=1, weights={"transport_session":0})
    expected = {None: {(1,2),(1,3)}, "uid": {(1,3)}}.get(conflict, set())
    assert links(zeek_sessions=1) == expected
    if not conflict:
        assert links(zeek_sessions=1, repeat_cap=1) == {(1,2)}
