import pytest

from core import correlation
from core.ssh_context import unique_logins
from tools.ssh_study import predict, scenario


def test_large_batches_probe_event_ids(tmp_path, build_db):
    c, inv = build_db([])
    expected = scenario(c, inv, tmp_path, 54)
    statements = []
    c.set_trace_callback(statements.append)
    assert predict(c, inv, correlation) == expected
    c.set_trace_callback(None)
    queries = [s for s in statements if s.startswith("SELECT id,host,extra_json,raw_evidence")]
    assert len(queries) == 2
    for sql in queries:
        plan = c.execute("EXPLAIN QUERY PLAN "+sql).fetchone()[3]
        assert "INTEGER PRIMARY KEY" in plan


def test_stored_shared_logins_and_controls(tmp_path, build_db):
    c, inv = build_db([])
    truth = scenario(c, inv, tmp_path, 8)
    assert predict(c, inv, correlation) == truth
    assert predict(c, inv, correlation, rules={"session_check": 0}) != truth
    assert not predict(c, inv, correlation, sources=["auth"])


@pytest.mark.parametrize("change", [{"ts": 2.01}, {"source_ip": "other"}, {"ssh": ("other", 7)},
                                    {"ssh": ("host", 8)}, {"username": "Alice"}])
def test_ssh_conflicts_are_not_username_matches(change):
    a = dict(id=1, ssh=("host", 7), username="alice", source_ip="peer", ts=0, source_type="auth")
    b = dict(a, id=2, ts=2, source_type="audit")
    assert list(unique_logins([a,b], 300)) == [(a,b)]
    assert not list(unique_logins([a,b], 1))
    assert not list(unique_logins([a,dict(b, **change)], 300))
    assert not list(unique_logins([a,b,dict(b,id=3)], 300))
    assert not list(unique_logins([a,dict(a,id=4),b], 300))
