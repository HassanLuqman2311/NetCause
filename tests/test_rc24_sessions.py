from datetime import datetime, timedelta, timezone

import pytest

from core.sessions import sessions


@pytest.mark.parametrize("seconds,peer,n,expected", [
    (20,20,10,True), (20,20,9,False), (18,17,11,False), (21,21,11,False),
    (14,12,10,True), (14,12,9,False), (12,15,11,False), (12,11,5,True),
])
def test_extended_duration_needs_distinct_corroboration(build_db, seconds, peer, n, expected):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    events = []
    for i in range(n+1):
        for end in (False, True):
            events.append((start + timedelta(seconds=(peer if i else seconds) if end else 0),
                           "evtx", "logout" if end else "login_success", None, f"user{i}",
                           dict(domain="example", logon_type="3", session_id=None if end else f"id{i}")))
    c, inv = build_db(events)
    c.execute("UPDATE events SET host='one'")
    groups, truncated = sessions(c, inv)
    assert not truncated
    assert any(g["user"]=="user0" and "missing ID" in g["state"] for g in groups) == expected
