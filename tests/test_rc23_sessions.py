from datetime import datetime, timedelta, timezone

import pytest

from core.sessions import sessions


@pytest.mark.parametrize("fault", ["", "late", "reverse", "overlap", "shared_tick",
                                   "domain", "reused", "truncated", "partial", "mixed", "few", "late_peers", "different_duration", "same_account"])
def test_only_isolated_ordered_short_network_sessions(build_db, fault):
    t = datetime(2025, 1, 1, tzinfo=timezone.utc)
    ticks = [(0, "s1"), (15.001 if fault == "late" else 15, None), (30, "s2"), (42, None)]
    if fault == "reverse":
        ticks[:2] = reversed(ticks[:2])
    if fault in ("overlap", "shared_tick"):
        ticks[2] = (10 if fault == "overlap" else 15, "s2")
    if fault == "reused":
        ticks[2] = (30, "s1")
    if fault == "partial":
        ticks.pop()
    rows = [(t+timedelta(seconds=sec), "evtx", "login_success" if sid else "logout", None, "shared",
             dict(session_id="known" if fault=="mixed" and i==3 else sid, logon_type="3",
                  domain="other" if fault=="domain" and i==3 else "org"))
            for i, (sec, sid) in enumerate(ticks)]
    for n in range(4 if fault=="few" else 5):
        for j, (at, duration) in enumerate(((0,15), (30,12))):
            for end in (False, True):
                when = at + (2 if fault=="different_duration" and not end else 0)
                when += duration if end else 0
                when += 300 if fault=="late_peers" else 0
                rows.append((t+timedelta(seconds=when), "evtx", "logout" if end else "login_success",
                             None, "peer" if fault=="same_account" else f"peer{n}",
                             dict(session_id=None if end else f"id{n}.{j}", logon_type="3", domain="org")))
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host='specific'")
    items, _ = sessions(c, inv, 2 if fault=="truncated" else 100)
    pairs = [[e["id"] for e in g["events"]] for g in items if g["user"]=="shared" and "missing ID" in g["state"]]
    assert pairs == ([] if fault else [[1,2], [3,4]])
