from datetime import datetime, timedelta, timezone

import pytest

from core.sessions import sessions


@pytest.mark.parametrize("fault", ["", "gap", "overlap", "order", "reused", "partial", "domain", "two"])
def test_compact_tick_requires_full_consecutive_source_stream(build_db, fault):
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ids = ["0xa1", None, "0xa3", None, "0xa4", None]
    if fault == "overlap":
        ids[1], ids[2] = ids[2], ids[1]
    if fault == "order":
        ids[2] = "0x90"
    if fault == "reused":
        ids[2] = ids[0]
    if fault == "partial":
        ids.pop()
    if fault == "two":
        ids = ids[:4]
    rows = [(t, "evtx", "login_success" if sid else "logout", None, "shared",
             dict(session_id=sid, domain="other" if fault == "domain" and i == 3 else "org", logon_type="3"))
            for i, sid in enumerate(ids)]
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host='node'")
    if fault == "gap":
        c.execute("UPDATE events SET source_line=source_line+10 WHERE id>=3")
    items, _ = sessions(c, inv)
    assert sum("missing ID" in item["state"] for item in items) == (0 if fault else 3)


@pytest.mark.parametrize("exact,total,accepted", [(3, 10, True), (2, 10, False), (4, 9, False)])
def test_adjacent_duration_requires_both_quorums(build_db, exact, total, accepted):
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = []
    for i in range(total + 1):
        for end in (False, True):
            s = 16 if i <= exact else 15
            rows.append((t+timedelta(seconds=s if end else 0), "evtx", "logout" if end else "login_success",
                         None, f"u{i}", dict(session_id=None if end else f"id{i}", domain="org", logon_type="3")))
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host='node'")
    items, _ = sessions(c, inv)
    assert any("missing ID" in x["state"] and x["user"] == "u0" for x in items) == accepted
