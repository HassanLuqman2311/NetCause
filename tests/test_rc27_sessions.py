from datetime import datetime, timedelta, timezone

import pytest

from core.sessions import sessions


@pytest.mark.parametrize("seconds,offsets,accepted", [
    (12, [0, 0, -2, 2, 2], True),
    (12, [0, 0, 0, 2, 2], False),
    (12, [0, -2, -2, 2, 2], False),
    (12, [0, 0, -2, 2], False),
    (17, [0]*3 + [-2]*5 + [2]*2, True),
    (17, [0]*3 + [-2]*6 + [2], False),
    (17, [0]*3 + [-2]*4 + [2]*2, False),
    (17, [0]*2 + [-2]*6 + [2]*2, False),
    (21, [0]*3 + [-2]*5 + [2]*2, False),
])
def test_delays_require_independent_support_on_both_sides(build_db, seconds, offsets, accepted):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = []
    for i, delta in enumerate([0, *offsets]):
        for end in (False, True):
            t = base + timedelta(seconds=seconds+delta if end else 0)
            rows.append((t, "evtx", "logout" if end else "login_success", None, f"u{i}",
                         dict(session_id=None if end else f"id{i}", domain="org", logon_type="3")))
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host='node'")
    groups, _ = sessions(c, inv)
    assert any(g["user"] == "u0" and "missing ID" in g["state"] for g in groups) == accepted
