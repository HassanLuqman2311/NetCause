from datetime import datetime, timezone, timedelta

import pytest

from core.sessions import sessions


@pytest.mark.parametrize("fault", ["", "same", "reused", "reverse", "extra", "different", "truncated"])
def test_all_missing_ends_require_an_isolated_stream(build_db, fault):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = []
    for tick in range(2):
        t = start + timedelta(seconds=tick if fault != "same" else 0)
        ident = "0xabc" if tick == 0 or fault == "reused" else "0xdef"
        domain = "another" if tick and fault == "different" else "org"
        for kind, sid in [("login_success", ident), ("logout", None)]:
            rows.append((t, "evtx", kind, None, "shared", dict(domain=domain, logon_type="3", session_id=sid)))
    if fault == "reverse":
        rows[2:] = reversed(rows[2:])
    if fault == "extra":
        rows.append(rows[-1])
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host='host'")
    groups, truncated = sessions(c, inv, 2 if fault == "truncated" else 10)
    assert truncated == (fault == "truncated")
    assert sum("missing ID" in item["state"] for item in groups) == (0 if fault else 2)
