from datetime import datetime, timedelta, timezone

import pytest

from core.sessions import sessions


@pytest.mark.parametrize("fault", ["", "few_ticks", "overlap", "missing_line", "reused",
                                   "backwards", "mixed", "other_domain", "partial", "truncated"])
def test_repeated_tick_requires_recorder_evidence(build_db, fault):
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ids = ["0x1", None, "0x2", None, "0x3", None, "0x4", None]
    if fault == "overlap":
        ids[3], ids[4] = ids[4], ids[3]
    if fault == "reused":
        ids[-2] = "0x3"
    if fault == "backwards":
        ids[2], ids[4] = ids[4], ids[2]
    if fault == "partial":
        ids.pop()
    rows = []
    for i, sid in enumerate(ids):
        second = 0 if i < 2 else 1 if i < 6 or fault == "few_ticks" else 2
        rows.append((t + timedelta(seconds=second), "evtx", "login_success" if sid else "logout",
                     None, "shared", dict(domain="other" if fault == "other_domain" and i == 0 else "test",
                     logon_type="3", session_id="0x8" if fault == "mixed" and i == 1 else sid)))
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host='node'")
    if fault == "missing_line":
        c.execute("UPDATE events SET source_line=40 WHERE id=4")
    groups, _ = sessions(c, inv, limit=7 if fault == "truncated" else 20)
    pairs = [[e["id"] for e in g["events"]] for g in groups
             if "missing ID" in g["state"] and g["events"][0]["id"] in (3, 5)]
    assert pairs == ([] if fault else [[3, 4], [5, 6]])
