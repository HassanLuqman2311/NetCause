from datetime import datetime, timedelta, timezone
import pytest

from core.sessions import sessions


@pytest.mark.parametrize("fault", ["", "lost", "reverse", "duplicate", "other_file", "no_id"])
def test_ambiguous_tick_is_never_assigned(build_db, fault):
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ids = ["s1", None, "s2", "s3", None, None, "s4", None]
    if fault == "reverse":
        ids[2:6] = [None, "s3", "s2", None]
    if fault == "duplicate":
        ids[2] = "s1"
    rows = [(t+timedelta(seconds=0 if i<2 else 1 if i<6 else 2), "evtx",
             "login_success" if sid else "logout", None, "user",
             dict(session_id=None if fault=="no_id" and i==2 else sid, domain="org", logon_type="3"))
            for i, sid in enumerate(ids) if not (fault=="lost" and i==4)]
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host='host'")
    if fault == "other_file":
        from database import db
        fid = db.register_file(c, inv, "other", "evtx", 1, "file2")
        c.execute("UPDATE events SET evidence_file_id=? WHERE id=8", (fid,))
    pairs = [[e["id"] for e in x["events"]] for x in sessions(c, inv)[0] if "missing ID" in x["state"]]
    assert pairs == ([] if fault else [[1,2], [7,8]])
