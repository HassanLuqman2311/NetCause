from datetime import datetime, timedelta, timezone

import pytest

from core.web_replay import _requests, _tail


@pytest.mark.parametrize("fault", ["", "agent", "address", "key", "repeat", "late"])
def test_isolated_request_block(build_db, fault):
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = []
    for i in range(7):
        key = "other" if i == 1 and fault == "key" else "item"
        data = dict(url=f"/page?{key}={0 if fault=='repeat' else i}", method="GET", status=200,
                    user_agent="other" if fault == "agent" and i == 4 else "browser")
        rows.append((t+timedelta(seconds=i+(50 if fault=="late" and i>=4 else 0)), "apache", "http_request",
                     "192.0.2.2" if fault=="address" and i==2 else "192.0.2.1", None, data))
    c, inv = build_db(rows)
    fid = c.execute("SELECT evidence_file_id FROM events WHERE id=3").fetchone()[0]
    item = dict(request=3, file=fid, start=rows[2][0].isoformat())
    result = _requests(c, inv, item, rows[0][3], rows[2][-1], 3)
    assert ([] if fault else list(range(1, 8))) == [eid for eid, _ in result or []]


@pytest.mark.parametrize("offset,ok", [(-1, True), (0, False), (-2, False)])
def test_reversal_must_be_small_and_consecutive(build_db, offset, ok):
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = [(t+timedelta(seconds=offset if i else 0), "apache", "http_request", "192.0.2.2", None,
             dict(user_agent="browser", status=404, method="GET", url=f"/{i}")) for i in range(70)]
    c, inv = build_db(rows)
    fid = c.execute("SELECT evidence_file_id FROM events WHERE id=1").fetchone()[0]
    item = dict(last=1, file=fid, end=t.isoformat())
    assert bool(_tail(c, inv, item, rows[0][3], rows[0][-1])) == ok
    c.execute("UPDATE events SET source_ip='192.0.2.3' WHERE id=40")
    assert not _tail(c, inv, item, rows[0][3], rows[0][-1])
