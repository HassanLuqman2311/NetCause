from datetime import datetime, timezone, timedelta
import pytest
from core.correlation import run_correlation
from core.reconstruction import chain, compare_events, describe


def test_trace(build_db):
    t = datetime.now(timezone.utc)
    c, inv = build_db([(t + timedelta(seconds=10*i), src, src, "a", None, {})
                       for i, src in enumerate(["vpn","dns","apache"])])
    run = run_correlation(c, inv, window_seconds=15)["run_id"]
    seq = chain(c, inv, run, 1)
    assert [e["id"] for e in seq["events"]] == [1,2,3]
    assert len(seq["ordering"]["pairs"]) == 2 and len(seq["links"]) == 2
    assert "exceeds" in " ".join(compare_events(c, inv, run, 1, 3))
    assert describe(c, inv, run)["remaining"] == 2
    assert not chain(c, inv, run, threshold=99)["events"]
    with pytest.raises(ValueError):
        chain(c, inv+1, run, 1)
    c.close()
