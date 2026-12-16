from datetime import datetime, timedelta, timezone

from core.correlation import run_correlation
from core.reconstruction import component


def test_connected_timeline_includes_bidirectional_branches_and_excludes_other_clusters(build_db):
    t = datetime(2024,1,1,tzinfo=timezone.utc)
    records = [(t+timedelta(seconds=i), "auth" if i%2 else "dns", "other",
                "192.0.2.1" if i<103 else "192.0.2.2", None, {}) for i in range(106)]
    c, inv = build_db(records)
    run = run_correlation(c, inv, per_type_cap=2, fan_in_cap=0, rules={"precision_filter":0})["run_id"]
    first = component(c, inv, run, 51)
    last = component(c, inv, run, 51, page=2)
    assert first["count"] == 103 and first["links"] > 102
    assert [r["id"] for r in first["items"]+last["items"]] == list(range(1,104))
    assert first["items"][50]["peers"] == [48,50,52,54]
    assert component(c, inv, run, 51, threshold=999)["count"] == 1
