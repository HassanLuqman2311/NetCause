from datetime import datetime, timedelta, timezone
from core.correlation import run_correlation
from core.missing_context import RelationshipCounts, _rel_involving, _rel_in_window


def test_count_each_link_once_even_with_two_endpoints_inside_gap(build_db):
    base = datetime(2025, 1, 1, tzinfo=timezone.utc)
    c, inv = build_db([(base+timedelta(seconds=i), src, "event", "client", None, {})
                       for i, src in enumerate(("dns","apache","auth","dns"))])
    rid = run_correlation(c, inv)["run_id"]
    counts = RelationshipCounts(c, rid)
    assert counts.total
    for src in ("dns", "auth", "other"):
        assert counts.involving(src) == _rel_involving(c, rid, src)
        for a,b in [(0,1), (1,3), (0,5), (5,6)]:
            lo, hi = [(base+timedelta(seconds=i)).isoformat(timespec="milliseconds") for i in (a,b)]
            assert counts.window(src,lo,hi) == _rel_in_window(c,rid,src,lo,hi)
