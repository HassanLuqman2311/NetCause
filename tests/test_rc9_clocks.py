from datetime import datetime, timedelta, timezone

from core import timeintegrity as ti
from core.timeparse import verify_stored


T = datetime(2024, 1, 1, tzinfo=timezone.utc)


def test_audit_raw_epoch_validation():
    raw = "node=abc type=USER_LOGIN msg=audit(1704067200.123:42): test"
    assert verify_stored("audit", raw, "2024-01-01T00:00:00.123+00:00", False) == "match"
    assert verify_stored("audit", raw, T.isoformat(), False) == "mismatch"
    assert verify_stored("audit", "other " + raw, T.isoformat(), False) == "unparsed"


def test_irregular_local_spacing_and_fallback(build_db):
    ticks = [0, 17, 20, 42, 26, 43, 55, 76, 92]
    c, inv = build_db([(T+timedelta(seconds=t), "audit", "entry", None, None, {}) for t in ticks])
    result = ti.run_analysis(c, inv)
    flags, n = ti.fetch_anomalies(c, result["run_id"], kind="clock_step")
    assert n == 1 and flags[0]["detail"]["classification_basis"] == "local_spacing"
    assert flags[0]["detail"]["provisional"]
    for key in ("spacing_check", "elapsed_check", "irregular_check"):
        assert ti.run_analysis(c, inv, params={key: 0})["counts"]["order_regression"] == 1


def test_spacing_abstains_on_ties_recovery_or_mixed_sources():
    recs = [(i, (T+timedelta(seconds=t)).isoformat(), "audit")
            for i, t in enumerate([0, 17, 20, 42, 26, 43, 55, 76, 92])]
    assert not ti._spacing_support(recs, 4, 42, 26, 45)
    assert not ti._spacing_support([recs[1]]+recs[1:], 4, 42, 26, 43)
    assert not ti._spacing_support([(*recs[0][:2], "dns")]+recs[1:], 4, 42, 26, 43)


def test_fused_source_counts_match_database_aggregate(build_db):
    c, inv = build_db([(T+timedelta(seconds=i), src, "entry", None, None, {})
                       for i, src in enumerate(["audit", "dns", "audit", "audit", "dns"])])
    c.execute("UPDATE events SET tz_assumed=1 WHERE id IN (2,3,4)")
    c.commit()
    for start in (None, (T+timedelta(seconds=2)).isoformat()):
        assert ti.run_analysis(c, inv, start=start)["sources"] == ti._source_stats(c, inv, start, None)
