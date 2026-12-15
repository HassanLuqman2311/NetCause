from datetime import datetime, timedelta, timezone

import pytest

from core import timeintegrity as ti
from core.time_experiments import fingerprint

BASE = datetime(2025, 1, 1, tzinfo=timezone.utc)


def make_pairs(build_db, mode, *, local=False, gap=4000, flat=False, short=False):
    # Two independent file orders are represented by their original line numbers.
    rows = []
    size = 25 if short else 32
    for stream in range(2):
        order = list(range(size))
        if stream:
            k = 18 if local else 1
            order[k], order[k+1] = order[k+1], order[k]
        for i in order:
            t = (20 if flat and i >= 20 else i)*10 + (gap if i >= 20 else 0)
            if stream and (mode == "step" and i >= 20 or mode == "outlier" and i == 20):
                t += 30
            rows.append((BASE+timedelta(seconds=t), "dns", "dns_query", None, None,
                         {"domain": f"q{i}.test", "qtype": "A"}))
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host=CASE WHEN id<=? THEN 'a' ELSE 'b' END", (size,))
    c.commit()
    return c, inv


@pytest.mark.parametrize("mode,kind", [("step", "relative_clock_step"), ("outlier", "relative_time_outlier")])
def test_local_order_can_survive_distant_inversion(build_db, mode, kind):
    c, inv = make_pairs(build_db, mode)
    before = fingerprint(c, inv)
    r = ti.run_analysis(c, inv)
    rows, n = ti.fetch_anomalies(c, r["run_id"], kind=kind)
    assert n == 1 and rows[0]["event_id"] == 21 and rows[0]["event2_id"] == 53
    assert rows[0]["detail"]["gap_s"] == 4010 and rows[0]["detail"]["provisional"]
    for switch in ("bridge_check", "irregular_check", "gap_check"):
        assert kind not in ti.run_analysis(c, inv, params={switch: 0})["counts"]
    assert fingerprint(c, inv) == before


@pytest.mark.parametrize("opts", [dict(local=True), dict(flat=True), dict(gap=10)])
def test_local_order_rejects_weak_context(build_db, opts):
    c, inv = make_pairs(build_db, "step", **opts)
    assert "relative_clock_step" not in ti.run_analysis(c, inv)["counts"]


def test_short_return_at_end_requires_sparse_check(build_db):
    c, inv = make_pairs(build_db, "outlier", short=True)
    assert ti.run_analysis(c, inv)["counts"]["relative_time_outlier"] == 1
    assert "relative_time_outlier" not in ti.run_analysis(c, inv, params={"sparse_check": 0})["counts"]


@pytest.mark.parametrize("persistent,kind", [(True, "schedule_shift"), (False, "schedule_outlier")])
def test_skipped_cycles_and_long_pause(build_db, persistent, kind):
    ticks = [j*60+(7200 if j >= 8 else 0)+(20 if j == 8 or persistent and j > 8 else 0)
             for j in range(16) if j not in (6, 11)]
    c, inv = build_db([(BASE+timedelta(seconds=t), "audit", "entry", None, None, {}) for t in ticks])
    r = ti.run_analysis(c, inv)
    records, n = ti.fetch_anomalies(c, r["run_id"], kind=kind)
    assert n == 1 and records[0]["event_id"] == 8
    assert records[0]["detail"]["skipped_cycles"] == 2
    assert kind not in ti.run_analysis(c, inv, params={"bridge_check": 0})["counts"]
    # One non-integral dropout makes the phase uncertain.
    ticks[3] += 3
    recs = [(j, (BASE+timedelta(seconds=t)).isoformat(), "audit") for j,t in enumerate(ticks)]
    assert not ti._gap_phase(recs, 7, 5, 1800, bridge=True)
