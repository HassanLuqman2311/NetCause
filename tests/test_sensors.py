from datetime import datetime, timedelta, timezone

import pytest

from core.correlation import correlate, fetch_relationships, run_correlation, validate_rules
from tools.sensor_study import project


def stream(times, repeats=1):
    events = []
    for t in times:
        for k in range(repeats + 1):
            events.append(dict(id=len(events)+1, source_ip="client", ts=t, source_type="x" if k else "y",
                               event_type="observation", username=None))
    return events


def test_coincident_sensors_keep_weak_evidence_and_avoid_bridges():
    events = stream([i*i+5*i for i in range(30)])
    events[-1]["ts"] += 1
    rows = correlate(events)
    assert len(rows) == 30
    assert all(r["b_id"] == r["a_id"]+1 and r["category"] == "single_field"
               and "repeatedly agree" in r["reason"] for r in rows)
    assert rows[-1]["time_diff_seconds"] == 1
    assert len(correlate(events, window_seconds=0)) == 29
    assert not correlate(events, min_score=100)
    assert not any("repeatedly agree" in r["reason"] for r in correlate(events, sensor_check=0))
    with pytest.raises(ValueError):
        validate_rules({"sensor_check": 2})


def test_two_to_one_needs_repeated_support_and_no_competing_tie():
    events = stream([i*i+5*i for i in range(20)], 2)
    events.append(dict(events[-3], id=61))
    rows = correlate(events)
    assert len(rows) == 38
    assert all("ambiguous" in r["reason"] and r["b_id"] < 58 for r in rows)
    for option in ("tie_limit", "fan_in_cap", "repeat_cap"):
        assert not correlate(events, **{option:1})


@pytest.mark.parametrize("times", [range(50), range(0,500,10), [i*i for i in range(7)]])
def test_chance_periodic_or_short_agreement_does_not_override_rc7(times):
    events = stream(times)
    assert correlate(events) == correlate(events, sensor_check=0)


def test_sensor_rule_survives_loading_and_cache_switch(build_db):
    base = datetime(2025, 1, 1, tzinfo=timezone.utc)
    events = stream([i*i+5*i for i in range(30)])
    c, inv = build_db([(base+timedelta(seconds=e["ts"]), e["source_type"], e["event_type"],
                        e["source_ip"], None, {}) for e in events])
    old = run_correlation(c, inv, rules={"sensor_check": 0}, reuse=True)
    new = run_correlation(c, inv, reuse=True)
    assert new["run_id"] != old["run_id"] and new["relationships"] == 30
    assert run_correlation(c, inv, reuse=True)["run_id"] == new["run_id"]
    assert all("repeatedly agree" in r["reason"] for r in fetch_relationships(c, new["run_id"]))


def test_projection_keeps_reference_out_of_input():
    events, truth = project([(10,"node","a","secret"),(10,"controller","a","secret"),
                             (11,"node","b","secret"),(11,"controller","a","other")], 0)
    assert truth == {(1,2)}
    assert "secret" not in str(events)
    assert not any(e.get("dst") or e.get("ports") for e in events)
