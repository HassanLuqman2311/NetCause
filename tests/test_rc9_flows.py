from datetime import datetime, timedelta, timezone

import pytest

from core.correlation import fetch_relationships, run_correlation, validate_rules
from core.observations import flow_observation

T = datetime(2024, 1, 1, tzinfo=timezone.utc)
IP = "192.0.2.8"


def flow(delay=60, **changes):
    meta = dict(proto="UDP", src_port=1234, dest_port=53, start=T.isoformat(),
                end=T.isoformat(), pkts_toserver=3, pkts_toclient=1)
    meta.update(changes)
    return T+timedelta(seconds=delay), "suricata", "flow", IP, None, meta


def prepare(build_db, events, hosts, destination="198.51.100.2"):
    c, inv = build_db(events)
    c.executemany("UPDATE events SET host=?,destination_ip=? WHERE id=?",
                  [(host, destination, i) for i, host in enumerate(hosts, 1)])
    c.commit()
    return c, inv


def test_distinct_sensor_cache_and_holdout(build_db):
    c, inv = prepare(build_db, [flow(bytes_toserver=9), flow(90, bytes_toserver=20)], ["A", "B"])
    assert not run_correlation(c, inv, rules={"flow_check": 0}, reuse=True)["relationships"]
    run = run_correlation(c, inv, reuse=True)
    row, = fetch_relationships(c, run["run_id"])
    assert "Sensors a and b" in row["reason"] and row["category"] == "multi_field"
    assert run_correlation(c, inv, reuse=True)["reused"]
    assert not run_correlation(c, inv, 20)["relationships"]
    assert not run_correlation(c, inv, per_type_cap=0)["relationships"]
    assert not run_correlation(c, inv, rules={"weights": {"flow_tuple": 0}})["relationships"]
    with pytest.raises(ValueError):
        validate_rules({"flow_check": 2})


@pytest.mark.parametrize("hosts,other,dst", [
    (["a", "A"], {}, "198.51.100.2"), (["a", "a", "b"], {}, "198.51.100.2"),
    (["a", "b"], {"pkts_toclient": 2}, "198.51.100.2"),
    (["a", "b"], {"end": (T+timedelta(seconds=2)).isoformat()}, "198.51.100.2"),
    (["a", "b"], {"pkts_toserver": True}, "198.51.100.2"),
    (["a", "b"], {}, "255.255.255.255"), (["a", "b"], {}, "224.0.0.1")])
def test_ambiguous_or_inconsistent_flow(build_db, hosts, other, dst):
    c, inv = prepare(build_db, [flow()]*(len(hosts)-1)+[flow(**other)], hosts, dst)
    assert not run_correlation(c, inv)["relationships"]
    assert flow_observation("a", {"start": T.isoformat(), "end": "invalid"}) is None


@pytest.mark.parametrize("delay,port,expected", [(58, 53, 0), (0, 53, 1), (0, 22, 0)])
def test_request_must_be_compatible_when_active_time_known(build_db, delay, port, expected):
    request = T+timedelta(seconds=delay), "dns", "dns_query", IP, None, {}
    c, inv = prepare(build_db, [flow(dest_port=port), request], ["a"])
    assert run_correlation(c, inv, rules={"flow_check": 0})["relationships"] == 1
    assert run_correlation(c, inv)["relationships"] == expected


def test_folded_burst_context_is_separate_and_cached(build_db):
    c, inv = build_db([(T, "apache", "http_request", IP, None, {})]*120 +
                      [(T+timedelta(seconds=8), "dns", "dns_query", IP, None, {})]*20)
    run = run_correlation(c, inv, reuse=True)
    assert run["burst_count"] == 1 and not run["relationships"]
    assert run["burst_events"] == 120 and run["bursts"][0]["nearby_dns"] == 20
    assert run_correlation(c, inv, reuse=True)["bursts"] == run["bursts"]
    assert run_correlation(c, inv, 5)["burst_count"] == 0
