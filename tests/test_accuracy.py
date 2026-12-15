from datetime import datetime, timedelta, timezone
import random

import pytest

from core.correlation import correlate, fetch_relationships, load_scope, run_correlation
from core.groundtruth import truth_pairs
from tools.full_reference import score

T = datetime(2025, 1, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("count,delay,expected", [(9, 1, 9), (16, 60, 16), (17, 1, 3), (9, 61, 3), (9, 0, 3)])
def test_bounded_ties(build_db, count, delay, expected):
    c, inv = build_db([(T, "dns", "dns_query", "client", None, {})]*count + [
        (T+timedelta(seconds=delay), "apache", "http_request", "client", None, {})])
    old = run_correlation(c, inv, rules={"tie_limit":0}, reuse=True)
    result = run_correlation(c, inv, reuse=True)
    assert old["relationships"] == 3 and old["run_id"] != result["run_id"]
    assert result["relationships"] == expected
    assert result["suppressed_fan_in"] == count-expected
    assert len(correlate(load_scope(c, inv))) == expected
    for r in fetch_relationships(c, result["run_id"]):
        assert ("order is uncertain" in r["reason"]) == (expected > 3)


def test_vpn_ends_and_reassignment(build_db):
    def vpn(n, kind, user):
        return (T+timedelta(seconds=n), "vpn", kind, "peer", user, {"vpn_ip":"vip"} if kind.endswith("assigned") else {})
    def traffic(n):
        return (T+timedelta(seconds=n), "dns", "dns_query", "vip", None, {})
    c, inv = build_db([vpn(0,"vpn_address_assigned","a"), vpn(1,"vpn_disconnect","b"), traffic(2),
                       vpn(3,"vpn_disconnect","a"), traffic(4), vpn(5,"vpn_address_assigned","b"), traffic(6)])
    for ips in (None, ["vip"]):
        result = run_correlation(c, inv, ips=ips)
        assert [(r["event_a_id"], r["event_b_id"]) for r in fetch_relationships(c, result["run_id"])
                if "vpn_tunnel_ip" in r["matched"]] == [(1,3),(6,7)]


def test_timing_index_preserves_per_source_order():
    rng = random.Random(123)
    events = [dict(id=i, ts=i//4, source_type=rng.choice(["vpn","dns","apache"]),
                   event_type="anchor", source_ip=None, username=None) for i in range(90)]
    expected = []
    for i, a in enumerate(events):
        seen = {}
        for b in events[i+1:]:
            source = b["source_type"]
            if source != a["source_type"] and b["ts"]-a["ts"] <= 3 and seen.get(source,0)<2:
                expected.append((a["id"], b["id"]))
                seen[source] = seen.get(source,0)+1
    links = correlate(events, anchor_types=["anchor"], anchor_cap=2, anchor_window=3)
    assert [(r["a_id"],r["b_id"]) for r in links] == expected


def test_reverse_reference_matches_original():
    rng = random.Random(123)
    events = [dict(id=i, ts=i//4, source_type=rng.choice(["vpn","dns","apache"])) for i in range(200)]
    labels = {e["id"]:set(rng.sample("abcde", 2)) for e in events if rng.random()<.8}
    pairs = truth_pairs(events, labels, 3)
    rows = [(e["id"], (T+timedelta(seconds=e["ts"])).isoformat(), e["source_type"], ",".join(labels[e["id"]]))
            for e in reversed(events) if e["id"] in labels]
    result = score(rows, [pairs], 3)["scores"][0]
    assert result["hits"] == result["expected"] == len(pairs)
