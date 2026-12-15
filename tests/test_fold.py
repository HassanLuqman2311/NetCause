from datetime import datetime, timezone
import json
import pytest
from core.correlation import load_scope, correlate, run_correlation


@pytest.mark.parametrize("size,cap,vip", [(80, 3, None), (1200, 1, None), (60, 0, None), (60, 3, "a")])
def test_exact_folding(build_db, size, cap, vip):
    t = datetime(2022, 1, 1, tzinfo=timezone.utc)
    specs = [(t, "vpn", "vpn_connect", "a", "u", {}),
             (t, "vpn", "vpn_address_assigned", "x", "u", {"vpn_ip": vip}),
             (t, "dns", "dns_query", "a", None, {})]
    specs += [(t, "apache", "http_request", "a", None, {})] * size
    specs += [(t, "dns", "dns_query", "a", None, {})] * 8
    conn, inv = build_db(specs)
    stats = {}
    full = correlate(load_scope(conn, inv), fan_in_cap=cap, per_type_cap=6, stats=stats)
    run = run_correlation(conn, inv, fan_in_cap=cap, per_type_cap=6)
    assert run["events_in_scope"] == len(specs)
    assert run["suppressed_fan_in"] == stats["suppressed_fan_in"]
    rows = conn.execute("SELECT event_a_id,event_b_id,matched_json,reason FROM relationships ORDER BY id")
    assert [tuple(r) for r in rows] == [(r["a_id"], r["b_id"], json.dumps(r["matched"]), r["reason"]) for r in full]
    conn.close()


def test_configured_rules_and_cache(build_db):
    t = datetime(2022, 1, 1, tzinfo=timezone.utc)
    c, inv = build_db([(t, "apache", "http_request", "a", None, {}),
                       (t, "dns", "dns_query", "a", None, {})])
    def run(**rules):
        return run_correlation(c, inv, reuse=True, rules=rules)
    assert run()["relationships"] == 1
    assert run(weights={"source_ip":0})["relationships"] == 0
    assert run(min_score=31)["relationships"] == 0
    tuned = run(min_score=31, weights={"source_ip":21})
    assert tuned["relationships"] == 1
    assert run(weights={"source_ip":21}, min_score=31)["reused"]
    with pytest.raises(ValueError):
        run(anchor_cap=-1)
    c.close()


def test_custom_timing_anchors_keep_all_source_events(build_db):
    t = datetime(2022, 1, 1, tzinfo=timezone.utc)
    c, inv = build_db([(t, "apache", "http_request", "a", None, {})]*20 +
                      [(t, "dns", "dns_query", "b", None, {})])
    assert run_correlation(c, inv)["relationships"] == 0
    assert run_correlation(c, inv, rules={"anchor_types":["http_request"]})["relationships"] == 20
    with pytest.raises(ValueError):
        run_correlation(c, inv, rules={"anchor_types":"invalid"})
    c.close()
