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
