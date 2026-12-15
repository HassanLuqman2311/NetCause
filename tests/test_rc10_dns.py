from datetime import datetime, timedelta, timezone

import pytest

from core.correlation import fetch_relationships, run_correlation, validate_rules

T = datetime(2025, 1, 1, tzinfo=timezone.utc)
IP = "192.0.2.17"
DOMAIN = "web.example.org"


def build_burst(build_db, *, mismatched=False, duplicate=False, success=False, extra_query=False):
    requests = [(T, "apache", "http_request", IP, None,
                 dict(url="/" + str(0 if duplicate else i), method="GET", user_agent="example",
                      status=200 if success and i == 30 else 404)) for i in range(35)]
    queries = [(T, "dns", "dns_query", IP, None,
                dict(domain="other.example.org" if mismatched and k == "AAAA" else DOMAIN, qtype=k))
               for k in (["A", "AAAA", "A"] if extra_query else ["A", "AAAA"])]
    conn, inv = build_db(requests + queries)
    conn.execute("UPDATE evidence_files SET filename=?", (DOMAIN+"-access.log.1",))
    conn.commit()
    return conn, inv


def test_named_burst_restores_folded_ids_and_keeps_caps(build_db):
    conn, inv = build_burst(build_db)
    old = run_correlation(conn, inv, common_min_events=5, reuse=True, rules={"name_check": 0})
    assert old["relationships"] == 0
    new = run_correlation(conn, inv, common_min_events=5, reuse=True)
    rows = fetch_relationships(conn, new["run_id"])
    assert {r["event_a_id"] for r in rows} == set(range(1, 36))
    assert all(r["event_b_id"] == 36 and r["matched"]["web_dns_name"] == DOMAIN for r in rows)
    assert run_correlation(conn, inv, common_min_events=5, reuse=True)["reused"]
    for opts in [dict(per_type_cap=0), dict(rules={"weights": {"web_dns_name": 0}}),
                 dict(sources=["apache"]), dict(rules={"min_score": 100})]:
        assert not run_correlation(conn, inv, common_min_events=5, **opts)["relationships"]
    with pytest.raises(ValueError):
        validate_rules({"name_check": 2})


@pytest.mark.parametrize("conflict", ["mismatched", "success", "duplicate", "extra_query"])
def test_ambiguous_burst_is_only_context(build_db, conflict):
    c, inv = build_burst(build_db, **{conflict: True})
    r = run_correlation(c, inv, common_min_events=5)
    assert not r["relationships"] and r["burst_count"] == 1


def vpn(build_db, stop=None, repeated=False):
    assign = (T, "vpn", "vpn_address_assigned", IP, "person", {"vpn_ip": "10.1.2.3"})
    events = [assign]+[(T+timedelta(seconds=12), "dns", "dns_query", "192.0.2."+str(i), None,
                        dict(qtype="PTR", domain="17.2.0.192.in-addr.arpa.")) for i in [3, 3, 4]]
    if stop:
        events.append((T+timedelta(seconds=stop), "vpn", "vpn_disconnect", IP, "person", {}))
    if repeated:
        events.append(assign)
    c, inv = build_db(events)
    c.execute("UPDATE events SET host=CASE WHEN id=4 THEN 'second' ELSE 'first' END")
    c.commit()
    return c, inv


def test_reverse_peer_requires_distinct_sensors_and_honors_filters(build_db):
    c, inv = vpn(build_db)
    run = run_correlation(c, inv)
    rows = fetch_relationships(c, run["run_id"])
    assert [r["event_b_id"] for r in rows] == [2, 4]
    assert all(r["matched"] == {"vpn_peer_ptr": IP} for r in rows)
    for opts in [dict(window_seconds=10), dict(sources=["vpn"]), dict(ips=[IP,"192.0.2.3"]),
                 dict(end=T.isoformat()), dict(rules={"name_check": 0}), dict(per_type_cap=0)]:
        assert not run_correlation(c, inv, **opts)["relationships"]
    c.execute("UPDATE events SET host='same'")
    c.commit()
    assert not run_correlation(c, inv)["relationships"]


@pytest.mark.parametrize("opts", [dict(stop=12), dict(repeated=True)])
def test_reverse_peer_rejects_disconnect_and_competing_assignments(build_db, opts):
    c, inv = vpn(build_db, **opts)
    assert not run_correlation(c, inv)["relationships"]
