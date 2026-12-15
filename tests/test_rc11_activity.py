from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from core import timeintegrity
from tools import case_comparison
from core.correlation import explain, fetch_relationships, run_correlation, validate_rules


def at(s):
    return datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=s)


def scenario(build_db, conflict=None):
    peer, client, resolver, other = [f"192.0.2.{i}" for i in range(1, 5)]
    name = "service.example.org"

    def ptr(t, source, target):
        return at(t), "dns", "dns_query", source, None, dict(qtype="PTR", domain=ip_address(target).reverse_pointer)

    assign = at(0), "vpn", "vpn_address_assigned", peer, "example", dict(vpn_ip="10.0.0.9")
    web = at(75), "apache", "http_request", client, None, dict(vhost=name)
    events = [assign, ptr(10, client, peer), ptr(10, resolver, peer),
              ptr(60, client, client), ptr(60, client, resolver), ptr(60, client, other),
              ptr(60, other, peer), ptr(61 if conflict == "tick" else 60, resolver, peer), web]
    events += [(at(88), "dns", "dns_query", client, None,
                dict(domain="different.example.org" if conflict == "name" else name, qtype=k))
               for k in ["A", "AAAA"]]
    if conflict == "tied":
        events.append(web)
    if conflict == "duplicate":
        events.append(events[-1])
    if conflict == "reassigned":
        events.append((at(55), *assign[1:]))
    if conflict == "ended":
        events.append((at(75), "vpn", "vpn_disconnect", peer, "example", {}))
    if conflict == "competing":
        events.append(ptr(60, resolver, peer))
    if conflict == "oversize":
        events.extend([events[4]]*65)
    c, inv = build_db(events)
    c.execute("UPDATE events SET host=CASE WHEN id IN (3,8) THEN 'remote' ELSE 'local' END")
    c.commit()
    return c, inv


@pytest.mark.parametrize("field", ["vpn_dns_web", "request_series"])
def test_explain_stored_match_without_run_metadata(field):
    assert "example.org" in explain({field: "example.org"}, 0)


@pytest.mark.parametrize("label, expected", [
    ("x", dict(agreed=1, disagreed=0, unverified=0)),
    ("other", dict(agreed=0, disagreed=1, unverified=0)),
    (None, dict(agreed=0, disagreed=0, unverified=1))])
def test_added_pairs_audit_exposes_conflicts_and_missing_labels(build_db, monkeypatch, label, expected):
    class Baseline:
        @staticmethod
        def run_correlation(*args, **kwargs):
            return run_correlation(*args, rules={"activity_check": 0}, **kwargs)

    monkeypatch.setattr(case_comparison, "frozen", lambda name: Baseline if name == "correlation" else timeintegrity)
    c, inv = scenario(build_db)
    c.execute("INSERT INTO event_labels VALUES (9,'x')")
    if label:
        c.execute("INSERT INTO event_labels VALUES (7,?)", (label,))
    c.commit()
    report = case_comparison.measure(c, inv, 1)
    assert report["added"] == 1 and report["removed"] == 0
    assert report["new_pairs"] == expected


def test_cross_sensor_context(build_db):
    c, inv = scenario(build_db)
    result = run_correlation(c, inv, reuse=True)
    assert result["activities"][0]["lookups"] == [10, 11]
    rows = fetch_relationships(c, result["run_id"])
    assert {(r["event_a_id"], r["event_b_id"]) for r in rows if "vpn_dns_web" in r["matched"]} == {
        (4, 9), (5, 9), (6, 9), (7, 9)}
    assert run_correlation(c, inv, reuse=True)["reused"]
    for opts in [dict(end=at(80).isoformat()), dict(ips=["192.0.2.1", "192.0.2.2"]),
                 dict(window_seconds=12), dict(sources=["dns", "apache"]),
                 dict(rules={"activity_check": 0}), dict(rules={"name_check": 0}),
                 dict(rules={"weights": {"vpn_dns_web": 0}}), dict(per_type_cap=0)]:
        assert not run_correlation(c, inv, reuse=True, **opts)["activities"]
    assert not run_correlation(c, inv, rules={"min_score": 100})["relationships"]
    with pytest.raises(ValueError):
        validate_rules({"activity_check": 2})


@pytest.mark.parametrize("conflict", ["name", "tick", "tied", "duplicate", "reassigned", "ended", "competing", "oversize"])
def test_reject_ambiguous_context(build_db, conflict):
    c, inv = scenario(build_db, conflict)
    assert not run_correlation(c, inv)["activities"]
