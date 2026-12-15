import json
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from core.correlation import fetch_relationships, run_correlation
from core.support import Collector
from database import db


def at(s):
    return datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=s)


def setup_case(build_db, problem):
    peer, client, relay, other, server, dest = [f"192.0.2.{i}" for i in range(1, 7)]
    host, target = "app.example.org", "files.example.net"

    def ptr(t, ip, addr):
        return at(t), "dns", "dns_query", ip, None, dict(qtype="PTR", domain=ip_address(addr).reverse_pointer)

    def dns(t, ip, name):
        return [(at(t), "dns", "dns_query", ip, None, dict(domain=name, qtype=k)) for k in ("A", "AAAA")]

    def web(t, value):
        return (at(t), "apache", "http_request", client, None,
                dict(vhost=host, url="/entry?q="+value, user_agent="client", method="GET", status=200))

    events = [(at(0), "vpn", "vpn_address_assigned", peer, "example", dict(vpn_ip="10.0.0.9")),
              ptr(10, client, peer), ptr(10, relay, peer), ptr(60, client, client), ptr(60, client, server),
              ptr(60, client, relay), ptr(60, other, peer), ptr(60, relay, peer), web(75, "first"),
              *dns(88, client, host), web(100, "one"), web(102, "two"),
              web(104, "other."+target if problem=="boundary" else target), *dns(104, server, target),
              *dns(104, relay, target), web(120, "next")]
    if problem == "tied":
        events.append(web(104, "ambiguous"))
    c, inv = build_db(events)
    c.execute("UPDATE events SET source_line=-id")
    c.execute("UPDATE events SET source_line=id*4, raw_evidence='dnsmasq[3]: query', "
              "host=CASE WHEN id IN (3,8,17,18) THEN 'remote' ELSE 'local' END")
    if problem == "pid":
        c.execute("UPDATE events SET raw_evidence='dnsmasq[4]: query' WHERE id=16")
    c.execute("UPDATE evidence_files SET source_type='dns'")
    files = [db.register_file(c, inv, f"file{i}.json", str(i), 1, "suricata") for i in range(2)]
    c.commit()
    previous = run_correlation(c, inv, reuse=True)
    assert not links(c, previous)
    s = Collector(c, 1, "dns", 2026, "sha")
    s.accept(45, f"Jan  1 00:01:28 dnsmasq[3]: reply {host} is {server}")
    s.accept(65, f"Jan  1 00:01:44 dnsmasq[3]: reply {target} is {dest}")
    if problem == "answers":
        s.accept(66, f"Jan  1 00:01:44 dnsmasq[3]: reply {target} is {other}")
    s.finish()
    for idx, src in enumerate((server, relay)):
        s = Collector(c, files[idx], "suricata", 2026, str(idx))
        if idx == 0 or problem != "missing":
            s.accept(3, json.dumps(dict(event_type="tls", timestamp=at(105 if idx==0 or problem!="late" else 112).isoformat(),
                                        src_ip=src, dest_ip=other if problem=="dst" else dest, proto="TCP",
                                        src_port=3400+idx if problem=="ports" else 3400, dest_port=443,
                                        tls=dict(sni=host if problem=="sni" else target))))
        s.finish()
    c.commit()
    return c, inv


def links(c, result):
    return {(r["event_a_id"], r["event_b_id"]) for r in fetch_relationships(c, result["run_id"])
            if "resolved_series" in r["matched"]}


@pytest.mark.parametrize("problem", [None, "missing", "ports", "sni", "late", "answers", "pid", "tied", "boundary", "dst"])
def test_corroboration_and_cache(build_db, problem):
    c, inv = setup_case(build_db, problem)
    run = run_correlation(c, inv, reuse=True)
    assert not run.get("reused")
    assert links(c, run) == (set() if problem else {(12,15),(13,15),(14,15),(15,19),(16,19)})
    if not problem:
        assert run_correlation(c, inv, reuse=True)["reused"]
        for opts in [dict(end=at(104).isoformat()), dict(sources=["vpn","dns","apache"]),
                     dict(rules={"resolution_check": 0}), dict(rules={"weights": {"resolved_series": 0}})]:
            assert not links(c, run_correlation(c, inv, reuse=True, **opts))
