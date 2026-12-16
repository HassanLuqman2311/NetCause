import json
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from core.correlation import fetch_relationships, run_correlation
from core.support import Collector
from database import db


def at(t):
    return datetime(2026, 1, 1, tzinfo=timezone.utc)+timedelta(seconds=t)


def chain_case(build_db, problem):
    peer, client, relay, observer, server = [f"192.0.2.{i}" for i in range(1, 6)]
    host = "app.example.org"

    def ptr(t, src, ip):
        return at(t), "dns", "dns_query", src, None, dict(qtype="PTR", domain=ip_address(ip).reverse_pointer)

    def dns(t, ip):
        return [(at(t), "dns", "dns_query", ip, None, dict(qtype=k, domain=host)) for k in ("A", "AAAA")]

    def web(t):
        return (at(t), "apache", "http_request", client, None,
                dict(vhost=host, method="GET", status=200, user_agent="test", url="/"))

    events = [(at(0), "vpn", "vpn_address_assigned", peer, "account", dict(vpn_ip="10.0.0.8")),
              ptr(10, client, peer), ptr(10, relay, peer), ptr(60, client, client), ptr(60, client, relay),
              ptr(60, client, server), ptr(60, observer, peer), ptr(60, relay, peer),
              web(65), *dns(65, server), web(79 if problem == "delay" else 71), *dns(88, client)]
    if problem == "tie":
        events.append(web(71))
    c, inv = build_db(events)
    c.execute("UPDATE events SET source_line=-id")
    c.execute("""UPDATE events SET source_line=id*4,raw_evidence='dnsmasq[3]: query',
                 host=CASE WHEN id IN (3,8) THEN 'remote' ELSE 'local' END""")
    c.execute("UPDATE evidence_files SET source_type='dns'")
    s = Collector(c, 1, "dns", 2026, "sha")
    s.accept(45, f"Jan  1 00:01:05 dnsmasq[3]: reply {host} is {server}")
    s.accept(57, f"Jan  1 00:01:28 dnsmasq[3]: reply {host} is {server}")
    s.finish()
    for i in range(2):
        fid = db.register_file(c, inv, f"{i}.json", str(i), 1, "suricata")
        s = Collector(c, fid, "suricata", 2026, str(i))
        s.accept(1, json.dumps(dict(event_type="tls", timestamp=at(65.05).isoformat(), src_ip=client,
                                    dest_ip=server, proto="TCP", src_port=4400+i if problem=="ports" else 4400,
                                    dest_port=443, tls=dict(sni="other.net" if problem=="sni" else host))))
        if not i:
            for j, family in enumerate(("A", "AAAA")):
                for offset, kind in enumerate(("query", "answer")):
                    d = dict(type=kind, id=j, rrname=host, rrtype=family, rcode="NOERROR")
                    if offset and not j:
                        d["rdata"] = relay if problem=="address" else server
                    if problem=="missing" and offset and j:
                        continue
                    t = 65.01 if problem=="order" else 65.1
                    s.accept(2+j*2+offset, json.dumps(dict(event_type="dns", timestamp=at(t).isoformat(),
                             src_ip=server, dest_ip=relay, src_port=3000+j, dest_port=53, proto="UDP", dns=d)))
        s.finish()
    c.commit()
    return c, inv


@pytest.mark.parametrize("issue", [None, "delay", "tie", "ports", "sni", "address", "order", "missing"])
def test_chain_requires_two_recorders_and_dns(build_db, issue):
    c, inv = chain_case(build_db, issue)
    def links(**kwargs):
        run = run_correlation(c, inv, reuse=True, **kwargs)
        return {(r["event_a_id"], r["event_b_id"]) for r in fetch_relationships(c, run["run_id"])
                if "activity_chain" in r["matched"]}
    assert links() == (set() if issue else {(9,10), (10,12), (11,12)})
    if not issue:
        for rule in ("chain_check", "resolution_check", "session_check", "activity_check"):
            assert not links(rules={rule: 0})
        assert not links(sources=["vpn", "dns", "apache"])
        assert not links(end=at(75).isoformat())
        assert not links(rules={"weights":{"activity_chain":0}})
