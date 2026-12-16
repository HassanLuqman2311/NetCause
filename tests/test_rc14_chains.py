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
        c.execute("""INSERT INTO events(investigation_id, evidence_file_id, source_type, source_file, source_line,
                     timestamp, event_type, host, description, raw_evidence, extra_json)
                     SELECT investigation_id, ?, 'suricata', 'eve', 20, timestamp, 'flow', ?, 'flow', 'flow', '{}'
                     FROM events WHERE id=9""", (fid, "node" if problem=="same" else f"node{i}"))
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


@pytest.mark.parametrize("issue", [None, "same", "delay", "tie", "ports", "sni", "address", "order", "missing"])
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


@pytest.mark.parametrize("bad", [None, "missing", "code", "other", "duplicate"])
def test_peer_questions_must_have_exact_counts_and_negative_replies(bad):
    from core.activity_chains import _peer_dns
    streams = {}
    pointer = "1.2.0.192.in-addr.arpa"
    for i, src in enumerate(("first", "second")):
        rows = []
        for j in range(2):
            key = dict(qtype="PTR", transaction=j, proto="UDP", src_port=5000+j, dest_port=53)
            rows.append((1120, 2*j, "eve_dns_query", pointer, src, "dns", key))
            if bad=="missing" and i:
                continue
            code = "NOERROR" if bad=="code" and i else "NXDOMAIN"
            name = "wrong" if bad=="other" and i else pointer
            rows.append((1121, 2*j+1, "eve_dns_answer", name, src, "dns", dict(key, code=code)))
        streams[i] = rows
    if bad == "duplicate":
        streams[2] = streams[1]
    assert bool(_peer_dns(streams, pointer, {"first":{1:2}, "second":{1:2}})) == (not bad)


@pytest.mark.parametrize("bad", [None, "ports", "clock", "host", "count", "method", "tls"])
def test_web_group_requires_agreement(bad):
    from collections import Counter
    from core.activity_chains import _dual_web
    streams = {}
    for i in range(2):
        rows = []
        for j, method in enumerate(("GET", "POST", None)):
            if bad == "tls" and not method:
                continue
            data = dict(proto="TCP", src_port=4000+j+(i if bad=="ports" else 0), dest_port=80 if method else 443)
            if method:
                data.update(method="HEAD" if bad=="method" else method, status=404)
            t = 1200+i*(51 if bad=="clock" else 4)
            rows.append((t, j, "eve_http" if method else "eve_tls", "wrong" if bad=="host" else "example",
                         "client", "server", data))
        streams[i] = rows
    methods = Counter({("GET",404):2, ("POST",404):int(bad!="count")})
    assert bool(_dual_web(streams, 1, "client", "server", "example", methods)) == (not bad)


@pytest.mark.parametrize("bad", [None, "counts", "start", "missing", "sensor", "scope", "reused", "service"])
def test_flows_require_coverage_on_both_paths(build_db, bad):
    from core.activity_chains import _public_flows
    from core.dns_context import DNSContext
    rows = []
    for t in range(3):
        for dst in ("near", "far"):
            change = dst == "far" and t == 1
            if change and bad=="missing":
                continue
            dt = at(t+(.02 if bad=="start" and change else 0))
            data = dict(start=dt.isoformat(), pkts_toserver=5, pkts_toclient=4 if change and bad=="counts" else 5,
                        proto="TCP", src_port=2000+t, dest_port=26 if bad=="service" and t else 25)
            rows.append((at(6), "suricata", "flow", "peer", None, data))
            if bad=="reused" and change:
                rows.append(rows[-1])
    c, inv = build_db(rows)
    for i, row in enumerate(rows):
        dst = "near" if i%2==0 else "far"
        c.execute("UPDATE events SET destination_ip=?,host=? WHERE id=?", (dst, "one" if bad=="sensor" else dst, i+1))
    cutoff = at(5 if bad=="scope" else 10).timestamp()*1000
    ticks = {int(at(t).timestamp()) for t in range(3)}
    assert bool(_public_flows(DNSContext(c, inv, None, None, None), "peer", "near", "far", ticks, cutoff)) == (not bad)
