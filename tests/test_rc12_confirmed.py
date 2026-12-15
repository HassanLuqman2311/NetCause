from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from core.correlation import fetch_relationships, run_correlation
from core.support import Collector


@pytest.mark.parametrize("conflict", [None, "wrong", "missing", "repeated", "other", "pid", "mixed", "disabled", "no_host"])
def test_forward_confirmation_requires_complete_group(build_db, conflict):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    peer, client, relay, observer, server = [f"192.0.2.{i}" for i in range(1,6)]
    site, alias = "app.example.org", "client.example.org"

    def at(s):
        return base + timedelta(seconds=s)

    def query(t, source, name, kind="PTR"):
        if kind == "PTR":
            name = ip_address(name).reverse_pointer
        return at(t), "dns", "dns_query", source, None, dict(qtype=kind, domain=name)

    def request(t, path, status):
        meta = dict(url=path, method="GET", vhost=site, status=status, user_agent="browser")
        return at(t), "apache", "http_request", client, None, meta

    events = [(base, "vpn", "vpn_address_assigned", peer, "alex", dict(vpn_ip="10.1.1.9")),
              query(10, client, peer), query(10, relay, peer), query(60, client, client),
              query(60, client, relay), query(60, client, server), query(60, observer, peer),
              query(60, relay, peer), request(75, "/", 200), query(82, observer, client),
              query(82, observer, alias, "AAAA"), query(82, observer, alias, "A"),
              query(88, client, site, "A"), query(88, client, site, "AAAA")]
    events += [request(88, "/path"+str(i), 200 if i==1 and conflict=="mixed" else 404) for i in range(35)]
    if conflict == "other":
        events.append(query(82, relay, alias, "A"))
    c, inv = build_db(events)
    c.execute("UPDATE events SET source_line=-id")
    c.execute("UPDATE events SET host=CASE WHEN id IN (3,8) THEN 'remote' ELSE 'local' END,"
              "source_line=id*4,raw_evidence='dnsmasq[4]: query'")
    c.execute("UPDATE evidence_files SET source_type='dns'")
    sink = Collector(c, 1, "dns", 2026, "sha")
    sink.accept(41, f"Jan 1 00:01:22 dnsmasq[4]: reply {client} is {alias}")
    if conflict != "missing":
        sink.accept(45, f"Jan 1 00:01:22 dnsmasq[4]: reply {alias} is NODATA-IPv6")
    pid = 7 if conflict == "pid" else 4
    sink.accept(49, f"Jan 1 00:01:22 dnsmasq[{pid}]: reply {alias} is {server if conflict=='wrong' else client}")
    if conflict == "repeated":
        sink.accept(50, f"Jan 1 00:01:22 dnsmasq[4]: reply {alias} is {client}")
    if conflict != "no_host":
        sink.accept(57, f"Jan 1 00:01:28 dnsmasq[4]: reply {site} is {server}")
    sink.finish()
    c.commit()
    run = run_correlation(c, inv, common_min_events=5, rules=dict(resolution_check=int(conflict!="disabled")))
    links = {(r["event_a_id"],r["event_b_id"]) for r in fetch_relationships(c, run["run_id"])
             if "confirmed_client" in r["matched"]}
    assert links == (set() if conflict else {(10,15),(11,15),(12,15)})
