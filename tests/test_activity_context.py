from base64 import b64encode
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from core.correlation import fetch_relationships, run_correlation


def at(s):
    return datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=s)


@pytest.mark.parametrize("conflict", [None, "host", "arguments", "cwd", "terminal", "time", "duplicate", "tree", "binary"])
def test_command_pair(build_db, conflict):
    auth = (at(0), "auth", "sudo_command", None, "alex", dict(process="sudo", command="/bin/show demo"))
    events = [auth, (at(1 if conflict == "time" else .89), "audit", "audit_user_cmd", None, None, dict(res="success"))]
    if conflict == "duplicate":
        events.append(auth)
    c, inv = build_db(events)
    c.execute("UPDATE events SET host=?,source_file='/archive/node_1/logs/auth.log',raw_evidence=? WHERE source_type='auth'",
              ("node-2" if conflict == "host" else "node-1", "user : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/show demo"))
    cmd = {"arguments": "show other", "binary": "/opt/show demo"}.get(conflict, "show demo")
    term = "pts/2" if conflict == "terminal" else "pts/1"
    cwd = "/opt" if conflict == "cwd" else "/tmp"
    folder = "/different" if conflict == "tree" else "/archive"
    c.execute("UPDATE events SET source_file=?,raw_evidence=? WHERE source_type='audit'",
              (folder + "/node_1/logs/audit/audit.log", f'cwd="{cwd}" cmd={cmd.encode().hex()} terminal={term} res=success'))
    c.commit()
    result = run_correlation(c, inv)
    rows = fetch_relationships(c, result["run_id"])
    assert len(rows) == (0 if conflict else 1)
    if not conflict:
        assert "command_context" in rows[0]["matched"] and "demo" not in rows[0]["reason"]
        for options in [dict(rules={"activity_check": 0}), dict(sources=["auth"]), dict(window_seconds=0)]:
            assert not run_correlation(c, inv, **options)["relationships"]


@pytest.mark.parametrize("conflict", [None, "boundary", "dns", "same", "reciprocal", "agent", "tied", "path", "repeat"])
def test_dual_sensor_sequence(build_db, conflict):
    peer, client, resolver, other, server = [f"192.0.2.{i}" for i in range(1, 6)]
    domain = "service.example.org"
    target = "other.example.org"

    def dns(t, src, name, kind="PTR"):
        if kind == "PTR":
            name = ip_address(name).reverse_pointer
        return at(t), "dns", "dns_query", src, None, dict(qtype=kind, domain=name)

    def web(t, value):
        agent = "another" if conflict == "agent" and t == 101 else "test"
        path = "/different" if conflict == "path" and t == 101 else "/entry"
        return (at(t), "apache", "http_request", client, None,
                dict(vhost=domain, url=path+"?q="+value, user_agent=agent, method="GET", status=200))

    name = "fake."+target if conflict == "boundary" else target
    events = [(at(0), "vpn", "vpn_address_assigned", peer, "example", dict(vpn_ip="10.0.0.9")),
              dns(10, client, peer), dns(10, resolver, peer), dns(60, client, client),
              dns(60, client, server), dns(60, client, resolver), dns(60, other, peer), dns(60, resolver, peer),
              web(75, "first"), dns(88, client, domain, "A"), dns(88, client, domain, "AAAA"),
              web(100, "one"), web(101, "one" if conflict == "repeat" else "two"),
              dns(101, server, server), dns(101, server, other if conflict == "reciprocal" else client),
              web(103, b64encode(name.encode()).decode()), dns(103, server, target, "A"),
              dns(103, server, target, "AAAA"), dns(103, resolver, target, "A"),
              dns(103, resolver, domain if conflict == "dns" else target, "AAAA")]
    if conflict == "tied":
        events.append(web(103, "ambiguous"))
    c, inv = build_db(events)
    c.execute("UPDATE events SET host=CASE WHEN id IN (3,8,19,20) THEN 'remote' ELSE 'local' END")
    if conflict == "same":
        c.execute("UPDATE events SET host='local' WHERE id>=19")
    c.commit()
    result = run_correlation(c, inv)
    rows = fetch_relationships(c, result["run_id"])
    links = [(r["event_a_id"], r["event_b_id"]) for r in rows if "request_series" in r["matched"]]
    assert sorted(links) == ([] if conflict else [(12, 17), (13, 17), (16, 17)])
