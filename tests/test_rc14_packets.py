from tools.packet_reference import witnesses

PEER, TUNNEL, WEB = "192.0.2.1", "10.0.0.1", "10.0.0.2"


def test_packet_agreement_requires_unique_matching_bytes_sequence_and_time():
    key = (2000, 443, 12, b"hash")
    origin = (4., TUNNEL, WEB, "tcp", key)
    sensor = (4.01, "gateway", WEB, "tcp", key)
    assert witnesses([origin], [sensor], PEER, TUNNEL, WEB)[0] == {(4, "gateway")}
    for other in [(4.2, *sensor[1:]), (*sensor[:4], (*key[:3], b"different")),
                  (*sensor[:4], (*key[:2], 13, b"hash")), (4.01, "gateway", "different", "tcp", key)]:
        assert not witnesses([origin], [other], PEER, TUNNEL, WEB)[0]
    assert not witnesses([origin, (4.02, *origin[1:])], [sensor], PEER, TUNNEL, WEB)[0]


def test_public_path_and_reverse_name_checked_independently():
    key = (2100, 25, 2, b"hash")
    origin = (4., PEER, "public", "tcp", key)
    server = (4.01, PEER, "internal", "tcp", key)
    query = (4.09, "internal", "resolver", "dns", ("1.2.0.192.in-addr.arpa", 12))
    web, public, dns = witnesses([origin], [server, query, (4.06, "other", "resolver", "dns", ("wrong", 12))],
                                 PEER, TUNNEL, WEB)
    assert not web and public == {(4, "internal")}
    assert sum(dns.values()) == 1


def test_evidence_coverage_works_without_activity_labels(build_db):
    from collections import Counter
    from datetime import datetime, timedelta, timezone
    from core.correlation import run_correlation
    from tools.packet_reference import evaluate

    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    name = "site.example"
    c, inv = build_db([(t, "apache", "http_request", WEB, None, {}),
                       (t+timedelta(seconds=1), "dns", "dns_query", WEB, None, dict(domain=name, qtype="A"))])
    c.execute("UPDATE evidence_files SET filename=?", (name+"-access.log",))
    c.commit()
    rid = run_correlation(c, inv)["run_id"]
    tick = int(t.timestamp())
    key = tick+1, WEB, name, 1

    def check(n):
        evidence = {(tick, WEB)}, set(), Counter({key: n})
        return evaluate(c, inv, tick, tick+2, PEER, WEB, name, evidence, [rid])

    report = check(1)
    assert report["reference"] == 0
    assert report["runs"][rid]["covered_web_events"] == report["runs"][rid]["covered_dns_events"] == 1
    assert check(2)["runs"][rid]["covered_dns_events"] == 0
