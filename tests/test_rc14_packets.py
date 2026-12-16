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
