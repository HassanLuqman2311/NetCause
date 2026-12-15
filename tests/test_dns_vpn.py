from parsers.dns_parser import DnsParser
from parsers.vpn_parser import VpnParser


def test_dnsmasq_query():
    line = "Oct 12 10:02:10 dns dnsmasq[411]: query[A] example.test from 10.10.5.20"
    ev = DnsParser(year=2026).parse_line(line, "dns.log", 1)
    assert ev.event_type == "dns_query"
    assert ev.source_ip == "10.10.5.20"
    assert ev.extra["domain"] == "example.test"
    assert ev.timestamp.isoformat() == "2026-10-12T10:02:10+00:00"


def test_bind_query():
    line = ("12-Oct-2026 10:02:10.123 queries: info: client @0x7f1 10.10.5.20#53124 "
            "(example.test): query: example.test IN A + (10.0.0.1)")
    ev = DnsParser().parse_line(line, "queries.log", 1)
    assert ev.source_ip == "10.10.5.20"
    assert ev.extra["domain"] == "example.test"
    assert ev.extra["qtype"] == "A"
    assert ev.timestamp.isoformat() == "2026-10-12T10:02:10.123000+00:00"


def test_vpn_connect():
    line = "Mon Oct 12 10:00:02 2026 john/10.10.5.20:51234 Peer Connection Initiated with [AF_INET]10.10.5.20:51234"
    ev = VpnParser().parse_line(line, "openvpn.log", 1)
    assert ev.event_type == "vpn_connect"
    assert ev.username == "john"
    assert ev.source_ip == "10.10.5.20"
    assert ev.timestamp.isoformat() == "2026-10-12T10:00:02+00:00"


def test_vpn_disconnect():
    line = "Mon Oct 12 10:30:00 2026 john/10.10.5.20:51234 SIGTERM[soft,remote-exit] received, client-instance exiting"
    ev = VpnParser().parse_line(line, "openvpn.log", 3)
    assert ev.event_type == "vpn_disconnect"
    assert ev.username == "john"
def test_vpn_ait_format_connect_and_noise():
    ok = "2022-01-15 00:41:40 hwarren/192.168.129.254:41251 Peer Connection Initiated with [AF_INET]192.168.129.254:41251"
    ev = VpnParser().parse_line(ok, "openvpn.log", 10)
    assert ev.event_type == "vpn_connect"
    assert ev.username == "hwarren"
    assert ev.source_ip == "192.168.129.254"
    assert ev.timestamp.isoformat() == "2022-01-15T00:41:40+00:00"

    noise = "2022-01-15 00:41:37 hwarren/192.168.129.254:41251 VERIFY KU OK"
    assert VpnParser().parse_line(noise, "openvpn.log", 3) is None
def test_vpn_real_ait_peer_connection():
    line = "2022-01-15 06:26:40 192.168.130.84:58873 [dmorgan] Peer Connection Initiated with [AF_INET]192.168.130.84:58873"
    ev = VpnParser().parse_line(line, "openvpn.log", 1)
    assert ev.event_type == "vpn_connect"
    assert ev.username == "dmorgan"
    assert ev.source_ip == "192.168.130.84"


def test_vpn_learn_assigns_vpn_ip():
    line = "2022-01-15 06:26:40 dmorgan/192.168.130.84:58873 MULTI: Learn: 10.9.0.6 -> dmorgan/192.168.130.84:58873"
    ev = VpnParser().parse_line(line, "openvpn.log", 3)
    assert ev.event_type == "vpn_address_assigned"
    assert ev.extra["vpn_ip"] == "10.9.0.6"
