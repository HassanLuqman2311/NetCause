import struct

import dpkt
import pytest

from parsers.pcap_parser import _dns


def message(qtype=65399, flags=0x8180, cls=1, owner=b"\xc0\x0c", length=2, answer=None):
    header = struct.pack(">6H", 13, flags, 1, 1, 0, 0)
    question = b"\x05hello\x04test\0" + struct.pack(">HH", qtype, 1)
    return header + question + owner + struct.pack(">HHIH", answer or qtype, cls, 60, length) + bytes(2)


@pytest.mark.parametrize("kind", [65280, 65399, 65534])
def test_private_envelope(kind):
    packet = _dns(message(kind))
    assert packet.qd[0].type == packet.an[0].type == kind
    assert not hasattr(packet.an[0], "ip")


@pytest.mark.parametrize("changes", [dict(cls=2), dict(flags=0x8380), dict(flags=0x8183),
                                     dict(owner=b"\x04test\0"), dict(answer=65398), dict(qtype=1, answer=65399),
                                     dict(length=3), dict(length=0), dict(qtype=65535)])
def test_invalid_private_envelope(changes):
    try:
        result = _dns(message(**changes))
    except dpkt.UnpackError:
        return
    assert result is None

@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize("tagged", [True, False])
def test_ip_datagram_matches_full_ethernet_decoder(family, tagged):
    from parsers.pcap_parser import _decode

    payload = dpkt.udp.UDP(sport=12345, dport=53, data=b"data", ulen=12)
    packet = (dpkt.ip.IP(p=17, data=payload) if family == 4 else
              dpkt.ip6.IP6(nxt=17, plen=12, data=payload))
    kind = 0x0800 if family == 4 else 0x86dd
    buf = bytes(12) + (bytes.fromhex("81000001") if tagged else b"") + struct.pack(">H", kind) + bytes(packet)
    reference = dpkt.ethernet.Ethernet(buf).data
    actual = _decode(buf, 1)
    assert type(actual) is type(reference)
    assert bytes(actual) == bytes(reference) and actual.data.dport == 53
