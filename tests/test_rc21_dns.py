import struct
from hashlib import sha256

import dpkt
import pytest

from core.packet_series import review
from parsers.pcap_parser import _message
from tests.test_rc19_packets import series


def test_opaque_answer_checks_section_boundaries():
    question = b"\x04test\x07example\0" + struct.pack(">HH", 5, 1)
    header = struct.pack(">6H", 8, 0x8400, 1, 1, 0, 0)
    answer = struct.pack(">HHHIH", 0xc00c, 5, 1, 1, 4) + b"\x02\xff\xfe\0"
    data = header + question + answer
    assert _message(data) == (8, "test.example", 5, True, (), 0, True)
    for invalid in (data[:-1], data+b"x", data[:-1]+b"x", header+question+answer.replace(b"\x00\x05", b"\x00\x0f"),
                    header[:2]+b"\x86\x00"+data[4:]):
        try:
            assert not _message(invalid)
        except dpkt.UnpackError:
            pass
    query = struct.pack(">6H", 8, 0x0100, 1, 0, 0, 0) + question
    assert _message(query) == (8, "test.example", 5, False, (), 0, False)


@pytest.mark.parametrize("fault", ["", "ordinary", "short", "repeated", "few", "mixed"])
def test_compact_requires_independent_replies(fault):
    def events():
        for eid, ts, action, src, dst, meta in series(n=300, step=.1 if fault=="short" else 1,
                                                      replies=100 if fault=="few" else 300):
            key = (eid-1)//2 if fault != "repeated" else (eid-1)//20
            meta["domain"] = sha256(str(key).encode()).hexdigest()[:12]+".example.test"
            meta["qtype"] = "A" if fault=="ordinary" or fault=="mixed" and eid>200 else "CNAME"
            yield eid, ts, action, src, dst, meta
    assert bool(review(events())["candidates"]) == (not fault)
