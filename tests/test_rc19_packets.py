import struct
from itertools import islice

import dpkt
import pytest

from core.packet_series import review
from parsers.pcap_parser import _dns
from tests.test_rc18_packets import records
from hashlib import sha256


def test_type25_response_envelope():
    header = struct.pack(">6H", 7, 0x8180, 1, 1, 0, 0)
    question = b"\x05hello\x04test\0" + struct.pack(">HH",25,1)
    answer = b"\xc0\x0c" + struct.pack(">HHIH",25,1,60,4) + bytes(4)
    packet = header+question+answer
    assert _dns(packet).an[0].type == 25
    with pytest.raises(dpkt.UnpackError):
        _dns(packet[:-1])
    assert not _dns(header+question[:-4]+struct.pack(">HH",1,1)+answer)
    assert not _dns(header+question+answer.replace(b"\xc0\x0c", b"\x04test\0"))


def series(n=1000, step=.2, kind="TXT", replies=1000, reuse=False):
    for i in range(n):
        for _, t, action, a,b,m in islice(records(), 2):
            m["domain"] = sha256(str(i%30 if reuse else i).encode()).hexdigest()[:28]+".example.test"
            m["qtype"] = kind
            m["packet"] += i*2
            if action == "dns_response":
                if i>=replies:
                    continue
                m["candidate_query_packet"] += i*2
            yield m["packet"], t+i*step, action, a, b, m


@pytest.mark.parametrize("opts", [{}, {"kind":"A"}, {"step":.01}, {"n":999}, {"replies":930}, {"reuse":True}])
def test_shorter_names_require_sustained_distinct_confirmed_txt(opts):
    assert bool(review(series(**opts))["candidates"]) == (not opts)
