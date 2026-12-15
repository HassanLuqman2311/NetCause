"""Bounded in-order HTTP header collection. Never fill gaps or infer missing bytes."""
import struct
from collections import OrderedDict

HTTP_PREFIXES = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ",
                 b"HTTP/1.0 ", b"HTTP/1.1 ")


class Headers:
    def __init__(self):
        self.partial = OrderedDict()

    def feed(self, direction, seq, data, packet, ts):
        next_position = (seq + len(data)) % 2**32
        saved = self.partial.pop(direction, None)
        first = packet
        if saved:
            next_seq, previous, first, when = saved
            if next_seq == seq and 0 <= ts - when <= 30:
                data = previous + data
            else:
                first = packet
        if not data or not any(data.startswith(p) or p.startswith(data) for p in HTTP_PREFIXES):
            return None
        if b"\r\n\r\n" in data:
            return first, data
        if len(data) <= 16384:
            if len(self.partial) >= 1024:
                self.partial.popitem(last=False)
            self.partial[direction] = (next_position, data, first, ts)
        return None


def hello(data):
    """Only report a complete ClientHello or ServerHello inside a single TLS record."""
    if len(data) < 43 or data[:2] != b"\x16\x03" or data[5] not in (1, 2):
        return None
    record = int.from_bytes(data[3:5], "big")
    size = int.from_bytes(data[6:9], "big")
    if size < 34 or size + 4 > record or len(data) < 5 + record:
        return None
    import dpkt
    try:
        parsed = dpkt.ssl.TLSHandshake(data[5:5 + record])
        if not isinstance(parsed.data, (dpkt.ssl.TLSClientHello, dpkt.ssl.TLSServerHello)):
            return None
    except (dpkt.Error, ValueError, IndexError, TypeError, struct.error, KeyError):
        return None
    return {"kind": "ClientHello" if data[5] == 1 else "ServerHello",
            "record_version": data[1:3].hex(), "legacy_version": data[9:11].hex()}
