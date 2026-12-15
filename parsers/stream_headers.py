"""Bounded TCP sequence reconstruction. Never fill gaps or infer missing bytes."""
import struct
from collections import OrderedDict

HTTP_PREFIXES = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ",
                 b"HTTP/1.0 ", b"HTTP/1.1 ")


class Headers:
    """One bounded sequence window per direction. Positions are relative to base."""
    def __init__(self):
        self.partial = OrderedDict()
        self.conflicts = self.evictions = 0

    def begin(self, direction, seq, ts):
        self.partial.pop(direction, None)
        if len(self.partial) >= 512:
            self.partial.popitem(last=False)
            self.evictions += 1
        self.partial[direction] = (ts, (seq+1) % 2**32, 0, [])

    def feed(self, *args):
        messages = self.messages(*args)
        if messages:
            packets, payload = messages[0]
            return packets[0], payload

    def messages(self, direction, seq, data, packet, ts):
        state = self.partial.pop(direction, None)
        if not state or not 0 <= ts - state[0] <= 30:
            state = (ts, seq, None, [])
        _, base, cursor, spans = state
        if len(self.partial) >= 512:
            self.partial.popitem(last=False)
            self.evictions += 1
        self.partial[direction] = (ts, base, cursor, spans)
        if spans is None:  # conflicting or unsupported framing
            return []
        start = (seq - base + 2**31) % 2**32 - 2**31
        if cursor is not None and start < cursor:
            data = data[cursor-start:]
            start = cursor
        if not data:
            return []
        end = start + len(data)
        for pos, chunk, _ in spans:
            left, right = max(start, pos), min(end, pos + len(chunk))
            if left < right and data[left-start:right-start] != chunk[left-pos:right-pos]:
                self.conflicts += 1
                self.partial[direction] = (ts, base, None, None)
                return []
            if pos <= start and end <= pos + len(chunk):
                return []
        spans.append((start, data, packet))
        spans.sort(key=lambda item: item[0])
        if len(spans) > 128 or sum(len(chunk) for _, chunk, _ in spans) > 65536:
            self.evictions += 1
            self.partial[direction] = (ts, base, None, None)
            return []
        origin = spans[0][0] if cursor is None else cursor
        buf = bytearray()
        provenance = []
        for pos, chunk, number in spans:
            offset = origin + len(buf) - pos
            if offset < 0:
                break
            if offset < len(chunk):
                provenance.append((len(buf), len(buf)+len(chunk)-offset, number))
                buf.extend(chunk[offset:])
        result = []
        at = 0
        while at < len(buf):
            if buf.startswith(b"\x16\x03", at) and len(buf)-at >= 5:
                stop = at + 5 + int.from_bytes(buf[at+3:at+5], "big")
                if stop > len(buf):
                    break
                following = stop
            elif buf.startswith(HTTP_PREFIXES, at):
                stop = buf.find(b"\r\n\r\n", at)
                if stop < 0 or stop-at > 16384:
                    break
                stop += 4
                fields = [line.partition(b":") for line in buf[at:stop-4].lower().split(b"\r\n")[1:]]
                lengths = [v.strip() for k, _, v in fields if k.strip() == b"content-length"]
                ambiguous = (any(k.strip() == b"transfer-encoding" or not sep for k, sep, v in fields)
                             or len(lengths) > 1 or (not lengths and buf.startswith(b"HTTP/", at))
                             or (lengths and (not lengths[0].isdigit() or len(lengths[0]) > 9)))
                following = None if ambiguous else stop + (int(lengths[0]) if lengths else 0)
            else:
                break
            packets = [n for a, b, n in provenance if a < stop and b > at]
            if len(result) == 7:  # reserve packet slots 0-3 for traditional event types
                self.evictions += 1
                break
            result.append((packets, bytes(buf[at:stop])))
            if following is None:
                self.partial[direction] = (ts, base, None, None)
                return result
            at = following
        if at:
            consumed = origin + at
            rest = [(max(0, pos-consumed), chunk[max(0, consumed-pos):], n)
                    for pos, chunk, n in spans if pos+len(chunk) > consumed]
            self.partial[direction] = (ts, (base+consumed) % 2**32, 0, rest)
        return result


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
