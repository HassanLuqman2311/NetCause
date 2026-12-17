"""Packet capture parser (pcap and pcapng) built on dpkt.

Emits flow, DNS and HTTP events, not one event per packet.
Limits: bounded sequence-aware HTTP headers and complete single-record TLS hellos only.
DNS over UDP only; IP fragments after the first are not decoded; encrypted payloads are unreadable.
"""
import socket
from struct import unpack_from
from io import BytesIO
from parsers.stream_headers import Headers, hello
from datetime import datetime, timezone

import dpkt

from core.schema import NormalizedEvent
from parsers.base import BaseParser, guess_host_from_path

MAGICS = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}
MAX_FLOWS = 300_000
SLOT_FLOW, SLOT_DNS, SLOT_HTTP = 0, 1, 2


def is_pcap(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(4) in MAGICS
    except OSError:
        return False


def _addr(raw):
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


def _decode(buf, linktype):
    if linktype == 1:
        # Plain Ethernet II carries the IP datagram at a fixed offset. Leave
        # VLAN tags, encapsulation and unusual link headers to the full decoder.
        kind = buf[12:14]
        if kind == b"\x08\x00":
            return dpkt.ip.IP(buf[14:])
        if kind == b"\x86\xdd":
            return dpkt.ip6.IP6(buf[14:])
        ip = dpkt.ethernet.Ethernet(buf).data
    elif linktype == 113:
        ip = dpkt.sll.SLL(buf).data
    elif linktype in (101, 12, 14):
        ip = dpkt.ip.IP(buf) if (buf[0] >> 4) == 4 else dpkt.ip6.IP6(buf)
    else:
        return None
    return ip if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) else None


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="microseconds")


class _DNS(dpkt.dns.DNS):
    """Recognize bounded KEY and private-use envelopes without interpreting their data."""
    class RR(dpkt.dns.DNS.RR):
        def unpack_rdata(self, buf, off):
            if self.type == 25 or 65280 <= self.type < 65535:
                minimum = 4 if self.type == 25 else 1
                if len(self.rdata) != self.rlen or self.rlen < minimum:
                    raise dpkt.UnpackError("Incomplete opaque record")
                if self.type != 25:
                    # dpkt passes the original message to each RR decoder.
                    # Private records are supported only as a single direct answer.
                    if buf[4:8] != b"\x00\x01\x00\x01" or not buf[2] & 0x80:
                        raise dpkt.UnpackError("Unexpected private record")
                    _, offset = dpkt.dns.unpack_name(buf, 12)
                    if int.from_bytes(buf[offset:offset+2], "big") != self.type:
                        raise dpkt.UnpackError("Unrelated private record")
                return
            super().unpack_rdata(buf, off)


def _dns(data):
    record = _DNS(data)
    private = record.qd and 65280 <= record.qd[0].type < 65535
    if private and (len(record.qd) != 1 or record.qd[0].cls != 1 or record.tc
                    or record.opcode or record.rcode or len(record.an) != record.qr):
        return None
    if record.qr and (private or (record.an and record.an[0].type == 25)
                      or (len(record.an) > 1 and any(rr.type == 25 for rr in record.an[1:]))):
        if (record.tc or record.rcode or record.opcode or len(record.qd) != 1
                or len(record.an) != 1 or record.qd[0].type != record.an[0].type
                or record.qd[0].cls != 1 or record.an[0].cls != 1
                or record.qd[0].name.casefold() != record.an[0].name.casefold()
                or any(len(rr.rdata) != rr.rlen or rr.type >= 65280 for rr in record.ns + record.ar)):
            return None
    return record


def _opaque_answer(data):
    """Accept only complete non-text answers to a readable Internet question.

    No addresses or names are extracted from opaque RDATA. Reject compression
    in the payload and require each owner to point to the original question.
    """
    ident, flags, qd, count, ns, ar = unpack_from(">6H", data)
    if flags & 0xfa0f != 0x8000 or qd != 1 or ns or ar or not 1 <= count <= 8:
        return
    name, pos = dpkt.dns.unpack_name(data, 12)
    kind, cls = unpack_from(">HH", data, pos)
    if not name or cls != 1 or kind not in (1, 5, 15, 16, 33) or (kind in (1, 5) and count != 1):
        return
    pos += 4
    for _ in range(count):
        owner, rr, cls, _, size = unpack_from(">HHHIH", data, pos)
        if owner != 0xc00c or cls != 1 or rr != (5 if kind == 1 else kind):
            return
        pos += 12
        end = pos + size
        if not size or end > len(data):
            return
        if rr == 16:
            while pos < end:
                pos += 1 + data[pos]
        else:
            pos += 2 if rr == 15 else 6 if rr == 33 else 0
            if not 2 < end-pos <= 255:
                return
            while pos < end and 0 < data[pos] <= 63:
                pos += 1 + data[pos]
            if pos != end-1 or data[pos] != 0:
                return
            pos += 1
        if pos != end:
            return
    if pos == len(data):
        return ident, name, kind, True, (), 0, True


def _message(data):
    # Fast path for one ordinary question with no additional sections.
    if data[2:4] in (b"\x00\x00", b"\x01\x00") and data[4:12] == b"\x00\x01"+bytes(6):
        name, pos = dpkt.dns.unpack_name(data, 12)
        kind, cls = unpack_from(">HH", data, pos)
        if cls == 1 and pos+4 == len(data):
            return int.from_bytes(data[:2], "big"), name, kind, False, (), 0, False
    try:
        dns = _dns(data)
    except UnicodeDecodeError:
        return _opaque_answer(data)
    if dns is not None and dns.qd:
        q = dns.qd[0]
        return dns.id, q.name, q.type, dns.qr, dns.an, dns.rcode, False


class PcapParser(BaseParser):
    source_type = "pcap"

    def parse_line(self, line, source_file, line_no):
        return None                                   # binary format: handled in parse_file

    def _event(self, ts, etype, desc, src, dst, packet, slot, raw, extra, source_file, stamp=None):
        extra = dict(extra, packet=packet, ts_epoch=repr(float(ts)))
        if "src_port" not in extra:
            p, sp, dp = self._ep
            extra.update(proto=p, src_port=sp, dst_port=dp)
        return NormalizedEvent(
            timestamp=stamp or datetime.fromtimestamp(ts, timezone.utc), source_type=self.source_type, event_type=etype,
            description=desc[:200], raw_evidence=raw, source_file=source_file, source_line=packet * 10 + slot,
            source_ip=src, destination_ip=dst, host=self.path_host, tz_assumed=False, extra=extra)

    def parse_file(self, path, *, packet_limit=None):
        self.reset_stats()
        self.path_host = guess_host_from_path(path)
        source_file = str(path)
        flows, skipped_flows = {}, 0
        pending = {}
        addresses = {}
        headers = Headers()
        packet = 0
        with open(path, "rb") as fh:
            magic = fh.read(4)
            fh.seek(0)
            reader = dpkt.pcapng.Reader(fh) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fh)
            link = reader.datalink() if hasattr(reader, "datalink") else 1
            try:
                if packet_limit is not None:
                    from itertools import islice
                    reader = islice(reader, packet_limit)
                for ts, buf in reader:
                    packet += 1
                    self.stats["lines"] += 1
                    try:
                        ip = _decode(buf, link)
                    except Exception:
                        ip = None
                    if ip is None:
                        self.stats["unrecognized"] += 1
                        if len(self.unrecognized_samples) < 5:
                            self.unrecognized_samples.append(f"packet {packet}: not an IP packet or unsupported link type {link}")
                        continue
                    src, dst = addresses.get(ip.src), addresses.get(ip.dst)
                    if src is None:
                        src = _addr(ip.src)
                        if len(addresses)<4096:
                            addresses[ip.src] = src
                    if dst is None:
                        dst = _addr(ip.dst)
                        if len(addresses)<4096:
                            addresses[ip.dst] = dst
                    tp = ip.data
                    if isinstance(tp, dpkt.tcp.TCP):
                        proto, sport, dport = "TCP", tp.sport, tp.dport
                    elif isinstance(tp, dpkt.udp.UDP):
                        proto, sport, dport = "UDP", tp.sport, tp.dport
                    elif isinstance(tp, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
                        proto, sport, dport = "ICMP", 0, 0
                    else:
                        self.stats["unrecognized"] += 1
                        continue
                    length = len(buf)
                    self._ep = (proto, sport, dport)
                    # Retain one UTC conversion for the event and its evidence text.
                    if proto == "TCP" or (proto == "UDP" and 53 in (sport, dport) and tp.data):
                        stamp = datetime.fromtimestamp(ts, timezone.utc)
                        head = (f"pcap packet #{packet} {stamp.isoformat(timespec='microseconds')} "
                                f"{proto} {src}:{sport} > {dst}:{dport} len={length}")

                    left, right = (src, sport), (dst, dport)
                    key = (proto, left, right) if left <= right else (proto, right, left)
                    fl = flows.get(key)
                    if fl is None:
                        if len(flows) >= MAX_FLOWS:
                            skipped_flows += 1
                        else:
                            syn_first = proto == "TCP" and bool(tp.flags & dpkt.tcp.TH_SYN) and not tp.flags & dpkt.tcp.TH_ACK
                            fl = flows[key] = {"first": ts, "last": ts, "packet": packet, "src": src, "sport": sport,
                                               "dst": dst, "dport": dport, "proto": proto, "n": 0, "bytes": 0,
                                               "flags": set(), "certain": syn_first, "forward": 0, "forward_bytes": 0}
                    if fl is not None:
                        fl["n"] += 1
                        fl["bytes"] += length
                        fl["last"] = ts
                        if (src, sport) == (fl["src"], fl["sport"]):
                            fl["forward"] += 1
                            fl["forward_bytes"] += length
                        if proto == "TCP":
                            for bit, name in ((dpkt.tcp.TH_SYN, "SYN"), (dpkt.tcp.TH_FIN, "FIN"), (dpkt.tcp.TH_RST, "RST")):
                                if tp.flags & bit:
                                    fl["flags"].add(name)

                    if proto == "UDP" and 53 in (sport, dport) and tp.data:
                        try:
                            message = _message(tp.data)
                        except Exception:
                            message = None
                        if message is not None:
                            ident, name, code, response, records, rcode, opaque = message
                            name = name.lower().rstrip(".")
                            qtype = QTYPES.get(code, str(code))
                            pair = (key, ident, name, qtype)
                            if not response:
                                if len(pending) >= 50000:
                                    pending.pop(next(iter(pending)))
                                pending[pair] = (packet, src, sport, ts)
                                self.stats["parsed"] += 1
                                yield self._event(ts, "dns_query", f"DNS {qtype} query for {name}", src, dst, packet,
                                                  SLOT_DNS, head, {"domain": name, "qtype": qtype, "dns_id": ident}, source_file, stamp)
                            else:
                                query = pending.pop(pair, None)
                                paired = query and query[1:3] == (dst, dport) and 0 <= ts-query[3] <= 60
                                answers = []
                                for rr in records:
                                    if rr.type == 1 and hasattr(rr, "ip"):
                                        answers.append(_addr(rr.ip))
                                    elif rr.type == 28 and hasattr(rr, "ip6"):
                                        answers.append(_addr(rr.ip6))
                                self.stats["parsed"] += 1
                                yield self._event(ts, "dns_response", f"DNS {qtype} response for {name}: "
                                                  f"{', '.join(answers) or 'no address'}", src, dst, packet, SLOT_DNS, head,
                                                  {"domain": name, "qtype": qtype, "answers": answers, "rcode": rcode,
                                                   **({"opaque_answer": True} if opaque else {}),
                                                   "dns_id": ident, "candidate_query_packet": query[0] if paired else None},
                                                  source_file, stamp)
                    if proto != "TCP":
                        continue
                    direction = (src, sport, dst, dport)
                    if tp.flags & dpkt.tcp.TH_SYN:
                        if not tp.flags & dpkt.tcp.TH_ACK:
                            headers.partial.pop((dst, dport, src, sport), None)
                        headers.begin(direction, tp.seq, ts)
                    if tp.flags & dpkt.tcp.TH_RST:
                        headers.partial.pop((dst, dport, src, sport), None)
                    if tp.flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST) and not tp.data:
                        headers.partial.pop(direction, None)
                    if not tp.data:
                        continue
                    messages = headers.messages(direction, tp.seq + bool(tp.flags & dpkt.tcp.TH_SYN),
                                                tp.data, packet, ts)
                    if tp.flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST):
                        headers.partial.pop(direction, None)
                    for index, (packets, payload) in enumerate(messages):
                        first_packet = packets[0]
                        trace = {"segment_packets": packets, "first_packet": first_packet}
                        slot = 3 + index if index else SLOT_HTTP
                        tls = hello(payload)
                        if tls:
                            self.stats["parsed"] += 1
                            yield self._event(ts, "tls_handshake", "TLS " + tls["kind"], src, dst, packet,
                                              slot if index else 3, head, {**trace, **tls}, source_file)
                            continue
                        if payload.startswith((b"HTTP/1.0 ", b"HTTP/1.1 ")):
                            first = payload.split(b"\r\n", 1)[0].split()
                            if len(first) >= 2 and len(first[1]) == 3 and first[1].isdigit():
                                status = int(first[1])
                                self.stats["parsed"] += 1
                                yield self._event(ts, "http_response", f"HTTP response status {status}", src, dst, packet,
                                                  slot, head, {**trace, "status": status, "transfer_complete": None}, source_file)
                        elif payload[:8].startswith(HTTP_METHODS):
                            line, _, fields = payload.partition(b"\r\n")
                            first = line.decode("latin-1", "replace").split()
                            if len(first) < 2:
                                continue
                            method, url = first[:2]
                            try:
                                parsed = dpkt.http.parse_headers(BytesIO(fields))
                                host, agent = parsed.get("host"), parsed.get("user-agent")
                            except (dpkt.Error, ValueError, UnicodeError):
                                host = agent = None
                            if method:
                                self.stats["parsed"] += 1
                                yield self._event(ts, "http_request", f"HTTP {method} {url} to {host or dst}", src, dst, packet,
                                                  slot, head, {**trace, "method": method, "url": url, "host": host,
                                                                    "user_agent": agent, "dest_port": dport}, source_file)
            except Exception as exc:                  # truncated or damaged capture: keep what was read
                if len(self.unrecognized_samples) < 5:
                    self.unrecognized_samples.append(f"capture ended early after packet {packet}: {type(exc).__name__}: {exc}")

        self.stats.update(tcp_conflicts=headers.conflicts, tcp_limits=headers.evictions)
        if headers.conflicts or headers.evictions:
            self.unrecognized_samples.append(
                f"TCP reconstruction conflicts {headers.conflicts}, limits reached {headers.evictions}")
        for fl in flows.values():
            dur = fl["last"] - fl["first"]
            extra = {"proto": fl["proto"], "src_port": fl["sport"], "dst_port": fl["dport"], "dest_port": fl["dport"],
                     "packets": fl["n"], "bytes": fl["bytes"], "duration_s": round(dur, 6), "tcp_flags": sorted(fl["flags"]),
                     "initiator_certain": fl["certain"], "forward_packets": fl["forward"],
                     "reverse_packets": fl["n"] - fl["forward"], "forward_bytes": fl["forward_bytes"],
                     "reverse_bytes": fl["bytes"] - fl["forward_bytes"]}
            raw = (f"pcap flow, first packet #{fl['packet']} {_iso(fl['first'])} {fl['proto']} "
                   f"{fl['src']}:{fl['sport']} > {fl['dst']}:{fl['dport']} packets={fl['n']} bytes={fl['bytes']}")
            self.stats["parsed"] += 1
            yield self._event(fl["first"], "flow", f"{fl['proto']} flow {fl['src']}:{fl['sport']} -> {fl['dst']}:{fl['dport']}, "
                              f"{fl['n']} packets, {fl['bytes']} bytes", fl["src"], fl["dst"], fl["packet"], SLOT_FLOW,
                              raw, extra, source_file)
        if skipped_flows:
            self.unrecognized_samples.append(f"{skipped_flows} packets belonged to flows beyond the {MAX_FLOWS} flow limit and "
                                             "were not tracked as flows (DNS and HTTP events are unaffected).")
