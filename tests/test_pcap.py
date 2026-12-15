import socket

import dpkt

from core.importer import import_evidence_file
from database import db
from parsers import detect_source_type
from parsers.pcap_parser import PcapParser, is_pcap


def frame(src, dst, l4):
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=l4.__class__ is dpkt.tcp.TCP and 6 or 17, data=l4)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(dst=b"\x00" * 6, src=b"\x01" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def udp(sport, dport, payload):
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    u.ulen = len(u)
    return u


def make_pcap(path):
    dns = bytes(dpkt.dns.DNS(id=1, qd=[dpkt.dns.DNS.Q(name="example.test", type=dpkt.dns.DNS_A)]))
    http = b"GET /admin HTTP/1.1\r\nHost: example.test\r\nUser-Agent: curl/8\r\n\r\n"
    arp = bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_ARP, data=b"\x00" * 28))
    with open(path, "wb") as fh:
        w = dpkt.pcap.Writer(fh)
        w.writepkt(frame("10.0.0.5", "10.0.0.9", dpkt.tcp.TCP(sport=40000, dport=80, seq=0, flags=dpkt.tcp.TH_SYN)), ts=1665568000.0)
        w.writepkt(frame("10.0.0.5", "10.0.0.9", dpkt.tcp.TCP(sport=40000, dport=80, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                                                              seq=1, data=http)), ts=1665568001.5)
        w.writepkt(frame("10.0.0.5", "10.0.0.2", udp(51000, 53, dns)), ts=1665568002.0)
        w.writepkt(arp, ts=1665568003.0)


def parse(tmp_path):
    p = tmp_path / "c.pcap"
    make_pcap(p)
    parser = PcapParser()
    return p, parser, list(parser.parse_file(p))


def test_detects_pcap_by_magic(tmp_path):
    p = tmp_path / "c.pcap"
    make_pcap(p)
    assert is_pcap(p) and detect_source_type(p) == "pcap"
    txt = tmp_path / "t.log"
    txt.write_text("hello\n")
    assert not is_pcap(txt)


def test_flow_dns_and_http_events(tmp_path):
    _, parser, events = parse(tmp_path)
    by = {}
    for e in events:
        by.setdefault(e.event_type, []).append(e)
    assert sorted(by) == ["dns_query", "flow", "http_request"] and len(events) == 4
    dns = by["dns_query"][0]
    assert dns.extra["domain"] == "example.test" and dns.source_ip == "10.0.0.5" and dns.destination_ip == "10.0.0.2"
    http = by["http_request"][0]
    assert http.extra["url"] == "/admin" and http.extra["host"] == "example.test" and http.destination_ip == "10.0.0.9"
    tcp = next(e for e in by["flow"] if e.extra["proto"] == "TCP")
    assert tcp.extra["packets"] == 2 and tcp.extra["initiator_certain"] is True and "SYN" in tcp.extra["tcp_flags"]
    assert tcp.source_ip == "10.0.0.5" and tcp.extra["dst_port"] == 80
    assert dns.timestamp.isoformat() == "2022-10-12T09:46:42+00:00" and dns.tz_assumed is False
    assert parser.stats["lines"] == 4 and parser.stats["unrecognized"] == 1       # the ARP frame


def test_source_lines_are_unique_and_keep_packet_number(tmp_path):
    _, _, events = parse(tmp_path)
    assert len({e.source_line for e in events}) == len(events)
    assert all(e.source_line // 10 == e.extra["packet"] for e in events)


def test_import_pipeline_stores_pcap_events(tmp_path):
    p, _, _ = parse(tmp_path)
    conn = db.connect(tmp_path / "t.db")
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "T")
    r = import_evidence_file(conn, inv, p)
    assert r["status"] == "imported" and r["source_type"] == "pcap" and r["events"] == 4
    assert import_evidence_file(conn, inv, p)["status"] == "skipped_duplicate"
    assert {x["source_type"] for x in db.fetch_events(conn, inv)} == {"pcap"}


def test_response_and_bidirectional_counts(tmp_path):
    path = tmp_path / "response.pcap"
    q = dpkt.dns.DNS.Q(name="example.test")
    a, b = "192.0.2.1", "192.0.2.2"
    with path.open("wb") as fh:
        w = dpkt.pcap.Writer(fh)
        w.writepkt(frame(a,b,udp(1234,53,bytes(dpkt.dns.DNS(id=9,qd=[q])))), ts=100)
        w.writepkt(frame(b,a,udp(53,1234,bytes(dpkt.dns.DNS(id=9,qr=1,qd=[q])))), ts=101)
        w.writepkt(frame(b,a,dpkt.tcp.TCP(sport=80,dport=1234,data=b"HTTP/1.1 200 OK\r\n\r\n")),ts=102)
    events = list(PcapParser().parse_file(path))
    by = {e.event_type:e.extra for e in events}
    assert by["dns_response"]["candidate_query_packet"] == 1
    assert by["http_response"]["status"] == 200 and by["http_response"]["transfer_complete"] is None
    flow = next(e.extra for e in events if e.event_type=="flow" and e.extra["proto"]=="UDP")
    assert flow["reverse_packets"] == 1 and flow["bytes"] == flow["forward_bytes"] + flow["reverse_bytes"]


def test_zeek_json(tmp_path):
    import json
    from parsers.zeek_parser import ZeekParser
    base = {"ts":1234567890.125, "uid":"C1","id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2"}
    path = tmp_path / "zeek.log"
    path.write_text("\n".join(json.dumps(dict(base,**d)) for d in [
        dict(method="GET",uri="/test"), dict(query="example.test",qtype=1),dict(proto="tcp",conn_state="SF")])
        + "\n{}\ninvalid")
    assert detect_source_type(path) == "zeek"
    parser = ZeekParser()
    assert [e.event_type for e in parser.parse_file(path)] == ["http_request","dns_query","flow"]
    assert parser.stats["unrecognized"] == 2


def test_zeek_analysis(tmp_path):
    from core.shared import answerability
    from core.timestats import timestamp_stats
    from core.visibility import visibility_report
    p = tmp_path / "query.json"
    p.write_text('{"ts":1234567890,"uid":"C","id.orig_h":"192.0.2.1","id.resp_h":"192.0.2.2","query":"example.test","qtype":1}')
    c = db.connect(tmp_path / "case.db")
    db.init_db(c)
    inv = db.get_or_create_investigation(c,"T")
    assert import_evidence_file(c, inv, p)["events"] == 1
    result = answerability(c, inv)
    q = next(q for q in result["questions"] if q["id"] == "Q-DOMAIN")
    assert q["status"] == "Supported" and q["answered_from"] == ["zeek"]
    assert timestamp_stats(c, inv)["inherent_utc"] == 1
    assert visibility_report(c, inv)["profiles"]["zeek"]["events"] == 1
    c.close()


def test_bounded_headers_and_hello(tmp_path):
    from parsers.stream_headers import Headers, hello
    h = Headers()
    assert not h.feed("a",1,b"GET /",1,1)
    assert not h.feed("a",99,b" HTTP/1.1\r\n\r\n",2,2)
    assert not h.feed("a",1,b"GET /",3,3)
    assert not h.feed("b",6,b" HTTP/1.1\r\n\r\n",4,4)
    assert not h.feed("a",6,b" HTTP/1.1\r\n\r\n",5,60)
    data = b"\x03\x03"+bytes(32)+b"\x00\x00\x02\x00\x2f\x01\x00"
    record = b"\x01"+len(data).to_bytes(3,"big")+data
    tls = b"\x16\x03\x01"+len(record).to_bytes(2,"big")+record
    assert hello(tls)["kind"]=="ClientHello" and hello(tls[:-1]) is None
    path = tmp_path / "stream.pcap"
    with path.open("wb") as fh:
        w = dpkt.pcap.Writer(fh)
        seq = 40
        for i, chunk in enumerate([b"GET /demo", b" HTTP/1.1\r\nHost: test.example\r\n",b"\r\n"]):
            w.writepkt(frame("192.0.2.1","192.0.2.2",dpkt.tcp.TCP(
                sport=1988,dport=80,seq=seq,flags=dpkt.tcp.TH_ACK,data=chunk)), ts=123+i)
            seq += len(chunk)
    req = next(e for e in PcapParser().parse_file(path) if e.event_type=="http_request")
    assert req.extra["first_packet"]==1 and req.extra["packet"]==3 and req.extra["url"]=="/demo"


def test_sequence_windows():
    from parsers.stream_headers import Headers
    h = Headers()
    a, b = b"GET /", b" HTTP/1.1\r\n\r\n"
    assert not h.messages("a", 2, b, 1, 1)
    assert not h.messages("a", 2, b, 2, 2)
    assert h.messages("a", 2**32-3, a, 3, 3) == [([3, 1], a+b)]
    assert not h.messages("a", 2**32-3, a+b, 4, 4)
    assert not h.messages("b", 1, a, 1, 1)
    assert not h.messages("b", 4, b"xx"+b, 2, 2)
    assert h.conflicts == 1 and not h.messages("b", 6, b, 3, 3)
    body = b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n"
    assert h.messages("c", 0, body, 1, 1) == [([1], body)]
    assert h.messages("c", len(body), a+a+b+a+b, 2, 2) == [([2], a+b)]*2
    record = b"\x16\x03\x01\x00\x04test"
    assert not h.messages("d", 10, record[:3], 1, 1)
    assert h.messages("d", 13, record[3:], 2, 2) == [([1, 2], record)]


def test_syn_gap_and_pipelined_post(tmp_path):
    path = tmp_path / "multiple.pcap"
    a = b"POST /one HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nabc"
    b = b"GET /two HTTP/1.1\r\n\r\n"
    with path.open("wb") as fh:
        w = dpkt.pcap.Writer(fh)
        for i, (seq, data) in enumerate([(99,b""), (100+len(a),b), (100,a)]):
            w.writepkt(frame("192.0.2.1","192.0.2.2",dpkt.tcp.TCP(
                sport=1988,dport=80,seq=seq,flags=dpkt.tcp.TH_ACK if i else dpkt.tcp.TH_SYN,data=data)), ts=123+i)
    events = [e for e in PcapParser().parse_file(path) if e.event_type == "http_request"]
    assert [e.extra["url"] for e in events] == ["/one","/two"]
    assert events[0].extra["host"] == "test"
    assert events[1].extra["segment_packets"] == [2]
    assert len({e.source_line for e in events}) == 2
