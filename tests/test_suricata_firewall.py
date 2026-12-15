from parsers.firewall_parser import FirewallParser
from parsers.suricata_parser import SuricataParser

ALERT = ('{"timestamp":"2022-01-18T12:17:20.123456+0000","flow_id":1,"event_type":"alert",'
         '"src_ip":"172.17.130.196","src_port":40000,"dest_ip":"10.35.35.206","dest_port":80,"proto":"TCP",'
         '"alert":{"action":"allowed","signature_id":2001219,"severity":2,"category":"Scan",'
         '"signature":"ET SCAN Potential SSH Scan"}}')
STATS = '{"timestamp":"2022-01-14T11:20:40.823015+0000","event_type":"stats","stats":{"uptime":27}}'
FW = ("Oct 12 10:04:00 gw kernel: [1234.5] IPTABLES-DROP: IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 "
      "LEN=60 PROTO=TCP SPT=40022 DPT=22")


def test_suricata_alert_and_skips_other_events():
    ev = SuricataParser().parse_line(ALERT, "eve.json", 5)
    assert ev.event_type == "ids_alert"
    assert ev.source_ip == "172.17.130.196" and ev.destination_ip == "10.35.35.206"
    assert ev.timestamp.isoformat() == "2022-01-18T12:17:20.123456+00:00"
    assert ev.extra["signature_id"] == 2001219
    assert ev.raw_evidence == ALERT
    assert SuricataParser().parse_line(STATS, "eve.json", 1) is None


def test_firewall_drop_line():
    ev = FirewallParser(year=2026).parse_line(FW, "fw.log", 3)
    assert ev.event_type == "fw_block"
    assert ev.source_ip == "203.0.113.9" and ev.destination_ip == "10.0.0.5"
    assert ev.extra["dst_port"] == 22
    assert FirewallParser(year=2026).parse_line("not a firewall line", "fw.log", 4) is None


def test_eve_flow():
    import json
    data = json.loads(ALERT)
    del data["alert"]
    data.update(event_type="flow", flow={"bytes_toserver": 10, "bytes_toclient": 5, "pkts_toserver": 2})
    event = SuricataParser().parse_line(json.dumps(data), "eve.json", 1)
    assert event.event_type == "flow" and event.extra["bytes"] == 15
    assert event.extra["flow_id"] == 1 and event.extra["src_port"] == 40000
    assert "packets" not in event.extra and "signature" not in event.extra
