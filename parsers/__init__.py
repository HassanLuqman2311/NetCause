from core.config import DEFAULT_SYSLOG_YEAR
from parsers.openstack_parser import OpenStackParser
from parsers.apache_parser import ApacheParser
from parsers.auth_parser import AuthParser
from parsers.base import open_text
from parsers.dns_parser import DnsParser
from parsers.firewall_parser import FirewallParser
from parsers.pcap_parser import PcapParser, is_pcap
from parsers.suricata_parser import SuricataParser
from parsers.vpn_parser import VpnParser

from parsers.host_logs import AuditParser, EvtxParser
from parsers.zeek_parser import ZeekParser

PARSERS = {
    "openstack": OpenStackParser,
    "evtx": EvtxParser,
    "audit": AuditParser,
    "zeek": ZeekParser,
    "apache": ApacheParser,
    "auth": AuthParser,
    "dns": DnsParser,
    "vpn": VpnParser,
    "suricata": SuricataParser,
    "firewall": FirewallParser,
    "pcap": PcapParser,
}


def detect_source_type(path, year=DEFAULT_SYSLOG_YEAR, sample_lines=2000):
    """Packet captures are recognised by their magic bytes. Text logs: try every parser on the first lines."""
    with open(path, "rb") as source:
        if source.read(8) == b"ElfFile\x00":
            return "evtx"
    if is_pcap(path):
        return "pcap"
    best_name, best_hits = None, 0
    for name, parser_cls in PARSERS.items():
        if name in ("pcap","evtx"):
            continue
        parser = parser_cls(year=year)
        hits = 0
        try:
            with open_text(path) as fh:
                for line_no, raw in enumerate(fh, start=1):
                    if line_no > sample_lines:
                        break
                    line = raw.rstrip("\r\n")
                    if not line.strip():
                        continue
                    try:
                        if parser.parse_line(line, str(path), line_no):
                            hits += 1
                    except (ValueError, KeyError, IndexError, TypeError):
                        pass
        except OSError:
            return None
        if hits > best_hits:
            best_name, best_hits = name, hits
    return best_name
