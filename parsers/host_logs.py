"""Host logs. EVTX raw_evidence contains rendered XML, never a substitute for the binary."""
import re
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address
from xml.etree import ElementTree as ET

from core.schema import NormalizedEvent
from parsers.base import BaseParser


def address(value):
    try:
        ip = ip_address(value)
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    except ValueError:
        return None


def _evtx_records(log):
    """Accept only a contiguous, checksummed extension of a dirty, unwrapped file."""
    last = None
    for record in log.records():
        last = record.record_num()
        yield record, False
    header = log.get_file_header()
    if (last is None or not header.is_dirty() or not header.verify() or header.oldest_chunk()
            or header.current_chunk_number()+1 != header.chunk_count()):
        return
    for index, chunk in enumerate(header.chunks(include_inactive=True)):
        if index < header.chunk_count():
            continue
        if (not chunk.check_magic() or not 512 < chunk.next_record_offset() <= 65536
                or not chunk.verify() or chunk.log_first_record_number() != last+1):
            return
        batch = list(chunk.records())
        if (not batch or chunk.log_last_record_number() != last+len(batch)
                or any(r.record_num() != last+i or not r.verify() for i,r in enumerate(batch, 1))):
            return
        last += len(batch)
        for record in batch:
            yield record, True


class EvtxParser(BaseParser):
    source_type = "evtx"

    def parse_line(self, line, source_file, line_no):
        root = ET.fromstring(line)
        system = root.find("{*}System")
        if system is None or system.find("{*}TimeCreated") is None:
            return None
        stamp = datetime.fromisoformat(system.find("{*}TimeCreated").get("SystemTime", ""))
        if stamp.tzinfo is None:
            return None
        code = int(system.findtext("{*}EventID", ""))
        provider = system.find("{*}Provider")
        name = provider.get("Name","") if provider is not None else ""
        fields = {e.get("Name"): e.text for e in root.findall("{*}EventData/{*}Data") if e.get("Name")}
        kind = f"windows_{code}"
        extra = dict(provider=name, windows_event_id=code, record_id=system.findtext("{*}EventRecordID"),
                     channel=system.findtext("{*}Channel"), process=fields.get("NewProcessName"))
        if name == "Microsoft-Windows-Security-Auditing":
            kind = {4624:"login_success",4625:"login_failure",4634:"logout",4647:"logout_requested",
                    4688:"process_start"}.get(code,kind)
            if code in (4624, 4634):
                extra.update(domain=fields.get("TargetDomainName"), logon_type=fields.get("LogonType"))
            if fields.get("TargetLogonId") not in (None, "-", "0x0"):
                extra["session_id"] = fields["TargetLogonId"]
        user = fields.get("TargetUserName")
        return NormalizedEvent(stamp.astimezone(timezone.utc), self.source_type, kind,
                               f"{name} event {code} · {kind}", line, source_file, line_no,
                               source_ip=address(fields.get("IpAddress")), username=user if user != "-" else None,
                               host=system.findtext("{*}Computer"), extra=extra)

    def parse_file(self, path):
        from Evtx.Evtx import Evtx
        from Evtx.Nodes import FiletimeTypeNode
        self.reset_stats()
        with open(path, "rb") as f:
            if f.read(8) != b"ElfFile\x00":
                raise ValueError("Expected a Windows EVTX file")
        with Evtx(str(path)) as log:
            for number, (record, extension) in enumerate(_evtx_records(log), 1):
                self.stats["lines"] += 1
                try:
                    event = self.parse_line(record.xml(), str(path), number)
                    if event:
                        if extension:
                            event.extra["evtx_beyond_header"] = True
                            self.stats["evtx_beyond_header"] = self.stats.get("evtx_beyond_header", 0)+1
                        # python-evtx renders FILETIME through a float. Recover the exact
                        # ticks only when a unique substitution matches SystemTime.
                        ticks = {node.unpack_qword(0) for node in record.root().substitutions()
                                 if isinstance(node, FiletimeTypeNode) and node.filetime() == event.timestamp}
                        if len(ticks) == 1:
                            value = ticks.pop()
                            event.extra["filetime_ticks"] = value
                            event.timestamp = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(
                                microseconds=value // 10)
                except (ET.ParseError, ValueError, KeyError, OverflowError):
                    event = None
                if event is None:
                    self.stats["unrecognized"] += 1
                    if len(self.unrecognized_samples) < 5:
                        self.unrecognized_samples.append(f"Unreadable EVTX record {number}")
                else:
                    self.stats["parsed"] += 1
                    yield event


class AuditParser(BaseParser):
    source_type = "audit"
    header = re.compile(r"^(?:node=(\S+)\s+)?type=([A-Z0-9_]+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):")
    field = re.compile(r'(?:^|[\s\'])(acct|addr|exe|res|ses|auid|uid)=(?:"([^"]*)"|([^\s\']+))')

    def parse_line(self, line, source_file, line_no):
        match = self.header.match(line)
        if not match:
            return None
        host, code, seconds, serial = match.groups()
        try:
            stamp = datetime.fromtimestamp(float(seconds), timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
        fields = {k: a or b for k,a,b in self.field.findall(line[match.end():])}
        kind = "audit_" + code.lower()
        if code in ("USER_LOGIN", "USER_AUTH"):
            kind = {"success":"login_success", "failed":"login_failure"}.get(fields.get("res"),kind)
        if code == "USER_LOGOUT" and fields.get("res") == "success":
            kind = "logout"
        user = fields.get("acct")
        extra = dict(fields, audit_serial=serial, audit_type=code, process=fields.get("exe"))
        if fields.get("ses") not in (None,"4294967295","unset","-1"):
            extra["session_id"] = fields["ses"]
        return NormalizedEvent(stamp, self.source_type, kind, f"Linux audit {code} · {fields.get('res','unknown')}",
                               line, source_file, line_no, source_ip=address(fields.get("addr")),
                               username=user if user not in ("?", "-", "unknown") else None, host=host, extra=extra)
