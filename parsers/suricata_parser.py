"""Suricata EVE JSON parser. Reads alerts and flow summaries."""
import json
from datetime import datetime

from core.normalization import UTC, is_valid_ip
from core.schema import NormalizedEvent
from parsers.base import BaseParser


def _parse_ts(text):
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, fmt).astimezone(UTC)
        except ValueError:
            continue
    raise ValueError(text)


class SuricataParser(BaseParser):
    source_type = "suricata"

    def parse_line(self, line, source_file, line_no):
        if '"alert"' not in line and '"flow"' not in line:
            return None
        rec = json.loads(line)
        if not isinstance(rec, dict) or not isinstance(rec.get("timestamp"), str):
            return None
        kind = rec.get("event_type")
        src, dst = rec.get("src_ip"), rec.get("dest_ip")
        common = {"flow_id": rec.get("flow_id"), "proto": rec.get("proto"),
                  "src_port": rec.get("src_port"), "dest_port": rec.get("dest_port")}
        if kind == "flow":
            flow = rec.get("flow")
            if not isinstance(flow, dict) or not is_valid_ip(src) or not is_valid_ip(dst):
                return None
            common.update(state=flow.get("state"), start=flow.get("start"), end=flow.get("end"),
                          duration_s=flow.get("age"))
            for field, key in (("bytes", "bytes"), ("packets", "pkts")):
                values = [flow.get(key + suffix) for suffix in ("_toserver", "_toclient")]
                if all(type(n) is int and n >= 0 for n in values):
                    common[field] = sum(values)
                    common[key+"_toserver"], common[key+"_toclient"] = values
            return NormalizedEvent(_parse_ts(rec["timestamp"]), self.source_type, "flow",
                                   f"Suricata flow summary {src} to {dst}", line, source_file, line_no,
                                   source_ip=src, destination_ip=dst, host=self.path_host, extra=common)
        alert = rec.get("alert")
        if kind != "alert" or not isinstance(alert, dict):
            return None
        signature = alert.get("signature", "unknown signature")
        severity = alert.get("severity")
        return NormalizedEvent(
            timestamp=_parse_ts(rec["timestamp"]),
            source_type=self.source_type,
            event_type="ids_alert",
            description=f"Suricata alert: {signature[:90]} (severity {severity})",
            raw_evidence=line,
            source_file=source_file,
            source_line=line_no,
            source_ip=src if src and is_valid_ip(src) else None,
            destination_ip=dst if dst and is_valid_ip(dst) else None,
            host=self.path_host,
            extra={**common, "signature": signature, "signature_id": alert.get("signature_id"),
                   "category": alert.get("category"), "severity": severity,
                   "action": alert.get("action")},
        )
