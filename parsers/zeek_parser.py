"""Zeek JSON Lines with numeric epoch timestamps and standard id.* fields."""
import json
from datetime import datetime, timezone
from ipaddress import ip_address

from core.schema import NormalizedEvent
from parsers.base import BaseParser


class ZeekParser(BaseParser):
    source_type = "zeek"

    def parse_line(self, line, source_file, line_no):
        if not line.lstrip().startswith("{"):
            return None
        try:
            d = json.loads(line)
            if not isinstance(d.get("uid"), str) or not d["uid"]:
                return None
            timestamp = datetime.fromtimestamp(float(d["ts"]), timezone.utc)
            src, dst = (str(ip_address(d["id."+key+"_h"])) for key in ("orig", "resp"))
            extra = {"uid": d["uid"], "flow_id": d["uid"], "proto": str(d.get("proto","")).upper()}
            for field, key in (("src_port","id.orig_p"),("dst_port","id.resp_p")):
                if key in d:
                    port = int(d[key])
                    if not 0 <= port <= 65535:
                        return None
                    extra[field] = port
                    if field == "dst_port":
                        extra["dest_port"] = port
            if d.get("query") and ("qtype" in d or "qtype_name" in d):
                kind = "dns_query"
                extra.update(domain=d["query"], answers=d.get("answers"), qtype=d.get("qtype_name",d.get("qtype")))
                desc = f"Zeek DNS query for {d['query']}"
            elif d.get("method") and d.get("uri"):
                kind = "http_request"
                extra.update(method=d["method"], url=d["uri"], host=d.get("host"), status=d.get("status_code"))
                desc = f"Zeek HTTP {d['method']} {d['uri']}"
            elif "conn_state" in d and d.get("proto"):
                kind = "flow"
                extra.update(duration_s=d.get("duration"), state=d["conn_state"], orig_bytes=d.get("orig_bytes"),
                             resp_bytes=d.get("resp_bytes"))
                if all(type(d.get(key)) is int and d[key] >= 0 for key in ("orig_bytes","resp_bytes")):
                    extra["bytes"] = d["orig_bytes"] + d["resp_bytes"]
                desc = f"Zeek {d['proto']} connection {src} to {dst}"
            else:
                return None
            return NormalizedEvent(timestamp, "zeek", kind, desc, line, source_file, line_no,
                                   source_ip=src, destination_ip=dst, extra=extra)
        except (ValueError, KeyError, TypeError, OverflowError, OSError):
            return None
