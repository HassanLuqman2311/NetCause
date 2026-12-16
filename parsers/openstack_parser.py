"""Project OpenStack Nova API and compute service records without their request keys."""
from datetime import datetime, timezone
import re

from core.schema import NormalizedEvent
from parsers.base import BaseParser

_HEADER = re.compile(
    r"^(nova-api|nova-compute)\.log\S*\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})?)"
    r"\s+\d+\s+\w+\s+\S+\s+\[req-\S+ ([a-f0-9]{32}) ([a-f0-9]{32}) [^\]]*\] (.*)$")
_UUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
_SERVER = re.compile(r'^\S+ "(POST|DELETE) /v2(?:\.1)?/([a-f0-9]{32})/servers(?:/(' + _UUID +
                     r'))? HTTP/\d(?:\.\d)?" status: (2\d\d)\b')
_INSTANCE = re.compile(r"^\[instance: (" + _UUID + r")\] (.*)$")


def activity(source, project, body):
    if source == "nova-api":
        match = _SERVER.match(body)
        if match and match[2] == project:
            if match[1] == "POST" and not match[3] and match[4] in ("200", "202"):
                return "server_create", None
            if match[1] == "DELETE" and match[3] and match[4] in ("202", "204"):
                return "server_delete", match[3]
        return "service_request", None
    match = _INSTANCE.match(body)
    if not match:
        return "worker_record", None
    if match[2].startswith("Attempting claim:"):
        return "create_start", match[1]
    if match[2].startswith("Terminating instance"):
        return "delete_start", match[1]
    return "worker_record", match[1]


class OpenStackParser(BaseParser):
    source_type = "openstack"

    def parse_line(self, line, source_file, line_no):
        match = _HEADER.fullmatch(line)
        if not match:
            return
        source, time, user, project, body = match.groups()
        kind, resource = activity(source, project, body)
        return NormalizedEvent(datetime.fromisoformat(time).replace(tzinfo=timezone.utc),
                               source, kind, f"Nova {kind.replace('_', ' ')}", line, source_file, line_no,
                               username=user, tz_assumed=True, extra=dict(project=project, resource=resource))
