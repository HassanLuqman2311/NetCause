"""Timestamp format normalization and original-timestamp extraction. Read-only helpers."""
import json
import re
from datetime import datetime

from core.normalization import (UTC, parse_apache_timestamp, parse_iso_timestamp,
                                parse_syslog_timestamp)

KINDS = ("apache", "syslog", "iso", "openvpn_ait", "openvpn_native", "bind", "epoch")


def parse_timestamp(text, kind, year=2022):
    """Returns (utc_datetime, timezone_known). Raises ValueError if the text does not match `kind`.
    timezone_known is False when the log carries no timezone and UTC had to be assumed."""
    t = str(text).strip()
    if kind == "apache":
        dt, assumed = parse_apache_timestamp(t)
        return dt, not assumed
    if kind == "syslog":
        dt, assumed = parse_syslog_timestamp(t, year)
        return dt, not assumed
    if kind == "iso":
        try:
            dt, assumed = parse_iso_timestamp(t)
            return dt, not assumed
        except ValueError:
            for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
                try:
                    return datetime.strptime(t, fmt).astimezone(UTC), True
                except ValueError:
                    continue
            raise
    if kind == "openvpn_ait":
        return datetime.strptime(t, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC), False
    if kind == "openvpn_native":
        return datetime.strptime(t, "%a %b %d %H:%M:%S %Y").replace(tzinfo=UTC), False
    if kind == "bind":
        for fmt in ("%d-%b-%Y %H:%M:%S.%f", "%d-%b-%Y %H:%M:%S"):
            try:
                return datetime.strptime(t, fmt).replace(tzinfo=UTC), False
            except ValueError:
                continue
        raise ValueError(f"not a BIND timestamp: {t!r}")
    if kind == "epoch":
        return datetime.fromtimestamp(float(t), UTC), True
    raise ValueError(f"unknown timestamp kind {kind!r}")


_APACHE = re.compile(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?)\]")
_JSON_TS = re.compile(r'"timestamp"\s*:\s*"([^"]+)"')
_AIT = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s")
_NATIVE = re.compile(r"^((?:\w{3}\s+)?\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s")
_BIND = re.compile(r"^(\d{1,2}-\w{3}-\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s")
_SYSLOG = re.compile(r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s")
_SYSLOG_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+)\s")

_AUDIT = re.compile(r"^(?:node=\S+\s+)?type=[A-Z0-9_]+\s+msg=audit\((\d+(?:\.\d+)?):\d+\):")

_NOVA = re.compile(r"^nova-(?:api|compute)\.log\S*\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})?)\s")

_RULES = {
    "nova-api": [(_NOVA, "iso", False)],
    "nova-compute": [(_NOVA, "iso", False)],
    "audit": [(_AUDIT, "epoch", False)],
    "apache": [(_APACHE, "apache", True)],
    "suricata": [(_JSON_TS, "iso", True)],
    "vpn": [(_AIT, "openvpn_ait", False), (_NATIVE, "openvpn_native", False),
            (_SYSLOG, "syslog", False), (_SYSLOG_ISO, "syslog", False)],
    "dns": [(_BIND, "bind", False), (_SYSLOG, "syslog", False), (_SYSLOG_ISO, "syslog", False)],
    "auth": [(_SYSLOG, "syslog", False), (_SYSLOG_ISO, "syslog", False)],
    "firewall": [(_SYSLOG, "syslog", False), (_SYSLOG_ISO, "syslog", False)],
}


def original_timestamp_text(source_type, raw):
    """The timestamp exactly as written in the raw record: (text, kind), or (None, None)."""
    line = raw or ""
    if source_type == "zeek":
        try:
            record = json.loads(line, parse_float=str, parse_int=str)
            text = record.get("ts") if isinstance(record, dict) else None
            if isinstance(text, str):
                return text, "epoch"
        except ValueError:
            pass
        return None, None
    if source_type == "auth" and line.lstrip().startswith("{"):
        try:
            line = json.loads(line).get("message") or ""
        except ValueError:
            return None, None
    for rx, kind, use_search in _RULES.get(source_type, []):
        m = rx.search(line) if use_search else rx.match(line)
        if m:
            return m.group(1), kind
    return None, None


def verify_stored(source_type, raw, stored_iso, tz_assumed, year=None):
    """Compare the stored UTC timestamp and timezone flag with a fresh parse of the raw record's own
    timestamp text. Returns 'match', 'mismatch' or 'unparsed'."""
    text, kind = original_timestamp_text(source_type, raw)
    if not text:
        return "unparsed"
    stored = datetime.fromisoformat(stored_iso)
    try:
        dt, known = parse_timestamp(text, kind, year or stored.year)
    except (ValueError, OverflowError, OSError):
        return "unparsed"
    if abs((dt - stored).total_seconds()) > 0.002 or known != (not tz_assumed):
        return "mismatch"
    return "match"
