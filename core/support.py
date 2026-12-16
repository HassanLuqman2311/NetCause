"""Supplemental, line-addressable evidence outside the primary event stream."""
import json
import re
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import ip_address

from core.normalization import parse_syslog_timestamp
from parsers.base import open_text

try:
    from orjson import loads
except ImportError:
    loads = json.loads

VERSION = 1
DNS = re.compile(r"^(\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+"
                 r"(?:(\S+)\s+)?dnsmasq(?:\[(\d+)\])?:\s+(?:(reply|cached) (\S+) is (\S+)"
                 r"|forwarded (\S+) to (\S+)|nameserver (\S+) refused to do a recursive query)\s*$")


def ensure(conn):
    # No executescript here. Import and backfill each own their transaction.
    conn.execute("""CREATE TABLE IF NOT EXISTS support_files(
        file_id INTEGER PRIMARY KEY REFERENCES evidence_files(id) ON DELETE CASCADE,
        version INTEGER NOT NULL, year INTEGER NOT NULL, digest TEXT NOT NULL, counts TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS support_records(
        file_id INTEGER NOT NULL REFERENCES support_files(file_id) ON DELETE CASCADE,
        ms INTEGER NOT NULL, line INTEGER NOT NULL, kind TEXT NOT NULL,
        name TEXT, src TEXT, dst TEXT, detail TEXT,
        PRIMARY KEY(file_id, ms, line)) WITHOUT ROWID""")


def inventory(conn, inv):
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='support_files'").fetchone():
        return []
    return [dict(r) for r in conn.execute("""
        SELECT s.file_id,s.version,s.year,s.digest,s.counts,f.filename,f.source_type
        FROM support_files s JOIN evidence_files f ON f.id=s.file_id
        WHERE f.investigation_id=? AND s.digest=f.sha256 AND s.version=? ORDER BY s.file_id""", (inv, VERSION))]


def stamp(conn, inv):
    return [(r["file_id"], r["version"], r["year"], r["digest"], r["counts"]) for r in inventory(conn, inv)]


def file_totals(conn, inv):
    return {r["file_id"]: sum(json.loads(r["counts"]).values()) for r in inventory(conn, inv)}


def adjust_coverage(conn, inv, by_source):
    """Historical line counters record all rows outside the primary stream."""
    for item in inventory(conn, inv):
        if item["source_type"] in by_source:
            row = by_source[item["source_type"]]
            count = sum(json.loads(item["counts"]).values())
            row["supporting"] = row.get("supporting", 0) + count
            row["unparsed"] = max(0, row["unparsed"] - count)


def display_time(ms):
    return datetime.fromtimestamp(ms/1000, timezone.utc).isoformat(timespec="milliseconds")


@lru_cache(maxsize=4096)
def _ip(value):
    if isinstance(value, str) and len(value) <= 45 and "%" not in value:
        try:
            return str(ip_address(value))
        except ValueError:
            pass


def _name(value):
    if isinstance(value, str) and 0 < len(value) <= 255:
        return value.lower().rstrip(".") or None


def _eve(line):
    r = loads(line)
    if not isinstance(r, dict):
        return
    kind = r.get("event_type")
    if kind not in ("dns", "http", "tls", "flow"):
        return
    d = r.get(kind)
    if not isinstance(d, dict):
        return
    dt = datetime.fromisoformat(r["timestamp"])
    if dt.tzinfo is None:
        return
    src, dst = _ip(r.get("src_ip")), _ip(r.get("dest_ip"))
    if not src or not dst:
        return
    name = None
    extra = {k: r[k] for k in ("src_port", "dest_port", "proto", "flow_id") if k in r}
    if kind == "dns":
        role = d.get("type")
        name = _name(d.get("rrname"))
        if role not in ("query", "answer") or not name:
            return
        kind = "dns_" + role
        extra.update(qtype=d.get("rrtype"), code=d.get("rcode"), transaction=d.get("id"))
        if role == "answer":
            answers = d.get("answers") or [d]
            extra["addresses"] = sorted({addr for a in answers if isinstance(a, dict)
                                         and _name(a.get("rrname")) == name
                                         and a.get("rrtype") in ("A", "AAAA") and (addr := _ip(a.get("rdata")))})
    elif kind == "tls":
        name = _name(d.get("sni"))
        extra["version"] = d.get("version")
    elif kind == "http":
        name = _name(d.get("hostname"))
        extra.update(method=d.get("http_method"), status=d.get("status"))
    else:
        extra.update({k: d.get(k) for k in ("start", "end", "pkts_toserver", "pkts_toclient")})
    return (round(dt.timestamp()*1000), "eve_" + kind, name, src, dst, json.dumps(extra, separators=(",", ":")))


class Collector:
    """Only receives rows which did not generate primary events."""
    def __init__(self, conn, fid, source, year, digest):
        self.conn, self.fid, self.source, self.year = conn, fid, source, year
        self.counts, self.batch = Counter(), []
        self.last = self.time = None
        ensure(conn)
        conn.execute("INSERT INTO support_files VALUES(?,?,?,?,?)", (fid, VERSION, year, digest, "{}"))

    def _dns(self, line):
        m = DNS.fullmatch(line)
        if not m:
            return
        ts, sensor, pid, kind, name, value, forwarded, upstream, refused = m.groups()
        if ts != self.last:
            dt, assumed = parse_syslog_timestamp(ts, self.year)
            self.time = round(dt.timestamp()*1000), assumed
            self.last = ts
        ms, assumed = self.time
        if refused:
            # This diagnostic names a resolver, never a client or a specific question.
            address = _ip(refused)
            if not address:
                return
            return (ms, "resolver_refused", None, None, address,
                    json.dumps(dict(sensor=sensor, pid=pid, assumed=assumed), separators=(",", ":")))
        name = _name(name or forwarded)
        value = value or upstream
        if not name or len(value) > 255:
            return
        if upstream and not _ip(upstream):
            return
        # dnsmasq reply messages do not identify a requesting client.
        return (ms, kind or "forwarded", name, None, _ip(value),
                json.dumps(dict(value=value, sensor=sensor, pid=pid, assumed=assumed), separators=(",", ":")))

    def accept(self, n, line):
        try:
            record = self._dns(line) if self.source == "dns" else _eve(line)
        except (ValueError, TypeError, OverflowError, KeyError, OSError, RecursionError):
            return
        if record:
            ms, kind, *rest = record
            self.batch.append((self.fid, ms, n, kind, *rest))
            self.counts[kind] += 1
            if len(self.batch) >= 2048:
                self.flush()

    def flush(self):
        self.conn.executemany("INSERT INTO support_records VALUES(?,?,?,?,?,?,?,?)", self.batch)
        self.batch.clear()

    def finish(self):
        self.flush()
        self.conn.execute("UPDATE support_files SET counts=? WHERE file_id=?",
                          (json.dumps(self.counts, sort_keys=True), self.fid))


def backfill(conn, fid, year=None, *, refresh_dns=False):
    """Atomically upgrade one original file. Never rewrite existing events."""
    from core.integrity import sha256_file
    from core.missing_context import _resolve_path
    if conn.in_transaction:
        raise ValueError("Backfill needs a dedicated connection")
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        f = conn.execute("SELECT * FROM evidence_files WHERE id=?", (fid,)).fetchone()
        if not f or f["source_type"] not in ("dns", "suricata"):
            raise ValueError("Expected an existing DNS or Suricata file")
        ensure(conn)
        prior = conn.execute("SELECT * FROM support_files WHERE file_id=?", (fid,)).fetchone()
        if prior and prior["version"] == VERSION and prior["digest"] == f["sha256"]:
            if not refresh_dns or f["source_type"] != "dns":
                return dict(reused=True, counts=json.loads(prior["counts"]))
            if year is None:
                year = prior["year"]
        path = _resolve_path(f["path"])
        if not path or sha256_file(path) != f["sha256"]:
            raise ValueError(f"File {fid} unavailable or hash mismatch")
        if f["source_type"] == "dns" and year is None:
            first = conn.execute("SELECT timestamp FROM events WHERE evidence_file_id=? ORDER BY source_line LIMIT 1",
                                 (fid,)).fetchone()
            if not first:
                raise ValueError(f"File {fid} needs a syslog year")
            year = int(first[0][:4])
        if prior:
            conn.execute("DELETE FROM support_files WHERE file_id=?", (fid,))
        sink = Collector(conn, fid, f["source_type"], year or 0, f["sha256"])
        primary = iter(conn.execute("SELECT source_line FROM events WHERE evidence_file_id=? ORDER BY source_line", (fid,)))
        current = next(primary, None)
        with open_text(path) as fh:
            for n, raw in enumerate(fh, 1):
                if current and n == current[0]:
                    current = next(primary, None)
                else:
                    sink.accept(n, raw.rstrip("\r\n"))
        sink.finish()
        if current or sha256_file(path) != f["sha256"]:
            raise ValueError(f"Source changed or invalid line references in file {fid}")
        return dict(reused=False, counts=dict(sink.counts))
