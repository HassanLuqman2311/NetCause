"""Optional, case-local DNS activity index. No query content is exported or decoded."""
from collections import Counter, defaultdict
from datetime import date, datetime
import hashlib
from ipaddress import ip_address
import json
from pathlib import Path
import re
import zipfile

from core.support import inventory

_VERSION = 1
_MEMBER = re.compile(r"(?:.*/)?gather/([^/]+)/facts\.json")
_UNIT = re.compile(r"(?:^|[\s'])unit=([^\s']+)")
_PID = re.compile(r"\bdnsmasq\[(\d+)\]:")


def _snapshots(path):
    if path.is_dir():
        for p in sorted(path.glob("gather/*/facts.json")):
            if not p.resolve().is_relative_to(path.resolve()) or p.stat().st_size > 8_000_000:
                raise ValueError("Invalid or oversized inventory member")
            yield p.parent.name, p.read_bytes()
    else:
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                m = _MEMBER.fullmatch(item.filename)
                if m:
                    if item.file_size > 8_000_000:
                        raise ValueError("Oversized inventory member")
                    yield m[1], archive.read(item)


def owners(path):
    seen, addresses, fingerprints = set(), defaultdict(set), {}
    for host, raw in _snapshots(Path(path)):
        data = json.loads(raw)
        if host.casefold() in seen or data.get("inventory_hostname") != host:
            raise ValueError("Inventory name mismatch or duplicate host")
        seen.add(host.casefold())
        fingerprints[host] = hashlib.sha256(raw).hexdigest()
        when = data.get("ansible_date_time", {}).get("date")
        for value in data.get("ansible_all_ipv4_addresses", []):
            ip = ip_address(value)
            if ip.version == 4 and not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                addresses[str(ip)].add((host, when))
    if not addresses:
        raise ValueError("No host inventory addresses")
    digest = hashlib.sha256(json.dumps(fingerprints, sort_keys=True).encode()).hexdigest()
    return {ip: next(iter(group)) for ip, group in addresses.items() if len(group) == 1}, digest


def _boundaries(c, inv):
    rows = c.execute("""SELECT f.path,e.id,e.timestamp,e.event_type,e.extra_json,e.raw_evidence
        FROM events e JOIN evidence_files f ON f.id=e.evidence_file_id
        WHERE e.investigation_id=? AND f.investigation_id=? AND e.source_type='audit'
        AND e.event_type IN ('audit_service_start','audit_service_stop') ORDER BY f.id,e.source_line""",
                     (inv, inv))
    previous = None
    found = defaultdict(list)
    for path, eid, stamp, kind, raw, original in rows:
        host = re.search(r"(?:^|/)gather/([^/]+)/logs/audit/", path.replace("\\", "/"))
        unit = _UNIT.search(original)
        meta = json.loads(raw)
        if not (host and unit and meta.get("res") == "success" and meta.get("uid") == "0"
                and meta.get("exe") and str(meta.get("audit_serial", "")).isdigit()):
            previous = None
            continue
        serial = int(meta["audit_serial"])
        key = (path, stamp, unit[1], meta["exe"])
        if kind == "audit_service_stop" and previous and previous[:2] == (key, serial-1):
            found[host[1]].append((datetime.fromisoformat(stamp).timestamp(), previous[2], eid))
        previous = (key, serial, eid) if kind == "audit_service_start" else None
    return found


def _proof(c, record, fid):
    stamp, eid, line, _, _, _ = record
    raw = c.execute("SELECT raw_evidence,extra_json FROM events WHERE id=? AND evidence_file_id=?",
                    (eid, fid)).fetchone()
    pid = _PID.search(raw[0])
    ms = round(stamp*1000)
    rows = c.execute("""SELECT line,detail FROM support_records WHERE file_id=? AND ms BETWEEN ? AND ?
        AND line=? AND kind='forwarded' AND name=?""",
                     (fid, ms, ms+1000, line+1, json.loads(raw[1])["domain"])).fetchall()
    if pid and len(rows) == 1 and json.loads(rows[0][1]).get("pid") == pid[1]:
        return rows[0][0]


def _match(c, records, fid, boundaries, snapshot, observed_until):
    first, last = records[0][0], records[-1][0]
    n = len(records)
    if n < 64 or last-first < 600 or observed_until-last < 300:
        return
    if sum(r[3] for r in records) < .9*n or len({r[4] for r in records}) < .9*n:
        return
    candidates = [b for b in boundaries if abs(last-b[0]) <= 120]
    if len(candidates) != 1 or not snapshot:
        return
    at, start, stop = candidates[0]
    if abs((date.fromisoformat(snapshot)-date.fromisoformat(records[-1][5][:10])).days) > 7:
        return
    closest = min(records, key=lambda r: abs(r[0]-at))
    gap = abs(closest[0]-at)
    if gap > 30 or sum(abs(r[0]-at) == gap for r in records) != 1:
        return
    forwarded = _proof(c, closest, fid)
    if forwarded:
        return dict(query=closest[1], service=start, stop=stop, file=fid, line=forwarded,
                    first=records[0][1], last=records[-1][1], count=n, duration=round(last-first, 3),
                    offset=round(at-last, 3), snapshot=snapshot)


def reconstruct(c, inv, addresses):
    boundaries = _boundaries(c, inv)
    valid = {ip: (boundaries[h], when) for ip, (h, when) in addresses.items() if h in boundaries}
    if not valid:
        return []
    candidates = []
    for item in inventory(c, inv):
        if item["source_type"] != "dns":
            continue
        fid = item["file_id"]
        # Read primary events once per recorder. Hash complete names for uniqueness
        # and retain only a suffix for grouping, never the encoded contents.
        groups = defaultdict(list)
        until = 0
        for eid, stamp, line, client, raw in c.execute("""SELECT id,timestamp,source_line,source_ip,extra_json
                FROM events WHERE investigation_id=? AND evidence_file_id=? AND event_type='dns_query'
                ORDER BY source_line""", (inv, fid)):
            t = datetime.fromisoformat(stamp).timestamp()
            until = max(until, t)
            if client not in valid:
                continue
            data = json.loads(raw)
            name = data.get("domain") or ""
            if data.get("qtype") not in ("A", "AAAA") or name.count(".") < 2:
                continue
            suffix = name.rsplit(".", 2)[-2:]
            groups[client, tuple(suffix)].append((t, eid, line, len(name) >= 128,
                                                  hashlib.sha256(name.encode()).digest(), stamp))
        for (ip, _), rows in groups.items():
            rows.sort()
            begin = 0
            for end in range(1, len(rows)+1):
                if end == len(rows) or rows[end][0]-rows[end-1][0] > 60:
                    proof = _match(c, rows[begin:end], fid, *valid[ip], until)
                    if proof:
                        candidates.append(proof)
                    begin = end
    counts = Counter(p["service"] for p in candidates)
    return [p for p in candidates if counts[p["service"]] == 1]


def build(c, inv, path):
    """Verify the supplied inventory, then commit a small, replaceable summary."""
    from core.correlation import evidence_stamp
    addresses, digest = owners(path)
    if c.in_transaction:
        raise ValueError("Indexing requires a dedicated connection")
    with c:
        c.execute("BEGIN IMMEDIATE")
        stamp = evidence_stamp(c, inv)
        items = reconstruct(c, inv, addresses)
        c.execute("""CREATE TABLE IF NOT EXISTS transfer_index(
            investigation_id INTEGER PRIMARY KEY REFERENCES investigations(id) ON DELETE CASCADE,
            version INTEGER NOT NULL, stamp TEXT NOT NULL, digest TEXT NOT NULL, items TEXT NOT NULL)""")
        c.execute("INSERT OR REPLACE INTO transfer_index VALUES(?,?,?,?,?)",
                  (inv, _VERSION, stamp, digest, json.dumps(items, sort_keys=True)))
    return dict(inventory_sha256=digest, activities=len(items))


def index(c, inv, stamp):
    if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='transfer_index'").fetchone():
        row = c.execute("SELECT digest,items FROM transfer_index WHERE investigation_id=? AND version=? AND stamp=?",
                        (inv, _VERSION, stamp)).fetchone()
        if row:
            return tuple(row)
    return None
