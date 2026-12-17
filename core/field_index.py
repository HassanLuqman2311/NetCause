"""Reusable per-file field coverage for unfiltered evidence queries."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import sqlite3
from threading import BoundedSemaphore

import orjson

_COLUMNS = ("source_ip", "destination_ip", "username", "host")
_SHARED = ("source_ip", "username")
_MAX_BYTES = 8 << 20
_PARALLEL_MIN = 200000
_SCAN_GATE = BoundedSemaphore(1)


class _Profile:
    """Count populated key combinations so overlapping attributes count once."""
    def __init__(self):
        self.shapes = Counter()
        self.addresses = set()
        self.users = set()
        self.budget = 65536

    def step(self, raw, address, user):
        if self.budget < 0:
            return
        try:
            obj = orjson.loads(raw) if raw is not None else {}
        except ValueError:
            self.budget = -1
            return
        if not isinstance(obj, dict):
            self.budget = -1
            return
        keys = tuple(obj) if None not in obj.values() else tuple(k for k, v in obj.items() if v is not None)
        if keys not in self.shapes:
            self.budget -= 1 + sum(map(len, keys))
        self.shapes[keys] += 1
        if address is not None:
            self.addresses.add(address)
        if user is not None:
            self.users.add(user)
        if len(self.addresses) + len(self.users) > 65536:
            self.budget = -1

    def finalize(self):
        if self.budget >= 0:
            return orjson.dumps([list(self.shapes.items()), sorted(self.addresses), sorted(self.users)])


def _scan(conn, inv, fid, parsed):
    rows = []
    size = 0
    for r in conn.execute("""
        SELECT source_type AS s,event_type AS kind, COUNT(*) AS n,SUM(tz_assumed) AS tz,
               COUNT(source_ip) AS source_ip,COUNT(destination_ip) AS destination_ip,
               COUNT(username) AS username,COUNT(host) AS host,
               SUM(tz_assumed=0) AS stated, COUNT(timestamp) AS timestamp,
               SUM(source_file IS NOT NULL AND source_line IS NOT NULL) AS ref,
               netcause_profile(extra_json,source_ip,username) AS profile
        FROM events WHERE evidence_file_id=? AND +investigation_id=? GROUP BY s,kind""", (fid, inv)):
        row = dict(r)
        raw = row.pop("profile")
        if raw is None:
            return None
        size += len(raw) + 256
        if size > _MAX_BYTES:
            return None
        row["shapes"], row["source_ip_values"], row["username_values"] = orjson.loads(raw)
        rows.append(row)
    if sum(r["n"] for r in rows) == parsed:
        return orjson.dumps(rows)


_MATCH = """ FROM evidence_files f LEFT JOIN file_field_index i
    ON f.id=i.file_id AND f.investigation_id=i.inv AND f.sha256=i.digest
    AND f.events_parsed=i.parsed AND i.version=1 WHERE f.investigation_id=?"""
_FILES = "SELECT f.id,f.sha256,f.events_parsed,i.payload,i.checksum" + _MATCH + " ORDER BY f.id"


def needs_large_scan(conn, inv):
    """Cheap scheduling hint only. The reader still verifies every profile."""
    indexed = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='file_field_index'").fetchone()
    source = (_MATCH + " AND i.file_id IS NULL" if indexed else
              " FROM evidence_files f WHERE f.investigation_id=?")
    missing = conn.execute("SELECT SUM(f.events_parsed)" + source, (inv,)).fetchone()[0]
    return (missing or 0) >= _PARALLEL_MIN


def build(conn, inv):
    """Build in the background. Never commit another caller's transaction."""
    if conn.in_transaction:
        return 0
    conn.create_aggregate("netcause_profile", 3, _Profile)
    conn.execute("""CREATE TABLE IF NOT EXISTS file_field_index(
        file_id INTEGER PRIMARY KEY REFERENCES evidence_files(id) ON DELETE CASCADE,
        inv INTEGER, digest TEXT, parsed INTEGER, version INTEGER, payload BLOB, checksum BLOB)""")
    # Insertions are caught by the total count check at read time, avoiding
    # a trigger on bulk imports. Edits and removals invalidate even at equal size.
    for action, ids in (("UPDATE", "OLD.evidence_file_id,NEW.evidence_file_id"), ("DELETE", "OLD.evidence_file_id")):
        conn.execute(f"""CREATE TRIGGER IF NOT EXISTS invalidate_fields_{action} AFTER {action} ON events
            BEGIN DELETE FROM file_field_index WHERE file_id IN ({ids}); END""")
    built = 0
    for fid, digest, parsed, payload, checksum in conn.execute(_FILES, (inv,)).fetchall():
        if isinstance(payload, bytes) and sha256(payload).digest() == checksum:
            continue
        with conn:
            # Read and publish the same snapshot. If another writer wins, SQLite
            # rolls back this file and the normal SQL path remains available.
            conn.execute("BEGIN")
            raw = _scan(conn, inv, fid, parsed)
            if raw is not None:
                built += conn.execute("""INSERT OR REPLACE INTO file_field_index
                    SELECT id,investigation_id,sha256,events_parsed,1,?,? FROM evidence_files
                    WHERE id=? AND investigation_id=? AND sha256=? AND events_parsed=?""",
                    (raw, sha256(raw).digest(), fid, inv, digest, parsed)).rowcount
    return built


def _parallel(conn, inv, files):
    """Balance whole files among at most four short-lived, read-only workers."""
    todo = [(fid, n) for fid, _, n, raw, _ in files if raw is None and n]
    if len(todo) < 2 or sum(n for _, n in todo) < _PARALLEL_MIN or conn.in_transaction:
        return {}
    import os
    import subprocess
    import sys
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path

    path = conn.execute("PRAGMA database_list").fetchone()[2]
    count = min(4, len(todo), (os.cpu_count() or 1) - 1)
    if not path or count < 2 or getattr(sys, "frozen", False) or not _SCAN_GATE.acquire(False):
        return {}

    def run(batch):
        data = orjson.dumps([path, inv, batch])
        output = subprocess.run([sys.executable, "-m", "core.field_worker"], input=data,
                                cwd=Path(__file__).resolve().parents[1], capture_output=True,
                                timeout=30, check=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return orjson.loads(output.stdout)

    try:
        batches = [[] for _ in range(count)]
        loads = [0] * count
        for fid, n in sorted(todo, key=lambda x: -x[1]):
            i = loads.index(min(loads))
            batches[i].append((fid, n))
            loads[i] += n
        result = {}
        with ThreadPoolExecutor(max_workers=count) as pool:
            for batch, profiles in zip(batches, pool.map(run, batches)):
                if not profiles:
                    return {}
                for fid, _ in batch:
                    result[fid] = profiles[str(fid)].encode()
        return result
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return {}  # Continue with the original connection.
    finally:
        _SCAN_GATE.release()


def _load(conn, inv):
    rows = []
    size = 0
    try:
        version = conn.execute('PRAGMA data_version').fetchone()[0]
        indexed = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='file_field_index'").fetchone()
        query = _FILES if indexed else """SELECT id,sha256,events_parsed,NULL,NULL FROM evidence_files
                                          WHERE investigation_id=? ORDER BY id"""
        files = conn.execute(query, (inv,)).fetchall()
        # Before background preparation finishes, large cases can use the same
        # per-file scan in memory. Never publish a partial result or write on GET.
        transient = sum(f[2] for f in files) >= 10000 and any(f[3] is None for f in files)
        if transient:
            conn.create_aggregate("netcause_profile", 3, _Profile)
            profiles = _parallel(conn, inv, files)
        for fid, _, parsed, raw, checksum in files:
            if raw is None and transient:
                raw = profiles.get(fid) or _scan(conn, inv, fid, parsed)
                if raw is None:
                    return None
            elif not isinstance(raw, bytes) or sha256(raw).digest() != checksum:
                return None
            size += len(raw)
            if size > _MAX_BYTES:
                return None
            rows.extend((fid, row) for row in orjson.loads(raw))
    except (sqlite3.OperationalError, ValueError):
        return None
    total = conn.execute("SELECT COUNT(*) FROM events WHERE investigation_id=?", (inv,)).fetchone()[0]
    # Never combine snapshots if another connection committed during the scan.
    if conn.execute("PRAGMA data_version").fetchone()[0] != version:
        return None
    if sum(r["n"] for _, r in rows) == total:
        return rows


def prime(ctx, fields):
    """Merge complete indexes only. Keep the live SQL path for scoped work."""
    if ctx.start or ctx.end or ctx.conn.in_transaction:
        return False
    rows = _load(ctx.conn, ctx.inv)
    if rows is None:
        return False
    from core.visibility import ATTRIBUTES

    def populated(row, names):
        if len(names) == 1 and names[0] in _COLUMNS:
            return row[names[0]]
        wanted = {name[6:] for name in names}
        return sum(n for keys, n in row["shapes"] if not wanted.isdisjoint(keys))

    totals = defaultdict(Counter)
    identifiers = {name: defaultdict(set) for name in _SHARED}
    metadata = {r["id"]: dict(r) for r in ctx.conn.execute(
        "SELECT id,filename,path,source_type AS stype FROM evidence_files WHERE investigation_id=?", (ctx.inv,))}
    files = []
    for fid, row in rows:
        if fid not in metadata:
            return False
        source, kind = row["s"], row["kind"]
        files.append(dict(metadata[fid], source=source, kind=kind, n=row["n"]))
        group = totals[source, kind]
        group.update(n=row["n"], tz=row["tz"])
        for i, name in enumerate(fields):
            group[f"f{i}"] += populated(row, [name])
        if ctx.include_visibility:
            for attr in ATTRIBUTES:
                sp = attr.get("special")
                group[attr["id"]] += row["stated" if sp == "tz" else sp] if sp else populated(row, attr["fields"])
        for name in _SHARED:
            for value in row[name + "_values"]:
                identifiers[name][value].add(source)
    groups = [dict(counts, s=s, kind=k) for (s, k), counts in sorted(totals.items())]
    ctx._identifiers = identifiers
    ctx._cache.update(fields=fields, groups=groups)
    ctx._cache[json.dumps(("file_groups",))] = files
    if ctx.include_visibility:
        ctx._cache["visibility"] = [dict(s=g["s"], t=g["kind"], n=g["n"],
            a={a["id"]: g[a["id"]] for a in ATTRIBUTES}) for g in sorted(groups, key=lambda g: -g["n"])]
    return True
