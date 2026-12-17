"""Performance layer: persistent result cache, one-scan summary, indexes, warm-up and slow-page log.

Cached results are keyed by investigation, kind and parameters, and carry a stamp. The stamp changes when evidence is
imported or removed, integrity analysis is run, or a config file changes, so a stale result is never served.
In-memory working copies are never cached.
"""
from contextlib import ExitStack
import copy
import weakref
import json
import threading
import time
from pathlib import Path

from core.config import PROJECT_ROOT, VERSION

SLOW_SECONDS = 0.8
MEM_LIMIT = 64
KEEP_PER_KIND = 20
_MEM = {}
_LOCKS = weakref.WeakValueDictionary()
_LOCKS_GUARD = threading.Lock()
_READY = set()

TABLE_SQL = """
CREATE TABLE IF NOT EXISTS analysis_cache (
    investigation_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    params TEXT NOT NULL,
    stamp TEXT NOT NULL,
    built_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    seconds REAL,
    payload TEXT NOT NULL,
    PRIMARY KEY (investigation_id, kind, params)
)"""

INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_events_inv_src_time ON events (investigation_id, source_type, timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_events_file_line ON events (evidence_file_id, source_line)",
    "CREATE INDEX IF NOT EXISTS idx_events_inv_src_type ON events (investigation_id, source_type, event_type)",
    "CREATE INDEX IF NOT EXISTS idx_events_inv_dst ON events (investigation_id, destination_ip)",
    "CREATE INDEX IF NOT EXISTS idx_rel_run_b ON relationships (run_id, event_b_id)",
    "CREATE INDEX IF NOT EXISTS idx_rel_run_cat ON relationships (run_id, category)",
)
CONFIG_FILES = ("custom_questions.json", "evidence_limitations.json")


def dbfile(conn):
    for r in conn.execute("PRAGMA database_list"):
        if r[1] == "main":
            return r[2] or ""
    return ""


def _ensure(conn, path):
    if path not in _READY:
        conn.execute(TABLE_SQL)
        conn.commit()
        _READY.add(path)


def stamp(conn, inv, *, integrity=True, version=VERSION):
    """Changes only when this investigation's evidence, integrity runs or config files change."""
    f = conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0), COALESCE(SUM(events_parsed), 0), COALESCE(SUM(size_bytes), 0) "
                     "FROM evidence_files WHERE investigation_id = ?", (inv,)).fetchone()
    try:
        integ = conn.execute("SELECT COALESCE(MAX(id), 0) FROM integrity_runs WHERE investigation_id = ?", (inv,)).fetchone()[0] if integrity else 0
    except Exception:
        integ = 0
    try:
        removed = conn.execute("SELECT COUNT(*) FROM evidence_removals WHERE investigation_id = ?", (inv,)).fetchone()[0]
    except Exception:
        removed = 0
    paths = [tuple(r) for r in conn.execute(
        "SELECT id,path,sha256 FROM evidence_files WHERE investigation_id=? ORDER BY id", (inv,))]
    import hashlib
    from core.support import stamp as support_stamp
    mt = [version, hashlib.sha256(json.dumps([paths, support_stamp(conn, inv)]).encode()).hexdigest()]
    for n in CONFIG_FILES:
        p = Path(PROJECT_ROOT) / "config" / n
        mt.append(p.stat().st_mtime_ns if p.exists() else 0)
    return f"{f[0]}-{f[1]}-{f[2]}-{f[3]}-{integ}-{removed}-{'-'.join(map(str, mt))}"

def _lock(key):
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.Lock())


def cached(conn, inv, kind, params, fn):
    """Return fn() through the persistent cache. The result is normalised through JSON, so it looks the same whether
    freshly built or read back. Treat it as read-only (copy before changing it)."""
    path = dbfile(conn)
    if not path or conn.in_transaction:            # never commit a caller transaction
        return fn()
    # An integrity run affects findings and reports, but never changes stored events.
    evidence_only = {"summary", "activity", "gaps", "source_coverage", "question_evidence_v2", "vis_groups",
                     "report_timestamps", "report_inventory"}
    # These RC21 aggregate formats and their semantics are unchanged. Preserve
    # them through RC27. Run findings always use the current version.
    compatible = {"question_evidence_v2", "vis_groups", "source_coverage", "gaps"}
    version = "0.12.0-rc21" if kind in compatible and VERSION in ("0.12.0-rc22", "0.12.0-rc23", "0.12.0-rc24", "0.12.0-rc25", "0.12.0-rc26", "0.12.0-rc27") else VERSION
    st = stamp(conn, inv, integrity=kind not in evidence_only, version=version)
    pkey = json.dumps(params, sort_keys=True, default=str)
    key = (path, inv, kind, pkey)
    hit = _MEM.get(key)
    if hit and hit[0] == st:
        return hit[1]
    with _lock(key), ExitStack() as build:
        hit = _MEM.get(key)
        if hit and hit[0] == st:
            return hit[1]
        _ensure(conn, path)
        row = conn.execute("SELECT stamp, payload FROM analysis_cache WHERE investigation_id = ? AND kind = ? AND params = ?",
                           (inv, kind, pkey)).fetchone()
        if row and row["stamp"] == st:
            data = json.loads(row["payload"])
        else:
            # Only the first caller for this exact uncached report checks the queue.
            # Parallel builds can invalidate each other's scans by writing caches.
            if kind == "missing" and isinstance(params, dict) and not params.get("start") and not params.get("end"):
                from core.field_index import needs_large_scan
                if needs_large_scan(conn, inv):
                    build.enter_context(_lock((path, "missing-build")))
                    st = stamp(conn, inv, integrity=True, version=version)
            t0 = time.perf_counter()
            payload = json.dumps(fn(), default=str)
            data = json.loads(payload)
            conn.execute("INSERT OR REPLACE INTO analysis_cache (investigation_id, kind, params, stamp, seconds, payload) "
                         "VALUES (?,?,?,?,?,?)", (inv, kind, pkey, st, round(time.perf_counter() - t0, 3), payload))
            conn.execute("DELETE FROM analysis_cache WHERE investigation_id = ? AND kind = ? AND rowid NOT IN "
                         "(SELECT rowid FROM analysis_cache WHERE investigation_id = ? AND kind = ? ORDER BY rowid DESC LIMIT ?)",
                         (inv, kind, inv, kind, KEEP_PER_KIND))
            conn.commit()
        if len(_MEM) >= MEM_LIMIT:
            _MEM.pop(next(iter(_MEM)), None)
        _MEM[key] = (st, data)
        return data


def summary(conn, inv):
    """Everything the Overview, Events and Timeline pages need about sources, event types and activity, from one scan."""
    def build():
        groups, hourly = [], {}
        persistent = bool(dbfile(conn)) and not conn.in_transaction
        if persistent:
            conn.execute("""CREATE TABLE IF NOT EXISTS file_rollups(
                file_id INTEGER PRIMARY KEY REFERENCES evidence_files(id) ON DELETE CASCADE,
                parsed INTEGER NOT NULL, digest TEXT NOT NULL, payload TEXT NOT NULL)""")
        files_in_scope = conn.execute(
            "SELECT id,events_parsed,sha256 FROM evidence_files WHERE investigation_id=? ORDER BY id", (inv,)).fetchall()
        for fid, parsed, digest in files_in_scope:
            cached_file = persistent and conn.execute(
                "SELECT payload FROM file_rollups WHERE file_id=? AND parsed=? AND digest=?",
                (fid, parsed, digest)).fetchone()
            if cached_file:
                rows = json.loads(cached_file[0])
            else:
                # Unary + excludes the case-wide index from SQLite planning. The file ID
                # leads the unique file/line index, while ownership is still checked.
                rows = [dict(r) for r in conn.execute("""
                    SELECT source_type AS s,event_type AS t,substr(timestamp,1,13) AS h,
                           COUNT(*) AS n,MIN(timestamp) AS a,MAX(timestamp) AS b,SUM(tz_assumed) AS tz
                    FROM events WHERE evidence_file_id=? AND +investigation_id=? GROUP BY s,t,h""", (fid, inv))]
                if persistent:
                    with conn:
                        conn.execute("""INSERT OR REPLACE INTO file_rollups
                            SELECT id,events_parsed,sha256,? FROM evidence_files
                            WHERE id=? AND investigation_id=? AND events_parsed=? AND sha256=?""",
                            (json.dumps(rows), fid, inv, parsed, digest))
            for row in rows:
                hourly[row["h"]] = hourly.get(row["h"], 0) + row["n"]
            groups.extend(rows)
        hours = [[key, hourly[key]] for key in sorted(hourly)]
        files = {r["s"]: r["f"] for r in conn.execute(
            "SELECT source_type AS s, COUNT(*) AS f FROM evidence_files WHERE investigation_id = ? GROUP BY source_type", (inv,))}
        by = {}
        for g in groups:
            d = by.setdefault(g["s"], {"source": g["s"], "events": 0, "first": g["a"], "last": g["b"], "tz": 0,
                                       "files": files.get(g["s"], 0)})
            d["events"] += g["n"]
            d["tz"] += g["tz"]
            d["first"] = min(d["first"], g["a"])
            d["last"] = max(d["last"], g["b"])
        sources = sorted(by.values(), key=lambda d: -d["events"])
        return {"sources": sources, "total": sum(d["events"] for d in sources),
                "first": min((d["first"] for d in sources), default=None), "last": max((d["last"] for d in sources), default=None),
                "event_types": sorted({g["t"] for g in groups}), "hours": hours}
    return cached(conn, inv, "summary", "", build)


# ------------------------------------------------------------------ setup, warm-up, timing

def ensure_indexes(db_path):
    from database import db
    conn = db.connect(db_path)
    try:
        for sql in INDEXES:
            conn.execute(sql)
        conn.commit()
        conn.execute("PRAGMA optimize")
    finally:
        conn.close()


_BUSY = {"n": 0}


def warm_all(db_path):
    """Build the default cached results, smallest investigation first, one at a time.
    Covers the Overview, Missing evidence, Visibility and the Report, so the first click is already cached."""
    from database import db
    from core.field_index import build as index_fields
    conn = db.connect(db_path)
    try:
        sizes = [(r["id"], r["name"], conn.execute("SELECT COALESCE(SUM(events_parsed), 0) FROM evidence_files "
                                                   "WHERE investigation_id = ?", (r["id"],)).fetchone()[0])
                 for r in conn.execute("SELECT id, name FROM investigations")]
        for inv, name, _ in sorted(sizes, key=lambda x: x[2]):
            while _BUSY["n"] > 0:                  # let user requests go first
                time.sleep(0.5)
            from core.correlation import latest_run_id
            run = latest_run_id(conn, inv)
            steps = (
                ("summary", lambda: summary(conn, inv)),
                ("field index", lambda: index_fields(conn, inv)),
                ("answerability", lambda: __import__("core.shared", fromlist=["x"]).answerability(conn, inv, run, None, None)),
                ("visibility", lambda: __import__("core.visibility", fromlist=["x"]).visibility_report(conn, inv, None, None, "all")),
                ("missing evidence", lambda: __import__("core.findings", fromlist=["x"]).analyze(conn, inv, run, None, None, 30, False)),
                ("report", lambda: __import__("reports.report_generator", fromlist=["x"]).build_report(conn, inv, name, run, None, None)),
            )
            for label, fn in steps:
                while _BUSY["n"] > 0:
                    time.sleep(0.5)
                try:
                    t0 = time.perf_counter()
                    fn()
                    print(f"[perf] {name}: {label} ready ({time.perf_counter() - t0:.1f}s)", flush=True)
                except Exception as exc:
                    print(f"[perf] {name}: {label} skipped: {type(exc).__name__}: {exc}", flush=True)
            print(f"[perf] warmed investigation {name}", flush=True)
    finally:
        conn.close()

def _background(db_path, indexes=False):
    def run():
        try:
            if indexes:
                ensure_indexes(db_path)
            warm_all(db_path)
        except Exception as exc:
            print(f"[perf] background task failed: {type(exc).__name__}: {exc}", flush=True)
    threading.Thread(target=run, daemon=True).start()


def _patch_timeline_chart():
    """The timeline chart scans all events. Cache it per filter set."""
    import core.timeline as ct
    import ui.timeline_integrity_page as tp
    orig = ct.activity_buckets

    def fast(conn, inv, scale="linear", **filters):
        return copy.deepcopy(cached(conn, inv, "activity", {"scale": scale, "f": filters},
                                    lambda: orig(conn, inv, scale=scale, **filters)))
    tp.activity_buckets = fast

def _patch_speedups():
    """Cache the expensive building blocks. In-memory working copies are never cached (cached() checks the file path)."""
    import core.coverage as coverage
    import core.missing_context as mc
    import core.visibility as vz

    if getattr(vz.load_groups, "_netcause_cached", False):
        return
    orig_groups = vz.load_groups

    def groups(conn, inv, start=None, end=None):
        return cached(conn, inv, "vis_groups", {"s": start, "e": end}, lambda: orig_groups(conn, inv, start, end))
    groups._netcause_cached = True
    vz.load_groups = groups                      # visibility_report, the report and the Visibility page now share one scan

    orig_gaps = mc._gaps

    def gaps(conn, inv, source, start, end, threshold):
        return cached(conn, inv, "gaps", {"src": source, "s": start, "e": end, "t": threshold},
                      lambda: orig_gaps(conn, inv, source, start, end, threshold))
    mc._gaps = coverage._gaps = gaps

def install(app, db_path):
    """Call once, after every register_* call in app.py."""
    from flask import g, request

    @app.before_request
    def _perf_start():
        g._perf_t = time.perf_counter()
        if not request.path.startswith("/static"):
            _BUSY["n"] += 1
            g._perf_busy = True

    @app.after_request
    def _perf_end(resp):
        t = getattr(g, "_perf_t", None)
        if getattr(g, "_perf_busy", False):
            _BUSY["n"] = max(0, _BUSY["n"] - 1)
            g._perf_busy = False
        if t is not None and not request.path.startswith("/static"):
            took = time.perf_counter() - t
            if took >= SLOW_SECONDS:
                app.logger.warning(json.dumps(dict(event="slow_request", method=request.method,
                                                   endpoint=request.endpoint, seconds=round(took, 3))))
        if getattr(g, "imported", False):
            _background(db_path)
        return resp

    _patch_timeline_chart()
    _patch_speedups()
    _background(db_path, indexes=True)
