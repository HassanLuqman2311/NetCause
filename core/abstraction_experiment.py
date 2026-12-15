"""Evidence abstraction experiment: detailed vs flow-level vs aggregated evidence.

Runs on in-memory copies. Aggregated records are computed from the real flow records, exist only in the copy,
and are never stored in the investigation. Original evidence is fingerprinted before and after.
"""
import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone

from core.answerability import evaluate_investigation
from core.correlation import run_correlation
from core.time_experiments import _copy_table, fingerprint
from core.visibility import (ATTRIBUTES, PARTIAL, SUPPORTED, UNAVAILABLE, UNSUPPORTED, build_profile, evaluate_capabilities,
                             load_groups, summarize_capabilities)
from database.db import SCHEMA_PATH

TABLES_SQL = """
CREATE TABLE IF NOT EXISTS visibility_experiments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    params_json TEXT NOT NULL, result_json TEXT NOT NULL, fingerprint_json TEXT NOT NULL
);
"""
DEFINITIONS = {
    "detailed": "Every stored event of the base evidence (decoded capture events: flows, DNS queries and responses, HTTP requests).",
    "flow": "Only the flow records. One record per conversation, with addresses, ports, protocol, packet and byte totals, flags and duration.",
    "aggregated": "Flow records grouped by source address, destination address, destination port and protocol within a time bucket. "
                  "Keeps counts, drops source ports, flags, durations, host names and exact times.",
}
RANK = {"observed": 3, "partial": 2, "absent": 1, "not_applicable": 1, "present_not_extracted": 1, "unavailable": 0}

def ensure_tables(conn):
    conn.executescript(TABLES_SQL)
    conn.commit()


def _scope(start, end):
    sql, params = "", []
    if start:
        sql += " AND timestamp >= ?"
        params.append(start)
    if end:
        sql += " AND timestamp <= ?"
        params.append(end)
    return sql, params


def working_copy(conn, inv, start, end, pcap_only):
    wc = sqlite3.connect(":memory:")
    wc.row_factory = sqlite3.Row
    wc.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    wc.execute("PRAGMA foreign_keys = ON")
    _copy_table(conn, wc, "investigations", "id = ?", [inv])
    _copy_table(conn, wc, "evidence_files", "investigation_id = ?", [inv])
    sc, sp = _scope(start, end)
    where = "investigation_id = ?" + sc + (" AND source_type = 'pcap'" if pcap_only else "")
    _copy_table(conn, wc, "events", where, [inv] + sp)
    wc.commit()
    return wc


def to_flow_level(wc, inv):
    wc.execute("DELETE FROM events WHERE investigation_id = ? AND event_type != 'flow'", (inv,))
    wc.commit()


def to_aggregated(wc, inv, bucket_s):
    rows = wc.execute(
        "SELECT evidence_file_id AS f, timestamp, source_ip, destination_ip, json_extract(extra_json, '$.dest_port') AS dp, "
        "json_extract(extra_json, '$.proto') AS pr, COALESCE(json_extract(extra_json, '$.packets'), 0) AS pk, "
        "COALESCE(json_extract(extra_json, '$.bytes'), 0) AS bt FROM events WHERE investigation_id = ? "
        "AND event_type = 'flow' ORDER BY id", (inv,)).fetchall()
    buckets = {}
    for r in rows:
        b = int(datetime.fromisoformat(r["timestamp"]).timestamp() // bucket_s * bucket_s)
        a = buckets.setdefault((b, r["f"], r["source_ip"], r["destination_ip"], r["dp"], r["pr"]), {"flows": 0, "packets": 0, "bytes": 0})
        a["flows"] += 1
        a["packets"] += r["pk"]
        a["bytes"] += r["bt"]
    wc.execute("DELETE FROM events WHERE investigation_id = ?", (inv,))
    out = []
    for n, ((b, file_id, src, dst, dp, pr), a) in enumerate(sorted(buckets.items(), key=lambda kv: kv[0][0]), 1):
        ts = datetime.fromtimestamp(b, timezone.utc).isoformat(timespec="milliseconds")
        extra = {"proto": pr, "dest_port": dp, "flows": a["flows"], "packets": a["packets"], "bytes": a["bytes"],
                 "bucket_seconds": bucket_s}
        out.append((inv, file_id, ts, 0, "pcap", "flow_aggregate", src, dst, None, None,
                    f"Aggregate of {a['flows']} flows {src} -> {dst}:{dp} {pr} in a {bucket_s} s bucket",
                    f"derived aggregate of {a['flows']} flow records (not an original record)", "aggregate of flow records",
                    n, json.dumps(extra)))
    wc.executemany("INSERT INTO events (investigation_id, evidence_file_id, timestamp, tz_assumed, source_type, event_type, "
                   "source_ip, destination_ip, username, host, description, raw_evidence, source_file, source_line, extra_json) "
                   "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", out)
    wc.commit()
    return sorted(a["flows"] for a in buckets.values())[:30]


def measure(wc, inv, window_s, time_label):
    groups = load_groups(wc, inv)
    prof = build_profile(groups)
    caps = evaluate_capabilities(prof)
    csum = summarize_capabilities(caps)
    n, distinct, first, last = wc.execute(
        "SELECT COUNT(*), COUNT(DISTINCT substr(timestamp, 1, 19)), MIN(timestamp), MAX(timestamp) FROM events").fetchone()
    run = run_correlation(wc, inv, window_seconds=window_s)
    cats = {r["category"]: r["n"] for r in wc.execute(
        "SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? GROUP BY category", (run["run_id"],))}
    ans = evaluate_investigation(wc, inv, run["run_id"])
    return {"available": True, "reason": "", "events": n, "time_resolution": time_label,
            "timeline": {"distinct_seconds": distinct, "first": first, "last": last},
            "attributes": {"status": {k: v["status"] for k, v in prof["attributes"].items()},
                           "counts": {s: sum(1 for v in prof["attributes"].values() if v["status"] == s)
                                      for s in ("observed", "partial", "absent", "not_applicable")}},
            "capabilities": {"counts": csum["counts"], "total": csum["total"], "index": csum["index"],
                             "detail": [{"id": c["id"], "status": c["status"]} for c in caps]},
            "relationships": {"total": run["relationships"], "by_category": cats},
            "answerability": {"summary": ans["summary"], "index": ans["index"], "coverage_percent": ans["coverage"]["percent"]}}


def _unavailable(cid, label, reason):
    return {"id": cid, "label": label, "definition": DEFINITIONS[cid], "available": False, "reason": reason}


def _compare(cfg, base):
    bs, cs = base["attributes"]["status"], cfg["attributes"]["status"]
    lost = [a["id"] for a in ATTRIBUTES if RANK[bs[a["id"]]] >= 2 and RANK[cs[a["id"]]] <= 1]
    degraded = [a["id"] for a in ATTRIBUTES if bs[a["id"]] == "observed" and cs[a["id"]] == "partial"]
    worse = [d["id"] for d, b in zip(cfg["capabilities"]["detail"], base["capabilities"]["detail"])
             if (d["status"] == UNSUPPORTED and b["status"] != UNSUPPORTED) or (d["status"] == PARTIAL and b["status"] == SUPPORTED)]
    cfg["attributes"]["lost"], cfg["attributes"]["degraded"], cfg["capabilities"]["weakened"] = lost, degraded, worse
    cfg["timeline"]["events_retained"] = round(cfg["events"] / base["events"], 4) if base["events"] else None
    cfg["timeline"]["completeness_vs_detailed"] = (round(cfg["timeline"]["distinct_seconds"] / base["timeline"]["distinct_seconds"], 4)
                                                   if base["timeline"]["distinct_seconds"] else None)


def run_experiment(conn, inv, start=None, end=None, bucket_s=60, window_s=300, max_events=100000, save=True):
    bucket_s, window_s = min(max(int(bucket_s), 1), 3600), min(max(int(window_s), 1), 86400)
    ensure_tables(conn)
    sc, sp = _scope(start, end)
    n_pcap = conn.execute("SELECT COUNT(*) FROM events WHERE investigation_id = ? AND source_type = 'pcap'" + sc, [inv] + sp).fetchone()[0]
    n_flow = conn.execute("SELECT COUNT(*) FROM events WHERE investigation_id = ? AND source_type = 'pcap' AND event_type = 'flow'" + sc,
                          [inv] + sp).fetchone()[0]
    pcap_base = n_pcap > 0
    n_base = n_pcap if pcap_base else conn.execute("SELECT COUNT(*) FROM events WHERE investigation_id = ?" + sc, [inv] + sp).fetchone()[0]
    if n_base > max_events:
        raise ValueError(f"{n_base} events in the base evidence. Set a start and end time (limit {max_events}).")
    before = fingerprint(conn, inv, start, end)
    notes = [] if pcap_base else ["No packet capture is imported, so the base is all stored events and the flow-level and aggregated "
                                  "representations are unavailable."]
    configs = []
    if n_base == 0:
        configs.append(_unavailable("detailed", "Detailed evidence", "No events in the selected scope."))
    else:
        wc = working_copy(conn, inv, start, end, pcap_base)
        try:
            configs.append(dict({"id": "detailed", "label": "Detailed evidence", "definition": DEFINITIONS["detailed"],
                                 "base": "pcap" if pcap_base else "all"},
                                **measure(wc, inv, window_s, "event level")))
        finally:
            wc.close()
    no_flow = "No flow records exist, because no packet capture with flow records is imported in this scope."
    if n_flow == 0:
        configs.append(_unavailable("flow", "Flow-level evidence", no_flow))
        configs.append(_unavailable("aggregated", "Aggregated evidence", no_flow))
    else:
        wc = working_copy(conn, inv, start, end, True)
        try:
            to_flow_level(wc, inv)
            configs.append(dict({"id": "flow", "label": "Flow-level evidence", "definition": DEFINITIONS["flow"]},
                                **measure(wc, inv, window_s, "event level")))
        finally:
            wc.close()
        wc = working_copy(conn, inv, start, end, True)
        try:
            sizes = to_aggregated(wc, inv, bucket_s)
            cfg = dict({"id": "aggregated", "label": f"Aggregated evidence ({bucket_s} s buckets)",
                        "definition": DEFINITIONS["aggregated"]}, **measure(wc, inv, window_s, f"{bucket_s} s bucket"))
            cfg["aggregate_sizes"] = sizes
            configs.append(cfg)
        finally:
            wc.close()
    base = configs[0]
    for c in configs[1:]:
        if c["available"] and base["available"]:
            _compare(c, base)
    after = fingerprint(conn, inv, start, end)
    result = {"base": base.get("base"), "configs": configs, "notes": notes, "original_unchanged": before == after}
    rec = {"params": {"start": start, "end": end, "bucket_seconds": bucket_s, "window_seconds": window_s},
           "result": result, "fingerprint": {"before": before, "after": after}}
    if save:
        conn.execute("INSERT INTO visibility_experiments (investigation_id, params_json, result_json, fingerprint_json) VALUES (?,?,?,?)",
                     (inv, json.dumps(rec["params"]), json.dumps(result), json.dumps(rec["fingerprint"])))
        conn.commit()
    return dict(rec, **result)


def list_experiments(conn, inv):
    ensure_tables(conn)
    out = []
    for r in conn.execute("SELECT * FROM visibility_experiments WHERE investigation_id = ? ORDER BY id DESC", (inv,)):
        d = dict(r)
        for k in ("params", "result", "fingerprint"):
            d[k] = json.loads(d.pop(k + "_json"))
        out.append(d)
    return out


def get_experiment(conn, xid):
    ensure_tables(conn)
    r = conn.execute("SELECT * FROM visibility_experiments WHERE id = ?", (xid,)).fetchone()
    if not r:
        return None
    d = dict(r)
    for k in ("params", "result", "fingerprint"):
        d[k] = json.loads(d.pop(k + "_json"))
    return d
