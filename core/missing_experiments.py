"""Controlled missing-evidence experiments on in-memory working copies.

Original evidence is only read and is fingerprinted before and after. Parameters, seed and affected event IDs are saved.
Simulated collection and retention limitations are added to the copy's analysis as documented limitations.
"""
import json
import random
import re
from datetime import datetime, timedelta

from core.correlation import run_correlation
from core.missing_context import analyze
from core.question_catalog import NAME_RE
from core.time_experiments import fingerprint, make_working_copy
from core.timeutil import to_bound
# ui/missing_page.py: replace "from core.missing_context import analyze, to_markdown" with
#from core.findings import analyze
from core.missing_context import to_markdown
# core/missing_experiments.py: replace "from core.missing_context import analyze" with
#from core.findings import analyze
KINDS = ("remove_source", "remove_records", "remove_attribute", "collection_limit", "retention_limit")
FIELD_RE = re.compile(r"^(source_ip|destination_ip|username|host|extra\.[A-Za-z0-9_]+)$")
TABLES_SQL = """
CREATE TABLE IF NOT EXISTS missing_experiments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    kind TEXT NOT NULL, source_type TEXT NOT NULL,
    params_json TEXT NOT NULL, result_json TEXT NOT NULL, fingerprint_json TEXT NOT NULL
);
"""


def ensure_tables(conn):
    conn.executescript(TABLES_SQL)
    conn.commit()


def _delete(wc, ids):
    wc.executemany("DELETE FROM events WHERE id = ?", [(i,) for i in ids])
    wc.commit()


def apply(wc, inv, kind, source, p):
    """Returns (affected ids, simulated documented limitation or None)."""
    rows = [r["id"] for r in wc.execute("SELECT id FROM events WHERE investigation_id = ? AND source_type = ? ORDER BY id", (inv, source))]
    if not rows:
        raise ValueError(f"No {source} events in the selected scope, so there is nothing to modify. Nothing is simulated.")
    if kind == "remove_source":
        _delete(wc, rows)
        return rows, None
    if kind == "remove_records":
        sql, prm = "SELECT id FROM events WHERE investigation_id = ? AND source_type = ?", [inv, source]
        if p.get("win_from"):
            sql, prm = sql + " AND timestamp >= ?", prm + [p["win_from"]]
        if p.get("win_to"):
            sql, prm = sql + " AND timestamp <= ?", prm + [p["win_to"]]
        ids = [r["id"] for r in wc.execute(sql + " ORDER BY id", prm)]
        fr = float(p.get("fraction", 1.0))
        if not 0 < fr <= 1:
            raise ValueError("fraction must be above 0 and at most 1")
        chosen = sorted(random.Random(int(p.get("seed", 1))).sample(ids, int(round(fr * len(ids))))) if fr < 1 else ids
        _delete(wc, chosen)
        return chosen, None
    if kind == "remove_attribute":
        field = p.get("field") or ""
        if not FIELD_RE.match(field):
            raise ValueError("field must be source_ip, destination_ip, username, host or extra.<name>")
        if field.startswith("extra."):
            ids = [r["id"] for r in wc.execute("SELECT id FROM events WHERE investigation_id = ? AND source_type = ? AND "
                                               "json_extract(extra_json, ?) IS NOT NULL ORDER BY id", (inv, source, "$." + field[6:]))]
            wc.execute("UPDATE events SET extra_json = json_remove(extra_json, ?) WHERE investigation_id = ? AND source_type = ? "
                       "AND extra_json IS NOT NULL", ("$." + field[6:], inv, source))
        else:
            ids = [r["id"] for r in wc.execute(f"SELECT id FROM events WHERE investigation_id = ? AND source_type = ? AND {field} IS NOT NULL ORDER BY id", (inv, source))]
            wc.execute(f"UPDATE events SET {field} = NULL WHERE investigation_id = ? AND source_type = ?", (inv, source))
        wc.commit()
        return ids, None
    if kind == "collection_limit":
        keep = [t for t in (p.get("event_types") or []) if NAME_RE.match(t)]
        if not keep:
            raise ValueError("event_types must name at least one event type to keep")
        drop = [r["id"] for r in wc.execute("SELECT id FROM events WHERE investigation_id = ? AND source_type = ? AND event_type NOT IN (%s) ORDER BY id"
                                            % ",".join("?" * len(keep)), [inv, source] + keep)]
        _delete(wc, drop)
        return drop, {"id": "SIM-COLLECTION", "kind": "collection", "source": source, "host": None, "from": None, "to": None,
                      "description": f"Simulated: {source} recorded only event types {', '.join(keep)}.", "documented_by": "experiment"}
    if kind == "retention_limit":
        hours = float(p.get("hours", 0))
        if hours <= 0:
            raise ValueError("hours must be above 0")
        last = wc.execute("SELECT MAX(timestamp) FROM events WHERE investigation_id = ? AND source_type = ?", (inv, source)).fetchone()[0]
        cutoff = (datetime.fromisoformat(last) - timedelta(hours=hours)).isoformat(timespec="milliseconds")
        drop = [r["id"] for r in wc.execute("SELECT id FROM events WHERE investigation_id = ? AND source_type = ? AND timestamp < ? ORDER BY id", (inv, source, cutoff))]
        _delete(wc, drop)
        return drop, {"id": "SIM-RETENTION", "kind": "retention", "source": source, "host": None, "from": None, "to": cutoff,
                      "description": f"Simulated: {source} retained only the last {hours:g} hours.", "documented_by": "experiment"}
    raise ValueError("unknown experiment kind")


def measure(wc, inv, window_s, gap_minutes, catalog, limitations):
    run = run_correlation(wc, inv, window_seconds=window_s)
    a = analyze(wc, inv, run["run_id"], None, None, gap_minutes, False, 0, limitations, catalog)
    by_source = {r[0]: r[1] for r in wc.execute("SELECT source_type, COUNT(*) FROM events WHERE investigation_id = ? GROUP BY source_type", (inv,))}
    return {"events": sum(by_source.values()), "by_source": by_source,
            "answerability": {"summary": a["answerability"]["summary"], "index": a["answerability"]["index"], "coverage_percent": a["answerability"]["coverage"]["percent"]},
            "question_status": {q["id"]: q["status"] for q in a["questions"]},
            "relationships": {"total": a["relationships"]["total"], "by_category": a["relationships"]["by_category"]},
            "gap_counts": a["counts"], "gaps": [{"category": g["category"], "source": g["source"], "title": g["title"]} for g in a["gaps"]]}


def compare(b, a):
    changed = [{"id": k, "before": v, "after": a["question_status"].get(k)} for k, v in b["question_status"].items() if a["question_status"].get(k) != v]
    key = lambda g: (g["category"], g["source"], g["title"])
    bk, ak = {key(g) for g in b["gaps"]}, {key(g) for g in a["gaps"]}
    return {"questions_changed": changed, "new_gaps": [dict(zip(("category", "source", "title"), k)) for k in sorted(ak - bk, key=str)],
            "resolved_gaps": [dict(zip(("category", "source", "title"), k)) for k in sorted(bk - ak, key=str)],
            "relationships_before": b["relationships"]["total"], "relationships_after": a["relationships"]["total"]}


def run_experiment(conn, inv, kind, source, params=None, start=None, end=None, window_s=300, gap_minutes=30,
                   catalog=None, save=True, max_events=100000):
    if kind not in KINDS:
        raise ValueError("kind must be one of " + ", ".join(KINDS))
    if not NAME_RE.match(source or ""):
        raise ValueError("source must be a simple name such as dns")
    params = dict(params or {})
    ensure_tables(conn)
    sql, prm = "SELECT COUNT(*) FROM events WHERE investigation_id = ?", [inv]
    if start:
        sql, prm = sql + " AND timestamp >= ?", prm + [start]
    if end:
        sql, prm = sql + " AND timestamp <= ?", prm + [end]
    if conn.execute(sql, prm).fetchone()[0] > max_events:
        raise ValueError(f"More than {max_events} events in scope. Set a start and end time.")
    before_fp = fingerprint(conn, inv, start, end)
    wc = make_working_copy(conn, inv, start, end)
    try:
        base = measure(wc, inv, window_s, gap_minutes, catalog, [])
        ids, sim = apply(wc, inv, kind, source, params)
        after = measure(wc, inv, window_s, gap_minutes, catalog, [sim] if sim else [])
    finally:
        wc.close()
    after_fp = fingerprint(conn, inv, start, end)
    result = {"kind": kind, "source": source, "params": dict(params, scope_start=start, scope_end=end, window_seconds=window_s, gap_minutes=gap_minutes),
              "affected": {"count": len(ids), "sample_ids": ids[:50]}, "baseline": base, "after": after, "comparison": compare(base, after),
              "simulated_limitation": sim, "original_unchanged": before_fp == after_fp,
              "notes": ["Baseline and modified analyses run on in-memory copies. Baseline uses no documented limitations, so results do not depend on the limitations file.",
                        "Records were removed or changed only in the copy."]}
    if save:
        conn.execute("INSERT INTO missing_experiments (investigation_id, kind, source_type, params_json, result_json, fingerprint_json) VALUES (?,?,?,?,?,?)",
                     (inv, kind, source, json.dumps(result["params"]), json.dumps(result), json.dumps({"before": before_fp, "after": after_fp})))
        from database.db import checkpoint
        checkpoint(conn)
        conn.commit()
    return result


def _row(r):
    d = dict(r)
    d["params"], d["result"], d["fingerprint"] = (json.loads(d.pop(k + "_json")) for k in ("params", "result", "fingerprint"))
    return d


def list_experiments(conn, inv):
    ensure_tables(conn)
    return [_row(r) for r in conn.execute("SELECT * FROM missing_experiments WHERE investigation_id = ? ORDER BY id DESC", (inv,))]


def get_experiment(conn, xid):
    ensure_tables(conn)
    r = conn.execute("SELECT * FROM missing_experiments WHERE id = ?", (xid,)).fetchone()
    return _row(r) if r else None
