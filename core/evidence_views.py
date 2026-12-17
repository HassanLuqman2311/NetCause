"""Evidence visibility and missing-evidence analysis, computed only from stored events, files and relationships."""
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from core.config import PROJECT_ROOT
from core.evidence_sufficiency import assess

EXPECTED_SOURCES = ["apache", "auth", "dns", "vpn", "suricata", "firewall"]
ISO_MIN = "%Y-%m-%dT%H:%M"
OUT_FMT = "%Y-%m-%d %H:%M"


def _scope(start, end):
    sql, params = "", []
    if start:
        sql += " AND timestamp >= ?"
        params.append(start)
    if end:
        sql += " AND timestamp <= ?"
        params.append(end)
    return sql, params


def _pct(count, total):
    return round((count or 0) / total * 100, 1) if total else 0.0


# ------------------------------------------------------------------ visibility

def visibility(conn, inv, start=None, end=None):
    sc, sp = _scope(start, end)
    rows = conn.execute(
        "SELECT source_type, COUNT(*) AS n, SUM(source_ip IS NOT NULL) AS ip, SUM(destination_ip IS NOT NULL) AS dip, "
        "SUM(username IS NOT NULL) AS usr, SUM(host IS NOT NULL) AS hst, SUM(tz_assumed = 0) AS tz_ok, "
        "MIN(timestamp) AS first, MAX(timestamp) AS last FROM events WHERE investigation_id = ?" + sc +
        " GROUP BY source_type ORDER BY n DESC", [inv] + sp).fetchall()
    sources = [r["source_type"] for r in rows]
    stats = {r["source_type"]: {"n": r["n"], "first": r["first"], "last": r["last"]} for r in rows}
    norm = {r["source_type"]: {"source_ip": _pct(r["ip"], r["n"]), "destination_ip": _pct(r["dip"], r["n"]),
                               "username": _pct(r["usr"], r["n"]), "host": _pct(r["hst"], r["n"]),
                               "tz_ok": _pct(r["tz_ok"], r["n"])} for r in rows}
    etypes = {s: [] for s in sources}
    for r in conn.execute("SELECT source_type, event_type, COUNT(*) AS n FROM events WHERE investigation_id = ?" + sc +
                          " GROUP BY source_type, event_type ORDER BY n DESC", [inv] + sp):
        etypes[r["source_type"]].append({"type": r["event_type"], "n": r["n"]})

    extra = {}
    for s in sources:
        counts, total = Counter(), 0
        for r in conn.execute("SELECT extra_json FROM events WHERE investigation_id = ? AND source_type = ? "
                              "AND extra_json IS NOT NULL LIMIT 2000", (inv, s)):
            total += 1
            try:
                d = json.loads(r["extra_json"])
            except ValueError:
                continue
            for k, v in d.items():
                if v is not None and v != "":
                    counts[k] += 1
        extra[s] = {"sample": total, "fields": {k: _pct(c, total) for k, c in counts.most_common()}}

    def key_pct(s, *needles):
        best = 0.0
        for k, p in extra[s]["fields"].items():
            if any(x in k.lower() for x in needles):
                best = max(best, p)
        return best

    caps = [
        ("Source address", lambda s: norm[s]["source_ip"]),
        ("Destination address", lambda s: norm[s]["destination_ip"]),
        ("Account name", lambda s: norm[s]["username"]),
        ("Recording host", lambda s: norm[s]["host"]),
        ("Timezone stated in the log", lambda s: norm[s]["tz_ok"]),
        ("Requested URL or domain", lambda s: key_pct(s, "url", "domain")),
        ("Alert signature", lambda s: key_pct(s, "signature")),
        ("Session identifier", lambda s: key_pct(s, "session")),
    ]
    matrix = [{"label": label, "cells": {s: fn(s) for s in sources}} for label, fn in caps]
    missing = {s: [m["label"] for m in matrix if m["cells"][s] == 0] for s in sources}
    return {"sources": sources, "stats": stats, "etypes": etypes, "extra": extra, "matrix": matrix, "missing": missing}


def experiment_rows():
    path = Path(PROJECT_ROOT) / "docs" / "experiments.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return None
    rows = []
    for m in data.get("missing_sources", []):
        a = m.get("answerability", {})
        rec = m.get("recall")
        rows.append({"scenario": m.get("scenario"), "relationships": m.get("relationships"), "tp": m.get("tp"),
                     "fn": m.get("fn"), "recall": "n/a" if rec is None else f"{rec * 100:.0f}%",
                     "supported": a.get("Supported"), "partial": a.get("Partially supported"),
                     "unsupported": a.get("Unsupported")})
    return {"scope": data.get("scope"), "events": data.get("events"), "truth_pairs": data.get("truth_pairs"), "rows": rows}


# ------------------------------------------------------------------ missing evidence

def _gaps(conn, inv, source, start, end, threshold):
    sc, sp = _scope(start, end)
    keys = [r["k"] for r in conn.execute(
        "SELECT DISTINCT substr(timestamp, 1, 16) AS k FROM events WHERE investigation_id = ? AND source_type = ?" +
        sc, [inv, source] + sp)]
    # Sort distinct minutes only. SQLite may otherwise sort every event before deduplicating.
    keys.sort()
    found, prev = [], None
    for k in keys:
        cur = datetime.fromisoformat(k)
        if prev is not None:
            mins = (cur - prev).total_seconds() / 60
            if mins > threshold:
                found.append({"from": prev.strftime(OUT_FMT), "to": cur.strftime(OUT_FMT), "minutes": int(mins)})
        prev = cur
    found.sort(key=lambda g: -g["minutes"])
    return {"total": len(found), "top": found[:8]}


def missing_evidence(conn, inv, run_id=None, start=None, end=None, gap_minutes=30):
    sc, sp = _scope(start, end)
    ev = {r["source_type"]: dict(r) for r in conn.execute(
        "SELECT source_type, COUNT(*) AS n, MIN(timestamp) AS first, MAX(timestamp) AS last, SUM(tz_assumed) AS tz "
        "FROM events WHERE investigation_id = ?" + sc + " GROUP BY source_type", [inv] + sp)}
    files = {r["source_type"]: dict(r) for r in conn.execute(
        "SELECT source_type, COUNT(*) AS files, SUM(events_parsed = 0) AS empty, SUM(lines_unrecognized) AS unparsed "
        "FROM evidence_files WHERE investigation_id = ? GROUP BY source_type", (inv,))}
    from core.support import adjust_coverage
    adjust_coverage(conn, inv, files)
    names = list(EXPECTED_SOURCES) + sorted((set(ev) | set(files)) - set(EXPECTED_SOURCES))

    sources, limits = [], []
    for s in names:
        e, f = ev.get(s), files.get(s)
        status = "present" if e else ("none_in_scope" if f else "not_imported")
        sources.append({"source": s, "status": status, "files": (f or {}).get("files", 0),
                        "files_empty": (f or {}).get("empty") or 0, "events": (e or {}).get("n", 0),
                        "first": (e or {}).get("first"), "last": (e or {}).get("last"),
                        "unparsed": (f or {}).get("unparsed") or 0, "tz": (e or {}).get("tz") or 0})
        if status == "not_imported":
            limits.append({"kind": "known", "source": s, "text": f"No {s} evidence was imported. Questions that need this "
                           "source cannot be answered from this evidence set. Whether such a log exists elsewhere is not known."})
        elif status == "none_in_scope":
            limits.append({"kind": "known", "source": s, "text": f"{s} files are imported but hold no events in the selected scope."})
        else:
            if sources[-1]["files_empty"]:
                limits.append({"kind": "known", "source": s, "text": f"{sources[-1]['files_empty']} imported {s} file(s) produced no "
                               "primary events. Check the supporting evidence inventory for additional records."})
            if sources[-1]["unparsed"]:
                limits.append({"kind": "known", "source": s, "text": f"{sources[-1]['unparsed']} lines in imported {s} files were not "
                               "turned into events. Parsers keep only the event types they understand, so noise such as cron "
                               "lines or Suricata statistics is skipped on purpose."})
            if sources[-1]["tz"]:
                limits.append({"kind": "known", "source": s, "text": f"{sources[-1]['tz']} {s} events come from logs without timezone "
                               "data. UTC was assumed, so ordering against other sources depends on that assumption."})

    present = [x["source"] for x in sources if x["status"] == "present"]
    gaps = {}
    for s in present:
        gaps[s] = _gaps(conn, inv, s, start, end, gap_minutes)
        if gaps[s]["total"]:
            top = gaps[s]["top"][0]
            limits.append({"kind": "unexplained", "source": s, "text": f"{s}: {gaps[s]['total']} period(s) with no events for more than "
                           f"{gap_minutes} minutes. The longest is {top['minutes']} minutes ({top['from']} to {top['to']} UTC). "
                           "The cause is not determined. Genuine inactivity, log rotation, a file that was not collected and a "
                           "parser limit are all possible."})

    coverage = []
    if present:
        o_first = min(datetime.fromisoformat(ev[s]["first"]) for s in present)
        o_last = max(datetime.fromisoformat(ev[s]["last"]) for s in present)
        for s in present:
            late = (datetime.fromisoformat(ev[s]["first"]) - o_first).total_seconds() / 60
            early = (o_last - datetime.fromisoformat(ev[s]["last"])).total_seconds() / 60
            if late >= gap_minutes or early >= gap_minutes:
                coverage.append({"source": s, "starts_after": int(late), "ends_before": int(early)})

    base_items = assess(conn, inv, run_id, start, end)
    base = {i["question"]: i["status"] for i in base_items}
    impact = []
    for s in present:
        alt = assess(conn, inv, run_id, start, end, exclude_sources=(s,))
        impact.append({"source": s, "changes": [{"question": i["question"], "before": base[i["question"]], "after": i["status"]}
                                                for i in alt if base.get(i["question"]) != i["status"]]})

    rel = {"pairs": [], "per_source": {}, "total": 0}
    if run_id:
        for r in conn.execute(
                "SELECT ea.source_type AS a, eb.source_type AS b, COUNT(*) AS n FROM relationships r "
                "JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
                "WHERE r.run_id = ? GROUP BY a, b ORDER BY n DESC", (run_id,)):
            rel["pairs"].append({"a": r["a"], "b": r["b"], "n": r["n"]})
            rel["total"] += r["n"]
            for s in {r["a"], r["b"]}:
                rel["per_source"][s] = rel["per_source"].get(s, 0) + r["n"]

    return {"sources": sources, "coverage": coverage, "gaps": gaps, "limits": limits, "impact": impact, "rel": rel,
            "baseline": [{"question": i["question"], "status": i["status"], "missing": i["missing"]}
                         for i in base_items if i["status"] != "Supported"],
            "counts": {"known": sum(1 for x in limits if x["kind"] == "known"),
                       "unexplained": sum(g["total"] for g in gaps.values())},
            "gap_minutes": gap_minutes}


def missing_lines(d):
    lines = [x["text"] for x in d["limits"]]
    lines += [f"Not fully supported: {b['question']} ({b['status']}). {b['missing']}" for b in d["baseline"]]
    return lines