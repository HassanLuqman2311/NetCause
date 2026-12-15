"""Investigation report: JSON, PDF and on-screen preview. Built from the shared services, so every page and the PDF agree."""
import json
import re
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from core import findings, perf, visibility as vz
from core import timeintegrity as ti
from core.coverage import fmt, source_coverage
from core.integrity import sha256_file
from core.missing_context import CATEGORIES, _relocated, _resolve_path
from core.ordering import classify_sequence
from core.shared import answerability, timestamp_stats
from core.timeparse import original_timestamp_text
from core.correlation import basis_label
LIMITATIONS = [
    "Relationships are correlations from shared identifiers and timing. None proves causality, a shared session or intent.",
    "Scores are design weights used to rank relationships. They are not probabilities.",
    "Logs without a timezone were stored as UTC and flagged. That is an assumption, so cross-source order depends on it.",
    "A missing log does not show that an event did not happen. Unsupported means these logs cannot answer the question.",
    "Attack labels from the dataset are used only to validate NetCause, never for correlation.",
    "No finding in this report asserts deletion, tampering or malicious activity.",
]
CAT_MEANING = {
    "direct_identifier": ("A shared identifier (such as a VPN tunnel address) links the records.", "That the same actor acted in both records."),
    "multi_field": ("More than one attribute (such as address and account) matches.", "A shared session, or any cause."),
    "single_field": ("One attribute, usually a source address, matches within the window.", "The same session, user or activity, or any cause."),
    "temporal_association": ("The events were recorded close together.", "Any relationship at all. They may be unrelated."),
}


def _scope_text(start, end):
    return "all stored events" if not (start or end) else f"{fmt(start)} to {fmt(end)}"


def _inventory(conn, inv, verify, max_mb=300):
    rows = [dict(r) for r in conn.execute(
        "SELECT f.id, f.filename, f.path, f.source_type, f.sha256, f.size_bytes, f.events_parsed, f.lines_total, f.lines_unrecognized, "
        "f.imported_at, MIN(e.timestamp) AS first, MAX(e.timestamp) AS last FROM evidence_files f "
        "LEFT JOIN events e ON e.evidence_file_id = f.id WHERE f.investigation_id = ? GROUP BY f.id ORDER BY f.id", (inv,))]
    from core.support import file_totals
    supporting = file_totals(conn, inv)
    for row in rows:
        row["supporting"] = supporting.get(row["id"], 0)
        row["lines_unrecognized"] -= row["supporting"]
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    mism = []
    for f in rows:
        if not verify:
            f["verification"] = "Not re-verified in this report (SHA-256 recorded at import)"
            continue
        p = _resolve_path(f["path"])
        if p is None:
            f["verification"] = "Cannot verify: original not found at the recorded path"
        elif p.stat().st_size > max_mb * 1048576:
            f["verification"] = f"Not re-verified: file larger than {max_mb} MB"
        else:
            now = sha256_file(p)
            if now == f["sha256"]:
                f["verification"] = f"Verified {checked_at}: re-computed SHA-256 matches the import record"
                if _relocated(f["path"], p):
                    f["verification"] += " (relocated copy)"
                    f["verified_path"] = str(p)
            elif _relocated(f["path"], p):
                f["verification"] = "Cannot verify original. Local candidate did not match the recorded hash."
            else:
                f["verification"] = f"MISMATCH {checked_at}: re-computed SHA-256 differs from the import record"
                mism.append((f, now))
    return rows, mism

def ts_semantics(r):
    if r["source_type"] == "pcap":
        try:
            ep = json.loads(r["extra_json"] or "{}").get("ts_epoch")
        except ValueError:
            ep = None
        return {"original": f"{ep} (epoch seconds)" if ep else "not kept by the earlier import; re-import the capture",
                "representation": "epoch seconds since 1970-01-01 UTC", "timezone": "none stated; UTC by definition of an epoch value",
                "assumption": "no assumption needed"}
    text, kind = original_timestamp_text(r["source_type"], r["raw_evidence"])
    rep = f"text ({kind})" if kind else "text"
    if r["tz_assumed"]:
        return {"original": text or "not found in the record", "representation": rep, "timezone": "none stated", "assumption": "UTC assumed"}
    return {"original": text or "not found in the record", "representation": rep, "timezone": "offset stated in the text", "assumption": "none"}


def recommendations(r):
    seen, out = set(), []
    for q in r["sufficiency"]:
        if q["status"] != "Supported":
            for a in q["missing_requirements"]:
                if a not in seen:
                    seen.add(a)
                    out.append(a)
    return out[:12] or ["None identified."]


def _base(p):
    return re.split(r"[\\/]", p or "")[-1]
def _build_report_uncached(conn, inv_id, inv_name, run_id=None, start=None, end=None, max_timeline=40, max_rels=25,
                 verify_hashes=False, gap_minutes=30):
    cov = perf.cached(conn, inv_id, "source_coverage", [start, end, gap_minutes],
                      lambda: source_coverage(conn, inv_id, start, end, gap_minutes))
    by_source = {c["source"]: c["events"] for c in cov["sources"] if c["events"]}
    total = sum(by_source.values())
    scope = _scope_text(start, end)
    stamps = perf.cached(conn, inv_id, "report_timestamps", [start, end, inv_name],
                         lambda: timestamp_stats(conn, inv_id, start, end, label=f"{inv_name}, {scope}"))
    row = conn.execute("SELECT * FROM correlation_runs WHERE id = ?", (run_id,)).fetchone() if run_id else None
    run = dict(row) if row else None
    cats, rels, hubs, temporal_ids, basis_counts = {}, [], [], [], {}
    if run:
        cats = {r["category"]: r["n"] for r in conn.execute("SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? GROUP BY category", (run_id,))}
        for r in conn.execute(
                "SELECT r.id, r.category, r.score, r.time_diff_seconds, r.reason, r.matched_json, r.event_a_id, r.event_b_id, "
                "ea.description AS a_desc, ea.source_type AS a_src, ea.source_file AS a_file, ea.source_line AS a_line, "
                "eb.description AS b_desc, eb.source_type AS b_src, eb.source_file AS b_file, eb.source_line AS b_line "
                "FROM relationships r JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id WHERE r.run_id = ? "
                "ORDER BY CASE r.category WHEN 'direct_identifier' THEN 0 WHEN 'multi_field' THEN 1 WHEN 'single_field' THEN 2 ELSE 3 END, "
                "r.score DESC, r.id LIMIT ?", (run_id, max_rels)):
            d = dict(r)
            d["matched"] = json.loads(d.pop("matched_json"))
            d["basis"] = basis_label(d["matched"], d["a_src"], d["b_src"])
            rels.append(d)
        hubs = [dict(r) for r in conn.execute(
            
            "SELECT r.event_b_id AS id, COUNT(*) AS n, e.description AS description, e.source_type AS source FROM relationships r "
            "JOIN events e ON e.id = r.event_b_id WHERE r.run_id = ? GROUP BY r.event_b_id HAVING n > 5 ORDER BY n DESC LIMIT 5", (run_id,))]
        temporal_ids = [i for r in conn.execute("SELECT event_a_id, event_b_id FROM relationships WHERE run_id = ? "
                                                "AND category = 'temporal_association' LIMIT 10", (run_id,)) for i in (r[0], r[1])]
        for r in conn.execute("SELECT r.matched_json AS m, ea.source_type AS a, eb.source_type AS b, COUNT(*) AS n FROM relationships r "
                              "JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id WHERE r.run_id = ? "
                              "GROUP BY r.matched_json, ea.source_type, eb.source_type", (run_id,)):
            k = basis_label(json.loads(r["m"]), r["a"], r["b"])
            basis_counts[k] = basis_counts.get(k, 0) + r["n"]

    ids = sorted({i for r in rels for i in (r["event_a_id"], r["event_b_id"])} | set(temporal_ids))
    ev_rows = []
    for i in range(0, len(ids), 400):
        chunk = ids[i:i + 400]
        ev_rows += [dict(r) for r in conn.execute(
            "SELECT e.id, e.timestamp, e.tz_assumed, e.source_type, e.host, e.username, e.source_ip, e.description, e.raw_evidence, "
            "e.source_line, e.extra_json, f.filename, f.sha256 FROM events e JOIN evidence_files f ON f.id = e.evidence_file_id "
            "WHERE e.id IN (%s)" % ",".join("?" * len(chunk)), chunk)]
    ev_rows = [r for r in ev_rows if (not start or r["timestamp"] >= start) and (not end or r["timestamp"] <= end)]
    ev_rows.sort(key=lambda r: (r["timestamp"], r["filename"], r["source_line"], r["id"]))
    ev_rows = ev_rows[:max_timeline]
    iruns = ti.list_runs(conn, inv_id)
    irun = ti.get_run(conn, iruns[0]["id"]) if iruns else None
    order = classify_sequence(conn, inv_id, [r["id"] for r in ev_rows], file_reliable=ti.file_reliability(irun)) if ev_rows else \
        {"pairs": [], "counts": {}, "stats": {}, "notes": [], "conflicts": []}
    cls_of = {p["b"]: p for p in order["pairs"]}
    timeline = []
    for r in ev_rows:
        sem = ts_semantics(r)
        o = cls_of.get(r["id"])
        timeline.append({"event_id": r["id"], "timestamp_utc": r["timestamp"], "source": r["source_type"], "description": r["description"],
                         "evidence_file": r["filename"], "line": r["source_line"], "file_sha256": r["sha256"],
                         "identity": r["username"], "source_ip": r["source_ip"], "original_timestamp": sem["original"], "representation": sem["representation"], "timezone": sem["timezone"], "assumption": sem["assumption"],
                         "ordering": o["label"] if o else "First event shown", "ordering_reason": o["reason"] if o else ""})
    timeline_stamps = timestamp_stats(conn, inv_id, event_ids=[r["id"] for r in ev_rows],
                                      label=f"the {len(ev_rows)} events listed in the timeline section")

    res = answerability(conn, inv_id, run_id, start, end)
    qa = []
    for q in res["questions"]:
        qa.append({"id": q["id"], "relevance": q["relevance"], "answered_from": q["answered_from"], "question": q["question"], "status": q["status"], "evidence": q["evidence"], "missing": q["missing"],
                   "explanation": q["explanation"], "limitations": q["limitations"],
                   "supporting": [{"id": s["id"], "file": s["filename"], "line": s["line"], "source": s["source"]} for s in q["supporting_events"]],
                   "missing_requirements": [r["required"] for r in q["requirements"] if r["state"] != "met" and r["mandatory"]],
                   "additional_evidence": [r["required"] for r in q["requirements"] if r["state"] != "met"]})

    if verify_hashes:
        files, mism = _inventory(conn, inv_id, True)
    else:
        files, mism = perf.cached(conn, inv_id, "report_inventory", [], lambda: _inventory(conn, inv_id, False))
    checked = sum(f["verification"].startswith(("Verified ", "MISMATCH ")) for f in files)
    ma = findings.analyze(conn, inv_id, run_id, start, end, gap_minutes, False)
    for f, now in mism:
        ma["gaps"].append(findings.integrity_gap(f["source_type"], f["filename"], f["sha256"], now))
    ma["counts"]["integrity_discrepancy"] += len(mism)
    miss = [{"id": g["id"], "category": CATEGORIES[g["category"]]["label"], "category_key": g["category"], "source": g["source"] or "all",
             "title": g["title"], "window": (g["segment"] or {}).get("text") or "not tied to a period", "missing": g["missing"],
             "verified": g["verified"], "assumed": g["assumed"], "unknown": g["unknown"], "certainty": g.get("certainty", ""),
             "questions": [f"{q['id']} ({q['status']})" for q in g["questions"]],
             "additional": sorted({x["source"] + ": " + x["note"] for x in g["resolvers"] if not x["imported"]})} for g in ma["gaps"]]
    non_internal = [m for m in miss if m["category_key"] != "internal_gap"]
    lines = [f"[{m['category']}] {m['title']}. Verified: {m['verified']} Unknown: {m['unknown']}" for m in non_internal]
    n_int = sum(1 for m in miss if m["category_key"] == "internal_gap")
    if n_int:
        lines.append(f"{n_int} internal coverage gap(s) were observed. See Appendix C.")
    lines += [f"Not fully supported: {q['question']} ({q['status']})." for q in qa if q["status"] != "Supported"]

    vr = vz.visibility_report(conn, inv_id, start, end)
    grid = vr["cap_grid"]
    vis = []
    for r in vr["reps"]:
        e = {"id": r["id"], "label": r["label"], "events": r["events"], "available": r["available"], "reason": r["reason"]}
        if r["available"]:
            at = vr["profiles"][r["id"]]["attributes"]
            label = {a["id"]: a["label"] for a in vr["attributes"]}
            for st in ("observed", "partial", "absent", "not_applicable", "present_not_extracted"):
                e[st] = [label[k] for k, v in at.items() if v["status"] == st]
            cells = [g["cells"].get(r["id"]) for g in grid]
            e["capabilities"] = {k: cells.count(k) for k in ("Supported", "Partially supported", "Unsupported")}
            e["unsupported"] = [g["label"] for g in grid if g["cells"].get(r["id"]) == "Unsupported"]
        vis.append(e)

    direct = cats.get("direct_identifier", 0)
    sm = res["summary"]
    points = [f"{total} events from {len(by_source)} evidence source(s) in {len(files)} file(s), scope: {scope}.",
              (f"Correlation run {run_id}: {sum(cats.values())} relationships ("
               + ", ".join(f"{CATEGORIES.get(k, {}).get('label', k) if k in CATEGORIES else k} {n}" for k, n in cats.items()) + ")."
               ) if run else "No correlation run was selected, so no relationships are reported.",
              f"Forensic questions: {sm['Supported']} supported, {sm['Partially supported']} partially supported, {sm['Unsupported']} unsupported.",
              f"Timestamps ({stamps['scope']}): {stamps['explicit_offset']} state an offset, {stamps['inherent_utc']} are epoch values (UTC by definition), {stamps['without_timezone']} have no timezone and were stored as UTC by assumption.",
              f"Missing-evidence findings: {len(non_internal)} (plus {n_int} internal coverage gaps). None is evidence of deletion or tampering."]
    outcome = ("No events are in scope." if not total else
               "The evidence supports a description of what the logs recorded and when. " +
               ("It holds no direct identifier linking records across sources, so activity cannot be attributed to a user or session and no causal link is established."
                if not direct else f"{direct} relationship(s) rest on a direct identifier. The others are associations by address, account or timing."))
    return {
        "investigation": inv_name, "investigation_id": inv_id, "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": {"start": start, "end": end, "text": scope}, "gap_minutes": gap_minutes,
        "evidence_files": files, "events_by_source": by_source, "events_total": total, "coverage": cov,
        "timestamps": stamps, "timeline_timestamps": timeline_stamps,
        "correlation_run": run, "relationships_by_category": cats, "top_relationships": rels, "hub_events": hubs,
        "timeline": timeline, "ordering": order,
        "sufficiency": qa, "sufficiency_summary": {k: sm[k] for k in ("Supported", "Partially supported", "Unsupported")},
        "answerability": {"index": res["index"], "index_relevant": res["index_relevant"], "relevant": res["relevant"], "coverage_relevant": res["coverage_relevant"], "coverage": res["coverage"], "questions": qa},
        "missing": miss, "missing_counts": ma["counts"], "missing_lines": lines, "missing_evidence": lines,
        "visibility": vis, "summary_points": points, "outcome": outcome, "limitations": [l for l in LIMITATIONS if stamps["without_timezone"] or not l.startswith("Logs without a timezone")], "basis_counts": basis_counts,
        "integrity_checked": bool(files) and checked == len(files),
        "hash_checks": {"requested": bool(verify_hashes), "checked": checked, "total": len(files), "mismatched": len(mism)}, "include": ["inventory", "relationships", "timeline", "answerability", "missing"],
    }


def write_json(report, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)


# ------------------------------------------------------------------ PDF

def build_story(report):
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import PageBreak, Paragraph, Spacer, Table, TableStyle
    ss, navy = getSampleStyleSheet(), colors.HexColor("#0f1b2d")
    S = {"title": ParagraphStyle("t", parent=ss["Title"], fontSize=22, textColor=navy, alignment=0),
         "h1": ParagraphStyle("h1", parent=ss["Heading1"], fontSize=14, textColor=navy, spaceBefore=14, spaceAfter=6),
         "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=11, textColor=navy, spaceBefore=8, spaceAfter=4),
         "body": ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12),
         "small": ParagraphStyle("s", parent=ss["BodyText"], fontSize=7.5, leading=9.5)}
    COLOR = {"Supported": "#166534", "Partially supported": "#92400e", "Unsupported": "#991b1b"}
    inc, st = set(report.get("include", [])), []

    def P(t, s="small"):
        return Paragraph(escape(str(t)), S[s])

    def tag(t):
        return Paragraph(f'<font color="{COLOR.get(t, "#334155")}"><b>{escape(str(t))}</b></font>', S["small"])

    def H1(t): st.append(Paragraph(escape(t), S["h1"]))
    def H2(t): st.append(Paragraph(escape(t), S["h2"]))
    def B(t): st.append(P(t, "body"))

    def BL(items):
        for i in items:
            st.append(Paragraph("&bull; " + escape(str(i)), S["body"]))

    def T(rows, widths, head=True):
        data = [[c if not isinstance(c, str) else P(c) for c in r] for r in rows]
        if head:
            data[0] = [Paragraph("<b>" + escape(str(c)) + "</b>", S["small"]) if isinstance(c, str) else c for c in rows[0]]
        t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1 if head else 0)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")), ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#94a3b8")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")])]))
        st.append(t)
        st.append(Spacer(1, 6))

    r = report
    checks = r["hash_checks"]
    hash_status = (f"Recomputed {checks['checked']} of {checks['total']} hashes. Mismatches: {checks['mismatched']}."
                   if checks["requested"] else "Recorded at import. No hashes recomputed for this report.")
    st.append(Paragraph("Digital Forensic Investigation Report", S["title"]))
    T([["Investigation", f"{r['investigation']} (ID {r['investigation_id']})"], ["Generated (UTC)", r["generated_at_utc"]],
       ["Scope", r["scope"]["text"]], ["Evidence hashes", hash_status]], [4, 14], head=False)
    H1("1. Executive Summary")
    BL(r["summary_points"])
    H2("Overall outcome")
    B(r["outcome"])
    H2("Important limitations")
    BL(r["limitations"][:4])

    H1("2. Investigation Scope")
    run = r["correlation_run"]
    T([["Item", "Value"], ["Investigation", f"{r['investigation']} (ID {r['investigation_id']})"], ["Analysis window", r["scope"]["text"]],
       ["Correlation run", (f"Run {run['id']}: window {run['window_seconds']} s, run scope {run['scope_start'] or 'all'} to {run['scope_end'] or 'all'}, "
                            f"{run['events_in_scope']} events analysed, {run['relationships']} relationships") if run else "none selected"],
       ["Evidence sources", ", ".join(f"{s} ({n})" for s, n in r["events_by_source"].items()) or "none"],
       ["Boundaries", "Only stored, parsed events are analysed. Raw files are not modified. Parsers keep only the record types they understand."]], [4, 14])
    B("Relationship counts describe the selected run. The timeline shows sampled linked events within the report window.")

    if "inventory" in inc:
        H1("3. Evidence Inventory and Integrity")
        T([["File", "Source", "Events", "First event (UTC)", "Last event (UTC)", "SHA-256 (start)", "Verification"]] +
          [[f["filename"], f["source_type"], str(f["events_parsed"]), (f["first"] or "")[:19].replace("T", " "), (f["last"] or "")[:19].replace("T", " "),
            f["sha256"][:16] + "...", f["verification"]] for f in r["evidence_files"]], [3.2, 1.4, 1.2, 2.5, 2.5, 2.6, 4.6])
        B("A hash is called verified only when the original file was found and re-hashed in this report. Full hashes are in Appendix E.")

    H1("4. Evidence Coverage Analysis")
    cv = r["coverage"]
    T([["Evidence source", "First event", "Last event", "Event count", "Selected window", "Coverage status", "Internal gaps"]] +
      [[c["source"], fmt(c["first"]), fmt(c["last"]), str(c["events"]),
        f"{fmt(c['window_start'])} to {fmt(c['window_end'])}" if c["basis"] else "none selected (expected period unknown)", c["status"],
        f"{c['internal_gap_count']} (longest {c['longest_internal_gap_min']} min)"] for c in cv["sources"]], [2.2, 2.4, 2.4, 1.5, 3.4, 3.4, 2.7])
    BL(cv["explanation"])
    if cv["clusters"]:
        T([["Observation period", "Sources"]] + [[f"{fmt(c['from'])} to {fmt(c['to'])}", ", ".join(c["sources"])] for c in cv["clusters"]], [9, 9])

    if "relationships" in inc:
        H1("5. Correlation Findings")
        cats = r["relationships_by_category"]
        if cats:
            T([["Category", "Count", "What it supports", "What it does not establish"]] +
              [[CATEGORIES.get(k, {}).get("label", k) if k in CATEGORIES else k, str(n), CAT_MEANING.get(k, ("", ""))[0], CAT_MEANING.get(k, ("", ""))[1]] for k, n in cats.items()], [3.6, 1.4, 6.5, 6.5])
            if r["basis_counts"]:
                T([["Basis of relationship", "Count"]] + [[k, str(n)] for k, n in sorted(r["basis_counts"].items(), key=lambda kv: -kv[1])], [9, 3])
            T([["Events", "Basis", "Category", "Score", "Gap", "Matched"]] +
              [[f"#{x['event_a_id']} to #{x['event_b_id']} ({x['a_src']}, {x['b_src']})", x["basis"], x["category"], str(x["score"]), f"{x['time_diff_seconds']:.0f} s",
                ", ".join(f"{k} = {v}" for k, v in x["matched"].items()) or "none (timing only)"] for x in r["top_relationships"]], [3.8, 3.6, 2.2, 1.0, 1.2, 6.2])
            for h in r["hub_events"]:
                B(f"Event #{h['id']} ({h['source']}) is the target of {h['n']} relationships. Links into one event from a common identifier are weak evidence.")
            B("Correlation settings: single-field links into one event are limited to the nearest three per source, and identifiers shared by many events are scored lower. Both settings are design choices.")
        else:
            B("No relationships to report.")

    if "timeline" in inc:
        H1("6. Timeline Reconstruction")
        if r["timeline"]:
            T([["Event", "Source", "Identity recorded", "Original timestamp", "Normalized (UTC)", "Timezone", "Ordering vs previous"]] +
              [[f"#{e['event_id']}", e["source"], e["identity"] or "not recorded", f"{e['original_timestamp']} [{e['representation']}]", e["timestamp_utc"][:19].replace("T", " "), f"{e['timezone']}. {e['assumption']}", e["ordering"]]
               for e in r["timeline"]], [1.4, 1.5, 2.3, 3.6, 2.8, 3.2, 3.2])
            o = r["ordering"]["counts"]
            B("Ordering of consecutive listed events: " + ", ".join(f"{k} {v}" for k, v in o.items()) + ".")
            BL(["Confirmed: same source clock, or stated timezones with timestamps further apart than the tolerance. Assumption-dependent: holds only if UTC was the right assumption for a log without timezone. Unknown: no ordering evidence. Conflicting: the evidence contradicts itself.",
                "The identity column shows only an identity recorded in the event itself. Events close in time are not attributed to the same person or account.",
                "No timestamps were estimated or changed, and no clock anomaly is interpreted as tampering."] + r["ordering"]["notes"])
            ts = r["timeline_timestamps"]
            B(f"Timestamp statistics for {ts['scope']}: {ts['without_timezone']} of {ts['total']} have no stated timezone.")
        else:
            B("No timeline events to report.")
        ts = r["timestamps"]
        T([["Timestamp statistic", "Count", "Scope"], ["Total events examined", str(ts["total"]), ts["scope"]],
           ["Offset stated in the log text", str(ts["explicit_offset"]), ts["scope"]],
           ["Epoch values (UTC by definition, no assumption)", str(ts["inherent_utc"]), ts["scope"]],
           ["No timezone; UTC assumed", str(ts["without_timezone"]), ts["scope"]],
           ["Successfully normalized", str(ts["normalized"]), ts["scope"]],
           ["Invalid timestamps among stored events", str(ts["invalid_or_unparseable"]), "by construction; see note"],
           ["Lines not parsed at import", str(ts["lines_not_parsed"]), "all imported files"]], [7, 2.5, 8.5])
        B(ts["note"])

    if "answerability" in inc:
        H1("7. Forensic Question Answerability")
        a_ = r["answerability"]
        B(f"Index over all {len(r['sufficiency'])} catalog questions: {a_['index']} of 100 (requirement coverage {a_['coverage']['percent']}%). This counts questions that need sources not supplied "
          f"({a_['relevant']['not_supplied']} of them). Relevant to the supplied evidence: {a_['relevant']['questions']} questions, index {a_['index_relevant']}, coverage {a_['coverage_relevant']['percent']}% "
          f"({a_['coverage_relevant']['met']} of {a_['coverage_relevant']['total']} requirements). Both are completeness measures, not probabilities.")
        T([["Forensic question", "Verdict", "Answered from", "Supporting events", "Missing requirements", "Explanation"]] +
          [[q["question"] + " [" + q["relevance"] + "]", tag(q["status"]), ", ".join(q["answered_from"]) or "none",
            "; ".join(f"#{s['id']} {_base(s['file'])}:{s['line']}" for s in q["supporting"][:3]) or "none",
            "; ".join(q["missing_requirements"]) or "none", q["explanation"][:160]] for q in r["sufficiency"]], [3.4, 2.3, 1.6, 3.8, 3.8, 3.1])

    if "missing" in inc:
        H1("8. Missing Evidence Analysis")
        T([["Category", "Findings"]] + [[CATEGORIES[k]["label"], str(n)] for k, n in r["missing_counts"].items()], [10, 3])
        BL(["Verified means counted from stored events. Assumed means taken from documentation NetCause cannot check. Unknown means not determinable.", "A gap is never evidence of deletion, tampering or malicious activity."])
        main = [m for m in r["missing"] if m["category_key"] != "internal_gap"]
        T([["Category", "Source", "Window", "Missing", "Questions affected", "Certainty", "Additional evidence needed"]] +
          [[m["category"], m["source"], m["window"], m["title"], ", ".join(m["questions"]) or "none", m["certainty"], ", ".join(m["additional"]) or "none"] for m in main], [2.7, 1.5, 2.2, 4.4, 2.8, 2.0, 2.4])

    H1("9. Evidence Visibility and Abstraction")
    for v in r["visibility"]:
        if v["id"] == "all":
            continue
        if not v["available"]:
            B(f"{v['label']}: unavailable. {v['reason']}")
    T([["Representation", "Events", "Observed", "Partial", "Absent or not applicable", "In raw evidence, not extracted", "Capabilities S / P / U"]] +
      [[v["label"], str(v["events"]), ", ".join(v["observed"]) or "none", ", ".join(v["partial"]) or "none", ", ".join(v["absent"] + v["not_applicable"]) or "none", ", ".join(v["present_not_extracted"]) or "none",
        f"{v['capabilities']['Supported']} / {v['capabilities']['Partially supported']} / {v['capabilities']['Unsupported']}"] for v in r["visibility"] if v["available"]], [3.0, 1.1, 3.6, 1.8, 3.2, 3.4, 2.0])
    B("Absent or not applicable: the stored events carry no value. In raw evidence, not extracted: the capture or log contains it, but NetCause's parser does not store it, so it could be recovered by extending the parser. Flow records are derived by NetCause from the capture and are not an independent source.")

    H1("10. Conclusion and Limitations")
    if "answerability" in inc:
        H2("What the evidence supports")
        BL([q["question"] for q in r["sufficiency"] if q["status"] == "Supported"][:8] or ["Nothing is fully supported."])
        H2("What remains uncertain")
        BL([f"{q['question']} ({q['status']})" for q in r["sufficiency"] if q["status"] != "Supported"] or ["Nothing."])
    H2("What cannot be concluded")
    BL(["That activity in different sources was performed by the same user, session or actor, unless a direct identifier links it.", "That one event caused another.", "Why any evidence is missing, or that anything happened in a gap."])
    if "answerability" in inc:
        H2("Recommended additional evidence")
        BL(recommendations(r))

    st.append(PageBreak())
    if "timeline" in inc:
        H1("Appendix A. Event References")
        T([["Event", "Source", "File", "Line", "Description"]] + [[f"#{e['event_id']}", e["source"], e["evidence_file"], str(e["line"]), e["description"][:90]] for e in r["timeline"]], [1.5, 1.6, 4, 1.3, 9.6])
    if "relationships" in inc:
        H1("Appendix B. Detailed Relationship Records")
        T([["Event A", "Event B", "Category", "Score", "Reason"]] + [[f"#{x['event_a_id']} {_base(x['a_file'])}:{x['a_line']}", f"#{x['event_b_id']} {_base(x['b_file'])}:{x['b_line']}", x["category"], str(x["score"]), x["reason"]] for x in r["top_relationships"]], [3.6, 3.6, 2.0, 1.0, 7.8])
    if "missing" in inc:
        H1("Appendix C. All Missing-Evidence Findings")
        T([["ID", "Category", "Finding", "Verified", "Unknown"]] + [[m["id"], m["category"], m["title"], m["verified"], m["unknown"]] for m in r["missing"]], [1, 2.6, 4.2, 5.4, 4.8])
    H1("Appendix D. Technical Methodology")
    BL(["Events are parsed from the original files into a normalized schema. Each keeps its source file, line number and the file's SHA-256.",
        "Coverage is measured per source. Leading and trailing gaps exist only against a selected window or documented period.",
        "Correlation matches source addresses and accounts. Default scores add design weights (address 20, account 25, tunnel address 40, proximity 5 to 10) and subtract 10 for common identifiers. Scores rank links and are not probabilities.",
        "Answerability: each question has requirements evaluated on stored events. Status is Supported only if every mandatory requirement is met.",
        "Ordering uses file order of reliable files, timestamp differences above a tolerance and stated timezones. Unknown and conflicting orders are reported, never resolved."])
    if "inventory" in inc:
        H1("Appendix E. Full Evidence Inventory")
        T([["File", "Source", "Size (bytes)", "Imported (UTC)", "SHA-256"]] + [[f["filename"], f["source_type"], str(f["size_bytes"]), f["imported_at"], f["sha256"]] for f in r["evidence_files"]], [3.2, 1.4, 1.8, 2.6, 9.0])
    if r.get("version"):
        B("NetCause " + r["version"])
    if "run_details" in r:
        H2("Correlation configuration")
        B(json.dumps(r["run_details"].get("options", "Unavailable for historical run"), sort_keys=True))
    if "case" in r:
        H1("Case record and investigator findings")
        B("Case-wide history, up to 100 latest entries of each type. Investigator statements are self-reported.")
        for k, v in r["case"].items():
            if v:
                B(f"{k.capitalize()} · {v}")
        for entry in r.get("workspace", []):
            B(f"{entry['kind']} · {entry['created']} · Event {entry['event_id']} · {entry['note']} · {entry['tags']}")
        H2("Hypotheses and experiments")
        for row in r.get("hypotheses", []):
            h = json.loads(row["result"])
            B(f"{h['title']} · {h['verdict']} · Run {h['run']} · Path {h['path']} · Missing {h['missing']} · Counterexamples {h['contrary']}")
        for table in ("time_experiments", "visibility_experiments", "missing_experiments"):
            for row in r.get(table, []):
                B(f"{table} #{row['id']} · {row['created_at']} · {row['params_json']}")
        H2("Custody")
        for entry in r.get("custody", []):
            B(f"{entry['created']} · {entry['actor']} · {entry['activity']} · {entry['detail']}")
    return st


def story_text(story):
    out = []

    def walk(x):
        if isinstance(x, (list, tuple)):
            for i in x:
                walk(i)
        elif hasattr(x, "_cellvalues"):
            walk(x._cellvalues)
        elif hasattr(x, "text"):
            out.append(re.sub("<[^>]+>", "", x.text))
    walk(story)
    return "\n".join(out)


def write_pdf(report, path):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.platypus import SimpleDocTemplate

    def deco(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#475569"))
        canvas.drawString(1.5 * cm, A4[1] - 1 * cm, f"NetCause forensic report | Investigation {report['investigation']} (ID {report['investigation_id']})")
        canvas.drawString(1.5 * cm, 0.9 * cm, f"Generated {report['generated_at_utc']} UTC")
        canvas.drawRightString(A4[0] - 1.5 * cm, 0.9 * cm, f"{report['investigation']} | Page {doc.page}")
        canvas.restoreState()
    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=1.5 * cm, rightMargin=1.5 * cm, topMargin=1.8 * cm, bottomMargin=1.6 * cm)
    doc.build(build_story(report), onFirstPage=deco, onLaterPages=deco)


def build_report(conn, inv_id, inv_name, run_id=None, start=None, end=None, max_timeline=40, max_rels=25,
                 verify_hashes=False, gap_minutes=30):
    """Cached unless hashes are re-verified (that reads the files, so it always runs)."""
    if run_id is not None and not conn.execute(
            "SELECT 1 FROM correlation_runs WHERE investigation_id=? AND id=?", (inv_id, run_id)).fetchone():
        raise ValueError("Correlation run does not belong to this investigation.")
    if verify_hashes:
        return _build_report_uncached(conn, inv_id, inv_name, run_id, start, end, max_timeline, max_rels, True, gap_minutes)
    params = {"version": 2, "run": run_id, "s": start, "e": end, "t": max_timeline, "r": max_rels, "g": gap_minutes, "n": inv_name}
    result = perf.cached(conn, inv_id, "report", params,
                       lambda: _build_report_uncached(conn, inv_id, inv_name, run_id, start, end, max_timeline, max_rels, False, gap_minutes))
    return dict(result, generated_at_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"))
