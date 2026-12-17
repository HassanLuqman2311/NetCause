"""Nine-category missing-evidence analysis. Wraps core.missing_context.analyze and corrects its coverage logic."""
from core import missing_context as mc, perf
from core.coverage import fmt, source_coverage

_old = dict(mc.CATEGORIES)
if "parser_unsupported" not in mc.CATEGORIES:
    mc.CATEGORIES.clear()
    mc.CATEGORIES.update({
        "source_not_supplied": _old["source_not_supplied"],
        "attribute_unavailable": dict(_old["attribute_unavailable"], label="Required attribute unavailable in supplied evidence",
            definition="Events exist and NetCause's parser can extract the field, but too few events carry it."),
        "parser_unsupported": {"label": "Parser does not support the attribute", "color": "#b45309",
            "definition": "No NetCause parser for this source extracts the field. It may exist in the original log, which is kept unchanged."},
        "no_events_in_window": {"label": "Source supplied, no relevant events in window", "color": "#0e7490",
            "definition": "Files of this source were imported, but none of their events fall in the selected scope."},
        "internal_gap": {"label": "Internal coverage gap", "color": "#475569",
            "definition": "A source recorded nothing for longer than the threshold between two of its own events. Observed, cause unknown."},
        "documented_collection": _old["documented_collection"],
        "documented_retention": _old["documented_retention"],
        "integrity_discrepancy": _old["integrity_discrepancy"],
        "unexplained_gap": {"label": "Unexplained evidence gap", "color": "#7f1d1d",
            "definition": "A source has no events at the start or end of a selected window or documented collection period. No cause is established."},
    })

PARSER_EMITS = {  # fields each NetCause parser can fill (a declared assumption, checked by tests)
    "apache": {"source_ip", "username", "host", "extra.method", "extra.url", "extra.status", "extra.bytes", "extra.user_agent", "extra.referer", "extra.vhost"},
    "auth": {"source_ip", "username", "host", "extra.process", "extra.pid", "extra.method", "extra.port", "extra.command"},
    "dns": {"source_ip", "host", "extra.domain", "extra.qtype"},
    "vpn": {"source_ip", "username", "host", "extra.vpn_ip"},
    "suricata": {"source_ip", "destination_ip", "host", "extra.signature", "extra.signature_id", "extra.category", "extra.severity",
                 "extra.proto", "extra.dest_port", "extra.action"},
    "firewall": {"source_ip", "destination_ip", "host", "extra.action", "extra.proto", "extra.src_port", "extra.dst_port"},
    "pcap": {"source_ip", "destination_ip", "host", "extra.proto", "extra.src_port", "extra.dst_port", "extra.dest_port", "extra.packets",
             "extra.bytes", "extra.duration_s", "extra.tcp_flags", "extra.initiator_certain", "extra.domain", "extra.qtype",
             "extra.answers", "extra.rcode", "extra.method", "extra.url", "extra.user_agent", "extra.packet"},
}
RAW_HINT = {"extra.flow_id": "Suricata EVE records carry a flow_id, but NetCause's Suricata parser does not store it. The raw record is preserved, so a parser extension could recover it."}
ORDER = list(mc.CATEGORIES)


def _qlist(a, ids):
    by = {q["id"]: q for q in a["questions"]}
    return [{"id": i, "question": by[i]["question"], "status": by[i]["status"]} for i in sorted(ids) if i in by]


def integrity_gap(source, filename, recorded, now, questions=None):
    return {"category": "integrity_discrepancy", "kind": "hash", "source": source, "title": f"File hash changed since import: {filename}",
            "missing": f"A verifiable copy of {filename}",
            "verified": f"The SHA-256 re-computed now is {now[:16]}..., but {recorded[:16]}... was recorded at import.",
            "assumed": "None.", "unknown": "When and why the file changed. A changed hash does not identify who or what changed it.",
            "questions": questions or [], "relationships": {"count": 0, "text": "Not computed."}, "segment": None,
            "resolvers": [{"source": source, "imported": True, "note": "re-import from the original evidence"}], "required": True,
            "certainty": "verified"}


def _base_findings_analyze(conn, inv, run_id=None, start=None, end=None, gap_minutes=30, verify_hashes=False, max_hash_mb=300,
            limitations=None, catalog=None, collection_periods=None):
    counts_index = mc.RelationshipCounts(conn, run_id)
    gm = min(max(int(gap_minutes), 5), 10080)
    if collection_periods is None:
        cov = perf.cached(conn, inv, "source_coverage", [start, end, gm],
                          lambda: source_coverage(conn, inv, start, end, gm))
    else:
        cov = source_coverage(conn, inv, start, end, gm, collection_periods)
    # Coverage already measured the same time bounds. Omit files with no events in scope.
    spans = {r["source"]: (r["first"], r["last"]) for r in cov["sources"] if r["events"]}
    a = mc.analyze(conn, inv, run_id, start, end, gm, verify_hashes, max_hash_mb, limitations, catalog,
                   counts_index=counts_index, spans=spans)
    no_events = {i["source"] for i in a["inventory"] if i["status"] == "files_no_events"}
    ex = {e["source"]: e["questions"] for e in a["expected"]}
    gaps = []
    for g in a["gaps"]:
        if g["kind"] == "coverage":
            continue                      # replaced by per-source coverage below
        g = dict(g)
        if g["kind"] == "silence" and g["category"] == "unexplained_gap":
            g["category"], g["certainty"] = "internal_gap", "observed; cause unknown"
        elif g["kind"] == "source" and g["source"] in no_events:
            g["category"] = "no_events_in_window"
            g["title"] = f"Source supplied, no relevant events in the window: {g['source']}"
        elif g["kind"] == "attribute" and g["source"] in PARSER_EMITS and g.get("field") not in PARSER_EMITS[g["source"]]:
            g["category"] = "parser_unsupported"
            g["title"] = f"Parser does not support: {g['field']} in {g['source']}"
            g["verified"] += f" No NetCause parser for {g['source']} extracts this field."
            g["unknown"] = RAW_HINT.get(g["field"], "Whether the original log held the value is not known.")
        elif g["kind"] == "identifier":
            fields = g["title"].split(": ", 1)[-1].split(" / ")
            if not any(f in fs for f in fields for fs in PARSER_EMITS.values()):
                g["category"] = "parser_unsupported"
                g["title"] = "Parser does not support the required identifier: " + " / ".join(fields)
                g["verified"] += " No NetCause parser extracts any of these fields."
                g["unknown"] = " ".join(RAW_HINT[f] for f in fields if f in RAW_HINT) or g["unknown"]
        g.setdefault("certainty", "documented, not verified" if g["category"].startswith("documented") else
                     "verified" if g["category"] == "integrity_discrepancy" else "verified (counted from stored events)")
        gaps.append(g)
    for c in cov["sources"]:
        for side, key in (("leading", "leading_gap_min"), ("trailing", "trailing_gap_min")):
            m = c[key]
            if c["events"] and m is not None and m >= gm:
                lo, hi = (c["window_start"], c["first"]) if side == "leading" else (c["last"], c["window_end"])
                n_rel = counts_index.window(c["source"], lo, hi)
                gaps.append({"category": "unexplained_gap", "kind": "coverage", "source": c["source"],
                    "title": f"{c['source']}: no events for the {'first' if side == 'leading' else 'last'} {m} minutes of the {c['basis']}",
                    "missing": f"{c['source']} records from {fmt(lo)} to {fmt(hi)}",
                    "verified": f"{c['source']} has events from {fmt(c['first'])} to {fmt(c['last'])}. The {c['basis']} runs {fmt(c['window_start'])} to {fmt(c['window_end'])}.",
                    "assumed": "None. Whether this source was expected to record during the whole window is not known.",
                    "unknown": "Whether logging was inactive, not collected, not supplied or simply quiet is not determined.",
                    "questions": _qlist(a, ex.get(c["source"], [])),
                    "relationships": {"count": n_rel, "text": f"{n_rel} relationships involve events from other sources in this period." if run_id else "No correlation run is selected."},
                    "segment": {"from": lo, "to": hi, "text": f"{m} minutes ({side})"},
                    "resolvers": [{"source": c["source"], "imported": True, "note": "obtain the rest of this log"}],
                    "required": bool(ex.get(c["source"])), "certainty": "verified against the window; cause unknown", "minutes": m})
    gaps.sort(key=lambda g: (ORDER.index(g["category"]), g["source"] or "", g["title"]))
    for i, g in enumerate(gaps, 1):
        g["id"] = f"G{i}"
    a["gaps"], a["coverage"], a["categories"] = gaps, cov, mc.CATEGORIES
    a["counts"] = {c: sum(1 for g in gaps if g["category"] == c) for c in mc.CATEGORIES}
    return a
EQUIV = {"dns": ("dns_query", "DNS query information"), "apache": ("http_request", "HTTP request information")}


def _uncached_analyze(conn, inv, run_id=None, start=None, end=None, gap_minutes=30, verify_hashes=False, max_hash_mb=300,
            limitations=None, catalog=None, collection_periods=None):
    a = _base_findings_analyze(conn, inv, run_id, start, end, gap_minutes, verify_hashes, max_hash_mb, limitations, catalog, collection_periods)
    sql, base = "SELECT COUNT(*) FROM events WHERE investigation_id = ? AND source_type = 'pcap' AND event_type = ?", None
    for g in a["gaps"]:
        if g["kind"] != "source" or g["category"] != "source_not_supplied" or g["source"] not in EQUIV:
            continue
        etype, what = EQUIV[g["source"]]
        q, p = sql, [inv, etype]
        if start:
            q, p = q + " AND timestamp >= ?", p + [start]
        if end:
            q, p = q + " AND timestamp <= ?", p + [end]
        n = conn.execute(q, p).fetchone()[0]
        if not n:
            continue
        g["title"] = f"Separate {g['source']} log not supplied; {what} is available through the packet capture"
        g["verified"] += f" {what} is available: {n} {etype} events decoded from the imported packet capture."
        g["assumed"] = "None."
        g["unknown"] = (f"What an independent {g['source']} log would add (server-side view, replies, a longer period) is not known. "
                        "The capture-derived records are decoded from the capture and are not an independent source.")
        g["resolvers"] = [{"source": g["source"], "imported": False, "note": "optional: an independent log would corroborate the capture-derived records"}]
        g["required"] = False
        g["available_via"] = "pcap"
        g["certainty"] = "verified (counted from stored events)"
    return a


def analyze(conn, inv, run_id=None, start=None, end=None, gap_minutes=30, verify_hashes=False, max_hash_mb=300,
            limitations=None, catalog=None, collection_periods=None):
    """Cached for the default call (stored limitations file, default catalog, no hash re-check)."""
    if verify_hashes or limitations is not None or catalog is not None or collection_periods is not None:
        return _uncached_analyze(conn, inv, run_id, start, end, gap_minutes, verify_hashes, max_hash_mb, limitations, catalog, collection_periods)
    return perf.cached(conn, inv, "missing", {"run": run_id, "start": start, "end": end, "gap": gap_minutes},
                       lambda: _uncached_analyze(conn, inv, run_id, start, end, gap_minutes, False, max_hash_mb, None, None, None))
