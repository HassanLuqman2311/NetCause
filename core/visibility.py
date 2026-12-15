"""Evidence attribute inventory, representation analysis and forensic visibility matrix.

Everything is computed from stored events. An attribute is 'observed' only when stored events carry a value.
Values NetCause could only guess (a service from a port number, say) are never counted as evidence.
"""
import re

THRESHOLD = 0.95
COLUMNS = {"source_ip", "destination_ip", "host", "username"}
EXTRA_RE = re.compile(r"^extra\.[A-Za-z0-9_]+$")

ATTRIBUTES = [
    {"id": "source_ip", "label": "Source IP address", "group": "Network", "fields": ["source_ip"]},
    {"id": "destination_ip", "label": "Destination IP address", "group": "Network", "fields": ["destination_ip"]},
    {"id": "source_port", "label": "Source port", "group": "Network", "fields": ["extra.src_port", "extra.port"]},
    {"id": "destination_port", "label": "Destination port", "group": "Network",
     "fields": ["extra.dest_port", "extra.dst_port"]},
    {"id": "protocol", "label": "Protocol", "group": "Network", "fields": ["extra.proto"]},
    {"id": "traffic_volume", "label": "Traffic volume (bytes or packets)", "group": "Network",
     "fields": ["extra.bytes", "extra.packets"]},
    {"id": "timestamp", "label": "Timestamp", "group": "Time", "special": "timestamp"},
    {"id": "timestamp_zone", "label": "Timezone stated in the record", "group": "Time", "special": "tz"},
    {"id": "domain", "label": "Domain name", "group": "Identity", "fields": ["extra.domain"]},
    {"id": "hostname", "label": "Recording host name", "group": "Identity", "fields": ["host"]},
    {"id": "username", "label": "Username", "group": "Identity", "fields": ["username"]},
    {"id": "session_id", "label": "Session or flow identifier", "group": "Linking",
     "fields": ["extra.session_id", "extra.session", "extra.flow_id"]},
    {"id": "application_detail", "label": "Application detail (URL, method, process)", "group": "Application",
     "fields": ["extra.url", "extra.method", "extra.process"]},
    {"id": "alert_signature", "label": "Alert signature", "group": "Application", "fields": ["extra.signature"]},
    {"id": "file_transfer", "label": "File transfer details", "group": "Application",
     "fields": ["extra.filename", "extra.file_name", "extra.transferred_file"]},
    {"id": "record_reference", "label": "Source record reference (file and line)", "group": "Provenance",
     "special": "ref"},
]
ATTR = {a["id"]: a for a in ATTRIBUTES}

# Attributes each log format can carry by design. This is an assumption (see docs). 'not applicable' means
# the format does not record it. 'absent' means it could, but no stored event has it.
SUPPORT = {
    "audit": {"source_ip","username","hostname","timestamp","timestamp_zone","application_detail","record_reference","session_id"},
    "evtx": {"source_ip","username","hostname","timestamp","timestamp_zone","application_detail","record_reference","session_id"},
    "zeek": {"source_ip", "destination_ip", "source_port", "destination_port", "protocol", "traffic_volume",
             "session_id", "domain", "application_detail", "timestamp", "timestamp_zone", "record_reference"},
    "apache": {"source_ip", "username", "hostname", "timestamp", "timestamp_zone", "application_detail",
               "traffic_volume", "record_reference"},
    "auth": {"source_ip", "source_port", "username", "hostname", "timestamp", "application_detail", "record_reference"},
    "dns": {"source_ip", "domain", "hostname", "timestamp", "record_reference"},
    "vpn": {"source_ip", "source_port", "username", "hostname", "timestamp", "record_reference"},
    "suricata": {"source_ip", "destination_ip", "source_port", "destination_port", "protocol", "session_id",
                 "application_detail", "alert_signature", "hostname", "timestamp", "timestamp_zone", "record_reference"},
    "firewall": {"source_ip", "destination_ip", "source_port", "destination_port", "protocol", "hostname",
                 "timestamp", "record_reference"},
    "pcap": {"source_ip", "destination_ip", "source_port", "destination_port", "protocol", "traffic_volume",
             "domain", "application_detail", "hostname", "timestamp", "timestamp_zone", "record_reference"},
}

REPS = [
    {"id":"audit", "label":"Linux audit", "sources":["audit"]},
    {"id":"evtx", "label":"Windows Event Log", "sources":["evtx"]},
    {"id":"zeek", "label":"Zeek network logs", "sources":["zeek"]},
    {"id": "apache", "label": "Web server logs", "sources": ["apache"]},
    {"id": "dns", "label": "DNS logs", "sources": ["dns"]},
    {"id": "vpn", "label": "VPN logs", "sources": ["vpn"]},
    {"id": "auth", "label": "Authentication logs", "sources": ["auth"]},
    {"id": "suricata", "label": "IDS/IPS logs (Suricata alerts)", "sources": ["suricata"]},
    {"id": "firewall", "label": "Firewall logs", "sources": ["firewall"]},
    {"id": "pcap", "label": "Packet capture, decoded events", "sources": ["pcap"]},
    {"id": "pcap_flow", "label": "Network flow records (from packet capture)", "sources": ["pcap"],
     "event_types": ["flow"]},
]
ALL_REP = {"id": "all", "label": "All stored evidence (union of sources)", "sources": None}

CAPABILITIES = [
    {"id": "C-INITIATOR", "label": "Identify the address that initiated activity",
     "question": "Which host initiated a network connection?", "required": ["source_ip", "timestamp"],
     "supporting": ["source_port", "protocol"], "answerability": "Q-CONN-INIT",
     "inference": "A source address names a network address, not the machine or person behind NAT, proxies or VPN."},
    {"id": "C-DEST", "label": "Identify the destination contacted", "question": "Which destination was contacted?",
     "required": ["destination_ip"], "supporting": ["destination_port"], "answerability": "Q-DEST",
     "inference": "A domain name or host header suggests a destination but is not an address, so it is not counted."},
    {"id": "C-SERVICE", "label": "Identify the service or port", "question": "What service was accessed?",
     "required": ["destination_port", "protocol"], "supporting": ["application_detail"], "answerability": "Q-SERVICE",
     "inference": "A service name can be guessed from a well-known port. That is a convention, not evidence, and is not counted."},
    {"id": "C-CONN", "label": "Distinguish concurrent connections", "question": "Which records belong to the same connection?",
     "required": ["source_ip", "source_port", "destination_ip", "destination_port", "protocol"], "supporting": [],
     "answerability": None, "inference": None},
    {"id": "C-DOMAIN", "label": "Name the domain queried and the client", "question": "Which domain was queried, and by which client?",
     "required": ["domain", "source_ip"], "supporting": [], "answerability": "Q-DOMAIN", "inference": None},
    {"id": "C-APP", "label": "Identify the application action", "question": "What was requested or executed?",
     "required": ["application_detail"], "supporting": [], "answerability": None, "inference": None},
    {"id": "C-ACCOUNT", "label": "Identify the account involved", "question": "Which user account was involved?",
     "required": ["username"], "supporting": ["source_ip"], "answerability": "Q-ACCOUNT", "inference": None},
    {"id": "C-SESSION", "label": "Tie records to one session", "question": "Can records be tied to the same session?",
     "required": ["session_id"], "supporting": ["source_ip", "username"], "answerability": "Q-ASSOC",
     "inference": "Matching address and time gives an association, not a session."},
    {"id": "C-VOLUME", "label": "Measure data volume", "question": "How much data moved?",
     "required": ["traffic_volume"], "supporting": [], "answerability": None, "inference": None},
    {"id": "C-ORDER", "label": "Order events reliably", "question": "Can a sequence of events be reconstructed?",
     "required": ["timestamp", "timestamp_zone"], "supporting": [], "answerability": "Q-SEQ",
     "inference": "Without a stated timezone UTC is assumed, which is an assumption and is not counted."},
    {"id": "C-ALERT", "label": "Show that a sensor flagged the traffic", "question": "Is there evidence of communication with a suspicious destination?",
     "required": ["alert_signature", "destination_ip"], "supporting": [], "answerability": "Q-SUSPECT",
     "inference": "'Suspicious' means a sensor flagged it. NetCause has no threat-intelligence feed."},
    {"id": "C-FILE", "label": "Identify a transferred file", "question": "Which file was transferred?",
     "required": ["file_transfer"], "supporting": [], "answerability": "Q-FILE", "inference": None},
    {"id": "C-HOST", "label": "Name the system that recorded the evidence", "question": "Which system recorded this?",
     "required": ["hostname"], "supporting": [], "answerability": None, "inference": None},
    {"id": "C-PROV", "label": "Trace a finding to the original record", "question": "Can a finding be traced to its source record?",
     "required": ["record_reference"], "supporting": [], "answerability": None, "inference": None},
]

SUPPORTED, PARTIAL, UNSUPPORTED, UNAVAILABLE = "Supported", "Partially supported", "Unsupported", "Unavailable"


def attr_sql(a):
    sp = a.get("special")
    if sp == "timestamp":
        return "(timestamp IS NOT NULL)"
    if sp == "tz":
        return "(tz_assumed = 0)"
    if sp == "ref":
        return "(source_file IS NOT NULL AND source_line IS NOT NULL)"
    parts = []
    for f in a["fields"]:
        if f in COLUMNS:
            parts.append(f)
        elif EXTRA_RE.match(f):
            parts.append("json_extract(extra_json, '$.%s')" % f[6:])
        else:
            raise ValueError(f"invalid field {f!r}")
    inner = parts[0] if len(parts) == 1 else "COALESCE(%s)" % ", ".join(parts)
    return f"({inner} IS NOT NULL)"


def load_groups(conn, inv, start=None, end=None):
    """One pass over the events: per (source, event type), how many events carry each attribute."""
    sel = ", ".join(f"COALESCE(SUM({attr_sql(a)}), 0) AS a{i}" for i, a in enumerate(ATTRIBUTES))
    sql = (f"SELECT source_type AS s, event_type AS t, COUNT(*) AS n, {sel} FROM events WHERE investigation_id = ?")
    params = [inv]
    if start:
        sql += " AND timestamp >= ?"
        params.append(start)
    if end:
        sql += " AND timestamp <= ?"
        params.append(end)
    sql += " GROUP BY s, t ORDER BY n DESC"
    return [{"s": r["s"], "t": r["t"], "n": r["n"], "a": {a["id"]: r[f"a{i}"] for i, a in enumerate(ATTRIBUTES)}}
            for r in conn.execute(sql, params)]


def _base_build_profile(groups, sources=None, event_types=None):
    sel = [g for g in groups if (sources is None or g["s"] in sources) and (not event_types or g["t"] in event_types)]
    total = sum(g["n"] for g in sel)
    present = {g["s"] for g in sel}
    attrs = {}
    for a in ATTRIBUTES:
        best, where = 0.0, []
        for g in sel:
            c = g["a"][a["id"]]
            if c:
                cov = c / g["n"]
                best = max(best, cov)
                where.append({"group": f"{g['s']}:{g['t']}", "coverage": round(cov, 4), "events": c})
        applicable = any(a["id"] in SUPPORT.get(s, ()) for s in present)
        if total == 0:
            status = "unavailable"
        elif best >= THRESHOLD:
            status = "observed"
        elif best > 0:
            status = "partial"
        elif applicable:
            status = "absent"
        else:
            status = "not_applicable"
        attrs[a["id"]] = {"status": status, "coverage": round(best, 4), "where": where, "applicable": applicable}
    return {"events": total, "sources": sorted(present), "attributes": attrs}


def _base_evaluate_capability(cap, prof):
    at = prof["attributes"]
    req = cap["required"]
    detail = [{"id": r, "label": ATTR[r]["label"], "status": at[r]["status"], "coverage": at[r]["coverage"]} for r in req]
    base = {"id": cap["id"], "label": cap["label"], "question": cap["question"], "answerability": cap.get("answerability"),
            "required": detail, "supporting": [{"id": s, "label": ATTR[s]["label"], "status": at[s]["status"]}
                                               for s in cap.get("supporting", [])]}
    if prof["events"] == 0:
        return dict(base, status=UNAVAILABLE, score=0.0, available=[], partial=[], missing=[],
                    explanation="No events exist for this representation in the selected scope.")
    obs = [d for d in detail if d["status"] == "observed"]
    par = [d for d in detail if d["status"] == "partial"]
    mis = [d for d in detail if d["status"] in ("absent", "not_applicable")]
    score = (len(obs) + 0.5 * len(par)) / len(req)
    status = SUPPORTED if len(obs) == len(req) else (PARTIAL if (obs or par) else UNSUPPORTED)
    parts = []
    if obs:
        parts.append("Observed: " + ", ".join(d["label"] for d in obs) + ".")
    if par:
        parts.append("Present in only some records: " + ", ".join(f"{d['label']} ({d['coverage']:.0%})" for d in par) + ".")
    for d in mis:
        parts.append(f"{d['label']}: " + ("the log format can record it, but no stored event carries it (the parser may also not extract it)."
                                          if d["status"] == "absent" else "this evidence type does not record it."))
    if cap.get("inference") and (par or mis):
        parts.append("Not counted as evidence: " + cap["inference"])
    if status == SUPPORTED:
        parts.append("Every required attribute is observed. This shows the evidence can support the capability, not what happened.")
    return dict(base, status=status, score=round(score, 4), available=obs, partial=par, missing=mis,
                explanation=" ".join(parts))


def evaluate_capabilities(prof, capabilities=None):
    return [evaluate_capability(c, prof) for c in (capabilities or CAPABILITIES)]


def summarize_capabilities(items):
    counts = {SUPPORTED: 0, PARTIAL: 0, UNSUPPORTED: 0, UNAVAILABLE: 0}
    for i in items:
        counts[i["status"]] += 1
    scored = [i for i in items if i["status"] != UNAVAILABLE]
    index = round(100 * sum(i["score"] for i in scored) / len(scored), 1) if scored else 0.0
    return {"total": len(items), "counts": counts, "index": index}


def visibility_report(conn, inv, start=None, end=None, selected="all"):
    groups = load_groups(conn, inv, start, end)
    reps, profiles = [], {}
    for r in REPS + [ALL_REP]:
        prof = build_profile(groups, r["sources"], r.get("event_types"))
        profiles[r["id"]] = prof
        avail = prof["events"] > 0
        reason = ""
        if not avail:
            reason = {"pcap": "No packet capture has been imported. NetCause stores decoded flow, DNS and HTTP events from a capture, never raw packets.",
                      "pcap_flow": "No flow records exist, because no packet capture has been imported."}.get(
                r["id"], f"No {r['label'].lower()} events in the selected scope.")
        reps.append({"id": r["id"], "label": r["label"], "events": prof["events"], "available": avail, "reason": reason})
    if selected not in profiles or not profiles[selected]["events"]:
        selected = "all"
    caps = {r["id"]: evaluate_capabilities(profiles[r["id"]]) for r in reps if r["available"]}
    grid = [{"id": c["id"], "label": c["label"], "answerability": c.get("answerability"),
             "cells": {rid: caps[rid][i]["status"] for rid in caps}} for i, c in enumerate(CAPABILITIES)]
    notes = ["Aggregated network telemetry is not an imported representation. It exists only inside the abstraction "
             "experiment, derived from flow records."]
    if not profiles["pcap"]["events"]:
        notes.insert(0, "No packet capture evidence has been imported, so packet-capture representations are unavailable.")
    return {"scope": {"start": start, "end": end}, "selected": selected, "reps": reps, "attributes": ATTRIBUTES,
            "profiles": profiles, "capabilities": caps.get(selected, []), "cap_summary": summarize_capabilities(caps.get(selected, [])),
            "attr_counts": attribute_counts(profiles[selected]), "cap_grid": grid, "grid_reps": list(caps), "notes": notes,
            "threshold": THRESHOLD}
NOT_EXTRACTED = {  # present in the raw evidence, not stored by NetCause's parser (declared assumption, see docs)
    "pcap": {"file_transfer": "Packet coverage is unknown. Individual status lines cannot establish completion without stream reconstruction"},
    "suricata": {"session_id": "EVE records carry a flow_id, but the parser does not store it"},
}


def build_profile(groups, sources=None, event_types=None):
    prof = _base_build_profile(groups, sources, event_types)
    for aid, v in prof["attributes"].items():
        if v["status"] in ("absent", "not_applicable"):
            for s in prof["sources"]:
                note = NOT_EXTRACTED.get(s, {}).get(aid)
                if note:
                    v["status"], v["note"] = "present_not_extracted", note
                    break
    return prof


def evaluate_capability(cap, prof):
    r = _base_evaluate_capability(cap, prof)
    extra = [d for d in r["required"] if d["status"] == "present_not_extracted"]
    if extra:
        r["missing"] = r["missing"] + extra
        r["explanation"] += " " + " ".join(f"{d['label']}: present in the raw evidence but not extracted ({prof['attributes'][d['id']].get('note', '')})." for d in extra)
    return r


def attribute_counts(prof):
    out = {k: 0 for k in ("observed", "partial", "absent", "not_applicable", "present_not_extracted", "unavailable")}
    for v in prof["attributes"].values():
        out[v["status"]] += 1
    return out
