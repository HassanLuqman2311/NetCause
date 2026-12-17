"""Missing Evidence Context Analyzer.

Read-only on evidence. Every gap separates what is verified (counted from stored data), what is assumed
(taken from documentation NetCause cannot check) and what is unknown. A gap is never described as deletion
or tampering. The only integrity findings are a hash that no longer matches and a stored timestamp that
differs from its raw record.
"""
import json
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core import timeintegrity as ti
from core import visibility as vz
from core.answerability import Ctx, evaluate_investigation
from core.shared import evidence_context
from core.config import PROJECT_ROOT
from core.evidence_views import _gaps
from core.integrity import sha256_file
from core.question_catalog import NAME_RE, load_catalog, normalize_catalog
from core.timeutil import to_bound
from parsers import PARSERS

LIMITS_PATH = Path(PROJECT_ROOT) / "config" / "evidence_limitations.json"
UTC = timezone.utc

CATEGORIES = {
    "source_not_supplied": {"label": "Source not supplied", "color": "#dc2626",
        "definition": "A source that configured questions expect has no usable events in the selected scope."},
    "attribute_unavailable": {"label": "Required attribute unavailable", "color": "#d97706",
        "definition": "Events exist, but a field a question requires is populated in fewer events than the question needs."},
    "documented_collection": {"label": "Documented collection limitation", "color": "#2563eb",
        "definition": "A limit on what was collected, recorded in config/evidence_limitations.json. NetCause cannot verify it."},
    "documented_retention": {"label": "Documented retention limitation", "color": "#7c3aed",
        "definition": "A retention window, recorded in config/evidence_limitations.json. NetCause cannot verify it."},
    "unexplained_gap": {"label": "Unexplained evidence gap", "color": "#475569",
        "definition": "A source is silent for longer than the threshold, or covers a shorter period than the others. No cause is established."},
    "integrity_discrepancy": {"label": "Verified integrity discrepancy", "color": "#be123c",
        "definition": "A re-computed file hash differs from the import-time hash, or a stored timestamp differs from its raw record. The cause is not identified."},
}

PARSER_NOTES = {
    "apache": "Access-log fields only: no request or response bodies.",
    "auth": "Only sshd, sudo, su, login and session records are kept. Other syslog lines are skipped.",
    "dns": "Query lines only (dnsmasq and BIND). Reply records are skipped.",
    "vpn": "Connect, address assignment, disconnect and authentication-failure events only.",
    "suricata": "Alerts and flow summaries at EVE record time. DNS and statistics records are skipped.",
    "firewall": "iptables or UFW lines containing SRC= and DST= only.",
    "pcap": "Flows, UDP DNS, bounded TCP reconstruction for plaintext HTTP headers and TLS hello metadata. No decryption.",
    "evtx": "Rendered Windows events. Selected Security provider fields have normalized meanings.",
    "audit": "Individual Linux audit records. Serial numbers are retained without merging multi-record operations.",
    "zeek": "Connection, DNS, HTTP and usable NTP server response JSON Lines.",
}


# ---------------------------------------------------------------- documented limitations

def _to_dt(text):
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def normalize_limitations(raw):
    """Validate documented limitations. Invalid entries are skipped with a warning, never guessed."""
    out, warnings, seen = [], [], set()
    for i, e in enumerate(raw if isinstance(raw, list) else [], 1):
        tag = e.get("id") if isinstance(e, dict) and isinstance(e.get("id"), str) else f"#{i}"
        errs = []
        if not isinstance(e, dict):
            warnings.append(f"Skipped limitation #{i}: not an object")
            continue
        if not (isinstance(e.get("id"), str) and NAME_RE.match(e["id"])) or e["id"] in seen:
            errs.append("id must be a unique simple name")
        if e.get("kind") not in ("collection", "retention"):
            errs.append("kind must be collection or retention")
        if not (isinstance(e.get("source"), str) and NAME_RE.match(e["source"])):
            errs.append("source must be a simple name such as dns")
        if not (isinstance(e.get("description"), str) and e["description"].strip()):
            errs.append("description is required")
        win = {}
        for k in ("from", "to"):
            v = e.get(k)
            try:
                win[k] = to_bound(v) if v else None
            except (ValueError, TypeError):
                errs.append(f"{k} is not a readable time")
        if errs:
            warnings.append(f"Skipped limitation {tag}: " + "; ".join(errs))
            continue
        seen.add(e["id"])
        out.append({"id": e["id"], "kind": e["kind"], "source": e["source"], "host": e.get("host"),
                    "description": e["description"].strip(), "from": win["from"], "to": win["to"],
                    "documented_by": str(e.get("documented_by") or "not stated")})
    return out, warnings


def load_limitations(path=None):
    p = Path(path) if path else LIMITS_PATH
    if not p.exists():
        return [], []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [], [f"{p.name} could not be read: {exc}"]
    return normalize_limitations(data.get("limitations") if isinstance(data, dict) else data)


# ---------------------------------------------------------------- catalog expectations

def _flat(qid, spec, alt, out, mand=None):
    mand = spec.get("mandatory", True) if mand is None else mand
    if spec["kind"] == "any_of":
        for o in spec["options"]:
            _flat(qid, o, True, out, mand)
        return
    out.append({"q": qid, "kind": spec["kind"], "mandatory": mand, "alt": alt,
                "sources": list(spec.get("sources") or []), "etypes": list(spec.get("event_types") or []),
                "field": spec.get("field"), "fields": list(spec.get("fields") or []),
                "min_coverage": spec.get("min_coverage", 0.95), "min_sources": spec.get("min_sources", 2)})


def expectations(questions):
    out = []
    for q in questions:
        for spec in q["requirements"]:
            _flat(q["id"], spec, False, out)
    return out


# ---------------------------------------------------------------- small query helpers

def _scope(start, end):
    sql, params = "", []
    if start:
        sql += " AND timestamp >= ?"
        params.append(start)
    if end:
        sql += " AND timestamp <= ?"
        params.append(end)
    return sql, params


def _rel_total(conn, run_id):
    if not run_id:
        return 0
    return conn.execute("SELECT COUNT(*) FROM relationships WHERE run_id = ?", (run_id,)).fetchone()[0]


def _rel_involving(conn, run_id, source):
    if not run_id:
        return 0
    return conn.execute(
        "SELECT COUNT(*) FROM relationships r JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
        "WHERE r.run_id = ? AND (ea.source_type = ? OR eb.source_type = ?)", (run_id, source, source)).fetchone()[0]


def _rel_in_window(conn, run_id, source, lo, hi):
    if not run_id:
        return 0
    return conn.execute(
        "SELECT COUNT(*) FROM relationships r JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
        "WHERE r.run_id = ? AND ((ea.source_type != ? AND ea.timestamp >= ? AND ea.timestamp < ?) "
        "OR (eb.source_type != ? AND eb.timestamp >= ? AND eb.timestamp < ?))",
        (run_id, source, lo, hi, source, lo, hi)).fetchone()[0]


class RelationshipCounts:
    """Read each relationship once when a run has many gaps to check."""

    def __init__(self, conn, run_id):
        self.conn, self.run_id = conn, run_id
        self.total = _rel_total(conn, run_id)
        self.rows = None
        self.windows = 0
        self.blocks = None

    def _load(self):
        if self.rows is None:
            cur = self.conn.execute(
                "SELECT a.source_type,a.timestamp,b.source_type,b.timestamp FROM relationships r "
                "JOIN events a ON a.id=r.event_a_id JOIN events b ON b.id=r.event_b_id "
                "WHERE r.run_id=?", (self.run_id,))
            cur.row_factory = None
            self.rows = cur.fetchall()
        return self.rows

    def window(self, source, lo, hi):
        if not self.total:
            return 0
        if self.total > 200000:
            return _rel_in_window(self.conn, self.run_id, source, lo, hi)
        rows = self._load()
        self.windows += 1
        if len(rows) >= 4096 and self.windows >= 3:
            if self.blocks is None:
                # Sort once for locality. Bound each block with BOTH endpoints,
                # including reversed links and links crossing a gap boundary.
                self.blocks = []
                rows.sort(key=lambda r: r[1] or r[3] or "")
                for i in range(0, len(rows), 128):
                    batch = rows[i:i+128]
                    times = [ts for _, x, _, y in batch for ts in (x, y) if ts]
                    if times:
                        self.blocks.append((min(times), max(times), batch))
            batches = (batch for start, end, batch in self.blocks if start < hi and end >= lo)
        else:
            batches = (rows,)
        return sum(1 for batch in batches for a, t, b, u in batch
                   if (a != source and t and lo <= t < hi) or (b != source and u and lo <= u < hi))

    def involving(self, source):
        if self.total > 200000:
            return _rel_involving(self.conn, self.run_id, source)
        return sum(a == source or b == source for a, _, b, _ in self._load()) if self.total else 0


def _resolve_path(path):
    """Return the recorded file or a candidate from a relocated NetCause tree.
    Callers must compare hashes before treating a relocated file as a match.
    """
    p = Path(path)
    if not p.is_absolute():
        p = Path(PROJECT_ROOT) / p
    if p.is_file():
        return p
    parts = p.parts
    for i in range(len(parts) - 2):
        if parts[i].lower() == "netcause" and parts[i + 1].lower() == "data":
            root = (Path(PROJECT_ROOT) / "data").resolve()
            candidate = root.joinpath(*parts[i + 2:]).resolve()
            if candidate.is_relative_to(root) and candidate.is_file():
                return candidate
    return None


def _relocated(path, resolved):
    return Path(path).is_absolute() and resolved != Path(path)


def _resolvers(attr_ids, own, present):
    return [{"source": s, "imported": s in present, "note": "can record this attribute"}
            for s, sup in vz.SUPPORT.items() if s != own and any(a in sup for a in attr_ids)]


# ---------------------------------------------------------------- analysis

def analyze(conn, inv, run_id=None, start=None, end=None, gap_minutes=30, verify_hashes=False,
            max_hash_mb=300, limitations=None, catalog=None, *, counts_index=None, spans=None):
    t0 = time.perf_counter()
    gap_minutes = min(max(int(gap_minutes), 5), 10080)
    if catalog is None:
        questions, qwarn, _ = load_catalog()
    else:
        questions, qwarn = normalize_catalog(catalog, "supplied")
    ctx = (evidence_context(conn, inv, run_id, start, end, visibility=True) if catalog is None
           else Ctx(conn, inv, run_id, start, end))
    ans = evaluate_investigation(conn, inv, run_id, start, end, catalog=catalog, context=ctx)
    qinfo = {q["id"]: q for q in ans["questions"]}
    stats = ctx.source_stats(None, None)
    present = set(stats)
    files = {r["s"]: dict(r) for r in conn.execute(
        "SELECT source_type AS s, COUNT(*) AS files, COALESCE(SUM(lines_total), 0) AS lines, "
        "COALESCE(SUM(events_parsed), 0) AS parsed, COALESCE(SUM(lines_unrecognized), 0) AS unparsed "
        "FROM evidence_files WHERE investigation_id = ? GROUP BY source_type", (inv,))}
    from core.support import adjust_coverage
    adjust_coverage(conn, inv, files)
    if spans is None:
        sc, sp = _scope(start, end)
        spans = {r["s"]: (r["a"], r["b"]) for r in conn.execute(
            "SELECT source_type AS s, MIN(timestamp) AS a, MAX(timestamp) AS b FROM events WHERE investigation_id = ?" + sc +
            " GROUP BY source_type", [inv] + sp)}
    o_first = min((v[0] for v in spans.values()), default=None)
    o_last = max((v[1] for v in spans.values()), default=None)
    if limitations is None:
        limits, lwarn = load_limitations()
    else:
        limits, lwarn = limitations, []

    ents = expectations(questions)
    expected = {}
    for e in ents:
        for s in e["sources"]:
            x = expected.setdefault(s, {"q": set(), "required": False, "groups": []})
            x["q"].add(e["q"])
            x["required"] = x["required"] or (e["mandatory"] and not e["alt"])
            x["groups"].append(e["sources"])
    temporal_q = {e["q"] for e in ents if e["kind"] in ("sequence", "temporal", "relationship")}
    counts_index = counts_index or RelationshipCounts(conn, run_id)
    rel_total = counts_index.total
    involved = {}
    bounds = conn.execute("SELECT scope_start, scope_end FROM correlation_runs WHERE id=? AND investigation_id=?",
                          (run_id, inv)).fetchone() if run_id else None

    def involving(source):
        if source not in involved:
            involved[source] = counts_index.involving(source)
        return involved[source]

    def in_window(source, lo, hi):
        if not rel_total or (bounds and ((bounds[0] and hi <= bounds[0]) or (bounds[1] and lo > bounds[1]))):
            return 0
        return counts_index.window(source, lo, hi)

    def qlist(qids):
        return [{"id": q, "question": qinfo[q]["question"], "status": qinfo[q]["status"]} for q in sorted(qids) if q in qinfo]

    G = []

    def add(cat, kind, source, title, missing, verified, assumed, unknown, qids, rels, segment, resolvers, required=True, **more):
        G.append(dict({"category": cat, "kind": kind, "source": source, "title": title, "missing": missing,
                       "verified": verified, "assumed": assumed, "unknown": unknown, "questions": qlist(qids),
                       "relationships": rels, "segment": segment, "resolvers": resolvers, "required": required}, **more))

    no_run = "No correlation run is selected."
    # --- sources not supplied
    for s in sorted(expected):
        if s in present:
            continue
        x, fl = expected[s], files.get(s)
        mitigated = all(any(o in present for o in g if o != s) for g in x["groups"])
        verified = (f"No {s} events exist in the selected scope" +
                    (f"; {fl['files']} {s} file(s) were imported but produced no events here." if fl else "; no " + s + " file was imported.") +
                    ("" if s in PARSERS else f" NetCause has no parser for {s} logs, so it could not import one even if supplied.") +
                    (" Every requirement that lists it also lists another source that is present." if mitigated else ""))
        sibs = sorted({o for g in x["groups"] for o in g if o != s})
        add("source_not_supplied", "source", s, f"Source not supplied: {s}", f"All {s} evidence", verified,
            "None.", f"Whether a {s} log exists for this incident is not known.", x["q"],
            {"count": 0, "text": (f"No relationship can involve {s}. The selected run holds {rel_total} relationships, all built without it."
                                  if run_id else no_run)},
            {"from": o_first, "to": o_last, "text": "The whole period covered by the other sources"} if o_first else None,
            [{"source": s, "imported": False, "note": "supply this log"}] +
            [{"source": o, "imported": o in present, "note": "alternative named in the same requirement"} for o in sibs],
            x["required"])

    # --- attributes
    attr = {}
    for e in ents:
        if e["kind"] == "attribute" and e["field"]:
            for s, v in ctx.field_stats(e["field"], e["sources"] or None, e["etypes"] or None).items():
                if v["n"] and v["p"] / v["n"] < e["min_coverage"]:
                    a = attr.setdefault((e["field"], s, tuple(e["etypes"])), {"q": set(), "req": False, "n": v["n"], "p": v["p"], "thr": e["min_coverage"]})
                    a["q"].add(e["q"])
                    a["req"] = a["req"] or (e["mandatory"] and not e["alt"])
    for (field, s, et), a in sorted(attr.items()):
        ids = [x["id"] for x in vz.ATTRIBUTES if field in x.get("fields", [])]
        applicable = any(i in vz.SUPPORT.get(s, ()) for i in ids)
        add("attribute_unavailable", "attribute", s, f"Required attribute unavailable: {field} in {s}",
            f"{field} for {s}" + (f" [{', '.join(et)}]" if et else ""),
            f"{field} is populated in {a['p']} of {a['n']} stored {s} events ({a['p'] / a['n']:.1%}); the question needs at least {a['thr']:.0%}. "
            f"{a['n'] - a['p']} events lack it.",
            ("NetCause's format table says " + s + " logs can carry this attribute (an assumption)." if applicable else
             "NetCause's format table says " + s + " logs do not record this attribute by design (an assumption)."),
            "Whether the original log held the value: it may be absent from the log or not extracted by NetCause's parser.",
            a["q"], {"count": involving(s),
                     "text": f"{involving(s)} relationships in the run involve {s} events, which were linked without this attribute." if run_id else no_run},
            {"from": spans.get(s, (None, None))[0], "to": spans.get(s, (None, None))[1], "text": f"All {s} events"},
            _resolvers(ids, s, present), a["req"], field=field, coverage=round(a["p"] / a["n"], 4))
    seen_id = set()
    for e in ents:
        if e["kind"] != "identifier" or not e["fields"]:
            continue
        key = (tuple(e["fields"]), tuple(e["sources"]))
        if key in seen_id:
            continue
        seen_id.add(key)
        best = max(sum(1 for v in ctx.field_stats(f, e["sources"] or None, e["etypes"] or None).values() if v["p"]) for f in e["fields"])
        if best < e["min_sources"]:
            ids = [x["id"] for x in vz.ATTRIBUTES if set(e["fields"]) & set(x.get("fields", []))]
            qs = {x["q"] for x in ents if x["kind"] == "identifier" and tuple(x["fields"]) == key[0]}
            add("attribute_unavailable", "identifier", None, f"Required identifier unavailable: {' / '.join(e['fields'])}",
                f"An identifier ({', '.join(e['fields'])}) populated in at least {e['min_sources']} sources",
                f"At most {best} source(s) carry any of these fields in stored events; {e['min_sources']} are needed to link records across sources.",
                "None.", "Whether the original logs held a shared identifier is not known.", qs,
                {"count": rel_total, "text": "Relationships in the run rest on addresses, accounts or timing instead of this identifier." if run_id else no_run},
                None, _resolvers(ids, "", present), e["mandatory"] and not e["alt"])

    # --- documented limitations
    for L in limits:
        s = L["source"]
        qids = expected.get(s, {}).get("q", set())
        win = {"from": L["from"] or spans.get(s, (None, None))[0], "to": L["to"] or spans.get(s, (None, None))[1],
               "text": "Documented window" if (L["from"] or L["to"]) else f"All {s} events"}
        add("documented_" + L["kind"], "limitation", s, f"Documented {L['kind']} limitation: {s}", f"Possible {s} records, per documentation",
            f"A {L['kind']} limitation for {s} is recorded in the limitations file (documented by: {L['documented_by']}): {L['description']}",
            "NetCause assumes the documentation is accurate. It cannot verify it from stored events.",
            "Which records, if any, are missing because of it.", qids,
            {"count": involving(s), "text": f"{involving(s)} relationships involve {s} events." if run_id else no_run},
            win if win["from"] else None, [{"source": s, "imported": s in present, "note": "an unrestricted copy would resolve it"}], bool(qids))

    # --- silences and coverage
    gap_totals = {}
    for s in sorted(present):
        g = _gaps(conn, inv, s, start, end, gap_minutes)
        gap_totals[s] = g["total"]
        for it in g["top"]:
            frm = datetime.strptime(it["from"], "%Y-%m-%d %H:%M").replace(tzinfo=UTC)
            to = datetime.strptime(it["to"], "%Y-%m-%d %H:%M").replace(tzinfo=UTC)
            lo, hi = (frm + timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M"), to.strftime("%Y-%m-%dT%H:%M")
            # Each gap is inside the selected scope. Seek once per source instead of
            # scanning the whole investigation to find distinct reporting sources.
            others = [other for other in sorted(present) if other != s and conn.execute(
                "SELECT 1 FROM events WHERE investigation_id=? AND source_type=? AND timestamp>=? AND timestamp<? LIMIT 1",
                (inv, other, lo, hi)).fetchone()]
            doc = next((L for L in limits if L["source"] == s and
                        (_to_dt(L["from"]) if L["from"] else datetime.min.replace(tzinfo=UTC)) < to and
                        (_to_dt(L["to"]) if L["to"] else datetime.max.replace(tzinfo=UTC)) > frm), None)
            n_rel = in_window(s, lo, hi)
            cat = ("documented_" + doc["kind"]) if doc else "unexplained_gap"
            add(cat, "silence", s, f"{s} silent for {it['minutes']} minutes ({it['from']} to {it['to']} UTC)", f"{s} records for {it['from']} to {it['to']}",
                f"{s} recorded no events between {it['from']} and {it['to']} UTC ({it['minutes']} minutes); " +
                (f"{', '.join(others)} recorded events in that time." if others else "no other source recorded events either."),
                (f"The gap lies inside a documented {doc['kind']} limitation ({doc['id']}). NetCause assumes that documentation is accurate." if doc else "No cause is assumed."),
                "Cause not determined: genuine inactivity, log rotation, a file that was not collected and a parser limit are all possible. This is not evidence of deletion.",
                expected.get(s, {}).get("q", set()),
                {"count": n_rel, "text": f"{n_rel} relationships in the run involve events from other sources inside this window. They could not be cross-checked against {s}." if run_id else no_run},
                {"from": frm.isoformat(), "to": to.isoformat(), "text": f"{it['from']} to {it['to']} UTC"},
                [{"source": o, "imported": True, "note": "recorded events during the gap"} for o in others] or
                [{"source": s, "imported": True, "note": "collect the missing period from the original system"}],
                bool(expected.get(s)), minutes=it["minutes"])
    if len(spans) >= 2:
        f0, l0 = _to_dt(o_first), _to_dt(o_last)
        for s, (a, b) in sorted(spans.items()):
            late, early = (_to_dt(a) - f0).total_seconds() / 60, (l0 - _to_dt(b)).total_seconds() / 60
            for side, mins, seg in (("starts later", late, (o_first, a)), ("ends earlier", early, (b, o_last))):
                if mins >= gap_minutes:
                    add("unexplained_gap", "coverage", s, f"Incomplete coverage: {s} {side} than the other sources by {int(mins)} minutes",
                        f"{s} records outside {a[:16].replace('T', ' ')} to {b[:16].replace('T', ' ')} UTC",
                        f"{s} events span {a[:16].replace('T', ' ')} to {b[:16].replace('T', ' ')} UTC. All sources together span "
                        f"{o_first[:16].replace('T', ' ')} to {o_last[:16].replace('T', ' ')} UTC.",
                        "None.", f"Whether {s} logging {side.replace('later', 'late').replace('earlier', 'early')}, was inactive, or was only partly supplied is not determined.",
                        expected.get(s, {}).get("q", set()),
                        {"count": in_window(s, seg[0], seg[1]), "text": "Relationships in this period were built without " + s + "." if run_id else no_run},
                        {"from": seg[0], "to": seg[1], "text": f"{int(mins)} minutes without {s}"},
                        [{"source": s, "imported": True, "note": "obtain the missing part of this log"}], bool(expected.get(s)), minutes=int(mins))

    # --- integrity
    hash_check = {"enabled": bool(verify_hashes), "checked": 0, "matched": 0, "mismatched": 0, "not_found": 0, "skipped_large": 0}
    if verify_hashes:
        hash_check["relocated_matches"] = []
        for f in conn.execute("SELECT id, path, filename, sha256, size_bytes, source_type FROM evidence_files WHERE investigation_id = ?", (inv,)):
            p = _resolve_path(f["path"])
            if p is None:
                hash_check["not_found"] += 1
            elif p.stat().st_size > max_hash_mb * 1048576:
                hash_check["skipped_large"] += 1
            else:
                hash_check["checked"] += 1
                now = sha256_file(p)
                if now == f["sha256"]:
                    hash_check["matched"] += 1
                    if _relocated(f["path"], p):
                        hash_check["relocated_matches"].append({"file_id": f["id"], "path": str(p)})
                    continue
                if _relocated(f["path"], p):
                    # A different file at a candidate location says nothing about the original.
                    hash_check["checked"] -= 1
                    hash_check["not_found"] += 1
                    continue
                hash_check["mismatched"] += 1
                s = f["source_type"]
                add("integrity_discrepancy", "hash", s, f"File hash changed since import: {f['filename']}", f"A verifiable copy of {f['filename']}",
                    f"The SHA-256 of {f['path']} now is {now[:16]}..., but {f['sha256'][:16]}... was recorded at import.",
                    "None.", "When and why the file changed. A changed hash does not identify who or what changed it. Events already stored were parsed from the earlier content.",
                    expected.get(s, {}).get("q", set()), {"count": involving(s), "text": f"{involving(s)} relationships involve {s} events." if run_id else no_run},
                    None, [{"source": s, "imported": True, "note": "re-import from the original evidence"}], True)
    iruns = ti.list_runs(conn, inv)
    integ = None
    if iruns:
        run = ti.get_run(conn, iruns[0]["id"])
        integ = {"run_id": run["id"], "counts": run["summary"]["counts"]}
        for kind, text in (("normalization_mismatch", "stored timestamps that differ from a fresh parse of the raw record"),
                           ("precedes_tunnel_assignment", "events recorded from a VPN tunnel address before the VPN log assigned it")):
            n = run["summary"]["counts"].get(kind, 0)
            if n:
                add("integrity_discrepancy", "anomaly", None, f"{n} {kind.replace('_', ' ')} finding(s)", "Consistent timestamps",
                    f"Integrity run {run['id']} found {n} {text}. See the Time integrity page.", "None.",
                    "The cause is not determined and does not by itself show tampering.", temporal_q,
                    {"count": rel_total, "text": "Ordering-based relationships in the run may be affected." if run_id else no_run}, None,
                    [{"source": "time integrity analysis", "imported": True, "note": "review the listed events"}], False)

    order = list(CATEGORIES)
    G.sort(key=lambda g: (order.index(g["category"]), g["source"] or "", g["title"]))
    for i, g in enumerate(G, 1):
        g["id"] = f"G{i}"
    counts = {c: sum(1 for g in G if g["category"] == c) for c in CATEGORIES}

    # --- inventory
    groups = ctx._cache.get("visibility")
    if groups is None:
        groups = vz.load_groups(conn, inv, start, end)
    names = sorted(set(present) | set(files) | set(expected), key=lambda s: (s not in present, s))
    inventory = []
    for s in names:
        prof = vz.build_profile(groups, [s]) if s in present else None
        st = "present" if s in present else ("files_no_events" if s in files else "not_supplied")
        inventory.append({"source": s, "status": st, "files": files.get(s, {}).get("files", 0), "events": stats.get(s, {}).get("n", 0),
                          "first": spans.get(s, (None, None))[0], "last": spans.get(s, (None, None))[1],
                          "supporting": files.get(s, {}).get("supporting", 0),
                          "unparsed": files.get(s, {}).get("unparsed", 0), "tz_assumed": stats.get(s, {}).get("tz", 0),
                          "expected_by": len(expected.get(s, {}).get("q", ())), "required": expected.get(s, {}).get("required", False),
                          "insufficient": [vz.ATTR[a]["label"] for a, v in prof["attributes"].items() if v["status"] in ("partial", "absent")] if prof else [],
                          "note": PARSER_NOTES.get(s, "No NetCause parser exists for this source." if s not in PARSERS else "")})

    # --- timeline lanes
    lanes = []
    if o_first and o_last:
        base, total = _to_dt(o_first), max((_to_dt(o_last) - _to_dt(o_first)).total_seconds(), 1.0)

        def pct(x):
            return min(max((_to_dt(x) - base).total_seconds() / total * 100, 0.0), 100.0)

        for s in sorted({i["source"] for i in inventory if i["status"] == "present"} | {g["source"] for g in G if g["source"] and g["segment"]}):
            cover = {"left": round(pct(spans[s][0]), 2), "width": round(max(pct(spans[s][1]) - pct(spans[s][0]), 0.6), 2)} if s in spans else None
            segs = []
            for g in G:
                if g["source"] == s and g["segment"] and g["segment"].get("from") and g["segment"].get("to"):
                    l, r = pct(g["segment"]["from"]), pct(g["segment"]["to"])
                    segs.append({"left": round(l, 2), "width": round(max(r - l, 0.6), 2), "category": g["category"], "gap": g["id"], "text": g["segment"]["text"]})
            lanes.append({"source": s, "cover": cover, "segments": segs})
    timeline = {"from": o_first, "to": o_last, "lanes": lanes}

    # --- question impact
    by_q = defaultdict(list)
    for g in G:
        for q in g["questions"]:
            by_q[q["id"]].append(g)
    q_rows = [{"id": q["id"], "question": q["question"], "category": q["category"], "status": q["status"], "missing": q["missing_evidence"],
               "gaps": [{"id": g["id"], "category": g["category"]} for g in by_q.get(q["id"], [])]} for q in ans["questions"]]
    rel_cats = {}
    if run_id:
        rel_cats = {r["category"]: r["n"] for r in conn.execute("SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? GROUP BY category", (run_id,))}
    return {
        "scope": {"start": start, "end": end, "run_id": run_id, "events": sum(v["n"] for v in stats.values())},
        "params": {"gap_minutes": gap_minutes, "verify_hashes": bool(verify_hashes)},
        "categories": CATEGORIES, "counts": counts, "gaps": G, "gap_totals": gap_totals,
        "inventory": inventory,
        "expected": [{"source": s, "present": s in present, "questions": sorted(expected[s]["q"]), "required": expected[s]["required"]} for s in sorted(expected)],
        "questions": q_rows, "answerability": {"summary": ans["summary"], "index": ans["index"], "coverage": ans["coverage"]},
        "relationships": {"run_id": run_id, "total": rel_total, "by_category": rel_cats},
        "timeline": timeline, "hash_check": hash_check, "integrity_run": integ,
        "limitations_file": {"path": str(LIMITS_PATH), "count": len(limits), "warnings": lwarn},
        "catalog_warnings": qwarn + ans["catalog"]["warnings"],
        "notes": ["Verified means counted from stored events. Assumed means taken from documentation NetCause cannot check. Unknown means not determinable.",
                  "A gap is never evidence of deletion or tampering."],
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
    }


def context_lines(a):
    out = [f"[{CATEGORIES[g['category']]['label']}] {g['title']}. Verified: {g['verified']} Unknown: {g['unknown']}" for g in a["gaps"]]
    out += [f"Not fully supported: {q['question']} ({q['status']})." for q in a["questions"] if q["status"] != "Supported"]
    return out


def to_markdown(a):
    L = ["# NetCause missing evidence report", "",
         f"Scope: {a['scope']['start'] or 'all'} to {a['scope']['end'] or 'all'}; {a['scope']['events']} events; correlation run {a['scope']['run_id'] or 'none'}.", "",
         "Verified means counted from stored events. Assumed means taken from documentation NetCause cannot check. Unknown means not determinable. A gap is never evidence of deletion or tampering.", "",
         "## Gap counts"] + [f"- {CATEGORIES[c]['label']}: {n}" for c, n in a["counts"].items()] + ["", "## Gaps"]
    for g in a["gaps"]:
        L += [f"### {g['id']} {g['title']}", f"- Category: {CATEGORIES[g['category']]['label']}", f"- Missing: {g['missing']}",
              f"- Verified: {g['verified']}", f"- Assumed: {g['assumed']}", f"- Unknown: {g['unknown']}",
              "- Affected questions: " + (", ".join(f"{q['id']} ({q['status']})" for q in g["questions"]) or "none"),
              f"- Relationships: {g['relationships']['text']}",
              "- Could resolve it: " + (", ".join(f"{r['source']} ({'imported' if r['imported'] else 'not imported'})" for r in g["resolvers"]) or "none listed"), ""]
    L += ["## Questions"] + [f"- {q['id']} {q['question']}: {q['status']}" for q in a["questions"]]
    return "\n".join(L)
