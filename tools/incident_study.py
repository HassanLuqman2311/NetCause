"""Blind AIT episode evaluation on a temporary database. Emit only aggregate results."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import tempfile
from time import perf_counter

from core.importer import import_evidence_file
from core.perf import ensure_indexes
from core.incidents import FAMILIES, WINDOW, incident_report
from tools.full_reference import score
from database import db
from tools.case_comparison import measure, web_snapshot
from tools.paired_benchmark import frozen


def source(key):
    if "/logs/" not in key:
        return
    path = key.split("/logs/", 1)[1]
    if re.fullmatch(r"auth\.log(?:\.\d+)?", path):
        return "auth"
    if path.startswith(("apache2/", "horde/")) and "access" in path:
        return "apache"
    return {"dnsmasq.log": "dns", "openvpn.log": "vpn", "audit/audit.log": "audit"}.get(path)


def import_logs(c, inv, root, include_eve=False):
    base = root / "gather"
    counts, files = Counter(), Counter()
    digest = hashlib.sha256()
    for path in sorted(base.rglob("*")):
        key = path.relative_to(base).as_posix()
        kind = source(key)
        if include_eve and "/logs/suricata/eve.json" in key:
            kind = "suricata"
        if not kind or not path.is_file() or not path.stat().st_size:
            continue
        result = import_evidence_file(c, inv, path, source_type=kind, year=2022)
        if result["status"] not in ("imported", "skipped_duplicate"):
            raise ValueError(f"Failed to import {key}")
        digest.update(json.dumps([key, result["sha256"]]).encode())
        if result["status"] == "imported":
            counts[kind] += result["events"]
            files[kind] += 1
    if not counts:
        raise ValueError("No supported AIT logs")
    return dict(events=counts, files=files, fingerprint=digest.hexdigest())


def attach_labels(c, inv, root):
    """Use source line identity. Reject duplicate label rows rather than overwriting."""
    base = root / "labels"
    if not base.is_dir():
        raise ValueError("Missing labels directory")
    files = {Path(path).relative_to(root/"gather").as_posix(): fid for fid, path in c.execute(
        "SELECT id,path FROM evidence_files WHERE investigation_id=?", (inv,))}
    loaded = unmatched = missing_files = 0
    unmapped, supporting = Counter(), Counter()
    digest = hashlib.sha256()
    for path in sorted(base.rglob("*")):
        if not path.is_file() or not path.stat().st_size:
            continue
        key = path.relative_to(base).as_posix()
        if key not in files:
            missing_files += 1
            continue
        digest.update(key.encode())
        labels, seen = {}, set()
        with path.open("rb") as stream:
            for raw in stream:
                digest.update(raw)
                if not raw.strip():
                    continue
                record = json.loads(raw)
                values, line = record["labels"], record["line"]
                if (type(line) is not int or line <= 0 or line in seen or not isinstance(values, list)
                        or any(not isinstance(v, str) or not v or "," in v for v in values)):
                    raise ValueError("Invalid or duplicate AIT reference line")
                seen.add(line)
                if values:
                    labels[line] = ",".join(sorted(set(values)))
        rows = c.execute("SELECT id,source_line FROM events WHERE investigation_id=? AND evidence_file_id=?",
                         (inv, files[key]))
        with c:
            c.executemany("INSERT INTO event_labels VALUES (?,?)",
                          ((eid, labels.pop(line)) for eid, line in rows if line in labels))
        loaded += c.execute("SELECT COUNT(*) FROM events e JOIN event_labels l ON e.id=l.event_id "
                            "WHERE e.evidence_file_id=?", (files[key],)).fetchone()[0]
        unmatched += len(labels)
        if labels:
            unmapped[source(key) or 'other'] += len(labels)
            if source(key) == "dns":
                # Exact line identity only. No promotion to a labelled primary event.
                for line, kind in c.execute("SELECT line,kind FROM support_records WHERE file_id=?", (files[key],)):
                    if line in labels:
                        supporting[kind] += 1
                        del labels[line]
    if not loaded:
        raise ValueError("No reference labels mapped to the imported logs")
    return dict(mapped=loaded, unmapped_lines=unmatched, other_files=missing_files,
                unmapped_by_source=dict(unmapped), supporting_by_kind=dict(supporting),
                without_record=unmatched-sum(supporting.values()), fingerprint=digest.hexdigest())


def audit_reference(c, inv):
    """Describe the original nearest-successor reference without using predictions."""
    family, categories, targets = {}, Counter(), Counter()

    def annotated_rows():
        for row in c.execute("""SELECT e.id,e.timestamp,e.source_type,l.labels FROM events e
                JOIN event_labels l ON l.event_id=e.id WHERE e.investigation_id=?
                ORDER BY e.timestamp DESC,e.id DESC""", (inv,)):
            specific = FAMILIES.intersection(row[3].split(","))
            family[row[0]] = next(iter(specific)) if len(specific) == 1 else None
            yield row

    def classify(a, b):
        if not family[a] or not family[b]:
            categories["unresolved"] += 1
        elif family[a] != family[b]:
            categories["different_activity"] += 1
            targets[b] += 1
        else:
            categories["same_activity"] += 1

    result = score(annotated_rows(), [], WINDOW, on_pair=classify)
    return dict(labelled=result["labelled"], reference_targets=result["reference_targets"],
                expected=sum(categories.values()), categories=dict(categories),
                largest_different_activity_target=max(targets.values(), default=0))


def compare(c, inv, root, repeats, *, baseline_web=None):
    result, runs, groups = {}, {}, []

    def blind_check(ids):
        if c.execute("SELECT 1 FROM event_labels LIMIT 1").fetchone():
            raise ValueError("Labels must be absent until both engines finish")
        runs.update(ids)
        sql = """SELECT event_a_id,event_b_id,category,score,time_diff_seconds,matched_json,reason
                 FROM relationships WHERE run_id=? ORDER BY id"""
        before = {r[:2]: r[2:] for r in c.execute(sql, (ids["rc20"],))}
        for row in c.execute(sql, (ids["candidate"],)):
            old = before.pop(row[:2], None)
            if old is None and set(json.loads(row[5])) == {"web_activity"}:
                continue
            if old != row[2:]:
                raise ValueError("Relationship output changed")
        if before:
            raise ValueError("Lost RC20 pairs")
        from core.series import sequences
        started = perf_counter()
        groups.extend(sequences(c, inv, ids["candidate"]))
        from core.web_activity import membership
        groups.extend(membership(c, inv, ids["candidate"]))
        result["sequence_seconds"] = perf_counter()-started
        result["labels"] = attach_labels(c, inv, root)

    result["comparison"] = measure(c, inv, repeats, on_predictions=blind_check, baseline_web=baseline_web)
    start = perf_counter()
    scores = []
    for rid in runs.values():
        report = incident_report(c, inv, rid)
        for field in ("run", "version"):
            report.pop(field)
        scores.append(report)
    for field in ("episodes", "eligible", "eligible_events", "source_pairs", "excluded", "labels"):
        if scores[0][field] != scores[1][field]:
            raise ValueError("Incident reference changed")
    result["baseline_incident"], result["incident"] = scores
    result["seconds_per_report"] = (perf_counter()-start)/2
    expanded = incident_report(c, inv, runs["candidate"], series=groups)
    result["reconstruction"] = expanded["reconstruction"]
    result["expanded"] = [{k: entry[k] for k in ("family","events","covered","accounted","complete_sequence")}
                          for entry in expanded["detail"] if entry["eligible"]]
    return result


def study(root, repeats, include_eve=False, *, audit_only=False, bare_schema=False, inventory=None):
    if repeats < 2:
        raise ValueError("At least two alternating trials required")
    with tempfile.TemporaryDirectory() as tmp, closing(db.connect(Path(tmp)/"evaluation.db")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "blind")
        inputs = import_logs(c, inv, root, include_eve)
        if audit_only:
            labels = attach_labels(c, inv, root)
            return dict(inputs=inputs, labels=labels, reference=audit_reference(c, inv))
        # Match the desktop application's background setup before either timed run.
        start = perf_counter()
        if not bare_schema:
            ensure_indexes(Path(tmp)/"evaluation.db")
        setup = perf_counter()-start if not bare_schema else 0
        activity = baseline = None
        if inventory:
            from core.transfers import build
            start = perf_counter()
            activity = build(c, inv, inventory)
            activity["seconds"] = perf_counter()-start
            from core.web_activity import build as web_index
            frozen("web_activity").build(c, inv, inventory)
            baseline = web_snapshot(c, inv)
            start = perf_counter()
            activity["web"] = web_index(c, inv, inventory)
            activity["web"]["seconds"] = perf_counter()-start
        return dict(inputs=inputs, desktop_indexes=not bare_schema, index_seconds=setup, transfers=activity,
                    **compare(c, inv, root, repeats, baseline_web=baseline))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", nargs="+", type=Path)
    parser.add_argument("--repeats", type=int, default=4)
    parser.add_argument("--include-eve", action="store_true")
    parser.add_argument("--audit-only", action="store_true",
                        help="Audit label overlap on a separate import without making predictions")
    parser.add_argument("--bare-schema", action="store_true",
                        help="Skip desktop indexes to reproduce the initial RC15 trials")
    parser.add_argument("--inventory-root", type=Path, help="Optional root holding <case>/gather/<host>/facts.json")
    args = parser.parse_args()
    for folder in args.cases:
        report = study(folder.resolve(), args.repeats, args.include_eve, audit_only=args.audit_only,
                       bare_schema=args.bare_schema,
                       inventory=args.inventory_root/folder.name if args.inventory_root else None)
        print(json.dumps({folder.name: report}), flush=True)
