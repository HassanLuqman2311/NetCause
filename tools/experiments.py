"""Four experiments on in-memory copies of the data. The database and dataset are never modified.

  1. correlation window     2. missing log sources     3. timestamp offset

Truth pairs come from the full data at the largest window, so every condition is scored against the
same reference.

Example:
  python -m tools.experiments --investigation FOX-01 --start "2022-01-18 11:58" --end "2022-01-18 12:10"
"""
import argparse
import json
import time
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from core.correlation import correlate, load_scope
from core.dns_context import DNSContext
from core.evidence_sufficiency import assess, summarize
from core.groundtruth import evaluate, load_labels, pct, truth_pairs
from core.timeutil import to_bound
from database import db


def run(events, labels, truth, window, anchors, context=None):
    t0 = time.perf_counter()
    rels = correlate(events, window, anchor_types=anchors, dns_context=context)
    seconds = time.perf_counter() - t0
    m = evaluate(rels, labels, truth, events)
    m["seconds"] = round(seconds, 3)
    return m, rels


def md_table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(lines)


def metric_cells(m):
    return [m["relationships"], m["tp"], m["disagreements"], m["unverified"], m["fn"], pct(m["label_agreement"]), pct(m["recall"]),
            pct(m["exact_f1"]), m["seconds"]]


METRIC_HEADERS = ["Relationships", "Shared label", "Disagree", "Unverified", "Missed pairs", "Label agreement", "Pair recall", "Exact F1", "Seconds"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--window", type=int, default=300, help="window for experiments 2 and 3")
    ap.add_argument("--truth-window", type=int, default=1800)
    ap.add_argument("--anchors", default="vpn_connect")
    ap.add_argument("--shift-source", default="dns")
    args = ap.parse_args()
    anchors = tuple(a for a in args.anchors.split(",") if a)
    start, end = to_bound(args.start), to_bound(args.end)

    conn = db.connect(args.db)
    inv = conn.execute("SELECT id FROM investigations WHERE name = ?", (args.investigation,)).fetchone()["id"]
    events = load_scope(conn, inv, start, end)
    labels = load_labels(conn, [e["id"] for e in events])
    if not labels:
        raise SystemExit("No labels for this scope. Run tools.load_labels first.")
    truth = truth_pairs(events, labels, args.truth_window)
    sources = sorted({e["source_type"] for e in events})
    out = {"scope": [args.start, args.end], "events": len(events), "sources": sources,
           "truth_pairs": len(truth), "truth_window": args.truth_window}
    md = [f"# NetCause experiments\n\nScope {args.start} to {args.end}: {len(events)} events, sources "
          f"{', '.join(sources)}. Reference: {len(truth)} label-consistent pairs "
          f"(window {args.truth_window}s). Truth pairs are derived by us from AIT labels.\n"]

    context = DNSContext(conn, inv, end, sources, None)
    # 1. window
    rows, out["window"] = [], []
    for w in (60, 300, 900, 1800):
        m, _ = run(events, labels, truth, w, anchors, context)
        out["window"].append({"window": w, **m})
        rows.append([f"{w // 60} min"] + metric_cells(m))
    md.append("## Experiment 1: correlation window\n\n" + md_table(["Window"] + METRIC_HEADERS, rows) + "\n")

    # 2. missing sources
    scenarios = [("Baseline (all sources)", set())] + [(f"Without {s}", {s}) for s in sources]
    if len(sources) >= 3:
        scenarios.append((f"Without {sources[0]} and {sources[1]}", set(sources[:2])))
    rows, out["missing_sources"] = [], []
    for name, excl in scenarios:
        subset = [e for e in events if e["source_type"] not in excl]
        m, rels = run(subset, labels, truth, args.window, anchors,
                      DNSContext(conn, inv, end, set(sources)-excl, None))
        cats = {}
        for r in rels:
            cats[r["category"]] = cats.get(r["category"], 0) + 1
        counts = summarize(assess(conn, inv, start=start, end=end, exclude_sources=excl, cats_override=cats))
        out["missing_sources"].append({"scenario": name, "answerability": counts, **m})
        rows.append([name] + metric_cells(m) + [counts["Supported"], counts["Partially supported"],
                                                counts["Unsupported"]])
    md.append("## Experiment 2: missing log sources\n\n" +
              md_table(["Scenario"] + METRIC_HEADERS + ["Supported", "Partial", "Unsupported"], rows) +
              "\n\nSupported, Partial and Unsupported count the 8 forensic questions from the sufficiency module.\n")

    # 3. timestamp offset. Avoid querying unshifted rows during a simulation.
    out["timestamp_offset_name_check"] = False
    rows, out["timestamp_offset"] = [], []
    for offset in (0, 30, 120, 600, -120):
        shifted = [dict(e, ts=e["ts"] + offset) if e["source_type"] == args.shift_source else e for e in events]
        shifted.sort(key=lambda e: (e["ts"], e["id"]))
        m, _ = run(shifted, labels, truth, args.window, anchors)
        out["timestamp_offset"].append({"offset_seconds": offset, **m})
        rows.append([f"{offset:+d}s"] + metric_cells(m))
    md.append(f"## Experiment 3: clock offset on {args.shift_source} logs (window {args.window}s)\n\n" +
              "Database DNS corroboration is off for every offset, including the zero-offset control.\n\n" +
              md_table(["Offset"] + METRIC_HEADERS, rows) + "\n")

    Path("docs").mkdir(exist_ok=True)
    Path("docs/experiments.md").write_text("\n".join(md), encoding="utf-8")
    Path("docs/experiments.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("\n".join(md))
    print("Saved docs/experiments.md and docs/experiments.json")
    conn.close()


if __name__ == "__main__":
    main()