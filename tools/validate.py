"""Score the correlation engine against the AIT labels for one scope.

Example:
  python -m tools.validate --investigation FOX-01 --start "2022-01-18 11:58" --end "2022-01-18 12:10" --window 300
"""
import argparse
import json
import time
from pathlib import Path

from core.config import DEFAULT_DB_PATH
from core.correlation import correlate, load_scope
from core.dns_context import DNSContext
from core.groundtruth import evaluate, load_labels, pct, share_label, truth_pairs
from core.timeutil import to_bound
from database import db


def describe(conn, event_id):
    r = conn.execute("SELECT timestamp, source_type, description FROM events WHERE id = ?", (event_id,)).fetchone()
    return f"#{event_id} {r['timestamp'][11:19]} {r['source_type']} {r['description'][:55]}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", default="Investigation-001")
    ap.add_argument("--start")
    ap.add_argument("--end")
    ap.add_argument("--window", type=int, default=300)
    ap.add_argument("--anchors", default="vpn_connect", help="comma-separated anchor event types")
    ap.add_argument("--examples", type=int, default=5)
    args = ap.parse_args()

    conn = db.connect(args.db)
    inv = conn.execute("SELECT id FROM investigations WHERE name = ?", (args.investigation,)).fetchone()["id"]
    events = load_scope(conn, inv, to_bound(args.start), to_bound(args.end))
    labels = load_labels(conn, [e["id"] for e in events])
    if not labels:
        raise SystemExit("No labels found for this scope. Run: python -m tools.load_labels --investigation NAME")
    truth = truth_pairs(events, labels, args.window)

    t0 = time.perf_counter()
    context = DNSContext(conn, inv, to_bound(args.end), None, None)
    rels = correlate(events, args.window, anchor_types=tuple(a for a in args.anchors.split(",") if a), dns_context=context)
    seconds = time.perf_counter() - t0
    m = evaluate(rels, labels, truth, events)

    print(f"Scope: {len(events)} events, {m['labelled_events_in_scope']} labelled, window {args.window}s, "
          f"anchors {args.anchors}")
    print(f"Relationships: {m['relationships']}   shared labels: {m['tp']}   disagree: {m['disagreements']}   unverified: {m['unverified']}")
    print(f"Truth pairs: {m['truth_pairs']}   found: {m['truth_found']}   missed: {m['fn']}")
    print(f"Label agreement {pct(m['label_agreement'])} on {m['both_labelled']} links. Exact recall {pct(m['recall'])}   ({seconds:.2f}s)")
    print(f"Distinct reference targets reached {m['targets_reached']} / {m['reference_targets']}")
    print("By category:", json.dumps(m["by_category"]))
    print(f"Labelled events that appear in a relationship: {m['labelled_events_linked']}")

    found = {(r["a_id"], r["b_id"]) for r in rels}
    print("\nExamples with conflicting labels:")
    shown = 0
    for r in rels:
        if r["a_id"] in labels and r["b_id"] in labels and not share_label(labels, r["a_id"], r["b_id"]):
            print(f"  [{r['category']}] {describe(conn, r['a_id'])}  ->  {describe(conn, r['b_id'])}")
            shown += 1
            if shown >= args.examples:
                break
    print("\nExample missed truth pairs:")
    for a_id, b_id in sorted(truth - found)[:args.examples]:
        print(f"  {describe(conn, a_id)}  ->  {describe(conn, b_id)}")

    Path("docs").mkdir(exist_ok=True)
    Path("docs/validation.json").write_text(json.dumps(
        {"scope": [args.start, args.end], "window": args.window, **m, "seconds": seconds}, indent=2),
        encoding="utf-8")
    conn.close()


if __name__ == "__main__":
    main()