"""Sweep how many events a VPN login may link to, and score each setting against the AIT labels.

Example:
  python -m tools.anchor_sweep --investigation FOX-01 --start "2022-01-18 11:58" --end "2022-01-18 12:10"
"""
import argparse

from core.config import DEFAULT_DB_PATH
from core.correlation import correlate, load_scope
from core.dns_context import DNSContext
from core.groundtruth import evaluate, load_labels, pct, share_label, truth_pairs
from core.timeutil import to_bound
from database import db

ap = argparse.ArgumentParser()
ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
ap.add_argument("--investigation", default="Investigation-001")
ap.add_argument("--start")
ap.add_argument("--end")
ap.add_argument("--window", type=int, default=300)
a = ap.parse_args()

conn = db.connect(a.db)
inv = conn.execute("SELECT id FROM investigations WHERE name = ?", (a.investigation,)).fetchone()["id"]
events = load_scope(conn, inv, to_bound(a.start), to_bound(a.end))
context = DNSContext(conn, inv, to_bound(a.end), None, None)
labels = load_labels(conn, [e["id"] for e in events])
truth = truth_pairs(events, labels, 1800)


def desc(i):
    r = conn.execute("SELECT timestamp, source_type, description FROM events WHERE id = ?", (i,)).fetchone()
    return f"#{i} {r['timestamp'][11:19]} {r['source_type']} {r['description'][:60]}"


print("Truth pairs:")
for x, y in sorted(truth):
    print(f"  {desc(x)}  ->  {desc(y)}")

anchors = ("vpn_connect", "vpn_address_assigned")
print("\nWhat the VPN anchors link to with cap=1:")
for r in correlate(events, a.window, dns_context=context, anchor_types=anchors, anchor_cap=1):
    if not r["matched"]:
        print(f"  {desc(r['a_id'])}  ->  {desc(r['b_id'])}   labelled={share_label(labels, r['a_id'], r['b_id'])}")

print(f"\n{'cap':>4} {'links':>6} {'timing':>6} {'timing TP':>9} {'TP':>4} {'FN':>3} {'agreement':>9} {'recall':>7}")
for cap in (1, 5, 10, 20, 50):
    rels = correlate(events, a.window, dns_context=context, anchor_types=anchors, anchor_cap=cap)
    m = evaluate(rels, labels, truth, events)
    timing = [r for r in rels if not r["matched"]]
    ttp = sum(1 for r in timing if share_label(labels, r["a_id"], r["b_id"]))
    print(f"{cap:>4} {len(rels):>6} {len(timing):>6} {ttp:>9} {m['tp']:>4} {m['fn']:>3} "
          f"{pct(m['label_agreement']):>9} {pct(m['recall']):>7}")