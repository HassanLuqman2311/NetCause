"""Describe the concentration and label overlap of missed full-case reference pairs."""
import argparse
from collections import Counter
from contextlib import closing
import json

from database.health import read_only
from tools.full_reference import score


def audit(conn, run):
    settings = conn.execute("""SELECT investigation_id,window_seconds,scope_start,scope_end
                               FROM correlation_runs WHERE id=?""", (run,)).fetchone()
    if not settings or settings[2] or settings[3]:
        raise ValueError("Select a saved full-case run without time filters")
    saved = conn.execute("SELECT options,summary FROM run_provenance WHERE run_id=?", (run,)).fetchone()
    if saved:
        options = json.loads(saved[0])
        if options.get("sources") or options.get("ips") or json.loads(saved[1]).get("truncated"):
            raise ValueError("Use an unfiltered, untruncated full-case run")
    inv, window = settings[:2]
    pairs = set(map(tuple, conn.execute(
        "SELECT event_a_id,event_b_id FROM relationships WHERE run_id=?", (run,))))
    misses = Counter()
    families = Counter()
    overlap = Counter()

    def observe(left, right):
        if (left, right) in pairs:
            return
        misses[right] += 1
        a, b = [conn.execute("""SELECT e.source_type,l.labels FROM events e
            JOIN event_labels l ON e.id=l.event_id WHERE e.id=? AND e.investigation_id=?""",
                             (eid, inv)).fetchone() for eid in (left, right)]
        x, y = set(a[1].split(",")), set(b[1].split(","))
        families[a[0]+" to "+b[0]] += 1
        if x == y:
            overlap["identical"] += 1
        elif x-y and y-x and len(x & y) == 1:
            overlap["one shared label and distinct labels on both sides"] += 1
        else:
            overlap["other partial overlap"] += 1

    rows = conn.execute("""SELECT e.id,e.timestamp,e.source_type,l.labels FROM events e
        JOIN event_labels l ON l.event_id=e.id WHERE e.investigation_id=?
        ORDER BY e.timestamp DESC,e.id DESC""", (inv,))
    result = score(rows, [pairs], window, on_pair=observe)["scores"][0]
    return dict(expected=result["expected"], hits=result["hits"], missed=sum(misses.values()),
                largest_missed_target=max(misses.values(), default=0), by_source=families,
                missed_label_overlap=overlap)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    parser.add_argument("runs", nargs="+", type=int)
    args = parser.parse_args()
    with closing(read_only(args.database)) as conn:
        conn.execute("BEGIN")
        for run in args.runs:
            print(json.dumps({run: audit(conn, run)}))
