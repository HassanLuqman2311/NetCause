"""Score the full fixed window without building the quadratic list of future events."""
import json
from contextlib import closing
from datetime import datetime

from core.config import database_path
from core.time_experiments import make_working_copy
from database.health import read_only
from tools.compare_baseline import START, END
from tools.paired_benchmark import frozen, correlation
from tools.validation_study import metrics


def score(rows, predictions, window, *, on_pair=None):
    # Reverse (timestamp, id) order. Each label has one nearest successor per
    # source. For overlapping labels keep the earliest successor per source.
    nearest = {}
    hits = [0] * len(predictions)
    targets = set()
    reached = [set() for _ in predictions]
    total = labelled = 0
    for eid, stamp, source, labels in rows:
        labelled += 1
        ts = datetime.fromisoformat(stamp).timestamp()
        best = {}
        for label in labels.split(","):
            by_source = nearest.setdefault(label, {})
            for other, candidate in by_source.items():
                if other != source and candidate[0]-ts <= window:
                    if other not in best or candidate < best[other]:
                        best[other] = candidate
            by_source[source] = (ts, eid)
        total += len(best)
        for _, successor in best.values():
            if on_pair is not None:
                on_pair(eid, successor)
            targets.add(successor)
            for i, pairs in enumerate(predictions):
                if (eid, successor) in pairs:
                    hits[i] += 1
                    reached[i].add(successor)
    return dict(labelled=labelled, reference_targets=len(targets),
                scores=[dict(metrics(h, len(p), total), targets_reached=len(found))
                        for h, p, found in zip(hits, predictions, reached)])


def compare_full(c, inv):
    predictions = []
    with closing(make_working_copy(c, inv, START, END)) as wc:
        for module in (frozen("correlation"), correlation):
            run = module.run_correlation(wc, inv, 300, START, END)
            predictions.append(set(map(tuple, wc.execute(
                "SELECT event_a_id,event_b_id FROM relationships WHERE run_id=?", (run["run_id"],)))))
    rows = c.execute("""SELECT e.id,e.timestamp,e.source_type,l.labels FROM events e
        JOIN event_labels l ON l.event_id=e.id WHERE e.investigation_id=? AND e.timestamp BETWEEN ? AND ?
        ORDER BY e.timestamp DESC,e.id DESC""", (inv, START, END))
    return score(rows, predictions, 300)


if __name__ == "__main__":
    with closing(read_only(database_path())) as conn:
        conn.execute("BEGIN")
        case = conn.execute("SELECT id FROM investigations WHERE name='FOX-01'").fetchone()
        if not case:
            raise SystemExit("FOX-01 with AIT labels required")
        print(json.dumps(compare_full(conn, case[0])))
