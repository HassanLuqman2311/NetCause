"""Compare stored configurations against derived reference pairs on a disposable copy."""
import json
from contextlib import closing
from core.time_experiments import make_working_copy
from core.timeutil import to_bound
from core.groundtruth import load_labels, truth_pairs, evaluate
from core.correlation import load_scope, run_correlation
from core.config import database_path
from database.health import read_only


def compare(c, inv, start, end, window, anchors):
    with closing(make_working_copy(c, inv, start, end)) as wc:
        run = run_correlation(wc, inv, window_seconds=window, rules={"anchor_types": anchors})
        links = [dict(a_id=r[0], b_id=r[1], category=r[2]) for r in wc.execute(
            "SELECT event_a_id,event_b_id,category FROM relationships WHERE run_id=?", (run["run_id"],))]
        events = load_scope(wc, inv)
    labels = load_labels(c, [e["id"] for e in events])
    truth = truth_pairs(events, labels, window)
    m = evaluate(links, labels, truth, events)
    count, hit = len(links), m["truth_found"]
    return dict(start=start, end=end, seconds=window, anchors=anchors, events=len(events),
                labelled=len(labels), links=count, same_label=m["tp"], reference_pairs=len(truth), hits=hit,
                both_labelled=m["both_labelled"], unverified=m["unverified"], label_agreement=m["label_agreement"],
                exact_link_fraction=hit/count if count else None, recall=hit/len(truth) if truth else None,
                f1=2*hit/(count+len(truth)) if count+len(truth) else None)


if __name__ == "__main__":
    with closing(read_only(database_path())) as c:
        c.execute("BEGIN")
        inv = c.execute("SELECT id FROM investigations WHERE name='FOX-01'").fetchone()
        if not inv:
            raise SystemExit("Requires the FOX-01 case with validation labels")
        for start, end, window in (("11:58","12:10",300), ("12:38","12:39",60)):
            for anchors in (["vpn_connect"], ["http_request"]):
                print(json.dumps(compare(c, inv[0], to_bound("2022-01-18 "+start),
                                         to_bound("2022-01-18 "+end), window, anchors)))
