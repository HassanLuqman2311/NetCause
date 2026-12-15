"""Repeatable reference-pair and recorded-clock benchmarks. No writes to the case."""
import json
import random
from contextlib import closing
from datetime import datetime, timedelta, timezone
from statistics import mean

from core.config import database_path
from core.schema import NormalizedEvent
from core.timeintegrity import run_analysis
from core.timeutil import to_bound
from database import db
from database.health import read_only
from tools.reference_check import compare


def metrics(hits, predicted, expected):
    return dict(hits=hits, predicted=predicted, expected=expected,
                precision=hits/predicted if predicted else None,
                recall=hits/expected if expected else None,
                f1=2*hits/(predicted+expected) if predicted+expected else None)


def clocks(seed=20261215):
    # Labels come from the injected operation before running the detector.
    rng = random.Random(seed)
    expected = set()
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "clock reference")
        for index in range(120):
            name = f"clock-{index}"
            file_id = db.register_file(c, inv, name, str(index), 1, "audit")
            kind = ("clean", "jitter", "clock_step", "order_regression")[index % 4]
            point = rng.randrange(10, 85)
            jump = rng.choice([8, 15, 60, 3600])
            cadence = rng.choice([1, 2, 4])
            events = []
            for line in range(100):
                offset = line * cadence
                if kind == "jitter":
                    offset += rng.randint(-2, 2)
                if (kind == "clock_step" and line >= point) or (kind == "order_regression" and line == point):
                    offset -= jump
                    if line == point:
                        expected.add((file_id, line+1, kind))
                stamp = datetime(2025, 1, 1, tzinfo=timezone.utc)+timedelta(seconds=offset)
                events.append(NormalizedEvent(stamp, "audit", "sample", "sample", "sample", name, line+1))
            db.insert_events(c, inv, file_id, events)
        c.commit()
        run = run_analysis(c, inv)["run_id"]
        seen = set(map(tuple, c.execute("""
            SELECT e.evidence_file_id,e.source_line,a.kind FROM temporal_anomalies a
            JOIN events e ON e.id=a.event_id WHERE run_id=? AND kind IN ('clock_step','order_regression')
        """, (run,))))
        return dict(metrics(len(expected & seen), len(seen), len(expected)),
                    controls_flagged=sum((f-1)%4 < 2 for f, _, _ in seen), seed=seed)


def study(c, inv, targeted=False, dense=False):
    rows, skipped = [], []
    if targeted:
        # Separate, label-enriched stratum. Bounds are UTC. No tuning on these results.
        intervals = [(f"2022-01-18 {h}:{m:02}:00", f"2022-01-18 {h}:{m:02}:59.999")
                     for h, base in ((11, 50), (12, 10), (12, 30)) for m in range(base, base+10)]
    else:
        intervals = [(f"2022-01-{day} {hour:02}:00", f"2022-01-{day} {hour:02}:10")
                     for day in range(15, 21) for hour in (0, 6, 11, 12, 18)]
    for a, b in intervals:
        start, end = to_bound(a), to_bound(b)
        count = c.execute("SELECT count(*) FROM events WHERE investigation_id=? AND timestamp BETWEEN ? AND ?",
                          (inv, start, end)).fetchone()[0]
        if dense:
            if count <= 10000:
                continue
            end = to_bound(a[:-2]+"04.999")
            count = c.execute("SELECT count(*) FROM events WHERE investigation_id=? AND timestamp BETWEEN ? AND ?",
                              (inv, start, end)).fetchone()[0]
        if not 0 < count <= 10000:
            skipped.append([start, count])
            continue
        for anchor in ("vpn_connect", "http_request"):
            rows.append(compare(c, inv, start, end, 60 if targeted else 300, [anchor]))
    summary = {}
    for anchor in ("vpn_connect", "http_request"):
        subset = [r for r in rows if r["anchors"] == [anchor]]
        f1 = [r["f1"] for r in subset if r["f1"] is not None]
        summary[anchor] = dict(metrics(*(sum(r[k] for r in subset) for k in ("hits", "links", "reference_pairs"))),
                               macro_f1=mean(f1) if f1 else None, scored=len(f1), windows=len(subset),
                               events=sum(r["events"] for r in subset), labelled=sum(r["labelled"] for r in subset))
    return dict(summary=summary, skipped=skipped, windows=rows)


if __name__ == "__main__":
    with closing(read_only(database_path())) as conn:
        conn.execute("BEGIN")
        case = conn.execute("SELECT id FROM investigations WHERE name='FOX-01'").fetchone()
        if not case:
            raise SystemExit("FOX-01 with AIT labels required")
        print(json.dumps(dict(clocks=clocks(), targeted=study(conn, case[0], True),
                              dense=study(conn, case[0], True, True), **study(conn, case[0]))))
