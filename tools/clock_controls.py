"""Separate timing sensitivity study with slight jitter and negative controls."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import random

from core import timeintegrity
from core.schema import NormalizedEvent
from database import db
from tools.paired_benchmark import frozen
from tools.validation_study import metrics


def benchmark(seed=62041):
    rng = random.Random(seed)
    base = datetime(2024, 6, 1, tzinfo=timezone.utc)
    truth, controls = set(), set()
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "clocks")
        for i in range(240):
            name = f"trace-{i}"
            fid = db.register_file(c, inv, name, str(i), 1, "audit")
            kind = ("order_regression", "clock_step", "irregular", "duplicates", "pause", "minor")[i%6]
            period = rng.choice([1.5, 2.5, 3.5, 5])
            point = rng.randrange(12, 64)
            jump = rng.uniform(6, 12)
            if kind in ("clock_step", "order_regression"):
                truth.add((fid, point+1, kind))
            else:
                controls.add(fid)
            rows = []
            for k in range(80):
                t = k*period+rng.uniform(-.02, .02)
                if kind == "irregular":
                    t += rng.uniform(-2, 2)
                if kind == "duplicates":
                    t = (k//4)*period
                if kind == "pause" and k >= point:
                    t += 60
                if kind == "minor" and k == point:
                    t -= 3
                if (kind == "clock_step" and k >= point) or (kind == "order_regression" and k == point):
                    t -= jump
                rows.append(NormalizedEvent(base+timedelta(seconds=t), "audit", "sample",
                                            "synthetic", "synthetic", name, k+1))
            db.insert_events(c, inv, fid, rows)
        c.commit()
        result = {}
        for version, module in (("rc2", frozen("timeintegrity")), ("candidate", timeintegrity)):
            run = module.run_analysis(c, inv)["run_id"]
            found = set(map(tuple, c.execute("""
                SELECT e.evidence_file_id,e.source_line,a.kind FROM temporal_anomalies a
                JOIN events e ON e.id=a.event_id WHERE run_id=? AND kind IN ('clock_step','order_regression')
            """, (run,))))
            result[version] = dict(metrics(len(found & truth), len(found), len(truth)),
                                   controls_flagged=len({f for f, _, _ in found if f in controls}))
        return result


if __name__ == "__main__":
    print(json.dumps(benchmark()))
