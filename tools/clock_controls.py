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


def benchmark(seed=62041, *, uneven=False):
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
            elapsed = 0
            for k in range(80):
                if uneven:
                    elapsed += rng.choice([.3, .5, 1, 2, 4, 7, 15])
                t = (elapsed if uneven else k*period)+rng.uniform(-.02, .02)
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
        for version, module in (("rc11", frozen("timeintegrity")), ("candidate", timeintegrity)):
            run = module.run_analysis(c, inv)["run_id"]
            found = set(map(tuple, c.execute("""
                SELECT e.evidence_file_id,e.source_line,a.kind FROM temporal_anomalies a
                JOIN events e ON e.id=a.event_id WHERE run_id=? AND kind IN ('clock_step','order_regression')
            """, (run,))))
            result[version] = dict(metrics(len(found & truth), len(found), len(truth)),
                                   controls_flagged=len({f for f, _, _ in found if f in controls}))
        return result


def paired_clocks(seed=91437):
    """Simulated DNS observations. All shifts are shorter than the gap between samples."""
    rng = random.Random(seed)
    base = datetime(2025, 1, 1, tzinfo=timezone.utc)
    truth, controls = set(), set()
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "uneven DNS")
        for i in range(120):
            kind = ("relative_clock_step", "relative_time_outlier", "steady", "drift", "two", "repeats")[i%6]
            point = rng.randrange(7, 24)
            jump = rng.choice([-80, -20, 10, 65])
            times = []
            elapsed = 0
            for _ in range(32):
                elapsed += rng.uniform(100, 600)
                times.append(elapsed)
            for host in ("a", "b"):
                name = f"{host}-{i}"
                fid = db.register_file(c, inv, name, name, 1, "dns")
                if host == "a":
                    if kind.startswith("relative_"):
                        truth.add((fid, point+1, kind))
                    else:
                        controls.add(fid)
                rows = []
                for k, t in enumerate(times):
                    if host == "b":
                        t += rng.uniform(-.4, .4)
                        if ((kind in ("relative_clock_step", "repeats") and k >= point)
                                or (kind == "relative_time_outlier" and k == point)
                                or (kind == "two" and k in (point, point+1))):
                            t += jump
                        if kind == "drift":
                            t += k*.45
                    key = k//2 if kind == "repeats" else k
                    rows.append(NormalizedEvent(base+timedelta(seconds=t), "dns", "dns_query",
                                                "sample", "sample", name, k+1, host=host,
                                                extra={"domain": f"{i}-{key}.test", "qtype": "A"}))
                db.insert_events(c, inv, fid, rows)
        c.commit()
        result = {}
        for version, module in (("rc11", frozen("timeintegrity")), ("candidate", timeintegrity)):
            run = module.run_analysis(c, inv, params={"verify_sample": 0})["run_id"]
            found = set(map(tuple, c.execute("""
                SELECT e.evidence_file_id,e.source_line,a.kind FROM temporal_anomalies a
                JOIN events e ON e.id=a.event_id WHERE run_id=? AND kind IN
                ('relative_clock_step','relative_time_outlier','clock_step','order_regression')
            """, (run,))))
            result[version] = dict(metrics(len(found & truth), len(found), len(truth)),
                                   controls_flagged=len({f for f, _, _ in found if f in controls}))
        return result


if __name__ == "__main__":
    print(json.dumps(dict(regular=benchmark(), uneven=benchmark(uneven=True), paired=paired_clocks())))
