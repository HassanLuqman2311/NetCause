"""Score RC10 and candidate gap classifications on identical in-memory data."""
import argparse
import json
import random
from dataclasses import replace
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core import timeintegrity
from core.schema import NormalizedEvent
from database import db
from parsers.zeek_parser import ZeekParser
from tools.independent import paired, zeek_rows
from tools.paired_benchmark import frozen
from tools.transport_study import DEVICES

T = datetime(2025, 1, 1, tzinfo=timezone.utc)


def schedules(seed=23041):
    rng = random.Random(seed)
    for i in range(180):
        kind = ("schedule_shift", "schedule_outlier", "clock_step", "order_regression", None, None)[i%6]
        period = rng.choice([45, 60, 120])
        gap = period*rng.randint(60, 180)
        delta = rng.choice([-1, 1])*rng.uniform(10, period*.4)
        trace = []
        for j in range(24):
            t = j*period + rng.uniform(-.002, .002)
            if kind in ("clock_step", "order_regression"):
                if j > 11:
                    t += gap
                if j == 11 or (kind == "clock_step" and j > 11):
                    t -= period+abs(delta)
            else:
                if j >= 11:
                    t += gap
                if kind == "schedule_shift" and j >= 11 or kind == "schedule_outlier" and j == 11:
                    t += delta
                if i%6 == 5 and j == 11:
                    t += 2
            trace.append(NormalizedEvent(T+timedelta(seconds=t), "audit", "record", "sample",
                                         "sample", str(i), j+1))
        yield trace, kind, 12


def ntp(folder, originals=False, full=False, names=(*DEVICES, "ctu-7-4", "ctu-7-5")):
    # Preserve original time, server and client order. Only alter ts in the
    # controlled experiment. The transmit timestamp stays out of the injection.
    parser = ZeekParser()
    n = 0
    for name in names:
        clients = defaultdict(list)
        for row in zeek_rows(folder / f"{name}-ntp.log"):
            if row["mode"] != "4":
                continue
            record = {"uid": row["uid"], "id.orig_h": row["id.orig_h"], "id.resp_h": row["id.resp_h"]}
            for key in ("id.orig_p", "id.resp_p", "mode", "version", "stratum"):
                record[key] = int(row[key])
            for key in ("ts", "xmt_time"):
                record[key] = float(row[key])
            clients[row["id.orig_h"]].append(record)
        for stream in clients.values():
            if originals:
                yield [parser.parse_line(json.dumps(r), name, j+1) for j, r in enumerate(stream)], None, 0
                continue
            if full:
                # One experiment per real gap, with the complete trace for context.
                # Repeat observations of a single transmission share the injected shift.
                for i in range(1, len(stream)):
                    if stream[i]["ts"] - stream[i-1]["ts"] <= 1800:
                        continue
                    for kind in ("ntp_offset_shift", "ntp_time_outlier"):
                        jump = (8, -30, 120, -8, 30, -120)[n%6]
                        trace = []
                        for j, row in enumerate(stream):
                            shift = j >= i if kind == "ntp_offset_shift" else row["xmt_time"] == stream[i]["xmt_time"]
                            data = dict(row, ts=row["ts"] + (jump if shift else 0))
                            trace.append(parser.parse_line(json.dumps(data), name, j+1))
                        n += 1
                        yield trace, kind, i+1
                continue
            start = 0
            for i in range(3, len(stream)-3):
                if i-3 < start or stream[i]["ts"]-stream[i-1]["ts"] <= 1800:
                    continue
                # Disjoint seven-response blocks. Keep difficult blocks in the denominator.
                start = i+4
                kind = ("ntp_offset_shift", "ntp_time_outlier", None)[n%3]
                jump = (8, -30, 120, -8, 30, -120)[n//3%6]
                trace = []
                for j, row in enumerate(stream[i-3:i+4]):
                    shift = (kind == "ntp_offset_shift" and j >= 3) or (kind == "ntp_time_outlier" and j == 3)
                    data = dict(row, ts=row["ts"] + (jump if shift else 0))
                    trace.append(parser.parse_line(json.dumps(data), name, j+1))
                n += 1
                yield trace, kind, 4


def sparse_schedules():
    """Four samples on each side of the boundary, independent seed."""
    for events, kind, line in schedules(seed=190247):
        excerpt = events[line-5:line+4]
        yield [replace(e, source_line=i+1) for i, e in enumerate(excerpt)], kind, 5


def sparse_device(folder):
    """Additional Somfy recording. One controlled copy per class per eligible gap."""
    for stream, _, _ in ntp(folder, originals=True, names=("ctu-7-3",)):
        for i in range(1, len(stream)):
            if (stream[i].timestamp-stream[i-1].timestamp).total_seconds() <= 1800:
                continue
            # Retain all boundary cases even when they have too few distinct observations.
            start = max(i-3, 0)
            for kind in ("ntp_offset_shift", "ntp_time_outlier", None):
                rows = []
                for j in range(start, min(i+4, len(stream))):
                    e = stream[j]
                    shift = ((kind == "ntp_offset_shift" and j >= i) or
                             (kind == "ntp_time_outlier" and e.extra["ntp_transmit_s"] == stream[i].extra["ntp_transmit_s"]))
                    delta = (-17 if i%4 else 43) if shift else 0
                    rows.append(replace(e, source_line=j-start+1, timestamp=e.timestamp+timedelta(seconds=delta)))
                yield rows, kind, i-start+1


def evaluate(traces):
    truth, controls = set(), set()
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "gaps")
        count = 0
        for idx, (events, kind, line) in enumerate(traces):
            if not events or not all(events):
                raise ValueError("Invalid input")
            fid = db.register_file(c, inv, str(idx), str(idx), 1, events[0].source_type)
            db.insert_events(c, inv, fid, events)
            count += len(events)
            if kind:
                truth.add((fid, line, kind))
            else:
                controls.add(fid)
        if not count:
            raise ValueError("No samples")
        c.commit()

        def run(module):
            rid = module.run_analysis(c, inv, params={"verify_sample": 0, "max_stored_per_kind": 5000})["run_id"]
            return set(map(tuple, c.execute("""
                SELECT e.evidence_file_id,e.source_line,a.kind FROM temporal_anomalies a
                JOIN events e ON e.id=a.event_id WHERE run_id=? AND kind IN
                ('clock_step','order_regression','schedule_shift','schedule_outlier',
                 'ntp_offset_shift','ntp_time_outlier')
            """, (rid,))))

        modules = [frozen("timeintegrity"), timeintegrity]
        result = paired(modules, run, truth)
        for module, version in zip(modules, ("rc10", "candidate")):
            found = run(module)
            result[version]["control_files_flagged"] = len({f for f, _, _ in found if f in controls})
            result[version]["by_kind"] = {k: [sum(t in found for t in truth if t[2] == k),
                                              sum(t[2] == k for t in truth)] for k in sorted({item[2] for item in truth})}
        return dict(records=count, controls=len(controls), **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    for name, traces in [("schedules", schedules()), ("original", ntp(args.folder, True)), ("ntp", ntp(args.folder)),
                         ("full", ntp(args.folder, full=True)), ("sparse_schedule", sparse_schedules()),
                         ("sparse_device", sparse_device(args.folder))]:
        print(json.dumps(dict(sample=name, **evaluate(traces))))
