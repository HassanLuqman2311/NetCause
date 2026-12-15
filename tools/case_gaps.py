"""Replay relative clock changes at natural gaps in unique DNS observations."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta
from itertools import combinations, groupby
import json
from pathlib import Path

from core import timeintegrity as ti
from database.health import read_only
from tools.paired_benchmark import frozen
from core.schema import NormalizedEvent
from tools.gap_study import evaluate


def observations(c, inv, window):
    # Independently extract the two recording orders, without class labels.
    streams = defaultdict(dict)
    for eid, t, host, fid, line, name, kind in c.execute("""
        SELECT id,timestamp,host,evidence_file_id,source_line,
               json_extract(extra_json,'$.domain'),json_extract(extra_json,'$.qtype')
        FROM events WHERE investigation_id=? AND source_type='dns'
        AND event_type='dns_query' AND host IS NOT NULL AND timestamp IS NOT NULL""", (inv,)):
        if name is None or kind is None:
            continue
        key = name, kind
        table = streams[host]
        table[key] = None if key in table else (fid, line, eid, t)
    for ha, hb in combinations(sorted(streams), 2):
        files = defaultdict(list)
        for k, a in streams[ha].items():
            b = streams[hb].get(k)
            if not a or not b or a[1] is None or b[1] is None:
                continue
            delta = (datetime.fromisoformat(b[3])-datetime.fromisoformat(a[3])).total_seconds()
            if abs(delta) <= window:
                files[a[0], b[0]].append((delta, a[2], b[2], a[0], a[1], b[0], b[1], a[3]))
        for rows in files.values():
            rows.sort(key=lambda r: r[4])
            yield rows


def compare(c, inv, jump=30):
    engines = {"rc9": frozen("timeintegrity"), "candidate": ti}
    p = ti.clean_params()
    stats = {name: Counter() for name in engines}
    gaps = []
    total = 0
    for rows in observations(c, inv, p["anchor_search_window_s"]):
        total += len(rows)
        trials = [(None, None)]
        for idx in range(1, len(rows)):
            gap = ti.epoch(rows[idx][7])-ti.epoch(rows[idx-1][7])
            if gap > p["gap_minutes"]*60:
                gaps.append(gap)
                trials.extend([(idx, "relative_clock_step"), (idx, "relative_time_outlier")])
        for idx, kind in trials:
            sample = rows
            if kind:
                # Move the comparison clock in its own recording order only.
                cut = rows[idx][6]
                sample = []
                for r in rows:
                    affected = r[6] == cut or kind == "relative_clock_step" and r[6] > cut
                    d = r[0] + (jump if affected else 0)
                    if abs(d) <= p["anchor_search_window_s"]:
                        sample.append((d, *r[1:]))
            for name, module in engines.items():
                candidates = [r[:7] for r in sample] if name == "rc9" else sample
                found = {(r["event_id"], r["event2_id"], r["kind"]) for r in
                         module._relative_changes({"source": "dns"}, "a", "b", candidates, p)}
                if kind:
                    hit = (rows[idx][1], rows[idx][2], kind) in found
                    stats[name][kind] += int(hit)
                    stats[name]["other_flags"] += len(found)-int(hit)
                else:
                    stats[name]["control_flags"] += len(found)
    return dict(pairs=total, gaps=len(gaps), max_gap_seconds=max(gaps, default=None), jump=jump, **stats)


def schedule_trials(c, inv):
    """Use non-overlapping real 16-record periodic blocks. Drop one tick on each side."""
    number = 0
    for fid, source in c.execute("SELECT id,source_type FROM evidence_files WHERE investigation_id=? ORDER BY id",
                                 (inv,)):
        times = [datetime.fromisoformat(row[0]) for row in c.execute(
            "SELECT timestamp FROM events WHERE evidence_file_id=? AND timestamp IS NOT NULL ORDER BY source_line,id",
            (fid,))]
        intervals = ((j, (b-a).total_seconds()) for j, (a, b) in enumerate(zip(times, times[1:])))
        last = -1
        for period, group in groupby(intervals, key=lambda item: item[1]):
            if not 10 < period <= 300:
                continue
            indices = [i for i, _ in group if i > last]
            for pos in range(0, len(indices)-14, 16):
                start = indices[pos]
                last = start+15
                block = times[start:last+1]
                # Omission locations alternate between near and far from the boundary.
                omit = (6, 10) if number % 2 else (3, 12)
                missing = round((3600 if number % 2 else 7200)/period)*period
                jump = (.45 if number % 3 else -.45)*period
                number += 1
                for kind in ("schedule_shift", "schedule_outlier", None):
                    rows = []
                    for j, stamp in enumerate(block):
                        if j in omit:
                            continue
                        if j >= 8:
                            stamp += timedelta(seconds=missing)
                            if kind == "schedule_shift" or (j == 8 and kind == "schedule_outlier"):
                                stamp += timedelta(seconds=jump)
                        rows.append(NormalizedEvent(stamp, source, "sample", "copy", "copy", "sample", len(rows)+1))
                    yield rows, kind, 8


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("cases", nargs="+")
    parser.add_argument("--jump", type=int, default=30)
    parser.add_argument("--schedules", action="store_true")
    args = parser.parse_args()
    with closing(read_only(args.database)) as conn:
        for name in args.cases:
            row = conn.execute("SELECT id FROM investigations WHERE name=?", (name,)).fetchone()
            if not row:
                parser.error("Unknown investigation")
            result = evaluate(schedule_trials(conn, row[0])) if args.schedules else compare(conn, row[0], args.jump)
            print(json.dumps({name: result}), flush=True)
