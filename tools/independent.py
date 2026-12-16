"""Offline RC13 comparison. Withhold transport ports and Windows reference times from inference."""
import argparse
import csv
import gzip
import json
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone, timedelta
from pathlib import Path
from statistics import median
from time import perf_counter

from core import correlation, timeintegrity
from core.importer import import_evidence_file
from core.schema import NormalizedEvent
from database import db
from tools.paired_benchmark import frozen
from tools.validation_study import metrics


def paired(modules, run, expected, repeats=6):
    times = [[], []]
    results = {}
    for n in range(repeats+1):
        for i in ((0,1) if n%2 else (1,0)):
            start = perf_counter()
            pairs = run(modules[i])
            elapsed = perf_counter()-start
            if n:
                if pairs != results[i]:
                    raise ValueError("Unstable output")
                times[i].append(elapsed)
            else:
                results[i] = pairs
    report = {name: dict(metrics(len(results[i] & expected), len(results[i]), len(expected)),
                         seconds=median(times[i])) for i, name in enumerate(("rc13","candidate"))}
    added, lost = results[1]-results[0], results[0]-results[1]
    report["delta"] = dict(added_hits=len(added & expected), added_unmatched=len(added-expected),
                           lost_hits=len(lost & expected), removed_unmatched=len(lost-expected))
    return report


def zeek_rows(path):
    fields = None
    reader = gzip.open if path.suffix==".gz" else open
    with reader(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#fields\t"):
                fields = line.rstrip("\r\n").split("\t")[1:]
            if line.startswith("#") or not line.strip():
                continue
            if not fields:
                raise ValueError("Expected Zeek TSV fields")
            yield dict(zip(fields, line.rstrip("\r\n").split("\t"), strict=True))


def network(folder, name, hour=0, *, generic=False):
    # Two input streams projected from real connection and application logs.
    # Do not expose the Zeek UID, ports, durations or log content to either engine.
    events, requests = [], []
    connections = defaultdict(list)
    for log, kind in (("conn","flow"), ("dns","dns_query"), ("http","http_request")):
        path = folder / f"{name}-{log}.log"
        if name == "valid_tsv":
            path = path.with_suffix(".log.gz")
        for row in zeek_rows(path):
            ts = float(row["ts"])
            # Fixed UTC offsets from the beginning of the 24-hour capture.
            if name == "valid_tsv" and not 0 <= ts - 1517336042 - hour*3600 < 3600:
                continue
            uid = row["uid"]
            if not uid or uid=="-":
                raise ValueError("Missing reference UID")
            eid = len(events)+1
            if log == "conn":
                connections[uid].append(eid)
            else:
                requests.append((eid,uid))
            events.append(dict(id=eid, ts=int(ts*1000)/1000,
                               source_type="connection" if log=="conn" else "application",
                               event_type="observation" if generic else kind, source_ip=row["id.orig_h"], dst=row["id.resp_h"],
                               username=None, extra_json=None))
    events.sort(key=lambda e:(e["ts"],e["id"]))
    reference = {(connections[uid][0],eid) for eid,uid in requests if len(connections.get(uid,()))==1}
    if not reference:
        raise ValueError("No unique reference UIDs")

    def run(module):
        return {tuple(sorted((r["a_id"],r["b_id"]))) for r in module.correlate(events)}

    return dict(events=len(events), requests=len(requests), **paired([frozen("correlation"),correlation], run, reference))


def perturbations(records):
    """Inject small and large reversals into separate copies of real clock sequences."""
    base = datetime(1,1,1,tzinfo=timezone.utc)
    expected = set()
    visible = set()
    minor = flat = 0
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "perturbations")
        n = 0
        for start in range(0,len(records)-19,20):
            times = [base+timedelta(microseconds=t//10) for _,t in records[start:start+20]]
            if any(b < a for a,b in zip(times,times[1:])):
                continue
            kind = ("control","clock_step","order_regression")[n%3]
            jump = (8,30,120)[n//3%3]
            name = f"copy-{n}"
            fid = db.register_file(c,inv,name,str(n),1,"evtx")
            events = []
            for line, original in enumerate(times,1):
                shift = (kind=="clock_step" and line>=11) or (kind=="order_regression" and line==11)
                stamp = original-timedelta(seconds=jump) if shift else original
                if shift and line==11:
                    expected.add((fid,line,kind))
                    drop = (times[line-2]-stamp).total_seconds()
                    if drop > 5:
                        visible.add((fid,line))
                    elif drop > 0:
                        minor += 1
                    else:
                        flat += 1
                events.append(NormalizedEvent(stamp,"evtx","sample","controlled copy","copy",name,line))
            db.insert_events(c,inv,fid,events)
            n += 1
        c.commit()

        def run(module):
            rid = module.run_analysis(c,inv,params={"max_stored_per_kind":5000,"verify_sample":0})["run_id"]
            return set(map(tuple, c.execute("""SELECT e.evidence_file_id,e.source_line,a.kind
                FROM temporal_anomalies a JOIN events e ON e.id=a.event_id
                WHERE a.run_id=? AND a.kind IN ('clock_step','order_regression')""", (rid,))))

        comparison = paired([frozen("timeintegrity"),timeintegrity],run,expected)
        for version, module in (("rc13",frozen("timeintegrity")), ("candidate",timeintegrity)):
            locations = {(fid,line) for fid,line,_ in run(module)}
            comparison[version]["visible_hits"] = len(visible & locations)
            comparison[version]["unexpected_locations"] = len(locations-{(f,i) for f,i,_ in expected})
        return dict(blocks=n, no_reversal=flat, within_tolerance=minor, visible=len(visible), **comparison)


def windows(folder, name):
    with (folder / (name+".csv")).open(encoding="utf-8-sig") as f:
        records = [(rid,int(t)) for rid,t in csv.reader(f)]
    if not records:
        raise ValueError("Empty Windows reference")
    expected = {i+1 for i in range(1,len(records)) if records[i-1][1]-records[i][1] > 50000000}
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "offline")
        result = import_evidence_file(c,inv,folder / (name+".evtx"))
        if result.get("events") != len(records):
            raise ValueError("Import count differs from Windows")
        actual = c.execute("SELECT json_extract(extra_json,'$.record_id'),timestamp FROM events ORDER BY source_line")
        base = datetime(1,1,1,tzinfo=timezone.utc)
        matches = sum(rid==record and (base+timedelta(microseconds=t//10)).isoformat(timespec="milliseconds")==ts
                      for (rid,t),(record,ts) in zip(records,actual,strict=True))

        def run(module):
            run_id = module.run_analysis(c,inv)["run_id"]
            return {r[0] for r in c.execute("""SELECT source_line FROM temporal_anomalies a
                JOIN events e ON e.id=a.event_id WHERE run_id=? AND kind IN ('clock_step','order_regression')""", (run_id,))}

        extended = c.execute("SELECT count(*) FROM events WHERE json_extract(extra_json,'$.evtx_beyond_header')=1").fetchone()[0]
        return dict(records=len(records), matches=matches, extended=extended,
                    perturbations=perturbations(records), **paired([frozen("timeintegrity"),timeintegrity],run,expected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("dataset", choices=["proxy","valid_tsv","generic","Application","security"])
    args = parser.parse_args()
    if args.dataset == "generic":
        # Hide flow/request semantics too. Exercise general cross-source rules on disjoint hours.
        print(json.dumps({h:network(args.folder, "valid_tsv", h, generic=True) for h in (6, 18, 3, 15)}))
    elif args.dataset == "valid_tsv":
        print(json.dumps({hour:network(args.folder,args.dataset,hour) for hour in (0,12,23)}))
    else:
        check = network if args.dataset == "proxy" else windows
        print(json.dumps(check(args.folder, args.dataset)))
