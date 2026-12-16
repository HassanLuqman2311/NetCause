"""Blind session validation on Zeek logs. Only the scorer receives connection UIDs."""
import argparse
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
from time import perf_counter

from core import correlation
from core.schema import NormalizedEvent
from database import db
from tools.independent import zeek_rows
from tools.paired_benchmark import frozen
from tools.validation_study import metrics


def fixtures(folder, prefix, hours=()):
    buckets = {h: [] for h in hours or ["full"]}
    for log, kind in (("conn", "flow"), ("dns", "dns_query"), ("http", "http_request")):
        path = folder / f"{prefix}-{log}.log"
        if prefix == "valid_tsv":
            path = path.with_suffix(".log.gz")
        if log == "http" and not path.is_file() and prefix.startswith("ctu-7-"):
            continue
        for line, row in enumerate(zeek_rows(path), 1):
            try:
                ts = float(row["ts"])
            except (ValueError, KeyError) as exc:
                raise ValueError(f"{path.name} requires unmasked numeric timestamps for interval validation") from exc
            h = int((ts-1517336042)//3600) if hours else "full"
            if h not in buckets:
                continue
            uid = row["uid"]
            if uid in ("", "-"):
                raise ValueError("Missing reference identifier")
            meta = dict(src_port=int(row["id.orig_p"]), dst_port=int(row["id.resp_p"]),
                        proto=row.get("proto", "").upper())
            if kind == "flow" and row.get("duration", "-") != "-":
                meta["duration_s"] = float(row["duration"])
            # Raw text, UID and payload are absent from the engine's database.
            event = NormalizedEvent(datetime.fromtimestamp(ts, timezone.utc), "zeek", kind, kind,
                                    "withheld", log, line, source_ip=row["id.orig_h"],
                                    destination_ip=row["id.resp_h"], extra=meta)
            buckets[h].append((event, uid))
    return buckets


def score_fixture(rows):
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "blind")
        groups = defaultdict(list)
        for event, uid in rows:
            groups[event.source_file].append((event, uid))
        truth = defaultdict(list)
        requests = []
        for log, group in groups.items():
            fid = db.register_file(c, inv, log, log, 0, "zeek")
            db.insert_events(c, inv, fid, [event for event, _ in group])
            ids = c.execute("SELECT id FROM events WHERE evidence_file_id=? ORDER BY source_line", (fid,))
            for (eid,), (_, uid) in zip(ids, group, strict=True):
                if log == "conn":
                    truth[uid].append(eid)
                else:
                    requests.append((eid, uid))
        c.commit()
        reference = {tuple(sorted((truth[uid][0], eid))) for eid, uid in requests if len(truth.get(uid, ())) == 1}
        if not reference:
            raise ValueError("No unique connections in reference")
        result = dict(events=len(rows), requests=len(requests), unpaired=len(requests)-len(reference))
        for version, engine in (("rc16", frozen("correlation")), ("candidate", correlation)):
            start = perf_counter()
            options = {"zeek_sessions": 1} if version == "candidate" else {}
            run = engine.run_correlation(c, inv, 300, rules=options)
            seconds = perf_counter()-start
            if run["truncated"]:
                raise ValueError("Truncated trial")
            pairs = {tuple(sorted(r)) for r in c.execute(
                "SELECT event_a_id,event_b_id FROM relationships WHERE run_id=?", (run["run_id"],))}
            result[version] = dict(metrics(len(reference & pairs), len(pairs), len(reference)),
                                   unmatched=len(pairs-reference), seconds=seconds)
        return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("prefix")
    p.add_argument("--hours", nargs="+", type=int)
    args = p.parse_args()
    for h, rows in fixtures(args.folder, args.prefix, args.hours).items():
        print(json.dumps({h: score_fixture(rows)}), flush=True)
