"""Score normalized independent log streams without exposing shared connection IDs."""
import argparse
import hashlib
import json
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from core import correlation
from core.schema import NormalizedEvent
from database import db
from tools.independent import paired, zeek_rows
from tools.paired_benchmark import frozen

# Fixed before scoring. Use every record of each selected log.
DEV = {"valid_tsv": ("conn", "dns", "http")}
DEVICES = {"ctu-4-1": ("conn", "dns", "http", "ntp"),
           "ctu-5-1": ("conn", "dns", "http", "ntp", "ssl"),
           "ctu-7-2": ("conn", "dns", "ntp"),
           "ctu-7-6": ("conn", "dns", "ntp")}


def study(folder, name, logs, hour=None, profile="native"):
    connections, requests = defaultdict(list), []
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "transport")
        eid = 0
        digest = hashlib.sha256()
        for log in logs:
            path = folder / (f"{name}-{log}.log" + (".gz" if hour is not None else ""))
            digest.update(hashlib.sha256(path.read_bytes()).digest())
            src = "connection" if log == "conn" else "application"
            fid = db.register_file(c, inv, log, log, 1, src)
            events = []
            for line, row in enumerate(zeek_rows(path), 1):
                t = float(row["ts"])
                if hour is not None and not 0 <= t-1517336042-hour*3600 < 3600:
                    continue
                eid += 1
                uid = row["uid"]
                if uid in ("", "-"):
                    raise ValueError("Missing reference UID")
                if log == "conn":
                    connections[uid].append(eid)
                else:
                    requests.append((eid, uid))
                extra = {}
                if profile != "address":
                    for key, field in (("src_port", "id.orig_p"), ("dst_port", "id.resp_p")):
                        if row.get(field, "").isdigit():
                            extra[key] = int(row[field])
                    if profile == "native" and row.get("proto"):
                        extra["proto"] = row["proto"]
                events.append(NormalizedEvent(datetime.fromtimestamp(t, timezone.utc), src, "observation",
                                              "sample", "sample", log, line, source_ip=row["id.orig_h"],
                                              destination_ip=row["id.resp_h"], extra=extra))
            db.insert_events(c, inv, fid, events)
        c.commit()
        expected = {(connections[u][0], i) for i, u in requests if len(connections.get(u, ())) == 1}
        if not expected or c.execute("SELECT MAX(id) FROM events").fetchone()[0] != eid:
            raise ValueError("Invalid reference")

        def run(module):
            events = module.load_scope(c, inv, compact=True)
            return {tuple(sorted((r["a_id"], r["b_id"]))) for r in module.correlate(events)}

        return dict(events=eid, requests=len(requests), digest=digest.hexdigest(),
                    **paired([frozen("correlation"), correlation], run, expected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("sample", choices=["development", "devices", "extra", "reserved", "holdout", "unseen", "somfy"])
    parser.add_argument("--profile", choices=["native", "ports", "address"], default="native")
    args = parser.parse_args()
    inputs = DEVICES if args.sample == "devices" else DEV
    if args.sample == "somfy":
        inputs = {"ctu-7-3": ("conn", "dns", "ntp")}
    if args.sample == "reserved":
        inputs = {"ctu-7-4": ("conn", "dns", "ntp"), "ctu-7-5": ("conn", "dns", "ntp")}
    hours = {"development": (6, 18), "devices": (None,), "extra": (2, 20), "reserved": (None,),
             "holdout": (1, 9, 16, 22), "unseen": (4, 8, 13, 21), "somfy": (None,)}
    for name, logs in inputs.items():
        for hour in hours[args.sample]:
            print(json.dumps(dict(sample=name, hour=hour, profile=args.profile,
                                  **study(args.folder, name, logs, hour, args.profile))), flush=True)
