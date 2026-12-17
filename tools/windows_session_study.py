"""Evaluate host sessions on de-identified LANL Windows metadata, emitting aggregates only."""
import argparse
import gc
from statistics import median
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from itertools import islice
import json
from pathlib import Path
from time import perf_counter

from core import sessions
from core.schema import NormalizedEvent
from database import db
from tools.paired_benchmark import frozen


def study(path, limit=100_000):
    digest = sha256()
    events, ids, accounts = [], {}, {}
    by_id, hosts = defaultdict(list), defaultdict(set)
    # The original epoch was removed. Only elapsed time is used.
    epoch = datetime(2000, 1, 1, tzinfo=timezone.utc)
    with path.open("rb") as src:
        for line, raw in enumerate(islice(src, limit), 1):
            digest.update(raw)
            r = json.loads(raw)
            code = r["EventID"]
            if code not in (4624, 4634):
                continue
            user, domain, host = r["UserName"], r["DomainName"], r["LogHost"]
            sid = r.get("LogonID")
            if sid in (None, "", "-", "0x0"):
                sid = None
            event = NormalizedEvent(epoch+timedelta(seconds=r["Time"]), "evtx",
                                    "login_success" if code == 4624 else "logout",
                                    "boundary", "", "sample", line, host=host, username=user,
                                    extra=dict(domain=domain, logon_type=str(r["LogonType"]), session_id=sid))
            events.append(event)
            eid = len(events)
            hosts[domain, user].add(host)
            accounts[eid] = (domain, user)
            if sid:
                ids[eid] = host, sid
                by_id[host, sid].append(eid)
    if not events or line != limit:
        raise ValueError("Incomplete sample")
    # Only a single start and a single end with the same host-scoped logon ID
    # define truth. The predictor never receives this lookup.
    truth = set()
    for members in by_id.values():
        if len(members) == 2:
            first, last = sorted(members, key=lambda i: events[i-1].event_type)
            if events[first-1].event_type != events[last-1].event_type:
                truth.add((first, last))
    multi = {i for i, acct in accounts.items() if len(hosts[acct]) > 1}
    result = dict(records=limit, sha256=digest.hexdigest(), boundaries=len(events),
                  multi_host_accounts=sum(len(h)>1 for h in hosts.values()), reference=len(truth),
                  multi_host_reference=sum(i in multi for i, j in truth), missing_ids=len(events)-len(ids))
    engines = {"rc20": frozen("sessions"), "candidate": sessions}
    for mask in (False, True):
        trial = {}
        with closing(db.connect(":memory:")) as c:
            db.init_db(c)
            inv = db.get_or_create_investigation(c, "sample")
            fid = db.register_file(c, inv, "sample", "evtx", 0, "sample")
            if mask:
                for e in events:
                    if e.event_type == "logout":
                        e.extra.pop("session_id", None)
            db.insert_events(c, inv, fid, events)
            c.commit()
            if c.execute("SELECT count(*) FROM events").fetchone()[0] != len(events):
                raise ValueError("Dropped boundaries")
            times = {k: [] for k in engines}
            outputs = {}
            for i in range(4):
                for name in (reversed(engines) if i%2 else engines):
                    gc.collect()
                    started = perf_counter()
                    items, truncated = engines[name].sessions(c, inv, limit=limit)
                    times[name].append(perf_counter()-started)
                    if truncated:
                        raise ValueError("Truncated evaluation")
                    pairs = set()
                    for item in items:
                        if len(item["events"]) == 2:
                            a, b = sorted(item["events"], key=lambda r: r["kind"])
                            pairs.add((a["id"], b["id"]))
                    if pairs != outputs.setdefault(name, pairs):
                        raise ValueError("Unstable boundary pairs")
                    del items
            for name, predicted in outputs.items():
                wrong = {(i,j) for i,j in predicted if i in ids and j in ids and ids[i] != ids[j]}
                hits = predicted & truth
                trial[name] = dict(hits=len(hits), predicted=len(predicted), wrong=len(wrong),
                                   unverified=len(predicted-hits-wrong),
                                   multi_host_hits=sum(i in multi for i,j in hits), seconds=median(times[name]), trials=times[name])
            added = outputs["candidate"] - outputs["rc20"]
            trial["change"] = dict(added=len(added), verified=len(added & truth),
                                   lost=len(outputs["rc20"] - outputs["candidate"]))
        result["masked" if mask else "original"] = trial
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    print(json.dumps(study(parser.parse_args().path)))
