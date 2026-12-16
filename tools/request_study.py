"""Blind account-only stress test on the Loghub OpenStack 2k sample."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

from core import correlation
from tools.independent import paired
from tools.paired_benchmark import frozen

SHA256 = "025a1bc64ff5b2ef4a4bda6c4ad5c5c5f18478b71cd1ad2b0676e01625629f2f"
CONTEXT = re.compile(r"\[req-([a-f0-9-]{36}) ([a-f0-9]{32}) ([a-f0-9]{32}) ")


def project(lines):
    events, accounts, keys = [], {}, {}
    for eid, line in enumerate(lines, 1):
        match = CONTEXT.search(line)
        if not match:
            continue
        request, user, _ = match.groups()
        service, day, clock, *_ = line.split()
        source = service.split(".")[0]
        account = accounts.setdefault(user, f"account-{len(accounts)}")
        stamp = datetime.fromisoformat(day+"T"+clock).replace(tzinfo=timezone.utc).timestamp()
        keys[eid] = request
        events.append(dict(id=eid, ts=stamp, source_type=source, event_type="observation",
                           username=account, source_ip=None, extra_json=None))
    events.sort(key=lambda e: (e["ts"], e["id"]))
    return events, keys


def expected(events, keys):
    # Include every cross-service observation for the same request in the window.
    groups = defaultdict(list)
    pairs = set()
    for event in events:
        group = groups[keys[event["id"]]]
        for other in group:
            if other["source_type"] != event["source_type"] and event["ts"]-other["ts"] <= 300:
                pairs.add((other["id"], event["id"]))
        group.append(event)
    return pairs


def study(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("Unexpected OpenStack sample")
    events, keys = project(raw.decode("utf-8").splitlines())
    reference = expected(events, keys)
    found = {}

    def predict(engine):
        pairs = {(r["a_id"], r["b_id"]) for r in engine.correlate(events)}
        found[engine] = pairs
        return pairs

    engines = [frozen("correlation"), correlation]
    result = paired(engines, predict, reference)
    for version, engine in zip(("rc16", "candidate"), engines):
        result[version].update(different_request=sum(keys[a] != keys[b] for a, b in found[engine]),
                               reached_requests=len({keys[a] for a, b in reference & found[engine]}))
    return dict(events=len(events), accounts=len({e["username"] for e in events}),
                eligible_requests=len({keys[a] for a, b in reference}), **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    print(json.dumps(study(parser.parse_args().sample)))
