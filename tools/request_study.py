"""Blind comparison on Loghub OpenStack. Keep request identities outside inference."""
import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import tarfile

from parsers.openstack_parser import OpenStackParser

from core import correlation
from tools.independent import paired
from tools.paired_benchmark import frozen

SHA256 = "025a1bc64ff5b2ef4a4bda6c4ad5c5c5f18478b71cd1ad2b0676e01625629f2f"
CONTEXT = re.compile(r"\[req-([a-f0-9-]{36}) ([a-f0-9]{32}) ([a-f0-9]{32}) ")


def project(lines, *, typed=False):
    parser = OpenStackParser()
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
        parsed = parser.parse_line(line, "", eid) if typed else None
        events.append(dict(id=eid, ts=stamp, source_type=source,
                           event_type=parsed.event_type if parsed else "observation",
                           username=account, source_ip=None,
                           extra_json=json.dumps(parsed.extra) if parsed else None))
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


def compare(lines, *, typed=True):
    events, keys = project(lines, typed=typed)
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
    return dict(events=len(events), typed=sum(e["extra_json"] is not None for e in events),
                accounts=len({e["username"] for e in events}),
                eligible_requests=len({keys[a] for a, b in reference}), **result)


def sample(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("Unexpected OpenStack sample")
    return raw.decode("utf-8").splitlines()


def study(path, *, typed=False):
    return compare(sample(path), typed=typed)


def partitions(archive, excluded):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != "87c98c5ed03262e05cdb7a6f3717033df76d88fda0f7d2db23bd9fa4200f1879":
        raise ValueError("Unexpected OpenStack archive")
    seen = set(excluded)
    with tarfile.open(archive, "r:gz") as tar:
        for name in ("openstack_normal1.log", "openstack_normal2.log", "openstack_abnormal.log"):
            rows, current = [], set()
            skipped = 0
            with tar.extractfile(name) as data:
                for line in data:
                    text = line.decode("utf-8").rstrip("\r\n")
                    match = CONTEXT.search(text)
                    if not match:
                        continue
                    if match[1] in seen:
                        skipped += 1
                        continue
                    current.add(match[1])
                    rows.append(text)
            seen.update(current)
            yield name, rows, skipped


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("--archive", type=Path, help="Exclude sample request IDs from the full release")
    args = parser.parse_args()
    lines = sample(args.sample)
    result = {"account_only": compare(lines, typed=False), "service_context": compare(lines)}
    if args.archive:
        excluded = {m[1] for row in lines if (m := CONTEXT.search(row))}
        for name, rows, skipped in partitions(args.archive, excluded):
            result[name] = dict(excluded_rows=skipped, **compare(rows))
    print(json.dumps(result))
