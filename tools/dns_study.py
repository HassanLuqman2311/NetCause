"""Evaluate frozen packet review on the preselected, individually extracted captures."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
from time import perf_counter

from core.packet_series import LIMIT, review
from parsers.pcap_parser import PcapParser

POSITIVE = (125, 131, 135, 142, 143, 144, 146, 152, 153, 154)
NEGATIVE = (*range(10), 82)


HOLDOUT = ((127, 129, 133, 137, 139, 141, 148, 150), (*range(10,20), 108))


def inspect_capture(path, parser_type=PcapParser, inspect=review):
    parser = parser_type()
    with path.open("rb") as src:
        digest = file_digest(src, "sha256").hexdigest()
    started = perf_counter()
    rows = [(e.source_line, e.timestamp.timestamp(), e.event_type, e.source_ip, e.destination_ip, e.extra)
            for e in parser.parse_file(path, packet_limit=LIMIT)
            if e.event_type in ("dns_query", "dns_response")]
    loaded = perf_counter()
    result = inspect(rows)
    return dict(sha256=digest, packets=parser.stats["lines"], questions=result["questions"],
                paired=result["paired"], candidates=len(result["candidates"]),
                parse_seconds=round(loaded-started, 6), review_seconds=round(perf_counter()-loaded, 6))


def study(folder):
    results = {i: inspect_capture(folder/f"{i}.pcap") for i in sorted(POSITIVE+NEGATIVE)}
    found = {i for i, value in results.items() if value["candidates"]}
    return dict(positive=len(POSITIVE), negative=len(NEGATIVE), true_positive=len(found.intersection(POSITIVE)),
                false_positive=len(found.intersection(NEGATIVE)), no_queries=sum(not x["questions"] for x in results.values()),
                files=results)


def compare(folder, holdout=False):
    from tools.paired_benchmark import frozen
    old = frozen("pcap_parser", folder="parsers").PcapParser, frozen("packet_series").review
    pos, neg = HOLDOUT if holdout else (POSITIVE, NEGATIVE)
    runs = {"rc18": {}, "candidate": {}}
    for n, i in enumerate(sorted(pos+neg)):
        for key in (reversed(runs) if n%2 else runs):
            versions = old if key == "rc18" else (PcapParser, review)
            runs[key][i] = inspect_capture(folder/f"{i}.pcap", *versions)
        if runs["rc18"][i]["sha256"] != runs["candidate"][i]["sha256"]:
            raise ValueError("Capture changed")
    report = {}
    for key, items in runs.items():
        found = {i for i,r in items.items() if r["candidates"]}
        report[key] = dict(positive=len(pos), negative=len(neg), true_positive=len(found.intersection(pos)),
                           false_positive=len(found.intersection(neg)), files=items,
                           no_queries=sum(not r["questions"] for r in items.values()))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--holdout", action="store_true")
    args = parser.parse_args()
    print(json.dumps(compare(args.folder, args.holdout) if args.compare or args.holdout else study(args.folder)))
