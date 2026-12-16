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


def inspect_capture(path):
    parser = PcapParser()
    with path.open("rb") as src:
        digest = file_digest(src, "sha256").hexdigest()
    started = perf_counter()
    rows = [(e.source_line, e.timestamp.timestamp(), e.event_type, e.source_ip, e.destination_ip, e.extra)
            for e in parser.parse_file(path, packet_limit=LIMIT)
            if e.event_type in ("dns_query", "dns_response")]
    loaded = perf_counter()
    result = review(rows)
    return dict(sha256=digest, packets=parser.stats["lines"], questions=result["questions"],
                paired=result["paired"], candidates=len(result["candidates"]),
                parse_seconds=round(loaded-started, 6), review_seconds=round(perf_counter()-loaded, 6))


def study(folder):
    results = {i: inspect_capture(folder/f"{i}.pcap") for i in sorted(POSITIVE+NEGATIVE)}
    found = {i for i, value in results.items() if value["candidates"]}
    return dict(positive=len(POSITIVE), negative=len(NEGATIVE), true_positive=len(found.intersection(POSITIVE)),
                false_positive=len(found.intersection(NEGATIVE)), no_queries=sum(not x["questions"] for x in results.values()),
                files=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(study(parser.parse_args().folder)))
