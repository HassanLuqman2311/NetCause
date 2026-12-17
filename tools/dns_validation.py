"""Reproduce the registered RC21 DNS evaluation. No packet contents are exported."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from core.packet_series import review
from parsers.pcap_parser import PcapParser
from tools.dns_study import HOLDOUT, POSITIVE, NEGATIVE, inspect_capture
from tools.paired_benchmark import frozen

DOCS = Path(__file__).resolve().parents[1]/"docs"


def samples(current, original, additional):
    prior = json.loads((DOCS/"rc20-results.json").read_bytes())
    seen = set()
    for base, key, (pos, neg) in [(original, "dns_repeat", (POSITIVE, NEGATIVE)),
                                  (additional, "dns_hold", HOLDOUT)]:
        for n in sorted(pos+neg):
            digest = prior[key]["candidate"]["files"][str(n)]["sha256"]
            if digest in seen:
                raise ValueError("Repeated RC20 file")
            seen.add(digest)
            yield "regression", n in pos, base/f"{n}.pcap", digest
    for name in ("rc21-dns-manifest", "rc21-dns-supplement", "rc22-dns-controls"):
        for entry in json.loads((DOCS/f"{name}.json").read_bytes()):
            path = current/(entry["sha"]+".pcap")
            data = path.read_bytes()
            blob = hashlib.sha1(b"blob %d\0" % len(data)+data).hexdigest()
            if entry["size"] != len(data) or entry["sha"] != blob:
                raise ValueError("Capture checksum mismatch")
            digest = hashlib.sha256(data).hexdigest()
            del data
            if digest not in seen:
                seen.add(digest)
                yield entry["group"], entry["positive"], path, digest


def compare(current, original, additional, *, repeat_holdout=False):
    engines = {"rc21": (frozen("pcap_parser", folder="parsers").PcapParser, frozen("packet_series").review),
               "candidate": (PcapParser, review)}
    results = {}
    for n, (group, positive, path, digest) in enumerate(samples(current, original, additional)):
        if repeat_holdout and group != "fresh":
            continue
        sample = dict(positive=positive)
        for name in (reversed(engines) if bool(n % 2) != repeat_holdout else engines):
            result = inspect_capture(path, *engines[name])
            if result.pop("sha256") != digest:
                raise ValueError("Changed capture")
            sample[name] = result
        if sample["rc21"]["packets"] != sample["candidate"]["packets"]:
            raise ValueError("Changed packet scope")
        results.setdefault(group, {})[digest] = sample
    report = {}
    for group, entries in results.items():
        summary = {}
        for name in engines:
            totals = Counter(positive=0, negative=0, true_positive=0, false_positive=0)
            for item in entries.values():
                row = item[name]
                totals["positive" if item["positive"] else "negative"] += 1
                totals["true_positive" if item["positive"] else "false_positive"] += bool(row["candidates"])
                totals["no_queries"] += not row["questions"]
                for k in ("parse_seconds","review_seconds","paired","questions","packets"):
                    totals[k] += row[k]
            summary[name] = dict(totals)
        report[group] = dict(summary=summary, files=entries)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("current", "original", "additional"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--repeat-holdout", action="store_true", help="Reverse engine order on the fresh normal controls")
    options = parser.parse_args()
    print(json.dumps(compare(**vars(options))))
