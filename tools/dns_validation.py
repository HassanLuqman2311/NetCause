"""Reproduce the registered RC23 DNS evaluation. No packet contents are exported."""
import argparse
from collections import Counter
import hashlib
import json
from statistics import median
from time import perf_counter
import subprocess
import tarfile
import tempfile
from pathlib import Path

from core.packet_series import review
from parsers.pcap_parser import PcapParser
from tools.dns_study import HOLDOUT, POSITIVE, NEGATIVE, inspect_capture
from tools.paired_benchmark import RC23, frozen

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


def independent_samples(folder, check=False, reserved=False):
    """Read only the selected capture. Never unpack archived paths or scripts."""
    seen = {sha for group in json.loads((DOCS/"rc22-results.json").read_bytes())["dns"].values()
            for sha in group["files"]}
    manifest = "rc23-dns-check.json" if check else "rc23-dns-manifest.json"
    if reserved:
        manifest = "rc24-dns-manifest.json"
        seen = {sha for group in json.loads((DOCS/"rc23-results.json").read_bytes())["dns"].values()
                for sha in group["files"]}
    elif check:
        seen.update(r["pcap_sha256"] for r in json.loads((DOCS/"rc23-dns-manifest.json").read_bytes()))
    for entry in json.loads((DOCS/manifest).read_bytes()):
        archive = entry["path"].endswith(".tar.gz")
        path = folder/(entry["sha"] + (".tar.gz" if archive else ".pcap"))
        if path.stat().st_size != entry["size"]:
            raise ValueError("Unexpected DNS input size")
        data = path.read_bytes()
        if (len(data) != entry["size"] or
                hashlib.sha1(b"blob %d\0" % len(data)+data).hexdigest() != entry["sha"]):
            raise ValueError("Unexpected DNS evaluation input")
        with tempfile.TemporaryDirectory() as tmp:
            if archive:
                with tarfile.open(path, "r:gz") as src:
                    captures = [m for m in src if m.name.endswith(".pcap")]
                    if (len(captures) != 1 or not captures[0].isfile()
                            or not 0 < captures[0].size <= 128*1024*1024):
                        raise ValueError("Expected exactly one bounded regular capture")
                    with src.extractfile(captures[0]) as packet_file:
                        data = packet_file.read()
                path = Path(tmp)/"capture.pcap"
                path.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            del data
            if not reserved and digest != entry["pcap_sha256"]:
                raise ValueError("Changed capture inside DNS evaluation input")
            if digest in seen:
                raise ValueError("Repeated capture in independent evaluation")
            seen.add(digest)
            yield entry["group"], entry["positive"], path, digest


def shared_review(path, engines, reverse, digest):
    """Measure both reviewers four times on identical parsed input."""
    captured = []
    def keep(rows):
        captured.extend(rows)
        return dict(questions=0, paired=0, candidates=[])
    parsed = inspect_capture(path, inspect=keep)
    if parsed["sha256"] != digest:
        raise ValueError("Changed capture")
    outputs, times = {}, {name: [] for name in engines}
    for n in range(4):
        for name in (reversed(engines) if (n+reverse)%2 else engines):
            t = perf_counter()
            result = engines[name][1](captured)
            times[name].append(perf_counter()-t)
            if outputs.setdefault(name, result) != result:
                raise ValueError("Unstable review")
    return {name: dict(packets=parsed["packets"], parse_seconds=parsed["parse_seconds"],
                       review_seconds=median(times[name]), trials=times[name], questions=row["questions"],
                       paired=row["paired"], candidates=len(row["candidates"])) for name,row in outputs.items()}


def compare(current, original, additional, *, repeat_holdout=False, shared_parser=False, independent=False, check=False, reserved=False):
    if shared_parser:
        subprocess.run(["git","diff","--quiet",RC23,"--","parsers/pcap_parser.py"],cwd=DOCS.parent,check=True)
    engines = {"rc23": (frozen("pcap_parser", folder="parsers").PcapParser, frozen("packet_series").review),
               "candidate": (PcapParser, review)}
    results = {}
    if (independent or check or reserved) and repeat_holdout:
        raise ValueError("RC23 normal replay and RC23 evaluation use separate inputs")
    inputs = (independent_samples(current, check, reserved) if independent or check or reserved
              else samples(current, original, additional))
    for n, (group, positive, path, digest) in enumerate(inputs):
        if repeat_holdout and group != "fresh":
            continue
        sample = dict(positive=positive)
        if shared_parser:
            sample.update(shared_review(path, engines, n, digest))
            results.setdefault(group, {})[digest] = sample
            continue
        for name in (reversed(engines) if bool(n % 2) != repeat_holdout else engines):
            result = inspect_capture(path, *engines[name])
            if result.pop("sha256") != digest:
                raise ValueError("Changed capture")
            sample[name] = result
        if sample["rc23"]["packets"] != sample["candidate"]["packets"]:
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
    split = parser.add_mutually_exclusive_group()
    split.add_argument("--reserved", action="store_true", help="Evaluate the RC24 manifest in current only")
    split.add_argument("--check", action="store_true", help="Evaluate the second RC23 manifest in current only")
    split.add_argument("--independent", action="store_true", help="Evaluate the RC23 manifest in current only")
    parser.add_argument("--repeat-holdout", action="store_true", help="Reverse engine order on the fresh normal controls")
    parser.add_argument("--shared-parser", action="store_true", help="Parse once when the parser matches RC23")
    options = parser.parse_args()
    print(json.dumps(compare(**vars(options))))
