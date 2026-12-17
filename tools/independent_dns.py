"""Capture-level review of the independent RC26 recordings. No raw records are exported."""
import argparse
from hashlib import sha1, sha256
import json
from pathlib import Path
import subprocess

from core.packet_series import review
from tools.dns_validation import DOCS, shared_review
from tools.paired_benchmark import RC25, frozen


def inputs(folder):
    seen = {digest for group in json.loads((DOCS / "rc25-results.json").read_bytes())["dns"].values()
            for digest in group["files"]}
    for entry in json.loads((DOCS / "rc26-dns-manifest.json").read_bytes()):
        path = folder / (entry["sha"] + ".pcap")
        if path.stat().st_size != entry["size"]:
            raise ValueError("Unexpected capture size")
        raw = path.read_bytes()
        if sha1(b"blob %d\0" % len(raw) + raw).hexdigest() != entry["sha"]:
            raise ValueError("Changed capture")
        digest = sha256(raw).hexdigest()
        del raw
        if digest in seen:
            raise ValueError("Repeated capture")
        seen.add(digest)
        yield entry, path, digest


def compare(folder):
    subprocess.run(["git", "diff", "--quiet", RC25, "--", "parsers/pcap_parser.py"], cwd=DOCS.parent, check=True)
    engines = {"rc25": (None, frozen("packet_series").review), "candidate": (None, review)}
    report = {}
    for i, (entry, path, digest) in enumerate(inputs(folder)):
        result = shared_review(path, engines, i, digest)
        report[entry["sha"]] = dict(group=entry["group"], sha256=digest, **result)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(compare(**vars(parser.parse_args()))))
