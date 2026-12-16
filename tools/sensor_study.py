"""Compare two independently logged HDFS observations using only time, lane and node address."""
import argparse
import hashlib
import json
import re
import struct
import zlib
from collections import defaultdict
from pathlib import Path

from core import correlation
from tools.independent import paired
from tools.paired_benchmark import frozen


def _lines(data, continuation):
    name, extra = struct.unpack_from("<HH", data, 26)
    blocks = [data[30+name+extra:]]
    if continuation:
        part = continuation.read_bytes()
        if hashlib.sha256(part).hexdigest() != "ce97b2a3e1f5fdb3017de92e5f8394b20a2cf22eaa6dc22e39a557ab1ddafb8b":
            raise ValueError("Unexpected Loghub continuation")
        blocks.append(part)
    decoder = zlib.decompressobj(-15)
    remainder = b""
    for block in blocks:
        for i in range(0, len(block), 65536):
            chunk = remainder + decoder.decompress(block[i:i+65536])
            lines = chunk.split(b"\n")
            remainder = lines.pop()
            yield from lines


def records(path, continuation=None):
    # First 16 MiB of Loghub HDFS_v1.zip, starting at HDFS.log's local header.
    with path.open("rb") as f:
        data = f.read(16777216)
    if hashlib.sha256(data).hexdigest() != "f60edb74fdb70322f5da160b42681f617b9d26f763798cb6c6b4b7eb85349c47":
        raise ValueError("Unexpected Loghub archive prefix")
    receive = re.compile(rb"Received block (blk_-?\d+) of size \d+ from /([\d.]+)")
    stored = re.compile(rb"blockMap updated: ([\d.]+):\d+ is added to (blk_-?\d+)")
    for line in _lines(data, continuation):
        if b"Received block " in line:
            m = receive.search(line)
            if not m:
                continue
            block, address = m.groups()
            lane = "node"
        elif b"blockMap updated:" in line:
            m = stored.search(line)
            if not m:
                continue
            address, block = m.groups()
            lane = "controller"
        else:
            continue
        t = int(line[7:9])*3600 + int(line[9:11])*60 + int(line[11:13])
        day = int(line[:6]) - 81109
        if not 0 <= day <= 2:
            raise ValueError("Unexpected date outside the November 2008 archive prefix")
        t += day*86400
        yield t, lane, address.decode(), block


def project(rows, hour):
    events = []
    groups = defaultdict(lambda: defaultdict(list))
    for ts, source, ip, block in rows:
        if ts // 3600 != hour:
            continue
        eid = len(events)+1
        groups[ip, block][source].append(eid)
        events.append(dict(id=eid, ts=ts, source_type=source, event_type="observation",
                           source_ip=ip, username=None, extra_json=None))
    # A report from a given address is associated with a unique storage
    # entry on that address for the same block. Several reports can qualify.
    reference = {tuple(sorted((eid, g["controller"][0]))) for g in groups.values()
                 if len(g["controller"]) == 1 for eid in g["node"]}
    if not reference:
        raise ValueError("No unique node/block references")
    return events, reference


def adjudicate(rows, predictions, reference):
    # Keep disagreement separate from ambiguous controller identity.
    same = different = uncertain = 0
    for a, b in predictions:
        if (a, b) in reference:
            same += 1
        elif rows[a-1][3] != rows[b-1][3]:
            different += 1
        else:
            uncertain += 1
    return dict(same_block=same, different_block=different, unresolved=uncertain)


def compare(rows, hour):
    rows = [r for r in rows if r[0] // 3600 == hour]
    events, reference = project(rows, hour)
    observed = {}

    def run(module):
        pairs = {(r["a_id"], r["b_id"]) for r in module.correlate(events)}
        observed[module] = pairs
        return pairs

    engines = [frozen("correlation"), correlation]
    result = paired(engines, run, reference)
    for engine, version in zip(engines, ("rc15", "candidate")):
        result[version].update(adjudicate(rows, observed[engine], reference))
    return dict(events=len(events), **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("hours", type=int, nargs="*")
    parser.add_argument("--continuation", type=Path, help="Bytes 16777216 through 33554431 of HDFS_v1.zip")
    args = parser.parse_args()
    if not args.hours and not args.continuation:
        parser.error("Specify hours or the next 16 MiB for the holdout")
    rows = list(records(args.archive, args.continuation))
    for h in args.hours or range(26, max(t for t, *_ in rows)//3600):
        try:
            result = compare(rows, h)
        except ValueError as exc:
            if str(exc) != "No unique node/block references":
                raise
            result = {"excluded": str(exc)}
        print(json.dumps({h: result}), flush=True)
