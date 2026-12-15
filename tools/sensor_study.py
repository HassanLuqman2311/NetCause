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


def records(path):
    # First 16 MiB of Loghub HDFS_v1.zip, starting at HDFS.log's local header.
    with path.open("rb") as f:
        data = f.read(16777216)
    if hashlib.sha256(data).hexdigest() != "f60edb74fdb70322f5da160b42681f617b9d26f763798cb6c6b4b7eb85349c47":
        raise ValueError("Unexpected Loghub archive prefix")
    name, extra = struct.unpack_from("<HH", data, 26)
    raw = zlib.decompressobj(-15).decompress(data[30+name+extra:])
    receive = re.compile(rb"Received block (blk_-?\d+) of size \d+ from /([\d.]+)")
    stored = re.compile(rb"blockMap updated: ([\d.]+):\d+ is added to (blk_-?\d+)")
    for line in raw.splitlines()[:-1]:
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
        if line.startswith(b"081110 "):
            t += 86400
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


def compare(rows, hour):
    events, reference = project(rows, hour)

    def run(module):
        return {(r["a_id"], r["b_id"]) for r in module.correlate(events)}

    return dict(events=len(events), **paired([frozen("correlation"), correlation], run, reference))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("hours", type=int, nargs="+")
    args = parser.parse_args()
    rows = list(records(args.archive))
    for h in args.hours:
        print(json.dumps({h: compare(rows, h)}), flush=True)
