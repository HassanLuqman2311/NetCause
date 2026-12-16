"""On-demand packet evidence review. No case changes or DNS content decoding."""
from collections import defaultdict
from datetime import datetime
from hashlib import sha256
import json

LIMIT = 100_000


def review(records):
    """One recorder in packet order. Retain name hashes, never return query text."""
    pending, groups = {}, defaultdict(list)
    questions = replies = 0
    for eid, t, kind, src, dst, data in records:
        packet = data.get("packet")
        if type(packet) is not int or not 1 <= packet <= LIMIT:
            continue
        name = data.get("domain")
        if not src or not dst or not isinstance(name, str) or not name or len(name) > 253:
            continue
        name = name.lower().rstrip(".")
        fingerprint = sha256(name.encode()).digest()
        key = data.get("dns_id"), data.get("qtype"), fingerprint
        sp, dp = data.get("src_port"), data.get("dst_port")
        if kind == "dns_response":
            item = pending.get(data.get("candidate_query_packet"))
            if item:
                query, peer, shape = item
                if (not query[4] and peer == (dst, dp, src, sp) and key == shape
                        and 0 <= t-query[0] <= 60):
                    query[4] = True
                    replies += 1
            continue
        if kind != "dns_query":
            continue
        questions += 1
        labels = name.rsplit(".", 2)
        if (len(labels) != 3 or not all(labels) or not sp or dp != 53 or key[0] is None
                or not key[1] or data.get("proto") != "UDP"):
            continue
        prefix = labels[0].replace(".", "")
        varied = len(prefix) >= 32 and len(set(prefix)) >= 10
        row = [t, eid, fingerprint, varied, False]
        groups[src, dst, labels[1], labels[2]].append(row)
        pending[packet] = row, (src, sp, dst, dp), key

    candidates = []
    for rows in groups.values():
        if len(rows) < 64:
            continue
        rows.sort()
        first = 0
        for end in range(1, len(rows)+1):
            if end < len(rows) and rows[end][0]-rows[end-1][0] <= 60:
                continue
            run = rows[first:end]
            first = end
            n = len(run)
            if n < 64 or sum(q[3] for q in run) < .6*n or len({q[2] for q in run}) < .6*n:
                continue
            paired = sum(q[4] for q in run)
            if paired >= 16:
                candidates.append(dict(first=run[0][1], last=run[-1][1], queries=n, replies=paired,
                                       seconds=round(run[-1][0]-run[0][0], 3)))
    return dict(questions=questions, paired=replies, candidates=sorted(candidates, key=lambda g: g["first"]))


def stored(c, inv, fid):
    if not c.execute("""SELECT 1 FROM evidence_files WHERE investigation_id=? AND id=? AND source_type='pcap'""",
                     (inv, fid)).fetchone():
        raise ValueError("Unknown capture")
    # PCAP source lines are packet * 10 + slot. Keep the range scan bounded.
    rows = c.execute("""SELECT id,timestamp,event_type,source_ip,destination_ip,extra_json
        FROM events WHERE evidence_file_id=? AND investigation_id=? AND source_line<?
        AND event_type IN ('dns_query','dns_response') ORDER BY source_line LIMIT ?""",
                     (fid, inv, (LIMIT+1)*10, LIMIT))
    return review((eid, datetime.fromisoformat(ts).timestamp(), kind, src, dst, json.loads(raw))
                  for eid, ts, kind, src, dst, raw in rows)
