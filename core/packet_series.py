"""On-demand packet evidence review. No case changes or DNS content decoding."""
from collections import Counter, defaultdict
from datetime import datetime
import json
from operator import countOf, itemgetter

from core.batch_gc import batch_indexes

LIMIT = 100_000


def _sustained(run, paired):
    """Additional evidence for compact non-address queries or repeated long names."""
    n = len(run)
    if n < 256 or run[-1][0]-run[0][0] < 120 or paired < .80*n:
        return False
    names = Counter(map(itemgetter(2), run))
    if len(names) >= .95*n:
        # Allow a minority of missing responses only for a long series
        # with independently paired opaque answers.
        if paired < .90*n and (n < 1000 or sum(q[4] == 2 for q in run) < .80*n):
            return False
        # A legacy TXT series could pass because an opaque response had
        # weight two. Require a high response rate and unique names instead.
        if (n >= 1000 and paired >= .95*n and len(names) == n
                and sum(q[4] == 2 and q[5] for q in run) >= .50*n):
            return True
        kind, count = Counter(map(itemgetter(6), run)).most_common(1)[0]
        if kind == "A":
            if sum(q[4] == 2 for q in run) < .9*n:
                return False
        elif kind not in ("10", "CNAME", "MX", "33", "TXT") and not (
                isinstance(kind, str) and kind.isdecimal() and len(kind) == 5 and 65280 <= int(kind) < 65535):
            return False
        return (count >= .99*n
                and sum(8 <= q[7] <= 16 and len(set(q[2].rsplit(".", 2)[0].replace(".", ""))) >= 5
                        for q in run) >= .55*n)
    # Retries may halve the distinct-name fraction. Require near-uniform
    # duplication, many independently paired observations and long labels.
    if not (n >= 1000 and .45*n <= len(names) < .6*n
            and sum(v == 2 for v in names.values()) >= .90*len(names)
            and sum(q[4] and q[3] and q[7] >= 48 for q in run) >= .95*n):
        return False
    # A and AAAA for the same name are separate questions, not retries.
    # Abstain only on consistently paired dual-stack lookups. Preserve
    # repeated queries of one type and opaque-response evidence.
    first = {}
    dual = 0
    for t, _, name, _, reply, _, kind, _ in run:
        if kind not in ("A", "AAAA") or reply == 2:
            return True
        if not reply or names[name] != 2:
            continue
        prior = first.pop(name, None)
        if prior is None:
            first[name] = (t, kind)
        elif prior[1] != kind and t - prior[0] <= 2:
            dual += 1
    return dual < .95*len(names)


def _rapid(run, paired):
    """A high rate alone cannot distinguish a burst from ordinary lookups."""
    n = len(run)
    duration = run[-1][0] - run[0][0]
    if n < 512 or paired < .95*n or not 5 <= duration < 120 or n < 10*duration:
        return False
    kind = run[0][6]
    if kind not in ("CNAME", "MX", "TXT", "10", "25", "33") and not (
            isinstance(kind, str) and len(kind) == 5 and kind.isdecimal() and 65280 <= int(kind) < 65535):
        return False
    names, widths = set(), [0]*17
    previous = run[0][0]
    pauses = []
    for idx, (t, _, name, _, reply, _, qtype, width) in enumerate(run):
        if kind != qtype or t-previous > 30:
            return False
        if t-previous > 5:
            pauses.append(idx)
        previous = t
        names.add(name)
        if reply and 8 <= width <= 16:
            prefix = name[:width]
            if "." in prefix:
                prefix = name.rsplit(".", 2)[0].replace(".", "")
            if len(set(prefix)) >= 5:
                widths[width] += 1
    if len(names) < .98*n or max(widths) < .90*n:
        return False
    if not pauses:
        return True
    # A pause can separate unrelated bursts. Require additional evidence
    # for continuity on both sides, including a stable short label format.
    if paired < .99*n or len(names) < .99*n:
        return False
    width = widths.index(max(widths))
    prefixes = Counter(q[2][:2] for q in run if q[7] == width and q[4])
    if not prefixes:
        return False
    prefix, count = prefixes.most_common(1)[0]
    if count < .98*n:
        return False
    # Every substantial fragment must agree, even if a larger one dominates.
    start = 0
    for end in (*pauses, n):
        if end-start >= 16 and sum(q[7] == width and q[2].startswith(prefix) and bool(q[4])
                                   for q in run[start:end]) < .90*(end-start):
            return False
        start = end
    return True


def _compact(rows):
    """Review a single short-label stream with brief recording interruptions."""
    n = len(rows)
    if n < 256 or rows[-1][0]-rows[0][0] < 300:
        return False
    kind = rows[0][6]
    if kind not in ("25", "TXT") and not (
            isinstance(kind, str) and len(kind) == 5 and kind.isdecimal() and 65280 <= int(kind) < 65535):
        return False
    widths, names = Counter(), set()
    paired = varied = 0
    for q in rows:
        if q[6] != kind:
            return False
        paired += bool(q[4])
        widths[q[7]] += 1
        if 8 <= q[7] <= 16 and len(set(q[2].rsplit(".", 2)[0].replace(".", ""))) >= 5:
            varied += 1
        names.add(q[2])
    return (paired >= .875*n and len(names) >= (.95 if n < 1000 else .90)*n
            and varied >= .95*n and max(widths.values()) >= .95*n)


def _iodine(rows):
    """Recognize paired NULL negotiation and subsequent polls without decoding data."""
    steps = (("v", 11), ("l", 32), ("y", 6), ("z", 56), ("s", 6), ("o", 6))

    def matches(row, initial, width):
        return (row[6] == "10" and row[4] and row[7] == width
                and row[2].startswith(initial) and row[2].find(".") == width)

    for start in range(len(rows) - 22):
        first = rows[start]
        if first[7] != 11 or not matches(first, "v", 11):
            continue
        if not all(matches(rows[start+i], ch, width) for i, (ch, width) in enumerate(steps)):
            continue
        pos = start + len(steps)
        if matches(rows[pos], "o", 6):
            pos += 1
        if not matches(rows[pos], "n", 9) or rows[pos][0] - first[0] > 15:
            continue
        # Count only an uninterrupted, independently paired poll sequence.
        # Exclude pre-existing traffic, later sessions and duplicate retries.
        names = set()
        end = pos
        while end + 1 < len(rows):
            row = rows[end+1]
            if (row[0] - rows[end][0] > 5 or not matches(row, "p", 8)
                    or row[2] in names or row[1] <= rows[end][1]):
                break
            names.add(row[2])
            end += 1
        if len(names) >= 16 and all(rows[i][1] < rows[i+1][1] for i in range(start, pos)):
            size = end - start + 1
            return dict(first=first[1], last=rows[end][1], queries=size, replies=size,
                        seconds=round(rows[end][0] - first[0], 3), pattern="iodine")


def _blocks(rows, gap):
    """Sorted rows in a dense span cannot contain a larger adjacent gap."""
    start = i = 0
    n = len(rows)
    while i + 1 < n:
        end = min(i + 128, n - 1)
        if rows[end][0] - rows[i][0] <= gap:
            i = end
            continue
        i += 1
        if rows[i][0] - rows[i-1][0] > gap:
            yield rows[start:i]
            start = i
    yield rows[start:] if start else rows


@batch_indexes()
def review(records):
    """One recorder in packet order. Compare names in memory, never return query text."""
    pending, groups = {}, defaultdict(list)
    questions = replies = 0
    last_long = None
    for eid, t, kind, src, dst, data in records:
        packet = data.get("packet")
        if type(packet) is not int or not 1 <= packet <= LIMIT:
            continue
        name = data.get("domain")
        if not src or not dst or not isinstance(name, str) or not name or len(name) > 253:
            continue
        if kind == "dns_response":
            original = data.get("candidate_query_packet")
            item = pending.get(original)
            if item:
                # The pending question already passed UDP/53 validation.
                # Compare the usual normalized answer directly before folding.
                query, client, resolver, port, ident = item
                try:
                    matches = (dst == client and src == resolver and data["dst_port"] == port
                               and data["src_port"] == 53 and data["dns_id"] == ident
                               and data["qtype"] == query[6])
                except KeyError:
                    continue
                if (matches
                        and (name == query[2] or name.lower().rstrip(".") == query[2])
                        and 0 <= t-query[0] <= 60):
                    query[4] = 2 if data.get("opaque_answer") else 1
                    del pending[original]
                    replies += 1
            continue
        if kind != "dns_query":
            continue
        questions += 1
        name = name.lower().rstrip(".")
        try:
            ident, qtype, sp = data["dns_id"], data["qtype"], data["src_port"]
        except KeyError:
            continue
        labels = name.rsplit(".", 2)
        if (len(labels) != 3 or not labels[0] or not labels[1] or not labels[2] or not sp or data.get("dst_port") != 53 or ident is None
                or not qtype or data.get("proto") != "UDP"):
            continue
        prefix = labels[0]
        if "." in prefix:
            prefix = prefix.replace(".", "")
        # Strictly sustained TXT activity may have shorter, highly varied names.
        width = len(prefix)
        if width >= 32:
            # Back-to-back A and AAAA questions often share a long prefix.
            if prefix != last_long:
                last_long = prefix
                long_varied = len(set(prefix)) >= 10
            varied = long_varied
        else:
            varied = qtype == "TXT" and width >= 24 and len(set(prefix)) >= 10
        row = [t, eid, name, varied and width >= 32, False, varied and qtype == "TXT", qtype, width]
        groups[src, dst, labels[1], labels[2]].append(row)
        pending[packet] = row, src, dst, sp, ident

    candidates = []
    for rows in groups.values():
        if len(rows) < 23:
            continue
        rows.sort()
        before = len(candidates)
        for run in _blocks(rows, 60):
            n = len(run)
            if n < 64:
                continue
            paired = n - countOf(map(itemgetter(4), run), 0)
            if paired < 16:
                continue
            varied = (sum(map(itemgetter(3), run)) >= .6*n or
                      (n >= 1000 and run[-1][0]-run[0][0] >= 120
                       and sum(q[5] and bool(q[4]) for q in run) >= .95*n))
            if (varied and len(set(map(itemgetter(2), run))) >= .6*n) or _sustained(run, paired) or _rapid(run, paired):
                candidates.append(dict(first=run[0][1], last=run[-1][1], queries=n, replies=paired,
                                       seconds=round(run[-1][0]-run[0][0], 3)))
        # Leave accepted RC21 series intact. Retry only one homogeneous
        # stream at a time, never joining gaps over two minutes.
        if (len(candidates) == before and len(rows) >= 256
                and rows[0][6] not in ("A","AAAA","PTR","MX","CNAME")):
            for block in _blocks(rows, 120):
                if _compact(block):
                    candidates.append(dict(first=block[0][1], last=block[-1][1], queries=len(block),
                                           replies=len(block) - countOf(map(itemgetter(4), block), 0),
                                           seconds=round(block[-1][0]-block[0][0], 3)))
        if len(candidates) == before and countOf(map(itemgetter(6), rows), "10") >= 23:
            match = _iodine(rows)
            if match:
                candidates.append(match)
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
