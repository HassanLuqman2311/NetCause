"""Cross-check a short activity window using independent log records, never labels or PCAP."""
from bisect import bisect_right
from collections import Counter, defaultdict
from datetime import datetime
from ipaddress import ip_address

from core.dns_context import _event, _meta, _utc
from core.dns_sessions import exchanges
from core.resolution import _answer
from core.support import inventory


def _different_recorders(ctx, witnesses):
    names = set()
    for fid, _ in witnesses:
        row = ctx.conn.execute("""SELECT host FROM events WHERE evidence_file_id=? AND investigation_id=?
            AND source_type='suricata' ORDER BY source_line LIMIT 1""", (fid, ctx.inv)).fetchone()
        if not row or not row[0]:
            return False
        names.add(row[0].strip().casefold().replace("_", "-"))
    return len(names) == 2 and not names.intersection({"", "-", "unknown", "localhost"})


def _records(ctx, files, begin, end):
    """Read only the few seconds around an already corroborated activity."""
    for fid in files:
        rows = ctx.conn.execute("""SELECT ms,line,kind,name,src,dst,detail FROM support_records
            WHERE file_id=? AND ms BETWEEN ? AND ? ORDER BY ms,line LIMIT 513""", (fid, begin, end)).fetchall()
        if len(rows) > 512:
            return None
        yield fid, [(*r[:-1], _meta(r[-1])) for r in rows]


def _streams(ctx, files, begin, end):
    result = dict(_records(ctx, files, begin, end))
    if len(result) == len(files):
        return result


def _web_info(ctx, event):
    row = ctx.conn.execute("""SELECT evidence_file_id,extra_json FROM events
        WHERE investigation_id=? AND id=? AND source_type='apache'""", (ctx.inv, event["id"])).fetchone()
    if row:
        meta = _meta(row[1])
        return row[0], meta.get("method"), meta.get("url"), meta.get("status"), meta.get("user_agent"), meta.get("vhost")


def _self_lookup(streams, client, server, domain):
    """One matching TLS handshake at two sensors, followed by the server's own DNS exchange."""
    handshakes, answers = [], []
    for fid, rows in streams.items():
        for ms, line, kind, name, src, dst, data in rows:
            if (src, dst, kind) != (client, server, "eve_tls"):
                continue
            port = data.get("src_port")
            if (name and name != domain or data.get("proto") != "TCP" or data.get("dest_port") != 443
                    or type(port) is not int or not 0 < port <= 65535):
                return
            handshakes.append((fid, line, ms, port))
        queries = [r for r in rows if r[2:5] == ("eve_dns_query", domain, server)]
        if not queries:
            continue
        if len(queries) != 2 or {r[-1].get("qtype") for r in queries} != {"A", "AAAA"}:
            return
        for q, replies in exchanges(rows):
            if q not in queries:
                continue
            kind = q[-1]["qtype"]
            if (len(replies) != 1 or replies[0][3] != domain or replies[0][-1].get("code") != "NOERROR"
                    or replies[0][-1].get("qtype") != kind
                    or replies[0][-1].get("addresses") != ([server] if kind == "A" else [])):
                return
            answers.append((fid, q[1], replies[0][1], q[0]))
    if len(handshakes) != 2 or len(answers) != 2:
        return
    a, b = handshakes
    if (a[0] == b[0] or a[3] != b[3] or abs(a[2]-b[2]) > 50
            or answers[0][0] not in (a[0], b[0]) or max(a[2], b[2]) > min(x[3] for x in answers)):
        return
    return dict(tls=[a[:2], b[:2]], dns=[r[:3] for r in answers])


def activity_chains(ctx, detail, assignment, host, rows, web, times, first, window, stop):
    if not ctx.allow_support or not ctx.dns or not window or not 0 < len(detail['domain']) <= 253:
        return
    tick, domain, client = first["ts"], detail["domain"], detail["client"]
    pos = bisect_right(times, tick)
    if (pos == len(times) or times[pos]-tick > min(10, window) or web[pos].get("folded")
            or pos+1 < len(times) and times[pos+1] == times[pos]):
        return
    identity = _web_info(ctx, first)
    if (not identity or identity[1:4] != ("GET", "/", 200) or identity != _web_info(ctx, web[pos])):
        return
    stamp = round(tick*1000)
    cutoff = round(stop*1000)-1
    if ctx.end:
        cutoff = min(cutoff, round(datetime.fromisoformat(ctx.end).timestamp()*1000))
    files = inventory(ctx.conn, ctx.inv)
    eve = [f["file_id"] for f in files if f["source_type"] == "suricata"]
    if not 2 <= len(eve) <= 64:
        return
    resolved = _answer(ctx, detail["lookups"], domain, cutoff)
    if not resolved or resolved[1] not in {f["file_id"] for f in files if f["source_type"] == "dns"}:
        return
    server, fid, line = resolved
    group = [(ip, kind, eid) for t, ip, sensor, kind, name, eid in rows
             if sensor == host and t == tick and name == domain]
    if (server == client or len(group) != 2
            or {(ip, kind) for ip, kind, _ in group} != {(server, "A"), (server, "AAAA")}):
        return
    ids = sorted(eid for _, _, eid in group)
    own = _answer(ctx, ids, domain, min(cutoff, stamp+999))
    if not own or own[:2] != (server, fid):
        return
    streams = _streams(ctx, eve, stamp, min(stamp+999, cutoff))
    proof = streams and _self_lookup(streams, client, server, domain)
    if not proof or not _different_recorders(ctx, proof['tls']):
        return
    proof.update(answers=[(fid, line), own[1:]], questions=ids, requests=[first["id"], web[pos]["id"]])
    # One representative for the tied A/AAAA questions. The next unique
    # request can receive context from both members of the group.
    yield first, _event(ids[0], tick, server), proof
    for eid in ids:
        yield _event(eid, tick, server), web[pos], proof
    yield from _peer_activity(ctx, assignment, host, rows, web, times, pos, identity[0],
                              domain, server, eve, cutoff, window, proof)


def _peer_dns(streams, pointer, expected):
    """One recorder per observed source, complete query/answer counts at each tick."""
    seen = {}
    for fid, rows in streams.items():
        questions = [r for r in rows if r[2] == "eve_dns_query" and r[3] == pointer and r[4] in expected]
        if not questions:
            continue
        src = questions[0][4]
        if src in seen or any(r[4] != src or r[-1].get("qtype") != "PTR" for r in questions):
            return
        proof = []
        for q, group in exchanges(rows):
            if q not in questions:
                continue
            if (len(group) != 1 or group[0][3] != pointer or group[0][-1].get("code") != "NXDOMAIN"
                    or group[0][-1].get("addresses")):
                return
            proof.append((q[1], group[0][1]))
        if len(proof) != len(questions) or Counter(r[0]//1000 for r in questions) != expected[src]:
            return
        seen[src] = (fid, proof)
    if seen.keys() == expected.keys():
        return seen


def _dual_web(streams, tick, client, server, domain, requests):
    seen = []
    for fid, records in streams.items():
        observations = {}
        methods = Counter()
        for ms, line, kind, name, src, dst, data in records:
            if ms//1000 != tick or (src, dst) != (client, server) or kind not in ("eve_http", "eve_tls"):
                continue
            sp, dp = data.get("src_port"), data.get("dest_port")
            if type(sp) is not int or not 0 < sp <= 65535 or data.get("proto") != "TCP":
                return
            if kind == "eve_http":
                if dp != 80 or name != domain:
                    return
                methods[data.get("method"), data.get("status")] += 1
            elif dp != 443 or name and name != domain:
                return
            key = sp, dp, data.get("method"), data.get("status")
            if key in observations:
                return
            observations[key] = ms, line
        if observations:
            if (len(methods) < 2 or sum(methods.values()) >= len(observations)
                    or not methods <= requests):
                return
            seen.append((fid, observations))
    if len(seen) != 2:
        return
    (_, left), (_, right) = seen
    if left.keys() == right.keys() and all(abs(left[k][0]-right[k][0]) <= 50 for k in left):
        return [(fid, [line for _, line in obs.values()]) for fid, obs in seen]


def _public_flows(ctx, peer, observer, relay, ticks, cutoff):
    # Flow summaries can arrive later. Restrict export time to the current
    # scope and use the original activity time for each comparison.
    first, last = min(ticks), max(ticks)
    rows = ctx.conn.execute("""SELECT id,host,destination_ip,extra_json FROM events
        WHERE investigation_id=? AND source_ip=? AND timestamp BETWEEN ? AND ?
        AND source_type='suricata' AND event_type='flow' AND destination_ip IN (?,?) LIMIT 2049""",
        (ctx.inv, peer, _utc(first), _utc(min(last+300, cutoff/1000)), observer, relay)).fetchall()
    if len(rows) > 2048:
        return
    grouped = defaultdict(dict)
    for eid, node, dst, raw in rows:
        data = _meta(raw)
        if not node or data.get("proto") != "TCP":
            continue
        try:
            dt = datetime.fromisoformat(data["start"])
            if not dt.tzinfo:
                continue
            t = dt.timestamp()
        except (KeyError, ValueError, TypeError, OSError, OverflowError):
            continue
        if int(t) not in ticks:
            continue
        sp, dp = data.get("src_port"), data.get("dest_port")
        counts = data.get("pkts_toserver"), data.get("pkts_toclient")
        if (any(type(p) is not int or not 0 < p <= 65535 for p in (sp, dp))
                or any(type(n) is not int or n < 2 for n in counts)):
            continue
        group = grouped[sp, dp]
        group[dst] = (eid, t, node, counts) if dst not in group else None
    ports = defaultdict(lambda: defaultdict(list))
    for (_, port), g in grouped.items():
        a, b = g.get(observer), g.get(relay)
        if (a and b and a[2] != b[2] and a[3] == b[3] and abs(a[1]-b[1]) <= .01
                and int(a[1]) == int(b[1])):
            ports[port][int(a[1])].append((a[0], b[0]))
    complete = [groups for groups in ports.values() if groups.keys() == ticks]
    if len(complete) == 1 and sum(map(len, complete[0].values())) <= 32:
        return [pair for v in complete[0].values() for pair in v]


def _peer_activity(ctx, assignment, host, rows, web, times, pos, file, domain, server, eve, cutoff, window, proof):
    """Tie a short repeated peer lookup sequence to a verified web activity window."""
    if not pos or pos+1 >= len(times):
        return
    start, end = times[pos], times[pos+1]
    if not 1 <= end-start <= min(3, window-1) or start-1 <= times[pos-1]:
        return
    batch = web[pos+1:bisect_right(times, end)]
    if not 3 <= len(batch) <= 16 or any(e.get("folded") for e in batch):
        return
    requests = Counter()
    for e in batch:
        info = _web_info(ctx, e)
        if (not info or info[0] != file or info[1] not in ("GET", "POST", "HEAD")
                or type(info[3]) is not int or not 200 <= info[3] < 500):
            return
        if info[5] not in (None, "", domain):
            return
        requests[info[1], info[3]] += 1
    peer = assignment["source_ip"]
    pointer = ip_address(peer).reverse_pointer
    ticks = set(range(int(start)-1, int(end)+1))
    near, far = defaultdict(list), defaultdict(list)
    for t, ip, sensor, kind, name, eid in rows:
        if t in ticks and kind == "PTR" and name == pointer:
            (near if sensor == host else far)[sensor, ip].append((t, eid))
    if len(near) != 1 or len(far) > 8:
        return
    (_, observer), group = next(iter(near.items()))
    counts = Counter(t for t, _ in group)
    if counts.keys() != ticks or not all(2 <= n <= 8 for n in counts.values()):
        return
    streams = _streams(ctx, eve, min(ticks)*1000, min(cutoff, int(end)*1000+999))
    if not streams:
        return
    client = web[pos]["source_ip"]
    web_lines = _dual_web(streams, end, client, server, domain, requests)
    if not web_lines or {r[0] for r in web_lines} != {r[0] for r in proof['tls']}:
        return
    candidates = []
    for (_, relay), others in far.items():
        if Counter(t for t, _ in others) != counts or len({peer, observer, relay, client, server}) != 5:
            continue
        dns = _peer_dns(streams, pointer, {observer: counts, relay: counts})
        if dns and _different_recorders(ctx, dns.values()):
            flows = _public_flows(ctx, peer, observer, relay, ticks, cutoff)
            if flows:
                candidates.append((dns, flows))
    if len(candidates) != 1:
        return
    dns, flows = candidates[0]
    extra = dict(proof, assignment=assignment["id"], flows=flows, reverse=list(dns.values()), web=web_lines)
    # The lowest ID stands for a group of records with the same timestamp.
    # Do not infer packet order or expand to the Cartesian product.
    by_tick = defaultdict(list)
    for t, eid in sorted(group):
        by_tick[t].append(_event(eid, t, observer))
    yield web[pos], by_tick[start][0], extra
    for e in batch:
        yield e, by_tick[end][0], extra
    for t, events in by_tick.items():
        if t < end:
            for e in events:
                yield e, web[pos] if t < start else batch[0], extra
