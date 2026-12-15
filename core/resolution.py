"""Cross-check a request sequence against dnsmasq replies and TLS metadata."""
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime
import re

from core.activity_context import _names_domain, _request, _request_file
from core.dns_context import _event, _meta
from core.support import inventory

_PID = re.compile(r"\bdnsmasq\[(\d+)\]:")


def _answer(ctx, pair, name, stop_ms):
    # A reply contains no client. Accept only one originating client, on
    # the same recorder and process, with one unambiguous address.
    rows = ctx.conn.execute("""SELECT evidence_file_id,source_line,timestamp,source_ip,raw_evidence
        FROM events WHERE investigation_id=? AND id IN (?,?) AND source_type='dns'
        ORDER BY source_line""", (ctx.inv, *pair)).fetchall()
    if len(rows) != 2:
        return
    fid, first, ts, client, raw = rows[0]
    if rows[1][0] != fid or rows[1][2] != ts or rows[1][3] != client:
        return
    pid = _PID.search(raw)
    second = _PID.search(rows[1][4])
    if not pid or not second or pid[1] != second[1]:
        return
    start = round(datetime.fromisoformat(ts).timestamp()*1000)
    replies = ctx.conn.execute("""SELECT line,dst,detail FROM support_records
        WHERE file_id=? AND ms BETWEEN ? AND ? AND line>? AND line<=?
        AND name=? AND kind IN ('reply','cached') ORDER BY line LIMIT 9""",
        (fid, start, min(start+2000, stop_ms), first, first+32, name)).fetchall()
    if not replies or len(replies) > 8:
        return
    addresses = []
    for line, ip, raw in replies:
        data = _meta(raw)
        if data.get("pid") != pid[1]:
            return
        if ip:
            addresses.append((ip, fid, line))
        elif data.get("value") not in ("NODATA-IPv6", "NODATA-IPv4"):
            return
    if len(addresses) != 1:
        return
    others = ctx.conn.execute("""SELECT id,extra_json FROM events WHERE investigation_id=?
        AND evidence_file_id=? AND source_line BETWEEN ? AND ? AND event_type='dns_query'""",
        (ctx.inv, fid, first, max(rows[1][1], replies[-1][0])))
    if any(eid not in pair and _meta(data).get("domain") == name for eid, data in others):
        return
    return addresses[0]


def _tls(ctx, files, tick, stop_ms, domain, peer, relay, address):
    # Distinct files must see the local and translated source, the same
    # destination and port pair, and the exact name on the TLS connection.
    start = round(tick*1000)
    seen = {}
    for fid in files:
        for ms, line, src, dst, raw in ctx.conn.execute("""SELECT ms,line,src,dst,detail FROM support_records
                WHERE file_id=? AND ms BETWEEN ? AND ? AND kind='eve_tls' AND name=?
                AND src IN (?,?) LIMIT 3""",
                (fid, start, min(stop_ms, start+5000), domain, peer, relay)):
            meta = _meta(raw)
            ports = meta.get("src_port"), meta.get("dest_port")
            if (src in seen or dst != address or meta.get("proto") != "TCP"
                    or any(type(p) is not int or not 0 < p <= 65535 for p in ports)):
                return
            seen[src] = fid, line, ms, ports
    if len(seen) != 2:
        return
    a, b = seen[peer], seen[relay]
    if a[0] != b[0] and a[3] == b[3] and abs(a[2]-b[2]) <= 1000:
        return [a[:2], b[:2]]


def _sequence(ctx, web, times, tick, domain, window, first):
    # Allow an occasional repeated parameter, but never a repeated domain
    # anchor or a simultaneous choice. Check the next request separately.
    end = bisect_right(times, tick)
    if not end or times[end-1] != tick:
        return
    seq, values, identity = [], set(), None
    previous = tick
    for i in range(end-1, max(-1, end-34), -1):
        if tick-times[i] > min(60, window) or previous-times[i] > 5:
            break
        if web[i].get("folded") or i and times[i-1] == times[i]:
            return
        item = _request(ctx, web[i]["id"])
        if not item or identity and item[0] != identity:
            break
        identity, value = item
        if _names_domain(value, domain) != (not seq):
            return
        seq.append(web[i])
        values.add(value)
        previous = times[i]
    if not 3 <= len(seq) <= 32 or len(values)*10 < len(seq)*9 or identity[0] != _request_file(ctx, first["id"]):
        return
    next_request = None
    if (end < len(times) and times[end]-tick <= min(window, 45) and not web[end].get("folded")
            and (end+1 == len(times) or times[end+1] != times[end])):
        item = _request(ctx, web[end]["id"])
        if item and item[0] == identity and item[1] not in values:
            next_request = web[end]
    return seq, next_request


def resolution_links(ctx, detail, first, rows, clients, host, web, times, stop, window):
    if not ctx.allow_support:
        return
    files = inventory(ctx.conn, ctx.inv)
    eve = [f["file_id"] for f in files if f["source_type"] == "suricata"]
    dns = {f["file_id"] for f in files if f["source_type"] == "dns"}
    if not 2 <= len(eve) <= 64 or not dns:
        return
    stop_ms = round(stop*1000)-1
    if ctx.end:
        stop_ms = min(stop_ms, round(datetime.fromisoformat(ctx.end).timestamp()*1000))
    answer = _answer(ctx, detail["lookups"], detail["domain"], stop_ms)
    if not answer or answer[1] not in dns:
        return
    server, fid, line = answer
    relay = next(ip for sensor, ip in clients.items() if sensor != host)
    if server in clients.values():
        return
    queries = defaultdict(list)
    for t, ip, sensor, kind, domain, eid in rows:
        if t <= first["ts"] or kind not in ("A", "AAAA") or sensor not in clients:
            continue
        queries[t, domain].append((sensor, ip, kind, eid))
    for (tick, domain), group in queries.items():
        if len(group) != 4 or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", domain) or len(domain) > 253:
            continue
        local = [(k, eid) for s, ip, k, eid in group if s == host and ip == server]
        other = [k for s, ip, k, eid in group if s != host and ip == relay]
        if {k for k, _ in local} != {"A","AAAA"} or set(other) != {"A","AAAA"}:
            continue
        result = _sequence(ctx, web, times, tick, domain, window, first)
        if not result:
            continue
        seq, following = result
        ids = [eid for _, eid in local]
        resolved = _answer(ctx, ids, domain, stop_ms)
        if not resolved or resolved[1] != fid:
            continue
        tls = _tls(ctx, eve, tick, stop_ms, domain, server, relay, resolved[0])
        if not tls:
            continue
        proof = dict(anchor=seq[0]["id"], domain=domain, server=(fid, line), answer=resolved[1:],
                     tls=tls, questions=[q[-1] for q in group])
        events = [_event(eid, tick, server) for eid in ids]
        for web_event in seq:
            yield web_event, events[0], proof
        if following:
            for event in events:
                yield event, following, proof
