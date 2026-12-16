"""Cross-check a short activity window using independent log records, never labels or PCAP."""
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime

from core.dns_context import _event, _meta
from core.dns_sessions import exchanges
from core.resolution import _answer
from core.support import inventory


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
        return row[0], meta.get("method"), meta.get("url"), meta.get("status"), meta.get("user_agent")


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
    if not ctx.allow_support or not ctx.dns or not window:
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
    if not proof:
        return
    proof.update(answers=[(fid, line), own[1:]], questions=ids, requests=[first["id"], web[pos]["id"]])
    # One representative for the tied A/AAAA questions. The next unique
    # request can receive context from both members of the group.
    yield first, _event(ids[0], tick, server), proof
    for eid in ids:
        yield _event(eid, tick, server), web[pos], proof
