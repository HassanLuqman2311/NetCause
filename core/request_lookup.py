"""Bounded same-tick HTTP and DNS corroboration from separate resolver logs."""
from collections import defaultdict
from datetime import datetime
import re

from core.activity import _host_name
from core.activity_context import _names_domain, _request
from core.dns_context import _event, _meta, _utc
from core.resolution import _PID
from core.support import inventory

_NAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def _ticks(events):
    # Input is already ordered. Folding preserves at least the first two web
    # requests. Read original DNS rows once a tick qualifies.
    tick = web = None
    requests = questions = 0
    for ev in events:
        if ev["ts"] != tick:
            if requests == 1 and questions >= 4 and not web.get("folded"):
                yield web
            tick = ev["ts"]
            requests = questions = 0
        if ev["source_type"] == "apache":
            web = ev
            requests += 1
        elif ev["source_type"] == "dns":
            questions += 1
    if requests == 1 and questions >= 4 and not web.get("folded"):
        yield web


def _exchange(ctx, fid, ms, name, rows):
    if len(rows) != 2 or {r[1] for r in rows} != {"A", "AAAA"}:
        return
    (_, _, line, client, pid, host), (_, _, second, peer, other, node) = rows
    if (not client or client != peer or not pid or pid != other or not host or host != node
            or second <= line or second-line > 16):
        return
    records = ctx.conn.execute("""SELECT line,kind,dst,detail FROM support_records
        WHERE file_id=? AND ms=? AND name=? ORDER BY line LIMIT 9""", (fid, ms, name)).fetchall()
    if not 3 <= len(records) <= 8:
        return
    forwards, answers = [], []
    for n, kind, addr, raw in records:
        detail = _meta(raw)
        if not line < n <= line+32 or detail.get("pid") != pid:
            return
        if kind == "forwarded" and addr:
            forwards.append((n, addr))
        elif kind == "reply" and n > second:
            if addr:
                answers.append((n, addr))
            elif detail.get("value") not in ("NODATA-IPv4", "NODATA-IPv6"):
                return
        else:
            return
    if (len(forwards) != 2 or forwards[0][1] != forwards[1][1] or len(answers) != 1
            or not forwards[0][0] < second < forwards[1][0] < answers[0][0]):
        return
    return answers[0][1], (fid, forwards[0][0], forwards[1][0], answers[0][0])


def request_lookups(ctx, events, window):
    if ctx.clients or not ctx.dns or window <= 0:
        return
    files = {f["file_id"] for f in inventory(ctx.conn, ctx.inv) if f["source_type"] == "dns"}
    if len(files) < 2:
        return
    for web in _ticks(events):
        if web["event_type"] != "http_request" or not web["source_ip"]:
            continue
        request = _request(ctx, web["id"])
        if not request or request[0][2] != "GET":
            continue
        site = _host_name(ctx, web["id"])
        if not site or not _NAME.fullmatch(site):
            continue
        tick = web["ts"]
        ms = round(tick*1000)
        rows = ctx.conn.execute("""SELECT id,evidence_file_id,source_line,source_ip,host,extra_json,raw_evidence
            FROM events WHERE investigation_id=:inv AND source_type='dns'
            AND timestamp BETWEEN :t AND :t ORDER BY timestamp,id LIMIT 65""",
            {"inv": ctx.inv, "t": _utc(tick)}).fetchall()
        if len(rows) > 64:
            continue
        by_name = defaultdict(list)
        for eid, fid, line, client, host, extra, raw in rows:
            data = _meta(extra)
            name = data.get("domain")
            if isinstance(name, str) and 0 < len(name) <= 253 and _NAME.fullmatch(name):
                by_name[name].append((fid, eid, data.get("qtype"), line, client, host, raw))
        matches = [n for n in by_name if _names_domain(request[1], n)]
        if len(matches) != 1 or matches[0] == site:
            continue
        name = matches[0]
        groups = defaultdict(list)
        for fid, eid, kind, line, client, host, raw in by_name[name]:
            pid = _PID.search(raw)
            groups[fid].append((eid, kind, line, client, pid[1] if pid else None, (host or "").casefold()))
        if (len(groups) != 2 or not groups.keys() <= files or len({g[0][5] for g in groups.values()}) != 2
                or len({g[0][3] for g in groups.values()} | {web["source_ip"]}) != 3):
            continue
        exchanges = [_exchange(ctx, fid, ms, name, group) for fid, group in groups.items()]
        if not all(exchanges) or exchanges[0][0] != exchanges[1][0]:
            continue
        start = ms - min(window, 300)*1000
        if ctx.start:
            start = max(start, round(datetime.fromisoformat(ctx.start).timestamp()*1000))
        owners = []
        for fid, group in groups.items():
            prior = ctx.conn.execute("""SELECT line,dst,detail FROM support_records WHERE file_id=?
                AND ms>=? AND ms<? AND name=? AND kind IN ('reply','cached')
                ORDER BY ms DESC,line DESC LIMIT 33""", (fid, start, ms, site)).fetchall()
            if len(prior) > 32:
                owners.clear()
                break
            addresses = {ip for _, ip, _ in prior if ip}
            if group[0][3] in addresses:
                if len(addresses) != 1 or any(_meta(raw).get("pid") != group[0][4] for _, _, raw in prior):
                    owners.clear()
                    break
                owners.append((group[0], fid, next(n for n, ip, _ in prior if ip)))
        if len(owners) != 1:
            continue
        (eid, _, _, client, _, _), fid, line = owners[0]
        dns = _event(eid, tick, client)
        left, right = (web, dns) if web["id"] < eid else (dns, web)
        yield left, right, name, dict(server=(fid, line), questions=[r[1] for r in by_name[name]],
                                      exchanges=[proof for _, proof in exchanges])
