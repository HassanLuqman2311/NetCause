"""Forward-confirmed reverse DNS activity preceding a named web burst."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import datetime
from ipaddress import ip_address
import re

from core.dns_context import _event, _meta
from core.resolution import _PID, _answer
from core.support import inventory
from core.dns_sessions import corroborate

_HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def confirmed_names(client, questions, responses, verify=None):
    """Require complete per-tick counts even when the log interleaves requests."""
    address = ip_address(client)
    pointer = address.reverse_pointer
    names = Counter()
    values = defaultdict(list)
    for name, value in responses:
        if name == client:
            value = value.lower().rstrip(".")
            if not _HOST.fullmatch(value):
                return
            names[value] += 1
        else:
            values[name].append(value)
    if not 1 <= len(names) <= 4:
        return
    counts = Counter(questions)
    n = counts[pointer, "PTR"]
    if not n or any(total != n for total in names.values()):
        return
    kind = "A" if address.version == 4 else "AAAA"
    other = "AAAA" if kind == "A" else "A"
    for name in names:
        if counts[name, kind] != n or counts[name, other] != n:
            return
        absent = "NODATA-IPv6" if kind == "A" else "NODATA-IPv4"
        observed = Counter(values[name])
        if observed == Counter({client: n, absent: n}):
            continue
        # One coalesced negative reply may be independently corroborated.
        # Never substitute a missing positive answer or ignore a conflict.
        if (n < 2 or not verify or observed != Counter({client: n, absent: n-1})
                or not verify(name, other, n)):
            return
    return set(names) | {pointer}


def client_lookups(ctx, detail, host, rows, events, web, times, window, stop, sessions=False):
    if not ctx.allow_support:
        return
    client = detail["client"]
    observers = {e["source_ip"] for e in events if e["source_ip"] != client}
    if len(observers) != 1:
        return
    observer = observers.pop()
    ticks = {t for t, _, _, _, _, eid in rows if eid in detail["lookups"]}
    if len(ticks) != 1:
        return
    target = ticks.pop()
    lo, hi = bisect_left(times, target), bisect_right(times, target)
    if hi-lo < 2 or not lo:
        return
    # Correlation also requires the RC10 named-burst rule on this exact
    # representative. Use the earliest ID solely for displaying tied rows.
    request = web[lo]
    # Exclude previous requests to the same site. A single client may
    # legitimately contact multiple virtual hosts during this interval.
    since = target - min(window, 30)
    start = bisect_left(times, since)
    if lo-start > 256 or any(w.get("folded") for w in web[start:lo]):
        return
    ids = [w["id"] for w in web[start:lo+1]]
    site_ids = {r[0] for r in ctx.conn.execute(f"""
        SELECT id FROM events WHERE investigation_id=? AND id IN ({','.join('?' for _ in ids)})
        AND evidence_file_id=(SELECT evidence_file_id FROM events WHERE id=? AND investigation_id=?)""",
        [ctx.inv, *ids, detail["request"], ctx.inv])}
    if request["id"] not in site_ids:
        return
    since = max((w["ts"] for w in web[start:lo] if w["id"] in site_ids), default=since)
    groups = defaultdict(list)
    for t, ip, sensor, kind, name, eid in rows:
        if since < t < target and sensor == host:
            groups[t].append((ip, name, kind, eid))
    if not groups or sum(map(len, groups.values())) > 256:
        return
    files = {f["file_id"] for f in inventory(ctx.conn, ctx.inv) if f["source_type"] == "dns"}
    if not files:
        return
    stop_ms = round(stop*1000)-1
    if ctx.end:
        stop_ms = min(stop_ms, round(datetime.fromisoformat(ctx.end).timestamp()*1000))
    answer = _answer(ctx, detail["lookups"], detail["domain"], stop_ms)
    if not answer or answer[1] not in files:
        return
    fid = answer[1]
    for t, group in groups.items():
        if len(group) > 64 or not any(ip == observer and kind == "PTR" for ip, _, kind, _ in group):
            continue
        stamp = round(t*1000)
        records = ctx.conn.execute("""SELECT line,name,detail FROM support_records
            WHERE file_id=? AND ms=? AND kind IN ('reply','cached') ORDER BY line LIMIT 257""",
            (fid, stamp)).fetchall()
        if not records or len(records) > 256:
            continue
        replies = [(line, name, _meta(raw)) for line, name, raw in records]
        extra = []

        def verify(name, family, count):
            if extra:
                return False
            proof = corroborate(ctx, stamp, observer, name, family, count, client, stop_ms)
            if proof:
                extra.append(proof)
            return bool(proof)

        names = confirmed_names(client, [(name, kind) for ip, name, kind, _ in group if ip == observer],
                                [(name, d.get("value", "")) for _, name, d in replies], verify if sessions else None)
        if not names or any(ip != observer and name in names for ip, name, _, _ in group):
            continue
        ids = [eid for ip, name, _, eid in group if name in names]
        proof = [(line, d.get("pid")) for line, name, d in replies if name == client or name in names]
        q = ctx.conn.execute(f"""SELECT evidence_file_id,source_line,raw_evidence FROM events
            WHERE investigation_id=? AND id IN ({','.join('?' for _ in ids)}) ORDER BY source_line""",
            [ctx.inv, *ids]).fetchall()
        pids = {pid for _, pid in proof}
        if (len(pids) != 1 or None in pids or len(q) != len(ids) or q[0][1] >= proof[0][0]
                or q[-1][1] >= proof[-1][0] or any(f != fid or not (m := _PID.search(raw))
                                                  or m[1] not in pids for f, _, raw in q)):
            continue
        info = dict(client=client, file=fid, start=proof[0][0], end=proof[-1][0], domain=detail["domain"],
                    representative=request["id"], lookup=min(detail["lookups"]))
        if extra:
            info["transactions"] = extra[0]
        for eid in ids:
            yield _event(eid, t, observer), request, info
