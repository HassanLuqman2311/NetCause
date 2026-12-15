"""Narrow corroboration of command records and recurring HTTP request groups."""
from base64 import b64decode
from collections import defaultdict
from bisect import bisect_left, bisect_right
from ipaddress import ip_address
import re
from urllib.parse import parse_qsl, urlsplit

from core.dns_context import _event, _meta


def _command(row):
    host, file, raw, extra, source = row
    # Some Linux audit records omit the host. Require the same log tree on
    # both sides and agreement with the explicit authentication hostname.
    tree, sep, _ = file.replace("\\", "/").rpartition("/logs/")
    node = tree.split("/")[-1].replace("_", "-").casefold()
    if not sep or not node or node in ("unknown", "-", "localhost"):
        return
    if host and host.casefold().replace("_", "-") != node:
        return
    data = _meta(extra)
    if source == "auth":
        m = re.search(r"\bTTY=(pts/\d+) ; PWD=(/[^;\r\n]+?) ; USER=\S+ ; COMMAND=([^\r\n]+)$", raw)
        if not host or not m or data.get("process") != "sudo" or data.get("command") != m[3]:
            return
        terminal, cwd, text = m.groups()
    else:
        m = re.search(r'\bcwd="(/[^"\r\n]+)" cmd=([0-9a-fA-F]{2,8192}) terminal=(pts/\d+) res=success', raw)
        if not m or data.get("res") != "success":
            return
        cwd, encoded, terminal = m.groups()
        try:
            text = bytes.fromhex(encoded).decode()
        except ValueError:
            return
    exe, _, args = text.partition(" ")
    if not exe or not exe.split("/")[-1] or not args.strip() or not text.isprintable():
        return
    return (tree, terminal, cwd, exe.split("/")[-1], args), exe


def command_pairs(context, events, window):
    """Each record must have exactly one counterpart in the same second."""
    if not window or not events or len(events) > 4096 or not any(e["source_type"] == "audit" for e in events):
        return
    groups = defaultdict(list)
    for e in events:
        row = context.conn.execute("""
            SELECT host,source_file,raw_evidence,extra_json,source_type FROM events
            WHERE investigation_id=? AND id=?""", (context.inv, e["id"])).fetchone()
        key = _command(row) if row else None
        if key:
            groups[int(e["ts"] // 1), key[0]].append((e, key[1]))
    for group in groups.values():
        if len(group) != 2:
            continue
        (a, left), (b, right) = group
        if a["source_type"] == b["source_type"] or b["ts"]-a["ts"] > window:
            continue
        if left != right and ("/" in left and "/" in right or any("/" in x and not x.startswith("/") for x in (left, right))):
            continue
        yield a, b


def _names_domain(value, domain):
    # Inspect a single parameter as inert text. Never retain its contents.
    boundary = r"(?<![a-z0-9_.-])" + re.escape(domain) + r"(?![a-z0-9_.-])"
    if re.search(boundary, value, re.I):
        return True
    try:
        decoded = b64decode(value, validate=True).decode()
    except ValueError:
        return False
    return decoded.isprintable() and bool(re.search(boundary, decoded, re.I))


def _request(context, eid):
    row = context.conn.execute("""
        SELECT evidence_file_id,extra_json FROM events WHERE investigation_id=? AND id=?""",
        (context.inv, eid)).fetchone()
    data = _meta(row[1])
    url, agent, method = (data.get(k) for k in ("url", "user_agent", "method"))
    if not agent or agent == "-" or not method or data.get("status") != 200 or not isinstance(url, str) or len(url) > 4096:
        return
    try:
        uri = urlsplit(url)
        (param, value), = parse_qsl(uri.query, strict_parsing=True, max_num_fields=1)
    except ValueError:
        return
    if not param or not uri.path or uri.netloc or uri.scheme or uri.fragment:
        return
    return (row[0], data.get("vhost"), method, uri.path, param, agent), value


def request_series(context, rows, host, clients, web, times, first, targets, window):
    """Only the final request contains the DNS name. Earlier rows are activity context."""
    client = clients[host]
    local = ip_address(client).reverse_pointer
    reverse, forward = defaultdict(dict), defaultdict(list)
    for t, ip, sensor, kind, domain, eid in rows:
        if t <= first["ts"] or sensor not in clients:
            continue
        if kind == "PTR":
            if sensor == host and ip != client:
                reverse[t, ip].setdefault(domain, eid)
        else:
            forward[t].append((sensor, ip, domain, kind, eid))
    if len(forward) > 1024 or len(reverse) > 1024:
        return
    for t, group in forward.items():
        if len(group) != 4 or len({q[2] for q in group}) != 1:
            continue
        if {(q[0], q[3]) for q in group} != {(s, k) for s in clients for k in ("A", "AAAA")}:
            continue
        near = [q for q in group if q[0] == host]
        if near[0][1] != near[1][1] or any(clients[s] != ip for s, ip, *_ in group if s != host):
            continue
        _, peer, name, _, eid = near[0]
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", name) or len(name) > 253:
            continue
        try:
            own = ip_address(peer).reverse_pointer
        except ValueError:
            continue
        if own not in targets or peer == client:
            continue
        lo = max(first["ts"], t-min(window, 30))
        evidence = [(ts, r[local]) for (ts, ip), r in reverse.items()
                    if ip == peer and lo <= ts < t and local in r and own in r]
        if len(evidence) != 1:
            continue
        end = bisect_right(times, t)
        if not end or times[end-1] != t or end > 1 and times[end-2] == t:
            continue
        tick = t
        seq, seen, identity = [], set(), None
        for i in range(end-1, max(bisect_left(times, lo)-1, end-34), -1):
            event = web[i]
            if tick-times[i] > 5:
                break
            if event.get("folded") or i and times[i-1] == times[i]:
                seq.clear()
                break
            req = _request(context, event["id"])
            if not req or seq and req[0] != identity:
                break
            identity, value = req
            if value in seen or _names_domain(value, name) != (not seq):
                seq.clear()
                break
            seen.add(value)
            seq.append(event)
            tick = times[i]
        if not 3 <= len(seq) <= 32 or tick > evidence[0][0]:
            continue
        if _request_file(context, first["id"]) != identity[0]:
            continue
        yield seq, _event(eid, t, peer), dict(domain=name, anchor=seq[0]["id"],
                                               reciprocal=evidence[0][1], observations=[q[-1] for q in group])


def _request_file(context, eid):
    return context.conn.execute("SELECT evidence_file_id FROM events WHERE investigation_id=? AND id=?",
                                (context.inv, eid)).fetchone()[0]
