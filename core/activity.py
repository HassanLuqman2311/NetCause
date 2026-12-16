"""Bounded, evidence-backed activity associations. Never infer a network identity."""
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime
from ipaddress import ip_address

from core.activity_chains import activity_chains
from core.activity_context import request_series
from core.resolution import resolution_links
from core.confirmed_dns import client_lookups
from core.dns_context import _ACCESS, _event, _meta, _utc


def _host_name(context, eid):
    row = context.conn.execute("""
        SELECT e.extra_json, f.filename FROM events e JOIN evidence_files f ON f.id=e.evidence_file_id
        WHERE e.id=? AND e.investigation_id=? AND f.investigation_id=e.investigation_id""",
        (eid, context.inv)).fetchone()
    if not row:
        return None
    explicit = str(_meta(row[0]).get("vhost") or "").lower().rstrip(".")
    match = _ACCESS.fullmatch(row[1] or "")
    if match:
        inferred = match[1].lower()
        if explicit and explicit != inferred:
            return None
        return inferred
    return explicit or None


def _dns_rows(context, start, stop):
    end = _utc(stop)
    if context.end:
        end = min(end, context.end)
    rows = context.conn.execute("""
        SELECT id,timestamp,source_ip,host,extra_json FROM events
        WHERE investigation_id=? AND source_type='dns' AND timestamp>? AND timestamp<=?
        AND event_type='dns_query' ORDER BY timestamp,id LIMIT 8193
        """, (context.inv, _utc(start), end)).fetchall()
    if len(rows) > 8192:
        return
    for eid, t, client, host, raw in rows:
        if not host or not client or context.clients and client not in context.clients:
            continue
        data = _meta(raw)
        qtype = data.get("qtype")
        domain = str(data.get("domain") or "").lower().rstrip(".")
        if domain and qtype in ("PTR", "A", "AAAA"):
            yield datetime.fromisoformat(t).timestamp(), client, host.strip().casefold(), qtype, domain, eid


def activity_groups(context, seeds, assignments, by_ip, window, tunnel_window, sessions=False, chains=False):
    """Require an unambiguous VPN assignment, two observing sensors and a named web endpoint."""
    if not seeds or min(window, tunnel_window) <= 0 or len(seeds) > 32:
        return
    for assignment, queries in seeds.values():
        peer = assignment["source_ip"]
        tunnel = _meta(assignment["extra_json"]).get("vpn_ip")
        if not tunnel or len(queries) != 2:
            continue
        start = assignment["ts"]
        stop = start + min(3600, tunnel_window)
        ambiguous = False
        for other, end in assignments:
            if other["id"] == assignment["id"]:
                stop = min(stop, end)
            elif (other["source_ip"] == peer or _meta(other["extra_json"]).get("vpn_ip") == tunnel):
                if other["ts"] <= start < min(end, other["ts"]+tunnel_window):
                    ambiguous = True
                    break
                if other["ts"] > start:
                    stop = min(stop, other["ts"])
        if ambiguous or stop <= queries[0]["ts"]:
            continue
        # Use the seed observations themselves to identify each recording sensor.
        clients = {}
        for q in queries:
            host = context.conn.execute("SELECT host FROM events WHERE id=? AND investigation_id=?",
                                        (q["id"], context.inv)).fetchone()[0]
            clients[host.strip().casefold()] = q["source_ip"]
        if len(clients) != 2 or len(set(clients.values())) != 2:
            continue
        rows = [r for r in _dns_rows(context, queries[0]["ts"], stop) if r[0] < stop]
        pointer = ip_address(peer).reverse_pointer
        for host, client in clients.items():
            try:
                own = ip_address(client).reverse_pointer
            except ValueError:
                continue
            web = [r for r in by_ip.get(client, ()) if r["source_type"] == "apache"
                   and r["event_type"] == "http_request" and start < r["ts"] < stop]
            if not web:
                continue
            # One sensor sees a group of reverse questions from the web
            # client. Another corroborates the peer lookup on the same tick.
            times = [r["ts"] for r in web]
            local, remote, witnessed = defaultdict(list), defaultdict(list), {}
            forward = defaultdict(list)
            for t, ip, sensor, kind, domain, eid in rows:
                if sensor == host and ip == client:
                    if kind == "PTR":
                        local[t].append((domain, eid))
                    else:
                        forward[domain, t].append((kind, eid))
                elif kind == "PTR" and domain == pointer:
                    if sensor == host:
                        remote[t].append((ip, eid))
                    elif clients.get(sensor) == ip:
                        witnessed.setdefault(t, eid)
            for tick, questions in local.items():
                targets = {domain for domain, _ in questions}
                if (tick not in witnessed or tick not in remote or own not in targets
                        or len(targets) < 3 or len(questions) > 64):
                    continue
                pos = bisect_right(times, tick)
                if pos == len(times) or times[pos]-tick > min(window, 30):
                    continue
                request = web[pos]
                if request.get("folded") or pos+1 < len(times) and times[pos+1] == times[pos]:
                    continue
                domain = _host_name(context, request["id"])
                names = [ids for (name, t), ids in forward.items()
                         if name == domain and tick <= t and abs(request["ts"]-t) <= min(window, 60)
                         and len(ids) == 2 and {kind for kind, _ in ids} == {'A', 'AAAA'}]
                if len(names) != 1:
                    continue
                peers = [(t, ip, eid) for t, group in remote.items() if tick <= t < request["ts"]
                         and t in witnessed for ip, eid in group]
                if len(peers) > 64 or peer in {ip for _, ip, _ in peers} or len({ip for _, ip, _ in peers}) != 1:
                    continue
                detail = dict(assignment=assignment["id"], seeds=[q["id"] for q in queries],
                              witness=witnessed[tick], lookups=[eid for _, eid in names[0]],
                              request=request["id"], domain=domain, client=client,
                              sweep=next(eid for name, eid in questions if name == own))
                events = [_event(eid, tick, client) for _, eid in questions]
                events.extend(_event(eid, t, ip) for t, ip, eid in peers)
                series = request_series(context, rows, host, clients, web, times, request, targets, window)
                verified = resolution_links(context, detail, request, rows, clients, host, web, times, stop, window)
                confirmed = client_lookups(context, detail, host, rows, events, web, times, window, stop, sessions)
                extra = activity_chains(context, detail, assignment, host, rows, web, times,
                                        request, window, stop) if chains else ()
                yield detail, events, request, series, verified, confirmed, extra
                break
