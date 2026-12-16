"""Resolve narrow DNS corroboration candidates without reading every request payload."""
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address

_ACCESS = re.compile(r"([a-z0-9-]+(?:\.[a-z0-9-]+)+)-access\.log(?:\.\d+)?(?:\.gz)?", re.I)


def _utc(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds")


def _meta(raw):
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (TypeError, ValueError):
        return {}


def _event(eid, stamp, ip, web=False):
    return dict(id=eid, ts=stamp, source_ip=ip, username=None, dst=None,
                source_type="apache" if web else "dns", event_type="http_request" if web else "dns_query")


class DNSContext:
    """Lookups are limited to the run's time, case, sources and client filters."""

    def __init__(self, conn, inv, end, sources, ips, start=None):
        self.start = start
        self.restricted = bool(sources)
        self.conn, self.inv, self.end = conn, inv, end
        self.clients = set(ips or ())
        self.dns = not sources or "dns" in sources
        self.allow_support = not ips and (not sources or "suricata" in sources)

    def failed_requests(self, ip, stamp, minimum):
        # These exact ticks were observed in both lanes. Re-read every original
        # identifier because the address pass can fold consecutive equal rows.
        # A closed range with identical bounds preserves the exact tick. SQLite can
        # otherwise scan every event of the same type when statistics are absent.
        # Ordering by the fixed timestamp first keeps both time indexes usable.
        params = {"inv": self.inv, "tick": _utc(stamp), "ip": ip}
        lookups = self.conn.execute("""
            SELECT id,extra_json FROM events WHERE investigation_id=:inv AND source_type='dns'
            AND timestamp BETWEEN :tick AND :tick AND source_ip=:ip AND event_type='dns_query'
            ORDER BY timestamp,id LIMIT 3
            """, params).fetchall()
        if len(lookups) != 2:
            return
        records = [_meta(r[1]) for r in lookups]
        if {str(x.get("qtype")).upper() for x in records} != {"A", "AAAA"}:
            return
        names = {str(x.get("domain") or "").lower().rstrip(".") for x in records}
        if len(names) != 1:
            return
        domain = names.pop()
        if not _ACCESS.fullmatch(domain+"-access.log"):
            return
        identities, urls, ids = set(), set(), []
        rows = self.conn.execute("""
            SELECT e.id,e.extra_json,f.filename FROM events e JOIN evidence_files f
              ON e.evidence_file_id=f.id AND e.investigation_id=f.investigation_id
            WHERE e.investigation_id=:inv AND e.source_type='apache' AND e.timestamp BETWEEN :tick AND :tick
              AND e.source_ip=:ip AND e.event_type='http_request' ORDER BY e.timestamp,e.id LIMIT 513
            """, params)
        for eid, raw, filename in rows:
            data = _meta(raw)
            status, agent, url = data.get("status"), data.get("user_agent"), data.get("url")
            if (len(ids) >= 512 or type(status) is not int or not 400 <= status < 500
                    or not isinstance(url, str) or not url.startswith("/") or url in urls
                    or not isinstance(agent, str) or agent in ("", "-")):
                return
            file_host = _ACCESS.fullmatch(filename or "")
            host = str(data.get("vhost") or "").lower().rstrip(".")
            if file_host:
                if file_host[1].lower() != domain:
                    return
                host = host or file_host[1].lower()
            if host != domain:
                return
            identities.add((agent, str(data.get("method") or "")))
            urls.add(url)
            ids.append(eid)
        if len(ids) < minimum or len(identities) != 1 or not next(iter(identities))[1]:
            return
        # The first ID represents both co-timed address-family questions.
        # It makes no claim about DNS response, request order or causality.
        dns = _event(lookups[0][0], stamp, ip)
        for eid in ids:
            web = _event(eid, stamp, ip, True)
            yield (web, dns, domain) if eid < dns["id"] else (dns, web, domain)

    def reverse_queries(self, assignments, window):
        if not self.dns or window <= 0:
            return
        by_peer = defaultdict(list)
        for event, deadline in assignments:
            by_peer[event["source_ip"]].append((event, deadline))
        for peer, group in by_peer.items():
            try:
                address = ip_address(peer)
            except ValueError:
                continue
            if address.is_loopback or address.is_unspecified or address.is_multicast:
                continue
            pointer = address.reverse_pointer
            group.sort(key=lambda item: item[0]["ts"])
            for i, (event, stop) in enumerate(group):
                start = event["ts"]
                if (i and start-group[i-1][0]["ts"] <= window
                        or i+1 < len(group) and group[i+1][0]["ts"]-start <= window):
                    continue
                end = _utc(min(start+window, stop))
                if self.end:
                    end = min(end, self.end)
                # Reject overloaded windows rather than using a truncated sample.
                rows = self.conn.execute("""
                    SELECT id,timestamp,source_ip,host,extra_json FROM events
                    WHERE investigation_id=? AND source_type='dns' AND timestamp>? AND timestamp<=?
                    AND event_type='dns_query' ORDER BY timestamp,id LIMIT 2049
                    """, (self.inv, _utc(start), end))
                sensors = {}
                tick = None
                for n, (eid, t, client, host, raw) in enumerate(rows):
                    if tick and tick != t:
                        break
                    if n == 2048:
                        sensors.clear()
                        break
                    if not client or not host or client == peer or (self.clients and client not in self.clients):
                        continue
                    data = _meta(raw)
                    if (data.get("qtype") != "PTR"
                            or str(data.get("domain")).lower().rstrip(".") != pointer):
                        continue
                    tick = t
                    sensor = host.strip().casefold()
                    if not sensor or sensor == "unknown" or sensor in sensors and sensors[sensor][0] != client:
                        sensors.clear()
                        break
                    sensors.setdefault(sensor, (client, eid))
                if not 2 <= len(sensors) <= 4 or len({x[0] for x in sensors.values()}) < 2:
                    continue
                ts = datetime.fromisoformat(tick).timestamp()
                if ts < stop:
                    for client, eid in sensors.values():
                        yield event, _event(eid, ts, client), peer
