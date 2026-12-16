"""Offline packet witnesses for a bounded VPN activity window. No packet inputs go to correlation."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path

import dpkt

from database.health import read_only
from parsers.pcap_parser import _addr, _decode
from tools.full_reference import score


def packets(path, start, end):
    """Digest payloads only in memory. Ignore empty TCP packets and IP fragments."""
    with path.open("rb") as stream:
        reader = dpkt.pcap.Reader(stream)
        link = reader.datalink()
        for stamp, buf in reader:
            stamp = float(stamp)
            if not start <= stamp < end:
                continue
            try:
                ip = _decode(buf, link)
                if ip is None or isinstance(ip, dpkt.ip.IP) and (ip.offset or ip.mf):
                    continue
                src, dst, segment = _addr(ip.src), _addr(ip.dst), ip.data
                if isinstance(segment, dpkt.tcp.TCP) and segment.data:
                    key = segment.sport, segment.dport, segment.seq, sha256(segment.data).digest()
                    yield stamp, src, dst, "tcp", key
                elif isinstance(segment, dpkt.udp.UDP) and segment.dport == 53:
                    dns = dpkt.dns.DNS(segment.data)
                    if not dns.qr and len(dns.qd) == 1:
                        query = dns.qd[0]
                        yield stamp, src, dst, "dns", (query.name.lower().rstrip("."), query.type)
            except (dpkt.Error, ValueError, IndexError):
                continue


def witnesses(origin, sensors, peer, tunnel, server):
    """Verify both the tunnel-to-web path and the public peer-to-resolver path."""
    seen = defaultdict(set)
    for ts, src, dst, kind, key in origin:
        if kind == "tcp" and (src == peer or src == tunnel and dst == server):
            seen[key].add((ts, src, dst))
    web, public, dns = set(), set(), Counter()
    pointer = ip_address(peer).reverse_pointer
    for ts, src, dst, kind, key in sensors:
        if kind == "dns":
            name, qtype = key
            if qtype in (1, 28) and src == server or (name, qtype) == (pointer, 12):
                dns[int(ts), src, name, qtype] += 1
            continue
        matches = [r for r in seen.get(key, ()) if abs(r[0]-ts) <= .1]
        if len(matches) != 1:
            continue
        _, sender, target = matches[0]
        if sender == tunnel and target == dst == server and key[1] in (80, 443):
            web.add((int(ts), src))
        elif sender == src == peer:
            public.add((int(ts), dst))
    return web, public, dns


def evaluate(c, inv, start, end, peer, server, site, evidence, runs):
    web, public, dns = evidence
    def iso(ts):
        return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds")

    pointer = ip_address(peer).reverse_pointer
    http, lookups = set(), defaultdict(list)
    for eid, ts, src, etype, ip, filename, raw in c.execute("""
        SELECT e.id,e.timestamp,e.source_type,e.event_type,e.source_ip,f.filename,e.extra_json
        FROM events e JOIN evidence_files f ON e.evidence_file_id=f.id
        WHERE e.investigation_id=? AND e.timestamp>=? AND e.timestamp<?""", (inv, iso(start), iso(end))):
        t = int(datetime.fromisoformat(ts).timestamp())
        if (src == "apache" and etype == "http_request" and (t, ip) in web
                and filename.lower().startswith(site+"-access.log")):
            http.add(eid)
        if src == "dns" and etype == "dns_query":
            data = json.loads(raw)
            name = str(data.get("domain", "")).lower().rstrip(".")
            family = {"PTR": 12, "A": 1, "AAAA": 28}.get(data.get("qtype"))
            if (ip == server and family in (1, 28) and name == site
                    or family == 12 and name == pointer and (t, ip) in public):
                lookups[t, ip, name, family].append(eid)
    confirmed = {eid for key, ids in lookups.items() if len(ids) == dns[key] for eid in ids}
    # Build both denominators before reading any predictions. Keep the full-case
    # successor rule so window boundaries do not silently change the targets.
    supported, cohort = set(), set()
    def observe(a, b):
        if a in times and b in times:
            cohort.add((a, b))
            if a in http and b in confirmed or b in http and a in confirmed:
                supported.add((a, b))

    times = {eid for eid, in c.execute("SELECT id FROM events WHERE investigation_id=? AND timestamp>=? AND timestamp<?",
                                       (inv, iso(start), iso(end)))}
    score(c.execute("""SELECT e.id,e.timestamp,e.source_type,l.labels FROM events e
        JOIN event_labels l ON l.event_id=e.id WHERE e.investigation_id=?
        ORDER BY e.timestamp DESC,e.id DESC""", (inv,)), [], 300, on_pair=observe)
    report = {}
    for rid in runs:
        run = c.execute("""SELECT investigation_id,window_seconds,scope_start,scope_end FROM correlation_runs
                           WHERE id=?""", (rid,)).fetchone()
        if not run or tuple(run) != (inv, 300, None, None):
            raise ValueError("Expected full case with the same 300-second window")
        links = set(map(tuple, c.execute("SELECT event_a_id,event_b_id FROM relationships WHERE run_id=?", (rid,))))
        # Count evidence coverage independently of AIT. For a tied second
        # this can only confirm the group, not an individual HTTP request.
        linked = {(a, b) for a, b in links if (a in http and b in confirmed) or (b in http and a in confirmed)}
        covered = {eid for pair in linked for eid in pair}
        chains = {(a, b) for a, b, raw in c.execute(
            "SELECT event_a_id,event_b_id,matched_json FROM relationships WHERE run_id=?",
            (rid,)) if a in times and b in times and "activity_chain" in json.loads(raw)}
        report[rid] = dict(reference_hits=len(links & cohort), supported_hits=len(links & supported),
                           chain_links=len(chains), chain_links_with_witnesses=len(chains & linked),
                           covered_web_events=len(covered & http), covered_dns_events=len(covered & confirmed))
    return dict(web_ticks=len(web), public_ticks=len(public), web_events=len(http), dns_events=len(confirmed),
                reference=len(cohort), supported=len(supported), runs=report)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("database")
    p.add_argument("case")
    p.add_argument("origin", type=Path)
    p.add_argument("sensors", nargs="+", type=Path)
    p.add_argument("--runs", nargs="+", type=int, required=True)
    for key in ("start", "end", "server", "site", "peer", "tunnel"):
        p.add_argument("--"+key, required=True)
    args = p.parse_args()
    bounds = [datetime.fromisoformat(x) for x in (args.start, args.end)]
    if any(x.tzinfo is None or x.microsecond for x in bounds):
        p.error("Use whole seconds with explicit UTC offsets")
    start, end = [x.timestamp() for x in bounds]
    if not 0 < end-start <= 300 or len({x.resolve() for x in [args.origin, *args.sensors]}) != 1+len(args.sensors):
        p.error("Use distinct captures and a positive window up to 300 seconds")
    if len({ip_address(x) for x in (args.server, args.peer, args.tunnel)}) != 3:
        p.error("Server, public peer and tunnel addresses must be distinct")
    sensors = (r for f in args.sensors for r in packets(f, start, end))
    evidence = witnesses(packets(args.origin, start, end), sensors, args.peer, args.tunnel, args.server)
    with closing(read_only(args.database)) as c:
        c.execute("BEGIN")
        case = c.execute("SELECT id FROM investigations WHERE name=?", (args.case,)).fetchone()
        if not case:
            p.error("Investigation not found")
        inv = case[0]
        print(json.dumps(evaluate(c, inv, start, end, args.peer, args.server, args.site, evidence, args.runs)))


if __name__ == "__main__":
    main()
