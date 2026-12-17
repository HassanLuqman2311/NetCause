"""Bounded replay of service probes supported by saved DNS relationships."""
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from ipaddress import ip_address
import json

from core.dns_context import _ACCESS
from core.resolution import _PID
from core.scan_context import _ptr


def _probes(rows):
    """Require two repeated method/path probes and a bracketing agentless check."""
    failed = [row for row in rows if "Nmap Scripting Engine" in (row[2].get("user_agent") or "")]
    if not 4 <= len(failed) <= 32 or len({row[1] for row in failed}) != 1:
        return
    tick = failed[0][1]
    paths = Counter((data.get("method"), data.get("url")) for _, _, data in failed)
    if ({key[0] for key in paths} != {"GET","POST"} or len(paths)<3 or min(paths.values()) < 2
            or any(not 400 <= data.get("status",0) < 500 for _,_,data in failed)):
        return
    nearby = [row for row in rows if -10 <= (row[1]-tick).total_seconds() <= 1]
    plain = [row for row in nearby if row[2].get("user_agent") == "-"]
    if (len(nearby) != len(plain)+len(failed) or not 3 <= len(plain) <= 16
            or len({row[2].get("vhost") for row in nearby}) != 1
            or any(data.get("method")!="GET" or data.get("url")!="/" or data.get("status")!=200
                   for _,_,data in plain)
            or plain[0][1] >= tick or plain[-1][1] < tick
            or any(a[1]>b[1] for a,b in zip(nearby, nearby[1:]))):
        return
    return nearby


def _client_exchanges(c, fid, client, pid, questions, targets, start, end):
    """Include repeated reciprocal lookups only as a set, without assigning individual replies."""
    pointer = ip_address(client).reverse_pointer
    reverse = [q for q in questions if q[3] == pointer and q[4] == "PTR" and q[2] != client]
    peers = {q[2] for q in reverse}
    if not 2 <= len(reverse) <= 64 or len(peers)!=1 or not peers <= targets:
        return set()
    support = c.execute("""SELECT kind,name,detail FROM support_records
        WHERE file_id=? AND ms BETWEEN ? AND ? ORDER BY line LIMIT 2049""",
        (fid, round(start.timestamp()*1000), round(end.timestamp()*1000))).fetchall()
    if len(support)>2048:
        return set()
    records = [(kind,name,json.loads(raw)) for kind,name,raw in support]
    aliases = {d.get("value") for kind,name,d in records if kind=="reply" and name==client}
    if not 1 <= len(aliases) <= 4 or not all(aliases):
        return set()
    selected = reverse + [q for q in questions if q[3] in aliases]
    count = len(reverse)
    if (any(q[2] not in peers or q[5]!=pid for q in selected)
            or Counter((q[3],q[4]) for q in selected if q[3] in aliases) !=
               {(name,kind):count for name in aliases for kind in ("A","AAAA")}):
        return set()
    relevant = [(k,n,d) for k,n,d in records if n in aliases or n in (client,pointer)]
    if any(d.get("pid") != pid for k,n,d in relevant):
        return set()
    forwards = Counter(n for k,n,d in relevant if k=="forwarded")
    answers = Counter((n,d.get("value")) for k,n,d in relevant if k=="reply")
    # Every query must be forwarded. Require independently confirmed forward
    # and reverse mappings. Retransmissions may have no separate answer.
    if (forwards[pointer] < count or any(forwards[name]!=2*count for name in aliases)
            or any(answers[client,name]<count or answers[name,client]<2 or answers[name,"NODATA-IPv6"]<2
                   for name in aliases)
            or any(n in aliases and v not in (client,"NODATA-IPv6") for n,v in answers)):
        return set()
    return {q[0] for q in selected}


def _corroborated_peer(c, inv, run, client, fid, questions, start):
    """A saved VPN peer lookup plus a second recorder at every included tick."""
    proofs = defaultdict(list)
    for assignment, addr, recorder, raw, at in c.execute("""SELECT r.event_a_id,e.source_ip,
            e.evidence_file_id,e.extra_json,e.timestamp FROM events a
            CROSS JOIN relationships r ON r.event_a_id=a.id CROSS JOIN events e ON e.id=r.event_b_id
            WHERE a.investigation_id=? AND a.source_type='vpn' AND a.event_type='vpn_address_assigned'
            AND r.run_id=? AND r.investigation_id=? AND e.investigation_id=?
            AND json_extract(r.matched_json,'$.vpn_peer_ptr') IS NOT NULL""",(inv,run,inv,inv)):
        if 0 <= (start-datetime.fromisoformat(at)).total_seconds() <= 3600:
            proofs[assignment].append((addr, recorder, json.loads(raw).get("domain")))
    possible = [p for p in proofs.values() if len(p)==2 and len({q[1] for q in p})==2
                and p[0][2] and p[0][2]==p[1][2] and any(q[:2]==(client,fid) for q in p)]
    if len(possible)!=1:
        return set()
    other = next(q for q in possible[0] if q[1]!=fid)
    group = [q for q in questions if q[3]==other[2] and q[4]=="PTR" and q[2]!=client]
    if not 4 <= len(group) <= 64 or len({q[2] for q in group})!=1 or group[0][1]!=start:
        return set()
    # Use the source/time index for each exact tick, avoiding a scan of all DNS queries.
    for tick, count in Counter(q[1] for q in group).items():
        witnesses = c.execute("""SELECT count(*) FROM events WHERE investigation_id=? AND source_type='dns'
            AND timestamp=? AND evidence_file_id=? AND +event_type='dns_query'
            AND json_extract(extra_json,'$.qtype')='PTR' AND json_extract(extra_json,'$.domain')=?""",
            (inv,tick.isoformat(timespec="milliseconds"),other[1],other[2])).fetchone()[0]
        if witnesses < count:
            return set()
    return {q[0] for q in group}



def _server(c, inv, run, web, site, fid, questions, targets, tick):
    """Check an already linked site resolution and a second paired lookup on its server."""
    local = [q for q in questions if q[1]==tick and q[3]==site and q[2] in targets]
    if len(local)!=2 or len({q[2] for q in local})!=1:
        return set()
    server = local[0][2]
    if not c.execute("""SELECT 1 FROM relationships WHERE investigation_id=? AND run_id=?
            AND event_a_id=? AND event_b_id IN (?,?) AND json_type(matched_json,'$.activity_chain') IS NOT NULL""",
            (inv,run,web[0],local[0][0],local[1][0])).fetchone():
        return set()
    result = {q[0] for q in local}
    if {q[4] for q in local}!={"A","AAAA"}:
        return set()
    linked = [q for q in questions if q[1]==tick and q[2]==server and q[3]!=site]
    if len(linked)!=2 or len({q[3] for q in linked})!=1 or {q[4] for q in linked}!={"A","AAAA"}:
        return result
    from core.web_activity import _witness
    other = linked[0][3]
    ms = round(tick.timestamp()*1000)
    destinations = set()
    for name in (site,other):
        proof = _witness(c, inv, {fid}, server, tick.isoformat(timespec="milliseconds"),
                         lambda value: value==name, 0, sequential=True)
        if not proof:
            return result
        ips = {row[0] for row in c.execute("""SELECT dst FROM support_records WHERE file_id=? AND ms=?
               AND name=? AND kind='reply' AND dst IS NOT NULL""", (fid,ms,name))}
        if name==site and ips!={server}:
            return result
        if name==other:
            destinations = ips
    streams = defaultdict(list)
    for recorder, kind, at, domain, dst, raw in c.execute("""SELECT s.file_id,s.kind,s.ms,s.name,s.dst,s.detail
            FROM support_records s JOIN evidence_files f ON f.id=s.file_id WHERE f.investigation_id=?
            AND s.ms BETWEEN ? AND ? AND s.src=? AND s.name IN (?,?) ORDER BY s.ms,s.line LIMIT 65""",
            (inv,ms,ms+2000,server,site,other)):
        streams[recorder].append((kind,at,domain,dst,json.loads(raw)))
    if sum(map(len,streams.values()))>64:
        return result
    for entries in streams.values():
        flows, confirmed, tls = {}, {}, []
        for kind,at,name,dst,data in entries:
            key = name,data.get("qtype")
            flow = data.get("flow_id")
            if kind=="eve_dns_query" and flow and key not in flows and at < ms+1000:
                flows[key] = (flow,at)
            elif (kind=="eve_dns_answer" and key in flows and flows[key][0]==flow
                  and key not in confirmed and data.get("code")=="NOERROR"):
                confirmed[key] = at
            elif kind=="eve_tls" and name==other and dst in destinations and data.get("dest_port")==443:
                tls.append(at)
            else:
                break
        else:
            if (set(confirmed)=={(n,q) for n in (site,other) for q in ("A","AAAA")}
                    and len({v[0] for v in flows.values()})==4 and tls
                    and max(confirmed[site,t] for t in ("A","AAAA")) < min(flows[other,t][1] for t in ("A","AAAA"))
                    and max(confirmed.values()) <= min(tls)):
                return result | {q[0] for q in linked}
    return result


def _episode(c, inv, run, item, ranges):
    anchor = c.execute("""SELECT source_ip,source_line FROM events WHERE investigation_id=?
        AND evidence_file_id=? AND id=?""", (inv,item["file"],item["request"])).fetchone()
    if not anchor or not anchor[0]:
        return
    client,line = anchor
    rows = [(eid,datetime.fromisoformat(at),json.loads(data)) for eid,at,data in c.execute("""
        SELECT id,timestamp,extra_json FROM events WHERE investigation_id=? AND evidence_file_id=?
        AND source_line BETWEEN ? AND ? AND source_ip=? AND event_type='http_request' ORDER BY source_line""",
        (inv,item["file"],line-64,line+32 if item["kind"]=="service" else line-1,client))]
    block = _probes(rows)
    if not block or abs((datetime.fromisoformat(item["start"])-block[0][1]).total_seconds())>900:
        return
    web = [row[0] for row in block]
    # The first probe or an indexed service check must link to the reverse burst.
    links = {}
    for request in {web[0],item["request"]}.intersection(web):
        for eid, fid, at, raw in c.execute("""SELECT e.id,e.evidence_file_id,e.timestamp,e.extra_json
            FROM relationships r CROSS JOIN events e ON e.id=r.event_a_id
            WHERE r.run_id=? AND r.investigation_id=? AND r.event_b_id=? AND e.investigation_id=?
            AND e.source_type='dns' AND e.source_ip=? AND e.event_type='dns_query'""",
            (run,inv,request,inv,client)):
            if json.loads(raw).get("qtype")=="PTR":
                links[eid] = request,fid,datetime.fromisoformat(at)
    if not links or len({v[1:] for v in links.values()})!=1:
        return
    query = min(links)
    request,fid,start = links[query]
    if not 0 <= (block[0][1]-start).total_seconds() <= 30:
        return
    end = start + timedelta(seconds=30)
    questions = []
    for eid,at,addr,raw,original in c.execute("""SELECT id,timestamp,source_ip,extra_json,raw_evidence
            FROM events WHERE investigation_id=? AND source_type='dns' AND evidence_file_id=?
            AND timestamp BETWEEN ? AND ? AND event_type='dns_query' ORDER BY timestamp,id LIMIT 513""",
            (inv,fid,start.isoformat(timespec="milliseconds"),end.isoformat(timespec="milliseconds"))):
        data, pid = json.loads(raw), _PID.search(original)
        questions.append((eid,datetime.fromisoformat(at),addr,data.get("domain",""),data.get("qtype"),pid[1] if pid else None))
    burst = [q for q in questions if q[1]==start and q[2]==client and q[4]=="PTR"]
    if not 2 <= len(burst) <= 64 or len(questions)>512 or len({q[5] for q in questions})!=1 or not burst[0][5]:
        return
    targets = {_ptr(q[3]) for q in burst}
    if None in targets:
        return
    peer = _corroborated_peer(c,inv,run,client,fid,questions,start)
    back = _client_exchanges(c,fid,client,burst[0][5],questions,targets,start,end)
    if not peer and not back:
        return
    dns = {q[0] for q in burst} | peer | back
    filename = c.execute("SELECT filename FROM evidence_files WHERE investigation_id=? AND id=?",
                         (inv,item["file"])).fetchone()
    site = _ACCESS.fullmatch(filename[0]) if filename else None
    if site:
        dns.update(_server(c,inv,run,web,site[1].lower(),fid,questions,targets,block[0][1]))
    if query not in dns:
        return
    other = sorted(dns-{query})
    return dict(kind="sweep",file=item["file"],request=request,last=web[-1],count=len(web),
                start=block[0][1].isoformat(timespec="milliseconds"),end=block[-1][1].isoformat(timespec="milliseconds"),
                query=query,companion=other[0],related_queries=other[1:],recorder=fid,linked=True), ranges(web)


def sweeps(c, inv, run, groups, ranges):
    seen = set()
    for item, _ in groups:
        if item["kind"] == "parameter":
            continue
        group = _episode(c, inv, run, item, ranges)
        if group and group[0]["request"] not in seen:
            seen.add(group[0]["request"])
            yield group
