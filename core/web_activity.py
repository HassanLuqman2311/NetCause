"""Optional web evidence summaries, with separate single-source and DNS-backed groups."""
from collections import defaultdict
from datetime import date, datetime, timedelta
import hashlib
import json
import re
from urllib.parse import parse_qsl, urlsplit

from orjson import loads as decode_request

from core.activity_context import _names_domain
from core.dns_context import _ACCESS
from core.resolution import _PID
from core.support import inventory
from core.scan_context import repeated_queries, service_scan, site_context
from core.transfers import owners

_DOMAIN = re.compile(r"(?<![\w.-])[a-z0-9-]{5,}(?:\.[a-z0-9-]+)+(?![\w.-])", re.I)


def _witness(c, inv, files, ip, stamp, matches, seconds, *, sequential=False):
    """Unique A/AAAA exchange, including both forwards and address evidence."""
    since = (datetime.fromisoformat(stamp)-timedelta(seconds=seconds)).isoformat(timespec="milliseconds")
    rows = c.execute("""SELECT evidence_file_id,id,timestamp,source_line,extra_json,raw_evidence
        FROM events WHERE investigation_id=? AND source_type='dns' AND source_ip=?
        AND timestamp BETWEEN ? AND ? AND event_type='dns_query' ORDER BY timestamp,id LIMIT 65""",
                     (inv, ip, since, stamp)).fetchall()
    if len(rows) > 64:
        return
    hits = []
    for fid, eid, at, line, raw, original in rows:
        data = json.loads(raw)
        name = data.get("domain", "")
        if name and matches(name):
            pid = _PID.search(original)
            if not pid or fid not in files:
                return
            hits.append((fid, name, at, pid[1], eid, line, data.get("qtype")))
    if len(hits) != 2 or hits[0][:4] != hits[1][:4] or {h[6] for h in hits} != {"A","AAAA"}:
        return
    fid, name, at, pid, query, line, _ = hits[0]
    last = hits[1][5]
    if not line < last <= line+16:
        return
    ms = round(datetime.fromisoformat(at).timestamp()*1000)
    support = c.execute("""SELECT line,kind,dst,detail FROM support_records WHERE file_id=? AND ms=?
                        AND name=? ORDER BY line LIMIT 9""", (fid, ms, name)).fetchall()
    if not 3 <= len(support) <= 8:
        return
    forwards, answers = [], []
    for n, kind, dst, raw in support:
        info = json.loads(raw)
        if not line < n <= line+32 or info.get("pid") != pid:
            return
        if kind == "forwarded" and dst:
            forwards.append((n, dst))
        elif kind == "reply" and (n > last or sequential and n > line):
            if dst:
                answers.append(n)
            elif info.get("value") not in ("NODATA-IPv4", "NODATA-IPv6"):
                return
        else:
            return
    if (len(forwards) != 2 or forwards[0][1] != forwards[1][1] or not answers
            or not forwards[0][0] < last < forwards[1][0] or support[-1][1] != "reply"
            or not (forwards[1][0] < answers[0] or sequential and forwards[0][0] < answers[0] < last)):
        return
    return dict(query=query, companion=hits[1][4], recorder=fid,
                forwards=[n for n, _ in forwards], answers=answers)


def _site(c, inv, stamp, client, fid, host, servers):
    """Independent lookup of the web destination by this client at burst onset."""
    rows = c.execute("""SELECT source_line,extra_json,raw_evidence FROM events WHERE investigation_id=?
        AND source_type='dns' AND timestamp=? AND source_ip=? AND evidence_file_id=?
        ORDER BY source_line LIMIT 65""", (inv, stamp, client, fid)).fetchall()
    if not rows or len(rows)>64:
        return
    questions = []
    for line, raw, original in rows:
        data = json.loads(raw)
        if data.get("domain") == host:
            match = _PID.search(original)
            if not match:
                return
            questions.append((line, data.get("qtype"), match[1]))
    if len(questions)<2 or {q[1] for q in questions[:2]} != {"A","AAAA"}:
        return
    first, second = questions[:2]
    if first[2] != second[2] or second[0]-first[0]>16:
        return
    t = datetime.fromisoformat(stamp)
    valid = {ip for ip, snap in servers if abs((t.date()-snap).days)<=7}
    replies, forwards = [], []
    for line, kind, dst, raw in c.execute("""SELECT line,kind,dst,detail FROM support_records WHERE
            file_id=? AND ms=? AND name=? AND line>? AND line<=? ORDER BY line""",
            (fid, round(t.timestamp()*1000), host, first[0], first[0]+32)):
        if json.loads(raw).get("pid") != first[2]:
            return
        if kind=="forwarded":
            forwards.append((line,dst))
        if kind=="reply" and dst:
            replies.append((line,dst))
    if (len(forwards)>=2 and forwards[0][0]<second[0]<forwards[1][0]
            and forwards[0][1] == forwards[1][1] and replies and replies[0][0]>forwards[1][0]
            and len({ip for _, ip in replies})==1 and replies[0][1] in valid):
        return replies[0][0]


def _summaries(c, inv, addresses):
    files = {r["file_id"] for r in inventory(c, inv) if r["source_type"] == "dns"}
    hosts = defaultdict(list)
    for ip, (name, when) in addresses.items():
        if when:
            hosts[name].append((ip, date.fromisoformat(when)))
    candidates, params = [], defaultdict(list)
    for fid, path, filename in c.execute("""SELECT id,path,filename FROM evidence_files
            WHERE investigation_id=? AND source_type='apache' ORDER BY id""", (inv,)):
        host = re.search(r"(?:^|/)gather/([^/]+)/logs/", path.replace("\\", "/"))
        site = _ACCESS.fullmatch(filename)
        server = hosts.get(host[1], []) if host and site else []
        active = {}

        def finish(key, group):
            ip, agent, vhost = key
            ids, paths, errors, stamp, end = group
            n = len(ids)
            sweep = (4 <= n <= 64 and errors == n and len(paths) >= 3 and server
                     and "Nmap Scripting Engine" in agent and stamp == end.isoformat(timespec="milliseconds")
                     and (not vhost or vhost.split(":")[0].lower() == site[1].lower()))
            if not sweep and (n < 1000 or errors < .9*n or len(paths) < .7*n):
                return
            item = dict(kind="web", file=fid, request=ids[0], last=ids[-1], count=n, errors=errors,
                        start=stamp, end=end.isoformat(timespec="milliseconds"))
            if sweep:
                methods = {r[0] for r in c.execute("""SELECT json_extract(e.extra_json,'$.method')
                           FROM json_each(?) j CROSS JOIN events e ON e.id=j.value""", (json.dumps(ids),))}
                if methods == {"GET", "POST"}:
                    proof = service_scan(c, inv, files, ip, site[1].lower(), server, addresses, stamp)
                    if proof:
                        item.update(proof)
                        candidates.append((item, ids))
                return
            domains = set(_DOMAIN.findall(agent.lower()))
            if (len(domains) == 1 and server
                    and (not vhost or vhost.split(":")[0].lower() == site[1].lower())):
                product = next(iter(domains)).split(".")[0]
                if re.match(re.escape(product)+r"(?![a-z0-9-])", agent.lower()):
                    witness = _witness(c, inv, files, ip, stamp, lambda name:
                                       name.count(".")==2 and name.split(".")[1]==product, 5)
                    if witness:
                        reply = _site(c, inv, stamp, ip, witness["recorder"], site[1].lower(), server)
                        if reply:
                            item.update(witness, kind="agent", site_reply=reply)
            if item["kind"] == "web" and server and (not vhost or vhost.split(":")[0].lower() == site[1].lower()):
                site_context(c, inv, files, ip, site[1].lower(), server, item, addresses)
            candidates.append((item, ids))

        for eid, stamp, ip, raw in c.execute("""SELECT id,timestamp,source_ip,extra_json FROM events
                WHERE investigation_id=? AND evidence_file_id=? AND event_type='http_request'
                ORDER BY source_line""", (inv, fid)):
            data = decode_request(raw)
            agent, url = data.get("user_agent"), data.get("url")
            if (not ip or not agent or agent == "-" or not url or len(url)>4096
                    or data.get("method") not in ("GET","HEAD","POST")):
                continue
            t = datetime.fromisoformat(stamp)
            key = ip, agent, data.get("vhost")
            group = active.get(key)
            if group and not 0 <= (t-group[4]).total_seconds() <= 5:
                finish(key, group)
                group = None
            if not group:
                group = active[key] = [[], set(), 0, stamp, t]
            group[0].append(eid)
            group[1].add(hashlib.sha256(url.split("?",1)[0].encode()).digest())
            group[2] += 400 <= data.get("status",0) < 500
            group[4] = t
            if (not server or data.get("method") != "GET" or data.get("status") != 200 or "?" not in url
                    or data.get("vhost") and data["vhost"].split(":")[0].lower() != site[1].lower()):
                continue
            try:
                uri = urlsplit(url)
                (param,value), = parse_qsl(uri.query, strict_parsing=True, max_num_fields=1)
            except ValueError:
                continue
            if not param or not uri.path or uri.netloc or uri.scheme or uri.fragment:
                continue
            for addr, snapshot in server:
                if ip != addr and abs((t.date()-snapshot).days) <= 7:
                    params[addr, stamp].append((eid, fid, site[1].lower(), value, snapshot.isoformat()))
        for key, group in active.items():
            finish(key, group)
    for (addr, stamp), options in params.items():
        if len(options) != 1:
            continue
        eid, fid, site, value, when = options[0]
        witness = _witness(c, inv, files, addr, stamp,
                           lambda name: name != site and "." in name and _names_domain(value, name), 0)
        if witness:
            candidates.append((dict(kind="parameter", file=fid, request=eid, last=eid, count=1,
                                    start=stamp, end=stamp, snapshot=when, **witness), [eid]))
    return candidates


def _ranges(ids):
    spans = []
    for eid in ids:
        if spans and spans[-1][1]+1 == eid:
            spans[-1][1] = eid
        else:
            spans.append([eid, eid])
    return spans


def build(c, inv, path):
    from core.correlation import evidence_stamp
    if c.in_transaction:
        raise ValueError("A dedicated connection is required")
    addresses, origin = owners(path)
    with c:
        c.execute("BEGIN IMMEDIATE")
        stamp = evidence_stamp(c, inv)
        entries = _summaries(c, inv, addresses)
        taken = defaultdict(int)
        for item, ids in entries:
            if "query" in item:
                taken[item["query"]] += 1
        summary, ranges = [], {}
        for item, ids in entries:
            if "query" in item and taken[item["query"]] != 1:
                continue
            summary.append(item)
            ranges[str(item["request"])] = _ranges(ids)
        data = json.dumps(summary, sort_keys=True)
        encoded = json.dumps(ranges, sort_keys=True)
        digest = hashlib.sha256((origin+data+encoded).encode()).hexdigest()
        c.execute("""CREATE TABLE IF NOT EXISTS web_activity(
            investigation_id INTEGER PRIMARY KEY REFERENCES investigations(id) ON DELETE CASCADE,
            stamp TEXT NOT NULL, origin TEXT NOT NULL, digest TEXT NOT NULL, items TEXT NOT NULL, spans TEXT NOT NULL)""")
        c.execute("INSERT OR REPLACE INTO web_activity VALUES(?,?,?,?,?,?)",
                  (inv, stamp, origin, digest, data, encoded))
    return dict(activities=len(summary), linked=sum("query" in s for s in summary), digest=digest)


def index(c, inv, stamp):
    if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='web_activity'").fetchone():
        row = c.execute("SELECT digest,items,origin,spans FROM web_activity WHERE investigation_id=? AND stamp=?",
                        (inv, stamp)).fetchone()
        if row:
            digest, items, origin, spans = row
            if hashlib.sha256((origin+items+spans).encode()).hexdigest() != digest:
                raise ValueError("Web activity index is inconsistent. Rebuild it before correlation.")
            return digest, items


def saved(c, inv, run):
    from core.correlation import evidence_stamp
    if not run or not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='run_provenance'").fetchone():
        raise ValueError("Unknown run")
    row = c.execute("""SELECT p.options,p.evidence_stamp FROM run_provenance p JOIN correlation_runs r
            ON r.id=p.run_id WHERE r.investigation_id=? AND r.id=?""", (inv, run)).fetchone()
    if not row:
        raise ValueError("Unknown run")
    options = json.loads(row[0])
    digest = options.get("web_activity_sha256")
    if not digest:
        return []
    current = c.execute("""SELECT origin,items,spans FROM web_activity
                        WHERE investigation_id=? AND digest=? AND stamp=?""", (inv, digest, row[1])).fetchone()
    if (not current or row[1] != evidence_stamp(c, inv)
            or hashlib.sha256("".join(current).encode()).hexdigest() != digest):
        raise ValueError("Web evidence changed. Refresh the index and run correlation again.")
    spans = json.loads(current[2])
    groups = []
    indexed = {int(anchor) for anchor in spans}
    for item in json.loads(current[1]):
        ranges = spans[str(item["request"])]
        if "query" in item:
            item["linked"] = bool(c.execute("""SELECT 1 FROM relationships WHERE investigation_id=?
                AND run_id=? AND ((event_a_id=? AND event_b_id=?) OR (event_a_id=? AND event_b_id=?))""",
                (inv, run, item["request"], item["query"], item["query"], item["request"])).fetchone())
            if item["linked"] and item["kind"] == "service":
                item["related_queries"] = repeated_queries(c, inv, item)
        if options.get("episode_replay"):
            from core.web_replay import extend
            candidate = item.copy()
            expanded = extend(c, inv, run, candidate, ranges, _witness, _ranges, expanded=options.get('extended_activity', False))
            if expanded is ranges or not any(lo <= other <= hi for lo, hi in expanded
                                              for other in indexed - {item["request"]}):
                item, ranges = candidate, expanded
        groups.append((item, ranges))
    if options.get("extended_activity"):
        from core.scan_replay import sweeps
        additions = {x["request"]: (x, spans) for x, spans in sweeps(c, inv, run, groups, _ranges)}
        groups = [additions.pop(item["request"], (item, spans)) for item, spans in groups]
        groups.extend(additions.values())
    return groups


def membership(c, inv, run):
    for item, spans in saved(c, inv, run):
        ids = {i for start, end in spans for i in range(start, end+1)}
        if len(ids) != item["count"]:
            raise ValueError("Incomplete web group")
        if item.get("linked"):
            ids.update((item["query"], item["companion"]))
            ids.update(item.get("related_queries", ()))
        if len(ids)>1:
            yield ids


def page(c, inv, run, request, number):
    selected = [(a, b) for a, b in saved(c, inv, run) if a["request"] == request]
    if len(selected) != 1 or number < 1:
        raise ValueError("Unknown web group")
    item, spans = selected[0]
    skip, ids = (number-1)*100, []
    for start, end in spans:
        size = end-start+1
        if skip >= size:
            skip -= size
            continue
        ids.extend(range(start+skip, min(start+skip+100-len(ids), end+1)))
        skip = 0
        if len(ids) == 100:
            break
    rows = c.execute("""SELECT e.id,e.timestamp,e.source_line,json_extract(e.extra_json,'$.status') status,
            json_extract(e.extra_json,'$.method') method FROM json_each(?) j CROSS JOIN events e ON e.id=j.value
            WHERE e.investigation_id=? AND e.evidence_file_id=? AND e.source_type='apache'
            ORDER BY e.source_line""", (json.dumps(ids), inv, item["file"])).fetchall()
    if not ids or len(rows)!=len(ids):
        raise ValueError("Missing web activity")
    return item, rows
