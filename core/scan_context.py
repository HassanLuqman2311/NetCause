"""Corroborating observations for optional web activity indexing."""
from collections import defaultdict
from datetime import date, datetime, timedelta
from ipaddress import IPv4Address
import json

from core.resolution import _PID


def _fresh(addresses, client, day):
    record = addresses.get(client)
    return bool(record and record[1] and abs((day-date.fromisoformat(record[1])).days) <= 7)


def _ptr(name):
    if name.endswith(".in-addr.arpa"):
        try:
            return str(IPv4Address(".".join(reversed(name[:-13].split(".")))))
        except ValueError:
            pass


def _exchange(c, fid, stamp, pid, line, domain, key):
    """Return recorder lines for forwarded requests followed by matching replies."""
    ms = round(datetime.fromisoformat(stamp).timestamp()*1000)
    forwards, answers = [], []
    for n, kind, name, raw in c.execute("""SELECT line,kind,name,detail FROM support_records
            WHERE file_id=? AND ms=? AND line>? AND line<=? ORDER BY line""", (fid, ms, line, line+24)):
        if name not in (domain, key):
            continue
        data = json.loads(raw)
        if data.get("pid") != pid:
            return [], []
        if kind == "forwarded" and name == domain:
            if answers:
                break
            forwards.append(n)
        elif kind == "reply" and name == key and forwards:
            answers.append((n, data.get("value")))
    return forwards, answers


def service_scan(c, inv, files, client, site, servers, addresses, stamp):
    """Two distinct reverse-lookup bursts, including a reciprocal host observation."""
    now = datetime.fromisoformat(stamp)
    if not _fresh(addresses, client, now.date()):
        return
    valid = {ip for ip, day in servers if abs((now.date()-day).days) <= 7}
    since = (now-timedelta(seconds=30)).isoformat(timespec="milliseconds")
    rows = c.execute("""SELECT evidence_file_id,timestamp,source_line,id,extra_json,raw_evidence
        FROM events WHERE investigation_id=? AND source_type='dns' AND event_type='dns_query'
        AND source_ip=? AND timestamp BETWEEN ? AND ? ORDER BY timestamp,id LIMIT 257""",
        (inv, client, since, stamp)).fetchall()
    if len(rows) > 256:
        return
    bursts = defaultdict(dict)
    for fid, at, line, eid, raw, original in rows:
        data = json.loads(raw)
        if data.get("qtype") != "PTR":
            continue
        name = data.get("domain", "")
        target = _ptr(name)
        if not target:
            continue
        process = _PID.search(original)
        if fid not in files or not process or target in bursts[at]:
            return
        bursts[at][target] = (fid, process[1], line, eid, name)
    if len(bursts) != 2:
        return
    earlier, later = bursts
    first, second = bursts.values()
    if (len(first) < 8 or len(second) < 3 or first.keys() & second.keys()
            or (now-datetime.fromisoformat(later)).total_seconds() > 15):
        return
    sensors = {r[:2] for batch in (first, second) for r in batch.values()}
    sites = valid.intersection(first)
    if len(sensors) != 1 or len(sites) != 1:
        return
    fid, pid = sensors.pop()
    server = sites.pop()
    _, _, line, witness, query = first[server]
    forwards, replies = _exchange(c, fid, earlier, pid, line, query, server)
    if not forwards or [value for _, value in replies] != [site]:
        return

    # The second burst must elicit an independent reverse query by one of
    # the inventoried peers, then a forward lookup resolving back to the client.
    peers = {ip for ip in second if _fresh(addresses, ip, now.date())}
    if len(peers) < 3:
        return
    rows = c.execute("""SELECT source_ip,id,source_line,extra_json,raw_evidence FROM events
        WHERE investigation_id=? AND source_type='dns' AND evidence_file_id=?
        AND timestamp=? AND event_type='dns_query' ORDER BY source_line LIMIT 257""",
        (inv, fid, later)).fetchall()
    if len(rows) > 256:
        return
    reverse, confirmed = [], []
    for peer, eid, n, raw, original in rows:
        if peer not in peers:
            continue
        name = json.loads(raw)
        proc = _PID.search(original)
        if not proc or proc[1] != pid:
            return
        if name.get("qtype") == "PTR" and _ptr(name.get("domain", "")) == client:
            reverse.append((peer, n, eid, name["domain"]))
        if name.get("qtype") == "A":
            confirmed.append((peer, n, name.get("domain")))
    # Retries by one peer form a single exchange. Multiple responding hosts are ambiguous.
    if len({r[0] for r in reverse}) != 1:
        return
    peer, n, companion, domain = reverse[0]
    _, _, start, anchor, question = second[peer]
    if not start < n <= start+24:
        return
    sent, received = _exchange(c, fid, later, pid, start, question, peer)
    returned, names = _exchange(c, fid, later, pid, n, domain, client)
    if not sent or not received or not returned or not names or received[-1][0] >= n:
        return
    for host, pos, name in confirmed:
        if peer != host or not names[-1][0] < pos <= n+24 or name not in {v for _,v in names}:
            continue
        req, answers = _exchange(c, fid, later, pid, pos, name, name)
        if req and [v for _, v in answers] == [client]:
            return dict(kind="service", query=anchor, companion=companion, recorder=fid,
                        site_question=witness, site_reply=replies[0][0],
                        forwards=[sent[0], returned[0], req[0]],
                        answers=[received[0][0], names[0][0], answers[0][0]])


def _distinct_hosts(addresses, client, peer, day):
    """Compare unique assignments from the same recent inventory day."""
    a, b = addresses.get(client), addresses.get(peer)
    if not a or not b or a[1] != b[1] or a[0].casefold() == b[0].casefold():
        return
    try:
        if abs((day - date.fromisoformat(a[1])).days) <= 1:
            return dict(day=a[1], group_host=a[0], peer_host=b[0])
    except (TypeError, ValueError):
        return


def site_context(c, inv, files, client, site, servers, item, addresses=None):
    """Separate concurrent activity from other clients and same-client repeat lookups."""
    start, end = map(datetime.fromisoformat, (item["start"], item["end"]))
    until = min(end, start+timedelta(seconds=15)).isoformat(timespec="milliseconds")
    valid = {ip for ip, day in servers if abs((start.date()-day).days) <= 7}
    if not valid:
        return
    rows = c.execute("""SELECT id,timestamp,evidence_file_id,source_line,source_ip,extra_json,raw_evidence
        FROM events WHERE investigation_id=? AND source_type='dns' AND event_type='dns_query'
        AND timestamp BETWEEN ? AND ? ORDER BY timestamp,id LIMIT 1025""",
        (inv, item["start"], until)).fetchall()
    if len(rows) > 1024:
        return
    same, separate = [], []
    for eid, stamp, fid, line, peer, raw, original in rows:
        data = json.loads(raw)
        if not peer or fid not in files or data.get("domain") != site:
            continue
        if peer != client:
            matches = c.execute("""SELECT id FROM events WHERE investigation_id=? AND source_type='apache'
                AND timestamp=? AND evidence_file_id=? AND source_ip=? AND event_type='http_request'
                ORDER BY id LIMIT 3""", (inv, stamp, item["file"], peer)).fetchall()
            if matches and len(separate)<3:
                other = dict(dns=eid, requests=[r[0] for r in matches])
                if addresses:
                    hosts = _distinct_hosts(addresses, client, peer, datetime.fromisoformat(stamp).date())
                    if hosts:
                        other["inventory"] = hosts
                separate.append(other)
        elif data.get("qtype") == "A" and len(same)<3:
            pid = _PID.search(original)
            if pid:
                sent, answers = _exchange(c, fid, stamp, pid[1], line, site, site)
                if sent and answers and all(v in valid for _,v in answers):
                    same.append(eid)
    if separate:
        item["other_clients"] = separate
    if len(same) >= 2:
        item["same_client"] = same


def peer_requests(c, inv, item, other):
    """Compare the other client's recorded HTTP activity with the anchor, for review only."""
    pair = c.execute("""SELECT a.source_ip,a.extra_json,d.source_ip,d.timestamp
        FROM events a JOIN events d ON d.investigation_id=a.investigation_id
        WHERE a.investigation_id=? AND a.id=? AND a.evidence_file_id=?
        AND a.source_type='apache' AND a.event_type='http_request'
        AND d.id=? AND d.source_type='dns' AND d.event_type='dns_query'
        AND d.timestamp BETWEEN ? AND ? AND d.source_ip<>a.source_ip""",
        (inv, item["request"], item["file"], other["dns"], item["start"], item["end"])).fetchone()
    if not pair or not pair[0] or not pair[2] or not other["requests"]:
        return
    anchor = json.loads(pair[1]).get("user_agent")
    if not anchor or anchor == "-":
        return
    # Force a client lookup, since the web group itself can span hundreds of
    # thousands of requests. Withhold the summary on an incomplete window.
    rows = c.execute("""SELECT id,timestamp,extra_json FROM events
        WHERE investigation_id=? AND source_ip=? AND evidence_file_id=?
        AND +source_type='apache' AND event_type='http_request'
        AND +timestamp BETWEEN ? AND ? LIMIT 513""",
        (inv, pair[2], item["file"], item["start"], item["end"])).fetchall()
    if len(rows) > 512 or {eid for eid, ts, _ in rows if ts == pair[3]} != set(other["requests"]):
        return
    matches = posts = 0
    for _, _, raw in rows:
        data = json.loads(raw)
        agent = data.get("user_agent")
        if not agent or agent == "-" or not data.get("method"):
            return
        matches += agent == anchor
        posts += data["method"] == "POST"
    return dict(total=len(rows), posts=posts, matching_agents=matches)


def recurring_requests(c, inv, item, other):
    """Find independent request context for a different client, without changing membership."""
    query = c.execute("""SELECT timestamp,source_ip FROM events WHERE investigation_id=? AND id=?
                         AND source_type='dns' AND event_type='dns_query'""", (inv, other["dns"])).fetchone()
    if not query or not query[1] or not other["requests"]:
        return []
    stamp, peer = query
    start = datetime.fromisoformat(item["start"])
    when = datetime.fromisoformat(stamp)
    if not 0 <= (when-start).total_seconds() <= 15:
        return []
    # A busy client may have many unrelated records. Abstain on an incomplete window.
    # Prefer the client index over an entire high-volume web burst.
    rows = c.execute("""SELECT id,timestamp,extra_json FROM events WHERE investigation_id=? AND source_ip=?
        AND evidence_file_id=? AND event_type='http_request' AND +source_type='apache'
        AND +timestamp BETWEEN ? AND ? LIMIT 513""",
        (inv, peer, item["file"], (start-timedelta(minutes=30)).isoformat(timespec="milliseconds"),
         (when+timedelta(minutes=5)).isoformat(timespec="milliseconds"))).fetchall()
    if len(rows) > 512:
        return []
    keys = ("method", "url", "user_agent", "status", "vhost", "referer")
    def signature(raw):
        data = json.loads(raw)
        return tuple(data.get(k) for k in keys)

    current = {eid: signature(raw) for eid, t, raw in rows if t == stamp}
    if set(current) != set(other["requests"]):
        return []
    pattern = current[other["requests"][0]]
    if not all(pattern[:3]) or "-" in pattern[:3] or any(p != pattern for p in current.values()):
        return []
    before, after = [], []
    for eid, t, raw in rows:
        if signature(raw) == pattern:
            if t < item["start"]:
                before.append((t, eid))
            elif t > stamp:
                after.append((t, eid))
    if before and after:
        return [max(before)[1], min(after)[1]]
    return []


def _negative_lookup(c, inv, fid, stamp, site, peer, pid):
    """One unambiguous AAAA question and a same-process no-data reply."""
    when = datetime.fromisoformat(stamp)
    start = (when - timedelta(seconds=2)).isoformat(timespec="milliseconds")
    end = (when + timedelta(seconds=2)).isoformat(timespec="milliseconds")
    rows = c.execute("""SELECT id,timestamp,source_ip,source_line,extra_json,raw_evidence FROM events
        WHERE investigation_id=? AND source_type='dns' AND timestamp BETWEEN ? AND ?
        AND +evidence_file_id=? AND event_type='dns_query' LIMIT 257""", (inv, start, end, fid)).fetchall()
    if len(rows) > 256:
        return
    matches = [r for r in rows if json.loads(r[4]).get("domain") == site]
    if len(matches) != 1:
        return
    eid, at, client, line, data, raw = matches[0]
    process = _PID.search(raw)
    if (at != stamp or peer != client or not process or process[1] != pid
            or json.loads(data).get("qtype") != "AAAA"):
        return
    ms = round(when.timestamp()*1000)
    support = c.execute("""SELECT ms,line,kind,detail FROM support_records
        WHERE file_id=? AND ms BETWEEN ? AND ? AND name=? ORDER BY ms,line LIMIT 3""",
        (fid, ms-2000, ms+2000, site)).fetchall()
    if ([r[2] for r in support] != ["forwarded", "reply"]
            or not line < support[0][1] < support[1][1] <= line+24
            or any(t != ms or json.loads(detail).get("pid") != pid for t, _, _, detail in support)
            or json.loads(support[1][3]).get("value") != "NODATA-IPv6"):
        return
    return dict(dns=eid, reply_line=support[1][1])


def repeated_negative_lookup(c, inv, item, other):
    """Look for the same DNS and browser pattern outside a web group, for review only."""
    from urllib.parse import urlsplit
    from core.support import inventory

    if len(other["requests"]) != 2:
        return
    row = c.execute("""SELECT timestamp,source_ip,evidence_file_id,extra_json,raw_evidence
        FROM events WHERE investigation_id=? AND id=? AND source_type='dns' AND event_type='dns_query'""",
        (inv, other["dns"])).fetchone()
    if not row:
        return
    stamp, peer, fid, raw, original = row
    site = json.loads(raw).get("domain")
    pid = _PID.search(original)
    if not site or not pid or not peer or fid not in {s["file_id"] for s in inventory(c, inv)}:
        return
    anchor = c.execute("""SELECT source_ip FROM events WHERE investigation_id=? AND id=? AND evidence_file_id=?
        AND source_type='apache' AND event_type='http_request' AND timestamp=?""",
        (inv, item["request"], item["file"], item["start"])).fetchone()
    if not anchor or not anchor[0] or anchor[0] == peer or not item["start"] <= stamp <= item["end"]:
        return
    current = _negative_lookup(c, inv, fid, stamp, site, peer, pid[1])
    if not current or current["dns"] != other["dns"]:
        return
    when = datetime.fromisoformat(stamp)
    rows = c.execute("""SELECT id,timestamp,extra_json FROM events WHERE investigation_id=? AND source_ip=?
        AND +evidence_file_id=? AND +source_type='apache' AND event_type='http_request'
        AND +timestamp BETWEEN ? AND ? LIMIT 513""", (inv, peer, item["file"],
        (when-timedelta(hours=6)).isoformat(timespec="milliseconds"),
        (when+timedelta(hours=6)).isoformat(timespec="milliseconds"))).fetchall()
    if len(rows) > 512:
        return
    posts = defaultdict(dict)
    for eid, at, data in rows:
        request = json.loads(data)
        if request.get("method") == "POST":
            posts[at][eid] = tuple(request.get(k) for k in ("url", "user_agent", "status", "vhost", "referer"))
    if set(posts[stamp]) != set(other["requests"]):
        return
    pattern = posts[stamp][other["requests"][0]]
    url, agent, status, vhost, ref = pattern
    if not url or not agent or agent == "-" or status != 200 or vhost and vhost != site:
        return
    try:
        if not ref or urlsplit(ref).hostname != site:
            return
    except ValueError:
        return
    if any(value != pattern for value in posts[stamp].values()):
        return
    matches = [at for at, group in posts.items()
               if (at < item["start"] or at > item["end"]) and len(group) == 2
               and all(value == pattern for value in group.values())]
    if len(matches) > 16:
        return
    for at in sorted(matches):
        witness = _negative_lookup(c, inv, fid, at, site, peer, pid[1])
        if witness:
            return dict(witness, time=at, requests=sorted(posts[at]), original_reply=current["reply_line"])


def repeated_queries(c, inv, item):
    """Replay whole, balanced PTR/A/AAAA exchanges by the corroborating peer.

    The recorder lacks transaction IDs. Count an entire second or skip it,
    never assign individual replies to indistinguishable simultaneous queries.
    """
    from collections import Counter

    fid = item["recorder"]
    row = c.execute("""SELECT timestamp,source_ip,extra_json,raw_evidence FROM events
        WHERE investigation_id=? AND id=? AND evidence_file_id=? AND event_type='dns_query'""",
        (inv, item["companion"], fid)).fetchone()
    if not row:
        return []
    start, peer, raw, original = row
    reverse = json.loads(raw).get("domain", "")
    client = _ptr(reverse)
    pid = _PID.search(original)
    if (not client or not pid or not peer or
            not 0 <= (datetime.fromisoformat(item["start"])-datetime.fromisoformat(start)).total_seconds() <= 15):
        return []
    rows = c.execute("""SELECT timestamp,id,source_ip,source_line,extra_json,raw_evidence FROM events
        WHERE investigation_id=? AND source_type='dns' AND timestamp BETWEEN ? AND ?
        AND evidence_file_id=? AND event_type='dns_query' ORDER BY timestamp,id LIMIT 1025""",
        (inv, start, item["start"], fid)).fetchall()
    if len(rows) > 1024:
        return []
    seconds = defaultdict(list)
    for at, eid, address, line, data, original in rows:
        seconds[at].append((eid, address, line, json.loads(data), _PID.search(original)))
    verified = []
    for at, questions in seconds.items():
        reverse_rows = [q for q in questions if q[3].get("domain") == reverse]
        if not reverse_rows or len(reverse_rows) > 32:
            continue
        ms = round(datetime.fromisoformat(at).timestamp()*1000)
        support = c.execute("""SELECT line,kind,name,detail FROM support_records
            WHERE file_id=? AND ms=? ORDER BY line LIMIT 1025""", (fid, ms)).fetchall()
        if len(support) > 1024:
            continue
        replies = [(line, kind, name, json.loads(detail)) for line, kind, name, detail in support]
        aliases = {r.get("value") for _, kind, name, r in replies if kind == "reply" and name == client}
        if not 1 <= len(aliases) <= 4 or not all(aliases):
            continue
        aliases_and_ptr = aliases | {reverse}
        selected = [q for q in questions if q[3].get("domain") in aliases_and_ptr]
        if any(ip != peer or not proc or proc[1] != pid[1] for _, ip, _, _, proc in selected):
            continue
        count = len(reverse_rows)
        expected = {(reverse, "PTR"): count}
        expected.update({(name, kind): count for name in aliases for kind in ("A","AAAA")})
        if Counter((q[3]["domain"], q[3].get("qtype")) for q in selected) != expected:
            continue
        first = min(q[2] for q in selected)
        relevant = [(line, kind, name, r) for line, kind, name, r in replies if name in aliases_and_ptr or name == client]
        if any(line <= first or r.get("pid") != pid[1] for line, _, _, r in relevant):
            continue
        forwards = Counter(name for _,kind,name,_ in relevant if kind == "forwarded")
        answers = Counter((name,r.get("value")) for _,kind,name,r in relevant if kind == "reply")
        needed = {(client, name): count for name in aliases}
        needed.update({(name, value): count for name in aliases for value in (client, "NODATA-IPv6")})
        if (answers == needed and forwards[reverse] >= count
                and all(forwards[name] == 2*count for name in aliases)):
            verified.extend(q[0] for q in selected if q[0] != item["companion"])
    return verified
