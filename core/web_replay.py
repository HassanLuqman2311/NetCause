"""On-demand web reconstruction from existing cross-source associations."""
from datetime import datetime, timedelta
from orjson import loads
import re
from urllib.parse import parse_qsl, urlsplit

from core.dns_context import _ACCESS
from core.resolution import _PID
from core.support import inventory


def _requests(c, inv, item, ip, anchor, line, radius=256):
    """One path and parameter on an isolated client stream. Never execute values."""
    def identity(data):
        try:
            uri = urlsplit(data["url"])
            (key, value), = parse_qsl(uri.query, strict_parsing=True, max_num_fields=1)
        except (ValueError, KeyError):
            return
        if (not key or not value or not data.get("user_agent") or data["user_agent"] == "-"
                or not uri.path or uri.path == "/" or uri.netloc or uri.scheme
                or uri.fragment or data.get("method") != "GET" or data.get("status") != 200):
            return
        return (uri.path, key, data.get("vhost"), data.get("user_agent")), value

    pattern = identity(anchor)
    if not pattern:
        return
    when = datetime.fromisoformat(item["start"])
    matches, values = [], set()
    for eid, at, peer, raw in c.execute("""SELECT id,timestamp,source_ip,extra_json FROM events
        WHERE investigation_id=? AND evidence_file_id=? AND source_line BETWEEN ? AND ?
        AND event_type='http_request' ORDER BY source_line""", (inv, item["file"], line-radius, line+radius)):
        t = datetime.fromisoformat(at)
        if abs((t-when).total_seconds()) > 120:
            continue
        data = loads(raw)
        if data.get("url", "").partition("?")[0] != pattern[0][0]:
            continue
        row = identity(data)
        if peer != ip or not row or row[0] != pattern[0]:
            return
        if matches and not 0 <= (t-matches[-1][1]).total_seconds() <= 45:
            return
        matches.append((eid, t))
        values.add(row[1])
    if (5 <= len(matches) <= 128 and len(values) >= .8*len(matches)
            and any(eid == item["request"] for eid, _ in matches)):
        return matches


def _additional_exchange(c, inv, item, witness, slack=0):
    row = c.execute("""SELECT source_ip,extra_json,raw_evidence,source_line FROM events
        WHERE investigation_id=? AND id=? AND evidence_file_id=? AND event_type='dns_query'""",
        (inv, item["query"], item["recorder"])).fetchone()
    if not row:
        return
    ip, raw, original, line = row
    domain, pid = loads(raw).get("domain"), _PID.search(original)
    if not domain or not pid or domain.count(".") < 1:
        return
    end = (datetime.fromisoformat(item["start"])+timedelta(seconds=slack)).isoformat(timespec="milliseconds")
    proof = witness(c, inv, {item["recorder"]}, ip, end,
                    lambda name: name.endswith("."+domain) and name.count(".")==domain.count(".")+1, slack)
    if not proof:
        return
    for eid in (proof["query"], proof["companion"]):
        n, text = c.execute("SELECT source_line,raw_evidence FROM events WHERE id=? AND investigation_id=?",
                            (eid, inv)).fetchone()
        match = _PID.search(text)
        if not match or match[1] != pid[1] or not line < n <= line+24:
            return
    return [proof["query"], proof["companion"]]


def _tail(c, inv, item, client, anchor):
    """Repair a split at a one-second recorder reversal with consecutive failed requests."""
    line, = c.execute("SELECT source_line FROM events WHERE investigation_id=? AND id=?",
                      (inv, item["last"])).fetchone()
    end = datetime.fromisoformat(item["end"])
    additions, paths, errors = [], set(), 0
    for eid, at, peer, raw, n in c.execute("""SELECT id,timestamp,source_ip,extra_json,source_line FROM events
            WHERE investigation_id=? AND evidence_file_id=? AND source_line>? AND source_line<=?
            ORDER BY source_line""", (inv, item["file"], line, line+2049)):
        data = loads(raw or "{}")
        if (peer != client or n != line+len(additions)+1 or data.get("method") not in ("HEAD","GET")
                or any(data.get(k) != anchor.get(k) for k in ("vhost","user_agent"))):
            break
        t = datetime.fromisoformat(at)
        dt = (t-end).total_seconds()
        if not (-1 <= dt <= 5) or (not additions and dt >= 0):
            break
        end = max(end,t)
        additions.append(eid)
        paths.add(data.get("url","").partition("?")[0])
        errors += 400 <= data.get("status",0) < 500
    if 64 <= len(additions) <= 2048 and len(paths)>=.7*len(additions) and errors>=.9*len(additions):
        return additions, end.isoformat(timespec="milliseconds"), errors


def extend(c, inv, run, item, spans, witness, ranges, *, expanded=False):
    if item["kind"] not in ("parameter","web"):
        return spans
    row = c.execute("""SELECT e.source_ip,e.source_line,e.extra_json,f.filename FROM events e
        JOIN evidence_files f ON f.id=e.evidence_file_id WHERE e.id=? AND e.investigation_id=?
        AND f.id=? AND e.event_type='http_request'""", (item["request"], inv, item["file"])).fetchone()
    if not row or not row[0]:
        return spans
    ip, line, raw, filename = row
    anchor = loads(raw)
    if item["kind"] == "parameter":
        if item.get("linked"):
            block = _requests(c, inv, item, ip, anchor, line, 512 if expanded else 256)
            if block:
                item.update(count=len(block), start=block[0][1].isoformat(timespec="milliseconds"),
                            end=block[-1][1].isoformat(timespec="milliseconds"), last=block[-1][0],
                            anchor_time=item["start"])
                # A second paired exchange is context only for a verified parent name.
                proof = _additional_exchange(c, inv, dict(item, start=item["anchor_time"]), witness, int(expanded))
                if proof:
                    item["related_queries"] = proof
                return ranges([eid for eid, _ in block])
        return spans

    site = _ACCESS.fullmatch(filename)
    if not site or (anchor.get("vhost") and anchor["vhost"].split(":")[0].lower()!=site[1].lower()):
        return spans
    agent = (anchor.get("user_agent") or "").lower()
    product = re.match(r"([a-z0-9-]{5,})(?:\s|/)", agent)
    token = product[1] if product and re.search(r"(?<![\w.-])"+re.escape(product[1])+r"\.[a-z]+\b",agent) else None
    host = site[1].lower()
    files = {r["file_id"] for r in inventory(c, inv) if r["source_type"] == "dns"}
    proof = witness(c, inv, files, ip, item["start"],
                    lambda name: (name.count(".")==2 and name.split(".")[1]==token) if token else name==host,
                    5 if token else 0, sequential=not token)
    if not proof:
        return spans
    query, companion = proof["query"], proof["companion"]
    linked = {}
    for other in (query, companion):
        for a, b, matched in c.execute("""SELECT event_a_id,event_b_id,matched_json FROM relationships
            WHERE investigation_id=? AND run_id=? AND ((event_a_id=? AND event_b_id=?)
            OR (event_a_id=? AND event_b_id=?))""",
            (inv, run, item["request"], other, other, item["request"])):
            linked[other] = loads(matched)
    if token:
        if len(linked) != 2:
            return spans
        extra = _tail(c, inv, item, ip, anchor)
        if extra:
            tail, item["end"], errors = extra
            item["errors"] += errors
            spans = spans + ranges(tail)
            item.update(last=tail[-1], count=item["count"]+len(tail), recovered=len(tail))
    elif not any("web_dns_name" in fields for fields in linked.values()):
        return spans
    item.update(linked=True, query=next(iter(linked)), companion=companion if query in linked else query,
                kind="product" if token else "site", recorder=proof["recorder"])
    return spans
