"""Explainable cross-source correlation. Scores rank links and are NOT probabilities of causality.

Basis of each link is stated: same flow (shared endpoints, ports and protocol), DNS answer to a later connection,
shared account, shared address, VPN tunnel address, or timing only. A shared host address is never presented as a
shared connection, and a destination address is never matched against a source address.
"""
import time
from core.config import VERSION
from core.transport_sessions import transport_sessions
from core.support import stamp as support_stamp
from core.batch_gc import batch_indexes
from core.dns_context import DNSContext
from core.request_lookup import request_lookups
from core.service_actions import service_pairs
from core.ssh_context import annotate, unique_logins
from core.transfers import index as transfer_index
from core.web_activity import index as web_index
from core.activity import activity_groups
from core.activity_context import command_pairs
from core.command_sessions import command_sessions
from core.observations import compatible_request, flow_observation, sensor_pairs, summarize_burst
import hashlib
import json
from heapq import heappush, heapreplace
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime

try:
    from orjson import loads as decode_flow
except ImportError:  # Existing offline installations can still open cases.
    decode_flow = json.loads

WEIGHTS = {"web_activity": 15, "ssh_login": 25, "dns_transfer": 15, "service_action": 25, "request_lookup": 15, "source_ip": 20, "username": 25, "vpn_tunnel_ip": 40, "flow_tuple": 40, "dns_answer_ip": 30, "web_dns_name": 20, "vpn_peer_ptr": 25, "vpn_dns_web": 15,
           "request_series": 15, "command_context": 35, "resolved_series": 15, "confirmed_client": 15, "activity_chain": 15, "command_session": 20, "transport_session": 40}  # design weights
FIELD_LABEL = {"web_activity": "corroborated web and DNS activity", "ssh_login": "SSH host, account, process and peer", "dns_transfer": "sustained DNS activity and host service boundary",
               "service_action": "account, project and service operation",
               "request_lookup": "named request and witnessed resolver exchange",
               "activity_chain": "corroborated web and DNS activity",
               "command_session": "corroborated terminal session",
               "transport_session": "unique transport interval across logs",
               "confirmed_client": "forward-confirmed client lookup",
               "resolved_series": "request sequence with DNS replies and TLS corroboration",
               "request_series": "web request sequence and dual-sensor DNS",
               "command_context": "matching command, terminal, host and directory",
               "vpn_dns_web": "corroborated DNS and web activity",
               "web_dns_name": "matching DNS and web host names", "vpn_peer_ptr": "reverse lookup of the VPN peer",
               "source_ip": "shared source IP", "username": "shared account", "vpn_tunnel_ip": "VPN tunnel address assigned earlier",
               "flow_tuple": "same flow (endpoints, ports, protocol)", "dns_answer_ip": "destination named in an earlier DNS answer"}
COMMON_PENALTY = 10
IGNORE_IPS = {"", "127.0.0.1", "0.0.0.0", "::1"}
IGNORE_USERS = {"", "-", "root", "www-data", "daemon", "nobody", "undef"}
ROLE = {"dns": "DNS client address", "apache": "HTTP client address", "suricata": "alert source address",
        "vpn": "VPN client public address", "auth": "login source address", "firewall": "packet source address",
        "pcap": "packet source address"}
CATEGORY_LABELS = {"direct_identifier": "Direct identifier match", "multi_field": "Multi-field correlation",
                   "single_field": "Single-field correlation", "temporal_association": "Temporal association"}
SUPPORTS = {
    "Web activity": ("a web request or series with supporting DNS evidence",
                     "the person using the client, process identity or causation"),
    "SSH login": ("two recorders agree on an SSH login for this host, account, process and peer",
                  "the identity of the person using the account or subsequent activity"),
    "DNS transfer context": ("a persistent pattern of long DNS queries near a service boundary on the inventoried host",
                             "payload contents, actual data transfer, process identity or causation"),
    "Service lifecycle": ("an accepted API operation and a compatible worker sequence for the same account and project",
                          "transaction identity or the person using the account"),
    "Request lookup": ("a parameter and two simultaneous resolver observations naming the same domain",
                       "request order, authenticated identity or which process initiated the lookup"),
    "Activity chain": ("consistent traffic and DNS records in a bounded activity window",
                       "identity, a shared connection or which request caused a lookup"),
    "Command session": ("matching terminal and account session records surround a verified command",
                        "execution of nearby commands or personal identity"),
    "Transport session": ("one recorded flow covers this request on the same directed endpoints, ports and protocol",
                          "user identity, causation or independent sensor agreement"),
    "Confirmed client address": ("reverse and forward lookups agree on the client of a named request group",
                                 "that a particular tied request or user triggered a lookup"),
    "Resolved web activity": ("the request sequence includes a name resolved and contacted by the web server",
                              "a shared session, operator or cause for the individual requests"),
    "Web request series": ("the same client repeated a request pattern ending with the DNS name in a parameter",
                           "that any particular request caused the lookup or that the same person made every request"),
    "Command records": ("the authentication and audit records describe a matching command in the same second",
                        "the operator's identity, intent or result of execution"),
    "DNS and web activity": ("the request is near a group of reverse queries with a VPN peer observed by two sensors",
                             "a common user, session, or cause for the lookups and request"),
    "Web host and DNS name": ("a burst of failed requests and two DNS questions share a client address, host name and timestamp",
                              "that either DNS query served this request or that the client represents a single user"),
    "VPN peer reverse lookup": ("multiple DNS sensors recorded a reverse lookup naming the VPN peer",
                                "who made the lookup or whether the VPN connection triggered it"),
    "Same flow": ("both records belong to the same conversation: the same two endpoints, ports and protocol",
                  "who operated the host, intent, or that the port pair was not reused by an unrelated process"),
    "DNS answer to connection": ("a DNS answer to this client named the address that the later connection or request used",
                                 "that the lookup caused the connection, or that this client made the connection for the reason shown"),
    "VPN tunnel address": ("the VPN log assigned that tunnel address before the second event was recorded from it",
                           "that the account behind the tunnel performed the activity"),
    "Shared account and address": ("the records share an account and an address", "the same session or activity"),
    "Shared account": ("the records involve the same account name", "the same session, or that one person used it"),
    "Cross-source shared address": ("the records share a source address within the window", "the same session, user or activity"),
    "Same host address only (same capture)": ("one host address appears in both records. No shared port or connection is known",
                                              "that the records belong to the same connection, session or activity"),
    "Timing only": ("the events were recorded close together", "any relationship: they may be unrelated"),
}


def lane(ev):
    return f"pcap:{ev['event_type']}" if ev["source_type"] == "pcap" else ev["source_type"]


def basis_label(matched, a_src="", b_src=""):
    if "web_activity" in matched:
        return "Web activity"
    if "ssh_login" in matched:
        return "SSH login"
    if "dns_transfer" in matched:
        return "DNS transfer context"
    if "service_action" in matched:
        return "Service lifecycle"
    if "request_lookup" in matched:
        return "Request lookup"
    if "activity_chain" in matched:
        return "Activity chain"
    if "command_session" in matched:
        return "Command session"
    if "transport_session" in matched:
        return "Transport session"
    if "confirmed_client" in matched:
        return "Confirmed client address"
    if "resolved_series" in matched:
        return "Resolved web activity"
    if "command_context" in matched:
        return "Command records"
    if "request_series" in matched:
        return "Web request series"
    if "vpn_dns_web" in matched:
        return "DNS and web activity"
    if "web_dns_name" in matched:
        return "Web host and DNS name"
    if "vpn_peer_ptr" in matched:
        return "VPN peer reverse lookup"
    if "vpn_tunnel_ip" in matched:
        return "VPN tunnel address"
    if "flow_tuple" in matched:
        return "Same flow"
    if "dns_answer_ip" in matched:
        return "DNS answer to connection"
    if "username" in matched:
        return "Shared account and address" if "source_ip" in matched else "Shared account"
    if "source_ip" in matched:
        return "Same host address only (same capture)" if (a_src == "pcap" and b_src == "pcap") else "Cross-source shared address"
    return "Timing only"


def load_scope(conn, investigation_id, start=None, end=None, sources=None, ips=None, *, progress=None, total=0, compact=False, fold=0, context_check=True, flow_check=True, zeek_sessions=False, scope_stats=None):
    # Only select transport metadata for records with both endpoints.
    extra = ("CASE WHEN destination_ip IS NOT NULL OR event_type='vpn_address_assigned' THEN extra_json END"
             if compact else "extra_json")
    service_data = compact and (not sources or "nova-api" in sources or "nova-compute" in sources) and conn.execute(
        "SELECT 1 FROM events WHERE investigation_id=? AND source_type IN ('nova-api','nova-compute') LIMIT 1",
        (investigation_id,)).fetchone()
    if service_data:
        extra = ("CASE WHEN destination_ip IS NOT NULL OR event_type='vpn_address_assigned' "
                 "OR source_type IN ('nova-api','nova-compute') THEN extra_json END")
    # Cases without sensor flows avoid projecting another column for every row.
    sensors = flow_check and context_check and (not sources or "suricata" in sources) and conn.execute(
        "SELECT 1 FROM events WHERE investigation_id=? AND source_type='suricata' AND event_type='flow' LIMIT 1",
        (investigation_id,)).fetchone()
    zeek = zeek_sessions and flow_check and context_check and (not sources or "zeek" in sources) and conn.execute(
        "SELECT 1 FROM events WHERE investigation_id=? AND source_type='zeek' AND event_type='flow' LIMIT 1",
        (investigation_id,)).fetchone()
    host_column = ", host, evidence_file_id" if zeek else (", CASE WHEN event_type='flow' THEN host END" if sensors else "")
    sql = (f"SELECT id, timestamp, source_type, event_type, source_ip, destination_ip, username, {extra} AS extra_json"
           f"{host_column} FROM events WHERE investigation_id = ?")
    params = [investigation_id]
    if start:
        sql, params = sql + " AND timestamp >= ?", params + [start]
    if end:
        sql, params = sql + " AND timestamp <= ?", params + [end]
    if sources:
        sql += " AND source_type IN (%s)" % ",".join("?" * len(sources))
        params.extend(sources)
    if ips:
        sql += f" AND (source_ip IN ({','.join('?' * len(ips))}) OR extra_json LIKE '%vpn_ip%')"
        params.extend(ips)
        # A tunnel-only filter can hide the disconnect on the public peer. Fetch
        # boundaries separately without adding out-of-filter events to the run.
    if ips and (not sources or "vpn" in sources):
        boundaries = defaultdict(list)
        for user, peer, stamp in conn.execute(
                "SELECT username,source_ip,timestamp FROM events WHERE investigation_id=? "
                "AND source_type='vpn' AND event_type='vpn_disconnect' AND username IS NOT NULL "
                "AND source_ip IS NOT NULL ORDER BY timestamp,id", (investigation_id,)):
            boundaries[user, peer].append(datetime.fromisoformat(stamp).timestamp())
    out = []
    previous = None
    repeats = pending = 0
    folded_ips = set()
    assignments = []
    count = 0
    metadata = {}
    decode = json.JSONDecoder().decode
    rows = conn.execute(sql + " ORDER BY timestamp, id", params)
    rows.row_factory = None
    last_time = None
    sensor_only = sensors and not zeek
    host_names = {}
    logins = {}
    for count, r in enumerate(rows, 1):
        if progress and count % 4096 == 1:
            index = count - 1
            progress("Loading events", 5 + (30 * min(1, index / total) if total else 0))
        if sensor_only:
            eid, timestamp, source, kind, ip, dst, user, raw, host = r
        elif zeek:
            eid, timestamp, source, kind, ip, dst, user, raw, host, file_id = r
        else:
            eid, timestamp, source, kind, ip, dst, user, raw = r
        # Equal-time, consecutive address-only records have identical outgoing candidates.
        # Retain every possible incoming choice and every winner of the ID tie-break.
        if fold and source != "pcap" and not (dst and context_check) and not user and kind not in ("vpn_connect", "vpn_address_assigned"):
            identity = timestamp, source, kind, ip, dst
            repeats = repeats + 1 if identity == previous else 1
            previous = identity
            if repeats > fold:
                if repeats == fold+1:
                    folded_ips.add(ip)
                pending = repeats - fold
                continue
        else:
            previous = None
            repeats = 0
        if fold and out and pending:
            out[-1]["folded"] = pending
            pending = 0
        if timestamp != last_time:
            seconds = datetime.fromisoformat(timestamp).timestamp()
            last_time = timestamp
        ev = {"id": eid, "ts": seconds, "source_type": source,
              "event_type": kind, "source_ip": ip, "dst": dst, "username": user}
        if compact and not raw and source != "pcap" and kind in ("http_request", "dns_query"):
            out.append(ev)
            continue
        if kind == "vpn_address_assigned" and raw and scope_stats is not None:
            assignments.append(raw)
        if user and ip and kind == "login_success" and source in ("auth", "audit") and context_check:
            logins[eid] = ev
        if ips and kind == "vpn_address_assigned" and source == "vpn":
            ev["peer_stops"] = boundaries.get((user, ip), ())
        if not compact or kind == "vpn_address_assigned" or (raw and source in ("nova-api", "nova-compute")):
            ev["extra_json"] = raw
        if not compact or source == "pcap":
            ev["key"] = ev["answers"] = None
        if raw and (source == "pcap" or (context_check and dst)):
            # Many short observations have identical transport metadata.
            # Limit retention to this scope and keep packet payloads out.
            cacheable = source != "pcap" and len(raw) <= 256
            x = metadata.get(raw) if cacheable else None
            if x is None:
                try:
                    x = decode_flow(raw) if source == "suricata" and kind == "flow" else decode(raw)
                except (ValueError, TypeError):
                    # Legacy rows may contain encodings or constants outside
                    # the accelerated decoder's supported JSON subset.
                    try:
                        x = json.loads(raw)
                    except (ValueError, TypeError):
                        x = {}
                if not isinstance(x, dict):
                    x = {}
                if cacheable and len(metadata) < 2048:
                    metadata[raw] = x
            pr = str(x.get("proto", "")).upper()
            sp, dp = x.get("src_port"), x.get("dst_port", x.get("dest_port"))
            if ip and dst and type(sp) is int and type(dp) is int and 0 < sp <= 65535 and 0 < dp <= 65535:
                if pr in ("TCP", "UDP", "", "-", "NONE"):
                    ev["ports"] = (sp, dp)
                if zeek and source == "zeek" and "ports" in ev and kind in ("flow", "dns_query", "http_request"):
                    ev["transport_session"] = (pr, file_id, host, x.get("duration_s"), x.get("uid"))
                if pr in ("TCP", "UDP"):
                    left, right = (ip, sp), (dst, dp)
                    ev["key"] = (pr, left, right) if left <= right else (pr, right, left)
                    if sensors and source == "suricata" and kind == "flow":
                        node = host_names.get(host)
                        if node is None:
                            node = (host or "").strip().casefold()
                            if len(host_names) < 256:
                                host_names[host] = node
                        ev["observation"] = flow_observation(node, x)
            if source == "pcap" and kind == "dns_response":
                ev["answers"] = x.get("answers")
        out.append(ev)
    if pending:
        out[-1]["folded"] = pending
    if logins:
        annotate(conn, investigation_id, logins, recover=not (start or end or sources or ips))
    if scope_stats is not None:
        scope_stats.update(total=count, folded_ips=folded_ips, assignments=assignments)
    return out


def score_parts(rec, weights=WEIGHTS, penalty=COMMON_PENALTY):
    matched = rec["matched"]
    dt = rec["b"]["ts"] - rec["a"]["ts"]
    parts = [(FIELD_LABEL[f], weights[f]) for f in matched]
    if dt <= 300:
        parts.append(("within 5 minutes", 10))
    elif dt <= 1800:
        parts.append(("within 30 minutes", 5))
    for f in sorted(rec.get("common", ())):
        parts.append((f"penalty: {f} is shared by many events in this scope", -penalty))
    score = max(0, sum(v for _, v in parts))
    if "vpn_tunnel_ip" in matched:
        category = "direct_identifier"
    elif len(matched) >= 2 or "flow_tuple" in matched or "dns_answer_ip" in matched or "command_context" in matched or "transport_session" in matched:
        category = "multi_field"
    elif matched:
        category = "single_field"
    else:
        category = "temporal_association"
    return score, category, dt, parts


def score_pair(rec):
    s, c, d, _ = score_parts(rec)
    return s, c, d


def _calc(parts):
    out = ""
    for i, (n, v) in enumerate(parts):
        out += f" - {abs(v)} {n}" if v < 0 else (f"{v} {n}" if i == 0 else f" + {v} {n}")
    return out or "0"


def explain(matched, dt):
    return explain_full({"a": {"source_type": ""}, "b": {"source_type": ""}, "matched": matched, "common": ()}, [], 0, dt)


def explain_full(rec, parts, score, dt):
    a, b, matched = rec["a"], rec["b"], rec["matched"]
    calc = f" Score {score} = {_calc(parts)}." if parts else ""
    if not matched:
        return (f"Linked by timing only: the second event followed the first by {dt:.0f} seconds. No shared IP, account or "
                f"session identifier connects them, so they may be unrelated.{calc} Supports: the events were recorded close "
                "together. Does not establish: the same actor, session or activity, or any cause.")
    basis = basis_label(matched, a["source_type"], b["source_type"])
    bits = []
    if "transport_session" in matched:
        bits.append(f"separate Zeek logs agree on {matched['transport_session']} within one flow interval. "
                    "Equal timestamps do not establish order")
    if "confirmed_client" in matched:
        bits.append(f"reverse lookups and forward answers agree on client {matched['confirmed_client']}")
        if rec.get("client_proof"):
            d = rec["client_proof"]
            bits.append(f"file #{d['file']} lines {d['start']}-{d['end']} support a group near the "
                        f"{d['domain']} lookup #{d['lookup']}. Request #{d['representative']} represents "
                        "the tied group only. Its ID does not establish ordering")
            if d.get("transactions"):
                fid, exchanges = d["transactions"]
                bits.append(f"one missing negative DNS record was corroborated by {len(exchanges)} "
                            f"matching transactions in EVE file #{fid}, query and response lines {exchanges}")
    if "resolved_series" in matched:
        bits.append(f"a request parameter names {matched['resolved_series']}, corroborated by DNS and TLS")
        if rec.get("resolution"):
            d = rec["resolution"]
            bits.append(f"request #{d['anchor']} names the domain. DNS questions {d['questions']} and supporting "
                        f"evidence (file, line) for the server {d['server']}, answer {d['answer']} and TLS "
                        f"observations {d['tls']} agree. Adjacent requests are activity context only")
    if "web_activity" in matched:
        item = matched["web_activity"]
        if item["kind"] == "service":
            bits.append(f"{item['count']} failed scanner requests follow two reverse lookup bursts by this client. "
                        f"Question #{item['site_question']} and reply line {item['site_reply']} identify the "
                        "inventoried site. A second host queried the client back and confirmed its address. "
                        "The first request represents a timestamp tie. The address may be shared")
        elif item["kind"] == "agent":
            bits.append(f"the first of {item['count']} requests coincides with site resolution "
                        f"(reply line {item['site_reply']}). This client also queried a name matching "
                        "the product token and domain label in its user agent")
        else:
            bits.append(f"a parameter names the exact domain queried by the server in the same second "
                        f"according to the host inventory dated {item['snapshot']}")
        bits.append(f"DNS questions #{item['query']} and #{item['companion']} have forwarding and reply "
                    f"records in file #{item['recorder']} at lines {item['forwards']} and {item['answers']}")
    if "ssh_login" in matched:
        bits.append("auth and audit have a unique successful SSH login for the same host, PID, "
                    "case-sensitive account and peer within two seconds")
        proof = matched["ssh_login"]
        if isinstance(proof, dict):
            if "session_start" in proof:
                bits.append(f"the missing audit PID comes from matching session start #{proof['session_start']}")
            else:
                bits.append("the audit host is inferred from the shared log tree and explicit auth hostname")
    if "dns_transfer" in matched:
        proof = matched["dns_transfer"]
        bits.append(f"{proof['count']} DNS queries from event #{proof['first']} to #{proof['last']} "
                    f"over {proof['duration']} seconds. Forwarding observed in file #{proof['file']} "
                    f"line {proof['line']}. Inventory dated {proof['snapshot']} associates this client with "
                    f"the host recording service events #{proof['service']} and #{proof['stop']}. "
                    f"Service time minus final query time was {proof['offset']} seconds")
    if "service_action" in matched:
        bits.append(f"a {matched['service_action']} operation has one compatible worker start within 30 seconds. "
                    "Additional worker observations share its instance and phase")
    if "request_lookup" in matched:
        bits.append(f"a request named {matched['request_lookup']} at the same time as matching DNS exchanges")
        if "lookup" in rec:
            proof = rec["lookup"]
            bits.append(f"earlier server answer (file, line) {proof['server']}, DNS events {proof['questions']} "
                        f"and exchanges (file, forwarding lines, answer line) {proof['exchanges']} agree. "
                        "The first query represents its A and AAAA group")
    if "activity_chain" in matched:
        bits.append(f"the web server resolved its own name {matched['activity_chain']} near two matching requests")
        if "chain" in rec:
            d = rec["chain"]
            bits.append(f"requests {d['requests']}, DNS events {d['questions']}, answers (file, line) "
                        f"{d['answers']}, TLS observations {d['tls']} and DNS exchanges "
                        f"(file, query and reply lines) {d['dns']} agree")
            if "flows" in d:
                bits.append(f"VPN assignment #{d['assignment']} names the peer in repeated reverse questions. "
                            f"Paired flow events {d['flows']}, DNS exchanges {d['reverse']} and web observations "
                            f"(file, lines) {d['web']} support concurrent activity. Negative reverse responses "
                            "provide no hostname. Tied IDs represent groups only")
    if "command_session" in matched:
        bits.append("a matched command and adjacent session records agree on terminal, process and account "
                    f"(events {matched['command_session']}). Nearby records supply session context only")
    if "command_context" in matched:
        bits.append("the host log tree, terminal, working directory, executable name and arguments agree")
    if "request_series" in matched and "series" not in rec:
        bits.append(f"the request sequence ends with a parameter naming {matched['request_series']} seen by two DNS sensors")
    elif "request_series" in matched:
        s = rec["series"]
        bits.append(f"the client, access log, method, path, parameter and agent agree across a short sequence. "
                    f"Only request #{s['anchor']} names {s['domain']}. Dual-sensor DNS records {s['observations']} "
                    f"share its timestamp. Reverse lookup #{s['reciprocal']} names the client. "
                    "Other requests are activity context only")
    if "vpn_dns_web" in matched and "activity" not in rec:
        bits.append(f"a reverse lookup group preceded a request to {matched['vpn_dns_web']} with matching A and AAAA records")
    elif "vpn_dns_web" in matched:
        d = rec["activity"]
        bits.append(f"VPN assignment #{d['assignment']} has peer lookups {d['seeds']}. "
                    f"Client {d['client']} queried its own address (#{d['sweep']}) during a reverse lookup group "
                    f"with a second sensor observing the peer (#{d['witness']}). The first request names "
                    f"{d['domain']}, also seen in address queries {d['lookups']}")
    if "web_dns_name" in matched:
        bits.append(f"the web virtual host and simultaneous A and AAAA queries name {matched['web_dns_name']}. "
                    "The first DNS row represents both queries. Equal timestamps do not establish order")
    if "vpn_peer_ptr" in matched:
        bits.append(f"separate DNS sensors observed a PTR query for VPN peer {matched['vpn_peer_ptr']} "
                    "after address assignment. Only the first matching row per sensor is shown")
    if "vpn_tunnel_ip" in matched:
        bits.append(f"the VPN log assigned tunnel address {matched['vpn_tunnel_ip']} before the second event, which was recorded from that address")
    if "flow_tuple" in matched:
        bits.append(f"both records carry the same endpoints, ports and protocol ({matched['flow_tuple']})")
    if "dns_answer_ip" in matched:
        bits.append(f"a DNS answer to the client named {matched['dns_answer_ip']}, which the second record used as its destination")
    if "source_ip" in matched:
        bits.append(f"both records carry IP {matched['source_ip']} as a source address ({ROLE.get(a['source_type'], 'source address')} in "
                    f"{a['source_type'] or 'record A'}; {ROLE.get(b['source_type'], 'source address')} in {b['source_type'] or 'record B'})")
    if "username" in matched:
        bits.append(f"both records involve account '{matched['username']}'")
    sup, notsup = SUPPORTS[basis]
    text = f"[{basis}] Linked because " + "; ".join(bits) + f". Time difference: {dt:.0f} seconds.{calc}"
    if rec.get("peer") and "flow_tuple" not in matched:
        text += " The destination address also agrees."
        if rec.get("port_match"):
            text += " Both port numbers agree, but a complete protocol match is unavailable."
        text += " Transport identity remains unconfirmed."
    if rec.get("sensor_pair"):
        bits_host = rec["sensor_pair"]
        text += (f" Sensors {bits_host[0]} and {bits_host[1]} agree on direction and packet counts."
                 " Flow starts and ends agree within one second. The displayed difference uses export times.")
    if rec.get("sensor"):
        text += (" These streams repeatedly agree in time. " + rec["sensor"]
                 + " A shared clock tick cannot establish order or a common session.")
    if rec.get("tied"):
        text += f" {rec['tied']} address matches share the nearest timestamp. Their order is uncertain."
    if rec.get("common"):
        text += " The matched identifier is shared by many events in this scope, so the match is weak and its score is reduced."
    return text + f" Supports: {sup}. Does not establish: {notsup}. This is a correlation. No record here proves that one event caused the other."


def correlate(events, window_seconds=300, per_type_cap=1, tunnel_window_seconds=3600, anchor_types=("vpn_connect",),
              anchor_window=60, anchor_cap=5, fan_in_cap=3, common_min_events=50, stats=None,
              pcap_host_window=10, dns_answer_window=60, progress=None, weights=WEIGHTS, penalty=COMMON_PENALTY, min_score=0,
              tie_limit=16, respect_disconnect=1, precision_filter=1, context_check=1, transport_check=1, repeat_cap=16, sensor_check=1, flow_check=1, name_check=1, activity_check=1, resolution_check=1, session_check=1, chain_check=1, zeek_sessions=0,
              dns_context=None):
    """events sorted by (time, id). Host-address-only links between two record types of the same capture use the shorter
    pcap_host_window. fan_in_cap limits address-only or account-only links into one event (0 disables)."""
    pairs = {}
    processed = suppressed = filtered = 0
    check = precision_filter and context_check
    transport = check and transport_check
    repeats = repeat_cap if transport and per_type_cap else 0
    repeat_window = min(window_seconds, pcap_host_window)
    observations = flow_check and transport
    names = dns_context if name_check and observations and per_type_cap else None
    ptr_candidates = []
    web_candidates = []
    if stats is not None:
        stats.update(activities=[], bursts=[], burst_events=0, burst_count=0)
    repeated_keys = set()
    crowded = set()
    paired_times = {}
    first_pair = {}
    tuple_only = {}

    def update(stage, percent):
        if progress:
            progress(stage, percent)
    update("Indexing identifiers", 35)

    def add(a, b, field, value, common=False):
        if not weights[field]:
            return
        key = (a["id"], b["id"])
        r = pairs.get(key)
        if r is None:
            r = pairs[key] = {"a": a, "b": b, "matched": {}, "common": []}
        r["matched"][field] = value
        if common and field not in r["common"]:
            r["common"].append(field)

    def match_endpoints(members, value, common):
        # For each directed address pair, only neighboring observations
        # from different lanes can be unique reciprocal nearest neighbors.
        # A third intervening lane is grounds to abstain on a weak link.
        peers = defaultdict(list)
        for ev in members:
            if ev.get("dst"):
                peers[ev["dst"]].append(ev)
        limit = min(window_seconds, pcap_host_window)
        for seq in peers.values():
            # A missing protocol cannot establish a flow. Ports can still
            # disambiguate competing observations of the same address pair.
            if transport and len(seq) > 1 and seq[0].get("ports") and all(e.get("ports") for e in seq):
                if all(e.get("key") for e in seq):
                    continue
                groups = defaultdict(list)
                for e in seq:
                    groups[e["ports"]].append(e)
                for group in groups.values():
                    if len(group) > 1:
                        match_neighbors(group, value, common, limit)
            else:
                match_neighbors(seq, value, common, limit)
        return sum(map(len, peers.values()))

    def match_neighbors(seq, value, common, limit):
        # One fully identified observation followed by one other stream
        # with matching ports but absent protocol. No competing start.
        if repeats and len(seq) > 2 and seq[0].get("key") and seq[0].get("ports"):
            a = seq[0]
            other = lane(seq[1])
            stop = 1 + max(repeats, per_type_cap)
            if (a["source_type"] != seq[1]["source_type"]
                    and (stop >= len(seq) or seq[stop-1]["ts"] < seq[stop]["ts"])
                    and all(not b.get("key") and b.get("ports") == a["ports"]
                            and lane(b) == other for b in seq[1:])):
                for b in seq[1:stop]:
                    if b["ts"]-a["ts"] > limit:
                        break
                    add(a, b, "source_ip", value, common)
                    rec = pairs[a["id"], b["id"]]
                    rec["peer"] = rec["unique_peer"] = True
                return
        for i in range(1, len(seq)):
            a, b = seq[i-1], seq[i]
            gap = b["ts"] - a["ts"]
            if gap > limit or lane(a) == lane(b) or (a.get("key") and b.get("key")):
                continue
            if value in flow_ips and (
                    a["event_type"] == "flow" and b["event_type"] in ("dns_query", "http_request")
                    or b["event_type"] == "flow" and a["event_type"] in ("dns_query", "http_request")):
                continue
            if i > 1:
                prev = seq[i-2]
                if prev["ts"] == a["ts"] or (lane(prev) != lane(a) and a["ts"]-prev["ts"] <= gap):
                    continue
            if i+1 < len(seq):
                nxt = seq[i+1]
                if nxt["ts"] == b["ts"] or (lane(nxt) != lane(b) and nxt["ts"]-b["ts"] <= gap):
                    continue
            add(a, b, "source_ip", value, common)
            pairs[a["id"], b["id"]]["peer"] = True

    def repeated_tuple(seq, label):
        # Find two streams in which every observed start has a simultaneous
        # counterpart. Refuse ambiguous starts or changes of direction.
        left, right = lane(seq[0]), lane(seq[1])
        if seq[0]["source_type"] == seq[1]["source_type"] or seq[0]["ts"] != seq[1]["ts"]:
            return False
        starts = []
        observations = []
        ip = seq[0]["source_ip"]
        for e in seq:
            stream = lane(e)
            if e["source_ip"] != ip or stream not in (left, right):
                return False
            (starts if stream == left else observations).append(e)
        if len(starts) > len(observations):
            starts, observations = observations, starts
        # Each start must be unique and corroborated. Limit both the
        # duration of a burst and the gap between adjacent observations.
        j = 0
        groups = []
        for i, a in enumerate(starts):
            if j >= len(observations) or observations[j]["ts"] != a["ts"]:
                return False
            stop = starts[i+1]["ts"] if i+1 < len(starts) else float("inf")
            if stop <= a["ts"]:
                return False
            first = j
            while j < len(observations) and observations[j]["ts"] < stop:
                j += 1
            end = first + 1
            while end < min(j, first+max(repeats, per_type_cap)):
                stamp = observations[end]["ts"]
                if (stamp-a["ts"] > min(30, window_seconds)
                        or stamp-observations[end-1]["ts"] > repeat_window):
                    break
                end += 1
            if end < j and (len(starts) == 1 or observations[end-1]["ts"] == observations[end]["ts"]):
                return False
            groups.append((a, first, end))
        for a, first, stop in groups:
            for b in observations[first:stop]:
                if (a["ts"], a["id"]) < (b["ts"], b["id"]):
                    add(a, b, "flow_tuple", label)
                else:
                    add(b, a, "flow_tuple", label)
        return True

    def match_sensors(by_type, value, members):
        # Require repeated, distinctive time agreement before treating the
        # two streams as observations of the same activity on a busy host.
        left, right = by_type.values()
        if min(len(left), len(right)) < 8 or left[0]["source_type"] == right[0]["source_type"]:
            return False
        indexes = []
        for stream in (left, right):
            stamps = defaultdict(list)
            for e in stream:
                if (e.get("folded") or e["username"] or e["event_type"] in anchor_types
                        or e["event_type"] in ("ids_alert", "vpn_address_assigned")):
                    return False
                stamps[e["ts"]].append(e)
            indexes.append(stamps)
        x, y = indexes
        shared = x.keys() & y.keys()
        n = len(shared)
        if n < 8 or 2*n < min(len(x), len(y)) or 3*n < max(len(x), len(y)):
            return False
        # Dense, coincident streams can overlap by chance. Compare the peak
        # to two shifted controls. Never use record IDs to resolve a tie.
        if max(shared)-min(shared) < 30 or sum((t-1 in y)+(t+1 in y) for t in x) >= n:
            return False
        # Two unrelated periodic jobs may always coincide. Require variation
        # in the spacing of shared observations.
        common_times = (t for t in x if t in shared)
        previous = next(common_times)
        intervals = set()
        for t in common_times:
            intervals.add(round(t-previous, 3))
            if len(intervals) >= 3:
                break
            previous = t
        else:
            return False
        # Allow a pair of repeated reports only with a recurring two-to-one
        # pattern. Never expand a many-to-many tick.
        doubles = reverse_doubles = 0
        if min(tie_limit, fan_in_cap, repeat_cap) >= 2:
            for t in shared:
                nx, ny = len(x[t]), len(y[t])
                doubles += nx == 2 and ny == 1
                reverse_doubles += nx == 1 and ny == 2
        if reverse_doubles > doubles:
            x, y = y, x
            doubles, reverse_doubles = reverse_doubles, doubles
        cap = 2 if doubles >= max(8, n/5, 4*reverse_doubles) else 1

        def associate(a, b, basis):
            if (a["ts"], a["id"]) > (b["ts"], b["id"]):
                a, b = b, a
            add(a, b, "source_ip", value, True)
            pairs[a["id"], b["id"]]["sensor"] = basis

        for t, group in x.items():
            peer = y.get(t)
            if peer and len(peer) == 1 and len(group) <= cap:
                basis = ("Each stream has one record at this timestamp." if len(group) == 1 else
                         "Two reports coincide with one peer, a recurring but ambiguous pattern.")
                for a in group:
                    associate(a, peer[0], basis)
        # A small recording delay is credible only for isolated neighbors.
        limit = min(1, repeat_window)
        for i in range(1, len(members)):
            a, b = members[i-1], members[i]
            gap = b["ts"]-a["ts"]
            if (0 < gap <= limit and a["source_type"] != b["source_type"]
                    and (i == 1 or a["ts"]-members[i-2]["ts"] > gap)
                    and (i+1 == len(members) or members[i+1]["ts"]-b["ts"] > gap)):
                associate(a, b, "These two observations are isolated neighbors within one second.")
        return True

    def link(members, field, value, common=False):
        nonlocal processed, suppressed, filtered
        if (transport and field == "source_ip" and value in keyed_ips and weights["flow_tuple"]
                and all(e.get("key") for e in members)):
            tuple_only[value] = common
            processed += len(members)
            return
        if len(members) < 2:
            processed += len(members)
            return
        by_type = defaultdict(list)
        for ev in members:
            source = ev["source_type"]
            by_type[lane(ev) if source == "pcap" else source].append(ev)
        if len(by_type) < 2:
            processed += len(members)
            return
        if (sensor_check and check and common and field == "source_ip" and per_type_cap
                and fan_in_cap and len(by_type) == 2 and value not in peer_ips
                and value not in keyed_ips and match_sensors(by_type, value, members)):
            processed += len(members)
            return
        # Each lane is already sorted. Its cursor advances exactly once per event,
        # including when timestamps tie (input order breaks ties by event ID).
        positions = dict.fromkeys(by_type, 0)
        # Flow start precedes its application record. Resolve these pairs by
        # both endpoints below instead of taking the next record on the client.
        check_flows = precision_filter and field == "source_ip" and value in flow_ips and value in request_ips
        if check_flows:
            # If these two lanes contain only flows and requests, the
            # endpoint pass and exact tuple index cover all possible pairs.
            endpoint_only = len(by_type) == 2
            roles = {}
            latest = {}
            taken = defaultdict(int)
            for record in members:
                peer = record.get("dst")
                if endpoint_only:
                    kind = record["event_type"]
                    role = kind == "flow"
                    endpoint_only = (peer and (role or kind in ("dns_query", "http_request"))
                                     and roles.setdefault(lane(record), role) == role and not record.get("key"))
                if not peer:
                    continue
                ports = record.get("ports") if transport else None
                if record["event_type"] == "flow":
                    for identifier in (peer, (peer, ports)) if ports else (peer,):
                        old = latest.get(identifier)
                        latest[identifier] = (record, bool(old and old[0]["ts"] == record["ts"]) or bool(record.get("folded")))
                elif record["event_type"] in ("dns_query", "http_request") and peer in latest:
                    start, ambiguous = latest.get((peer, ports), latest[peer]) if ports else latest[peer]
                    if ambiguous or lane(start) == lane(record) or (start.get("key") and record.get("key")):
                        continue  # complete tuples are handled by the independent flow rule
                    if record["ts"] - start["ts"] > min(window_seconds, pcap_host_window):
                        continue
                    bucket = (start["id"], lane(record))
                    if taken[bucket] < per_type_cap:
                        taken[bucket] += 1
                        add(start, record, field, value, common)
                        pairs[start["id"], record["id"]]["peer"] = True
            if endpoint_only and len(set(roles.values())) == 2:
                processed += len(members)
                return
        check_peers = check and field == "source_ip" and value in peer_ips
        # At least two lanes with destinations are needed for a peer match.
        # A single destination lane cannot cover a multi-lane group.
        if check_peers and mixed_peers:
            covered = match_endpoints(members, value, common)
            if covered == len(members) and (value not in keyed_ips or (transport and weights["flow_tuple"])):
                if value in keyed_ips:
                    tuple_only[value] = common
                processed += len(members)
                return
        if check and common and field == "source_ip" and fan_in_cap and tie_limit:
            # A timestamp bucket larger than the tie budget cannot be
            # disambiguated by the order of event IDs. Check both ends.
            for source, seq in by_type.items():
                for pos in range(tie_limit, len(seq)):
                    stamp = seq[pos]["ts"]
                    if seq[pos-tie_limit]["ts"] == stamp:
                        tick = value, source, stamp
                        if (flow_check and source == "apache" and "dns" in by_type and tick not in crowded):
                            if stats is not None:
                                summarize_burst(stats, value, seq, by_type["dns"], stamp, window_seconds)
                            if names and weights["web_dns_name"]:
                                dns = by_type["dns"]
                                j = bisect_right(dns, stamp, key=lambda row: row["ts"])
                                if j >= 2 and dns[j-2]["ts"] == stamp:
                                    web_candidates.append((value, stamp))
                        crowded.add(tick)
        # Bound large groups before allocating explanations. A later rule can
        # upgrade some address matches, so those always go through the final cap.
        early_cap = field == "source_ip" and fan_in_cap > 0 and len(members) > 1000
        # Keep one overflow witness so a large group cannot look like a small tie.
        heap_limit = max(fan_in_cap, tie_limit+1)
        # On a plain web/DNS address, a consecutive run of records has exactly
        # one possible next opposite-lane event. Apply the identical heap limit
        # before building dictionaries, retaining earlier IDs at a tied cutoff.
        if (early_cap and per_type_cap == 1 and by_type.keys() == {"apache", "dns"}
                and value not in peer_ips and value not in keyed_ips
                and not {"dns_query", "http_request"}.intersection(anchor_types)
                and all(not e["username"] and e["event_type"] in ("dns_query", "http_request")
                        and not e.get("answers") for e in members)):
            start = 0
            for end, target in enumerate(members):
                if end % 4096 == 0:
                    update("Matching identifiers", 45 + 20 * (processed+end) / membership_count)
                if target["source_type"] == members[start]["source_type"]:
                    continue
                while start < end and target["ts"] - members[start]["ts"] > window_seconds:
                    start += 1
                if end > start:
                    group = members[start:end]
                    suppressed += sum(e.get("folded", 0) for e in group)
                    if len(group) > heap_limit:
                        suppressed += len(group) - heap_limit
                        cut = len(group) - heap_limit
                        if group[cut-1]["ts"] == group[cut]["ts"]:
                            keep = sorted(group, key=lambda e: (-e["ts"], e["id"]))[:heap_limit]
                            ids = {e["id"] for e in keep}
                            group = [e for e in group if e["id"] in ids]
                        else:
                            group = group[cut:]
                    for source in group:
                        add(source, target, field, value, common)
                start = end
            processed += len(members)
            return
        nearest = {}
        # Reuse opposite streams in insertion order instead of scanning the
        # current lane and rebuilding the capture window on every observation.
        # Bound setup for small groups and custom streams with many lanes.
        targets = {}
        if len(members) >= 64 and len(by_type) <= 16:
            targets = {src: [(t, rows) for t, rows in by_type.items() if src != t] for src in by_type}
        capture_lanes = {t for t in by_type if t.startswith("pcap:")} if field == "source_ip" else set()
        capture_window = min(window_seconds, pcap_host_window)
        check_export = observations and field == "source_ip" and value in flow_ips
        for ev in members:
            la = ev["source_type"]
            if la == "pcap":
                la = lane(ev)
            positions[la] += 1
            processed += 1
            if processed % 4096 == 0:
                update("Matching identifiers", 45 + 20 * processed / membership_count)
            for t, lst in (targets[la] if targets else by_type.items()):
                if not targets and t == la:
                    continue
                pos = positions[t]
                if pos == len(lst):
                    continue
                w = capture_window if capture_lanes and t in capture_lanes and la in capture_lanes else window_seconds
                for cand in ((lst[pos],) if per_type_cap == 1 else lst[pos:pos + per_type_cap]):
                    if cand["ts"] - ev["ts"] > w:
                        break
                    if check_export and not (ev["username"] and cand["username"]):
                        if ev.get("observation") and cand["event_type"] in ("dns_query", "http_request"):
                            if not compatible_request(ev, cand):
                                filtered += 1
                                continue
                        elif cand.get("observation") and ev["event_type"] in ("dns_query", "http_request"):
                            if not compatible_request(cand, ev):
                                filtered += 1
                                continue
                    if check_peers and ev.get("dst") and cand.get("dst"):
                        if not ev.get("key") or ev["key"] != cand.get("key"):
                            continue
                    if check_flows and not check_peers and ev.get("dst") and cand.get("dst") and (
                            ev["event_type"] == "flow" and cand["event_type"] in ("dns_query", "http_request")
                            or cand["event_type"] == "flow" and ev["event_type"] in ("dns_query", "http_request")):
                        # Keep both original contributions for an exact transport match.
                        if not ev.get("key") or ev["key"] != cand.get("key"):
                            continue
                    # Folded copies would all lose to earlier equal-time events in this lane.
                    suppressed += ev.get("folded", 0)
                    if (early_cap and ev["source_type"] != "pcap" and ev["event_type"] not in anchor_types
                            and ev["event_type"] != "vpn_address_assigned" and not ev.get("key")
                            and not ev.get("answers") and not (ev["username"] and cand["username"])):
                        # Same destination and source lane, so a smaller gap wins,
                        # then a smaller event ID. The heap root is the worst retained.
                        group = (cand["id"], la)
                        heap = nearest.setdefault(group, [])
                        item = (ev["ts"] - cand["ts"], -ev["id"])
                        if len(heap) >= heap_limit:
                            suppressed += 1
                            if item <= heap[0]:
                                continue
                            _, neg_id = heapreplace(heap, item)
                            del pairs[(-neg_id, cand["id"])]
                        else:
                            heappush(heap, item)
                    add(ev, cand, field, value, common)

    by_ip, by_user, assignments = defaultdict(list), defaultdict(list), defaultdict(list)
    by_key = {}
    transport_count = 0
    conn_idx = defaultdict(list)
    stops = defaultdict(list)
    flow_ips, peer_ips, keyed_ips = set(), set(), set()
    request_ips = set()
    peer_lane = None
    mixed_peers = False
    anchors = []
    commands = []
    cloud_users = set()
    ssh = []
    for i, ev in enumerate(events):
        if i % 4096 == 0:
            update("Indexing identifiers", 35 + 10 * i / len(events))
        ip = ev["source_ip"]
        if anchor_cap and anchor_types and ev["event_type"] in anchor_types:
            anchors.append(i)
        # Plain requests and questions only participate in the address
        # index. Keep anchor selection above and all richer records below.
        if (ev["event_type"] in ("dns_query", "http_request") and not ev["username"]
                and not ev.get("dst") and not ev.get("key")):
            if ip and ip not in IGNORE_IPS:
                by_ip[ip].append(ev)
            continue
        if ev["event_type"] == "flow":
            flow_ips.add(ip)
        elif (ev["event_type"] in ("audit_user_cmd", "sudo_command") and len(commands) <= 4096
              and (ev["source_type"], ev["event_type"]) in (("audit", "audit_user_cmd"), ("auth", "sudo_command"))):
            commands.append(ev)
        if ip and ip not in IGNORE_IPS:
            by_ip[ip].append(ev)
        if ev["username"]:
            user = ev["username"].lower()
            if user not in IGNORE_USERS:
                by_user[user].append(ev)
                if ev.get("ssh") and ip and ip not in IGNORE_IPS:
                    ssh.append(ev)
                if ev["source_type"] in ("nova-api", "nova-compute") and ev.get("extra_json"):
                    cloud_users.add(user)
        if ev.get("key"):
            keyed_ips.add(ip)
            # Allocate a group only when there is a second observation.
            transport_count += 1
            key = ev["key"]
            existing = by_key.setdefault(key, ev)
            if existing is not ev:
                if isinstance(existing, list):
                    existing.append(ev)
                else:
                    by_key[key] = [existing, ev]
        if ev.get("dst"):
            peer_ips.add(ip)
            if not mixed_peers:
                stream = lane(ev)
                if peer_lane is None:
                    peer_lane = stream
                elif stream != peer_lane:
                    mixed_peers = True
            if ev["event_type"] in ("dns_query", "http_request"):
                request_ips.add(ip)
        if ev["source_type"] == "pcap" and ev["event_type"] in ("flow", "http_request") and ev.get("dst"):
            conn_idx[(ev["source_ip"], ev["dst"])].append(ev)
        if respect_disconnect and ev["event_type"] == "vpn_disconnect" and ev["source_type"] == "vpn" and ip and ev["username"]:
            stops[ev["username"], ip].append(ev["ts"])
        if ev["event_type"] == "vpn_address_assigned" and ev["extra_json"]:
            try:
                vip = json.loads(ev["extra_json"]).get("vpn_ip")
            except ValueError:
                vip = None
            if vip:
                assignments[vip].append(ev)

    membership_count = transport_count + sum(len(m) for index in (by_ip, by_user) for m in index.values())
    update("Matching identifiers", 45)
    for v, m in by_ip.items():
        count = sum(1 + e.get("folded", 0) for e in m) if len(m) < common_min_events else len(m)
        if weights["source_ip"]:
            link(m, "source_ip", v, count >= common_min_events)
    for v, m in by_user.items():
        if (check and activity_check and per_type_cap and weights["username"] and weights.get("service_action")
                and v in cloud_users):
            # An API read is not a worker lifecycle operation. Keep other log sources
            # separate so that a cloud account cannot absorb unrelated local activity.
            cloud, other = [], []
            for e in m:
                (cloud if e["source_type"] in ("nova-api", "nova-compute") else other).append(e)
            for origin, worker, op in service_pairs(cloud, window_seconds):
                add(origin, worker, "username", v, len(cloud) >= common_min_events)
                add(origin, worker, "service_action", op)
            m = other
        link(m, "username", v, len(m) >= common_min_events)
    unicast = set()
    compare_sensors = observations and per_type_cap and weights["flow_tuple"]
    for key, m in by_key.items():
        if not isinstance(m, list):
            processed += 1
            continue
        label = f"{key[0]} {key[1][0]}:{key[1][1]} <-> {key[2][0]}:{key[2][1]}"
        if compare_sensors and (m[0].get("observation") or any(e.get("observation") for e in m)):
            for a, b in sensor_pairs(m, window_seconds, unicast):
                add(a, b, "flow_tuple", label)
                pairs[a["id"], b["id"]]["sensor_pair"] = a["observation"][0], b["observation"][0]
            if (len(m) == 2 and m[0]["source_type"] == m[1]["source_type"] == "suricata"
                    or len(m) > 2 and all(e["source_type"] == "suricata" for e in m)):
                processed += len(m)
                continue
        if repeats and len(m) >= 3 and repeated_tuple(m, label):
            repeated_keys.add(key)
            processed += len(m)
            continue
        if transport and len(m) >= 4:
            # Two independent co-timed pairs with the same tuple are
            # stronger evidence than a link bridging their timestamps.
            for i in range(1, len(m)):
                if m[i-1]["ts"] == m[i]["ts"]:
                    left, right = lane(m[i-1]), lane(m[i])
                    if left != right:
                        ts = m[i]["ts"]
                        paired_times.setdefault((key, ts), set()).update((left, right))
                        first_pair.setdefault((key, left), ts)
                        first_pair.setdefault((key, right), ts)
        if transport and len(m) == 2:
            a, b = m
            if lane(a) != lane(b) and b["ts"] - a["ts"] <= window_seconds and per_type_cap:
                add(a, b, "flow_tuple", label)
            processed += 2
            continue
        link(m, "flow_tuple", label)

    del by_user, by_key
    conn_keys = {}
    for i, r in enumerate(events if conn_idx else ()):
        if i % 4096 == 0:
            update("Matching DNS answers", 65 + 3 * i / len(events))
        if r["event_type"] != "dns_response" or not r.get("answers") or not r.get("dst"):
            continue
        for ip in set(r["answers"]):
            key = (r["dst"], ip)
            lst = conn_idx.get(key)
            if not lst:
                continue
            if key not in conn_keys:
                conn_keys[key] = [(e["ts"], e["id"]) for e in lst]
            pos = bisect_right(conn_keys[key], (r["ts"], r["id"]))
            taken = set()
            for cand in lst[pos:pos + 8]:
                if cand["ts"] - r["ts"] > dns_answer_window:
                    break
                if lane(cand) not in taken:
                    taken.add(lane(cand))
                    add(r, cand, "dns_answer_ip", ip)

    del conn_idx, conn_keys
    update("Checking VPN assignments", 68)
    for vip, assigned in assignments.items():
        keys = [(e["ts"], e["id"]) for e in assigned]
        deadlines = []
        for assignment in assigned:
            ends = assignment.get("peer_stops") if respect_disconnect else None
            if ends is None:
                ends = stops.get((assignment["username"], assignment["source_ip"]), ())
            pos = bisect_right(ends, assignment["ts"])
            deadlines.append(ends[pos] if pos < len(ends) else float("inf"))
        if names and weights["vpn_peer_ptr"] and weights["vpn_tunnel_ip"]:
            ptr_candidates.extend(zip(assigned, deadlines))
        for j, ev in enumerate(by_ip.get(vip, [])):
            if j % 4096 == 0:
                update("Checking VPN assignments", 68)
            i = bisect_right(keys, (ev["ts"], ev["id"])) - 1
            if (i >= 0 and assigned[i]["id"] != ev["id"] and ev["ts"] < deadlines[i]
                    and ev["ts"] - assigned[i]["ts"] <= tunnel_window_seconds):
                add(assigned[i], ev, "vpn_tunnel_ip", vip)

    # Add stronger evidence after pruning weak address candidates. A folded
    # event may still have its own independently corroborated request.
    for value, stamp in web_candidates:
        for a, b, domain in names.failed_requests(value, stamp, max(17, tie_limit+1)):
            add(a, b, "web_dns_name", domain)
            add(a, b, "source_ip", value, True)
    if ptr_candidates:
        seeds = {}
        for a, b, peer in names.reverse_queries(ptr_candidates, min(30, window_seconds, tunnel_window_seconds)):
            add(a, b, "vpn_peer_ptr", peer)
            seeds.setdefault(a["id"], (a, []))[1].append(b)
    update("Checking timing", 70)
    if anchors and anchor_cap:
        # Look up the next few events per source instead of scanning every
        # same-source event in a dense window. Preserve original insertion order.
        by_source = defaultdict(list)
        # Index only the union of the anchors' actual time windows. Keep
        # subtraction as in the candidate test, including fractional boundaries.
        stop = anchors[0]
        for anchor in anchors:
            stamp = events[anchor]["ts"]
            stop = max(stop, anchor)
            while stop < len(events) and events[stop]["ts"] - stamp <= anchor_window:
                by_source[events[stop]["source_type"]].append(stop)
                stop += 1
        for n, i in enumerate(anchors):
            if n % 1024 == 0:
                update("Checking timing", 70 + 2 * n / len(anchors))
            a = events[i]
            positions = []
            for source, indexes in by_source.items():
                if source != a["source_type"]:
                    pos = bisect_right(indexes, i)
                    positions.extend(indexes[pos:pos+anchor_cap])
            for j in sorted(positions):
                b = events[j]
                if b["ts"] - a["ts"] > anchor_window:
                    break
                pairs.setdefault((a["id"], b["id"]), {"a": a, "b": b, "matched": {}, "common": []})
        del by_source, anchors

    if ssh and check and session_check and weights["username"] and weights.get("ssh_login") and per_type_cap:
        scoped = {e["id"] for e in ssh}
        accepted = {}
        for a, b in unique_logins(ssh, window_seconds):
            accepted[a["id"], b["id"]] = a, b
        for key in list(pairs):
            if key[0] in scoped and key[1] in scoped and key not in accepted:
                del pairs[key]
                filtered += 1
        for a, b in accepted.values():
            audit = a if a["source_type"] == "audit" else b
            proof = ({"session_start": audit["ssh_start"]} if "ssh_start" in audit else
                     {"host_from_tree": True} if audit.get("ssh_tree") else True)
            add(a, b, "ssh_login", proof)

    update("Filtering repeated matches", 72)
    if fan_in_cap:
        groups = defaultdict(list)
        for i, (key, rec) in enumerate(pairs.items()):
            if i % 4096 == 0:
                update("Filtering repeated matches", 72 + 4 * i / len(pairs))
            # A unique start in a port group has no competing incoming
            # address candidates when every record has both endpoints.
            if rec.get("sensor"):
                continue
            if (rec.get("unique_peer") and "source_ip" in rec["matched"]
                    and rec["a"]["source_ip"] in tuple_only):
                continue
            if len(rec["matched"]) == 1 and next(iter(rec["matched"])) in ("source_ip", "username"):
                groups[(rec["b"]["id"], lane(rec["a"]), next(iter(rec["matched"])))].append(key)
        for keys in groups.values():
            if check and len(keys) > 1:
                lead = pairs[keys[0]]
                if lead["common"] == ["source_ip"]:
                    # Keep only reciprocal nearest times on busy addresses.
                    # Equal-time peers remain subject to the usual tie limit.
                    closest = max(pairs[k]["a"]["ts"] for k in keys)
                    for k in keys:
                        if pairs[k]["a"]["ts"] < closest and not pairs[k].get("peer"):
                            pairs[k]["superseded"] = True
            if len(keys) > fan_in_cap:
                keys.sort(key=lambda k: (pairs[k]["b"]["ts"] - pairs[k]["a"]["ts"], k[0]))
                keep = fan_in_cap
                # The event ID is an arbitrary tie-break. Retain the complete nearest
                # address burst only if the entire incoming group fits the budget.
                first = pairs[keys[0]]
                nearest_ts = first["a"]["ts"]
                if (len(keys) <= tie_limit and "source_ip" in first["matched"]
                        and 0 < first["b"]["ts"] - nearest_ts <= 60
                        and {first["a"]["event_type"], first["b"]["event_type"]} == {"dns_query", "http_request"}
                        and first["a"]["source_type"] != first["b"]["source_type"]):
                    while keep < len(keys) and pairs[keys[keep]]["a"]["ts"] == nearest_ts:
                        keep += 1
                    if keep > fan_in_cap:
                        if all(pairs[k]["a"]["event_type"] == first["a"]["event_type"] for k in keys[:keep]):
                            for k in keys[:keep]:
                                pairs[k]["tied"] = keep
                        else:
                            keep = fan_in_cap
                for k in keys[keep:]:
                    del pairs[k]
                    suppressed += 1

        del groups

    # Enrich only after the original address and account limits. Otherwise
    # strengthening a retained link frees a slot for a weaker unrelated one.
    if session_check and zeek_sessions and observations and per_type_cap and weights["transport_session"] and weights["flow_tuple"]:
        zeek_records = [e for e in events if "transport_session" in e]
        for a, b, label in transport_sessions(zeek_records, window_seconds, repeat_cap):
            add(a, b, "transport_session", label)
    if activity_check and dns_context and check and per_type_cap and weights["command_context"]:
        for a, b in command_pairs(dns_context, commands, window_seconds):
            add(a, b, "command_context", "same command context")
            if session_check and weights["command_session"]:
                for left, right, proof in command_sessions(dns_context, a, b, window_seconds):
                    if (left["ts"], left["id"]) > (right["ts"], right["id"]):
                        left, right = right, left
                    if (left["id"], right["id"]) not in pairs:
                        add(left, right, "command_session", ", ".join(map(str, proof)))
    if ptr_candidates:
        if activity_check and weights["vpn_dns_web"] and weights["source_ip"] and weights["web_dns_name"] and respect_disconnect:
            chains = chain_check and session_check and resolution_check and weights["activity_chain"]
            for detail, group, request, series, verified, confirmed, extra in activity_groups(
                    names, seeds, ptr_candidates, by_ip, window_seconds, tunnel_window_seconds, session_check, chains):
                for e in group:
                    add(e, request, "vpn_dns_web", detail["domain"])
                    pairs[e["id"], request["id"]]["activity"] = detail
                if weights["request_series"]:
                    for seq, dns, proof in series:
                        for e in seq:
                            a, b = (e, dns) if (e["ts"], e["id"]) < (dns["ts"], dns["id"]) else (dns, e)
                            add(a, b, "request_series", proof["domain"])
                            pairs[a["id"], b["id"]]["series"] = proof
                if resolution_check and weights["resolved_series"] and weights["request_series"]:
                    for a, b, proof in verified:
                        if (a["ts"], a["id"]) > (b["ts"], b["id"]):
                            a, b = b, a
                        key = a["id"], b["id"]
                        if key in pairs and pairs[key]["matched"]:
                            continue
                        add(a, b, "resolved_series", proof["domain"])
                        pairs[key]["resolution"] = proof
                if resolution_check and weights["confirmed_client"]:
                    for a, b, proof in confirmed:
                        anchor = tuple(sorted((b["id"], proof["lookup"])))
                        if pairs.get(anchor, {}).get("matched", {}).get("web_dns_name") != proof["domain"]:
                            continue
                        key = a["id"], b["id"]
                        if key in pairs:
                            continue
                        add(a, b, "confirmed_client", proof["client"])
                        pairs[key]["client_proof"] = proof
                for a, b, proof in extra:
                    if (a["ts"], a["id"]) > (b["ts"], b["id"]):
                        a, b = b, a
                    key = a["id"], b["id"]
                    if key not in pairs:
                        add(a, b, "activity_chain", detail["domain"])
                        pairs[key]["chain"] = proof
                if stats is not None:
                    stats["activities"].append(detail)
    if (names and activity_check and resolution_check and chain_check and weights.get("request_lookup")
            and not names.start and not names.end and not names.clients and not getattr(names, "restricted", False)):
        for a, b, domain, proof in request_lookups(names, events, window_seconds):
            key = a["id"], b["id"]
            if key not in pairs:
                add(a, b, "request_lookup", domain)
                pairs[key]["lookup"] = proof
    del by_ip, assignments
    results = []
    peer_scores = {}
    address_scores = {}
    for i, ((a_id, b_id), rec) in enumerate(pairs.items()):
        if i % 4096 == 0:
            update("Scoring relationships", 77 + 10 * i / len(pairs))
        if transport and "flow_tuple" in rec["matched"]:
            a, b = rec["a"], rec["b"]
            if not rec.get("sensor_pair") and paired_times and a["ts"] != b["ts"] and set(rec["matched"]) <= {"flow_tuple", "source_ip"}:
                # An intervening observation can belong to the older session.
                # Do not bridge it into a later simultaneous pair on a reused tuple.
                key = a["key"]
                later = paired_times.get((key, b["ts"]), ())
                earlier = first_pair.get((key, lane(a)))
                if (earlier is not None and earlier <= a["ts"] and lane(b) in paired_times[key, earlier]
                        and lane(a) in later and lane(b) in later):
                    filtered += 1
                    continue
            ip = a["source_ip"]
            if ip == b["source_ip"] and ip in tuple_only:
                rec["matched"]["source_ip"] = ip
                if tuple_only[ip]:
                    rec["common"].append("source_ip")
        if check and len(rec["matched"]) == 1 and "source_ip" in rec["matched"]:
            a, b = rec["a"], rec["b"]
            ua, ub = a["username"], b["username"]
            conflict = (ua and ub and ua.lower() != ub.lower()
                        and ua.lower() not in IGNORE_USERS and ub.lower() not in IGNORE_USERS)
            if (conflict or (transport and not rec.get("unique_peer") and a.get("ports") and b.get("ports") and a["ports"] != b["ports"])
                    or (a.get("key") and b.get("key") and a["key"] != b["key"])
                    or rec.get("superseded") or (crowded and not rec.get("peer") and
                    any((e["source_ip"], lane(e), e["ts"]) in crowded for e in (a, b)))):
                filtered += 1
                continue
            if transport and rec.get("peer") and a.get("ports") and a["ports"] == b.get("ports"):
                rec["port_match"] = True
        if (precision_filter and fan_in_cap and rec["common"] == ["source_ip"]
                and len(rec["matched"]) == 1 and not rec.get("peer") and not rec.get("sensor")):
            a, b = rec["a"], rec["b"]
            if (not 0 < b["ts"] - a["ts"] <= 30 or
                    a["event_type"] == "ids_alert" or b["event_type"] == "ids_alert"):
                filtered += 1
                continue
        cached = cache_key = address_key = None
        if (not rec.get("sensor_pair") and repeated_keys and "flow_tuple" in rec["matched"] and len(rec["matched"]) == 2
                and "source_ip" in rec["matched"] and a["key"] in repeated_keys):
            # Exact tuple bursts can reuse the same score and displayed
            # explanation. Include field order because it affects the breakdown.
            dt = b["ts"] - a["ts"]
            cache_key = (a["source_type"], b["source_type"], tuple(rec["matched"].items()),
                         tuple(rec["common"]), round(dt))
            cached = peer_scores.get(cache_key)
        elif rec.get("sensor"):
            dt = b["ts"] - a["ts"]
            cache_key = ("sensor", a["source_type"], b["source_type"], a["source_ip"], rec["sensor"], round(dt))
            cached = peer_scores.get(cache_key)
        elif rec.get("port_match") and not rec.get("tied"):
            # Peer-only explanations show whole seconds. Keep exact elapsed
            # time in each result and stay inside one score interval.
            dt = b["ts"] - a["ts"]
            if dt <= 300:
                cache_key = (a["source_type"], b["source_type"], a["source_ip"], bool(rec["common"]), round(dt))
                cached = peer_scores.get(cache_key)
        elif not rec["matched"]:
            dt = rec["b"]["ts"] - rec["a"]["ts"]
            address_key = (dt, tuple(rec["common"]))
            cached = address_scores.get(address_key)
        elif (len(rec["matched"]) == 1 and "source_ip" in rec["matched"]
              and not rec.get("peer") and not rec.get("sensor") and not rec.get("sensor_pair")):
            # Bursts repeat the same explanation. Keep the exact interval and
            # every displayed distinction, including penalties and ties.
            a, b = rec["a"], rec["b"]
            dt = b["ts"] - a["ts"]
            address_key = (dt, tuple(rec["common"]), a["source_type"], b["source_type"],
                           rec["matched"]["source_ip"], rec.get("tied"))
            cached = address_scores.get(address_key)
        if cached is None:
            score, category, dt, parts = score_parts(rec, weights, penalty)
            if score < min_score:
                continue
            reason = explain_full(rec, parts, score, dt)
            if address_key and len(address_scores) < 2048:
                address_scores[address_key] = score, category, reason
            if cache_key and len(peer_scores) < 1024:
                peer_scores[cache_key] = score, category, reason
        else:
            score, category, reason = cached
        results.append({"a_id": a_id, "b_id": b_id, "category": category, "score": score, "time_diff_seconds": dt,
                        "matched": rec["matched"], "common": sorted(rec["common"]), "reason": reason})
    if stats is not None:
        stats.update(links=len(results), precision_filtered=filtered, suppressed_fan_in=suppressed, common_identifier_links=sum(1 for r in results if r["common"]))
    return results


def evidence_stamp(conn, inv):
    """Imported evidence is immutable. Reimports get new file and event IDs."""
    files = [tuple(r) for r in conn.execute(
        "SELECT id, sha256, source_type, events_parsed FROM evidence_files WHERE investigation_id=? ORDER BY id", (inv,))]
    # Find the maximum case ID in a bounded rowid range when possible. Unary
    # plus keeps SQLite on the rowid range rather than an unordered case index.
    # Two index seeks allow SQLite's fast whole-table count on single-case
    # databases. Check ownership and count in one snapshot. Older cases
    # outside the rowid range still use the exact scoped aggregate.
    latest = conn.execute("""
        WITH recent AS (
            SELECT id FROM events WHERE id > (SELECT MAX(id) FROM events)-1024
              AND +investigation_id=? ORDER BY id DESC LIMIT 1
        )
        SELECT CASE WHEN EXISTS (SELECT 1 FROM events WHERE investigation_id < ?)
                          OR EXISTS (SELECT 1 FROM events WHERE investigation_id > ?)
                    THEN (SELECT COUNT(*) FROM events WHERE investigation_id=?)
                    ELSE (SELECT COUNT(*) FROM events) END, id FROM recent
    """, (inv, inv, inv, inv)).fetchone()
    if latest is None:
        latest = conn.execute("SELECT COUNT(*), MAX(id) FROM events WHERE investigation_id=?", (inv,)).fetchone()
    counts = tuple(latest)
    return hashlib.sha256(json.dumps([files, counts, support_stamp(conn, inv)]).encode()).hexdigest()


def _matched_json(fields):
    # The most frequent saved match is a single flow tuple. Keep the exact
    # legacy JSON representation, including ASCII escaping and spacing.
    if not fields:
        return "{}"
    if len(fields) == 1 and isinstance(fields.get("source_ip"), str):
        return '{"source_ip": ' + json.encoder.encode_basestring_ascii(fields["source_ip"]) + '}'
    if len(fields) == 1 and isinstance(fields.get("flow_tuple"), str):
        return '{"flow_tuple": ' + json.encoder.encode_basestring_ascii(fields["flow_tuple"]) + '}'
    return json.dumps(fields)


def run_correlation(conn, investigation_id, window_seconds=300, start=None, end=None, sources=None, per_type_cap=1,
                    max_relationships=200000, ips=None, fan_in_cap=3, common_min_events=50, *,
                    progress=None, total=None, reuse=False, fresh=False, rules=None):
    def update(stage, percent):
        if progress:
            progress(stage, percent)

    if sources and "openstack" in sources:
        sources = sorted((set(sources)-{"openstack"}) | {"nova-api", "nova-compute"})
    rules = validate_rules({} if rules is None else rules)
    started = time.perf_counter()
    if start and end and start > end:
        raise ValueError("Invalid correlation date range")
    update("Checking previous runs", 2)
    stamp = evidence_stamp(conn, investigation_id)
    use_index = (window_seconds == 300 and not (start or end or ips or sources) and per_type_cap
                 and rules["activity_check"] and rules["precision_filter"] and rules["context_check"])
    use_web = use_index and rules["weights"]["web_activity"] and rules["name_check"]
    web = web_index(conn, investigation_id, stamp) if use_web else None
    use_index = use_index and rules["weights"]["dns_transfer"]
    transfer = transfer_index(conn, investigation_id, stamp) if use_index else None
    options = dict(version=VERSION, window_seconds=window_seconds, start=start, end=end, sources=sources,
                   ips=ips, per_type_cap=per_type_cap, fan_in_cap=fan_in_cap, max_relationships=max_relationships,
                   common_min_events=common_min_events, **rules)
    if use_index or use_web:
        options["command_replay"] = True
        options["extended_activity"] = True
    if web:
        options["web_activity_sha256"] = web[0]
        options["episode_replay"] = True
    if transfer:
        options["inventory_sha256"] = transfer[0]
    reuse = reuse and bool(conn.execute("PRAGMA database_list").fetchone()[2])
    if reuse:
        conn.execute("""CREATE TABLE IF NOT EXISTS correlation_cache (
            signature TEXT PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES correlation_runs(id) ON DELETE CASCADE,
            result TEXT NOT NULL)""")
        # Bump the version whenever a rule, score or explanation changes.
        config = [26, transfer, web, rules, investigation_id, stamp, window_seconds, start, end, sorted(set(sources or [])),
                  per_type_cap, max_relationships, sorted(set(ips or [])), fan_in_cap, common_min_events]
        signature = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()
        if not fresh:
            hit = conn.execute("""SELECT c.result FROM correlation_cache c JOIN correlation_runs r ON r.id=c.run_id
                WHERE c.signature=? AND r.investigation_id=? AND r.relationships=(
                    SELECT COUNT(*) FROM relationships WHERE run_id=r.id)""", (signature, investigation_id)).fetchone()
            if hit:
                update("Reusing completed run", 99)
                return dict(json.loads(hit[0]), reused=True)

    scope_stats = {}

    def load(fold):
        return load_scope(conn, investigation_id, start, end, sources, ips, progress=progress,
                          total=total, compact=True, fold=fold, scope_stats=scope_stats,
                          zeek_sessions=rules["session_check"] and rules["zeek_sessions"],
                          flow_check=rules["flow_check"], context_check=rules["precision_filter"] and rules["context_check"])

    with batch_indexes():
        can_fold = fan_in_cap > 0 and set(rules["anchor_types"]) <= {"vpn_connect", "vpn_address_assigned"}
        events = load(max(rules["anchor_cap"], per_type_cap, fan_in_cap, rules["tie_limit"] + 1) if can_fold else 0)
        # Count rows during loading rather than scanning every materialized event again.
        folded_ips = scope_stats["folded_ips"]
        n = scope_stats["total"]
        # An assignment can add an independent link to every record for that tunnel address.
        if folded_ips:
            for raw in scope_stats["assignments"]:
                try:
                    vip = json.loads(raw).get("vpn_ip")
                except ValueError:
                    continue
                if vip and vip in folded_ips:
                    events = load(0)
                    n = len(events)
                    break
        stats = {}
        rels = correlate(events, window_seconds, per_type_cap, fan_in_cap=fan_in_cap, common_min_events=common_min_events,
                         stats=stats, progress=progress, dns_context=DNSContext(conn, investigation_id, end, sources, ips, start), **rules)
        del events
    if transfer or web:
        proofs = json.loads(transfer[1]) if transfer else []
        if web:
            proofs.extend(item for item in json.loads(web[1]) if "query" in item)
        pending = {p["query"] for p in proofs}
        existing = {(r["a_id"], r["b_id"]) for r in rels
                    if r["a_id"] in pending or r["b_id"] in pending}
        for proof in proofs:
            endpoints = [dict(id=i, ts=datetime.fromisoformat(t).timestamp(), source_type=s)
                         for i, t, s in conn.execute("""SELECT id,timestamp,source_type FROM events
                         WHERE investigation_id=? AND id IN (?,?) ORDER BY timestamp,id""",
                         (investigation_id, proof["query"], proof.get("request") or proof.get("service")))]
            if len(endpoints) != 2:
                raise ValueError("Missing indexed DNS activity evidence")
            a, b = endpoints
            if (a["id"], b["id"]) in existing:
                continue
            field = "web_activity" if "request" in proof else "dns_transfer"
            rec = dict(a=a, b=b, common=[], matched={field: proof})
            score, category, dt, parts = score_parts(rec, rules["weights"], rules["penalty"])
            if score >= rules["min_score"] and dt <= 30:
                rels.append(dict(a_id=a["id"], b_id=b["id"], category=category, score=score,
                                 time_diff_seconds=dt, matched=rec["matched"], common=[],
                                 reason=explain_full(rec, parts, score, dt)))
    update("Preparing relationships", 87)
    truncated = len(rels) > max_relationships
    if truncated:
        # Retain older selections ahead of optional activity summaries.
        rels.sort(key=lambda r: ("web_activity" in r["matched"], "dns_transfer" in r["matched"], "request_lookup" in r["matched"], -r["score"], r["a_id"]))
        del rels[max_relationships:]
    update("Saving relationships", 88)
    try:
        cur = conn.execute("INSERT INTO correlation_runs (investigation_id, window_seconds, scope_start, scope_end, "
                           "events_in_scope, relationships) VALUES (?,?,?,?,?,?)",
                           (investigation_id, window_seconds, start, end, n, len(rels)))
        run_id = cur.lastrowid
        if use_web and web != web_index(conn, investigation_id, stamp):
            raise ValueError("Web activity inventory changed during correlation")
        if use_index and transfer != transfer_index(conn, investigation_id, stamp):
            raise ValueError("DNS activity inventory changed during correlation")
        if stamp != evidence_stamp(conn, investigation_id):
            raise ValueError("Evidence changed during correlation. Run again with the updated evidence.")
        for pos in range(0, len(rels), 1000):
            update("Saving relationships", 88 + 10 * pos / len(rels))
            conn.executemany("INSERT INTO relationships (run_id, investigation_id, event_a_id, event_b_id, category, "
                             "score, time_diff_seconds, matched_json, reason) VALUES (?,?,?,?,?,?,?,?,?)",
                             ((run_id, investigation_id, r["a_id"], r["b_id"], r["category"], r["score"],
                               r["time_diff_seconds"], _matched_json(r["matched"]), r["reason"])
                              for r in rels[pos:pos + 1000]))
        result = {"run_id": run_id, "events_in_scope": n, "relationships": len(rels), "truncated": truncated,
                  "precision_filtered": stats["precision_filtered"],
                  "activities": stats["activities"], "bursts": stats["bursts"], "burst_count": stats["burst_count"], "burst_events": stats["burst_events"],
                  "suppressed_fan_in": stats["suppressed_fan_in"], "common_identifier_links": stats["common_identifier_links"]}
        if reuse:
            conn.execute("INSERT OR REPLACE INTO correlation_cache VALUES (?,?,?)",
                         (signature, run_id, json.dumps(result)))
        conn.execute("""CREATE TABLE IF NOT EXISTS run_provenance(
            run_id INTEGER PRIMARY KEY REFERENCES correlation_runs(id) ON DELETE CASCADE,
            evidence_stamp TEXT NOT NULL, options TEXT NOT NULL, summary TEXT NOT NULL, seconds REAL NOT NULL)""")
        conn.execute("INSERT INTO run_provenance VALUES(?,?,?,?,?)",
                     (run_id, stamp, json.dumps(options), json.dumps(result), time.perf_counter() - started))
        update("Committing run", 99)
        from database.db import checkpoint
        checkpoint(conn)
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise


def fetch_relationships(conn, run_id):
    out = []
    for r in conn.execute("SELECT * FROM relationships WHERE run_id = ? ORDER BY id", (run_id,)):
        d = dict(r)
        d["matched"] = json.loads(d.pop("matched_json"))
        out.append(d)
    return out


def list_runs(conn, investigation_id):
    return [dict(r) for r in conn.execute("SELECT * FROM correlation_runs WHERE investigation_id = ? ORDER BY id DESC", (investigation_id,))]


def latest_run_id(conn, investigation_id):
    return conn.execute("SELECT MAX(id) AS m FROM correlation_runs WHERE investigation_id = ?", (investigation_id,)).fetchone()["m"]


DEFAULT_RULES = dict(anchor_types=["vpn_connect"], weights=WEIGHTS, penalty=COMMON_PENALTY, min_score=0, dns_answer_window=60,
                     tunnel_window_seconds=3600, pcap_host_window=10, anchor_window=60, anchor_cap=5,
                     tie_limit=16, respect_disconnect=1, precision_filter=1, context_check=1, transport_check=1, repeat_cap=16, sensor_check=1, flow_check=1, name_check=1, activity_check=1, resolution_check=1, session_check=1, chain_check=1, zeek_sessions=0)


def validate_rules(overrides):
    if not isinstance(overrides, dict) or overrides.keys() - DEFAULT_RULES.keys():
        raise ValueError("Unknown correlation option")
    weights = overrides.get("weights", {})
    if not isinstance(weights, dict) or weights.keys() - WEIGHTS.keys():
        raise ValueError("Unknown identifier")
    rules = {**DEFAULT_RULES, **overrides, "weights": {**WEIGHTS, **weights}}
    for name, value in [*rules.items(), *rules["weights"].items()]:
        if name == "anchor_types":
            if not isinstance(value, list) or len(value) > 20 or any(
                    not isinstance(k, str) or not k or len(k) > 80 for k in value):
                raise ValueError("Use a list of up to 20 timing anchor event types")
            continue
        if name == "weights":
            continue
        limit = 86400 if "window" in name else 100
        if name in ("respect_disconnect", "precision_filter", "context_check", "transport_check", "sensor_check", "flow_check", "name_check", "activity_check", "resolution_check", "session_check", "chain_check", "zeek_sessions"):
            limit = 1
        if type(value) is not int or not 0 <= value <= limit:
            raise ValueError(f"{name} must be an integer between 0 and {limit}")
    return rules
