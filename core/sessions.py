"""Conservative, case-local lifecycle grouping. Never infer ownership from an IP alone."""
from datetime import datetime

from orjson import loads
from core.batch_gc import batch_indexes


@batch_indexes()
def sessions(c, inv, limit=20000):
    rows = c.execute("""
        SELECT id,timestamp,source_type,event_type,host,evidence_file_id,username,source_ip,extra_json
        FROM events WHERE investigation_id=? AND source_type IN ('vpn','audit','evtx')
        AND event_type IN ('vpn_connect','vpn_address_assigned','vpn_disconnect','login_success','logout')
        ORDER BY timestamp,id LIMIT ?""", (inv, limit+1))
    active, leases, items = {}, {}, []
    rows.row_factory = None
    seen, early, ties = {}, {}, []
    # A value of None disqualifies the entire host/account, including earlier ties.
    streams = {}
    truncated = False

    def close(key, state):
        entry = active.pop(key)
        entry["state"] = state
        if entry["address"]:
            leases.pop((key[1], entry["address"]), None)

    for index, row in enumerate(rows):
        if index == limit:
            truncated = True
            break
        eid, stamp, source, kind, node, fid, user, peer, raw = row
        extra = loads(raw) if raw else {}
        if source == "audit" and extra.get("audit_type") == "USER_AUTH":
            continue  # successful credential check alone is not a session
        host = node or ("file", fid)
        ident = peer if source == "vpn" else extra.get("session_id")
        event = {"id": eid, "time": stamp, "kind": kind}
        new = {"source": source, "host": node, "user": user, "identifier": ident,
               "address": None, "state": "missing start", "events": [event]}
        if source == "evtx":
            # Keep Windows session IDs local to their host and account. Collect
            # ties until the entire scope has been checked for competing events.
            domain, mode = extra.get("domain"), extra.get("logon_type")
            context = (domain, mode)
            account = host, user
            stream = streams.get(account, ())
            if ident and user:
                scope = host, ident
                seen[scope] = seen.get(scope, 0) + 1
                key = (source, host, user, ident, context)
                if kind == "logout":
                    if key not in active:
                        early[key] = new
                elif early and kind == "login_success":
                    prior = early.get(key)
                    if prior and prior["events"][0]["time"] == stamp:
                        ties.append((scope, new, prior, False))
            if stream is not None:
                # Keep each account in one recorder/domain. Reject the whole
                # stream on incomplete scopes or any known logoff identifier.
                if (mode != "3" or not user or not node or not domain or not fid
                        or node in ("-", "localhost") or domain == "-" or user == "-"
                        or (stream and (stream[0] != fid or stream[1] != domain))
                        or (kind == "logout" and ident)
                        or (kind != "logout" and (kind != "login_success" or not ident or
                            ident in ("-", "0x0", "0x3e7", "0x3e5", "0x3e4")))):
                    streams[account] = None
                elif not stream:
                    streams[account] = (fid, domain, [new]) if ident else None
                else:
                    stream[2].append(new)
        else:
            key = (source, host, user, ident)
        if not user or not ident:
            new["state"] = "insufficient identifiers"
            items.append(new)
            continue
        if kind in ("vpn_connect", "login_success"):
            if key in active:
                close(key, "repeated start")
            new["state"] = "open"
            active[key] = new
            items.append(new)
        elif kind == "vpn_address_assigned":
            address = extra.get("vpn_ip")
            if not address:
                items.append(new)
                continue
            previous = leases.get((host, address))
            if previous and previous != key:
                close(previous, "address reassigned")
            if key in active and active[key]["address"] not in (None, address):
                close(key, "address changed")
            if key not in active:
                active[key] = new
                items.append(new)
            else:
                active[key]["events"].append(event)
            active[key]["address"] = address
            leases[host, address] = key
        elif key in active:
            entry = active[key]
            entry["events"].append(event)
            state = "paired" if entry["state"] == "open" else "missing start"
            if entry["events"][0]["time"] == event["time"]:
                state = "same timestamp"
            close(key, state)
        else:
            items.append(new)
    if not truncated:
        cohorts, pending = {}, []
        for (host, account), stream in streams.items():
            if not stream or len(stream[2]) % 2:
                continue
            boundaries = stream[2]
            # A multi-session tick can balance without an identifiable
            # pairing. Never assign its ends. Only isolated ticks are eligible.
            candidates = []
            # Permit a short delay only across two isolated timestamps. A
            # second start or a tied boundary invalidates the delayed stream.
            begin = balance = 0
            delayed = False
            checks = []
            for index, item in enumerate(boundaries):
                ident = item["identifier"]
                if ident and seen[host, ident] != 1:
                    break
                balance += 1 if ident else -1
                if balance < 0:
                    break
                if (index+1 < len(boundaries) and item["events"][0]["time"] ==
                        boundaries[index+1]["events"][0]["time"]):
                    continue
                if balance:
                    if index != begin or balance != 1 or index+1 == len(boundaries):
                        break
                    delayed = True
                    continue
                if delayed and index != begin+1:
                    break
                if index == begin+1:
                    first = boundaries[begin]
                    if delayed:
                        if ident:
                            break
                        start = first["events"][0]
                        end = item["events"][0]
                        try:
                            at = datetime.fromisoformat(start["time"])
                            gap = (datetime.fromisoformat(end["time"]) - at).total_seconds()
                        except (ValueError, TypeError):
                            break
                        if not 0 < gap <= 20 or start["id"] >= end["id"]:
                            break
                        # UTC timestamps are stored in normalized ISO format.
                        block = (stream[0], host, stream[1], at.date(), at.hour, at.minute//5)
                        checks.append((block, round(gap), gap > 15))
                        delayed = False
                    candidates.append(((host, first["identifier"]), first, item, True))
                begin = index+1
            else:
                if not checks:
                    ties.extend(candidates)
                    continue
                # Only complete streams may lend support. Cap each bin since
                # one account can contribute at most one vote to a duration.
                for block, duration, _ in checks:
                    bucket = cohorts.setdefault((block, duration), set())
                    if len(bucket) < 11:
                        bucket.add(account)
                pending.append((account, checks, candidates))
        for account, checks, candidates in pending:
            for block, duration, extended in checks:
                exact = cohorts.get((block, duration), ())
                if len(exact) - (account in exact) >= 10:
                    continue
                if extended:
                    break
                if len(exact) - (account in exact) >= 5:
                    continue
                peers = set()
                for seconds in (duration-1, duration, duration+1):
                    peers.update(cohorts.get((block, seconds), ()))
                peers.discard(account)
                if len(peers) >= 5:
                    continue
                # A wider tolerance needs twice as many independent accounts.
                # Above 15 seconds only the exact rounded duration qualifies.
                peers.update(cohorts.get((block, duration-2), ()))
                peers.update(cohorts.get((block, duration+2), ()))
                peers.discard(account)
                if len(peers) < 10:
                    break
            else:
                ties.extend(candidates)
    if ties and not truncated:
        joined = set()
        for scope, first, last, inferred in ties:
            if (len(first["events"]) != 1 or len(last["events"]) != 1
                    or seen[scope] != (1 if inferred else 2)):
                continue
            first["events"].append(last["events"][0])
            first["state"] = "possible end · missing ID" if inferred else "same timestamp"
            joined.add(last["events"][0]["id"])
        items = [s for s in items if s["events"][0]["id"] not in joined]
    return items, truncated
