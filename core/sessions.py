"""Conservative, case-local lifecycle grouping. Never infer ownership from an IP alone."""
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
    counts, seen, early, starts, ties = {}, {}, {}, {}, []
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
        key = (source, host, user, ident)
        event = {"id": eid, "time": stamp, "kind": kind}
        new = {"source": source, "host": node, "user": user, "identifier": ident,
               "address": None, "state": "missing start", "events": [event]}
        if source == "evtx":
            # Keep Windows session IDs local to their host and account. Collect
            # ties until the entire scope has been checked for competing events.
            domain, mode = extra.get("domain"), extra.get("logon_type")
            context = (domain, mode)
            account = host, user
            counts[account] = counts.get(account, 0) + 1
            if ident and user:
                scope = host, ident
                seen[scope] = seen.get(scope, 0) + 1
                key = (source, host, user, ident, context)
                if kind == "logout" and key not in active:
                    early[key] = new
                elif kind == "login_success":
                    if key in early and early[key]["events"][0]["time"] == stamp:
                        ties.append((scope, new, early[key], False))
                    if (counts[account] == 1 and node and domain and mode == "3"
                            and node not in ("-", "localhost") and domain != "-"
                            and ident not in ("0x0", "0x3e7", "0x3e5", "0x3e4")):
                        starts[account] = (new, fid, domain)
            elif (not ident and kind == "logout" and counts[account] == 2
                  and account in starts and mode == "3"):
                first, file_id, recorded_domain = starts[account]
                if (fid == file_id and domain == recorded_domain
                        and first["events"][0]["time"] == stamp):
                    ties.append(((host, first["identifier"]), first, new, True))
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
    if ties and not truncated:
        joined = set()
        for scope, first, last, inferred in ties:
            if (len(first["events"]) != 1 or len(last["events"]) != 1
                    or seen[scope] != (1 if inferred else 2)):
                continue
            if inferred and counts[first["host"], first["user"]] != 2:
                continue
            first["events"].append(last["events"][0])
            first["state"] = "possible end · missing ID" if inferred else "same timestamp"
            joined.add(last["events"][0]["id"])
        items = [s for s in items if s["events"][0]["id"] not in joined]
    return items, truncated
