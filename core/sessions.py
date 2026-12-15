"""Conservative, case-local lifecycle grouping. Never infer ownership from an IP alone."""
import json


def sessions(c, inv, limit=20000):
    rows = c.execute("""
        SELECT id,timestamp,source_type,event_type,host,evidence_file_id,username,source_ip,extra_json
        FROM events WHERE investigation_id=? AND source_type IN ('vpn','audit','evtx')
        AND event_type IN ('vpn_connect','vpn_address_assigned','vpn_disconnect','login_success','logout')
        ORDER BY timestamp,id LIMIT ?""", (inv, limit+1))
    active, leases, items = {}, {}, []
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
        source, kind = row["source_type"], row["event_type"]
        extra = json.loads(row["extra_json"] or "{}")
        if source == "audit" and extra.get("audit_type") == "USER_AUTH":
            continue  # successful credential check alone is not a session
        host = row["host"] or ("file", row["evidence_file_id"])
        user = row["username"]
        ident = row["source_ip"] if source == "vpn" else extra.get("session_id")
        key = (source, host, user, ident)
        event = dict(id=row["id"], time=row["timestamp"], kind=kind)
        new = dict(source=source, host=row["host"], user=user, identifier=ident,
                   address=None, state="missing start", events=[event])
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
    return items, truncated
