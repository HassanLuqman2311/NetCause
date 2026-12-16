"""Bounded, traceable investigation of stored links. No inferred edges."""
import json
from datetime import datetime
from core.ordering import classify_sequence

STAGES = {"vpn_connect": "Authentication", "vpn_address_assigned": "Network access",
          "dns_query": "Name resolution", "dns_response": "Name resolution",
          "http_request": "Resource access", "http_response": "Resource response", "flow": "Network flow",
          "alert": "Detection", "ids_alert": "Detection", "login_success": "Authentication", "vpn_disconnect": "Session termination", "ssh_success": "Authentication"}


def describe(c, inv, run):
    row = c.execute("SELECT * FROM correlation_runs WHERE investigation_id=? AND id=?", (inv, run)).fetchone()
    if not row:
        raise ValueError("Unknown run")
    result = dict(row)
    result["categories"] = dict(c.execute(
        "SELECT category,count(*) FROM relationships WHERE investigation_id=? AND run_id=? GROUP BY category",
        (inv, run)))
    result["remaining"] = sum(result["categories"].values())
    if c.execute("SELECT 1 FROM sqlite_master WHERE name='run_provenance'").fetchone():
        meta = c.execute("SELECT * FROM run_provenance WHERE run_id=?", (run,)).fetchone()
        if meta:
            result.update(seconds=round(meta["seconds"], 3), stamp=meta["evidence_stamp"],
                          options=json.loads(meta["options"]), summary=json.loads(meta["summary"]))
    return result


def event(c, inv, eid):
    row = c.execute("""SELECT e.id,e.timestamp,e.source_type,e.event_type,e.source_ip,e.destination_ip,
        e.username,e.host,e.tz_assumed,e.description,e.source_line,f.filename,f.sha256 FROM events e
        JOIN evidence_files f ON f.id=e.evidence_file_id AND f.investigation_id=e.investigation_id
        WHERE e.id=? AND e.investigation_id=?""", (eid, inv)).fetchone()
    if not row:
        raise ValueError("Unknown event")
    return dict(row, stage=STAGES.get(row["event_type"], row["event_type"]))


def compare_events(c, inv, run, a, b):
    meta = describe(c, inv, run)
    x, y = sorted([event(c, inv, a), event(c, inv, b)], key=lambda e: (e["timestamp"], e["id"]))
    link = c.execute("""SELECT reason FROM relationships WHERE run_id=? AND investigation_id=?
                        AND event_a_id=? AND event_b_id=?""", (run, inv, x["id"], y["id"])).fetchone()
    if link:
        return [link[0]]
    notes = ["No direct link survives in this run."]
    options = meta.get("options", {})
    for ev in (x, y):
        if ((meta["scope_start"] and ev["timestamp"] < meta["scope_start"]) or
                (meta["scope_end"] and ev["timestamp"] > meta["scope_end"]) or
                (options.get("sources") and ev["source_type"] not in options["sources"])):
            notes.append(f"Event {ev['id']} falls outside the run filters.")
    delta = (datetime.fromisoformat(y["timestamp"]) - datetime.fromisoformat(x["timestamp"])).total_seconds()
    if delta > meta["window_seconds"]:
        notes.append(f"The {delta:g}s gap exceeds the general window. Special rules have separate windows.")
    if x["source_type"] == y["source_type"] != "pcap":
        notes.append("General identifier matching requires different source lanes.")
    if not any(x[k] and x[k].lower() == (y[k] or "").lower() for k in ("source_ip", "username")):
        notes.append("No shared source IP or account is visible.")
    if x["tz_assumed"] or y["tz_assumed"]:
        notes.append("At least one timezone was assumed.")
    notes.append("Rule limits, missing records or later removal may affect results. Exact rejection was not recorded.")
    return notes


def chain(c, inv, run, seed=None, hops=8, threshold=0):
    meta = describe(c, inv, run)
    if not 1 <= hops <= 30:
        raise ValueError("Choose 1 to 30 hops")
    if seed is None:
        row = c.execute("""SELECT event_a_id FROM relationships WHERE run_id=? AND investigation_id=? AND score>=?
                         ORDER BY score DESC,id LIMIT 1""", (run, inv, threshold)).fetchone()
        if not row:
            return dict(run=meta, events=[], links=[], ordering={"pairs":[]})
        seed = row[0]
    events, links = [event(c, inv, seed)], []
    for _ in range(hops):
        if events[-1]["event_type"] in ("vpn_disconnect", "logout"):
            break
        row = c.execute("""SELECT * FROM relationships WHERE run_id=? AND investigation_id=?
            AND event_a_id=? AND score>=? ORDER BY score DESC,time_diff_seconds,event_b_id LIMIT 1""",
                        (run, inv, events[-1]["id"], threshold)).fetchone()
        if not row or any(e["id"] == row["event_b_id"] for e in events):
            break
        events.append(event(c, inv, row["event_b_id"]))
        links.append(dict(row))
    order = classify_sequence(c, inv, [e["id"] for e in events])
    return dict(run=meta, events=events, links=links, ordering=order)


def component(c, inv, run, seed, threshold=0, page=1):
    """Paginate the connected component of saved links. Never infer new edges."""
    from collections import defaultdict

    if page < 1 or threshold < 0:
        raise ValueError("Invalid page or threshold")
    meta = describe(c, inv, run)
    event(c, inv, seed)
    # Bound memory on unusually large custom runs. Reject partial results.
    if meta["remaining"] > 200_000:
        raise ValueError("Run exceeds the timeline review limit of 200,000 saved relationships")
    neighbors = defaultdict(list)
    for a, b in c.execute("""SELECT event_a_id,event_b_id FROM relationships
            WHERE investigation_id=? AND run_id=? AND score>=?""", (inv, run, threshold)):
        neighbors[a].append(b)
        neighbors[b].append(a)
    seen, pending = {seed}, [seed]
    edges = 0
    while pending:
        current = pending.pop()
        edges += len(neighbors[current])
        for other in neighbors[current]:
            if other not in seen:
                seen.add(other)
                pending.append(other)
    if (page-1)*100 >= len(seen):
        raise ValueError("No such page")
    # Use scoped joins, including for historical runs with deleted evidence.
    rows = c.execute("""SELECT e.id,e.timestamp,e.source_type,e.event_type,e.source_line,e.tz_assumed,
            e.evidence_file_id FROM json_each(?) j CROSS JOIN events e ON e.id=j.value
            WHERE e.investigation_id=? ORDER BY e.timestamp,e.id LIMIT 100 OFFSET ?""",
                     (json.dumps(list(seen)), inv, (page-1)*100))
    items = [dict(row, degree=len(neighbors[row["id"]]), peers=sorted(neighbors[row["id"]])[:5])
             for row in rows]
    if len(items) != min(100, len(seen)-(page-1)*100):
        raise ValueError("Missing events in this run")
    return dict(items=items, count=len(seen), links=edges//2, page=page, seed=seed, threshold=threshold,
                run=run, incomplete=meta["remaining"] != meta["relationships"] or
                bool((meta.get("summary") or {}).get("truncated")))
