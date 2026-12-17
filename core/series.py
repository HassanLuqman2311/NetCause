"""Read-only expansion of a saved DNS association. No label access."""
from datetime import datetime
import hashlib
import json

from orjson import loads as decode

from core.transfers import _boundaries, _match, index


def sequences(c, inv, rid, query=None):
    from core.correlation import evidence_stamp

    run = c.execute("""SELECT p.evidence_stamp,p.options FROM run_provenance p
        JOIN correlation_runs r ON r.id=p.run_id WHERE r.investigation_id=? AND r.id=?""",
                    (inv, rid)).fetchone()
    if not run:
        raise ValueError("Missing case or run provenance")
    digest = json.loads(run[1]).get("inventory_sha256")
    if not digest:
        return []
    current = index(c, inv, run[0])
    if not current or current[0] != digest or evidence_stamp(c, inv) != run[0]:
        raise ValueError("Evidence or inventory changed. Reindex and run correlation again.")
    proofs = json.loads(current[1])
    if not proofs:
        return []
    saved = {}
    for a, b, raw in c.execute("""SELECT event_a_id,event_b_id,json_extract(matched_json,'$.dns_transfer')
            FROM relationships WHERE investigation_id=? AND run_id=?
            AND json_type(matched_json,'$.dns_transfer')='object'""", (inv, rid)):
        proof = json.loads(raw)
        if {a, b} != {proof["query"], proof["service"]} or proof not in proofs:
            raise ValueError("Invalid transfer endpoints")
        if query is None or proof["query"] == query:
            saved[proof["query"]] = proof
    if not saved:
        return []
    boundaries = {start: group for group in _boundaries(c, inv).values() for _, start, _ in group}
    return [_expand(c, inv, p, boundaries.get(p["service"], [])) for p in saved.values()]


def _expand(c, inv, proof, boundaries):
    fid = proof["file"]
    anchor = c.execute("""SELECT source_ip,extra_json FROM events WHERE investigation_id=?
            AND evidence_file_id=? AND id=? AND event_type='dns_query'""",
                       (inv, fid, proof["query"])).fetchone()
    if not anchor:
        raise ValueError("Missing DNS anchor")
    anchor_labels = json.loads(anchor[1])["domain"].rsplit(".", 2)
    if len(anchor_labels) != 3:
        raise ValueError("Invalid DNS anchor")
    suffix = "." + ".".join(anchor_labels[-2:])
    until = c.execute("""SELECT MAX(timestamp) FROM events WHERE investigation_id=? AND evidence_file_id=?
                        AND source_type='dns' AND event_type='dns_query'""", (inv, fid)).fetchone()[0]
    rows = []
    # Match the DNS recorder scope of the inventory and the end-of-recording check.
    # This also lets SQLite stream the DNS time index without scanning every source.
    events = c.execute("""SELECT id,timestamp,source_line,extra_json FROM events
            WHERE investigation_id=? AND source_type='dns' AND source_ip=?
            AND evidence_file_id=? AND event_type='dns_query'
            ORDER BY timestamp,id""", (inv, anchor[0], fid))
    events.row_factory = None
    for eid, stamp, line, raw in events:
        try:
            data = decode(raw)
        except ValueError:
            data = json.loads(raw)  # Older evidence may contain non-standard JSON constants.
        name = data.get("domain") or ""
        if data.get("qtype") not in ("A", "AAAA") or not name.endswith(suffix):
            continue
        # Resolver logs often repeat a second across many consecutive rows.
        t = rows[-1][0] if rows and rows[-1][-1] == stamp else datetime.fromisoformat(stamp).timestamp()
        if rows and t-rows[-1][0] > 60:
            if rows[0][1] == proof["first"]:
                break
            rows.clear()
        rows.append((t, eid, line, len(name) >= 128, hashlib.sha256(name.encode()).digest(), stamp))
    if not rows or _match(c, rows, fid, boundaries, proof["snapshot"],
                          datetime.fromisoformat(until).timestamp()) != proof:
        raise ValueError("The recorded DNS sequence could not be reproduced")
    result = [(t, eid, stamp, "DNS query", line) for t, eid, line, _, _, stamp in rows]
    for eid, stamp, kind, line in c.execute("""SELECT id,timestamp,event_type,source_line FROM events
            WHERE investigation_id=? AND id IN (?,?)""", (inv, proof["service"], proof["stop"])):
        result.append((datetime.fromisoformat(stamp).timestamp(), eid, stamp, kind.replace("_", " "), line))
    return sorted(result)


def reconstruction_groups(c, inv, run):
    from core.web_activity import membership
    from core.command_sessions import stages

    groups = sequences(c, inv, run)
    groups.extend(membership(c, inv, run))
    for switch, command in stages(c, inv, run):
        groups.extend((set(switch), set(command)))
    return groups
