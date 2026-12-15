"""Build graph data (nodes and edges) from a correlation run."""
import json

COLORS = {"direct_identifier": "#c0392b", "multi_field": "#e67e22", "single_field": "#7f8c8d",
          "temporal_association": "#2980b9"}
SHORT = {"direct_identifier": "direct", "multi_field": "multi", "single_field": "single",
         "temporal_association": "time"}
LABELS = {"direct_identifier": "Direct identifier match", "multi_field": "Multi-field correlation",
          "single_field": "Single-field correlation", "temporal_association": "Temporal association"}


def build_graph(conn, investigation_id, run_id, min_score=0, categories=None, ip=None, max_relationships=150, focus=None):
    sql = ("SELECT r.id, r.event_a_id, r.event_b_id, r.category, r.score, r.time_diff_seconds, "
           "r.matched_json, r.reason FROM relationships r ")
    where, params = ["r.run_id = ?", "r.investigation_id = ?", "r.score >= ?"], [run_id, investigation_id, min_score]
    if focus is not None:
        where.append("(r.event_a_id=? OR r.event_b_id=?)")
        params.extend((focus, focus))
    if categories:
        where.append(f"r.category IN ({','.join('?' * len(categories))})")
        params.extend(categories)
    if ip:
        sql += "JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
        where.append("(ea.source_ip = ? OR eb.source_ip = ?)")
        params.extend([ip, ip])
    sql += "WHERE " + " AND ".join(where) + " ORDER BY r.score DESC, r.id LIMIT ?"
    params.append(max_relationships)
    rels = conn.execute(sql, params).fetchall()

    if not rels:
        return {"nodes": [], "edges": [], "stats": {"relationships": 0, "events": 0}}

    ids = sorted({r["event_a_id"] for r in rels} | {r["event_b_id"] for r in rels})
    events = {}
    for i in range(0, len(ids), 400):
        chunk = ids[i:i + 400]
        marks = ",".join("?" * len(chunk))
        for r in conn.execute(
                "SELECT id, timestamp, tz_assumed, source_type, event_type, source_ip, username, host, "
                f"description, raw_evidence, source_file, source_line FROM events WHERE investigation_id=? AND id IN ({marks})", [investigation_id, *chunk]):
            events[r["id"]] = dict(r)

    if len(events) != len(ids):
        raise ValueError("Graph contains invalid investigation references")
    nodes, edges, seen = [], [], set()

    def add_node(node):
        if node["id"] not in seen:
            seen.add(node["id"])
            nodes.append(node)

    for ev_id, ev in events.items():
        add_node({
            "id": f"e{ev_id}", "kind": "event", "shape": "box", "group": ev["source_type"],
            "label": f"{ev['timestamp'][11:19]} {ev['event_type']}",
            "details": {
                "event_id": ev_id, "timestamp_utc": ev["timestamp"],
                "timezone_assumed": bool(ev["tz_assumed"]), "source": ev["source_type"],
                "event_type": ev["event_type"], "source_ip": ev["source_ip"], "username": ev["username"],
                "host": ev["host"], "description": ev["description"],
                "evidence": f"{ev['source_file']} line {ev['source_line']}",
                "raw_evidence": ev["raw_evidence"],
            },
        })
        for kind, value in (("ip", ev["source_ip"]), ("user", ev["username"])):
            if not value:
                continue
            node_id = f"{kind}:{value}"
            add_node({"id": node_id, "kind": kind, "group": kind, "label": value,
                      "details": {"type": "IP address" if kind == "ip" else "Account", "value": value}})
            edges.append({"id": f"x{ev_id}-{kind}", "from": f"e{ev_id}", "to": node_id, "kind": "involves",
                          "dashes": True, "arrows": {"to": {"enabled": False}},
                          "color": {"color": "#bbbbbb"}})

    for r in rels:
        cat = r["category"]
        edges.append({
            "id": f"r{r['id']}", "from": f"e{r['event_a_id']}", "to": f"e{r['event_b_id']}",
            "kind": "correlation", "category": cat, "arrows": "to",
            "label": f"{SHORT.get(cat, cat)} {r['score']}", "width": 1 + r["score"] / 30,
            "color": {"color": COLORS.get(cat, "#7f8c8d")},
            "details": {
                "relationship": LABELS.get(cat, cat), "score": r["score"],
                "time_difference_seconds": round(r["time_diff_seconds"]),
                "matched_fields": json.loads(r["matched_json"]), "reason": r["reason"],
                "note": "The score ranks relationships for investigation. It is not a probability of causality.",
            },
        })
    return {"nodes": nodes, "edges": edges,
            "stats": {"relationships": len(rels), "events": len(events)}}
