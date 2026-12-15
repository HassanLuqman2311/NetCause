from database.search import indexed
import math
from datetime import datetime, timedelta
"""Timeline queries: filtering, relationship links and event drill-down."""
import json

EVENT_COLS = ("id, timestamp, tz_assumed, source_type, event_type, source_ip, destination_ip, "
              "username, host, description, source_file, source_line")


def _where(investigation_id, ips=None, usernames=None, sources=None, event_types=None,
           start=None, end=None, text=None, linked_run=None, use_index=False):
    where, params = ["investigation_id = ?"], [investigation_id]

    def in_clause(col, values):
        where.append(f"{col} IN ({','.join('?' * len(values))})")
        params.extend(values)

    if ips:
        marks = ",".join("?" * len(ips))
        where.append(f"(source_ip IN ({marks}) OR destination_ip IN ({marks}))")
        params.extend(ips)
        params.extend(ips)
    if usernames:
        in_clause("username", usernames)
    if sources:
        in_clause("source_type", sources)
    if event_types:
        in_clause("event_type", event_types)
    if start:
        where.append("timestamp >= ?")
        params.append(start)
    if end:
        where.append("timestamp <= ?")
        params.append(end)
    if text:
        where.append("id IN (SELECT rowid FROM event_search WHERE description LIKE ?)"
                     if use_index else "description LIKE ?")
        params.append(f"%{text}%")
    if linked_run:
        where.append("id IN (SELECT event_a_id FROM relationships WHERE run_id = ? "
                     "UNION ALL SELECT event_b_id FROM relationships WHERE run_id = ?)")
        params.extend([linked_run, linked_run])
    return " AND ".join(where), params


def count_events(conn, investigation_id, **filters):
    where, params = _where(investigation_id, use_index=indexed(conn, filters.get("text")), **filters)
    return conn.execute(f"SELECT COUNT(*) AS n FROM events WHERE {where}", params).fetchone()["n"]


def query_events(conn, investigation_id, limit=500, offset=0, **filters):
    where, params = _where(investigation_id, use_index=indexed(conn, filters.get("text")), **filters)
    sql = f"SELECT {EVENT_COLS} FROM events WHERE {where} ORDER BY timestamp, id LIMIT ? OFFSET ?"
    return [dict(r) for r in conn.execute(sql, params + [limit, offset])]


def attach_links(conn, events, run_id):
    for ev in events:
        ev["links"] = []
    if not run_id or not events:
        return events
    by_id = {e["id"]: e for e in events}
    ids = list(by_id)
    seen = set()
    for i in range(0, len(ids), 400):
        chunk = ids[i:i + 400]
        marks = ",".join("?" * len(chunk))
        rows = conn.execute(
            "SELECT id, event_a_id, event_b_id, category, score, time_diff_seconds, reason "
            f"FROM relationships WHERE run_id = ? AND (event_a_id IN ({marks}) OR event_b_id IN ({marks}))",
            [run_id] + chunk + chunk).fetchall()
        for r in rows:
            if r["id"] in seen:
                continue
            seen.add(r["id"])
            for this_id, other_id, direction in ((r["event_a_id"], r["event_b_id"], "next"),
                                                 (r["event_b_id"], r["event_a_id"], "previous")):
                if this_id in by_id:
                    by_id[this_id]["links"].append({
                        "other_id": other_id, "direction": direction, "category": r["category"],
                        "score": r["score"], "time_diff_seconds": r["time_diff_seconds"],
                        "reason": r["reason"],
                    })
    return events


def build_timeline(conn, investigation_id, run_id=None, limit=500, offset=0, **filters):
    events = query_events(conn, investigation_id, limit=limit, offset=offset, **filters)
    return attach_links(conn, events, run_id)


def get_event(conn, event_id):
    row = conn.execute(
        "SELECT e.*, f.sha256 AS file_sha256, f.filename AS filename "
        "FROM events e JOIN evidence_files f ON f.id = e.evidence_file_id WHERE e.id = ?",
        (event_id,)).fetchone()
    if not row:
        return None
    ev = dict(row)
    ev["extra"] = json.loads(ev.pop("extra_json")) if ev.get("extra_json") else {}
    return ev


def get_event_links(conn, event_id, run_id, limit=-1):
    if not run_id:
        return []
    rows = conn.execute(
        "SELECT r.id, r.event_a_id, r.event_b_id, r.category, r.score, r.time_diff_seconds, r.reason, "
        "ea.timestamp AS a_ts, ea.source_type AS a_src, ea.description AS a_desc, "
        "eb.timestamp AS b_ts, eb.source_type AS b_src, eb.description AS b_desc "
        "FROM relationships r JOIN events ea ON ea.id = r.event_a_id JOIN events eb ON eb.id = r.event_b_id "
        "WHERE r.run_id = ? AND (r.event_a_id = ? OR r.event_b_id = ?) ORDER BY r.score DESC, r.id LIMIT ?",
        (run_id, event_id, event_id, limit)).fetchall()
    links = []
    for r in rows:
        if r["event_a_id"] == event_id:
            other = (r["event_b_id"], r["b_ts"], r["b_src"], r["b_desc"], "next")
        else:
            other = (r["event_a_id"], r["a_ts"], r["a_src"], r["a_desc"], "previous")
        links.append({"other_id": other[0], "timestamp": other[1], "source_type": other[2],
                      "description": other[3], "direction": other[4], "category": r["category"],
                      "score": r["score"], "time_diff_seconds": r["time_diff_seconds"],
                      "reason": r["reason"]})
    return links


def timezone_note(events, scope="events shown on this page"):
    assumed = sum(1 for e in events if e.get("tz_assumed"))
    if not assumed:
        return None
    return (f"{assumed} of the {len(events)} {scope} come from logs without a timezone, so UTC was assumed. This count covers only "
            "those events. The whole-investigation figure is on the Overview page and in the report's timestamp statistics.")
def previous_event_gap(conn, event_id):
    """Seconds between this event and the previous parsed event in the same file (negative = earlier)."""
    row = conn.execute(
        "SELECT e.timestamp AS t, (SELECT p.timestamp FROM events p WHERE p.evidence_file_id = e.evidence_file_id "
        "AND p.source_line < e.source_line ORDER BY p.source_line DESC LIMIT 1) AS prev "
        "FROM events e WHERE e.id = ?", (event_id,)).fetchone()
    if not row or not row["prev"]:
        return None
    return (datetime.fromisoformat(row["t"]) - datetime.fromisoformat(row["prev"])).total_seconds()


def annotate_order(conn, events):
    for e in events:
        gap = previous_event_gap(conn, e["id"])
        e["order_gap"] = gap
        e["order_anomaly"] = gap is not None and gap < 0
    return events


def activity_buckets(conn, investigation_id, scale="linear", **filters):
    """Stacked event counts per time bucket for the filtered scope. Returns None when nothing matches."""
    where, params = _where(investigation_id, use_index=indexed(conn, filters.get("text")), **filters)
    span = conn.execute(f"SELECT MIN(timestamp) AS a, MAX(timestamp) AS b FROM events WHERE {where}", params).fetchone()
    if not span["a"]:
        return None
    secs = (datetime.fromisoformat(span["b"]) - datetime.fromisoformat(span["a"])).total_seconds()
    if secs <= 200:
        n, fmt, step, unit = 19, "%Y-%m-%dT%H:%M:%S", timedelta(seconds=1), "second"
    elif secs <= 12000:
        n, fmt, step, unit = 16, "%Y-%m-%dT%H:%M", timedelta(minutes=1), "minute"
    elif secs <= 720000:
        n, fmt, step, unit = 13, "%Y-%m-%dT%H", timedelta(hours=1), "hour"
    else:
        n, fmt, step, unit = 10, "%Y-%m-%d", timedelta(days=1), "day"
    data = {}
    for r in conn.execute(f"SELECT substr(timestamp, 1, {n}) AS k, source_type, COUNT(*) AS c FROM events "
                          f"WHERE {where} GROUP BY k, source_type ORDER BY k", params):
        data.setdefault(r["k"], {})[r["source_type"]] = r["c"]
    keys = sorted(data)
    first = datetime.strptime(keys[0], fmt)
    last = datetime.strptime(keys[-1], fmt)
    if (last - first) / step <= 400:
        keys, cur = [], first
        while cur <= last:
            keys.append(cur.strftime(fmt))
            cur += step
    totals = {k: sum(data.get(k, {}).values()) for k in keys}
    top = max(totals.values())
    out_fmt = "%Y-%m-%d %H:%M:%S"
    bars = []
    for k in keys:
        t = totals[k]
        start = datetime.strptime(k, fmt)
        h = 0 if not t else max(3, round((math.log1p(t) / math.log1p(top) if scale == "log" else t / top) * 100))
        bars.append({
            "label": start.strftime(out_fmt), "total": t, "pct": h,
            "start": start.strftime(out_fmt), "end": (start + step).strftime(out_fmt),
            "parts": [{"source": s, "n": c, "share": round(c / t * 100, 1)} for s, c in sorted(data.get(k, {}).items())],
        })
    return {"unit": unit, "bars": bars, "first": span["a"], "last": span["b"], "max": top,
            "sources": sorted({s for v in data.values() for s in v})}
