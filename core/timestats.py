"""One timestamp-statistics service. Every figure names its scope. Stored timestamps are never changed.
Three timezone situations are kept apart: an offset stated in the log text, an epoch value (UTC by the definition of the
format, no assumption), and no timezone at all (UTC assumed)."""
ASSUMPTION = ("'Without timezone' counts logs that state no timezone. NetCause stores them as UTC and flags them. UTC is an assumption, "
              "so their order against other sources is uncertain. Epoch timestamps (packet captures) need no assumption.")
EPOCH_SOURCES = ("pcap","zeek","audit")
_SEL = ("source_type AS s, COUNT(*) AS n, COALESCE(SUM(tz_assumed = 0), 0) AS ok, "
        "COALESCE(SUM(tz_assumed = 0 AND source_type IN ('pcap','zeek','audit')), 0) AS ep")


def timestamp_stats(conn, inv, start=None, end=None, event_ids=None, label=None):
    by, lines = {}, None
    if event_ids is not None:
        ids = list(event_ids)
        for i in range(0, len(ids), 400):
            chunk = ids[i:i + 400]
            for r in conn.execute(f"SELECT {_SEL} FROM events WHERE investigation_id = ? AND id IN ({','.join('?' * len(chunk))}) GROUP BY s", [inv] + chunk):
                d = by.setdefault(r["s"], {"events": 0, "with_timezone": 0, "inherent_utc": 0})
                d["events"] += r["n"]; d["with_timezone"] += r["ok"]; d["inherent_utc"] += r["ep"]
        default = f"{len(ids)} selected events"
    else:
        sql, p = f"SELECT {_SEL} FROM events WHERE investigation_id = ?", [inv]
        if start:
            sql, p = sql + " AND timestamp >= ?", p + [start]
        if end:
            sql, p = sql + " AND timestamp <= ?", p + [end]
        for r in conn.execute(sql + " GROUP BY s", p):
            by[r["s"]] = {"events": r["n"], "with_timezone": r["ok"], "inherent_utc": r["ep"]}
        default = "all stored events" if not (start or end) else "events in the selected window"
        lines = conn.execute("SELECT COALESCE(SUM(lines_unrecognized), 0) FROM evidence_files WHERE investigation_id = ?", (inv,)).fetchone()[0]
        from core.support import file_totals
        lines -= sum(file_totals(conn, inv).values())
    total = with_tz = inh = 0
    for d in by.values():
        total += d["events"]; with_tz += d["with_timezone"]; inh += d["inherent_utc"]
        d["without_timezone"] = d["events"] - d["with_timezone"]
    return {"scope": label or default, "total": total, "with_timezone": with_tz, "explicit_offset": with_tz - inh,
            "inherent_utc": inh, "without_timezone": total - with_tz, "normalized": total, "invalid_or_unparseable": 0,
            "lines_not_parsed": lines, "by_source": by, "assumption": ASSUMPTION,
            "note": "A line whose timestamp cannot be parsed is rejected at import, so no stored event has an invalid timestamp. "
                    "Rejected lines are counted in 'lines not parsed'. The importer does not record which had a bad timestamp and which "
                    "were skipped on purpose (noise, unsupported record types)."}
