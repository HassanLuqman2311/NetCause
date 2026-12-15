"""Remove one imported evidence file's DERIVED records from an investigation. Files on disk are never touched.

  python -m tools.remove_evidence --investigation FOX-01 --filename lab6-infostealer-case.pcap           (dry run)
  python -m tools.remove_evidence --investigation FOX-01 --filename lab6-infostealer-case.pcap --apply   (backs up first)
"""
import argparse
import sqlite3
from database.backups import backup

from core.config import DEFAULT_DB_PATH
from database import db

LOG_SQL = """CREATE TABLE IF NOT EXISTS evidence_removals (
    id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id INTEGER, filename TEXT, path TEXT, sha256 TEXT,
    source_type TEXT, events_removed INTEGER, relationships_removed INTEGER, reason TEXT,
    removed_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')))"""


def remove_file(conn, inv, filename=None, source=None, apply=False, reason=""):
    if not filename and not source:
        raise ValueError("give a filename or a source")
    sql, p = "SELECT id, filename, path, sha256, source_type FROM evidence_files WHERE investigation_id = ?", [inv]
    if filename:
        sql, p = sql + " AND filename = ?", p + [filename]
    if source:
        sql, p = sql + " AND source_type = ?", p + [source]
    files = [dict(r) for r in conn.execute(sql, p)]
    ids = [f["id"] for f in files]
    marks = ",".join("?" * len(ids)) or "NULL"
    n_ev = conn.execute(f"SELECT COUNT(*) FROM events WHERE evidence_file_id IN ({marks})", ids).fetchone()[0]
    n_rel = conn.execute(
        f"SELECT COUNT(*) FROM relationships WHERE event_a_id IN (SELECT id FROM events WHERE evidence_file_id IN ({marks})) "
        f"OR event_b_id IN (SELECT id FROM events WHERE evidence_file_id IN ({marks}))", ids + ids).fetchone()[0]
    result = {"files": files, "events": n_ev, "relationships": n_rel, "applied": False}
    if not apply or not files:
        return result
    conn.execute(LOG_SQL)
    for f in files:
        from core.cases import record
        record(conn, inv, "removal", file=f["id"], filename=f["filename"], sha256=f["sha256"],
               reason=reason, authorized_by=__import__("getpass").getuser(), events=n_ev, relationships=n_rel)
        cnt = conn.execute("SELECT COUNT(*) FROM events WHERE evidence_file_id = ?", (f["id"],)).fetchone()[0]
        conn.execute("INSERT INTO evidence_removals (investigation_id, filename, path, sha256, source_type, events_removed, "
                     "relationships_removed, reason) VALUES (?,?,?,?,?,?,?,?)",
                     (inv, f["filename"], f["path"], f["sha256"], f["source_type"], cnt, n_rel, reason))
    conn.execute(f"DELETE FROM evidence_files WHERE id IN ({marks})", ids)    # cascades to events, relationships, labels
    try:
        conn.execute("DELETE FROM temporal_anomalies WHERE event2_id IS NOT NULL AND event2_id NOT IN (SELECT id FROM events)")
    except sqlite3.OperationalError:
        pass
    conn.commit()
    result["applied"] = True
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH))
    ap.add_argument("--investigation", required=True)
    ap.add_argument("--filename")
    ap.add_argument("--source")
    ap.add_argument("--reason", default="imported into the wrong investigation")
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()
    conn = db.connect(a.db)
    row = conn.execute("SELECT id FROM investigations WHERE name = ?", (a.investigation,)).fetchone()
    if not row:
        raise SystemExit("Investigation not found")
    if a.apply:
        print("Backup written:", backup(a.db))
    r = remove_file(conn, row["id"], a.filename, a.source, a.apply, a.reason)
    for f in r["files"]:
        print(f"  {f['filename']} [{f['source_type']}] sha256 {f['sha256'][:16]}...")
    print(f"{r['events']} events and {r['relationships']} relationships {'removed' if r['applied'] else 'would be removed (dry run, use --apply)'}.")
    print("Correlation and integrity runs made before this stay as history. Re-run them.")


if __name__ == "__main__":
    main()
