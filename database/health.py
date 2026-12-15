"""Read-only checks. Historical run metadata is reported independently of active links."""
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def read_only(path):
    conn = sqlite3.connect(Path(path).resolve(strict=True).as_uri() + "?mode=ro", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA mmap_size=1073741824")
    conn.execute("PRAGMA query_only=ON")
    return conn


def inspect(conn):
    """Caller supplies one consistent transaction for all checks."""
    def rows(sql):
        return [dict(r) for r in conn.execute(sql)]

    def number(sql):
        return conn.execute(sql).fetchone()[0]

    checks = [r[0] for r in conn.execute("PRAGMA quick_check")]
    violations = rows('SELECT "table" AS child, parent, fkid, COUNT(*) AS n FROM pragma_foreign_key_check '
                      'GROUP BY 1,2,3 ORDER BY 1,2,3')
    orphans = rows("""SELECT r.investigation_id, r.run_id, count(*) AS n FROM relationships r
        LEFT JOIN correlation_runs c ON c.id=r.run_id WHERE c.id IS NULL
        GROUP BY r.investigation_id,r.run_id ORDER BY 1,2""")
    archived = []
    if number("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='archived_relationships'"):
        archived = rows("""SELECT investigation_id,run_id,count(*) AS n FROM archived_relationships
                           GROUP BY investigation_id,run_id ORDER BY 1,2""")
    cross_links = number("""SELECT count(*) FROM relationships r
        JOIN events a ON a.id=r.event_a_id JOIN events b ON b.id=r.event_b_id
        LEFT JOIN correlation_runs c ON c.id=r.run_id
        WHERE r.investigation_id<>a.investigation_id OR r.investigation_id<>b.investigation_id
            OR r.investigation_id<>c.investigation_id""")
    cross_files = number("""SELECT count(*) FROM events e JOIN evidence_files f ON f.id=e.evidence_file_id
                            WHERE e.investigation_id<>f.investigation_id""")
    history = rows("""WITH counts AS (
        SELECT id,investigation_id,scope_start,scope_end,relationships AS recorded,
        (SELECT COUNT(*) FROM relationships WHERE run_id=c.id) AS remaining FROM correlation_runs c)
        SELECT * FROM counts WHERE recorded<>remaining OR scope_start>scope_end ORDER BY id""")
    return dict(checked_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                schema_version=number("PRAGMA user_version"), quick_check=checks,
                foreign_keys=violations, missing_runs=orphans, archived=archived,
                event_file_mismatches=cross_files, relationship_mismatches=cross_links, historical_runs=history,
                totals={t: number(f"SELECT COUNT(*) FROM {t}") for t in
                        ("investigations", "evidence_files", "events", "correlation_runs", "relationships")},
                active_ok=checks == ["ok"] and not (violations or cross_links or cross_files or orphans))


def check(path):
    with closing(read_only(path)) as conn:
        conn.execute("BEGIN")
        return inspect(conn)
