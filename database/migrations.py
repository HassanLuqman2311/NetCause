"""Explicit versioned maintenance for existing databases. Never fabricate lost run metadata."""
import sqlite3
from contextlib import closing
from pathlib import Path

from database.backups import backup
from database.health import inspect

VERSION = 1
COLUMNS = ("id", "run_id", "investigation_id", "event_a_id", "event_b_id", "category",
           "score", "time_diff_seconds", "matched_json", "reason")
ORPHAN = "NOT EXISTS (SELECT 1 FROM correlation_runs c WHERE c.id=r.run_id)"


def create_history(conn):
    # Historical copies deliberately have no live foreign keys or cascade rules.
    conn.execute("""CREATE TABLE archived_relationships (
        id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, investigation_id INTEGER NOT NULL,
        event_a_id INTEGER NOT NULL, event_b_id INTEGER NOT NULL, category TEXT NOT NULL,
        score INTEGER NOT NULL, time_diff_seconds REAL NOT NULL, matched_json TEXT NOT NULL,
        reason TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY, applied_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
        action TEXT NOT NULL, archived_rows INTEGER NOT NULL, backup_name TEXT)""")


def _record(conn, action, count, snapshot):
    conn.execute("INSERT INTO schema_migrations(version,action,archived_rows,backup_name) VALUES(?,?,?,?)",
                 (VERSION, action, count, snapshot.name if snapshot else None))
    conn.execute(f"PRAGMA user_version={VERSION}")


def initialize_empty(conn):
    create_history(conn)
    _record(conn, "New database", 0, None)


def _archive(conn, expected):
    cols = ", ".join(COLUMNS)
    conn.execute(f"INSERT INTO archived_relationships ({cols}) SELECT {cols} FROM relationships r WHERE {ORPHAN}")
    if conn.execute("SELECT count(*) FROM archived_relationships").fetchone()[0] != expected:
        raise ValueError("Archive row count changed")
    same = " AND ".join(f"a.{key} IS r.{key}" for key in COLUMNS)
    matched = conn.execute(f"""SELECT COUNT(*) FROM archived_relationships a
                            JOIN relationships r ON r.id=a.id WHERE {same} AND {ORPHAN}""").fetchone()[0]
    if matched != expected:
        raise ValueError("Archive content mismatch")
    moved = conn.execute(f"""DELETE FROM relationships AS r
                           WHERE id IN (SELECT id FROM archived_relationships) AND {ORPHAN}""").rowcount
    if moved != expected:
        raise ValueError("Unexpected number of active links moved")


def migrate(path, *, expected_orphans):
    """One atomic migration. Hold the writer reservation through backup and checks."""
    path = Path(path).resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, timeout=30)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA mmap_size=1073741824")
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == VERSION:
                return dict(version=version, changed=False)
            if version != 0:
                raise ValueError(f"Unsupported schema version {version}")
            if tuple(r["name"] for r in conn.execute("PRAGMA table_info(relationships)")) != COLUMNS:
                raise ValueError("Unexpected relationship schema")
            before = inspect(conn)
            n = sum(group["n"] for group in before["missing_runs"])
            if n != expected_orphans:
                raise ValueError(f"Expected {expected_orphans} unlinked relationships, found {n}")
            if (before["quick_check"] != ["ok"] or before["event_file_mismatches"] or
                    before["relationship_mismatches"] or any(
                        r["child"] != "relationships" or r["parent"] != "correlation_runs"
                        for r in before["foreign_keys"])):
                raise ValueError("Other database inconsistencies need review before migration")
            snapshot = backup(path)
            create_history(conn)
            _archive(conn, n)
            _record(conn, "Archived links without parent runs", n, snapshot)
            after = inspect(conn)
            totals = dict(before["totals"])
            totals["relationships"] -= n
            if not after["active_ok"] or after["totals"] != totals or after["archived"] != before["missing_runs"]:
                raise ValueError("Migration checks failed")
            return dict(version=VERSION, changed=True, archived_rows=n, backup=str(snapshot), health=after)
