"""SQLite storage for investigations, evidence files and normalized events."""
import json
import sqlite3
from pathlib import Path

from core.config import CACHE_KB, DEFAULT_DB_PATH

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


class _FileCounts:
    """Keep one counter per file in the current source/event group."""
    def __init__(self):
        self.counts = {}

    def step(self, fid):
        if fid is not None:
            self.counts[fid] = self.counts.get(fid, 0) + 1

    def finalize(self):
        return json.dumps(self.counts)


class WorkerConnection(sqlite3.Connection):
    """A worker may register a final write inside the same result transaction."""
    before_commit = None


def checkpoint(conn):
    callback = getattr(conn, "before_commit", None)
    if callback:
        callback(conn)


def connect(db_path=DEFAULT_DB_PATH, *, factory=sqlite3.Connection):
    conn = sqlite3.connect(str(db_path), timeout=30, check_same_thread=False, factory=factory)
    conn.row_factory = sqlite3.Row
    conn.create_aggregate("netcause_file_counts", 1, _FileCounts)
    conn.execute("PRAGMA foreign_keys = ON")
    if str(db_path) != ":memory:":
        try:
            conn.execute("PRAGMA journal_mode = WAL")       # readers do not block the writer
        except sqlite3.DatabaseError:
            pass
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(f"PRAGMA cache_size = -{CACHE_KB}")
        conn.execute("PRAGMA mmap_size = 1073741824")
        conn.execute("PRAGMA temp_store = MEMORY")
    return conn


def init_db(conn):
    from database.migrations import VERSION, initialize_empty

    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > VERSION:
        raise ValueError(f"Unsupported NetCause schema version {version}")
    empty = not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' LIMIT 1").fetchone()
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    # Existing version-zero cases require an explicit, backed-up migration.
    if empty:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("PRAGMA user_version").fetchone()[0] == 0:
                initialize_empty(conn)
    conn.commit()


def get_or_create_investigation(conn, name):
    row = conn.execute("SELECT id FROM investigations WHERE name = ?", (name,)).fetchone()
    if row:
        return row["id"]
    cur = conn.execute("INSERT INTO investigations (name) VALUES (?)", (name,))
    conn.commit()
    return cur.lastrowid


def file_already_imported(conn, investigation_id, sha256):
    row = conn.execute(
        "SELECT 1 FROM evidence_files WHERE investigation_id = ? AND sha256 = ?",
        (investigation_id, sha256),
    ).fetchone()
    return row is not None


def register_file(conn, investigation_id, path, sha256, size_bytes, source_type):
    """Does not commit. The importer commits once the whole file is stored."""
    cur = conn.execute(
        "INSERT INTO evidence_files (investigation_id, path, filename, sha256, size_bytes, source_type) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (investigation_id, str(path), Path(path).name, sha256, size_bytes, source_type),
    )
    return cur.lastrowid


def update_file_stats(conn, file_id, stats):
    conn.execute(
        "UPDATE evidence_files SET lines_total = ?, events_parsed = ?, lines_unrecognized = ? WHERE id = ?",
        (stats["lines"], stats["parsed"], stats["unrecognized"], file_id),
    )


def insert_events(conn, investigation_id, file_id, events):
    if not conn.execute("SELECT 1 FROM evidence_files WHERE id=? AND investigation_id=?",
                        (file_id, investigation_id)).fetchone():
        raise ValueError("Evidence does not belong to this investigation")
    rows = [
        (
            investigation_id,
            file_id,
            e.timestamp.isoformat(timespec="milliseconds"),
            int(e.tz_assumed),
            e.source_type,
            e.event_type,
            e.source_ip,
            e.destination_ip,
            e.username,
            e.host,
            e.description,
            e.raw_evidence,
            e.source_file,
            e.source_line,
            json.dumps(e.extra) if e.extra else None,
        )
        for e in events
    ]
    conn.executemany(
        "INSERT OR IGNORE INTO events (investigation_id, evidence_file_id, timestamp, tz_assumed, source_type, "
        "event_type, source_ip, destination_ip, username, host, description, raw_evidence, source_file, "
        "source_line, extra_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )


def count_events_by_source(conn, investigation_id):
    return conn.execute(
        "SELECT source_type, COUNT(*) AS n FROM events WHERE investigation_id = ? "
        "GROUP BY source_type ORDER BY n DESC",
        (investigation_id,),
    ).fetchall()


def list_evidence_files(conn, investigation_id):
    return conn.execute(
        "SELECT id, filename, source_type, sha256, size_bytes, lines_total, events_parsed, lines_unrecognized "
        "FROM evidence_files WHERE investigation_id = ? ORDER BY id",
        (investigation_id,),
    ).fetchall()


def fetch_events(conn, investigation_id, source_type=None, limit=None):
    """Returns a list of dicts, ordered by time. No pandas needed."""
    query = "SELECT * FROM events WHERE investigation_id = ?"
    params = [investigation_id]
    if source_type:
        query += " AND source_type = ?"
        params.append(source_type)
    query += " ORDER BY timestamp, id"
    if limit:
        query += " LIMIT ?"
        params.append(limit)
    return [dict(r) for r in conn.execute(query, params).fetchall()]
