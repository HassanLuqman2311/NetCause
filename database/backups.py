"""Single-file, checksummed SQLite snapshots. Restores always create a new file."""
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from core.integrity import sha256_file
from database.health import read_only


def _validate(conn):
    if conn.execute("PRAGMA quick_check").fetchall()[0][0] != "ok":
        raise ValueError("SQLite structural check failed")
    required = {"investigations", "evidence_files", "events", "correlation_runs", "relationships"}
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not required <= tables:
        raise ValueError("Missing required NetCause tables")


def _reserve(path):
    if any(Path(str(path) + ext).exists() for ext in ("-wal", "-shm", "-journal")):
        raise FileExistsError("Destination has SQLite sidecar files")
    path.touch(exist_ok=False)


def backup(source):
    source = Path(source).resolve(strict=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    target = source.with_name(f"{source.name}.bak-{stamp}-{uuid4().hex[:10]}")
    _reserve(target)
    try:
        with closing(read_only(source)) as src, closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
            dst.execute("PRAGMA journal_mode=DELETE")
            _validate(dst)
        with Path(str(target) + ".sha256").open("x", encoding="ascii") as fh:
            fh.write(sha256_file(target) + "\n")
    except Exception:
        target.unlink(missing_ok=True)
        raise
    return target


def restore(snapshot, destination):
    source = Path(snapshot).resolve(strict=True)
    target = Path(destination).resolve()
    expected = Path(str(source) + ".sha256").read_text(encoding="ascii").strip()
    if sha256_file(source) != expected:
        raise ValueError("Backup checksum mismatch")
    _reserve(target)
    try:
        shutil.copyfile(source, target)
        if sha256_file(target) != expected:
            raise ValueError("Restored file checksum mismatch")
        with closing(read_only(target)) as conn:
            _validate(conn)
    except Exception:
        target.unlink(missing_ok=True)
        raise
    return target
