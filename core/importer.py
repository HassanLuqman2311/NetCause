"""Import one evidence file: hash it, detect its type, parse it, store events."""
from pathlib import Path

from core.config import DEFAULT_SYSLOG_YEAR
from core.integrity import sha256_file
from core.support import Collector
from database import db
from parsers import PARSERS, detect_source_type


def import_evidence_file(conn, investigation_id, path, source_type=None,
                         year=DEFAULT_SYSLOG_YEAR, batch_size=5000, expected_sha=None):
    """Returns a dict whose 'status' is one of:
    imported, skipped_duplicate, unsupported, empty, error."""
    path = Path(path)
    result = {"status": None, "path": str(path)}

    if path.stat().st_size == 0:
        result["status"] = "empty"
        return result

    sha = sha256_file(path)
    if expected_sha and sha != expected_sha:
        raise ValueError("Upload changed since submission. Review before importing.")
    result["sha256"] = sha
    if db.file_already_imported(conn, investigation_id, sha):
        result["status"] = "skipped_duplicate"
        return result

    if source_type is None:
        source_type = detect_source_type(path, year)
    if source_type is None:
        result["status"] = "unsupported"
        return result

    parser = PARSERS[source_type](year=year)
    try:
        file_id = db.register_file(conn, investigation_id, path, sha, path.stat().st_size, source_type)
        sink = None
        if source_type in ("dns", "suricata"):
            sink = Collector(conn, file_id, source_type, year, sha)
            parser.supplement = sink.accept
        batch = []
        for event in parser.parse_file(path):
            batch.append(event)
            if len(batch) >= batch_size:
                db.insert_events(conn, investigation_id, file_id, batch)
                batch = []
        if batch:
            db.insert_events(conn, investigation_id, file_id, batch)
        if sink:
            sink.finish()
            result["supplemental"] = dict(sink.counts)
        db.update_file_stats(conn, file_id, parser.stats)
        from core.cases import record
        if sha256_file(path) != sha:
            raise ValueError("File changed during import")
        record(conn, investigation_id, "import", file=file_id, filename=path.name,
               size=path.stat().st_size, sha256=sha, source=source_type, parser=type(parser).__name__,
               year=year, events=parser.stats["parsed"],
               **{key: value for key, value in parser.stats.items() if key.startswith(("tcp_", "evtx_"))})
        from database.db import checkpoint
        checkpoint(conn)
        conn.commit()
    except Exception as exc:
        conn.rollback()
        result.update(status="error", error=f"{type(exc).__name__}: {exc}")
        return result

    result.update(
        status="imported",
        source_type=source_type,
        lines=parser.stats["lines"],
        events=parser.stats["parsed"],
        lines_unrecognized=parser.stats["unrecognized"],
        unrecognized_samples=list(parser.unrecognized_samples),
    )
    return result
