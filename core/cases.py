"""Append-only application audit. Operator names are self-reported."""
import json
from pathlib import Path

from core.config import VERSION
from core.integrity import sha256_file
from core.missing_context import _resolve_path, _relocated


def ensure(c):
    c.execute("""CREATE TABLE IF NOT EXISTS case_details(
        investigation_id INTEGER PRIMARY KEY REFERENCES investigations(id), details TEXT NOT NULL)""")
    c.execute("""CREATE TABLE IF NOT EXISTS custody(id INTEGER PRIMARY KEY, investigation_id INTEGER NOT NULL
        REFERENCES investigations(id), created TEXT DEFAULT CURRENT_TIMESTAMP, activity TEXT NOT NULL,
        actor TEXT NOT NULL, detail TEXT NOT NULL)""")
    for op in ("UPDATE", "DELETE"):
        c.execute(f"""CREATE TRIGGER IF NOT EXISTS custody_no_{op} BEFORE {op} ON custody
                     BEGIN SELECT RAISE(ABORT,'Custody history is append-only'); END""")


def details(c, inv):
    ensure(c)
    row = c.execute("SELECT details FROM case_details WHERE investigation_id=?", (inv,)).fetchone()
    return json.loads(row[0]) if row else {}


def record(c, inv, activity, **detail):
    actor = details(c, inv).get("investigator") or "Unspecified"
    c.execute("INSERT INTO custody(investigation_id,activity,actor,detail) VALUES(?,?,?,?)",
              (inv, activity, actor, json.dumps(dict(detail, version=VERSION), sort_keys=True)))


def inventory(c, inv):
    return [dict(r) for r in c.execute("SELECT * FROM evidence_files WHERE investigation_id=? ORDER BY id", (inv,))]


def verify(c, inv, progress=lambda *args: None):
    files = inventory(c, inv)
    results = []
    for i, f in enumerate(files):
        progress("Verifying " + f["filename"], 5 + 90*i/len(files))
        resolved = None
        try:
            resolved = _resolve_path(f["path"])
            if resolved is None:
                raise FileNotFoundError()
            digest = sha256_file(resolved)
            state = "verified" if digest == f["sha256"] else "mismatch"
            if _relocated(f["path"], resolved):
                state = "verified relocated copy" if state == "verified" else "candidate mismatch"
        except FileNotFoundError:
            digest, state = None, "missing"
        except OSError:
            digest, state = None, "unreadable"
        results.append(dict(file=f["id"], expected=f["sha256"], observed=digest, state=state,
                            checked_path=str(resolved) if resolved else None))
    progress("Recording checks", 99)
    with c:
        for item in results:
            record(c, inv, "verification", **item)
        from database.db import checkpoint
        checkpoint(c)
    return f"{sum(r['state'].startswith('verified') for r in results)} of {len(files)} verified. See custody history."


def relocate(c, inv, file_id, destination):
    row = c.execute("SELECT * FROM evidence_files WHERE id=? AND investigation_id=?", (file_id, inv)).fetchone()
    path = Path(destination).resolve(strict=True)
    if not row or not path.is_file() or sha256_file(path) != row["sha256"]:
        raise ValueError("Evidence reference or checksum mismatch")
    with c:
        if c.execute("UPDATE evidence_files SET path=? WHERE id=? AND investigation_id=? AND path=?",
                     (str(path), file_id, inv, row["path"])).rowcount != 1:
            raise ValueError("Evidence location changed")
        record(c, inv, "relocation", file=file_id, previous=row["path"], current=str(path), sha256=row["sha256"])
