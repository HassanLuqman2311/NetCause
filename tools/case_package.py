"""Export one case to a new directory, or restore a trusted package into a fresh directory."""
import argparse
import json
import shutil
from contextlib import closing
from pathlib import Path

from core import cases
from core.config import PROJECT_ROOT, database_path
from core.integrity import sha256_file
from database import db
from database.health import check

TABLES = ("investigations", "case_details", "custody", "evidence_files", "events", "event_labels",
          "correlation_runs", "run_provenance", "relationships", "archived_relationships", "integrity_runs",
          "temporal_anomalies", "clock_offsets", "time_experiments", "visibility_experiments",
          "missing_experiments", "evidence_removals", "workspace", "hypotheses")
FILTERS = dict(investigations="id=?", event_labels="event_id IN (SELECT id FROM src.events WHERE investigation_id=?)",
               run_provenance="run_id IN (SELECT id FROM src.correlation_runs WHERE investigation_id=?)",
               clock_offsets="run_id IN (SELECT id FROM src.integrity_runs WHERE investigation_id=?)")


def export(source, inv, folder):
    source = Path(source).resolve(strict=True)
    folder = Path(folder).resolve()
    folder.mkdir()
    (folder / "evidence").mkdir()
    path = folder / "case.db"
    with closing(db.connect(path)) as dst:
        db.init_db(dst)
        dst.execute("ATTACH DATABASE ? AS src", (str(source),))
        with dst:
            dst.execute("BEGIN")
            if not dst.execute("SELECT 1 FROM src.investigations WHERE id=?", (inv,)).fetchone():
                raise ValueError("Unknown investigation")
            for table in TABLES:
                ddl = dst.execute("SELECT sql FROM src.sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
                if not ddl:
                    continue
                if not dst.execute("SELECT 1 FROM main.sqlite_master WHERE name=?", (table,)).fetchone():
                    dst.execute(ddl[0])
                where = FILTERS.get(table, "investigation_id=?")
                dst.execute(f"INSERT INTO main.{table} SELECT * FROM src.{table} WHERE {where}", (inv,))
            for f in cases.inventory(dst, inv):
                relative = Path("evidence") / str(f["id"])
                candidate = cases._resolve_path(f["path"])
                if not candidate:
                    raise ValueError(f"Evidence file {f['id']} is unavailable")
                shutil.copyfile(candidate, folder / relative)
                if sha256_file(folder / relative) != f["sha256"]:
                    raise ValueError("Evidence failed verification")
                cases.record(dst, inv, "package copy", file=f["id"], original=f["path"],
                             verified_path=str(candidate), sha256=f["sha256"])
                dst.execute("UPDATE evidence_files SET path=? WHERE id=?", (relative.as_posix(), f["id"]))
            (folder / "case.json").write_text(json.dumps(dict(id=inv, profile=cases.details(dst, inv))), encoding="utf8")
        dst.execute("DETACH DATABASE src")
        dst.execute("PRAGMA journal_mode=DELETE")
    if not check(path)["active_ok"]:
        raise ValueError("Case integrity check failed")
    for name in ("custom_questions.json", "evidence_limitations.json"):
        config = PROJECT_ROOT / "config" / name
        if config.is_file():
            shutil.copyfile(config, folder / name)
    manifest = {p.relative_to(folder).as_posix(): sha256_file(p) for p in folder.rglob("*") if p.is_file()}
    index = folder / "manifest.json"
    index.write_text(json.dumps(manifest, sort_keys=True, indent=2), encoding="utf8")
    digest = sha256_file(index)
    with closing(db.connect(source)) as c, c:
        cases.record(c, inv, "package export", manifest_sha256=digest)
    return digest


def restore(folder, destination, digest):
    folder, out = Path(folder), Path(destination).resolve()
    index = folder / "manifest.json"
    if sha256_file(index) != digest:
        raise ValueError("Unexpected manifest")
    expected = json.loads(index.read_text(encoding="utf8"))
    out.mkdir()
    for name, checksum in expected.items():
        path = (out / name).resolve()
        if not path.is_relative_to(out) or path.exists():
            raise ValueError("Invalid package path")
        path.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(folder / name, path)
        if sha256_file(path) != checksum:
            raise ValueError("Corrupt package")
    path = out / "case.db"
    if not check(path)["active_ok"]:
        raise ValueError("Invalid case")
    with closing(db.connect(path)) as c, c:
        [(inv,)] = c.execute("SELECT id FROM investigations").fetchall()
        for f in cases.inventory(c, inv):
            new = out / "evidence" / str(f["id"])
            if sha256_file(new) != f["sha256"]:
                raise ValueError("Evidence mismatch")
            c.execute("UPDATE evidence_files SET path=? WHERE id=?", (str(new), f["id"]))
        cases.record(c, inv, "package restored", manifest_sha256=digest)
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, nargs="?")
    parser.add_argument("--db", default=database_path())
    parser.add_argument("--digest")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--restore", type=Path)
    mode.add_argument("--case", type=int)
    mode.add_argument("--relocate", nargs=3, metavar=("CASE", "FILE", "PATH"))
    args = parser.parse_args()
    if not args.relocate and args.destination is None:
        parser.error("Destination required")
    if args.restore:
        print(restore(args.restore, args.destination, args.digest))
    elif args.relocate:
        with closing(db.connect(args.db)) as conn:
            cases.relocate(conn, int(args.relocate[0]), int(args.relocate[1]), args.relocate[2])
    else:
        print(export(args.db, args.case, args.destination))
