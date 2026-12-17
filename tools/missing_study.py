"""Compare Missing Evidence on a disposable backup, including an RC23 upgrade."""
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from time import perf_counter
from zipfile import ZipFile


def page_trial(path, inv, rid):
    """Time actual streamed chunks in an isolated process, without warming."""
    os.environ["NETCAUSE_DB"] = str(path)
    from core import perf
    from database import db

    perf._background = lambda *args, **kwargs: None
    from app import app
    app.testing = True
    with closing(db.connect(path)) as c:
        perf._ensure(c, perf.dbfile(c))
        name = c.execute("SELECT name FROM investigations WHERE id=?", (inv,)).fetchone()[0]
        with c:
            c.execute("DELETE FROM analysis_cache WHERE investigation_id=?", (inv,))
    measurements = {}
    for label in ("cold", "repeat"):
        start = perf_counter()
        with app.test_client().get("/missing", query_string={"inv": name, "run": rid}, buffered=False) as response:
            if response.status_code != 200:
                raise ValueError("Missing Evidence page failed")
            chunks = iter(response.response)
            body = bytearray()
            for part in chunks:
                body.extend(part)
                if b"Report silences" in body and b"</form>" in body:
                    break
            else:
                raise ValueError("No filter form")
            filters = perf_counter()-start
            body.extend(b"".join(chunks))
            measurements[label] = dict(filters=filters, complete=perf_counter()-start)
            if b"events in scope" not in body or b"Export JSON" not in body:
                raise ValueError("Incomplete Missing Evidence response")
    return measurements


def trial(path, inv, rid, mode):
    if mode == "page":
        return page_trial(path, inv, rid)
    from core import config
    config.PROJECT_ROOT = Path(__file__).resolve().parents[1]  # same user configuration and file timestamps
    from core import perf
    from core.findings import analyze
    from database import db

    perf._patch_speedups()
    with closing(db.connect(path)) as c:
        perf._ensure(c, perf.dbfile(c))
        if mode == "cold":
            with c:
                c.execute("DELETE FROM analysis_cache WHERE investigation_id=?", (inv,))
        elif mode == "upgrade":
            with c:
                c.execute("DELETE FROM analysis_cache WHERE investigation_id=? AND kind='missing'", (inv,))
        values, digests = [], []
        for _ in range(2):
            t = perf_counter()
            a = dict(analyze(c, inv, rid))
            values.append(perf_counter()-t)
            a.pop("elapsed_seconds", None)
            digests.append(sha256(json.dumps(a, sort_keys=True, default=str).encode()).hexdigest())
        if digests[0] != digests[1]:
            raise ValueError("Repeat analysis differs from first response")
        digest = digests[0]
        return dict(first=values[0], repeat=values[1], digest=digest, gaps=len(a["gaps"]))


def study(source, inv, rid, pages=False, indexed=False):
    from tools.paired_benchmark import RC23
    from database.health import read_only
    import sqlite3

    current = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/"comparison.db"
        with closing(read_only(source)) as src, closing(sqlite3.connect(path)) as dest:
            src.backup(dest)
        archive = Path(tmp)/"rc23.zip"
        old = Path(tmp)/"rc23"
        subprocess.run(["git", "archive", "--format=zip", "-o", str(archive), RC23], cwd=current, check=True)
        with ZipFile(archive) as z:
            z.extractall(old)
        from database import db
        with closing(db.connect(path)) as c:
            # A backup may already have been prepared by the dashboard.
            with c:
                if c.execute("SELECT 1 FROM sqlite_master WHERE name='file_field_index'").fetchone():
                    c.execute("DELETE FROM file_field_index WHERE inv=?", (inv,))
            if indexed:
                from core.field_index import build
                start = perf_counter()
                count = build(c, inv)
                prep = dict(files=count, seconds=perf_counter()-start)
        result = {}
        modes = ("page", "page_reverse") if pages else ("upgrade", "cold", "cold_reverse")
        for mode in modes:
            pair = {}
            engines = [("rc23", old), ("candidate", current)]
            for label, folder in (reversed(engines) if mode.endswith("_reverse") else engines):
                code = ("import runpy,sys,json; f=runpy.run_path(sys.argv[1])['trial'];"
                        "print(json.dumps(f(sys.argv[2],int(sys.argv[3]),int(sys.argv[4]),sys.argv[5])))")
                payload = subprocess.check_output([sys.executable, "-c", code, str(Path(__file__).resolve()),
                                                   str(path), str(inv), str(rid), mode.split("_")[0]],
                                                  cwd=folder, env=dict(os.environ, PYTHONPATH=str(folder), PYTHONHASHSEED="0"))
                pair[label] = json.loads(payload.splitlines()[-1])
            result[mode] = pair
        if not pages and len({v["digest"] for pair in result.values() for v in pair.values()}) != 1:
            raise ValueError(f"Missing Evidence output changed {result}")
        if indexed:
            result["preparation"] = prep
        return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("inv", type=int)
    parser.add_argument("rid", type=int)
    parser.add_argument("--indexed", action="store_true", help="Measure preparation separately")
    parser.add_argument("--pages", action="store_true", help="Time unbuffered page and repeat in both orders")
    print(json.dumps(study(**vars(parser.parse_args()))))
