"""Compare Missing Evidence on a disposable backup, including an RC26 upgrade."""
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


def concurrent_trial(path, cases, clients, waves):
    """Full pages in synchronized waves, with a separate test client per request."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from core import config

    # The full report includes the absolute limitations file path. Read the
    # same configuration in both checkouts, just as in the analysis trial.
    config.PROJECT_ROOT = Path(__file__).resolve().parents[1]
    os.environ["NETCAUSE_DB"] = str(path)
    from core import perf
    from database import db
    perf._background = lambda *args, **kwargs: None
    from app import app
    app.testing = True
    queries = []
    with closing(db.connect(path)) as c, c:
        perf._ensure(c, perf.dbfile(c))
        for inv, rid in cases:
            name = c.execute("""SELECT i.name FROM investigations i JOIN correlation_runs r
                ON i.id=r.investigation_id WHERE i.id=? AND r.id=?""", (inv, rid)).fetchone()
            if not name:
                raise ValueError("Unknown case or run")
            queries.append({"inv": name[0], "run": rid})
            c.execute("DELETE FROM analysis_cache WHERE investigation_id=?", (inv,))

    def request(i):
        client = app.test_client()
        barrier.wait(timeout=30)
        start = perf_counter()
        with client.get("/missing", query_string=queries[i % len(queries)], buffered=True) as response:
            body = response.data
            elapsed = perf_counter() - start
            if response.status_code != 200 or b"events in scope" not in body or b"Export JSON" not in body:
                raise ValueError("Incomplete concurrent report")
            return elapsed

    result = {}
    with ThreadPoolExecutor(max_workers=clients) as pool:
        for label in ("cold", "repeat"):
            barrier = Barrier(clients)
            times = list(pool.map(request, range(clients)))
            result[label] = dict(seconds=times, slowest=max(times))
        if waves:
            samples = []
            started = perf_counter()
            for _ in range(waves):
                barrier = Barrier(clients)
                samples.extend(pool.map(request, range(clients)))
            result["sustained"] = dict(seconds=samples, wall=perf_counter()-started)
    digests = []
    with closing(db.connect(path)) as c:
        for inv, rid in cases:
            rows = c.execute("""SELECT payload FROM analysis_cache
                WHERE investigation_id=? AND kind='missing'""", (inv,)).fetchall()
            if len(rows) != 1:
                raise ValueError("Expected exactly one cached report per case")
            data = json.loads(rows[0][0])
            data.pop("elapsed_seconds", None)
            digests.append(sha256(json.dumps(data, sort_keys=True).encode()).hexdigest())
    result["digests"] = digests
    return result


def trial(path, inv, rid, mode):
    if mode.startswith("concurrent:"):
        _, clients, extra, waves = mode.split(":")
        cases = [(inv, rid)]
        if extra:
            cases.append(tuple(map(int, extra.split(","))))
        return concurrent_trial(path, cases, int(clients), int(waves))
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


def study(source, inv, rid, pages=False, indexed=False, clients=1, second=None, waves=0):
    if not 0 <= waves <= 50 or (waves and clients < 2):
        raise ValueError("Use 0 to 50 extra waves with multiple clients")
    if not 1 <= clients <= 16 or (clients > 1 and not pages):
        raise ValueError("Use --pages for concurrency, with 1 to 16 clients")
    if second and (clients < 2 or second[0] == inv):
        raise ValueError("A second case needs multiple clients and a different investigation")
    from tools.paired_benchmark import RC26
    from database.health import read_only
    import sqlite3

    current = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/"comparison.db"
        with closing(read_only(source)) as src, closing(sqlite3.connect(path)) as dest:
            src.backup(dest)
        archive = Path(tmp)/"rc26.zip"
        old = Path(tmp)/"rc26"
        subprocess.run(["git", "archive", "--format=zip", "-o", str(archive), RC26], cwd=current, check=True)
        with ZipFile(archive) as z:
            z.extractall(old)
        from database import db
        with closing(db.connect(path)) as c:
            # A backup may already have been prepared by the dashboard.
            with c:
                if c.execute("SELECT 1 FROM sqlite_master WHERE name='file_field_index'").fetchone():
                    c.execute("DELETE FROM file_field_index WHERE inv=?", (inv,))
                    if second:
                        c.execute("DELETE FROM file_field_index WHERE inv=?", (second[0],))
            if indexed:
                from core.field_index import build
                start = perf_counter()
                count = build(c, inv)
                if second:
                    count += build(c, second[0])
                prep = dict(files=count, seconds=perf_counter()-start)
        result = {}
        modes = ("page", "page_reverse") if pages else ("upgrade", "cold", "cold_reverse")
        if clients > 1:
            extra = ",".join(map(str, second or ()))
            modes = (f"concurrent:{clients}:{extra}:{waves}", f"concurrent:{clients}:{extra}:{waves}_reverse")
        for mode in modes:
            pair = {}
            engines = [("rc26", old), ("candidate", current)]
            for label, folder in (reversed(engines) if mode.endswith("_reverse") else engines):
                code = ("import runpy,sys,json; f=runpy.run_path(sys.argv[1])['trial'];"
                        "print(json.dumps(f(sys.argv[2],int(sys.argv[3]),int(sys.argv[4]),sys.argv[5])))")
                payload = subprocess.check_output([sys.executable, "-c", code, str(Path(__file__).resolve()),
                                                   str(path), str(inv), str(rid), mode.split("_")[0]],
                                                  cwd=folder, env=dict(os.environ, PYTHONPATH=str(folder), PYTHONHASHSEED="0"))
                pair[label] = json.loads(payload.splitlines()[-1])
            key = ("concurrent_reverse" if mode.endswith("_reverse") else "concurrent") if clients > 1 else mode
            result[key] = pair
        if clients > 1 and len({tuple(v["digests"]) for pair in result.values() for v in pair.values()}) != 1:
            raise ValueError("Concurrent report output changed")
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
    parser.add_argument("--waves", type=int, default=0, help="Extra synchronized warm rounds for --clients")
    parser.add_argument("--clients", type=int, default=1, help="Synchronized clients for --pages, up to 16")
    parser.add_argument("--second", type=int, nargs=2, metavar=("INV", "RUN"), help="Alternate cases between clients")
    parser.add_argument("--indexed", action="store_true", help="Measure preparation separately")
    parser.add_argument("--pages", action="store_true", help="Time unbuffered page and repeat in both orders")
    print(json.dumps(study(**vars(parser.parse_args()))))
