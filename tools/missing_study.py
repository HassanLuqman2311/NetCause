"""Compare Missing Evidence on a disposable backup, including an RC22 upgrade."""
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


def trial(path, inv, rid, mode):
    from core import config
    config.PROJECT_ROOT = Path(__file__).resolve().parents[1]  # same user configuration and file timestamps
    from core import perf
    from core.findings import analyze
    from database import db

    perf._patch_speedups()
    with closing(db.connect(path)) as c:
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


def study(source, inv, rid):
    from tools.paired_benchmark import RC22
    from database.health import read_only
    import sqlite3

    current = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/"comparison.db"
        with closing(read_only(source)) as src, closing(sqlite3.connect(path)) as dest:
            src.backup(dest)
        archive = Path(tmp)/"rc22.zip"
        old = Path(tmp)/"rc22"
        subprocess.run(["git", "archive", "--format=zip", "-o", str(archive), RC22], cwd=current, check=True)
        with ZipFile(archive) as z:
            z.extractall(old)
        result = {}
        for mode in ("upgrade","cold","cold_reverse"):
            pair = {}
            engines = [("rc22", old), ("candidate", current)]
            for label, folder in (reversed(engines) if mode == "cold_reverse" else engines):
                code = ("import runpy,sys,json; f=runpy.run_path(sys.argv[1])['trial'];"
                        "print(json.dumps(f(sys.argv[2],int(sys.argv[3]),int(sys.argv[4]),sys.argv[5])))")
                payload = subprocess.check_output([sys.executable, "-c", code, str(Path(__file__).resolve()),
                                                   str(path), str(inv), str(rid), mode.split("_")[0]],
                                                  cwd=folder, env=dict(os.environ, PYTHONPATH=str(folder), PYTHONHASHSEED="0"))
                pair[label] = json.loads(payload)
            result[mode] = pair
        if len({v["digest"] for pair in result.values() for v in pair.values()}) != 1:
            raise ValueError(f"Missing Evidence output changed {result}")
        return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("inv", type=int)
    parser.add_argument("rid", type=int)
    print(json.dumps(study(**vars(parser.parse_args()))))
