"""Benchmark a private, frozen SQLite snapshot. Never launch Flask on the source."""
import argparse
import hashlib
import json
import os
import platform
import shutil
import sqlite3
import statistics
import subprocess
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from core import perf
from core.correlation import run_correlation
from core.integrity import sha256_file
from core.timeintegrity import run_analysis
from database import db

ROUTES = ("", "events", "timeline", "import", "graph", "graph/frame", "sufficiency",
          "visibility", "missing", "integrity", "report", "report?preview=1",
          "report/download?fmt=json", "report/download?fmt=pdf")
START = "2022-01-18T11:55:00.000+00:00"
END = "2022-01-18T13:00:00.000+00:00"


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def baseline_projection(questions, gaps):
    """Secondary diagnostic for the frozen December reference. Keep raw comparisons strict."""
    import copy
    questions, gaps = copy.deepcopy(questions), copy.deepcopy(gaps)
    current = ("A recorded GET or HTTP status alone cannot establish file delivery. Capture coverage may be incomplete. "
               "This rule uses server logs for response evidence and does not reconstruct TCP streams.")
    prior = ("A recorded GET does not prove the file was delivered. A packet capture contains the HTTP responses, but NetCause's "
             "parser does not decode them, so response and transfer details are present in the raw capture and not extracted.")
    edits = 0
    for q in questions:
        if q["id"] == "Q-FILE" and q.get("origin") == "core" and q["limitations"][:1] == [current]:
            q["limitations"][0] = prior
            edits += 1
    additions = 0
    for gap in gaps:
        for source in ("zeek", "audit", "evtx"):
            resolver = dict(source=source, imported=False, note="can record this attribute")
            if resolver in gap["resolvers"]:
                gap["resolvers"].remove(resolver)
                additions += 1
    return dict(questions=digest(questions), gaps=digest(gaps), limitations=edits, recommendations=additions)


def compare(before, after):
    for key in ("snapshot", "protocol", "scope"):
        if before[key] != after[key]:
            raise ValueError(f"Cannot compare different {key} values")
    changes = [k for k in sorted(before["results"].keys() | after["results"].keys())
               if before["results"].get(k) != after["results"].get(k)]
    times = {}
    for key, old in before["seconds"].items():
        a, b = statistics.median(old), statistics.median(after["seconds"][key])
        times[key] = {"before": a, "after": b, "delta": round(b-a, 6)}
    return {"changed_results": changes, "median_seconds": times}


def measure(snapshot, work, repeats, migrate_count=None):
    target = work / "bench.db"
    shutil.copyfile(snapshot, target)
    if sha256_file(target) != sha256_file(snapshot):
        raise ValueError("Snapshot copy mismatch")
    if migrate_count is not None:
        from database.migrations import migrate
        migrate(target, expected_orphans=migrate_count)
    with closing(sqlite3.connect(target)) as c:
        c.execute("DELETE FROM analysis_cache")
        c.commit()
    os.environ["NETCAUSE_DB"] = str(target)
    perf._background = lambda *args, **kwargs: None  # single-use CLI, no competing warm-up
    import app
    if Path(app.DB_PATH).resolve() != target.resolve():
        raise RuntimeError("Incorrect benchmark database")
    app.app.testing = True
    client = app.app.test_client()
    times, results = {}, {}

    def timed(name, fn):
        t = time.perf_counter()
        value = fn()
        times.setdefault(name, []).append(round(time.perf_counter()-t, 6))
        return value

    def request(route, case="FOX-01"):
        url = "/" + route + ("&" if "?" in route else "?") + "inv=" + case
        with client.get(url) as response:
            data = response.data
            if response.status_code != 200 or not data:
                raise RuntimeError((route, response.status_code, response.location))
            if "fmt=pdf" in route and not data.startswith(b"%PDF-"):
                raise ValueError("Invalid PDF header")
            if response.is_json:
                return response.get_json()

    for i in range(repeats+1):
        for route in ROUTES:
            timed(("first" if not i else "warm") + "/" + route, lambda: request(route))
    projections = {}
    with closing(db.connect(target)) as c:
        for inv, name in c.execute("SELECT id,name FROM investigations ORDER BY id").fetchall():
            ans = request("sufficiency/export", name)
            gaps = request("missing/export", name)
            vis = request("visibility/export", name)
            projections[name] = baseline_projection(ans["questions"], gaps["gaps"])
            results[name] = dict(events=ans["scope"]["events_in_scope"], run=ans["scope"]["run_id"],
                                 questions=digest(ans["questions"]), index=ans["index"], verdicts=ans["summary"],
                                 gaps=digest(gaps["gaps"]), counts=gaps["counts"], visibility=digest(vis["cap_grid"]))
        inv = c.execute("SELECT id FROM investigations WHERE name='FOX-01'").fetchone()[0]
        for _ in range(repeats):
            def correlate(fresh):
                return run_correlation(c, inv, 300, START, END, reuse=True, fresh=fresh)
            r = timed("correlation/new", lambda: correlate(True))
            cached = timed("correlation/reused", lambda: correlate(False))
            if cached["run_id"] != r["run_id"] or not cached.get("reused"):
                raise ValueError("Cache miss")
            links = [tuple(row) for row in c.execute(
                "SELECT event_a_id,event_b_id,category,score,time_diff_seconds,matched_json,reason "
                "FROM relationships WHERE run_id=? ORDER BY id", (r["run_id"],))]
            outcome = dict(events=r["events_in_scope"], count=len(links), digest=digest(links))
            if results.setdefault("correlation", outcome) != outcome:
                raise ValueError("Correlation changed between repetitions")
        analysis = timed("integrity/full", lambda: run_analysis(c, inv))
        results["integrity_counts"] = analysis["counts"]
    return dict(baseline_projection=projections, protocol=1, migrated_orphans=migrate_count, snapshot=sha256_file(snapshot), scope=[START, END, 300], results=results,
                seconds=times, python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                utc=datetime.now(timezone.utc).isoformat(), head=subprocess.check_output(
                    ["git", "rev-parse", "HEAD"], text=True).strip())


def projected(measurement):
    """Apply the same secondary comparison to both sides for post-baseline releases."""
    if not measurement.get("baseline_projection"):
        return measurement
    rows = {name: dict(row) for name, row in measurement["results"].items()}
    for name, fields in measurement["baseline_projection"].items():
        rows[name].update(questions=fields["questions"], gaps=fields["gaps"])
    return dict(measurement, results=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--migrate-copy", type=int, help="Upgrade only the disposable copy, with this orphan count")
    args = parser.parse_args()
    source = args.snapshot.resolve(strict=True)
    if args.repeats < 1 or args.output.exists() or Path(str(source)+"-wal").exists():
        parser.error("Use a standalone backup, a new output filename and positive repeat count")
    with tempfile.TemporaryDirectory(dir=source.parent) as folder:
        result = measure(source, Path(folder), args.repeats, args.migrate_copy)
    if args.reference:
        reference = json.loads(args.reference.read_text(encoding="utf-8"))
        result["comparison"] = compare(reference, result)
        result["remaining_after_known_changes"] = compare(projected(reference), projected(result))["changed_results"]
        print("Differences beyond catalog wording and new source recommendations:",
              result["remaining_after_known_changes"])
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    print("Saved", args.output)
    if result.get("comparison", {}).get("changed_results"):
        raise SystemExit("Review changed analytical results before proceeding")


if __name__ == "__main__":
    main()
