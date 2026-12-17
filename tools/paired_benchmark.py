"""Alternate candidate and frozen RC25 analysis on one disposable standalone copy."""
import argparse
import json
import shutil
import subprocess
import tempfile
import time
from contextlib import closing
from pathlib import Path
from statistics import median
from types import ModuleType

from core import correlation, timeintegrity
from core.integrity import sha256_file
from database import db
from database.migrations import migrate
from tools.compare_baseline import START, END

RC25 = "833c514a9e1549ac538f4e7833eb8e08cea0ce33"


def frozen(name, *, folder="core"):
    # Freeze the parser and sensor helpers too. Both engines use the same database helpers.
    path = folder + "/" + name + ".py"
    source = subprocess.check_output(["git", "show", RC25 + ":" + path])
    module = ModuleType("rc25_" + name)
    exec(compile(source, path, "exec"), module.__dict__)
    if name == "web_activity":
        scan = frozen("scan_context")
        module.repeated_queries = scan.repeated_queries
        module.site_context, module.service_scan = scan.site_context, scan.service_scan
    if name == "correlation":
        ssh = frozen("ssh_context")
        module.annotate, module.unique_logins = ssh.annotate, ssh.unique_logins
        module.service_pairs = frozen("service_actions").service_pairs
        module.web_index = frozen("web_activity").index
        module.transfer_index = frozen("transfers").index
        module.DNSContext = frozen("dns_context").DNSContext
        module.request_lookups = frozen("request_lookup").request_lookups
        activity = frozen("activity")
        context = frozen("activity_context")
        resolution = frozen("resolution")
        confirmed = frozen("confirmed_dns")
        support = frozen("support")
        resolution.inventory = confirmed.inventory = support.inventory
        confirmed._answer = resolution._answer
        module.support_stamp = support.stamp
        chains = frozen("activity_chains")
        chains.inventory = support.inventory
        chains._answer = resolution._answer
        activity.activity_chains = chains.activity_chains
        activity.resolution_links = resolution.resolution_links
        activity.client_lookups = confirmed.client_lookups
        activity.request_series = context.request_series
        module.command_pairs = context.command_pairs
        module.activity_groups = activity.activity_groups
        module.batch_indexes = frozen("batch_gc").batch_indexes
        module.VERSION = "0.12.0-rc25"
        observations = frozen("observations")
        module.flow_observation = observations.flow_observation
        module.compatible_request = observations.compatible_request
        module.sensor_pairs = observations.sensor_pairs
        module.summarize_burst = observations.summarize_burst
    if name == "timeintegrity":
        parser = frozen("timeparse")
        module.verify_stored = parser.verify_stored
        module.original_timestamp_text = parser.original_timestamp_text
    return module


def measure(c, inv, task, repeats):
    if task == "correlation":
        implementations = [frozen("correlation"), correlation]

        def sample(module):
            start = time.perf_counter()
            run = module.run_correlation(c, inv, 300, START, END, reuse=True, fresh=True)
            fresh = time.perf_counter() - start
            start = time.perf_counter()
            hit = module.run_correlation(c, inv, 300, START, END, reuse=True)
            reuse = time.perf_counter() - start
            assert hit["run_id"] == run["run_id"] and hit.get("reused")
            pairs = set(map(tuple, c.execute(
                "SELECT event_a_id,event_b_id FROM relationships WHERE run_id=?", (run["run_id"],))))
            return {"fresh": fresh, "reuse": reuse}, pairs
    else:
        implementations = [frozen("timeintegrity"), timeintegrity]

        def sample(module):
            start = time.perf_counter()
            run = module.run_analysis(c, inv)
            elapsed = time.perf_counter() - start
            flags = set(map(tuple, c.execute(
                "SELECT kind,event_id,event2_id,source_type FROM temporal_anomalies WHERE run_id=?", (run["run_id"],))))
            return {"analysis": elapsed}, flags

    timings = [[], []]
    outputs = [None, None]
    for n in range(repeats+1):
        for i in ((0, 1) if n % 2 == 0 else (1, 0)):
            elapsed, result = sample(implementations[i])
            if n:
                assert outputs[i] == result, "Unstable results"
                timings[i].append(elapsed)
            else:
                outputs[i] = result
    medians = [{key: median(r[key] for r in group) for key in group[0]} for group in timings]
    before, after = outputs
    return dict(rc25=medians[0], candidate=medians[1], common=len(before & after),
                added=len(after-before), removed=len(before-after), samples=timings)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("task", choices=["correlation", "time"])
    parser.add_argument("--repeats", type=int, default=6)
    parser.add_argument("--migrate-copy", type=int)
    args = parser.parse_args()
    source = args.snapshot.resolve(strict=True)
    if args.repeats < 1 or Path(str(source)+"-wal").exists():
        parser.error("Supply a standalone backup and a positive repeat count")
    with tempfile.TemporaryDirectory(dir=source.parent) as folder:
        target = Path(folder) / "test.db"
        shutil.copyfile(source, target)
        if sha256_file(source) != sha256_file(target):
            raise ValueError("Snapshot copy mismatch")
        if args.migrate_copy is not None:
            migrate(target, expected_orphans=args.migrate_copy)
        with closing(db.connect(target)) as conn:
            inv = conn.execute("SELECT id FROM investigations WHERE name='FOX-01'").fetchone()[0]
            print(json.dumps(measure(conn, inv, args.task, args.repeats)))
