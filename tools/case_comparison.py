"""Compare RC26 and current engines on a disposable database copy. Output contains counts only."""
import argparse
import gc
import json
import tempfile
from contextlib import closing
from pathlib import Path
from statistics import median
from time import perf_counter, process_time

from core import correlation, timeintegrity
from database import db
from database.health import read_only
from tools.paired_benchmark import frozen
from tools.full_reference import score


def web_snapshot(conn, inv):
    return tuple(conn.execute("SELECT * FROM web_activity WHERE investigation_id=?", (inv,)).fetchone())


def replay(conn, inv, ids, baseline_web=None):
    """Build both sets before labels are joined, alternating to balance read cache effects."""
    from core.series import reconstruction_groups

    dns = frozen("series").sequences
    web = frozen("web_activity").membership

    stages = frozen("command_sessions").stages

    def previous(c, i, run):
        commands = [set(part) for pair in stages(c, i, run) for part in pair]
        return dns(c, i, run) + list(web(c, i, run)) + commands

    methods = {"rc26": previous, "candidate": reconstruction_groups}
    groups, times = {}, {key: [] for key in methods}
    for n in range(4):
        for name in (reversed(methods) if n%2 else methods):
            swap = name == "rc26" and baseline_web is not None
            if swap:
                conn.execute("SAVEPOINT replay_index")
            try:
                if swap:
                    conn.execute("INSERT OR REPLACE INTO web_activity VALUES(?,?,?,?,?,?)", baseline_web)
                started = perf_counter()
                current = methods[name](conn, inv, ids[name])
                times[name].append(perf_counter()-started)
            finally:
                if swap:
                    conn.execute("ROLLBACK TO replay_index")
                    conn.execute("RELEASE replay_index")
            if groups.setdefault(name, current) != current:
                raise ValueError("Unstable reconstruction")
    return groups, times


def measure(conn, inv, repeats=2, start=None, end=None, *, on_predictions=None, baseline_web=None):
    if bool(start) != bool(end) or repeats < 1:
        raise ValueError("Use a positive repeat count and supply both time bounds or neither")
    engines = {"rc26": (frozen("correlation"), frozen("timeintegrity")),
               "candidate": (correlation, timeintegrity)}
    pairs, samples, last = {}, {"rc26": [], "candidate": []}, {}
    if baseline_web:
        if baseline_web[0] != inv:
            raise ValueError("Wrong case for baseline web activity")
        indexes = {"rc26": baseline_web, "candidate": web_snapshot(conn, inv)}
    elif conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='web_activity'").fetchone():
        row = conn.execute("SELECT items FROM web_activity WHERE investigation_id=?", (inv,)).fetchone()
        if row and any(item.get("kind") == "service" or item.get("other_clients") for item in json.loads(row[0])):
            raise ValueError("Provide the inventory to build a separate RC26 web index")
    for n in range(repeats):
        for version in (reversed(engines) if n % 2 else engines):
            matcher, clock = engines[version]
            if baseline_web:
                with conn:
                    conn.execute("INSERT OR REPLACE INTO web_activity VALUES(?,?,?,?,?,?)", indexes[version])
            gc.collect()
            wall, cpu = perf_counter(), process_time()
            run = matcher.run_correlation(conn, inv, 300, start, end, reuse=True, fresh=True)
            timing = dict(fresh=perf_counter()-wall, cpu=process_time()-cpu)
            wall = perf_counter()
            cached = matcher.run_correlation(conn, inv, 300, start, end, reuse=True)
            timing["cached"] = perf_counter()-wall
            if not cached.get("reused") or cached["run_id"] != run["run_id"] or run["truncated"]:
                raise ValueError("Truncated result or cache mismatch")
            wall = perf_counter()
            timeline = clock.run_analysis(conn, inv, start, end)
            timing["timeline"] = perf_counter()-wall
            samples[version].append(timing)
            current = set(map(tuple, conn.execute(
                "SELECT event_a_id,event_b_id FROM relationships WHERE run_id=?", (run["run_id"],))))
            if version in pairs and (pairs[version] != current or last[version][1]["counts"] != timeline["counts"]):
                raise ValueError("Unstable results across repetitions")
            pairs[version] = current
            last[version] = run, timeline
    if baseline_web:
        with conn:
            conn.execute("INSERT OR REPLACE INTO web_activity VALUES(?,?,?,?,?,?)", indexes["candidate"])
    if on_predictions is not None:
        on_predictions({key: run['run_id'] for key, (run, _) in last.items()})
    result = {}
    sql = """ FROM events e JOIN event_labels l ON l.event_id=e.id WHERE e.investigation_id=?"""
    args = [inv]
    if start and end:
        sql += " AND e.timestamp BETWEEN ? AND ?"
        args.extend([start, end])
    result["reference"] = score(conn.execute("SELECT e.id,e.timestamp,e.source_type,l.labels" + sql +
                                             " ORDER BY e.timestamp DESC,e.id DESC", args),
                                list(pairs.values()), 300)
    for version, reference in zip(pairs, result["reference"].pop("scores"), strict=True):
        reference["exact_link_fraction"] = reference.pop("precision")
        result["reference"][version] = reference
    for version, (run, timeline) in last.items():
        times = samples[version]
        rid = run["run_id"]
        totals = dict(conn.execute("SELECT category,COUNT(*) FROM relationships WHERE run_id=? GROUP BY category", (rid,)))
        known = list(conn.execute("""
            SELECT a.labels,b.labels FROM relationships r
            JOIN event_labels a ON a.event_id=r.event_a_id JOIN event_labels b ON b.event_id=r.event_b_id
            WHERE r.run_id=?""", (rid,)))
        agreed = sum(not set(a.split(",")).isdisjoint(b.split(",")) for a, b in known)
        # The two directional byte totals are never used by the matcher.
        sensors, agree = conn.execute("""
            SELECT COUNT(*), COALESCE(SUM(
              json_extract(a.extra_json,'$.bytes_toserver')=json_extract(b.extra_json,'$.bytes_toserver')
              AND json_extract(a.extra_json,'$.bytes_toclient')=json_extract(b.extra_json,'$.bytes_toclient')),0)
            FROM relationships r JOIN events a ON a.id=r.event_a_id JOIN events b ON b.id=r.event_b_id
            WHERE r.run_id=? AND a.source_type='suricata' AND b.source_type='suricata'
              AND a.event_type='flow' AND b.event_type='flow' AND a.host<>b.host""", (rid,)).fetchone()
        result[version] = dict(samples=times, medians={k: median(t[k] for t in times) for k in times[0]},
                               events=run["events_in_scope"], categories=totals, flags=timeline["counts"],
                               both_labelled=len(known), shared_label=agreed,
                               unverified=len(pairs[version])-len(known),
                               sensors=sensors, byte_agreement=agree, bursts=run.get("burst_count", 0),
                               burst_events=run.get("burst_events", 0),
                               normalization={k: {field: v[field] for field in ("match", "unparsed", "mismatch")}
                                              for k, v in timeline["normalization"].items()})
    added = pairs["candidate"] - pairs["rc26"]
    result.update(added=len(added), removed=len(pairs["rc26"] - pairs["candidate"]))
    # Separate coverage of the changes from agreement on the original links.
    # The labels are read only after both engines finish.
    assessed = shared = 0
    if added:
        rid = last["candidate"][0]["run_id"]
        for a, b, left, right in conn.execute("""
                SELECT r.event_a_id,r.event_b_id,a.labels,b.labels FROM relationships r
                JOIN event_labels a ON a.event_id=r.event_a_id JOIN event_labels b ON b.event_id=r.event_b_id
                WHERE r.run_id=?""", (rid,)):
            if (a, b) in added:
                assessed += 1
                shared += not set(left.split(",")).isdisjoint(right.split(","))
    result["new_pairs"] = dict(agreed=shared, disagreed=assessed-shared, unverified=len(added)-assessed)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("cases", nargs="+")
    parser.add_argument("--repeats", type=int, default=2)
    parser.add_argument("--start", help="Inclusive UTC ISO timestamp")
    parser.add_argument("--end", help="Inclusive UTC ISO timestamp")
    parser.add_argument("--web-inventory", type=Path, help="One case only. Build a separate index per engine.")
    parser.add_argument("--reconstruct", action="store_true", help="Compare on-demand reconstruction on labelled cases")
    args = parser.parse_args()
    if args.web_inventory and len(args.cases) != 1:
        parser.error("Specify one case per inventory")
    if args.repeats < 1:
        parser.error("Positive repeat count required")
    with tempfile.TemporaryDirectory(dir=args.database.parent) as tmp:
        with closing(db.connect(Path(tmp)/"study.db")) as work:
            with closing(read_only(args.database)) as src:
                src.backup(work)
            for case in args.cases:
                row = work.execute("SELECT id FROM investigations WHERE name=?", (case,)).fetchone()
                if not row:
                    raise ValueError("Case not found")
                baseline = None
                if args.web_inventory:
                    from core.web_activity import build
                    frozen("web_activity").build(work, row[0], args.web_inventory)
                    baseline = web_snapshot(work, row[0])
                    build(work, row[0], args.web_inventory)
                runs = {}
                result = measure(work, row[0], args.repeats, args.start, args.end,
                                 baseline_web=baseline, on_predictions=runs.update)
                if args.reconstruct:
                    from core.incidents import incident_report
                    groups, result["replay_seconds"] = replay(work, row[0], runs, baseline)
                    result["reconstruction"] = {
                        key: incident_report(work, row[0], runs[key], series=members)["reconstruction"]
                        for key, members in groups.items()}
                print(json.dumps({case: result}), flush=True)
