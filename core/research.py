"""Evaluate an analyst-defined event pattern. Source sweeps run only on isolated copies."""
from contextlib import closing
from itertools import combinations
from core.correlation import run_correlation
from core.shared import answerability
from core.time_experiments import make_working_copy
from core.timeline import count_events
from core.visibility import visibility_report
from core.reconstruction import chain


def hypothesis(trace, required, against=None):
    if not required or len(required) > 30 or against in required:
        raise ValueError("Choose 1–30 ordered event types and a distinct counterexample")
    rows = trace["events"]
    found, missing = [], []
    offset = 0
    for kind in required:
        pos = next((i for i in range(offset, len(rows)) if rows[i]["event_type"] == kind), None)
        if pos is None:
            missing.append(kind)
        else:
            found.append(rows[pos]["id"])
            offset = pos + 1
    contrary = [e["id"] for e in rows if e["event_type"] == against]
    uncertain = [p for p in trace["ordering"]["pairs"] if p["class"] != "confirmed"]
    if contrary:
        verdict = "Contradicted"
    elif not rows:
        verdict = "Inconclusive"
    elif missing:
        verdict = "Partially supported" if found else "Unsupported"
    elif len(found) > 1 and (uncertain or any(e["category"] == "temporal_association" for e in trace["links"])):
        verdict = "Inconclusive"
    else:
        verdict = "Supported"
    return dict(verdict=verdict, matched=found, missing=missing, contrary=contrary, uncertainty=uncertain,
                required=required, counterexample=against, run=trace["run"]["id"],
                path=[e["id"] for e in rows])


def _trial(wc, inv, required, against, included):
    result = run_correlation(wc, inv)
    rid = result["run_id"]
    answers = answerability(wc, inv, rid)
    trace = chain(wc, inv, rid)
    return dict(sources=included, index=answers["index"], coverage=answers["coverage"]["percent"],
                visibility=visibility_report(wc, inv)["cap_summary"]["index"],
                links=result["relationships"], path=[e["id"] for e in trace["events"]],
                ordering=trace["ordering"].get("counts", {}),
                verdict=hypothesis(trace, required, against)["verdict"]), answers["questions"]


def scenarios(base, inv, required, against, sources, source):
    from core.missing_experiments import apply
    from core.time_experiments import apply_offset
    from core.abstraction_experiment import to_aggregated
    if source not in sources:
        raise ValueError("Select a source present in the evaluation period")
    variants = ["Clock +300s", "Hide source IP", "Drop half the records (seed 1)"]
    if source == "pcap" and base.execute(
            "SELECT 1 FROM events WHERE source_type='pcap' AND event_type='flow' LIMIT 1").fetchone():
        variants += ["Capture flows only", "Capture aggregates (60s)"]
    for variant in variants:
        with closing(make_working_copy(base, inv)) as wc:
            if variant == variants[0]:
                apply_offset(wc, inv, source, None, 300)
            elif variant == variants[1]:
                apply(wc, inv, "remove_attribute", source, {"field":"source_ip"})
            elif variant == variants[2]:
                apply(wc, inv, "remove_records", source, {"fraction":0.5, "seed":1})
            else:
                wc.execute("DELETE FROM events WHERE source_type!='pcap' OR event_type!='flow'")
                wc.execute("DELETE FROM evidence_files WHERE id NOT IN (SELECT evidence_file_id FROM events)")
                wc.commit()
                if variant == variants[4]:
                    to_aggregated(wc, inv, 60)
            present = [r[0] for r in wc.execute("SELECT DISTINCT source_type FROM events ORDER BY source_type")]
            trial, _ = _trial(wc, inv, required, against, present)
            yield dict(trial, scenario=variant, source=source)


def sweep(c, inv, start, end, required, against=None, simulate=None):
    if start and end and start > end:
        raise ValueError("Invalid period")
    if count_events(c, inv, start=start, end=end) > 10000:
        raise ValueError("Select a period with at most 10,000 events")
    with closing(make_working_copy(c, inv, start, end)) as base:
        sources = [r[0] for r in base.execute("SELECT DISTINCT source_type FROM events ORDER BY source_type")]
        if not 1 <= len(sources) <= 5:
            raise ValueError("Select a period containing one to five sources")
        minimum, trials = {}, []
        for size in range(len(sources)+1):
            for included in combinations(sources, size):
                with closing(make_working_copy(base, inv)) as wc:
                    wc.execute("DELETE FROM events WHERE source_type NOT IN (" +
                               ",".join("?" for _ in included) + ")", included)
                    wc.execute("DELETE FROM evidence_files WHERE id NOT IN (SELECT evidence_file_id FROM events)")
                    wc.commit()
                    trial, questions = _trial(wc, inv, required, against, included)
                    trials.append(trial)
                    for q in questions:
                        if q["status"] == "Supported":
                            sets = minimum.setdefault(q["id"], [])
                            if not sets or len(sets[0]) == size:
                                sets.append(included)
        reference = trials[-1]["index"]
        if simulate:
            trials.extend(scenarios(base, inv, required, against, sources, simulate))
        for trial in trials:
            trial["delta"] = round(trial["index"] - reference, 2)
        return dict(minimum=minimum, trials=trials, start=start, end=end, window=300)


def conflicts(c, inv):
    # Simultaneous records can result from rounding or legitimate reassignment.
    return [dict(r) for r in c.execute("""SELECT timestamp,json_extract(extra_json,'$.vpn_ip') AS address,
        group_concat(id) AS ids FROM events WHERE investigation_id=? AND source_type='vpn' AND event_type='vpn_address_assigned'
        AND json_valid(extra_json) GROUP BY timestamp,address HAVING address IS NOT NULL
        AND count(DISTINCT lower(username))>1 ORDER BY timestamp LIMIT 50""", (inv,))]


def boundary_warnings(c, inv, run):
    """Review only stored tunnel links crossing a recorded disconnect for that account and peer."""
    if not run:
        return []
    return [dict(r) for r in c.execute("""
        SELECT a.id AS assignment,b.id AS activity,d.id AS termination FROM events a
        JOIN relationships r ON r.event_a_id=a.id AND r.run_id=? AND r.investigation_id=a.investigation_id
        JOIN events b ON b.id=r.event_b_id AND b.investigation_id=a.investigation_id
        JOIN events d ON d.investigation_id=a.investigation_id AND d.source_type='vpn'
            AND d.event_type='vpn_disconnect' AND d.username=a.username AND d.source_ip=a.source_ip
            AND d.timestamp>a.timestamp AND d.timestamp<b.timestamp
        WHERE a.investigation_id=? AND a.source_type='vpn' AND a.event_type='vpn_address_assigned'
          AND r.category='direct_identifier' ORDER BY a.id,b.id,d.id LIMIT 50""", (run, inv))]
