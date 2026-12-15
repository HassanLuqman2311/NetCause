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


def sweep(c, inv, start, end, required, against=None):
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
                    result = run_correlation(wc, inv)
                    rid = result["run_id"]
                    answers = answerability(wc, inv, rid)
                    for q in answers["questions"]:
                        if q["status"] == "Supported":
                            sets = minimum.setdefault(q["id"], [])
                            if not sets or len(sets[0]) == size:
                                sets.append(included)
                    trace = chain(wc, inv, rid)
                    trials.append(dict(sources=included, index=answers["index"], coverage=answers["coverage"]["percent"],
                                       visibility=visibility_report(wc, inv)["cap_summary"]["index"],
                                       links=result["relationships"], path=[e["id"] for e in trace["events"]],
                                       verdict=hypothesis(trace, required, against)["verdict"]))
        for trial in trials:
            trial["delta"] = round(trial["index"] - trials[-1]["index"], 2)
        return dict(minimum=minimum, trials=trials, start=start, end=end, window=300)


def conflicts(c, inv):
    # Simultaneous records can result from rounding or legitimate reassignment.
    return [dict(r) for r in c.execute("""SELECT timestamp,json_extract(extra_json,'$.vpn_ip') AS address,
        group_concat(id) AS ids FROM events WHERE investigation_id=? AND event_type='vpn_address_assigned'
        AND json_valid(extra_json) GROUP BY timestamp,address HAVING address IS NOT NULL
        AND count(DISTINCT lower(username))>1 ORDER BY timestamp LIMIT 50""", (inv,))]
