"""Post-run AIT incident evaluation. Never imported by the matcher."""
from collections import Counter
from datetime import datetime
import json

from core.correlation import evidence_stamp

FAMILIES = frozenset(("service_scan", "dns_scan", "network_scan", "traceroute", "dirb",
                      "wpscan", "webshell_cmd", "webshell_upload", "attacker_change_user",
                      "escalated_command", "dnsteal"))
WINDOW = 300


def evaluate(rows, links, *, series=None):
    """Stream ordered labelled events and retain membership only for predicted endpoints."""
    edges = {tuple(sorted(pair)) for pair in links}
    wanted = {i for edge in edges for i in edge}
    groups = [group if isinstance(group, set) else {row[1] for row in group} for group in series or ()]
    for group in groups:
        wanted.update(group)
    members, current, episodes = {}, {}, []
    labels = Counter()
    previous = None
    for eid, stamp, source, raw in rows:
        ts = datetime.fromisoformat(stamp).timestamp()
        if previous is not None and ts < previous:
            raise ValueError("Labelled events must be in chronological order")
        previous = ts
        families = FAMILIES.intersection((raw or "").split(","))
        if len(families) != 1:
            labels["ambiguous" if families else "unmapped"] += 1
            if eid in wanted:
                members[eid] = None
            continue
        labels["assigned"] += 1
        family, = families
        group = current.get(family)
        if group is None or ts-group["last"] > WINDOW:
            group = dict(family=family, start=stamp, events=0, seen={}, possible=set(),
                         reached=set(), covered=set(), links=0)
            episodes.append(group)
            current[family] = group
        group["last"], group["end"] = ts, stamp
        group["events"] += 1
        for other, last in group["seen"].items():
            if other != source and ts-last <= WINDOW:
                group["possible"].add(tuple(sorted((source, other))))
        group["seen"][source] = ts
        if eid in wanted:
            members[eid] = group, source, ts

    decisions = Counter()
    for a, b in edges:
        if a not in members or b not in members:
            decisions["missing_label"] += 1
        elif not members[a] or not members[b]:
            decisions["unresolved_label"] += 1
        else:
            left, src, t = members[a]
            right, dst, u = members[b]
            if src == dst or abs(t-u) > WINDOW:
                decisions["outside_scope"] += 1
            elif left is not right:
                decisions["different_episode"] += 1
            else:
                decisions["same_episode"] += 1
                left["links"] += 1
                left["reached"].add(tuple(sorted((src, dst))))
                left["covered"].update((a, b))

    # Validate a sequence as a unit, without manufacturing pair edges.
    review = Counter()
    for group in groups:
        if not group or any(not members.get(i) for i in group):
            review["unverified"] += 1
            continue
        episode = members[next(iter(group))][0]
        if any(members[i][0] is not episode for i in group):
            review["conflicting"] += 1
            continue
        if not episode["possible"]:
            review["excluded"] += 1
            continue
        review["consistent"] += 1
        episode.setdefault("sequence", set()).update(group)
        if len(group) == episode["events"]:
            episode["complete_sequence"] = True

    counts, detail = Counter(), []
    for g in episodes:
        eligible = bool(g["possible"])
        if eligible:
            counts["eligible"] += 1
            counts["hit"] += bool(g["links"])
            counts["source_pairs"] += len(g["possible"])
            counts["reached_pairs"] += len(g["reached"])
            counts["events"] += g["events"]
            counts["covered"] += len(g["covered"])
        detail.append(dict(family=g["family"], start=g["start"], end=g["end"],
                           sources=sorted(g["seen"]), events=g["events"], covered=len(g["covered"]),
                           eligible=eligible, links=g["links"], possible=sorted(g["possible"]),
                           reached=sorted(g["reached"])))

        if series is not None:
            accounted = len(g["covered"] | g.get("sequence", set()))
            complete = bool(g.get("complete_sequence"))
            detail[-1].update(accounted=accounted, complete_sequence=complete)
            if eligible:
                review["accounted"] += accounted
                review["complete"] += complete

    result = dict(episodes=len(detail), excluded=len(detail)-counts["eligible"],
                eligible=counts["eligible"], hit=counts["hit"],
                source_pairs=counts["source_pairs"], reached_pairs=counts["reached_pairs"],
                eligible_events=counts["events"], covered_events=counts["covered"],
                labels={k: labels[k] for k in ("assigned", "ambiguous", "unmapped")},
                links={k: decisions[k] for k in ("same_episode", "different_episode",
                       "unresolved_label", "missing_label", "outside_scope")}, detail=detail)


    if series is not None:
        result["reconstruction"] = {key: review[key] for key in
                                    ("complete", "accounted", "consistent", "conflicting", "unverified", "excluded")}
    return result


def incident_report(c, inv, rid, *, series=None):
    if not rid or not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='run_provenance'").fetchone():
        raise ValueError("Choose a run with saved provenance for this investigation.")
    run = c.execute("""SELECT r.window_seconds,r.scope_start,r.scope_end,r.relationships,
                       p.options,p.summary,p.evidence_stamp FROM correlation_runs r
                       JOIN run_provenance p ON p.run_id=r.id
                       WHERE r.investigation_id=? AND r.id=?""", (inv, rid)).fetchone()
    if not run:
        raise ValueError("Choose a run with saved provenance for this investigation.")
    options, summary = json.loads(run[4]), json.loads(run[5])
    sources = options.get("sources")
    if (run[0] != WINDOW or run[1] or run[2] or options.get("ips") or summary.get("truncated")
            or sources and any(r[0] not in sources for r in c.execute(
                "SELECT DISTINCT source_type FROM events WHERE investigation_id=?", (inv,)))):
        raise ValueError("Choose a complete, unfiltered five-minute correlation run.")
    if run[6] != evidence_stamp(c, inv):
        raise ValueError("Evidence has changed since this run. Use a current run.")
    pairs = c.execute("""SELECT event_a_id,event_b_id FROM relationships
                         WHERE run_id=? AND investigation_id=?""", (rid, inv)).fetchall()
    if len(pairs) != run[3]:
        raise ValueError("Saved relationships are incomplete.")
    if not c.execute("SELECT 1 FROM event_labels LIMIT 1").fetchone():
        return dict(run=rid, version=options.get("version"), **evaluate([], pairs, series=series))
    rows = c.execute("""SELECT e.id,e.timestamp,e.source_type,l.labels FROM events e
        JOIN event_labels l ON l.event_id=e.id WHERE e.investigation_id=? ORDER BY e.timestamp,e.id""", (inv,))
    return dict(run=rid, version=options.get("version"), **evaluate(rows, pairs, series=series))
