"""Timeline integrity analysis.

Read-only on evidence. Results go into separate tables, never into the events table, and no timestamp is
altered. A timestamp anomaly is a reason to look closer. It is never, by itself, evidence of tampering.
"""
import json
import math
import re
import statistics
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from itertools import groupby

from core.timeparse import original_timestamp_text, verify_stored

NAME_RE = re.compile(r"^[A-Za-z0-9_\-]+$")
FIELD_RE = re.compile(r"^extra\.[A-Za-z0-9_]+$")

DEFAULTS = {
    "order_tolerance_s": 5.0,
    "cadence_check": 1,
    "irregular_check": 1,
    "gap_check": 1,
    "sparse_check": 1,
    "elapsed_check": 1,
    "spacing_check": 1,
    "bridge_check": 1,
    "gap_minutes": 30,
    "cross_tolerance_s": 5.0,            # clock tolerance when comparing events from different sources
    "untrusted_sources": [],             # sources analysed as ordering-only
    "anchor_min_pairs": 20,
    "anchor_search_window_s": 900.0,
    "anchor_cluster_s": 3.0,
    "anchor_min_fraction": 0.6,
    "verify_sample": 300,
    "max_stored_per_kind": 300,
    "file_order_max_regression_rate": 0.001,
}

KIND_INFO = {
    "order_regression": {"label": "Out-of-order record", "short": "REG",
                         "what": "A record moves backward outside the expected tolerance without a confirmed sustained shift."},
    "clock_step": {"label": "Clock step or file merge", "short": "STEP",
                   "what": "Timestamps in a file jump backward and later records continue from the lower time."},
    "relative_clock_step": {"label": "Sustained timing difference", "short": "SHIFT",
                            "what": "The difference between two hosts changes across consecutive paired observations."},
    "relative_time_outlier": {"label": "Isolated timing difference", "short": "SPIKE",
                              "what": "One paired observation disagrees with stable differences on both sides."},
    "ntp_offset_shift": {"label": "Sustained NTP timing change", "short": "NTP-S",
                         "what": "The capture time relative to server transmit time changes across a gap and stays changed."},
    "ntp_time_outlier": {"label": "Isolated NTP timing difference", "short": "NTP-I",
                         "what": "Only the first response after a gap differs from the previous capture-to-server timing."},
    "schedule_shift": {"label": "Schedule change after gap", "short": "PHASE",
                       "what": "A regular log resumes at a different point in its recording cycle."},
    "schedule_outlier": {"label": "Isolated deviation after gap", "short": "LATE",
                         "what": "Only the first timestamp after the gap is off the established schedule."},
    "gap": {"label": "Timestamp gap", "short": "GAP",
            "what": "A source recorded no events for longer than the gap threshold."},
    "timezone_assumed": {"label": "Timezone assumed", "short": "TZ",
                         "what": "The log carries no timezone, so UTC was assumed. Order against other sources depends on that."},
    "normalization_mismatch": {"label": "Normalization mismatch", "short": "NORM",
                               "what": "A stored timestamp differs from a fresh parse of the timestamp text in the raw record."},
    "cross_source_offset": {"label": "Potential clock offset", "short": "OFFS",
                            "what": "Two hosts that logged the same occurrences disagree on its time by a stable amount."},
    "precedes_tunnel_assignment": {"label": "Traffic before tunnel assignment", "short": "TUN",
                                   "what": "Traffic from a VPN tunnel address appears before the VPN log first assigned that address, while the VPN log was recording."},
    "missing_timestamp": {"label": "Missing timestamp", "short": "MISS",
                          "what": "Events have no usable timestamp and are treated as ordering-only."},
}

ANCHOR_RULES = [{
    "id": "same_lookup_across_hosts", "label": "The same DNS lookup recorded by two hosts",
    "source": "dns", "event_types": ["dns_query"], "keys": ["extra.domain", "extra.qtype"],
}]

ANCHOR_CONDITIONS = [
    "Both events must describe the same occurrence, shown by identical key fields (here: domain name and query type).",
    "The match must be unambiguous: the key appears exactly once on each host inside the analysed scope. Repeated keys are discarded.",
    "The time differences must cluster tightly (default within 3 s of their median) for at least the minimum number of pairs, and at least 60% of candidates must fall inside the cluster.",
    "The estimate is the clock of one host relative to the other. It includes the real network and processing delay, which is unknown. It cannot show which clock, if either, matches true UTC.",
    "Irregular clock checks require a file pair with at least the minimum number of matches and consistent line order on both hosts. Five stable differences on each side support a local change even when no global offset fits.",
    "Events from a source are never assumed to be anchors on their own. A source with no corroborating second host produces no estimate.",
]

TABLES_SQL = """
CREATE TABLE IF NOT EXISTS integrity_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    scope_start TEXT, scope_end TEXT,
    params_json TEXT NOT NULL, summary_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS temporal_anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES integrity_runs(id) ON DELETE CASCADE,
    investigation_id INTEGER NOT NULL,
    kind TEXT NOT NULL, severity TEXT NOT NULL,
    source_type TEXT, evidence_file_id INTEGER,
    event_id INTEGER REFERENCES events(id) ON DELETE CASCADE,
    event2_id INTEGER,
    detail_json TEXT NOT NULL, explanation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ta_run ON temporal_anomalies (run_id, kind);
CREATE INDEX IF NOT EXISTS idx_ta_event ON temporal_anomalies (run_id, event_id);
CREATE INDEX IF NOT EXISTS idx_ta_event2 ON temporal_anomalies (run_id, event2_id);
CREATE TABLE IF NOT EXISTS clock_offsets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES integrity_runs(id) ON DELETE CASCADE,
    rule TEXT NOT NULL, source_type TEXT NOT NULL, host TEXT NOT NULL, reference_host TEXT NOT NULL,
    offset_seconds REAL, candidates INTEGER NOT NULL, pairs INTEGER NOT NULL, spread_seconds REAL,
    status TEXT NOT NULL, significant INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL, examples_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_co_run ON clock_offsets (run_id);
CREATE TABLE IF NOT EXISTS time_experiments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    kind TEXT NOT NULL, source_type TEXT, host TEXT,
    params_json TEXT NOT NULL, affected_json TEXT NOT NULL, baseline_json TEXT NOT NULL,
    result_json TEXT NOT NULL, fingerprint_json TEXT NOT NULL
);
"""


def ensure_tables(conn):
    conn.executescript(TABLES_SQL)
    conn.commit()


def clean_params(raw=None):
    p = dict(DEFAULTS)
    raw = raw or {}

    def num(key, lo, hi, integer=False):
        if key in raw and raw[key] not in (None, ""):
            try:
                v = int(float(raw[key])) if integer else float(raw[key])
            except (TypeError, ValueError):
                return
            p[key] = min(max(v, lo), hi)

    num("order_tolerance_s", 0, 3600)
    num("cadence_check", 0, 1, True)
    num("irregular_check", 0, 1, True)
    num("gap_check", 0, 1, True)
    num("sparse_check", 0, 1, True)
    num("elapsed_check", 0, 1, True)
    num("spacing_check", 0, 1, True)
    num("bridge_check", 0, 1, True)
    num("cross_tolerance_s", 0, 3600)
    num("gap_minutes", 1, 10080, True)
    num("anchor_min_pairs", 3, 100000, True)
    num("anchor_search_window_s", 1, 86400)
    num("anchor_cluster_s", 0.5, 600)
    num("anchor_min_fraction", 0.1, 1.0)
    num("verify_sample", 0, 100000, True)
    num("max_stored_per_kind", 10, 5000, True)
    num("file_order_max_regression_rate", 0, 1)
    us = raw.get("untrusted_sources") or []
    if isinstance(us, str):
        us = us.split(",")
    p["untrusted_sources"] = sorted({x.strip() for x in us if x and NAME_RE.match(x.strip())})
    return p


def epoch(iso):
    return datetime.fromisoformat(iso).timestamp()


def _sc(start, end):
    sql, params = " AND timestamp IS NOT NULL", []
    if start:
        sql += " AND timestamp >= ?"
        params.append(start)
    if end:
        sql += " AND timestamp <= ?"
        params.append(end)
    return sql, params


def _an(kind, severity, explanation, detail, source=None, file_id=None, event_id=None, event2_id=None, mag=0.0):
    return {"kind": kind, "severity": severity, "source_type": source, "evidence_file_id": file_id,
            "event_id": event_id, "event2_id": event2_id, "detail": detail, "explanation": explanation, "mag": mag}


def _source_stats(conn, inv, start, end, *, defer_files=False):
    sc, sp = _sc(start, end)
    # The source/time index covers this query when the order scan collects
    # time zone and file counts. Avoid reading all evidence rows twice.
    if defer_files and not start and not end:
        # One index scan for counts, then two index seeks per source.
        # Avoid computing min/max on every timestamp in large cases.
        result = {}
        for src, count in conn.execute(
                "SELECT source_type, COUNT(*) AS n FROM events WHERE investigation_id=? "
                "AND timestamp IS NOT NULL GROUP BY source_type ORDER BY n DESC", (inv,)):
            bounds = " FROM events WHERE investigation_id=? AND source_type=? AND timestamp IS NOT NULL"
            first = conn.execute("SELECT MIN(timestamp)" + bounds, (inv, src)).fetchone()[0]
            last = conn.execute("SELECT MAX(timestamp)" + bounds, (inv, src)).fetchone()[0]
            result[src] = dict(events=count, first=first, last=last, tz_assumed=0, files=0)
        return result
    fields = "0 AS tz, 0 AS f" if defer_files else (
        "COALESCE(SUM(tz_assumed), 0) AS tz, COUNT(DISTINCT evidence_file_id) AS f")
    rows = conn.execute(
        "SELECT source_type AS s, COUNT(*) AS n, MIN(timestamp) AS a, MAX(timestamp) AS b, "
        + fields + " FROM events WHERE investigation_id = ?" + sc +
        " GROUP BY source_type ORDER BY n DESC", [inv] + sp)
    return {r["s"]: {"events": r["n"], "tz_assumed": r["tz"], "first": r["a"], "last": r["b"], "files": r["f"]}
            for r in rows}


def _cadence_shift(recs, i, back, tol, allow_sparse=False):
    """Check only observed reversals. Exclude both intervals touching the suspect record."""
    left, right = min(i, 6), min(len(recs)-i-1, 5)
    sparse = left < 6 or right < 5
    if sparse and (not allow_sparse or min(left, right) < 4):
        return None
    if sparse and any(r[2] != recs[i][2] for r in recs[i-left:i+right+1]):
        return None
    # A plateau or a second reversal cannot form a positive regular cadence.
    if (recs[i-1][1] <= recs[i-2][1] or recs[i+2][1] <= recs[i+1][1]):
        return None
    a, b = epoch(recs[i-2][1]), epoch(recs[i-1][1])
    c, d = epoch(recs[i+1][1]), epoch(recs[i+2][1])
    # Even the widest accepted band is within 10% of one period.
    if max(b-a, d-c)*.9 > min(b-a, d-c)*1.1 + 1e-6:
        return None
    before = [epoch(recs[k][1]) for k in range(i-left, i-2)] + [a,b]
    after = [c,d] + [epoch(recs[k][1]) for k in range(i+3, i+right+1)]
    gaps = [b-a for seq in (before, after) for a, b in zip(seq, seq[1:])]
    period = statistics.median(gaps)
    margin = period * (.01 if sparse else .1)
    if period <= 0 or any(abs(g-period) > margin for g in gaps):
        return None
    # A late record resumes the old schedule. A persistent clock shift
    # continues at the usual interval from the suspect timestamp.
    shift = period + back
    if shift <= tol + margin:
        return None
    if abs(after[0] - before[-1] - 2*period) <= 2*margin:
        step = False
    elif abs(after[0] - before[-1] + back - period) <= margin:
        step = True
    else:
        return None
    return step, round(period, 3), round(shift, 3)


def _gap_phase(recs, i, tol, gap_seconds, minimum=6, bridge=False):
    """Infer only position within a cycle. The number of missing periods is unknown."""
    left, right = min(i, 6), min(len(recs)-i-1, 6)
    if min(left, right) < minimum:
        return None
    # A viable gap spans over three periods and has less than one
    # eighth of a period of accumulated uncertainty. Even the adjacent
    # intervals must therefore agree within 2 * (1/8) / (3+2) of a period.
    prev_end, prev_start = epoch(recs[i-1][1]), epoch(recs[i-2][1])
    prev_interval = prev_end-prev_start
    if prev_interval <= 1.95*tol:
        return None
    next_end, next_start = epoch(recs[i+2][1]), epoch(recs[i+1][1])
    next_interval = next_end-next_start
    if abs(prev_interval-next_interval) > .052*prev_interval:
        if not bridge or min(left, right) < 6 or next_interval <= 0:
            return None
        ratio = max(prev_interval, next_interval)/min(prev_interval, next_interval)
        if min(abs(ratio-k) for k in (2, 3)) > .02:
            return None
    block = recs[i-left:i+right+1]
    if any(r[2] != block[0][2] for r in block):
        return None
    before = [epoch(r[1]) for r in block[:left-2]] + [prev_start, prev_end]
    suspect = epoch(recs[i][1])
    after = [next_start, next_end] + [epoch(r[1]) for r in block[left+3:]]
    intervals = [b-a for seq in (before, after) for a, b in zip(seq, seq[1:])]
    period = statistics.median(intervals)
    gap = max(suspect-before[-1], after[0]-suspect)
    if period <= 2*tol or gap <= max(gap_seconds, 3*period):
        return None
    # Errors in the estimated period accumulate across unobserved cycles.
    # Abstain if that uncertainty can explain the apparent discrepancy.
    spread = max(abs(g-period) for g in intervals)
    margin = max(.002, spread) * (gap/period + 2)
    sparse = min(left, right) < 6
    skipped = 0
    if margin >= period/8 and bridge and not sparse:
        # One interval per side may span two or three cycles. Infer the
        # period only from single cycles observed repeatedly on both sides.
        multiples = [round(x/period) for x in intervals]
        if (any(k not in (1, 2, 3) for k in multiples)
                or min(multiples[:5].count(1), multiples[5:].count(1)) < 4):
            return None
        skipped = sum(k-1 for k in multiples)
        if not skipped:
            return None
        period = statistics.median(x for x, k in zip(intervals, multiples) if k == 1)
        if period <= 2*tol or gap <= max(gap_seconds, 3*period):
            return None
        spread = max(abs(x-k*period) for x, k in zip(intervals, multiples))
        margin = max(.002, spread) * (gap/period + 2)
    if margin >= period/(16 if sparse else 8):
        return None
    phase = math.remainder(suspect-before[-1], period)
    if abs(phase) <= max(tol+margin, 2*margin):
        return None
    if abs(math.remainder(after[0]-before[-1], period)) <= margin:
        sustained = False
    elif abs(math.remainder(after[0]-suspect, period)) <= margin:
        sustained = True
    else:
        return None
    return sustained, dict(period_s=round(period, 3), phase_s=round(phase, 3),
                           uncertainty_s=round(margin, 3), gap_s=round(gap, 3),
                           observations_before=left, observations_after=right, sparse=sparse,
                           classification_basis="schedule_across_gap",
                           **({"skipped_cycles": skipped, "provisional": True} if skipped else {}))


def _schedule_flag(recs, i, assessment):
    sustained, detail = assessment
    kind = "schedule_shift" if sustained else "schedule_outlier"
    n = detail["observations_after"]
    outcome = (f"The next {n} records keep the new timing." if sustained else
               f"The next {n} records resume the original timing.")
    if detail.get("skipped_cycles"):
        outcome += " Nearby intervals include whole missing cycles. The classification is provisional."
    if detail["sparse"]:
        outcome += " This classification is provisional due to limited observations."
    return _an(kind, "notice",
               f"After a gap, this record differs by {abs(detail['phase_s']):g} s from the nearest expected "
               f"point on a {detail['period_s']:g} s cycle. {outcome} A changed schedule or a clock change "
               "could explain this. The number of skipped cycles and the absolute shift are unknown.",
               detail, recs[i][2], recs[i][3], recs[i][0], recs[i-1][0], abs(detail["phase_s"]))


def _elapsed_support(recs, i, back, current_s):
    """Compare continuation with recovery without assuming a fixed record rate."""
    # Exclude the suspect record and both adjacent gaps from reference spans.
    # A span may cover different numbers of log records in each neighborhood.
    if i < 5 or len(recs)-i-1 < 5:
        return None
    left = recs[max(0, i-12):i]
    right = recs[i+1:i+13]
    neighborhoods = []
    for group in (left, right):
        times = []
        last = None
        for row in group:
            if row[2] != recs[i][2]:
                return None
            if times and row[1] < last:
                return None
            if not times or row[1] != last:
                times.append(epoch(row[1]))
            last = row[1]
        if len(times) < 3:
            return None
        neighborhoods.append(times)
    before, after = neighborhoods
    # Require support on both sides, and abstain if measuring from the
    # previous timestamp (an isolated late event) gives similar support.
    def spans(times):
        return sorted(b-a for i, a in enumerate(times) for b in times[i+1:i+5])

    def support(values, t, tolerance):
        start = bisect_left(values, t-tolerance)
        return bisect_left(values, t+tolerance, start)-start

    earlier, later = spans(before), spans(after)
    for k, stamp in enumerate(after[:3]):
        elapsed = stamp-current_s
        margin = min(back/6, 1.5, max(.06, elapsed*.0001))
        if elapsed <= back+margin:
            continue
        a, b = support(earlier, elapsed, margin), support(later, elapsed, margin)
        # Require an extra occurrence when the comparison band exceeds
        # one part in a thousand. Short spans coincide by chance more often.
        if not a or not b or (a+b < 3 and margin > .001*elapsed):
            continue
        recovered = stamp-before[-1]
        if support(earlier, recovered, margin) or support(later, recovered, margin):
            continue
        return dict(classification_basis="recurring_elapsed_time", provisional=True,
                    elapsed_s=round(elapsed, 3), recovery_span_s=round(recovered, 3),
                    margin_s=round(margin, 3), distinct_before=len(before), distinct_after=len(after),
                    matches_before=a, matches_after=b, following_distinct_index=k+1)
    return None


def _spacing_support(recs, i, previous, current, following):
    """A return to the old timeline would compress two intervals into less than half of one."""
    if i < 4 or i+4 >= len(recs) or following < previous:
        return None
    groups = recs[i-4:i], recs[i+1:i+5]
    gaps = []
    for group in groups:
        if any(row[2] != recs[i][2] for row in group):
            return None
        t = [epoch(row[1]) for row in group]
        gaps.extend(b-a for a, b in zip(t, t[1:]))
    gaps.sort()
    low, high = gaps[0], gaps[-1]
    # Allow one short gap in the reference distribution, but recovery
    # must still be faster than half of even that shortest interval.
    if low <= 0 or high > 2.5*gaps[1] or following-previous >= low/2:
        return None
    if gaps[1] <= following-current <= high:
        return dict(classification_basis="local_spacing", provisional=True,
                    shortest_s=round(low, 3), longest_s=round(high, 3),
                    recovery_span_s=round(following-previous, 3), elapsed_s=round(following-current, 3))
    return None


def _detect_order(conn, inv, start, end, p, names, include_ntp=False, expected=None, source_stats=None):
    sc, sp = _sc(start, end)
    tol = p["order_tolerance_s"]
    gap_seconds = p["gap_minutes"] * 60
    minimum = 4 if p["sparse_check"] else 6
    # Project the extra fields only for scopes that contain Zeek data.
    columns = (", CASE WHEN source_type='zeek' AND event_type='ntp_response' "
               "THEN json_extract(extra_json, '$.ntp_transmit_s') END, source_ip, destination_ip"
               if include_ntp else "")
    if source_stats is not None:
        columns += ", tz_assumed"
    # On full cases, let SQLite traverse the file/line index rather than
    # sorting every event. Unary plus disqualifies the unordered case index
    # without changing the integer case predicate. Keep time ranges indexed.
    ordered = expected is not None and type(inv) is int and not start and not end
    if ordered:
        predicate = ("+investigation_id = ? AND evidence_file_id IN "
                     "(SELECT id FROM evidence_files WHERE investigation_id = ?)")
        params = [inv, inv]
    else:
        predicate, params = "investigation_id = ?", [inv] + sp
    rows = conn.execute(
        f"SELECT id, timestamp, source_type, evidence_file_id{columns} FROM events WHERE "
        + predicate + sc + " ORDER BY evidence_file_id, source_line", params)
    found, fstats = [], {}
    minutes_by_source = defaultdict(set)
    rows.row_factory = None
    for f, grp in groupby(rows, key=lambda r: r[3]):
        recs = list(grp)
        in_file = set()
        st = {"filename": names.get(f, ("", ""))[0], "source": recs[0][2], "events": len(recs), "regressions": 0,
              "steps": 0, "minor": 0, "max_seconds_back": 0.0}
        prev = recs[0]
        phase_check = p["gap_check"] and p["cadence_check"] and len(recs) >= 2*minimum+1
        if include_ntp:
            responses = defaultdict(list)
            for record in recs:
                eid, stamp, _, _, transmit, client, server = record[:7]
                if transmit is not None and client:
                    trace = responses[client]
                    # Duplicate observations of one response provide only one timestamp.
                    if not trace or trace[-1][2] != server or trace[-1][3] != transmit:
                        trace.append((eid, stamp, server, transmit))
            if responses:
                found.extend(_ntp_gap_changes(f, responses, p))
                # A server timestamp provides stronger context than an inferred cycle.
                phase_check = False
            del responses
        last_minute = None
        for i, cur in enumerate(recs):
            # The order scan already visits every scoped timestamp. Reuse
            # these minute buckets for gap detection instead of scanning again.
            if source_stats is not None:
                if (not i or cur[2] != prev[2]) and cur[2] not in in_file and f is not None:
                    source_stats[cur[2]]["files"] += 1
                    in_file.add(cur[2])
                if cur[-1]:
                    source_stats[cur[2]]["tz_assumed"] += cur[-1]
            if i and cur[1] == prev[1] and cur[2] == prev[2]:
                prev = cur
                continue
            minute = cur[1][:16]
            if minute != last_minute or cur[2] != prev[2]:
                minutes_by_source[cur[2]].add(minute)
            if (phase_check and minute != last_minute and minimum <= i < len(recs)-minimum
                    and cur[1] > prev[1] > recs[i-2][1] and recs[i+2][1] > recs[i+1][1]
                    and (gap_seconds < 600 or minute[:15] != last_minute[:15])
                    and epoch(cur[1])-epoch(prev[1]) > gap_seconds):
                assessment = _gap_phase(recs, i, tol, gap_seconds, minimum, p["bridge_check"])
                if assessment:
                    found.append(_schedule_flag(recs, i, assessment))
            last_minute = minute
            if cur[1] >= prev[1]:
                prev = cur
                continue
            prev_id, prev_t = prev[:2]
            cur_id, cur_t = cur[:2]
            prev = cur
            previous_s, current_s = epoch(prev_t), epoch(cur_t)
            back = previous_s - current_s
            nxt = recs[i + 1][1] if i + 1 < len(recs) else None
            following_s = epoch(nxt) if nxt else None
            phase = (_gap_phase(recs, i, tol, gap_seconds, minimum, p["bridge_check"])
                     if phase_check and back > tol and nxt and following_s-current_s > gap_seconds else None)
            cadence = (_cadence_shift(recs, i, back, tol, p["sparse_check"])
                       if not phase and p["cadence_check"] else None)
            if back <= tol and cadence is None:
                st["minor"] += 1
                continue
            st["max_seconds_back"] = max(st["max_seconds_back"], back)
            step = nxt is not None and following_s < previous_s - tol
            sev = "warning" if back >= 60 else "notice"
            detail = {"previous_timestamp": prev_t, "timestamp": cur_t, "seconds_earlier": round(back, 3),
                      "file": st["filename"]}
            context = ""
            if phase:
                step, schedule = phase
                detail.update(schedule)
                context = (" A stable schedule on both sides of the gap supports a sustained shift."
                           if step else " After the gap, the earlier recording schedule resumes.")
            elif cadence:
                step, period, shift = cadence
                detail.update(period_s=period, schedule_deviation_s=shift,
                              observations_before=min(6, i), observations_after=min(5, len(recs)-i-1),
                              sparse=i < 6 or i+5 >= len(recs))
                context = (f" The surrounding records are spaced about {period:g} s apart. "
                           f"This timestamp is {shift:g} s earlier than that schedule predicts.")
            elif p["irregular_check"] and not step and nxt:
                # Tolerance gates the *initial* reversal. An irregular clock
                # can nearly catch up on the next sample without recovering.
                if cur_t <= nxt < prev_t and i+2 < len(recs) and nxt <= recs[i+2][1]:
                    step = True
                    detail.update(following_timestamp=nxt, classification_basis="partial_recovery")
                    context = (" The next record advances or holds steady but is still earlier than the "
                               "pre-jump time. The following record does not reverse again.")
                elif (p["elapsed_check"] and following_s >= previous_s
                      and (support := _elapsed_support(recs, i, back, current_s))):
                    step = True
                    detail.update(support, following_timestamp=nxt)
                    context = (f" A span of {support['elapsed_s']:g} s from this record recurs on both sides "
                               "despite uneven intervals. Measuring from the prior record lacks that support. "
                               "This classification is provisional. Coincidence or logging delays remain possible.")
                elif (p["elapsed_check"] and p["spacing_check"]
                      and (support := _spacing_support(recs, i, previous_s, current_s, following_s))):
                    step = True
                    detail.update(support, following_timestamp=nxt)
                    context = (f" The next interval fits the six surrounding gaps "
                               f"({support['shortest_s']:g} to {support['longest_s']:g} s). "
                               "A return to the prior timeline would take less than half the shortest gap. "
                               "This inference is provisional. A sudden burst could look similar.")
                elif following_s - previous_s > back:
                    detail.update(following_timestamp=nxt, classification_basis="gap_after_reversal")
                    context = (" The gap before the next record could conceal a continuing shift. "
                               "Timing alone cannot distinguish that from an isolated late record.")
            if detail.get("skipped_cycles"):
                context += " Nearby intervals include whole missing cycles. The classification is provisional."
            if detail.get("sparse"):
                context += " Limited observations make this classification provisional."
            if step:
                st["steps"] += 1
                found.append(_an("clock_step", sev,
                                 f"Timestamps in this file jump back by {back:.1f} s here.{context} "
                                 "Later records suggest a shifted clock. Possible causes include a clock adjustment, a timezone or "
                                 "daylight-saving change, merged or rotated files, or a restart with a wrong clock. A "
                                 "timestamp anomaly alone does not show that anyone changed the clock or the log.",
                                 detail, recs[0][2], f, cur_id, prev_id, back))
            else:
                st["regressions"] += 1
                found.append(_an("order_regression", sev,
                                 f"This record is {back:.1f} s earlier than the previous parsed record in the same file.{context} "
                                 "There is insufficient evidence of a sustained clock shift. Services such as web servers log the request start time, so slow "
                                 "requests can appear late. This is not evidence of tampering.",
                                 detail, recs[0][2], f, cur_id, prev_id, back))
        bad = st["regressions"] + st["steps"]
        st["rate"] = round(bad / st["events"], 6)
        st["reliable"] = st["steps"] == 0 and st["rate"] <= p["file_order_max_regression_rate"]
        fstats[str(f)] = st
    if ordered and sum(v["events"] for v in fstats.values()) != expected:
        # A damaged file reference must not silently remove events.
        if source_stats is not None:
            for item in source_stats.values():
                item.update(files=0, tz_assumed=0)
        return _detect_order(conn, inv, start, end, p, names, include_ntp, source_stats=source_stats)
    return found, fstats, minutes_by_source


def _minute(dt):
    return dt.strftime("%Y-%m-%dT%H:%M")


def _detect_gaps(conn, inv, p, minutes_by_source):
    thr, out = p["gap_minutes"], []
    # Each interval is strictly inside the scope. Already-indexed minutes
    # give exact evidence of other active sources without scanning events again.
    buckets = {s: sorted(minutes_by_source.pop(s)) for s in sorted(minutes_by_source)}
    for s, keys in buckets.items():
        gaps = []
        da = datetime.fromisoformat(keys[0])
        for key in keys[1:]:
            db_ = datetime.fromisoformat(key)
            minutes = (db_ - da).total_seconds() / 60
            if minutes > thr:
                gaps.append((minutes, da, db_))
            da = db_
        gaps.sort(key=lambda g: -g[0])
        for minutes, da, db_ in gaps[:20]:
            lo, hi = _minute(da + timedelta(minutes=1)), _minute(db_)
            others = [name for name, active in buckets.items()
                      if name != s and bisect_left(active, lo) < bisect_left(active, hi)]
            before = conn.execute(
                "SELECT id FROM events WHERE investigation_id = ? AND source_type = ? AND timestamp >= ? AND timestamp < ? "
                "ORDER BY timestamp DESC, id DESC LIMIT 1", (inv, s, _minute(da), _minute(da + timedelta(minutes=1)))).fetchone()
            after = conn.execute(
                "SELECT id FROM events WHERE investigation_id = ? AND source_type = ? AND timestamp >= ? AND timestamp < ? "
                "ORDER BY timestamp, id LIMIT 1", (inv, s, _minute(db_), _minute(db_ + timedelta(minutes=1)))).fetchone()
            text = (f"{s} recorded no events for {int(minutes)} minutes ({_minute(da)} to {_minute(db_)} UTC)"
                    + (f" while {', '.join(others)} kept recording, so the silence is specific to this source."
                       if others else " and no other source recorded events either, so the system may simply have been quiet.")
                    + " A gap can be genuine inactivity, log rotation, a file that was not collected, or a parser limit. "
                    "It is not evidence of deletion.")
            out.append(_an("gap", "notice" if others else "info", text,
                           {"from": _minute(da), "to": _minute(db_), "minutes": int(minutes), "other_sources_active": others},
                           s, None, before["id"] if before else None, after["id"] if after else None, minutes))
    return out


def _detect_timezone(stats):
    return [_an("timezone_assumed", "info",
                f"{v['tz_assumed']} of {v['events']} {s} events come from logs with no timezone. UTC was assumed, so "
                "their order against other sources depends on that assumption.",
                {"events": v["events"], "assumed": v["tz_assumed"]}, s, None, None, None, v["tz_assumed"])
            for s, v in stats.items() if v["tz_assumed"]]


def _verify(conn, inv, start, end, p, stats):
    if p["verify_sample"] <= 0:
        return [], {}
    sc, sp = _sc(start, end)
    out, norm = [], {}
    for s, v in stats.items():
        step = max(1, v["events"] // p["verify_sample"])
        rows = conn.execute(
            "SELECT id, timestamp, tz_assumed, raw_evidence FROM events WHERE investigation_id = ? AND source_type = ?"
            + sc + " AND id % ? = 0 ORDER BY id LIMIT ?", [inv, s] + sp + [step, p["verify_sample"] * 2]).fetchall()
        counts, bad = Counter(), []
        for r in rows:
            verdict = verify_stored(s, r["raw_evidence"], r["timestamp"], r["tz_assumed"])
            counts[verdict] += 1
            if verdict == "mismatch" and len(bad) < 5:
                bad.append({"event_id": r["id"], "stored": r["timestamp"],
                            "raw_text": original_timestamp_text(s, r["raw_evidence"])[0]})
        norm[s] = {"checked": len(rows), "match": counts["match"], "mismatch": counts["mismatch"],
                   "unparsed": counts["unparsed"], "examples": bad}
        if counts["mismatch"]:
            out.append(_an("normalization_mismatch", "warning",
                           f"For {counts['mismatch']} of {len(rows)} sampled {s} events, the stored timestamp or timezone "
                           "flag differs from a fresh parse of the timestamp text in the raw record. Check the parser for "
                           "this log format. The raw record is unchanged and remains the original.",
                           {"examples": bad}, s, None, bad[0]["event_id"], None, counts["mismatch"]))
    return out, norm


def _expr(field):
    if not FIELD_RE.match(field):
        raise ValueError(field)
    return "json_extract(extra_json, '$.%s')" % field[6:]


def _judge(rule, ha, hb, cands, p):
    base = {"rule": rule["id"], "source_type": rule["source"], "host": hb, "reference_host": ha,
            "candidates": len(cands), "pairs": 0, "offset_seconds": None, "spread_seconds": None,
            "significant": False, "examples": []}
    if len(cands) < p["anchor_min_pairs"]:
        return dict(base, status="insufficient",
                    reason=f"{len(cands)} unambiguous matching events found, {p['anchor_min_pairs']} required.")
    m = statistics.median(c[0] for c in cands)
    inl = [c for c in cands if abs(c[0] - m) <= p["anchor_cluster_s"]]
    if len(inl) < p["anchor_min_pairs"] or len(inl) / len(cands) < p["anchor_min_fraction"]:
        return dict(base, status="rejected",
                    reason=f"The time differences do not cluster: {len(inl)} of {len(cands)} lie within "
                           f"{p['anchor_cluster_s']:g} s of the median ({m:.1f} s). The matched events are probably not "
                           "the same occurrence, so no offset is claimed.")
    off = statistics.median(c[0] for c in inl)
    spread = max(c[0] for c in inl) - min(c[0] for c in inl)
    sig = abs(off) > p["cross_tolerance_s"]
    return dict(base, status="accepted", offset_seconds=round(off, 3), pairs=len(inl), spread_seconds=round(spread, 3),
                significant=sig,
                reason=(f"{len(inl)} of {len(cands)} unambiguous matches agree within {p['anchor_cluster_s']:g} s. "
                        + ("The offset exceeds the cross-source tolerance." if sig else
                           "The offset is within the cross-source tolerance, so no correction is suggested.")),
                examples=[{"a": c[1], "b": c[2], "delta": round(c[0], 3)} for c in inl[:5]])


def _relative_changes(rule, ha, hb, candidates, p):
    """Check local changes in paired times without assuming a sampling rate or correcting a clock."""
    radius = p["anchor_cluster_s"]
    threshold = max(2 * radius, p["cross_tolerance_s"])
    minimum = max(10, p["anchor_min_pairs"])
    if len(candidates) < minimum:
        return
    # A local shift requires at least one adjacent delta beyond the threshold.
    # A tightly bounded global range rules that out without sorting each file.
    if max(c[0] for c in candidates) - min(c[0] for c in candidates) <= threshold:
        return
    groups = defaultdict(list)
    for delta, aid, bid, afile, aline, bfile, bline, stamp in candidates:
        if aline is not None and bline is not None:
            groups[afile, bfile].append((aline, bline, delta, aid, bid, stamp))
    for pairs in groups.values():
        if len(pairs) < minimum:
            continue
        pairs.sort()
        disorder = any(a[0] >= b[0] or a[1] >= b[1] for a, b in zip(pairs, pairs[1:]))
        if disorder:
            if not p["gap_check"] or not p["bridge_check"]:
                continue
            # Remote order inversions need not invalidate a sound local
            # comparison. Check the same consecutive block in both files.
            second = sorted(pairs, key=lambda row: row[1])
        values = [r[2] for r in pairs]
        for i in range(5, len(values)-4):
            if abs(values[i]-values[i-1]) <= threshold:
                continue
            before = values[i-5:i]
            baseline = statistics.median(before)
            delta = values[i] - baseline
            if abs(delta) <= threshold or any(abs(v-baseline) > radius for v in before):
                continue
            sparse_end = False
            after = values[i:i+5]
            level = statistics.median(after)
            if abs(level-baseline) > threshold and all(abs(v-level) <= radius for v in after):
                kind = "relative_clock_step"
                delta = level-baseline
                message = "The new difference persists across five paired lookups."
                stop = i+5
            elif i+5 < len(values) and all(abs(v-baseline) <= radius for v in values[i+1:i+6]):
                kind = "relative_time_outlier"
                message = "The next five pairs return to the earlier range."
                stop = i+6
            elif (p["gap_check"] and p["bridge_check"] and p["sparse_check"] and i+5 == len(values)
                  and all(abs(v-baseline) <= radius/2 for v in before+after[1:])):
                sparse_end = True
                kind = "relative_time_outlier"
                message = "The last four pairs return to the earlier range."
                stop = i+5
            else:
                continue
            context = {}
            if disorder or sparse_end:
                # A single co-timed burst is insufficient. Seek the next
                # distinct tick, without skipping contradictory observations.
                first = i if kind == "relative_clock_step" else i+1
                expected = level if kind == "relative_clock_step" else baseline
                while (stop < min(i+16, len(values))
                       and pairs[first][5] == pairs[stop-1][5]
                       and abs(values[stop]-expected) <= radius):
                    stop += 1
                local = pairs[i-5:stop]
                if ((disorder and local != second[i-5:stop])
                        or any(a[0] >= b[0] or a[1] >= b[1] for a, b in zip(local, local[1:]))):
                    continue
                ref = [epoch(x[5]) for x in local]
                # Measure the gap on the reference side. A shift in the
                # comparison sensor must not be able to manufacture a gap.
                gap = ref[5]-ref[4]
                if (gap <= p["gap_minutes"]*60 or ref != sorted(ref)
                        or len(set(ref[:5])) < 2 or len(set(ref[first-i+5:])) < 2):
                    continue
                context = dict(classification_basis="local_paired_gap", gap_s=round(gap, 3),
                               provisional=True)
                message += f" The reference stream has a {gap:g} s gap between paired observations."
                if disorder:
                    message += " Order agrees locally despite inversions elsewhere."
                if sparse_end:
                    context["sparse"] = True
                message += " This finding is provisional."
            detail = dict(host=hb, reference_host=ha, baseline_s=round(baseline, 3), **context,
                          change_s=round(delta, 3), pairs=[(r[3], r[4]) for r in pairs[i-5:stop]])
            yield _an(kind, "notice",
                      f"The time difference between {hb} and {ha} changes by {delta:+.2f} s relative "
                      f"to the previous five paired lookups. {message} This could reflect clock changes "
                      "or variable recording delays. Neither clock is established as correct.",
                      detail, rule["source"], None, pairs[i][3], pairs[i][4], abs(delta))


def estimate_offsets(conn, inv, start, end, p, changes=None):
    out = []
    sc, sp = _sc(start, end)
    for rule in ANCHOR_RULES:
        exprs = [_expr(k) for k in rule["keys"]]
        sql = (f"SELECT id, timestamp, host, {', '.join(exprs)}, evidence_file_id, source_line FROM events WHERE investigation_id = ? "
               "AND source_type = ? AND host IS NOT NULL" + sc)
        params = [inv, rule["source"]] + sp
        if rule.get("event_types"):
            sql += " AND event_type IN (%s)" % ",".join("?" * len(rule["event_types"]))
            params += rule["event_types"]
        buckets = defaultdict(dict)
        rows = conn.execute(sql, params)
        rows.row_factory = None
        for r in rows:
            key = r[3:-2]
            if None in key:
                continue
            # Repeated lookups cannot become unambiguous later in the scan.
            by = buckets[key]
            by[r[2]] = None if r[2] in by else (r[0], r[1], r[-2], r[-1])
        hosts = sorted({h for by in buckets.values() for h in by})
        for i, ha in enumerate(hosts):
            for hb in hosts[i + 1:]:
                cands = []
                for by in buckets.values():
                    a, b = by.get(ha), by.get(hb)
                    if a and b:
                        d = 0.0 if a[1] == b[1] else epoch(b[1]) - epoch(a[1])
                        if abs(d) <= p["anchor_search_window_s"]:
                            cands.append((d, a[0], b[0], a[2], a[3], b[2], b[3], a[1]))
                if changes is not None and p["irregular_check"]:
                    changes.extend(_relative_changes(rule, ha, hb, cands, p))
                out.append(_judge(rule, ha, hb, cands, p))
    return out


def _ntp_gap_changes(fid, responses, p):
    """Compare capture and server clocks within one file and client. Leave UTC untouched."""
    radius = p["anchor_cluster_s"]
    threshold = max(p["cross_tolerance_s"], 2*radius)
    short = p["sparse_check"]
    gap = p["gap_minutes"]*60
    for client, trace in responses.items():
        # The shortest usable series has two baseline points, the candidate
        # and a distinct subsequent transmission. Never extrapolate at EOF.
        last_epoch = None
        last_index = -1
        for i in range(2 if short else 3, len(trace)-(1 if short else 3)):
            current, previous = trace[i], trace[i-1]
            if (type(current[3]) not in (int, float) or type(previous[3]) not in (int, float)
                    or current[3]-previous[3] <= gap):
                continue
            # A stable previous cluster cannot produce a material change
            # if even the adjacent difference is within this lower bound.
            prev_time = last_epoch if last_index == i-1 else epoch(previous[1])
            last_index, last_epoch = i, epoch(current[1])
            wall_gap = last_epoch-prev_time
            if abs(wall_gap - (current[3]-previous[3])) <= threshold-radius:
                continue
            left_count, right_count = min(i, 3), min(len(trace)-i-1, 3)
            sparse = min(left_count, right_count) < 3
            window = trace[i-left_count:i+right_count+1]
            if not all(r[2] and type(r[3]) in (float, int) and math.isfinite(r[3]) and r[3] > 0 for r in window):
                continue
            if any(a[3] >= b[3] for a, b in zip(window, window[1:])):
                continue
            offsets = [epoch(r[1])-r[3] for r in window]
            if any(abs(v) > p["anchor_search_window_s"] for v in offsets):
                continue
            prior, point, following = offsets[:left_count], offsets[left_count], offsets[left_count+1:]
            before, after = statistics.median(prior), statistics.median(following)
            # Require tighter agreement on short excerpts. Never discard
            # available observations just to make an unstable cluster fit.
            tolerance = min(radius, .25) if sparse else radius
            if any(abs(v-before) > tolerance for v in prior) or abs(point-before) <= threshold:
                continue
            if all(abs(v-before) <= tolerance for v in following):
                kind, delta = "ntp_time_outlier", point-before
                context = "Subsequent timing returns to the previous range."
            elif abs(after-before) > threshold and all(abs(v-after) <= tolerance for v in offsets[left_count:]):
                # A switch from one time server to another can mimic a lasting change.
                left, right = ({r[2] for r in side} for side in (window[:left_count], window[left_count:]))
                if left.isdisjoint(right) and min(len(left), len(right)) < 2:
                    continue
                kind, delta = "ntp_offset_shift", after-before
                context = "Subsequent timing supports a change in offset."
            else:
                continue
            if sparse:
                context += (f" Limited evidence ({left_count} earlier, {right_count} later distinct transmissions). "
                            "Treat this classification as provisional.")
            detail = dict(change_s=round(delta, 3), gap_s=round(current[3]-previous[3], 3),
                          sparse=sparse, observations_before=left_count, observations_after=right_count,
                          tolerance_s=tolerance,
                          offsets_s=[round(v, 3) for v in offsets], supporting_ids=[r[0] for r in window],
                          servers=[r[2] for r in window], classification_basis="ntp_transmit_time")
            yield _an(kind, "notice",
                      f"After a gap in NTP responses for {client}, capture time relative to server transmit "
                      f"time changes by {delta:+.3f} s. {context} Server error, transmission delays and "
                      "capture clock changes can all affect the difference. Neither clock is authoritative.",
                      detail, "zeek", fid, current[0], previous[0], abs(delta))


def _check_tunnel(conn, inv, start, end, p):
    assign = {}
    for r in conn.execute(
            "SELECT id, timestamp, json_extract(extra_json, '$.vpn_ip') AS v FROM events WHERE investigation_id = ? "
            "AND source_type = 'vpn' AND event_type = 'vpn_address_assigned' AND timestamp IS NOT NULL "
            "ORDER BY timestamp, id", (inv,)):
        if r["v"] and r["v"] not in assign:
            assign[r["v"]] = (r["timestamp"], r["id"])
    if not assign:
        return []
    first_vpn = conn.execute("SELECT MIN(timestamp) FROM events WHERE investigation_id = ? AND source_type = 'vpn' "
                             "AND timestamp IS NOT NULL", (inv,)).fetchone()[0]
    sc, sp = _sc(start, end)
    out, vips = [], list(assign)
    for i in range(0, len(vips), 400):
        chunk = vips[i:i + 400]
        marks = ",".join("?" * len(chunk))
        for r in conn.execute(
                "SELECT id, timestamp, source_ip, source_type FROM events WHERE investigation_id = ?" + sc +
                f" AND source_type != 'vpn' AND source_ip IN ({marks})", [inv] + sp + chunk):
            a_ts, a_id = assign[r["source_ip"]]
            if r["timestamp"] >= first_vpn:
                early = epoch(a_ts) - epoch(r["timestamp"])
                if early > p["cross_tolerance_s"]:
                    out.append(_an("precedes_tunnel_assignment", "warning",
                                   f"Traffic from tunnel address {r['source_ip']} was recorded {early:.0f} s before the VPN "
                                   "log first assigned that address, although the VPN log was recording at that time. "
                                   "Possible causes: a clock difference between the VPN host and this source, an assignment "
                                   "missing from the VPN log, or reuse of an address from a session the log did not capture. "
                                   "This is not evidence of tampering.",
                                   {"tunnel_ip": r["source_ip"], "event_timestamp": r["timestamp"],
                                    "assignment_timestamp": a_ts, "seconds_before": round(early, 3)},
                                   r["source_type"], None, r["id"], a_id, early))
    return out


def run_analysis(conn, investigation_id, start=None, end=None, params=None):
    """Runs every check, stores the results and returns the summary (with run_id). Evidence is not modified."""
    ensure_tables(conn)
    p, inv = clean_params(params), investigation_id
    names = {r["id"]: (r["filename"], r["source_type"]) for r in conn.execute(
        "SELECT id, filename, source_type FROM evidence_files WHERE investigation_id = ?", (inv,))}
    stats = _source_stats(conn, inv, start, end, defer_files=True)
    missing = {r["s"]: r["n"] for r in conn.execute(
        "SELECT source_type AS s, COUNT(*) AS n FROM events WHERE investigation_id = ? AND timestamp IS NULL "
        "GROUP BY source_type", (inv,))}
    order_an, fstats, minutes = _detect_order(conn, inv, start, end, p, names,
                                              include_ntp=p["gap_check"] and "zeek" in stats,
                                              expected=sum(s["events"] for s in stats.values()), source_stats=stats)
    norm_an, norm = _verify(conn, inv, start, end, p, stats)
    off_an = []
    offsets = (estimate_offsets(conn, inv, start, end, p, off_an)
               if any(rule["source"] in stats for rule in ANCHOR_RULES) else [])
    for o in offsets:
        if o["status"] == "accepted" and o["significant"]:
            ex = o["examples"][0]
            off_an.append(_an("cross_source_offset", "warning",
                              f"The clock of host {o['host']} reads {o['offset_seconds']:+.1f} s relative to host "
                              f"{o['reference_host']}, estimated from {o['pairs']} unambiguous matching lookups (spread "
                              f"{o['spread_seconds']:.1f} s). The estimate includes the real forwarding delay, which is "
                              "unknown. A clock offset is one explanation. NetCause does not correct stored timestamps.",
                              o, o["source_type"], None, ex["a"], ex["b"], abs(o["offset_seconds"])))
    miss_an = [_an("missing_timestamp", "info",
                   f"{n} {s} events have no usable timestamp. They are treated as ordering-only: their position is "
                   "bounded by neighbouring records in the same file and is never estimated.",
                   {"events": n}, s, None, None, None, n) for s, n in missing.items()]
    # A bounded time scope may exclude an earlier VPN assignment. Only
    # skip the tunnel pass if the full source inventory rules out VPN.
    tunnels = _check_tunnel(conn, inv, start, end, p) if start or end or "vpn" in stats else []
    allan = (order_an + _detect_gaps(conn, inv, p, minutes) + _detect_timezone(stats) + norm_an + off_an
             + tunnels + miss_an)

    counts = Counter(a["kind"] for a in allan)
    cap, keep, truncated = p["max_stored_per_kind"], [], {}
    for kind in counts:
        items = sorted((a for a in allan if a["kind"] == kind), key=lambda a: -a["mag"])
        truncated[kind] = len(items) > cap
        keep += items[:cap]
    summary = {"events": sum(v["events"] for v in stats.values()), "sources": stats, "counts": dict(counts),
               "stored": {k: min(v, cap) for k, v in counts.items()}, "truncated": truncated, "files": fstats,
               "normalization": norm, "offsets": offsets, "missing_timestamps": missing, "params": p,
               "scope": {"start": start, "end": end}}
    cur = conn.execute("INSERT INTO integrity_runs (investigation_id, scope_start, scope_end, params_json, summary_json) "
                       "VALUES (?,?,?,?,?)", (inv, start, end, json.dumps(p), json.dumps(summary, default=str)))
    run_id = cur.lastrowid
    conn.executemany(
        "INSERT INTO temporal_anomalies (run_id, investigation_id, kind, severity, source_type, evidence_file_id, "
        "event_id, event2_id, detail_json, explanation) VALUES (?,?,?,?,?,?,?,?,?,?)",
        [(run_id, inv, a["kind"], a["severity"], a["source_type"], a["evidence_file_id"], a["event_id"], a["event2_id"],
          json.dumps(a["detail"], default=str), a["explanation"]) for a in keep])
    conn.executemany(
        "INSERT INTO clock_offsets (run_id, rule, source_type, host, reference_host, offset_seconds, candidates, pairs, "
        "spread_seconds, status, significant, reason, examples_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(run_id, o["rule"], o["source_type"], o["host"], o["reference_host"], o["offset_seconds"], o["candidates"],
          o["pairs"], o["spread_seconds"], o["status"], int(o["significant"]), o["reason"], json.dumps(o["examples"]))
         for o in offsets])
    from database.db import checkpoint
    checkpoint(conn)
    conn.commit()
    return dict(summary, run_id=run_id)


# ---------------------------------------------------------------- reading results

def list_runs(conn, inv):
    ensure_tables(conn)
    return [dict(r) for r in conn.execute(
        "SELECT id, created_at, scope_start, scope_end FROM integrity_runs WHERE investigation_id = ? "
        "ORDER BY id DESC", (inv,))]


def latest_run_id(conn, inv):
    rows = list_runs(conn, inv)
    return rows[0]["id"] if rows else None


def get_run(conn, run_id):
    r = conn.execute("SELECT * FROM integrity_runs WHERE id = ?", (run_id,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["params"], d["summary"] = json.loads(d.pop("params_json")), json.loads(d.pop("summary_json"))
    return d


def fetch_anomalies(conn, run_id, kind=None, source=None, severity=None, limit=100, offset=0):
    sql, params = " FROM temporal_anomalies WHERE run_id = ?", [run_id]
    for col, val in (("kind", kind), ("source_type", source), ("severity", severity)):
        if val:
            sql += f" AND {col} = ?"
            params.append(val)
    total = conn.execute("SELECT COUNT(*)" + sql, params).fetchone()[0]
    rows = conn.execute("SELECT *" + sql + " ORDER BY CASE severity WHEN 'warning' THEN 0 WHEN 'notice' THEN 1 ELSE 2 END, id "
                        "LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["detail"] = json.loads(d.pop("detail_json"))
        d["detail_text"] = json.dumps(d["detail"], indent=2, default=str)
        out.append(d)
    return out, total


def anomalies_for_events(conn, run_id, ids):
    out, ids = defaultdict(list), list(ids)
    for i in range(0, len(ids), 400):
        chunk = ids[i:i + 400]
        wanted, marks = set(chunk), ",".join("?" * len(chunk))
        for r in conn.execute(
                "SELECT id, kind, severity, event_id, event2_id, explanation, detail_json FROM temporal_anomalies "
                f"WHERE run_id = ? AND (event_id IN ({marks}) OR event2_id IN ({marks}))", [run_id] + chunk + chunk):
            for eid in {r["event_id"], r["event2_id"]}:
                if eid in wanted:
                    out[eid].append({"id": r["id"], "kind": r["kind"], "severity": r["severity"],
                                     "explanation": r["explanation"], "detail": json.loads(r["detail_json"]),
                                     "event_id": r["event_id"], "event2_id": r["event2_id"]})
    return out


def run_offsets(conn, run_id):
    out = []
    for r in conn.execute("SELECT * FROM clock_offsets WHERE run_id = ? ORDER BY id", (run_id,)):
        d = dict(r)
        d["examples"] = json.loads(d.pop("examples_json") or "[]")
        d["significant"] = bool(d["significant"])
        out.append(d)
    return out


def estimated_for(offsets, source_type, host, ts_iso):
    """Estimated timestamp on the reference host's clock, or None. Never replaces the original."""
    for o in offsets:
        if o["source_type"] == source_type and o["host"] == host and o["status"] == "accepted" and o["significant"]:
            est = datetime.fromisoformat(ts_iso) - timedelta(seconds=o["offset_seconds"])
            return {"utc": est.isoformat(timespec="milliseconds"), "offset_seconds": o["offset_seconds"],
                    "reference_host": o["reference_host"], "pairs": o["pairs"], "rule": o["rule"]}
    return None


def annotate_events(conn, events, run_id):
    """Adds t_flags, est, ordering_only and order_anomaly to timeline rows. Does not change any timestamp."""
    for e in events:
        e["t_flags"], e["est"], e["ordering_only"], e["order_anomaly"] = [], None, False, False
    run = get_run(conn, run_id) if run_id else None
    if not run or not events:
        return events
    untrusted = set(run["params"].get("untrusted_sources", []))
    offsets = [o for o in run_offsets(conn, run_id) if o["status"] == "accepted" and o["significant"]]
    found = anomalies_for_events(conn, run_id, [e["id"] for e in events])
    for e in events:
        e["ordering_only"] = e["source_type"] in untrusted
        seen = set()
        for a in found.get(e["id"], []):
            if a["kind"] in seen:
                continue
            seen.add(a["kind"])
            info = KIND_INFO.get(a["kind"], {})
            e["t_flags"].append({"kind": a["kind"], "short": info.get("short", a["kind"]),
                                 "label": info.get("label", a["kind"]), "severity": a["severity"]})
        e["order_anomaly"] = bool(seen & {"order_regression", "clock_step"})
        e["est"] = estimated_for(offsets, e["source_type"], e.get("host"), e["timestamp"])
    return events


def event_temporal(conn, ev, run_id):
    text, kind = original_timestamp_text(ev["source_type"], ev["raw_evidence"])
    out = {"original_text": text, "format": kind, "normalized_utc": ev["timestamp"],
           "tz_assumed": bool(ev["tz_assumed"]), "check": "unparsed", "estimated": None, "ordering_only": False,
           "anomalies": []}
    if text:
        out["check"] = verify_stored(ev["source_type"], ev["raw_evidence"], ev["timestamp"], ev["tz_assumed"])
    run = get_run(conn, run_id) if run_id else None
    if run:
        out["ordering_only"] = ev["source_type"] in set(run["params"].get("untrusted_sources", []))
        offsets = [o for o in run_offsets(conn, run_id) if o["status"] == "accepted" and o["significant"]]
        out["estimated"] = estimated_for(offsets, ev["source_type"], ev.get("host"), ev["timestamp"])
        for a in anomalies_for_events(conn, run_id, [ev["id"]]).get(ev["id"], []):
            info = KIND_INFO.get(a["kind"], {})
            out["anomalies"].append(dict(a, label=info.get("label", a["kind"])))
    return out


def file_reliability(run):
    if not run:
        return {}
    return {int(k): v["reliable"] for k, v in run["summary"].get("files", {}).items()}


def po_events(conn, inv, start=None, end=None, limit=300, ids=None):
    sql = ("SELECT id, timestamp, source_type, host, evidence_file_id AS f, source_line AS ln, tz_assumed, description "
           "FROM events WHERE investigation_id = ?")
    params = [inv]
    if ids is not None:
        rows = []
        ids = list(ids)
        for i in range(0, len(ids), 400):
            chunk = ids[i:i + 400]
            rows += conn.execute(sql + " AND id IN (%s)" % ",".join("?" * len(chunk)), params + chunk).fetchall()
        rows.sort(key=lambda r: (r["timestamp"] is None, r["timestamp"] or "", r["id"]))
    else:
        if start:
            sql += " AND timestamp >= ?"
            params.append(start)
        if end:
            sql += " AND timestamp <= ?"
            params.append(end)
        rows = conn.execute(sql + " ORDER BY (timestamp IS NULL), timestamp, id LIMIT ?", params + [limit]).fetchall()
    return [{"id": r["id"], "source_type": r["source_type"], "host": r["host"], "file": r["f"], "line": (r["ln"] // 10 if r["source_type"] == "pcap" else r["ln"]),
             "ts": epoch(r["timestamp"]) if r["timestamp"] else None, "tz_assumed": r["tz_assumed"], "untrusted": False,
             "label": ((r["timestamp"] or "no timestamp")[:19].replace("T", " ") + " " + (r["description"] or ""))[:80]}
            for r in rows]


def list_experiments(conn, inv):
    ensure_tables(conn)
    out = []
    for r in conn.execute("SELECT * FROM time_experiments WHERE investigation_id = ? ORDER BY id DESC", (inv,)):
        d = dict(r)
        for k in ("params", "affected", "baseline", "result", "fingerprint"):
            d[k] = json.loads(d.pop(k + "_json"))
        out.append(d)
    return out
