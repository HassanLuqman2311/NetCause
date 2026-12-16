"""Match separate Zeek logs by an unambiguous observed transport interval."""
from collections import defaultdict
from math import ceil, isfinite


def transport_sessions(records, window, limit):
    """A recorded ID can veto a contradiction, never supply a missing match."""
    if not records or not window or not limit:
        return
    groups = defaultdict(list)
    for row in records:
        proto, file_id, host, duration, uid = row["transport_session"]
        if row["event_type"] == "http_request" and proto in ("", "NONE", "-"):
            proto = "TCP"
        if proto not in ("TCP", "UDP") or not file_id:
            continue
        key = host, row["source_ip"], row["dst"], row["ports"], proto
        groups[key].append(row)
    for (_, ip, dst, (src_port, dst_port), proto), rows in groups.items():
        if len(rows) < 2:
            continue
        flows = [x for x in rows if x["event_type"] == "flow"]
        if not flows:
            continue
        starts = []
        for f in flows:
            duration = f["transport_session"][3]
            if duration is None:
                duration = 0
            if type(duration) not in (int, float) or not 0 <= duration <= 31536000 or not isfinite(duration):
                break
            # Stored event times are truncated to milliseconds. Round the
            # duration up to include the final partial millisecond.
            start = round(f["ts"] * 1000)
            starts.append((start, start + ceil(1000 * duration), f))
        if len(starts) != len(flows):
            continue
        current, previous_end, accepted = -1, float("-inf"), 0
        for r in rows:
            if r["event_type"] == "flow":
                continue
            tick = round(r["ts"] * 1000)
            while current+1 < len(starts) and starts[current+1][0] <= tick:
                if current >= 0:
                    previous_end = max(previous_end, starts[current][1])
                current += 1
                accepted = 0
            if current < 0 or previous_end >= tick or accepted >= limit:
                continue
            start, end, flow = starts[current]
            if (current and starts[current-1][0] == start) or tick > end or tick-start > window*1000:
                continue
            left, right = flow["transport_session"], r["transport_session"]
            if left[1] == right[1] or left[4] and right[4] and left[4] != right[4]:
                continue
            accepted += 1
            a, b = (flow, r) if (flow["ts"], flow["id"]) < (r["ts"], r["id"]) else (r, flow)
            yield a, b, f"{proto} {ip}:{src_port} to {dst}:{dst_port}"
