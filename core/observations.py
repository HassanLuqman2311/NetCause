"""Bounded checks for exported flows and high-volume activity."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timezone
from operator import itemgetter
from ipaddress import ip_address


def flow_observation(host, meta):
    """Keep active time separate from export time. Byte counts stay out of inference."""
    try:
        start = datetime.fromisoformat(meta["start"])
        end = start if meta["start"] == meta["end"] else datetime.fromisoformat(meta["end"])
        if not start.tzinfo or not end.tzinfo or start > end:
            return None
        t = start.timestamp()
        return (host, t, t if end is start else end.timestamp(),
                meta.get("pkts_toserver"), meta.get("pkts_toclient"))
    except (KeyError, ValueError, TypeError, OSError, OverflowError):
        return None


def compatible_request(flow, request):
    # A seconds-resolution request must be near the active interval.
    observation = flow.get("observation")
    if not observation or request.get("dst"):
        return True
    _, start, end, _, _ = observation
    if not start - 1 <= request["ts"] <= end + 1:
        return False
    if request["event_type"] == "dns_query":
        return flow["ports"][1] == 53
    return flow["key"][0] == "TCP"


def valid_counts(obs):
    host, _, _, sent, received = obs
    return (host and host not in ("-", "unknown") and type(sent) is int and sent > 0
            and type(received) is int and received >= 0)


def sensor_pairs(members, window, checked=None):
    """Same canonical tuple. Require unique directional observations per host."""
    # Multiple hosts can see the same broadcast without sharing a session.
    for address, _ in members[0]["key"][1:]:
        if checked is not None and address in checked:
            continue
        try:
            ip = ip_address(address)
        except ValueError:
            return
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback or address == "255.255.255.255":
            return
        if checked is not None and len(checked) < 4096:
            checked.add(address)
    if len(members) == 2:
        # The tuple index is in export order and there is no third
        # observation that could make either sensor ambiguous.
        a, b = members
        x, y = a.get("observation"), b.get("observation")
        if (x and y and x[0] != y[0] and b["ts"]-a["ts"] <= window
                and a["source_ip"] == b["source_ip"] and a["ports"] == b["ports"]
                and abs(x[1]-y[1]) <= 1 and abs(x[2]-y[2]) <= 1
                and valid_counts(x) and valid_counts(y) and x[3:] == y[3:]):
            yield a, b
        return
    groups = defaultdict(list)
    for event in members:
        obs = event.get("observation")
        if not obs or not valid_counts(obs):
            continue
        signature = (event["source_ip"], event["ports"], obs[3], obs[4])
        groups[signature].append(event)
    for group in groups.values():
        if len(group) < 2:
            continue
        group.sort(key=lambda e: e["observation"][1])
        # Split only on a clear gap. A chained tie is ambiguous too.
        lo = 0
        for i in range(1, len(group)+1):
            if i < len(group) and group[i]["observation"][1] - group[i-1]["observation"][1] <= 1:
                continue
            first, lo = lo, i
            if not 2 <= i-first <= 8:
                continue
            cluster = group[first:i]
            if len({e["observation"][0] for e in cluster}) != len(cluster):
                continue
            cluster.sort(key=itemgetter("ts", "id"))
            for j, a in enumerate(cluster):
                _, start, end, _, _ = a["observation"]
                for b in cluster[j+1:]:
                    other = b["observation"]
                    if (b["ts"]-a["ts"] <= window and abs(start-other[1]) <= 1
                            and abs(end-other[2]) <= 1):
                        yield a, b


def summarize_burst(stats, ip, web, dns, stamp, window):
    """Count each crowded web tick once. Never select a DNS winner."""
    key = itemgetter("ts")
    left = bisect_left(dns, stamp-window, key=key)
    right = bisect_right(dns, stamp+window, key=key)
    if left == right:
        return
    first = bisect_left(web, stamp, key=key)
    last = bisect_right(web, stamp, key=key)
    size = sum(1 + web[i].get("folded", 0) for i in range(first, last))
    stats["burst_count"] += 1
    stats["burst_events"] += size
    if len(stats["bursts"]) < 50:
        count = sum(1 + dns[i].get("folded", 0) for i in range(left, right))
        stats["bursts"].append(dict(ip=ip, time=datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
                                     requests=size, nearby_dns=count, first_web=web[first]["id"],
                                     first_dns=dns[left]["id"]))
