"""Account-scoped API and worker lifecycle correlation. No request IDs."""
from bisect import bisect_right
from collections import defaultdict
import json


def service_pairs(records, window):
    """Match a unique accepted operation to a worker start and a bounded resource sequence."""
    starts, actions, phases = defaultdict(list), defaultdict(list), defaultdict(list)
    for ev in records:
        try:
            extra = json.loads(ev.get("extra_json") or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(extra, dict):
            continue
        project, resource = extra.get("project"), extra.get("resource")
        if not isinstance(project, str) or not project:
            continue
        kind = ev["event_type"]
        if ev["source_type"] == "nova-api" and kind == "server_create":
            actions[project, "create", None].append(ev)
        elif isinstance(resource, str) and resource:
            if ev["source_type"] == "nova-api":
                if kind == "server_delete":
                    actions[project, "delete", resource].append(ev)
            elif ev["source_type"] == "nova-compute":
                if kind in ("create_start", "delete_start"):
                    op = "create" if kind == "create_start" else "delete"
                    starts[project, op, resource if op == "delete" else None].append((ev, resource))
                    phases[project, resource].append([])
                if phases[project, resource]:
                    phases[project, resource][-1].append(ev)

    groups = {phase[0]["id"]: phase for seq in phases.values() for phase in seq}
    for key, api in actions.items():
        workers = starts.get(key)
        if not workers:
            continue
        times = [e["ts"] for e, _ in workers]
        delay = min(window, 30)
        for i, origin in enumerate(api):
            t = origin["ts"]
            pos = bisect_right(times, t)
            if pos == len(times) or times[pos]-t > delay:
                continue
            # One eligible start per API call and one eligible API call per start.
            if pos+1 < len(times) and times[pos+1]-t <= delay:
                continue
            if i and times[pos]-api[i-1]["ts"] <= delay:
                continue
            if i+1 < len(api) and api[i+1]["ts"] <= times[pos]:
                continue
            first, resource = workers[pos]
            group = groups[first["id"]]
            if len(group) > 64 or (pos and times[pos-1] == t):
                continue
            for worker in group:
                if worker["ts"]-t > min(window, 60):
                    break
                yield origin, worker, key[1]
