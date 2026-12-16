"""Disambiguate explicitly identified SSH login observations across auth and audit."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import json
import re

_PID = re.compile(r"(?:^|\s)pid=(\d+)\b")


def annotate(c, inv, pending):
    # Load host and process fields only for successful login candidates.
    # Old audit imports retain the process ID in the original record.
    if len({ev["source_type"] for ev in pending.values()}) < 2:
        return
    # Avoid an investigation-wide scan for large IN lists. Unary plus
    # preserves the case check but keeps SQLite on the rowid probes.
    ids = list(pending)
    for start in range(0, len(ids), 500):
        batch = ids[start:start+500]
        marks = ",".join("?"*len(batch))
        for eid, host, raw, original in c.execute(
                f"SELECT id,host,extra_json,raw_evidence FROM events WHERE +investigation_id=? AND host IS NOT NULL AND id IN ({marks})",
                (inv, *batch)):
            if not host or host.casefold() in ("-", "unknown", "localhost", "(none)"):
                continue
            e = pending[eid]
            data = json.loads(raw or "{}")
            if e["source_type"] == "auth":
                if data.get("process") != "sshd":
                    continue
                pid = str(data.get("pid") or "")
            else:
                if (data.get("audit_type") != "USER_LOGIN" or data.get("res") != "success"
                        or (data.get("exe") or "").rsplit("/", 1)[-1] != "sshd"):
                    continue
                pids = _PID.findall(original)
                pid = pids[0] if len(pids) == 1 else ""
            if pid.isascii() and pid.isdigit() and 0 < len(pid) <= 10 and int(pid):
                e["ssh"] = (host.casefold(), int(pid))


def unique_logins(events, window):
    """Require reciprocal uniqueness within two seconds, even across PID reuse."""
    groups = defaultdict(lambda: ([], []))
    for e in events:
        groups[e["ssh"]][e["source_type"] == "audit"].append(e)
    delay = min(2, window)
    for auth, audit in groups.values():
        if not auth or not audit:
            continue
        left, right = [a["ts"] for a in auth], [b["ts"] for b in audit]
        for a in auth:
            pos = bisect_left(right, a["ts"]-delay)
            if bisect_right(right, a["ts"]+delay) != pos+1:
                continue
            b = audit[pos]
            if (bisect_right(left, b["ts"]+delay)-bisect_left(left, b["ts"]-delay) != 1
                    or a["username"] != b["username"] or a["source_ip"] != b["source_ip"]):
                continue
            yield (a, b) if (a["ts"], a["id"]) < (b["ts"], b["id"]) else (b, a)
