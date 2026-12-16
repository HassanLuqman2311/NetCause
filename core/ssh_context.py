"""Disambiguate explicitly identified SSH login observations across auth and audit."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime
import json
import re

_PID = re.compile(r"(?:^|\s)pid=(\d+)\b")


_TREE = re.compile(r"^(.*/)?gather/([^/]+)/logs/(?:auth\.log(?:\.\d+)?|audit/audit\.log(?:\.\d+)?)$")
_UNKNOWN = {"", "-", "unknown", "localhost", "(none)"}


def _source(path):
    match = _TREE.fullmatch(path.replace("\\", "/"))
    if not match or match[2].casefold() in _UNKNOWN | {".",".."}:
        return None
    return (match[1] or "", match[2].casefold())


def _session_pid(c, inv, e, host, fid, line, data):
    """Recover an omitted PID only from the immediate preceding session start."""
    session = data.get("session_id")
    if not line or any(not re.fullmatch(r"[0-9]{1,10}", str(value)) or int(value) >= 4294967295
                       for value in (session, data.get("auid"))):
        return
    row = c.execute("""SELECT id,host,timestamp,extra_json,raw_evidence FROM events WHERE investigation_id=?
            AND evidence_file_id=? AND source_line=? AND event_type='audit_user_start'
            AND username=? AND source_ip=?""", (inv, fid, line-1, e["username"], e["source_ip"])).fetchone()
    if not row or row[1] != host or not 0 <= e["ts"]-datetime.fromisoformat(row[2]).timestamp() <= 1:
        return
    prev = json.loads(row[3])
    if (any(prev.get(key) != data.get(key) for key in ("session_id","auid","exe","res"))
            or not all(re.fullmatch(r"[0-9]{1,20}", str(record.get("audit_serial")))
                       for record in (prev, data))
            or int(prev["audit_serial"])+1 != int(data["audit_serial"])):
        return
    pids = _PID.findall(row[4])
    if len(pids) == 1:
        return pids[0], row[0]


def annotate(c, inv, pending, *, recover=True):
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
        for eid, host, raw, original, path, fid, line in c.execute(
                f"SELECT id,host,extra_json,raw_evidence,source_file,evidence_file_id,source_line FROM events "
                f"WHERE +investigation_id=? AND id IN ({marks}) AND (host IS NOT NULL OR instr(raw_evidence,'type=USER_LOGIN '))",
                (inv, *batch)):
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
                if recover and not pids and "pid=" not in original and host:
                    recovered = _session_pid(c, inv, e, host, fid, line, data)
                    if recovered:
                        pid, e["ssh_start"] = recovered
            # Missing inputs cannot be rescued by the account or address alone.
            e["ssh"] = (None, eid)
            tree = _source(path)
            if recover and not host and e["source_type"] == "audit" and tree:
                host = tree[1]
                e["ssh_tree"] = True
            if (host or "").casefold() in _UNKNOWN:
                continue
            if tree and tree[1] == host.casefold():
                e["ssh_origin"] = tree
            if pid and pid.isascii() and pid.isdigit() and 0 < len(pid) <= 10 and int(pid):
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
            if b.get("ssh_tree") and (not a.get("ssh_origin") or a["ssh_origin"] != b.get("ssh_origin")):
                continue
            if (bisect_right(left, b["ts"]+delay)-bisect_left(left, b["ts"]-delay) != 1
                    or a["username"] != b["username"] or a["source_ip"] != b["source_ip"]):
                continue
            yield (a, b) if (a["ts"], a["id"]) < (b["ts"], b["id"]) else (b, a)
