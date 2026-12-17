"""Bounded session context for a uniquely matched sudo command."""
import re
from datetime import datetime

from core.dns_context import _meta

_SUDO = re.compile(r"\bsudo:\s+(\S+)\s+: TTY=(pts/\d+) ; PWD=(/[^;\r\n]+?) ; USER=(\S+) ; COMMAND=.+$")
_PID = re.compile(r"\bpid=([1-9]\d*)\s")


def _neighbors(ctx, anchor, before, after):
    rows = ctx.conn.execute("""
        SELECT e.id,e.source_line-a.source_line AS offset,e.event_type,e.timestamp,e.source_ip,
               e.username,e.host,e.raw_evidence,e.extra_json
        FROM events a JOIN events e ON e.evidence_file_id=a.evidence_file_id
        AND e.source_line BETWEEN a.source_line-? AND a.source_line+?
        WHERE a.investigation_id=? AND a.id=? AND e.investigation_id=a.investigation_id
        AND e.source_type=a.source_type AND e.source_file=a.source_file AND e.host IS a.host
        LIMIT 16""", (before, after, ctx.inv, anchor["id"])).fetchall()
    events = {}
    for r in rows:
        stamp = r["timestamp"]
        if (ctx.start and stamp < ctx.start) or (ctx.end and stamp > ctx.end):
            continue
        if r["offset"] in events or len(rows) == 16:
            return {}
        events[r["offset"]] = dict(id=r["id"], ts=datetime.fromisoformat(stamp).timestamp(),
                                   source_type=anchor["source_type"], event_type=r["event_type"],
                                   username=r["username"], source_ip=r["source_ip"], dst=None,
                                   raw=r["raw_evidence"] or "", meta=_meta(r["extra_json"]))
    return events


def _audit_chain(rows, types, pid, account, binary, terminal, tick):
    if not pid:
        return False
    last = tick
    for row, kind in zip(rows, types, strict=True):
        if not row or row["event_type"] != kind or not last <= row["ts"] < tick + 1:
            return False
        last = row["ts"]
        data = row["meta"]
        if (data.get("res") != "success" or data.get("acct") != account or data.get("process") != binary
                or _PID.findall(row["raw"]) != [pid]
                or f" terminal=/dev/{terminal} res=success" not in row["raw"]):
            return False
    return True


def command_sessions(ctx, a, b, window):
    """Use line order within each file. Emit context only, never infer execution from adjacency."""
    if ctx.clients:
        return
    auth, audit = (a, b) if a["source_type"] == "auth" else (b, a)
    log, trail = _neighbors(ctx, auth, 3, 2), _neighbors(ctx, audit, 4, 3)
    if not all(i in log for i in range(3)) or 0 not in trail:
        return
    cmd = _SUDO.search(log[0]["raw"])
    ids = _PID.findall(trail[0]["raw"])
    if not cmd or len(ids) != 1:
        return
    user, tty, _, target = cmd.groups()
    tick = auth["ts"]
    if tick != int(tick) or auth["username"] != user or audit["ts"] < tick:
        return
    for idx, verb in ((1, "opened"), (2, "closed")):
        row = log[idx]
        if (row["event_type"] != "session_"+verb or row["ts"] != tick or row["username"] != target
                or row["meta"].get("process") != "sudo"
                or f"sudo: pam_unix(sudo:session): session {verb} for user {target}" not in row["raw"]):
            return
    if not _audit_chain([trail.get(i) for i in (1, 2, 3)],
                        ("audit_cred_refr", "audit_user_start", "audit_user_end"), ids[0],
                        target, "/usr/bin/sudo", tty, tick) or trail[1]["ts"] < audit["ts"]:
        return
    proof = [auth["id"], audit["id"], log[1]["id"], log[2]["id"], trail[2]["id"], trail[3]["id"]]
    for idx in (1, 2):
        yield log[idx], audit, proof

    # Extend back one command only inside a corroborated account switch.
    opened, prev = log.get(-3) or log.get(-2), log.get(-1)
    if not opened or not prev or (-3 in log and -2 in log):
        return
    prior = _SUDO.search(prev["raw"])
    if (not prior or prior.groups() != cmd.groups() or prev["username"] != user
            or prev["event_type"] != "sudo_command" or prev["meta"].get("process") != "sudo"
            or not opened["ts"] + 1 <= prev["ts"] < tick
            or audit["ts"] - opened["ts"] > min(window, 60)):
        return
    pid = opened["meta"].get("pid")
    if (opened["event_type"] != "session_opened" or opened["username"] != user
            or opened["meta"].get("process") != "su" or not pid or pid == ids[0]
            or f"su[{pid}]: pam_unix(su:session): session opened for user {user} " not in opened["raw"]):
        return
    if not _audit_chain([trail.get(i) for i in range(-4, 0)],
                        ("login_success", "audit_user_acct", "audit_cred_acq", "audit_user_start"),
                        pid, user, "/bin/su", tty, opened["ts"]):
        return
    proof = proof + [opened["id"], trail[-1]["id"], prev["id"]]
    yield trail[-3], prev, proof
    yield prev, audit, proof


def stages(c, inv, run):
    """Replay saved command evidence, keeping the account switch and command separate."""
    import json
    from core.correlation import evidence_stamp
    from core.dns_context import DNSContext

    row = c.execute("""SELECT p.options,p.evidence_stamp FROM run_provenance p JOIN correlation_runs r
        ON p.run_id=r.id WHERE r.investigation_id=? AND r.id=?""", (inv, run)).fetchone()
    if not row:
        raise ValueError("Unknown run")
    options = json.loads(row[0])
    if not options.get("command_replay"):
        return []
    # Both nine-event proofs involve the previous sudo command. Find it
    # through the event index before decoding any saved relationship.
    pairs = {}
    for endpoint in ("event_a_id", "event_b_id"):
        rows = c.execute(f"""SELECT r.event_a_id,r.event_b_id,json_extract(r.matched_json,'$.command_session')
            FROM events e CROSS JOIN relationships r ON r.{endpoint}=e.id
            WHERE e.investigation_id=? AND e.source_type='auth' AND e.event_type='sudo_command'
            AND r.investigation_id=? AND r.run_id=?""", (inv, inv, run))
        for a, b, raw in rows:
            if isinstance(raw, str):
                pairs.setdefault(raw, set()).add(frozenset((a, b)))
    if options.get("extended_activity"):
        for endpoint in ("event_a_id", "event_b_id"):
            rows = c.execute(f"""SELECT r.event_a_id,r.event_b_id,json_extract(r.matched_json,'$.command_session')
                FROM events e CROSS JOIN relationships r ON r.{endpoint}=e.id
                WHERE e.investigation_id=? AND e.source_type='audit' AND e.event_type='audit_user_cmd'
                AND r.investigation_id=? AND r.run_id=?""", (inv, inv, run))
            for a, b, raw in rows:
                if isinstance(raw, str) and raw.count(", ") == 5:
                    pairs.setdefault(raw, set()).add(frozenset((a,b)))
    if not pairs:
        return []
    if evidence_stamp(c, inv) != row[1]:
        raise ValueError("Command evidence changed. Run correlation again.")

    ctx = DNSContext(c, inv, None, None, None)
    results = []
    for raw, saved in pairs.items():
        if not re.fullmatch(r"[1-9]\d*(?:, [1-9]\d*){8}", raw):
            continue
        ids = list(map(int, raw.split(", ")))
        anchors = []
        for eid, source, kind in zip(ids[:2], ("auth","audit"), ("sudo_command","audit_user_cmd")):
            record = c.execute("""SELECT timestamp,username FROM events WHERE investigation_id=?
                AND id=? AND source_type=? AND event_type=?""", (inv, eid, source, kind)).fetchone()
            if record:
                anchors.append(dict(id=eid, source_type=source, username=record[1],
                                    ts=datetime.fromisoformat(record[0]).timestamp()))
        if len(anchors) != 2:
            continue
        auth, audit = anchors
        expected = {frozenset((a["id"], b["id"])) for a, b, proof in command_sessions(ctx, auth, audit, 300)
                    if proof == ids}
        if len(expected) != 2 or expected != saved:
            continue
        trail = _neighbors(ctx, audit, 4, 4)
        if not all(i in trail for i in range(-4, 5)):
            continue
        cmd = _SUDO.search(_neighbors(ctx, auth, 0, 0)[0]["raw"])
        pid = _PID.search(trail[0]["raw"])[1]
        if (trail[4]["ts"] < trail[3]["ts"]
                or not _audit_chain([trail[4]], ["audit_cred_disp"], pid, cmd[4], "/usr/bin/sudo",
                                    cmd[2], auth["ts"])):
            continue
        switch = [ids[6]] + [trail[i]["id"] for i in range(-4, 0)]
        command = [ids[8], ids[0], ids[2], ids[3]] + [trail[i]["id"] for i in range(5)]
        results.append((switch, command))
    if options.get("extended_activity"):
        from core.command_replay import extended
        results.extend(extended(ctx, pairs))
    return results
