"""Reconstruct a session across an intervening user manager startup."""
import re
from datetime import datetime

from core.command_sessions import _PID, _SUDO, _audit_chain, _neighbors, command_sessions


def _switch(log, trail, identity):
    user, tty, _, _ = identity
    start = log.get(-4)
    prior = log.get(-1)
    if not start or not prior or -3 in log or -2 in log or not all(k in trail for k in range(-9, 1)):
        return
    pid = start["meta"].get("pid")
    cmd = _SUDO.search(prior["raw"])
    if (not pid or start["event_type"] != "session_opened" or start["username"] != user
            or start["meta"].get("process") != "su" or not cmd or cmd.groups() != identity
            or prior["event_type"] != "sudo_command" or prior["username"] != user
            or not start["ts"]+1 <= prior["ts"] < log[0]["ts"] <= start["ts"]+60
            or f"su[{pid}]: pam_unix(su:session): session opened for user {user} " not in start["raw"]):
        return
    sequence = [trail[k] for k in range(-9, 0)]
    times = [row["ts"] for row in sequence]
    if (times != sorted(times) or times[-1] >= min(prior["ts"], start["ts"]+2)
            or not _audit_chain(sequence[:3], ("login_success","audit_user_acct","audit_cred_acq"),
                                pid, user, "/bin/su", tty, start["ts"])
            or not _audit_chain(sequence[-1:], ("audit_user_start",), pid, user, "/bin/su", tty, times[-1])):
        return
    manager = sequence[3:8]
    kinds = ["audit_user_acct", "audit_cred_acq", "audit_login", "audit_user_start", "audit_service_start"]
    if [row["event_type"] for row in manager] != kinds:
        return
    ids = [_PID.findall(row["raw"]) for row in manager]
    if (len(ids[0]) != 1 or ids[0] in ([pid], ["1"]) or any(q != ids[0] for q in ids[1:4])
            or ids[-1] != ["1"]):
        return
    uid = str(trail[0]["meta"].get("uid"))
    session = manager[2]["meta"].get("ses")
    if (not uid.isdecimal() or uid in ("0","4294967295") or not session or session == "4294967295"
            or manager[2]["meta"].get("res") != "1"
            or not re.search(r"\bunit=user@"+uid+r"\b", manager[-1]["raw"])):
        return
    for i, row in enumerate(manager):
        meta = row["meta"]
        if i != 2 and (meta.get("process") != "/lib/systemd/systemd" or meta.get("res") != "success"):
            return
        if i in (0,1,3) and meta.get("acct") != user:
            return
        if i in (2,3) and (meta.get("auid") != uid or meta.get("ses") != session):
            return
    return [start["id"]] + [e["id"] for e in sequence]


def extended(ctx, proofs):
    """Only combine independently corroborated commands contiguous in both files."""
    blocks = {}
    for proof, pairs in proofs.items():
        if not re.fullmatch(r"[1-9]\d*(?:, [1-9]\d*){5}", proof):
            continue
        ids = list(map(int, proof.split(", ")))
        anchors = []
        for eid, src, kind in zip(ids[:2], ("auth","audit"), ("sudo_command","audit_user_cmd")):
            row = ctx.conn.execute("""SELECT timestamp, username, evidence_file_id, source_line FROM events
                WHERE investigation_id=? AND id=? AND source_type=? AND event_type=?""",
                (ctx.inv, eid, src, kind)).fetchone()
            if row:
                anchors.append(dict(id=eid, source_type=src, username=row[1], file=row[2],
                                    line=row[3], ts=datetime.fromisoformat(row[0]).timestamp()))
        if len(anchors) != 2:
            continue
        auth, audit = anchors
        expected = {frozenset((a["id"], b["id"])) for a,b,p in command_sessions(ctx, auth, audit, 300)
                    if p == ids}
        if len(expected) != 2 or expected != pairs:
            continue
        log = _neighbors(ctx, auth, 4, 2)
        trail = _neighbors(ctx, audit, 9, 4)
        if not all(k in trail for k in range(5)) or not all(k in log for k in range(3)):
            continue
        identity = _SUDO.search(log[0]["raw"]).groups()
        pid = _PID.search(trail[0]["raw"])[1]
        if (trail[4]["ts"] < trail[3]["ts"] or not _audit_chain([trail[4]], ["audit_cred_disp"],
                pid, identity[3], "/usr/bin/sudo", identity[1], auth["ts"])):
            continue
        key = auth["file"], audit["file"], auth["line"], audit["line"]
        blocks[key] = (identity, trail[0]["meta"].get("uid"), auth["ts"], pid, log, trail)

    for (af, bf, al, bl), (identity, uid, tick, _, log, trail) in blocks.items():
        switch = _switch(log, trail, identity)
        if not switch:
            continue
        commands, audits, pids = [log[-1]["id"]], [], set()
        last = tick
        for j in range(8):
            key = af, bf, al+3*j, bl+5*j
            if key not in blocks:
                break
            who, account, at, pid, auth, audit = blocks[key]
            if who != identity or account != uid or pid in pids or not last <= at <= tick+60:
                break
            last = at
            pids.add(pid)
            commands.extend(auth[k]["id"] for k in range(3))
            audits.extend(audit[k]["id"] for k in range(5))
        if len(pids) >= 2:
            yield switch, commands + audits
