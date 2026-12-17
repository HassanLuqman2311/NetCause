from datetime import datetime, timedelta, timezone

import pytest

from core.correlation import fetch_relationships, run_correlation
from database import db


@pytest.mark.parametrize("bad,expected", [
    ("", 4), ("pid", 0), ("tty", 0), ("account", 0), ("late", 0), ("disabled", 0),
    ("prior", 2), ("short", 2), ("clipped", 2), ("end", 0), ("switch", 2), ("disposal", 4),
])
def test_session_edges(build_db, bad, expected):
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows, raw = [], []

    def event(t, src, kind, user, text, **meta):
        rows.append((base+timedelta(seconds=t), src, kind, None, user, meta))
        raw.append(text)

    event(0, "auth", "session_opened", "alex", "su[22]: pam_unix(su:session): session opened for user alex by (uid=8)",
          pid="22", process="su")
    for t, action in [(5, "before"), (10, "secret")]:
        cwd = "/other" if t == 5 and bad == "prior" else "/tmp"
        event(t, "auth", "sudo_command", "alex",
              f"sudo: alex : TTY=pts/1 ; PWD={cwd} ; USER=root ; COMMAND=/bin/show {action}",
              process="sudo", command="/bin/show "+action)
    for verb in ("opened", "closed"):
        event(10, "auth", "session_"+verb, "root", f"sudo: pam_unix(sudo:session): session {verb} for user root",
              process="sudo")
    for kind in ("login_success", "audit_user_acct", "audit_cred_acq", "audit_user_start"):
        pid = 23 if bad == "switch" else 22
        event(.1 + len(rows)*.01, "audit", kind, "alex", f"pid={pid} terminal=/dev/pts/1 res=success",
              process="/bin/su", acct="alex", res="success")
    event(10.1, "audit", "audit_user_cmd", None,
          f'pid=42 cwd="/tmp" cmd={b"show secret".hex()} terminal=pts/1 res=success', res="success")
    for kind in ("audit_cred_refr", "audit_user_start", "audit_user_end"):
        pid = 43 if bad == "pid" else 42
        tty = 2 if bad == "tty" else 1
        event(11 if bad == "late" else 10.2, "audit", kind, "root", f"pid={pid} terminal=/dev/pts/{tty} res=success",
              process="/usr/bin/sudo", acct="bob" if bad == "account" else "root", res="success")
    event(10.3, "audit", "audit_cred_disp", "root",
          f"pid={43 if bad == 'disposal' else 42} terminal=/dev/pts/1 res=success",
          process="/usr/bin/sudo", acct="root", res="success")
    c, inv = build_db(rows)
    file = db.register_file(c, inv, "audit.log", "other", 1, "audit")
    c.execute("UPDATE events SET evidence_file_id=? WHERE source_type='audit'", (file,))
    for i, text in enumerate(raw, 1):
        c.execute("UPDATE events SET raw_evidence=?,host='node',source_file=? WHERE id=?",
                  (text, "/node/logs/"+rows[i-1][1]+".log", i))
    c.commit()
    result = run_correlation(c, inv, start=rows[1][0].isoformat(timespec="milliseconds") if bad == "clipped" else None,
                             end=rows[9][0].isoformat(timespec="milliseconds") if bad == "end" else None,
                             rules={"weights": {"username": 0}, "session_check": int(bad != "disabled")}, window_seconds=2 if bad == "short" else 300)
    pairs = fetch_relationships(c, result["run_id"])
    assert sum("command_context" in x["matched"] for x in pairs) == 1
    assert sum("command_session" in x["matched"] for x in pairs) == expected
    assert all("secret" not in x["reason"] for x in pairs)
    from core.command_sessions import stages
    groups = stages(c, inv, result["run_id"])
    assert groups == ([] if bad else [([1,6,7,8,9], [2,3,4,5,10,11,12,13,14])])
