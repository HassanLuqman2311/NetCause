from datetime import datetime, timedelta
import pytest

from core.command_replay import _switch
from core.scan_replay import _probes


@pytest.mark.parametrize("fault", ["", "unpaired", "late", "other_host", "no_post", "intervening"])
def test_probe_group_requires_bracketing_context(fault):
    t = datetime(2024, 1, 1)
    root = dict(url="/", method="GET", status=200, user_agent="-")
    rows = [(1, t-timedelta(seconds=11 if fault=="late" else 5), root)]
    for n in range(5 if fault=="unpaired" else 6):
        rows.append((n+2, t, dict(url=f"/{n%3}", method="POST" if n%3==0 and fault!="no_post" else "GET",
                                 status=404, user_agent="Nmap Scripting Engine")))
    rows.extend([(8, t, root), (9,t,root)])
    if fault=="other_host":
        rows[2][2]["vhost"] = "wrong"
    if fault=="intervening":
        rows.append((10,t,dict(root,user_agent="other")))
    assert bool(_probes(rows)) == (not fault)


def manager():
    identity = ("alex", "pts/1", "/tmp", "root")
    log = {-4: dict(id=1, ts=10, event_type="session_opened", username="alex",
                    meta=dict(process="su",pid="21"), raw="su[21]: pam_unix(su:session): session opened for user alex by"),
           -1: dict(id=2, ts=15, event_type="sudo_command", username="alex",
                    raw="sudo: alex : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=test"),
           0: dict(ts=20)}
    trail = {0:dict(meta=dict(uid="42"))}
    for i, kind in enumerate(("login_success","audit_user_acct","audit_cred_acq","audit_user_acct",
                             "audit_cred_acq","audit_login","audit_user_start","audit_service_start","audit_user_start")):
        su = i in (0,1,2,8)
        pid = 21 if su else 1 if i==7 else 35
        trail[i-9] = dict(id=i+10,ts=10+i*.2,event_type=kind,
            raw=f"pid={pid} unit=user@42 terminal=/dev/pts/1 res=success",
            meta=dict(process="/bin/su" if su else "/lib/systemd/systemd",acct="alex",auid="42",ses="81",
                      res="1" if i==5 else "success"))
    return log, trail, identity


@pytest.mark.parametrize("fault", ["", "service", "session", "account", "order", "pid", "missing", "scope"])
def test_manager_transition_must_agree(fault):
    log, trail, identity = manager()
    if fault=="service":
        trail[-2]["raw"] = "pid=1 unit=user@43"
    if fault=="session":
        trail[-3]["meta"]["ses"] = "82"
    if fault=="account":
        trail[-3]["meta"]["acct"] = "wrong"
    if fault=="order":
        trail[-1]["ts"] = 10
    if fault=="pid":
        trail[-5]["raw"] = "pid=39 "
    if fault=="missing":
        del trail[-5]
    if fault=="scope":
        log[-2] = log[-1]
    assert _switch(log, trail, identity) == (None if fault else [1]+list(range(10,19)))
