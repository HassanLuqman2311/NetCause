from datetime import datetime, timedelta, timezone
from core.sessions import sessions
from tools.validation_study import clocks, metrics


def test_boundaries(build_db):
    def event(n, kind, user, source="vpn"):
        return (datetime(2025, 1, 1, tzinfo=timezone.utc)+timedelta(seconds=n), source, kind,
                "192.0.2.1", user, {"vpn_ip":"10.1.1.1", "session_id":"1"})
    c, inv = build_db([event(1,"vpn_connect","a"), event(2,"vpn_address_assigned","a"),
                       event(3,"vpn_connect","b"), event(4,"vpn_address_assigned","b"),
                       event(5,"vpn_disconnect","a"), event(6,"vpn_disconnect","b"),
                       event(7,"login_success","a","audit"), event(8,"logout","a","evtx"),
                       event(9,"logout","a","audit"), event(10,"logout",None,"audit")])
    groups, truncated = sessions(c, inv)
    assert not truncated and sessions(c, inv+1) == ([], False)
    assert [s["state"] for s in groups] == ["address reassigned","paired","missing start",
                                            "paired","missing start","insufficient identifiers"]
    assert [e["id"] for e in groups[1]["events"]] == [3,4,6]
    assert sessions(c, inv, 2)[1]


def test_reference():
    result = clocks()
    assert result["expected"] == 60 and result["hits"] == result["predicted"] == 60
    assert result["controls_flagged"] == 0
    assert metrics(0, 0, 0)["recall"] is None
