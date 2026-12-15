from datetime import datetime, timezone, timedelta
from core.research import sweep, hypothesis
from core.correlation import run_correlation
from core.reconstruction import chain


def test_research_isolation(build_db):
    t = datetime.now(timezone.utc)
    c, inv = build_db([(t,"dns","dns_query","a",None,{}),
                       (t+timedelta(seconds=15),"apache","http_request","a",None,{})])
    rid = run_correlation(c, inv)["run_id"]
    trace = chain(c, inv, rid)
    assert hypothesis(trace, ["dns_query"])["verdict"] == "Supported"
    assert hypothesis(trace, ["dns_query","absent"])["verdict"] == "Partially supported"
    assert hypothesis(trace, ["absent"])["verdict"] == "Unsupported"
    assert hypothesis(trace, ["absent"], "dns_query")["verdict"] == "Contradicted"
    assert hypothesis(chain(c, inv, rid, threshold=100), ["dns_query"])["verdict"] == "Inconclusive"
    result = sweep(c, inv, None, None, ["dns_query"])
    assert len(result["trials"]) == 4
    assert result["minimum"]["Q-HTTP"] == [("apache",)]
    assert c.execute("SELECT count(*) FROM events").fetchone()[0] == 2
    assert c.execute("SELECT count(*) FROM correlation_runs").fetchone()[0] == 1
    c.close()


def test_scenarios_are_isolated(build_db):
    t = datetime.now(timezone.utc)
    c, inv = build_db([(t,"dns","dns_query","a",None,{}),
                       (t,"pcap","flow","a",None,{"proto":"TCP","packets":1}),
                       (t,"pcap","http_request","b",None,{})])
    before = c.execute("SELECT * FROM events").fetchall()
    result = sweep(c, inv, None, None, ["dns_query"], simulate="pcap")
    assert len(result["trials"]) == 9
    assert result["trials"][3]["delta"] == 0
    assert result["trials"][-1]["scenario"] == "Capture aggregates (60s)"
    assert before == c.execute("SELECT * FROM events").fetchall()
    c.close()


def test_aggregates_preserve_source_files(build_db):
    from core.abstraction_experiment import to_aggregated
    from database import db
    from core.schema import NormalizedEvent
    t = datetime.now(timezone.utc)
    c, inv = build_db([(t,"pcap","flow","a",None,{})])
    fid = db.register_file(c, inv, "second.pcap", "another", 100, "pcap")
    db.insert_events(c, inv, fid, [NormalizedEvent(t,"pcap","flow","d","r","second.pcap",1,source_ip="a")])
    c.commit()
    to_aggregated(c, inv, 60)
    assert {r[0] for r in c.execute("SELECT evidence_file_id FROM events")} == {1,fid}
    c.close()


def test_tunnel_boundary_review(build_db):
    from core.research import boundary_warnings
    t = datetime.now(timezone.utc)
    c, inv = build_db([(t,"vpn","vpn_address_assigned","a","u",{"vpn_ip":"b"}),
                       (t+timedelta(seconds=10),"vpn","vpn_disconnect","a","u",{}),
                       (t+timedelta(seconds=20),"dns","dns_query","b",None,{})])
    run = run_correlation(c, inv, rules={"respect_disconnect":0})["run_id"]
    assert boundary_warnings(c, inv, run)==[dict(assignment=1,activity=3,termination=2)]
    assert not boundary_warnings(c, inv+1, run)
    c.close()
