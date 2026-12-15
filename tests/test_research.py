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
