import json
import random

import pytest

from core.correlation import correlate, run_correlation
from core.importer import import_evidence_file


def case(c, inv, folder, fault):
    for i in (1, 2):
        path = folder/"gather"/f"sensor{i}"/"logs"/"dnsmasq.log"
        path.parent.mkdir(parents=True)
        server = "192.0.2.7" if i == 1 or fault == "same_peer" else "192.0.2.8"
        answer = "192.0.2.101" if i == 2 and fault == "mismatch" else "192.0.2.100"
        name = "asset.example"
        lines = []
        if (i == 1 and fault != "missing_server") or fault == "ambiguous":
            lines.append(f"Jan  1 00:00:00 dnsmasq[10]: reply app.example is {server}")
        for typ in ("A", "AAAA"):
            lines += [f"Jan  1 00:00:45 dnsmasq[10]: query[{typ}] {name} from {server}",
                      f"Jan  1 00:00:45 dnsmasq[10]: forwarded {name} to 192.0.2.53"]
        lines.append(f"Jan  1 00:00:45 dnsmasq[10]: reply {name} is {answer}")
        if i == 2:
            if fault == "pid":
                lines[-1] = lines[-1].replace("[10]", "[11]")
            if fault == "missing_forward":
                lines.pop(1)
            if fault == "collision":
                lines.append(lines[0].replace(server, "192.0.2.9"))
            if fault == "missing_answer":
                lines.pop()
            if fault == "other_time":
                lines = [s.replace("00:00:45", "00:00:44") for s in lines]
        path.write_text("\n".join(lines))
        assert import_evidence_file(c, inv, path, "dns", 2022)["status"] == "imported"
    path = folder/"app.example-access.log"
    value = "asset.example.org" if fault == "suffix" else "asset.example"
    request = ('192.0.2.55 - - [01/Jan/2022:00:00:45 +0000] "GET /?name=' + value
               + ' HTTP/1.1" 200 1 "-" "browser"\n')
    path.write_text(request * (2 if fault == "multiple_requests" else 1))
    assert import_evidence_file(c, inv, path, "apache", 2022)["events"] > 0


@pytest.mark.parametrize("fault", [None, "pid", "same_peer", "mismatch", "missing_server", "ambiguous",
                                   "missing_forward", "collision", "missing_answer", "other_time",
                                   "multiple_requests", "suffix"])
def test_witnessed_request_lookup(tmp_path, build_db, fault):
    c, inv = build_db([])
    case(c, inv, tmp_path, fault)
    def links(**kwargs):
        run = run_correlation(c, inv, **kwargs)
        return [r for r in c.execute("SELECT * FROM relationships WHERE run_id=?", (run["run_id"],))
                if "request_lookup" in json.loads(r["matched_json"])]
    rows = links()
    if fault:
        assert not rows
    else:
        assert len(rows) == 1 and "exchanges" in rows[0]["reason"]
        assert rows[0]["event_a_id"] == 1 and rows[0]["event_b_id"] == 5
        assert not links(rules={"weights": {"request_lookup": 0}})
        assert not links(rules={"chain_check": 0})
        assert not links(start="2022-01-01T00:00:10+00:00")
        assert not links(sources=["dns", "apache"])
        assert not links(ips=["192.0.2.7", "192.0.2.8", "192.0.2.55"])


@pytest.mark.parametrize("tie_limit,fan_in,window", [(0,1,0), (1,3,2), (16,3,300), (4,12,5)])
def test_dense_two_lane_optimization_matches_general_heap(tie_limit, fan_in, window):
    rng = random.Random(601)
    events = []
    t = 0
    for i in range(5000):
        t += rng.choice((0,0,0,0,1))
        dns = i % 91 < 2 or 2000 <= i < 2600
        events.append(dict(id=i+1, ts=t, source_ip="192.0.2.1", username=None,
                           source_type="dns" if dns else "apache",
                           event_type="dns_query" if dns else "http_request",
                           folded=rng.choice((0,0,0,2))))
    def links(rows):
        stats = {}
        pairs = correlate(rows, tie_limit=tie_limit, fan_in_cap=fan_in, window_seconds=window,
                          stats=stats, flow_check=0)
        return pairs, stats
    # The neutral kind uses the original heap and leaves address scoring unchanged.
    assert links(events) == links([dict(e, event_type="record") for e in events])
