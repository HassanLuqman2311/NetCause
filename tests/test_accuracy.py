from datetime import datetime, timedelta, timezone
import random

import pytest

from core.correlation import WEIGHTS, correlate, fetch_relationships, load_scope, run_correlation
from core.groundtruth import truth_pairs
from tools.full_reference import score

T = datetime(2025, 1, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("count,delay,expected", [(9, 1, 9), (16, 60, 16), (17, 1, 3), (9, 61, 3), (9, 0, 3)])
def test_bounded_ties(build_db, count, delay, expected):
    c, inv = build_db([(T, "dns", "dns_query", "client", None, {})]*count + [
        (T+timedelta(seconds=delay), "apache", "http_request", "client", None, {})])
    old = run_correlation(c, inv, rules={"tie_limit":0}, reuse=True)
    result = run_correlation(c, inv, reuse=True)
    assert old["relationships"] == 3 and old["run_id"] != result["run_id"]
    assert result["relationships"] == expected
    assert result["suppressed_fan_in"] == count-expected
    assert len(correlate(load_scope(c, inv))) == expected
    for r in fetch_relationships(c, result["run_id"]):
        assert ("order is uncertain" in r["reason"]) == (expected > 3)


def test_vpn_ends_and_reassignment(build_db):
    def vpn(n, kind, user):
        return (T+timedelta(seconds=n), "vpn", kind, "peer", user, {"vpn_ip":"vip"} if kind.endswith("assigned") else {})
    def traffic(n):
        return (T+timedelta(seconds=n), "dns", "dns_query", "vip", None, {})
    c, inv = build_db([vpn(0,"vpn_address_assigned","a"), vpn(1,"vpn_disconnect","b"), traffic(2),
                       vpn(3,"vpn_disconnect","a"), traffic(4), vpn(5,"vpn_address_assigned","b"), traffic(6)])
    for ips in (None, ["vip"]):
        result = run_correlation(c, inv, ips=ips)
        assert [(r["event_a_id"], r["event_b_id"]) for r in fetch_relationships(c, result["run_id"])
                if "vpn_tunnel_ip" in r["matched"]] == [(1,3),(6,7)]


def test_timing_index_preserves_per_source_order():
    rng = random.Random(123)
    events = [dict(id=i, ts=i//4, source_type=rng.choice(["vpn","dns","apache"]),
                   event_type="anchor", source_ip=None, username=None) for i in range(90)]
    expected = []
    for i, a in enumerate(events):
        seen = {}
        for b in events[i+1:]:
            source = b["source_type"]
            if source != a["source_type"] and b["ts"]-a["ts"] <= 3 and seen.get(source,0)<2:
                expected.append((a["id"], b["id"]))
                seen[source] = seen.get(source,0)+1
    links = correlate(events, anchor_types=["anchor"], anchor_cap=2, anchor_window=3)
    assert [(r["a_id"],r["b_id"]) for r in links] == expected


def test_reverse_reference_matches_original():
    rng = random.Random(123)
    events = [dict(id=i, ts=i//4, source_type=rng.choice(["vpn","dns","apache"])) for i in range(200)]
    labels = {e["id"]:set(rng.sample("abcde", 2)) for e in events if rng.random()<.8}
    pairs = truth_pairs(events, labels, 3)
    rows = [(e["id"], (T+timedelta(seconds=e["ts"])).isoformat(), e["source_type"], ",".join(labels[e["id"]]))
            for e in reversed(events) if e["id"] in labels]
    result = score(rows, [pairs], 3)["scores"][0]
    assert result["hits"] == result["expected"] == len(pairs)


def test_busy_addresses_need_support(build_db):
    c, inv = build_db([(T,"dns","dns_query","shared",None,{}),
                       (T+timedelta(seconds=1),"suricata","ids_alert","shared",None,{}),
                       (T+timedelta(seconds=60),"apache","http_request","shared",None,{})])
    legacy = run_correlation(c, inv, rules={"precision_filter":0}, common_min_events=3, reuse=True)
    new = run_correlation(c, inv, common_min_events=3, reuse=True)
    assert legacy["relationships"] == 3 and new["relationships"] == 0
    assert new["precision_filtered"] == 3 and legacy["run_id"] != new["run_id"]
    with pytest.raises(ValueError):
        run_correlation(c, inv, rules={"precision_filter":2})
    events = load_scope(c, inv)
    events[0]["username"] = events[1]["username"] = "alice"
    strong = correlate(events, common_min_events=3)
    assert len(strong) == 1 and strong[0]["category"] == "multi_field"


def test_request_uses_recent_matching_endpoint_and_abstains_on_ties():
    def event(eid, ts, dst, kind="flow", key=None):
        return dict(id=eid, ts=ts, source_type="pcap", source_ip="client", dst=dst,
                    event_type=kind, key=key, username=None)
    flow, wrong = event(1,0,"server"), event(2,1,"other")
    request = event(3,2,"server","http_request")
    matched = correlate([flow,wrong,request])
    assert [(r["a_id"],r["b_id"]) for r in matched] == [(1,3)]
    assert "Transport identity remains unconfirmed" in matched[0]["reason"]
    assert not correlate([flow,event(2,0,"server"),request])
    assert not correlate([wrong,request])
    assert not correlate([flow,dict(request,ts=11)])
    key = ("TCP", ("client",100), ("server",80))
    flow["key"] = request["key"] = key
    assert set(correlate([flow,request])[0]["matched"]) == {"source_ip","flow_tuple"}
    request["key"] = ("TCP", ("client",200), ("server",80))
    assert not correlate([flow,request])


def test_held_out_ids_never_enter_matching(tmp_path, monkeypatch):
    from tools import independent
    header = "#fields\tts\tuid\tid.orig_h\tid.resp_h\n"
    for name in ("conn","dns","http"):
        sample = "" if name == "http" else "12\tsecret-reference\tclient\tserver\n"
        (tmp_path / f"example-{name}.log").write_text(header+sample)
    class Inspect:
        @staticmethod
        def correlate(events):
            assert len(events) == 2 and "secret-reference" not in str(events)
            return [{"a_id":1,"b_id":2}]
    monkeypatch.setattr(independent, "correlation", Inspect)
    monkeypatch.setattr(independent, "frozen", lambda name: Inspect)
    assert independent.network(tmp_path,"example")["candidate"]["hits"] == 1


def test_timestamp_stress_keeps_unobservable_shifts_in_denominator(monkeypatch):
    from tools import independent
    monkeypatch.setattr(independent, "frozen", lambda name: independent.timeintegrity)
    ticks = [(str(i), 630000000000000000+i*600000000) for i in range(60)]
    result = independent.perturbations(ticks)
    assert result["no_reversal"] == result["candidate"]["expected"] == 2
    assert result["candidate"]["hits"] == result["candidate"]["unexpected_locations"] == 0


def test_context_filter_and_folded_bursts(build_db):
    c, inv = build_db([(T, "dns", "dns_query", "x", None, {})] +
                      [(T+timedelta(seconds=2), "apache", "http_request", "x", None, {})]*24)
    old = run_correlation(c, inv, common_min_events=2, rules={"context_check": 0}, reuse=True)
    new = run_correlation(c, inv, common_min_events=2, reuse=True)
    assert old["relationships"] == 1 and new["relationships"] == 0
    assert not correlate(load_scope(c, inv), common_min_events=2)
    assert len(correlate(load_scope(c, inv), common_min_events=2, fan_in_cap=0)) == 1


def test_context_checks_only_weak_evidence(build_db):
    c, inv = build_db([(T+timedelta(seconds=i), src, "record", "shared", None, {})
                       for i, src in enumerate(["dns", "dns", "apache"])])
    events = load_scope(c, inv)
    assert [(r["a_id"], r["b_id"]) for r in correlate(events, common_min_events=3)] == [(2, 3)]
    a, b = events[1:]
    a["username"], b["username"] = "alice", "bob"
    assert not correlate([a, b])
    assert correlate([a, b], context_check=0)
    b["username"] = "-"
    assert correlate([a, b])
    b["username"] = "ALICE"
    assert "username" in correlate([a, b])[0]["matched"]


def test_transport_aliases_and_conflicts(build_db):
    c, inv = build_db([(T, "firewall", "accept", "x", None, dict(proto="tcp", src_port=123, dst_port=443)),
                       (T, "suricata", "ids_alert", "x", None, dict(proto="TCP", src_port=234, dest_port=443)),
                       (T, "suricata", "ids_alert", "x", None, dict(proto="TCP", src_port=123, dest_port=443))])
    c.execute("UPDATE events SET destination_ip='server'")
    rows = correlate(load_scope(c, inv, compact=True))
    assert [(r["a_id"], r["b_id"]) for r in rows] == [(1, 3)]
    assert "flow_tuple" in rows[0]["matched"]
    assert "flow_tuple" not in correlate(load_scope(c, inv, context_check=False), context_check=0)[0]["matched"]


def test_stamp_for_older_cases(build_db):
    from core.correlation import evidence_stamp
    from database import db
    from core.schema import NormalizedEvent

    c, inv = build_db([(T, "dns", "dns_query", "x", None, {})])
    expected = evidence_stamp(c, inv)
    other = db.get_or_create_investigation(c, "other")
    fid = db.register_file(c, other, "other", "other", 1, "dns")
    db.insert_events(c, other, fid, [NormalizedEvent(T, "dns", "dns_query", "x", "x", "other", i)
                                     for i in range(1, 1101)])
    assert evidence_stamp(c, inv) == expected
    assert evidence_stamp(c, other) != expected


def test_generic_peer_match_skips_wrong_destination_and_abstains_on_ties():
    def row(i, ts, src, dst):
        return dict(id=i, ts=ts, event_type="record", source_type=src,
                    source_ip="client", dst=dst, username=None)
    a = row(1, 1, "first", "server")
    b = row(2, 2, "second", "other")
    c = row(3, 3, "second", "server")
    assert [(r["a_id"], r["b_id"]) for r in correlate([a, b, c])] == [(1, 3)]
    assert not correlate([a, b, c, row(4, 5, "first", "server")])
    assert not correlate([a, c, dict(c, id=4)])
    assert not correlate([a, dict(c, ts=12)])
    assert not correlate([a, c], weights={**WEIGHTS, "source_ip": 0})


def test_partial_ports_separate_competing_peers_and_do_not_establish_protocol(build_db):
    c, inv = build_db([(T+timedelta(seconds=i), src, "record", "x", None,
                        dict(src_port=port, dest_port=443))
                       for i, (src, port) in enumerate([("a", 100), ("a", 200), ("b", 100)])])
    c.execute("UPDATE events SET destination_ip='server'")
    events = load_scope(c, inv, compact=True)
    assert correlate(events, transport_check=0)[0]["a_id"] == 2
    rows = correlate(events)
    assert [(r["a_id"], r["b_id"]) for r in rows] == [(1, 3)]
    assert "flow_tuple" not in rows[0]["matched"] and "Both port numbers agree" in rows[0]["reason"]
    events[0]["event_type"] = events[1]["event_type"] = "flow"
    events[2]["event_type"] = "http_request"
    assert correlate(events)[0]["a_id"] == 1
    assert not correlate(events[1:])


def test_reused_transport_tuple_does_not_bridge_cotimed_observations():
    key = ("UDP", ("a", 12345), ("b", 53))
    events = [dict(id=i+1, ts=(i//2)*60, source_type=src, event_type="observation",
                   source_ip="a", dst="b", username=None, key=key)
              for i, src in enumerate(["one", "two", "one", "two"])]
    assert len(correlate(events, transport_check=0)) == 3
    assert [(r["a_id"], r["b_id"]) for r in correlate(events)] == [(1, 2), (3, 4)]
    assert len(correlate(events[:3])) == 2
    extended = events[:2] + [dict(events[1], id=5, ts=33)] + events[2:]
    assert [(r["a_id"], r["b_id"]) for r in correlate(extended)] == [(1, 2), (3, 4)]
    events[1]["username"] = events[2]["username"] = "analyst"
    assert any("username" in r["matched"] for r in correlate(events))


def test_repeated_responses_stop_at_next_start_and_do_not_cross_windows():
    key = ("UDP", ("client", 50000), ("server", 53))
    def event(i, t, src, full=True):
        return dict(id=i, ts=t, source_type=src, event_type="record", source_ip="client",
                    dst="server", username=None, ports=(50000, 53), key=key if full else None)
    seq = [event(1, 0, "a"), event(2, 0, "b"), event(3, 2, "b"),
           event(4, 4, "a"), event(5, 4, "b"), event(6, 5, "b")]
    def links(rows, **kw):
        return {(r["a_id"], r["b_id"]) for r in correlate(rows, **kw)}
    expected = {(1, 2), (4, 5)}
    assert links(seq, repeat_cap=0) == expected
    assert links(seq) == expected | {(1, 3), (4, 6)}
    assert links(seq, window_seconds=1) == expected | {(4, 6)}
    assert links(seq, repeat_cap=1) == expected
    assert not links(seq, weights={**WEIGHTS, "source_ip": 0, "flow_tuple": 0})
    partial = [seq[0], event(2, .01, "b", False), event(3, .02, "b", False)]
    assert links(partial) == {(1, 2), (1, 3)}
    assert links(partial, repeat_cap=0) == {(1, 2)}
    assert links(partial, pcap_host_window=0) == set()
    assert links(partial+[event(4, 1, "c", False)]) == links(partial+[event(4, 1, "c", False)], repeat_cap=0)
    assert links([dict(partial[0], username="alice"), partial[1], dict(partial[2], username="bob")]) == {(1, 2)}
    assert [r["time_diff_seconds"] for r in correlate(partial)] == [.01, .02]
