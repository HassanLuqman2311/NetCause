import json
from datetime import datetime, timedelta, timezone

from core import timeintegrity as ti
from core.partial_order import build
from core.schema import NormalizedEvent
from core.time_experiments import fingerprint, run_experiment
from core.timeparse import original_timestamp_text, parse_timestamp, verify_stored
from database import db

BASE = datetime(2026, 10, 12, 10, 0, 0, tzinfo=timezone.utc)
P0 = {"verify_sample": 0}


def make_db(tmp_path, specs, name="t.db"):
    """specs: dicts with t (seconds from BASE), source, optional etype, host, file, ip, extra, tz. Event ids are 1..n."""
    conn = db.connect(tmp_path / name)
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "T")
    files, lines = {}, {}
    for s in specs:
        fk = s.get("file", "f1")
        if fk not in files:
            files[fk] = db.register_file(conn, inv, f"logs/{fk}.log", f"sha-{fk}", 1, s["source"])
        lines[fk] = lines.get(fk, 0) + 1
        ev = NormalizedEvent(timestamp=BASE + timedelta(seconds=s["t"]), source_type=s["source"],
                             event_type=s.get("etype", "x"), description="d", raw_evidence="raw",
                             source_file=f"logs/{fk}.log", source_line=lines[fk], source_ip=s.get("ip"),
                             host=s.get("host"), tz_assumed=s.get("tz", False), extra=s.get("extra", {}))
        db.insert_events(conn, inv, files[fk], [ev])
    conn.commit()
    return conn, inv


def anchor_specs(n=25, shift=120, extra_a=()):
    out = []
    for i in range(n):
        out.append({"t": i * 10, "source": "dns", "etype": "dns_query", "host": "ha", "file": "fa",
                    "extra": {"domain": f"d{i}.test", "qtype": "A"}})
    out += list(extra_a)
    for i in range(n):
        out.append({"t": i * 10 + shift, "source": "dns", "etype": "dns_query", "host": "hb", "file": "fb",
                    "extra": {"domain": f"d{i}.test", "qtype": "A"}})
    return out


def ev(i, src, t, f, line, untrusted=False):
    return {"id": i, "source_type": src, "host": None, "file": f, "line": line, "ts": t, "tz_assumed": False,
            "untrusted": untrusted}


# ---------------------------------------------------------------- parsing and timezone

def test_parse_timestamp_formats_and_timezone_flag():
    dt, known = parse_timestamp("12/Oct/2026:10:03:05 +0200", "apache")
    assert dt.isoformat() == "2026-10-12T08:03:05+00:00" and known
    dt, known = parse_timestamp("12/Oct/2026:10:03:05", "apache")
    assert dt.isoformat() == "2026-10-12T10:03:05+00:00" and not known
    dt, known = parse_timestamp("Oct 12 10:05:45", "syslog", year=2026)
    assert dt.isoformat() == "2026-10-12T10:05:45+00:00" and not known
    dt, known = parse_timestamp("2022-01-18T12:17:20.123456+0000", "iso")
    assert dt.isoformat() == "2022-01-18T12:17:20.123456+00:00" and known
    assert parse_timestamp("2022-01-15 06:26:40", "openvpn_ait")[1] is False
    assert parse_timestamp("Mon Oct 12 10:00:02 2026", "openvpn_native")[0].hour == 10
    dt, known = parse_timestamp("1642205341.446", "epoch")
    assert known and abs(dt.timestamp() - 1642205341.446) < 0.001


def test_original_text_and_raw_record_check():
    raw = '10.0.0.1 - - [12/Oct/2026:10:03:05 +0000] "GET / HTTP/1.1" 200 5'
    assert original_timestamp_text("apache", raw) == ("12/Oct/2026:10:03:05 +0000", "apache")
    assert verify_stored("apache", raw, "2026-10-12T10:03:05.000+00:00", False) == "match"
    assert verify_stored("apache", raw, "2026-10-12T10:05:05.000+00:00", False) == "mismatch"
    assert verify_stored("apache", raw, "2026-10-12T10:03:05.000+00:00", True) == "mismatch"
    assert verify_stored("apache", "garbage", "2026-10-12T10:03:05.000+00:00", False) == "unparsed"


# ---------------------------------------------------------------- inconsistencies

def test_isolated_regression_and_minor_reorder(tmp_path):
    conn, inv = make_db(tmp_path, [{"t": t, "source": "apache"} for t in (0, 100, 98, 40, 130)])
    res = ti.run_analysis(conn, inv, params=P0)
    assert res["counts"].get("order_regression") == 1 and "clock_step" not in res["counts"]
    f = list(res["files"].values())[0]
    assert f["minor"] == 1 and f["regressions"] == 1
    rows, total = ti.fetch_anomalies(conn, res["run_id"], kind="order_regression")
    assert total == 1 and rows[0]["event_id"] == 4 and rows[0]["event2_id"] == 3
    assert rows[0]["detail"]["seconds_earlier"] == 58.0
    assert "not evidence of tampering" in rows[0]["explanation"]


def test_clock_step_makes_file_order_unreliable(tmp_path):
    conn, inv = make_db(tmp_path, [{"t": t, "source": "apache"} for t in (0, 100, 200, 50, 60, 70)])
    res = ti.run_analysis(conn, inv, params=P0)
    assert res["counts"].get("clock_step") == 1 and "order_regression" not in res["counts"]
    f = list(res["files"].values())[0]
    assert f["steps"] == 1 and f["reliable"] is False


def test_gap_reports_other_active_sources(tmp_path):
    conn, inv = make_db(tmp_path, [
        {"t": 0, "source": "dns", "file": "fd"}, {"t": 60, "source": "dns", "file": "fd"},
        {"t": 3660, "source": "dns", "file": "fd"}, {"t": 1800, "source": "apache", "file": "fa"}])
    res = ti.run_analysis(conn, inv, params=P0)
    rows, _ = ti.fetch_anomalies(conn, res["run_id"], kind="gap")
    assert len(rows) == 1 and rows[0]["source_type"] == "dns"
    assert rows[0]["detail"]["minutes"] == 60 and rows[0]["detail"]["other_sources_active"] == ["apache"]
    assert (rows[0]["event_id"], rows[0]["event2_id"]) == (2, 3)


def test_timezone_assumed_is_reported_per_source(tmp_path):
    conn, inv = make_db(tmp_path, [{"t": 0, "source": "vpn", "tz": True}, {"t": 5, "source": "vpn", "tz": True}])
    rows, _ = ti.fetch_anomalies(conn, ti.run_analysis(conn, inv, params=P0)["run_id"], kind="timezone_assumed")
    assert rows[0]["detail"] == {"events": 2, "assumed": 2} and rows[0]["event_id"] is None


def test_tunnel_traffic_before_assignment(tmp_path):
    conn, inv = make_db(tmp_path, [
        {"t": 0, "source": "vpn", "etype": "vpn_connect", "file": "fv"},
        {"t": 100, "source": "vpn", "etype": "vpn_address_assigned", "file": "fv", "extra": {"vpn_ip": "10.9.0.6"}},
        {"t": 50, "source": "apache", "ip": "10.9.0.6", "file": "fa"},     # inside VPN log coverage: flagged
        {"t": -30, "source": "apache", "ip": "10.9.0.6", "file": "fa"},    # before the VPN log began: not flagged
        {"t": 200, "source": "apache", "ip": "10.9.0.6", "file": "fa"}])
    rows, total = ti.fetch_anomalies(conn, ti.run_analysis(conn, inv, params=P0)["run_id"], kind="precedes_tunnel_assignment")
    assert total == 1 and rows[0]["event_id"] == 3 and rows[0]["event2_id"] == 2


# ---------------------------------------------------------------- anchors and offsets

def test_anchor_offset_accepted(tmp_path):
    conn, inv = make_db(tmp_path, anchor_specs())
    res = ti.run_analysis(conn, inv, params=P0)
    o = res["offsets"][0]
    assert (o["status"], o["offset_seconds"], o["significant"]) == ("accepted", 120.0, True)
    assert (o["reference_host"], o["host"], o["pairs"]) == ("ha", "hb", 25)
    assert ti.fetch_anomalies(conn, res["run_id"], kind="cross_source_offset")[1] == 1


def test_anchor_needs_enough_unambiguous_clustered_pairs(tmp_path):
    few = make_db(tmp_path, anchor_specs(n=5), "a.db")
    assert ti.run_analysis(*few, params=P0)["offsets"][0]["status"] == "insufficient"
    dup = [{"t": 5000, "source": "dns", "etype": "dns_query", "host": "ha", "file": "fa",
            "extra": {"domain": "d0.test", "qtype": "A"}}]
    conn, inv = make_db(tmp_path, anchor_specs(extra_a=dup), "b.db")
    assert ti.run_analysis(conn, inv, params=P0)["offsets"][0]["candidates"] == 24     # repeated key discarded
    scattered = []
    for i in range(25):
        scattered.append({"t": i * 10, "source": "dns", "etype": "dns_query", "host": "ha", "file": "fa",
                          "extra": {"domain": f"d{i}.test", "qtype": "A"}})
    for i in range(25):
        scattered.append({"t": i * 10 + i * 13, "source": "dns", "etype": "dns_query", "host": "hb", "file": "fb",
                          "extra": {"domain": f"d{i}.test", "qtype": "A"}})
    conn2, inv2 = make_db(tmp_path, scattered, "c.db")
    o = ti.run_analysis(conn2, inv2, params=P0)["offsets"][0]
    assert o["status"] == "rejected" and "cluster" in o["reason"] and o["offset_seconds"] is None


def test_estimated_timestamp_is_separate_from_original(tmp_path):
    conn, inv = make_db(tmp_path, anchor_specs())
    run_id = ti.run_analysis(conn, inv, params=P0)["run_id"]
    rows = db.fetch_events(conn, inv)
    ti.annotate_events(conn, rows, run_id)
    first_b = next(r for r in rows if r["host"] == "hb")
    assert first_b["timestamp"] == "2026-10-12T10:02:00.000+00:00"            # original untouched
    assert first_b["est"]["utc"] == "2026-10-12T10:00:00.000+00:00"
    assert next(r for r in rows if r["host"] == "ha")["est"] is None


# ---------------------------------------------------------------- partial order

def test_unknown_order_within_tolerance():
    po = build([ev(1, "dns", 0, 1, 1), ev(2, "dns", 10, 1, 2), ev(3, "apache", 100, 2, 1), ev(4, "auth", 102, 3, 1)],
               tol=5, with_relation=True)
    assert {(1, 2), (1, 3), (1, 4), (2, 3), (2, 4)} == po["before"]
    assert po["stats"]["unknown_pairs"] == 1 and {po["unknown_pairs"][0]["a"], po["unknown_pairs"][0]["b"]} == {3, 4}
    assert "tolerance" in po["unknown_pairs"][0]["reason"]


def test_ordering_only_event_gets_bounds_not_a_timestamp():
    po = build([ev(1, "dns", 0, 1, 1), ev(2, "dns", None, 1, 2), ev(3, "dns", 100, 1, 3),
                ev(4, "apache", 200, 2, 1), ev(5, "auth", 50, 3, 1)], tol=5, with_relation=True)
    x = next(n for n in po["nodes"] if n["id"] == 2)
    assert x["t"] is None and x["ordering_only"] and (x["lo"], x["hi"]) == (0, 100)
    assert (2, 3) in po["before"] and (2, 4) in po["before"]
    assert (2, 5) not in po["before"] and (5, 2) not in po["before"]
    assert any({u["a"], u["b"]} == {2, 5} for u in po["unknown_pairs"])


def test_untrusted_source_is_treated_as_ordering_only():
    po = build([ev(1, "dns", 10, 1, 1, untrusted=True), ev(2, "apache", 500, 2, 1)], tol=5, with_relation=True)
    assert next(n for n in po["nodes"] if n["id"] == 1)["t"] is None
    assert po["stats"]["unknown_pairs"] == 1 and po["before"] == set()


def test_conflicting_order_is_reported_not_resolved():
    po = build([ev(1, "dns", 100, 1, 1), ev(2, "dns", 10, 1, 2)], tol=5, with_relation=True)
    assert len(po["conflicts"]) == 1 and set(po["conflicts"][0]["events"]) == {1, 2}
    assert po["stats"]["conflict_pairs"] == 1 and po["before"] == set()
    assert all(e["conflict"] for e in po["edges"])


def test_unreliable_file_order_is_not_used():
    po = build([ev(1, "dns", 100, 1, 1), ev(2, "dns", 10, 1, 2)], tol=5, file_reliable={1: False}, with_relation=True)
    assert po["conflicts"] == []                       # no contradiction, because line order is not evidence here
    assert (2, 1) in po["before"] and (1, 2) not in po["before"]
    assert any("line order was not used" in n for n in po["notes"])


# ---------------------------------------------------------------- missing timestamps and experiments

def test_missing_timestamps_in_working_copy_become_ordering_only(tmp_path):
    from core.time_experiments import apply_missing, make_working_copy
    conn, inv = make_db(tmp_path, anchor_specs())
    wc = make_working_copy(conn, inv)
    chosen = apply_missing(wc, inv, "dns", None, 0.4, seed=7)
    assert len(chosen) == 20
    assert wc.execute("SELECT COUNT(*) FROM events WHERE timestamp IS NULL").fetchone()[0] == 20
    assert ti.run_analysis(wc, inv, params=P0)["missing_timestamps"] == {"dns": 20}
    assert apply_missing(make_working_copy(conn, inv), inv, "dns", None, 0.4, seed=7) == chosen   # reproducible
    # the real database still has every timestamp
    assert conn.execute("SELECT COUNT(*) FROM events WHERE timestamp IS NULL").fetchone()[0] == 0


def test_offset_experiment_recovers_injected_change_and_preserves_evidence(tmp_path):
    conn, inv = make_db(tmp_path, anchor_specs())
    before = fingerprint(conn, inv)
    rec = run_experiment(conn, inv, "offset", "dns", host="hb", seconds=60, params=P0)
    assert rec["result"]["original_unchanged"] is True and rec["fingerprint"]["before"] == before
    assert rec["affected"]["count"] == 25
    row = rec["result"]["offset_recovery"][0]
    assert (row["baseline_offset"], row["after_offset"]) == (120.0, 180.0)
    assert row["recovered_change"] == 60.0 and row["error"] == 0.0
    saved = ti.list_experiments(conn, inv)
    assert len(saved) == 1 and saved[0]["params"]["seed"] == 1 and saved[0]["params"]["seconds"] == 60
    assert fingerprint(conn, inv) == before


def test_missing_timestamp_experiment_is_recorded(tmp_path):
    conn, inv = make_db(tmp_path, anchor_specs())
    rec = run_experiment(conn, inv, "missing", "dns", fraction=0.4, seed=3, params=P0)
    assert rec["affected"]["count"] == 20
    assert rec["result"]["after"]["missing_timestamps"] == {"dns": 20}
    assert rec["result"]["original_unchanged"] is True
    assert rec["result"]["order"]["after_ordering_only_events"] > 0


# ---------------------------------------------------------------- preservation

def test_analysis_never_modifies_original_evidence(tmp_path):
    conn, inv = make_db(tmp_path, anchor_specs() + [{"t": t, "source": "apache", "file": "fx"} for t in (0, 100, 98, 40)])
    snapshot = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id")]
    fp = fingerprint(conn, inv)
    run_id = ti.run_analysis(conn, inv)["run_id"]
    ti.annotate_events(conn, db.fetch_events(conn, inv), run_id)
    assert [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id")] == snapshot
    assert fingerprint(conn, inv) == fp


def test_regular_schedule_recovers_small_reversals(tmp_path):
    traces = []
    for kind in ("isolated", "persistent", "minor", "irregular"):
        for i in range(35):
            second = i*4
            if (i == 12 and kind in ("isolated", "irregular")) or (i >= 12 and kind == "persistent"):
                second -= 8
            if kind == "irregular" and i == 9:
                second += 2
            if kind == "minor" and i == 12:
                second -= 5
            traces.append(dict(t=second, file=kind, source="audit"))
    c, inv = make_db(tmp_path, traces)
    result = ti.run_analysis(c, inv, params=P0)
    assert result["counts"].get("clock_step") == result["counts"].get("order_regression") == 1
    assert result["files"]["2"]["reliable"] is False
    for kind, ident in (("order_regression", 13), ("clock_step", 48)):
        items, total = ti.fetch_anomalies(c, result["run_id"], kind=kind)
        assert total == 1 and items[0]["event_id"] == ident
        assert items[0]["detail"]["schedule_deviation_s"] == 8
    for params in ({"cadence_check":0}, {"order_tolerance_s":10}):
        fixed = ti.run_analysis(c, inv, params=params)
        assert not {"clock_step","order_regression"}.intersection(fixed["counts"])
    c.close()


def test_sparse_reversals_use_fixed_rule(tmp_path):
    c, inv = make_db(tmp_path, [dict(t=s, source="audit") for s in [0, 4, 0, 4, 10, 1]])
    result = ti.run_analysis(c, inv, params=P0)
    assert result["files"]["1"]["minor"] == 1
    assert result["counts"].get("order_regression") == 1
    c.close()


def test_irregular_partial_recovery_and_gap(tmp_path):
    c, inv = make_db(tmp_path, [dict(t=t, source="audit") for t in (0, 100, 90, 99, 105, 70, 500)])
    old = ti.run_analysis(c, inv, params={**P0, "irregular_check": 0})
    assert old["counts"]["order_regression"] == 2
    new = ti.run_analysis(c, inv, params=P0)
    steps, n = ti.fetch_anomalies(c, new["run_id"], kind="clock_step")
    assert n == 1 and steps[0]["detail"]["classification_basis"] == "partial_recovery"
    late, n = ti.fetch_anomalies(c, new["run_id"], kind="order_regression")
    assert n == 1 and late[0]["detail"]["classification_basis"] == "gap_after_reversal"


def test_relative_changes_use_paired_lines_not_clock_order(tmp_path):
    specs = anchor_specs(n=40, shift=0)
    for i, record in enumerate(specs):
        line = i % 40
        record["t"] = 200*line + line**2
        if i >= 40:
            record["t"] += 70 if line == 12 else (-30 if line >= 22 else 0)
    c, inv = make_db(tmp_path, specs)
    before = fingerprint(c, inv)
    old = ti.run_analysis(c, inv, params={**P0, "irregular_check": 0})
    new = ti.run_analysis(c, inv, params=P0)
    for kind, eid in [("relative_clock_step", 23), ("relative_time_outlier", 13)]:
        assert kind not in old["counts"]
        rows, n = ti.fetch_anomalies(c, new["run_id"], kind=kind)
        assert n == 1 and (rows[0]["event_id"], rows[0]["event2_id"]) == (eid, eid+40)
    assert "clock_step" not in new["counts"]
    assert fingerprint(c, inv) == before


def test_relative_changes_require_consistent_order_and_stable_neighbors(tmp_path):
    specs = anchor_specs(24, shift=0)
    for i in range(36, 48):
        specs[i]["t"] += 90
    specs[34], specs[35] = specs[35], specs[34]
    c, inv = make_db(tmp_path, specs)
    assert "relative_clock_step" not in ti.run_analysis(c, inv, params=P0)["counts"]
    specs[34], specs[35] = specs[35], specs[34]
    specs[38]["t"] += 50
    c, inv = make_db(tmp_path, specs, "jitter.db")
    counts = ti.run_analysis(c, inv, params=P0)["counts"]
    assert not {"relative_clock_step", "relative_time_outlier"}.intersection(counts)


def test_scoped_source_stats_with_mixed_files(tmp_path):
    specs = [dict(t=t, source=s, file=f, tz=tz) for t, s, f, tz in [
        (11, "dns", "a", True), (11, "audit", "a", False), (2, "dns", "a", False),
        (22, "dns", "b", True), (30, "audit", "b", True)]]
    c, inv = make_db(tmp_path, specs)
    end = (BASE+timedelta(seconds=25)).isoformat()
    result = ti.run_analysis(c, inv, end=end, params=P0)
    expected = c.execute("""SELECT source_type, COUNT(*), SUM(tz_assumed), MIN(timestamp), MAX(timestamp),
                           COUNT(DISTINCT evidence_file_id) FROM events
                           WHERE investigation_id=? AND timestamp<=? GROUP BY source_type""", (inv, end))
    for source, count, assumed, first, last, files in expected:
        assert result["sources"][source] == dict(events=count, tz_assumed=assumed, first=first, last=last, files=files)
    assert result["events"] == 4


def test_schedule_across_missing_cycles_and_negative_controls(tmp_path):
    samples = []
    for name, delta, persistent in [("step", 18, True), ("isolated", -18, False), ("cycles", 60, True),
                                    ("small", 4, True), ("pause", 0, False)]:
        for i in range(20):
            t = i*60 + (7200 if i >= 10 else 0) + (delta if i == 10 or persistent and i > 10 else 0)
            samples.append(dict(t=t, source="audit", file=name))
    c, inv = make_db(tmp_path, samples)
    before = fingerprint(c, inv)
    run = ti.run_analysis(c, inv, params=P0)
    for kind, eid in [("schedule_shift", 11), ("schedule_outlier", 31)]:
        records, count = ti.fetch_anomalies(c, run["run_id"], kind=kind)
        assert count == 1 and records[0]["event_id"] == eid
        assert records[0]["detail"]["period_s"] == 60
    for opts in ({"gap_check": 0}, {"cadence_check": 0}, {"gap_minutes": 180}):
        legacy = ti.run_analysis(c, inv, params={**P0, **opts})
        assert not {"schedule_shift", "schedule_outlier"}.intersection(legacy["counts"])
    assert fingerprint(c, inv) == before


def test_reversal_followed_by_long_gap_restores_schedule_context(tmp_path):
    samples = []
    for persistent in (True, False):
        for i in range(20):
            t = i*60 + (7200 if i > 10 else 0) - (80 if i == 10 or persistent and i > 10 else 0)
            samples.append(dict(t=t, source="audit", file=str(persistent)))
    c, inv = make_db(tmp_path, samples)
    new = ti.run_analysis(c, inv, params=P0)
    assert new["counts"]["clock_step"] == new["counts"]["order_regression"] == 1
    old = ti.run_analysis(c, inv, params={**P0, "gap_check": 0})
    assert old["counts"]["order_regression"] == 2


def test_ntp_gap_import_uses_distinct_transmissions_and_retains_evidence(tmp_path):
    from core.importer import import_evidence_file
    from parsers.zeek_parser import ZeekParser

    lines = []
    for i in range(7):
        transmit = BASE.timestamp() + i*40 + (3600 if i >= 3 else 0)
        raw = {"ts": transmit + .03 + (25 if i >= 3 else 0), "uid": f"session{i}",
               "id.orig_h": "192.0.2.5", "id.resp_h": "192.0.2.10",
               "id.orig_p": 17000, "id.resp_p": 123, "mode": 4, "version": 4,
               "stratum": 3, "xmt_time": transmit}
        lines.extend([json.dumps(raw)]*2)
    for change in ({"mode": 3}, {"stratum": 0}, {"xmt_time": "NaN"}, {"leap": 3}, {"version": 6}):
        assert ZeekParser().parse_line(json.dumps({**raw, **change}), "sample", 1) is None

    path = tmp_path / "ntp.jsonl"
    path.write_text("\n".join(lines), encoding="utf-8")
    c = db.connect(":memory:")
    db.init_db(c)
    inv = db.get_or_create_investigation(c, "NTP")
    result = import_evidence_file(c, inv, path)
    assert result["source_type"] == "zeek" and result["events"] == 14
    original = fingerprint(c, inv)
    run = ti.run_analysis(c, inv)
    assert run["normalization"]["zeek"]["match"] == 14
    rows, count = ti.fetch_anomalies(c, run["run_id"], kind="ntp_offset_shift")
    assert count == 1 and (rows[0]["event_id"], rows[0]["event2_id"]) == (7, 5)
    assert rows[0]["detail"]["supporting_ids"] == [1, 3, 5, 7, 9, 11, 13]
    assert rows[0]["detail"]["change_s"] == 25
    assert "ntp_offset_shift" not in ti.run_analysis(c, inv, params={"gap_check": 0})["counts"]
    start = (BASE+timedelta(seconds=20)).isoformat()
    assert "ntp_offset_shift" not in ti.run_analysis(c, inv, start=start, params={"sparse_check": 0})["counts"]
    assert ti.run_analysis(c, inv, start=start)["counts"]["ntp_offset_shift"] == 1
    late = (BASE+timedelta(seconds=60)).isoformat()
    assert "ntp_offset_shift" not in ti.run_analysis(c, inv, start=late)["counts"]
    assert original == fingerprint(c, inv)


def test_ntp_server_change_and_unstable_context_are_insufficient(tmp_path):
    specs = []
    for name in ("switch", "isolated", "noisy", "persistent"):
        for i in range(7):
            t = i*3600
            delta = 30 if i >= 3 and (name != "isolated" or i == 3) else 0
            if name == "noisy" and i == 5:
                delta = 90
            dst = "other" if name == "switch" and i >= 3 else "server"
            specs.append(dict(t=t+delta, ip="client", source="zeek", etype="ntp_response", file=name,
                              extra={"ntp_transmit_s": BASE.timestamp()+t, "server": dst}))
    c, inv = make_db(tmp_path, specs)
    c.execute("UPDATE events SET destination_ip=json_extract(extra_json,'$.server')")
    run = ti.run_analysis(c, inv)
    for kind, expected in [("ntp_offset_shift", 25), ("ntp_time_outlier", 11)]:
        rows, n = ti.fetch_anomalies(c, run["run_id"], kind=kind)
        assert n == 1 and rows[0]["event_id"] == expected


def test_sparse_offsets_tighten_agreement_and_respect_boundaries(tmp_path):
    specs = []
    for name, values in [
        ("step", [0, .1, 17, 17.1]), ("isolated", [0, .1, 17, .1]),
        ("noisy", [0, 1, 17, 17]), ("drift", [0, .1, 17, 17.8]),
        ("end", [0, 0, 0, 17]), ("early", [0, 17, 17, 17]),
        ("duplicate", [0, 0, 17, 17]), ("minor", [0, 0, 5, 5])]:
        for i, delta in enumerate(values):
            t = i*3600 if name != "duplicate" or i != 3 else 7200
            specs.append(dict(t=t+delta, source="zeek", etype="ntp_response", ip="client", file=name,
                              extra={"ntp_transmit_s": BASE.timestamp()+t}))
    c, inv = make_db(tmp_path, specs)
    c.execute("UPDATE events SET destination_ip='server'")
    digest = fingerprint(c, inv)
    old = ti.run_analysis(c, inv, params={**P0, "sparse_check": 0})
    result = ti.run_analysis(c, inv, params=P0)
    for kind, eid in (("ntp_offset_shift", 3), ("ntp_time_outlier", 7)):
        assert kind not in old["counts"]
        rows, n = ti.fetch_anomalies(c, result["run_id"], kind=kind)
        assert n == 1 and rows[0]["event_id"] == eid
        assert rows[0]["detail"]["sparse"] and "provisional" in rows[0]["explanation"]
        assert len(rows[0]["detail"]["supporting_ids"]) == 4
    assert fingerprint(c, inv) == digest


def test_sparse_schedule_rejects_jitter_and_short_context(tmp_path):
    samples = []
    for name in ("consistent", "noisy", "short", "mixed"):
        for i in range(9):
            if i == 0 and name == "short":
                continue
            t = i*60 + (3600+23 if i >= 4 else 0) + (2 if i == 2 and name == "noisy" else 0)
            src = "other" if i == 0 and name == "mixed" else "audit"
            samples.append(dict(t=t, source=src, file=name))
    c, inv = make_db(tmp_path, samples)
    new = ti.run_analysis(c, inv, params=P0)
    rows, n = ti.fetch_anomalies(c, new["run_id"], kind="schedule_shift")
    assert n == 1 and rows[0]["event_id"] == 5
    assert rows[0]["detail"]["observations_after"] == 4 and rows[0]["detail"]["sparse"]
    for opt in ("gap_check", "sparse_check", "cadence_check"):
        assert "schedule_shift" not in ti.run_analysis(c, inv, params={**P0, opt: 0})["counts"]


def test_repeated_spans_with_no_regular_cadence(tmp_path):
    times = [0, 2, 11, 31, 39, 51, 54, 47, 67, 70, 90, 95, 101, 120]
    samples = [dict(t=t, source="audit") for t in times]
    c, inv = make_db(tmp_path, samples)
    initial = fingerprint(c, inv)
    for flag in ("elapsed_check", "irregular_check"):
        result = ti.run_analysis(c, inv, params={**P0, flag: 0})
        assert result["counts"]["order_regression"] == 1
    result = ti.run_analysis(c, inv, params=P0)
    rows, n = ti.fetch_anomalies(c, result["run_id"], kind="clock_step")
    assert n == 1 and rows[0]["event_id"] == 8
    detail = rows[0]["detail"]
    assert detail["provisional"] and detail["elapsed_s"] == 20 and detail["recovery_span_s"] == 13
    assert detail["matches_before"] == 2 and detail["matches_after"] == 1
    assert fingerprint(c, inv) == initial


def test_elapsed_support_rejects_ambiguous_or_mixed_sequences():
    times = [0, 2, 11, 31, 39, 51, 54, 47, 67, 70, 90, 95, 101, 120]
    def assess(times, mixed=False):
        recs = [(i, (BASE+timedelta(seconds=t)).isoformat(), "dns" if mixed and i == 1 else "audit")
                for i,t in enumerate(times)]
        return ti._elapsed_support(recs, 7, 7, ti.epoch(recs[7][1]))
    assert not assess(times, True)
    assert not assess(times[:10])
    assert not assess(times[:10]+[69]+times[11:])
    # 54 to 67 could also be a normal span. Later candidates have no support.
    assert not assess(times[:11]+[95+13, 130, 143])
    assert not assess(times[:11]+[90, 95, 108, 120])


def test_indexed_order_scan_agrees_with_fallback_and_scope(tmp_path):
    c, inv = make_db(tmp_path, [dict(t=t, source="audit", file=f) for t, f in
                               [(10, "a"), (15, "b"), (2, "a"), (22, "b"), (30, "a")]])
    p = ti.clean_params(P0)
    plain = ti._detect_order(c, inv, None, None, p, {})
    assert ti._detect_order(c, inv, None, None, p, {}, expected=5) == plain
    start = (BASE+timedelta(seconds=12)).isoformat()
    assert ti.run_analysis(c, inv, start=start, params=P0)["events"] == 3
    # Simulate a missing case/file association. Preserve the events scoped
    # by investigation even when the file index cannot account for them.
    other = db.get_or_create_investigation(c, "other")
    c.execute("UPDATE evidence_files SET investigation_id=? WHERE id=1", (other,))
    assert ti._detect_order(c, inv, None, None, p, {}, expected=5) == plain
    assert ti.run_analysis(c, other, params=P0)["events"] == 0
