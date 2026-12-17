from datetime import datetime, timedelta, timezone

import pytest

from core.correlation import run_correlation
from core.incidents import evaluate, incident_report
from tools import incident_study


def at(t):
    return datetime(2022, 1, 1, tzinfo=timezone.utc)+timedelta(seconds=t)


def rows(*items):
    return [(i, at(sec).isoformat(), src, tags) for i, (sec, src, tags) in enumerate(items, 1)]


def test_episodes_ignore_volume_broad_tags_and_duplicate_edges():
    labelled = rows((0,"dns","foothold,dirb"), (0,"apache","attacker_http,dirb"),
                    (0,"apache","dirb"), (1,"dns","foothold,wpscan"), (3,"apache","wpscan"),
                    (4,"apache","foothold"), (5,"dns","dirb,dns_scan"))
    report = evaluate(labelled, [(1,2),(2,1),(1,3),(1,4),(2,4),(1,6),(1,7),(2,8)])
    assert report["episodes"] == report["eligible"] == 2
    assert report["hit"] == report["reached_pairs"] == 1
    assert report["eligible_events"] == 5 and report["covered_events"] == 3
    assert report["labels"] == {"assigned":5,"unmapped":1,"ambiguous":1}
    assert report["links"] == dict(missing_label=1, unresolved_label=2, same_episode=2,
                                    outside_scope=1, different_episode=1)


def test_gap_boundary_and_no_inferred_transitive_edges():
    labelled = rows((0,"dns","webshell_cmd"), (300,"apache","webshell_cmd"),
                    (301,"auth","webshell_cmd"), (602,"dns","webshell_cmd"))
    report = evaluate(labelled, [(1,2),(2,3),(1,3)])
    assert report["hit"] == report["eligible"] == report["excluded"] == 1
    assert report["reached_pairs"] == report["source_pairs"] == 2
    assert report["links"]["outside_scope"] == 1
    assert report["detail"][1]["events"] == 1
    with pytest.raises(ValueError):
        evaluate(reversed(labelled), [])


def test_report_rejects_wrong_case_partial_or_changed_runs(build_db):
    c, inv = build_db([(at(t), src, "record", "a", None, {}) for t, src in enumerate(("dns","apache"))])
    rid = run_correlation(c, inv)["run_id"]
    report = incident_report(c, inv, rid)
    assert report["eligible"] == 0 and report["links"]["missing_label"] == 1
    for opts in (dict(window_seconds=60), dict(sources=["dns"]), dict(max_relationships=0),
                 dict(start=at(0).isoformat()), dict(ips=["a"])):
        with pytest.raises(ValueError):
            incident_report(c, inv, run_correlation(c, inv, **opts)["run_id"])
    with pytest.raises(ValueError):
        incident_report(c, inv+1, rid)
    c.execute("UPDATE evidence_files SET sha256='changed'")
    with pytest.raises(ValueError, match="changed"):
        incident_report(c, inv, rid)
    c.execute("DROP TABLE run_provenance")
    with pytest.raises(ValueError, match="provenance"):
        incident_report(c, inv, rid)


def test_labels_loaded_only_after_both_engines(build_db, tmp_path, monkeypatch):
    from tools import case_comparison
    c, inv = build_db([(at(t), src, "record", "a", None, {}) for t, src in enumerate(("dns","apache"))])
    c.execute("UPDATE evidence_files SET path=?", (str(tmp_path/"gather"/"test.log"),))
    c.commit()
    folder = tmp_path/"labels"
    folder.mkdir()
    (folder/"test.log").write_text('{"line":1,"labels":["dirb"]}\n{"line":2,"labels":["dirb"]}')
    from importlib import import_module
    monkeypatch.setattr(case_comparison, "frozen", lambda name: import_module(f"core.{name}"))
    calls = []
    def checked(conn, *args, **kwargs):
        assert conn.execute("SELECT count(*) FROM event_labels").fetchone()[0] == 0
        calls.append(kwargs.get("fresh"))
        return run_correlation(conn, *args, **kwargs)
    monkeypatch.setattr(case_comparison.correlation, "run_correlation", checked)
    result = incident_study.compare(c, inv, tmp_path, 2)
    assert len(calls) == 8
    assert result["labels"]["mapped"] == 2
    assert result["incident"]["hit"] == 1
    assert incident_study.audit_reference(c, inv)["categories"] == {"same_activity": 1}
    c.execute("UPDATE event_labels SET labels='stage,dirb' WHERE event_id=1")
    c.execute("UPDATE event_labels SET labels='stage,wpscan' WHERE event_id=2")
    result = incident_study.audit_reference(c, inv)
    assert result["categories"] == {"different_activity": 1}
    assert result["expected"] == result["largest_different_activity_target"] == 1
    c.execute("UPDATE event_labels SET labels='stage' WHERE event_id=2")
    assert incident_study.audit_reference(c, inv)["categories"] == {"unresolved": 1}
    (folder/"test.log").write_text('{"line":1,"labels":[]}\n{"line":1,"labels":["dirb"]}')
    with pytest.raises(ValueError, match="duplicate"):
        incident_study.attach_labels(c, inv, tmp_path)


def test_separate_reference_import_checks_file_and_line_identity(tmp_path, monkeypatch):
    for path, text in [
        ("dnsmasq.log", "Jan 14 08:16:58 dnsmasq[1]: query[A] example.test from 192.0.2.1"),
        ("apache2/access.log", '192.0.2.1 - - [14/Jan/2022:08:16:58 +0000] "GET / HTTP/1.1" 200 1'),
    ]:
        for folder, contents in [
            ("gather", text+"\nignored"),
            ("labels", '{"line":1,"labels":["dirb"]}\n{"line":2,"labels":["dirb"]}'),
        ]:
            file = tmp_path/folder/"server"/"logs"/path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(contents)
    audit = incident_study.study(tmp_path, 2, audit_only=True)
    assert audit["labels"]["mapped"] == audit["labels"]["unmapped_lines"] == 2
    assert audit["labels"]["unmapped_by_source"] == dict(apache=1, dns=1)
    assert audit["reference"]["categories"] == {"same_activity": 1}

    def check_indexes(c, inv, root, repeats, *, baseline_web=None):
        assert baseline_web is None
        names = {r[1] for r in c.execute("PRAGMA index_list(events)")}
        assert ("idx_events_inv_src_time" in names) == expected
        assert not c.execute("SELECT 1 FROM event_labels LIMIT 1").fetchone()
        return {}
    monkeypatch.setattr(incident_study, "compare", check_indexes)
    for expected in (True, False):
        run = incident_study.study(tmp_path, 2, bare_schema=not expected)
        assert run["desktop_indexes"] == expected
        assert run["inputs"] == audit["inputs"]


def test_blind_comparison_rejects_changed_explanation(build_db, tmp_path, monkeypatch):
    c, inv = build_db([(at(t), src, "record", "a", None, {}) for t, src in enumerate(("dns", "apache"))])
    def changed(c, inv, repeats, on_predictions, *, baseline_web=None):
        assert baseline_web is None
        ids = {v: run_correlation(c, inv, fresh=True)["run_id"] for v in ("rc23", "candidate")}
        c.execute("UPDATE relationships SET reason='different' WHERE run_id=?", (ids["candidate"],))
        on_predictions(ids)
    monkeypatch.setattr(incident_study, "measure", changed)
    with pytest.raises(ValueError, match="output changed"):
        incident_study.compare(c, inv, tmp_path, 2)
