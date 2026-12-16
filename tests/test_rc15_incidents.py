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
    monkeypatch.setattr(case_comparison, "frozen", lambda name: getattr(case_comparison, name))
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
    (folder/"test.log").write_text('{"line":1,"labels":[]}\n{"line":1,"labels":["dirb"]}')
    with pytest.raises(ValueError, match="duplicate"):
        incident_study.attach_labels(c, inv, tmp_path)
