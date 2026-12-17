"""Exercise the registered Flask views on a private database without warming live data."""
import io
import runpy
from datetime import datetime, timezone
from pathlib import Path

import pytest

from core import perf, timeintegrity
from core.correlation import run_correlation
from database import db
from reports.report_generator import build_report, build_story, story_text


@pytest.fixture()
def system(build_db, monkeypatch, tmp_path):
    timestamp = datetime(2022, 1, 18, 12, tzinfo=timezone.utc)
    conn, inv = build_db([
        (timestamp, "dns", "dns_query", "192.0.2.1", None, {"domain": "test.example"}),
        (timestamp, "apache", "http_request", "192.0.2.1", None, {"url": "/"}),
    ])
    run = run_correlation(conn, inv)["run_id"]
    db.get_or_create_investigation(conn, "other")
    monkeypatch.setenv("NETCAUSE_DB", conn.execute("PRAGMA database_list").fetchone()[2])
    monkeypatch.setattr(perf, "install", lambda *args: None)
    app = runpy.run_path(str(Path(__file__).parents[1] / "app.py"))["app"]
    app.view_functions["api_import"].__globals__["PROJECT_ROOT"] = tmp_path
    app.testing = True
    yield app.test_client(), conn, inv, run
    conn.close()


def test_missing_stream_survives_request_teardown(system):
    client, _, _, run = system
    response = client.get(f"/missing?inv=T&run={run}", buffered=False)
    assert response.status_code == 200
    parts = iter(response.response)
    head = next(parts)
    assert b"Report silences" in head and b"missing-progress" in head
    assert b"events in scope" not in head
    assert b"2 events in scope" in b"".join(parts)
    response.close()
    assert client.get(f"/missing?inv=other&run={run}").status_code == 404
    assert client.get(f"/missing/export?inv=T&run={run}").get_json()["scope"]["events"] == 2


def test_service_context_review_is_scoped(system, tmp_path):
    from core.web_activity import build
    from tests.test_rc20_scan_context import logs
    client, c, inv, previous = system
    logs(c, inv, tmp_path, None)
    build(c, inv, tmp_path)
    run = run_correlation(c, inv)["run_id"]
    path = f"/web-activity?run={run}"
    assert b"Service checks and reciprocal DNS lookups" in client.get(path+"&inv=T").data
    assert client.get(path+"&inv=other").status_code == 404
    assert b"No indexed groups" in client.get(f"/web-activity?run={previous}&inv=T").data


def test_web_activity_requires_a_run_in_this_case(system):
    client, c, inv, run = system
    path = f"/web-activity?run={run}"
    assert b"No indexed groups" in client.get(path+"&inv=T").data
    assert client.get(path+"&inv=T&anchor=1").status_code == 404
    assert client.get(path+"&inv=other").status_code == 404
    assert client.get("/web-activity?inv=T").status_code == 404


def test_incident_branches_and_packet_review(system):
    client, c, inv, run = system
    path = f"/incident-timeline?run={run}&seed=2"
    assert b"2 events" in client.get(path+"&inv=T").data
    assert b"1 event" in client.get(path+"&inv=T&threshold=1000").data
    assert client.get(path+"&inv=T&page=2").status_code == 404
    assert client.get(path+"&inv=other").status_code == 404
    assert b"Import a packet capture" in client.get("/packet-dns?inv=T").data
    assert client.get("/packet-dns?inv=T&file=999").status_code == 404
    assert client.get(f"/reconstruct?inv=T&run={run}&series=2").status_code == 404
    assert b"Reconstructed DNS sequences" in client.get(f"/incidents?inv=T&run={run}&series=1").data


def test_transfer_review_is_scoped_and_on_demand(system):
    import json
    client, conn, inv, run = system
    proof = dict(first=1, last=2, query=1, service=2, stop=3, count=90, duration=800, offset=-3,
                 file=1, line=12, snapshot="<sample>")
    conn.execute("UPDATE relationships SET matched_json=? WHERE run_id=?",
                 (json.dumps({"dns_transfer": proof}), run))
    conn.commit()
    page = client.get("/reconstruct?inv=T")
    assert b"Review possible DNS transfers" in page.data and b"90 DNS queries" not in page.data
    report = client.get(f"/reconstruct?inv=T&run={run}&transfers=1")
    assert b"90 DNS queries" in report.data and b"Service stop #3" in report.data
    assert b"&lt;sample&gt;" in report.data
    assert client.get(f"/reconstruct?inv=other&run={run}&transfers=1").status_code == 404


def test_lookup_review_is_scoped_and_on_demand(system):
    client, conn, inv, run = system
    conn.execute("UPDATE relationships SET matched_json=?,reason=? WHERE run_id=?",
                 ('{"request_lookup":"portal.example"}', "Witness <sample>", run))
    conn.commit()
    page = client.get("/reconstruct?inv=T")
    assert b"Review requests with corroborated DNS lookups" in page.data
    report = client.get(f"/reconstruct?inv=T&run={run}&lookups=1")
    assert b"Requests with corroborated DNS lookups" in report.data
    assert b"Witness &lt;sample&gt;" in report.data
    assert client.get(f"/reconstruct?inv=other&run={run}&lookups=1").status_code == 404


def test_incident_coverage_is_scoped_and_read_only(system):
    client, conn, inv, run = system
    assert b"Evaluate incident coverage" in client.get("/research?inv=T").data
    assert b"No eligible cross-source episodes" in client.get("/incidents?inv=T").data
    conn.executemany("INSERT INTO event_labels VALUES (?,?)", [(1, "dirb"), (2, "dirb")])
    conn.commit()
    before = conn.execute("PRAGMA data_version").fetchone()[0]
    page = client.get(f"/incidents?inv=T&run={run}")
    assert page.status_code == 200 and b"dirb" in page.data and b"Reached" in page.data
    report = client.get("/incidents?inv=T&format=json").get_json()
    assert report["run"] == run and report["eligible"] == report["hit"] == 1
    assert report["links"]["same_episode"] == 1
    assert client.get(f"/incidents?inv=other&run={run}").status_code == 404
    assert client.get("/incidents?inv=other&format=json").status_code == 422
    assert conn.execute("PRAGMA data_version").fetchone()[0] == before


def test_health_is_on_demand(system, monkeypatch):
    from database import health
    client, conn, inv, run = system
    conn.execute("UPDATE correlation_runs SET relationships=42 WHERE id=?", (run,))
    conn.commit()
    with monkeypatch.context() as patch:
        patch.setattr(health, "check", lambda path: pytest.fail("unexpected scan"))
        assert b"Run database check" in client.get("/health?inv=T").data
    response = client.post("/health?inv=T")
    assert response.status_code == 200
    assert b"Active checks passed" in response.data
    assert b"Link count changed" in response.data
    assert conn.execute("SELECT relationships FROM correlation_runs WHERE id=?", (run,)).fetchone()[0] == 42


def test_health_recovers_from_failed_scan(system, monkeypatch):
    from database import health
    client, *_ = system

    def fail(path):
        assert client.post("/health").status_code == 409
        raise OSError("private details")

    with monkeypatch.context() as patch:
        patch.setattr(health, "check", fail)
        response = client.post("/health")
        assert response.status_code == 503 and b"private details" not in response.data
    assert client.post("/health").status_code == 200


def test_investigation_selection(system):
    client, conn, inv, run = system
    irun = timeintegrity.run_analysis(conn, inv)["run_id"]
    assert client.get("/events?inv=unknown").status_code == 404
    for path in ("event/1", "api/event/1", "api/time/event/1"):
        assert client.get(f"/{path}?inv=other").status_code == 404
        assert client.get(f"/{path}?inv=T").status_code == 200
    for path in ("graph/frame", "report/download", "events", "timeline"):
        assert client.get(f"/{path}?inv=other&run={run}").status_code == 404
    assert client.get(f"/integrity/export?inv=other&irun={irun}").status_code == 404
    with pytest.raises(ValueError):
        build_report(conn, inv + 1, "other", run)


def test_imports_with_identical_names_preserve_both_files(system):
    client, conn, inv, run = system
    sample = (Path(__file__).parents[1] / "sample_data/demo-access.txt").read_bytes()
    for payload in (sample, sample + b"\n"):
        response = client.post("/api/import", data={"inv_name": "audit", "source": "apache",
                                                    "files": (io.BytesIO(payload), "same.log")})
        assert response.get_json()["results"][0]["status"] == "imported"
    paths = [Path(r[0]) for r in conn.execute("SELECT path FROM evidence_files WHERE filename='same.log' ORDER BY id")]
    assert [p.read_bytes() for p in paths] == [sample, sample + b"\n"]


def test_report_scope_sections_and_hash_status(system):
    client, conn, inv, run = system
    report = build_report(conn, inv, "T", run, start="2023-01-01", verify_hashes=True)
    assert not report["timeline"] and not report["integrity_checked"]
    assert report["hash_checks"]["checked"] == 0
    report["include"] = ["inventory"]
    text = story_text(build_story(report))
    assert "Appendix E" in text and "Appendix C" not in text
    assert "Recomputed 0 of 1" in text
    url = "/report/download?inv=T&cfg=1&sec=inventory"
    data = client.get(url + "&fmt=json").get_json()
    assert not data["missing"] and not data["answerability"]["questions"]
    assert not data["timeline"] and not data["top_relationships"]
    assert client.get(url + "&fmt=pdf").data.startswith(b"%PDF")


def test_integrity_does_not_invalidate_event_summaries(system):
    client, conn, inv, run = system
    summary = perf.summary(conn, inv)
    before = perf.stamp(conn, inv)
    timeintegrity.run_analysis(conn, inv)
    assert perf.stamp(conn, inv) != before
    assert perf.summary(conn, inv) is summary


def test_relocated_evidence_requires_matching_hash(system, tmp_path, monkeypatch):
    from core import missing_context
    from core.integrity import sha256_file
    from reports.report_generator import _inventory

    _, conn, inv, _ = system
    monkeypatch.setattr(missing_context, "PROJECT_ROOT", tmp_path)
    old = tmp_path / "old" / "NetCause" / "data" / "sample.log"
    local = tmp_path / "data" / "sample.log"
    local.parent.mkdir()
    local.write_bytes(b"original")
    conn.execute("UPDATE evidence_files SET path=?, sha256=?", (str(old), sha256_file(local)))
    conn.commit()
    files, mismatches = _inventory(conn, inv, True)
    assert not mismatches and files[0]["verified_path"] == str(local) and files[0]["path"] == str(old)
    check = missing_context.analyze(conn, inv, verify_hashes=True)["hash_check"]
    assert check["matched"] == 1 and len(check["relocated_matches"]) == 1
    from core import cases
    assert "1 of 1" in cases.verify(conn, inv)
    assert "verified relocated copy" in conn.execute("SELECT detail FROM custody").fetchone()[0]
    local.write_bytes(b"different")
    assert "0 of 1" in cases.verify(conn, inv)
    assert "candidate mismatch" in conn.execute("SELECT detail FROM custody ORDER BY id DESC").fetchone()[0]
    files, mismatches = _inventory(conn, inv, True)
    assert not mismatches and "verified_path" not in files[0]
    check = missing_context.analyze(conn, inv, verify_hashes=True)["hash_check"]
    assert check["not_found"] == 1 and check["matched"] == check["mismatched"] == 0


def test_cli_dashboard_report_parity(system, capsys):
    import json
    from tools.sufficiency_cli import main
    client, conn, inv, run = system
    main(["--investigation", "T", "--json"])
    cli = json.loads(capsys.readouterr().out)
    web = client.get("/sufficiency/export?inv=T").get_json()
    report = build_report(conn, inv, "T", run)["answerability"]
    assert cli["questions"] == web["questions"]
    assert cli["index"] == web["index"] == report["index"]
    with pytest.raises(SystemExit):
        main(["--investigation", "other", "--run", str(run)])
    with pytest.raises(ValueError):
        db.insert_events(conn, inv + 1, 1, [])


def test_run_configuration(system):
    import json
    client, conn, inv, run = system
    record = conn.execute("SELECT * FROM run_provenance WHERE run_id=?", (run,)).fetchone()
    assert json.loads(record["options"])["window_seconds"] == 300
    assert json.loads(record["summary"])["run_id"] == run
    assert len(record["evidence_stamp"]) == 64
    with pytest.raises(ValueError):
        run_correlation(conn, inv, start="2023", end="2022")


def test_jobs_history_and_isolation(system):
    import time
    client, c, inv, run = system
    assert client.post("/jobs?inv=T", data={"task":"questions"}).status_code == 303
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if c.execute("SELECT state FROM job_history").fetchone()[0] != "running":
            break
        time.sleep(.03)
    assert b"Answerability index" in client.get("/jobs?inv=T").data
    assert b"Answerability index" not in client.get("/jobs?inv=other").data
    assert client.post("/jobs?inv=T", data={"task":"unknown"}).status_code == 400


def test_restart_marks_interrupted_jobs(system):
    from core.correlation_jobs import CorrelationJobs
    _, c, inv, _ = system
    c.execute("INSERT INTO job_history(token, investigation_id,task,state) VALUES('test',?,'pdf','running')", (inv,))
    c.commit()
    CorrelationJobs(c.execute("PRAGMA database_list").fetchone()[2], 100)
    assert c.execute("SELECT state FROM job_history").fetchone()[0] == "interrupted"


def test_case_history(system):
    client, c, inv, run = system
    assert client.post("/case?inv=T", data={"action":"profile","investigator":"Reviewer"}).status_code == 303
    assert b"Reviewer" in client.get("/case?inv=T").data
    assert b"Reviewer" not in client.get("/case?inv=other").data
    assert client.post("/case?inv=T", data={"action":"acquisition","file":999,"source":"log"}).status_code == 400
    assert client.post("/case?inv=T", data={"action":"manifest"}).get_json()["case"] == "T"


def test_trace_page(system):
    client, c, inv, run = system
    page = client.get(f"/reconstruct?inv=T&seed=1&second=2&other={run}")
    assert b"Evidence stamps match" in page.data and b"Event 2" in page.data
    run2 = run_correlation(c, inv+1)["run_id"]
    assert client.get(f"/reconstruct?inv=T&other={run2}").status_code == 404


def test_hypotheses(system):
    client,c,inv,run = system
    data = dict(title="Observe DNS", run=run, seed=1, required="dns_query", sweep="1")
    assert client.post("/research?inv=T",data=data).status_code == 303
    assert b"Observe DNS" in client.get("/research?inv=T").data
    assert b"Observe DNS" not in client.get("/research?inv=other").data
    assert client.post("/research?inv=other",data=data).status_code == 400


def test_workspace(system):
    client, c, inv, run = system
    data = dict(kind="Finding",event_id=1,note="<case>")
    assert client.post("/workspace?inv=other",data=data).status_code == 404
    assert client.post("/workspace?inv=T",data=data).status_code == 303
    body = client.get("/workspace?inv=T&value=192.0.2.1").data
    assert b"2 events" in body and b"&lt;case&gt;" in body
    assert b"&lt;case&gt;" not in client.get("/workspace?inv=other").data


def test_document_formats(system):
    import zipfile
    from xml.etree.ElementTree import fromstring
    client, c, inv, run = system
    client.post("/workspace?inv=T",data=dict(kind="Finding",note="<unsafe>"))
    url = "/report/download?inv=T&cfg=1&sec=case&sec=relationships&fmt="
    html = client.get(url+"html").data
    assert b"&lt;unsafe&gt;" in html and b"<unsafe>" not in html
    assert b"Finding" in client.get(url+"csv").data
    with zipfile.ZipFile(io.BytesIO(client.get(url+"docx").data)) as archive:
        for name in archive.namelist():
            fromstring(archive.read(name))
        assert b"Finding" in archive.read("word/document.xml")
    assert b"workspace" not in client.get("/report/download?inv=T&fmt=json").data
    assert client.get(url+"pdf").data.startswith(b"%PDF")
    assert c.execute("SELECT count(*) FROM custody WHERE activity='report export'").fetchone()[0] == 5


@pytest.mark.parametrize("task", ["missing","visibility","pdf","verify","integrity","experiment","search","import"])
def test_background_actions(system, task):
    import time
    client, c, inv, run = system
    manager = client.application.view_functions["overview"].__globals__["correlations"]
    options = {"experiment":{"source":"apache"}, "import":{"path":"sample_data/demo-access.txt"}}
    token = manager.start(inv, options.get(task, {}), task)
    deadline = time.monotonic()+10
    while manager.status(token, inv)["state"] == "running" and time.monotonic() < deadline:
        time.sleep(.02)
    job = manager.status(token, inv)
    assert job["state"] == "done", job["stage"]
    if task == "pdf":
        assert client.get(f"/jobs/{token}/pdf?inv=T").data.startswith(b"%PDF")
        assert client.get(f"/jobs/{token}/pdf?inv=other").status_code == 404


def test_local_lane_graph(system):
    client,c,inv,run = system
    body = client.get("/graph?inv=T&view=lanes&focus=1").data
    assert b"2 linked events" in body and b"raw_evidence" not in body
    assert b"No surviving links" in client.get("/graph?inv=T&view=lanes&focus=999").data
    assert client.get(f"/graph?inv=other&view=lanes&run={run}").status_code == 404


def test_session_navigation(system):
    client, c, inv, run = system
    assert b"/sessions" in client.get("/reconstruct?inv=T").data
    assert b"No lifecycle records" in client.get("/sessions?inv=T").data
