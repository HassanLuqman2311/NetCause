import time
from datetime import datetime, timezone
from threading import Event

import pytest

from core import correlation_jobs
from core.correlation import correlate, load_scope, run_correlation
from core.correlation_jobs import Cancelled, CorrelationJobs
from database import db


T = datetime(2022, 1, 18, 12, tzinfo=timezone.utc)
SAMPLE = [(T, "apache", "http_request", "192.0.2.1", None, {}),
          (T, "dns", "dns_query", "192.0.2.1", None, {})]


def test_busy_address_retains_ties_and_multiple_identifiers(build_db):
    conn, inv = build_db(SAMPLE)
    a, b = load_scope(conn, inv)
    events = [dict(a, id=i, ts=i // 10, username="user" if i == 1 else None)
              for i in range(1, 1100)]
    events.append(dict(b, id=1100, ts=110, username="user"))
    stats = {}
    links = correlate(events, stats=stats)
    assert [r["a_id"] for r in links] == [1, 1090, 1091, 1092]
    assert links[0]["category"] == "multi_field"
    assert stats["suppressed_fan_in"] == 1095
    assert len(correlate(events, fan_in_cap=0)) == 1099


def test_reuse_is_scoped_and_invalidated(build_db):
    conn, inv = build_db(SAMPLE)
    def run(**kw):
        return run_correlation(conn, inv, reuse=True, **kw)["run_id"]
    first = run(sources=["apache", "dns"])
    assert run(sources=["dns", "apache"]) == first
    assert run(sources=["dns"]) != first
    assert run(window_seconds=60) != first
    second = run()
    assert run() == second
    conn.execute("DELETE FROM relationships WHERE run_id=?", (second,))
    conn.commit()
    third = run()
    assert third != second
    db.register_file(conn, inv, "new.log", "new", 1, "dns")
    conn.commit()
    fourth = run()
    assert fourth != third
    assert run(fresh=True) != fourth
    other = db.get_or_create_investigation(conn, "other")
    assert run_correlation(conn, other, reuse=True)["events_in_scope"] == 0


def test_cancel_after_insert_rolls_back_everything(build_db):
    conn, inv = build_db(SAMPLE)
    def stop(stage, percent):
        if stage == "Committing run":
            assert conn.execute("SELECT COUNT(*) FROM relationships").fetchone()[0] == 1
            raise Cancelled()
    with pytest.raises(Cancelled):
        run_correlation(conn, inv, reuse=True, progress=stop)
    for table in ("relationships", "correlation_runs", "correlation_cache"):
        assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


def test_background_cancel_and_isolation(build_db, monkeypatch):
    conn, inv = build_db(SAMPLE)
    jobs = CorrelationJobs(conn.execute("PRAGMA database_list").fetchone()[2], 400000)
    started, release = Event(), Event()
    def pause(*args, **kwargs):
        started.set()
        assert release.wait(5)
        return 2
    monkeypatch.setattr(correlation_jobs, "count_events", pause)
    opts = dict(start=None, end=None, sources=None)
    token = jobs.start(inv, opts)
    try:
        assert started.wait(5)
        assert jobs.active(inv) == token and jobs.active(inv + 1) is None
        assert jobs.start(inv, opts) == token
        assert jobs.status(token, inv + 1, cancel=True) is None
        assert not jobs.status(token, inv)["cancel"]
        with pytest.raises(ValueError):
            jobs.start(inv + 1, opts)
        assert jobs.status(token, inv, cancel=True)["cancel"]
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while jobs.status(token, inv)["state"] == "running" and time.monotonic() < deadline:
        time.sleep(0.01)
    assert jobs.status(token, inv)["state"] == "cancelled"
    assert conn.execute("SELECT COUNT(*) FROM correlation_runs").fetchone()[0] == 0


def test_restart_recovers_once(build_db, monkeypatch):
    c, inv = build_db(SAMPLE)
    path = c.execute("PRAGMA database_list").fetchone()[2]
    manager = CorrelationJobs(path, 100)
    monkeypatch.setattr(manager, "_launch", lambda job: None)
    token = manager.start(inv, dict(start=None, end=None, sources=None, fresh=True))
    resumed = CorrelationJobs(path, 100)
    deadline = time.monotonic() + 5
    while resumed.status(token, inv)["state"] == "running" and time.monotonic() < deadline:
        time.sleep(.01)
    assert resumed.status(token, inv)["state"] == "done"
    assert not resumed.status(token, inv+1)
    assert not c.execute("SELECT 1 FROM pending_jobs").fetchone()
    assert not CorrelationJobs(path, 100).active(inv)
    assert c.execute("SELECT COUNT(*) FROM correlation_runs").fetchone()[0] == 1


@pytest.mark.parametrize("reason", ["cancel", "second restart", "scope", "outside uploads"])
def test_unsafe_retry_stops(build_db, monkeypatch, reason):
    c, inv = build_db(SAMPLE)
    path = c.execute("PRAGMA database_list").fetchone()[2]
    manager = CorrelationJobs(path, 100)
    monkeypatch.setattr(manager, "_launch", lambda job: manager.jobs.update({job["token"]:job}))
    if reason == "outside uploads":
        token = manager.start(inv, {"path":"sample_data/demo-access.txt","upload_digest":"test"}, "import")
    else:
        token = manager.start(inv, {}, "verify")
    if reason == "cancel":
        manager.status(token, inv, cancel=True)
    elif reason == "second restart":
        c.execute("UPDATE pending_jobs SET retries=1")
    elif reason == "scope":
        c.execute("UPDATE evidence_files SET events_parsed=123")
    c.commit()
    assert not CorrelationJobs(path, 100).jobs
    assert c.execute("SELECT state FROM job_history").fetchone()[0] == "interrupted"


def test_commit_marker_survives_loss_of_worker(build_db, monkeypatch):
    c, inv = build_db(SAMPLE)
    path = c.execute("PRAGMA database_list").fetchone()[2]
    manager = CorrelationJobs(path, 100)
    monkeypatch.setattr(manager, "_launch", lambda job: manager.jobs.update({job["token"]:job}))
    token = manager.start(inv, dict(start=None, end=None, sources=None, fresh=True))

    def interrupted(*args, **kwargs):
        run_correlation(*args, **kwargs)
        raise SystemExit()

    monkeypatch.setattr(correlation_jobs, "run_correlation", interrupted)
    with pytest.raises(SystemExit):
        manager._work(manager.jobs[token])
    assert not CorrelationJobs(path, 100).jobs
    assert c.execute("SELECT state FROM job_history").fetchone()[0] == "done"
    assert c.execute("SELECT COUNT(*) FROM correlation_runs").fetchone()[0] == 1
