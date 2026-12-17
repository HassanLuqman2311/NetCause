from datetime import datetime, timezone

import pytest

from core import field_index
from core.answerability import Ctx, _prime_field_stats
from database import db


@pytest.fixture
def evidence(build_db):
    t = datetime(2025, 1, 1, tzinfo=timezone.utc)
    conn, inv = build_db([
        (t, "dns", "query", "192.0.2.1", "u", dict(port=0, src_port=8, flag=False)),
        (t, "dns", "query", "192.0.2.1", "u", dict(src_port=None, flag="")),
        (t, "vpn", "connect", "192.0.2.1", "u", dict(port=1, flag=None)),
        (t, "vpn", "connect", None, None, {}),
    ])
    with conn:
        fid = db.register_file(conn, inv, "other.log", "other", 1, "dns")
        conn.execute("UPDATE events SET evidence_file_id=?,tz_assumed=1 WHERE id=2", (fid,))
        conn.execute("UPDATE evidence_files SET events_parsed=(SELECT COUNT(*) FROM events WHERE evidence_file_id=evidence_files.id)")
    yield conn, inv
    conn.close()


def report(c, inv):
    ctx = Ctx(c, inv)
    ctx.include_visibility = True
    fields = ["extra.flag", "extra.port", "username", "host"]
    _prime_field_stats(ctx, [dict(kind="identifier", fields=fields)])
    return (ctx._cache["visibility"], ctx.files(), ctx.source_stats(),
            [ctx.field_stats(f) for f in fields],
            ctx.shared_values("username", [], [], 2), ctx.shared_values("source_ip", ["dns"], [], 1),
            ctx.samples([], [], "username", "u"), ctx.samples([], [], "source_ip", "192.0.2.7"))


def test_index_matches_sql_with_overlapping_keys_nulls_and_shared_values(evidence):
    c, inv = evidence
    expected = report(c, inv)
    assert field_index.build(c, inv) == 2
    assert field_index.build(c, inv) == 0
    assert field_index.prime(Ctx(c, inv), ["username"])
    assert report(c, inv) == expected
    assert not field_index.prime(Ctx(c, inv, start="2025"), [])
    assert not field_index.prime(Ctx(c, inv, end="2025"), [])
    c.execute("BEGIN")
    assert not field_index.build(c, inv) and c.in_transaction
    assert not field_index.prime(Ctx(c, inv), [])


@pytest.mark.parametrize("statement", [
    "UPDATE events SET username='other' WHERE id=2",
    "DELETE FROM events WHERE id=2",
    "UPDATE evidence_files SET sha256='new' WHERE id=2",
    "UPDATE evidence_files SET events_parsed=12 WHERE id=2",
    "UPDATE file_field_index SET payload=x'00' WHERE file_id=2",
    """INSERT INTO events(investigation_id,evidence_file_id,timestamp,source_type,event_type,
         description,raw_evidence,source_file,source_line) VALUES(1,1,'t','dns','q','','','',10)""",
])
def test_partial_index_falls_back(evidence, statement):
    c, inv = evidence
    assert field_index.build(c, inv) == 2
    with c:
        c.execute(statement)
    assert not field_index.prime(Ctx(c, inv), [])


def test_only_changed_files_rebuilt_and_oversized_shapes_use_sql(evidence):
    c, inv = evidence
    field_index.build(c, inv)
    with c:
        c.execute("UPDATE events SET username=NULL WHERE id=2")
    expected = report(c, inv)
    assert field_index.build(c, inv) == 1
    assert report(c, inv) == expected
    with c:
        c.execute("UPDATE events SET extra_json=json_object(?,1) WHERE id=2", ("x"*66000,))
    assert not field_index.build(c, inv)
    assert not field_index.prime(Ctx(c, inv), [])


@pytest.mark.parametrize("mode", ["serial", "parallel", "failure", "changed"])
def test_first_large_report_works_without_preparation_or_writes(evidence, monkeypatch, mode):
    c, inv = evidence
    with c:
        c.execute("""WITH RECURSIVE lines(n) AS (VALUES(10) UNION ALL SELECT n+1 FROM lines WHERE n<10009)
            INSERT INTO events(investigation_id,evidence_file_id,timestamp,source_type,event_type,
                description,raw_evidence,source_file,source_line)
            SELECT 1,1,'t','dns','query','','','',n FROM lines""")
        c.execute("UPDATE evidence_files SET events_parsed=events_parsed+10000 WHERE id=1")
    if mode != "serial":
        monkeypatch.setattr(field_index, "_PARALLEL_MIN", 1)
        monkeypatch.setattr("os.cpu_count", lambda: 4)
    if mode == "failure":
        def fail(*args, **kwargs):
            raise OSError("Worker unavailable")
        monkeypatch.setattr("subprocess.run", fail)
    elif mode == "parallel":
        def unexpected(*args):
            pytest.fail("Unexpected serial fallback")
        monkeypatch.setattr(field_index, "_scan", unexpected)
    elif mode == "changed":
        from contextlib import closing
        scan = field_index._parallel
        def concurrent(*args):
            result = scan(*args)
            with closing(db.connect(c.execute("PRAGMA database_list").fetchone()[2])) as writer, writer:
                writer.execute("UPDATE events SET username='changed' WHERE id=1")
            return result
        monkeypatch.setattr(field_index, "_parallel", concurrent)
        assert not field_index.prime(Ctx(c, inv), [])
        return
    c.execute("PRAGMA query_only=ON")
    ctx = Ctx(c, inv)
    assert field_index.prime(ctx, ["extra.flag"])
    assert ctx.field_stats("extra.flag")["dns"] == {"p": 2, "n": 10002}
    assert not c.execute("SELECT 1 FROM sqlite_master WHERE name='file_field_index'").fetchone()
