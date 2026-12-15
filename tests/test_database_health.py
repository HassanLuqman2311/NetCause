from datetime import datetime, timezone
from pathlib import Path

import pytest

from core.correlation import run_correlation
from database import db, migrations
from database.health import check


@pytest.fixture
def store(build_db):
    t = datetime(2022, 1, 1, tzinfo=timezone.utc)
    conn, inv = build_db([(t, "dns", "dns_query", "192.0.2.1", None, {}),
                          (t, "apache", "http_request", "192.0.2.1", None, {})])
    path = Path(conn.execute("PRAGMA database_list").fetchone()[2])
    run = run_correlation(conn, inv)["run_id"]
    yield conn, path, run
    conn.close()


def orphan(conn, run):
    conn.execute("PRAGMA foreign_keys=OFF")
    conn.execute("DELETE FROM correlation_runs WHERE id=?", (run,))
    conn.commit()
    conn.execute("PRAGMA foreign_keys=ON")


def test_health_checks_live_wal_without_mutating(store):
    conn, path, run = store
    assert check(path)["active_ok"]
    orphan(conn, run)
    before = conn.execute("PRAGMA data_version").fetchone()[0]
    result = check(path)
    assert not result["active_ok"]
    assert result["missing_runs"] == [dict(investigation_id=1, run_id=run, n=1)]
    assert conn.execute("PRAGMA data_version").fetchone()[0] == before
    assert conn.execute("SELECT count(*) FROM relationships").fetchone()[0] == 1


def test_history_and_ownership_checks(store):
    conn, path, run = store
    db.get_or_create_investigation(conn, "other")
    conn.execute("UPDATE correlation_runs SET scope_start='2022-02-01', scope_end='2022-01-01'")
    conn.commit()
    assert check(path)["historical_runs"][0]["id"] == run
    conn.execute("UPDATE relationships SET investigation_id=2")
    conn.commit()
    assert check(path)["relationship_mismatches"] == 1


def test_missing_database_is_not_created(tmp_path):
    path = tmp_path / "absent.db"
    with pytest.raises(FileNotFoundError):
        check(path)
    assert not path.exists()


def test_snapshot_includes_wal_and_restore_never_overwrites(store):
    from database.backups import backup, restore
    conn, path, run = store
    assert Path(str(path) + "-wal").stat().st_size > 0
    snap = backup(path)
    dest = path.with_name("restored.db")
    assert restore(snap, dest) == dest
    assert check(dest)["totals"] == check(path)["totals"]
    with pytest.raises(FileExistsError):
        restore(snap, path)
    with snap.open("ab") as f:
        f.write(b"changed")
    with pytest.raises(ValueError, match="checksum"):
        restore(snap, path.with_name("invalid.db"))
    assert not path.with_name("invalid.db").exists()


def legacy(conn):
    conn.executescript("DROP TABLE run_provenance; DROP TABLE schema_migrations; DROP TABLE archived_relationships; PRAGMA user_version=0;")


def test_verified_migration_and_restore(store):
    from database.backups import restore
    conn, path, run = store
    assert check(path)["schema_version"] == 1
    legacy(conn)
    orphan(conn, run)
    original = tuple(conn.execute("SELECT * FROM relationships").fetchone())
    db.init_db(conn)
    assert check(path)["schema_version"] == 0
    with pytest.raises(ValueError, match="Expected"):
        migrations.migrate(path, expected_orphans=0)
    result = migrations.migrate(path, expected_orphans=1)
    assert result["health"]["active_ok"] and result["archived_rows"] == 1
    assert tuple(conn.execute("SELECT * FROM archived_relationships").fetchone()) == original
    assert check(path)["totals"]["relationships"] == 0
    assert not migrations.migrate(path, expected_orphans=0)["changed"]
    restored = restore(result["backup"], path.with_name("prior.db"))
    assert check(restored)["missing_runs"][0]["n"] == 1


def test_archive_failure_is_atomic(store, monkeypatch):
    conn, path, run = store
    legacy(conn)
    orphan(conn, run)
    def fail(*args):
        raise RuntimeError("injected failure after copy")
    monkeypatch.setattr(migrations, "_record", fail)
    with pytest.raises(RuntimeError, match="injected"):
        migrations.migrate(path, expected_orphans=1)
    info = check(path)
    assert info["schema_version"] == 0 and not info["archived"]
    assert info["totals"]["relationships"] == 1
    assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name='archived_relationships'").fetchone()


def test_unknown_version_refused(store):
    conn, path, run = store
    conn.execute("PRAGMA user_version=999")
    with pytest.raises(ValueError, match="Unsupported"):
        db.init_db(conn)
    with pytest.raises(ValueError, match="Unsupported"):
        migrations.migrate(path, expected_orphans=0)
