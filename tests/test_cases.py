import sqlite3
import pytest
from database import db
from core import cases
from core.importer import import_evidence_file
from core.correlation import run_correlation
from tools.case_package import export, restore


def test_transfer(tmp_path):
    path = tmp_path / "cases.db"
    c = db.connect(path)
    db.init_db(c)
    inv = db.get_or_create_investigation(c, "A")
    other = db.get_or_create_investigation(c, "B")
    for case in (inv, other):
        assert import_evidence_file(c, case, "sample_data/apache_sample.log", "apache")["status"] == "imported"
        run_correlation(c, case)
    assert "1 of 1" in cases.verify(c, inv)
    with pytest.raises(sqlite3.IntegrityError), c:
        c.execute("DELETE FROM custody")
    with pytest.raises(ValueError):
        cases.relocate(c, other, 1, "sample_data/apache_sample.log")
    bundle = tmp_path / "package"
    digest = export(path, inv, bundle)
    restored = db.connect(restore(bundle, tmp_path / "copy", digest))
    assert [r[0] for r in restored.execute("SELECT name FROM investigations")] == ["A"]
    assert restored.execute("SELECT COUNT(*) FROM run_provenance").fetchone()[0] == 1
    assert "1 of 1" in cases.verify(restored, inv)
    (bundle / "evidence" / "1").write_bytes(b"altered")
    with pytest.raises(ValueError, match="Corrupt"):
        restore(bundle, tmp_path / "altered", digest)
    restored.close()
    c.close()
