from collections import Counter
from hashlib import sha1, sha256
import json

import pytest

from tools import independent_dns as study


def test_preregistered_files():
    manifest = json.loads((study.DOCS / "rc26-dns-manifest.json").read_bytes())
    assert Counter(e["group"] for e in manifest) == {"transfer": 7, "control": 5, "mixed": 1}
    assert len({e["sha"] for e in manifest}) == 13


@pytest.mark.parametrize("mode", ["prior", "duplicate", "modified", "truncated"])
def test_reject_changed_or_reused_captures(tmp_path, monkeypatch, mode):
    monkeypatch.setattr(study, "DOCS", tmp_path)
    digest = sha1(b"blob 3\0abc").hexdigest()
    entry = dict(sha=digest, size=3)
    files = [sha256(b"abc").hexdigest()] if mode == "prior" else []
    (tmp_path / "rc25-results.json").write_text(json.dumps({"dns": {"set": {"files": files}}}))
    manifest = [entry, entry] if mode == "duplicate" else [entry]
    (tmp_path / "rc26-dns-manifest.json").write_text(json.dumps(manifest))
    (tmp_path / (digest + ".pcap")).write_bytes({"modified": b"xyz", "truncated": b"a"}.get(mode, b"abc"))
    with pytest.raises(ValueError, match="capture"):
        list(study.inputs(tmp_path))
