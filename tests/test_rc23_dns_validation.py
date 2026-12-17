import hashlib
import io
import json
import tarfile

import pytest

from tools import dns_validation as study


def test_rc23_registration_keeps_independent_captures_disjoint():
    old = json.loads((study.DOCS/"rc22-results.json").read_bytes())
    seen = {digest for group in old["dns"].values() for digest in group["files"]}
    assert len(seen) == 91
    for name, positive, total in (("manifest", 24, 36), ("check", 23, 31)):
        files = json.loads((study.DOCS/f"rc23-dns-{name}.json").read_bytes())
        assert len(files) == total and sum(row["positive"] for row in files) == positive
        for row in files:
            digest = row["pcap_sha256"]
            assert len(digest) == 64 and digest not in seen
            seen.add(digest)


@pytest.mark.parametrize("fault", ["", "multiple", "changed", "link", "overlap"])
def test_archive_reader_validates_inputs_without_unpacking_paths(tmp_path, monkeypatch, fault):
    monkeypatch.setattr(study, "DOCS", tmp_path)
    (tmp_path/"rc22-results.json").write_text('{"dns":{}}')
    original = b"test capture"
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        for member in ["setup", "sensor/dns.pcap"] + (["other.pcap"] if fault=="multiple" else []):
            info = tarfile.TarInfo(member)
            if fault=="link" and member.endswith(".pcap"):
                info.type, info.linkname = tarfile.SYMTYPE, "setup"
                tar.addfile(info)
            else:
                info.size = len(original)
                tar.addfile(info, io.BytesIO(original))
    blob = data.getvalue()
    sha = hashlib.sha1(b"blob %d\0" % len(blob)+blob).hexdigest()
    (tmp_path/(sha+".tar.gz")).write_bytes(blob)
    digest = hashlib.sha256(original).hexdigest()
    entry = dict(sha=sha, size=len(blob), path="file.tar.gz", positive=True,
                 group="test", pcap_sha256="bad" if fault=="changed" else digest)
    (tmp_path/"rc23-dns-manifest.json").write_text(json.dumps([entry] if fault=="overlap" else []))
    (tmp_path/"rc23-dns-check.json").write_text(json.dumps([entry]))
    stream = study.independent_samples(tmp_path, check=True)
    if fault:
        with pytest.raises(ValueError):
            list(stream)
    else:
        for group, positive, path, checksum in stream:
            assert (group, positive, checksum) == ("test", True, digest)
            assert path.read_bytes() == original and not (path.parent/"setup").exists()
        assert not path.exists()
