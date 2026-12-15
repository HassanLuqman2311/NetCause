import json
from hashlib import sha256

import pytest

from core.importer import import_evidence_file
from core.support import adjust_coverage, backfill, file_totals, inventory
from core.timestats import timestamp_stats
from database import db

DNS = """Jan  1 00:00:00 dnsmasq[12]: query[A] One.example. from 192.0.2.1
Jan  1 00:00:00 dnsmasq[12]: forwarded One.example. to 192.0.2.53
Jan  1 00:00:00 dnsmasq[12]: reply One.example. is 192.0.2.10
Jan  1 00:00:01 sensor dnsmasq[12]: cached one.example is NODATA-IPv6
Jan 42 00:00:00 dnsmasq[12]: reply one.example is 192.0.2.10
"""


def test_import_existing_and_cascade(tmp_path, build_db):
    c, inv = build_db([])
    path = tmp_path / "dns.log"
    path.write_text(DNS)
    result = import_evidence_file(c, inv, path, "dns", year=2026)
    assert result["events"] == 1
    assert result["supplemental"] == {"reply": 1, "cached": 1, "forwarded": 1}
    fid = inventory(c, inv)[0]["file_id"]
    assert file_totals(c, inv) == {fid: 3}
    assert timestamp_stats(c, inv)["lines_not_parsed"] == 1
    coverage = {"dns": {"unparsed": 4}}
    adjust_coverage(c, inv, coverage)
    assert coverage == {"dns": {"unparsed": 1, "supporting": 3}}

    def snapshot():
        return list(map(tuple, c.execute("SELECT * FROM support_records ORDER BY line")))
    old = snapshot()
    assert old[1][2:7] == (3, "reply", "one.example", None, "192.0.2.10")
    assert old[2][6] is None
    assert backfill(c, fid)["reused"]
    assert not inventory(c, inv+1)
    c.execute("DELETE FROM support_files WHERE file_id=?", (fid,))
    c.commit()
    assert not backfill(c, fid)["reused"] and snapshot() == old
    c.execute("DELETE FROM evidence_files WHERE id=?", (fid,))
    assert not snapshot() and not inventory(c, inv)


def test_hash_mismatch_rolls_back(tmp_path, build_db):
    c, inv = build_db([])
    path = tmp_path / "dns.log"
    path.write_text(DNS)
    fid = db.register_file(c, inv, path, sha256(b"old").hexdigest(), 3, "dns")
    c.commit()
    with pytest.raises(ValueError, match="hash mismatch"):
        backfill(c, fid, 2026)
    assert not inventory(c, inv)


def test_eve_extracts_without_duplicating_primary_flows(tmp_path, build_db):
    c, inv = build_db([])
    path = tmp_path / "eve.json"
    base = dict(timestamp="2026-01-01T01:00:00+0100", src_ip="192.0.2.1", dest_ip="192.0.2.10")
    records = [dict(event_type=k, **base, **{k:v}) for k,v in [
        ("dns", dict(type="answer", rrname="X.Example.", rrtype="A", rdata="192.0.2.10")),
        ("http", dict(hostname="x.example", http_method="GET")),
        ("tls", dict(sni="x.example")), ("flow", dict(pkts_toserver=1)), ("stats", {})]]
    path.write_text("\n".join(map(json.dumps, records))+"\n{broken")
    result = import_evidence_file(c, inv, path, "suricata")
    assert result["events"] == 1
    assert result["supplemental"] == {"eve_dns_answer": 1, "eve_http": 1, "eve_tls": 1}
    row = c.execute("SELECT ms,detail FROM support_records WHERE kind='eve_dns_answer'").fetchone()
    assert row[0] == 1767225600000 and json.loads(row[1])["addresses"] == ["192.0.2.10"]
