import json

from core.importer import import_evidence_file
from core.support import backfill, inventory
from tools.incident_study import study


def test_resolver_diagnostic_preserves_unknown_client_and_verified_refresh(tmp_path, build_db):
    c, inv = build_db([])
    path = tmp_path / "dnsmasq.log"
    lines = ["Jan  1 00:00:00 dnsmasq[7]: nameserver " + value + " refused to do a recursive query"
             for value in ("192.0.2.10", "2001:db8::10", "invalid")]
    path.write_text("\n".join(lines))
    assert import_evidence_file(c, inv, path, "dns", year=2022)["supplemental"] == {"resolver_refused": 2}
    fid = inventory(c, inv)[0]["file_id"]
    assert not backfill(c, fid, refresh_dns=True)["reused"]
    assert inventory(c, inv)[0]["year"] == 2022
    assert [tuple(r) for r in c.execute("SELECT line,name,src,dst FROM support_records ORDER BY line")] == [
        (1, None, None, "192.0.2.10"), (2, None, None, "2001:db8::10")]


def test_label_audit_never_moves_a_support_label_to_a_query(tmp_path):
    for folder in ("gather", "labels"):
        (tmp_path/folder/"host"/"logs").mkdir(parents=True)
    key = "host/logs/dnsmasq.log"
    (tmp_path/"gather"/key).write_text("\n".join("Jan  1 00:00:00 dnsmasq[7]: " + body for body in (
        "query[A] test.example from 192.0.2.1", "forwarded test.example to 192.0.2.53",
        "reply test.example is 192.0.2.3", "nameserver 192.0.2.4 refused to do a recursive query", "unknown")))
    (tmp_path/"labels"/key).write_text("\n".join(json.dumps(dict(line=i, labels=["dirb"])) for i in range(1,6)))
    audit = study(tmp_path, 2, audit_only=True)
    assert audit["labels"]["supporting_by_kind"] == dict(reply=1, forwarded=1, resolver_refused=1)
    assert audit["labels"]["without_record"] == audit["reference"]["labelled"] == 1
    assert audit["reference"]["expected"] == 0
