import json

import pytest

from core.correlation import run_correlation
from core.importer import import_evidence_file
from core.timeparse import verify_stored
from parsers.openstack_parser import OpenStackParser
from tools.request_study import imported_pairs, project


def record(worker, sec, body, project="a", key="1"):
    source = "compute" if worker else "api"
    return (f"nova-{source}.log.1 2017-05-16 00:00:{sec:02d}.100 12 INFO nova.test "
            f"[req-{key*36} {'b'*32} {project*32} - - -] {body}")


INSTANCE = "12345678-1234-1234-1234-123456789abc"
POST = '192.0.2.1 "POST /v2/' + "a"*32 + '/servers HTTP/1.1" status: 202'
CLAIM = f"[instance: {INSTANCE}] Attempting claim: start"


@pytest.mark.parametrize("fault", [None, "read", "tenant", "user", "failed", "concurrent", "workers", "tie", "late", "resource"])
def test_imported_account_lifecycle(tmp_path, build_db, fault):
    c, inv = build_db([])
    path = tmp_path/"sample.log"
    lines = [record(False, 1, POST), record(True, 2, CLAIM),
             record(True, 3, f"[instance: {INSTANCE}] finished")]
    if fault == "read":
        lines[0] = lines[0].replace("POST", "GET")
    if fault == "tenant":
        lines[0] = record(False, 1, POST, project="c")
    if fault == "user":
        lines[0] = lines[0].replace("b"*32, "d"*32)
    if fault == "workers":
        lines.append(record(True, 4, CLAIM.replace("abc]", "abd]")))
    if fault == "failed":
        lines[0] = lines[0].replace("202", "500")
    if fault == "concurrent":
        lines.append(record(False, 1, POST, key="2"))
    if fault in ("tie", "late"):
        lines[1] = record(True, 1 if fault == "tie" else 32, CLAIM)
    if fault == "resource":
        lines[0] = record(False, 1, POST.replace("POST", "DELETE").replace("servers ", f"servers/{INSTANCE} "))
        lines[1] = record(True, 2, CLAIM.replace("Attempting claim:", "Terminating instance").replace("abc]", "abd]"))
    path.write_text("\n".join(lines))
    assert import_evidence_file(c, inv, path)["events"] == len(lines)
    rid = run_correlation(c, inv, sources=["openstack"])["run_id"]
    links = list(c.execute("SELECT matched_json FROM relationships WHERE run_id=?", (rid,)))
    assert len(links) == (0 if fault else 2)
    for row in links:
        assert json.loads(row[0])["service_action"] == "create"


def test_stored_transaction_comparison_uses_original_lines():
    assert imported_pairs(["preamble", record(False, 1, POST), record(True, 2, CLAIM)]) == {(2, 3)}


def test_request_id_hidden_and_timestamp_verifiable():
    a = record(False, 1, POST)
    b = record(False, 1, POST, key="2")
    assert project([a], typed=True)[0] == project([b], typed=True)[0]
    x = OpenStackParser().parse_line(a, "test", 1)
    assert verify_stored(x.source_type, a, x.timestamp.isoformat(), True) == "match"
