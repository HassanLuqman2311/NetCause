from datetime import datetime, timedelta, timezone
import json

import pytest

from core.correlation import run_correlation
from core.importer import import_evidence_file
from core.transfers import build


def make_case(tmp_path, c, inv, condition):
    start = datetime(2022, 1, 2, tzinfo=timezone.utc)
    ip = "192.0.2.1"
    for host in ("node", "alternate"):
        folder = tmp_path/"gather"/host
        folder.mkdir(parents=True)
        addr = ip if host == "node" or condition == "duplicate" else "192.0.2.9"
        (folder/"facts.json").write_text(json.dumps(dict(inventory_hostname=host,
            ansible_all_ipv4_addresses=[addr], ansible_date_time={"date":"2021-02-01" if condition=="stale" else "2022-01-02"})))
    path = tmp_path/"gather"/"node"/"logs"/"audit"/"audit.log"
    path.parent.mkdir(parents=True)
    t = (start+timedelta(seconds=880 if condition=="late" else 620)).timestamp()
    path.write_text("\n".join(
        f"type=SERVICE_{code} msg=audit({t}:{i}): uid=0 msg='unit=job exe=\"/systemd\" res=success'"
        for code, i in (("START",1),("STOP",3 if condition=="gap" else 2))))
    if condition == "competing":
        with path.open("a") as f:
            for code, i in (("START", 5), ("STOP", 6)):
                f.write(f"\ntype=SERVICE_{code} msg=audit({t+1}:{i}): uid=0 msg='unit=other exe=\"/systemd\" res=success'")
    assert import_evidence_file(c, inv, path, "audit", 2022)["events"] == (4 if condition == "competing" else 2)
    dns = tmp_path/"dnsmasq.log"
    rows = []
    for i in range(65):
        when = start+timedelta(seconds=10*i if i<64 or condition == "truncated" else 1200)
        label = "x"*60
        name = f"{i}.{label}.{label}.{label}.sample.test" if condition != "short" else f"{i}.sample.test"
        if condition == "repeat":
            name = "same." + name.split(".", 1)[1]
        header = f"{when:%b %d %H:%M:%S} dnsmasq[11]: "
        rows.append(f"{header}query[A] {name} from {ip}")
        if condition != "missing":
            if condition == "pid":
                header = header.replace("[11]", "[12]")
            rows.append(f"{header}forwarded {name} to 192.0.2.53")
    dns.write_text("\n".join(rows))
    assert import_evidence_file(c, inv, dns, "dns", 2022)["events"] == 65


def test_cannot_silently_skip_potential_second_owner(tmp_path, build_db):
    c, inv = build_db([])
    make_case(tmp_path, c, inv, "duplicate")
    with (tmp_path/"gather"/"alternate"/"facts.json").open("ab") as f:
        f.truncate(8_000_001)
    with pytest.raises(ValueError, match="oversized"):
        build(c, inv, tmp_path)


@pytest.mark.parametrize("condition", [
    "positive", "stale", "duplicate", "gap", "late", "short", "missing",
    "competing", "truncated", "repeat", "pid",
])
def test_transfers_use_inventory_and_fresh_scope(tmp_path, build_db, condition):
    c, inv = build_db([])
    make_case(tmp_path, c, inv, condition)
    old = run_correlation(c, inv, reuse=True)
    index = build(c, inv, tmp_path)
    assert index["activities"] == int(condition == "positive")
    if condition != "positive":
        return
    run = run_correlation(c, inv, reuse=True)
    assert run["relationships"] == old["relationships"] + 1
    assert run_correlation(c, inv, reuse=True)["reused"]
    for opts in (dict(window_seconds=60), dict(ips=["192.0.2.1"]), dict(rules={"weights":{"dns_transfer":0}})):
        assert run_correlation(c, inv, **opts)["relationships"] == 0
    limited = run_correlation(c, inv, max_relationships=0)
    assert limited["truncated"] and not limited["relationships"]
    c.execute("UPDATE evidence_files SET sha256='changed' WHERE source_type='dns'")
    c.commit()
    assert not run_correlation(c, inv, reuse=True)["relationships"]
