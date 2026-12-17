import json
from ipaddress import IPv4Address

import pytest

from core.correlation import run_correlation
from core.importer import import_evidence_file
from core.web_activity import build, membership, saved


def inventory(root, host, ip, date="2022-01-01"):
    folder = root/"gather"/host
    folder.mkdir(parents=True, exist_ok=True)
    (folder/"facts.json").write_text(json.dumps(dict(inventory_hostname=host,
        ansible_all_ipv4_addresses=[ip], ansible_date_time={"date":date})))


def logs(c, inv, root, fault):
    client = "192.0.2.1"
    peer = "192.0.2.12"
    for n in (1, 2, 10, 11, 12):
        inventory(root, "node"+str(n), "192.0.2."+str(n),
                  "2021-10-01" if n == 2 and fault == "stale" else "2022-01-01")
    folder = root/"gather"/"node2"/"logs"
    folder.mkdir()
    lines = []

    def lookup(second, ip, address, value, pid=13, ptr=True):
        prefix = f"Jan  1 00:00:{second:02d} dnsmasq[13]: "
        name = IPv4Address(address).reverse_pointer if ptr else address
        kind = "PTR" if ptr else "A"
        lines.append(prefix+f"query[{kind}] {name} from {ip}")
        lines.append(prefix+f"forwarded {name} to 192.0.2.53")
        lines.append(prefix.replace("[13]", f"[{pid}]")+f"reply {address} is {value}")

    for i in range(2,10):
        lookup(5,client,f"192.0.2.{i}","app.example" if i==2 and fault!="wrong_site" else "other.example")
    for i in range(10,13):
        lookup(12,client,f"192.0.2.{i}","peer.example")
    lookup(12,peer,client,"proxy.example")
    lookup(12,peer,"proxy.example",client if fault!="address" else peer, 17 if fault=="pid" else 13, False)
    if fault == "ambiguous":
        lookup(12,"192.0.2.11",client,"proxy.example")
    if fault in ("balanced", "unbalanced", "other_peer"):
        lookup(14,peer,client,"proxy.example")
        lookup(14,peer,"proxy.example",client,ptr=False)
        if fault != "unbalanced":
            lookup(14,peer if fault != "other_peer" else client,"proxy.example","NODATA-IPv6",ptr=False)
            lines[-3] = lines[-3].replace("[A]", "[AAAA]")
    dns = folder/"dnsmasq.log"
    dns.write_text("\n".join(lines))
    import_evidence_file(c, inv, dns, "dns", 2022)
    path = folder/"app.example-access.log"
    methods = ["GET"]*4 if fault=="methods" else ["GET","POST"]*2
    when = 35 if fault == "late" else 20
    path.write_text("\n".join(f'{client} - - [01/Jan/2022:00:00:{when} +0000] "{method} /{n} HTTP/1.1" '
                              '404 1 "-" "Nmap Scripting Engine"' for n,method in enumerate(methods)))
    import_evidence_file(c, inv, path, "apache", 2022)


@pytest.mark.parametrize("fault", [None,"stale","methods","late","wrong_site","address","pid","ambiguous"])
def test_service_checks_require_independent_exchange(tmp_path, build_db, fault):
    c, inv = build_db([])
    logs(c, inv, tmp_path, fault)
    summary = build(c, inv, tmp_path)
    assert summary["linked"] == int(not fault)
    run = run_correlation(c, inv)["run_id"]
    if not fault:
        item = saved(c, inv, run)[0][0]
        assert item["linked"] and item["kind"] == "service"
        members, = membership(c, inv, run)
        assert len(members) == 6 and item["site_question"] not in members
    else:
        assert not saved(c, inv, run)


@pytest.mark.parametrize("mode,added", [("balanced",3), ("unbalanced",0), ("other_peer",0)])
def test_service_replay_accepts_only_complete_seconds(tmp_path, build_db, mode, added):
    c, inv = build_db([])
    logs(c, inv, tmp_path, mode)
    build(c, inv, tmp_path)
    rid = run_correlation(c, inv)["run_id"]
    item = saved(c, inv, rid)[0][0]
    assert len(item["related_queries"]) == added
    members, = membership(c, inv, rid)
    assert len(members) == 6+added


def test_comparison_does_not_feed_new_proofs_to_baseline(build_db, tmp_path, monkeypatch):
    from tools import case_comparison as study
    monkeypatch.setattr(study, "frozen", lambda name: getattr(study, name))
    c, inv = build_db([])
    logs(c, inv, tmp_path, None)
    build(c, inv, tmp_path)
    current = study.web_snapshot(c, inv)
    with pytest.raises(ValueError, match="separate RC21"):
        study.measure(c, inv, 1)
    # Recreate the absence of a previous index by making the saved stamp stale.
    previous = (current[0], "stale", *current[2:])
    study.measure(c, inv, 2, baseline_web=previous)
    options = [json.loads(row[0]) for row in c.execute("SELECT options FROM run_provenance ORDER BY run_id")]
    assert ["web_activity_sha256" in item for item in options] == [False, True, True, False]
    assert study.web_snapshot(c, inv) == current


def test_competing_client_visibility_is_context_only(tmp_path, build_db):
    from tests.test_rc19_web import setup
    c, inv = build_db([])
    setup(c, inv, tmp_path, "wrong")
    c.execute("""UPDATE events SET source_ip='192.0.2.5' WHERE source_type='dns'
              AND json_extract(extra_json,'$.domain')='app.example'""")
    c.commit()
    build(c, inv, tmp_path)
    run = run_correlation(c, inv)["run_id"]
    web = saved(c, inv, run)[0][0]
    assert web["kind"] == "web" and "query" not in web
    members = next(membership(c, inv, run))
    assert len(members) == 1000
    for context in web["other_clients"]:
        assert context["dns"] not in members and members.isdisjoint(context["requests"])
