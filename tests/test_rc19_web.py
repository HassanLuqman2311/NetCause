import json
import pytest

from core.correlation import run_correlation
from core.importer import import_evidence_file
from core.web_activity import build, membership, page, saved


def setup(c, inv, folder, fault):
    server = folder/"gather"/"server"
    logs = server/"logs"
    logs.mkdir(parents=True)
    (server/"facts.json").write_text(json.dumps(dict(inventory_hostname="server",
        ansible_all_ipv4_addresses=["192.0.2.7"], ansible_date_time={"date":"2022-01-01"})))
    lines = []
    def exchange(sec, host, client, answer):
        prefix = f"Jan  1 00:00:{sec} dnsmasq[11]: "
        for typ in ("A", "AAAA"):
            lines.append(prefix+f"query[{typ}] {host} from {client}")
            lines.append(prefix+f"forwarded {host} to 192.0.2.53")
        lines.append(prefix+f"reply {host} is {answer}")
    exchange("05", "data.widget.test", "192.0.2.2", "192.0.2.3")
    exchange("06", "app.example", "192.0.2.2", "192.0.2.8" if fault=="wrong" else "192.0.2.7")
    exchange("17", "asset.example", "192.0.2.7", "192.0.2.9")
    if fault=="pid":
        lines[-1] = lines[-1].replace("[11]", "[10]")
    dns = logs/"dnsmasq.log"
    dns.write_text("\n".join(lines))
    import_evidence_file(c, inv, dns, "dns", 2022)
    web = logs/"app.example-access.log"
    entries = [f'192.0.2.2 - - [01/Jan/2022:00:00:06 +0000] "GET /{n} HTTP/1.1" 404 1 "-" "Widget (widget.test)"'
               for n in range(1000)]
    if fault == "vhost":
        entries = ["other.example:80 " + line for line in entries]
    single = '192.0.2.2 - - [01/Jan/2022:00:00:17 +0000] "GET /?key=asset.example HTTP/1.1" 200 1 "-" "client"'
    entries.insert(500, '192.0.2.5 - - [01/Jan/2022:00:00:06 +0000] "GET / HTTP/1.1" 200 1 "-" "other"')
    web.write_text("\n".join(entries+[single]*(2 if fault=="duplicate" else 1)))
    import_evidence_file(c, inv, web, "apache", 2022)


@pytest.mark.parametrize("fault", [None,"wrong","pid","duplicate","vhost"])
def test_web_members_are_exact_and_scoped(tmp_path, build_db, fault):
    c, inv = build_db([])
    setup(c, inv, tmp_path, fault)
    before = run_correlation(c, inv, reuse=True)
    result = build(c, inv, tmp_path)
    assert result["linked"] == (1 if fault else 2)
    rid = run_correlation(c, inv, reuse=True)["run_id"]
    assert rid != before["run_id"]
    assert run_correlation(c, inv, reuse=True)["reused"]
    burst = saved(c, inv, rid)[0][0]
    assert burst["count"] == 1000
    assert burst["kind"] == ("web" if fault in ("wrong", "vhost") else "agent")
    assert page(c,inv,rid,burst["request"],6)[1][0]["source_line"] == 502
    assert len(next(membership(c,inv,rid))) == (1000 if fault in ("wrong", "vhost") else 1002)
    for options in ({"window_seconds":60}, {"rules":{"weights":{"web_activity":0}}}):
        assert not saved(c, inv, run_correlation(c,inv,**options)["run_id"])
    c.execute("UPDATE web_activity SET spans='{}'")
    with pytest.raises(ValueError):
        saved(c, inv, rid)
    with pytest.raises(ValueError, match="inconsistent"):
        run_correlation(c, inv, reuse=True)
