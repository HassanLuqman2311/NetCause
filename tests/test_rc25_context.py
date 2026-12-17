from datetime import datetime, timedelta, timezone
import json

import pytest

from core import support
from core.scan_context import repeated_negative_lookup


@pytest.mark.parametrize("fault", ["", "case", "peer", "same", "window", "agent", "referrer",
                                   "answer", "process", "second_query", "missing", "stale",
                                   "address", "large", "different_site", "order"])
def test_outside_lookup_needs_independent_corresponding_records(build_db, fault):
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    peer = "192.0.2.4"
    site = "app.example"
    def web(sec, ip=peer, **changes):
        return (start+timedelta(seconds=sec), "apache", "http_request", ip, None,
                dict(method="POST", url="/form", status=200, user_agent="browser",
                     referer="https://app.example/home") | changes)

    def query(sec):
        return (start+timedelta(seconds=sec), "dns", "dns_query",
                "192.0.2.23" if fault == "peer" and sec == 30 else peer, None,
                dict(domain=site, qtype="A" if fault == "address" and sec == 30 else "AAAA"))

    rows = [web(0, peer if fault == "same" else "192.0.2.8"), query(4), web(4), web(4),
            query(30), web(30), web(30, user_agent="other" if fault == "agent" else "browser")]
    if fault == "second_query":
        rows.append(query(31))
    if fault == "large":
        rows.extend([web(10)]*513)
    c, inv = build_db(rows)
    with c:
        c.execute("UPDATE events SET raw_evidence='dnsmasq[4]: query' WHERE source_type='dns'")
        if fault in ("referrer", "different_site"):
            value = "https://app.example.invalid/" if fault == "referrer" else "https://other.example/"
            c.execute("UPDATE events SET extra_json=json_set(extra_json,'$.referer',?) WHERE source_type='apache'",
                      (value,))
        support.ensure(c)
        c.execute("INSERT INTO support_files VALUES(1,?,2025,?,'{}')",
                  (support.VERSION, "stale" if fault == "stale" else "sha"))
        for sec, line in ((4, 2), (30, 5)):
            ms = int((start.timestamp()+sec)*1000)
            for i, kind in enumerate(("forwarded", "reply"), 1):
                if fault == "missing" and sec == 30 and i == 2:
                    continue
                detail = dict(pid="2" if fault == "process" and sec == 30 else "4",
                              value="::1" if fault == "answer" else "NODATA-IPv6")
                n = line + (3-i if fault == "order" else i)
                c.execute("INSERT INTO support_records VALUES(?,?,?,?,?,NULL,NULL,?)",
                          (1, ms, n, kind, site, json.dumps(detail)))
    item = dict(request=1, start=start.isoformat(timespec="milliseconds"), file=1,
                end=(start+timedelta(seconds=40 if fault == "window" else 15)).isoformat(timespec="milliseconds"))
    other = dict(dns=2, requests=[3, 4])
    proof = repeated_negative_lookup(c, inv+int(fault == "case"), item, other)
    if fault:
        assert proof is None
    else:
        assert proof["dns"] == 5 and proof["requests"] == [6, 7]
        assert (proof["original_reply"], proof["reply_line"]) == (4, 7)
    assert other == dict(dns=2, requests=[3, 4])
