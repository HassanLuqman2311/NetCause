from datetime import datetime, timedelta, timezone
import pytest

from core.scan_context import recurring_requests


@pytest.mark.parametrize("fault", ["", "client", "file", "agent", "late", "no_prior", "wrong_case", "conflict"])
def test_review_requires_matches_before_group_and_after_query(build_db, fault):
    t = datetime(2025, 1, 1, tzinfo=timezone.utc)
    peer = "192.0.2.4"
    request = dict(method="POST", url="/status", user_agent="test", status=200)
    def web(seconds, ip=peer, **changes):
        return (t+timedelta(seconds=seconds), "apache", "http_request", ip, None, {**request, **changes})

    c, inv = build_db([web(0 if fault=="no_prior" else -12),
                       (t, "dns", "dns_query", peer, None, dict(domain="test.example")),
                       web(0), web(301 if fault=="late" else 12, "192.0.2.5" if fault=="client" else peer,
                                   user_agent="different" if fault=="agent" else "test"),
                       web(0 if fault=="conflict" else 1, url="/other")])
    item = dict(start=t.isoformat(timespec="milliseconds"), file=2 if fault=="file" else 1)
    other = dict(dns=2, requests=[3])
    result = recurring_requests(c, inv+int(fault=="wrong_case"), item, other)
    assert result == ([] if fault else [1,4])
    assert other == dict(dns=2, requests=[3])
