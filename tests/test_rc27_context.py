from datetime import datetime, timedelta, timezone

import pytest

from core.scan_context import peer_requests


@pytest.mark.parametrize("fault", ["", "same", "missing", "competing", "overflow", "different_file", "other_case"])
def test_peer_http_counts_are_complete_and_case_scoped(build_db, fault):
    t = datetime(2025, 1, 1, tzinfo=timezone.utc)
    a, b = "192.0.2.1", "192.0.2.2"
    if fault == "same":
        b = a

    def web(offset, ip=b, agent="browser", method="POST"):
        return (t+timedelta(seconds=offset), "apache", "http_request", ip, None,
                dict(user_agent=agent, method=method))

    rows = [web(0, a, "group"), (t, "dns", "dns_query", b, None, {}), web(0),
            web(1, agent="-" if fault == "missing" else "group", method="GET"), web(2)]
    if fault == "competing":
        rows.append(web(0))
    if fault == "overflow":
        rows += [web(1)] * 511
    c, inv = build_db(rows)
    item = dict(request=1, file=2 if fault == "different_file" else 1,
                start=t.isoformat(timespec="milliseconds"),
                end=(t+timedelta(seconds=1)).isoformat(timespec="milliseconds"))
    result = peer_requests(c, inv + (fault == "other_case"), item, dict(dns=2, requests=[3]))
    assert result == (None if fault else dict(total=2, posts=1, matching_agents=1))
