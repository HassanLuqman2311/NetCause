from datetime import datetime, timedelta, timezone

import pytest

from core.dns_context import DNSContext
from core.perf import INDEXES


@pytest.mark.parametrize("desktop", [False, True])
def test_exact_tick_query_skips_unrelated_history(build_db, desktop):
    tick = datetime(2022, 1, 1, tzinfo=timezone.utc)
    ip = "192.0.2.1"
    domain = "test.example"

    def dns(t, qtype):
        return (t, "dns", "dns_query", ip, None, dict(domain=domain, qtype=qtype))

    def web(t, n):
        return (t, "apache", "http_request", ip, None,
                dict(status=404, method="GET", url=f"/{n}", user_agent="test", vhost=domain))

    previous = tick - timedelta(milliseconds=1)
    history = [item for n in range(2500) for item in (dns(previous, "A"), web(previous, n))]
    rows = history + [dns(tick, "AAAA"), dns(tick, "A"), web(tick, 2), web(tick, 1),
                      dns(tick+timedelta(milliseconds=1), "A"), web(tick+timedelta(milliseconds=1), 1)]
    c, inv = build_db(rows)
    if desktop:
        for statement in INDEXES:
            c.execute(statement)
    # Use VM steps instead of wall time so this catches repeated full scans on slow and fast hosts.
    steps = []
    ctx = DNSContext(c, inv, None, None, None)
    c.set_progress_handler(lambda: steps.append(1), 1000)
    try:
        links = list(ctx.failed_requests(ip, tick.timestamp(), 2))
    finally:
        c.set_progress_handler(None, 0)
    assert [(a["id"], b["id"], name) for a, b, name in links] == [
        (5001, 5003, domain), (5001, 5004, domain)]
    assert len(steps) < 10
    c.execute("UPDATE events SET timestamp=? WHERE id=5005", (tick.isoformat(timespec="milliseconds"),))
    assert not list(ctx.failed_requests(ip, tick.timestamp(), 2))
