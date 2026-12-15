"""Create netcause_demo.db with a small, readable scenario: python -m tools.make_demo_db"""
from datetime import datetime, timezone

from core.config import PROJECT_ROOT
from core.correlation import run_correlation
from core.schema import NormalizedEvent
from database import db


def t(h, m, s):
    return datetime(2026, 10, 12, h, m, s, tzinfo=timezone.utc)


def ev(n, ts, src, etype, ip, user, desc, raw, extra=None):
    return NormalizedEvent(timestamp=ts, source_type=src, event_type=etype, description=desc,
                           raw_evidence=raw, source_file=f"demo/{src}.log", source_line=n,
                           source_ip=ip, username=user, host="demo-host", extra=extra or {})


EVENTS = [
    ev(1, t(10, 0, 2), "vpn", "vpn_connect", "203.0.113.50", "john",
       "VPN connection established for john from 203.0.113.50",
       "2026-10-12 10:00:02 203.0.113.50:51234 [john] Peer Connection Initiated"),
    ev(2, t(10, 0, 2), "vpn", "vpn_address_assigned", "203.0.113.50", "john",
       "VPN address 10.8.0.6 assigned to john (public 203.0.113.50)",
       "2026-10-12 10:00:02 john/203.0.113.50:51234 MULTI: Learn: 10.8.0.6 -> john/203.0.113.50:51234",
       {"vpn_ip": "10.8.0.6"}),
    ev(3, t(10, 2, 10), "dns", "dns_query", "10.8.0.6", None, "DNS A query for example.test",
       "Oct 12 10:02:10 dnsmasq[411]: query[A] example.test from 10.8.0.6", {"domain": "example.test"}),
    ev(4, t(10, 3, 5), "apache", "http_request", "10.8.0.6", None, "HTTP GET /admin returned 200",
       '10.8.0.6 - - [12/Oct/2026:10:03:05 +0000] "GET /admin HTTP/1.1" 200 1534 "-" "Mozilla/5.0"'),
    ev(5, t(10, 3, 7), "apache", "http_request", "198.51.100.7", None, "HTTP GET / returned 200",
       '198.51.100.7 - - [12/Oct/2026:10:03:07 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.0"'),
    ev(6, t(10, 5, 45), "auth", "login_success", "10.8.0.6", "john",
       "Successful password login for john from 10.8.0.6",
       "Oct 12 10:05:45 server sshd[1234]: Accepted password for john from 10.8.0.6 port 50412 ssh2"),
]


def main():
    path = PROJECT_ROOT / "netcause_demo.db"
    if path.exists():
        raise SystemExit("Demo database already exists. It was left unchanged.")
    conn = db.connect(path)
    db.init_db(conn)
    inv = db.get_or_create_investigation(conn, "Demo")
    file_id = db.register_file(conn, inv, "demo", "demo-sha256", 0, "demo")
    db.insert_events(conn, inv, file_id, EVENTS)
    conn.commit()
    res = run_correlation(conn, inv, window_seconds=600)
    print(f"Created {path.name}: {len(EVENTS)} events, {res['relationships']} relationships (run {res['run_id']})")
    conn.close()


if __name__ == "__main__":
    main()
