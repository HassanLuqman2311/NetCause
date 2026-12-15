import json
from datetime import datetime, timedelta, timezone

from core import correlation
from core.observations import sensor_pairs


def test_accelerated_metadata_matches_standard_decoder(build_db, monkeypatch):
    base = datetime(2024, 1, 1, tzinfo=timezone.utc)
    rows = []
    for i, port in enumerate([1234, 1234, 4567, 4567, 9012]):
        meta = dict(proto="TCP", src_port=port, dest_port=443, pkts_toserver=3, pkts_toclient=4,
                    start=base.isoformat(), end=(base+timedelta(seconds=1)).isoformat())
        rows.append((base+timedelta(seconds=i+10), "suricata", "flow", "192.0.2.14", None, meta))
    c, inv = build_db(rows)
    c.execute("UPDATE events SET host=CASE WHEN id%2 THEN 'a' ELSE 'b' END, destination_ip='198.51.100.2'")
    c.commit()
    observed = correlation.load_scope(c, inv)
    new = correlation.correlate(observed)
    assert {(r["a_id"], r["b_id"]) for r in new} == {(1, 2), (3, 4)}
    monkeypatch.setattr(correlation, "decode_flow", json.loads)
    old = correlation.load_scope(c, inv)
    assert old == observed and correlation.correlate(old) == new

    def reject(_):
        raise ValueError("unsupported legacy record")

    monkeypatch.setattr(correlation, "decode_flow", reject)
    assert correlation.load_scope(c, inv) == old


def test_unicast_cache_never_accepts_a_rejected_endpoint():
    def events(dst):
        return [dict(id=i, ts=i, key=("UDP", ("192.0.2.2", 53), (dst, 3100)),
                     observation=(host, 0, 1, 1, 0), ports=(53, 3100), source_ip="192.0.2.2")
                for i, host in enumerate(("a", "b"))]
    checked = set()
    assert len(list(sensor_pairs(events("192.0.2.3"), 30, checked))) == 1
    for dst in ("255.255.255.255", "224.0.0.1", "invalid", "127.0.0.1"):
        assert not list(sensor_pairs(events(dst), 30, checked))
        assert dst not in checked
