from hashlib import sha256

import pytest

from core.packet_series import review, stored


def records(fault=None):
    for n in range(64):
        prefix = sha256(str(n if fault != "repeated" else 1).encode()).hexdigest()[:48]
        name = ("short" if fault == "short" else prefix)+".example.test"
        t = n + (100 if fault=="gap" and n>=32 else 0)
        meta = dict(packet=2*n+1, proto="UDP", src_port=2400, dst_port=53,
                    domain=name, qtype="TXT", dns_id=n)
        yield n*2, t, "dns_query", "a", "b", meta
        reply = dict(meta, packet=2*n+2, src_port=53, dst_port=2400,
                     candidate_query_packet=2*n+1, dns_id=n+int(fault=="transaction"))
        if fault != "missing" and (fault != "insufficient" or n<15):
            yield n*2+1, t+.5, "dns_response", "b", "c" if fault=="peer" else "a", reply


@pytest.mark.parametrize("fault", [None, "repeated", "short", "gap", "missing", "peer", "transaction", "insufficient"])
def test_packet_review_abstains_on_incomplete_support(fault):
    result = review(records(fault))
    assert bool(result["candidates"]) == (fault is None)
    assert "example" not in str(result)
    if not fault:
        assert result["candidates"] == [dict(first=0,last=126,queries=64,replies=64,seconds=63)]


def test_reject_unowned_file(build_db):
    c, inv = build_db([])
    with pytest.raises(ValueError, match="Unknown capture"):
        stored(c, inv, 1000)
