from hashlib import sha256
import pytest
from core.packet_series import review
from tests.test_rc19_packets import series


@pytest.mark.parametrize("fault", ["", "gap", "wrong_type", "reused", "few_replies", "mixed", "too_few"])
def test_compact_query_stream_must_survive_independent_checks(fault):
    def rows():
        for eid, ts, kind, src, dst, data in series(n=250 if fault=="too_few" else 300, step=1,
                                                   replies=240 if fault=="few_replies" else 300):
            index = (eid-1)//2
            if index >= 150:
                ts += 130 if fault=="gap" else 90
            query = index % 50 if fault=="reused" else index
            data["domain"] = sha256(str(query).encode()).hexdigest()[:12]+".example.test"
            data["qtype"] = "A" if fault=="wrong_type" or (fault=="mixed" and index==1) else "25"
            yield eid, ts, kind, src, dst, data
    result = review(rows())
    assert bool(result["candidates"]) == (not fault)
    if not fault:
        assert result["candidates"][0]["replies"] == 300


def test_opaque_response_counts_only_once():
    def rows():
        for eid, ts, kind, src, dst, data in series(replies=600):
            if kind == "dns_response":
                data["opaque_answer"] = True
            yield eid, ts, kind, src, dst, data
    assert not review(rows())["candidates"]
