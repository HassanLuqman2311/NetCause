from hashlib import sha256

import pytest

from core.packet_series import review
from tests.test_rc19_packets import series


@pytest.mark.parametrize("fault", ["", "sparse", "short", "few", "mixed", "low", "clock",
                                   "address", "reuse", "split", "narrow", "variable"])
def test_rapid_series_requires_consistent_paired_evidence(fault):
    def rows():
        for eid, ts, kind, src, dst, data in series(n=500 if fault=="few" else 800, step=.05,
                                                   replies=700 if fault=="sparse" else 800):
            i = (eid-1)//2
            text = sha256(str(i%200 if fault=="reuse" else i).encode()).hexdigest()
            width = 7 if fault=="narrow" else 10 if fault=="variable" and i%2 else 12
            data["domain"] = text[:width]+".example.test"
            data["qtype"] = "A" if fault=="address" else "TXT" if fault=="mixed" and i==3 else "MX"
            if fault=="split" and i>=400:
                data["domain"] += ".second"
            if fault=="clock" and i>=400:
                ts += 8
            ts *= .01 if fault=="short" else 2.5 if fault=="low" else 1
            yield eid, ts, kind, src, dst, data
    result = review(rows())
    assert bool(result["candidates"]) == (not fault)
