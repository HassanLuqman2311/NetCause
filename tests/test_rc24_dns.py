from hashlib import sha256

import pytest

from core.packet_series import review
from tests.test_rc19_packets import series


@pytest.mark.parametrize("fault", ["", "late", "weak", "repeated", "new_stream", "unpaired", "address"])
def test_paused_series_needs_continuity(fault):
    def rows():
        for eid, ts, kind, src, dst, data in series(n=2000, step=.02, replies=1970 if fault=="unpaired" else 2000):
            i = (eid-1)//2
            if i >= 1980:
                ts += 31 if fault=="late" else 12
            prefix = "aa" if fault!="new_stream" or i<1980 else "bb"
            varying = sha256(str(i%1900 if fault=="repeated" else i).encode()).hexdigest()
            data["domain"] = (varying[:12] if fault=="weak" else prefix+varying[:10])+".example.test"
            data["qtype"] = "AAAA" if fault=="address" else "MX"
            yield eid, ts, kind, src, dst, data

    result = review(rows())
    assert bool(result["candidates"]) == (not fault)
    if not fault:
        assert result["candidates"][0]["replies"] == 2000
