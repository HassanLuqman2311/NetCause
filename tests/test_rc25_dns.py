from hashlib import sha256

import pytest

from core.packet_series import review
from tests.test_rc19_packets import series


@pytest.mark.parametrize("mode", ["paired", "reversed", "single", "delayed", "opaque", "mixed"])
def test_dual_stack_lookups_are_not_duplicate_retries(mode):
    def rows():
        for eid, t, kind, src, dst, data in series():
            i = (eid - 1) // 2
            data["domain"] = sha256(str(i//2).encode()).hexdigest() + ".example.test"
            data["qtype"] = ("A", "AAAA")[(i + (mode == "reversed")) % 2]
            if mode == "single" or mode == "mixed" and i < 200:
                data["qtype"] = "A"
            if mode == "delayed" and i % 2:
                t += 3
            if mode == "opaque" and kind == "dns_response":
                data["opaque_answer"] = True
            yield eid, t, kind, src, dst, data

    result = review(rows())
    assert result["paired"] == result["questions"] == 1000
    assert bool(result["candidates"]) == (mode not in ("paired", "reversed"))
