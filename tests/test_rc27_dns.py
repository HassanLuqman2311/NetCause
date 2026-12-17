import pytest

from core.packet_series import review
from tests.test_rc19_packets import series


@pytest.mark.parametrize("fault", ["", "option", "address", "order", "other_client", "missing",
                                    "late", "interruption", "retry", "few", "wrong_id", "nested"])
def test_short_null_exchange_needs_paired_negotiation_and_distinct_polls(fault):
    steps = [("v", 11), ("l", 32), ("y", 6), ("z", 56), ("s", 6), ("o", 6)]
    if fault == "option":
        steps.append(("o", 6))
    steps.append(("n", 9))
    if fault == "order":
        steps[2], steps[3] = steps[3], steps[2]
    steps.extend([("p", 8)] * (15 if fault == "few" else 16))

    def rows():
        for eid, t, kind, src, dst, data in series(len(steps), kind="10"):
            i = (eid - 1) // 2
            initial, length = steps[i]
            name = initial + str(0 if fault == "retry" else i).zfill(length - 1)
            if fault == "nested" and i == 1:
                name = name[:4] + "." + name[4:]
            data["domain"] = name + ".example.test"
            if fault == "address":
                data["qtype"] = "A"
            if fault == "other_client" and i >= 5:
                if kind == "dns_query":
                    src = "192.0.2.56"
                else:
                    dst = "192.0.2.56"
            if kind == "dns_response" and i == 2:
                if fault == "missing":
                    continue
                if fault == "wrong_id":
                    data["dns_id"] += 1
            if (fault == "late" and i >= 4) or (fault == "interruption" and i >= 15):
                t += 20
            yield eid, t, kind, src, dst, data

    result = review(rows())
    if fault in ("", "option"):
        candidate, = result["candidates"]
        assert candidate["pattern"] == "iodine"
        assert candidate["queries"] == candidate["replies"] == len(steps)
        assert "example" not in str(result)
    else:
        assert not result["candidates"]
