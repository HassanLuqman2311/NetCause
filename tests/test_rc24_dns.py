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


@pytest.mark.parametrize("gap", [60, 120])
def test_dense_blocks_preserve_boundaries(gap):
    from core.packet_series import _blocks
    rows = []
    expected = []
    t = 0
    for length in (1, 126, 127, 128, 129, 260):
        part = []
        for i in range(length):
            t += gap if i % 12 == 0 else .125
            part.append((t, i))
        expected.append(part)
        rows.extend(part)
        t += .125
    assert list(_blocks(rows, gap)) == expected


def test_reserved_file_hashes_are_unique_and_disjoint():
    import json
    from tools.dns_validation import DOCS
    old = json.loads((DOCS / "rc23-results.json").read_bytes())
    seen = {key for group in old["dns"].values() for key in group["files"]}
    assert len(seen) == 158
    manifest = json.loads((DOCS / "rc24-dns-manifest.json").read_bytes())
    assert len(manifest) == 36 and sum(row["positive"] for row in manifest) == 23
    for row in manifest:
        digest = row["pcap_sha256"]
        assert len(digest) == 64 and digest not in seen
        seen.add(digest)
