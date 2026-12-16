"""Check the optimized stream selection against exhaustive address search."""
import random
from collections import Counter

import pytest

from core.correlation import correlate


@pytest.mark.parametrize("size,streams", [(40, 3), (180, 3), (240, 19)])
@pytest.mark.parametrize("cap", [1, 3])
def test_address_streams_keep_per_source_and_capture_windows(size, streams, cap):
    rand = random.Random(23)
    sources = [("pcap", "dns_query"), ("pcap", "http_request")]
    sources.extend((f"stream-{n}", "observation") for n in range(streams))
    events = []
    for i in range(size):
        source, kind = rand.choice(sources)
        events.append(dict(id=i+1, ts=i//2, source_type=source, event_type=kind,
                           username=None, source_ip="192.0.2.11", dst=None))
    expected = set()
    for i, left in enumerate(events):
        taken = Counter()
        for right in events[i+1:]:
            bucket = right["source_type"], right["event_type"]
            if bucket == (left["source_type"], left["event_type"]):
                continue
            window = 2 if left["source_type"] == right["source_type"] == "pcap" else 11
            if right["ts"]-left["ts"] <= window and taken[bucket] < cap:
                taken[bucket] += 1
                expected.add((left["id"], right["id"]))
    result = correlate(events, window_seconds=11, pcap_host_window=2, per_type_cap=cap,
                       fan_in_cap=0, precision_filter=0)
    assert {(r["a_id"], r["b_id"]) for r in result} == expected
