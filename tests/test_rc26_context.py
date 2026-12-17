from datetime import date

import pytest

from core.scan_context import _distinct_hosts


def test_separate_inventory_context():
    assets = {"a": ("gateway", "2026-01-01"), "b": ("desktop", "2026-01-01")}
    assert _distinct_hosts(assets, "a", "b", date(2026, 1, 2)) == {
        "day": "2026-01-01", "group_host": "gateway", "peer_host": "desktop"}


@pytest.mark.parametrize("other,day", [(None, "2026-01-01"), ("GATEWAY", "2026-01-01"),
                                      ("desktop", "2026-01-02"), ("desktop", "invalid"),
                                      ("desktop", None), ("desktop", "2025-12-30")])
def test_ambiguous_or_stale_inventory(other, day):
    assets = {"a": ("gateway", "2026-01-01" if day == "2026-01-02" else day)}
    if other:
        assets["b"] = (other, day)
    assert _distinct_hosts(assets, "a", "b", date(2026, 1, 2)) is None
