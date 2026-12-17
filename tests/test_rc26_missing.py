from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from core import findings, missing_context


@pytest.mark.parametrize("start,end", [(None, None), (10, 60), (65, 70)])
def test_shared_coverage_matches_independent_query(build_db, monkeypatch, start, end):
    t = datetime(2025, 2, 1, tzinfo=timezone.utc)
    conn, inv = build_db([(t + timedelta(minutes=n), source, "record", None, None, {})
                          for n, source in [(60, "dns"), (0, "vpn"), (10, "dns"), (10, "dns")]])
    bounds = [(t + timedelta(minutes=n)).isoformat(timespec="milliseconds") if n is not None else None
              for n in (start, end)]
    original = missing_context.analyze

    def compare(*args, **kwargs):
        assert kwargs.get("spans") is not None
        shared = original(*args, **kwargs)
        standalone = original(*args, **dict(kwargs, spans=None))
        for result in (shared, standalone):
            result.pop("elapsed_seconds", None)
        assert shared == standalone
        return shared

    monkeypatch.setattr(missing_context, "analyze", compare)
    with closing(conn):
        result = findings.analyze(conn, inv, start=bounds[0], end=bounds[1], gap_minutes=1,
                                  collection_periods={})
        assert result["params"]["gap_minutes"] == result["coverage"]["gap_minutes"] == 5
        if start is None:
            dns = next(r for r in result["coverage"]["sources"] if r["source"] == "dns")
            assert dns["internal_gap_count"] == 1 and dns["longest_internal_gap_min"] == 50
