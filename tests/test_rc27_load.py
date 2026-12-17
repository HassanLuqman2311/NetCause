from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import pytest

from core import perf
from database import db
from tests.test_perf import add_file, mk
from tools.missing_study import study


@pytest.mark.parametrize("opts", [{"waves": 1}, {"clients": 0}, {"clients": 17, "pages": True}, {"clients": 2},
                                  {"second": (2, 3)}, {"pages": True, "clients": 2, "second": (1, 2)}])
def test_invalid_workloads_fail_before_copying(opts):
    with pytest.raises(ValueError):
        study(None, 1, 2, **opts)


def test_prepared_and_small_cases_skip_build_queue(tmp_path, monkeypatch):
    from core import field_index
    monkeypatch.setattr(field_index, "_PARALLEL_MIN", 10)
    c, inv = mk(tmp_path)
    with closing(c):
        add_file(c, inv, "a", "dns", 9)
        assert not field_index.needs_large_scan(c, inv)
        add_file(c, inv, "b", "dns", 2)
        assert field_index.needs_large_scan(c, inv)
        assert field_index.build(c, inv) == 2
        assert not field_index.needs_large_scan(c, inv)
        add_file(c, inv, "c", "dns", 10)
        assert field_index.needs_large_scan(c, inv)


def test_default_reports_share_build_slot_but_never_payloads(tmp_path, monkeypatch):
    c, first = mk(tmp_path)
    with closing(c), c:
        second = db.get_or_create_investigation(c, "second")
    monkeypatch.setattr("core.field_index.needs_large_scan", lambda c, inv: True)
    params = dict(start=None, end=None)
    entered, waiting, release = Event(), Event(), Event()
    built = []
    lock = perf._lock

    def watch(key):
        result = lock(key)
        if key[-1] == "missing-build" and entered.is_set() and not release.is_set():
            assert result.locked()
            waiting.set()
        return result

    monkeypatch.setattr(perf, "_lock", watch)

    def request(inv):
        def build():
            built.append(inv)
            if inv == first:
                entered.set()
                assert release.wait(5)
            return {"case": inv}

        with closing(db.connect(tmp_path / "p.db")) as conn:
            return perf.cached(conn, inv, "missing", params, build)

    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(request, first)
        try:
            assert entered.wait(5)
            b = pool.submit(request, second)
            assert waiting.wait(5)
            assert built == [first]
        finally:
            release.set()
        assert (a.result(), b.result()) == ({"case": first}, {"case": second})
    assert request(first) == {"case": first}
    assert request(second) == {"case": second}
    assert built == [first, second]


def test_window_blocks_count_both_endpoints_only_once():
    from core.missing_context import RelationshipCounts

    counts = RelationshipCounts(None, None)
    rows = [("dns", f"{i:05}", "web", f"{i+1:05}") for i in range(4500)]
    rows += [("web", "04900", "dns", "00000"), ("dns", None, "web", "00600"),
             ("web", "02000", "web", "02000"), ("dns", None, "web", None)]
    counts.rows, counts.total = rows.copy(), len(rows)
    for source in ("dns", "web", "other"):
        for lo, hi in [("00000", "00001"), ("00120", "00130"), ("00600", "00601"),
                       ("02000", "02001"), ("04900", "05000"), ("00000", "05000")]:
            expected = sum(1 for a, x, b, y in rows if (a != source and x and lo <= x < hi)
                           or (b != source and y and lo <= y < hi))
            assert counts.window(source, lo, hi) == expected
    assert counts.blocks and counts.involving("web") == len(rows)
