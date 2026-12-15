import gc

import pytest

from core.batch_gc import batch_indexes
from core.correlation import run_correlation


def test_overlapping_batches_restore_after_exception():
    original = gc.get_threshold()
    active = gc.isenabled()
    first, second = batch_indexes(), batch_indexes()
    with pytest.raises(RuntimeError):
        with first:
            during = gc.get_threshold()
            assert during[:2] == original[:2] and gc.isenabled() == active
            second.__enter__()
        try:
            assert gc.get_threshold() == during
            raise RuntimeError("cancelled")
        finally:
            second.__exit__(None, None, None)
    assert gc.get_threshold() == original


def test_cancellation_restores_collection(build_db):
    c, inv = build_db([])
    prior = gc.get_threshold()

    def cancel(stage, percent):
        if stage == "Indexing identifiers":
            raise RuntimeError("cancelled")

    with pytest.raises(RuntimeError, match="cancelled"):
        run_correlation(c, inv, progress=cancel)
    assert gc.get_threshold() == prior
