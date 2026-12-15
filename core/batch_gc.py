"""Limit repeated scans of live event indexes during a correlation run."""
import gc
import sys
from contextlib import contextmanager
from threading import Lock

_lock = Lock()
_users = 0
_prior = _active = None


@contextmanager
def batch_indexes():
    # On CPython 3.10–3.13 the last threshold controls full collections.
    # Leave young generations, reference counting and explicit collections
    # alone. The thresholds are process-wide, so overlapping jobs share
    # one adjustment until the last job releases its indexes.
    if sys.implementation.name != "cpython" or sys.version_info >= (3, 14):
        yield
        return
    global _users, _prior, _active
    with _lock:
        if not _users:
            _prior = gc.get_threshold()
            young, middle, old = _prior
            _active = (young, middle, max(old, 2048))
            gc.set_threshold(*_active)
        _users += 1
    try:
        yield
    finally:
        with _lock:
            _users -= 1
            if not _users and gc.get_threshold() == _active:
                gc.set_threshold(*_prior)
