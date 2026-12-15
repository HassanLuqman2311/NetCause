"""Repeatable synthetic throughput test. No investigation data required."""
import json
import tempfile
import time
from contextlib import closing
from pathlib import Path

from core.correlation import run_correlation
from core.timeline import count_events
from database import db, search


def peak_working_set():
    """Process peak across all sizes so far, in bytes on Windows."""
    import sys
    if sys.platform != "win32":
        return None
    import ctypes as ct
    from ctypes import wintypes as wt

    class Counters(ct.Structure):
        _fields_ = [("size", wt.DWORD), ("faults", wt.DWORD), ("peak", ct.c_size_t),
                    ("remaining", ct.c_size_t * 7)]

    current = ct.windll.kernel32.GetCurrentProcess
    current.restype = wt.HANDLE
    info = Counters()
    info.size = ct.sizeof(info)
    if not ct.windll.psapi.GetProcessMemoryInfo(wt.HANDLE(current()), ct.byref(info), info.size):
        raise ct.WinError()
    return info.peak


def measure(path, size):
    with closing(db.connect(path)) as conn:
        db.init_db(conn)
        inv = db.get_or_create_investigation(conn, "synthetic")
        file_id = db.register_file(conn, inv, "synthetic", "synthetic", 0, "synthetic")
        start = time.perf_counter()
        conn.execute("""WITH RECURSIVE series(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM series WHERE i<?)
            INSERT INTO events(investigation_id,evidence_file_id,timestamp,source_type,event_type,
                               source_ip,description,raw_evidence,source_file,source_line)
            SELECT ?,?,strftime('%Y-%m-%dT%H:%M:%f+00:00','2022-01-01','+'||(i/250)||' seconds'),
                   CASE WHEN i%1000=0 THEN 'dns' ELSE 'apache' END,
                   CASE WHEN i%1000=0 THEN 'dns_query' ELSE 'http_request' END,
                   '192.0.2.1',CASE WHEN i%1000=0 THEN 'needle' ELSE 'request' END,'','synthetic',i FROM series""",
                     (size, inv, file_id))
        conn.commit()
        result = dict(size=size, rows_per_second=round(size/(time.perf_counter()-start)))

        def timed(name, fn):
            t = time.perf_counter()
            value = fn()
            result[name] = round(time.perf_counter()-t, 4)
            return value

        timed("index", lambda: search.build(conn))
        assert timed("search", lambda: count_events(conn, inv, text="needle")) == size//1000
        fresh = timed("fresh", lambda: run_correlation(conn, inv, reuse=True))
        assert fresh["events_in_scope"] == size
        assert timed("cached", lambda: run_correlation(conn, inv, reuse=True)).get("reused")
        result["links"] = fresh["relationships"]
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        result["bytes"] = path.stat().st_size
        result["process_peak_bytes"] = peak_working_set()
        return result


if __name__ == "__main__":
    for n in (10000, 100000, 500000, 1000000):
        with tempfile.TemporaryDirectory() as directory:
            print(json.dumps(measure(Path(directory) / "scale.db", n)), flush=True)
