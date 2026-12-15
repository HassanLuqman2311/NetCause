"""Compare stored EVTX times and backward transitions with a Get-WinEvent export."""
import csv
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone

from core.importer import import_evidence_file
from core.timeintegrity import run_analysis
from database import db
from tools.validation_study import metrics


def check(path, reference):
    base = datetime(1, 1, 1, tzinfo=timezone.utc)
    with open(reference, encoding="utf-8-sig") as f:
        rows = [(rid, base+timedelta(microseconds=int(ticks)//10)) for rid, ticks in csv.reader(f)]
    if not rows:
        raise ValueError("Empty Windows reference")
    expected = {i+1 for i in range(1, len(rows)) if rows[i-1][1]-rows[i][1] > timedelta(seconds=5)}
    with closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "fixture")
        result = import_evidence_file(c, inv, path)
        if result.get("events") != len(rows):
            raise ValueError("Record count differs from Windows")
        actual = c.execute("SELECT json_extract(extra_json,'$.record_id'),timestamp FROM events ORDER BY source_line")
        matches = sum(rid == record and stamp.isoformat(timespec="milliseconds") == stored
                      for (rid, stamp), (record, stored) in zip(rows, actual))
        run = run_analysis(c, inv)["run_id"]
        flags = {r[0] for r in c.execute("""SELECT source_line FROM temporal_anomalies a JOIN events e
            ON e.id=a.event_id WHERE run_id=? AND kind IN ('clock_step','order_regression')""", (run,))}
        return dict(records=len(rows), matching=matches, transitions=metrics(len(flags & expected), len(flags), len(expected)))


if __name__ == "__main__":
    print(check(*sys.argv[1:]))
