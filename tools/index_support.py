"""Add line-level DNS and Suricata evidence to an existing case, once per file."""
import argparse
import json
from contextlib import closing
from pathlib import Path
from time import perf_counter

from core.support import backfill
from database import db


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("cases", nargs="+")
    parser.add_argument("--year", type=int, help="Override missing syslog year for unindexed DNS files")
    parser.add_argument("--refresh-dns", action="store_true",
                        help="Rebuild verified DNS supplements including resolver refusal records")
    args = parser.parse_args()
    with closing(db.connect(args.database.resolve(strict=True))) as c:
        for name in args.cases:
            files = c.execute("""SELECT f.id FROM evidence_files f JOIN investigations i ON i.id=f.investigation_id
                               WHERE i.name=? AND f.source_type IN ('dns','suricata') ORDER BY f.id""", (name,)).fetchall()
            if not files:
                parser.error("No eligible evidence in " + name)
            for (fid,) in files:
                start = perf_counter()
                result = backfill(c, fid, args.year, refresh_dns=args.refresh_dns)
                print(json.dumps(dict(case=name, file=fid, seconds=round(perf_counter()-start, 3), **result)), flush=True)


if __name__ == "__main__":
    main()
