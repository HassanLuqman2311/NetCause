"""Evaluate the same catalog and scope as the Sufficiency page."""
import argparse
import json
from contextlib import closing
from pathlib import Path

from core.config import database_path
from core.correlation import latest_run_id
from core.shared import answerability
from core.timeutil import to_bound
from database import db


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=database_path())
    parser.add_argument("--investigation", default="Investigation-001")
    parser.add_argument("--run", type=int)
    parser.add_argument("--start")
    parser.add_argument("--end")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not Path(args.db).is_file():
        parser.error("Database not found")
    with closing(db.connect(args.db)) as conn:
        row = conn.execute("SELECT id FROM investigations WHERE name=?", (args.investigation,)).fetchone()
        if row is None:
            parser.error("Unknown investigation")
        inv = row[0]
        run = latest_run_id(conn, inv) if args.run is None else args.run
        try:
            start, end = to_bound(args.start), to_bound(args.end)
            if start and end and start > end:
                parser.error("Start must precede end")
            result = answerability(conn, inv, run, start, end)
        except (ValueError, OverflowError) as exc:
            parser.error(str(exc))
    if args.json:
        print(json.dumps(dict(result, investigation=args.investigation), default=str))
        return
    for item in result["questions"]:
        print(f"[{item['status']}] {item['question']}")
        print("   ", item["explanation"])
    print(result["summary"], "Index", result["index"])


if __name__ == "__main__":
    main()
