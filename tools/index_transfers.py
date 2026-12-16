"""Index DNS and audit activity against an explicitly supplied case inventory."""
import argparse
from contextlib import closing
import json
from pathlib import Path

from core.transfers import build
from database import db


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("case")
    parser.add_argument("inventory", type=Path, help="Case folder or ZIP containing gather/<host>/facts.json")
    args = parser.parse_args()
    with closing(db.connect(args.database.resolve(strict=True))) as c:
        case = c.execute("SELECT id FROM investigations WHERE name=?", (args.case,)).fetchone()
        if not case:
            parser.error("Unknown case")
        print(json.dumps(build(c, case[0], args.inventory.resolve(strict=True))))


if __name__ == "__main__":
    main()
