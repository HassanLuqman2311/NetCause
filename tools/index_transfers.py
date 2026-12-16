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
    parser.add_argument("--web", action="store_true", help="Also index high-volume and server-backed web activity")
    args = parser.parse_args()
    with closing(db.connect(args.database.resolve(strict=True))) as c:
        case = c.execute("SELECT id FROM investigations WHERE name=?", (args.case,)).fetchone()
        if not case:
            parser.error("Unknown case")
        inventory = args.inventory.resolve(strict=True)
        result = build(c, case[0], inventory)
        if args.web:
            from core.web_activity import build as web
            result["web"] = web(c, case[0], inventory)
        print(json.dumps(result))


if __name__ == "__main__":
    main()
