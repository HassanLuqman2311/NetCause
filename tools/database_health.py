"""Offline or online read-only check of an existing NetCause database."""
import argparse
import json
from core.config import DEFAULT_DB_PATH
from database.health import check
from database.migrations import migrate
from database.backups import backup, restore


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=DEFAULT_DB_PATH)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--backup", action="store_true", help="Save a verified snapshot alongside the database")
    actions.add_argument("--restore-to", metavar="NEW_FILE", help="Restore the --db backup to a new location")
    actions.add_argument("--migrate", type=int, metavar="EXPECTED_ORPHANS",
                         help="Back up and upgrade a version-zero database after reviewing the health check")
    args = parser.parse_args()
    if args.migrate is not None:
        print(json.dumps(migrate(args.db, expected_orphans=args.migrate), indent=2))
        return 0
    if args.backup:
        print(backup(args.db))
        return 0
    target = restore(args.db, args.restore_to) if args.restore_to else args.db
    result = check(target)
    print(json.dumps(result, indent=2))
    return 0 if result["active_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
