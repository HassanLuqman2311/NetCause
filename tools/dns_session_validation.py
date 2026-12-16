"""Check EVE exchange agreement against withheld sensor-local flow IDs."""
import argparse
from collections import Counter
from contextlib import closing
import json
from core.dns_sessions import exchanges
from core.support import inventory
from database.health import read_only


def measure(c, inv):
    totals = Counter()
    for f in inventory(c, inv):
        if f["source_type"] != "suricata":
            continue
        rows, ids = [], {}
        for *fields, raw in c.execute("""SELECT ms,line,kind,name,src,dst,detail
                FROM support_records WHERE file_id=? AND kind IN ('eve_dns_query','eve_dns_answer')
                ORDER BY ms,line""", (f["file_id"],)):
            data = json.loads(raw)
            ids[fields[1]] = data.pop("flow_id", None)
            rows.append((*fields, data))
            if fields[2] == "eve_dns_answer":
                totals["available_answers"] += 1
        for question, answers in exchanges(rows):
            for answer in answers:
                a, b = ids[question[1]], ids[answer[1]]
                totals["checked"] += 1
                if not a or not b:
                    totals["unknown"] += 1
                elif a == b:
                    totals["agree"] += 1
                else:
                    totals["disagree"] += 1
    return totals


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("database")
    p.add_argument("cases", nargs="+")
    args = p.parse_args()
    with closing(read_only(args.database)) as c:
        for name in args.cases:
            inv = c.execute("SELECT id FROM investigations WHERE name=?", (name,)).fetchone()
            if not inv:
                p.error("Missing investigation")
            print(json.dumps({name: measure(c, inv[0])}), flush=True)
