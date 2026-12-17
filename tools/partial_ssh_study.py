"""Known login mappings with incomplete context and competing shared users."""
from contextlib import closing
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from core import correlation
from core.importer import import_evidence_file
from database import db
from tools.paired_benchmark import frozen


def populate(c, inv, root, groups=48, seed=19):
    auth, audit, expected = [], [], set()
    rng = Random(seed)
    for i in range(groups):
        t = datetime(2024, 1, 1, tzinfo=timezone.utc)+timedelta(seconds=600*i)
        order = list(range(6))
        rng.shuffle(order)
        for n in range(6):
            ip = f"192.0.2.{1 if i%2 else n+1}"
            auth.append(f"{t:%b %d %H:%M:%S} node sshd[{41+n}]: Accepted publickey for shared from {ip} port 2000 ssh2")
        for n in order:
            ip = f"192.0.2.{1 if i%2 else n+1}"
            when = t.timestamp()+1
            session = i*10+n+1
            pid = f"pid={41+n} "
            node = "node=node "
            details = f'uid=0 auid=1001 ses={session} msg=\'acct="shared" exe="/usr/sbin/sshd" addr={ip} res=success\''
            if n in (0,1):
                node = ""
            elif n in (2,3,4):
                previous = details if n != 4 else details.replace(f"ses={session}", "ses=9000")
                audit.append(f"{node}type=USER_START msg=audit({when-.1}:{len(audit)+1}): {pid}{previous}")
                pid = ""
            else:
                node = "node=other "
            audit.append(f"{node}type=USER_LOGIN msg=audit({when}:{len(audit)+1}): {pid}{details}")
            if n < 4:
                expected.add((6*i+n+1, len(audit)))
    logs = root/"gather"/"node"/"logs"
    (logs/"audit").mkdir(parents=True)
    for kind, rel, rows in (("auth","auth.log",auth), ("audit","audit/audit.log",audit)):
        p = logs/rel
        p.write_text("\n".join(rows), encoding="ascii")
        if import_evidence_file(c, inv, p, kind, 2024)["events"] != len(rows):
            raise ValueError("Incomplete control import")
    return expected


def score(c, inv, engine, expected):
    run = engine.run_correlation(c, inv)
    pairs = set()
    for left, right in c.execute("""SELECT a.source_line,b.source_line FROM relationships r
            JOIN events a ON a.id=r.event_a_id JOIN events b ON b.id=r.event_b_id
            WHERE r.run_id=? AND a.source_type='auth' AND b.source_type='audit'
            AND a.event_type='login_success' AND b.event_type='login_success'""", (run["run_id"],)):
        pairs.add((left,right))
    return dict(reference=len(expected), predicted=len(pairs), hits=len(expected & pairs),
                missed=len(expected-pairs), false_links=len(pairs-expected),
                other_relationships=run["relationships"]-len(pairs))


if __name__ == "__main__":
    with TemporaryDirectory() as tmp, closing(db.connect(":memory:")) as connection:
        db.init_db(connection)
        case = db.get_or_create_investigation(connection, "incomplete")
        reference = populate(connection, case, Path(tmp))
        print(json.dumps({name:score(connection,case,module,reference) for name,module in
                          (("rc24", frozen("correlation")), ("candidate", correlation))}))
