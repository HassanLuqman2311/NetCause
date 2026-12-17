"""Controlled concurrent login pairs. Keep reference IDs outside the case."""
from contextlib import closing
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from core.importer import import_evidence_file
from core import correlation
from database import db
from tools.paired_benchmark import frozen


def scenario(c, inv, folder, groups=48, seed=18):
    rng = Random(seed)
    auth, audit, reference = [], [], set()
    for i in range(groups):
        stamp = datetime(2024, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=600*i)
        host = "node-" + str(i % 4)
        order = list(range(5))
        rng.shuffle(order)
        for n in range(5):
            peer = f"192.0.2.{1 if i%2 else n+1}"
            auth.append(f"{stamp:%b %d %H:%M:%S} {host} sshd[{40+n}]: Accepted publickey for shared from {peer} port 2000 ssh2")
        for n in order:
            peer = f"192.0.2.{1 if i%2 else n+1}"
            node = "other" if n == 4 else host
            seconds = stamp.timestamp()+rng.choice([0, 0.5, 1])
            audit.append(f"node={node} type=USER_LOGIN msg=audit({seconds}:{len(audit)+100}): "
                         f"pid={40+n} uid=0 msg='acct=\"shared\" exe=\"/usr/sbin/sshd\" addr={peer} res=success'")
            if n != 4:
                reference.add((i*5+n+1, len(audit)))
    for name, rows in (("auth", auth), ("audit", audit)):
        p = folder/(name+".log")
        p.write_text("\n".join(rows), encoding="ascii")
        if import_evidence_file(c, inv, p, name, 2024)["events"] != len(rows):
            raise ValueError("Incomplete synthetic import")
    return reference


def predict(c, inv, engine, **options):
    run = engine.run_correlation(c, inv, **options)
    return {tuple(r) for r in c.execute("""SELECT a.source_line,b.source_line FROM relationships r
         JOIN events a ON r.event_a_id=a.id JOIN events b ON r.event_b_id=b.id
         WHERE r.run_id=?""", (run["run_id"],))}


def study():
    with TemporaryDirectory() as tmp, closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "control")
        expected = scenario(c, inv, Path(tmp))
        report = {}
        for version, module in (("rc26", frozen("correlation")), ("candidate", correlation)):
            pairs = predict(c, inv, module)
            report[version] = dict(reference=len(expected), predicted=len(pairs), hits=len(pairs & expected),
                                   false_links=len(pairs-expected), missed=len(expected-pairs))
        return report


if __name__ == "__main__":
    print(json.dumps(study()))
