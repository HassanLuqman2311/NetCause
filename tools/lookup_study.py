"""Controlled, offline resolver and web observations. No requests are transmitted."""
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta
import json
from pathlib import Path
import random
import tempfile

from core import correlation
from core.importer import import_evidence_file
from database import db
from tools.paired_benchmark import frozen

CONDITIONS = ("linked", "encoded", "wrong_site", "different_name", "different_answer",
              "unconfirmed", "competing_client", "other_second", "two_requests", "old_assignment")


def generate(folder, repeats, seed):
    from base64 import b64encode
    randomizer = random.Random(seed)
    labels = list(CONDITIONS)*repeats
    randomizer.shuffle(labels)
    paths = [folder/"gather"/f"recorder{i}"/"logs"/"dnsmasq.log" for i in range(2)]
    paths.append(folder/"portal.example-access.log")
    logs = [[], [], []]
    truth = []
    for j, condition in enumerate(labels):
        now = datetime(2022, 3, 1) + timedelta(minutes=10*j, seconds=350)
        name = f"item{randomizer.getrandbits(48):012x}.example"
        value = name if condition != "different_name" else "other."+name
        if condition == "encoded":
            value = b64encode(value.encode()).decode()
        time = now.strftime("%d/%b/%Y:%H:%M:%S")
        web = f'192.0.2.11 - - [{time} +0000] "GET /item?q={value} HTTP/1.1" 200 12 "-" "client"'
        logs[2].append(web)
        access = len(logs[2])
        if condition == "two_requests":
            logs[2].append(web)
        for sensor in (0, 1):
            client = ("192.0.2.42", "192.0.2.53")[sensor]
            pid = randomizer.randrange(100, 9999)
            tick = now + timedelta(seconds=int(sensor and condition == "other_second"))
            def emit(stamp, message):
                logs[sensor].append(f"{stamp:%b %d %H:%M:%S} dnsmasq[{pid}]: {message}")
            if not sensor:
                owner = "192.0.2.41" if condition == "wrong_site" else client
                age = 301 if condition == "old_assignment" else randomizer.randint(1, 299)
                emit(tick-timedelta(seconds=age), f"reply portal.example is {owner}")
                truth.append((condition, len(logs[0])+1, access))
            for kind in randomizer.sample(["A", "AAAA"], 2):
                emit(tick, f"query[{kind}] {name} from {client}")
                emit(tick, f"forwarded {name} to 192.0.2.99")
            if sensor and condition == "competing_client":
                emit(tick, f"query[A] {name} from 192.0.2.71")
            if not sensor or condition != "unconfirmed":
                ip = "192.0.2.66" if sensor and condition == "different_answer" else "192.0.2.65"
                emit(tick, f"reply {name} is {ip}")
    for path, lines in zip(paths, logs):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines)+"\n", encoding="utf-8")
    return paths, truth


def run(repeats=32, seed=16122026):
    with tempfile.TemporaryDirectory() as tmp, closing(db.connect(":memory:")) as c:
        db.init_db(c)
        inv = db.get_or_create_investigation(c, "validation")
        paths, truth = generate(Path(tmp), repeats, seed)
        for path in paths:
            result = import_evidence_file(c, inv, path, "dns" if path.name == "dnsmasq.log" else "apache", 2022)
            if result["status"] != "imported":
                raise ValueError("Failed fixture import")
        runs = [engine.run_correlation(c, inv, fresh=True) for engine in (frozen("correlation"), correlation)]
        # Resolve hidden file and line identities only after both runs.
        lookup = {(path, line): eid for path, line, eid in c.execute(
            "SELECT source_file,source_line,id FROM events")}
        positive, cases = set(), {}
        for condition, q, web in truth:
            pair = (lookup[str(paths[0]), q], lookup[str(paths[2]), web])
            cases[pair] = condition
            if condition in ("linked", "encoded"):
                positive.add(pair)
        report = dict(conditions=Counter(cases.values()), positives=len(positive),
                      controls=len(cases)-len(positive))
        for version, result in zip(("rc26", "candidate"), runs):
            if result["truncated"]:
                raise ValueError("Truncated control study")
            pairs = set(map(tuple, c.execute("SELECT event_a_id,event_b_id FROM relationships WHERE run_id=?",
                                             (result["run_id"],))))
            report[version] = dict(hits=len(pairs & positive), misses=len(positive-pairs),
                                   false_links=len(pairs-positive),
                                   outcomes=Counter(cases.get(p, "other") for p in pairs))
        return report


if __name__ == "__main__":
    print(json.dumps(run()))
