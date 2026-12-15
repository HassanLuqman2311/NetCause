"""Replay isolated and sustained timestamp changes on copies of real case intervals."""
import argparse
import json
import random
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

from core.schema import NormalizedEvent
from database.health import read_only
from tools.gap_study import evaluate


def blocks(conn, case, seed=173):
    inv = conn.execute("SELECT id FROM investigations WHERE name=?", (case,)).fetchone()
    if inv is None:
        raise ValueError("Unknown investigation")
    samples = defaultdict(list)
    rng = random.Random(seed)
    for fid, source in conn.execute("SELECT id,source_type FROM evidence_files WHERE investigation_id=? ORDER BY id",
                                    (inv[0],)):
        rows = conn.execute("SELECT timestamp FROM events WHERE evidence_file_id=? ORDER BY source_line,id", (fid,))
        while len(group := rows.fetchmany(32)) == 32:
            times = [r[0] for r in group]
            if times == sorted(times) and len(set(times)) >= 4:
                samples[source].append(times)
    for source, population in sorted(samples.items()):
        for sample in rng.sample(population, min(100, len(population))):
            yield source, list(map(datetime.fromisoformat, sample)), rng.choice((8, 30, 120)), rng.randrange(8, 24)


def trials(samples):
    for source, block, shift, point in samples:
        for kind in ("order_regression", "clock_step", None):
            rows = []
            for j, stamp in enumerate(block):
                if (kind == "order_regression" and j == point) or (kind == "clock_step" and j >= point):
                    stamp -= timedelta(seconds=shift)
                rows.append(NormalizedEvent(stamp, source, "sample", "copy", "copy", "example", j+1))
            yield rows, kind, point+1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("case")
    parser.add_argument("--seed", type=int, default=173)
    args = parser.parse_args()
    with closing(read_only(args.database)) as c:
        print(json.dumps(evaluate(trials(blocks(c, args.case, args.seed))), indent=2))
