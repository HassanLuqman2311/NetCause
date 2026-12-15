"""Balanced controls for elapsed-time inference. No clock metadata or fixed cadence."""
import argparse
import json
import random
from datetime import timedelta

from core.schema import NormalizedEvent
from tools.gap_study import evaluate, T


def cases(mode, seed=82083, count=200):
    rng = random.Random(seed)
    for _ in range(count):
        elapsed = 0
        times = []
        for _ in range(32):
            if mode == "continuous":
                gap = rng.expovariate(.15)
            elif mode == "bursts":
                gap = rng.choice([0, 0, .1, .5, 1, 4, 10, 20])
            else:
                gap = rng.choice([.5, 1, 2, 4, 8, 16, 32]) + rng.uniform(-.015, .015)
            elapsed += gap
            times.append(elapsed)
        cut = rng.randint(8, 23)
        jump = rng.uniform(6, 20)
        # Use the same original trace, cut and displacement for both classes.
        for kind in ("clock_step", "order_regression", None):
            rows = []
            for j, t in enumerate(times):
                if (kind == "clock_step" and j >= cut) or (kind == "order_regression" and j == cut):
                    t -= jump
                rows.append(NormalizedEvent(T+timedelta(seconds=t), "audit", "sample",
                                            "synthetic", "synthetic", "example", j+1))
            yield rows, kind, cut+1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=82083)
    args = parser.parse_args()
    for mode in ("mixed", "bursts", "continuous"):
        print(json.dumps(dict(mode=mode, **evaluate(cases(mode, args.seed)))), flush=True)
