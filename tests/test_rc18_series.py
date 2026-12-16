import json

import pytest

from core.correlation import run_correlation
from core.incidents import evaluate
from core.series import sequences
from core.transfers import build
from tests.test_rc17_transfers import make_case


def test_verified_boundaries_and_query_membership(tmp_path, build_db):
    c, inv = build_db([])
    make_case(tmp_path, c, inv, "positive")
    build(c, inv, tmp_path)
    run = run_correlation(c, inv)["run_id"]
    groups = sequences(c, inv, run)
    group, = groups
    assert len(group) == 66 and group == sorted(group)
    assert not sequences(c, inv, run, 0)
    with pytest.raises(ValueError):
        sequences(c, inv+1, run)
    rows = [(eid, stamp, "dns" if kind == "DNS query" else "audit", "dnsteal")
            for _, eid, stamp, kind, _ in group]
    a, b = c.execute("SELECT event_a_id,event_b_id FROM relationships WHERE run_id=?", (run,)).fetchone()
    for label, outcome in (("dnsteal","consistent"), ("other","unverified"), ("dirb","conflicting")):
        rows[0] = (*rows[0][:3], label)
        result = evaluate(rows, [(a,b)], series=groups)
        assert result["reconstruction"][outcome] == 1
        assert result["reconstruction"]["complete"] == (label == "dnsteal")
        assert result["covered_events"] == 2
        assert result["reconstruction"]["accounted"] == (66 if label == "dnsteal" else 2)
    c.execute("UPDATE events SET extra_json=? WHERE id=?", (json.dumps({}), group[2][1]))
    with pytest.raises(ValueError):
        sequences(c, inv, run)
    c.execute("UPDATE transfer_index SET digest='changed'")
    with pytest.raises(ValueError, match="changed"):
        sequences(c, inv, run)
