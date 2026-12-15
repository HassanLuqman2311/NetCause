import pytest
from tools.compare_baseline import compare


def test_comparison_rejects_different_evidence_and_flags_output_changes():
    before = dict(protocol=1, snapshot="a", scope=[1, 2, 300], results={"a": 1}, seconds={"x": [3, 1, 2]})
    for key in ("snapshot", "scope", "protocol"):
        with pytest.raises(ValueError):
            compare(before, dict(before, **{key: None}))
    after = dict(before, results={"a": 2}, seconds={"x": [1, 0.5, 1]})
    diff = compare(before, after)
    assert diff["changed_results"] == ["a"]
    assert diff["median_seconds"]["x"]["delta"] == -1
