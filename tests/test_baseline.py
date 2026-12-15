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


def test_projection_preserves_unexpected_findings_and_raw_data():
    from tools.compare_baseline import digest, baseline_projection
    zeek = dict(source="zeek", imported=False, note="can record this attribute")
    gaps = [dict(title="Unexpected change", resolvers=[zeek])]
    projected = baseline_projection([], gaps)
    assert projected["recommendations"] == 1 and gaps[0]["resolvers"] == [zeek]
    assert projected["gaps"] == digest([dict(title="Unexpected change", resolvers=[])])
    assert projected["gaps"] != digest([dict(title="Expected", resolvers=[])])


def test_secondary_comparison_between_candidates():
    from tools.compare_baseline import projected
    reference = dict(protocol=1, snapshot="s", scope=[], seconds={},
                     results={"case":{"questions":"new","gaps":"new"}},
                     baseline_projection={"case":{"questions":"old","gaps":"old"}})
    assert not compare(projected(reference), projected(reference))["changed_results"]
    assert reference["results"]["case"]["questions"] == "new"
    assert projected(dict(results={})) == dict(results={})
