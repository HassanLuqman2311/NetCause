import json
from core import correlation
from tools.partial_ssh_study import populate, score


def test_derived_ssh_provenance_and_abstention(tmp_path, build_db):
    c, inv = build_db([])
    truth = populate(c,inv,tmp_path,groups=4)
    assert score(c,inv,correlation,truth)["hits"] == 16

    def recovered(**filters):
        rid = correlation.run_correlation(c,inv,**filters)["run_id"]
        return [json.loads(raw)["ssh_login"] for raw, in c.execute("""SELECT matched_json FROM relationships
                WHERE run_id=? AND json_type(matched_json,'$.ssh_login')='object'""", (rid,))]
    proofs = recovered()
    assert len(proofs)==16 and sum("session_start" in p for p in proofs)==8
    assert not recovered(sources=["audit","auth"])
    c.execute("UPDATE events SET source_file=replace(source_file,'gather','moved') WHERE source_type='audit'")
    assert len(recovered())==8
    c.execute("UPDATE events SET extra_json=json_remove(extra_json,'$.audit_serial') WHERE event_type='audit_user_start'")
    assert not recovered()


def test_unset_audit_session_cannot_supply_pid(tmp_path, build_db):
    c, inv = build_db([])
    truth = populate(c, inv, tmp_path, groups=2)
    c.execute("UPDATE events SET extra_json=json_set(extra_json,'$.session_id','4294967295') WHERE source_type='audit'")
    result = score(c, inv, correlation, truth)
    assert result["hits"] == 4 and not result["false_links"]


def test_session_must_be_consecutive_and_fresh(tmp_path, build_db):
    c, inv = build_db([])
    truth = populate(c,inv,tmp_path,groups=3)
    c.execute("UPDATE events SET timestamp='2020-01-01T00:00:00.000+00:00' WHERE event_type='audit_user_start'")
    result = score(c,inv,correlation,truth)
    assert result["hits"] == 6 and not result["false_links"]
