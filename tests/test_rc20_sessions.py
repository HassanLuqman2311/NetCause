from datetime import datetime, timezone

import pytest

from core.sessions import sessions


def ev(kind, ident="0x987", domain="ORG", mode="3"):
    return (datetime(2022, 1, 1, tzinfo=timezone.utc), "evtx", kind, None, "shared",
            {"domain": domain, "logon_type": mode, "session_id": ident})


@pytest.mark.parametrize("fault", ["none", "domain", "type", "host", "unknown", "other", "duplicate"])
def test_tied_boundaries_with_missing_identifier(build_db, fault):
    rows = [ev("login_success"), ev("logout", "0x123" if fault=="other" else None,
                                     "X" if fault=="domain" else "ORG", "2" if fault=="type" else "3")]
    if fault == "duplicate":
        rows += [ev("login_success", "0x123")]
    c, inv = build_db(rows)
    if fault != "unknown":
        c.execute("UPDATE events SET host='A'")
    if fault == "host":
        c.execute("UPDATE events SET host='B' WHERE id=2")
    result, truncated = sessions(c, inv)
    assert not truncated
    assert len(result) == (1 if fault == "none" else len(rows))
    if fault == "none":
        assert "missing ID" in result[0]["state"]


def test_reverse_order_only_on_verified_unique_ties(build_db):
    c, inv = build_db([ev("logout"), ev("login_success"), ev("logout", "0x222")])
    c.execute("UPDATE events SET host='A'")
    groups, limited = sessions(c, inv)
    assert not limited and groups[0]["state"] == "same timestamp"
    assert [e["id"] for e in groups[0]["events"]] == [2,1]
    assert len(sessions(c, inv, 2)[0]) == 2
    c.execute("UPDATE events SET extra_json=json_set(extra_json,'$.session_id','0x987')")
    # With duplicate IDs the first logout cannot be consumed retroactively.
    assert sessions(c, inv)[0][0]["state"] == "missing start"


def test_masked_session_reference_is_external_to_predictions(tmp_path, monkeypatch):
    import json
    from tools import windows_session_study as study

    monkeypatch.setattr(study, "frozen", lambda name: study.sessions)
    path = tmp_path/"boundaries.jsonl"
    events = [dict(Time=1, EventID=code, LogHost=host, UserName="shared",
                   DomainName="Org", LogonType=3, LogonID="0x999")
              for host in ("first", "second") for code in (4624,4634)]
    # Change the hidden answer while keeping all visible fields identical.
    for ident, hits, wrong in [("0x999",2,0), ("0x123",1,1)]:
        events[-1]["LogonID"] = ident
        path.write_text("".join(json.dumps(row)+"\n" for row in events))
        result = study.study(path, limit=4)
        assert result["multi_host_accounts"] == 1
        assert result["masked"]["candidate"]["predicted"] == 2
        assert result["masked"]["candidate"]["hits"] == hits
        assert result["masked"]["candidate"]["wrong"] == wrong
