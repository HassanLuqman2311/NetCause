from datetime import datetime, timedelta, timezone

from tools import case_comparison


def test_paired_study_distinguishes_coverage_from_disagreement(build_db, monkeypatch):
    # A clean export need not contain Git history.
    monkeypatch.setattr(case_comparison, "frozen", lambda name: getattr(case_comparison, name))
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    c, inv = build_db([(base+timedelta(seconds=i), source, "record", ip, None, {})
                       for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.3")
                       for i, source in enumerate(("dns", "apache"))])
    c.executemany("INSERT INTO event_labels VALUES (?,?)", [(1, "x"), (2, "x"), (3, "a"), (4, "b")])
    c.commit()
    result = case_comparison.measure(c, inv, 1)
    for key in ("rc16", "candidate"):
        assert result[key]["unverified"] == 1 and result[key]["both_labelled"] == 2
        assert result[key]["shared_label"] == 1
        assert result["reference"][key]["hits"] == 1
        assert result["reference"][key]["targets_reached"] == result["reference"]["reference_targets"] == 1
        assert result["reference"][key]["exact_link_fraction"] == 1/3
    assert result["added"] == result["removed"] == 0
    assert result["new_pairs"] == dict(agreed=0, disagreed=0, unverified=0)
