from datetime import datetime, timedelta, timezone
import json

import pytest

from core import correlation
from core.schema import NormalizedEvent
from tools import session_validation
from tools.reference_audit import audit


@pytest.mark.parametrize("fields", [
    {"flow_tuple": 'TCP "node" \\ endpoint'},
    {"flow_tuple": "\u2603\n\t"},
    {"source_ip": "192.0.2.5", "flow_tuple": "TCP"},
    {"command_session": "4, 5"},
    {},
])
def test_match_storage_preserves_rc14_encoding(fields):
    assert correlation._matched_json(fields) == json.dumps(fields)


def test_masked_reference_cannot_be_scored(tmp_path):
    (tmp_path/"example-conn.log").write_text("#fields\tts\tuid\nXXXXXX.XXX\tmasked\n")
    with pytest.raises(ValueError, match="unmasked numeric timestamps"):
        session_validation.fixtures(tmp_path, "example")


def test_withheld_identifiers_do_not_change_prediction(monkeypatch):
    monkeypatch.setattr(session_validation, "frozen", lambda name: correlation)
    stamp = datetime(2025, 1, 1, tzinfo=timezone.utc)

    def zeek(kind, file, t):
        return NormalizedEvent(stamp+timedelta(seconds=t), "zeek", kind, kind, "withheld", file, 1,
                               source_ip="192.0.2.2", destination_ip="192.0.2.3",
                               extra=dict(src_port=9000, dst_port=80, proto="TCP", duration_s=1))

    start, later = zeek("flow", "conn", 0), zeek("flow", "conn", 5)
    # Distinct line numbers preserve the mapping between events and hidden UIDs.
    later.source_line = 2
    request = zeek("http_request", "http", .5)
    for uid, expected in (("one", 1), ("two", 0)):
        report = session_validation.score_fixture([(start, "one"), (later, "two"), (request, uid)])
        assert report["rc14"]["predicted"] == 0
        assert report["candidate"]["predicted"] == 1
        assert report["candidate"]["hits"] == expected
        assert report["candidate"]["unmatched"] == 1-expected


def test_missed_pair_audit_preserves_reference_and_ties(build_db):
    base = datetime(2025, 1, 1, tzinfo=timezone.utc)
    c, inv = build_db([(base, lane, "record", None, None, {}) for lane in ("web", "web", "dns", "dns")])
    c.executemany("INSERT INTO event_labels VALUES (?,?)", [(1, "a,b"), (2, "a,c"), (3, "a,c"), (4, "a,c")])
    c.commit()
    result = audit(c, correlation.run_correlation(c, inv)["run_id"])
    assert result["expected"] == result["missed"] == result["largest_missed_target"] == 2
    assert result["by_source"] == {"web to dns": 2}
    assert result["missed_label_overlap"]["identical"] == 1
