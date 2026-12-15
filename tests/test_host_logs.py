import pytest

from core.importer import import_evidence_file
from database import db
from parsers import detect_source_type
from parsers.host_logs import EvtxParser, AuditParser


def test_evtx():
    xml = """<Event xmlns="urn:events"><System>
    <Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID>
    <TimeCreated SystemTime="2025-01-01T02:00:00+02:00"/><Computer>host</Computer></System>
    <EventData><Data Name="TargetUserName">test</Data><Data Name="TargetLogonId">0x1</Data>
    <Data Name="IpAddress">::ffff:192.0.2.1</Data></EventData></Event>"""
    parse = EvtxParser().parse_line
    e = parse(xml, "example", 2)
    assert (e.username, e.host, e.source_ip, e.timestamp.hour) == ("test", "host", "192.0.2.1", 0)
    assert e.event_type == "login_success" and e.extra["session_id"] == "0x1"
    assert parse(xml.replace("Security", "Other"), "example", 2).event_type == "windows_4624"
    assert parse(xml.replace("+02:00", ""), "example", 2) is None


def test_host_import(tmp_path):
    path = tmp_path / "events"
    line = """node=h type=USER_LOGIN msg=audit(1700000000.001:1): ses=12 msg='acct="user" addr=192.0.2.3 res=success'"""
    path.write_text(line + "\n")
    assert detect_source_type(path) == "audit"
    e = AuditParser().parse_line(line, str(path), 1)
    assert (e.username, e.extra["session_id"], e.source_ip) == ("user", "12", "192.0.2.3")
    c = db.connect(":memory:")
    db.init_db(c)
    i = db.get_or_create_investigation(c, "test")
    assert import_evidence_file(c, i, path)["events"] == 1
    with pytest.raises(ValueError):
        list(EvtxParser().parse_file(path))
    path.write_bytes(b"ElfFile\x00")
    assert detect_source_type(path) == "evtx"


@pytest.mark.parametrize("dirty,valid,first,expected", [(True,True,2,2), (False,True,2,1),
                                                    (True,False,2,1), (True,True,3,1)])
def test_evtx_header_extension(dirty, valid, first, expected):
    from unittest.mock import Mock
    from parsers.host_logs import _evtx_records
    log = Mock()
    head = log.get_file_header()
    head.is_dirty.return_value = dirty
    head.verify.return_value = True
    head.oldest_chunk.return_value = head.current_chunk_number.return_value = 0
    head.chunk_count.return_value = 1
    original, extra = Mock(), Mock()
    original.record_num.return_value = 1
    extra.record_num.return_value = first
    extra.verify.return_value = True
    log.records.return_value = [original]
    chunk = Mock()
    chunk.check_magic.return_value = True
    chunk.next_record_offset.return_value = 2048
    chunk.verify.return_value = valid
    chunk.log_first_record_number.return_value = chunk.log_last_record_number.return_value = first
    chunk.records.return_value = [extra]
    head.chunks.return_value = [Mock(),chunk]
    assert list(_evtx_records(log)) == [(original,False),(extra,True)][:expected]
