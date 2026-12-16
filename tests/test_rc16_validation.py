import struct
import zlib

import pytest

from tools import request_study as requests
from tools import sensor_study as hdfs
from tools.lookup_study import generate


def test_hidden_request_keys_and_repeated_accounts():
    def row(src, request, sec):
        context = f"[req-{request*36} {'c'*32} {'d'*32} -]"
        return f"{src}.log 2017-01-01 00:{sec//60:02}:{sec%60:02}.000 10 INFO test {context}"
    events, keys = requests.project([row("api", "a", 1), row("compute", "b", 2),
                                     row("compute", "a", 1), row("compute", "a", 301),
                                     row("compute", "a", 302), "unassigned"])
    assert requests.expected(events, keys) == {(1, 3), (1, 4)}
    assert len({e["username"] for e in events}) == 1
    assert "a"*36 not in repr(events) and "c"*32 not in repr(events)


def test_hdfs_label_ambiguity_and_negative():
    rows = [(1,"node","1",b"a"), (2,"controller","1",b"a"),
            (3,"controller","1",b"b"), (4,"node","1",b"b"), (5,"controller","1",b"b")]
    events, reference = hdfs.project(rows, 0)
    assert reference == {(1, 2)}
    assert hdfs.adjudicate(rows, {(1, 2), (1, 3), (4, 5)}, reference) == dict(
        same_block=1, different_block=1, unresolved=1)
    assert "block" not in repr(events)


def test_stream_preserves_lines_and_rejects_wrong_segments(tmp_path):
    payload = b"x"*200000 + b"\nlast\nincomplete"
    data = bytes(26)+struct.pack("<HH", 0, 0)+zlib.compress(payload, level=0, wbits=-15)
    assert list(hdfs._lines(data, None)) == [b"x"*200000, b"last"]
    part = tmp_path/"part"
    part.write_bytes(b"bad")
    with pytest.raises(ValueError):
        list(hdfs._lines(data, part))
    with pytest.raises(ValueError):
        requests.study(part)


def test_lookup_conditions_hidden_from_matcher(tmp_path):
    paths, truth = generate(tmp_path, 2, 0)
    content = "".join(path.read_text() for path in paths)
    assert len(truth) == 20
    assert all(label not in content for label, *_ in truth)
