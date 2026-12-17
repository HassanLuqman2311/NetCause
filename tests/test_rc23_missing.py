import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from core.answerability import Ctx, _prime_field_stats
from core.visibility import load_groups
from database import db


@pytest.mark.parametrize("scope", ["all", "late", "empty"])
def test_combined_report_keeps_file_filters_and_visibility(build_db, scope):
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    c, inv = build_db([(t+timedelta(seconds=i), "apache" if i<3 else "dns",
                        "http_request" if i<3 else "dns_query", "192.0.2.1", None,
                        {"url": "" if i == 0 else None, "port": 0, "domain": "a.example"})
                       for i in range(5)])
    fid = db.register_file(c, inv, "second", "hash2", 10, "mixed")
    c.execute("UPDATE events SET evidence_file_id=? WHERE id IN (2,4,5)", (fid,))
    c.commit()
    start = (t+timedelta(seconds={"all": 0, "late": 2, "empty": 9}[scope])).isoformat(timespec="milliseconds")
    ctx = Ctx(c, inv, None, start)
    ctx.include_visibility = True
    specs = [dict(kind="identifier", fields=["extra.domain", "extra.url", "source_ip", "host"])]
    _prime_field_stats(ctx, specs)
    assert ctx._cache[json.dumps(("file_groups",))] == ctx._file_groups()
    assert sorted(ctx._cache["visibility"], key=lambda g:g["s"]) == sorted(
        load_groups(c, inv, start), key=lambda g:g["s"])
    # Plain SQLite connections use the original SQL grouping path.
    with closing(sqlite3.connect(":memory:")) as plain:
        plain.row_factory = sqlite3.Row
        c.backup(plain)
        reference = Ctx(plain, inv, None, start)
        _prime_field_stats(reference, specs)
        assert ctx._cache["groups"] == reference._cache["groups"]
        for sources, kinds in [(None, None), (["apache"], ["http_request"]), (["dns"], None)]:
            assert ctx.files(sources, kinds) == reference.files(sources, kinds)
