from flask import Flask, g

from core.shared import evidence_context
from core.visibility import load_groups
from tests.test_analysis_pages import SAMPLE
from ui import missing_page


def test_combined_visibility_and_field_counts(build_db):
    c, inv = build_db(SAMPLE)
    ctx = evidence_context(c, inv, visibility=True)
    assert sorted(ctx._cache["visibility"], key=lambda row: row["s"]) == sorted(
        load_groups(c, inv), key=lambda row: row["s"])
    assert ctx.field_stats("extra.url")["apache"]["p"] == 1


def test_filters_are_available_before_analysis(build_db, monkeypatch):
    c, inv = build_db(SAMPLE)
    app = Flask(__name__)
    calls = []
    def stream(*args, **kwargs):
        yield '<form></form><p id="missing-progress">Checking</p>'
        kwargs["report"]()
        yield "done"
    monkeypatch.setattr(missing_page, "stream_template", stream)
    monkeypatch.setattr(missing_page.mx, "list_experiments", lambda *args: [])
    monkeypatch.setattr(missing_page, "analyze", lambda *args: calls.append(args) or {"gaps":[]})
    with app.test_request_context("/missing"):
        g.conn, g.inv_id = c, inv
        path = c.execute('PRAGMA database_list').fetchone()[2]
        chunks = iter(missing_page.page(path).response)
        assert "<form>" in next(chunks) and not calls
        assert next(chunks) == "done" and len(calls) == 1
