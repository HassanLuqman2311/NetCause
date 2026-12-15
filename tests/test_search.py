from datetime import datetime, timezone
from core.timeline import query_events, count_events
from database.search import build


def test_index_follows_changes(build_db):
    c, inv = build_db([(datetime.now(timezone.utc), "dns", "dns_query", "a", None, {})])
    before = query_events(c, inv, text="DNS")
    build(c)
    assert query_events(c, inv, text="DNS") == before
    assert count_events(c, inv + 1, text="dns") == 0
    c.execute("UPDATE events SET description='other'")
    assert count_events(c, inv, text="dns") == 0
    assert count_events(c, inv, text="the") == 1
    c.execute("DELETE FROM events")
    assert count_events(c, inv, text="other") == 0
    c.close()
