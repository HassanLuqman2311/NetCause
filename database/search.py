"""Optional SQLite trigram index. Keep LIKE semantics and ordinary scan fallback."""


def build(conn):
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""CREATE VIRTUAL TABLE IF NOT EXISTS event_search USING fts5(
            description,content='events',content_rowid='id',tokenize='trigram',detail=none)""")
        insert = "INSERT INTO event_search(rowid,description) VALUES(new.id,new.description);"
        delete = """INSERT INTO event_search(event_search,rowid,description)
                    VALUES('delete',old.id,old.description);"""
        for action, body in [("insert", insert), ("delete", delete), ("update", delete + insert)]:
            conn.execute(f"CREATE TRIGGER IF NOT EXISTS search_{action} AFTER {action} ON events BEGIN {body} END")
        conn.execute("INSERT INTO event_search(event_search) VALUES('rebuild')")
        conn.execute("INSERT INTO event_search(event_search,rank) VALUES('integrity-check',1)")
        from database.db import checkpoint
        checkpoint(conn)


def indexed(conn, text):
    return text and len(text) >= 3 and conn.execute(
        "SELECT 1 FROM sqlite_master WHERE name='event_search' AND type='table'").fetchone() is not None
