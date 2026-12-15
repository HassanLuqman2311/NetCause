"""Investigator annotations remain separate from normalized evidence."""
from urllib.parse import parse_qsl
from flask import g, request, abort, render_template, redirect, url_for

from core.correlation import latest_run_id

FIELDS = {"address": "(source_ip=? OR destination_ip=?)", "account": "username=?", "host": "host=?"}


def register(app):
    @app.route("/workspace", methods=["GET", "POST"])
    def workspace():
        c, inv = g.conn, g.inv_id
        if inv is None:
            return redirect(url_for("import_page"))
        c.execute("""CREATE TABLE IF NOT EXISTS workspace(id INTEGER PRIMARY KEY, investigation_id INTEGER NOT NULL
            REFERENCES investigations(id), created TEXT DEFAULT CURRENT_TIMESTAMP, kind TEXT, event_id INTEGER,
            note TEXT, tags TEXT, filters TEXT)""")
        if request.method == "POST":
            kind = request.form.get("kind")
            eid = request.form.get("event_id", type=int)
            if kind not in ("Bookmark", "Note", "Finding", "Filter"):
                abort(400)
            if eid is not None and not c.execute("SELECT 1 FROM events WHERE id=? AND investigation_id=?",
                                                 (eid, inv)).fetchone():
                abort(404)
            if kind == "Bookmark" and not eid:
                abort(400)
            allowed = {"source", "ip", "user", "etype", "q", "start", "end", "linked", "run"}
            filters = {k: v for k, v in parse_qsl(request.form.get("filters", "")) if k in allowed}
            with c:
                c.execute("INSERT INTO workspace(investigation_id,kind,event_id,note,tags,filters) VALUES(?,?,?,?,?,?)",
                          (inv, kind, eid, request.form.get("note","").strip(), request.form.get("tags",""),
                           url_for("events", inv=g.inv_name, **filters) if kind == "Filter" else None))
            return redirect(url_for("workspace", inv=g.inv_name), code=303)
        notes = c.execute("""SELECT w.*,e.id AS available FROM workspace w LEFT JOIN events e
            ON w.event_id=e.id AND e.investigation_id=w.investigation_id WHERE w.investigation_id=?
            ORDER BY w.id DESC LIMIT 200""", (inv,)).fetchall()
        field, value = request.args.get("field","address"), request.args.get("value","").strip()
        stats, rows = None, []
        if value:
            if field not in FIELDS:
                abort(400)
            clause = " FROM events WHERE investigation_id=? AND " + FIELDS[field]
            args = [inv, value] + ([value] if field == "address" else [])
            stats = c.execute("SELECT count(*) AS n,min(timestamp) AS first,max(timestamp) AS last,"
                              "group_concat(distinct source_type) AS sources" + clause, args).fetchone()
            rows = c.execute("SELECT id,timestamp,source_ip,destination_ip,username,description,source_type"
                             + clause + " ORDER BY timestamp,id LIMIT 100", args).fetchall()
        return render_template("workspace.html", notes=notes, fields=FIELDS, field=field, value=value,
                               stats=stats, rows=rows, run=latest_run_id(c, inv))
