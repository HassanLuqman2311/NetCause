import hashlib
import json
from flask import g, redirect, render_template, request, url_for, Response, abort

from core import cases
from core.timeutil import to_bound


def register(app):
    @app.route("/case", methods=["GET", "POST"])
    def case_page():
        if g.inv_id is None:
            return redirect(url_for("import_page"))
        c, inv = g.conn, g.inv_id
        profile = cases.details(c, inv)
        files = cases.inventory(c, inv)
        if request.method == "POST":
            action = request.form.get("action")
            if action == "manifest":
                payload = json.dumps(dict(case=g.inv_name, files=files), indent=2).encode()
                with c:
                    cases.record(c, inv, "manifest export", sha256=hashlib.sha256(payload).hexdigest())
                return Response(payload, mimetype="application/json",
                                headers={"Content-Disposition": "attachment; filename=manifest.json"})
            with c:
                if action == "acquisition":
                    fid = request.form.get("file", type=int)
                    source = request.form.get("source", "").strip()
                    if not source or not any(f["id"] == fid for f in files):
                        abort(400)
                    cases.record(c, inv, "reported acquisition", file=fid, source=source,
                                 acquired=request.form.get("date") or "Unknown")
                elif action == "profile":
                    fields = ("title", "investigator", "description", "start", "end", "objectives", "status", "notes")
                    data = {key: request.form.get(key, "").strip() for key in fields}
                    try:
                        a, b = to_bound(data["start"]), to_bound(data["end"])
                    except (ValueError, OverflowError):
                        abort(400)
                    if a and b and a > b:
                        abort(400, "Invalid incident range")
                    c.execute("INSERT OR REPLACE INTO case_details VALUES(?,?)", (inv, json.dumps(data)))
                    cases.record(c, inv, "case updated", details=data)
                else:
                    abort(400)
            return redirect(url_for("case_page", inv=g.inv_name), code=303)
        history = c.execute("SELECT * FROM custody WHERE investigation_id=? ORDER BY id DESC", (inv,))
        created = c.execute("SELECT created_at FROM investigations WHERE id=?", (inv,)).fetchone()[0]
        return render_template("case.html", profile=profile, files=files, history=history, created=created)
