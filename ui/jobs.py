from io import BytesIO
from uuid import uuid4

from flask import abort, g, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from core.config import PROJECT_ROOT
from core.tasks import ACTIONS
from parsers import PARSERS


def register(app, manager):
    @app.route("/jobs", methods=["GET", "POST"])
    def jobs():
        if g.inv_id is None:
            return redirect(url_for("import_page"))
        if request.method == "POST":
            token = request.form.get("cancel")
            if token:
                if not manager.status(token, g.inv_id, cancel=True):
                    abort(404)
            else:
                action = request.form.get("task")
                source = request.form.get("source") or None
                if action not in ACTIONS or (source and source not in PARSERS):
                    abort(400)
                opts = {}
                if action == "experiment":
                    if not source:
                        abort(400, "Choose a source for this experiment")
                    opts["source"] = source
                if action == "import":
                    upload = request.files.get("file")
                    if not upload or not upload.filename:
                        abort(400, "Choose a file")
                    folder = PROJECT_ROOT / "data" / "uploads" / uuid4().hex
                    folder.mkdir(parents=True)
                    path = folder / (secure_filename(upload.filename) or "evidence")
                    upload.save(path)
                    from core.integrity import sha256_file
                    opts.update(path=str(path), source=source, upload_digest=sha256_file(path))
                try:
                    manager.start(g.inv_id, opts, action)
                except ValueError:
                    return redirect(url_for("jobs", inv=g.inv_name, busy=1))
            return redirect(url_for("jobs", inv=g.inv_name), code=303)
        rows = []
        for row in g.conn.execute("SELECT * FROM job_history WHERE investigation_id=? ORDER BY rowid DESC LIMIT 32",
                                  (g.inv_id,)):
            item = dict(row)
            live = manager.status(row["token"], g.inv_id)
            if live:
                item.update(detail=live["stage"], elapsed=live["elapsed"], state=live["state"],
                            percent=live["percent"], download="pdf" in live)
                if 5 < live["percent"] < 99 and item["task"] == "correlation":
                    item["eta"] = round(live["elapsed"] * (100/live["percent"] - 1))
            rows.append(item)
        return render_template("jobs.html", rows=rows, actions=ACTIONS, sources=sorted(PARSERS),
                               running=any(r["state"] == "running" for r in rows))

    @app.get("/jobs/<token>/pdf")
    def job_pdf(token):
        job = manager.status(token, g.inv_id)
        if not job or "pdf" not in job:
            abort(404)
        return send_file(BytesIO(job["pdf"]), as_attachment=True, download_name="report.pdf")
