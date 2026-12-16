import json
from flask import abort, request, render_template, g, redirect, url_for
from core.correlation import list_runs, evidence_stamp
from core.reconstruction import chain
from core.research import hypothesis, sweep, conflicts, boundary_warnings
from core.timeutil import to_bound


def register(app):
    @app.get("/incidents")
    def incidents():
        from core.incidents import incident_report

        c, inv = g.conn, g.inv_id
        if inv is None:
            return redirect(url_for("import_page"))
        if not c.in_transaction:
            c.execute("BEGIN")
        runs = list_runs(c, inv)
        rid = request.args.get("run", type=int) or (runs[0]["id"] if runs else None)
        report = error = None
        try:
            from core.series import sequences
            series = sequences(c, inv, rid) if request.args.get("series") == "1" else None
            if series is not None:
                from core.web_activity import membership
                series.extend(membership(c, inv, rid))
            report = incident_report(c, inv, rid, series=series)
        except ValueError as exc:
            error = str(exc)
        if request.args.get("format") == "json":
            return ({"error": error}, 422) if error else report
        return render_template("incidents.html", runs=runs, rid=rid, report=report, error=error)

    @app.route("/research", methods=["GET", "POST"])
    def research():
        c, inv = g.conn, g.inv_id
        if inv is None:
            return redirect(url_for("import_page"))
        c.execute("""CREATE TABLE IF NOT EXISTS hypotheses(id INTEGER PRIMARY KEY, investigation_id INTEGER NOT NULL
            REFERENCES investigations(id), created TEXT DEFAULT CURRENT_TIMESTAMP, result TEXT NOT NULL)""")
        runs = list_runs(c, inv)
        if request.method == "POST":
            required = [k.strip() for k in request.form.get("required", "").split(",") if k.strip()]
            against = request.form.get("against", "").strip() or None
            try:
                trace = chain(c, inv, int(request.form.get("run", "")), request.form.get("seed", type=int))
                result = hypothesis(trace, required, against)
                result.update(title=request.form.get("title", ""), stamp=evidence_stamp(c, inv))
                if request.form.get("sweep"):
                    a, b = (to_bound(request.form.get(k)) for k in ("start", "end"))
                    result["sweep"] = sweep(c, inv, a, b, required, against, request.form.get("simulate") or None)
            except (ValueError, OverflowError) as exc:
                abort(400, str(exc))
            if result["stamp"] != evidence_stamp(c, inv):
                abort(409, "Evidence changed during evaluation")
            with c:
                c.execute("INSERT INTO hypotheses(investigation_id,result) VALUES(?,?)", (inv, json.dumps(result)))
            return redirect(url_for("research", inv=g.inv_name), code=303)
        history = [dict(json.loads(r[1]), created=r[0]) for r in c.execute(
            "SELECT created,result FROM hypotheses WHERE investigation_id=? ORDER BY id DESC LIMIT 20", (inv,))]
        return render_template("research.html", runs=runs, history=history, conflicts=conflicts(c, inv),
                               warnings=boundary_warnings(c, inv, runs[0]["id"] if runs else None),
                               sources=[r[0] for r in c.execute("SELECT DISTINCT source_type FROM evidence_files "
                                                                "WHERE investigation_id=?", (inv,))])
