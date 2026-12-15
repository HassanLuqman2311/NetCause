"""Sufficiency page, rebuilt on the Forensic Question Answerability Engine."""
import json

from flask import Response, abort, g, redirect, render_template, request, url_for

from core.correlation import latest_run_id, list_runs
from core.timeutil import to_bound
from core.shared import answerability


def _bounds():
    raw = {k: request.args.get(k, "").strip() for k in ("start", "end")}
    out, bad = {}, []
    for k, v in raw.items():
        try:
            out[k] = to_bound(v)
        except (ValueError, TypeError):
            out[k] = None
            bad.append(k)
    note = None
    if bad:
        note = "Could not read the " + " and ".join(bad) + " time, so it was ignored. Use a form such as 2022-01-18 12:10."
    return out["start"], out["end"], note


def _run_id():
    run_id = request.args.get("run", type=int) if "run" in request.args else latest_run_id(g.conn, g.inv_id)
    if run_id is not None and not g.conn.execute(
            "SELECT 1 FROM correlation_runs WHERE id=? AND investigation_id=?", (run_id, g.inv_id)).fetchone():
        abort(404)
    return run_id


def page():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    run_id = _run_id()
    start, end, note = _bounds()
    res = answerability(g.conn, g.inv_id, run_id, start, end)
    return render_template("sufficiency.html", res=res, run_id=run_id, runs=list_runs(g.conn, g.inv_id),
                           cats=sorted({q["category"] for q in res["questions"]}), scope_note=note)


def export():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    start, end, _ = _bounds()
    res = dict(answerability(g.conn, g.inv_id, _run_id(), start, end))
    res["investigation"] = g.inv_name
    return Response(json.dumps(res, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netcause_answerability.json"})


def register(app):
    app.add_url_rule("/sufficiency", "sufficiency", page)
    app.add_url_rule("/sufficiency/export", endpoint="sufficiency_export", view_func=export)