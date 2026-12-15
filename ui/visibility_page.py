"""Evidence Visibility page."""
import json

from flask import Response, g, jsonify, redirect, render_template, request, url_for

from core import abstraction_experiment as ax
from core import visibility as vz
from core.timeutil import to_bound
from database import db
from core import perf


def _bounds():
    out, bad = {}, []
    for k in ("start", "end"):
        try:
            out[k] = to_bound(request.values.get(k, "").strip())
        except (ValueError, TypeError):
            out[k] = None
            bad.append(k)
    note = ("Could not read the " + " and ".join(bad) + " time, so it was ignored.") if bad else None
    return out["start"], out["end"], note


def _report(start, end, rep):
    return vz.visibility_report(g.conn, g.inv_id, start, end, rep)

def page():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    start, end, note = _bounds()
    rpt = _report(start, end, request.args.get("rep", "all"))
    return render_template("visibility.html", rpt=rpt, experiments=ax.list_experiments(g.conn, g.inv_id),
                           scope_note=note, ATTR_TOTAL=len(vz.ATTRIBUTES))


def export():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    start, end, _ = _bounds()
    rpt = dict(_report(start, end, request.args.get("rep", "all")))
    rpt["investigation"] = g.inv_name
    rpt["experiments"] = ax.list_experiments(g.conn, g.inv_id)
    return Response(json.dumps(rpt, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netcause_visibility.json"})

def experiment():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    start, end, _ = _bounds()
    try:
        ax.run_experiment(g.conn, g.inv_id, start, end, request.form.get("bucket", 60, type=int),
                          request.form.get("window", 300, type=int))
    except Exception as exc:
        return redirect(url_for("visibility_page", inv=g.inv_name, error=f"Experiment failed: {exc}") + "#experiments")
    return redirect(url_for("visibility_page", inv=g.inv_name) + "#experiments")


def experiment_export(xid):
    x = ax.get_experiment(g.conn, xid)
    if not x or x["investigation_id"] != g.inv_id:
        return jsonify(error="no such experiment"), 404
    return Response(json.dumps(x, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=netcause_abstraction_experiment_{xid}.json"})


def register(app, db_path):
    app.add_url_rule("/visibility", "visibility_page", page)
    app.add_url_rule("/visibility/export", "visibility_export", export)
    app.add_url_rule("/visibility/experiment", "visibility_experiment", experiment, methods=["POST"])
    app.add_url_rule("/visibility/experiment/<int:xid>/export", "visibility_experiment_export", experiment_export)
    conn = db.connect(db_path)
    ax.ensure_tables(conn)
    conn.close()