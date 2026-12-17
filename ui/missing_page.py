"""Missing Evidence page."""
from contextlib import closing
import json

from flask import Response, abort, g, jsonify, redirect, stream_template, request, url_for

from core import missing_experiments as mx
from core.correlation import latest_run_id, list_runs
from core.findings import analyze
from core.missing_context import to_markdown
from core.timeutil import to_bound
from database import db


def _bounds():
    out = {}
    for k in ("start", "end"):
        try:
            out[k] = to_bound(request.values.get(k, "").strip())
        except (ValueError, TypeError):
            out[k] = None
    return out["start"], out["end"]


def _scope():
    start, end = _bounds()
    run_id = request.args.get("run", type=int) if request.args.get("run") is not None else latest_run_id(g.conn, g.inv_id)
    if run_id is not None and not g.conn.execute(
            "SELECT 1 FROM correlation_runs WHERE id=? AND investigation_id=?", (run_id, g.inv_id)).fetchone():
        abort(404)
    gap = min(max(request.args.get("gap", 30, type=int), 5), 10080)
    # Hash re-verification reads every evidence file. It only runs for a scoped request, never for the whole investigation.
    verify = bool(request.args.get("verify")) and bool(start or end)
    # findings.analyze owns the cache lock and bypasses it for hash verification.
    return run_id, start, end, gap, verify


def _analysis(scope=None):
    scope = scope or _scope()
    return dict(analyze(g.conn, g.inv_id, *scope)), scope[0]


def page(db_path):
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    scope = _scope()
    run_id, _, _, gap, verify = scope
    cat = request.args.get("cat") or None

    # Request teardown can close g.conn before the second chunk is read.
    inv_id = g.inv_id

    def report():
        with closing(db.connect(db_path)) as conn:
            a = dict(analyze(conn, inv_id, *scope))
        return a, [x for x in a["gaps"] if not cat or x["category"] == cat]

    # Deliver navigation and the complete filter form before the cache miss.
    # Batch the rest so the server need not write each template token separately.
    parts = stream_template("missing.html", report=report, run_id=run_id, gap=gap, verify=verify,
                            runs=list_runs(g.conn, g.inv_id), cat=cat,
                            experiments=mx.list_experiments(g.conn, g.inv_id))

    def chunks():
        try:
            head = []
            for part in parts:
                head.append(part)
                if 'id="missing-progress"' in part:
                    break
            yield "".join(head)
            yield "".join(parts)
        finally:
            parts.close()

    return Response(chunks(), mimetype="text/html")


def export():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    a, _ = _analysis()
    if request.args.get("fmt") == "md":
        return Response(to_markdown(a), mimetype="text/markdown", headers={"Content-Disposition": "attachment; filename=netcause_missing_evidence.md"})
    a["investigation"], a["experiments"] = g.inv_name, mx.list_experiments(g.conn, g.inv_id)
    return Response(json.dumps(a, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netcause_missing_evidence.json"})


def experiment():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    f = request.form
    try:
        def b(k):
            return to_bound(f.get(k, "").strip()) if f.get(k, "").strip() else None
        params = {"field": (f.get("field") or "").strip(), "event_types": [x.strip() for x in (f.get("etypes") or "").split(",") if x.strip()],
                  "hours": float(f.get("hours") or 0), "fraction": float(f.get("fraction") or 1), "seed": int(f.get("seed") or 1),
                  "win_from": b("win_from"), "win_to": b("win_to")}
        mx.run_experiment(g.conn, g.inv_id, f.get("kind", ""), f.get("source", ""), params, b("scope_start"), b("scope_end"),
                          int(f.get("window") or 300))
    except Exception as exc:
        return redirect(url_for("missing_page", inv=g.inv_name, error=f"Experiment failed: {exc}") + "#experiments")
    return redirect(url_for("missing_page", inv=g.inv_name) + "#experiments")


def experiment_export(xid):
    x = mx.get_experiment(g.conn, xid)
    if not x or x["investigation_id"] != g.inv_id:
        return jsonify(error="no such experiment"), 404
    return Response(json.dumps(x, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=netcause_missing_experiment_{xid}.json"})


def register(app, db_path):
    app.add_url_rule("/missing", "missing_page", lambda: page(db_path))
    app.add_url_rule("/missing/export", "missing_export", export)
    app.add_url_rule("/missing/experiment", "missing_experiment", experiment, methods=["POST"])
    app.add_url_rule("/missing/experiment/<int:xid>/export", "missing_experiment_export", experiment_export)
    conn = db.connect(db_path)
    mx.ensure_tables(conn)
    conn.close()