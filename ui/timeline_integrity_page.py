"""Upgraded Timeline page and the Timeline Integrity page. register() installs both."""
import json

from flask import g, jsonify, redirect, render_template, request, url_for

from core import perf, timeintegrity as ti
from core.correlation import latest_run_id, list_runs as list_corr_runs
from core.partial_order import build, render_svg
from core.time_experiments import run_experiment
from core.timeline import (EVENT_COLS, _where, activity_buckets, annotate_order, attach_links, get_event,
                           get_event_links, previous_event_gap, timezone_note)
from core.timeutil import to_bound
from database import db


def _csv(key):
    raw = ",".join(request.args.getlist(key))
    return [x.strip() for x in raw.split(",") if x.strip()] or None


def _bound(v):
    try:
        return to_bound(v)
    except (ValueError, TypeError):
        return None


def _args():
    a = request.args.to_dict(flat=False)
    a.pop("reused", None)
    a.pop("truncated", None)
    a["inv"] = [g.inv_name]
    return a


def _sources():
    return [r[0] for r in g.conn.execute(
        "SELECT source_type FROM events WHERE investigation_id = ? GROUP BY source_type ORDER BY COUNT(*) DESC", (g.inv_id,))]


def timeline_view():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    ti.ensure_tables(g.conn)
    f = dict(ips=_csv("ip"), usernames=_csv("user"), sources=_csv("source"), event_types=_csv("etype"),
             start=_bound(request.args.get("start")), end=_bound(request.args.get("end")),
             text=request.args.get("q", "").strip() or None)
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if request.args.get("linked") and run_id:
        f["linked_run"] = run_id
    iruns = ti.list_runs(g.conn, g.inv_id)
    irun = request.args.get("irun", type=int) if request.args.get("irun") is not None else (iruns[0]["id"] if iruns else None)
    run = ti.get_run(g.conn, irun) if irun else None
    untrusted = set(run["params"].get("untrusted_sources", [])) if run else set()
    if request.args.get("oo"):
        pool = f["sources"] or sorted(untrusted)
        f["sources"] = [s for s in pool if s in untrusted] or ["__none__"]
    where, params = _where(g.inv_id, **f)
    if request.args.get("tzu"):
        where += " AND tz_assumed = 1"
    akind = request.args.get("akind") or None
    if irun and (request.args.get("anom") or akind):
        k = " AND kind = ?" if akind else ""
        kp = [irun] + ([akind] if akind else [])
        where += (" AND (id IN (SELECT event_id FROM temporal_anomalies WHERE run_id = ? AND event_id IS NOT NULL" + k + ")"
                  " OR id IN (SELECT event2_id FROM temporal_anomalies WHERE run_id = ? AND event2_id IS NOT NULL" + k + "))")
        params = params + kp + kp
    page, size = max(request.args.get("page", 1, type=int), 1), 200
    total = g.conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]
    rows = [dict(r) for r in g.conn.execute(
        f"SELECT {EVENT_COLS}, evidence_file_id FROM events WHERE {where} ORDER BY timestamp, id LIMIT ? OFFSET ?",
        params + [size, (page - 1) * size])]
    attach_links(g.conn, rows, run_id)
    ti.annotate_events(g.conn, rows, irun)
    if not irun:
        annotate_order(g.conn, rows)
    chart = activity_buckets(g.conn, g.inv_id, scale=request.args.get("scale", "linear"),
                             **{k: v for k, v in f.items() if k != "linked_run"})
    base = _args()
    base["page"] = ["1"]
    if chart:
        for b in chart["bars"]:
            b["url"] = url_for("timeline", **dict(base, start=[b["start"]], end=[b["end"]]))
    kinds = list(ti.KIND_INFO)
    present = [k for k in kinds if any(fl["kind"] == k for e in rows for fl in e["t_flags"])]
    po = svg = None
    if request.args.get("po") and rows:
        evs = [{"id": r["id"], "source_type": r["source_type"], "host": r["host"], "file": r["evidence_file_id"],
                "line": r["source_line"], "ts": ti.epoch(r["timestamp"]), "tz_assumed": r["tz_assumed"],
                "untrusted": r["ordering_only"],
                "label": r["timestamp"][:19].replace("T", " ") + " " + r["description"][:50]} for r in rows]
        tol = run["params"]["cross_tolerance_s"] if run else ti.DEFAULTS["cross_tolerance_s"]
        po = build(evs, tol=tol, file_reliable=ti.file_reliability(run), max_events=200)
        svg = render_svg(po, href=lambda i: url_for("event_detail", event_id=i, inv=g.inv_name))
    summary = perf.summary(g.conn, g.inv_id)
    return render_template(
        "timeline.html", events=rows, total=total, page=page, size=size, pages=max(1, -(-total // size)), args=_args(),
        run_id=run_id, runs=list_corr_runs(g.conn, g.inv_id), iruns=iruns, irun=irun, chart=chart, kind_info=ti.KIND_INFO,
        akinds=sorted(run["summary"]["counts"]) if run else [], present=present, po=po, svg=svg,
        sources=[r["source"] for r in summary["sources"]], sel_sources=_csv("source") or [],
        etypes=summary["event_types"],
        tz_count=sum(1 for e in rows if e["tz_assumed"]), flagged=sum(1 for e in rows if e["t_flags"] or e.get("order_anomaly")),
        note=timezone_note(rows))


def integrity_page():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    ti.ensure_tables(g.conn)
    iruns = ti.list_runs(g.conn, g.inv_id)
    irun = request.args.get("irun", type=int) or (iruns[0]["id"] if iruns else None)
    run = ti.get_run(g.conn, irun) if irun else None
    anomalies, total, offsets = [], 0, []
    page = max(request.args.get("page", 1, type=int), 1)
    if run:
        anomalies, total = ti.fetch_anomalies(g.conn, run["id"], request.args.get("kind") or None,
                                              request.args.get("asrc") or None, request.args.get("severity") or None,
                                              100, (page - 1) * 100)
        offsets = ti.run_offsets(g.conn, run["id"])
    po = svg = None
    po_untrusted = set(request.args.getlist("po_untrusted")) if request.args.get("po") else \
        (set(run["params"]["untrusted_sources"]) if run else set())
    tol = run["params"]["cross_tolerance_s"] if run else ti.DEFAULTS["cross_tolerance_s"]
    if request.args.get("po"):
        limit = min(max(request.args.get("po_limit", 150, type=int), 2), 400)
        evs = ti.po_events(g.conn, g.inv_id, _bound(request.args.get("po_start")), _bound(request.args.get("po_end")), limit)
        for e in evs:
            e["untrusted"] = e["source_type"] in po_untrusted
        shifts = {(o["source_type"], o["host"]): o["offset_seconds"] for o in offsets
                  if request.args.get("po_est") and o["status"] == "accepted" and o["significant"]}
        po = build(evs, tol=tol, file_reliable=ti.file_reliability(run), shifts=shifts, max_events=limit)
        svg = render_svg(po, href=lambda i: url_for("event_detail", event_id=i, inv=g.inv_name))

    def bound_text(t):
        from datetime import datetime, timezone
        return "no bound" if t is None else datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return render_template("integrity.html", run=run, iruns=iruns, anomalies=anomalies, total=total, page=page,
                           offsets=offsets, po=po, svg=svg, po_untrusted=po_untrusted, tol=tol, sources=_sources(),
                           kind_info=ti.KIND_INFO, conditions=ti.ANCHOR_CONDITIONS, d=ti.DEFAULTS,
                           experiments=ti.list_experiments(g.conn, g.inv_id), bound_text=bound_text)


def integrity_run():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    f = request.form
    params = {k: f.get(k) for k in ("order_tolerance_s", "cadence_check", "irregular_check", "gap_check", "sparse_check", "elapsed_check", "spacing_check", "bridge_check", "gap_minutes", "cross_tolerance_s", "anchor_min_pairs",
                                    "verify_sample")}
    params["untrusted_sources"] = f.getlist("untrusted_sources")
    try:
        res = ti.run_analysis(g.conn, g.inv_id, _bound(f.get("start")), _bound(f.get("end")), params)
    except Exception as exc:
        return redirect(url_for("integrity_page", inv=g.inv_name, error=f"Analysis failed: {exc}"))
    return redirect(url_for("integrity_page", inv=g.inv_name, irun=res["run_id"]))


def integrity_experiment():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    f = request.form
    try:
        run_experiment(g.conn, g.inv_id, f.get("kind", "offset"), f.get("source", ""), (f.get("host") or "").strip() or None,
                       float(f.get("seconds") or 0), float(f.get("fraction") or 0), int(f.get("seed") or 1),
                       _bound(f.get("start")), _bound(f.get("end")))
    except Exception as exc:
        return redirect(url_for("integrity_page", inv=g.inv_name, error=f"Experiment failed: {exc}"))
    return redirect(url_for("integrity_page", inv=g.inv_name) + "#experiments")


def integrity_export():
    from flask import Response
    run = ti.get_run(g.conn, request.args.get("irun", type=int) or 0)
    if not run:
        return jsonify(error="no such run"), 404
    anomalies, _ = ti.fetch_anomalies(g.conn, run["id"], limit=100000)
    run["anomalies"], run["offsets"] = anomalies, ti.run_offsets(g.conn, run["id"])
    return Response(json.dumps(run, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=netcause_time_integrity.json"})


def api_time_event(event_id):
    ev = get_event(g.conn, event_id)
    if not ev or ev["investigation_id"] != g.inv_id:
        return jsonify(error="event not found"), 404
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, ev["investigation_id"])
    irun = request.args.get("irun", type=int)
    t = ti.event_temporal(g.conn, ev, irun)
    t["order_gap"] = previous_event_gap(g.conn, event_id)
    return jsonify(event=ev, links=get_event_links(g.conn, event_id, run_id, limit=30), temporal=t)


def register(app, db_path):
    app.add_url_rule("/timeline", "timeline", timeline_view)
    app.add_url_rule("/integrity", "integrity_page", integrity_page)
    app.add_url_rule("/integrity/run", "integrity_run", integrity_run, methods=["POST"])
    app.add_url_rule("/integrity/experiment", "integrity_experiment", integrity_experiment, methods=["POST"])
    app.add_url_rule("/integrity/export", "integrity_export", integrity_export)
    app.add_url_rule("/api/time/event/<int:event_id>", "api_time_event", api_time_event)
    conn = db.connect(db_path)
    ti.ensure_tables(conn)
    conn.close()
