"""NetCause dashboard (Flask).

Run:      python app.py
Open:     http://127.0.0.1:5000
Other DB: $env:NETCAUSE_DB="netcause_demo.db"; python app.py
"""
import json
from io import BytesIO
from uuid import uuid4
from core import perf
from core.support import file_totals

from flask import Flask, abort, g, jsonify, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from core.config import database_path, SCOPE_LIMIT, UPLOAD_MB, DEFAULT_SYSLOG_YEAR, PROJECT_ROOT
from core.correlation import latest_run_id, list_runs, DEFAULT_RULES, validate_rules
from core.correlation_jobs import CorrelationJobs
from core.graph_builder import build_graph
from core.importer import import_evidence_file
from core.timeline import count_events, get_event, get_event_links, previous_event_gap, query_events
from core.timeutil import to_bound
from database import db
from parsers import PARSERS
from reports.report_generator import build_report, write_pdf
from ui.graph_view import render_graph_html
from ui.health_page import register as register_health
from core.shared import answerability as shared_answerability


DB_PATH = database_path()
MAX_SCOPE_WITHOUT_DATES = SCOPE_LIMIT

app = Flask(__name__, template_folder=str(PROJECT_ROOT / "templates"))
app.config["MAX_CONTENT_LENGTH"] = UPLOAD_MB * 1024 * 1024

_c = db.connect(DB_PATH)
db.init_db(_c)
_c.close()
correlations = CorrelationJobs(DB_PATH, MAX_SCOPE_WITHOUT_DATES, recover=False)

CAT_NOTES = {
    "direct_identifier": "A shared identifier, such as a VPN tunnel address, links the records.",
    "multi_field": "More than one attribute matches, for example IP and account.",
    "single_field": "One attribute matches, usually an IP address.",
    "temporal_association": "Timing only. No shared identifier, so the events may be unrelated.",
}

FORMAT_HELP = {
    "pcap": "PCAP or PCAPNG. Flow, UDP DNS, plaintext HTTP headers and TLS hello metadata.",
    "evtx": "Windows EVTX binary. Records contain rendered XML and original event record IDs.",
    "audit": "Linux audit records with type and msg=audit(epoch:serial).",
    "zeek": "Zeek JSON Lines for connection, DNS and HTTP logs.",
    "apache": "Apache or Nginx access log, common or combined format, optional virtual-host prefix.",
    "auth": "Linux auth.log (sshd, sudo, su and session records). Logstash JSON wrappers are accepted.",
    "dns": "dnsmasq and BIND query logs.",
    "vpn": "OpenVPN server logs.",
    "suricata": "Suricata EVE JSON. Alerts and flow summaries. Choose this source manually, because the first lines are usually statistics.",
    "firewall": "iptables or UFW kernel log lines that contain SRC= and DST=.",
}

REPORT_SECTIONS = [("case", "Case, custody and research history"), ("inventory", "Evidence inventory and hashes"), ("relationships", "Relationships"),
                   ("timeline", "Timeline of linked events"), ("answerability", "Answerability"),
                   ("missing", "Missing evidence")]

# ---------------------------------------------------------------- request setup

@app.errorhandler(500)
def server_error(error):
    message = "Operation failed. Check the server log."
    if request.path.startswith("/api/"):
        return jsonify(error=message), 500
    return message, 500


@app.before_request
def load_context():
    if request.endpoint == "static":
        return
    g.conn = db.connect(DB_PATH)
    g.invs = g.conn.execute("SELECT id, name FROM investigations ORDER BY id").fetchall()
    wanted = request.values.get("inv")
    chosen = next((r for r in g.invs if r["name"] == wanted), None)
    creating = (request.method == "POST" and request.endpoint in {"api_import", "import_page"}
                and wanted == request.form.get("inv_name", "").strip())
    if wanted and chosen is None and not creating:
        abort(404)
    if chosen is None and g.invs:
        chosen = g.invs[0]
    g.inv_id = chosen["id"] if chosen else None
    g.inv_name = chosen["name"] if chosen else None
    # Check the parent record before any view uses a run ID, including exports.
    for arg, table in (("run", "correlation_runs"), ("irun", "integrity_runs")):
        if request.args.get(arg):
            rid = request.args.get(arg, type=int)
            if not g.conn.execute(f"SELECT 1 FROM {table} WHERE id=? AND investigation_id=?",
                                  (rid, g.inv_id)).fetchone():
                abort(404)


@app.teardown_appcontext
def close_conn(exc):
    conn = g.pop("conn", None)
    if conn:
        conn.close()


@app.context_processor
def inject():
    ctx = {"inv": getattr(g, "inv_name", None), "invs": getattr(g, "invs", []),
           "inv_id": getattr(g, "inv_id", None), "ctx_run": None, "ctx_sources": []}
    if ctx["inv_id"] is not None and getattr(g, "conn", None) is not None:
        ctx["ctx_run"] = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
        ctx["ctx_sources"] = [r["source_type"] for r in g.conn.execute(
            "SELECT DISTINCT source_type FROM evidence_files WHERE investigation_id = ? ORDER BY source_type",
            (g.inv_id,))]
        if "openstack" in ctx["ctx_sources"]:
            ctx["ctx_sources"].remove("openstack")
            ctx["ctx_sources"].extend(r[0] for r in g.conn.execute(
                "SELECT DISTINCT source_type FROM events WHERE investigation_id=? "
                "AND source_type IN ('nova-api','nova-compute')", (g.inv_id,)))
    return ctx


# ---------------------------------------------------------------- helpers

def need_inv():
    return redirect(url_for("import_page")) if g.inv_id is None else None


def bound(value):
    try:
        return to_bound(value)
    except (ValueError, TypeError):
        return None


def csv(key):
    raw = ",".join(request.args.getlist(key))
    return [x.strip() for x in raw.split(",") if x.strip()] or None


def filters_from_request():
    return dict(ips=csv("ip"), usernames=csv("user"), sources=csv("source"), event_types=csv("etype"),
                start=bound(request.args.get("start")), end=bound(request.args.get("end")),
                text=request.args.get("q", "").strip() or None)


def source_names():
    return [s["source"] for s in perf.summary(g.conn, g.inv_id)["sources"]]


def event_type_names():
    return perf.summary(g.conn, g.inv_id)["event_types"]

def page_args():
    a = request.args.to_dict(flat=False)
    a["inv"] = [g.inv_name]
    return a


def report_selection():
    if request.args.get("cfg"):
        return [k for k, _ in REPORT_SECTIONS if k in request.args.getlist("sec")]
    return [k for k, _ in REPORT_SECTIONS if k != "case"]


def make_report(sel):
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    start, end = to_bound(request.args.get("start")), to_bound(request.args.get("end"))
    if start and end and start > end:
        raise ValueError("Report start must be before or equal to end.")
    import copy
    report = copy.deepcopy(build_report(g.conn, g.inv_id, g.inv_name, run_id, start, end, verify_hashes=bool(request.args.get("verify"))))
    report["include"] = list(sel)
    if "inventory" not in sel:
        report["evidence_files"] = []
    if "relationships" not in sel:
        report["top_relationships"] = []
        report["hub_events"] = []
        report["basis_counts"] = {}
    if "timeline" not in sel:
        report["timeline"] = []
        report["ordering"] = {}
        report["timeline_timestamps"] = {}
    if "answerability" not in sel:
        report["sufficiency"] = []
        report["answerability"]["questions"] = []
    if "missing" not in sel:
        report["missing"] = []
        report["missing_lines"] = []
    report["missing_evidence"] = report["missing_lines"] if "missing" in sel else []
    from core.config import VERSION
    from core.reconstruction import describe
    from core.cases import details
    report["version"] = VERSION
    if run_id and "relationships" in sel:
        report["run_details"] = describe(g.conn, g.inv_id, run_id)
    if "case" in sel:
        report["case"] = details(g.conn, g.inv_id)
        for table in ("custody", "workspace", "hypotheses", "time_experiments",
                      "visibility_experiments", "missing_experiments"):
            if g.conn.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone():
                report[table] = [dict(r) for r in g.conn.execute(
                    f"SELECT * FROM {table} WHERE investigation_id=? ORDER BY id DESC LIMIT 100", (g.inv_id,))]
    return report, run_id


# ---------------------------------------------------------------- routes

@app.route("/support")
def support_page():
    from core.support import display_time, inventory
    if (r := need_inv()):
        return r
    files = inventory(g.conn, g.inv_id)
    for f in files:
        f["counts"] = json.loads(f["counts"])
        f["total"] = sum(f["counts"].values())
    fid = request.args.get("file", type=int)
    selected = next((f for f in files if f["file_id"] == fid), None)
    if fid is not None and not selected:
        abort(404)
    rows = []
    kind = request.args.get("kind", "")
    name = request.args.get("name", "").strip().lower().rstrip(".")
    if selected:
        sql = """SELECT * FROM support_records WHERE file_id=? AND (ms,line)>(?,?)"""
        params = [fid, request.args.get("ms", -62135596800000, type=int), request.args.get("line", 0, type=int)]
        if any(abs(x) >= 2**63 for x in params):
            abort(400)
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        if name:
            sql += " AND name=?"
            params.append(name)
        rows = [dict(row, time=display_time(row["ms"])) for row in g.conn.execute(
            sql + " ORDER BY ms,line LIMIT 101", params)]
    return render_template("support.html", files=files, selected=selected, rows=rows[:100],
                           more=len(rows)>100, kind=kind, name=name, inv=g.inv_name)


@app.route("/")
def overview():
    if (r := need_inv()):
        return r
    sm = perf.summary(g.conn, g.inv_id)
    files = db.list_evidence_files(g.conn, g.inv_id)
    supporting = file_totals(g.conn, g.inv_id)
    cov = sm["sources"]
    stats = {"n": sm["total"], "first": sm["first"], "last": sm["last"]}

    buckets = [(h, n) for h, n in sm["hours"]]
    unit = "hour"
    if len(buckets) > 300:
        daily = {}
        for h, n in buckets:
            daily[h[:10]] = daily.get(h[:10], 0) + n
        buckets, unit = sorted(daily.items()), "day"
    hmax = max([n for _, n in buckets], default=1)
    hours = [dict(label=h.replace("T", " ") + (":00" if unit == "hour" else ""), n=n,
                  pct=max(2, round(n / hmax * 100))) for h, n in buckets]

    run_id = latest_run_id(g.conn, g.inv_id)
    rel_cats = {}
    if run_id:
        rel_cats = {r["category"]: r["n"] for r in g.conn.execute(
            "SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? GROUP BY category", (run_id,))}

    res = shared_answerability(g.conn, g.inv_id, run_id, None, None)

    return render_template(
        "overview.html", default_rules=DEFAULT_RULES, active_job=correlations.active(g.inv_id), stats=stats, cov=cov, maxn=max([c["events"] for c in cov] or [1]),
        files=files, runs=list_runs(g.conn, g.inv_id), hours=hours, unit=unit, run_id=run_id,
        rel_cats=rel_cats, rel_total=sum(rel_cats.values()), cat_notes=CAT_NOTES,
        items=res["questions"], summary=res["summary"],
        supporting=supporting, supplemental=sum(supporting.values()),
        unrecognized=sum(f["lines_unrecognized"] for f in files)-sum(supporting.values()))

@app.route("/events")
def events():
    if (r := need_inv()):
        return r
    page = max(request.args.get("page", 1, type=int), 1)
    size = request.args.get("size", 50, type=int)
    size = size if size in (25, 50, 100, 200) else 50
    f = filters_from_request()
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if request.args.get("linked") and run_id:
        f["linked_run"] = run_id
    total = count_events(g.conn, g.inv_id, **f)
    rows = query_events(g.conn, g.inv_id, limit=size, offset=(page - 1) * size, **f)
    return render_template("events.html", events=rows, total=total, page=page, size=size,
                           pages=max(1, -(-total // size)), args=page_args(), sources=source_names(),
                           sel_sources=csv("source") or [], etypes=event_type_names(), run_id=run_id,
                           runs=list_runs(g.conn, g.inv_id))


@app.route("/event/<int:event_id>")
def event_detail(event_id):
    ev = get_event(g.conn, event_id)
    if not ev or ev["investigation_id"] != g.inv_id:
        abort(404)
    run_id = request.args.get("run", type=int) or (latest_run_id(g.conn, g.inv_id) if g.inv_id else None)
    extra_text = json.dumps(ev["extra"], indent=2) if ev["extra"] else ""
    return render_template("event.html", ev=ev, extra_text=extra_text, run_id=run_id,
                           links=get_event_links(g.conn, event_id, run_id))


@app.route("/api/event/<int:event_id>")
def api_event(event_id):
    ev = get_event(g.conn, event_id)
    if not ev or ev["investigation_id"] != g.inv_id:
        return jsonify(error="event not found"), 404
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, ev["investigation_id"])
    return jsonify(event=ev, links=get_event_links(g.conn, event_id, run_id, limit=30),
                   order_gap=previous_event_gap(g.conn, event_id), run=run_id)


@app.route("/graph")
def graph():
    if (r := need_inv()):
        return r
    runs = list_runs(g.conn, g.inv_id)
    if request.args.get("view") == "lanes" and runs:
        run = request.args.get("run", type=int) or runs[0]["id"]
        focus = request.args.get("focus", type=int)
        data = build_graph(g.conn, g.inv_id, run, min_score=request.args.get("min_score",0,type=int),
                           ip=request.args.get("ip") or None, focus=focus,
                           max_relationships=min(400, max(1, request.args.get("max",150,type=int))))
        events = sorted([n["details"] for n in data["nodes"] if n["kind"] == "event"],
                        key=lambda e: (e["timestamp_utc"], e["event_id"]))
        for event in events:
            event.pop("raw_evidence", None)
        return render_template("lanes.html", events=events, links=[e for e in data["edges"]
                               if e["kind"] == "correlation"], focus=focus, run=run, runs=runs)
    return render_template("graph.html", runs=runs, args=request.args.to_dict())


@app.route("/graph/frame")
def graph_frame():
    run_id = request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if not run_id:
        return "No correlation run yet."
    data = build_graph(g.conn, g.inv_id, run_id, min_score=request.args.get("min_score", 0, type=int),
                       ip=request.args.get("ip") or None,
                       max_relationships=min(1000, max(1, request.args.get("max", 150, type=int))))
    return render_graph_html(data, f"Run {run_id}", {"inv": g.inv_name, "run": run_id})


@app.route("/correlate", methods=["POST"])
def correlate_route():
    if (r := need_inv()):
        return r
    if request.form.get("inv") != g.inv_name:
        abort(400)
    try:
        start, end = (to_bound(request.form.get(k)) for k in ("start", "end"))
    except (ValueError, OverflowError):
        return redirect(url_for("overview", inv=g.inv_name, error="Enter valid start and end times in UTC."))
    if start and end and start > end:
        return redirect(url_for("overview", inv=g.inv_name, error="Start must be before or equal to end."))
    window = request.form.get("window", 300, type=int)
    if window <= 0:
        abort(400)
    sources = sorted(set(request.form.getlist("sources")))
    if not sources and request.form.get("select_sources"):
        return redirect(url_for("overview", inv=g.inv_name, error="Select at least one source."))
    options = dict(window_seconds=window, start=start, end=end, sources=sources or None,
                   fresh=request.form.get("fresh") == "1")
    try:
        options["rules"] = validate_rules(json.loads(request.form.get("rules") or "{}"))
        if request.form.get("zeek_sessions") == "1":
            options["rules"]["zeek_sessions"] = 1
        options["max_relationships"] = int(request.form.get("maximum", 200000))
        if not 1 <= options["max_relationships"] <= 200000:
            raise ValueError("Maximum links must be between 1 and 200000")
        token = correlations.start(g.inv_id, options)
    except ValueError as exc:
        return redirect(url_for("overview", inv=g.inv_name, error=str(exc)))
    return redirect(url_for("correlation_progress", inv=g.inv_name, token=token), code=303)


@app.route("/correlation/<token>", methods=["GET", "POST"])
def correlation_progress(token):
    if request.args.get("inv") != g.inv_name:
        abort(404)
    job = correlations.status(token, g.inv_id, cancel=request.method == "POST")
    if not job or job["task"] != "correlation":
        abort(404)
    params = dict(inv=g.inv_name, token=token)
    page = url_for("correlation_progress", **params)
    if request.method == "POST":
        return redirect(page, code=303)
    target = None
    if job["state"] == "done":
        opts, result = job["options"], job["result"]
        target = url_for("timeline", inv=g.inv_name, run=result["run_id"], linked=1,
                         start=opts["start"], end=opts["end"], reused=1 if result.get("reused") else None,
                         truncated=1 if result["truncated"] else None)
    if request.args.get("status"):
        response = jsonify(dict(job, target=target))
        response.cache_control.no_store = True
        return response
    if target:
        return redirect(target)
    return render_template("correlation.html", job=job, cancel_url=page,
                           status_url=url_for("correlation_progress", status=1, **params))


@app.route("/report")
def report_page():
    if (r := need_inv()):
        return r
    sel = report_selection()
    report, run_id = None, request.args.get("run", type=int) or latest_run_id(g.conn, g.inv_id)
    if request.args.get("preview"):
        try:
            report, run_id = make_report(sel)
        except Exception:
            app.logger.exception("Report preview failed")
            abort(500)
    return render_template("report.html", runs=list_runs(g.conn, g.inv_id), run_id=run_id, sel=sel,
                           sections=REPORT_SECTIONS, report=report)


@app.route("/report/download")
def report_download():
    if g.inv_id is None:
        return redirect(url_for("import_page"))
    try:
        report, _ = make_report(report_selection())
        fmt = request.args.get("fmt", "pdf")
        if fmt not in ("json", "pdf", "html", "csv", "docx"):
            return "Unsupported format", 400
        stream = BytesIO()
        if fmt == "json":
            stream.write(json.dumps(report, indent=2, default=str).encode("utf-8"))
        elif fmt == "pdf":
            write_pdf(report, stream)
        else:
            from reports.formats import write_document
            write_document(report, fmt, stream)
        import hashlib
        from core.cases import record
        with g.conn:
            record(g.conn, g.inv_id, "report export", format=fmt, scope=report["scope"],
                   sha256=hashlib.sha256(stream.getbuffer()).hexdigest())
        stream.seek(0)
        return send_file(stream, as_attachment=True, download_name=f"netcause_report.{fmt}")
    except Exception:
        app.logger.exception("Report export failed")
        abort(500)


def _import_uploads(name, source, year):
    if source and source not in PARSERS:
        abort(400, "Unknown evidence source")
    inv_id = db.get_or_create_investigation(g.conn, name)
    folder = PROJECT_ROOT / "data" / "uploads" / uuid4().hex
    results = []
    for i, upload in enumerate(request.files.getlist("files")):
        if not upload.filename:
            continue
        sub = folder / str(i)
        sub.mkdir(parents=True, exist_ok=False)
        dest = sub / (secure_filename(upload.filename) or "evidence")
        with dest.open("xb") as target:
            upload.save(target)
        result = import_evidence_file(g.conn, inv_id, dest, source_type=source, year=year)
        result["filename"] = upload.filename
        results.append(result)
    g.imported = any(r["status"] == "imported" for r in results)
    return inv_id, results


@app.route("/import", methods=["GET", "POST"])
def import_page():
    results = []
    if request.method == "POST":
        name = request.form.get("inv_name", "").strip() or "Investigation-001"
        source = request.form.get("source") or None
        year = request.form.get("year", type=int) or DEFAULT_SYSLOG_YEAR
        inv_id, results = _import_uploads(name, source, year)
        g.inv_name, g.inv_id = name, inv_id
    inventory = []
    if g.inv_id is not None:
        inventory = [dict(r) for r in g.conn.execute(
            "SELECT id, filename, path, source_type, sha256, size_bytes, lines_total, events_parsed, "
            "lines_unrecognized, imported_at FROM evidence_files WHERE investigation_id = ? "
            "ORDER BY imported_at DESC, id DESC", (g.inv_id,))]
    return render_template("import.html", results=results, parsers=sorted(PARSERS), year=DEFAULT_SYSLOG_YEAR,
                           inventory=inventory, supporting=file_totals(g.conn, g.inv_id), fmt_help=FORMAT_HELP)


@app.route("/api/import", methods=["POST"])
def api_import():
    name = request.form.get("inv_name", "").strip() or "Investigation-001"
    source = request.form.get("source") or None
    year = request.form.get("year", type=int) or DEFAULT_SYSLOG_YEAR
    if source and source not in PARSERS:
        return jsonify(error="Unknown evidence source"), 400
    try:
        _, out = _import_uploads(name, source, year)
        return jsonify(investigation=name, results=out)
    except Exception:
        app.logger.exception("Import failed")
        abort(500)

from ui.answerability_page import register as register_answerability  # noqa: E402
register_answerability(app)

from ui.timeline_integrity_page import register as register_integrity  # noqa: E402
register_integrity(app, DB_PATH)

from ui.visibility_page import register as register_visibility  # noqa: E402
register_visibility(app, DB_PATH)

from ui.missing_page import register as register_missing  # noqa: E402
register_missing(app, DB_PATH)
register_health(app, DB_PATH)
from ui.jobs import register as register_jobs
register_jobs(app, correlations)
from ui.case_page import register as register_case
register_case(app)
from ui.reconstruction import register as register_reconstruction
register_reconstruction(app)
from ui.research import register as register_research
register_research(app)
from ui.workspace import register as register_workspace
register_workspace(app)
perf.install(app, DB_PATH)

if __name__ == "__main__":
    correlations.recover()
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
