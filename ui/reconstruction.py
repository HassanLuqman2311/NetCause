import json

from flask import g, request, render_template, abort, redirect, url_for
from core.correlation import list_runs
from core.reconstruction import chain, compare_events, describe


def register(app):
    @app.get("/sessions")
    def session_view():
        from core.sessions import sessions
        if g.inv_id is None:
            return redirect(url_for("import_page"))
        items, truncated = sessions(g.conn, g.inv_id)
        page = max(1, request.args.get("page", 1, type=int))
        return render_template("sessions.html", items=items[(page-1)*100:page*100],
                               page=page, total=len(items), truncated=truncated)

    @app.get("/command-activity")
    def command_activity():
        from core.command_sessions import stages
        if g.inv_id is None:
            return redirect(url_for("import_page"))
        run = request.args.get("run", type=int)
        try:
            groups = stages(g.conn, g.inv_id, run)
        except ValueError:
            abort(404)
        return render_template("command_activity.html", run=run, groups=groups)

    @app.get("/web-activity")
    def web_activity():
        from core.web_activity import saved, page
        if g.inv_id is None:
            return redirect(url_for("import_page"))
        run = request.args.get("run", type=int)
        anchor = request.args.get("anchor", type=int)
        number = request.args.get("page", 1, type=int)
        rows, selected = [], None
        try:
            if anchor is not None:
                selected, rows = page(g.conn, g.inv_id, run, anchor, number)
                groups = [selected]
            else:
                groups = [item for item, spans in saved(g.conn, g.inv_id, run)]
        except ValueError:
            abort(404)
        from core.scan_context import peer_requests, recurring_requests, repeated_negative_lookup
        for item in groups:
            for other in item.get("other_clients", ()):
                other["traffic"] = peer_requests(g.conn, g.inv_id, item, other)
                other["recurring"] = recurring_requests(g.conn, g.inv_id, item, other)
                if other["recurring"]:
                    other["outside"] = repeated_negative_lookup(g.conn, g.inv_id, item, other)
        return render_template("web_activity.html", run=run, groups=groups,
                               selected=selected, rows=rows, number=number)

    @app.get("/packet-dns")
    def packet_dns():
        from core.packet_series import stored
        if g.inv_id is None:
            return redirect(url_for("import_page"))
        files = g.conn.execute("""SELECT id FROM evidence_files WHERE investigation_id=?
                                AND source_type='pcap' ORDER BY id""", (g.inv_id,)).fetchall()
        fid = request.args.get("file", type=int)
        try:
            result = stored(g.conn, g.inv_id, fid) if fid is not None else None
        except ValueError:
            abort(404)
        return render_template("packet_dns.html", files=files, fid=fid, result=result)

    @app.get("/incident-timeline")
    def incident_timeline():
        from core.reconstruction import component
        if g.inv_id is None:
            return redirect(url_for("import_page"))
        try:
            details = component(g.conn, g.inv_id, request.args.get("run", type=int),
                                request.args.get("seed", type=int), request.args.get("threshold", 0, type=int),
                                request.args.get("page", 1, type=int))
        except ValueError as exc:
            if "review limit" in str(exc):
                abort(422, description=str(exc))
            abort(404)
        return render_template("incident_timeline.html", **details)

    @app.get("/reconstruct")
    def reconstruct():
        if g.inv_id is None:
            return redirect(url_for("import_page"))
        c, inv = g.conn, g.inv_id
        runs = list_runs(c, inv)
        if not runs:
            return render_template("reconstruct.html", runs=[])
        run = request.args.get("run", runs[0]["id"], type=int)
        seed = request.args.get("seed", type=int)
        other = request.args.get("other", type=int)
        second = request.args.get("second", type=int)
        try:
            trace = chain(c, inv, run, seed, request.args.get("hops", 8, type=int),
                          request.args.get("threshold", 0, type=int))
            comparison = describe(c, inv, other) if other else None
            notes = compare_events(c, inv, run, seed, second) if seed and second else []
        except ValueError:
            abort(404)
        lookups = None
        if request.args.get("lookups") == "1":
            lookups = c.execute("""SELECT event_a_id,event_b_id,reason FROM relationships
                WHERE investigation_id=? AND run_id=? AND json_valid(matched_json)
                AND json_type(matched_json,'$.request_lookup')='text' ORDER BY id LIMIT 101""",
                                (inv, run)).fetchall()
        if "series" in request.args:
            from core.series import sequences
            query = request.args.get("series", type=int)
            if not query:
                abort(404)
            try:
                groups = sequences(c, inv, run, query)
            except ValueError:
                abort(409)
            if len(groups) != 1:
                abort(404)
            group = groups[0]
            page = max(1, request.args.get("page", 1, type=int))
            if (page-1)*100 >= len(group):
                abort(404)
            return render_template("sequence.html", run=run, query=query, page=page, count=len(group),
                                   first=group[0][2], last=group[-1][2], rows=group[(page-1)*100:page*100])
        transfers = None
        if request.args.get("transfers") == "1":
            rows = c.execute("""SELECT json_extract(r.matched_json,'$.dns_transfer'),e.timestamp
                FROM relationships r JOIN events e ON e.id=r.event_a_id AND e.investigation_id=r.investigation_id
                WHERE r.investigation_id=? AND r.run_id=? AND json_valid(r.matched_json)
                AND json_type(r.matched_json,'$.dns_transfer')='object' ORDER BY r.id LIMIT 101""",
                             (inv, run))
            transfers = [(json.loads(raw), at) for raw, at in rows]
        return render_template("reconstruct.html", trace=trace, runs=runs, comparison=comparison, notes=notes,
                               lookups=lookups, transfers=transfers)
