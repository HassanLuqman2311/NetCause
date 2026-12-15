"""Background actions for one local investigator. Only internal callers supply file paths."""
from io import BytesIO

from core.correlation import latest_run_id

ACTIONS = {"questions": "Sufficiency", "missing": "Missing evidence", "visibility": "Visibility",
           "integrity": "Time integrity", "pdf": "PDF report", "search": "Build search index",
           "experiment": "Source removal experiment", "import": "Import one file", "verify": "Verify evidence"}


def execute(c, inv, task, opts, progress):
    from core import findings, visibility, shared, timeintegrity, missing_experiments
    from core.importer import import_evidence_file
    from database.search import build
    from reports.report_generator import build_report, write_pdf

    name = c.execute("SELECT name FROM investigations WHERE id=?", (inv,)).fetchone()[0]
    run = latest_run_id(c, inv)
    progress(ACTIONS[task], 5)
    if task == "questions":
        return f"Answerability index {shared.answerability(c, inv, run)['index']}"
    if task == "missing":
        return f"{len(findings.analyze(c, inv, run)['gaps'])} findings"
    if task == "visibility":
        return f"Visibility index {visibility.visibility_report(c, inv)['cap_summary']['index']}"
    if task == "pdf":
        report = build_report(c, inv, name, run)
        progress("Rendering PDF", 75)
        out = BytesIO()
        write_pdf(report, out)
        progress("Finishing", 99)
        import hashlib
        from core.cases import record
        with c:
            record(c, inv, "background report generated", format="pdf", run=run,
                   sha256=hashlib.sha256(out.getbuffer()).hexdigest())
            from database.db import checkpoint
            checkpoint(c)
        return out.getvalue()
    if task == "verify":
        from core.cases import verify
        return verify(c, inv, progress)
    # Commit-producing actions have a final cancellation boundary.
    progress("Processing " + ACTIONS[task], 15)
    if task == "integrity":
        return "Integrity run " + str(timeintegrity.run_analysis(c, inv)["run_id"])
    if task == "search":
        build(c)
        return "Search index ready"
    if task == "experiment":
        missing_experiments.run_experiment(c, inv, "remove_source", opts["source"])
        return "Saved in Missing evidence"
    if task == "import":
        result = import_evidence_file(c, inv, opts["path"], opts.get("source"), expected_sha=opts.get("upload_digest"))
        if result["status"] != "imported":
            raise ValueError("Import status " + result["status"])
        return f"Imported {result['events']} events"
    raise ValueError("Unknown action")
