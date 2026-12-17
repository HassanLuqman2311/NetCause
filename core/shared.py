"""Share evidence queries across correlation runs without reusing relationship verdicts."""
from core import perf
from core.answerability import Ctx, evaluate_investigation
from core.timestats import timestamp_stats  # noqa: F401  (re-exported)


def evidence_context(conn, inv, run_id=None, start=None, end=None, *, visibility=False):
    if run_id is not None and not conn.execute(
            "SELECT 1 FROM correlation_runs WHERE id=? AND investigation_id=?", (run_id, inv)).fetchone():
        raise ValueError("Run does not belong to this investigation")
    ctx = Ctx(conn, inv, run_id, start, end)
    ctx.include_visibility = visibility
    if not perf.dbfile(conn) or conn.in_transaction:
        return ctx

    def collect():
        # Only source/field counts, files, shared identifiers and samples are memoized.
        # Relationship queries and their samples always use the requested run.
        base = Ctx(conn, inv, None, start, end)
        base.include_visibility = visibility
        evaluate_investigation(conn, inv, None, start, end, context=base)
        return base._cache

    ctx._cache = dict(perf.cached(conn, inv, "question_evidence_v2", [start, end], collect))
    return ctx


def answerability(conn, inv, run_id=None, start=None, end=None):
    ctx = evidence_context(conn, inv, run_id, start, end)
    return evaluate_investigation(conn, inv, run_id, start, end, context=ctx)
