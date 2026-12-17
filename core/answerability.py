"""Forensic Question Answerability Engine.

Deterministic. Every verdict comes from counting stored events, fields, files and relationships.
Nothing here uses a model, a threshold learned from data, or a probability.
"""
import json
import re
import time

from core.question_catalog import load_catalog, normalize_catalog

SUPPORTED, PARTIAL, UNSUPPORTED = "Supported", "Partially supported", "Unsupported"
MET, PART, MISSING = "met", "partial", "missing"
STATE_SCORE = {MET: 1.0, PART: 0.5, MISSING: 0.0}
SAMPLE_LIMIT = 5
FILE_LIMIT = 8

_FIELD_OK = re.compile(r"^(source_ip|destination_ip|username|host|extra\.[A-Za-z0-9_]+)$")
FIELD_NAMES = {"source_ip": "source address", "destination_ip": "destination address",
               "username": "account name", "host": "recording host"}

ATTR_NOTE = ("A field that is empty in the stored events may be absent from the original log, or may not be extracted "
             "by NetCause's parser. Check the raw record before concluding the log lacks it.")
TZ_NOTE = ("Some events come from logs with no timezone. UTC was assumed, so their order against other sources is uncertain.")
REL_NOTE = "Relationships are correlations. Categories and scores rank links and do not show causality."
SHARED_NOTE = "A shared value is an association. It does not prove that the records describe the same activity."

METHOD = [
    "Each question lists requirements. A requirement is met (1.0), partial (0.5) or missing (0.0), decided by counting "
    "stored events, populated fields, shared identifier values or relationships. No judgement is involved.",
    "Status rule: Supported when every mandatory requirement is met. Unsupported when none is met or partial. "
    "Otherwise Partially supported. Optional requirements never change the status.",
    "Question score = sum(weight x requirement score) / sum(weight), over all requirements, optional ones included. "
    "An any_of requirement scores the best option: option score x its credit (indirect evidence has credit below 1).",
    "Answerability index = 100 x sum(question weight x question score) / sum(question weight).",
    "Requirement coverage = requirements fully met / all requirements, as a percentage.",
    "The index and the coverage are completeness measures of the stored evidence against the catalog. They are not "
    "probabilities, and they do not estimate whether an attack or event happened.",
]


def field_expr(field):
    if not _FIELD_OK.match(field):
        raise ValueError(f"invalid field {field!r}")
    if field.startswith("extra."):
        return "json_extract(e.extra_json, '$.%s')" % field[6:]
    return "e." + field


def field_label(field):
    return FIELD_NAMES.get(field) or "parsed field " + field[6:]


def _key(x):
    return tuple(sorted(x)) if x else ()


def _src(sources):
    return ", ".join(sources) if sources else "any source"


def _et(etypes):
    return f" [{', '.join(etypes)}]" if etypes else ""


SAMPLE_SELECT = ("SELECT e.id, e.timestamp, e.source_type, e.event_type, e.description, e.host, e.source_file, "
                 "e.source_line, f.filename AS filename FROM events e "
                 "JOIN evidence_files f ON f.id = e.evidence_file_id WHERE e.investigation_id = ?")


def _sample(r):
    return {"id": r["id"], "timestamp": r["timestamp"], "source": r["source_type"], "event_type": r["event_type"],
            "description": (r["description"] or "")[:140], "host": r["host"], "path": r["source_file"],
            "line": r["source_line"], "filename": r["filename"]}


class Ctx:
    """Evidence queries for one investigation, scope and run. Results are cached for the evaluation."""

    def __init__(self, conn, inv, run_id=None, start=None, end=None):
        self.conn, self.inv, self.run_id, self.start, self.end = conn, inv, run_id, start, end
        self._cache = {}
        self.include_visibility = False
        self._identifiers = {}

    def _filter(self, sources=None, etypes=None):
        sql, params = "", []
        if self.start:
            sql += " AND e.timestamp >= ?"
            params.append(self.start)
        if self.end:
            sql += " AND e.timestamp <= ?"
            params.append(self.end)
        if sources:
            sql += " AND e.source_type IN (%s)" % ",".join("?" * len(sources))
            params += list(sources)
        if etypes:
            sql += " AND e.event_type IN (%s)" % ",".join("?" * len(etypes))
            params += list(etypes)
        return sql, params

    def _cached(self, key, fn):
        key = json.dumps(key)
        if key not in self._cache:
            self._cache[key] = fn()
        return self._cache[key]

    def _group_stats(self, sources, etypes, field=None):
        column = "tz" if field is None else "f" + str(self._cache["fields"].index(field))
        metric = "tz" if field is None else "p"
        result = {}
        for row in self._cache["groups"]:
            if (sources and row["s"] not in sources) or (etypes and row["kind"] not in etypes):
                continue
            item = result.setdefault(row["s"], {"n": 0, metric: 0})
            item["n"] += row["n"]
            item[metric] += row[column]
        return result

    def source_stats(self, sources=None, etypes=None):
        if "groups" in self._cache:
            return self._group_stats(sources, etypes)
        def run():
            sql, params = self._filter(sources, etypes)
            rows = self.conn.execute(
                "SELECT e.source_type AS s, COUNT(*) AS n, COALESCE(SUM(e.tz_assumed), 0) AS tz FROM events e "
                "WHERE e.investigation_id = ?" + sql + " GROUP BY e.source_type", [self.inv] + params)
            return {r["s"]: {"n": r["n"], "tz": r["tz"]} for r in rows}
        return self._cached(("stats", _key(sources), _key(etypes)), run)

    def field_stats(self, field, sources=None, etypes=None):
        if field in self._cache.get("fields", ()):
            return self._group_stats(sources, etypes, field)
        def run():
            expr = field_expr(field)
            sql, params = self._filter(sources, etypes)
            rows = self.conn.execute(
                f"SELECT e.source_type AS s, COUNT(*) AS n, COALESCE(SUM(({expr}) IS NOT NULL), 0) AS p FROM events e "
                "WHERE e.investigation_id = ?" + sql + " GROUP BY e.source_type", [self.inv] + params)
            return {r["s"]: {"n": r["n"], "p": r["p"]} for r in rows}
        return self._cached(("field", field, _key(sources), _key(etypes)), run)

    def shared_values(self, field, sources, etypes, min_sources):
        def run():
            index = self._identifiers.get(field)
            if index is not None and not sources and not etypes:
                pairs = ((v, len(src)) for v, src in index.items() if len(src) >= min_sources)
                return sorted(pairs, key=lambda p: (-p[1], p[0]))[:3]
            expr = field_expr(field)
            sql, params = self._filter(sources, etypes)
            rows = self.conn.execute(
                f"SELECT ({expr}) AS v, COUNT(DISTINCT e.source_type) AS c FROM events e WHERE e.investigation_id = ?"
                + sql + f" AND ({expr}) IS NOT NULL GROUP BY v HAVING c >= ? ORDER BY c DESC, v LIMIT 3",
                [self.inv] + params + [min_sources])
            return [(r["v"], r["c"]) for r in rows]
        return self._cached(("shared", field, _key(sources), _key(etypes), min_sources), run)

    def _file_groups(self):
        sql, params = self._filter()
        rows = self.conn.execute(
            "SELECT f.id, f.filename, f.path, f.source_type AS stype, e.source_type AS source, "
            "e.event_type AS kind, COUNT(*) AS n FROM events e JOIN evidence_files f ON f.id=e.evidence_file_id "
            "WHERE e.investigation_id=?" + sql + " GROUP BY f.id, e.source_type, e.event_type", [self.inv] + params)
        return [dict(r) for r in rows]

    def files(self, sources=None, etypes=None):
        def run():
            totals = {}
            for row in self._cached(("file_groups",), self._file_groups):
                if (sources and row["source"] not in sources) or (etypes and row["kind"] not in etypes):
                    continue
                item = totals.setdefault(row["id"], {"filename": row["filename"], "path": row["path"],
                                                       "source": row["stype"], "events": 0})
                item["events"] += row["n"]
            ids = sorted(totals, key=lambda fid: (-totals[fid]["events"], fid))
            return [totals[fid] for fid in ids[:FILE_LIMIT]]
        return self._cached(("files", _key(sources), _key(etypes)), run)

    def samples(self, sources, etypes, field=None, value=None, limit=SAMPLE_LIMIT):
        key = ("samples", _key(sources), _key(etypes), field, value, limit)
        return self._cached(key, lambda: self._samples(sources, etypes, field, value, limit))

    def _samples(self, sources, etypes, field, value, limit):
        present = sorted(self.source_stats(sources, etypes))
        if not present:
            return []
        per = max(1, -(-limit // len(present)))
        out = []
        index = self._identifiers.get(field)
        for s in present:
            if index is not None and isinstance(value, str) and s not in index.get(value, ()):
                continue
            sql, params = self._filter([s], etypes)
            extra = ""
            if field:
                expr = field_expr(field)
                extra += f" AND ({expr}) IS NOT NULL"
                if value is not None:
                    extra += f" AND ({expr}) = ?"
                    params = params + [value]
            rows = self.conn.execute(SAMPLE_SELECT + sql + extra + " ORDER BY e.id LIMIT ?",
                                     [self.inv] + params + [per])
            out.extend(_sample(r) for r in rows)
        return out[:limit]

    def samples_by_ids(self, ids):
        if not ids:
            return []
        rows = self.conn.execute(SAMPLE_SELECT + " AND e.id IN (%s) ORDER BY e.id" % ",".join("?" * len(ids)),
                                 [self.inv] + list(ids))
        return [_sample(r) for r in rows]

    def rel_counts(self):
        if not self.run_id:
            return {}
        return {r["category"]: r["n"] for r in self.conn.execute(
            "SELECT category, COUNT(*) AS n FROM relationships WHERE run_id = ? GROUP BY category", (self.run_id,))}

    def rel_top_events(self, categories, limit=2):
        sql, params = "SELECT event_a_id, event_b_id FROM relationships WHERE run_id = ?", [self.run_id]
        if categories:
            sql += " AND category IN (%s)" % ",".join("?" * len(categories))
            params += list(categories)
        ids = []
        for r in self.conn.execute(sql + " ORDER BY score DESC, id LIMIT ?", params + [limit]):
            ids += [r["event_a_id"], r["event_b_id"]]
        return list(dict.fromkeys(ids))


def _result(state, required, available, missing, samples=None, files=None, notes=None):
    return {"state": state, "required": required, "available": available, "missing": missing,
            "samples": samples or [], "files": files or [], "notes": notes or []}


def _eval_source(ctx, spec):
    sources, etypes, need = spec.get("sources"), spec.get("event_types"), spec.get("min_events", 1)
    stats = ctx.source_stats(sources, etypes)
    total = sum(v["n"] for v in stats.values())
    required = f"At least {need} event(s) from {_src(sources)}{_et(etypes)}"
    available = ", ".join(f"{s}: {v['n']} events" for s, v in sorted(stats.items())) or "none"
    if total >= need:
        state, missing = MET, ""
    elif total:
        state, missing = PART, f"Only {total} of the {need} required events were found."
    else:
        state, missing = MISSING, (f"No {_src(sources)}{_et(etypes)} events in the selected scope. The source may not be "
                                   "imported, or it holds no matching events here.")
    return _result(state, required, available, missing,
                   ctx.samples(sources, etypes) if total else [], ctx.files(sources, etypes) if total else [])


def _eval_attribute(ctx, spec):
    field, sources, etypes = spec["field"], spec.get("sources"), spec.get("event_types")
    thr = spec.get("min_coverage", 0.95)
    stats = ctx.field_stats(field, sources, etypes)
    total = sum(v["n"] for v in stats.values())
    pop = sum(v["p"] for v in stats.values())
    required = f"{field} ({field_label(field)}) populated in at least {thr:.0%} of {_src(sources)}{_et(etypes)} events"
    available = ", ".join(f"{s}: {v['p']} of {v['n']} events" for s, v in sorted(stats.items())) or "none"
    notes = []
    if total == 0:
        state = MISSING
        missing = f"No {_src(sources)}{_et(etypes)} events in the selected scope, so {field} cannot be read."
    elif pop / total >= thr:
        state, missing = MET, ""
        below = [f"{s}: {v['p']} of {v['n']}" for s, v in sorted(stats.items()) if v["n"] and v["p"] / v["n"] < thr]
        if below:
            notes.append("Met in aggregate, but these sources fall below the threshold on their own: " + ", ".join(below)
                         + ". Their records do not carry the attribute.")
    elif pop > 0:
        state = PART
        missing = f"{field} is populated in only {pop / total:.1%} of the {total} stored events (at least {thr:.0%} required)."
        notes.append(ATTR_NOTE)
    else:
        state = MISSING
        missing = f"{field} is not populated in any of the {total} stored events."
        notes.append(ATTR_NOTE)
    return _result(state, required, available, missing, ctx.samples(sources, etypes, field) if pop else [],
                   ctx.files(sources, etypes) if total else [], notes)


def _eval_identifier(ctx, spec):
    fields, sources, etypes = spec["fields"], spec.get("sources"), spec.get("event_types")
    need = spec.get("min_sources", 2)
    best = None
    for idx, f in enumerate(fields):
        fs = ctx.field_stats(f, sources, etypes)
        present = sorted(s for s, v in fs.items() if v["p"])
        shared = ctx.shared_values(f, sources, etypes, need) if len(present) >= need else []
        rank = 2 if shared else (1 if present else 0)
        cand = (rank, -idx, f, present, shared)
        if best is None or cand[:2] > best[:2]:
            best = cand
    rank, _, f, present, shared = best
    required = (f"A value of {' or '.join(fields)} that appears in records of at least {need} different sources"
                + (f" ({', '.join(sources)})" if sources else ""))
    if rank == 2:
        value, count = shared[0]
        return _result(MET, required, f"{f}: value {value} appears in {count} different sources", "",
                       ctx.samples(present, etypes, f, value=value), ctx.files(present, etypes), [SHARED_NOTE])
    if rank == 1:
        why = (f"{f} is populated only in {', '.join(present)}, so it cannot link records across sources."
               if len(present) < need else
               f"{f} is populated in {', '.join(present)}, but no single value appears in {need} different sources.")
        return _result(PART, required, f"{f} populated in: {', '.join(present)}", why,
                       ctx.samples(present, etypes, f), ctx.files(present, etypes), [ATTR_NOTE])
    return _result(MISSING, required, "none", f"None of {', '.join(fields)} is populated in the stored events.",
                   notes=[ATTR_NOTE])


def _eval_relationship(ctx, spec):
    cats, need = spec.get("categories"), spec.get("min_count", 1)
    what = f"{', '.join(cats)} " if cats else ""
    required = f"At least {need} {what}relationship(s) in the selected correlation run"
    if not ctx.run_id:
        return _result(MISSING, required, "no correlation run selected",
                       "No correlation run is selected, so no relationships exist to inspect. Run correlation first.",
                       notes=[REL_NOTE])
    totals = ctx.rel_counts()
    n = sum(totals.get(c, 0) for c in cats) if cats else sum(totals.values())
    other = sum(totals.values()) - n
    available = f"{n} {what}relationship(s)" + (f"; {other} of other categories" if cats and other else "")
    if n >= need:
        return _result(MET, required, available, "", ctx.samples_by_ids(ctx.rel_top_events(cats)), notes=[REL_NOTE])
    if cats and other:
        return _result(PART, required, available,
                       f"The run holds {other} relationships, none of category {', '.join(cats)}.",
                       ctx.samples_by_ids(ctx.rel_top_events(None)), notes=[REL_NOTE])
    return _result(MISSING, required, available, f"The selected run holds no {what}relationships.", notes=[REL_NOTE])


def _eval_sequence(ctx, spec):
    sources, need = spec.get("sources"), spec.get("min_sources", 2)
    stats = ctx.source_stats(sources, None)
    present = sorted(s for s, v in stats.items() if v["n"] >= spec.get("min_events", 1))
    required = f"Events from at least {need} different sources ({_src(sources)})"
    available = ", ".join(f"{s}: {stats[s]['n']} events" for s in present) or "none"
    if len(present) >= need:
        state, missing = MET, ""
    elif present:
        state, missing = PART, f"Only {len(present)} source in scope ({', '.join(present)}). {need} are required."
    else:
        state, missing = MISSING, "No events in the selected scope."
    return _result(state, required, available, missing, ctx.samples(present, None) if present else [],
                   ctx.files(present, None) if present else [])


def _eval_temporal(ctx, spec):
    sources = spec.get("sources")
    stats = ctx.source_stats(sources, None)
    total = sum(v["n"] for v in stats.values())
    tz = sum(v["tz"] for v in stats.values())
    required = f"Timestamps that state their timezone ({_src(sources)})"
    available = ", ".join(f"{s}: timezone stated in {v['n'] - v['tz']} of {v['n']} events"
                          for s, v in sorted(stats.items())) or "none"
    if total == 0:
        return _result(MISSING, required, available, "No events in the selected scope.")
    if tz == 0:
        return _result(MET, required, available, "")
    return _result(PART, required, available,
                   f"{tz} of {total} events come from logs without timezone data (UTC was assumed).", notes=[TZ_NOTE])


def _eval_any_of(ctx, spec):
    results = []
    for opt in spec["options"]:
        r = evaluate_requirement(ctx, opt)
        credit = opt.get("credit", 1.0)
        results.append((r, credit, STATE_SCORE[r["state"]] * credit))
    best_i = max(range(len(results)), key=lambda i: (results[i][2], -i))
    best, credit, score = results[best_i]
    state = MET if score >= 1.0 else PART if score > 0 else MISSING
    options = [{"required": r["required"], "state": r["state"], "credit": c, "available": r["available"],
                "missing": r["missing"]} for r, c, _ in results]
    direct_missing = "; ".join(r["missing"] for r, c, _ in results if c >= 1.0 and r["state"] != MET and r["missing"])
    if state == MET:
        missing = ""
    elif state == MISSING:
        missing = "; ".join(f"option {i + 1}: {o['missing']}" for i, o in enumerate(options) if o["missing"])
    else:
        missing = ("Only indirect or incomplete evidence. " + direct_missing).strip()
    available = "none" if state == MISSING else best["available"]
    if state == PART and credit < 1.0:
        available = f"Indirect evidence (credit {credit:g}): {available}"
    res = _result(state, "Any one of the options listed", available, missing, best["samples"], best["files"],
                  best["notes"])
    res["score"] = score
    res["options"] = options
    return res


EVALUATORS = {"source": _eval_source, "attribute": _eval_attribute, "identifier": _eval_identifier,
              "relationship": _eval_relationship, "sequence": _eval_sequence, "temporal": _eval_temporal,
              "any_of": _eval_any_of}


def _base_evaluate_requirement(ctx, spec):
    r = EVALUATORS[spec["kind"]](ctx, spec)
    r["kind"] = spec["kind"]
    r.setdefault("score", STATE_SCORE[r["state"]])
    return r


def classify(requirements):
    """Status from requirement states. Optional requirements never change it."""
    mandatory = [r for r in requirements if r.get("mandatory", True)] or list(requirements)
    if all(r["state"] == MET for r in mandatory):
        return SUPPORTED
    if any(r["state"] in (MET, PART) for r in mandatory):
        return PARTIAL
    return UNSUPPORTED


def _explain(requirements, status):
    mand = [r for r in requirements if r["mandatory"]] or requirements
    met = [r for r in mand if r["state"] == MET]
    part = [r for r in mand if r["state"] == PART]
    miss = [r for r in mand if r["state"] == MISSING]
    text = f"{len(met)} of {len(mand)} required items were found in full"
    if part:
        text += f", {len(part)} in part"
    if miss:
        text += f", {len(miss)} not found"
    text += ". "
    if status == SUPPORTED:
        return text + "Every required item has supporting events in the stored evidence."
    if status == PARTIAL:
        return text + "The question can be answered only in part. Not fully found: " + \
            "; ".join(r["required"] for r in mand if r["state"] != MET) + "."
    return text + ("None of the required items appear in the stored evidence for this scope, so these logs cannot "
                   "answer the question. This does not mean the activity did not happen.")


def _base_evaluate_question(ctx, q):
    reqs = []
    for i, spec in enumerate(q["requirements"], 1):
        r = evaluate_requirement(ctx, spec)
        r["id"] = f"{q['id']}.{i}"
        r["mandatory"] = spec.get("mandatory", True)
        r["weight"] = spec.get("weight", 1.0)
        r["label"] = spec.get("label") or r["required"]
        reqs.append(r)
    status = classify(reqs)
    wsum = sum(r["weight"] for r in reqs)
    score = sum(r["weight"] * r["score"] for r in reqs) / wsum

    seen, events, files, notes = set(), [], {}, []
    for r in reqs:
        for s in r["samples"]:
            if s["id"] not in seen:
                seen.add(s["id"])
                events.append(s)
        for f in r["files"]:
            files.setdefault((f["path"], f["filename"]), f)
        for n in r["notes"]:
            if n not in notes:
                notes.append(n)
    for s in events:
        files.setdefault((s["path"], s["filename"]),
                         {"filename": s["filename"], "path": s["path"], "source": s["source"], "events": None})
    available = [r["available"] for r in reqs if r["state"] != MISSING]
    missing = [r["missing"] for r in reqs if r["state"] != MET and r["missing"]]
    return {
        "id": q["id"], "category": q["category"], "question": q["question"], "description": q["description"],
        "origin": q.get("origin", "core"), "weight": q["weight"], "status": status, "score": round(score, 4),
        "requirements": reqs, "required_evidence": [r["required"] for r in reqs],
        "available_evidence": available, "missing_evidence": missing,
        "supporting_event_ids": [s["id"] for s in events], "supporting_events": events,
        "source_files": list(files.values()), "explanation": _explain(reqs, status),
        "limitations": list(q["limitations"]) + notes,
        "evidence": "; ".join(available) or "none", "missing": "; ".join(missing),
    }


def _base_evaluate_investigation(conn, investigation_id, run_id=None, start=None, end=None, catalog=None, *, context=None):
    """Evaluate every question. `catalog` is an optional list of raw question dicts (used by tests);
    by default the core catalog plus config/custom_questions.json is used."""
    t0 = time.perf_counter()
    if catalog is None:
        questions, warnings, n_custom = load_catalog()
    else:
        questions, warnings = normalize_catalog(catalog, "supplied")
        n_custom = 0
    ctx = context or Ctx(conn, investigation_id, run_id, start, end)
    if not ctx._cache and questions:
        _prime_field_stats(ctx, [r for q in questions for r in q["requirements"]])
    # Expand only core sensor requirements for formats present in this scope.
    supplied = set(ctx.source_stats(None, None))
    if catalog is None and supplied & {"audit", "evtx", "zeek"}:
        from copy import deepcopy
        questions = deepcopy(questions)

        def include_sensor(requirement):
            sources = requirement.get("sources", [])
            if "zeek" in supplied and "pcap" in sources and "zeek" not in sources:
                requirement["sources"] = [*sources, "zeek"]
            if "auth" in sources and requirement.get("field") == "username":
                requirement["sources"] = [*sources, *sorted(supplied & {"evtx", "audit"})]
            for option in requirement.get("options", []):
                include_sensor(option)

        for q in questions:
            if q["origin"] == "core":
                for requirement in q["requirements"]:
                    include_sensor(requirement)
    out = [evaluate_question(ctx, q) for q in questions]

    counts = {SUPPORTED: 0, PARTIAL: 0, UNSUPPORTED: 0}
    for q in out:
        counts[q["status"]] += 1
    wtotal = sum(q["weight"] for q in out)
    index = round(100 * sum(q["weight"] * q["score"] for q in out) / wtotal, 1) if wtotal else 0.0
    all_reqs = [r for q in out for r in q["requirements"]]
    met = sum(1 for r in all_reqs if r["state"] == MET)

    groups = {}
    for q in out:
        for r in q["requirements"]:
            if r["state"] == MET:
                continue
            g = groups.setdefault(r["required"], {"need": r["required"], "kind": r["kind"], "state": r["state"],
                                                   "why": r["missing"], "questions": [], "mandatory": False})
            g["questions"].append(q["id"])
            g["mandatory"] = g["mandatory"] or r["mandatory"]
            if r["state"] == MISSING:
                g["state"] = MISSING
    missing_summary = sorted(groups.values(), key=lambda g: (-len(g["questions"]), g["need"]))

    return {
        "questions": out,
        "summary": {"total": len(out), SUPPORTED: counts[SUPPORTED], PARTIAL: counts[PARTIAL],
                    UNSUPPORTED: counts[UNSUPPORTED]},
        "index": index,
        "coverage": {"met": met, "total": len(all_reqs),
                     "percent": round(100 * met / len(all_reqs), 1) if all_reqs else 0.0},
        "missing_summary": missing_summary,
        "scope": {"start": start, "end": end, "run_id": run_id,
                  "events_in_scope": sum(v["n"] for v in ctx.source_stats(None, None).values()),
                  "sources": {s: v["n"] for s, v in sorted(ctx.source_stats(None, None).items())}},
        "catalog": {"count": len(out), "custom": n_custom, "warnings": warnings},
        "method": METHOD,
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
    }
# ---- provenance, relevance and a relevant-only index ----


def evaluate_requirement(ctx, spec):
    r = _base_evaluate_requirement(ctx, spec)
    if spec["kind"] == "any_of" and r.get("options"):
        r["required"] = "Any one of: " + " | ".join(o["required"] for o in r["options"])
    native = spec.get("native")
    if native and r["samples"]:
        got = {s["source"] for s in r["samples"]}
        if got and not got & set(native):
            r["notes"] = r["notes"] + [f"Satisfied by records derived from {', '.join(sorted(got))}, not by a separate "
                                       f"{'/'.join(native)} log. They are decoded from that evidence and are not an independent source."]
    return r


def _sources_in(reqs):
    out = set()
    for s in reqs:
        out |= set(s.get("sources") or [])
        out |= _sources_in(s.get("options") or [])
    return out


def evaluate_question(ctx, q):
    out = _base_evaluate_question(ctx, q)
    need, present = _sources_in(q["requirements"]), set(ctx.source_stats(None, None))
    out["needed_sources"] = sorted(need)
    out["relevance"] = "Relevant to the supplied evidence" if (not need or need & present) else "Needs sources not supplied"
    out["answered_from"] = sorted({s["source"] for s in out["supporting_events"]})
    return out


def evaluate_investigation(conn, investigation_id, run_id=None, start=None, end=None, catalog=None, *, context=None):
    res = _base_evaluate_investigation(conn, investigation_id, run_id, start, end, catalog, context=context)
    qs = res["questions"]
    rel = [q for q in qs if q["relevance"].startswith("Relevant")]
    w = sum(q["weight"] for q in rel)
    reqs = [r for q in rel for r in q["requirements"]]
    met = sum(1 for r in reqs if r["state"] == "met")
    res["index_relevant"] = round(100 * sum(q["weight"] * q["score"] for q in rel) / w, 1) if w else 0.0
    res["relevant"] = {"questions": len(rel), "not_supplied": len(qs) - len(rel),
                       "supported": sum(1 for q in rel if q["status"] == SUPPORTED),
                       "partial": sum(1 for q in rel if q["status"] == PARTIAL),
                       "unsupported": sum(1 for q in rel if q["status"] == UNSUPPORTED)}
    res["coverage_relevant"] = {"met": met, "total": len(reqs), "percent": round(100 * met / len(reqs), 1) if reqs else 0.0}
    res["method"] = res["method"] + [
        "Denominators: the index and coverage above use every catalog question, including questions that need sources this investigation "
        "does not contain. They therefore understate what the supplied evidence can answer.",
        "The relevant-only index and coverage use only questions that name at least one supplied source (or none). A question that needs "
        "a source that was not supplied stays in the catalog and is labelled 'Needs sources not supplied'.",
        "A requirement can be satisfied by a derived representation (for example DNS queries decoded from a packet capture). The result "
        "then says which representation answered it. It is never presented as a separate DNS or web server log."]
    return res


def _prime_field_stats(ctx, specs):
    """Aggregate once by source and event type, then apply each requirement's filters."""
    fields = set()

    def collect(spec):
        if spec["kind"] == "attribute":
            fields.add(spec["field"])
        elif spec["kind"] == "identifier":
            fields.update(spec["fields"])
        for option in spec.get("options", []):
            collect(option)

    for spec in specs:
        collect(spec)
    # Keep the normal per-field query path for unusually large custom catalogs.
    if len(fields) > 64:
        return
    fields = sorted(fields)
    from core.field_index import prime
    if all(_FIELD_OK.fullmatch(f) for f in fields) and prime(ctx, fields):
        return
    sql, params = ctx._filter()
    columns = "".join(f", COUNT({field_expr(f)}) AS f{i}" for i, f in enumerate(fields))
    # Count file IDs while visiting the grouped rows. A second wide join
    # and sort of every event is expensive on large investigations.
    combine_files = ctx.conn.execute(
        "SELECT 1 FROM pragma_function_list WHERE name='netcause_file_counts'").fetchone()
    if combine_files:
        columns += ", netcause_file_counts(e.evidence_file_id) AS file_counts"
    reused = {}
    if ctx.include_visibility:
        # A one-field visibility attribute has the same null semantics
        # as the field count. Keep COALESCE for multi-field attributes.
        from core.visibility import ATTRIBUTES, attr_sql
        for i, attr in enumerate(ATTRIBUTES):
            names = attr.get("fields", ())
            if len(names) == 1 and names[0] in fields:
                reused[i] = f"f{fields.index(names[0])}"
            else:
                columns += f", SUM({attr_sql(attr)}) AS v{i}"
    rows = ctx.conn.execute(
        "SELECT e.source_type AS s, e.event_type AS kind, COUNT(*) AS n, COALESCE(SUM(e.tz_assumed),0) AS tz"
        + columns + " FROM events e WHERE e.investigation_id=?" + sql +
        " GROUP BY e.source_type,e.event_type ORDER BY e.source_type,e.event_type", [ctx.inv] + params)
    ctx._cache["groups"] = [dict(r) for r in rows]
    ctx._cache["fields"] = fields
    if combine_files:
        metadata = {r["id"]: dict(r) for r in ctx.conn.execute(
            "SELECT id,filename,path,source_type AS stype FROM evidence_files WHERE investigation_id=?", (ctx.inv,))}
        groups = []
        for row in ctx._cache["groups"]:
            for fid, count in json.loads(row.pop("file_counts")).items():
                if int(fid) in metadata:
                    groups.append(dict(metadata[int(fid)], source=row["s"], kind=row["kind"], n=count))
        ctx._cache[json.dumps(("file_groups",))] = sorted(groups, key=lambda g: (g["id"], g["source"], g["kind"]))
    if ctx.include_visibility:
        combined = [dict(s=row["s"], t=row["kind"], n=row["n"],
                         a={a["id"]: row[reused[i]] if i in reused else row.pop(f"v{i}")
                            for i, a in enumerate(ATTRIBUTES)})
                    for row in ctx._cache["groups"]]
        ctx._cache["visibility"] = sorted(combined, key=lambda g: -g["n"])
