"""Declarative catalog of forensic questions.

Each question lists structured evidence requirements. The engine (core/answerability.py) evaluates
them against stored events. To add a question, add a dict here or put it in config/custom_questions.json.
No engine code needs to change.

Requirement kinds
  source        events exist from the listed sources (any one of them), optionally of given event types
  attribute     a field is populated in the events of the listed sources
  identifier    a field value appears in records of at least N different sources
  relationship  the selected correlation run holds relationships (optionally of given categories)
  sequence      events exist from at least N different sources
  temporal      the events state their timezone
  any_of        alternatives, each with a credit between 0 and 1 (indirect evidence earns less than 1)

Fields: source_ip, destination_ip, username, host, or extra.<name> (a parsed field kept with the event).
"""
import json
import re
from pathlib import Path

from core.config import PROJECT_ROOT

CUSTOM_PATH = Path(PROJECT_ROOT) / "config" / "custom_questions.json"

KINDS = ("source", "attribute", "identifier", "relationship", "sequence", "temporal", "any_of")
NAME_RE = re.compile(r"^[A-Za-z0-9_\-]+$")
FIELD_RE = re.compile(r"^(source_ip|destination_ip|username|host|extra\.[A-Za-z0-9_]+)$")


def _src(sources, etypes=None, **kw):
    d = {"kind": "source", "sources": sources}
    if etypes:
        d["event_types"] = etypes
    d.update(kw)
    return d


def _attr(field, sources, etypes=None, **kw):
    d = {"kind": "attribute", "field": field, "sources": sources}
    if etypes:
        d["event_types"] = etypes
    d.update(kw)
    return d


NET = ["apache", "suricata", "firewall", "vpn", "pcap"]
SENSORS = ["suricata", "firewall"]

CORE_QUESTIONS = [
    {"id": "Q-CONN-INIT", "category": "Network activity",
     "question": "Which host initiated a network connection?",
     "description": "Needs a record of a connection or request and the address it came from.",
     "requirements": [_src(NET), _attr("source_ip", NET)],
     "limitations": ["A source address identifies the initiating network address. NAT, proxies and VPN tunnels can hide "
                     "the machine or person behind it."]},
    {"id": "Q-DEST", "category": "Network activity",
     "question": "Which destination was contacted?",
     "description": "Needs a destination address from a network sensor. A DNS name is weaker evidence.",
     "requirements": [{"kind": "any_of", "options": [
         dict(_attr("destination_ip", SENSORS + ["pcap"]), credit=1.0),
         dict(_attr("extra.domain", ["dns"], ["dns_query"]), credit=0.5)]}],
     "limitations": ["A DNS query shows a name was looked up. It does not show that a connection to that name was made."]},
    {"id": "Q-DOMAIN", "category": "Network activity",
     "question": "Which domain was queried, and by which client?",
     "description": "Needs DNS query records with the queried name and the client address.",
     "requirements": [_src(["dns"], ["dns_query"]), _attr("extra.domain", ["dns"], ["dns_query"]),
                      _attr("source_ip", ["dns"], ["dns_query"])],
     "limitations": ["The client address seen by a DNS server may be a forwarder or gateway, not the original client."]},
    {"id": "Q-ACCOUNT", "category": "Attribution",
     "question": "Which user account authenticated?",
     "description": "Needs successful authentication records that name the account. A VPN connection naming a user is weaker evidence.",
     "requirements": [{"kind": "any_of", "options": [
         dict(_attr("username", ["auth"], ["login_success"]), credit=1.0),
         dict(_attr("username", ["vpn"], ["vpn_connect"]), credit=0.5)]}],
     "limitations": ["A VPN log naming a user shows that a tunnel was set up for that name, not what the user did afterwards."]},
    {"id": "Q-SERVICE", "category": "Network activity",
     "question": "What service was accessed?",
     "description": "Needs a requested URL, a named authentication service, or a destination port.",
     "requirements": [{"kind": "any_of", "options": [
         dict(_attr("extra.url", ["apache"]), credit=1.0),
         dict(_attr("extra.process", ["auth"]), credit=1.0),
         dict(_attr("extra.dest_port", ["suricata"]), credit=0.5),
         dict(_attr("extra.dst_port", ["firewall"]), credit=0.5)]}],
     "limitations": ["A port number suggests a service by convention only."]},
    {"id": "Q-ASSOC", "category": "Correlation",
     "question": "Can two events be associated with the same activity?",
     "description": "Needs events from different sources, an identifier value they share, and a direct identifier link.",
     "requirements": [
         {"kind": "sequence", "min_sources": 2},
         {"kind": "identifier", "fields": ["source_ip", "username"], "min_sources": 2},
         {"kind": "relationship", "categories": ["direct_identifier"], "min_count": 1},
         {"kind": "identifier", "fields": ["extra.session_id", "extra.flow_id", "extra.session"],
          "min_sources": 2, "mandatory": False}],
     "limitations": ["A shared address or account name is an association. It does not prove the same activity.",
                     "Strong linking needs a session or flow identifier in more than one log."]},
    {"id": "Q-SEQ", "category": "Sequence",
     "question": "Can a sequence of events be reconstructed?",
     "description": "Needs events from several sources whose timestamps state a timezone.",
     "requirements": [{"kind": "sequence", "min_sources": 2}, {"kind": "temporal"},
                      {"kind": "relationship", "min_count": 1, "mandatory": False}],
     "limitations": ["Order across sources depends on clock accuracy. NetCause does not correct timestamps."]},
    {"id": "Q-SUSPECT", "category": "Threat indicators",
     "question": "Is there evidence of communication with a suspicious destination?",
     "description": "Needs sensor alerts that carry a destination. 'Suspicious' means only that a sensor flagged it.",
     "requirements": [_src(["suricata"], ["ids_alert"]), _attr("destination_ip", ["suricata"], ["ids_alert"]),
                      _attr("extra.signature", ["suricata"], ["ids_alert"], mandatory=False)],
     "limitations": ["NetCause has no threat-intelligence feed. An alert is a sensor's judgement, and alerts can be false positives."]},
    {"id": "Q-HTTP", "category": "Source presence",
     "question": "Was an HTTP request recorded?",
     "description": "Needs a web server access log.",
     "requirements": [_src(["apache"], ["http_request"])],
     "limitations": []},
    {"id": "Q-VPN", "category": "Source presence",
     "question": "Was a VPN connection recorded?",
     "description": "Needs VPN connection events.",
     "requirements": [_src(["vpn"], ["vpn_connect"]), _attr("username", ["vpn"], ["vpn_connect"], mandatory=False)],
     "limitations": []},
    {"id": "Q-HTTP-LOGIN", "category": "Correlation",
     "question": "Did an HTTP request result in a successful login?",
     "description": "Needs web and authentication records plus a session identifier present in both.",
     "requirements": [_src(["apache"], ["http_request"]), _src(["auth"], ["login_success"]),
                      {"kind": "identifier", "fields": ["extra.session_id", "extra.session"],
                       "sources": ["apache", "auth"], "min_sources": 2}],
     "limitations": ["Web and authentication logs normally share no session identifier, so the two cannot be tied directly."]},
    {"id": "Q-FILE", "category": "Content",
     "question": "Which exact file was downloaded?",
     "description": "Needs the requested path, the bytes sent, and a file-transfer log or content capture.",
     "requirements": [_attr("extra.url", ["apache"]), _attr("extra.bytes", ["apache"]),
                      _src(["ftp", "smb", "file_transfer"])],
     "limitations": ["Web logs record URLs and byte counts, not file contents. NetCause has no parser for file-transfer logs."]},
    {"id": "Q-IDS", "category": "Source presence",
     "question": "Did a network sensor or firewall record related activity?",
     "description": "Needs Suricata or firewall records.",
     "requirements": [_src(SENSORS)],
     "limitations": []},
     
]


def _num(spec, key, default, lo, hi, errors, where, integer=False):
    raw = spec.get(key, default)
    try:
        val = int(raw) if integer else float(raw)
    except (TypeError, ValueError):
        errors.append(f"{where}: {key} must be a number")
        return default
    if not (lo <= val <= hi):
        errors.append(f"{where}: {key} must be between {lo} and {hi}")
        return default
    return val


def _names(spec, key, errors, where, required=False):
    raw = spec.get(key)
    if raw is None:
        if required:
            errors.append(f"{where}: {key} is required")
        return None
    if not isinstance(raw, list) or not raw or not all(isinstance(x, str) and NAME_RE.match(x) for x in raw):
        errors.append(f"{where}: {key} must be a non-empty list of simple names")
        return None
    return list(raw)


def _check_spec(spec, where, errors, nested=False):
    before = len(errors)
    if not isinstance(spec, dict):
        errors.append(f"{where}: must be an object")
        return None
    kind = spec.get("kind")
    if kind not in KINDS or (nested and kind == "any_of"):
        errors.append(f"{where}: unsupported kind {kind!r}")
        return None
    out = {"kind": kind, "mandatory": bool(spec.get("mandatory", True)),
           "weight": _num(spec, "weight", 1.0, 0.01, 100, errors, where)}
    if spec.get("label"):
        out["label"] = str(spec["label"])[:200]
    if nested:
        out["credit"] = _num(spec, "credit", 1.0, 0.01, 1.0, errors, where)

    def common(sources_required=False):
        s = _names(spec, "sources", errors, where, required=sources_required)
        if s:
            out["sources"] = s
        e = _names(spec, "event_types", errors, where)
        if e:
            out["event_types"] = e

    if kind == "source":
        common(sources_required=True)
        out["min_events"] = _num(spec, "min_events", 1, 1, 10 ** 9, errors, where, integer=True)
    elif kind == "attribute":
        common()
        field = spec.get("field")
        if not isinstance(field, str) or not FIELD_RE.match(field):
            errors.append(f"{where}: field must be source_ip, destination_ip, username, host or extra.<name>")
        else:
            out["field"] = field
        out["min_coverage"] = _num(spec, "min_coverage", 0.95, 0.01, 1.0, errors, where)
    elif kind == "identifier":
        common()
        fields = spec.get("fields")
        if not isinstance(fields, list) or not fields or not all(isinstance(f, str) and FIELD_RE.match(f) for f in fields):
            errors.append(f"{where}: fields must be a non-empty list of valid field names")
        else:
            out["fields"] = list(fields)
        out["min_sources"] = _num(spec, "min_sources", 2, 2, 20, errors, where, integer=True)
    elif kind == "relationship":
        cats = _names(spec, "categories", errors, where)
        if cats:
            out["categories"] = cats
        out["min_count"] = _num(spec, "min_count", 1, 1, 10 ** 9, errors, where, integer=True)
    elif kind == "sequence":
        s = _names(spec, "sources", errors, where)
        if s:
            out["sources"] = s
        out["min_sources"] = _num(spec, "min_sources", 2, 1, 20, errors, where, integer=True)
        out["min_events"] = _num(spec, "min_events", 1, 1, 10 ** 9, errors, where, integer=True)
    elif kind == "temporal":
        s = _names(spec, "sources", errors, where)
        if s:
            out["sources"] = s
    elif kind == "any_of":
        opts = spec.get("options")
        if not isinstance(opts, list) or not opts:
            errors.append(f"{where}: options must be a non-empty list")
        else:
            checked = [_check_spec(o, f"{where} option {i}", errors, nested=True) for i, o in enumerate(opts, 1)]
            out["options"] = [c for c in checked if c]
    return out if len(errors) == before else None


def normalize_catalog(raw, origin="custom"):
    """Validate raw question dicts. Returns (questions, warnings). Invalid questions are skipped, never guessed."""
    if not isinstance(raw, list):
        return [], [f"The {origin} catalog must be a list of questions."]
    questions, warnings, seen = [], [], set()
    for i, q in enumerate(raw, 1):
        if not isinstance(q, dict):
            warnings.append(f"Skipped {origin} question #{i}: not an object")
            continue
        if q.get("enabled", True) is False:
            continue
        qid = q.get("id")
        tag = qid if isinstance(qid, str) else f"#{i}"
        errors = []
        if not (isinstance(qid, str) and NAME_RE.match(qid)):
            errors.append("id must use letters, digits, - or _")
        elif qid in seen:
            errors.append("duplicate id")
        text = q.get("question")
        if not isinstance(text, str) or not text.strip():
            errors.append("question text is required")
        raw_reqs = q.get("requirements")
        reqs = []
        if not isinstance(raw_reqs, list) or not raw_reqs:
            errors.append("requirements must be a non-empty list")
        else:
            for j, spec in enumerate(raw_reqs, 1):
                s = _check_spec(spec, f"requirement {j}", errors)
                if s:
                    reqs.append(s)
        weight = _num(q, "weight", 1.0, 0.01, 100, errors, "question")
        lims = q.get("limitations", [])
        if not isinstance(lims, list) or not all(isinstance(x, str) for x in lims):
            errors.append("limitations must be a list of text")
            lims = []
        if errors:
            warnings.append(f"Skipped {origin} question {tag}: " + "; ".join(errors))
            continue
        seen.add(qid)
        questions.append({"id": qid, "category": str(q.get("category") or "General"), "question": text.strip(),
                          "description": str(q.get("description") or ""), "weight": weight,
                          "requirements": reqs, "limitations": list(lims), "origin": origin})
    return questions, warnings


def load_catalog(include_custom=True, custom_path=None):
    """Returns (questions, warnings, number_of_custom_questions)."""
    questions, warnings = normalize_catalog(CORE_QUESTIONS, "core")
    n_custom = 0
    path = Path(custom_path) if custom_path else CUSTOM_PATH
    if include_custom and path.exists():
        raw = []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            raw = data.get("questions") if isinstance(data, dict) else data
        except (OSError, ValueError) as exc:
            warnings.append(f"{path.name} could not be read: {exc}")
        custom, more = normalize_catalog(raw if raw is not None else [], "custom")
        warnings += more
        index = {q["id"]: i for i, q in enumerate(questions)}
        override = {q.get("id"): q.get("override") is True for q in (raw or []) if isinstance(q, dict)}
        for q in custom:
            if q["id"] in index:
                if override.get(q["id"]):
                    questions[index[q["id"]]] = q
                    n_custom += 1
                else:
                    warnings.append(f"Custom question {q['id']} skipped: that id already exists "
                                    "(add \"override\": true to replace it).")
            else:
                index[q["id"]] = len(questions)
                questions.append(q)
                n_custom += 1
    return questions, warnings, n_custom
# ---- evidence-capability-aware requirements (decoded capture records may satisfy DNS and HTTP questions) ----
_OVERRIDES = {
    "Q-DOMAIN": {"id": "Q-DOMAIN", "category": "Network activity", "question": "Which domain was queried, and by which client?",
        "description": "Needs a DNS query event with the queried name and the client address. A DNS log or decoded capture records qualify.",
        "requirements": [dict(_src(["dns", "pcap"], ["dns_query"]), native=["dns"], label="A DNS query event"),
                         dict(_attr("extra.domain", ["dns", "pcap"], ["dns_query"]), native=["dns"], label="Queried name extracted from the DNS query"),
                         dict(_attr("source_ip", ["dns", "pcap"], ["dns_query"]), native=["dns"], label="Client address of the DNS query")],
        "limitations": ["The client address seen by a DNS server or on the wire may be a forwarder or gateway, not the original client."]},
    "Q-HTTP": {"id": "Q-HTTP", "category": "Source presence", "question": "Was an HTTP request recorded?",
        "description": "Needs a decoded HTTP request event. A TCP connection alone does not qualify.",
        "requirements": [dict(_src(["apache", "pcap"], ["http_request"]), native=["apache"], label="A decoded HTTP request event")],
        "limitations": ["A request record does not show that the server answered it."]},
    "Q-SERVICE": {"id": "Q-SERVICE", "category": "Network activity", "question": "What service was accessed?",
        "description": "Needs a requested URL, a named authentication service, or a destination port. Ports are weaker evidence.",
        "requirements": [{"kind": "any_of", "options": [
            dict(_attr("extra.url", ["apache", "pcap"], ["http_request"]), credit=1.0, native=["apache"]),
            dict(_attr("extra.process", ["auth"]), credit=1.0),
            dict(_attr("extra.dest_port", ["pcap"], ["flow", "http_request"]), credit=0.5),
            dict(_attr("extra.dest_port", ["suricata"]), credit=0.5),
            dict(_attr("extra.dst_port", ["firewall"]), credit=0.5)]}],
        "limitations": ["A port number suggests a service by convention only."]},
    "Q-FILE": {"id": "Q-FILE", "category": "Content", "question": "Which exact file was downloaded?",
        "description": "Four separate things must be shown: the request, the server response, completion of the transfer, and the identity of the file.",
        "requirements": [
            dict(_src(["apache", "pcap"], ["http_request"]), native=["apache"], label="Request observed"),
            dict(_attr("extra.url", ["apache", "pcap"], ["http_request"]), native=["apache"], label="Requested path recorded"),
            dict(_attr("extra.status", ["apache"], ["http_request"]), label="Server response observed (status code)"),
            dict(_attr("extra.bytes", ["apache"], ["http_request"]), label="Transfer completion established (bytes sent)"),
            dict(_src(["ftp", "smb", "file_transfer"]), label="Exact file identity established (file-transfer record or content capture)")],
        "limitations": ["A recorded GET or HTTP status alone cannot establish file delivery. Capture coverage may be incomplete. "
                        "This rule uses server logs for response evidence and does not reconstruct TCP streams."]},
}
CORE_QUESTIONS[:] = [_OVERRIDES.get(q["id"], q) for q in CORE_QUESTIONS]

_orig_check_spec = _check_spec


def _check_spec(spec, where, errors, nested=False):          # keeps an optional "native" list on each requirement
    out = _orig_check_spec(spec, where, errors, nested)
    if out is not None and isinstance(spec, dict) and spec.get("native"):
        n = _names(spec, "native", errors, where)
        if n:
            out["native"] = n
    return out
