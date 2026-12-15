# NetCause: project context for AI assistants

## Purpose
NetCause is a digital-forensics investigation tool (Windows, Python 3.12, Flask, SQLite). It imports logs and packet captures
from several sources, normalizes them into one event schema, correlates events with explainable rules, reconstructs timelines,
assesses which forensic questions the evidence can answer, analyses missing evidence and timestamp reliability, and exports
reports. It is a research prototype for a university digital-forensics project based on the AIT Log Dataset V2.1 (FOX testbed).
Original research inspirations: Olegard/Axelsson/Li 2025 (logging sufficiency), DFRWS 2024-2025 papers on time anchors and
timeline reconstruction, and an MDPI Network 2026 paper on forensic visibility. NetCause implements small deterministic
subsets, not those papers' methods.

## Hard rules (do not break)
1. Original evidence files are never modified. Derived records are separate and labelled.
2. Never claim causation, session identity, deletion or tampering from correlation, gaps or timestamp anomalies.
3. Scores (correlation score, answerability index, visibility index) are completeness or ranking measures, never probabilities.
4. Separate Verified (counted from stored data), Assumed (documentation that cannot be checked) and Unknown.
5. Never invent timestamps, records or evidence. Unavailable representations are reported as unavailable.
6. Do not claim integrity verified unless a hash was actually recomputed.
7. Keep investigations separate. Never mix FOX-01 and FOX-02.
8. Always give complete replacement blocks when editing, and tests for new logic.

## Environment constraints
- Windows PowerShell. Use `python -m pip`, never `pip.exe` (blocked by Application Control).
- pandas and numpy are BLOCKED by Windows Application Control. Do not import them. Streamlit is therefore not used.
- Allowed: flask, reportlab, dpkt, pyyaml, pytest (all pure Python or working).
- Inline multi-line `python -c` is unreliable in PowerShell. Put code in files and run `python -m package.module`.
- Run tests with `python -m pytest -q` (about 90+ tests; they use tmp_path SQLite databases).
- Datasets are in `data/` (git-ignored): `data/fox` (AIT FOX testbed, labels in `data/fox/labels`), uploads in `data/uploads`.
- Databases (`netcause.db`, backups `*.bak-*`, `*.db-wal`, `*.db-shm`) are git-ignored. Never commit them.

## Investigations in the user's database
- FOX-01: AIT FOX logs: apache (423,006), dns (157,124), suricata (8,906), auth (1,427), vpn (120). About 590,583 events.
  Attack window on 2022-01-18 about 11:58 to 12:45 UTC. Attacker VPN login 11:59:00 (user bpotter).
  A packet capture was imported here by mistake and removed with tools.remove_evidence.
- FOX-02: one pcap (lab6-infostealer-case.pcap, 2023-01-05 22:51 to 22:56), unrelated to FOX-01. 56 events.

## Architecture (data flow)
files -> parsers -> NormalizedEvent -> SQLite (events, evidence_files) -> engines -> Flask pages / PDF report.

### Directories
- `parsers/`: apache, auth, dns (dnsmasq/BIND), vpn (OpenVPN), suricata (EVE alerts only), firewall (iptables/UFW),
  Zeek JSON and pcap (dpkt: flow, DNS, HTTP and TLS hello events; source_type 'pcap'; source_line = packet*10+slot).
  `parsers/__init__.py` holds PARSERS and detect_source_type (pcap by magic bytes).
- `core/`:
  - schema.py, normalization.py, integrity.py (sha256), importer.py (hash, dedupe, parse, store; transactional per file).
  - correlation.py: cross-source links. Bases: same flow (pcap), DNS answer to connection, VPN tunnel address, shared account,
    shared source IP, timing-only anchor. fan_in_cap=3, common-identifier penalty, 300 s window, 10 s host-only window in pcap.
  - timeline.py, timeparse.py, timeintegrity.py (anomalies, clock offsets via DNS anchors), partial_order.py, ordering.py
    (confirmed/assumption/unknown/conflicting), time_experiments.py, timestats.py.
  - question_catalog.py (13 core forensic questions + config/custom_questions.json), answerability.py (deterministic engine:
    requirement kinds source/attribute/identifier/relationship/sequence/temporal/any_of; Supported/Partially/Unsupported;
    index and coverage; relevant-only index), shared.py (cached answerability for all pages).
  - visibility.py (attribute inventory, capabilities, representations), abstraction_experiment.py (detailed/flow/aggregated).
  - missing_context.py + findings.py (nine categories), missing_experiments.py, coverage.py (per-source coverage; no common period),
    evidence_views.py (older helpers, `_gaps` still used), evidence_sufficiency.py (older 9-rule module, used by experiments).
  - groundtruth.py (AIT labels used ONLY for validation), perf.py (persistent cache table analysis_cache, summary(), warm-up,
    slow-request log, indexes), config.py.
- `database/`: db.py (connect with WAL pragmas), schema.sql.
- `ui/`: page modules: answerability_page, timeline_integrity_page, visibility_page, missing_page,
  graph_view (vis-network from unpkg CDN).
- `reports/report_generator.py`: build_report (cached via perf), write_pdf (reportlab), write_json.
- `tools/`: import_logs, remove_evidence (backs up, dry-run default), run_correlation, validate, experiments, audit_fox,
  audit_stage2, inspect_event_links, load_labels, attack_scope, time_integrity, add_indexes, etc. Run as `python -m tools.NAME`.
- `static/`: netcause.css, netcause.js, timeline.js, import.js. `config/`: custom_questions.json, evidence_limitations.json (optional).
- `docs/`: methodology documents. `tests/`: pytest suite.

### Key tables
investigations, evidence_files (sha256 unique per investigation), events (timestamp ISO UTC, tz_assumed, source_type, event_type,
source_ip, destination_ip, username, host, description, raw_evidence, source_file, source_line, extra_json), correlation_runs,
relationships, event_labels, integrity_runs, temporal_anomalies, clock_offsets, time_experiments, visibility_experiments,
missing_experiments, evidence_removals, analysis_cache.

### app.py
Flask loads page templates from `templates/`. Each page has one route registration in app.py or its UI module,
and `perf.install(app, DB_PATH)` must come after all of them. Pages: Overview, Events, Timeline, Import, Graph, Sufficiency,
Visibility, Missing evidence, Time integrity, Report, Database health, Jobs, Case, Workspace, Reconstruction, Research, Settings.
See README.md and docs/operations.md for current release behavior.

## Concept notes
- tz_assumed = 0 means "no timezone assumption needed". For pcap this means epoch seconds (UTC by definition), not a stated offset.
- Equal timestamps never count as conflicting order.
- Flow records are derived by the pcap parser from packets and are not an independent source.
- A pcap decoded DNS/HTTP event may satisfy DNS/HTTP questions, with provenance stating it came from the capture.
- Cached results are keyed by investigation and a stamp (evidence files, integrity runs, config file mtimes). In-memory working
  copies are never cached.

## Known weaknesses
- Code was written iteratively with patches appended at file bottoms (answerability.py, question_catalog.py, visibility.py,
  findings.py wrap earlier functions). A consolidation refactor would help.
- First build on a new large dataset is a full scan (about 15 s for 590k events); warm-up threads hide it.
- Some thresholds (windows, caps, 95% coverage, tolerances) are design choices, not validated.
- Unscoped correlation/integrity/experiments on huge data are slow; use a time scope.
- The pcap parser does not reassemble TCP streams or decode HTTP responses or TLS.
- Parts of the recent code were never fully run by the author of this file; rely on the test suite and fix failures.

## How to run
python -m venv .venv ; .venv\Scripts\Activate.ps1 ; python -m pip install -r requirements.txt
python -m pytest -q
python app.py # http://127.0.0.1:5000
python -m tools.import_logs PATH --investigation NAME --source TYPE --year 2022
python -m tools.run_correlation --investigation NAME --start "..." --end "..." --window 300

## Working style expected
Explain the root cause before changing code, give full code blocks, add tests, run `python -m pytest -q`, and report modified
files. Prefer smallest safe change. Ask for traceback text when something fails.
