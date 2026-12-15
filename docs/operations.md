# Operator and architecture guide

## Configuration

Use a single local Flask process and a separate SQLite file for each deployment. Set environment variables before launching. Default values are in `core/config.py`.

| Variable | Default | Meaning |
|---|---|---|
| NETCAUSE_DB | netcause.db | Dashboard database path |
| NETCAUSE_SCOPE_LIMIT | 400000 | Event count above which the correlation form requires both dates |
| NETCAUSE_UPLOAD_MB | 1024 | Request size limit in MiB |
| NETCAUSE_CACHE_KB | 65536 | Target SQLite page cache in KiB per connection |

The scope limit is a date requirement. Narrow the requested period when many events share identifiers. The stored link cap applies after candidate matching. It cannot limit the full working set. Original timestamps stay in UTC with separate flags for assumptions. Raw packet bytes stay in the capture. An imported packet record is derived and references the packet number using `source_line // 10`.

## Case transfer and recovery

Use an independent trusted channel to retain the printed SHA-256 of the package manifest. A digest establishes byte consistency against that reference. It supplies no identity assurance. Use only trusted packages from your deployment.

From the project root, these commands use investigation ID 1 as an example. Both output directories must be new. Choose a protected storage location with space for the selected database rows and files.

```powershell
$py = '.\.venv\Scripts\python.exe'
$digest = & $py -m tools.case_package data/transfer --db netcause.db --case 1
if ($LASTEXITCODE) { throw 'Export failed' }
& $py -m tools.case_package data/restored --restore data/transfer --digest $digest
if ($LASTEXITCODE) { throw 'Restore failed' }
& $py -m tools.database_health --db data/restored/case.db
```

An export copies only the selected case tables, evidence, archived links and related analysis records. Caches and job history are excluded. Reports can be regenerated. Keep any previously issued report bytes separately. Compare the included configuration files to the receiving installation before reproducing an analysis. The receiving app reads its own config directory. A failed operation can leave a partial directory. Do not open it as a completed transfer.

After stopping the other server, set `$env:NETCAUSE_DB = "$PWD\data\restored\case.db"` and launch the dashboard. Verify all files from Case & custody. Preserve the old case until you have compared results.

If the original file was moved outside NetCause, use `python -m tools.case_package --db netcause.db --relocate 1 42 "D:\evidence\example.log"` with the correct case ID and file ID. The operation updates the reference only after recomputing its digest. It never moves the original file.

For an entire-database backup or migration follow [the maintenance protocol](phase-1-checkpoint.md). New databases initialize at version 1. Optional derived tables are created when a feature is used. Never point the live app at a frozen benchmark snapshot.

## Components and data flow

```mermaid
flowchart LR
  User[Investigator] --> UI[Flask and Jinja]
  User --> CLI[Local CLI]
  UI --> Jobs[Single managed worker]
  UI --> Services[Analysis services]
  Jobs --> Services
  CLI --> Services
  Logs[Original files] --> Hash[SHA-256 and parser registry]
  Hash --> Events[(SQLite events and provenance)]
  Events --> Services
  Services --> Runs[(Correlation and integrity runs)]
  Runs --> Trace[Reconstruction and hypotheses]
  Trace --> Reports[Report sections and exports]
  Services --> Reports
  Events --> Copy[Isolated research copy]
  Copy --> Trials[Source and time experiments]
  Labels[Evaluation labels] --> Validate[Reference metrics]
  Runs --> Validate
```

## Entity relationships

```mermaid
erDiagram
  INVESTIGATIONS ||--o{ EVIDENCE_FILES : owns
  EVIDENCE_FILES ||--o{ EVENTS : produces
  EVIDENCE_FILES ||--o| FILE_ROLLUPS : summarizes
  INVESTIGATIONS ||--o{ CORRELATION_RUNS : scopes
  CORRELATION_RUNS ||--o| RUN_PROVENANCE : records
  CORRELATION_RUNS ||--o{ RELATIONSHIPS : contains
  EVENTS ||--o{ RELATIONSHIPS : endpoint
  INVESTIGATIONS ||--o{ INTEGRITY_RUNS : checks
  INVESTIGATIONS ||--o{ CUSTODY : records
  INVESTIGATIONS ||--o{ WORKSPACE : annotates
  INVESTIGATIONS ||--o{ HYPOTHESES : evaluates
```

Each active link has two event references. The archive keeps original numeric references independently of live cascades.

## Correlation activity and sequence

```mermaid
sequenceDiagram
  actor Analyst
  participant UI as Dashboard
  participant Job as Job manager
  participant DB as SQLite
  Analyst->>UI: Choose case, dates and rules
  UI->>Job: Validate and submit
  Job->>DB: Count events and fingerprint evidence
  alt Matching complete run
    DB-->>Job: Reuse run
  else Fresh analysis
    Job->>Job: Index, match, rank and cap
    Job->>DB: Begin write and check fingerprint
    alt Changed evidence or cancellation
      Job->>DB: Roll back
    else Stable evidence
      Job->>DB: Save links and settings, then commit
    end
  end
  UI->>Job: Poll status
  Job-->>UI: Result or error
```

## Use cases and deployment

```mermaid
flowchart TD
  A[Investigator] --> B[Inventory and verify]
  B --> C[Select scope and correlate]
  C --> D[Inspect candidate sequences]
  D --> E[Annotate and report]
  D --> F[Assess missing evidence]
  F --> B
  R[Researcher] --> G[Compare isolated trials]
  G --> H[Check derived reference metrics]
  subgraph Windows workstation
    Browser -->|Loopback port 5000| Flask
    Flask --> SQLite
    Flask --> LocalFiles[Uploads and configuration]
  end
  Browser -->|Graph dependency| CDN[vis-network]
```

**Demo sequence.** Start with Demo, inspect a source event and trace its tunnel address assignment. Open the reconstructed path and point out order uncertainty. Run a source sweep, compare changes in supported questions and inspect a missing intermediate record. Save a finding and export a report with the case section selected. End with the strict reference-pair metrics and explain why temporal proximity can add weak candidates.
