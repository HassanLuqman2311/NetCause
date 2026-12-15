# Phase 1 checkpoint · 15 December 2026

Start with the [original reference](baseline-2026-12-15.md). Code through `2473769` passed 124 tests, up from 114. The live server returned 200 on 15 GET requests and the manually requested health scan. The page is under **System → Database health**. Scans cover every investigation and use a read-only snapshot. Opening the page skips the scan.

## Data checks

Before changing the active database, a full-size trial verified restore and compared all columns of the original core records with their migrated counterparts, including the union of active and archived links. The active migration made a separate backup. Its SHA-256 matched the sidecar.

| Check | Original | Schema 1 |
|---|---:|---:|
| Events | 590,806 | 590,806 |
| Relationships in active table | 730,526 | 210,643 |
| Active links missing a run | 519,883 | 0 |
| Archived relationships | 0 | 519,883 |
| Evidence files | 39 | 39 |
| Runs | 28 | 28 |

The archive preserves links for missing runs 4, 5 and 8. Run 15 records 36 links with none remaining. Run 28 has reversed dates. Both remain flagged for review. Active foreign key and ownership checks passed.

## Comparison

Use a fresh output path outside the frozen reference directory.

```powershell
$base = 'data/baselines/2026-12-15-7ba4f82'
.\.venv\Scripts\python.exe -B -m tools.compare_baseline "$base/baseline.db" data/baselines/repeat-01.json --reference "$base/before.json" --migrate-copy 519883
```

Three separate comparisons after the schema, template and health changes found no differences in the measured analytical outputs. The 13 extracted templates matched their active predecessors after whitespace cleanup.

| Seconds | Baseline | Health checkpoint |
|---|---:|---:|
| Sufficiency first / warm | 0.046 / 0.020 | 0.051 / 0.019 |
| Missing evidence first / warm | 0.917 / 0.009 | 0.877 / 0.009 |
| Fresh correlation median | 2.908 | 5.769 |
| Reused correlation median | 0.039 | 0.075 |
| Full time integrity | 4.453 | 7.529 |

Fresh correlation medians across the three runs were 1.438, 6.182 and 5.769 seconds. Treat speed as unresolved. An additional test held the application code constant and alternated the order of original and migrated database copies across eight pairs. Median fresh times were 5.711 and 5.839 seconds respectively (+2.3%). All 16 trials reproduced the same 370 scored relationships over 413,183 events. This isolates the schema comparison only. Repeat under controlled load before attributing any change to the code.

## Maintenance

Run these commands from the repository root. Keep the backup and its checksum together. Restore to a new path. A restored pre-migration file can pass structural verification and still report the original foreign key violations.

```powershell
.\.venv\Scripts\python.exe -m tools.database_health --db netcause.db
$snapshot = .\.venv\Scripts\python.exe -m tools.database_health --db netcause.db --backup
.\.venv\Scripts\python.exe -m tools.database_health --db $snapshot --restore-to data/restored-check.db
```

For another version-zero database, review the missing run counts first. Pass their sum to `--migrate EXPECTED_ORPHANS`. This operation reserves database writes until validation finishes. It aborts on an unexpected count or unrelated integrity issues.

## Next checks

Phase 1 remains open. Compare the CLI and dashboard answerability results, consolidate duplicate analysis functions and review configuration, error handling, investigation boundaries and provenance. Run focused tests, the suite and the reference comparison after each material change. Keep performance work separate until the timing variation has been investigated.
