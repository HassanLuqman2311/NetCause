# Accuracy and speed · 15 December 2026

The comparison point is [RC2](validation-rc2.md) at commit `4b55d16`. Only analysis results on disposable copies were written. The default VPN timing anchor, scoring weights and five-second tolerance stay in place. Existing saved runs retain their original results. Start new correlation and time integrity runs to use the revised rules.

## Phase 1 · Correlation

The fixed FOX-01 scope contains 413,183 events between 11:55 and 13:00 UTC on 18 January 2022. Of those, 411,033 have labels. Using the RC2 derived reference definition with a 300-second window gives just 65 cross-source reference pairs. The new full-window evaluator finds nearest successors by scanning labelled events in reverse time and ID order. Tests compare it with the original exhaustive evaluator on overlapping labels and tied timestamps. Labels are read only for scoring, after both engines run.

| Full scope | Reference hits | Suggested links | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| RC2 | 9 | 370 | 2.43% | 13.85% | 4.14% |
| RC3 | 25 | 414 | 6.04% | 38.46% | 10.44% |

All 370 previous pairs survived. Of 44 new pairs, 16 matched the reference. The other 28 require review. Shared client addresses, particularly behind NAT, are weak evidence. Most of the 414 links fall outside the narrow reference. A missed match can reflect missing labels, different endpoints, the reference definition or an unrelated link.

| Same 20 selected minutes as RC2 | Hits out of 63 | Links | Precision | Recall | Micro F1 | Extra links in 27 background windows vs RC2 |
|---|---:|---:|---:|---:|---:|---:|
| RC2 | 9 | 119 | 7.56% | 14.29% | 9.89% | 0 |
| Trial retaining small address ties across sources | 25 | 184 | 13.59% | 39.68% | 20.24% | 197 |
| RC3 restricted client ties | 25 | 144 | 17.36% | 39.68% | 24.15% | 3 |

The selected minutes informed development. The full scope overlaps them and is a wider replay of the same case. Neither establishes generalization to a new investigation. The 27 background windows contain no reference pairs, so recall is undefined. The ten dense slices still produced no default links. With optional HTTP anchors the 20 selected minutes improved from 20/1,769 to 36/1,794 hits per suggested link. Precision remains low, so this setting stays optional.

- For a shared client IP, incoming matches normally keep the nearest three records per source lane. Across distinct sources, DNS queries and HTTP requests separated by more than zero and at most 60 seconds can retain the complete nearest tied group. The incoming address group must fit within `tie_limit` (default 16). Equal timestamps within the group cannot establish order. No additional score is given. Set `tie_limit` to 0 for the strict cap.
- A later VPN disconnect matching the account and public peer stops tunnel evidence at the disconnect timestamp. This cannot resolve concurrent sessions with identical identifiers or absent boundaries. Set `respect_disconnect` to 0 for legacy comparisons. Other shared identifiers can still produce separate associations.
- Timing candidates use sorted positions per source. The index avoids repeatedly scanning dense single-source stretches. Cached results from RC2 cannot satisfy a new run.

## Phase 2 · Timestamp reversals

| Exact file, line and type | Hits | Predictions | Injections | Precision | Recall | Controls flagged |
|---|---:|---:|---:|---:|---:|---:|
| Original simulation, RC2 | 52 | 54 | 60 | 96.30% | 86.67% | 0/60 |
| Original simulation, RC3 | 60 | 60 | 60 | 100% | 100% | 0/60 |
| Additional simulation, RC2 | 36 | 52 | 80 | 69.23% | 45% | 0/160 |
| Additional simulation, RC3 | 80 | 80 | 80 | 100% | 100% | 0/160 |

The additional simulation uses seed 62041, intervals of 1.5 to 5 seconds, slight jitter and 6 to 12 second injections. Controls include irregular traffic, duplicate timestamps, pauses and small reversals. These are controlled periodic signals. Performance on irregular operational logs remains uncertain. A separate Windows fixture check again agreed on all 1,601 timestamps and all ten backward transitions over five seconds. That verifies transition locations only.

For an observed reversal, five intervals before and four after it must all fall within 10% of the median. The detector considers the deviation from this schedule and checks whether the next record resumes the original schedule or the shifted one. Insufficient or inconsistent evidence falls back to the fixed rule. The Integrity page allows fixed tolerance alone. Forward changes without an observed reversal are outside this check. No evidence timestamps are altered.

## Phase 3 · Performance and reproduction

One warm-up per engine, then six timed runs each, alternating which engine runs first on the same disposable copy. The benchmark loads only the two named RC2 modules from the pinned Git object. Both use the same local Python, SQLite and shared helpers. Timing excludes copying, migration and reference scoring.

| Median wall time | RC2 | RC3 |
|---|---:|---:|
| Fresh correlation | 1.331 s | 1.284 s |
| Reuse | 38.9 ms | 36.4 ms |
| Full time integrity | 7.756 s | 6.752 s |

All 73 stored anomaly keys matched across versions. A separate integrated replay of the RC2 baseline had fresh correlation at 1.259 s, reuse at 36.4 ms and full time integrity at 3.166 s. Warm Sufficiency and Missing Evidence took 20.6 ms and 10.2 ms. The strict comparison flagged the new link count and digest as expected. The five existing case summaries, question and gap digests, visibility and integrity counts were unchanged. Absolute times vary with system load. Compare the two columns within a row. These measurements do not guarantee a speedup on every dataset.

Run from a Git checkout containing the RC2 commit and the local labelled case. The last two commands use the original standalone benchmark backup and its specific archived relationship count. Never supply a live database as the backup.

```powershell
python -m pytest -q
python -m tools.validation_study
python -m tools.full_reference
python -m tools.clock_controls
python -m tools.paired_benchmark data/baselines/reference-copy.db correlation --migrate-copy 519883
python -m tools.paired_benchmark data/baselines/reference-copy.db time --migrate-copy 519883
```

See the [RC2 fixture instructions](validation-rc2.md) for independent Windows comparison. Raw case records, fixture files and benchmark databases stay local.
