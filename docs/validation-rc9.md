# RC9 validation on FOX-01 and RussellMitchell

16 December 2026 · Baseline [RC8](validation-rc8.md) at `aa8eddebddc959affea1ca8c0cdbfce82f8af5ee`

## Scope and method

The comparison used a private copy of the two normalized log investigations, including their full time ranges. The 13 separately processed packet captures are outside these totals. The engines had the same event IDs, timestamps, scope, five-minute window, caps and database helpers. Neither matcher saw AIT labels. Byte totals were withheld from sensor matching. The RC8 engine and clock parser came from the pinned commit. Only derived results on the test copy were written.

## Correlation

| Full log case | Events | RC8 links | RC9 links | RC8 → RC9 single-field links | Exact reference hits in each |
|---|---:|---:|---:|---:|---:|
| FOX-01 | 590,583 | 1,610 | 1,610 | 1,327 → 1,327 | 25 / 65 |
| RussellMitchell | 744,582 | 150,055 | 50,767 | 148,723 → 7,106 | 7 / 4,661 |

FOX-01 retained the identical pair set. On RussellMitchell the new rules removed 141,617 weak links. A flow export can arrive well after the activity. Where a request lacks a destination and the flow has usable active times, address-only candidates must overlap that interval within one second. The default assumes DNS on port 53 and HTTP over TCP. Nonstandard DNS and HTTP/3 can escape this check. Historical runs are retained. Use `{"flow_check": 0}` in Advanced rules for the RC8 comparison.

RC9 added 42,329 observations linked across distinct Suricata hosts. It requires the same directed transport tuple, matching directional packet counts, starts and ends within a second, and export times inside the run window. Ambiguous clusters with a repeated host or more than eight observations are skipped, as are multicast and limited broadcast addresses. A preliminary test found 12 inconsistent byte comparisons on limited broadcasts. After excluding these traffic classes, all 42,329 retained pairs agreed on both directional byte totals. This is a consistency check on the development data. It cannot establish independent session precision or the number of missed sessions.

Only 25 FOX-01 links and eight RussellMitchell links have labels at both ends. Of those, 25 and seven respectively share at least one label in both versions. No such hits were lost. The remaining 1,585 and 50,759 RC9 links are unverified by this measure. The reference picks the nearest future event in each other source sharing an activity label. Exact recall stayed at 38.46% and 0.15%. These labels do not certify individual links. A reduction in weak suggestions alone cannot measure a precision gain or exclude recall loss.

### Crowded activity and the two 65-minute windows

The FOX-01 window starting 18 January 2022 at 11:55 UTC retained 101 links and 25 of 65 reference pairs. The RussellMitchell window starting 24 January at 03:35 UTC went from 961 to 4,634 links with six of 4,636 exact references in both runs. No run reached the output cap.

In that second window, 4,462 reference pairs associate requests from 14 crowded ticks with just two DNS events. All 14 ticks appear among the 29 web groups with nearby DNS activity. Reconstruction reports their counts and sample IDs separately. It does not choose a winning request or turn those groups into thousands of asserted matches. Across the full cases, 1,338 groups covered 415,125 FOX-01 requests and 1,241 groups covered 60,613 RussellMitchell requests. A run stores the first 50 examples and totals for all groups. Narrow the time range to inspect a busy period.

## Label accounting

| Case | Annotated lines | Exact event | DNS context | Other raw lines | File outside import |
|---|---:|---:|---:|---:|---:|
| FOX-01 | 456,884 | 425,713 | 29,596 | 172 | 1,403 |
| RussellMitchell | 61,862 | 25,691 | 35,689 | 397 | 85 |

The coverage tool checks imported file hashes. Adjacent forwarding or reply lines with consistent DNS context and overlapping labels can point to an existing query. The tool keeps that association separate from direct event labels. Unsupported lines and files remain visible in the audit. The underlying parsers and historical event IDs did not change.

## Timeline integrity

Real file order, gap counts, per-source statistics and relative offsets agreed across versions. FOX-01 had one out-of-order record, 69 gaps and three source types with assumed time zones. RussellMitchell had 14 out-of-order records, 33 gaps and three such source types. Neither case showed a sustained step. No timestamp was corrected.

Raw verification matched all 1,384 sampled FOX-01 events. RussellMitchell went from 1,424 matches and 302 unreadable audit timestamps to 1,726 matches. A separate check matched all 18,740 Linux audit epochs against their stored UTC values within the verifier tolerance.

For classification, seed 173 samples up to 100 nondecreasing 32-event blocks per source with at least four distinct times. Each yields an unchanged control, one isolated change and a sustained shift. Both changes subtract the same 8, 30 or 120 seconds at the same location. Hits require both the correct event and class. Some changes fall inside long gaps and never produce a visible reversal.

| Case | Exact RC8 → RC9 | Sustained RC8 → RC9 | Isolated in both | Controls flagged in both |
|---|---:|---:|---:|---:|
| FOX-01 | 607 → 610 of 686 | 293 → 296 | 314 | 0 / 343 |
| RussellMitchell | 659 → 660 of 864 | 314 → 315 | 345 | 0 / 432 |

The new local spacing check requires six positive surrounding gaps. A return to the prior timeline must be unusually fast even compared with the shortest gap. The next elapsed interval must fit the surrounding range. The result remains provisional, since a sudden burst can have a similar pattern. Disable Local spacing to use RC8's interval rules. Two additional seed checks (301 and 777) gained two classifications on each case in total with no lost hits. These resamples can overlap. The separate mixed, burst and continuous synthetic controls showed no changes.

## Performance

Medians in seconds from alternating the order of RC8 and RC9 on the same machine and database. Fresh runs include loading, matching and saving. Each cache lookup had to return the freshly saved run ID. Timeline timings were repeated separately after the final indexed bounds optimization.

| Case | Fresh RC8 → RC9 | Cache RC8 → RC9 | Timeline RC8 → RC9 | Repeats per engine, fresh / timeline |
|---|---:|---:|---:|---:|
| FOX-01 | 2.928 → 2.875 | 0.0403 → 0.0404 | 1.426 → 1.340 | 6 / 6 |
| RussellMitchell | 27.715 → 19.018 | 0.0687 → 0.0509 | 2.989 → 2.317 | 2 / 4 |

The RussellMitchell fresh runs took 27.76 and 27.67 seconds on RC8 and 19.57 and 18.46 seconds on RC9. Its median fell by 31.4%. FOX-01 fresh and cached results are close enough to treat as effectively unchanged. Host load varied substantially across test sessions. These observations do not guarantee the same speed on every run. Source summaries, file statistics, anomaly counts and relative offsets were checked against RC8 on every final timeline repetition.

The first Missing Evidence calculation after clearing application caches took 6.40 → 4.94 seconds for FOX-01 and 52.71 → 13.56 seconds for RussellMitchell. Comparison used the same saved runs in both versions, with 103,146 events in the FOX-01 scope and the entire RussellMitchell case. The ordered gap lists had identical SHA-256 digests. Sufficiency remained at 91.7 and 93.7 out of 100 for those runs. The gap check reads the relationship endpoints once and reuses them for multiple questions. Above 200,000 relationships it falls back to bounded database queries. These single observations include variable filesystem caching.

## Reproduction

Run in a Git checkout with the pinned revision available and a private database containing both imported cases. Use the corresponding local dataset roots for the coverage commands. The paired runner makes its own temporary database copy and needs space for that copy and derived runs.

~~~powershell
python -m tools.case_comparison netcause.db FOX-01 RussellMitchell --repeats 2
python -m tools.case_comparison netcause.db RussellMitchell --start 2022-01-24T03:35:00.000+00:00 --end 2022-01-24T04:40:00.000+00:00
python -m tools.case_clocks netcause.db FOX-01
python -m tools.case_clocks netcause.db RussellMitchell
python -m tools.irregular_study
python -m tools.label_coverage data/fox --investigation FOX-01 --db netcause.db
python -m tools.label_coverage data/russellmitchell --investigation RussellMitchell --db netcause.db
python -m pytest -q
~~~
