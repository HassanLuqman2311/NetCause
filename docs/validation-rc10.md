# RC10 validation on FOX-01 and RussellMitchell

16 December 2026 · [RC9 baseline](validation-rc9.md) at `e67acdc4edfc916caf74738d6f29a5dcbde73a2d`

## 1. Correlation recall

Both engines used a private database copy with all 590,583 FOX-01 events and 744,582 RussellMitchell events, the same five-minute window and the same default caps. The comparison covers the log investigations. The separate packet captures were excluded. The release comparison pins the RC9 correlation, observation, timeline and raw timestamp modules. Neither engine received activity labels.

| Measure | FOX-01 RC9 | FOX-01 RC10 | RussellMitchell RC9 | RussellMitchell RC10 |
|---|---:|---:|---:|---:|
| Suggested pairs | 1,610 | 1,612 | 50,767 | 50,898 |
| Exact reference hits | 25 / 65 | 26 / 65 | 7 / 4,661 | 137 / 4,661 |
| Exact recall | 38.46% | 40.00% | 0.15% | 2.94% |
| Distinct reference targets reached | 4 / 6 | 4 / 6 | 4 / 19 | 5 / 19 |
| Shared label among pairs labelled at both ends | 25 / 25 | 26 / 26 | 7 / 8 | 137 / 138 |
| Unverified pairs | 1,585 | 1,586 | 50,759 | 50,760 |

Every RC9 pair survived. Neither case gained a known disagreement. Each case gained one pair without labels at both ends. All 42,329 cross-sensor flow matches still agreed on the two withheld directional byte totals.

The largest contribution comes from one RussellMitchell group. The DNS name, web host, client address and timestamp agree for 129 requests. A single DNS event represents the two simultaneous address-family questions. This explains why the number of distinct targets rises by only one. The other 4,333 requests in the previously identified concentration point at a different DNS name and remain unlinked by this rule.

The reference picks a later record by time and event ID for each other source with a shared activity label. This is a derived recall measure. AIT labels cannot establish session identity or overall precision. These two cases informed development, so results on them do not establish accuracy on new datasets.

### Evidence required for the added links

- **Reverse DNS** uses the VPN peer's address. Within 30 seconds of assignment and inside the configured windows, two to four distinct DNS sensors must record a PTR question for that exact address on the same tick, with at least two distinct client addresses. Repeated reports collapse to the first row per sensor. Competing assignments, conflicting clients on one sensor, disconnections and scope filters limit matches.
- **Web and DNS** requires a crowded tick, the same client, one A and one AAAA question for the same name, and agreement with the web virtual host or a named access log. Each request must have a distinct path, the same agent and method, and a 4xx result. Mixed and oversized groups are excluded. Only 17–512 requests are eligible under default rules. The shared DNS row represents context for the group. Tied timestamps cannot establish lookup order or causation.
- Use `{"name_check": 0}` in the advanced correlation settings for the prior rules. The new comparison operates on the stored evidence. The timestamp-offset simulation disables this lookup for all its offsets, including zero, because the stored times in that experiment differ from the simulated times.

## 2. Long recording gaps

### Irregular observations from two DNS sensors

The replay used 17,643 unique paired observations on FOX-01 and 19,797 on RussellMitchell. It preserved original file order and examined every interval over 30 minutes between consecutive matching lookups on the reference side. The longest intervals were 43,389 and 7,867 seconds. Inactivity and lack of matching lookups can both explain these gaps.

At each gap the replay applied either a single change or a sustained change to the other sensor in its own file order. An exact hit requires both event IDs and the correct class. The replay tests the paired classifier on copies of the matched observations. Its inputs retain original timing and order. It does not test ingestion or prove real clock changes.

| One replay at each boundary | RC9 | RC10 | Unchanged control flags | Additional flags |
|---|---:|---:|---:|---:|
| FOX-01 sustained | 0 / 14 | 13 / 14 | 0 | 0 |
| FOX-01 isolated | 0 / 14 | 13 / 14 | 0 | 0 |
| RussellMitchell sustained | 0 / 5 | 5 / 5 | 0 | 0 |
| RussellMitchell isolated | 0 / 5 | 5 / 5 | 0 | 0 |

Each of the +8, +30 and −120 second trials produced these same scores. The three trials reuse the same boundaries. RC9 skipped a file pair when it contained an inversion anywhere. RC10 checks the consecutive local observations in both recording orders, requires distinct reference times around a gap and looks past repeated timestamps within a bounded window. One FOX-01 boundary still failed the local order check. A short return at file end requires tighter agreement. All added findings are provisional.

### One clock with irregularly missing samples

A separate controlled replay selected 33 FOX-01 and 68 RussellMitchell nonoverlapping periodic blocks of 16 real timestamps. On copies, it omitted one tick on either side, inserted an approximately one- or two-hour pause in whole periods and introduced an isolated or sustained change of 45% of one period. RC9 missed all 202 changes. RC10 identified 66 / 66 on FOX-01 and 136 / 136 on RussellMitchell. No unchanged control was flagged across the 101 blocks.

This test deliberately selects regular segments. The rule checks for repeated single periods on each side, allows one interval spanning two or three periods per side, and rejects excessive accumulated uncertainty. Whole-period shifts, arbitrary inactivity and very sparse clocks can remain indistinguishable. Select the RC9 option in **Evidence across gaps** for the earlier behavior.

### Regression checks

The original investigations produced the same findings. FOX-01 had one out-of-order event, 69 gaps and three source types with assumed time zones. RussellMitchell had 14 out-of-order events, 33 gaps and three such source types. No sustained shift was detected on the unmodified logs. The original short-window replay retained 610 / 686 and 660 / 864 exact classifications respectively. Two additional seeds, mixed intervals, bursts, continuous timing, sparse schedules and the independent NTP gap study produced no lost hits or additional unmatched flags.

## 3. Performance

The final full-case comparison alternated engine order. Each repetition forced a new run including event loading and database writes, checked immediate cache reuse against the saved run ID, then ran the timeline checks. The case data was identical within a comparison. Timings below are medians from this machine.

| Case | Repetitions per engine | Fresh RC9 → RC10 | Cached RC9 → RC10 | Timeline after correlation RC9 → RC10 |
|---|---:|---:|---:|---:|
| FOX-01 | 6 | 2.794 → 2.790 s | 39.9 → 36.9 ms | 2.659 → 2.806 s |
| RussellMitchell | 4 | 16.173 → 13.451 s | 54.9 → 47.9 ms | 3.840 → 2.939 s |

FOX-01 fresh time was effectively unchanged. RussellMitchell fresh time fell 16.8% in this batch. Individual RussellMitchell RC9 runs ranged from 10.63 to 21.91 seconds and RC10 from 8.73 to 18.53 seconds. Host load varied substantially. The FOX-01 timeline was 147 ms slower after correlation in this batch. The previous batch with the same timeline code showed the opposite ordering (1.19 → 1.11 s).

A separate alternating benchmark ran timeline analysis alone on the same copy. The FOX-01 median over ten runs per engine was 2.267 → 2.166 seconds. The RussellMitchell median over six runs per engine was 3.588 → 3.519 seconds. Event totals, source statistics, file summaries, anomaly counts, missing timestamps, normalization and relative offsets were equal throughout. The variation between batches limits conclusions about small speed differences.

An earlier development build had slower RussellMitchell correlation, including a 16.44 → 19.35 second comparison. The final engine avoids building lists for unique tuples, reuses unicast checks within a run and uses `orjson` for Suricata flows. The standard decoder remains available for legacy data and offline environments. All 413,473 RussellMitchell flow records produced identical decoded values and types. All 50,898 candidate links preserved their event IDs, categories, scores, matched fields and explanations after optimization.

## Reproduction

Use a Git checkout with the pinned RC9 commit and the private database containing both investigations. The comparison runner writes to a disposable copy. The replay tools read from the source database and modify only in-memory samples.

~~~powershell
python -m tools.case_comparison netcause.db FOX-01 --repeats 6
python -m tools.case_comparison netcause.db RussellMitchell --repeats 4
python -m tools.case_gaps netcause.db FOX-01 RussellMitchell
python -m tools.case_gaps netcause.db FOX-01 RussellMitchell --jump 8
python -m tools.case_gaps netcause.db FOX-01 RussellMitchell --jump -120
python -m tools.case_gaps netcause.db FOX-01 RussellMitchell --schedules
python -m tools.case_clocks netcause.db FOX-01
python -m tools.case_clocks netcause.db RussellMitchell
python -m tools.clock_controls
python -m tools.irregular_study
python -m tools.gap_study data/release-verification/independent
python -m pytest -q
~~~

The NTP study requires the separate local validation files. No investigation data or private validation files are included in this release.
