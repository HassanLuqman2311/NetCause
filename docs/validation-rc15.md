# RC15 incident coverage and ground-truth audit

[Evaluation protocol](rc15-protocol.md) · [Aggregate measurements](rc15-results.json) · [RC14 comparison](validation-rc14.md)

## 1. Freeze the comparison

Commit `a1dcde5` recorded the incident rules before the new cases were scored. RC14 is pinned at `b357b370b944c197a893dc4f9a5e713d06800e7c`. The first experiment changed evaluation only. A subsequent performance investigation changed how SQLite retrieves two exact-timestamp result sets. Parsing, matching criteria, timestamp analysis, scoring thresholds and the cache signature remain unchanged. Existing cached results can therefore retain RC14 provenance. The incident page evaluates a selected run against the current labels on demand.

Santos and Harrison are previously unused simulated testbeds from the [AIT Log Data Set V2.1](https://zenodo.org/records/19483937). They belong to the same dataset family as the two development cases. These results describe two scenarios. They cannot establish performance on independent production networks.

We used the entire time range of five input types in the no-PCAP releases. They cover DNS, Apache and Horde access logs, VPN, auth and audit. The planned Suricata EVE input was omitted due to transfer and local storage limits. The selected ZIP members were checked by length and CRC32 against the directory. We did not verify whole-archive digests. Each testbed contributed six matching label files. Unsupported monitoring and Apache error label files were excluded. No packet verification is claimed for these two cases.

## 2. Predict before loading labels

Each engine ran four fresh trials per case in alternating order with an immediate cache check after every trial. Each study database held no reference labels until its predictions finished. The harness checks pair stability across repeats and rejects truncation and cache mismatches. It compares the last complete relationship sequences including endpoint IDs, categories, scores, time differences, matched fields and explanations. It also requires identical incident reports after removing run ID and version.

A scenario is one incident. The score counts specific activity episodes, split after more than 300 idle seconds. An episode qualifies only if two distinct source types occur within 300 seconds. One direct cross-source link over that interval reaches the episode. Adding thousands of links to the same episode cannot increase its weight. The source-pair denominator counts distinct eligible source-type combinations separately for each episode. Event coverage counts distinct linked endpoints over all assigned events in eligible episodes. A single link can reach an episode while covering very little of it.

## 3. What both versions found

| Metric | Santos | Harrison |
|---|---:|---:|
| Files imported | 53 | 58 |
| Parsed events | 504,355 | 910,336 |
| Unique predictions | 10,360 | 17,021 |
| RC14 nearest-successor pairs reached | 14 / 4,774 | 17 / 5,937 |
| Distinct reference targets reached | 6 / 16 | 7 / 22 |
| Shared label among links labelled at both ends | 15 / 15 | 17 / 18 |
| Missing a label at either end | 10,345 | 17,003 |
| Episodes reached | 3 / 6 | 3 / 7 |
| Source pairs reached across episodes | 3 / 6 | 3 / 7 |
| Episodes excluded | 6 | 5 |
| Linked events in eligible episodes | 13 / 16,291 | 17 / 439,033 |
| Same episode / different episode / unresolved activity links | 9 / 3 / 3 | 12 / 3 / 3 |

Both engines reached the user-change and escalated-command episodes in each case. Santos also reached WPScan. Harrison also reached the service scan. Both missed the DNS transfer and web command episodes. Santos missed its service scan. Harrison missed WPScan and a directory scan containing 410,508 labelled events.

The episode score answers whether any direct link reaches an activity. It does not measure how completely the incident was reconstructed. The very low endpoint coverage and 27,348 unverified predictions across the two cases remain material gaps. Label agreement is measured on just 33 links. There is insufficient evidence to estimate overall precision.

## 4. Audit the reference independently of predictions

The original RC14 rule takes the next event from each other source within 300 seconds that shares any AIT label. Ties use the event ID. The additional audit below was prompted by the initial results. A separate reimport reproduced both input and label fingerprints, counts, denominators and target totals. It classifies the original pairs without changing which pairs count toward recall.

| Reference check | Santos | Harrison |
|---|---:|---:|
| Published labelled lines in selected files | 47,281 | 486,772 |
| Matched to normalized events by relative file path and line | 20,923 | 439,190 |
| No corresponding normalized event | 26,358 | 47,582 |
| Labelled events without a recognized specific activity | 2 | 2 |
| Labelled events with ambiguous activity | 0 | 0 |
| Original reference pairs sharing a specific activity | 142 | 1,076 |
| Original pairs spanning different activities | 4,630 (96.98%) | 4,859 (81.84%) |
| Original pairs with unresolved activity | 2 | 2 |
| Different-activity pairs ending at one common target, maximum | 4,472 | 4,840 |

The unmapped line counts include 26,328 DNS records in Santos and 47,552 in Harrison. Most are forwarded queries or replies outside the primary DNS query event stream. In each case 26 VPN lines and four auth lines also lack a normalized event. The audit keeps these separate from predictions missing labels. No unmatched line was reassigned to a neighbouring event.

One-to-many reference concentration and different specific activities indicate a weak reference for exact event pairing. Activities can be related across stages. The audit neither labels such pairs as errors nor certifies pairs with the same activity. Excluding all disputed pairs and dividing the existing hits by the smaller denominator would be misleading.

## 5. Performance investigation and follow-up

The first experiment used the base schema in temporary databases. Fresh medians were 34.67 s for RC14 and 33.17 s for the evaluation-only build on Santos. On Harrison they were 114.93 s and 121.79 s. The two versions still used the same lookup logic. This initial comparison did not establish a speed improvement.

The two exact-time lookups in `DNSContext.failed_requests` accounted for most of the sampled SQLite work in a Harrison profile. SQLite could choose to scan an entire source type even with desktop indexes installed. RC15 now uses identical lower and upper bounds on the stored timestamp, ordering by that fixed timestamp and then event ID. This preserves the exact comparison, tie order and limits. Tests exercise both schema layouts, adjacent milliseconds and a third simultaneous query. This change was motivated by holdout timings. The following measurements are a follow-up performance test on known inputs. No matching or label rules were tuned.

We applied the same desktop index setup to both versions before timing, as the dashboard does. Harrison reused a reimported, unlabelled profiling database on the project drive. Santos used a new temporary database. For each testbed the RC14 and candidate engines used the same database. The follow-up excludes import and index creation. One preliminary indexed diagnostic was stopped when its query plan showed the problem. We repeated the completed Harrison comparison to save the timing samples after a Python tuple versus JSON array check stopped the first export. Serialized episode reports matched. The table uses the complete saved trials.

| Median of four per engine | Santos RC14 | Santos RC15 | Harrison RC14 | Harrison RC15 |
|---|---:|---:|---:|---:|
| Fresh correlation | 11.604 s | 5.853 s | 32.105 s | 8.537 s |
| Correlation CPU | 9.320 s | 4.617 s | 25.266 s | 6.695 s |
| Immediate cache hit | 25.36 ms | 30.79 ms | 49.21 ms | 46.70 ms |
| Timeline | 3.538 s | 3.425 s | 5.410 s | 5.421 s |

Fresh medians fell by 49.6% and 73.4% within the respective pairs. Every optimized fresh trial beat the fastest baseline trial for its case. Cache hits bypass the changed queries. The Santos cache median rose by 5.43 ms, and the Harrison median fell by 2.51 ms. The timeline changes are small and mixed. Four observations per engine on one machine cannot rule out latency variation. Database location, statistics and query plans affect performance. Do not compare the original bare-schema times directly to the follow-up indexed times.

The on-demand report averaged 0.33 s on Santos and 3.64 s on Harrison across the two saved runs. It is outside the matching and timeline paths. Both passes produced identical predictions within each RC14 comparison. Original and follow-up scores, coverage and timestamp flag counts agreed.

## 6. Regression checks on the original cases

The full existing FOX-01 and RussellMitchell investigations retained their RC14 evidence and labels. Fresh RC15 runs matched the saved RC14 relationship fields and explanations before commit. Both fresh results were immediately reusable. The incident reports agreed after excluding run identity and version.

| Development control | Relationships | Reached episodes | Linked events in eligible episodes | RC14 reference hits retained |
|---|---:|---:|---:|---:|
| FOX-01 | 1,650 | 3 / 3 | 54 / 4,830 | 64 / 65 |
| RussellMitchell | 51,056 | 6 / 7 | 225 / 25,525 | 295 / 4,661 |

RussellMitchell still missed the DNS transfer episode. The exact-hit counts follow from the [RC14 reference results](validation-rc14.md) and identical relationship sets. These are regression controls and do not increase the number of unseen incidents.

## Reproduction

Use Python 3.12, Git history containing the pinned RC14 commit, and separate directories under `data` containing `gather/<host>/logs` and `labels/<host>/logs`. The case tool imports supported files in sorted path order using 2022 for yearless timestamps. It uses the system temporary directory for disposable databases. The optional `--include-eve` switch changes the input scope. Leave it off to reproduce this comparison.

~~~powershell
python -m tools.incident_study data/rc15/santos data/rc15/harrison --repeats 4
python -m tools.incident_study data/rc15/santos data/rc15/harrison --audit-only
python -m pytest -q
~~~

To reproduce the initial bare-schema timings use evaluation commit `10645dd` with the same first command. The final study tool also accepts `--bare-schema` for a fresh comparison of the updated code without the optional desktop indexes.

The label audit uses a new import without running either matcher. Compare both input and label fingerprints, the mapped event count, expected reference pairs and target count before interpreting its results. The fingerprints identify the ordered input sets used in this study. The saved aggregate file omits raw records and timestamps.

For an existing investigation, open **Hypotheses** and follow **Evaluate incident coverage against AIT labels**. Choose a complete, unfiltered 300-second run with saved provenance and unchanged evidence. The page shows up to 200 episodes. JSON includes all episodes. Label edits can change the report for a saved run, so retain a copy of the reference set with any published evaluation.

Santos and Harrison should now be treated as development cases. For future precision work, obtain independently adjudicated positive and negative event pairs from a different environment. Include unlabelled predictions, and freeze any new matching rules before opening another holdout.
