# RC13 session matching and independent validation

16 December 2026 · [RC12 baseline](validation-rc12.md) at `072ec3eaf135a3d02e75e44b4be30178b758ab5a`

## Phase 1 · Connection intervals

The optional **Include Zeek sessions across files** setting matches requests and flows in distinct files within one case. It requires agreement on recording host, directed addresses, ports and protocol. An HTTP request with no protocol uses TCP. A request must fall within exactly one observed interval and the correlation window. A missing duration covers only the start tick. The matcher rejects tied starts, overlapping intervals at the request time, conflicting UIDs and unsupported protocols. The repeat limit defaults to 16 per flow. An absent host on both records cannot disambiguate recorders. Separate investigations are advisable for unrelated captures.

For validation, the adapter projects real Zeek TSV into separate normalized connection, DNS and HTTP files without payloads, UIDs or raw lines. Only the scorer sees UIDs. A request with exactly one matching connection UID in the slice defines a reference pair, regardless of event ID order. Predictions without a reference match count against measured precision. A test changes only the withheld mapping and checks that predictions stay fixed. The adapter tests correlation after normalization. Production imports use Zeek JSON Lines. Two extra local fixtures named `ipv6` and `m57-long` have masked timestamps on every row and were excluded from time-based scoring.

| Independent recording | Unique reference pairs | RC12 hits | RC13 hits | Unmatched RC13 predictions |
|---|---:|---:|---:|---:|
| RITA hour 5 | 15,373 | 0 | 15,373 | 0 |
| RITA hour 10 | 14,155 | 0 | 14,149 | 0 |
| RITA hour 14 | 14,548 | 0 | 14,193 | 0 |
| RITA hour 19 | 13,969 | 0 | 13,969 | 0 |
| CTU 7-2 through 7-6 | 236 | 0 | 236 | 0 |

The four [RITA](validation-rc4.md) hours were held out from RC13 development. Recall was 57,684 / 58,045 (99.38%). The [CTU](validation-rc7.md) files are previously used regression recordings. RC12 emitted zero links for these Zeek-only cases, so its precision is undefined. Both collections are independent of the two AIT cases. Their UIDs identify sessions within one capture. They cannot validate cross-recorder identity or the AIT activity links.

Saving about 14,000 extra links per RITA hour increased single-run in-memory correlation from 0.37–0.42 s to 0.77–0.91 s in the final replay. This feature is off by default. The time includes matching and database writes, excluding fixture loading.

## Phase 2 · DNS sessions

A client lookup group with repeated reverse and forward questions may lack one negative secondary-family response. Every positive address, reverse match, process and other response count must still agree. In a separate EVE file the matcher requires a unique UDP exchange for each question, matching addresses, ports and transaction number, a direct positive address for the client and a successful authority response for the other family. Checks are restricted to the same second and the selected time range. The explanation includes the EVE file and lines. This recovered **15 RussellMitchell reference pairs**. The web event represents a simultaneous request group. Its ID does not establish which request triggered the lookup.

The offline EVE check withholds recorder-local flow IDs and compares them after pairing. All 48,823 checked FOX-01 replies out of 49,365 available and all 98,628 checked RussellMitchell replies out of 99,292 available agreed with the query's flow ID. The remaining replies were unpaired. The six exchanges supporting the new RussellMitchell group had six distinct flow IDs, and all nine response records agreed with their queries. An ID confirms flow agreement only. A flow can carry multiple transactions, and this check cannot establish the downstream HTTP association.

## Phase 3 · Terminal sessions

A unique authentication and audit command match anchors a short check of indexed lines in each log. The sudo opening and closing must agree on the target account and second. The audit credential, start and end records must agree on process ID, terminal, account and result. An earlier command receives context only after a corroborated account switch, with matching user, terminal, directory and target within 60 seconds. This recovered **four more RussellMitchell reference pairs**. Explanations contain event IDs without command text. Nearby commands are context only.

Set `session_check` to 0 for RC12 matching. The new default checks use the existing activity rules. Restricted sources, time bounds and address filters can remove corroborating evidence.

## Phase 4 · Full cases

Both engines used the same indexed copy, default limits and 300-second window. No relationship was removed. The scorer uses the unchanged nearest later event in each other source sharing at least one AIT activity label, breaking time ties by ID. Labels are used only after correlation. The two cases were used in development. These reference pairs measure agreement with a convention for broad labels, not adjudicated causality.

| Metric | FOX-01 RC12 | FOX-01 RC13 | RussellMitchell RC12 | RussellMitchell RC13 |
|---|---:|---:|---:|---:|
| Events | 590,583 | 590,583 | 744,582 | 744,582 |
| Relationships | 1,650 | 1,650 | 51,013 | 51,032 |
| Exact reference pairs | 64 / 65 | 64 / 65 | 252 / 4,661 | 271 / 4,661 |
| Recall | 98.46% | 98.46% | 5.41% | 5.81% |
| Distinct targets reached | 6 / 6 | 6 / 6 | 10 / 19 | 10 / 19 |
| Pairs with a common label / both labelled | 64 / 64 | 64 / 64 | 252 / 253 | 271 / 272 |
| Pairs missing a label on at least one side | 1,586 | 1,586 | 50,760 | 50,760 |
| Exact hits / all links | 3.879% | 3.879% | 0.494% | 0.531% |

The RussellMitchell gain is 19 pairs, or 7.54% more hits. Of 4,390 remaining misses, 4,333 are web requests from a 13-second burst assigned to a single later DNS lookup. The two sides share a broad stage label but have different tool labels and hostnames. RC13 leaves these unresolved. They remain in the denominator. The audit found 12 misses with identical label sets, 4,337 with one common label and distinct labels on both sides, and 41 other partial overlaps.

All 19 additions hit the reference. RussellMitchell agreement among pairs labelled on both sides increased from 99.60% to 99.63%. One prior disagreement remains. These fractions cannot establish precision across all links. In a separate check all 42,329 cross-recorder flow pairs on RussellMitchell agreed on both withheld byte totals in both versions. No such pairs were present on FOX-01.

## Phase 5 · Performance and regression checks

The first candidate preserved FOX-01 matches but missed the RussellMitchell speed goal. Fresh medians across four alternating rounds were 18.97 s for RC12 and 22.10 s for the candidate. Timeline medians also varied, from 3.82 to 4.33 s with unchanged logic. The revised implementation compares two endpoints directly, reuses normalized sensor names, avoids a second pass to count folded events and preserves the original JSON encoding with a shorter path for single flow matches.

The final comparison used six fresh runs per version per case, alternating order on one machine. Each fresh run includes database writes. The tool also checks immediate cache reuse, stable event pairs and timeline counts, and rejects truncation. Absolute times vary with load. Compare each column pair within this experiment.

| Median | FOX-01 RC12 | FOX-01 RC13 | RussellMitchell RC12 | RussellMitchell RC13 |
|---|---:|---:|---:|---:|
| Fresh correlation | 3.046 s | 2.947 s | 22.828 s | 20.772 s |
| Correlation CPU | 2.914 s | 2.836 s | 19.711 s | 18.852 s |
| Cached result | 42.15 ms | 40.68 ms | 78.23 ms | 72.77 ms |
| Timeline | 2.503 s | 2.513 s | 4.660 s | 4.577 s |

Both engines had one slow RussellMitchell trial (52.19 s and 50.93 s, included). Median fresh correlation was 3.2% lower on FOX-01 and 9.0% lower on RussellMitchell. These measurements do not guarantee a speedup on other systems. No timestamp classifier changed. Timeline counts and normalization checks stayed identical. The FOX-01 timeline median was 10 ms higher.

Every RC12 pair retained the same category, score, elapsed time, matched fields and explanation. The eight earlier address-only RITA checks retained the same predicted sets. On five [HDFS windows](validation-rc8.md), independently logged DataNode and NameNode events produced identical sets for both engines. With block IDs withheld during matching, both recovered 197,804 of 257,344 reference pairs among 199,593 predictions (76.86% recall and 99.10% precision). The HDFS comparison checks the unchanged general matching rules, outside the new DNS and terminal checks.

## Reproduction

Use a checkout with the pinned RC12 commit in history, indexed investigations and local fixtures as described in [RC12](validation-rc12.md), [RC8](validation-rc8.md), [RC7](validation-rc7.md) and [RC4](validation-rc4.md). The comparison command creates a temporary copy beside the source database. Allow space for that copy and the new runs. For the audit, supply the full-case run IDs from your own database.

~~~powershell
python -m tools.case_comparison netcause.db RussellMitchell FOX-01 --repeats 6
python -m tools.dns_session_validation netcause.db FOX-01 RussellMitchell
python -m tools.reference_audit netcause.db $baselineRun $candidateRun
$fixtures = 'data/release-verification/independent'
python -m tools.session_validation $fixtures valid_tsv --hours 5 10 14 19
foreach ($day in 2..6) { python -m tools.session_validation $fixtures "ctu-7-$day" }
foreach ($sample in 'proxy','valid_tsv','generic') { python -m tools.independent $fixtures $sample }
python -m tools.sensor_study "$fixtures/hdfs16.part" 20 21 23 24 25
python -m pytest -q
~~~
