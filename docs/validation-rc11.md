# RC11 correlation validation

16 December 2026 · [RC10 baseline](validation-rc10.md) at `6571e2fa98bb2eb5741f0a91f7bd7db88800fd61`

## 1. Reference and scope

Both engines used the same private copy of the two log investigations, a 300-second correlation window and the default limits. FOX-01 contained 590,583 events and RussellMitchell contained 744,582. The separate packet captures were excluded. The comparison tool loads the RC10 matching, observation, DNS, time parsing and timeline code from the pinned Git commit.

The reference selects the nearest later event in each other source with at least one common AIT activity label. Event ID breaks ties within the same timestamp. A match requires both event IDs in that order. The engines do not receive the labels. Both investigations informed development. These results measure recall against a derived reference on those cases. They cannot establish general precision or prove that two events share a user, session or cause.

| Measure | FOX-01 RC10 | FOX-01 RC11 | RussellMitchell RC10 | RussellMitchell RC11 |
|---|---:|---:|---:|---:|
| Suggested pairs | 1,612 | 1,648 | 50,898 | 50,927 |
| Exact reference hits | 26 / 65 | 62 / 65 | 137 / 4,661 | 166 / 4,661 |
| Recall | 40.00% | 95.38% | 2.94% | 3.56% |
| Distinct reference targets reached | 4 / 6 | 5 / 6 | 5 / 19 | 7 / 19 |
| Shared label when both ends have labels | 26 / 26 | 62 / 62 | 137 / 138 | 166 / 167 |
| Pairs missing one or both labels | 1,586 | 1,586 | 50,760 | 50,760 |

All RC10 pairs survived. Eleven existing FOX-01 address pairs received extra evidence, raising their scores and changing their category to multi-field. Every one of the 65 new pairs hit the reference. No new pairs lacked labels or had conflicting labels. The original RussellMitchell disagreement remains. All 42,329 RussellMitchell sensor flow pairs still agreed on both withheld directional byte counts. The labelled fraction remains too small to estimate overall precision reliably.

## 2. What changed

- **Cross-sensor reverse lookups** added 22 FOX-01 and 28 RussellMitchell links. Two sensors must first see the assigned VPN peer. During the active assignment a client looks up several addresses including its own, while two sensors see the peer again. The first web request must arrive within 30 seconds with no tied request. The same client must also have an A and AAAA lookup matching the web hostname within 60 seconds. Ambiguous assignments, disconnections, duplicate address-family questions, incomplete evidence and oversized groups block the rule. The run summary and link explanations identify the supporting evidence.
- **Repeated web requests** added 14 FOX-01 links to one DNS target. A previously queried address looks up itself and the client during the sequence. Two sensors observe both address-family questions for the same domain at the last request. Only the final request names that domain in a parameter. Earlier requests provide context through the same client, access log, agent, method, path and parameter with distinct values. The sequence spans at most 30 seconds, with up to five seconds between requests and 3–32 requests. The rule inspects bounded text or a single Base64 value without executing it.
- **Authentication and audit records** added one RussellMitchell link. The records must agree on the host log tree, terminal, working directory, executable name and arguments within the same second. An ambiguous group is rejected. The link explanation omits command text.

The new evidence is applied after existing incoming address and username limits. A synthetic test exposed an early implementation that freed a slot for a weaker match when an existing address pair gained evidence. The final ordering prevents this. Set `{"activity_check": 0}` in Advanced rules to use the RC10 matching behavior. Prior runs keep their original scores and cache keys.

The gains are concentrated. RussellMitchell still misses 4,495 reference pairs. In the large group identified in RC10, 4,333 web requests point to a different DNS name. A shared activity label and proximity alone cannot resolve this discrepancy. Independent session identifiers or DNS response evidence would help adjudicate it.

## 3. Timing and regression checks

Each repetition alternated which engine ran first. A fresh run includes loading, matching, scoring and writing the relationships. The tool verifies the run ID on immediate cache reuse, compares exact pair sets across repetitions and rejects truncated runs. Measurements are medians on this computer.

| Median | FOX-01 RC10 | FOX-01 RC11 | RussellMitchell RC10 | RussellMitchell RC11 |
|---|---:|---:|---:|---:|
| Repetitions per version | 6 | 6 | 4 | 4 |
| Fresh correlation | 1.437 s | 1.430 s | 8.771 s | 7.900 s |
| Correlation CPU | 1.398 s | 1.375 s | 8.133 s | 7.383 s |
| Cache reuse | 20.33 ms | 20.47 ms | 27.85 ms | 26.98 ms |
| Timeline | 1.122 s | 1.134 s | 1.732 s | 1.720 s |

FOX-01 fresh correlation was essentially flat. RussellMitchell took about 9.9% less time. The small differences in FOX-01 cache and timeline times are within the variation of these local measurements. A preliminary test before optimization was slower on both cases. An earlier optimized batch measured 1.454 → 1.432 s and 8.750 → 7.700 s respectively before the final address limit correction.

The matching phase temporarily raises the threshold for full cyclic garbage collection on CPython versions before 3.14. This avoids repeated scans of live indexes. Young generation collection remains active. The setting is process-wide while jobs overlap and is restored after the last job, including cancellation. The optimization alone preserved every pair, score, category, matched field and explanation in both cases.

The timestamp classifier is unchanged. The two versions returned identical normalization counts and anomaly counts. FOX-01 retained one order regression, 69 gaps and three source types with assumed time zones. RussellMitchell retained 14 order regressions, 33 gaps and three source types with assumed time zones.

Separate Zeek regression checks withheld connection UIDs and transport ports. Both versions returned the same pairs on the proxy sample (407 hits out of 407 references), three hourly samples (28,569 / 43,237) and four other hours with source semantics hidden (36,664 / 56,347). These projections exercise general address matching. They do not contain the full activity chains required to validate the new rules independently.

## Reproduction

Run from a checkout with the pinned commit in its history. The comparison tool makes a temporary database copy. The independent checks require separate local Zeek files. Private evidence is excluded from the release.

~~~powershell
python -m tools.case_comparison netcause.db FOX-01 --repeats 6
python -m tools.case_comparison netcause.db RussellMitchell --repeats 4
python -m tools.independent data/release-verification/independent proxy
python -m tools.independent data/release-verification/independent valid_tsv
python -m tools.independent data/release-verification/independent generic
python -m pytest -q
~~~
