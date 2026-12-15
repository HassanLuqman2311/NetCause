# RC12 evidence extraction and correlation validation

16 December 2026 · [RC11 baseline](validation-rc11.md) at `5feb7a7b087287fe547bc103d23ae6f869a7f465`

## 1. Evidence coverage

The evaluation used the same two log investigations as RC11. Separate packet captures were excluded. Existing evidence hashes, primary event IDs and activity labels stayed fixed. The supplemental index contains normalized records with a UTC timestamp, file ID and source line. New imports collect them in the same transaction. Backfill verifies the original file hash before and after parsing and excludes every line already represented by a primary event.

| Observations | FOX-01 | RussellMitchell |
|---|---:|---:|
| Recorded input lines | 1,407,359 | 1,836,099 |
| Primary events, unchanged | 590,583 | 744,582 |
| dnsmasq replies | 220,231 | 211,876 |
| Forwarding records | 141,723 | 125,174 |
| Cached results | 20,655 | 31,158 |
| Suricata DNS questions | 50,102 | 95,134 |
| Suricata DNS answers | 49,365 | 99,292 |
| Suricata TLS | 29,278 | 119,638 |
| Suricata HTTP | 4,838 | 5,696 |
| Previously unindexed Suricata flows | 115,445 | 0 |
| **New supporting observations** | **631,637** | **687,968** |
| Remaining unrecognized lines | 185,139 | 403,549 |

The share of recorded lines represented by an event or supporting record rose from 41.16% to 81.85%. This measures extraction coverage. Statistics, unsupported record types and malformed lines can remain outside both streams. A negative DNS reply is recorded without an address. A forwarding destination is a resolver, never an answer. The supplemental index does not generate new labelled events or timestamp anomalies.

Building the index once on the comparison copy took 9.75 seconds on FOX-01 and 16.93 seconds on RussellMitchell, including file verification. On the live case database the same operation took 9.30 and 15.82 seconds. These costs are separate from correlation. New imports now perform extra parsing and writes. Full end-to-end reimport speed was not benchmarked.

## 2. Matching rules and staged results

The first change verifies short request sequences. A web hostname resolves to the server address. A single parameter names a second domain queried at the same time by the server and an upstream observer. Both record A and AAAA questions. The server's DNS log supplies a single address and two EVE files must agree on the TLS name, destination, ports and time within one second. The request group shares its client, log, method, path, parameter and agent. Up to 32 requests over 60 seconds are eligible, with gaps no longer than five seconds and at least 90% distinct values. The next unique request within 45 seconds must share this pattern to receive context. Only the anchor parameter supplies the name. This step recovered two FOX-01 pairs and 31 RussellMitchell pairs.

The second change recognizes repeated reverse and forward lookups of the web client. One observer must have seen the VPN peer earlier. The matching DNS process must return the queried names and resolve them back to the client, with complete address-family counts on the same tick. Ambiguous clients and incomplete or conflicting response groups are excluded. The destination is the first ID representing an independently matched web group with a simultaneous hostname lookup. The rule recovered 55 more RussellMitchell pairs. These links describe activity context. The representative ID cannot identify which tied request triggered a lookup.

Both checks require the existing activity rules and the default source scope or a scope including VPN, DNS, Apache and Suricata. Address-filtered runs abstain from these checks. Set `{"resolution_check": 0}` in Advanced rules to disable the two additions. Explanations cite the supporting files and lines.

## 3. RC11 comparison

| Metric | FOX-01 RC11 | FOX-01 RC12 | RussellMitchell RC11 | RussellMitchell RC12 |
|---|---:|---:|---:|---:|
| Relationships | 1,648 | 1,650 | 50,927 | 51,013 |
| Exact reference hits | 62 / 65 | 64 / 65 | 166 / 4,661 | 252 / 4,661 |
| Recall | 95.38% | 98.46% | 3.56% | 5.41% |
| Distinct reference targets reached | 5 / 6 | 6 / 6 | 7 / 19 | 10 / 19 |
| Shared label if both ends labelled | 62 / 62 | 64 / 64 | 166 / 167 | 252 / 253 |
| Pairs missing at least one label | 1,586 | 1,586 | 50,760 | 50,760 |

All 88 additions matched the reference. Every RC11 pair retained both event IDs, matched fields, category, score, time difference and explanation. All 42,329 paired sensor flows still agreed on both withheld directional byte counts. The previous label disagreement remains. The timestamp classifier was unchanged and the normalization and anomaly counts agreed.

The reference chooses the nearest subsequent record in each other source with a shared activity label, using event ID for time ties. Both cases informed development. Neither engine read labels during matching. Sparse labels and the concentration of pairs on a few targets limit what these results establish about precision or generalization. Of 4,409 RussellMitchell misses, 4,333 are concentrated on a different hostname from the web requests. The new observations cannot establish that these belong together. One FOX-01 reference pair remains unmatched.

Independent Zeek regressions preserved all RC11 pairs across eight samples. The proxy sample retained 407 / 407 hits, three hourly samples retained 28,569 / 43,237 and four hours with source semantics hidden retained 36,664 / 56,347. These projections do not independently validate the new DNS and TLS activity chains.

## 4. Speed

Both versions ran on the same indexed disposable copy at the default 300-second window and caps. The tool alternated execution order, forced fresh runs including database writes, verified immediate cache reuse, checked pair stability and rejected truncated runs. Values are medians from one computer.

| Median | FOX-01 RC11 | FOX-01 RC12 | RussellMitchell RC11 | RussellMitchell RC12 |
|---|---:|---:|---:|---:|
| Repetitions per version | 6 | 6 | 4 | 4 |
| Fresh correlation | 1.403 s | 1.392 s | 7.931 s | 7.839 s |
| Correlation CPU | 1.352 s | 1.359 s | 7.125 s | 7.125 s |
| Cached result | 19.88 ms | 20.19 ms | 26.45 ms | 26.45 ms |
| Timeline | 1.109 s | 1.092 s | 1.689 s | 1.681 s |

The small differences are consistent with similar speeds. These runs do not establish a speedup on other machines.

## Reproduction

Use a checkout with the pinned RC11 commit in its history. Index the case database as described in the [README](../README.md). The comparison commands create temporary copies. The Zeek checks require local validation files.

~~~powershell
python -m tools.case_comparison netcause.db FOX-01 --repeats 6
python -m tools.case_comparison netcause.db RussellMitchell --repeats 4
python -m tools.independent data/release-verification/independent proxy
python -m tools.independent data/release-verification/independent valid_tsv
python -m tools.independent data/release-verification/independent generic
python -m pytest -q
~~~
