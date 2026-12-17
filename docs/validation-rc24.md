# RC24 validation against RC23

We compared with [RC23](validation-rc23.md) at `f5512b11a18f7081fe8cd5961cffaa490e22b673`. The [registered plan](rc24-protocol.md) and [measurements](rc24-results.json) separate the new samples from the recordings used to develop the rules. The report contains aggregate results and checksums only.

## 1. Independent DNS recall

On 36 previously unused captures, file-level recall rose from **39.13% to 95.65%**. Precision on this mix rose from **81.82% to 91.67%**. Both versions flagged the same two wildcard controls. That is a 15.38% false-positive rate on this small new control group. Both alerts deserve investigation.

| Recording group | RC23 detections | RC24 detections | Controls flagged by each |
|---|---:|---:|---:|
| Earlier regression recordings | 39/40 | 39/40 | 0/51 |
| Two RC23 splits used for development | 16/47 | 47/47 | 0/20 |
| RC24 reserved recordings | 9/23 | 22/23 | 2/13 |
| **All recordings including development** | **64/110** | **108/110** | **2/84** |

The [manifest](rc24-dns-manifest.json) identifies each Git blob and the capture inside it. We selected every fifth [Korving-F file transfer](https://github.com/Korving-F/dns-tunnel-dataset) starting at index one and all 13 [GraphTunnel wildcard controls](https://github.com/ggyggy666/DNS-Tunnel-Datasets) before scoring. We added capture hashes after opening the registered blobs. All 194 capture hashes are unique. These are independent recordings from dataset families seen before. Transfers and controls come from different projects, so the sample cannot establish performance on ordinary production traffic. The unit of evaluation is a file with at least one review flag. We do not infer successful delivery, decode payloads or add direct relationships.

The new rule addresses rapid, short-label query streams interrupted by pauses over five and up to 30 seconds. The original minimum of 512 queries, duration of 5 to under 120 seconds and rate of at least ten per second still apply. Interrupted streams require at least 99% matched replies and 99% distinct names. At least 98% of queries must share the dominant width and two-character prefix with replies. Every fragment of 16 or more queries must match at least 90% of the time. The remaining missed new transfer had 14,176 questions. An older missed recording contained only three.

We froze the rule at `b6651d1` before evaluating the new split. Five full imports reproduced standalone counts for an added detection, a retained detection, a miss, a negative and a false alert. The parser read up to 100,000 packets per file. Both engines received the same 6,396,595 packets, 3,067,391 questions and 1,894,858 matched replies.

We compared each version four times per recording in alternating order on identical parsed records and summed the per-file medians. The first reviewer took 14.21 seconds versus 13.74 for RC23. An intermediate revision still took 13.05 versus 12.92. The final version skips adjacent gap checks when an entire sorted span fits inside the limit and reduces repeated Python counting. We verified complete output objects against the frozen rule for every file. In this final paired run, common parsing took 174.22 seconds. Review fell from **6.303 to 6.079 seconds** overall and from **1.567 to 1.497 seconds** on the reserved split. The two RC23 development splits together rose from 1.193 to 1.216 seconds. System load varied between runs, so only compare the two columns within a run.

## 2. Missing Windows session IDs

On two reserved days, masked recall increased from **8.96% to 9.44%**. Precision rose from **99.89% to 99.90%**. All 98 additional pairs matched the hidden IDs. Both versions made the same two mistakes. Across ten days RC24 recovered 537 additional verified pairs with no lost, new wrong or unverified masked predictions.

| Sample | References | RC23 correct | RC24 correct | Wrong in each |
|---|---:|---:|---:|---:|
| Eight earlier days | 78,476 | 8,563 | 9,002 | 19 |
| Day 11, reserved | 10,331 | 850 | 896 | 1 |
| Day 23, reserved | 10,198 | 989 | 1,041 | 1 |
| **Total** | **99,005** | **10,402** | **10,939** | **21** |

We used one million rows from the [LANL Unified Host and Network Data Set](https://csr.lanl.gov/data/2017/) by Turcotte, Kent and Hash, LA-UR-17-20763. The [mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/tree/26b44e74f7ee7fd76acd37c1bef97064a423c977/lanl-2017/wls) supplies Windows JSON. We withheld the logoff IDs for matching and scored against unique host-scoped 4624/4634 pairs. These are new time samples. Naturally missing IDs may have different causes. Recall across all days remains low at 11.05%.

A broader two-second tolerance introduced a wrong match on development day 01. We rejected it. The rule frozen at `90af57a` requires an isolated network logon and missing-ID logoff in recorder order, a balanced stream, consistent file, host, domain and account, and no conflicting identifiers. For delays up to 15 seconds, five other accounts within one rounded second remain sufficient. A two-second tolerance requires ten other accounts. Above 15 and up to 20 seconds, ten other accounts must show the exact same rounded duration. Peers must share the recorder, host, domain and five-minute block. A possible end remains a review suggestion.

With IDs retained, both versions produced 99,000 correct, zero known wrong and 790 unverified pairs. Summing the per-day medians of four alternating trials, masked matching fell from 1.958 to 1.829 seconds and original-ID matching from 1.953 to 1.922 seconds.

## 3. Missing Evidence

The full default report met the five-second target in both engine orders, including without a prepared index. We measured the complete unbuffered HTTP response through the Flask test client on disposable copies of RussellMitchell, investigation 6 and RC23 run 60. This case has 744,582 events across 61 files. Each cold trial used a new process, disabled warming, cleared the analysis cache and kept the 30-minute gap threshold. The file system could cache reads.

| Time in seconds, RC23 first / RC24 first | RC23 | RC24 |
|---|---:|---:|
| Full page without field index | 5.602 / 5.575 | 3.456 / 3.405 |
| Full page with field index available | 5.598 / 5.578 | 1.150 / 1.176 |
| Analysis without field index | 5.491 / 5.524 | 3.281 / 3.259 |
| Analysis with field index available | 5.503 / 5.466 | 1.010 / 1.011 |

The results matched by SHA-256 after excluding elapsed time alone. All 28 gaps remained. The form arrived after 61–64 ms on RC24 and repeat pages took 8–9 ms. Building the index took 2.54 seconds separately for the page study and 2.34 seconds for the analysis study. RC23 ignores the index. No preparation cost was excluded from the unindexed trials. These are observed times on this machine. A busy host, unusual field diversity or time filters can still exceed five seconds.

The background worker counts populated field combinations, including overlaps, and records which sources contain each address or username in the local case database. It checks file ownership, digest, parsed count, payload checksum and total event count. Edits and deletions invalidate affected entries. Large investigations can compute missing entries in memory before preparation finishes. Time scopes, oversized profiles and invalid entries retain the SQL fallback. The analysis cache still separates runs. An early whole-case grouping experiment took 10.54–12.86 seconds under contention and was discarded.

## 4. Correlation and system checks

All 80,094 direct links across 2,749,856 events were retained. Strict reference hits remained 396/15,437. Of all links, 298 share a labeled episode, 91 cross episodes, 11 have unresolved labels and 79,694 lack labels. Absolute precision remains unknown. Reconstruction covered 485,678/485,679 labeled events and completed 22/23 eligible incidents. Harrison still has one lookup from a different client that cannot be safely assigned to the directory scan. The [RC23 investigation](validation-rc23.md#2-harrison-and-the-four-incident-cases) describes this ambiguity.

The direct correlation logic stayed the same, with a version bump for cache separation. In the initial four alternating trials, other work overlapped and the sum of fresh medians rose from 18.585 to 19.168 seconds. Cached runs fell from 0.074 to 0.070 seconds, timeline analysis fell from 9.268 to 8.898 seconds and optional reconstruction replay rose from 0.745 to 0.747 seconds.

We repeated fresh correlation with the other benchmarks stopped. Each engine ran six times on the same disposable copy per case, alternating order, using a 300-second window and forcing a fresh calculation. After each trial we compared every pair, category, score, time difference, matched field and explanation against the earlier run. The table gives medians in seconds. Small differences can reflect normal run-to-run variation.

| Case | Links | RC23 | RC24 |
|---|---:|---:|---:|
| FOX-01 | 1,650 | 1.362 | 1.363 |
| RussellMitchell | 51,057 | 6.860 | 6.799 |
| Harrison | 17,024 | 2.759 | 2.749 |
| Santos | 10,363 | 1.894 | 1.885 |
| **Sum** | **80,094** | **12.876** | **12.796** |

Harrison and Santos were scored on label-free copies before joining the labels. Both dashboards reproduced their measured results. OpenStack retained 32,692 verified pairs. HDFS retained 9,281 hits on 10,229 predictions against 12,205 references. Lookup controls returned all 64 positives with zero false links on 256 negatives. Complete and partial SSH each retained 192/192 without false links.

The local FOX-01 and RussellMitchell checks retained runs 59 and 60 and verified new runs 61 and 62 against their earlier edges, scores, time differences and explanations. Cache reuse and database health passed. The warmed HTTP responses for Missing Evidence took 36 ms and 19 ms respectively. All 646 tests, 38 local HTTP checks and the synthetic Edge workflow passed.

## Reproduction

Use Python 3.12 with RC23 history and the [previous input layout](validation-rc23.md#reproduction). Put the 36 registered Git blobs in the rc24 directory named by Git SHA with .tar.gz for transfers and .pcap for controls. Use the first 100,000 JSON records of each named LANL day. Check the recorded hashes. Run on disposable copies with matching case IDs and inventories. Substitute the appropriate IDs for another installation.

~~~powershell
foreach ($day in '01','15','04','08','21','28','06','25','11','23') { python -m tools.windows_session_study "day$day.part" }
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 --web-inventory data/fox --repeats 4 --reconstruct
python -m tools.case_comparison working.db RussellMitchell --web-inventory russellmitchell.zip --repeats 4 --reconstruct
python -m tools.dns_validation current original additional --shared-parser
python -m tools.dns_validation rc23 original additional --shared-parser --independent
python -m tools.dns_validation rc23 original additional --shared-parser --check
python -m tools.dns_validation rc24 original additional --shared-parser --reserved
python -m tools.missing_study working.db 6 60
python -m tools.missing_study working.db 6 60 --pages
python -m tools.missing_study working.db 6 60 --indexed
python -m tools.missing_study working.db 6 60 --indexed --pages
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
