# RC25 validation against RC24

We compared RC25 with [RC24](validation-rc24.md) at `5fd3107fd571392ddfc8d5d66c510f1a53b3ca4e`. The [protocol](rc25-protocol.md) identifies the development and reserved inputs. The [measurement file](rc25-results.json) contains the paired trials, sample checksums and aggregate results. No private case records or packet contents are included.

## 1. Recovering missing Windows logoff identifiers

RC25 recovered **756 additional verified logoff pairs** across twelve days. All 87 additions on the two previously unseen days matched the withheld identifiers. The matcher lost no earlier predictions and introduced no wrong or unverifiable masked pairs. Recall on those two days rose from 12.26% to 12.73%, with 100% observed precision on both versions.

| Windows sample | Reference pairs | RC24 correct | RC25 correct | Wrong on each |
|---|---:|---:|---:|---:|
| Days 01 and 15, development | 17,183 | 2,244 | 2,346 | 0 |
| Eight other RC24 days | 81,822 | 8,695 | 9,262 | 21 |
| Day 03, reserved | 8,854 | 1,017 | 1,084 | 0 |
| Day 18, reserved | 9,770 | 1,267 | 1,287 | 0 |
| **All twelve days** | **117,629** | **13,223** | **13,979** | **21** |

Across the original ten RC24 days, correct recovery increased from 10,939 to 11,608 out of 99,005. For all twelve days, masked recall rose from **11.24% to 11.88%** and precision from **99.84% to 99.85%**. Accounts observed across multiple hosts gained 269 correct matches. With original identifiers, both versions returned 117,624 correct, zero known wrong and 1,103 unverifiable pairs. Four alternating trials per engine gave summed median times of 4.357 to 4.267 seconds with IDs masked and 4.594 to 4.417 seconds with IDs retained.

### How the rule was selected

Several short network sessions can share one recorded second. A first trial using alternating starts and ends alone recovered 720 pairs on the development days but introduced six wrong pairs on five regression days. We rejected it. RC25 requires a complete, balanced network-logon stream for a single host, account, domain and file. All pairs must have the same time within each pair, alternate in recorder order and have increasing unique hexadecimal logon IDs across at least three distinct timestamps. Every pair at the repeated timestamp must occupy adjacent source records. One overlap, duplicate identifier, missing boundary or truncated scope prevents the new inference. The existing single-pair and delayed rules remain separate. Each inferred end stays provisional and does not create a saved link.

We froze the session rule at `7f6fb85` before evaluating days 03 and 18. We used the first 100,000 JSON rows of each Windows day in the [LANL Unified Host and Network Data Set](https://csr.lanl.gov/data/2017/) by Turcotte, Kent and Hash, LA-UR-17-20763, from the [pinned mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/tree/26b44e74f7ee7fd76acd37c1bef97064a423c977/lanl-2017/wls). Reference pairs require one start and one end with the same host-scoped identifier. We withheld the logoff ID before prediction. Naturally missing identifiers may have different causes. The two new days are independent time samples from the same dataset family. Most missing-ID sessions still have insufficient evidence for a reliable suggestion.

## 2. DNS false alerts

The two RC24 wildcard alerts contained long names queried for both IPv4 (A) and IPv6 (AAAA). The previous retry check counted two questions for one name as a duplicate regardless of query type. RC25 checks only streams which would otherwise qualify as repeated long-name traffic. It suppresses that finding when all questions are address lookups, no opaque response is present, and at least 95% of distinct names each have exactly two matched questions of opposite address families within two seconds of each other. Single-type retries, mixed records, delayed pairs and opaque replies retain the previous review path. The implementation also reuses the character diversity calculation for consecutive equal long prefixes.

### Results on the original 194 captures

| RC24 inputs | Detected by both | RC24 false alerts | RC25 false alerts |
|---|---:|---:|---:|
| Earlier regression files | 39/40 | 0/51 | 0/51 |
| Two RC23 splits | 47/47 | 0/20 | 0/20 |
| RC24 transfer and wildcard split | 22/23 | 2/13 | 0/13 |
| **Total** | **108/110** | **2/84** | **0/84** |

File-level recall stayed at 98.18%. Precision on this sample rose from 98.18% to 100%. Both engines saw 6,396,595 packets, 3,067,391 questions and 1,894,858 paired replies. Each recording was capped at 100,000 packets. We compared complete returned candidate ranges, counts and durations. Only the two known control alerts changed. Five imports through the application reproduced standalone results, including both former alerts.

A shared parser took 459.49 seconds while other jobs ran. Summing per-file medians over four alternating review trials, RC24 took 14.712 seconds and RC25 took 14.561 seconds. The earlier regression and held splits took about 19 ms and 10 ms longer respectively. On the RC24 transfer and wildcard split the total fell from 3.899 to 3.749 seconds. Compare each version within this paired run because machine load varied significantly from the previous release.

We kept the original [RC24 recording manifest](rc24-dns-manifest.json) and all preceding splits. Both known alerts informed development. A zero count on this regression set cannot establish a zero false-positive rate on new networks. Deliberately paired address lookups can resemble normal traffic. The two previously missed transfers are still undetected. File-level flags do not establish data delivery.

## 3. Harrison's outstanding lookup

The strict directory-scan reconstruction remains **410,507/410,508** events. A different client made an AAAA query four seconds into the scan and two browser POST requests at the same recorded second. [RC24](validation-rc24.md#4-correlation-and-system-checks) showed that similar POST requests predated and followed the query. We found a second occurrence **4 hours, 32 minutes and 29 seconds later**, after the entire scan had ended.

At both times the same DNS recorder and process recorded one unambiguous AAAA lookup for the site, a forward and a reply with no IPv6 address. Both seconds contain two matching successful POST requests from the other address with the same path, user agent and referring URL. The later second also contains a GET. The paired POST responses differ in size, so this is a recurrence of the request pattern. It does not establish the same transaction or the same person.

The Web activity review links the later query and both matching requests and shows the two resolver reply line numbers. It checks at most 512 web rows within six hours on either side of the first query and up to 16 candidate seconds outside the group. It rejects competing same-site queries within two seconds, inconsistent process IDs, stale evidence, missing replies and oversized windows. On Harrison the additional check took a median of 6.7 ms across five calls. It runs on demand outside direct correlation.

We located the repeat on an unlabeled database and reproduced it after attaching the source labels. Only the original query among these six records carries a label. Missing labels cannot establish benign activity. The evidence supports a competing explanation for the label and does not show the scanner caused the lookup. The query remains available for review and outside scanner membership. We retained the original labels, denominator and single-group completion rule.

## 4. End-to-end comparison

The four cases contained 2,749,856 events. We retained all 80,094 direct links, strict reference hits (396/15,437), timeline flags and reconstruction scores. The optional reconstruction still accounts for 485,678/485,679 labeled events. The remaining Harrison event is discussed above. Most links have no reference labels, so absolute direct-link precision remains unknown.

| Case | Direct links | Complete incidents | RC24 fresh (s) | RC25 fresh (s) |
|---|---:|---:|---:|---:|
| FOX-01 | 1,650 | 3/3 | 4.039 | 3.564 |
| RussellMitchell | 51,057 | 7/7 | 15.316 | 16.513 |
| Harrison | 17,024 | 6/7 | 6.140 | 5.894 |
| Santos | 10,363 | 6/6 | 4.149 | 3.585 |
| **Sum** | **80,094** | **22/23** | **29.643** | **29.556** |

Each cell reports the median of four alternating trials on disposable copies with a five-minute correlation window. The first comparison overlapped DNS and other validation jobs. The sum of CPU medians rose from 25.891 to 26.625 seconds. Cached correlation fell from 0.129 to 0.121 seconds and timeline analysis from 13.868 to 13.569 seconds. The direct matcher itself changed only its cache version.

Optional reconstruction replay fell from 1.148 to 1.063 seconds in aggregate. Individual timings moved in both directions. The decrease in overall wall time was small and should not be interpreted as a new direct matcher speedup.

The first RussellMitchell comparison showed a 1.20-second increase, so we repeated fresh correlation for that case after the other benchmarks stopped. We alternated the engines for six trials each on the same disposable copy. The median was 16.200 seconds for RC24 and 16.058 seconds for RC25. Every run matched the saved RC24 pairs, categories, scores, time differences, matched fields and explanations. There is no consistent slowdown in these trials.

### Missing Evidence

The report calculation is unchanged from RC24. We tested the full default response with background jobs stopped and the analysis cache cleared on a disposable copy of RussellMitchell. The first value in each cell is from the RC24-first trial and the second from the RC25-first trial.

| Page load in seconds | RC24 | RC25 |
|---|---:|---:|
| With field index | 3.916 / 2.043 | 2.072 / 2.114 |
| Without field index | 16.270 / 7.722 | 7.581 / 7.598 |

The prepared page met the five-second target. Neither release met it from an unprepared database on this run. Building the shared 61-file index for the prepared trial took 13.49 seconds, measured separately. RC25 repeat responses took 17–20 ms. These measurements should be compared within this run. The earlier RC24 release trial on the same input reported 3.41–3.46 seconds unprepared. This difference illustrates the sensitivity to host performance and cache state. No particular response time is guaranteed.

The independent controls retained 32,692 verified OpenStack pairs and 9,281 HDFS hits on 10,229 predictions against 12,205 references. Request lookups retained 64/64 positives and zero false links on 256 controls. Full and partial SSH both retained 192/192 with no false links. Both temporary case dashboards reproduced their reconstruction results.

The live upgrade preserved RC24 runs 61 and 62. RC25 runs 63 and 64 reproduced the expected relationships, scores, timing differences, explanations and incident results. Cache reuse succeeded, with zero event-file or relationship mismatches. All 678 workspace tests passed, as did 38 live HTTP checks and the synthetic Edge workflow. The warmed Missing Evidence responses took 73 ms on FOX-01 and 40 ms on RussellMitchell.

## Reproduction

Use Python 3.12 in a checkout with RC24 history. Follow the [RC24 input layout](validation-rc24.md#reproduction) and check the LANL prefixes against the recorded SHA-256 hashes. Use disposable working databases. Investigation 6 and run 62 identify the local RussellMitchell RC24 run. Substitute your own IDs if needed.

~~~powershell
foreach ($day in '01','15','04','08','21','28','06','25','11','23','03','18') { python -m tools.windows_session_study "day$day.part" }
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 --web-inventory data/fox --repeats 4 --reconstruct
python -m tools.case_comparison working.db RussellMitchell --web-inventory russellmitchell.zip --repeats 4 --reconstruct
python -m tools.dns_validation current original additional --shared-parser
python -m tools.dns_validation rc23 original additional --shared-parser --independent
python -m tools.dns_validation rc23 original additional --shared-parser --check
python -m tools.dns_validation rc24 original additional --shared-parser --reserved
python -m tools.missing_study working.db 6 62 --pages
python -m tools.missing_study working.db 6 62 --indexed --pages
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
