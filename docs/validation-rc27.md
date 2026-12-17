# RC27 validation against RC26

The [evaluation plan](rc27-protocol.md) fixes [RC26](validation-rc26.md) at `fc453353c072bbbd18a8ec9679fbb5bafa3fad2f`. The [measurement file](rc27-results.json) includes paired trials and input checksums. All comparisons below use RC26 rerun on the same host.

## 1. Iodine DNS review

Both missed recordings from the [RC26 manifest](rc26-dns-manifest.json) contain a short sequence of DNS NULL questions followed by repeated, distinct polls. RC27 recognizes this pattern when the existing review returns no candidate for that client, resolver and domain group. It requires the ordered negotiation labels, paired responses for each step, at most 15 seconds for negotiation and at least 16 distinct, matched consecutive poll names with no gap over five seconds. Review stops at a mismatch, a retry or a gap. It excludes unrelated earlier questions and later unmatched polls. The page labels the evidence as iodine-like and provides the first and last event links. No query contents are decoded or exported, and these findings do not create correlation links.

| Capture group | RC26 flagged | RC27 flagged |
|---|---:|---:|
| Earlier transfer recordings | 108/110 | 108/110 |
| Earlier controls | 0/84 | 0/84 |
| RC26 iodine examples | 0/2 | **2/2** |
| Other RC26 transfers | 5/5 | 5/5 |
| Nonempty RC26 controls | 0/4 | 0/4 |
| **All scored transfers** | **113/117** | **115/117** |
| **All scored controls** | **0/88** | **0/88** |

The two new findings covered 180 and 37 matched questions, respectively. The importer reproduced all candidate, question and matched reply counts on the twelve nonempty RC26 files. Both iodine recordings showed the expected pattern and event links on the packet review page. The mixed recording stayed unflagged and one control contained no packets. Neither is in the scored denominators. Earlier review outputs matched in full. The twelve iodine or AndIodine recordings in the [RC21 selection](rc21-dns-manifest.json) remained detected.

File-level recall rose from 96.58% to 98.29%. The two RC26 misses informed development, so this improvement measures regression coverage. There is no fresh independent estimate for the new rule. Missing the negotiation, using another record type, or recording too few replies can still prevent detection. A flagged sequence does not establish a successful transfer or an application identity. With parsing shared, summed median review time over 207 files was 6.370 seconds for RC26 and 6.387 for RC27, a 0.27% increase. Four alternating trials per reviewer do not establish a meaningful speed difference at that scale.

## 2. Missing logoff IDs

| Windows sample | Reference pairs | RC26 correct | RC27 correct | Wrong on each |
|---|---:|---:|---:|---:|
| Fourteen earlier days | 139,577 | 16,698 | 16,881 | 25 |
| Reserved days 12 and 19 | 21,009 | 2,554 | 2,570 | 3 |
| **All sixteen days** | **160,586** | **19,252** | **19,451** | **28** |

The first 100,000 rows per day came from the [LANL Unified Host and Network Data Set](https://csr.lanl.gov/data/2017/) via the [pinned mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/tree/26b44e74f7ee7fd76acd37c1bef97064a423c977/lanl-2017/wls). The reference requires a unique start and end with the same host-scoped ID. We masked logoff IDs before grouping, froze the change at `48509f4`, and then scored the two reserved days. On day 12 both versions agreed. Day 19 added 16 correct pairs. These are new time samples from the same network, and masking cannot cover all causes of missing evidence.

The 199 additions all matched withheld IDs. No pairs were lost and no masked predictions lacked verification. Seventy-four additional correct pairs involved accounts seen on multiple hosts. Overall masked recall rose from 11.99% to 12.11%, and observed precision moved from 99.855% to 99.856%. Most missing IDs still cannot be recovered. With IDs retained the engines each produced 160,579 confirmed, zero known wrong and 1,423 unverifiable pairs.

Widening the delay tolerance alone admitted errors on development data. RC27 instead requires independent accounts with durations both shorter and longer than the candidate, within two rounded seconds. The new check uses complete streams in the same file, host, domain and five-minute block. Up to 15 seconds, five distinct other accounts are required, including two exact matches and at least one observation on either side. Above 15 and up to 20 seconds the requirements rise to ten accounts, three exact and at least two on either side. Existing ambiguity, truncation and boundary checks remain. These provisional ends do not alter stored relationships.

Summed median times across the sixteen samples were 2.181 vs 2.184 seconds with logoff IDs masked and 2.192 vs 2.147 seconds with IDs retained. Each measurement used four alternating trials per engine. The masked comparison differs by about two milliseconds in total.

## 3. Harrison and incident reconstruction

The outstanding directory-scan lookup remains unresolved at **410,507/410,508** events. RC26 found two distinct inventory hosts and a separate repeated request pattern. RC27 also checks the other address's HTTP activity throughout the indexed group. This address made five requests in the same web log, including four POSTs. None used the user agent from the group's first request. This is a comparison with the anchor request only. User agents may be shared or changed, and the inventory snapshot is from the following day.

The Web Activity page now shows these counts for review. It withholds them for an incomplete window, conflicting simultaneous request IDs, missing agents, or more than 512 matching rows. The counts were the same before and after applying labels. The repeated lookup 16,349 seconds later and the surrounding POSTs carry no matching incident label. No independent session or process evidence connected the original lookup to the scanner. We kept the original denominator and did not assign the event to the incident.

| Case | Direct links on both | Complete incidents on both | RC26 fresh (s) | RC27 fresh (s) |
|---|---:|---:|---:|---:|
| FOX-01 | 1,650 | 3/3 | 1.312 | 1.303 |
| RussellMitchell | 51,057 | 7/7 | 6.698 | 6.695 |
| Harrison | 17,024 | 6/7 | 2.711 | 2.706 |
| Santos | 10,363 | 6/6 | 1.771 | 1.745 |
| **Total** | **80,094** | **22/23** | **12.493** | **12.448** |

Across 2,749,856 events both versions returned identical direct pairs, categories, scores, time differences, matched fields, explanations and timeline flag counts. Strict reference hits stayed at 396/15,437. Most direct links lack labels, so the overall precision of direct correlation remains unknown. Optional reconstruction accounted for 485,678/485,679 eligible events with no conflicting or unverified groups. Both temporary dashboards reproduced the incident scores.

The totals use four alternating trials per engine with a five-minute window on disposable copies. Some trials overlapped other verification jobs. Summed CPU medians changed from 12.047 to 11.992 seconds, cached correlation from 52.9 to 53.8 ms, timeline analysis from 5.608 to 5.665 seconds and optional replay from 450 to 428 ms. These small differences do not show a consistent speed change.

The independent controls retained 32,692 correct OpenStack pairs across three logs. The account-only control still had 43 correct predictions out of 510, versus 337/337 when service context was available. HDFS retained 9,281 hits on 10,229 predictions against 12,205 references. Full and partial SSH each retained 192/192. Request lookups retained 64/64 with zero false links on 256 controls.

## 4. Missing Evidence under load

We used separate Flask clients in one process, synchronized at the start of each wave. Each version used a fresh process on a disposable database copy with the analysis cache cleared, background preparation disabled and the same configuration. The two-case test alternates requests between RussellMitchell and FOX-01. Times include the entire server response. They exclude network latency, browser rendering and the separate preparation of field indexes.

### What changed

1. When two large cases build reports concurrently, writing intermediate cache entries can invalidate the other case's field scan. On the first attempt the report hashes differed across checkouts. We compared each section and isolated the difference to the absolute limitations file path. We then loaded the same configuration from both versions and compared complete report checksums, excluding only elapsed time.
2. Queuing all default report builds helped unprepared cases but slowed the prepared 16-client test from 0.97–1.02 to 1.28–1.33 seconds. RC27 now queues only unfiltered cache misses with at least 200,000 unindexed events on the same database in one process. Identical requests share one scheduling check. Cached reports and prepared cases bypass that queue. Each investigation and run retains its own cache identity.
3. For repeated gap queries on runs with 4,096 to 200,000 relationships, RC27 sorts the relationships once on the third query and bounds groups of 128 by both endpoints. It skips groups outside the requested time window and still checks individual links inside candidate groups. A link with both endpoints in the window counts once. Earlier timing results remain in the measurement file under `first_queue` and `large_queue`.

### Final results

Each pair of times is the slowest request in the cold wave, first with RC26 measured first and then with RC27 measured first.

| Concurrent requests | RC26 seconds | RC27 seconds |
|---|---:|---:|
| 8 across two cases, unprepared | 6.055 / 5.889 | **3.353 / 3.283** |
| 16 across two cases, unprepared | 5.881 / 5.863 | **3.331 / 3.369** |
| 16 across two cases, prepared | 1.031 / 0.988 | 0.909 / 0.969 |
| 16 on RussellMitchell, unprepared | 1.764 / 1.722 | 1.663 / 1.725 |

The average of the two worst response times fell by about 43% for 16 clients across unprepared cases. Immediate repeat waves varied. In the two-case unprepared 16-client test, the slowest repeat rose from 101–102 ms to 140–164 ms. We added a longer series of warm requests to check this difference.

For the sustained test we prepared both field indexes and then issued 20 additional synchronized waves of 16 requests per version in each order. This yielded 640 warm requests per version. RC26 served 141.4 requests per second, with a median of 77.8 ms and a 95th percentile of 129.3 ms. RC27 served 150.3 requests per second, with a median of 75.5 ms and a 95th percentile of 102.5 ms. All pages completed and the cached analyses matched. The slowest immediate repeat did not predict sustained throughput.

| Default single-client report | RC26 seconds | RC27 seconds |
|---|---:|---:|
| RussellMitchell without index | 1.669 / 1.683 | 1.545 / 1.565 |
| RussellMitchell with index | 0.867 / 0.824 | 0.750 / 0.723 |
| FOX-01 without index | 1.910 / 1.858 | 1.880 / 1.930 |

Both cases met the five-second target on this machine. Single-client FOX-01 times moved in opposite directions between test orders. All verified analysis checksums matched across versions, request counts and cold or warm calculations. RussellMitchell retained 28 gaps and FOX-01 retained 39. This does not cover multiple server processes, competing imports, all hardware or filtered reports.

## 5. Upgrade checks

All 744 workspace tests passed. The local upgrade preserved RC26 runs 65 and 66. RC27 runs 67 and 68 reproduced the expected FOX-01 and RussellMitchell links, scores and incident results. Both new runs were reusable, and the active database passed integrity checks with zero foreign-key violations, relationship mismatches or event-file mismatches. All 38 live HTTP checks and the synthetic Edge workflow passed. After background preparation, Missing Evidence took 36 ms on FOX-01 and 19 ms on RussellMitchell. Sufficiency took 34 and 84 ms respectively.

## Reproduction

Use Python 3.12 and a checkout with RC26 history. Follow the [RC26 input instructions](validation-rc26.md#reproduction) for prior data. For each RC26 DNS entry, obtain the file at the revision and path in the [manifest](rc26-dns-manifest.json), then save the unchanged bytes as `rc26/<sha>.pcap` using the Git blob ID. The parser detects the capture format from the contents. Check LANL input hashes against the paired results. The working copy here used investigations 1 and 6 with RC26 runs 65 and 66. Substitute local IDs and use disposable copies with sufficient free space.

~~~powershell
foreach ($day in '01','15','04','08','21','28','06','25','11','23','03','18','10','27','12','19') { python -m tools.windows_session_study "day$day.part" }
python -m tools.independent_dns rc26
python -m tools.dns_validation current original additional --shared-parser
python -m tools.dns_validation rc23 original additional --shared-parser --independent
python -m tools.dns_validation rc23 original additional --shared-parser --check
python -m tools.dns_validation rc24 original additional --shared-parser --reserved
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 --web-inventory data/fox --repeats 4 --reconstruct
python -m tools.case_comparison working.db RussellMitchell --web-inventory russellmitchell.zip --repeats 4 --reconstruct
python -m tools.missing_study working.db 6 66 --pages --indexed
python -m tools.missing_study working.db 6 66 --pages
python -m tools.missing_study working.db 6 66
python -m tools.missing_study working.db 1 65 --pages
python -m tools.missing_study working.db 1 65
python -m tools.missing_study working.db 6 66 --pages --clients 8 --second 1 65
python -m tools.missing_study working.db 6 66 --pages --clients 16 --second 1 65
python -m tools.missing_study working.db 6 66 --pages --clients 16 --second 1 65 --indexed
python -m tools.missing_study working.db 6 66 --pages --clients 16
python -m tools.missing_study working.db 6 66 --pages --clients 16 --second 1 65 --indexed --waves 20
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
