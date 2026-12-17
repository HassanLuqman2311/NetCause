# RC23 validation against RC22

We compared RC23 with [RC22](validation-rc22.md) at `973fc7f1c6653f39fa2e3293bb16c29736ad39a1`. See the [protocol](rc23-protocol.md) and [aggregate measurements](rc23-results.json). No source records, private databases or packet contents are included.

## 1. Windows logoffs with missing session IDs

On reserved days, masked recall rose from **4.18% to 11.33%**. Precision rose from **99.41% to 99.74%**. Of 1,452 additional suggestions, 1,451 matched hidden identifiers and one was wrong. The five prior errors remained. No existing match was lost.

| LANL sample | Reference | RC22 correct | RC23 correct | Wrong RC22 / RC23 |
|---|---:|---:|---:|---:|
| 01 and 15, development | 17,183 | 763 | 2,114 | 0 / 0 |
| 04, 08, 21 and 28, regression | 41,002 | 1,504 | 4,150 | 13 / 13 |
| 06, reserved | 9,594 | 346 | 995 | 3 / 4 |
| 25, reserved | 10,697 | 502 | 1,304 | 2 / 2 |
| **Total** | **78,476** | **3,115** | **8,563** | **18 / 19** |

We used the first 100,000 rows from each Windows day in the [LANL Unified Host and Network Data Set](https://csr.lanl.gov/data/2017/) by Turcotte, Kent and Hash, LA-UR-17-20763. The [mirror revision](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/tree/26b44e74f7ee7fd76acd37c1bef97064a423c977/lanl-2017/wls) supplies the plain JSON inputs. Only Windows 4624 and 4634 boundaries enter the study. The evaluator identifies unique host-scoped start and end pairs and withholds logoff IDs from the matcher. The two new days are independent time samples in the same dataset family. Natural gaps may differ. Neither account reuse nor a provisional pairing proves a person's identity.

The first delayed rule added ten errors on four regression days. We rejected it. The version frozen at `82d9a59` accepts a delayed pair only in an observed balanced stream, within 15 seconds, with separate boundaries in recorder order and consistent file, host, domain, account and network logon type. Five distinct other accounts in the same five-minute block on that recorder, host and domain must show durations within one rounded second. Conflicting identifiers, truncation or an incomplete stream prevent this inference. The dashboard marks the result as a possible end. No pair becomes a saved direct link.

Across all eight samples, original-ID results stayed at 78,472 correct, zero known wrong and 742 unverified. The masked results contained no unverified pairs. Four alternating trials per engine gave summed session medians of 2.061 to 2.028 seconds with masking and 2.123 to 2.103 seconds with original IDs. Reserved masked medians totaled 473 to 458 ms. Most missing IDs are still unresolved. The study requests a large enough limit to avoid truncation. The dashboard retains its 20,000-record safety limit.

## 2. Harrison and the four incident cases

| [AIT case](https://zenodo.org/records/19483937) | Complete in both | Accounted events in both |
|---|---:|---:|
| FOX-01 | 3/3 | 4,830/4,830 |
| RussellMitchell | 7/7 | 25,525/25,525 |
| Harrison | 6/7 | 439,032/439,033 |
| Santos | 6/6 | 16,291/16,291 |
| **Total** | **22/23** | **485,678/485,679** |

Harrison's directory scan still accounts for 410,507 of 410,508 labeled events. The remaining AAAA query came from another client four seconds after the scan began. That client made two matching browser POST requests **in the same second as the lookup**. This corrects the RC22 report's description of the timing. Matching requests appear 8 minutes 31 seconds before the lookup and 51 seconds after it. The indexed web view now links to both witnesses. It checks the recorder, address, method, URL, user agent, status, virtual host and referrer and suppresses the explanation if the window is ambiguous or exceeds 512 records. This evidence supports a separate explanation for the lookup. It cannot establish which activity caused it.

Neither the episode denominator nor the single-group completion rule changed. Harrison and Santos memberships were generated on label-free databases before joining the evaluation labels. Neither build had conflicting or unverified reconstruction groups. All 80,094 direct relationships over 2,749,856 events, the 323 directly covered endpoints and the 396/15,437 strict reference hits were retained. Of the direct links, 79,694 lack labels, 11 have unresolved labels, 298 share an episode and 91 cross episodes. Absolute link precision remains unknown.

## 3. Independent DNS packet validation

The first blind run of the frozen RC22 detector missed all 24 file transfers in a separate [Korving-F DNS tunnel dataset](https://github.com/Korving-F/dns-tunnel-dataset). These recordings then became development inputs. The [first manifest](rc23-dns-manifest.json) and [second manifest](rc23-dns-check.json) use disjoint archive selections, starting at indices zero and two respectively with stride five. The second set was registered before implementing the new detector. We also used 20 previously unseen benign recordings from [GraphTunnel](https://github.com/ggyggy666/DNS-Tunnel-Datasets). They come from a different source than the new transfers. The transfer labels describe controlled scenarios, so real-world transfer recall and precision are still unknown.

| Recording group | RC22 detected | RC23 detected | Benign alerts in each |
|---|---:|---:|---:|
| RC22 regression set | 39/40 | 39/40 | 0/51 |
| First independent test, subsequently used for development | 0/24 | 7/24 | 0/12 |
| Second independent test after freezing the rule | 2/23 | 9/23 | 0/8 |
| **All recordings, including development** | **41/87** | **55/87** | **0/71** |

Many short bursts ended before RC22's sustained-activity window. The added rule checks a single client, resolver, suffix and supported non-address query type. It requires at least 512 queries over 5 to under 120 seconds, a minimum rate of ten queries per second, no gap over five seconds, at least 95% matched responses and 98% distinct names. At least 90% must have matching replies and varied prefixes of one consistent short length. The rule was frozen at `3ad3deb` before the second test. It leaves 14/23 new positives undetected. Further changes need another held-out set. A review flag cannot establish data delivery.

Only the regular packet capture in each verified archive was read. All 158 capture SHA-256 hashes are distinct. We limited each capture to its first 100,000 packets and kept every selected input. Seven full application imports matched standalone counts. The initial blind scores are retained separately from the development rerun. Performance-only edits to reply matching and counters were compared with the frozen reviewer's complete returned objects, including packet endpoints.

Across 5,158,549 packets, the common parser took 234.86 seconds. Both versions saw 2,442,103 questions and 1,395,450 matched responses. We summed the per-file median review times from four alternating trials on the same parsed records. The total fell from **13.35 to 12.87 seconds**. Within the second independent split alone, review took 1.54 versus 1.60 seconds, an increase of about 62 ms over 31 files. These figures exclude archive preparation. A fixed input set and environment are needed for speed comparisons.

## 4. Missing Evidence

Profiling on RussellMitchell identified a second full grouping of event rows by source file. RC23 counts file identifiers while computing source and field totals. The report reuses exact field counts for single-field visibility metrics. Multi-field attributes retain their original SQL null semantics. Connections without the custom SQLite aggregate retain the separate query. The form and report still stream in two parts. A completed report remains specific to the run and scope.

The benchmark used an isolated backup of the 744,582-event case, the default 30-minute gap and RC22 run 58. All compared analyses returned the same content after removing only elapsed time, including the same 28 gaps. The initial tests overlapped other work. Cold analysis averaged 13.42 seconds for RC22 and 12.68 seconds for RC23. One of the two candidate trials was slower. An unbuffered page request took 12.51 and 9.09 seconds respectively. We repeated the tests with the other benchmarks stopped and both engine orders.

| Isolated mean | RC22 | RC23 |
|---|---:|---:|
| Cold analysis (s) | 10.770 | 8.523 |
| Evidence summaries available, run report evicted (s) | 1.090 | 1.049 |
| Cold page, filter form delivered (ms) | 109.9 | 106.5 |
| Cold page, complete response (s) | 11.539 | 8.106 |
| Warm page, complete response (ms) | 18.2 | 13.9 |

The page measurements use an unbuffered Flask client with background warming disabled. Form delivery measures the first usable HTML in the response. It does not measure browser paint. Cold means the case's analysis cache was cleared, with the operating system's file cache left intact. The full analysis still takes seconds.

## 5. Correlation and regression checks

Four fresh trials per build ran in alternating order, with immediate reuse checks. Each value is a median and totals sum the case medians. The runs used the same evidence and prebuilt indexes. Other validation processes ran during parts of the test. Treat small differences as observations under load.

| Case | Fresh RC22 / RC23 (s) | Reuse RC22 / RC23 (ms) | Timeline RC22 / RC23 (s) |
|---|---:|---:|---:|
| FOX-01 | 2.868 / 2.690 | 33.9 / 30.5 | 2.335 / 2.244 |
| RussellMitchell | 16.099 / 15.696 | 65.1 / 61.0 | 4.065 / 3.772 |
| Harrison | 5.039 / 5.227 | 6.5 / 6.5 | 2.994 / 3.031 |
| Santos | 3.881 / 3.923 | 4.4 / 4.9 | 1.978 / 2.155 |
| **Total** | **27.886 / 27.536** | **109.9 / 102.8** | **11.372 / 11.203** |

Fresh correlation improved in aggregate. Harrison and Santos took 188 ms and 43 ms longer respectively. The direct matching rules are unchanged. The optional replay initially rose from 0.846 to 0.894 seconds. We then reused parsed timestamps for consecutive equal DNS timestamps and compared complete suffixes without splitting each domain. The separate replay rerun returned identical DNS sequences across all 54,145 records and preserved every reconstruction score. Its summed medians were 0.832 and 0.825 seconds. Harrison alone increased by about 3 ms.

OpenStack retained 32,692 verified pairs in three partitions. HDFS produced 9,281 hits among 10,229 predictions against 12,205 references. Request controls retained all 64 positives with no false links on 256 negatives. Both complete and partial SSH controls retained 192/192 with no false links. Both temporary case dashboards reproduced their measured scores. The live cases preserved the earlier runs, passed cache reuse and returned no event-file or relationship mismatches.

All 619 workspace tests passed, along with 38 live HTTP checks and the synthetic Edge workflow. With the server running and warming enabled, the live Missing Evidence responses completed in 79 ms on FOX-01 and 17 ms on RussellMitchell. The isolated trials above measure the uncached delay.

## Reproduction

Use Python 3.12 in a checkout with the pinned RC22 history. Use the [RC22 input layout](validation-rc22.md#reproduction) and the two linked DNS manifests. The RC23 directory should contain the original verified Git blobs named by their Git SHA with a `.tar.gz` extension for the transfer archives and `.pcap` for controls. The reader accesses only a single regular capture from each archive. The second split checks the capture hashes against the first and against the earlier 91 inputs.

Use a working database copy with matching inventories. IDs 6 and 58 below refer to the RussellMitchell investigation and RC22 run in this installation. Include the first 100,000 JSON rows from each indicated LANL day. Verify each prefix against the recorded SHA-256 digest.

~~~powershell
foreach ($day in '01','15','04','08','21','28','06','25') { python -m tools.windows_session_study "day$day.part" }
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 --web-inventory data/fox --repeats 4 --reconstruct
python -m tools.case_comparison working.db RussellMitchell --web-inventory russellmitchell.zip --repeats 4 --reconstruct
python -m tools.dns_validation current original additional --shared-parser
python -m tools.dns_validation rc23 original additional --shared-parser --independent
python -m tools.dns_validation rc23 original additional --shared-parser --check
python -m tools.missing_study working.db 6 58
python -m tools.missing_study working.db 6 58 --pages
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
