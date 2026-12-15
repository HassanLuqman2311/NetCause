# RC8 validation against RC7 · 16 December 2026

The reference is [RC7](validation-rc7.md), commit `41bcbbcecc29dd1c6bb9854c7d712c8fbeb70e92`. The paired tools load its correlation and timeline modules from Git. They share current database helpers, use identical inputs, check results for repeatability and report medians of six alternating repetitions after a warm-up. Results below are local observations. Absolute times varied with system load.

## Phase 1 · Address-only matching

The new rule covers a common address in exactly two distinct source types with no destination, account or transport key. It skips folded runs, alerts and anchors. At least eight shared timestamps must span 30 seconds with varied spacing, cover at least half of the smaller time set and a third of the larger one, and outnumber the combined overlaps at one second earlier and later.

The rule accepts one observation on each side of a shared timestamp. Two observations against one are allowed only for a repeatedly observed asymmetric pattern and sufficient tie, fan-in and repeat budgets. Many-to-many ties are excluded. Neighbors up to one second apart must be isolated from competing observations and within both time limits. The rule replaces weak next-record suggestions for qualifying streams. It keeps the shared address penalty and explains time agreement without claiming a shared session or causal order. Set `sensor_check` to 0 in Advanced rules for RC7 behavior.

### Independent logging components

The [Loghub HDFS v1 archive](https://zenodo.org/records/8196385) contains a distributed Hadoop workload. We compared reports from DataNodes with storage updates recorded separately by the NameNode. The first 16 MiB of the archive contain all windows below. The adapter projects the reporting peer address in a completed block receipt and the storage node address in a block map update into the shared address field. It supplies only the address, time, source type, generic event kind and row ID. A reference pair requires the same block and address with a unique controller entry in the window. Multiple reports may refer to the same storage update. IDs of blocks stay out of inference. An initial exploration with transfer starts showed long, variable delays before storage. The completed-receipt test measures associations between reports about the same address and block.

Hour 20 was development data. Hour 22 had no eligible reports. We kept every other available window, counting hours from midnight on the first date. Hours 20 and 25 are partial. Timing covers matching and pair extraction, excluding parsing and database writes.

| Window | Events | Reference | RC7 hits / links | RC8 hits / links | Median RC7 → RC8 |
|---|---:|---:|---:|---:|---:|
| 20 development | 84,688 | 42,308 | 6,876 / 37,393 | 29,805 / 30,203 | 812 → 270 ms |
| 21 | 129,458 | 64,659 | 7,779 / 51,848 | 45,656 / 46,183 | 1,194 → 443 ms |
| 23 | 119,423 | 59,709 | 3,517 / 56,569 | 49,697 / 49,934 | 1,840 → 773 ms |
| 24 | 80,208 | 40,102 | 2,644 / 36,749 | 34,177 / 34,373 | 1,149 → 452 ms |
| 25 | 101,179 | 50,566 | 7,233 / 47,602 | 38,469 / 38,900 | 1,517 → 572 ms |

Across the four reserved windows, pooled precision rose from **10.98% to 99.18%**, recall from **9.85% to 78.13%** and F1 from **10.38% to 87.40%**. RC8 added 162,512 reference links and lost 15,686, a net gain of 146,826. It removed 171,576 unmatched suggestions and added 1,372. There were 1,391 unmatched suggestions and 47,037 missed references in RC8.

These are independently generated logs from one cluster. The HDFS adapter is a validation tool. It does not add an HDFS importer or separate two files assigned the same source type. The result does not establish accuracy for unrelated organizations, clock skew, shared NAT addresses or asynchronous streams. Clock quantization and aligned unrelated jobs can create false coincidences.

## Phase 2 · Irregular times without a reference clock

After a reversal beyond tolerance that appears to recover immediately, RC8 compares elapsed time from the suspect record against elapsed time from the preceding record. Each neighborhood uses up to 12 observations, removes duplicate times and compares spans across up to four successive intervals. The observations must be from the same source in the file, with no surrounding reversals. A continuation needs support on both sides and no corresponding recovery span. Short, less distinctive durations require extra support. The finding records the supporting counts, tolerance and competing duration and is explicitly provisional. No timestamp is changed. Set `elapsed_check` to 0 for RC7 behavior.

A first pass misclassified two isolated observations on continuous random data. Requiring stronger support for short spans removed those regressions on the development seed. A separate seed (567193) tested 200 original traces in each family. Each trace yielded an unchanged control and two copies with identical displacement at the same line, one sustained and one isolated. Scoring requires the correct file, line and class and includes injections that produced no visible reversal.

| Reserved sample | RC7 hits / 400 | RC8 hits / 400 | Alert locations each | Median per 600 traces |
|---|---:|---:|---:|---:|
| Mixed delays with jitter | 170 | 188 | 204 | 108.94 → 108.90 ms |
| Bursts and duplicates | 291 | 299 | 316 | 108.40 → 111.40 ms |
| Continuous random delays | 239 | 239 | 272 | 114.11 → 117.82 ms |

Across 1,200 injections, exact classifications rose from 700 to 726. Of 792 flagged locations, precision by class rose from 88.38% to 91.67%. Thirty-one sustained shifts were recovered but five isolated observations were misclassified as steps. No control file triggered a tested alert. A shift that leaves time increasing can be indistinguishable from ordinary delay. The classifier cannot reliably infer a cause without supporting evidence.

In the earlier Windows replay, [the RC7 protocol](validation-rc7.md) injected changes into copies of observed Application and Security event sequences. RC8 classified 151 of 247 exactly, up from 146. Of 167 visible reversals, the correctly classified share rose from 87.43% to 90.42%. Both versions found every visible location, with no new locations. The remaining 80 injections included 78 with no reversal and two within tolerance. Both versions retained all 14 natural reversal locations across the 8,680 original Windows records. The original uneven schedule benchmark rose from 50 to 51 correct out of 80.

## Phase 3 · Performance and safeguards

| Paired FOX-01 operation | RC7 | RC8 |
|---|---:|---:|
| Fresh correlation including storage | 617.11 ms | 617.69 ms |
| Cached correlation | 9.40 ms | 9.11 ms |
| Full timeline analysis | 6.31 s | 5.69 s |

Fresh and cached correlation remained within a millisecond of RC7. The 101 relationships and 73 timeline findings were identical. The private label proxy stayed at 25 hits among 101 suggestions against 65 references. Address-only evidence cannot resolve most of its remaining misses. Generic records with two known endpoints use the existing peer rule.

The full timeline timings varied widely under load (4.57–8.70 s for RC7, 4.80–8.02 s for RC8). Earlier paired tests of the classifier measured 2.01 and 2.00 s. We removed a trial combining the source statistics and order scans after it slowed the comparison by 4%. The final code skips redundant timestamp checks and rejects implausible regular intervals early. There is no demonstrated full-case slowdown or reliable full-case speedup. Some small irregular batches were slower by up to 3.72 ms per 600 files in the reserved test.

### Final repeat

During the separate five-investigation replay, elapsed times were about twice those saved during RC7, including on unrelated routes. All tracked analytical outputs agreed. A fresh paired run under this load showed similar times for the two releases.

| Operation | RC7 | RC8 |
|---|---:|---:|
| Fresh correlation | 1.219 s | 1.215 s |
| Cached correlation | 17.82 ms | 17.99 ms |
| Full timeline | 2.011 s | 1.990 s |

The four RITA endpoint windows retained identical links. All six earlier gap and NTP checks had unchanged results. A clean archive passed 223 tests and the demo database health check. Headless Edge verified dashboard navigation, analysis settings, graph interaction and report download.

## Reproduce

Use a checkout with the RC7 commit and the [existing public fixtures](validation-rc6.md#run-locally), including the [RC7 Somfy sample](validation-rc7.md#reproduce-locally). The HDFS test accepts a full HDFS_v1.zip or its first 16 MiB. It verifies the prefix SHA-256, decompresses the start of the first member and discards the trailing partial line. The hour labels refer to log wall time.

~~~powershell
$folder = 'data/release-verification/independent'
curl.exe -fL --range 0-16777215 'https://zenodo.org/api/records/8196385/files/HDFS_v1.zip/content' -o "$folder/hdfs16.part"
python -m tools.sensor_study "$folder/hdfs16.part" 20 21 23 24 25
python -m tools.irregular_study
python -m tools.irregular_study --seed 567193
python -m tools.independent $folder Application
python -m tools.independent $folder security
python -m tools.independent $folder generic
python -m tools.clock_controls
python -m tools.gap_study $folder
python -m pytest -q
~~~

The original private investigation and standalone snapshot are required for the following checks. Choose a fresh output filename and supply the correct orphan count for the snapshot.

~~~powershell
python -m tools.full_reference
python -m tools.paired_benchmark data/baselines/reference-copy.db correlation --migrate-copy 519883
python -m tools.paired_benchmark data/baselines/reference-copy.db time --migrate-copy 519883
python -m tools.compare_baseline data/baselines/reference-copy.db data/baselines/new-replay.json --reference data/baselines/accuracy-rc7-final.json --migrate-copy 519883
~~~
