# NetCause 0.12.0-rc1 · validation record

**15 December 2026.** This build is a local research release candidate. It covers the ten roadmap areas. Evidence availability and ranking quality still limit what an investigator can conclude.

## Verification

- Python 3.12.7 on Windows. The original suite passed 114 tests. The expanded suite passed 162. A Git archive installed into a separate environment passed dependency checks and the synthetic demo produced six events and seven links with clean database health.
- A headless Microsoft Edge test opened thirteen pages and the offline timeline graph on a synthetic case, ran a health check, saved a workspace note, selected the closure preset and downloaded DOCX. The test did not exercise the external graph library. The timeline and graph scripts passed syntax checks.
- The live inventory contained 39 files. Recomputed digests matched 11 recorded locations and 28 relocated copies. The inventory check wrote its test audit records only in memory. No historical acquisition was inferred. The FOX-02 transfer from a disposable backup restored one case, one verified file, 56 events, seven runs and 117 links. Synthetic transfer tests rejected an altered package.
- The archive preserves 519,883 relationships with missing parent runs. Run 15 has fewer active links than recorded and run 28 has reversed dates. These historical exceptions remain visible in Database health.

## Comparison against the frozen snapshot

Same 413,183-event window, 300-second correlation window and 370 scored links. Five fresh runs and five reuses. The comparison at `0976c13` includes the corrected overview query. Subsequent changes added optional isolated simulations, capture parsing, the offline graph, settings, session warnings and relocated-file verification. Existing events were never re-parsed.

| Operation | Original seconds | Candidate seconds |
|---|---:|---:|
| Overview, first | 4.917 | 3.885 |
| Overview, warm | 0.015 | 0.017 |
| Event page, warm | 0.027 | 0.028 |
| Timeline, first | 0.762 | 0.668 |
| Sufficiency, first | 0.046 | 0.048 |
| Sufficiency, warm | 0.020 | 0.019 |
| Missing evidence, first | 0.917 | 0.856 |
| Missing evidence, warm | 0.009 | 0.010 |
| Visibility, first | 2.788 | 2.756 |
| Fresh correlation | 2.908 | 1.267 |
| Reused correlation | 0.039 | 0.037 |
| Full time integrity | 4.453 | 3.466 |
| PDF, warm | 0.573 | 0.517 |
| JSON, warm | 0.013 | 0.031 |

Timings are server-side measurements. First requests run in fixed order, share prior work and exclude background warm-up. Repeated measurements use medians. OS caching and machine load vary. The observed fresh improvement was about 56% on this case. Previous checkpoint measurements varied materially. JSON export now records a checksum in custody. Some warm operations changed by milliseconds in either direction.

The strict digest check flagged all five cases. Each now has a more conservative Q-FILE limitation and two or three extra Zeek resolver suggestions. The secondary comparison substitutes only the exact original sentence and excludes only those additional unimported Zeek recommendations. It found zero remaining differences in question results, gap records, visibility, link digests and integrity counts. Raw comparisons are preserved and still exit nonzero for review.

Local measurements are in the ignored `data/baselines/roadmap-indexed.json`. The reference was a standalone copy with SHA-256 matching [the baseline](baseline-2026-12-15.md). The original snapshot can have an empty WAL sidecar after a read-only query. Use a verified standalone copy for benchmarking. Never copy a live database by file copy.

```powershell
$base = 'data/baselines/2026-12-15-7ba4f82'
.\.venv\Scripts\python.exe -B -m tools.compare_baseline data/baselines/reference-copy.db data/baselines/new-result.json --reference "$base/before.json" --migrate-copy 519883
.\.venv\Scripts\python.exe -B -m tools.scale_check
.\.venv\Scripts\python.exe -B -m tools.reference_check
```

## Synthetic scale results

One run of each size, using direct SQL generation of repeated equal-time records. Peak working set is the Windows process high-water mark across sizes. Database size excludes SQLite sidecars after checkpointing. The insertion rate excludes real parser and hash costs.

| Events | Rows/s | Build FTS (s) | Search (s) | Fresh (s) | Reuse (s) | Database MiB | Peak MiB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 213089 | 0.033 | 0.0014 | 0.032 | 0.0010 | 2.2 | 22.6 |
| 100,000 | 151871 | 0.319 | 0.0118 | 0.303 | 0.0070 | 21.7 | 47.3 |
| 500,000 | 120629 | 1.724 | 0.0769 | 1.644 | 0.0326 | 109.3 | 101.3 |
| 1,000,000 | 134484 | 3.744 | 0.1739 | 3.205 | 0.0632 | 218.7 | 110.4 |

The synthetic workload benefits from duplicate matching suppression. A separate earlier run took 7.25 seconds at one million events. High-cardinality workloads can require more memory. The live FTS5 build took 27.86 seconds. Searches for three test terms preserved the original counts and took 2–6 ms.

## Reference-pair validation

Labels are used after correlation only. For each labelled event, derive the next event in each other source sharing a label within the window. Treat this derived set as the reference for both precision and recall. The older experiment scripts also count links sharing a label outside the derived pair set when calculating precision. Their scores use a different definition.

| FOX-01 UTC on 18 Jan 2022 | Anchor | Window | Links | Reference hits | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|
| 11:58–12:10 | VPN connect | 300 s | 97 | 1/2 | 1.03% | 50% | 2.02% |
| 11:58–12:10 | HTTP request | 300 s | 367 | 0/2 | 0% | 0% | 0% |
| 12:38–12:39 | VPN connect | 60 s | 2 | 0/14 | 0% | 0% | 0% |
| 12:38–12:39 | HTTP request | 60 s | 95 | 12/14 | 12.63% | 85.71% | 22.02% |

The two intervals contain 155 labelled events of 596 and 19 of 46 respectively. Unlabelled observations are present. Missing a reference pair does not establish that an association is false. The measure is agreement with a narrow derived rule. The default anchor remains VPN connect. Broader anchors need independent evaluation before any default change.

## Limits for academic use

- The job manager supports one local worker. Cancellation is cooperative. Interrupted jobs are marked for review and manual retry. Direct routes can still execute synchronously. Per-file aggregation is incremental, while cross-source analysis is conservatively recalculated.
- Custody is append-only through application operations. Actor names are self-reported. No external signing or independent time authority is provided. The package includes existing case records, configuration copies and evidence. Issued documents, live job outputs and caches are separate.
- The reconstruction follows one bounded candidate path. It can miss alternatives. Explanations for absent edges are diagnostic checks. Exact rule-by-rule rejection histories are unavailable. A hypothesis verdict describes an analyst-defined pattern and counterexample on the selected path. Contradiction checks cover simultaneous address assignments and surviving tunnel links that span a recorded disconnect for the same account and peer. Session identity remains uncertain.
- Timing experiments, abstraction and source sweeps exercise controlled changes. Independent ordering accuracy and anomaly sensitivity on a labelled corpus remain unmeasured. Two short label intervals cannot establish general investigative accuracy.
- Interactive graph path selection depends on the visible subset and CDN. The offline graph offers local per-source and hourly groups with synchronized table selection. The settings page displays current values. Environment changes require a restart.
- New Zeek support covers JSON Lines. PCAP collection supports contiguous HTTP headers with bounded buffering, single-record TLS hello metadata and candidate UDP DNS pairs within 60 seconds. Out-of-order stream reconstruction, comprehensive packet loss detection, encrypted content, transfer completion, native EVTX, Linux audit and additional flow formats remain open. Retain existing normalized history when comparing parser versions.
- The release is a candidate for further validation. No claim of forensic certification or deployment readiness is made.
