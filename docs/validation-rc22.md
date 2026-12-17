# RC22 validation against RC21

RC22 completes nine of the ten previously incomplete incidents on the four known [AIT cases](https://zenodo.org/records/19483937). It recovers 90 additional verified session ends on two reserved LANL days. It also detects four more known DNS recordings, with no alerts in 51 negative recordings.

See the [predeclared comparison](rc22-protocol.md), [aggregate measurements](rc22-results.json) and [RC21 report](validation-rc21.md). RC21 was pinned to `8edb46290cb476c6b4f494ae87e5ed84679c00f9`. Local input files, databases and packet contents are excluded.

## Incident reconstruction

| Case | RC21 complete | RC22 complete | RC21 accounted | RC22 accounted | Eligible events |
|---|---:|---:|---:|---:|---:|
| FOX-01 | 2/3 | 3/3 | 4,819 | 4,830 | 4,830 |
| RussellMitchell | 6/7 | 7/7 | 25,450 | 25,525 | 25,525 |
| Harrison | 2/7 | 6/7 | 438,975 | 439,032 | 439,033 |
| Santos | 3/6 | 6/6 | 16,237 | 16,291 | 16,291 |
| **Total** | **13/23** | **22/23** | **485,481** | **485,678** | **485,679** |

An incident is complete only when a single consistent group covers the entire eligible sequence. Membership was constructed before joining evaluation labels on clean Harrison and Santos copies. Both versions used the same unrestricted five-minute window. Two excluded episodes remain outside the denominator. No reconstructed group was classified as conflicting or unverified. These are known cases used for development. The results measure coverage under their annotations and do not establish general precision or individual identity.

- All four service scans gained coverage through corroborated probe sequences, recorder boundaries, DNS exchanges and indexed web observations. They account for 156 of the 197 additional events.
- In Harrison and Santos, account changes and escalated commands gained 38 events across four incidents. The checks follow the recorder order, identity, process and audit session through user-manager startup and contiguous command sessions. Harrison also gained three webshell command events.
- Harrison's directory scan remains at 410,507/410,508. A separate client sent an AAAA query and made its own web requests four seconds later. Proximity alone cannot settle which activity the query belongs to.

The 2,749,856 source events produced the same 80,094 direct links and timeline flag counts. Direct links reached 22/23 incidents and 323 eligible endpoints in both versions. Strict pair recovery stayed at 396/15,437. Of all direct links, 298 had the same episode label, 91 crossed labels, 11 had unresolved labels and 79,694 lacked a label. This leaves substantial uncertainty about overall link precision. The gain here comes from detailed reconstruction.

## Missing Windows session IDs

We read the first 100,000 rows of each [LANL Windows sample](https://csr.lanl.gov/data/2017/) from the [public mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets). The scorer retained host-scoped identifiers and hid the logoff IDs from both matchers. These are masked observations, so natural ID loss may behave differently.

| Use | Day | Reference | RC21 correct | RC22 correct | Added and verified | Wrong in each |
|---|---:|---:|---:|---:|---:|---:|
| Development | 01 | 11,339 | 421 | 498 | 77 | 0 |
| Development | 15 | 5,844 | 237 | 265 | 28 | 0 |
| Regression | 08 | 8,620 | 268 | 297 | 29 | 1 |
| Regression | 28 | 11,331 | 428 | 458 | 30 | 2 |
| Reserved | 04 | 9,774 | 277 | 325 | 48 | 4 |
| Reserved | 21 | 11,277 | 382 | 424 | 42 | 6 |

The session rules were frozen at `7edfc61` before evaluating days 04 and 21. On those days, masked recall rose from 659/21,051 (3.13%) to 749/21,051 (3.56%). Precision rose from 659/669 (98.51%) to 749/759 (98.68%). All ten pre-existing errors remain. Across all six days, each of the 254 additions matched a hidden ID, with zero losses or unverified additions. With original IDs both versions recovered 58,182/58,185, with 564 additional unverified outputs.

A balanced overlap at one timestamp no longer disqualifies isolated pairs elsewhere in the same stream. The overlap itself remains unresolved. Scopes with missing boundaries, ID reuse or truncation are rejected. Suggestions remain provisional and add no direct links. Low recall under masking is still a major limitation.

## DNS packet review

| Recording set | RC21 detected | RC22 detected | Negative alerts in each |
|---|---:|---:|---:|
| Earlier regression files | 18/18 | 18/18 | 0/22 |
| RC21 development | 10/12 | 12/12 | — |
| RC21 held files, now regression data | 7/9 | 9/9 | 0/16 |
| [CyberJonLab](https://github.com/cyberjonlab/DNS_exfil) | 0/1 | 0/1 | 0/1 |
| New [GraphTunnel](https://github.com/ggyggy666/DNS-Tunnel-Datasets) negative controls | — | — | 0/12 |
| **Total** | **35/40** | **39/40** | **0/51** |

The evaluation covered 3,386,217 packets in 91 distinct recordings, capped at 100,000 packets per file. The 12 new controls are slices 36 through 47 from the same source. All positives were known. No estimate of recall on new positive datasets follows from this result. The independent positive had only three questions and remains inconclusive.

RC22 reviews sustained short KEY, TXT and private-use streams with bounded recording gaps. It counts each paired opaque reply once. The first correction lost a known TXT detection. A separate check for long, unique, highly paired sequences with varied TXT labels and opaque responses restored that detection. The new negative controls were first scored before this correction and stayed clear in the rerun. A candidate is a review prompt. It does not prove a transfer or add a correlation link.

## Missing Evidence

On an isolated RussellMitchell database, RC22 builds source visibility and field counts together, reuses compatible evidence summaries and streams the form while the report is being calculated. Run-specific findings remain versioned. A separate database connection serves the report after Flask tears down the initial request. Tests exercise an unbuffered response, an invalid cross-case run and the JSON export.

| Measurement | RC21 | RC22 |
|---|---:|---:|
| Cold analysis, mean of two opposite orders | 8.128 s | 6.779 s |
| With evidence summaries but no run report | 626 ms | 590 ms |
| Repeat analysis in the same process | <1 ms | <1 ms |
| First complete form in uncached HTTP test | 16.015 s | 0.102 s |
| Complete uncached page in that test | 16.015 s | 13.687 s |

The six analysis trials returned the same digest after excluding elapsed time, including all 28 gaps. The page test is a separate single observation per build with background warming disabled, an unbuffered Flask client and the case cache cleared. It measures delivery of the form. Browser paint time was unmeasured. The full report still takes seconds on a cold database. Server request logs can end before the last streamed chunk, so use complete response timings when assessing the delay.

## Timing and regression checks

Each number below is the median of four trials in alternating order. The total is the sum of the case medians. Fresh correlation includes writing results with the optional indexes already prepared. Replay is an on-demand read. Timings depend on disk cache and system load.

| Case | Fresh RC21 / RC22 (s) | Replay RC21 / RC22 (s) | Reuse RC21 / RC22 (ms) | Timeline RC21 / RC22 (s) |
|---|---:|---:|---:|---:|
| FOX-01 | 2.701 / 2.610 | 0.073 / 0.071 | 47.8 / 45.5 | 2.565 / 2.475 |
| RussellMitchell | 15.966 / 15.489 | 1.391 / 0.487 | 54.9 / 55.2 | 3.973 / 4.387 |
| Harrison | 5.756 / 5.505 | 0.662 / 0.457 | 8.8 / 8.5 | 4.558 / 4.081 |
| Santos | 3.946 / 3.687 | 0.352 / 0.252 | 4.6 / 2.9 | 2.628 / 2.648 |
| **Total** | **28.369 / 27.291** | **2.478 / 1.267** | **116.1 / 112.0** | **13.724 / 13.590** |

The initial replay showed extra work for Harrison and Santos. Restricting replay to the DNS source uses the existing time index. We repeated the paired replay on saved runs, compared every returned DNS record and checked the full reconstruction scores. The JSON preserves the initial samples under `prior_replay_seconds`. The timeline code was unchanged. Its RussellMitchell median rose from 3.97 to 4.39 seconds even as the four-case total fell slightly. No universal speedup is implied.

On the two reserved LANL days, summed masked medians changed from 615 to 617 ms and original-ID medians from 687 to 676 ms. Across all six days, masked processing rose from 1.070 to 1.082 seconds. Unmasked processing fell from 1.205 to 1.184 seconds. These small differences are within the range of individual timings.

For DNS, the unchanged parser took 199.21 seconds once. On the same parsed records, the sum of per-file review medians fell from 9.80 to 8.43 seconds in four alternating trials. Parsing remains the largest cost. The earlier separate-parser run in `timing_first_dns_pass` predates the final TXT correction. Five full imports, including both independent files, matched packet review counts.

OpenStack retained 32,692 correct reference pairs across three partitions. HDFS retained 9,281 hits among 10,229 predictions against 12,205 references. Request controls produced 64/64 hits and no false links across 256 negatives. Complete and partial SSH tests each retained all 192 matches with no false links.

All 576 workspace tests passed. The disposable Harrison and Santos dashboards reproduced their incident results. FOX-01 and RussellMitchell retained the old runs, verified reuse and passed database health checks. All 38 live HTTP checks and the Edge workflow passed. Two additional warm Missing Evidence requests took 17 and 25 ms for FOX-01 and 17 and 52 ms for RussellMitchell.

## Reproduction

Use Python 3.12 and a local Git checkout with the pinned RC21 commit. Follow the [RC21 input layout](validation-rc21.md#reproduction) and add the [12 new control files](rc22-dns-controls.json) to the current capture directory using the Git blob hashes with a `.pcap` extension. Include LANL days 04 and 21. Verify the scored prefix hashes. Use a local evaluation copy with the matching indexes and labels. Supply the local investigation and run IDs for the RC21 Missing Evidence comparison. The commands below use the IDs on this test installation.

~~~powershell
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 --web-inventory data/fox --repeats 4 --reconstruct
python -m tools.case_comparison working.db RussellMitchell --web-inventory russellmitchell.zip --repeats 4 --reconstruct
python -m tools.missing_study working.db 6 56
foreach ($day in '01','15','08','28','04','21') { python -m tools.windows_session_study "day$day.part" }
python -m tools.dns_validation current original additional --shared-parser
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
