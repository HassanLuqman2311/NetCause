# RC26 validation against RC25

The [protocol](rc26-protocol.md) fixes [RC25](validation-rc25.md) at `833c514a9e1549ac538f4e7833eb8e08cea0ce33`. The [paired results](rc26-results.json) include input checksums, trial times and counts. Comparisons use measurements from this release cycle because the same host has shown large differences in speed between runs.

## 1. Recovery of missing Windows logoff IDs

| Sample | Reference pairs | RC25 correct | RC26 correct | Wrong on each | RC25 time (s) | RC26 time (s) |
|---|---:|---:|---:|---:|---:|---:|
| Twelve earlier days | 117,629 | 13,979 | 14,118 | 21 | 1.565 | 1.543 |
| Reserved days 10 and 27 | 21,948 | 2,552 | 2,580 | 4 | 0.297 | 0.287 |
| **All fourteen days** | **139,577** | **16,531** | **16,698** | **25** | **1.862** | **1.830** |

Every additional pair matched the withheld ID. No prior pair was lost and no masked prediction lacked verification. Masked recall increased from 11.84% to 11.96%. Precision rounded to 99.85% for both. Of the 167 additional verified pairs, 120 involved accounts observed on multiple hosts. With IDs present, each engine returned 139,571 correct, zero known wrong and 1,371 unverifiable predictions. Summed median times fell from 1.908 to 1.834 seconds. Each timing uses four alternating trials per sample.

RC26 can suggest a possible end for a short burst confined to one or two timestamps. It requires at least three alternating start/end pairs, two or more per timestamp, increasing logon IDs, and uninterrupted recorder lines across the entire burst. Existing checks on file, host, domain, account, network logon type, uniqueness and completeness still apply. Separately, a delay rounding to 16 seconds can qualify with at least three other accounts at exactly that duration and ten in total within one rounded second in the same five-minute block. These suggestions do not create direct links or identify the person using an account.

The first implementation added 139 correct pairs but took about 2% longer on the twelve earlier samples. Reusing small identical logoff metadata and removing a second lookup of merged IDs brought the time below RC25. We froze the rules at `0980e45` before scoring days 10 and 27. The samples contain the first 100,000 records per day from the [LANL Unified Host and Network Data Set](https://csr.lanl.gov/data/2017/) by Turcotte, Kent and Hash, LA-UR-17-20763, via a [pinned mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/tree/26b44e74f7ee7fd76acd37c1bef97064a423c977/lanl-2017/wls). We masked logoff identifiers after deriving references from unique, host-scoped starts and ends. The reserved days are new time samples from the same network. Naturally missing IDs may follow different patterns. Most masked pairs remain unresolved.

## 2. Independent DNS validation

We registered the [13-file manifest](rc26-dns-manifest.json) at `090ae47` before reviewing packets from [COMNET](https://github.com/comnet24s-cse-snu-ac-kr/dataset) and [berkeekicii](https://github.com/berkeekicii/dns-tunneling-detection). Each input matched its recorded size and Git blob ID. No SHA-256 matched another file or any of the 194 earlier recordings. This checks whole-file duplication only. We retained RC25's parser, reviewer and 100,000-packet limit and used the publishers' recording categories. A positive means at least one candidate in a labeled file. The labels cannot verify individual transactions.

| Independent recordings | RC25 flagged | RC26 flagged |
|---|---:|---:|
| dns2tcp, dnscapy, tuns and dnscat2 | 5/5 | 5/5 |
| iodine | 0/2 | 0/2 |
| Nonempty controls | 0/4 | 0/4 |
| Mixed recording, excluded from scoring | 0/1 | 0/1 |

Independent file recall was **71.43%** for both releases. The two missed iodine files contained 181 and 72 questions with 180 and 70 paired responses. Pairing alone does not establish a transfer. The mixed file had 120 questions and 30 paired responses. One further control, `good-normal.pcapng`, contained no packets and contributed no true negative. Four evaluable controls provide limited evidence about false alerts.

The new files yielded 311,970 packets, 154,893 questions and 109,993 paired replies. All twelve nonempty files reproduced their question, pairing and candidate counts through the application importer. Both engines reviewed the same parsed input four times in alternating order. Summed median review times were 0.333 and 0.331 seconds, excluding 7.953 seconds of shared parsing. The earlier 194 files retained identical candidate details with 108/110 detections and zero flags on 84 controls. We kept the new misses in the independent score without tuning the rule on them.

## 3. Harrison's remaining incident

The strict directory-scan result remains **410,507/410,508** events. The AAAA question four seconds into the scan came from an address with two simultaneous browser POST requests. The same lookup and request pattern recurred 4 hours, 32 minutes and 29 seconds later. Neither resolver reply supplied an IPv6 address. Only the original DNS question among these six events carries the incident label. Both occurrences were found before attaching labels and confirmed again afterward.

The next day's inventory maps the scan address and the other client to different hosts. RC26 displays the two assignments and snapshot date in Web activity when both addresses have unique, distinct host mappings from the same inventory day within one calendar day of the lookup. Ambiguous assignments, stale snapshots and two addresses on the same host do not qualify. Rebuild the optional web index and rerun correlation to see the added context on older cases. The comparison tool restores each release's own index for replay and checks its original digest.

The inventory supports a separate explanation for the browser traffic. It cannot establish the operator or exclude shared infrastructure. We found no independent link between that DNS transaction and the scanner. We retained the original label and denominator, and left the event outside the reconstructed group. Resolving it would require evidence such as a contemporaneous process or VPN session record tying the request to the scan.

## 4. Correlation and incident checks

| Case | Direct links on both | Complete incidents on both | RC25 fresh (s) | RC26 fresh (s) |
|---|---:|---:|---:|---:|
| FOX-01 | 1,650 | 3/3 | 1.334 | 1.302 |
| RussellMitchell | 51,057 | 7/7 | 6.859 | 6.837 |
| Harrison | 17,024 | 6/7 | 2.594 | 2.591 |
| Santos | 10,363 | 6/6 | 1.762 | 1.759 |
| **Sum** | **80,094** | **22/23** | **12.549** | **12.488** |

We alternated four trials per version on disposable case copies with a five-minute correlation window. Summed medians for CPU time moved from 12.023 to 11.969 seconds, cached correlation from 53.8 to 53.9 ms, timeline analysis from 5.574 to 5.539 seconds and optional reconstruction from 434 to 417 ms. Some trials overlapped other verification work. The small timing differences are consistent with run-to-run variation.

Both engines produced identical direct pairs, scores, categories, time differences, matched fields, explanations and timeline flag counts across 2,749,856 events. Strict reference hits stayed at 396/15,437. Most direct links lack independent labels, so overall precision remains unknown. Optional reconstruction accounted for 485,678/485,679 eligible events, with no conflicting or unverifiable groups. Both temporary dashboards reproduced the incident scores.

OpenStack retained 32,692 verified pairs across three logs. The separate account-only control still produced 43 correct out of 510 predictions compared with 337/337 using service context. HDFS retained 9,281 hits on 10,229 predictions against 12,205 references. Request lookups retained all 64 positives and zero false links on 256 controls. Full and partial SSH each retained 192/192 with no false links.

## 5. Missing Evidence

The complete default report met the five-second target in both test orders on both cases. The numbers include the streamed report body after the filter form. Each engine ran in a new Flask process on a disposable database backup without background preparation and with the analysis cache cleared. File-system caches were left to the OS. The first number in each cell is the RC25-first trial and the second is the RC26-first trial.

| Full page, seconds | RC25 | RC26 |
|---|---:|---:|
| RussellMitchell without field index | 3.450 / 3.425 | **1.647 / 1.647** |
| FOX-01 without field index | 2.190 / 2.144 | **1.853 / 1.888** |
| RussellMitchell indexed | 1.146 / 1.122 | 0.826 / 0.818 |
| RussellMitchell indexed repeat experiment | 1.412 / 1.130 | 0.802 / 0.819 |

The average first load without an index dropped by 52% on RussellMitchell and 14% on FOX-01. The 61-file RussellMitchell index took about 2.33 seconds to prepare separately. Reopening a completed report took 8–10 ms on RC26. The analysis outputs matched by SHA-256 across engines and both optimization stages after excluding elapsed time. RussellMitchell retained 28 gaps and FOX-01 retained 39.

1. For an unfiltered investigation with at least 200,000 unindexed events over multiple files, RC26 can distribute work by file size across up to four temporary read-only Python processes. Only one such group runs at once per application process. The request never writes a partial field index. Failure to start workers falls back to the original scan, and a concurrent commit invalidates the combined results. This first change alone brought unprepared RussellMitchell to 2.07–2.18 seconds. Prepared results varied slightly above RC25.
2. Profiling showed repeated source time queries and expensive sorting of duplicate event minutes. RC26 reuses scoped coverage times and sorts the distinct minutes only. The table shows the final measurements after both changes.

The earlier RC25 release recorded 7.58–7.60 seconds for unprepared RussellMitchell on a slower run. This cycle's paired RC25 baseline already met five seconds. These measurements cover server responses on this host. They do not guarantee browser rendering times, filtered reports or performance under concurrent imports, resource limits or heavy load.

## 6. Upgrade and application checks

All 707 workspace tests passed. We preserved local RC25 runs 63 and 64. RC26 runs 65 and 66 reproduced the verified FOX-01 and RussellMitchell relationships and incident scores. Reusing each new run succeeded. SQLite's quick check returned OK, with zero foreign-key violations, event-file mismatches or relationship mismatches. The 38 live HTTP checks and synthetic Edge workflow passed. After background preparation, Missing Evidence took 34 ms on FOX-01 and 20 ms on RussellMitchell. Sufficiency took 48 and 61 ms respectively.

## Reproduction

Use Python 3.12 and a checkout with RC25 history. Follow the [RC25 input instructions](validation-rc25.md#reproduction) for prior data. For each new DNS entry, obtain the file at the revision and path in the [manifest](rc26-dns-manifest.json), then save the unchanged bytes as `rc26/<sha>.pcap` using the Git blob ID. The parser detects the capture format from the contents. Check LANL input hashes against the paired results. The working copy here used investigations 1 and 6 with RC25 runs 63 and 64. Substitute local IDs and use disposable copies with sufficient free space.

~~~powershell
foreach ($day in '01','15','04','08','21','28','06','25','11','23','03','18','10','27') { python -m tools.windows_session_study "day$day.part" }
python -m tools.independent_dns rc26
python -m tools.dns_validation current original additional --shared-parser
python -m tools.dns_validation rc23 original additional --shared-parser --independent
python -m tools.dns_validation rc23 original additional --shared-parser --check
python -m tools.dns_validation rc24 original additional --shared-parser --reserved
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 --web-inventory data/fox --repeats 4 --reconstruct
python -m tools.case_comparison working.db RussellMitchell --web-inventory russellmitchell.zip --repeats 4 --reconstruct
python -m tools.missing_study working.db 6 64 --pages --indexed
python -m tools.missing_study working.db 6 64 --pages
python -m tools.missing_study working.db 6 64
python -m tools.missing_study working.db 1 63 --pages
python -m tools.missing_study working.db 1 63
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
