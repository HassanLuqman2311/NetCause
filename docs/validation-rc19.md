# RC19 evaluation against RC18

[Evaluation plan](rc19-protocol.md) · [Measurements and paired trials](rc19-results.json) · [RC18 results](validation-rc18.md)

The comparison uses RC18 at `8c2436288a4d3150053bab7f48d9ecb809980a7c`, the original reference, a five-minute window and 2,749,856 events. The four [AIT scenarios](https://zenodo.org/records/19483937) were known during development. For Harrison and Santos the evaluator generated both engines' predictions and sequence memberships before attaching the unchanged labels. For FOX-01 and RussellMitchell it used a disposable copy and checked the frozen engine against the saved RC18 runs.

## 1. Harrison and the three regression cases

| Case | Episodes reached RC18 → RC19 | Direct endpoints RC18 → RC19 | Direct or grouped events RC18 → RC19 | Eligible events |
|---|---:|---:|---:|---:|
| Harrison | 4 → 6 of 7 | 19 → 23 | 23,611 → 438,963 | 439,033 |
| Santos | 5 → 5 of 6 | 17 → 17 | 12,871 → 16,156 | 16,291 |
| FOX-01 | 3 → 3 of 3 | 54 → 54 | 54 → 4,817 | 4,830 |
| RussellMitchell | 7 → 7 of 7 | 227 → 227 | 17,920 → 24,427 | 25,525 |
| Total | 19 → 21 of 23 | 317 → 321 | 54,456 → 484,363 | 485,679 |

RC19 reproduced every one of the 80,091 previous links, including scores, categories, time differences, match details and explanations. Both additions belong to Harrison. Each matched the original nearest-successor reference and an unambiguous shared episode. Reference hits increased from 394 to 396 out of 15,437. Of the pairs with two usable episode labels, same-episode pairs rose from 295/386 to 297/388. The 91 existing cross-episode pairs remain. Another 79,694 pairs lack a label on one or both ends and 11 have unresolved labels. These results cannot establish overall precision.

A reached episode requires a direct association. A complete sequence requires one group to contain the exact membership of an eligible episode. This rose from three to five episodes. Coverage counts the union of directly reached events and group members with consistent labels. It includes single-source evidence. It can be high even with low direct recall. Harrison alone contributes about 90% of the eligible events.

* Harrison's `wpscan` sequence includes 4,840 web requests and two DNS observations. The first request has a new link supported by a client lookup matching the agent product and a separate site lookup agreeing with the inventory. FOX-01's corresponding sequence is also complete.
* A second Harrison link associates one successful web request with a resolver exchange by the inventoried server. A single parameter names the queried domain. This accounts for 3 of 18 `webshell_cmd` records. The observations cannot establish which process initiated the lookup.
* Harrison's `dirb` group covers 410,507 of 410,508 records. The remaining DNS observation has a different client. The group stays web-only. Santos still lacks a direct link for `service_scan`. In Santos all 3,287 `wpscan` members are covered in aggregate, but no single group covers the entire episode.

The optional web index groups requests within a file by site, user agent and client with gaps up to five seconds. A burst requires at least 1,000 requests, 90% client errors and 70% distinct paths. An address and user agent can represent multiple people. For DNS links the matcher requires A and AAAA observations, supporting forwards and address evidence. It checks host ownership within seven days, conflicting hosts and competing candidates. It reads request parameters as data. The run records an index digest and rechecks it for replay. Request review loads 100 rows per page. The index is optional and must be rebuilt after evidence changes.

## 2. DNS recall

The [Daumel capture collection](https://www.kaggle.com/datasets/daumel/dns-tunneling-dataset) has [source-level groupings](https://github.com/Daumel/dns-exfiltration-dataset). The split was fixed at `966f9b7` and the packet rule at `8e5b2b1`. RC18's slices informed development. The second set contains distinct files from the same collection. It is independent of AIT but shares a collection with the development set. Scoring uses at most the first 100,000 packets per file and one binary prediction per capture. All 40 included queries.

| Set | Positive captures flagged RC18 → RC19 | Benign flagged RC18 → RC19 | Parse + review, seconds RC18 → RC19 |
|---|---:|---:|---:|
| Development | 8/10 → 10/10 | 0/11 → 0/11 | 43.39 → 41.36 |
| Held out | 7/8 → 7/8 | 0/11 → 0/11 | 32.88 → 30.89 |

The parser now validates complete type 25 response envelopes without interpreting their contents. Entry 131 gained 24,967 matched responses. A second rule covers shorter varied TXT prefixes with at least 1,000 questions spanning two minutes and at least 95% matched, varied TXT observations. Entry 142 qualified. Both rules require distinct names and matched replies. Separate database imports of entries 131 and 142 reproduced the original file hashes, question counts, matched pairs and candidate counts.

Entry 150 had 25,013 parsed questions and no qualifying reply pairs under either version. It remains a miss. A post-test check found 24,987 responses with an unsupported record type (65399). The rule stayed frozen after scoring. The held-out result shows no measured recall improvement. The combined 15/18 → 17/18 result includes development data. These small samples cannot establish a deployment false-alarm rate or confirm a transfer. Packet review remains on demand and adds no cross-source links. The timings use one pass per version on each file with alternating order. Disk hashing is separate.

## 3. Shared SSH logins

An unfiltered run can infer one missing audit field. A missing host needs a common collection tree and a matching explicit auth hostname. A missing PID needs the immediately preceding successful session start in that file, matching host, peer, account, executable, session and audit user, adjacent serials and at most a second between records. The successful auth and audit observations must agree and be reciprocally unique within two seconds. The explanation identifies the inference. Unset sessions, conflicting hosts and ambiguous process matches do not qualify.

| Synthetic control | RC18 correct / expected | RC19 correct / expected | Incorrect predictions RC18 → RC19 |
|---|---:|---:|---:|
| Complete fields | 192/192 | 192/192 | 0 → 0 |
| Incomplete audit context | 48/192 | 192/192 | 0 → 0 |

The incomplete study uses 48 groups with four known pairs and two conflicts each. Half the groups share a peer. Only auth success to audit login pairs are scored. Both versions returned 288 other relationships outside that target. No independent production identity labels were available. Session evidence cannot prove the identity of an individual.

The [OpenStack controls](https://zenodo.org/records/8196385) retained 32,692 reference pairs with stored-import verification. The separate account-only control remains weak, with 43 correct predictions out of 510. Adding service context in that control retained 337/337. HDFS retained 9,281 hits among 10,229 predictions against 12,205 references. The existing request-lookup study retained 64/64 positives with zero links on 256 negative examples.

## 4. Speed and repeatability

The first run had overlapping benchmark activity. The JSON retains those initial medians for transparency. The next run showed a small increase on Harrison (2.625 → 2.681 s) and 12.669 → 12.715 s for the sum of fresh medians. RC19 now reuses at most 2,048 exact timing and address explanation entries within a run and serializes common address matches more efficiently. It preserves the original interval, source roles, penalties and ties. A regression test covers delays on opposite sides of the five-minute score boundary.

The final pass used four alternating fresh runs per engine per case with immediate reuse checks. No truncation, lost pairs, changed prior explanations or changes to timestamp flag counts were observed. The table separates fresh correlation, cache hits, one-time web indexing and on-demand membership replay. The last two columns are RC19 costs. Indexing is additional work on initial setup or after evidence changes.

| Case | Fresh RC18 → RC19 (s) | Cached RC18 → RC19 (ms) | Web index (s) | Replay (s) |
|---|---:|---:|---:|---:|
| Harrison | 2.613 → 2.609 | 3.68 → 3.68 | 4.73 | 0.260 |
| Santos | 1.764 → 1.761 | 2.25 → 2.23 | 1.92 | 0.150 |
| FOX-01 | 1.523 → 1.515 | 18.86 → 18.55 | 7.54 | 0.037 |
| RussellMitchell | 6.672 → 6.686 | 30.24 → 29.92 | 0.92 | 0.900 |

The sum of case medians was 12.572 → 12.570 seconds (-0.01%). This is a small sample on a shared machine. Sub-percent differences should be treated as timing variation. Ingestion, label evaluation, rendering and DNS packet review are separate.

The workspace suite passed all 482 tests. The two local case refreshes reproduced the verified results, reused the saved runs and passed database health checks. All 34 local page requests succeeded, including incident evaluation, web request pagination, the first and last pages of the RussellMitchell DNS sequence, Sufficiency and Missing Evidence.

## Reproduce

Use Python 3.12 with the RC18 commit available locally, the [previous evidence and inventory layout](validation-rc18.md), and a disposable indexed database for the full investigations. The study used a SQLite backup and verified every previous pair. The comparison command reports direct results. For grouped results, run a fresh unfiltered correlation on the indexed copy and evaluate full sequences and web groups in Incident coverage. For the two capture folders save the unchanged ZIP members listed in the protocol as `<zero-based index>.pcap` and compare hashes with the measurement file.

~~~powershell
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.index_transfers working.db FOX-01 data/fox --web
python -m tools.index_transfers working.db RussellMitchell russellmitchell.zip --web
python -m tools.case_comparison working.db FOX-01 RussellMitchell --repeats 4
python -m tools.dns_study path/to/development --compare
python -m tools.dns_study path/to/holdout --holdout
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
