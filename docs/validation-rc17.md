# RC17 shared accounts and DNS reconstruction

[Protocol](rc17-protocol.md) · [Paired measurements](rc17-results.json) · [RC16](validation-rc16.md)

## 1. Transaction validation

The comparator is RC16 at `1b580a5f927781704fd5d172bde42d264e6a941f`. The [Loghub OpenStack sample](https://github.com/logpai/loghub/tree/master/OpenStack) informed development. The matching rule and scoring procedure were committed at `4f2e739` before scoring the three files from the [full archive](https://zenodo.org/records/8196385). The code verifies SHA-256 for both inputs. Exclude requests present in the sample and assign each remaining request to its first archive member. This removed 1,195 rows from the first file. Each partition had only three or four distinct accounts. The test measures generalization to unseen requests in the same collection. It cannot establish performance at an unrelated operator.

Every line with a usable request, account and project context contributes to the evaluation, including reads. The reference includes every pair from different services sharing a request ID within 300 seconds. The same events go to both matchers. IDs remain outside the features. Neither version receives the answers from the evaluator. A second check imports the selected lines as ordinary evidence, correlates them, verifies cache reuse and compares every saved source-line pair with the in-memory prediction.

| Partition | Events | Eligible requests | RC16 hits / predictions | RC17 hits / predictions | Reference pairs |
|---|---:|---:|---:|---:|---:|
| Normal 1 | 29,882 | 1,069 | 1,069 / 12,768 | 8,553 / 8,553 | 8,553 |
| Normal 2 | 73,368 | 2,625 | 2,623 / 31,239 | 21,003 / 21,003 | 21,003 |
| Abnormal | 11,059 | 392 | 392 / 4,670 | 3,136 / 3,136 | 3,136 |
| Held-out total | 114,309 | 4,086 | 4,084 / 48,677 | 32,692 / 32,692 | 32,692 |

Precision improved from 8.39% to 100% and pair recall from 12.49% to 100% on this workload. Distinct requests reached rose from 4,084 to 4,086. The 44,593 different-request links disappeared, with all previously correct pairs retained. Most gains involve additional records from transactions already reached. These observations are highly dependent. The result alone offers little evidence about busy deployments with concurrent creates, delayed workers or incomplete logs.

The original 1,191-event development control, exposing only a shared account, still gives 43 correct links out of 510, with 337 reference pairs. With service context, RC17 recovers 337 of 337 with no mismatches. RC17 uses an accepted Nova server create or delete request and a unique compatible worker start within 30 seconds for that account and project. Deletion also requires a matching instance. The subsequent phase must share the instance and remain within 60 seconds of the API call. Groups over 64 observations are skipped. Reads, failed calls and competing starts do not establish lifecycle links. An unrelated message on the same instance within a phase remains a possible confounder.

## 2. DNS reconstruction

The [AIT scenarios](https://zenodo.org/records/19483937) are development and regression data. Their labels were withheld from prediction. The DNS rule was developed with knowledge of the scenarios. It has no independent transaction labels for delivered data.

The optional indexing command reads the supplied host inventory and rejects competing ownership within it. For an address to qualify, its owner must have a dated snapshot within seven days of the final query and a matching host in the audit evidence path. Within a recorder, client and last two DNS labels, a qualifying series must contain at least 64 A or AAAA queries over at least ten minutes with gaps of at most 60 seconds. At least 90% must have names of 128 characters or longer and at least 90% must be distinct. Another query must be recorded in the file at least five minutes later.

One successful root service start and stop with consecutive audit serials, matching unit, executable and timestamp must fall within 120 seconds of the end. A unique nearest query within 30 seconds of that boundary must have a matching next-line forward by the same resolver process. Multiple qualifying series for one service cause abstention. A single link represents the series. The review page links to the first, last and nearest queries and both service records.

An inventory snapshot can miss changes in ownership. Two-label grouping can combine independent subdomains. Long unique DNS names also occur in benign traffic. No payload is decoded, no delivery is confirmed and the association cannot identify the process that issued the requests.

| Case | Episodes reached RC16 → RC17 | Original reference hits RC16 → RC17 | Saved relationships RC16 → RC17 |
|---|---:|---:|---:|
| Santos | 4 → 5 of 6 | 15 → 16 of 4,774 | 10,361 → 10,362 |
| Harrison | 3 → 4 of 7 | 17 → 18 of 5,937 | 17,021 → 17,022 |
| FOX-01 | 3 → 3 of 3 | 64 → 64 of 65 | 1,650 → 1,650 |
| RussellMitchell | 6 → 7 of 7 | 295 → 296 of 4,661 | 51,056 → 51,057 |

Each added relationship has two labelled endpoints in the same episode and matches the original nearest-successor reference. FOX-01 lacked the required host audit evidence. All RC16 endpoints, categories, scores, time differences, match details and explanations were retained. The three newly reached episodes all carry the published `dnsteal` label. They contain 12,856, 23,594 and 17,695 labelled events in Santos, Harrison and RussellMitchell respectively. Each new relationship covers two endpoints. Across all four cases 16 of 23 eligible episodes rose to 19 of 23, with six additional events covered. Episode reach counts an episode once when at least one qualifying relationship joins its records. It does not measure completeness. The original pair reference is very sparse in predictions and can connect unrelated activities. Most saved links lack two labels, so overall production precision remains unknown.

## 3. Performance and controls

RC16 and RC17 ran in alternating order on the same evidence. Each timed correlation included saving relationships. Every cached run reused its intended result. Initial trials showed small fresh-time increases in three cases. After profiling, RC17 reuses per-source candidate lists in large groups, avoids a second user scan and uses SQLite's exact whole-table count when all records belong to one case. The JSON retains the earlier medians, the final trials and the longer confirmation.

| Case | Trials per engine | Fresh median RC16 → RC17 (s) | Cached median RC16 → RC17 (ms) | RC17 faster in fresh pairs |
|---|---:|---:|---:|---:|
| Santos | 4 | 2.156 → 2.686 | 9.6 → 2.2 | 3/4 |
| Santos confirmation | 8 | 1.810 → 1.770 | 9.7 → 2.2 | 7/8 |
| Harrison | 4 | 5.810 → 5.527 | 37.5 → 6.4 | 3/4 |
| FOX-01 | 4 | 5.504 → 4.684 | 75.3 → 70.8 | 2/4 |
| RussellMitchell | 4 | 7.488 → 6.820 | 32.4 → 27.3 | 4/4 |

The first optimized Santos block had a 24.6% higher median. The third pair took 2.22 and 3.67 seconds as both versions shifted to longer runtimes. The longer confirmation repeated the same import with `--repeats 8` and identical predictions. FOX-01 had a 25.54-second first RC16 trial and split the four comparisons evenly. The median of its paired time ratios was 2.6% slower despite a lower overall median. Harrison's separate timeline median moved from 4.00 to 4.17 seconds with unchanged flags. No consistent fresh correlation slowdown was observed. Uniform speed improvements cannot be inferred from this variable host.

New index construction is a separate one-time cost per snapshot and evidence stamp. It took 0.64 seconds for Santos, 2.09 for Harrison and 2.20 for RussellMitchell on the four-trial runs. It increases first-use work. Import, index construction and incident reporting are excluded from fresh correlation times. For the three held-out Nova partitions the sum of matcher medians fell from 0.645 to 0.481 seconds, about 25% faster. These are six alternating trials per engine after warm-up, excluding parsing, SQLite and scoring against the reference.

The HDFS continuation reproduced 9,281 hits from 10,229 predictions against 12,205 block references. The controlled web and DNS study reproduced 64 of 64 positives and no links among 256 negative cases. Three additional Zeek projections used withheld connection UIDs, with 1,230 correct pairs out of 1,244 predictions and 1,846 references in both versions. The CTU 5-1 slice still missed 614 of 1,192 references. The IPv6 and M57-long exports contained masked times and were excluded. Connection identifiers validate application-to-flow associations only. A separately recorded DNS transfer corpus with endpoint telemetry and benign long-query controls is still needed.

## 4. Reproduction

Use Python 3.12, the pinned RC16 revision available in Git, and an idle machine. Reuse the [RC16 input selection](validation-rc16.md). For the AIT imports the inventory root must contain one directory per case with its original `gather/<host>/facts.json` tree. The full existing cases used a SQLite backup in a temporary directory with the same `measure` function, an additional row-for-row check and `incident_report` for each run. Use a disposable working copy for the commands below.

~~~powershell
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.index_transfers working.db RussellMitchell russellmitchell.zip
python -m tools.case_comparison working.db FOX-01 RussellMitchell --repeats 4
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~

The extra connection controls call `tools.independent.network` with the same local conn, DNS and HTTP exports for `ctu-4-1`, `ctu-5-1` and `proxy`. Raw evidence, host inventories, database files, request identifiers and query contents are excluded from this release.
