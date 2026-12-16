# RC16 evidence extraction and incident reconstruction

[Protocol](rc16-protocol.md) · [RC15 study](validation-rc15.md) · [Measured results](rc16-results.json)

## 1. Baseline and evidence

The comparator is RC15 at `bbaf856522e41a035104fb66ad6d781e7497098e`. The four [AIT scenarios](https://zenodo.org/records/19483937) are development and regression cases. Santos informed the new rule. Harrison was inspected after the first evaluation. These cases do not establish accuracy in a new environment.

The RC15 audit described labels missing from the primary event table. Most of those lines already had a supporting observation. RC16 accounts for those observations separately by relative evidence path and exact source line. The new parser recognizes an explicit dnsmasq resolver refusal with a valid resolver address. It retains the recorder, process ID, time and line when available. The observation has no client or query name. It cannot justify a relationship. The original file and primary events remain unchanged.

| Labelled line accounting | Santos | Harrison |
|---|---:|---:|
| Published lines in selected files | 47,281 | 486,772 |
| Primary event | 20,923 | 439,190 |
| Supporting forwarding record | 13,116 | 23,776 |
| Supporting reply or cached answer | 13,110 | 23,752 |
| Additional resolver refusal | 102 | 24 |
| No primary or supporting record | 30 | 30 |

Each case still lacks normalized records for 26 VPN lines and four auth lines. Across all DNS inputs in the selected testbeds, including unlabelled lines, a source scan found 34,494 new refusal records in Santos and 45,027 in Harrison. All existing DNS expression matches retained the original capture fields. Rebuilding older supplements is optional and verifies original file hashes. A changed supplement updates the evidence stamp, so use a fresh run afterward.

## 2. Reconstructing a request and lookup

RC16 tests one successful GET request at a recorded timestamp. One parameter must identify exactly one queried domain by literal or bounded Base64-decoded text. The parameter is treated as inert input. A site hostname must be available and distinct. Two recorder files with different hosts and DNS clients must each have a unique A and AAAA pair, two matching forwarding records and the same unambiguous address answer. Evidence must agree on the process within each file. Only one client may match a prior answer for the web host in its own recorder within the preceding 300 seconds. Competing web requests, missing confirmation, oversized groups, filters and ambiguous ownership cause abstention.

One link represents that activity. The explanation cites query IDs, the prior server answer and the file and line numbers for forwarding and reply evidence. Observations with the same timestamp do not resolve order. They cannot identify a process that caused the lookup. Repeated or coincidental traffic can still agree. The rule leaves previously selected pairs untouched. Set `{"weights":{"request_lookup":0}}` in advanced rules to disable it. Setting `chain_check` to zero also disables other chain rules.

For dense two-source groups containing only plain web and DNS events, contiguous records have the same next opposite-source target when the per-type cap is one. The optimized path applies the existing fan-in budget before constructing temporary records. Tests compare its output and suppression counts with the general heap path, including equal timestamps. The time-anchor index covers only intervals reachable from anchors. The cache key version changed to prevent reuse of RC15 output.

## 3. Paired outcomes against RC15

Each case used four fresh runs per engine in alternating order and an immediate cache check after each. Santos and Harrison used disposable indexed imports with the same evidence and reference fingerprints as RC15. The study loads labels only after both engines have predicted. The two original controls used a disposable copy of the indexed database with existing labels, and verified the frozen engine against the previously saved RC15 results. The harness checks that each original pair retains category, score, time difference, matched fields and explanation. None of the saved trials truncated. Timestamp flag counts were identical.

| Case | Episodes RC15 → RC16 | Nearest-successor hits RC15 → RC16 | Relationships RC15 → RC16 | Linked events in eligible episodes RC15 → RC16 |
|---|---:|---:|---:|---:|
| FOX-01 | 3/3 → 3/3 | 64 → 64 of 65 | 1,650 → 1,650 | 54 → 54 |
| RussellMitchell | 6/7 → 6/7 | 295 → 295 of 4,661 | 51,056 → 51,056 | 225 → 225 |
| Santos | 3/6 → 4/6 | 14 → 15 of 4,774 | 10,360 → 10,361 | 13 → 15 |
| Harrison | 3/7 → 3/7 | 17 → 17 of 5,937 | 17,021 → 17,021 | 17 → 17 |

One new pair reached the previously missed Santos `webshell_cmd` episode. It matched the original reference and the specific activity label. Santos episode coverage rose from 50.00% to 66.67%, while exact reference recall rose from 0.293% to 0.314%. Across these four scenarios, 16 of 23 eligible episodes were reached, up from 15. A hit requires only one direct link within an episode. This pooled descriptive count says little about complete reconstruction.

Harrison's corresponding server-address evidence was 481 seconds old. Its previous address cannot be assumed current at the request, so the 300-second rule was retained. Missing DNS transfer activity also remains unresolved. The shared-label counts among double-labelled pairs were 64/64 on FOX-01, 295/296 on RussellMitchell, 16/16 on Santos and 17/18 on Harrison. The only change was Santos, previously 15/15. Across these cases 79,694 predictions still lack a label on one or both ends. No overall precision estimate can be justified from this subset.

| Case | Fresh seconds RC15 → RC16 | CPU seconds RC15 → RC16 | Cached ms RC15 → RC16 | Timeline seconds RC15 → RC16 |
|---|---:|---:|---:|---:|
| FOX-01 | 2.819 → 2.716 | 2.555 → 2.523 | 40.65 → 47.71 | 2.206 → 2.554 |
| RussellMitchell | 15.284 → 15.283 | 13.781 → 13.805 | 57.26 → 61.26 | 4.459 → 4.549 |
| Santos | 3.959 → 3.655 | 3.719 → 3.352 | 19.24 → 21.18 | 2.175 → 2.512 |
| Harrison | 5.882 → 5.474 | 5.375 → 4.914 | 38.30 → 37.40 | 4.118 → 4.063 |

The initial rule alone raised Santos fresh time from 3.72 s to 3.82 s. The first indexing changes still left Harrison about 3% slower. After the dense-group optimization, median fresh times fell 7.7% on Santos, 6.9% on Harrison and 3.6% on FOX-01. RussellMitchell was effectively unchanged. These times exclude import and index creation. The cache and timeline measurements were mixed. In particular the unchanged timeline routine measured about 0.35 s slower on FOX-01 and 0.34 s slower on Santos. The first FOX-01 RC15 sample took 14.28 s, illustrating the sensitivity to cold data. The timings support a fresh correlation improvement on this host. They cannot establish that all paths always run as fast as RC15.

## 4. Independent ground truth outside AIT

**Loghub HDFS.** The new 16 MiB continuation of the [HDFS v1 archive](https://zenodo.org/records/8196385) extends the previous 16 MiB prefix. Both chunks are checked by SHA-256. The study excludes all earlier hours through hour 25 and the final partial hour 34. Hours 27–29 have no eligible reports. The two streams represent completed storage reports and controller updates in the same cluster. An eligible reference needs the same node address and block ID and a unique controller entry. Inference sees the address, observation time, source and generic event kind. It cannot see block IDs. The table reports results common to RC15 and RC16.

| Hour | Events | Same block | Different block | Reference pairs |
|---|---:|---:|---:|---:|
| 26 | 20,487 | 7,391 | 97 | 10,229 |
| 30 | 3,877 | 1,846 | 845 | 1,930 |
| 31 | 6 | 2 | 0 | 3 |
| 32 | 73 | 20 | 4 | 20 |
| 33 | 79 | 22 | 2 | 23 |
| Total | 24,522 | 9,281 | 948 | 12,205 |

The engines returned the same 10,229 pairs, with 90.73% precision and 76.04% recall. There were no ambiguous predicted pairs under this reference. Hour 30 alone produced 845 of the 948 different-block predictions, with precision of 68.60%.

**Loghub OpenStack.** On the [CloudLab sample](https://github.com/logpai/loghub/tree/master/OpenStack), the adapter projects 1,191 records with request, user and project context out of 2,000 lines. It uses only time, service and a pseudonymous user account for matching. Request IDs, project IDs and message bodies stay out of inference. Every pair from different services within 300 seconds with the same request ID is a positive. Predictions with different IDs are negatives for that specific request. These records reflect only three accounts. Both engines reached all 43 eligible requests but recovered only 43 of 337 exact pairs. Their 510 predictions included 467 different-request pairs. Precision was 8.43% and recall was 12.76%. High request coverage can coexist with poor event alignment on shared accounts. This result warrants a separate evaluation of account-only links with additional context.

**Controlled web and DNS transcripts.** The deterministic generator creates a labelled test matrix in isolation from the matching code. It includes 64 eligible observations and 256 controls with competing clients, missing answers, name boundaries, stale assignments, time shifts, wrong sites, conflicting results or multiple requests. RC15 emitted no links. RC16 matched all 64 positives with no control links. No live requests are sent. These constructed cases test the new rule directly. HDFS and OpenStack test general correlation with independent identifiers. Neither external corpus directly verifies DNS causality or establishes production precision for the new rule.

Data credit goes to the Loghub project and the authors of the [DeepLog study](https://acmccs.github.io/papers/p1285-duA.pdf) for the OpenStack sample.

## 5. Reproduction and limitations

Use Python 3.12 and a Git checkout containing the pinned RC15 revision. The AIT workflow requires each case's `gather` and `labels` trees. Both new imports use all supported DNS, Apache and Horde access, auth, audit and VPN records from the same source files as RC15. Suricata EVE and packet captures remain outside those two inputs. The full FOX-01 and RussellMitchell controls retain their original sources. The full-case command creates a working copy, so provide space for it. This study made the copy in the system temporary directory, then called the same `measure` function with a comparison callback and `incident_report`.

~~~powershell
python -m tools.incident_study data/rc15/santos data/rc15/harrison --repeats 4
python -m tools.case_comparison netcause.db FOX-01 RussellMitchell --repeats 4
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.request_study data/rc16/openstack.log
python -m tools.lookup_study
python -m pytest -q
~~~

The HDFS inputs are bytes 0–16,777,215 and 16,777,216–33,554,431 inclusive from `HDFS_v1.zip`. The OpenStack input is [OpenStack_2k.log](https://github.com/logpai/loghub/blob/master/OpenStack/OpenStack_2k.log). The adapters verify the expected hashes. No raw logs, database files, identifiers or query arguments are bundled with the results.

The strongest remaining validation need is a separately recorded, transaction-labelled HTTP and DNS corpus with independent positive and negative cases. Include common destinations, multiple simultaneous requests, stale DNS assignments and incomplete evidence. For shared accounts, test session or service context on a new held-out request collection before deploying any change based on the OpenStack result.
