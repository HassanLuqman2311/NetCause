# RC21 evaluation against RC20

[Plan and exclusions](rc21-protocol.md) · [Measured results](rc21-results.json) · [RC20](validation-rc20.md)

RC20 is pinned at `afc8cca789b681e1eed3e6460e2eec8ea9c269bb`. RC21 reconstructs 13 of 23 eligible incidents completely, up from 5. The direct matcher reaches the same 22 incidents. Held-out Windows samples gained 95 correct provisional pairs. Previously unseen DNS captures gained four true positive flags. Results measure different units and should be interpreted separately.

## 1. Incident reconstruction

The four [AIT cases](https://zenodo.org/records/19483937) are development cases. For Harrison and Santos, prediction and replay ran before labels were attached. Input fingerprints matched RC20. FOX-01 and RussellMitchell used indexed database copies. Both engines used the same window and evidence. All four web indexes reproduced the RC20 digests. A complete incident requires a single group containing all its labelled events without ambiguity or additional events. Accounted events include direct endpoints and members of consistent groups.

| Case | Fully reconstructed RC20 → RC21 | Reached in both | Accounted RC20 → RC21 | Eligible events |
|---|---:|---:|---:|---:|
| FOX-01 | 1 → 2 | 3/3 | 4,817 → 4,819 | 4,830 |
| RussellMitchell | 1 → 6 | 7/7 | 24,427 → 25,450 | 25,525 |
| Harrison | 2 → 2 | 6/7 | 438,963 → 438,975 | 439,033 |
| Santos | 1 → 3 | 6/6 | 16,204 → 16,237 | 16,291 |
| Total | 5 → 13 | 22/23 | 484,411 → 485,481 | 485,679 |

RC21 groups requests on one parameter around a saved DNS link, checks paired client lookups at the start of a scan and can include a bounded continuation after a one-second reversal. RussellMitchell recovered 1,011 consecutive requests this way. Raw timestamps stay intact. A saved account transition and the privileged command that followed are reviewed separately. Both stages must reproduce their original proofs, including recorder order, account, process, terminal and successful credential disposal. The extra groups are available only on new, unrestricted runs with compatible checks enabled.

There were 16 consistent groups, zero conflicting or unverified groups and two excluded from the eligible set. The 198 uncovered events span four service scans, the account switches and privileged commands in Harrison and Santos, and two other Harrison episodes. Harrison's directory scan remains one event short. The nearby DNS request comes from another client. The original direct reach gap remains.

The 2,749,856 imported events yielded identical direct endpoints, explanations, matches, time differences, scores and categories for all 80,094 links. Direct episode coverage stayed at 323 endpoints and the separate strict pair reference stayed at 396 of 15,437. Most direct links lack complete labels. Unchanged output establishes parity with RC20, without establishing absolute precision. Timeline flag counts were identical.

## 2. Missing Windows logoff IDs

The [LANL enterprise logs](https://csr.lanl.gov/data/2017/) are de-identified. Use 100,000 input records per day from the [public mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets). Reference pairs require exactly one start and one end under the same host and original ID. Remove all logoff IDs before prediction. A matching identifier is evidence of the session only. The data do not establish which individual used an account.

RC21 accepts repeated network logons only when each start precedes a missing-ID logoff at the same timestamp in recorder order, each pair has its own timestamp and the file, host, account and domain stay fixed. The entire observed stream must balance. A repeated ID, ambiguous boundary or truncated scan vetoes the inference. Allowing reverse order in a development experiment introduced five wrong matches. The retained rule was frozen at `e0da919` before scoring days 08 and 28.

| Sample | Reference | Correct RC20 | Correct RC21 | Wrong in both | New correct |
|---|---:|---:|---:|---:|---:|
| Development day 01 | 11,339 | 371 | 421 | 0 | 50 |
| Development day 15 | 5,844 | 197 | 237 | 0 | 40 |
| Held day 08 | 8,620 | 235 | 268 | 1 | 33 |
| Held day 28 | 11,331 | 366 | 428 | 2 | 62 |

On the held days, masked recall increased from 601/19,951 (3.01%) to 696/19,951 (3.49%) and precision from 601/604 (99.50%) to 696/699 (99.57%). No original pair was lost. Three existing false matches remain. Every added pair matched its hidden ID. With IDs visible, both versions matched 19,950 reference pairs, had no confirmed mismatches and left 230 predictions unverifiable. These are bounded samples with deliberate masking. Deployment accuracy under naturally missing identifiers is unknown. Session suggestions never create direct relationships.

## 3. DNS evaluation

[GraphTunnel files](https://github.com/ggyggy666/DNS-Tunnel-Datasets) include different endpoint and tool families. [CyberJonLab](https://github.com/cyberjonlab/DNS_exfil) supplies two independent testbed captures. File labels describe whole captures. There is no transaction-level truth for delivered content. Check Git blob identity, then deduplicate by SHA-256 across previous and new files. Of the original 50 selections, 23 were identical to RC20 files. After the registered supplement and exclusions there are 40 regression, 12 development and 27 previously unseen captures. Different files may share the same recorder or environment.

RC21 checks readable DNS questions and complete, length-bounded opaque answers without decoding their contents. The new checks require dense matching replies and sustained, varied short names or near-uniform duplication of long names. The reviewer only considers the first 100,000 packets per file and keeps files with no questions in the denominator. Rules were frozen at `fffbfa8` before either held set was scored.

| Capture set | Positives flagged RC20 | Positives flagged RC21 | Benign flagged in both |
|---|---:|---:|---:|
| RC20 regression | 18/18 | 18/18 | 0/22 |
| Development after deduplication | 3/12 | 10/12 | No unique controls |
| GraphTunnel held | 3/9 | 7/9 | 0/16 |
| CyberJonLab external | 0/1 | 0/1 | 0/1 |

RC21 recovered four additional cross-endpoint captures. Both engines missed the two held dns2tcp recordings and the CyberJonLab positive. The external positive had only three readable questions. No threshold was adjusted after evaluation. A flag indicates a pattern for review. Absence of a flag is inconclusive. Zero observed false flags in 17 unseen controls leaves substantial uncertainty about production precision.

The first paired pass over all 79 files took 180.32 seconds for RC20 and 175.72 seconds for RC21. Across the 27 unseen files the first pass took 33.49 → 34.78 seconds. Reversing the engine order produced identical counts in 43.43 → 42.34 seconds. Combined time changed by +0.26%. The measured difference is small relative to run-to-run variation. A database import reproduced the held TXT recording's 10,214 questions, 10,138 pairs and one candidate, along with both external files' counts.

## 4. Speed and controls

Four alternating fresh trials per engine were run on disposable database copies. The figures below sum per-case medians, in seconds. Times depend on host load. Archive and index preparation are outside fresh correlation. The first pass took 24.17 → 25.61 seconds. RC21 now records VPN assignments while reading events and skips unnecessary metadata handling on plain questions and requests. The final pass preserved all outputs. Both passes are included in the measurements.

| Case | Fresh RC20 → RC21 | Reuse RC20 → RC21 | Detailed replay RC20 → RC21 |
|---|---:|---:|---:|
| FOX-01 | 2.683 → 2.532 | 0.044 → 0.041 | 0.065 → 0.069 |
| RussellMitchell | 15.792 → 14.844 | 0.057 → 0.052 | 1.311 → 1.261 |
| Harrison | 6.099 → 5.321 | 0.0063 → 0.0065 | 0.562 → 0.511 |
| Santos | 3.957 → 4.007 | 0.0043 → 0.0040 | 0.331 → 0.284 |
| Total | 28.531 → 26.705 | 0.112 → 0.103 | 2.269 → 2.125 |

The median CPU totals were 25.26 → 24.55 seconds. The Santos median rose by 50 ms with identical median CPU time. Timeline checks took 12.49 → 12.45 seconds. Detailed replay initially took 2.54 → 2.69 seconds. The final separate replay comparison used saved runs on the same evidence, four alternating trials per engine, with indexed command lookups and faster DNS metadata reads. Each case reproduced its previous counts. The new groups add about 4 ms in FOX-01. The two held Windows masked samples took 0.251 → 0.249 seconds in summed medians.

OpenStack retained 32,692 correct reference pairs across three partitions. HDFS retained 9,281 hits among 10,229 predictions against 12,205 references. The request controls retained 64/64 positives and no links in 256 negative cases. Complete and partial SSH controls each retained 192/192 with zero false links.

All 545 workspace tests passed. Both disposable dashboards reproduced the measured incident scores. The live cases retained their earlier runs, passed cache reuse and database integrity checks, and returned successful responses on 38 page checks. The Edge workflow also passed. The first RussellMitchell Missing Evidence request took 9.3 seconds. Two repeats took 19 and 30 ms. This first-load delay is still a usability concern. There was no paired RC20 page timing to establish its cause.

## Reproduction

Use Python 3.12, a checkout with the pinned RC20 history and the [previous input layout](validation-rc20.md). Use the first 32 MiB of each indicated LANL Windows file and verify the scored prefix hashes. Store both [manifest](rc21-dns-manifest.json) and [supplement](rc21-dns-supplement.json) captures in one directory under their Git blob hashes with the extension `.pcap`, retaining the original file bytes. The next two directories contain the original RC18 and RC19 numbered captures. Only aggregate measurements belong in version control.

~~~powershell
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 --web-inventory data/fox --repeats 4 --reconstruct
python -m tools.case_comparison working.db RussellMitchell --web-inventory russellmitchell.zip --repeats 4 --reconstruct
foreach ($day in '01','15','08','28') { python -m tools.windows_session_study "day$day.part" }
python -m tools.dns_validation current original additional
python -m tools.dns_validation current original additional --repeat-holdout
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
