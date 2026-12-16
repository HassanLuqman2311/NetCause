# RC20 evaluation against RC19

[Evaluation plan](rc20-protocol.md) · [Measurements and paired trials](rc20-results.json) · [Previous release](validation-rc19.md)

RC19 is pinned at `0c3d92caf4ac909742b70b57695e4fd176653480`. The tests measure three different outcomes. DNS flags are per capture, login pairs are per session and incident reach requires a saved association across sources.

## 1. Unsupported DNS answers

The parser accepts complete private-use replies (65280 through 65534) when the DNS question and single answer agree on owner, record type and Internet class. The data remains opaque. The parser rejects truncated envelopes, error responses and mismatched records on this path. The reviewer still requires matching packet identity, endpoints, name, type and time. No thresholds were relaxed. Review remains optional and adds no relationships. Older imports need reprocessing from the original capture to recover previously skipped observations.

The [Daumel collection](https://www.kaggle.com/datasets/daumel/dns-tunneling-dataset) uses [capture-level labels](https://github.com/Daumel/dns-exfiltration-dataset). Both sets from the [RC19 protocol](rc19-protocol.md) are regression data for RC20 because the earlier miss informed development. The same 40 file hashes, 100,000-packet limit and denominators were used. The previously missed entry 150 contained type 65399. It went from zero to 24,986 matched replies on 25,013 questions. A separate import reproduced the hash, counts and one candidate on stored evidence.

| Group | Positives flagged RC19 → RC20 | Benign flagged RC19 → RC20 | Parsing and review in seconds |
|---|---:|---:|---:|
| Original 21 files | 10/10 → 10/10 | 0/11 → 0/11 | 46.40 → 39.54 |
| Additional 19 files | 7/8 → 8/8 | 0/11 → 0/11 | 31.68 → 28.23 |

The initial implementation took 65.54 seconds versus 64.69 seconds for RC19. RC20 now avoids repeated timestamp conversion on DNS events and skips the Ethernet wrapper for plain Ethernet II IPv4 and IPv6 frames. Tagged frames still use the full decoder. The final combined pass took 78.08 → 67.77 seconds, one pass per engine per file in alternating order. Host load varied between tests. Small samples cannot establish deployment precision. Unknown public record types, encrypted DNS, incomplete exchanges and activity outside the prefix can still be missed. A flag does not prove data delivery.

## 2. Independent Windows session validation

The study uses data from M. Turcotte, A. Kent and C. Hash, [Unified Host and Network Data Set](https://csr.lanl.gov/data/2017/), LA-UR-17-20763, accessed through the [public mirror](https://huggingface.co/datasets/Taqui/lanl-cyber-datasets). The study takes the first 100,000 JSON records from each of days 01 and 15. Only Windows 4624 and 4634 boundaries are normalized. It retains relative time, host, domain, account, logon type and available logon ID. The original binary EVTX parser is tested separately. The reference requires one logon and one logoff per host and logon ID. The multi-host subset uses domain/account combinations seen on multiple computers. This is a proxy for account reuse. It cannot determine whether two people operated an account or validate Linux SSH attribution.

The study fixed the split at `989ff94` and froze the Windows method at `c58655a` before retrieving the day 15 sample. The first pass retains IDs and tests reconstruction, including reversed recording order at equal timestamps. It uses the same identifier as the reference. The independent challenge removes every logoff ID before inserting events and retains the original IDs only for scoring. The study raises the lifecycle limit to include all observations. The UI truncates at 20,000 rows and suppresses new inferences on truncated views.

| Metric | Day 01, development RC19 → RC20 | Day 15, held out RC19 → RC20 |
|---|---:|---:|
| Logon and logoff records | 36,244 | 27,452 |
| Accounts seen across computers | 264 | 130 |
| Verifiable pairs recovered | 10,721 → 11,338 of 11,339 | 5,830 → 5,844 of 5,844 |
| Multi-host subset recovered | 5,941 → 6,527 of 6,527 | 4,320 → 4,334 of 4,334 |
| Pairs without a unique reference | 43 → 43 | 28 → 28 |
| Masked logoff IDs, correct suggestions | 0 → 371 | 0 → 197 |
| Masked, multi-host subset | 0 → 122 | 0 → 70 |
| Masked, wrong or unverified suggestions | 0 → 0 | 0 → 0 |
| Median session view, IDs available (ms) | 238 → 180 | 130 → 124 |
| Median session view, masked (ms) | 252 → 152 | 184 → 122 |

With masked logoff identifiers, RC20 found 197 of 5,844 verifiable holdout pairs (3.37%). This is a narrow fallback. A synthetic control shows that two distinct sessions can look identical after masking. Its deliberately changed hidden ID is scored as a mismatch, which is why these suggestions are provisional. The viewer marks a possible end only for an isolated network logon and logoff with the same file, host, account, domain, type and exact timestamp. A missing logoff ID cannot replace an explicit conflicting ID. The grouping creates no extra cross-source links. The complete and incomplete SSH simulations retained all 192 expected matches in each control without incorrect login pairs. Independent real-world SSH and individual operator identity remain untested.

## 3. Santos and Harrison

The four [AIT cases](https://zenodo.org/records/19483937) were known during development. Predictions and group memberships for Harrison and Santos were generated without labels. The evaluator then attached the same reference labels as RC19 and checked the input fingerprints. It used the original indexed database copy for FOX-01 and RussellMitchell. Each engine used its own web index. Using the candidate index for both would let RC19 read RC20’s new proof.

| Case | Directly reached RC19 → RC20 | Direct endpoints | Direct or verified grouped events | Eligible events |
|---|---:|---:|---:|---:|
| Santos | 5 → 6 of 6 | 17 → 19 | 16,156 → 16,204 | 16,291 |
| Harrison | 6 → 6 of 7 | 23 → 23 | 438,963 → 438,963 | 439,033 |
| FOX-01 | 3 → 3 of 3 | 54 → 54 | 4,817 → 4,817 | 4,830 |
| RussellMitchell | 7 → 7 of 7 | 227 → 227 | 24,427 → 24,427 | 25,525 |
| Total | 21 → 22 of 23 | 321 → 323 | 484,363 → 484,411 | 485,679 |

**Santos.** The optional web index found a short group of six failed requests with a scanner user agent, multiple paths and two methods. An earlier group of reverse queries from the same address identified the web server by both inventory and site name. In the next burst, one of the queried peers looked up the client in return and resolved its name back to the client address. The first tied request represents the group. The added direct pair connects it to that second burst. The earlier site lookup remains supporting evidence outside the group.

Initially this accounted for 8 of 85 records in the service episode. On demand, RC20 now checks repeated exchanges by the same peer and recorder process. It accepts whole seconds with balanced question and answer counts for each alias and no competing client. This raised coverage to 48 of 85. Incomplete sets and additional requests without the distinguishing agent remain outside. Repeated queries add no direct links. The evidence supports activity through a shared address. It does not identify who sent the requests.

**Harrison.** One DNS query in the labelled directory-search episode came from another inventoried machine. Its IPv6 lookup provided no address, and that machine made two web requests of its own in the same second. The web client responsible for the large burst did issue repeated lookups returning the inventoried site address, but those queries fall outside the labelled episode membership. RC20 displays those observations separately, up to three examples per category near the onset. It preserves the 410,507 web members out of 410,508 records and abstains from joining the disputed query. This episode remains unreached under the unchanged cross-source definition.

**Precision and scope.** All 80,093 previous direct relationships retained their endpoints, scores, categories, intervals, match details and explanations. The one addition has consistent episode labels. Same-episode pairs increased from 297 to 298. The 91 cross-episode pairs remain. Another 79,694 pairs lack a label on at least one endpoint and 11 have unresolved labels. Overall precision is unknown. The added pair is outside the original nearest-successor reference, which stayed at 396/15,437. Five episodes have complete single-sequence reconstruction. Event coverage includes single-source evidence and is dominated by Harrison.

## 4. Performance and controls

The same 2,749,856 events, unfiltered 300-second window and original reference were used for each comparison. Every timed pass uses four fresh runs per version per case with alternating order, immediate cache verification and timeline checks. There was no truncation or change in timestamp flag counts. The first pass preceded the extra on-demand query replay. It recorded a 6.9% increase on RussellMitchell with high variation across both versions. All four cases were repeated on the final code. The measurements include both sets of trials.

| Case | First fresh medians RC19 → RC20 (s) | Final fresh medians (s) | Final cached medians (ms) | RC20 web index (s) | RC20 replay (s) |
|---|---:|---:|---:|---:|---:|
| Harrison | 3.663 → 3.620 | 2.641 → 2.635 | 3.74 → 3.74 | 2.80 | 0.260 |
| Santos | 2.790 → 2.468 | 1.745 → 1.774 | 2.26 → 2.56 | 1.57 | 0.154 |
| FOX-01 | 1.681 → 1.648 | 1.328 → 1.326 | 20.20 → 19.45 | 1.61 | 0.032 |
| RussellMitchell | 9.373 → 10.016 | 6.594 → 6.566 | 27.10 → 27.35 | 0.87 | 0.714 |

The sum of fresh medians was 17.508 → 17.751 seconds on the first pass and 12.308 → 12.300 seconds (-0.06%) on the final pass. These are small samples on a shared machine. Indexing, replay, packet review, import, label scoring and dashboard rendering are separate from fresh correlation.

The OpenStack partitions retained 32,692 correct reference pairs and the HDFS test retained 9,281 hits in 10,229 predictions against 12,205 references. The existing request study retained 64/64 positives and no links among 256 negative cases. None of these controls establish real-world SSH identity.

All 521 workspace tests passed. The two disposable AIT case dashboards reproduced the new groups and episode counts. FOX-01 and RussellMitchell retained their previous runs and passed database health, cache reuse and all 34 local page requests. The synthetic browser workflow also passed.

## Reproduce

Use Python 3.12 and a checkout containing the pinned RC19 commit. Use the [RC19 input layout](validation-rc19.md) and a disposable indexed database copy. Supply each case’s own inventory. Download only the first 32 MiB of each indicated uncompressed Windows log from the public mirror under `lanl-2017/wls/`. Save the day 01 and 15 prefixes as `day01.part` and `day15.part`. Compare the SHA-256 values for the first 100,000 lines to the measurements. The Windows study normalizes JSON metadata on a relative clock. It avoids saving raw event contents.

~~~powershell
python -m tools.dns_study path/to/development --compare
python -m tools.dns_study path/to/holdout --holdout
python -m tools.windows_session_study day01.part
python -m tools.windows_session_study day15.part
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 --web-inventory data/fox --repeats 4
python -m tools.case_comparison working.db RussellMitchell --web-inventory russellmitchell.zip --repeats 4
python -m tools.ssh_study
python -m tools.partial_ssh_study
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~
