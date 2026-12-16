# RC18 incident reconstruction and independent validation

[Preselected evaluation](rc18-protocol.md) · [All measurements](rc18-results.json) · [RC17 results](validation-rc17.md)

## 1. Coverage and reconstruction

Compare against RC17 at `f4380fef2930f9d8f33413dfb324e953f85cef5a`. The [AIT scenarios](https://zenodo.org/records/19483937) are development and regression cases. All 80,091 saved relationships across these four cases were reproduced, including categories, scores, intervals, match details and explanations. Episode reach stayed at 19/23. The original nearest-successor score stayed at 394/15,437. These measures answer different questions. Most pairs lack two labels, so overall production precision remains unknown.

| Case | Reached in both versions | Direct endpoints in both | RC18 direct or sequence members | Eligible events |
|---|---:|---:|---:|---:|
| FOX‑01 | 3/3 | 54 | 54 | 4,830 |
| RussellMitchell | 7/7 | 227 | 17,920 | 25,525 |
| Santos | 5/6 | 17 | 12,871 | 16,291 |
| Harrison | 4/7 | 19 | 23,611 | 439,033 |

RC17 recorded one association and a summary for each detected DNS series. RC18 can replay those same proofs on demand, including historical runs when the evidence and inventory match. The replay checks the saved anchors, recorder, query pattern, series boundaries, forwarding record and service pair. It enumerates each DNS record and both service events in UTC order. The review shows up to 100 events per page.

A complete sequence requires all its events to carry one consistent, unambiguous activity label in a single eligible episode and its membership to equal the entire episode. No extra members are allowed. All three published `dnsteal` episodes met this definition, covering 54,145 records in the three sequences. Their six already-linked endpoints count only once. The union of direct and verified sequence members covers 54,456 of 485,679 eligible events. Direct endpoints alone remain at 317. Other activities still have partial coverage. In particular, Harrison has an unreached directory-search episode with 410,508 labelled records. Full labelled membership cannot establish payload delivery, a responsible actor or the completeness of the source logs.

The separate connected timeline walks all surviving incoming and outgoing links above the selected score. It preserves branches, stops cycles, reports truncated runs and paginates the resulting evidence. It makes no new pair predictions and contributes no credit to the sequence score.

## 2. Shared accounts

A successful SSH login now uses auth and Linux audit USER_LOGIN records when both give an explicit host, sshd PID, account and remote peer. Require reciprocal uniqueness within two seconds and the configured window. Conflicts between eligible observations suppress weaker links. A missing recorder or process leaves the original fallback available. An account alone cannot identify an operator. This approach assumes comparable host names and clocks.

In 48 controlled interleavings of five logins each, the generator kept the expected source-line mapping outside the matcher. A fifth unmatched login used a conflicting host. Half the groups shared an address. RC17 returned 112 correct pairs from 309 predictions against 192 expected pairs. RC18 returned 192/192 with no additional predictions. This is synthetic evidence. The existing AIT cases lack explicit audit host metadata for this test.

All 32,692 reference pairs across the three [Loghub OpenStack partitions](https://zenodo.org/records/8196385) were retained with no disagreements and identical stored results. The account-only control still produced just 43 correct links among 510. HDFS remained at 9,281 hits in 10,229 predictions against 12,205 references. The web and DNS controls retained all 64 positives with no links among 256 negative cases.

## 3. Independent DNS test

The [Daumel packet collection](https://www.kaggle.com/datasets/daumel/dns-tunneling-dataset) provides [traffic grouped by its origin](https://github.com/Daumel/dns-exfiltration-dataset). The test selection was fixed at `d214f99` and the rule at `1f707c0` before scoring. Selection used ZIP member metadata only. The study inspected up to 100,000 packets per capture. No file was excluded. It processed 1,153,317 packets and 601,689 parsed queries. RC17 had no equivalent packet-only transfer review. Its existing inventory rule needs additional host evidence, so assigning RC17 a zero score would be misleading.

Within a capture, group UDP questions by client, resolver and final two DNS labels with gaps of at most 60 seconds. Require at least 64 queries, at least 60% distinct names, at least 60% with 32 or more prefix characters and ten distinct characters, and at least 16 paired replies. Responses must match the recorded query packet, reversed endpoints, transaction ID, name, type and time limit. Retain only candidate counts, timing and endpoint links for review. No contents are decoded.

| Capture label | Flagged | No candidate |
|---|---:|---:|
| Positive | 8 | 2 |
| Benign | 0 | 11 |

Observed capture precision was 8/8 and recall was 8/10. Entry 131 had no qualifying paired responses. Entry 142 had many replies but did not meet the full sequence rule. The rule was left unchanged. Separate SQLite imports of entries 0 and 125 reproduced the standalone question counts, matched replies and candidate counts. Ten negative captures used popular-domain traffic and one sampled university traffic. This small, related sample cannot establish a deployment false-positive rate. It tests traffic patterns, not the independent correctness of a host-to-service association. Encrypted DNS, packet loss, other query formats and short or low-volume activity remain limitations.

## 4. Performance

Each case used four fresh, alternating runs per engine and an immediate reuse check after each. No result was truncated. A first pass exposed a query planner regression. Large batches of SSH event IDs triggered a case-wide scan, increasing median times by about 18% on Santos and 20% on Harrison. The final code forces primary-key probes and skips lookup for a single login source. The JSON includes the initial medians and all final trials.

| Case | Fresh median RC17 → RC18 (s) | Cached median RC17 → RC18 (ms) | On-demand sequence replay (s) |
|---|---:|---:|---:|
| FOX-01 | 1.329 → 1.305 | 19.64 → 19.11 | No series |
| RussellMitchell | 6.522 → 6.481 | 26.98 → 27.12 | 0.762 |
| Santos | 1.7862 → 1.7867 | 2.27 → 2.20 | 0.151 |
| Harrison | 2.632 → 2.621 | 3.75 → 3.68 | 0.253 |

Fresh correlation times were essentially flat across 2,749,856 events. The small differences are within ordinary host variation. OpenStack matcher medians summed to 0.526 versus 0.505 seconds across the partitions. Those times exclude ingestion. Sequence replay, packet review, connected timeline rendering and label evaluation run separately. Packet review took 2.78 seconds in total across all 21 slices after parsing. No packet scan runs automatically with correlation.

## 5. Reproduction

Use Python 3.12 and a checkout with the pinned RC17 commit. Keep the [RC17 evidence and host inventories](validation-rc17.md) unchanged. For the two existing full investigations use an indexed disposable database copy. The measured study used a SQLite backup in system temporary storage, with a callback checking each output row against RC17. For each fresh AIT import the study verifies both pair sets and reconstructs sequences before attaching labels. The packet experiment uses the zero-based ZIP entries specified in the protocol. Save each original member unchanged as its numeric index with extension `.pcap`. The parser reads the file magic. Compare SHA-256 values to the aggregate results.

~~~powershell
python -m tools.incident_study data/rc15/santos data/rc15/harrison --inventory-root data/rc17 --repeats 4
python -m tools.case_comparison working.db FOX-01 RussellMitchell --repeats 4
python -m tools.ssh_study
python -m tools.dns_study path/to/captures
python -m tools.request_study data/rc16/openstack.log --archive data/rc17/OpenStack.tar.gz --check-import
python -m tools.sensor_study data/release-verification/independent/hdfs16.part --continuation data/rc16/hdfs-next.part
python -m tools.lookup_study
python -m pytest -q
~~~

No raw traffic, inventories, account names, event IDs or databases are included in the published results.
