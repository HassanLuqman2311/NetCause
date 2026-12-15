# RC6 validation against RC5 · 16 December 2026

The reference is [RC5](validation-rc5.md) at `aeb4e889ac80a380d4f22d792084bdb78453eeed`. The paired tools load its correlation and time-integrity modules from Git. Both versions receive identical normalized inputs and current database helpers. The benchmarks use working copies or in-memory databases. Previous runs keep their original results.

## Phase 1 · General cross-source matching

The matcher now uses available source and destination port pairs to separate competing observations of the same endpoints, even when one record lacks a protocol. Without both protocols it keeps the link weak. A complete tuple requires valid TCP or UDP metadata. When two streams repeatedly observe the same tuple simultaneously, the matcher suppresses links crossing into a later simultaneous observation. This does not prove a port was reused. It can miss legitimate relationships within a long conversation. Conflicting usernames and stronger independent evidence retain their separate rules. Set `transport_check` to 0 in Advanced rules for RC5.

### Protocol and data

The new adapter projects Zeek connection logs into one stream and application observations into a second. Both versions get millisecond UTC time, stream, endpoint addresses, ports and protocol where actually recorded. Event kinds are hidden. No service names, durations, content, labels or connection UIDs enter matching. The scorer uses connection UIDs only after inference. A request with exactly one connection for its UID defines a reference pair. Pair direction is ignored. Timings include reading the normalized scope from SQLite and matching, excluding fixture import and writing links.

These are separate streams derived from the same sensor within each recording. They test association across log types. They do not demonstrate production precision across organizations, independence of clocks, identity or cause. Native imports of two Zeek files both use the Zeek source type. The test adapter deliberately separates the streams to exercise the general cross-source rule.

### External device recordings

We used six benign recordings of real devices from the [CTU IoT-23 v2 research collection](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/). The first version of the rule was built using RITA hours 6 and 18. The first four CTU recordings then exposed bridging into subsequent sessions. They became development checks. On those four recordings the initial candidate had 1,285 hits in 1,541 links. The refined rule preserved the hits and removed the 256 remaining unmatched links. Two other days of the Somfy device were reserved until the rule was fixed.

| CTU capture | Reference pairs | RC5 hits / links | RC6 hits / links | RC5 → RC6 median |
|---|---:|---:|---:|---:|
| 4-1 · Philips Hue | 454 | 348 / 348 | 349 / 349 | 6.35 → 5.68 ms |
| 5-1 · Echo Dot | 1,435 | 771 / 1,164 | 888 / 888 | 21.51 → 18.55 ms |
| 7-2 · Somfy | 148 | 24 / 26 | 24 / 24 | 1.02 → 0.95 ms |
| 7-6 · Somfy | 154 | 24 / 24 | 24 / 24 | 1.05 → 0.97 ms |
| Reserved 7-4 | 138 | 23 / 23 | 23 / 23 | 0.99 → 0.92 ms |
| Reserved 7-5 | 156 | 25 / 25 | 25 / 25 | 1.09 → 1.03 ms |

On the first four captures precision rose from 74.71% to 100% and recall from 53.26% to 58.65%. The reserved recordings showed no gain. Both engines produced 48 correct links and missed 246 of 294 references, giving 16.33% recall. Repeated application observations belonging to one connection are particularly difficult under the per-source limit. These small samples cannot establish perfect precision.

### Held-out hours and regression checks

We retained the [RC5 RITA fixture](validation-rc4.md#phase-2--independent-network-logs). Hours 2 and 20 were inspected during development. We evaluated four previously unused hours after fixing the rules. The four windows below contain 128,919 observations. They come from one capture.

| Hour | Reference | RC5 hits / links | RC6 hits / links | RC5 → RC6 median |
|---|---:|---:|---:|---:|
| 1 | 14,699 | 14,134 / 14,401 | 14,450 / 14,450 | 355 → 316 ms |
| 9 | 13,940 | 13,415 / 13,648 | 13,651 / 13,651 | 350 → 317 ms |
| 16 | 14,418 | 13,647 / 13,995 | 14,035 / 14,036 | 360 → 320 ms |
| 22 | 12,534 | 11,813 / 12,007 | 11,957 / 11,957 | 306 → 272 ms |

Precision rose from 53,009 / 54,051 (98.07%) to 54,093 / 54,094 (99.998%). Recall rose from 95.36% to 97.31% and F1 from 96.69% to 98.63%. RC6 still missed 1,498 pairs. This profile includes ports for both engines. Comparing it directly with the old address-only benchmark would overstate the benefit. Under the original address-only protocol, hours 3, 6, 15 and 18 retained identical hit and prediction counts. FOX-01 retained all 101 proposed links, including 25 of 65 references (24.75% precision, 38.46% recall). No gain was demonstrated there.

## Phase 2 · Long recording gaps

A stable schedule can provide context across a pause. The check requires six timestamps on each side, a gap above the configured threshold and more than three cycles, stable intervals and a deviation that exceeds both tolerance and the estimated timing uncertainty. It checks whether subsequent records continue at a new point in the cycle or return to the old one. It can also improve classification of a reversal followed by a long pause. A whole-cycle change can be invisible. A schedule change does not establish a clock fault. Disabling regular interval checks also disables this inference.

For irregular logs, the [Zeek NTP log](https://docs.zeek.org/en/current/scripts/base/protocols/ntp/main.zeek.html) can supply server transmit times alongside capture times. The parser accepts supported [NTP server responses](https://www.rfc-editor.org/rfc/rfc5905) with mode 4, version 3 or 4, a valid stratum and responder port 123. It keeps the original record. Comparison stays within a file and client, collapses adjacent duplicate transmissions, and requires three distinct observations either side of the candidate in increasing transmit order. A sustained change needs a stable new range and support across the server transition. A one-off difference must return to the previous range. Neither timestamp is authoritative. Network delay, server behavior and recording clocks can all explain a change. The first observed difference bounds the change, which could have occurred anywhere during the gap.

Select RC5 gap handling under Timeline integrity to disable both additions. Existing timestamps are never corrected.

| Classification test | RC5 exact hits | RC6 exact hits |
|---|---:|---:|
| Seeded periodic traces with missing cycles | 30 / 120 | 120 / 120 |
| NTP shifts across real gaps, complete recording | 0 / 206 | 172 / 206 |
| NTP shifts, disjoint seven-row excerpts | 0 / 21 | 6 / 21 |
| Earlier Windows injection protocol | 146 / 247 | 146 / 247 |
| Earlier uneven synthetic schedules | 50 / 80 | 50 / 80 |

Exact hits require the right file, line and classification. RC5 had no NTP or forward schedule change classes. It received the same normalized records. The new parser is used to prepare both NTP inputs. The synthetic schedule test contains 30 cases of each class (shift, isolated deviation, reversal with persistent change, isolated reversal) and 60 controls. Neither engine flagged a control.

Across 328 original server replies, neither version raised a tested alert. The natural causes are unknown. On separate copies, we injected a persistent or isolated capture time change at each of 103 observed gaps longer than 30 minutes. We cycled through signed shifts of 8, 30 and 120 seconds. Duplicate observations of the same transmission were shifted together. RC6 correctly classified 86 of 103 of each type with no extra alerts. The repeated copies share context and are not independent trials. Some gaps lack enough distinct observations before or after the change. The separate short-block experiment shifts individual rows, leaves duplicate records intact and includes ten controls. RC6 emitted nine flags, six correct classifications and three other reversals. Short excerpts lack support for many changes.

The two Windows fixtures retained all 8,680 record ID and UTC millisecond matches and all 14 observed reversal locations. Both versions retained 167 visible reversal locations on the injected copies. Neither improved the 146 exact classifications when a schedule and second clock were unavailable. Ordinary gaps and ambiguous reversals remain visible for review.

## Phase 3 · Speed and reproducibility

Six timed pairs after warm-up alternate RC5 and RC6 on the same machine and working copy. Compare these paired medians instead of absolute times recorded on the previous release date.

| FOX-01 operation | RC5 | RC6 |
|---|---:|---:|
| Fresh correlation including persistence | 614 ms | 612 ms |
| Cached correlation | 9.44 ms | 8.95 ms |
| Full timeline analysis | 1.501 s | 1.184 s |

Fresh correlation is comparable. Analysis was 21.2% faster. All 73 stored timeline findings agreed on type, source and both event IDs. The main savings came from reusing sorted source minutes to check activity within gaps and discarding duplicate DNS candidates early. The integrated five-investigation replay agreed with the saved RC5 analytical results. Warm Sufficiency and Missing Evidence requests took about 10 and 5 ms respectively on the first replay.

There is a cost on gap-heavy inputs. The schedule test took 7.4 → 11.6 ms. The 328 original NTP responses took 1.47 → 1.82 ms. The 206 full-trace copies (11,292 rows) took 17.2 → 38.5 ms, down from 65.4 ms in the initial implementation. The isolated Windows Application test took 12.1 → 14.6 ms. Security took about 4.8 ms in both versions. These timings include analysis and writing findings to in-memory SQLite. They exclude import. RC5 performed fewer checks on these inputs. Performance on production traffic with frequent gaps remains workload dependent.

### Run locally

Use a Git checkout containing the pinned RC5 object. Follow the [earlier instructions](validation-rc4.md#phase-4--speed-and-reproducibility) for the RITA logs and Windows fixtures. Place the CTU server's plain TSV files in the ignored fixture directory. The transport study emits a combined digest for each capture. Each digest is SHA-256 over the concatenated binary SHA-256 digests of the inputs in the order specified in the tool.

~~~powershell
$folder = 'data/release-verification/independent'
$base = 'https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2'
foreach ($capture in '4-1','5-1','7-2','7-4','7-5','7-6') {
    $logs = @('conn','dns','ntp')
    if ($capture -in '4-1','5-1') { $logs += 'http' }
    if ($capture -eq '5-1') { $logs += 'ssl' }
    foreach ($log in $logs) {
        $path = "$folder/ctu-$capture-$log.log"
        if (!(Test-Path -LiteralPath $path)) {
            Invoke-WebRequest -Uri "$base/CTU-Honeypot-Capture-$capture/zeek-labeled/$log.log" -OutFile $path
        }
    }
}
foreach ($set in 'development','extra','devices','reserved','holdout') {
    python -m tools.transport_study $folder $set
}
python -m tools.independent $folder generic
python -m tools.gap_study $folder
python -m tools.clock_controls
python -m tools.independent $folder Application
python -m tools.independent $folder security
python -m pytest -q
~~~

The FOX-01 comparison requires the original private case and matching standalone backup. The migration count is specific to that backup. Use a fresh output filename for the replay.

~~~powershell
python -m tools.full_reference
python -m tools.paired_benchmark data/baselines/reference-copy.db correlation --migrate-copy 519883
python -m tools.paired_benchmark data/baselines/reference-copy.db time --migrate-copy 519883
python -m tools.compare_baseline data/baselines/reference-copy.db data/baselines/new-replay.json --reference data/baselines/accuracy-rc5.json --migrate-copy 519883
~~~
