# RC5 validation against RC4 · 15 December 2026

The reference is [RC4](validation-rc4.md) at `60521f1f682e9de513f4f8ffd526a392b6964bda`. The paired tools load the two frozen analysis modules from Git and use the same current database helpers and inputs for both versions. All analysis writes go to working copies. No source timestamps or saved investigation results are rewritten.

## Phase 1 · Cross-source correlation

On FOX-01, the 65-minute development scope contained 413,183 events, including 411,033 with labels. The reference defines 65 ordered pairs. It is a narrow proxy for investigative relevance.

| Version | Hits / suggestions | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| RC4 | 25 / 175 | 14.29% | 38.46% | 20.83% |
| RC5 | 25 / 101 | 24.75% | 38.46% | 30.12% |

The 74 removed links missed the reference. Their actual validity is unknown. Forty reference pairs remain missing and 76 suggestions need review. In the earlier 20 selected minutes the same 25 hits remained while suggestions fell from 118 to 98. The 27 background windows had no reference pairs and suggestions fell from 144 to 129.

When both endpoint addresses are known, generic records can match a unique close observation of that address pair in another stream. A tie or intervening observation can prevent a match. The time limit is the smaller of the correlation window and `pcap_host_window` (10 seconds by default). Explicit flow and request records still use the preceding-flow rule. The matcher also reads TCP and UDP port fields from additional sources and rejects weak address matches with conflicting accounts or complete tuples. On busy addresses the default fan-in rule drops superseded observations and large equal-time bursts. Independent stronger identifiers remain eligible. Set `context_check` to 0 in Advanced rules to compare RC4 behavior. NAT, reused tuples, multiplexing, coarse timestamps and delayed logging can still mislead these checks.

### Network validation

We used the [same public RITA files and UID reference procedure as RC4](validation-rc4.md#phase-2--independent-network-logs). The generic projection hides event kinds as well as UIDs, ports and content. It retains time, stream and both addresses. Exact association with a unique connection UID is scored in either direction. The first attempt using busy-address filtering alone lost precision and recall on hours 6 and 18. Those hours became development data. We then fixed the endpoint rule and evaluated hours 3 and 15 separately.

| Generic sample | Events | Reference | RC4 hits / links | RC5 hits / links | Median matching time RC4 → RC5 |
|---|---:|---:|---:|---:|---:|
| Development hour 6 | 32,664 | 13,807 | 288 / 12,871 | 9,330 / 9,401 | 386 → 204 ms |
| Development hour 18 | 34,652 | 14,839 | 381 / 14,152 | 9,801 / 9,953 | 442 → 224 ms |
| Held-out hour 3 | 32,232 | 13,873 | 310 / 13,196 | 8,405 / 8,506 | 402 → 194 ms |
| Held-out hour 15 | 32,419 | 13,828 | 335 / 13,084 | 9,128 / 9,231 | 392 → 205 ms |

Across those two held-out windows, precision rose from 2.45% to 98.85%, recall from 2.33% to 63.29% and F1 from 2.39% to 77.17%. The unusually low RC4 result is specific to hiding the event kinds that normally trigger its flow rule. The 10,168 missed associations matter. This projection tests two streams from the same capture. It cannot establish performance on unrelated organizations, native parser output, causal attribution or unsynchronized sensors.

With event kinds restored, the original hours 0, 12 and 23 retained 28,569 hits in 28,962 links against 43,237 references, or 98.64% precision and 66.08% recall in both versions. Median matching times moved from 185, 264 and 246 ms to 176, 240 and 227 ms. Proxy retained all 407 reference links. Network timings exclude decoding and storage.

## Phase 2 · Irregular clocks

The local check still requires a reversal beyond tolerance unless a regular schedule supports a smaller one. After a large reversal, a next timestamp that advances but remains earlier than the original time can indicate a persistent shift if another record continues without reversing. Gaps that could conceal recovery are described explicitly. This heuristic can mistake a burst of late records for a clock change.

A separate paired check compares unique DNS lookups with matching domain and query type across hosts. It requires the configured minimum of pairs per file pair (default 20), consistent source line order and five stable observations on each side. Changes must exceed both the cross-source tolerance and twice the clustering radius. A return to the old range supports an isolated difference. A stable new range supports a sustained difference. The detail records both event IDs and supporting pairs. Clock error, forwarding and recording delays remain possible. No clock is corrected. Choose RC4 classification under Irregular clocks to disable both additions.

| Test | RC4 exact hits | RC5 exact hits |
|---|---:|---:|
| Natural Windows reversals, position only | 14 / 14 | 14 / 14 |
| Injected shifts on copies of Windows sequences | 145 / 247 | 146 / 247 |
| Regular synthetic schedules with jitter | 80 / 80 | 80 / 80 |
| Uneven synthetic schedules | 41 / 80 | 50 / 80 |
| Simulated paired DNS, changes hidden by gaps | 0 / 40 | 40 / 40 |

All 8,680 record IDs and UTC millisecond timestamps matched the Windows exports. The exports provide no ground truth about the cause of a reversal. For the [RC4 injection protocol](validation-rc4.md#known-shifts-on-irregular-clocks), both versions found all 167 visible locations without extra locations. Application remained at 96 of 193 exact classifications and Security improved from 49 to 50 of 54. Exact precision rose from 86.83% to 87.43% and recall from 58.70% to 59.11%. Of the remaining misses, 78 never reversed, two were within tolerance and 21 visible shifts were misclassified. A long gap can completely hide a persistent change from one clock.

The seeded uneven experiment varies sampling intervals from 0.3 to 15 seconds. Both emitted 53 flags. Exact classification precision rose from 77.36% to 94.34% and recall from 51.25% to 62.50%. No regular or uneven control traces were flagged. In the separate two-host experiment, gaps exceed the injected changes. RC4 lacked these local relative classifications. RC5 located and typed 20 shifts and 20 isolated deviations with no matching alerts on 80 controls including gradual drift, repeated keys and short bursts. These are controlled simulations. Real paired clock accuracy remains unmeasured.

## Phase 3 · Speed and regression checks

Six alternating pairs after warm-up ran against the same disposable snapshot. Each implementation produced consistent outputs across repeats.

| FOX-01 operation | RC4 median | RC5 median | Change |
|---|---:|---:|---:|
| Fresh correlation including writes | 1.232 s | 1.211 s | 1.7% faster |
| Reusing a completed run | 37.02 ms | 18.23 ms | 50.7% faster |
| Full timeline integrity | 3.259 s | 3.017 s | 7.4% faster |

Fresh timings overlap, so the small difference is best treated as comparable. The reuse check counts every event in the investigation and finds the latest case ID using a bounded recent scan with an exact fallback. Gap detection uses the minutes already read during order analysis, with additional memory proportional to distinct minutes per source. All 73 stored integrity findings agreed on kind, event IDs and source.

The two integrated replays produced identical tracked results across FOX-01 through FOX-04 and Capture. Only the expected correlation result differed from RC4. The single full analysis in each replay took 3.281 and 3.128 s against the saved 3.139 s. Separate runs vary with machine load. Fresh correlation took 1.169 and 1.167 s against 1.257 s. Warm Sufficiency and Missing Evidence took about 20 and 10 ms. First requests can still be slower, including 4.17 s for Overview and 0.86 s for Missing Evidence on the second replay. No speed guarantee follows for other hardware, data volumes or transport-heavy imports.

## Reproducing the comparison

Use a checkout containing the pinned RC4 commit and follow the [RC4 fixture instructions](validation-rc4.md#phase-4--speed-and-reproducibility). Use a standalone backup for the paired tools. The migration count below is specific to the original private backup. The public fixture tests require neither that backup nor production data.

~~~powershell
$folder = 'data/release-verification/independent'
foreach ($name in 'generic','proxy','valid_tsv','Application','security') {
    python -m tools.independent $folder $name
}
python -m tools.clock_controls
python -m pytest -q

# Only on the original FOX-01 case and its standalone reference backup
python -m tools.full_reference
python -m tools.validation_study
python -m tools.paired_benchmark data/baselines/reference-copy.db correlation --migrate-copy 519883
python -m tools.paired_benchmark data/baselines/reference-copy.db time --migrate-copy 519883
python -m tools.compare_baseline data/baselines/reference-copy.db data/baselines/new-replay.json --reference data/baselines/accuracy-rc4.json --migrate-copy 519883
~~~

The comparison command intentionally exits with a review request when analytical output changes. Verify that only correlation is listed and inspect the hit counts with the full reference tool. The optional Edge test exercises both irregular clock settings using a synthetic case.
