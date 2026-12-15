# RC4 precision and independent validation · 15 December 2026

The baseline is [RC3](validation-rc3.md) at `c62cfd03bc53c8b2f9d6b31e52376814c2c299ed`. The paired tools now pin that commit. Use the RC3 checkout to reproduce older comparisons against RC2. The development case and the independent checks measure different tasks. Their scores should never be pooled.

## Phase 1 · Development case

FOX-01 supplied the observations used to choose the common-address filter. It contains 413,183 events in the original 65-minute scope. We score exact ordered pairs against the same 65 derived cross-source references as RC3. Labels are read after correlation.

| Engine | Hits / suggested links | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| RC3 | 25 / 414 | 6.04% | 38.46% | 10.44% |
| RC4 | 25 / 175 | 14.29% | 38.46% | 20.83% |

The other 150 retained links need review. None of the 239 removed pairs matched the reference. Their real-world validity is unknown. In the earlier 20 selected minutes, 25 hits remained while suggestions fell from 144 to 118. The 27 background windows contained no reference pairs and suggestions fell from 639 to 144.

The default `precision_filter` removes common IP-only matches across equal timestamps, gaps over 30 seconds and IDS alerts without corroboration when fan-in limiting is enabled. Stronger identifiers are retained. Flow-to-request matching with both addresses prefers a recent unambiguous preceding flow to that destination. Complete packet tuples use their own matching rule. This is still vulnerable to NAT, multiplexing, gaps and clock offsets. The rule can omit valid links, especially in coarse or delayed logs. Set `precision_filter` to 0 in Advanced rules to compare with RC3. Reconstruction reports weak common IP matches filtered at scoring, separately from the fan-in cap. Existing runs are untouched.

## Phase 2 · Independent network logs

We used public [RITA test logs](https://github.com/activecm/rita/tree/bf1a12609b1d693fd0bef95061535d72f8d0203d/test_data). A test adapter projects connection records and combined DNS/HTTP records into two normalized streams. Both engines see the same time (millisecond resolution), event kind, stream and endpoint addresses. Ports, durations, content and [Zeek connection UIDs](https://docs.zeek.org/en/current/logs/conn.html) are withheld. A unique connection UID associated with a request defines the reference. The pair is scored regardless of direction. This tests the association algorithm in isolation. Native Zeek parser behavior and general incident causality are outside this benchmark.

| Sample | Events | Reference | RC3 hits / links | RC4 hits / links | RC3 → RC4 precision | RC3 → RC4 recall | Median matching time |
|---|---:|---:|---:|---:|---:|---:|---:|
| Proxy | 1,812 | 407 | 407 / 811 | 407 / 407 | 50.18% → 100% | 100% → 100% | 9.1 → 6.5 ms |
| valid_tsv hour 0 | 28,811 | 12,353 | 7,268 / 21,860 | 8,004 / 8,125 | 33.25% → 98.51% | 58.84% → 64.79% | 361 → 171 ms |
| Hour 12 | 36,481 | 15,718 | 9,568 / 27,514 | 10,597 / 10,733 | 34.78% → 98.73% | 60.87% → 67.42% | 489 → 234 ms |
| Hour 23 | 35,157 | 15,166 | 9,168 / 26,906 | 9,968 / 10,104 | 34.07% → 98.65% | 60.45% → 65.73% | 457 → 217 ms |

The three nonoverlapping hours start at offsets 0, 12 and 23 hours from Unix second 1517336042. Across 100,449 events, pooled precision rose from 34.09% to 98.64%, recall from 60.14% to 66.08%, and F1 from 43.52% to 79.14%. The first hour was checked first, then the same rules were checked on two more hours. The 14,668 missing pairs remain material. Repeated requests, ambiguous connections and the per-source limit can reduce recall. The proxy sample has 942 DNS records without matching connection UIDs. Interpret that sample separately. These files come from one public test collection. No assumption of independent organizations is made. Two other candidate Zeek fixtures were excluded because timestamps and identifiers were masked.

## Phase 3 · Independent clocks

We used Windows Get-WinEvent on public [EVTX files](https://github.com/omerbenamram/evtx/tree/d878de9c7cf6f8724c5a90784d0b010eb46a3183/samples). We compared record ID and UTC milliseconds, then scored the exact positions of backward transitions greater than five seconds against Windows ticks. Both RC3 and RC4 detectors ran on the same complete normalized input. The detector code is unchanged.

| File | Records matched to Windows | Observed reversals | RC3 hits | RC4 hits | Extra flags |
|---|---:|---:|---:|---:|---:|
| Application | 6,419 | 13 | 13 | 13 | 0 |
| Security | 2,261 | 1 | 1 | 1 | 0 |

The RC3 importer read only 6,250 Application records. The dirty file header omitted three subsequent chunks. RC4 accepts a contiguous extension only on dirty, checksummed, unwrapped headers with valid chunk checksums, record numbering and sizes. Extra records carry `evtx_beyond_header` and the import custody entry records their count. Windows confirmed all 169 additional records in this fixture. This does not authenticate a log or prove why its clock moved. Windows rejected a separate System sample as corrupt. It was excluded.

### Known shifts on irregular clocks

On separate in-memory copies we used successive non-overlapping 20-record blocks with nondecreasing original times. We rotated unchanged controls, persistent steps and isolated shifts at record 11. Shift magnitudes cycle through 8, 30 and 120 seconds. The correct position and type must both match. All injections remain in the denominator, even when a long gap hides them.

| Input | Blocks | Injections | Reversals over 5 s located | Right position and type, both versions |
|---|---:|---:|---:|---:|
| Application | 290 | 193 | 116 / 116 | 96 / 193 |
| Security | 81 | 54 | 51 / 51 | 49 / 54 |

Both located all 167 visible reversals with no unexpected locations. Of 247 injections, 78 never reversed order, two fell within tolerance and 22 visible shifts were misclassified. Exact classification precision was 86.83% and recall was 58.70%. The controlled shifts are synthetic. The underlying timing patterns are external. No tuning used the injected results.

## Phase 4 · Speed and reproducibility

Six paired repetitions after warm-up, alternating engine order on the same disposable FOX-01 copy. Fresh correlation includes persistence and took 1.271 s for RC3 and 1.268 s for RC4. Reuse took 37.16 and 37.50 ms respectively. A previous pair measured 37.09 and 36.32 ms. The sub-millisecond reuse difference changed direction between trials. Treat this as comparable performance. Network timings above exclude input decoding and storage. Application and Security analysis medians were approximately 30 ms and 10 ms per version, excluding import.

A separate integrated replay against the saved RC3 baseline changed only the correlation output. The other tracked results across all five investigations matched. Full integrity analysis took 3.166 s for RC3 and 3.139 s for RC4 on this replay. Warm Sufficiency and Missing Evidence requests took 19.2 and 9.7 ms on RC4.

Run in a Git checkout with the RC3 object and dependencies available. Place files under the ignored `data/release-verification/independent` directory. From the linked RITA revision, prefix each file with its directory name and a hyphen. Use conn, dns and http logs from both proxy (plain .log) and valid_tsv (.log.gz). From the EVTX revision use Application.evtx and security.evtx. Export only those fixture timestamps in PowerShell.

```powershell
$folder = 'data/release-verification/independent'
foreach ($name in 'Application','security') {
  Get-WinEvent -Path (Resolve-Path "$folder/$name.evtx") -Oldest |
    ForEach-Object { "$($_.RecordId),$($_.TimeCreated.ToUniversalTime().Ticks)" } |
    Set-Content -Encoding utf8 "$folder/$name.csv"
}
foreach ($name in 'proxy','valid_tsv','Application','security') {
  python -m tools.independent $folder $name
}
python -m pytest -q
```

For the original local FOX-01 case, run `python -m tools.full_reference` and `python -m tools.validation_study`. For the matching standalone backup only, run `python -m tools.paired_benchmark data/baselines/reference-copy.db correlation --migrate-copy 519883`. The orphan count is specific to that backup. Never use a live database as the benchmark backup.
