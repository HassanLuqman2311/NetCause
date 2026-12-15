# RC7 validation against RC6 · 16 December 2026

The paired tools pin [RC6](validation-rc6.md) at `cdaea534404144d4bfddf91b18d481bb28a52667`. They read the frozen analysis modules from Git, use the same database helpers and normalized input for both engines and compare exact sets. Scoring counts newly matched references, lost hits and newly unmatched links separately. Timing uses six alternating pairs after warm-up. Analysis runs use temporary copies or in-memory databases.

## Phase 1 · Recover repeated observations

RC6 often kept only the first of several observations associated with one connection. RC7 can retain a bounded group from two sources when both endpoints and port numbers agree.

- For complete transport tuples the less frequent stream must have unique start times with a simultaneous observation in the other stream at each start. Groups stop at the next start, a gap exceeding the peer window or 30 seconds from the start, subject to the configured correlation window.
- If the protocol is missing on the other stream, one complete start must precede the group. Matching stays inside the short peer window. The explanation still reports incomplete transport evidence.
- The default `repeat_cap` is 16 per supported start. Set it to 0 in Advanced rules for RC6 matching. The usual nearest-record rule remains available when a group fails the checks. Identical short metadata and equivalent score explanations can be reused within one run. The exact elapsed time is stored for each pair.

This is an association rule. Clock skew, reuse of a port, missing starts and coarse timestamp resolution can all mislead it. Review repeated evidence before drawing conclusions about sessions.

### Public network validation

We followed the [RC6 projection and scoring protocol](validation-rc6.md#protocol-and-data). The two streams contain connection and application observations derived from the same recording. Event kinds and UIDs are withheld. Ports and protocol are retained where present. The reference is the unique connection sharing the application's Zeek UID, scored in either direction. Timings include loading normalized records and matching. Import and persistence are excluded. The adapter separates the log types explicitly. Importing two Zeek files normally gives them the same source type. These results do not establish precision across independently operated sensors.

We used the [RITA fixture](validation-rc4.md#phase-2--independent-network-logs) and real devices from [CTU IoT-23 v2](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/). Development used hours 6 and 18 and the four earlier CTU development recordings. The original RC6 reserved recordings and hours were known regression checks. CTU 7-3 and RITA hours 4, 8, 13 and 21 were held out of rule development. The new Somfy recording is another day from the same device.

| Sample | RC6 hits / links | RC7 hits / links | Reference | Recall RC6 → RC7 | Precision RC6 → RC7 |
|---|---:|---:|---:|---:|---:|
| Four new RITA hours | 56,425 / 56,433 | 57,905 / 57,913 | 58,175 | 96.99% → 99.54% | 99.986% → 99.986% |
| New Somfy 7-3 | 12 / 12 | 76 / 76 | 76 | 15.79% → 100% | 100% → 100% |
| Earlier reserved Somfy 7-4 and 7-5 | 48 / 48 | 294 / 294 | 294 | 16.33% → 100% | 100% → 100% |
| Earlier RITA hours 1, 9, 16 and 22 | 54,093 / 54,094 | 55,078 / 55,079 | 55,591 | 97.31% → 99.08% | 99.998% → 99.998% |
| CTU 4-1, 5-1, 7-2 and 7-6 | 1,285 / 1,285 | 2,115 / 2,115 | 2,191 | 58.65% → 96.53% | 100% → 100% |

Each row had zero lost hits and zero new unmatched predictions. The four new hours still missed 270 references and retained eight unmatched links. Their F1 rose from 98.47% to 99.76%. The independent address-only comparison on hours 3, 6, 15 and 18 returned exactly the same pairs as RC6. The private FOX-01 reference retained 25 hits among 101 suggestions against 65 references (24.75% precision and 38.46% recall). The gains depend on usable endpoint and port evidence.

| New sample | Observations | Added hits | Median RC6 → RC7 |
|---|---:|---:|---:|
| Hour 4 | 31,194 | 234 | 293 → 285 ms |
| Hour 8 | 37,634 | 613 | 368 → 363 ms |
| Hour 13 | 33,975 | 369 | 325 → 305 ms |
| Hour 21 | 32,526 | 264 | 305 → 291 ms |
| Somfy 7-3 | 102 | 64 | 0.53 → 0.52 ms |

The earlier reserved Somfy days took 0.96 → 0.97 and 1.01 → 1.01 ms. A development Echo Dot capture took 20.07 → 16.70 ms. Hour 1 took 299.67 → 301.91 ms. Small differences vary with machine load.

## Phase 2 · Sparse timestamp evidence

The Sparse evidence setting is on by default. Select RC6 evidence requirements to disable it independently. New short-series classifications are provisional and include supporting counts. No timestamp is changed.

- Regular schedules require at least four observations on each side. Short reversal checks use 1% interval tolerance. Across a long gap, uncertainty accumulated over missing cycles must remain below 1/16 of a period on short traces. Whole-cycle differences remain ambiguous.
- NTP checks require a single client and file, two earlier distinct transmissions, the candidate and at least one later transmission. Adjacent duplicates do not add support. For short excerpts the agreement tolerance is at most 250 ms. The usual minimum change, server transition and increasing transmit time checks still apply. A later observation can support a provisional classification but cannot prove how long the change lasted. Network delay or server error may explain a discrepancy.

The tests below use controlled changes. A hit requires the correct file, line and class. We count all injections, including at boundaries with too little context. Original device timing does not provide authoritative causes. Complete-trace replays reuse the same underlying records. The two new short-series tests use an independent schedule seed and the newly acquired 7-3 recording.

| Test | RC6 correct / injected | RC7 correct / injected | RC6 → RC7 median |
|---|---:|---:|---:|
| Seven-row NTP excerpts | 6 / 21 | 21 / 21 | 1.93 → 2.32 ms |
| Complete NTP copies | 172 / 206 | 196 / 206 | 37.33 → 35.60 ms |
| New 7-3 excerpts | 0 / 22 | 16 / 22 | 1.17 → 1.53 ms |
| New nine-row schedules | 30 / 120 | 120 / 120 | 3.53 → 5.58 ms |
| Original longer schedules | 120 / 120 | 120 / 120 | 11.37 → 10.30 ms |
| Windows injection controls | 146 / 247 | 146 / 247 | Separate files |

The seven-row study retained three additional observed reversals in both versions. Precision rose from 6/9 (66.67%) to 21/24 (87.5%). Complete NTP copies retained 100% precision. New 7-3 excerpts produced 16 correct findings and no additional flags, with seven of eleven sustained and nine of eleven isolated changes located. RC6 emitted no flags on this sample, so its precision is undefined. The 11 unchanged 7-3 copies and 60 new schedule controls had no tested alerts. The original 328 NTP replies had no tested alerts either.

The Windows checks retained all 14 natural reversal locations and all 8,680 exported record ID and UTC millisecond matches. Both engines identified all 167 visible injected reversals. Exact classification remained limited when a second clock and a stable schedule were both unavailable. Earlier regular, irregular and paired DNS tests retained 80/80, 50/80 and 40/40 exact hits respectively.

## Phase 3 · Speed and repeatability

| Paired FOX-01 operation | RC6 | RC7 |
|---|---:|---:|
| Fresh correlation and persistence | 629.84 ms | 629.86 ms |
| Cached correlation | 9.10 ms | 8.92 ms |
| Full timeline analysis | 1.216 s | 1.062 s |

Fresh correlation is effectively unchanged. Full timeline analysis was 12.7% faster. The 101 relationship pairs and 73 stored integrity findings remained identical. Full-case analysis reads in indexed file and line order, checks the event total against the source inventory and falls back to a full case scan on a discrepancy. Time-filtered queries retain the original path. The five-investigation replay checked against the saved RC6 baseline showed no changed analytical outputs.

Sparse workloads have a measurable cost. For example, classifying 180 nine-record traces took 2.05 ms longer. The first version of the device matcher also ran more slowly on repeated inputs. Bounded metadata and explanation reuse removed most of that overhead. Timings depend on the workload and machine. The controlled timing studies include writing findings to SQLite in memory and exclude import.

### Reproduce locally

Use a Git checkout containing the RC6 object and follow the [RC6 fixture setup](validation-rc6.md#run-locally). Include the additional CTU capture below. No private case data are required for the public fixtures.

~~~powershell
$folder = 'data/release-verification/independent'
$base = 'https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/CTU-Honeypot-Capture-7-3/zeek-labeled'
foreach ($log in 'conn','dns','ntp') {
    $path = "$folder/ctu-7-3-$log.log"
    if (!(Test-Path -LiteralPath $path)) {
        Invoke-WebRequest -Uri "$base/$log.log" -OutFile $path
    }
}
foreach ($sample in 'devices','reserved','somfy','unseen','holdout') {
    python -m tools.transport_study $folder $sample
}
python -m tools.independent $folder generic
python -m tools.gap_study $folder
python -m tools.independent $folder Application
python -m tools.independent $folder security
python -m tools.clock_controls
python -m pytest -q
~~~

For the matching private case and standalone snapshot only, use the original migration count and a new output filename.

~~~powershell
python -m tools.full_reference
python -m tools.paired_benchmark data/baselines/reference-copy.db correlation --migrate-copy 519883
python -m tools.paired_benchmark data/baselines/reference-copy.db time --migrate-copy 519883
python -m tools.compare_baseline data/baselines/reference-copy.db data/baselines/new-replay.json --reference data/baselines/accuracy-rc6.json --migrate-copy 519883
~~~
