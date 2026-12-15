# NetCause 0.12.0-rc2 validation · 15 December 2026

This builds on the [first candidate](validation-rc1.md). Existing normalized evidence was retained. To compare parser versions, import independently preserved files into a new investigation. Duplicate hashes in an existing case are skipped.

## Replaying the baseline

Each run used a disposable copy of the [frozen reference](baseline-2026-12-15.md). All three produced the same 370 links and matching link digest in a scope of 413,183 events. The comparison command deliberately exits nonzero. All five investigations changed in the strict check. After projecting out the exact Q-FILE wording change and new suggestions for unimported Zeek, EVTX and audit sources, no differences remained in the tracked results. The projection is diagnostic only. Earlier checks preceded final parser and recovery edits. The last check includes those edits.

| Server operation, seconds | Original | First replay | Repeat | Final |
|---|---:|---:|---:|---:|
| Fresh correlation | 2.908 | 3.390 | 1.279 | 1.342 |
| Reused correlation | 0.039 | 0.078 | 0.036 | 0.038 |
| Warm Sufficiency | 0.020 | 0.040 | 0.019 | 0.020 |
| Warm Missing evidence | 0.009 | 0.021 | 0.010 | 0.010 |
| Full time integrity | 4.453 | 7.652 | 3.396 | 3.553 |

Repeated operations use medians of five. Full time integrity ran once per replay. Machine load varied. These figures exclude browser rendering. See local files under `data/baselines/roadmap-rc2*.json`. Historical health warnings documented in the first candidate still apply.

## Pair agreement

Run `python -m tools.validation_study` with the labelled FOX-01 case. The tool uses a read-only snapshot and in-memory working copies. For each labelled event the reference is the next event of each other source sharing a label within the time window. Matches require the same ordered pair. Precision divides matched pairs by all suggested links, including unlabelled observations. Recall divides by reference pairs. Micro scores pool counts. Macro F1 excludes windows where both sets are empty.

- The broad sample used ten-minute intervals at 00, 06, 11, 12 and 18 UTC on 15–20 January 2022. Three intervals were empty. The remaining 27 contained 7,611 events and 515 labels with no reference pairs at 300 seconds. VPN and HTTP anchors produced 636 and 2,440 links respectively. Recall was undefined.
- A separate label-enriched sample used individual minutes in 11:50–11:59, 12:10–12:19 and 12:30–12:39 UTC on 18 January. Twenty minutes under the 10,000-event cap contained 1,469 events, 735 labelled. The window was 60 seconds, confined to each minute.
- For the ten minutes above the cap, the first five seconds per minute contained 16,919 events, 16,896 labelled. No reference pairs fell inside these short slices. VPN produced zero links and HTTP produced 8,979. These slices cannot represent full high-volume windows.

| Anchor in label-enriched minutes | Hits / links | Reference pairs | Precision | Recall | Micro F1 | Macro F1 |
|---|---:|---:|---:|---:|---:|---:|
| VPN connect | 9 / 119 | 63 | 7.56% | 14.29% | 9.89% | 2.35% |
| HTTP request | 20 / 1,769 | 63 | 1.13% | 31.75% | 2.18% | 1.55% |

Agreement is weak. Labels describe events and the study derives pairs. Valid associations can fall outside that definition, and label agreement cannot prove causation. The targeted intervals were selected after inspecting label density. These observations from one case cannot establish general accuracy. Defaults remain unchanged.

## Time checks

The seeded test constructs 120 files of 100 events in memory. It schedules 30 persistent steps, 30 single-record regressions and 60 clean or jitter controls. File, line and type must all match the injection. There were 52 exact hits, 54 predictions and 60 injections (96.30% precision, 86.67% recall). No control was flagged. Short jumps relative to event spacing can be absorbed by the five-second tolerance or classified differently.

For a separate check, obtain the [public system.evtx fixture](https://github.com/williballenthin/python-evtx/blob/master/tests/data/system.evtx) with SHA-256 `CCB83CFEFC9038017224CD97B800B66E248FE14529649DDF47907E5A2021449E`. From PowerShell with the file in the ignored data folder, run

```powershell
Get-WinEvent -Path (Resolve-Path data/system.evtx) -Oldest |
  ForEach-Object { "$($_.RecordId),$($_.TimeCreated.ToUniversalTime().Ticks)" } |
  Set-Content -Encoding utf8 data/windows-times.csv
python -m tools.windows_reference data/system.evtx data/windows-times.csv
```

Windows and NetCause matched all 1,601 IDs and UTC timestamps at stored millisecond precision. All ten backward transitions exceeding five seconds matched, with no extras. Integer FILETIME substitution corrected 15 rounding differences on this fixture. When a unique match is unavailable the parser uses rendered time. Windows provides an independent decoding check. It cannot validate the reason for an observed clock change, or establish that clocks were accurate.

## Operational scope

- EVTX stores rendered XML and selected named Windows Security fields. Preserve the binary file separately. Linux audit keeps individual records and serial numbers. EVE flows use record time and retain reported start and end fields. Flow totals require both directions.
- TCP tracks up to 512 directions with 30 seconds of inactivity, 128 buffered spans and 64 KiB per direction. HTTP headers are capped at 16 KiB. Up to seven messages can be emitted per packet. Events use the packet that completed reconstruction and list contributing segments. Overlapping buffered bytes must agree. Already consumed bytes cannot be retroactively checked. Without an observed SYN, the capture may begin midstream. Gaps, ambiguous body framing, chunked bodies and resource limits can suppress later messages. TLS hello metadata requires one complete TLS record. No decryption, full file reconstruction or delivery inference is provided.
- Reconstruction links to Sessions. It groups up to 20,000 lifecycle events per case by source, host or file, account and peer address or session ID. Repeated starts, missing identifiers and address changes remain visible. FOX-01 yielded 48 groups, including 28 paired boundaries. NAT, concurrent connections, clock skew and reused identifiers can make matches ambiguous.
- The standard single-process launcher retries one eligible unfinished job once from the beginning. It requires the same version and imported file inventory. Upload retries also require an existing file under the uploads folder and matching SHA-256. Results and the completion marker commit together for managed writes. Legacy, cancelled, changed or repeatedly interrupted requests require review. Direct synchronous actions and in-memory PDF downloads do not resume. Keep one server per database and inspect pending jobs before starting a restored database.
