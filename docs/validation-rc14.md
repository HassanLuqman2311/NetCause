# RC14 activity chains and packet verification

16 December 2026 · [RC13 comparison](validation-rc13.md) at `638a65bcaa2946603355b898149ddaa24e101f98`

## 1. Establish the reference

The full-case reference remains the next event within 300 seconds in each other source sharing at least one AIT activity label. Ties use event ID. The comparison keeps both RC13 denominators, including the 4,333 disputed pairs. The matcher receives no AIT labels or packet captures.

A second, offline evaluation uses a RussellMitchell window from 03:56:53 inclusive to 03:57:02 exclusive UTC on 24 January 2022. We selected this interval during development after inspecting missed pairs. It is a diagnostic example, not a held-out estimate of accuracy on new incidents. The two host captures and the client capture were excluded from the main investigations. A host capture may observe the same traffic as the host's EVE log. The client capture provides another recording point.

The packet tool compares TCP segments carrying data across the client and host captures. It requires matching ports, sequence number, SHA-256 of the payload and a unique client observation within 100 ms. Neither payloads nor hashes are written to the report. On the tunnel path, the destination must remain the web server. On the public path, the sender must remain the VPN peer. This permits address translation on the other endpoint. A web record needs traffic at its client and second for the selected access log. For DNS the query source, second, name, family and number of questions must agree with packet observations. Reverse questions also need evidence of peer traffic to the querying host in that second.

The tool calculates counts of covered web and DNS events without reading labels to identify those events. Separately it intersects the full-case AIT reference with the window and the packet checks. Of 26 reference pairs within the window, 24 had packet witnesses on both sides. Each second can contain multiple requests. This verifies concurrent activity at group level. It cannot determine which encrypted request triggered a lookup, establish personal identity or independently certify all 24 pair assignments.

## 2. Server lookup

The rule starts with an existing VPN, DNS and web activity group. Two unique successful GET requests for the root path must agree on client, log, site metadata and agent within ten seconds. The server must resolve its own name during the first request's second. Its address must agree with the client's DNS reply. Two separately named recording hosts must report one matching TLS connection each, with identical ports and timestamps within 50 ms. One of those files must also show the matching A and AAAA exchanges after the handshake. The current check accepts one IPv4 answer and no IPv6 address.

This step recovered three RussellMitchell pairs and raised coverage to 12 of 19 targets. FOX-01 stayed at 64 of 65. Tests reject missing responses, reversed order, wrong addresses, reused recorder names, conflicting ports, different server names and tied requests.

## 3. Concurrent peer activity

The next step requires repeated reverse questions for the VPN peer on consecutive seconds. Two DNS observers must agree on the number of requests at each second. The EVE logs must confirm the corresponding negative responses. The system uses the name in the question only. A negative response supplies no hostname.

Two traffic recorders must also agree on peer flows for each second by ports, packet counts in both directions and start time within 10 ms. Exported records must remain within the allowed scope. Finally, a short group of requests to the same site needs matching HTTP and TLS observations from the original two web recorders. A tied group uses a representative event ID and retains references to supporting files, lines and flow events in the explanation. These are activity associations across different connections.

This step recovered another 21 reference pairs. Set `chain_check` to 0 under Advanced rules to restore RC13 matching. The activity, session and resolution checks must be enabled. Address filters and restricted evidence scope can prevent corroboration.

## 4. Full-case results

| Measure | FOX-01 RC13 | FOX-01 RC14 | RussellMitchell RC13 | RussellMitchell RC14 |
|---|---:|---:|---:|---:|
| Events | 590,583 | 590,583 | 744,582 | 744,582 |
| Relationships | 1,650 | 1,650 | 51,032 | 51,056 |
| Exact hits | 64 / 65 | 64 / 65 | 271 / 4,661 | 295 / 4,661 |
| Reference recall | 98.46% | 98.46% | 5.81% | 6.33% |
| Distinct targets | 6 / 6 | 6 / 6 | 10 / 19 | 15 / 19 |
| Shared label / both labelled | 64 / 64 | 64 / 64 | 271 / 272 | 295 / 296 |
| Missing at least one label | 1,586 | 1,586 | 50,760 | 50,760 |
| Exact hits / all relationships | 3.879% | 3.879% | 0.531% | 0.578% |

All 24 new pairs met the original reference. No RC13 pairs were lost. Among pairs labelled on both sides, RussellMitchell agreement rose from 99.63% to 99.66%. One prior disagreement remains. Agreement among labelled pairs cannot establish full-case precision. All 42,329 previously matched RussellMitchell sensor pairs agreed on both withheld byte totals in both runs.

Of 4,366 remaining RussellMitchell misses, 4,333 point to one later DNS query with a different hostname and tool label. The shared stage alone does not justify linking that query to every request. The other 33 comprise 23 audit and DNS pairs and ten DNS and web pairs.


## 5. Packet coverage and independent regression

| Scope | AIT pairs | Pairs with packet evidence at both ends | RC13 hits on those pairs | RC14 hits on those pairs |
|---|---:|---:|---:|---:|
| Selected nine seconds | 26 | 24 | 0 | 24 |
| Five minutes, 03:56:30 to 04:01:30 UTC | 4,627 | 28 | 0 | 24 |

The wider replay recovered 85.71% of the 28 pairs with these specific packet witnesses. The other 4,599 lack this type of verification and remain in the main comparison. Four witnessed pairs are still unresolved. The two windows overlap and cannot be combined. Of the 12 web records and 16 DNS records with packet evidence in the short window, the new links cover 12 and 13 respectively. The 24 links belong to a single episode. Broader validation requires further episodes with separate client captures.

All 52,682 existing RC13 pairs kept their category, score, time difference, matched fields and explanation. The independent [HDFS regression](validation-rc8.md) compared five windows, with block IDs hidden until scoring. Both versions returned the same 199,593 links, with 197,804 hits on 257,344 reference pairs (76.86% recall and 99.10% precision). HDFS exercises general matching rather than the new activity rule.

## 6. Performance

Fresh runs include database writes. Each batch alternated the engines in four rounds on one disposable copy of the indexed cases. Both versions reused the immediate cache, stayed below the result limit and returned stable pair sets. Timeline counts and timestamp normalization checks were unchanged. The loader now counts records as it reads them, eliminating a pass over the in-memory event list.

| Median | FOX-01 RC13 | FOX-01 RC14 | RussellMitchell RC13 | RussellMitchell RC14 |
|---|---:|---:|---:|---:|
| Fresh, first four trials | 1.596 s | 1.404 s | 17.829 s | 9.497 s |
| Fresh, next four trials | 2.229 s | 1.533 s | 8.841 s | 8.373 s |
| Fresh, all eight trials | 1.680 s | 1.462 s | 10.293 s | 8.469 s |
| Correlation CPU, all eight | 1.602 s | 1.414 s | 9.094 s | 7.812 s |
| Cached, all eight | 20.33 ms | 20.18 ms | 31.43 ms | 26.88 ms |
| Timeline, all eight | 1.203 s | 1.165 s | 2.460 s | 1.737 s |

Median fresh times were lower in both batches. RussellMitchell had substantial variation, including 8.12–24.53 s for RC13 and 8.25–16.62 s for RC14. The timing spread and changes in the unchanged timeline routine limit attribution to the code. The measurements show no median regression on this host.

## Reproduction

Use a checkout with the pinned RC13 commit in history and the indexed case logs. The full comparison command creates a temporary database next to the source file. Allow space for the copy and new results. Here we used the existing disposable case copy and called the same `measure` routine twice with four repetitions. The packet check reads saved full runs and separate classic PCAP files. Supply your own case run IDs and the three matching captures. Use the public peer and tunnel addresses from the VPN assignment and the server address and site name from the web activity.

~~~powershell
python -m tools.case_comparison netcause.db RussellMitchell FOX-01 --repeats 8
python -m tools.reference_audit netcause.db $baselineRun $candidateRun
python -m tools.packet_reference netcause.db RussellMitchell $clientCapture $webCapture $mailCapture `
  --start 2022-01-24T03:56:53+00:00 --end 2022-01-24T03:57:02+00:00 `
  --server $serverIP --site $webName --peer $publicPeer --tunnel $tunnelIP `
  --runs $baselineRun $candidateRun
python -m tools.sensor_study data/release-verification/independent/hdfs16.part 20 21 23 24 25
python -m pytest -q
~~~
