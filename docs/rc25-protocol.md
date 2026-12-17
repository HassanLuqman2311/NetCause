# RC25 validation plan

Use RC24 at `5fd3107fd571392ddfc8d5d66c510f1a53b3ca4e` for every comparison. Develop on LANL days 01 and 15 and regress the other eight RC24 days. Reserve days 03 and 18 until the session rule is frozen. Withhold logoff IDs from inference, check each new prediction against unique host-scoped IDs and report lost, wrong and unverifiable pairs. Repeat with IDs present.

Use the same 194 DNS captures and labels as RC24. The two wildcard alerts are development examples. Check file-level detections, matched replies, exact retained query ranges and review time. Keep 100,000 packets per capture as the limit. Do not count retests as independent validation.

Investigate the unmatched Harrison lookup without reading labels during inference. Keep the existing episode denominator, direct scores and completion rule. Require independent evidence before adding membership. Compare against Santos, FOX-01 and RussellMitchell. Use alternating runs, check fresh and cached performance, replay the default Missing Evidence report in both orders and retain failures in the report.
