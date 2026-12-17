# RC21 comparison plan

Freeze RC20 at `afc8cca789b681e1eed3e6460e2eec8ea9c269bb`. Retain the incident evaluator, five-minute window and all four AIT cases. Count completion only for an exact single group with no missing, extraneous or ambiguous members. Generate groups from evidence before scoring them. Treat AIT as development data. Compare direct pairs and details, timelines and immediate reuse with four alternating fresh trials per engine. Report optional replay separately.

Develop on the prior LANL samples. Reserve the first 100,000 records on days 08 and 28 using the same masked logoff-ID challenge as RC20. Freeze before scoring. Check every new pair against its hidden host-scoped ID. Separate provisional suggestions from verified identity. Report conflicts and unverified predictions even when rare.

The [DNS manifest](rc21-dns-manifest.json) is fixed before packet inspection. Use only the 13 top-level GraphTunnel training captures and the first 13 normal slices for development. Hold out the 11 top-level cross-endpoint and unknown-family captures, the next 11 normal slices, and both CyberJonLab captures. Exclude duplicate segmented versions. Score the first 100,000 packets per capture, including unsupported or zero-query captures in the denominator. Keep RC20's 40 prior files as regression controls. Compare on the same raw file for both engines. Do not tune on final partitions.

### Hash audit before holdout evaluation

23 of the 50 files match RC20 by SHA-256, including seven held benign slices and two held positive files. Count duplicates only in the RC20 regression set. Preserve the original 50 selections and add [normal slices 24 through 35](rc21-dns-supplement.json) from the same revision before inspecting the held files. Apply the same exclusion to this supplement. Separately report cross-repository results. Distinct hashes do not guarantee independent recording environments.
