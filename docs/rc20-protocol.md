# RC20 evaluation plan

Compare with RC19 at `0c3d92caf4ac909742b70b57695e4fd176653480`. Retain all existing pairs and details. Require two unambiguous, agreeing episode labels for every new direct incident link. Use the same four case inputs, inventory, window and episode definitions. Keep Harrison and Santos labels off the prediction databases until both engines have finished. These are development cases.

Repeat the 21+19 Daumel slices with unchanged thresholds and packet limits. All 40 are now regression samples including the known miss. Check malformed envelopes and out-of-scope responses separately.

For independent session evaluation use the first 100,000 records from days 01 and 15 of the [LANL enterprise logs](https://csr.lanl.gov/data/2017/). Day 01 is for development. Freeze the method before inspecting day 15. Evaluate local 4624 and 4634 pairs against unique host-scoped logon IDs. Report reuse across computers, missing or masked identifiers, ambiguities and unmatched observations. Distinguish session membership from human identity and Windows evidence from SSH.

Run four alternating fresh timings per case and version with cache checks. Report indexing and on-demand reconstruction separately. Repeat the SSH, OpenStack, HDFS and lookup controls.
