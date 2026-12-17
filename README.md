# NetCause · 0.12.0-rc27

NetCause is a local investigation and research dashboard for Windows. It links observations from logs and packet captures, shows where evidence is missing and records the assumptions behind candidate event sequences. A link is an association. No score establishes identity, intent or causation.

**[How NetCause works](docs/how-netcause-works.md)** follows a VPN assignment through correlation and reconstruction, explains the score and shows how to read Sufficiency alongside Missing Evidence.

**Missing Evidence** uses a per-file index for the default report. The local database stores field counts, source addresses and account names for this purpose. RC26 can scan large unprepared cases using up to four temporary read-only workers. RC27 queues default Missing Evidence builds on the same database when at least 200,000 events need scanning. Reports with prepared field indexes and memory cache hits skip this queue. In RC26 testing on the 744,582-event RussellMitchell case, the first complete response took about 1.65 seconds without the index and 0.80-0.83 seconds with it ready. Time filters, unusually varied fields, available cores and machine load can increase the wait. Reopening the same run and scope reuses the completed report.

## Install on Windows

Use Python 3.12 in PowerShell from the repository root.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -q
.\Start-NetCause.cmd
```

Open [the local dashboard](http://127.0.0.1:5000/). Double-click **Start-NetCause.cmd** on later starts. Stop the server with Ctrl+C. Use one local server per database. Keep the server on loopback. This is a single-operator application without multi-user authentication. The interactive graph loads vis-network from unpkg. Choose Offline timeline graph for local rendering without that dependency.

### Demonstration

Stop the server before changing databases. The demo builder refuses to overwrite an existing demo. Its six events are synthetic and have no acquired source file. Verification should report that absence.

```powershell
.\.venv\Scripts\python.exe -m tools.make_demo_db
$env:NETCAUSE_DB = "$PWD\netcause_demo.db"
.\Start-NetCause.cmd
```

After stopping the demo, use `Remove-Item Env:NETCAUSE_DB` to clear the session override. The default database is `netcause.db`. Use explicit `--db` paths with maintenance tools. Keep databases, case packages, uploads and generated case reports outside Git. The ignored `data/` directory is suitable for local working files.

## Supporting evidence

New dnsmasq and Suricata imports automatically index additional records in the import transaction. Open **Overview → Supporting evidence** to review each file, filter records by exact hostname or type and cross-check original line numbers. Supporting observations stay separate from event totals, timeline analysis and labels.

To index older investigations, first take a backup. Run the following from the project directory with the original evidence available. Replace the example names as needed.

~~~powershell
python -m tools.database_health --db netcause.db --backup
python -m tools.index_support netcause.db FOX-01 RussellMitchell
~~~

The command verifies the original SHA-256 before and after indexing each new file. Each file commits separately. Rerunning skips completed files. For classic syslog it uses the year of the first stored event in each file. Supply `--year` when an unindexed DNS file has no stored event or needs a different year. Review year boundaries before relying on times. Previously saved runs are unchanged. Start a fresh correlation to use the index.

Resolver refusal records identify an upstream resolver without attributing the response to a client. To rebuild an older DNS supplement, first back up the case, then run `python -m tools.index_support netcause.db FOX-01 --refresh-dns` with the desired case name. Existing Suricata supplements are reused. Re-run correlation after any support counts change.

### Reviewing possible DNS transfers

For cases with DNS forwarding records and Linux service audit logs, supply a trusted host inventory belonging to that case. Use a folder containing `gather/<host>/facts.json` or a ZIP with the same layout. The audit evidence must retain its original `gather/<host>/logs/audit/` path. Back up the database and run the command while idle.

~~~powershell
python -m tools.index_transfers netcause.db RussellMitchell russellmitchell.zip
~~~

The command saves a snapshot digest and activity summaries. It does not extract files to disk or decode query contents. Start a new unrestricted 300-second correlation, then open **Incident reconstruction → Review possible DNS transfers**. Review each query and service event against the original recorder. The inventory captures one date and may be incomplete. Verify address leases separately. Rebuild the index when the inventory changes. Changes to imported evidence invalidate the saved index. Set `{"weights":{"dns_transfer":0}}` to disable this check.

### Reviewing a full sequence or incident

In **Incident reconstruction**, choose a run and an event ID. Select **Review all connected branches** to follow incoming and outgoing saved links in time order with the current minimum score. Click a related ID to compare the two records directly. Indirect connectivity can join unrelated activity. The timeline is paginated and supports runs up to 200,000 saved links.

For an indexed DNS association, select **Inspect the full sequence** to replay the qualifying query series and both service boundaries against the stored observations. Old RC17 associations can be reviewed when the current inventory and evidence still match. In **Incident coverage**, select **Evaluate full DNS sequences and web groups** to compare those memberships with AIT labels. Coverage of a sequence is a separate measure from the number of direct correlations.

For captures without audit or inventory evidence, select **Review DNS traffic in packet captures**. Choose one file to inspect up to 100,000 packets. Reimport older captures into a separate case to include private-use replies and newly supported non-text answers. RC22 checks response structure without interpreting opaque content. Review includes repeated long names and sustained streams of short KEY, TXT or private-use queries, including brief recording gaps. RC23 also checks short, rapid bursts of nearly unique, similarly sized names with consistently matched responses. RC24 can bridge pauses up to 30 seconds when replies, query names and the label format remain consistent across the interruption. RC25 distinguishes paired IPv4 and IPv6 questions from retries in repeated long-name activity. RC27 checks for an iodine-like DNS NULL negotiation followed by at least 16 distinct, matched polls. Sparse captures may be inconclusive. This optional check requires matching UDP responses and displays aggregate activity with links to the first and last query. It has no effect on correlation scores. Neither a match nor a lack of matches establishes whether data was transferred.

### Reviewing indexed web activity

With the application idle, index a case using its matching inventory folder or ZIP containing `gather/<host>/facts.json`. This rebuilds the DNS index too. For example, on a working copy run

```powershell
.\.venv\Scripts\python.exe -m tools.index_transfers working.db RussellMitchell russellmitchell.zip --web
```

Run an unrestricted 300-second correlation. Open **Incident reconstruction** to review web groups and inspect up to 100 requests per page. The index groups high-volume request bursts from the same client with matching user agents and sites. It adds a DNS link only with independent supporting observations. One address or agent may represent several people. Rebuild after importing evidence or changing inventories. Older runs need a matching index for replay. Set `{"weights":{"web_activity":0}}` to disable the index for a run.

RC23 shows when a different client at the same site made matching requests before the indexed activity and after the DNS query. RC25 checks whether that other client also made the same IPv6 lookup and matching POST requests outside the group. When both lookups have a verified no-data response, the review links the second occurrence and lists both resolver log lines. RC26 also shows the dated inventory assignments when the clients map to distinct hosts in the same recent snapshot. RC27 counts the other address's requests during the group and compares their user agents with the first group request. These links are for manual review only.

RC22 can extend service probes with supporting DNS and web observations and follow an audited user-manager startup across contiguous command sessions. These groups explain more of an incident without adding pairwise links. Start a fresh unrestricted five-minute run and use the detailed reconstruction view. Queries from another client stay separate unless the evidence supports grouping them.

RC21 adds **Review command stages** under Reconstruction for new full five-minute runs. It separates corroborated account transitions from privileged commands. **Review indexed web activity** can recover request groups associated with a single parameter and show narrowly supported continuations after a one-second clock reversal. It preserves recorded times. A current RC20 web index can be reused. Start a new correlation run to enable these views.

RC20 can also connect failed web service checks to a reciprocal DNS exchange when a preceding reverse lookup identifies the inventoried web server. Rebuild the web index for older cases to enable this rule. The web review lists separate client activity during large bursts as context only.

### Reviewing Windows sessions

Open **VPN and host sessions** to inspect Windows logons and logoffs. RC20 checks domain and logon type on newly imported Security records. A unique pair with matching host, account and session ID can be grouped even when records with the same timestamp were written in reverse order. A **possible end** requires an isolated network logon and a logoff missing its identifier in the same file, host, domain and account. The timestamps can match. RC23 also allows up to 15 seconds between isolated boundaries in recorder order if five other accounts on that host, domain and recorder show similar durations in the same five-minute block. RC24 requires ten other accounts to extend the tolerance from one to two rounded seconds. Delays over 15 and up to 20 seconds require ten other accounts with the same rounded duration. RC25 also checks repeated logons within one timestamp. This requires a fully alternating stream with increasing Windows logon IDs across at least three timestamps and adjacent recorder lines for every pair in the repeated timestamp. RC26 accepts one or two timestamps only when at least three pairs occupy uninterrupted lines with at least two pairs per timestamp. For delays rounding to 16 seconds, three exact matches and ten total within one rounded second also qualify. RC27 also checks for matching durations corroborated by both shorter and longer sessions on other accounts. Overlapping sessions remain unresolved. A reused ID, unbalanced stream or truncated scope prevents inference. This provisional grouping adds no saved relationship. A shared account cannot establish individual identity.

### Reviewing shared SSH accounts

Successful SSH logins from Linux auth and audit can be linked using explicit host, process ID, peer and case-sensitive account evidence. Both observations must be unique within two seconds. On unrestricted runs a missing audit host may come from a shared log tree with an explicit matching auth hostname. An immediately preceding, matching session start can supply a missing audit process ID. Conflicting evidence rules out an SSH match. Review the reported basis before attributing a login. Set `{"weights":{"ssh_login":0}}` to disable this check.

### Reviewing shared Nova accounts

Import Loghub-format Nova logs as `openstack`. NetCause treats API and compute records as separate sources. Create and delete operations need compatible project and worker evidence. Ambiguous starts are skipped. Request IDs remain in the original evidence and are withheld from matching. Times are assumed UTC. Other shared usernames without service context retain the existing behavior.

## Investigation workflow

1. **Import** a file into a new or existing investigation. Supported inputs include Apache and compatible Nginx access logs, SSH, OpenVPN, DNS, Windows EVTX, Linux audit logs, Suricata alerts and flow summaries, firewall logs, PCAP/PCAPNG and Zeek connection, HTTP, DNS and NTP server response JSON Lines. Confirm the detected source and year, especially for syslog. An uploaded file is stored as a separate copy.
2. **Case & custody** records the investigator, objectives, incident period and acquisition information. Download the inventory and run Verify all files. Compare the recorded and observed digests. The actor is self-reported. Database administrators can alter a local SQLite file, so retain independent checksums and backups.
3. **Overview** runs correlation. Choose sources and a UTC window. Narrow scopes over 400,000 records by specifying both bounds. Advanced settings accept JSON. Preserve a default run before tuning rules. Zero weight disables the corresponding identifier. Zero anchor capacity disables timing associations. Broad timing anchors can generate many weak candidates. New runs filter weak matches on busy IPs and check flow endpoints. For generic observations, matching also checks both addresses, conflicting accounts and available transport fields. Matching uses available port pairs even when protocol is missing and avoids linking distinct simultaneous pairs on a reused tuple. Repeated cross-source observations with matching ports can share a single supported start. The `chain_check` rule requires corroborating DNS replies, two recording hosts and consistent activity across a short window. Set it to 0 for RC13 matching. The `session_check` rule checks DNS transactions and Linux terminal sessions by default. Set it to 0 to restore RC12 matching. For Zeek cases, select **Include Zeek sessions across files** to link requests to a unique transport interval. More links take longer to save. The `resolution_check` rule verifies eligible activity against dnsmasq replies and, for repeated request sequences, TLS observations. Disable both settings for RC11 matching. The `activity_check` rule links corroborated DNS and web activity and matching command records. Set it to 0 for RC10 matching. Check the supporting event IDs in Reconstruction and each link explanation. The `name_check` rule uses corroborating reverse DNS evidence for VPN peers and matching host names for simultaneous DNS and failed web request bursts. Disable both rules for RC9 behavior. With `flow_check` enabled, NetCause compares exported Suricata flows across different recording hosts. It checks directional packet counts, active times and transport identity. Set `flow_check` to 0 for RC8 behavior. Also disable `sensor_check` for RC7. Set `repeat_cap` to 0 in Advanced rules for RC6 matching, `transport_check` to 0 for RC5 matching, `context_check` to 0 for RC4 matching or `precision_filter` to 0 for RC3. New runs retain small ties across DNS and HTTP client records and respect matching VPN disconnects. Timeline integrity checks regular schedules, partial recovery after irregular reversals and local timing differences in unique DNS lookups observed by two hosts. Long gap checks compare stable schedules and Zeek NTP server transmit times against capture times. Short series use tighter timing tolerances and provisional labels. Evidence across gaps checks local agreement between two DNS recording orders and allows limited skipped intervals in periodic logs. Select RC9 gap checks to disable both additions. Local spacing compares the time needed to recover after a reversal with the six surrounding intervals. Select RC8 interval checks to disable this rule. Select RC6 evidence requirements under Sparse evidence to disable short-series classification. For RC5 also disable long gap checks. For RC4 additionally select RC4 classification under Irregular clocks.
4. **Events** and **Timeline** filter records. Click a time bucket to zoom or drag across several buckets. Save event filters or open a record to annotate it. Search uses substring filtering and can use an optional FTS5 trigram index. Build it once from Background jobs on each database. Triggers maintain subsequent changes.
5. **Reconstruction** offers a VPN and host sessions view even before correlation. Crowded web requests near DNS activity appear as separate context, with up to 50 example groups per run. The candidate sequence follows the strongest outgoing relationship at each step. Pick a seed and optional second event to inspect direct links, or compare another run. Verify scope, evidence stamps, surviving counts, explanations and ordering before using a sequence. The graph supports filtering, path selection and PNG export. The offline timeline graph groups events by source and UTC hour, expands groups and links each event to its details.
6. **Hypotheses** tests an ordered list such as `dns_query,http_request` on a single candidate path. A counterexample is an event type explicitly excluded by the investigator. The optional source sweep evaluates all subsets in separate working databases. It accepts up to 10,000 events and five sources. Its time bounds affect the sweep only. Optional simulations use a five-minute clock offset, address removal, seeded partial record loss and capture-only flow representations.
7. **Workspace** holds bookmarks, notes, saved event filters and findings. Search for an exact address, account or host. Inspect the first 100 matching events and trace their relationships. Historical notes remain when referenced derived events are removed.
8. **Report** uses section presets and individual checkboxes. Case history is optional, covers the entire investigation, and can include sensitive paths. Review it before sharing. PDF, JSON, HTML, CSV and DOCX are available. CSV follows the report sections. DOCX presents table rows as text. JSON retains structured records.
9. **Background jobs** runs one managed task at a time. Keep the server running until it finishes. Cancellation is cooperative. The standard launcher retries an eligible interrupted job once. Review interrupted items in history before any manual retry. In-memory PDFs expire on restart or eviction. Existing direct page and CLI actions are still available.

## Operations and research

- [Maintenance, case transfer and technical diagrams](docs/operations.md)
In **Hypotheses**, open **Evaluate incident coverage against AIT labels** for a saved, unfiltered 300-second run. The read-only report uses the current labels for the selected investigation. Check both the eligible episode count and the number of labelled events reached. The JSON view includes all episodes. A case with no qualifying labels has unavailable coverage. A missing label leaves a link unverified.

On **Incident reconstruction**, use **Review requests with corroborated DNS lookups** to see the paired event IDs and supporting file and line references for a run. This check requires an unfiltered run, two DNS recorders and a prior address for the web host. The evidence supports concurrent activity. It cannot establish which process initiated a lookup.

- [RC27 iodine DNS review, missing logoffs, Harrison and concurrent performance](docs/validation-rc27.md)
- [RC26 session recovery, independent DNS evaluation, Harrison and Missing Evidence](docs/validation-rc26.md)
- [RC25 missing session IDs, dual-stack DNS review and Harrison evidence](docs/validation-rc25.md)
- [RC24 independent DNS recall, masked logoff recovery and Missing Evidence timings](docs/validation-rc24.md)
- [RC23 session recall, Harrison review, independent DNS results and page speed](docs/validation-rc23.md)
- [RC22 incident coverage, session recall, DNS review and Missing Evidence timings](docs/validation-rc22.md)
- [RC21 incident reconstruction, missing session IDs and independent DNS validation](docs/validation-rc21.md)
- [RC20 DNS formats, independent Windows sessions and incident evidence](docs/validation-rc20.md)
- [RC19 web reconstruction, DNS recall and incomplete SSH evidence](docs/validation-rc19.md)
- [RC18 incident timelines, shared SSH accounts and independent DNS validation](docs/validation-rc18.md)
- [RC17 shared accounts, possible DNS transfers and transaction validation](docs/validation-rc17.md)
- [RC16 extraction, reconstruction and independent validation](docs/validation-rc16.md)
- [RC15 incident coverage and ground-truth audit](docs/validation-rc15.md)
- [RC14 activity chains and packet verification](docs/validation-rc14.md)
- [RC13 session matching, independent validation and paired comparisons](docs/validation-rc13.md)
- [RC12 evidence extraction and paired comparisons](docs/validation-rc12.md)
- [RC11 recall, precision checks and speed on both cases](docs/validation-rc11.md)
- [RC10 recall, long-gap replays and timings](docs/validation-rc10.md)
- [RC9 measurements on FOX-01 and RussellMitchell](docs/validation-rc9.md)
- [RC8 measurements and research method](docs/validation-rc8.md)
- [Original comparison baseline](docs/baseline-2026-12-15.md)
- [First integrity checkpoint](docs/phase-1-checkpoint.md)

For the optional headless UI test, install Playwright in a separate validation environment with the same dependencies and Microsoft Edge installed. Run `python -m tools.ui_check` there. It uses a fresh synthetic database and a temporary loopback port.
