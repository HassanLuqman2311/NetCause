# How NetCause works

Suppose a VPN log records an address assignment and a network sensor later sees traffic from that address. **Can we connect the two records? Can we tell who generated the traffic?** NetCause can show the evidence for the first claim and what is still missing for the second.

This guide follows the RC27 defaults. A saved run can use different settings. For installation and startup, see the [README](../README.md).

```mermaid
flowchart TD
    A["Logs and packet captures"] --> B["Hash files and parse records"]
    B --> C["Investigation in SQLite"]
    C --> D["Check clocks and recording gaps"]
    C --> E["Find and score candidate links"]
    C --> F["Check fields and source coverage"]
    E --> G["Review paths in the graph and timeline"]
    D --> G
    E --> H["Sufficiency and Missing Evidence"]
    F --> H
    G --> I["Review evidence and export findings"]
    H --> I
```

## 1. Build an investigation

An **investigation** holds the source files' metadata, imported observations and analysis history. An **event** is one observation. A **run** applies a set of correlation rules to a selected scope of events. A **relationship** is a proposed link between two events in that run. You can compare runs without treating each run as a new import.

The [Flask application](../app.py) serves the dashboard locally. The [importer](../core/importer.py) checks a file's SHA-256 hash before and after parsing and skips duplicate content within the investigation. A matching hash helps check that the bytes stayed the same. It cannot establish whether the source originally recorded the truth.

[Parsers](../parsers/) handle sources such as VPN, web, authentication, Windows, DNS, Zeek and Suricata logs and packet captures. They translate records into a [common event format](../core/schema.py). It includes UTC time, source and event type, available addresses and account names, source file and record references, and source-specific details such as ports or session IDs. When a time zone has to be assumed, check that assumption before interpreting the timeline. Keep the original files for verification.

## 2. Decide which events could be related

The [correlation engine](../core/correlation.py) uses explicit rules. It groups observations by useful fields and searches time-ordered candidates. This avoids comparing every event with every other event. The rules decide **eligibility first**, then score the surviving pairs.

- **Ordinary matches** use a five-minute window by default. An address on a shared network or a widely used account can be ambiguous. Depending on the rule, conflicting users, endpoints, ports or sessions can disqualify a pair. Weak matches have limits on how many neighbours they can produce.
- **VPN assignments** have their own one-hour window. The engine looks for the latest assignment of the tunnel address at or before the observed traffic. A matching disconnect ends its eligibility.
- **DNS answers** can connect a returned address to a subsequent connection from the relevant client to that destination. The default answer window is 60 seconds. A DNS question alone cannot establish that the client connected.
- **Timing alone** can produce a limited association around configured events such as a VPN connection. Two arbitrary events close in time do not automatically qualify.

The engine stores both event references, matching fields, time difference, category, score and explanation. Inspect the explanation before following an edge. A direct identifier can be a tunnel address. A multi-field match can also represent a compound match such as a network flow. A single-field match or a timing-only association generally needs more corroboration.

### Worked example from RussellMitchell

A VPN assigned tunnel address A. **4 minutes and 42.224 seconds later**, Suricata recorded a flow with source address A. The assignment was eligible and the two records earned **40 points for the assigned address + 10 for timing = 50 points**. The link supports a connection to the assignment. Identifying the person operating the device would require separate evidence.

The score helps rank candidates. It has no percentage interpretation. The default time bonus is 10 points through five minutes, 5 through thirty minutes and zero thereafter. Each field marked common costs 10 points, with a floor of zero. A bonus never extends an eligibility window.

<details>
<summary>What changes if the flow arrives after 12, 45 or 65 minutes?</summary>

Assume the address has not been reassigned and no other rule contributes.

| Delay after assignment | VPN rule result | Reason |
| --- | --- | --- |
| 12 minutes | 45 points | 40 for the address and 5 for timing |
| 45 minutes | 40 points | The assignment is still eligible. The time bonus has expired. |
| 65 minutes | No VPN link | The one-hour window has expired. |

A matching disconnect before the flow removes this VPN link in all three cases. Other rules can still evaluate the records independently.

</details>

## 3. Check time and reconstruct activity

The [time integrity analysis](../core/timeintegrity.py) looks for backwards jumps, isolated or sustained clock changes, recording gaps and disagreements between sources. It preserves the imported timestamps. If a recording goes quiet for hours, the next timestamp alone may be insufficient to distinguish a clock change from missing observations.

The [ordering analysis](../core/partial_order.py) considers available ordering evidence and timing uncertainty. It can leave the order unknown, flag conflicting evidence or show when a conclusion depends on an assumption. A timestamp warning alone cannot establish deliberate tampering.

In [Reconstruction](../core/reconstruction.py), start from a relevant event, follow a candidate path or compare a specific pair. Return to each underlying record and check the proposed order. If A links to B and B links to C, review both steps before concluding they belong to one incident.

Three additional views help when a single pair leaves questions open.

| Review | What it adds | Important limit |
| --- | --- | --- |
| [Session review](../core/sessions.py) | Checks account, host and other context when a Windows logoff lacks a session ID | A provisional match can remain ambiguous for a shared account. |
| [Activity series](../core/series.py) | Groups related observations so an analyst can examine a longer sequence | Membership does not create a direct relationship between every pair. |
| [DNS packet review](../core/packet_series.py) | Looks for sequences of paired questions and replies, including iodine-like negotiation and repeated polls | A flagged sequence adds a review finding. It cannot prove data delivery or identify an operator. |

## 4. Interpret Sufficiency and Missing Evidence together

**Sufficiency asks which investigation questions the available evidence can support.** The [question catalogue](../core/question_catalog.py) defines the requirements. The [scorer](../core/answerability.py) gives a met requirement full credit, a partial one half and a missing one zero. It applies weights within and across questions. Mandatory requirements determine the support label. Optional ones can affect the score.

**Missing Evidence asks where visibility is limited.** It checks [available fields](../core/visibility.py), [recording coverage](../core/coverage.py) and [missing context](../core/missing_context.py). A missing source, a parser limitation and a gap inside a recording call for different follow-up actions.

For example, one RussellMitchell run had **93.7/100 Sufficiency** with 10 supported and 3 partially supported questions. It also had **28 gaps** covering 5 sources not supplied, 2 parser limitations and 21 internal recording gaps. A question can have enough evidence to answer it while another part of the timeline remains unobserved. The index is neither a percentage of captured traffic nor a measure of correlation accuracy.

## 5. Review, report and validate

Before exporting findings, record the investigation and run, filters, supporting event references, time assumptions and unresolved alternatives. Separate what a source recorded from what the links suggest. Check whether the run reached a relationship limit before interpreting an absent link.

For speed, NetCause reuses matching saved runs when the inputs and stored results pass its checks. [Per-file indexes](../core/field_index.py) and [cached analysis](../core/perf.py) reduce repeat work. RC27 queues large default Missing Evidence builds on the same database when at least 200,000 events still need scanning. An indexed report and a first scan measure different workloads.

[Incident evaluation](../core/incidents.py) checks predictions against reference labels after matching. Precision asks how many proposed matches were correct. Recall asks how many reference matches were recovered. Incident completeness asks whether all required activity was recovered for an incident. These measures have different denominators.

In the [RC27 comparison with RC26](validation-rc27.md), 22 of 23 evaluated incidents were complete across four cases. Harrison remained at 6 of 7 because an additional lookup lacked independent evidence tying it to the scanner. The result describes those evaluated cases. It does not establish accuracy on a new dataset.
