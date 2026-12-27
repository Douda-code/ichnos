# Ichnos master plan

## 1. Purpose and scope

DECISION: Ichnos aims to answer “What happened on my device?” for non-experts by collecting local evidence and explaining what the records support.

DECISION: Ichnos is an evidence-led investigation assistant. It is not an antivirus or a full endpoint detection and response (EDR) product. It does not continuously prevent threats, and it must never conclude that a device is safe or that an event is malicious on its own. Its answer should describe recorded facts, their limits, and useful next steps. “Insufficient evidence” is a valid outcome.

VERIFIED (code: `src/ichnos/collectors/`, `src/ichnos/playbooks/detection.py`): the current implementation reads selected Sysmon and Defender event-log records, stores and queries them, correlates Defender detections with process events, and renders deterministic reports. It does not yet inspect arbitrary files, browser history, live state, or take response actions.

## 2. Principles

- DECISION: every finding and factual claim must cite the event IDs that support it.
- DECISION: every answer must state what could not be seen. Coverage and collection limits are part of the result.
- DECISION: rules produce findings; optional AI may summarize or propose hypotheses but never verifies them. Deterministic code checks its claims against evidence IDs.
- DECISION: local-first operation; nothing leaves the device unless the user explicitly approves that specific send.
- DECISION: use least privilege. Keep any privileged collector small and separate from analysis.
- DECISION: treat all collected fields and tool output as untrusted input, including paths, command lines, URLs, and event messages.
- DECISION: keep rules deterministic, small, testable, and traceable to evidence.
- DECISION: state uncertainty plainly. “Insufficient evidence” and “unknown coverage” are valid results.

## 3. Architecture

### Built

- VERIFIED (code: `src/ichnos/schema/event.py`): `Event` is a frozen dataclass with a timezone-aware UTC timestamp requirement.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`): `SQLiteStore` stores event records in SQLite and provides insert, duplicate-suppression, lookup, and time-window retrieval methods. SQL parameters are bound rather than interpolated.
- VERIFIED (code: `src/ichnos/query/api.py`): `Query` provides time-window and process-event retrieval, process ancestry/tree queries, process matching for Defender detections, and detection-chain correlation with caveats.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): the Sysmon collector parses IDs 1, 3, 11, 12, 13, 15, 22, and 255.
- VERIFIED (code: `src/ichnos/collectors/defender.py`): the Defender collector parses IDs 1116, 1117, and 5007.
- VERIFIED (code: `src/ichnos/ingest.py`): `ingest_sysmon` and `ingest_defender` report inserted, duplicate, unsupported, and malformed event counts.
- VERIFIED (code: `src/ichnos/playbooks/detection.py`): the deterministic detection playbook creates a timeline, groups repeated network activity, adds caveats, and supports one report per Defender `detection_id`. `render_report` sanitizes display strings with `_clean`.

### Kernel and pluggable roles

DECISION: organize Ichnos as a **deterministic local investigation kernel** surrounded by replaceable, permission-gated modules rather than one monolithic script or AI agent:

- **Ichnos Kernel:** `SQLiteStore` (append-only, SHA-256 hash-chained events & audit log) + `Query` + `Coverage` + `Structured Evidence Graph` + `Policy/Audit Gate` + `Command/Control Interface`.
- **Data Fetchers:** Recorded Windows event-log collectors, retroactive disk/browser artifact parsers, offline bundle importers, and live `L1` state snapshots. All fetchers emit normalized, provenance-tagged records without interpreting them.
- **Investigators:** Deterministic rules/playbooks (`L0`) plus optional bounded AI agents (offline/local or explicitly consented cloud models) that query the kernel's Structured Evidence Graph through `L0`–`L2` tools and have every claim checked against cited event IDs.
- **Third-Party Tool Adapters:** Narrow, Ichnos-owned wrappers (`L1`/`L2`) for external tools (`Wireshark`/`tshark`, `Nmap`, file metadata extractors, YARA) with named-target scoping, timeouts, output caps, untrusted-text sanitization, and external-CLI isolation so third-party licenses and failures stay outside the core.
- **Live Detector & Lockdown Responder:** An opt-in continuous watcher (`Protective Mode`) plus reversible, user-approved `L3` containment actions with rollback manifests.

### Planned layers

- TODO (author): **Facts layer** — turn source records into small, typed statements with provenance, without adding interpretation.
- TODO (author): **Rules/findings engine** — evaluate facts and coverage into evidence-backed findings, not verdicts.
- TODO (author): **Tool registry** — describe each tool's target, permission, cost, and effects; route all investigation calls through policy checks.
- TODO (author): **Coverage service** — report sensor-health events, active configuration identity, and the oldest available record for each collection run.
- TODO (author): **Planner** — begin with fixed playbooks; consider optional AI planning only after a deterministic baseline is measured.
- TODO (author): **Responder** — last phase, off by default, with per-action approval and reversible actions where possible.

DECISION: Query is the only door into evidence for analysis, rules, and planning. The current playbook uses `Query`, but Python callers can still access `SQLiteStore` directly; enforce this boundary when adding the service/tool architecture.

### Data flow

```text
Sysmon / Defender logs
        -> collectors and XML parsers
        -> ingest reports
        -> SQLiteStore (local event records)
        -> Query (read-only evidence access)
        -> facts + coverage
        -> deterministic rules / playbooks
        -> findings with event IDs, strength, and caveats
        -> report renderer
        -> optional AI summary or proposed follow-up (later; checked by deterministic code)
```

## 4. Evidence sources

| Source | Class | Status | Notes |
| --- | --- | --- | --- |
| Sysmon Operational log | Recorded | Built | VERIFIED (code: `src/ichnos/collectors/sysmon.py`): selected IDs 1, 3, 11, 12, 13, 15, 22, and 255 are parsed. VERIFIED (data): Sysmon logs only events selected by its active config; missing records do not prove an action did not happen. |
| Microsoft Defender Operational log | Recorded | Built | VERIFIED (code: `src/ichnos/collectors/defender.py`): IDs 1116, 1117, and 5007 are parsed. |
| Security/System log-clear records (1102/104), Sysmon service state (ID 4), process termination (ID 5), PowerShell events | Recorded | Next | TODO (author): define the exact event channels, audit settings, and field mappings. These sources are not currently parsed. |
| Browser download history | Leftover artifacts | Next (moved) | TODO (author): choose supported browsers and retention/consent behavior. A history record may add URL context that event logs lack. |
| Prefetch, Amcache, startup entries, services, scheduled tasks | Leftover artifacts | Partial | VERIFIED (code: `src/ichnos/live.py`, `src/ichnos/collectors/services.py`, `src/ichnos/collectors/scheduled_tasks.py`): startup entries (`startup_items`), Windows services, and scheduled tasks are collected read-only. Prefetch and Amcache remain unbuilt. |
| Live processes and network connections with PID | Live snapshots | Built (L1) | VERIFIED (pkg: `psutil` 7.2.2, `BSD-3-Clause`; code: `src/ichnos/live.py`): wrapped behind Ichnos-owned L1 tools (`live_processes`, `live_connections`). Point-in-time only and does not replace retained event evidence. |
| Live startup items | Live snapshots | Later | TODO (author): define how this differs from persistence artifacts collected from disk/registry. |

### Investigation method: system first, browser last

DECISION: follow what crossed from the browser into the system, then widen. Open the browser's own data only for questions the system evidence cannot answer.

Anchors (starting points): a file (path/hash), a process (GUID), a Defender detection, a network destination, or a registry/startup item.

| Question | Evidence sources | Status | Known blind spots |
| --- | --- | --- | --- |
| A. What arrived? File written, its hash, location, origin (download tag, Defender record). | Sysmon file/stream events; Defender record; future Zone.Identifier scan | Partial | VERIFIED (data): Sysmon file/stream events appear only when a config rule matches. VERIFIED (data): files that never completed have no tag (quarantined EICAR download). UNVERIFIED: a download tag can be removed. |
| B. What ran? Process, parent, command line, still running or ended. | Sysmon process-create events; future process-termination events and live snapshot | Partial | Process creates are parsed; terminate events and a live “still running” view are not built. |
| C. What did it connect to / what is it listening on? Ports, destinations, timing. | Sysmon ID 3 (config-dependent); Security 5156 (connection allowed) and 5154 (application allowed to listen); future live connection list | Partial | VERIFIED (doc: https://learn.microsoft.com/fr-fr/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd772749(v=ws.10)): 5156 and 5154 come from the Filtering Platform Connection audit setting, which is not configured by default and has high event volume. VERIFIED (doc, secondary: https://system32.eventsentry.com/security/event/5156): 5156 carries process ID, application path as a device path, addresses and ports, not hostnames. VERIFIED (data): observed Sysmon network events show addresses only, and the stock config did not log browser connections. Message content is not visible (encrypted); only metadata (who, when, how often). UNVERIFIED: any source of per-connection byte volume. |
| D. What changed? Files, registry persistence, services, scheduled tasks, Defender settings. | Sysmon file/registry and Defender setting events; future service/task collectors | Partial | Files, registry and Defender settings are parsed; services, tasks and deletions are not. |
| E. What is in memory? Injected or hidden code. | Future targeted memory analysis | Later | Lab-first; see tool policy. |
| F. Inside the browser (history, pages, extensions). | Optional browser-history parser plugins | Later | Needed only for facts system evidence never records (the page that led to a download, credential-phishing page with no file, installed extension). UNVERIFIED: Chromium family (Edge, Chrome, Brave, Opera, Vivaldi) shares one history format; Firefox differs. History can be cleared. VERIFIED (data): browser network attribution is by program name and time, not exact process instance. |

DECISION: given an anchor, pivots return its relations: same process, parent and children, same file or hash, same program in a time window, same Defender detection ID, and same destination. Findings rules walk A to E in order and record every step checked, including empty results, with applicable coverage (“checked X, found nothing, source was recording” vs. “could not check”).

DECISION: use browser-agnostic provenance ranking: (1) download tag on the file, (2) Defender detection record, (3) browser-history plugins, (4) network metadata by process. Disagreement between sources is itself evidence (for example, a download tag with no history entry may mean history was cleared).

VERIFIED (doc, secondary: https://en.wikipedia.org/wiki/Server_Name_Indication): TLS server name indication is unencrypted in the original design; Encrypted Client Hello hides it, and Chromium 117 enabled it by default but it needs keys in DNS. Sources disagree on real-world coverage (UNVERIFIED). DECISION: do not build on packet capture; it carries a heavy privacy burden. DECISION: rule out an Ichnos kernel driver, TLS-intercepting proxy and browser extensions because they add attack surface or break trust.

### Protective mode, live detector, and lockdown

DECISION: design now, build later. Distinguish investigation (on demand, anchored) from protection (continuous: the same rules evaluate new events as they arrive and show the user what changed).

- DECISION: notify and explain by default; do not block or change anything automatically. State-changing actions stay at L3: off by default, approved per action (or explicitly armed policy), and reversible where possible.
- DECISION: every notice names its evidence IDs, strength, benign alternatives and coverage in plain language. No verdict words; retain the forbidden-word guard test.
- DECISION: control noise with a baseline list of routine activity that records sources, rate limits and grouping. VERIFIED (data): a burst of about 45 Defender setting-change events in one second, a browser resetting its own autostart value, and VM tools spawning a console were observed.
- DECISION: protective mode (`ichnos watch`) is opt-in, has a visible on/off state and resource budget, shows what it watches, and has a stop-everything control. It needs the always-on collector, so the privileged part stays small and separate.
- Candidate triggers (UNVERIFIED usefulness until lab-tested): a new executable in Downloads; a new autostart entry, service or scheduled task; a new listening port; a program from a user-writable folder connecting out; a Defender setting change for a detected threat; log clearing or Sysmon service stop; a changed Sysmon config hash.
- DECISION (Lockdown mechanism — feasible natively on Windows without a kernel driver): support explicit, reversible `L3` containment primitives using built-in OS controls:
  1. **Network lockdown:** reversible Windows Defender Firewall / WFP block rules (`New-NetFirewallRule` / `netsh advfirewall`) either per-executable or host-wide (blocking outbound/inbound traffic while preserving local console/loopback control).
  2. **Process containment:** suspend or terminate a named PID.
  3. **Artifact & persistence containment:** move a named binary to an access-restricted quarantine store (recording original path and SHA-256) and disable/back up a named Run key, scheduled task, or service.
  Every lockdown action writes a **rollback manifest** first and exposes `ichnos lockdown revert` ("stop everything / restore") to undo changes cleanly.
- DECISION: protective mode and lockdown inherit the consent model, privacy rules and self-integrity checks in sections 7 to 9. If integrity checks fail, say “evidence integrity unknown” rather than reassuring the user.
- DECISION: protective mode is not antivirus and never claims the device is safe.

### Additional evidence sources

| Source | Class | Status | Notes |
| --- | --- | --- | --- |
| Zone.Identifier download tag scan | Leftover artifacts | Next | Browser-agnostic read of files in the user's Downloads folder. Partial: stream events can be collected when configured, but there is no folder scan. Scope and consent are TODO (author). A tag may not exist for an incomplete download; removal is UNVERIFIED. |
| Security 5156 / 5154 Filtering Platform events | Recorded | Built (opt-in) | VERIFIED (code: `src/ichnos/collectors/wfp.py`, `src/ichnos/collectors/registry.py`): opt-in `filtering_platform` source parses 5156/5154 device paths, PIDs, addresses, ports, and protocols, discloses high-volume impact, checks `Filtering Platform Connection` audit policy, and provides prior-policy capture/restore helpers. |
| Live snapshot (processes, connections with owning PID, listeners, startup entries) | Live snapshots | Built (L1) | VERIFIED (code: `src/ichnos/live.py`, `src/ichnos/tools/registry.py`): opt-in L1 tools (`granted_level >= 1` or `ichnos snapshot --allow-live`) return bounded, UTC-timestamped results and identify unavailable fields/sources. |
| Browser history parser plugin | Leftover artifacts | Later | Optional and question-driven; history may be cleared. Chromium-family shared format is UNVERIFIED; Firefox may need a distinct adapter. |

### Open questions

- TODO (author): which anchors must the MVP support?
- TODO (author): should protective mode default to off or notify-only?
- TODO (author): what notification thresholds and grouping limits are acceptable?
- TODO (author): do live snapshots count as L1, and does download-tag scanning count as L1 or L2?
- TODO (author): what may be scanned on shared machines, and whose data may be included?

- VERIFIED (data): browser DNS lookups did not appear as Sysmon ID 22 events in the lab. Secondary source notes are recorded in [references.md](references.md).
- VERIFIED (data): Sysmon logs are circular in the lab, so evidence expires as the log wraps.
- VERIFIED (data): `DestinationHostname` in observed Sysmon network events was a reverse lookup of the destination address, not necessarily the name the program requested.
- VERIFIED (data): a short-lived network event may have `Image` equal to `<unknown process>`; treat this as missing identity.

## 5. Findings engine (next to build)

### Finding shape

TODO (author): implement a finding record with these fields:

- `rule_id`
- `claim` — plain-language statement
- `evidence` — supporting event IDs
- `strength` — `weak` or `strong`
- `benign_alternatives` — plausible non-concerning explanations
- `required_coverage` — sources that needed to be recording for this rule
- `coverage_status` — `covered`, `partial`, or `unknown`
- `needed_followup` — extra evidence or a tool that could help; proposed only, not executed

### Facts, rules, and outcomes

- TODO (author): have the facts layer express statements such as “file F was downloaded from URL U by process P at time T,” with event IDs and any uncertainty attached.
- DECISION: rules are small, deterministic pure functions over `Query` results and facts. They return findings, never verdicts.
- VERIFIED (code: `tests/test_playbook.py`): a forbidden-word guard checks selected report summaries, lineage, and timeline output. Extend it to new finding/report surfaces; the current guard does not check caveats.
- DECISION: a rule may report “nothing found” only when its required coverage is `covered` for the relevant window. With partial or unknown coverage, report `unknown` or “insufficient evidence.”
- DECISION: allowed outcomes are “nothing found” with coverage stated, “indicators present,” “antivirus detection present,” and “insufficient evidence.” Never say “safe.”

### Baseline and initial rules

- VERIFIED (data): a browser resetting its own autostart value and VM tools spawning a console were both seen in the lab. TODO (author): build a data-driven routine-activity baseline where every entry records its source and date; do not silently suppress events.
- TODO (author): implement initial rules computable from current event data: download source known; antivirus detection/action present; persistence-key writes by the installer process or its lineage near install; a Defender setting change for the detected threat (actor unknown); and sensor-health dropped-event reports.
- TODO (author): report log start/oldest available record only after collection runs record it; that information is not currently stored.
- TODO (author): retain a scenario answer key for each scripted lab scenario. Score findings against the answer keys. The deterministic playbook and rules are the BASELINE any AI-assisted approach must beat.

### Optional AI (later)

- DECISION: AI may turn findings into plain-language summaries and propose hypotheses or follow-up tools. It may read findings and event IDs, never raw XML.
- DECISION: every AI claim must cite evidence IDs and be checked by deterministic code. No evidence means no supported claim.
- TODO (author): compare rules alone with rules plus AI on the scripted scenarios. Research question: which approach answers the scenario questions more accurately and completely, with coverage limits stated?

## 6. Tool classes and deployment rules (phase two)

| Class | Purpose | Status / guardrail |
| --- | --- | --- |
| 1. Read recorded evidence | Query collected logs and artifacts | VERIFIED (code: `src/ichnos/query/api.py`): Query currently reads stored log events. |
| 2. Live inspection | Processes, current connections, startup state | TODO (author): add as opt-in read-only tools with a clear snapshot time. |
| 3. Targeted analysis | Inspect one named file or PID (hash, signature, YARA, hash lookup, memory analysis) | VERIFIED (code: `src/ichnos/targeted.py`, `src/ichnos/tools/registry.py`): `hash_file`, `signature_check`, and `yara_scan` require a named regular non-symlink file, compute SHA-256 first, bound size/time/output, and record `tool_analysis` events. Optional hash lookup and memory analysis remain planned. |
| 4. State-changing actions | Quarantine, stop a process, remove a startup entry | DECISION: last phase, off by default, approval for each action, reversible where possible. |

DECISION: every tool describes its name, target, read-only/state-changing status, expected cost, and required permission level. Scope tools to named targets; do not provide “scan everything” as a default. Treat tool output as untrusted text. Use minimal privilege and time/size limits. Record outputs as events with tool name, version, input hash, and time. Anything leaving the device is opt-in and logged. VERIFIED (doc: https://www.rfc-editor.org/rfc/rfc3227.txt): RFC 3227 recommends collecting evidence from volatile to less volatile; DECISION: apply that general ordering to Ichnos tools.

### External tool policy

DECISION: put capabilities behind Ichnos-owned interfaces; do not make external tools part of the core architecture. Reassess redistribution and license terms before shipping any dependency.

| Tool | Possible use | Plan | License / note |
| --- | --- | --- | --- |
| psutil | Live processes and connections | DECISION: adopt behind a narrow tool interface | VERIFIED (pkg: `psutil` 7.2.2): `BSD-3-Clause` license; TODO (author): verify distribution notice requirements before packaging. |
| YARA | Named-file scans | Later | TODO (author): check the engine, bindings, and ruleset licenses before use. |
| osquery | Reference for live-inspection tables | Reference only; do not ship | UNVERIFIED: license from memory; verify if the decision changes. |
| Velociraptor | Reference for Windows artifacts | Reference only; not a dependency | UNVERIFIED: license from memory; verify if the decision changes. |
| Sleuth Kit | Disk analysis | Deferred | TODO (author): evaluate scope and license before considering integration. |
| Volatility 3 | Analyze VM memory snapshots from the host | Lab-only; do not embed in a closed product without review | VERIFIED (doc: https://volatilityfoundation.org/license/, https://github.com/volatilityfoundation/volatility3): the VSL requires source publication for covered additions made available to others and explicitly includes software designed to execute Volatility and parse its results, such as a wrapper. DECISION: keep use to offline lab analysis unless distribution terms are resolved. This is not legal advice. TODO (author): ask a lawyer if commercial distribution is considered. |
| Wireshark / `tshark` | Read-only offline `.pcap`/`.pcapng` flow/DNS/TLS metadata extraction (L2, opt-in) | Invoke external CLI behind adapter if user-installed; no silent continuous packet capture | GPL-2.0; never link or bundle GPL libraries into core. Keep capture opt-in and bounded per privacy rule in section 4. |
| Nmap | Opt-in local or user-named port/service verification (L1/L2) | Invoke external CLI with `-oX -` XML output only on explicit target | Nmap Public Source License (NPSL); never bundle without license review and never run unprompted network scans. |
| File metadata extractors (PE / PDF / Office / Exif) | Inspect embedded binary/document metadata for one named file (L2) | Prefer pure-Python / permissive parsers first; optional external CLI (e.g. ExifTool) behind adapter | Check per-library/CLI license (`ExifTool` Artistic/GPL) before bundling; hash target first and sanitize all strings. |
| Offline agent / triage bundle | Exportable read-only fetcher or `.evtx`/artifact folder import (`ichnos collect-offline`) | Built-in Ichnos workflow for air-gapped or clean-boot analysis | Runs without network access; retains source host/time provenance and verifies hash chain on import. |

## 7. Control and consent model (design now, build later)

| Level | Capability | State |
| --- | --- | --- |
| L0 | Read recorded evidence | TODO (author): choose whether this is the default. |
| L1 | Live inspection | TODO (author): require explicit opt-in; decide whether it can ever be default. |
| L2 | Targeted analysis of named items | TODO (author): decide whether approval is per session or per use. |
| L3 | State-changing actions | DECISION: off by default; require approval for each action and explain the effect first. |

- DECISION: require explicit user opt-in for L1 and L2 tools; require separate approval for each L3 action. TODO (author): decide whether L0 or L1 is the default and whether a higher-level opt-in can persist.
- DECISION: users can see what Ichnos can do, change permissions, and revoke them.
- TODO (author): define folder scope and which accounts' data may be read on shared devices.
- TODO (author): maintain a user-readable, tamper-evident audit log of tool calls, files touched, and any data sent elsewhere.
- DECISION: each request for more control explains what the tool will do and why in plain language. Provide a visible “stop everything” control.
- VERIFIED (data): reading the Sysmon log required elevation in the lab. DECISION: keep any privileged collector small and separate from unprivileged analysis.
- TODO (author): decide how consent appears and how shared-device, multi-user, and L2 consent work.

### Command and control interface

DECISION: expose all kernel capabilities through a unified CLI (and optional interactive shell or loopback-only local UI later) so users can ask questions, activate watchers/tools, and inspect results consistently:

- **Fetch & Offline Ingest:** `ichnos collect` (live host) and `ichnos collect-offline <bundle_dir>` (air-gapped/exported artifacts).
- **Investigate & Ask:** `ichnos investigate [--days N] [--timeline]`, `ichnos ask "<question>"`, and `ichnos shell` (interactive prompt over `Query`, Evidence Graph, and optional AI).
- **Live Snapshots & Tools:** `ichnos snapshot --allow-live`, `ichnos tool <name> ...`, `ichnos tools`, and `ichnos audit`.
- **Live Detector & Lockdown:** `ichnos watch start|stop|status` (notify-only Protective Mode) and `ichnos lockdown enable|status|revert` (explicitly confirmed, reversible `L3` containment).
- **Optional Local UI (later):** Loopback-only (`127.0.0.1`, zero external listening ports) web/desktop frontend calling the same kernel API.

## 8. Privacy

- VERIFIED (data): a download URL query string contained a token in a lab record.
- DECISION: treat command lines, paths, usernames, browser history, and process activity as potentially sensitive because they can reveal personal information or credentials.
- DECISION: data stays on the device by default. Collect only what a selected investigation needs and define retention windows.
- IMPLEMENTED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/collectors/defender.py`): parsed Zone.Identifier URLs and Defender source URLs have query strings and fragments stripped. Raw XML retains the original. The current renderer does not print raw XML.
- DECISION: future AI or external services must never receive raw events.
- PLANNED: encryption at rest and restrictive store-file permissions.
- DECISION: nothing leaves the device without explicit per-send consent and redaction first. If cloud AI is ever offered, show the exact material to be sent, omit raw events, and log the send. No telemetry by default.
- TODO (author): support user export and deletion, including raw evidence and backups.
- UNVERIFIED: legal duties such as GDPR applicability. TODO (author): get qualified advice before distribution.
- TODO (author): define extra safeguards for shared/family devices, children's data, and browser history.

## 9. Protecting Ichnos itself

Threats include changes to Ichnos code, rules, baseline lists, the database, Sysmon config, installer, update channel, or launched tools that hide activity or make reports false.

- PLANNED: add an event hash chain and optionally anchor its latest hash outside the device.
- PLANNED: verify Ichnos files and active Sysmon config at startup and on each run; store verification results. On mismatch, report “evidence integrity unknown” rather than presenting confident findings.
- PLANNED: signed releases and updates, signed rules/baselines, pinned and audited dependencies, a software bill of materials, and reproducible builds later.
- PLANNED: separate a small privileged collector from unprivileged analysis; use a dedicated low-privilege service account, restrictive file permissions, and no listening network ports.
- PLANNED: sandbox external tools and enforce time/size limits. IMPLEMENTED (code: `src/ichnos/playbooks/detection.py`): report display text passes through `_clean`; this helper normalizes control characters and caps text, but it is not a general-purpose sanitizer for arbitrary external tool output.
- PLANNED: make Ichnos's own action log tamper-evident (see section 7).
- DECISION: software running on the device it investigates cannot fully protect itself from an attacker with kernel or firmware control. On-device checks can be defeated by that attacker; mitigations can improve detection but cannot make it impossible.
- UNVERIFIED: verify from outside the running OS using clean boot media or offline disk analysis. TODO (author): evaluate this later as a separate workflow.

## 10. Roadmap

### Phase 1 — Evidence and deterministic report (done)

VERIFIED (code: `src/ichnos/`): schema, store, query, Sysmon and Defender collectors, ingestion, and detection reports exist. VERIFIED (data): two lab scenarios are recorded in `notes.md`.

Done when: scenario answer keys identify which questions are answered, partly answered, or missing, with supporting event IDs; the deterministic report works on the lab records.

### Phase 1.5 — Findings and coverage (done)

Build findings/rules; browser-history collector (moved to Phase 2, optional plugin); Security/System log-clear collectors and Sysmon ID 4; psutil live snapshot; coverage service (oldest record, config hash, sensor gaps); config-hash recording; event hash chain; tamper scenario; and more scenarios (persistence, script run, account change).

Done when: each initial rule passes tests against scenario answer keys, coverage limits are visible, and a lab tamper scenario is detected or reported as integrity unknown.

### Phase 1.5 — System-level first, in this order

1. Download-tag scan: read Zone.Identifier for files in the user's Downloads folder; browser-agnostic; scope and consent follow section 7. Done when: a read-only scan reports matching paths, tag fields and coverage without opening file contents, with explicit scope/consent tests.
2. Process terminate (Sysmon ID 5) and Sysmon service state (ID 4). Done when: both parse into events with tested timestamps, identities and XML fixtures.
3. Security/System log-clear events (1102, 104). Done when: both channels are collected and parsed, and missing audit coverage is shown.
4. Live snapshot with psutil: processes, connections with owning PID, listeners, startup entries. Done when: an opt-in, timestamped snapshot returns bounded results and identifies unavailable fields.
5. Services and scheduled tasks. Done when: read-only collectors enumerate them and tests cover permission failures and empty results.
6. Filtering Platform Connection auditing (5156, 5154) as a second network source; installer would enable the audit policy. Done when: the opt-in policy and its high-volume impact are disclosed, records parse, and uninstall restores the prior policy.
7. Pivots and the findings engine. Done when: each A–E investigation step records evidence, empty results and applicable coverage and passes scenario answer keys.
8. Coverage service, hash chain, tamper scenario, and more scenarios. Done when: collection health/config/oldest-record data is reported, tampering is detected or integrity is marked unknown, and scenarios have answer keys.

Browser history parsers: moved to Phase 2, as optional plugins, Chromium family first (family-wide format remains UNVERIFIED).

### Phase 2 — Forensic depth, evidence graph & enrichment (next, before AI)

Strengthen deterministic telemetry, retroactive artifacts, entity resolution, and behavioral rules so Ichnos answers investigations completely *without* AI—and gives optional Phase 3 AI a verified Structured Evidence Graph instead of raw, sparse logs. See [forensic-gap-analysis.md](forensic-gap-analysis.md).

#### Phase 2A — Deeper native telemetry & coverage truth

1. Expand `src/ichnos/collectors/sysmon.py` to parse IDs `8` (`CreateRemoteThread`), `10` (`ProcessAccess`), `16` (`ConfigStateChanged`), `19–21` (`WmiEvent`), `23`/`26` (`FileDelete`), and `25` (`ProcessTampering`).
2. Add PowerShell Operational ID `4104` (Script Block Logging) and opt-in/audit-aware Security & System collectors (`4624`/`4625` logons, `4688` process creation fallback, `4697`/`7045` service install, `4698` scheduled task creation, `4720`/`4732` account/admin-group changes).
3. Record true oldest available `.evtx` record (`/rd:false /c:1`) and active Sysmon rule-coverage summary (not just config hash) per collection run; extend `coverage.py` to report `windows_wfp`, `windows_services`, `scheduled_tasks`, `powershell`, and `targeted_analysis` explicitly.

#### Phase 2B — Retroactive execution, browser artifacts & external tool adapters

1. Add optional Chromium-family browser-history plugin (locked-file-safe read-only copy of `History` + `-wal`/`-shm`, joining `downloads`, `downloads_url_chains`, and `visits`/`urls`).
2. Add read-only retroactive artifacts that survive log wrap or missing Sysmon: Prefetch (`*.pf`), LNK/JumpLists, WMI `root\subscription`, BITS jobs, and Shimcache/Amcache triage.
3. Add **offline triage bundle import** (`ichnos collect-offline`) to ingest exported `.evtx`, `.pcap`, browser, and artifact folders from air-gapped or clean-boot systems with source provenance intact.
4. Extend `src/ichnos/targeted.py` and external tool adapters (`L1`/`L2`): lightweight pure-Python PE & document/file metadata inspection, optional L2 hash lookup (explicit per-send consent + audit log), opt-in offline Wireshark/`tshark` `.pcap` metadata reader, and opt-in scoped `Nmap` port/service verification.

#### Phase 2C — Structured evidence graph, deduplication & behavioral rules

1. Add SQLite indexes (`source`, `image`, `file_hash`, `pid`, `user`) and `events_for_user` / `events_for_pid_near` pivots.
2. Deduplicate repeated telemetry (e.g., 32/64-bit duplicate registry events, Defender 5007 bursts) before counting while retaining all provenance IDs.
3. Upgrade `src/ichnos/findings/facts.py` into a typed Structured Evidence Graph (`FileEntity`, `ProcessEntity`, `NetworkEndpointEntity`, `AccountEntity`, `PersistenceEntity`) resolving entities across Sysmon, Defender, Zone.Identifier, browser history, Prefetch/Amcache, and `tool_analysis`.
4. Expand `src/ichnos/findings/baseline.py` with a data-driven signed-OS/publisher noise baseline, and add deterministic behavioral rules for LOLBins/encoded scripts, unsigned/downloaded executables in user-writable folders, injection/tampering/LSASS access, new service/task/WMI persistence, and account/logon anomalies, validated against new scenario answer keys.

Done when: every Phase 2A–2C capability is tested against scripted scenarios (with and without Sysmon), `L0`–`L2` tools enforce scope/permission/audit checks, and the deterministic engine answers A–E steps over the Structured Evidence Graph without AI.

### Phase 3 — Optional AI, live detector, lockdown, interface, and shipping

Run optional model-agnostic AI summarization and bounded investigator agents strictly over Phase 2C's Structured Evidence Graph and findings (never raw XML), verified deterministically by cited event IDs and benchmarked against Phase 2 scenario answer keys. Build:

1. **Command & Control Interface:** Unified `ichnos ask`, interactive `ichnos shell`, `ichnos tool` runner, and optional `127.0.0.1`-only local UI over the kernel API.
2. **Live Detector (`ichnos watch`):** Always-on, low-privilege Protective Mode watcher running deterministic baseline + behavioral rules incrementally in notify-only mode with rate limits and burst grouping.
3. **Reversible Lockdown (`ichnos lockdown` / `L3`):** Opt-in, explicitly confirmed containment primitives (Windows Firewall/WFP isolation rules, process suspend/terminate, file quarantine, service/task/Run-key disable) backed by pre-action rollback manifests and `ichnos lockdown revert`.
4. **Hardening & Shipping:** Database encryption at rest, native `EvtQuery` API log reading (eliminating `wevtutil` codepage loss), signed releases, and installer/uninstaller checks.

Done when: AI-assisted vs. deterministic baseline scores are measured on scenario answer keys, watch/lockdown activation and rollback pass end-to-end tests, and local privacy/integrity/installer checks pass.

## 11. Risks and open questions

- VERIFIED (data): circular logs expire; config-dependent logging and queue drops leave coverage gaps. TODO (author): record oldest available event and config hash for every collection run.
- VERIFIED (data): browser lookups may not appear as Sysmon DNS events; destination hostnames can be reverse lookups, and program/time joins are weaker than process-instance attribution.
- UNEXPLAINED: why the observed Sysmon clock offsets occurred; snapshot revert is only a guess.
- UNEXPLAINED: why the observed Sysmon rule-group combination did not log a `curl.exe` network event.
- UNEXPLAINED: a Sysmon config query reported image loading disabled while drop reports listed ImageLoad; “media is write protected” errors preceded several queue drops.
- UNVERIFIED: network events once appeared about 16 seconds later in `TimeCreated` than `UtcTime`; the later large clock-offset observations prompted a log-time fallback, but the old small-offset timing observation has not been independently explained.
- UNEXPLAINED: why Defender's quarantine action followed the allow-setting event by about 35 seconds in one run, and why the threat name varied between runs for the same URL.
- UNVERIFIED: whether the per-threat Defender setting uses the same action codes as severity-level settings; whether an allow setting stops later Defender reports for that threat.
- UNVERIFIED: `SQLiteStore.add_new` uses `INSERT OR IGNORE`, which may count a non-duplicate constraint failure as a duplicate; review behavior before relying on duplicate totals.
- TODO (author): decide defaults for L0/L1, consent display, L2 approval frequency, account and folder scope, retention, export/deletion, and shared-device privacy.
- TODO (author): verify third-party licenses and obtain legal advice where distribution choices depend on interpretation.

## Documentation update record

Files changed: `docs/plan.md`, `docs/references.md`, `docs/status.md`.

### Built vs. remaining gaps (synced with code)

- IMPLEMENTED: Zone.Identifier download-tag scan (`src/ichnos/collectors/download_tags.py`, `scan_download_tags`), Sysmon IDs 4 & 5 (`src/ichnos/collectors/sysmon.py`), Security/System log-clear collectors 1102 & 104 (`src/ichnos/collectors/winlog.py`), services & scheduled tasks collectors (`src/ichnos/collectors/services.py`, `src/ichnos/collectors/scheduled_tasks.py`), opt-in Security 5156/5154 Filtering Platform collector (`src/ichnos/collectors/wfp.py`), extended query/tool pivots (`events_for_file`, `events_for_program`, `events_for_destination`), coverage service with config-hash drift & collection-run tracking (`src/ichnos/coverage.py`, `src/ichnos/ingest.py`), deterministic findings engine (A–D rules + Step E disclosure + integrity check), baseline, scenario answer-key evaluation (`src/ichnos/findings/scenarios.py`, `docs/scenarios/`), SHA-256 event & audit hash chains + tamper scenario (`src/ichnos/integrity.py`, `tests/test_integrity_tamper.py`), L0/L1/L2 tool registry + audit log (`src/ichnos/tools/`, `src/ichnos/targeted.py`), and opt-in `psutil` + startup live snapshot (`src/ichnos/live.py`, `ichnos snapshot`).
- REMAINING (Phase 2A–2C + Phase 3): Phase 2A (Sysmon IDs 8/10/16/19–21/23/25/26, PowerShell 4104, Security/System 4624/4625/4688/4697/7045/4698/4720/4732, true oldest `.evtx` log tracking), Phase 2B (Chromium history plugin, Prefetch/LNK/WMI/BITS/Shimcache/Amcache, `collect-offline`, PE/metadata extraction, optional hash lookup, opt-in `tshark`/`nmap` adapters), Phase 2C (SQLite indexes, deduplication/burst collapsing, Structured Evidence Graph in `facts.py`, expanded baseline, behavioral LOLBin/injection/persistence/auth rules), and Phase 3 (interactive `ask`/`shell` + optional local UI, optional AI investigators over Evidence Graph, `watch` live detector, reversible `L3` `lockdown`, DB encryption, native `EvtQuery`, installer). See [forensic-gap-analysis.md](forensic-gap-analysis.md).
- VERIFIED (code: `src/ichnos/playbooks/detection.py`): browser network reporting groups by program filename and time, and states that it does not attribute a connection to an exact process instance or reveal the queried name.
- Browser-history parsers remain in Phase 2 as optional plugins, in line with the system-first decision.
