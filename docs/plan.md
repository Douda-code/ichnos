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
| Browser download history | Leftover artifacts | Next | TODO (author): choose supported browsers and retention/consent behavior. A history record may add URL context that event logs lack. |
| Prefetch, Amcache, startup entries, services, scheduled tasks | Leftover artifacts | Later | TODO (author): select artifact parsers and explain each source's coverage and limits. |
| Live processes and network connections with PID | Live snapshots | Next | DECISION: adopt `psutil` behind Ichnos-owned tools, subject to license review. A snapshot is time-sensitive and does not replace retained event evidence. |
| Live startup items | Live snapshots | Later | TODO (author): define how this differs from persistence artifacts collected from disk/registry. |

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
| 3. Targeted analysis | Inspect one named file or PID (hash, signature, YARA, hash lookup, memory analysis) | TODO (author): require a named target, hash it before analysis, record tool/version/input hash/time, and bound time and output size. |
| 4. State-changing actions | Quarantine, stop a process, remove a startup entry | DECISION: last phase, off by default, approval for each action, reversible where possible. |

DECISION: every tool describes its name, target, read-only/state-changing status, expected cost, and required permission level. Scope tools to named targets; do not provide “scan everything” as a default. Treat tool output as untrusted text. Use minimal privilege and time/size limits. Record outputs as events with tool name, version, input hash, and time. Anything leaving the device is opt-in and logged. VERIFIED (doc: https://www.rfc-editor.org/rfc/rfc3227.txt): RFC 3227 recommends collecting evidence from volatile to less volatile; DECISION: apply that general ordering to Ichnos tools.

### External tool policy

DECISION: put capabilities behind Ichnos-owned interfaces; do not make external tools part of the core architecture. Reassess redistribution and license terms before shipping any dependency.

| Tool | Possible use | Plan | License / note |
| --- | --- | --- | --- |
| psutil | Live processes and connections | DECISION: adopt behind a narrow tool interface | UNVERIFIED: license from memory; TODO (author): verify current license and distribution terms before packaging. |
| YARA | Named-file scans | Later | TODO (author): check the engine, bindings, and ruleset licenses before use. |
| osquery | Reference for live-inspection tables | Reference only; do not ship | UNVERIFIED: license from memory; verify if the decision changes. |
| Velociraptor | Reference for Windows artifacts | Reference only; not a dependency | UNVERIFIED: license from memory; verify if the decision changes. |
| Sleuth Kit | Disk analysis | Deferred | TODO (author): evaluate scope and license before considering integration. |
| Volatility 3 | Analyze VM memory snapshots from the host | Lab-only; do not embed in a closed product without review | VERIFIED (doc: https://volatilityfoundation.org/license/, https://github.com/volatilityfoundation/volatility3): the VSL requires source publication for covered additions made available to others and explicitly includes software designed to execute Volatility and parse its results, such as a wrapper. DECISION: keep use to offline lab analysis unless distribution terms are resolved. This is not legal advice. TODO (author): ask a lawyer if commercial distribution is considered. |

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

### Phase 1.5 — Findings and coverage (next)

Build findings/rules; browser-history collector; Security/System log-clear collectors and Sysmon ID 4; psutil live snapshot; coverage service (oldest record, config hash, sensor gaps); config-hash recording; event hash chain; tamper scenario; and more scenarios (persistence, script run, account change).

Done when: each initial rule passes tests against scenario answer keys, coverage limits are visible, and a lab tamper scenario is detected or reported as integrity unknown.

### Phase 2 — Tool registry and targeted analysis

Build tool registry and permission levels; add named-target hash/signature checks, YARA, optional hash lookup, and offline Volatility lab use after license review.

Done when: every tool has metadata, scope and permission checks, a user-visible audit record, and tests for its allowed and denied calls.

### Phase 3 — Actions, optional AI, installer, and shipping

Consider state-changing actions, optional AI, installer, signed distribution, and release process.

Done when: action approval/reversal, local privacy defaults, integrity checks, installer behavior, and release checks pass documented end-to-end scenarios.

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
