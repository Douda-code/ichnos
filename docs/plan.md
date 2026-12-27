# Ichnos master plan

## 1. Purpose and scope

DECISION: Ichnos aims to answer “What happened on my device?” for non-experts by collecting local evidence and explaining what the records support.

DECISION: Ichnos is an evidence-led investigation assistant. It is not an antivirus or a full endpoint detection and response (EDR) product. It does not continuously prevent threats, and it must never conclude that a device is safe or that an event is malicious on its own. Its answer should describe recorded facts, their limits, and useful next steps. “Insufficient evidence” is a valid outcome.

VERIFIED (code: `src/ichnos/`, `docs/status.md`): the implementation collects selected Sysmon, Defender, Windows log-clear and opt-in WFP records; also scans Zone.Identifier metadata, enumerates services/tasks, captures opt-in live snapshots, and performs named-file hash/signature/YARA analysis. It stores and queries evidence, runs deterministic findings/reports, and audits permission-gated tools. `ichnos run` is the primary on-demand investigation interface. The existing AI boundary remains separate and deferred from protocol execution; continuous monitoring and state-changing response remain unimplemented.

## 2. Principles

- DECISION: every finding and factual claim must cite the event IDs that support it.
- DECISION: every answer must state what could not be seen. Coverage and collection limits are part of the result.
- DECISION: deterministic rules and protocols are the primary investigation path. The existing optional AI boundary is deferred from protocol execution; any future AI may summarize or propose hypotheses but never verifies them. Deterministic code checks claims against evidence IDs.
- DECISION: local-first operation; nothing leaves the device unless the user explicitly approves that specific send.
- DECISION: use least privilege. Keep any privileged collector small and separate from analysis.
- DECISION: treat all collected fields and tool output as untrusted input, including paths, command lines, URLs, and event messages.
- DECISION: keep rules deterministic, small, testable, and traceable to evidence.
- DECISION: state uncertainty plainly. “Insufficient evidence” and “unknown coverage” are valid results.

## 3. Architecture

### Built

- VERIFIED (code: `src/ichnos/schema/`, `store/`, `query/`): UTC event schema, SQLite storage, integrity verification and bounded query pivots are implemented.
- VERIFIED (code: `src/ichnos/collectors/`): selected Sysmon IDs `1–5,8,10–16,19–23,25,26,255`; Defender `1116,1117,5007`; Windows log-clear `1102/104`; PowerShell 4104; Security `4624/4625/4688/4697/4698/4720/4732`; System 7045; and opt-in WFP `5156/5154` collectors exist. Collection remains dependent on host policy/configuration and retained logs.
- VERIFIED (code: `src/ichnos/ingest.py`, `coverage.py`, `store/sqlite_store.py`): per-source collection results persist bounded retention-query metadata, actual observed record/time bounds, known Sysmon rule-group mappings and policy state in the collection-run hash chain. Retention or policy query failures remain explicitly unknown; config identity does not prove configured event coverage.
- VERIFIED (code: `src/ichnos/findings/`, `playbooks/`): deterministic findings, coverage caveats, sanitized reports, provenance/date-backed baseline entries, typed evidence relations, burst grouping and scenario scoring are implemented. `facts.py` emits conservative file/process/endpoint/account/persistence relations; it does not perform broad identity resolution.
- VERIFIED (code: `src/ichnos/protocol.py`, `cli.py`): `ichnos run [--hours N]` (default 1 hour; collection included) provides a dependency-ordered, checkpointed deterministic check over existing bounded collectors, integrity/coverage gates, baseline/grouping, findings, and evidence-selected subprotocols. `ichnos protocol list` remains optional for debugging. Local state comparison rejects incompatible source/configuration/coverage/host/database/window scopes. The check does not call AI, external adapters or state-changing tools.
- VERIFIED (code: `src/ichnos/live.py`, `targeted.py`, `tools/`, `cli.py`): opt-in live snapshots, bounded named-file analysis, L0–L3 policy descriptions, audit records and associated CLI commands exist. L3 response actions are planned/refused, not implemented.

### Kernel and pluggable roles

DECISION: organize Ichnos as a **deterministic local investigation kernel** surrounded by replaceable, permission-gated modules rather than one monolithic script or AI agent:

- **Ichnos Kernel:** `SQLiteStore` (append-only, SHA-256 hash-chained events & audit log) + `Query` + `Coverage` + `Structured Evidence Graph` + `Policy/Audit Gate` + `Command/Control Interface`.
- **Data Fetchers:** Recorded Windows event-log collectors, retroactive disk/browser artifact parsers, offline bundle importers, and live `L1` state snapshots. All fetchers emit normalized, provenance-tagged records without interpreting them.
- **Investigators:** Deterministic rules/playbooks (`L0`) composed by `ichnos run`. Optional bounded AI agents remain a separate, deferred interface; protocols do not call them.
- **Third-Party Tool Adapters:** Narrow, Ichnos-owned wrappers (`L1`/`L2`) for external tools (`Wireshark`/`tshark`, `Nmap`, file metadata extractors, YARA) with named-target scoping, timeouts, output caps, untrusted-text sanitization, and external-CLI isolation so third-party licenses and failures stay outside the core.
- **Live Detector & Lockdown Responder:** An opt-in continuous watcher (`Protective Mode`) plus reversible, user-approved `L3` containment actions with rollback manifests.

### Remaining layers

- PARTIAL (Phase 2C): typed cross-source facts and exact burst grouping retain contributing event IDs and state uncertainty. Broad entity resolution across source-specific identifiers remains unimplemented.
- PARTIAL (Phase 2C): source/file/process/PID/user query pivots are implemented; the `(user, timestamp)` and `(pid, timestamp)` indexes are supported by synthetic profiling. Other index candidates were not added. Representative-host profiling and more provenance-aware pivot behavior remain.
- REMAINING: representative-host validation of Windows channel, audit-policy, retention-query and Sysmon rule-summary behavior; source configuration and permissions can still make coverage unknown or partial.
- PARTIAL: offline artifacts are supported through checksummed bundle v1, copied Chromium download imports, bounded PE/OOXML metadata, and Prefetch header validation only. Remaining formats and richer metadata are listed by evidence gap in [planphase2.md](planphase2.md).
- PLANNED: optional AI only after deterministic scenario baselines; L3 responder last, disabled by default and reversible where possible.

DECISION: Query is the only door into evidence for analysis, rules, and planning. The current playbook uses `Query`, but Python callers can still access `SQLiteStore` directly; enforce this boundary when adding the service/tool architecture.

### Data flow

```text
Sysmon / Defender / Windows Security-System / PowerShell logs
        -> collectors and XML parsers
        -> ingest reports
        -> SQLiteStore (local event records)
        -> Query (read-only evidence access)
        -> facts + coverage
        -> deterministic rules / playbooks
        -> checkpointed regular protocol (local evidence citations and cautious state comparison)
        -> findings with event IDs, strength, and caveats
        -> report renderer
        -> optional AI summary (separate, deferred; not called by protocols)
```

## 4. Evidence sources

| Source | Class | Status | Notes |
| --- | --- | --- | --- |
| Sysmon Operational log | Recorded | Built | VERIFIED (code: `src/ichnos/collectors/sysmon.py`): selected IDs 1, 3, 11, 12, 13, 15, 22, and 255 are parsed. VERIFIED (data): Sysmon logs only events selected by its active config; missing records do not prove an action did not happen. |
| Microsoft Defender Operational log | Recorded | Built | VERIFIED (code: `src/ichnos/collectors/defender.py`): IDs 1116, 1117, and 5007 are parsed. |
| Security/System event logs | Recorded | Built (selected) | VERIFIED (code: `src/ichnos/collectors/winlog.py`, `windows_telemetry.py`): log clears 1102/104, Security 4624/4625/4688/4697/4698/4720/4732, System 7045, and Sysmon service/process state 4/5 are parsed. Security audit policy and channel access are read-only checked and disclosed. |
| PowerShell Operational | Recorded | Built (selected) | VERIFIED (code: `src/ichnos/collectors/windows_telemetry.py`): 4104 script-block text and process/payload metadata are bounded; Script Block Logging policy and channel retention may be unknown or disabled. |
| Browser download history | Leftover artifacts | Built (partial, offline only) | `collect-offline` verifies the copied bundle and reads fixture-tested Chromium download rows and redirect chains. URL credentials/query/fragment, visit URLs, page titles, and full destination paths are excluded. Visits and other-browser compatibility are not implemented or validated; history can be cleared. |
| Startup entries, services, scheduled tasks; Prefetch and Amcache | Live snapshots / leftover artifacts | Partial | VERIFIED (code: `src/ichnos/live.py`, `collectors/services.py`, `collectors/scheduled_tasks.py`): current entries are enumerated read-only. `disk_artifacts.parse_prefetch_header` validates supported raw, uncompressed header fields only; it does not parse run times or file-body structures. LNK/Jump Lists, native WMI/BITS, Shimcache and Amcache remain unsupported. |
| Copied evidence bundle | Offline artifacts | Built (v1) | `ichnos bundle create|verify` records host, collection time, source mtimes, parser versions, file inventory and SHA-256 checksums; import verifies inventory and hashes before reading. Checksums detect corruption, not a maliciously replaced manifest or source authenticity. |
| Live processes and network connections with PID | Live snapshots | Built (L1) | VERIFIED (pkg: `psutil` 7.2.2, `BSD-3-Clause`; code: `src/ichnos/live.py`): wrapped behind Ichnos-owned L1 tools (`live_processes`, `live_connections`). Point-in-time only and does not replace retained event evidence. |
| Live startup items | Live snapshots | Built (L1) | Current Run/RunOnce and Startup-folder entries are read in an opt-in bounded snapshot; distinct from historical persistence-change telemetry. |

### Investigation method: system first, browser last

DECISION: follow what crossed from the browser into the system, then widen. Open the browser's own data only for questions the system evidence cannot answer.

Anchors (starting points): a file (path/hash), a process (GUID), a Defender detection, a network destination, or a registry/startup item.

| Question | Evidence sources | Status | Known blind spots |
| --- | --- | --- | --- |
| A. What arrived? File written, its hash, location, origin (download tag, Defender record). | Sysmon file/stream events; Defender record; Zone.Identifier scan | Partial | VERIFIED (code: `src/ichnos/collectors/download_tags.py`): bounded Zone.Identifier scanning exists. Sysmon file/stream events remain config-dependent; incomplete downloads may not leave a tag. |
| B. What ran? Process, parent, command line, still running or ended. | Sysmon process-create/termination; Security 4688 fallback; PowerShell 4104; live snapshot | Partial | Sysmon and fallback/process-script events are selected and policy-dependent; snapshots are point-in-time and do not replace retained history. |
| C. What did it connect to / what is it listening on? Ports, destinations, timing. | Sysmon ID 3; opt-in Security 5156/5154; live connection snapshot | Partial | VERIFIED (doc: https://learn.microsoft.com/fr-fr/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd772749(v=ws.10)): 5156 and 5154 come from the Filtering Platform Connection audit setting, which is not configured by default and has high event volume. VERIFIED (doc, secondary: https://system32.eventsentry.com/security/event/5156): 5156 carries process ID, application path as a device path, addresses and ports, not hostnames. VERIFIED (data): observed Sysmon network events show addresses only, and the stock config did not log browser connections. Message content is not visible (encrypted); only metadata (who, when, how often). UNVERIFIED: any source of per-connection byte volume. |
| D. What changed? Files, registry persistence, services, scheduled tasks, Defender settings. | Sysmon file/registry/delete; Security 4697/4698; System 7045; Defender settings; service/task snapshots | Partial | Event-based service/task records supplement snapshots; audit policy, source retention and permissions remain limiting. |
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
| Zone.Identifier download tag scan | Leftover artifacts | Built (L1) | VERIFIED (code: `src/ichnos/collectors/download_tags.py`): bounded scanning of eligible files is implemented. A tag may be absent for incomplete downloads or removed; current scope is configuration-bounded. |
| Security 5156 / 5154 Filtering Platform events | Recorded | Built (opt-in) | VERIFIED (code: `src/ichnos/collectors/wfp.py`, `src/ichnos/collectors/registry.py`): opt-in `filtering_platform` source parses 5156/5154 device paths, PIDs, addresses, ports, and protocols, discloses high-volume impact, checks `Filtering Platform Connection` audit policy, and provides prior-policy capture/restore helpers. |
| Live snapshot (processes, connections with owning PID, listeners, startup entries) | Live snapshots | Built (L1) | VERIFIED (code: `src/ichnos/live.py`, `src/ichnos/tools/registry.py`): opt-in L1 tools (`granted_level >= 1` or `ichnos snapshot --allow-live`) return bounded, UTC-timestamped results and identify unavailable fields/sources. |
| Browser history beyond copied Chromium downloads | Leftover artifacts | Partial / future | Copied Chromium downloads and redirect chains are implemented offline. Visits, phishing-page context and other-browser schemas remain proposals; history may be cleared. See [planphase2.md](planphase2.md). |

### Open questions

- TODO (author): which anchors must the MVP support?
- TODO (author): should protective mode default to off or notify-only?
- TODO (author): what notification thresholds and grouping limits are acceptable?
- IMPLEMENTED: live snapshots and Zone.Identifier scans are registered as opt-in L1 tools; see `src/ichnos/tools/registry.py`.
- TODO (author): what may be scanned on shared machines, and whose data may be included?

- VERIFIED (data): browser DNS lookups did not appear as Sysmon ID 22 events in the lab. Secondary source notes are recorded in [references.md](references.md).
- VERIFIED (data): Sysmon logs are circular in the lab, so evidence expires as the log wraps.
- VERIFIED (data): `DestinationHostname` in observed Sysmon network events was a reverse lookup of the destination address, not necessarily the name the program requested.
- VERIFIED (data): a short-lived network event may have `Image` equal to `<unknown process>`; treat this as missing identity.

## 5. Findings engine (implemented baseline; extend in Phase 2)

### Finding shape and behavior

VERIFIED (code: `src/ichnos/findings/models.py`, `engine.py`, `rules.py`, `render.py`): findings include rule identity, claim, evidence IDs, strength, benign alternatives, required-source coverage and follow-up context. The engine records checks, caveats and coverage; absence is not reported as a positive conclusion when required coverage is partial or unknown.

### Current rules and remaining work

VERIFIED: current deterministic rules check Defender detections/actions, download provenance, Defender setting changes, persistence writes, log clears, recorder gaps, process/network activity, system changes (including selected Security/System service/task events), targeted-analysis results, PowerShell 4104 script-block records and selected account changes. A local Defender setting-change burst is context only, not a benign verdict. Scenario keys include explicit negative expectations and four optional Sysmon/history combinations are fixture-scored. See [status.md](status.md) and [phase2c-query-profile.md](phase2c-query-profile.md).

REMAINING: broaden scenario diversity and baseline evidence; add LOLBin/encoded-script classification, unsigned or newly downloaded executables in user-writable locations, injection/credential access, and authentication/account anomaly detections only after their required telemetry and criteria are defined. The new PowerShell/account rules report source records without classifying content or treating every change as anomalous. The forbidden-text guard covers selected report surfaces only.

### Optional AI (later)

DECISION: AI may summarize bounded findings or propose follow-up, never receive raw XML, and every factual claim must cite event IDs checked by deterministic code. Compare AI-assisted results with deterministic scenario scores only after more scenario keys and evidence relations exist.

## 6. Tool classes and deployment rules (phase two)

| Class | Purpose | Status / guardrail |
| --- | --- | --- |
| 1. Read recorded evidence | Query collected logs and artifacts | VERIFIED (code: `src/ichnos/query/api.py`): Query currently reads stored log events. |
| 2. Live inspection | Processes, current connections, startup state | VERIFIED (code: `src/ichnos/live.py`, `tools/registry.py`): implemented as opt-in bounded L1 snapshots with timestamps and unavailable-source reporting. |
| 3. Targeted analysis | Inspect one named file or PID (hash, signature, YARA, hash lookup, memory analysis) | VERIFIED (code: `src/ichnos/targeted.py`, `src/ichnos/tools/registry.py`): `hash_file`, `signature_check`, and `yara_scan` require a named regular non-symlink file, compute SHA-256 first, bound size/time/output, and record `tool_analysis` events. Optional hash lookup and memory analysis remain planned. |
| 4. State-changing actions | Quarantine, stop a process, remove a startup entry | DECISION: last phase, off by default, approval for each action, reversible where possible. |

DECISION: every tool describes its name, target, read-only/state-changing status, expected cost, and required permission level. Scope tools to named targets; do not provide “scan everything” as a default. Treat tool output as untrusted text. Use minimal privilege and time/size limits. Record outputs as events with tool name, version, input hash, and time. Anything leaving the device is opt-in and logged. VERIFIED (doc: https://www.rfc-editor.org/rfc/rfc3227.txt): RFC 3227 recommends collecting evidence from volatile to less volatile; DECISION: apply that general ordering to Ichnos tools.

### External tool policy

DECISION: put capabilities behind Ichnos-owned interfaces; do not make external tools part of the core architecture. Reassess redistribution and license terms before shipping any dependency.

| Tool | Possible use | Plan | License / note |
| --- | --- | --- | --- |
| psutil | Live processes and connections | DECISION: adopt behind a narrow tool interface | VERIFIED (pkg: `psutil` 7.2.2): `BSD-3-Clause` license; TODO (author): verify distribution notice requirements before packaging. |
| YARA | Named-file scans | Implemented as optional L2 `yara_scan` when the engine and rules are available | VERIFIED (code: `src/ichnos/targeted.py`, `src/ichnos/tools/registry.py`): named-file scan is bounded and audited. TODO (author): check engine, bindings and ruleset licenses before packaging. |
| osquery | Reference for live-inspection tables | Reference only; do not ship | UNVERIFIED: license from memory; verify if the decision changes. |
| Velociraptor | Reference for Windows artifacts | Reference only; not a dependency | UNVERIFIED: license from memory; verify if the decision changes. |
| Sleuth Kit | Disk analysis | Deferred | TODO (author): evaluate scope and license before considering integration. |
| Volatility 3 | Analyze VM memory snapshots from the host | Lab-only; do not embed in a closed product without review | VERIFIED (doc: https://volatilityfoundation.org/license/, https://github.com/volatilityfoundation/volatility3): the VSL requires source publication for covered additions made available to others and explicitly includes software designed to execute Volatility and parse its results, such as a wrapper. DECISION: keep use to offline lab analysis unless distribution terms are resolved. This is not legal advice. TODO (author): ask a lawyer if commercial distribution is considered. |
| Wireshark / `tshark` | Read-only offline `.pcap`/`.pcapng` flow/DNS/TLS metadata extraction (L2, opt-in) | Invoke external CLI behind adapter if user-installed; no silent continuous packet capture | GPL-2.0; never link or bundle GPL libraries into core. Keep capture opt-in and bounded per privacy rule in section 4. |
| Nmap | Opt-in local or user-named port/service verification (L1/L2) | Invoke external CLI with `-oX -` XML output only on explicit target | Nmap Public Source License (NPSL); never bundle without license review and never run unprompted network scans. |
| File metadata extractors (PE / Office) | Inspect embedded binary/document metadata for one named file (L2) | Implemented local `file_metadata` tool for bounded PE headers and OOXML core/app properties; document author values are reduced to presence flags. PDF, Exif, entropy, imports and signatures are not part of this tool. | Uses Python standard-library parsers only; named-file scope, size bounds and tool audit apply. |
| Optional external hash lookup | Query a named file's hash using an external reputation service | Deferred; no network lookup is implemented or performed. | Requires explicit per-call network consent, named-target scope, output bounds, audit, provider terms/privacy and license review before implementation. |
| Offline agent / triage bundle | Read-only copied artifact import (`ichnos collect-offline`) | Built partial foundation for checksummed bundles and selected Chromium download evidence; no EVTX import. | No network access. Source host, collection time and mtimes are recorded; manifest checksums establish integrity against accidental corruption, not authenticity. |

## 7. Control and consent model (design now, build later)

| Level | Capability | State |
| --- | --- | --- |
| L0 | Read recorded evidence | Implemented for registered read-only queries; default-policy UX remains to be finalized. |
| L1 | Live inspection | Implemented as explicit opt-in read-only tools. |
| L2 | Targeted analysis of named items | Implemented for bounded hash/signature/YARA tools under configured permission; broader approval UX remains open. |
| L3 | State-changing actions | DECISION: off by default; require approval for each action and explain the effect first. |

- DECISION: require explicit user opt-in for L1 and L2 tools; require separate approval for each L3 action. The current runner enforces configured permission levels; default/consent persistence UX remains an open product decision.
- DECISION: users can see what Ichnos can do, change permissions, and revoke them.
- TODO (author): define folder scope and which accounts' data may be read on shared devices.
- IMPLEMENTED (code: `src/ichnos/tools/audit.py`, `src/ichnos/integrity.py`): tool-call attempts are audited and hash-chained. Broader audit coverage for future file effects and external sends remains required.
- DECISION: each request for more control explains what the tool will do and why in plain language. Provide a visible “stop everything” control.
- VERIFIED (data): reading the Sysmon log required elevation in the lab. DECISION: keep any privileged collector small and separate from unprivileged analysis.
- TODO (author): decide how consent appears and how shared-device, multi-user, and L2 consent work.

### Command and control interface

DECISION: expose all kernel capabilities through a unified CLI (and optional interactive shell or loopback-only local UI later) so users can ask questions, activate watchers/tools, and inspect results consistently:

- **Fetch & Offline Ingest:** `ichnos collect` (live host) and `ichnos collect-offline <bundle_dir>` (air-gapped/exported artifacts).
- **Investigate & Ask:** `ichnos run [--hours N]` (collection included), optional `ichnos protocol list`, `ichnos investigate [--days N] [--timeline]`, and the separate opt-in `ichnos ask "<question>"` boundary.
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

- IMPLEMENTED (code: `src/ichnos/integrity.py`, `src/ichnos/store/sqlite_store.py`): event and audit records use hash chains and can be checked; an HMAC checkpoint supports independent verification. Local hash chains do not prevent an attacker with database/key access from rewriting evidence.
- PLANNED: verify Ichnos files and active Sysmon config at startup and on each run; store verification results. On mismatch, report “evidence integrity unknown” rather than presenting confident findings.
- PLANNED: signed releases and updates, signed rules/baselines, pinned and audited dependencies, a software bill of materials, and reproducible builds later.
- PLANNED: separate a small privileged collector from unprivileged analysis; use a dedicated low-privilege service account, restrictive file permissions, and no listening network ports.
- PLANNED: sandbox external tools and enforce time/size limits. IMPLEMENTED (code: `src/ichnos/playbooks/detection.py`): report display text passes through `_clean`; this helper normalizes control characters and caps text, but it is not a general-purpose sanitizer for arbitrary external tool output.
- IMPLEMENTED (code: `src/ichnos/tools/audit.py`, `src/ichnos/integrity.py`): tool-call audit records are append-only through the public API and hash-chained; protect keys and checkpoint copies against local attackers.
- DECISION: software running on the device it investigates cannot fully protect itself from an attacker with kernel or firmware control. On-device checks can be defeated by that attacker; mitigations can improve detection but cannot make it impossible.
- UNVERIFIED: verify from outside the running OS using clean boot media or offline disk analysis. TODO (author): evaluate this later as a separate workflow.

## 10. Roadmap

The current implementation snapshot and latest local validation are recorded in [status.md](status.md). This sequence is forward-looking; proposed capabilities are not implementation claims.

### Phase 1 — Evidence and deterministic reports (complete)

Store/query selected event evidence, correlate Defender detections, render deterministic reports, and retain known coverage limitations.

### Phase 1.5 — Findings, coverage, tools and integrity (implemented foundation)

Current code includes source-run/recording-interval coverage, oldest-retained channel queries, explicit unknown bounds, Sysmon config identity and mapped rule-group summaries, deterministic findings and scenario scoring, Zone.Identifier scanning, services/tasks, opt-in live and targeted tools, permission/audit gates, event/audit/collection-run hash chains and HMAC checkpoints. Latest validation is recorded in `status.md`.

### Phase 2A — Telemetry and coverage foundation (implemented)

1. Sysmon IDs 2 and 14 have bounded field mappings and fixtures; unsupported-ID reporting remains in place.
2. Added bounded PowerShell 4104 and selected Security/System event sources; these read channel/audit-policy state without changing policy and surface missing or unknown coverage.
3. Persist oldest-retained event-log record metadata, event observation bounds/counts, event-limit state and Sysmon rule-group mappings separately from config identity. A config hash is never treated as event coverage.
4. Registered each source, used its coverage in system-change findings, and fixture-tested policy/retention gaps. Host-specific policy, permissions and log wrap remain explicit limitations.

### Phase 2B — Historical and offline context (implemented partial foundation)

Implemented: Ichnos offline bundle v1 copies source files without overwriting them and verifies a manifest digest, inventory, per-file size and SHA-256 before import. The read-only importer parses copied Chromium `History` downloads and URL chains into provenance-tagged events, with URL secrets and visits excluded; coverage and a deterministic historical-download finding are registered and fixture-scored. The L2 `file_metadata` tool extracts bounded PE headers and OOXML metadata locally. A fixture-tested Prefetch module validates selected raw header versions only.

Remaining: browser visits and Firefox/Edge/other Chromium-family compatibility; full Prefetch parsing; LNK/Jump Lists, WMI subscriptions, BITS, Shimcache/Amcache; EVTX and `.pcap` import; PDF/Exif metadata; optional external hash lookup pending explicit-consent design and provider privacy/license review. Browser databases with unsupported schemas, corruption, or inconsistent WAL sidecars are rejected. No live/privileged collection or network lookup is implemented.

### Phase 2C — Deterministic pivots and behavior (implemented foundation; further validation remains)

Implemented: synthetic profile evidence and supported user/PID indexes; exact source/user/PID pivots plus source-filtered file/process/program/destination pivots; process-GUID precedence and conservative PID collision handling; typed file/process/endpoint/account/persistence relations with event provenance and explicit uncertainty; exact semantic burst grouping that retains event IDs; source-coverage-aware PowerShell 4104 and account-change rules; baseline provenance/dates/benign alternatives plus non-suppressing burst context; scenario negative assertions and fixture measurements with and without Sysmon and copied Chromium history.

Remaining: representative-host query profiling and broader scenario fixtures; validated cross-source identity mapping beyond normalized GUIDs; carefully evidenced rules for encoded scripts, account/login anomalies, and file trust or injection behaviors. The local lab/context baseline must not be treated as a general Windows noise model.

### Phase 3 — Optional AI and response surface

**Implemented foundation:** `src/ichnos/ai.py` provides provider-neutral interfaces and a disabled default with no network path; `ichnos ask` requires `--allow-ai` and clearly reports that no provider is configured. Its fixed 12,000-character context contains only redacted finding claims, typed fact labels/relations, source coverage counts/statuses and provenance event IDs. The bounded read-only tool-plan executor permits only named L0 tools through the existing policy validator/audit runner (three steps, 8,192-character result limit). Citation verification requires every strict `[event:<id>]` citation to exist in both the sent context and local database; malformed or unsupported citations produce an explicit insufficient-evidence result. A deterministic in-process provider supports tests only.

**Still deferred:** configured/live providers and their privacy/legal review, scenario-benchmarked answer quality, broader ask/shell/UI, notify-only watch, any state-changing response, encryption, native `EvtQuery`, signed packaging and installer validation. No AI component decides malicious intent or device safety. Each later capability requires separate consent, threat review and end-to-end validation.

Done when: each phase's new source or capability has representative fixtures, required-coverage behavior, scenario answer keys, permission/audit coverage where applicable, and evidence-backed documentation.

### Phase 4 — Deterministic regular protocol (implemented foundation)

Implemented: the on-demand `ichnos run` flow composes existing bounded collection, pre/post collection integrity gates, coverage, normalization, baseline annotations, deterministic findings, internal evidence-triggered routes and conservative local snapshot comparison. Human output is concise; schema-v2 JSON retains detailed findings/checks and coverage. Dispatch does not invoke AI, external tools/providers or state-changing actions. Representative Windows-host validation, additional fixture-backed scenarios, snapshot protection and scheduling remain future work. See [protocols.md](protocols.md) for stage semantics and [scenarios.md](scenarios.md) for fixture criteria.

## 11. Risks and open questions

- VERIFIED (data/code): circular logs expire and config-dependent logging/queue drops leave coverage gaps. The collector now queries the actual oldest retained record and records mapped Sysmon rule groups when available; query failures and unknown mappings are reported, and observed events remain distinct from configured rule coverage.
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

Documentation scope: `docs/status.md` records implementation, this file is the master schedule, and `docs/forensic-gap-analysis.md` records code-grounded gaps and proposals.

### Built vs. remaining gaps (synced with code)

- IMPLEMENTED: Zone.Identifier download-tag scan (`src/ichnos/collectors/download_tags.py`, `scan_download_tags`), Sysmon IDs 4 & 5 (`src/ichnos/collectors/sysmon.py`), Security/System log-clear collectors 1102 & 104 (`src/ichnos/collectors/winlog.py`), services & scheduled tasks collectors (`src/ichnos/collectors/services.py`, `src/ichnos/collectors/scheduled_tasks.py`), opt-in Security 5156/5154 Filtering Platform collector (`src/ichnos/collectors/wfp.py`), source/file/process/PID/user query pivots, coverage-aware deterministic findings (including account/PowerShell source records), provenance-preserving typed evidence facts and burst groups (`src/ichnos/findings/facts.py`), provenance-backed baseline and scenario answer-key evaluation (`src/ichnos/findings/`, `docs/scenarios/`), SHA-256 event & audit hash chains + tamper scenario (`src/ichnos/integrity.py`, `tests/test_integrity_tamper.py`), L0/L1/L2 tool registry + audit log (`src/ichnos/tools/`, `src/ichnos/targeted.py`), and opt-in `psutil` + startup live snapshot (`src/ichnos/live.py`, `ichnos snapshot`).
- IMPLEMENTED: Phase 2A telemetry foundation and Phase 2B partial offline foundation are present; Phase 2C deterministic pivots/findings and Phase 4 regular-protocol foundation are also implemented as described in [status.md](status.md). Phase 3 has a disabled, no-network AI interface but remains separate from protocol execution; provider integration and response remain deferred. Unsupported evidence gaps and proposals are in [planphase2.md](planphase2.md) and [forensic-gap-analysis.md](forensic-gap-analysis.md).
- VERIFIED (code: `src/ichnos/playbooks/detection.py`): browser network reporting groups by program filename and time, and states that it does not attribute a connection to an exact process instance or reveal the queried name.
- Regular protocol stages, boundaries, and current versus proposed subprotocols are documented in [protocols.md](protocols.md); fixture scenarios and their evidence limits are indexed in [scenarios.md](scenarios.md).
