# Threat model

## Assets, attackers, and threats

- Privileged agent: attacker wants to gain or abuse local control of the collector. Mitigation: least privilege, keep the privileged collector tiny and separate. (Collector needs admin to read the Sysmon log.)
- Log tampering: attacker alters local evidence or database contents. Mitigation: IMPLEMENTED event and audit SHA-256 hash chains with verification and HMAC checkpoints; these detect changes against trusted chain state but do not protect the database or local keys from an attacker with file access.
- Prompt injection via log content: attacker injects malicious text into file names, command lines, or URLs. The current Phase 3 foundation has no configured/live model. Its future provider boundary receives only a fixed-size context of redacted finding claims, typed fact labels/relations, source coverage summaries and provenance event IDs; raw XML, command lines and paths are excluded. Model/provider/tool text is untrusted. AI tool plans are limited to named L0 read-only tools through the existing policy-gated/audited runner, with a three-step budget and bounded results. Citation verification rejects malformed, unsupported, out-of-context or database-missing event IDs and returns insufficient evidence. This verifies references, not the truth of conclusions.
- Secrets inside telemetry: attacker hides tokens or credentials in URLs or command lines. Mitigation: parsed event-15/Defender URLs strip query strings; selected text fields and retained XML are bounded, but raw XML remains unredacted local evidence and must NEVER be sent to an LLM or external service.
- Message-template substitution: attacker-controlled data alters rendered event text. Mitigation: parse XML only (IMPLEMENTED).
- Unusual or lookalike characters in file names: attacker confuses records with visually similar names. Mitigation: handle encoding losses carefully; see `notes.md` for known limitations.
- SQL injection from attacker-controlled data: attacker supplies malicious SQL in a command line or path. Mitigation: parameterized queries only (IMPLEMENTED; covered by a test).
- XML parsing: attacker sends a malicious XML payload. Mitigation: stdlib `ElementTree` is not hardened against entity-expansion attacks; input is a local Windows log so risk is low; PLANNED: `defusedxml`.
- Privacy: local-first storage and analysis; risk of exposing personal data in cloud-hosted LLM flows. Mitigation: planned encryption of the store, redaction before cloud LLM calls, explicit consent.
- Supply chain: attacker could compromise dependencies or release artifacts. Mitigation: pin and audit dependencies, signed releases. PLANNED.
- Update channel: attacker modifies software updates. Mitigation: signed updates. PLANNED.
- Privileged attacker can disable or evade Sysmon or swap its config: attacker suppresses evidence or changes the expected rule set. Mitigation: store config identity, a best-effort rule-group/mode summary, known event-ID mappings, actual observations and sensor health separately. PARTLY implemented; the summary cannot reconstruct filters or prove an event class was emitted, and an attacker with local control may tamper with host/database state.

## Threat summary

- Primary risk: the collector sees privileged Windows log data and writes it to a local database.
- Design goal: keep evidence local, preserve raw XML, and ensure later analysis cites the exact event IDs that support every conclusion.

## Phase 3 AI boundary

- VERIFIED (code: `src/ichnos/ai.py`, `src/ichnos/cli.py`): the default provider is unavailable and has no network implementation; `ichnos ask` requires `--allow-ai`, and even then reports that the provider is unavailable/unconfigured. No provider data collection occurs.
- VERIFIED (code): only explicitly redacted finding claims, typed fact categories/relations, compact source coverage counts/statuses, and event IDs enter bounded context. Entity keys and raw event fields are excluded; context is capped at 12,000 serialized characters, with omitted-item counts.
- VERIFIED (code): the AI tool planner's allowlist is restricted to `coverage`, `investigate_window`, and `events_in_window`; attempts, results and refusals are audited, input validation remains in the existing tool runner, plans are capped at three steps, and oversized result payloads are omitted.
- LIMITATION: citation verification proves that references exist in-context and in the local database, not that prose claims are true. This foundation must not determine malicious intent or device safety. Provider integration, user-consent UX, scenario answer-quality benchmarks, and any network/state-changing operation remain deferred.

## Coverage, integrity, and reporting (round 2)

- VERIFIED (data): the Sysmon event log is circular in the lab and was configured with a 64 MB cap; evidence expires as the log wraps. VERIFIED (data): event inclusion depends on the Sysmon config, and the driver can drop events under queue pressure. “No event” can mean no rule matched or evidence expired; it does not establish that the action did not occur.
- IMPLEMENTED (code: `src/ichnos/ingest.py`, `src/ichnos/coverage.py`, `src/ichnos/store/sqlite_store.py`): collection runs persist the oldest retained record per supported channel when queryable, explicit unknown/empty/query-error states, policy checks, selected-event bounds/limits, and Sysmon rule-group mappings in the collection-run hash chain. Retention query failure and policy/configuration uncertainty keep coverage partial or unknown; stored event bounds are not substituted for channel retention.
- IMPLEMENTED (code: `src/ichnos/collectors/sysmon.py`): when `UtcTime` and log `TimeCreated` differ by more than 30 seconds, use log time for `Event.timestamp` and retain both clock values plus skew details. VERIFIED (data): large clock offsets were observed in DNS and network events; their cause remains UNEXPLAINED.
- IMPLEMENTED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/collectors/defender.py`): event IDs include host, record ID, and sanitized log time. VERIFIED (data): event record counters repeated after snapshot reverts.
- VERIFIED (doc: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102): Security event 1102 records that the audit log was cleared and includes the account fields.
- VERIFIED (doc: https://car.mitre.org/analytics/CAR-2016-04-002/): the System log clear event is ID 104; the analysis also describes stopping the Event Log service and deleting `.evtx` files as ways to remove logs. Absence of a clear event is not proof no clearing occurred.
- VERIFIED (doc: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): Sysmon event ID 4 reports service state changes (start/stop).
- IMPLEMENTED (code: `src/ichnos/collectors/winlog.py`, `sysmon.py`): Windows log-clear IDs 1102/104 and Sysmon ID 4 are parsed. EventRecordID gap detection remains unimplemented; a gap alone needs careful interpretation.
- VERIFIED (data): a Defender 5007 setting change has no user or process in the parsed event and is not by itself proof of tampering; the same allow action can be benign or hostile depending on context.
- VERIFIED (data): Chromium browser lookups may not appear as Sysmon ID 22 events. VERIFIED (data): network activity may be attributed only by program name and time, and a short-lived event may have `Image` `<unknown process>`.
- IMPLEMENTED (code: `src/ichnos/playbooks/detection.py`): report strings pass through `_clean`, which replaces control characters, collapses whitespace, and caps text at 300 characters (or a lower field-specific cap). Timeline entries do not print raw XML. The tests include a forbidden-word guard.
- IMPLEMENTED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/collectors/defender.py`, `src/ichnos/collectors/winlog.py`, `src/ichnos/collectors/windows_telemetry.py`, `src/ichnos/collectors/wfp.py`): raw XML is retained locally up to 65,536 characters per event and can contain sensitive values; truncation is marked. Parsed URLs strip query/fragment where supported; reports omit raw XML.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/store/sqlite_store.py`): evidence is unavailable to Ichnos when a collector does not read it; local database access can permit edits. Hash chains are implemented, but do not prevent privileged local rewriting; encryption at rest is not implemented.
