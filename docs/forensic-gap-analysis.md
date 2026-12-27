# Forensic gap analysis and roadmap evidence

This is a code-grounded gap assessment of the local source tree, reconciled with `docs/plan.md` and `docs/status.md`. Code support does not imply that Windows audit policy, Sysmon configuration, permissions, or retained logs provide the corresponding evidence on a host. Roadmap items below are proposals unless explicitly marked implemented.

## Current evidence baseline

- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): Sysmon IDs 1–5, 8, 10–16, 19–23, 25, 26 and 255 are mapped. IDs 2 and 14 have fixture-backed parsers; other unlisted IDs remain unsupported. Sysmon remains configuration-dependent.
- VERIFIED (code: `src/ichnos/collectors/defender.py`, `winlog.py`, `windows_telemetry.py`, `wfp.py`): Defender 1116/1117/5007, log-clear 1102/104, PowerShell 4104, Security 4624/4625/4688/4697/4698/4720/4732, System 7045, and opt-in WFP 5156/5154 are parsed. Channel access, retention, PowerShell script-block policy and Security audit policy are collected read-only and may be unknown or disabled.
- VERIFIED (code: `src/ichnos/collectors/`, `src/ichnos/live.py`, `src/ichnos/targeted.py`): Zone.Identifier scans, read-only services and scheduled-task snapshots, opt-in live process/network/startup snapshots, and named-file hash/signature/YARA analysis exist. These are not historical browser/disk artifact collectors.
- VERIFIED (code: `src/ichnos/coverage.py`, `src/ichnos/ingest.py`, `src/ichnos/store/sqlite_store.py`): collection runs persist the oldest retained record per supported event-log channel when queryable, explicit unknown/empty/error results, observed record bounds, event-limit state, policy state and Sysmon rule-group mappings. Config identity/hash, mapped event IDs and actual observations are separate evidence; unknown or filtered policy does not imply coverage.
- VERIFIED (code: `src/ichnos/findings/`): deterministic findings, coverage caveats, baseline entries and scenario scoring exist. `facts.py` only supplies a related-process helper; there is no typed cross-source graph. Indexes cover timestamp, process GUID, parent GUID, category and chain sequence, but not source/image/hash/PID/user; user and PID-near pivots are absent. Duplicate/burst collapsing is absent.
- VERIFIED (latest local test run): see `docs/status.md` for the current focused and full-suite result.

## Gaps and impact

### Event and coverage truth

- The selected Phase 2A event families are implemented, but evidence remains conditional: Security event generation depends on the associated audit subcategory, 4688 command lines depend on the inclusion policy, PowerShell 4104 depends on Script Block Logging, and channel access/retention queries may fail.
- Sysmon `-c` output provides a best-effort rule-group/mode summary and known group-to-ID mappings. It does not reconstruct filters or establish event generation; the config identity/hash is not used as a coverage proxy.
- Collection uses bounded event queries; reaching the event limit may omit older matching records. Retention-query failure, an empty channel, disabled policy, missing configuration mapping, and absent observation are reported distinctly where available.
- The newly added PowerShell Operational, Windows Security and Windows System sources are registered. Historical artifacts and other unimplemented source families remain unregistered; Sysmon remains partial because mapped rule groups do not reconstruct active filters.

### Historical artifacts and file context

- No Chromium/Firefox history, Prefetch, LNK/Jump Lists, WMI subscription, BITS, Shimcache or Amcache parser is present. These artifacts can survive event-log gaps but have distinct retention, privilege, consistency and privacy limits.
- Targeted file analysis provides hash/signature/YARA results, not PE structure/entropy/import metadata or document metadata. External hash lookup and offline bundle import are not implemented.

### Entity resolution and behavioral analysis

- Current findings use bounded query pivots and a small baseline; they do not join file, process, network, Defender, download-tag and future artifact entities in a typed graph.
- There is no event deduplication or burst grouping in the evidence/findings path. Any future collapsing should retain every provenance event ID.
- Existing rules cover several A–D checks, including persistence writes, process/network activity, source context, log-clears, recorder gaps, and selected event-based service/task creation. Gaps remain for LOLBin/encoded-script behavior, unsigned or newly downloaded user-writable executables, injection/credential access, and authentication/account anomaly detections; some require telemetry not yet collected.
- The two-entry baseline is not evidence for a broad Windows publisher/noise model. Proposed additions need documented provenance and dates and must not silently suppress events.

## Phased roadmap (proposals)

The sequence below is the single roadmap; `plan.md` is the master schedule. Proposed items are not implementation claims.

### Phase 2A — Close telemetry and coverage gaps (implemented foundation)

1. Added fixture-backed Sysmon ID 2/14 field mappings while preserving unsupported-ID reporting.
2. Added bounded PowerShell 4104 and selected Security/System sources, with channel and read-only policy checks.
3. Persisted oldest-retained channel records, config identity/hash, mapped rule groups, observed event IDs/bounds and limits as distinct metadata.
4. Registered all new coverage sources and used Security/System service/task events in the deterministic system-changes rule. Remaining host/configuration validation is explicit and no audit settings are changed.

### Phase 2B — Add bounded historical/offline context

1. Select artifacts by investigation question and privacy/permission cost: optional Chromium-family history first, then prioritized Prefetch/LNK/Jump Lists, WMI subscriptions, BITS and Shimcache/Amcache triage.
2. Add read-only/offline ingestion with provenance and integrity checks before broad adapter work; treat copied browser databases and sidecar files as potentially inconsistent and sensitive.
3. Consider lightweight PE/document metadata, offline `.pcap` metadata and optional external hash lookup only behind named-target limits, explicit network consent, output bounds, audit records, dependency/license review and scenario tests.
4. Mark browser-family compatibility, artifact availability, parser completeness and platform behavior unverified until tested against representative fixtures/hosts.

### Phase 2C — Improve deterministic pivots and findings

1. Profile actual query workloads before adding indexes; add user/PID-near pivots only where source fields and time semantics support them.
2. Introduce provenance-preserving duplicate/burst grouping and validate that counts, findings and raw event references remain explainable.
3. Extend `facts.py` toward typed file/process/endpoint/account/persistence relations with source event IDs and explicit uncertainty; reconcile conflicting or missing identities rather than guessing.
4. Expand the data-driven baseline and add rules for identified behavioral gaps, with benign alternatives, required coverage and scenario answer keys. Expand rules only after required telemetry is available.

### Phase 3 — Optional AI and response surface

Only after deterministic phases have measurable scenario coverage: evaluate optional AI summaries/investigation over bounded findings and typed facts, never raw XML; deterministically verify cited event IDs and compare with scenario answer keys. `ask`/shell/UI, notify-only continuous watch, reversible approved L3 containment, encryption, native event-log API work and signed packaging are separate proposals requiring consent, safety, privacy and end-to-end validation.

## Evidence boundaries and unresolved validation

These recommendations are engineering proposals based on the current code structure, not a claim that cited research approaches are proven for Ichnos. Windows event availability, audit policies, Sysmon configuration coverage, artifact formats, costs and browser compatibility require local validation. Do not run privileged live collection or change audit policy as part of documentation review.
