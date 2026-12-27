# Forensic gap analysis and roadmap evidence

This is a code-grounded gap assessment of the local source tree, reconciled with `docs/plan.md` and `docs/status.md`. Code support does not imply that Windows audit policy, Sysmon configuration, permissions, or retained logs provide the corresponding evidence on a host. Roadmap items below are proposals unless explicitly marked implemented.

For the decision-complete gap-by-gap proposal, including third-party risk, fixtures and acceptance criteria, see [planphase2.md](planphase2.md). The protocol boundary and routing model are in [protocols.md](protocols.md); the scenario index is [scenarios.md](scenarios.md).

## Current evidence baseline

- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): Sysmon IDs 1–5, 8, 10–16, 19–23, 25, 26 and 255 are mapped. IDs 2 and 14 have fixture-backed parsers; other unlisted IDs remain unsupported. Sysmon remains configuration-dependent.
- VERIFIED (code: `src/ichnos/collectors/defender.py`, `winlog.py`, `windows_telemetry.py`, `wfp.py`): Defender 1116/1117/5007, log-clear 1102/104, PowerShell 4104, Security 4624/4625/4688/4697/4698/4720/4732, System 7045, and opt-in WFP 5156/5154 are parsed. Channel access, retention, PowerShell script-block policy and Security audit policy are collected read-only and may be unknown or disabled.
- VERIFIED (code: `src/ichnos/collectors/`, `src/ichnos/live.py`, `src/ichnos/targeted.py`): Zone.Identifier scans, read-only services and scheduled-task snapshots, opt-in live process/network/startup snapshots, and named-file hash/signature/YARA analysis exist. These are not historical browser/disk artifact collectors.
- VERIFIED (code: `src/ichnos/offline_bundle.py`, `offline_ingest.py`, `chromium_history.py`): offline bundle v1 records copied-file SHA-256 hashes and provenance, verifies the inventory before import, and emits normalized Chromium download events from supported copied History databases. URL credentials/query/fragment, visit URLs, page titles and full download paths are excluded. Imported records have artifact hash/path, parser version and bundle identity.
- VERIFIED (code: `src/ichnos/file_metadata.py`, `disk_artifacts.py`): the audited L2 `file_metadata` tool parses bounded PE headers and OOXML core/app properties locally; author values are represented only as presence flags. Prefetch support validates selected raw header versions and explicitly does not parse body structures or execution times.
- VERIFIED (code: `src/ichnos/coverage.py`, `src/ichnos/ingest.py`, `src/ichnos/store/sqlite_store.py`): collection runs persist the oldest retained record per supported event-log channel when queryable, explicit unknown/empty/error results, observed record bounds, event-limit state, policy state and Sysmon rule-group mappings. Config identity/hash, mapped event IDs and actual observations are separate evidence; unknown or filtered policy does not imply coverage.
- VERIFIED (code: `src/ichnos/findings/`): deterministic findings, coverage caveats, typed evidence facts, provenance-preserving burst grouping, baseline entries and scenario scoring exist. Facts relate files, processes, endpoints, accounts and persistence objects but do not perform broad entity resolution. Query includes exact source/file/process/PID/user pivots; `(pid, timestamp)` and `(user, timestamp)` indexes were added after synthetic profile comparisons. No source or file index was added. See `docs/phase2c-query-profile.md` for measurements and limitations.
- VERIFIED (code: `src/ichnos/protocol.py`, `src/ichnos/cli.py`): `ichnos run` composes existing bounded collection, integrity and coverage checks, normalization, baseline/grouping, deterministic findings, checkpoint reporting, and internally routed downloaded-file, install/service/task, terminal/process, persistence, and browser-provenance checks. Its UTC lookback defaults to 1 hour and is capped at 8,760 hours with `--hours`. It uses no AI, live external feed, plugin adapter, or response action.
- VERIFIED (code: `src/ichnos/protocol.py`, `src/ichnos/reference_data.py`): local snapshots record source/config/coverage, routine activity counts, machine/time context, and privacy-minimized finding fingerprints. Comparisons are withheld when host/database/source/config/coverage/window scope is incompatible. A provider-neutral, bounded local advisory catalog supports reference-only triage; no live fetching or vulnerability conclusions are made. Feed loading alone is not software identity/version evidence or a match; explicit enrichment matching is proposed only after both identity/version evidence and local feed provenance exist.
- VERIFIED (latest local test run): see `docs/status.md` for the current focused and full-suite result.

## Gaps and impact

### Event and coverage truth

- The selected Phase 2A event families are implemented, but evidence remains conditional: Security event generation depends on the associated audit subcategory, 4688 command lines depend on the inclusion policy, PowerShell 4104 depends on Script Block Logging, and channel access/retention queries may fail.
- Sysmon `-c` output provides a best-effort rule-group/mode summary and known group-to-ID mappings. It does not reconstruct filters or establish event generation; the config identity/hash is not used as a coverage proxy.
- Collection uses bounded event queries; reaching the event limit may omit older matching records. Retention-query failure, an empty channel, disabled policy, missing configuration mapping, and absent observation are reported distinctly where available.
- The newly added PowerShell Operational, Windows Security, Windows System and Chromium History sources are registered. Offline Chromium imports intentionally do not claim a continuous recording interval; missing history remains unknown. Sysmon remains partial because mapped rule groups do not reconstruct active filters.

### Historical artifacts and file context

- Chromium support is limited to fixture-tested download rows and `downloads_url_chains` in copied databases labeled `browser/chromium`; visits and browser-family compatibility are not implemented or validated. Missing downloads schema, malformed DBs, and non-empty WAL without its shared-memory sidecar are rejected. Checksums do not authenticate the source or a manifest that an attacker can replace.
- Prefetch support is header-only for selected raw, uncompressed versions; it does not recover run counts/times. LNK/Jump Lists, native WMI subscriptions, BITS, Shimcache, Amcache, EVTX and packet captures remain unsupported. These formats need their own fixture-backed parsers and explicit privilege/retention/privacy boundaries.
- `file_metadata` supports bounded PE headers and OOXML properties using only the Python standard library; PDF/Exif, PE entropy/imports and richer parsing remain absent. External hash lookup is deferred: no network lookup runs or exists until an explicit-consent design and provider privacy/license review are completed.

### Entity resolution and behavioral analysis

- Typed relations now connect normalized file/process/endpoint/account/persistence evidence conservatively and retain source event IDs plus uncertainty notes. They do not resolve identities from PID alone or merge source-specific IDs without an explicit join key; Defender, downloaded files and future artifact entities are not broadly joined.
- Exact semantic bursts may be grouped in selected findings and counts. Every contributing event ID remains in the finding evidence; grouping does not delete, rewrite or deduplicate stored events.
- Existing rules cover several A–D checks, including persistence writes, process/network activity, source context, log-clears, recorder gaps, and selected event-based service/task creation. Gaps remain for LOLBin/encoded-script behavior, unsigned or newly downloaded user-writable executables, injection/credential access, and authentication/account anomaly detections; some require telemetry not yet collected.
- The two-entry baseline is not evidence for a broad Windows publisher/noise model. Proposed additions need documented provenance and dates and must not silently suppress events.

## Phased roadmap (proposals)

The sequence below is the single roadmap; `plan.md` is the master schedule. Proposed items are not implementation claims.

### Phase 2A — Close telemetry and coverage gaps (implemented foundation)

1. Added fixture-backed Sysmon ID 2/14 field mappings while preserving unsupported-ID reporting.
2. Added bounded PowerShell 4104 and selected Security/System sources, with channel and read-only policy checks.
3. Persisted oldest-retained channel records, config identity/hash, mapped rule groups, observed event IDs/bounds and limits as distinct metadata.
4. Registered all new coverage sources and used Security/System service/task events in the deterministic system-changes rule. Remaining host/configuration validation is explicit and no audit settings are changed.

### Phase 2B — Add bounded historical/offline context (partial foundation implemented)

1. The Ichnos-owned offline bundle v1 stores source host, collection time, source mtimes, parser versions, inventory, per-file hashes and a separate manifest digest; verify checks integrity/inventory without modifying bundle files. It does not provide source authenticity against a party able to replace both manifest and checksum.
2. The offline importer reads only copied Chromium downloads and redirect chains. Output omits visits, titles, query/fragment/userinfo, and full local paths; a deterministic weak finding and `chromium_history` coverage source are registered. Browser retention and absence remain unknown, not negative provenance.
3. Fixture-tested local file metadata supports bounded PE headers and OOXML properties; document authors are reduced to boolean presence flags. Prefetch parsing is explicitly header-only for recognized raw, uncompressed headers.
4. Still unsupported: browser visits and unverified browser-family formats; Prefetch bodies, LNK/Jump Lists, WMI subscriptions, BITS, Shimcache/Amcache, EVTX, packet captures, PDF/Exif, and external hash lookup. External lookup remains deferred until consent, audit, output and provider privacy/license review can be met.

### Phase 2C — Improve deterministic pivots and findings (implemented foundation)

1. Added exact source/file/process/PID/user pivots with half-open UTC windows and source filters. Synthetic profile results support composite user/PID indexes for broader windows; narrow PID-near timing gains were marginal, source-index gains modest, and file pivots retain their existing mixed-field matching semantics.
2. Added exact semantic burst grouping for selected findings/counts and tests that verify every grouped event ID remains cited.
3. Added conservative typed file/process/endpoint/account/persistence relations with provenance and explicit uncertainty; PID-only and missing process identities remain unresolved.
4. Added provenance/date-backed baseline context and coverage-aware PowerShell/account change reporting. Scenario scoring supports forbidden rule/evidence expectations and four fixture comparisons with optional Sysmon and Chromium history.

Remaining: representative Windows-host profile data, broader scenario diversity, and stronger identity resolution only when evidence fields establish it. Encoded-script, login-anomaly, file-trust and injection rules remain unsupported because useful criteria/telemetry have not been validated.

### Phase 3 — Optional AI and response surface (deferred)

The existing unavailable-provider AI foundation is separate from the regular protocol and is not called by it. Any future provider work remains deferred until deterministic phases have measurable scenario coverage; it would require bounded context, event-citation verification, and scenario answer keys. `ask`/shell/UI integration, notify-only continuous watch, reversible approved L3 containment, encryption, native event-log API work and signed packaging are separate proposals requiring consent, safety, privacy and end-to-end validation.

### Phase 4 — Deterministic protocol foundation (implemented, host validation remaining)

1. Added a named protocol registry with ordered stage dependencies, result metadata, UTC lookback defaults/limits, per-stage checkpoints, and partial-result behavior.
2. `ichnos run` uses configured bounded collectors, verifies integrity before querying, establishes coverage before normalizing and evaluating evidence, and calls the existing deterministic rules. It reuses the maintained baseline and provenance-preserving burst groups without rewriting stored evidence.
3. Added internal evidence-based subprotocol routing only for supported event categories and existing findings; no new runtime collector, plugin, AI planner, network access or response action is implied by a route.
4. Added local state snapshots with hashed host/database identities and finding fingerprints, source/config/coverage summaries, routine activity counts and time context. Compatibility checks reject mismatched scopes; snapshots are local but not encrypted or tamper-proof.
5. Added bounded provider-neutral JSON reference-data loading for local CVE/advisory triage only. The result is not proof of installed software, vulnerability, exploitation or compromise; no network fetching exists. Matching remains an explicit enrichment proposal, gated on software identity/version evidence and local feed provenance.

Remaining: representative Windows-host end-to-end validation, further fixture-backed protocol and rule scenarios, improved handling of changing coverage without unsafe comparisons, stronger protection for local snapshots, and any actual scheduling integration. An external scheduler may invoke the command, but Ichnos does not currently schedule protocols or continuously monitor a host.

## Evidence boundaries and unresolved validation

These recommendations are engineering proposals based on the current code structure, not a claim that cited research approaches are proven for Ichnos. Windows event availability, audit policies, Sysmon configuration coverage, artifact formats, costs and browser compatibility require local validation. Do not run privileged live collection or change audit policy as part of documentation review.
