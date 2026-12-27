# Phase 2 evidence-gap plan

This is a proposal, not a claim that the listed collectors or tools exist. The current boundary is summarized in [status.md](status.md); the ordered execution model is in [protocols.md](protocols.md). Dependencies are sequenced at the end.

## Gap 1 — Reliable Windows event coverage

**Why it matters.** Sysmon, Security, System, PowerShell, Defender and WFP events depend on configuration, privileges, retention and event volume. A parser or config hash does not prove that a relevant event was generated. Current collectors parse selected events and report coverage limitations; Ichnos does not install/configure Sysmon or change audit policy automatically.

**Internal option (proposal).** Add a read-only setup/coverage assessment that reports missing channels, relevant audit subcategories, Sysmon service/config identity, mapped event IDs and observed records separately. Offer vendor-published Sysmon configuration guidance, but require the user to install/configure it outside the protocol. Validate native Event Log API querying as a future alternative to the current bounded collector path.

**Third-party/tool option (proposal).** Microsoft Sysmon (Sysinternals) can add event generation when explicitly installed and configured. It is not an Ichnos dependency; review Microsoft Sysinternals terms and redistribution before packaging. Setup may require administrator rights and can change host logging behavior. Capture consent, prior state and each setup/configuration action in audit; never silently enable channels or replace a config. Bound query windows, event count and rendered fields. Report access denied, disabled policy, missing channel, retention-query failure, unsupported IDs and event-limit truncation as distinct incomplete states; none means “no activity.”

**Validation fixtures/tests.** Event XML for supported IDs and malformed/unsupported IDs; source disabled/empty/error/retention-unknown/limit-reached coverage; config identity changed without observation; source observed with no config mapping; privilege-denied collection; representative Windows host only with explicit lab consent.

**Acceptance criteria.** Every finding names supporting event IDs and source coverage; configuration, observed events and retention are separate; no event or absent event is presented as proof of coverage or safety; no audit setting is changed by the regular protocol.

**Dependencies / order.** First priority. Establish the common coverage vocabulary and host-policy fixtures before adding more event rules or using events to claim absence.

## Gap 2 — Historical execution and persistence artifacts

**Why it matters.** Current service/task inventories are point-in-time snapshots, selected Windows events and Sysmon records are policy-dependent, and Prefetch support validates selected raw headers only. Ichnos does not currently parse Prefetch bodies/times, LNK, Jump Lists, Amcache, Shimcache, BITS or WMI subscription artifacts. Without historical sources, a current state cannot establish when or how an entry appeared.

**Internal option (proposal).** Add narrowly scoped, read-only parsers behind normalized artifact records with source path, hash, parser version, acquisition time and explicit uncertainty. Prioritize one format at a time; implement native fixture parsers rather than inferring execution from file presence. Preserve raw artifacts only when requested and define retention before collection.

**Third-party/tool option(s) (proposal).** Evaluate established offline Windows artifact parsers (for example Eric Zimmerman utilities) as optional local tools, not required dependencies. Verify the exact version's license and redistribution terms before recommending or shipping. Offline file parsing should not need elevation when the user can read the copied artifact; live acquisition may. Audit tool/version, input hash, invocation and bounded result summary. Restrict input to named copied files, cap bytes, records, runtime and output, and isolate subprocesses. Treat unsupported schema, corrupt input, parser timeout, access denial and inconsistent acquisition as explicit failure/coverage states.

**Validation fixtures/tests.** Known-good and malformed fixtures per format/version; header/body disagreement; truncated and oversized inputs; parser version drift; duplicate records; timestamps with timezone/precision differences; an artifact present without a corresponding execution event; inaccessible live paths.

**Acceptance criteria.** Parser support is version-scoped and fixture-backed; claims distinguish artifact presence from execution and current state from historical change; provenance and uncertainty survive normalization; partial parser failure cannot become a clean result.

**Dependencies / order.** After coverage vocabulary (Gap 1), prioritize LNK/Jump Lists and deeper Prefetch only if a defined scenario requires them; then evaluate Amcache/Shimcache, BITS and WMI with separate evidence and privacy reviews.

## Gap 3 — Browser provenance beyond copied downloads

**Why it matters.** Implemented support is limited to verified copied Chromium download rows and redirect chains. Visits, page titles, Firefox and other schemas are not implemented/validated; history can be cleared and is highly sensitive. System network records do not reliably identify the web page that led to a file.

**Internal option (proposal).** Extend the existing offline bundle parser per browser and schema only for a concrete question. Keep downloads separate from visits, minimize URL fields, and make parsing an explicit user-selected action. Do not inspect a live profile or infer that an absent row means no visit/download.

**Third-party/tool option(s) (proposal).** Prefer the current local parser for supported copied Chromium databases. If evaluating a browser-forensics parser, require version-specific license review, local-only default, no elevation for copied files, per-profile consent and audit, named bundle inputs, strict row/byte/output limits, and failure on schema/WAL mismatch rather than silent fallback. Do not upload databases to reputation or cloud services.

**Validation fixtures/tests.** Chromium fixture plus malformed schemas, WAL/SHM combinations and profile variants; sanitized credentials/query/fragment, visit/title exclusion, cleared history, redirect chains, Firefox fixture only if support is proposed; verify integrity and bundle provenance.

**Acceptance criteria.** Each reported fact identifies browser/parser/schema and copied artifact hash; downloaded does not imply saved, executed or malicious; absent history stays unknown; no unrequested browsing data is collected.

**Dependencies / order.** Extend only after offline bundle integrity and coverage are stable (Gap 7); Chromium improvements before any new browser family.

## Gap 4 — File identity, metadata and trust

**Why it matters.** Current `file_metadata` locally parses bounded PE headers and OOXML properties; targeted hash/signature/YARA tools operate on named files. PDF/Exif, PE imports/entropy, richer signer chain validation and external reputation lookup are not implemented. Metadata or a hash alone does not establish safety.

**Internal option (proposal).** Expand standard-library parsing only where a test scenario justifies it; validate Authenticode chain/status using Windows-native APIs; keep file analysis named-target, read-only, size/time bounded and separate from download provenance.

**Third-party/tool option(s) (proposal).** YARA is an optional existing L2 tool when engine/rules are available; review engine, binding and ruleset licenses before distribution. A native Windows signature API needs no separate library license; it may need file access but should not need elevation for ordinary readable files. Any external reputation lookup is deferred: explicit per-call network consent, provider privacy/terms and license review, hash-only request, audit, response-size/schema limits, timeout and provider-failure disclosure are mandatory. Never send file contents by default.

**Validation fixtures/tests.** PE/OOXML fixture versions, malformed/oversized files, unsigned/signed/expired/untrusted certificates, hash stability, YARA unavailable/timeout/output-limit cases, metadata containing secret-like author/path values, and a network-disabled test for default behavior.

**Acceptance criteria.** Distinguish observed metadata, signature validation and reputation results; preserve hash/provenance; cap all output; no external request without consent; no “safe/clean” result from a missing match.

**Dependencies / order.** Reuse current named-file audit/policy path; proceed after event and bundle coverage (Gaps 1 and 7). External lookup is later than local analysis and remains opt-in.

## Gap 5 — Volatile process, memory and network evidence

**Why it matters.** Existing opt-in `psutil` snapshots provide bounded point-in-time process/connection/listener/startup data; historical process and WFP records depend on source policy. Memory inspection, injection/credential-access evidence and reliable process-instance network attribution are absent. A snapshot cannot reconstruct earlier state.

**Internal option (proposal).** Improve exact process identity joins only where GUID/time/source establish them; keep snapshots separately time-stamped. Add native WFP support only behind an explicit source option with disclosed volume and prior-policy capture. Treat memory analysis as a separate offline workflow, not part of regular dispatch.

**Third-party/tool option(s) (proposal).** `psutil` is already used under BSD-3-Clause; preserve notices and keep least-privilege read-only use. Wireshark/`tshark` is a possible opt-in offline pcap parser under GPL-2.0; do not bundle/link GPL libraries into core without review. Volatility 3 is lab/offline only pending review of its VSL terms and wrapper/distribution implications. Third-party tools require exact target/snapshot, audit, subprocess isolation, time/size/record caps, sanitized summaries and explicit failures. Live process enumeration may reveal personal command lines/usernames; never transmit it.

**Validation fixtures/tests.** PID reuse and ambiguous process identities; permission-denied fields; listener vs outbound connection; IPv4/IPv6; high-volume WFP cap; empty capture vs unavailable capture; malformed pcap; memory image/plugin mismatch; ensure no join by PID alone.

**Acceptance criteria.** Point-in-time and recorded history remain distinct; ambiguous attribution is labeled; no live provider/network collection or memory read runs during regular protocol dispatch; resource and output ceilings are enforced and audited.

**Dependencies / order.** Continue current point-in-time snapshots. Improve WFP coverage after Gap 1. Consider offline packet/memory analysis only after consent, artifact acquisition and license boundaries are defined.

## Gap 6 — Broader account, script and event-log interpretation

**Why it matters.** Selected Security account/logon events and PowerShell 4104 records are parsed, and current rules report selected account changes and script-block records. Ichnos does not yet classify unusual logons/accounts, encoded/LOLBin behavior, or every event-log channel; the presence of a record alone is not an anomaly verdict.

**Internal option (proposal).** Define evidence-driven rules against actor, target, logon type, host and time context; add channels only when source requirements and privacy bounds are documented. Keep command/script content minimized in human output while retaining locally stored evidence according to policy.

**Third-party/tool option(s) (proposal).** Prefer native Windows event channels and deterministic Ichnos rules. A third-party event collector is not selected; evaluate license/redistribution, privilege, data egress, auditability, bounded queries and structured failure behavior before any adapter. No cloud analyzer is part of this plan.

**Validation fixtures/tests.** Synthetic 4624/4625/4720/4732/1102/104 and 4104 records; missing actor, shared/service accounts, time-zone boundaries, malformed XML, policy disabled, absent channel and log wrap; negative cases for routine/admin activity.

**Acceptance criteria.** Rules report recorded facts and uncertainty, not malicious intent; coverage caveats survive; every rule has positive and negative fixture cases and required-source declarations.

**Dependencies / order.** Depends on Gap 1 coverage. Add anomaly classifications only after validated baselines and scenario fixtures; initially retain fact-reporting behavior.

## Gap 7 — Offline bundle and EVTX/pcap import

**Why it matters.** Ichnos bundle v1 verifies inventory and hashes and imports selected copied Chromium downloads. EVTX and packet-capture parsing are not implemented. A checksum detects accidental modification, not source authenticity or a maliciously replaced manifest.

**Internal option (proposal).** Extend bundle manifests with explicit artifact type, acquisition method, parser version and acquisition consistency notes; add a parser registry for offline EVTX/pcap with strict validation and source-specific coverage that does not imply continuous recording.

**Third-party/tool option(s) (proposal).** Consider Windows-native EVTX APIs/libraries for local parsing and Wireshark/`tshark` for offline pcap. Windows-native APIs are OS components; separately evaluate any Python/library wrapper license. Wireshark/`tshark` is GPL-2.0; optional user-installed invocation is preferable to bundling. Offline parsing ordinarily needs no admin rights on readable copies. Audit bundle and input hashes, parser version, and invocation; cap size, records, runtime and output. Reject malformed manifests, unsupported versions, unlisted files, corrupt inputs and missing shared sidecars; do not invent partial success.

**Validation fixtures/tests.** Signed/unsigned provenance cases, manifest tampering, inventory mismatch, EVTX versions and truncation, pcapng variants, compressed/oversized artifacts, duplicate IDs, timestamp bounds and deterministic re-import.

**Acceptance criteria.** Verify input inventory before parsing; preserve artifact hashes and parser provenance; report unsupported, corrupt and partial inputs explicitly; never equate bundle integrity with source authenticity.

**Dependencies / order.** Bundle integrity and schema first; Chromium remains the reference importer. EVTX next if selected event coverage is a product need; pcap is lower priority due to privacy and GPL review.

## Gap 8 — CVE/advisory reference data

**Why it matters.** The current provider-neutral local JSON catalog supports bounded reference-only triage. No live feed, installed-software inventory or vulnerability conclusion is implemented.

**Internal option (proposal).** Add versioned, locally supplied feed import with schema/size limits and deterministic matching only when software identity/version evidence is available. Mark data freshness and match uncertainty.

**Third-party/tool option(s) (proposal).** Prefer user-supplied signed or otherwise provenance-checked local feeds; a live provider would require explicit opt-in, terms/license review, privacy review for query disclosure, request/response audit, rate and output caps, timeouts and clear offline/provider failure states. Do not upload full inventories by default.

**Validation fixtures/tests.** Valid/stale/malformed/oversized feed, ambiguous product aliases, version range edges, missing version, duplicate advisory and no-network default.

**Acceptance criteria.** Advisory match is labeled reference-only; no claim of vulnerability, exploitation or compromise without independent evidence; feed source/date and uncertainty are visible.

**Dependencies / order.** Depends on trustworthy local software identity/version evidence and Gap 4; live lookups last and only after consent/privacy review.

## Recommended direction

Keep the regular protocol as a stable, coverage-first coordinator. The dispatcher is an evidence and permission gate, not an AI planner or suspicion engine: it may select or recommend an already-authorized check from cited evidence, but a route never authorizes more collection. Do not make the regular protocol itself more complex: that would couple unrelated collectors, expand privacy/resource scope, and make incomplete evidence harder to explain. Land coverage and provenance first; add parsers and rules only with fixtures, explicit source requirements and acceptance criteria.

**Run-window presets (proposal; not current CLI behavior).** For ordinary posture checks, prefer a one-hour default and explicit user-selected bounded presets of 1, 24, 168, or 720 hours. Do not treat 8,760 hours as the normal posture-check default; any future support for that full-year window should require an explicit user choice outside the ordinary presets. The current CLI still defaults to one hour and accepts `--hours` values up to 8,760; preset enforcement is not implemented.

**Route and evidence contract (proposal).** Keep collection, analysis and provenance/coverage state separate. For every route, record the queried time window, each source's success or failure, exact evidence IDs, downstream stages blocked by missing or failed prerequisites, and the selected/not-selected reason. A route must not expand its time window, add a source, or start a collector implicitly. Empty or failed sources remain explicit coverage states, not negative findings.

Keep the subprotocol boundaries distinct: download, terminal/process, persistence, browser, account/logon, PowerShell, network/WFP, offline analysis, live snapshots, and third-party collection. Regular runs may recommend a follow-up subprotocol, but must not install, configure, enable, or invoke a third-party tool or collector without explicit user opt-in. Negative summaries use only “no implemented check found anything”; never imply safe, clean, or no threat.

## Recommended order

1. Coverage truth and setup visibility (Gap 1).
2. Native Security/System and selected Sysmon coverage (Gap 1).
3. Browser/download provenance (Gaps 3 and 7).
4. Persistence and process history (Gaps 2 and 5).
5. Explicit third-party adapters (only after consent, privacy, privilege, audit, failure, and license boundaries are defined).

This order is a proposal. Any dependency that changes host configuration, reads another user's browser/profile data, or sends data off-device requires explicit consent and an auditable boundary. CVE/advisory matching is a separate, explicit enrichment step only after software identity/version evidence and local feed provenance are available; it is not a regular-run suspicion trigger.
