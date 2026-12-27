# Ichnos protocols

## Regular protocol: role and boundaries

The regular protocol is the default, on-demand, local evidence check (`ichnos run`) and remains a stable, coverage-first coordinator. It orchestrates existing configured collectors, integrity and coverage checks, normalized records, baseline context, deterministic rules, evidence-triggered internal routing and compatible local state comparison. The current lookback defaults to one hour and is bounded to 8,760 hours.

It is not continuous monitoring, an antivirus verdict, a full EDR, a live threat-intelligence lookup, an AI plan, or a response mechanism. It does not install/configure sensors, invoke third-party tools, change host state, or establish that the device is safe. Current routing selects implemented checks against already collected events; several protocols below are proposals, not runtime capabilities.

**Proposed run-window presets (not implemented):** use 1 hour as the posture-check default and offer explicit user-selected presets of 1, 24, 168, or 720 hours. An 8,760-hour window is not a normal posture-check default; if supported as an exceptional future choice, it must be explicitly selected. Today `--hours` still accepts values up to 8,760, and these presets are not enforced by the CLI.

## Ordered regular flow

The implementation performs an integrity preflight before collection as a fail-closed gate. After that guard, the conceptual flow is:

1. **Collect** — run enabled, configured, bounded local collectors; retain per-source errors and unsupported/malformed counts.
2. **Integrity** — verify event, collection-run and audit chains after collection. If verification fails, stop normal analysis and report integrity as unverified.
3. **Coverage** — establish source status, policy/configuration metadata, retention bounds, observed records and limits independently. Unknown is not covered.
4. **Normalize** — query normalized records and derive conservative typed evidence facts with source provenance.
5. **Baseline** — annotate documented routine context and group exact semantic bursts without deleting or rewriting events.
6. **Deterministic checks** — run existing rules and keep each check's evidence, required sources, strength and caveats.
7. **Dispatch** — evaluate deterministic evidence triggers; do not infer a route from absence or broad suspicion.
8. **Optional subprotocol** — run only an implemented local check over the same evidence. In the current implementation these are result labels/selected checks; routing does not launch a collector or tool.
9. **State comparison** — compare local finding fingerprints only when host/database, source/configuration, coverage and time-window scopes are compatible; otherwise say comparison is insufficient.
10. **Output** — persist a privacy-minimized local snapshot and return a concise human summary plus complete versioned JSON.

Implementation metadata includes an explicit `integrity_preflight` and `persist_state` checkpoint around the conceptual stages; neither expands what the protocol can collect or conclude.

## Deterministic dispatcher

The regular protocol remains the stable coordinator; the dispatcher is an evidence/permission gate, not an AI or suspicion engine. Start with its findings and normalized event categories. Apply explicit, documented category/rule triggers, cite the matching event IDs, and record a selected/not-selected reason. Route only to a specific protocol whose input evidence exists. A route is not proof of maliciousness and never grants permission to collect more data. If evidence is absent, report “not routed”; do not invoke another sensor to fill the gap. Any third-party tool or collector requires explicit user opt-in; regular runs may recommend follow-up but must not install, configure, enable, or invoke it silently.

**Route evidence contract (proposal):** keep collection results, analytical findings and provenance/coverage state distinct. Each route must record its queried window, per-source success/failure, exact evidence IDs, downstream stages blocked by failed or missing prerequisites, and its routing reason. It must not implicitly expand the queried window, add a source, or launch a collector.

Currently implemented internal routes are `downloaded-file`, `newly-installed-program`, `unexpected-terminal-process`, `persistence-service-task-changes`, and `browser-provenance-check`. The current terminal route matches known terminal/interpreter image names; the name alone is not a verdict. The other protocols below are a design plan unless explicitly marked implemented.

## Specific protocol plans

| Protocol | Trigger / evidence | Status and boundary |
| --- | --- | --- |
| Download | Defender detection/action, Zone.Identifier, file-write or copied download record; correlate exact evidence IDs where possible. | **Implemented partial:** downloaded-file route and deterministic findings exist; EICAR has a fixture-backed answer key. An Allow setting is a recorded configuration change, not proof the file ran or protection is disabled. Never download EICAR as part of a regular run. |
| Unexpected terminal/process | Recorded process-create event whose image matches a configured terminal/interpreter set; assess parent, command-line availability, time and related findings. | **Implemented partial:** current event-triggered route only. No live process collection or command-line classification is dispatched. A terminal name is common in benign use. |
| Persistence | Persistence registry event, service/task event, or corresponding finding; distinguish historical event evidence from current inventory. | **Implemented partial:** registry writes and selected Security/System service/task events route to existing deterministic checks. A point-in-time inventory is not a registration change. |
| Browser provenance | Download tag and/or offline copied Chromium download record, with artifact hash and parser provenance. | **Implemented partial:** copied Chromium downloads/redirect chains only; visits, pages, extensions and broader browser support are future. History absence is not negative evidence. |
| Account/logon anomaly | Security 4624/4625/4720/4732 plus sufficient actor, target, logon-type and baseline context. | **Future classification:** selected records are parsed and selected account changes are reported, but anomaly classification is not implemented. No actor inference from the target user field alone. |
| PowerShell/script | PowerShell 4104 event with source policy/coverage and bounded content handling; future rules may classify encoded/obfuscated patterns with validated criteria. | **Implemented collection/fact reporting; future behavior classification.** Script Block Logging can be disabled; present content is not proof of execution success or malicious intent. |
| Network/WFP | Sysmon network events, opt-in WFP 5156/5154 or explicit live snapshot; keep recorded, point-in-time and offline capture evidence distinct. | **Implemented partial:** selected Sysmon/WFP parsing and opt-in snapshots; no automatic WFP policy change, packet capture, DNS certainty or process identity inferred from PID alone. |
| Offline/bundle | Explicit user-selected, verified bundle; check manifest/inventory and per-file hashes before parser selection. | **Implemented partial:** bundle v1 and selected Chromium import. EVTX/pcap and broader artifact parsers are future. Checksums do not authenticate source. |
| Live snapshot | Explicit user invocation/permission for current process, connection/listener or startup state. | **Implemented separately:** opt-in L1 snapshot, bounded and timestamped. Not dispatched by regular protocol and not historical evidence. |
| Third-party collection | Explicit named scope, user-selected adapter and opt-in invocation, with stated tool/version/permissions. | **Future separate protocol:** no third-party collector is currently dispatched by regular. Any adapter must be audited, bounded and isolated; local-only by default, no provider/AI call and no state change. |

## Third-party tool and safety contract

Third-party tools and collectors are optional and must not become an implicit dependency of the regular protocol. Require explicit opt-in before any such adapter is installed, configured, enabled, or invoked. Before adoption, record exact version and license/redistribution review, privilege requirements, input/output privacy, expected resource cost, output schema and failure behavior. Invoke only a named, user-approved target through an isolated adapter; audit attempt, tool/version, target or input hash, bounds, result status and errors. Apply wall-clock, byte, record and output-size caps before parsing. Treat tool output as untrusted. Never silently fall back from parse failure to success-shaped empty output.

No live provider, network service, AI planner, or state-changing action is part of dispatch. External requests and L3 actions require separate designs, consent and approval. For concrete tool candidates and license considerations, see [planphase2.md](planphase2.md).

## Output and conclusion language

Human output remains concise and shows only main findings by default (currently up to two groups), relevant coverage caveats and one next action. Full JSON retains all findings, checks, evidence IDs, stage checkpoints, selected routes, coverage and comparison states. Do not omit secondary findings from JSON merely because the human summary is short.

Use the current neutral result states: “Findings require review” and “Insufficient or unknown coverage.” For a negative finding summary, use only “no implemented check found anything”; never say **safe**, **clean**, **normal**, **no threat**, or **nothing happened**. This wording means only that implemented checks found no result in available records for this window. If required coverage, integrity, or comparison is incomplete, say so explicitly. “Possible but undercovered” is uncertainty, not a positive detection. Findings require review and do not establish malicious activity.

## Failure and coverage states

- **Covered:** source was enabled/observable for the relevant scope with no known collection gap; this still does not prove every event was generated.
- **Partial:** records exist but collection reported errors, malformed/unsupported records, truncation, incomplete policy/retention, or another material limitation.
- **Unknown:** no usable coverage record, source access/policy state is unavailable, or collection failed in a way that prevents a coverage claim.
- **Empty:** no matching records were returned from an observable query. Empty does not mean the action did not occur.
- **Failed:** a stage could not perform its operation; include a bounded error and downstream blocked stages.
- **Blocked:** a prerequisite such as verified integrity or established coverage prevented a dependent check.
- **Insufficient comparison:** incompatible/missing snapshot scope; do not classify findings as new, missing or resolved.

A failed source does not erase successful evidence from other sources; return partial results with the failure and coverage caveat. If integrity preflight fails, do not proceed to normal findings. Never turn collection failure, disabled logging, empty results, or a missing artifact into a no-threat conclusion.
