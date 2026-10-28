# Stage needs

## Query layer needs for later stages

- Investigator (the mind): a loop that picks a tool, reads the result, and decides the next step until it can conclude. Tools are the Query methods (`events_in_window`, `events_for_process`, `ancestors`, `process_tree`) plus a new `coverage_gaps(start, end)` returning sensor_health events overlapping a window, so conclusions carry caveats. Each tool should describe itself: name, inputs, outputs, cost, and read-only vs state-changing.
- Collection order follows the order of volatility (RFC 3227): memory, running processes and connections first; then temp files and rotating logs; then disk and registry; then remote or archived data. Never change the system before preserving evidence.
- Two ways to decide order: deterministic playbooks per scenario, and AI planning within limits. Thesis question: does AI planning beat the fixed playbook on scripted scenarios?
- Guardrails: the mind never touches the system directly; a policy layer decides what is allowed; every tool call and result is logged; a step budget exists; every claim must cite event IDs; "not enough evidence" is a valid answer; output includes confidence and what could not be determined.
- Analyzer: rules (for example Sigma) and anomaly detection run first, cheaply; the LLM investigates flagged areas only. The analyzer must separate routine background activity from user-caused activity.
- Responder: separate component, off by default; every action requires user approval and must be reversible.
- Store the Sysmon config hash and version so "no evidence" can be interpreted correctly.
- Collectors should declare what they cannot see.

## Later-stage design notes

- The query layer is still a thin retrieval interface. It does not decide intent or produce conclusions.
- The absence of evidence is not the same as evidence of absence; coverage gaps must be explicitly reported.
- For long-running investigations, every result should include a provenance trail back to the exact event IDs used.

## Updated needs

- TODO (author): implement `coverage_gaps(start, end)` that reports `sensor_health` events, the active Sysmon config hash, and the oldest available record for the collection run. “Nothing found” results should carry this coverage context.
- VERIFIED (code: `src/ichnos/playbooks/detection.py`): the deterministic detection playbook is an implemented baseline. TODO (author): compare an AI investigator against it on scripted scenarios and keep an answer key for each scenario.
- VERIFIED (code: `src/ichnos/playbooks/detection.py`): network groups match by program filename and time and are labeled as not matching a process instance. This is weaker attribution than joining by process GUID.
- TODO (author): deduplicate evidence before counting repeated activity; two distinct event records can represent the same observed activity.
- TODO (author): treat `Image` equal to `<unknown process>` as missing identity, not as an image path. This normalization is not implemented.
- TODO (author): suggested order of work: browser-history collector (retroactive download URLs); Security/System log-clear collectors; Sysmon ID 4; process terminate (ID 5); persistence snapshots (startup entries, services, scheduled tasks); then live inspection tools.
- TODO (author): track event-schema, Sysmon, and Defender versions and detect format drift; warn when malformed-event or missing-field shares rise.
