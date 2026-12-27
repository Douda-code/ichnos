# Stage needs

This document records forward-looking design needs. Current implementation status is maintained in [status.md](status.md); completed work is not repeated as an active TODO.

## Evidence and investigation needs

- Keep deterministic findings/playbooks as the baseline and score new scenarios before evaluating optional AI.
- Preserve provenance: findings, future entity relations and any deduplicated/burst-grouped view must retain source event IDs and uncertainty.
- Validate the new retained-log queries, Security audit-policy interpretation, PowerShell Script Block Logging policy check, and Sysmon `-c` rule-summary parser against representative Windows configurations; unknown status must remain explicit.
- Review source-specific coverage rules and scenario assertions as new detectors consume Security/System/PowerShell evidence; never infer an absent event from a configuration hash or disabled/unknown policy.
- Consider historical browser/disk artifacts and offline ingestion by investigation question, starting with optional browser-history support; validate formats and privacy/retention behavior before claiming coverage.
- Add query indexes/pivots only after profiling. User and PID-near pivots must define field normalization, time bounds and source semantics.
- Expand the two-entry baseline with cited, dated evidence; baseline matches must remain visible and must not silently suppress events.
- Add behavioral rules for LOLBin/encoded scripts, unsigned or newly downloaded user-writable executables, injection/credential access, and authentication/account anomalies when required telemetry exists.

## Safety and validation needs

- Preserve the local-first boundary: raw XML may contain sensitive values and must not be sent to external services or optional AI.
- Keep live and named-file tools bounded, permission-gated and audited; future state changes require explicit approval, rollback where feasible and tests rejecting out-of-scope targets.
- Keep selected event payloads and raw evidence bounded; verify user-facing reports and tools never expose raw XML.
- Track schema/collector format drift and surface malformed-event/missing-field changes as coverage warnings; this is a proposal requiring representative fixtures.
