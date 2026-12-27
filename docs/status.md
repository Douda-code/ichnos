# Ichnos status

## Current implementation snapshot

- VERIFIED (code: `src/ichnos/schema/event.py`): `Event` is a frozen dataclass; timestamps must be timezone-aware UTC and the outer `details` mapping is copied, but nested values remain mutable.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`, `src/ichnos/integrity.py`): SQLite event and tool-audit records are append-only through the public store API and use SHA-256 hash chains; integrity verification is available. `add_new` suppresses only duplicate `event_id` conflicts.
- VERIFIED (code: `src/ichnos/query/api.py`): time-window, process/source, file, program, destination, ancestry/tree, detection, termination, log-clear and time-bound queries are implemented. There is no `events_for_user` or `events_for_pid_near` pivot; indexes cover timestamp, process GUID, parent GUID, category and chain sequence.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): supported Sysmon IDs are 1–5, 8, 10–16, 19–23, 25, 26 and 255. IDs 2 and 14 are fixture-backed; other unmapped IDs are reported unsupported.
- VERIFIED (code: `src/ichnos/collectors/defender.py`, `winlog.py`, `windows_telemetry.py`, `wfp.py`): Defender 1116/1117/5007, log clears 1102/104, PowerShell 4104, Security 4624/4625/4688/4697/4698/4720/4732, System 7045, and opt-in WFP 5156/5154 are parsed. Security audit settings and PowerShell Script Block Logging are read-only checked; no policy is changed.
- VERIFIED (code: `src/ichnos/collectors/download_tags.py`, `services.py`, `scheduled_tasks.py`, `live.py`, `offline_bundle.py`, `chromium_history.py`, `offline_ingest.py`): bounded Zone.Identifier scanning, live snapshots, checksummed offline bundles, and copied Chromium download/redirect-chain ingestion are implemented. The history parser excludes visits, titles, URL credentials/query/fragment, and complete destination paths; browser-family/schema compatibility remains limited.
- VERIFIED (code: `src/ichnos/disk_artifacts.py`): selected raw/uncompressed Prefetch headers are validated only; no run timestamps or body structures are parsed. LNK/Jump Lists, native WMI/BITS, Shimcache and Amcache are not implemented.
- VERIFIED (code: `src/ichnos/file_metadata.py`, `src/ichnos/tools/registry.py`): audited level-2 named-file metadata extraction supports bounded PE headers and OOXML core/app properties using the standard library. Personal author values are reduced to presence flags. PDF/Exif and richer PE analysis are not supported.
- VERIFIED (code: `src/ichnos/coverage.py`, `src/ichnos/ingest.py`, `src/ichnos/store/sqlite_store.py`): per-source collection runs persist observed event bounds/counts, event limits, oldest retained channel records (or explicit unknown/empty/error), policy state, and a best-effort Sysmon config/rule-group summary. The collection-run hash chain protects this metadata. Config hash, known event-ID mappings and actual observations are distinct; a hash does not imply rule or event coverage.
- VERIFIED (code: `src/ichnos/findings/rules.py`, `baseline.py`, `engine.py`): deterministic rules cover Defender detection/action, download provenance (including copied browser-history records), Defender setting changes, persistence writes, log clearing, recorder gaps, process/network activity, system changes and targeted-analysis results. Findings include evidence IDs, coverage, caveats and alternatives. Baseline currently has two lab entries.
- VERIFIED (code: `src/ichnos/findings/facts.py`): the facts helper currently relates processes; a typed cross-source evidence graph and entity resolution are not implemented. Event deduplication/burst collapsing is also not implemented.
- VERIFIED (code: `src/ichnos/findings/scenarios.py`, `docs/scenarios/`): the existing scenarios plus a fixture-scored copied Chromium download scenario assert historical evidence remains partial and does not prove execution.
- VERIFIED (code: `src/ichnos/tools/`, `targeted.py`, `cli.py`): permission-gated L0–L3 tool registry, audited calls, L1 live/Zone.Identifier tools, L2 named-file hash/signature/YARA/metadata tools, planned-but-refused L3 actions, and CLI commands for offline bundle create/verify/import are present. No external hash lookup, network lookup, privileged live collection or L3 response action is implemented.
- VERIFIED (code: `src/ichnos/playbooks/detection.py`, `sanitize.py`): deterministic Defender reports use bounded/cleaned display text; raw XML is retained in storage and must not be sent externally.

## Latest local validation

Latest Phase 2B validation: the full suite passed (219 tests). A wheel build from a temporary source copy succeeded with Python 3.12, setuptools and wheel; no repository build artifacts or dependencies were retained.

## Roadmap status

- **Complete foundation:** deterministic collection, storage/query, findings and coverage reporting, opt-in live/targeted tools, audit/integrity chains, and scenario scoring are present.
- **Phase 2A implemented foundation:** bounded PowerShell 4104 and selected Security/System events; Sysmon IDs 2 and 14; source-specific categories and registration; read-only channel/audit-policy checks; oldest-retained channel-record queries; separated config identity, known rule-group mappings, observations and record bounds; coverage caveats and focused tests. Representative Windows-host/configuration validation remains unverified.
- **Phase 2B partial foundation:** checksummed Ichnos offline bundle v1; read-only verified import of fixture-tested Chromium downloads and redirect chains; registered source coverage and weak historical finding; audited PE/OOXML metadata; and Prefetch raw-header validation. Browser visits/other browsers, full Prefetch, LNK/Jump Lists, WMI/BITS, Shimcache/Amcache, EVTX/pcap and PDF/Exif remain unsupported. External hash lookup is deferred pending explicit-consent and provider privacy/license review; no network lookup is made.
- **Phase 2C proposal:** add query indexes/pivots only where profiling supports them; deduplicate without losing provenance; evolve `facts.py` into typed cross-source entity relationships; expand the documented baseline; add behavioral rules for uncovered behaviors and new telemetry; extend scenario keys.
- **Phase 3 proposal:** optional AI strictly over bounded, cited findings/facts (never raw XML), benchmarked against deterministic scenario answers; later `ask`/shell/UI, notify-only watch, reversible approved L3 actions, encryption and packaging hardening. None is currently implemented.

See [plan.md](plan.md) for the master roadmap and [forensic-gap-analysis.md](forensic-gap-analysis.md) for evidence and proposals.

## Known limitations

- Missing events do not establish that an action did not occur: sources are config-dependent, logs rotate, queues can drop events, and collection intervals may be incomplete.
- Parser support does not mean the active Sysmon configuration records that event type.
- Browser DNS/network attribution can be incomplete or approximate; network reporting may group by program and time rather than exact process instance.
- Offline bundle checksums detect accidental changes but are not signatures and do not authenticate who copied the evidence; collection does not guarantee a consistent snapshot of a live source.
- Chromium history is privacy-sensitive and can be cleared or inconsistent; only fixture-tested download rows and URL chains are parsed, and absence of a row is not evidence of no download.
- Raw XML may contain sensitive values. Selected parsed URL fields are sanitized, but retained raw XML is not redacted; database encryption at rest is not implemented.
- Hash chains detect changes relative to stored chain metadata but do not protect the database or keys from an attacker with local access. External checkpoints help only when safely retained outside the device.
