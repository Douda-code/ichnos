# Ichnos status

## What is built

- VERIFIED (code: `src/ichnos/schema/event.py`): `Event` is a frozen dataclass. It requires a timezone-aware timestamp with a zero UTC offset and copies the outer `details` dict on creation; nested `details` values remain mutable.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`, `src/ichnos/integrity.py`): `SQLiteStore` has `add`, `add_many`, `add_new`, `get`, `events_in_window`, `events_for_process`, `events_for_source`, `event_time_bounds`, `category_counts`, `latest_detail_timestamp`, `record_collection_run`, `collection_runs`, `latest_config_hash`, and hash-chain verification (`verify_event_chain`, `verify_audit_chain`, `verify_integrity`); it uses parameterized SQL, serializes timestamps as fixed-width UTC text, and exposes insert/read methods without update/delete methods. `add_new` uses `INSERT ... ON CONFLICT(event_id) DO NOTHING` so only primary-key duplicates are suppressed.
- VERIFIED (code: `src/ichnos/query/api.py`): the query layer has `events_in_window`, `events_for_process`, `events_for_source`, `events_for_file`, `events_for_program`, `events_for_destination`, `event_time_bounds`, `category_counts`, `latest_detail_timestamp`, `ancestors`, `process_tree`, `process_for_detection`, `process_end`, `process_for_log_clear`, and `detection_chain`. Detection chains include caveats for missing process matches, sensor-health events, and matching Defender setting changes.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): the Sysmon collector parses IDs 1, 3, 4, 5, 11, 12, 13, 15, 22, and 255 into process create/network connect/sensor state/process termination/file/registry/stream/DNS/sensor-health events, and `read_sysmon_config_identity` reads active Sysmon config hashes via `sysmon64`/`sysmon -c` when available.
- VERIFIED (code: `src/ichnos/collectors/defender.py`): the Defender collector parses IDs 1116, 1117, and 5007 into `defender_detection`, `defender_action`, and `defender_config_change`.
- VERIFIED (code: `src/ichnos/collectors/winlog.py`): the Windows event-log collector queries only Security 1102 and System 104 log-clear records.
- VERIFIED (code: `src/ichnos/collectors/download_tags.py`): the download-tag collector scans eligible top-level files for Zone.Identifier metadata and can optionally hash bounded file contents.
- VERIFIED (code: `src/ichnos/collectors/services.py`, `src/ichnos/collectors/scheduled_tasks.py`): read-only Windows services (`psutil.win_service_iter`) and scheduled tasks (`schtasks /Query /XML ONE`) collectors enumerate entries into `service_entry` and `scheduled_task` events while reporting permission failures and empty results.
- VERIFIED (code: `src/ichnos/collectors/wfp.py`, `src/ichnos/collectors/registry.py`): Security Filtering Platform events 5156 (`wfp_connection`) and 5154 (`wfp_listen`) parse device paths, PIDs, directions, addresses, ports, and protocols; `filtering_platform` is opt-in only, discloses high-volume impact, checks `Filtering Platform Connection` audit policy, and provides prior-policy capture/restore helpers.
- VERIFIED (code: `src/ichnos/ingest.py`): `ingest_sysmon`, `ingest_defender`, `ingest_winlog`, and `ingest_download_tags` return ingestion reports; `ingest_all` continues after per-source errors.
- VERIFIED (code: `src/ichnos/config.py`): frozen `Settings` loads optional TOML overrides, resolves the default database under the Ichnos data directory, and records warnings for invalid values.
- VERIFIED (code: `src/ichnos/collectors/registry.py`, `src/ichnos/ingest.py`): enabled sources are described in one collector registry; `ingest_all` records per-source errors and continues with remaining sources.
- VERIFIED (code: `src/ichnos/cli.py`): `ichnos collect`, `ichnos report`, and `ichnos status` provide local human-readable collection, detection reports, and database summaries through `Query`.
- VERIFIED (code: `src/ichnos/playbooks/detection.py`, `src/ichnos/sanitize.py`): `run_detection_playbook` creates an evidence timeline and caveats; `run_detection_playbooks` groups detection events by `detection_id` and makes events without an ID separate reports; `render_report` sanitizes output through `clean_text`/`_clean`, and `TimelineEntry.source` preserves `event.source`.
- VERIFIED (code: `src/ichnos/findings/`, `src/ichnos/coverage.py`): deterministic findings rules record evidence IDs, strength, benign alternatives, follow-up, routine-activity notes, and recorder coverage. Coverage uses successful/failed collection runs and per-source recording intervals rather than inferring coverage from bracketing event timestamps; it includes Sysmon, Defender, Windows event logs, Zone.Identifier, WFP, services, scheduled tasks, and targeted analysis. Service and task findings require their respective collectors. The baseline downgrades matches without removing findings.
- VERIFIED (code: `src/ichnos/cli.py`): `ichnos investigate --days 7` runs the findings engine on each Defender detection group or on one window anchor when none are present.
- VERIFIED (code: `src/ichnos/tools/`): the tool registry describes each capability, target, cost, read-only state, privacy note, parameters, and implementation status. Level 0 reads recorded evidence; level 1 inspects live state; level 2 analyzes a named target; level 3 changes system state. Calls are refused above the configured `granted_level` and planned tools remain unavailable.
- VERIFIED (code: `src/ichnos/tools/audit.py`, `src/ichnos/store/sqlite_store.py`): every tool-call attempt appends an audit record to the same SQLite database; the public store API exposes append and bounded list reads without update/delete methods.
- VERIFIED (code: `src/ichnos/cli.py`): `ichnos tools` lists capabilities and permission eligibility; `ichnos audit --limit 20` displays recent tool-call records.
- Findings rules (`src/ichnos/findings/rules.py`): `av_detection`, `download_source`, `threat_setting_changed`, `persistence_writes`, `log_cleared`, `recorder_gaps`, `process_activity`, `network_activity`, and `system_changes`, covering A–D checks with Step E disclosure in investigation limits (`src/ichnos/findings/engine.py`).
- VERIFIED (code: `src/ichnos/findings/scenarios.py`, `docs/scenarios/`, `tests/test_scenarios.py`): scenario answer keys and `score_investigation` validate deterministic investigations against Scenario 1 (7-Zip install), Scenario 2 (EICAR + Allow), and Scenario 3 (log clear + service + recorder gap), including the expected answered/partly/missing status.
- VERIFIED (code: `tests/test_playbook.py`): a guard test checks summaries, lineage, the rendered timeline, and raw XML for selected forbidden words/content. It does not check caveats or prove every unsafe change would be caught.
- VERIFIED (code: `src/ichnos/live.py`, `src/ichnos/tools/registry.py`, `src/ichnos/cli.py`): opt-in Level 1 live snapshot (`live_processes`, `live_connections`, `startup_items`, and `ichnos snapshot`) captures bounded, UTC-timestamped snapshots of running processes (`psutil`), network connections/listeners with owning PIDs, and Windows Run/RunOnce/Startup-folder entries while reporting unavailable fields/sources.
- VERIFIED (code: `src/ichnos/targeted.py`, `src/ichnos/tools/registry.py`, `src/ichnos/tools/runner.py`): L1 `scan_download_tags` and L2 named-target tools (`hash_file`, `signature_check`, `yara_scan`) validate regular non-symlink targets, hash before analysis, enforce permission levels and bounds, audit every call, and persist L2 outputs as `tool_analysis` events (`source="targeted_analysis"`).
- VERIFIED (tests): `python -m pytest -q` passes 188 tests.

## What is in progress

- VERIFIED (code: `src/ichnos/playbooks/detection.py`): deterministic Defender detection reports, including process correlation, DNS-by-host matching, and network grouping by program filename and time, are implemented.
- TODO (author): describe any active work that is not represented in the repository yet.

## Next steps

- TODO (author): add services, scheduled tasks, and persistence snapshots; browser history is moved to Phase 2 as an optional plugin. See `stage-needs.md`.
- TODO (author): add evidence deduplication before counts, schema/collector-version tracking, and format-drift warnings.
- TODO (author): evaluate the deterministic playbook against scenario answer keys before comparing an AI investigator with it.

## Next (Phase 2 — Revised before AI)

See [forensic-gap-analysis.md](forensic-gap-analysis.md) and [docs/plan.md](plan.md) for the revised Phase 2A–2C plan before Phase 3 AI:

1. **Phase 2A (Native Telemetry & Coverage Truth):** Sysmon IDs `8, 10, 16, 19–21, 23/26, 25`; PowerShell `4104`; Security/System `4624, 4625, 4688, 4697/7045, 4698, 4720/4732`; true oldest `.evtx` record and Sysmon rule-coverage inspection.
2. **Phase 2B (Retroactive, Offline & 3rd-Party Adapters):** Optional Chromium-family `History` plugin (`downloads`, `downloads_url_chains`, `visits`), Prefetch/LNK/WMI/BITS/Shimcache/Amcache triage, `collect-offline` bundle import, PE/file metadata extraction, optional L2 hash lookup, and opt-in `tshark`/`nmap` CLI adapters.
3. **Phase 2C (Evidence Graph, Deduplication & Behavioral Rules):** SQLite indexes + `events_for_user` pivot, burst/duplicate collapsing, typed `facts.py` Structured Evidence Graph, expanded data-driven baseline, and LOLBin/unsigned-binary/injection/persistence/auth rules.
4. **Phase 3 (AI, Control Interface, Live Detector & Lockdown):** `ichnos ask`/`shell` (+ optional loopback UI), optional AI investigators over the Evidence Graph, `watch` live detector (notify-only default), and reversible `L3` `lockdown` with rollback manifests.

Browser-history parsers are moved to Phase 2 as optional plugins; Chromium family first, pending format verification.

## Known limitations

- VERIFIED (data): Sysmon can omit events because of its active configuration, queue drops, and circular log retention. “No event” does not establish that an action did not occur.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): the parser currently supports IDs 1, 3, 4, 5, 11, 12, 13, 15, 22, and 255. Other IDs are counted as unsupported by ingest.
- VERIFIED (data): browser name lookups may not appear as Sysmon ID 22 events; observed network events identify destination addresses, and `DestinationHostname` was a reverse lookup rather than the requested name.
- VERIFIED (code: `src/ichnos/sanitize.py`, `src/ichnos/collectors/sysmon.py`, `src/ichnos/playbooks/detection.py`): `<unknown process>` in Sysmon `Image`/`ParentImage` is normalized to `None` (missing identity) at parse time and in downstream playbook/tool/baseline consumers.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`): `add_new` uses `INSERT ... ON CONFLICT(event_id) DO NOTHING`, so non-duplicate constraint errors are no longer silently counted as duplicates.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/collectors/defender.py`, `src/ichnos/integrity.py`): collector output retains raw XML, which can contain sensitive data. The playbook and findings renderer avoid printing raw XML; the SQLite event and audit tables are protected by SHA-256 hash chains for tamper detection, while database encryption at rest remains planned.
- TODO (author): add any further limitations established by current lab runs.

## Master plan

See [plan.md](plan.md) for the product scope, architecture, safeguards, and roadmap.

## Usage

Install the project in editable mode (`python -m pip install -e .`), then run `ichnos collect`, `ichnos report --days 7`, or `ichnos status`. Use `--db PATH` to select a database and `--config PATH` to load a TOML settings file. By default, settings and `ichnos.db` live under `%LOCALAPPDATA%\Ichnos` on Windows or `~/.ichnos` elsewhere; the optional config file is `config.toml` in that data directory.
