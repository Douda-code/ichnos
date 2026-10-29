# Ichnos status

## What is built

- VERIFIED (code: `src/ichnos/schema/event.py`): `Event` is a frozen dataclass. It requires a timezone-aware timestamp with a zero UTC offset. The freeze is shallow; nested `details` can still be changed.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`): `SQLiteStore` has `add`, `add_many`, `add_new`, `get`, and `events_in_window`; it uses parameterized SQL, serializes timestamps as fixed-width UTC text, and exposes insert/read methods without update/delete methods. `add_new` uses `INSERT OR IGNORE` for duplicate suppression.
- VERIFIED (code: `src/ichnos/query/api.py`): the query layer has `events_in_window`, `events_for_process`, `ancestors`, `process_tree`, `process_for_detection`, and `detection_chain`. Detection chains include caveats for missing process matches, sensor-health events, and matching Defender setting changes.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): the Sysmon collector parses IDs 1, 3, 11, 12, 13, 15, 22, and 255 into `process_create`, `network_connect`, `file_create`, `registry_change`, `registry_set`, `file_stream`, `dns_query`, and `sensor_health` respectively.
- VERIFIED (code: `src/ichnos/collectors/defender.py`): the Defender collector parses IDs 1116, 1117, and 5007 into `defender_detection`, `defender_action`, and `defender_config_change`.
- VERIFIED (code: `src/ichnos/ingest.py`): `ingest_sysmon` and `ingest_defender` return inserted, duplicate, unsupported, and malformed counts, plus up to five malformed samples.
- VERIFIED (code: `src/ichnos/playbooks/detection.py`): `run_detection_playbook` creates an evidence timeline and caveats; `run_detection_playbooks` groups detection events by `detection_id` and makes events without an ID separate reports; `render_report` sanitizes output through `_clean`.
- VERIFIED (code: `tests/test_playbook.py`): a guard test checks summaries, lineage, the rendered timeline, and raw XML for selected forbidden words/content. It does not check caveats or prove every unsafe change would be caught.
- TODO (author): record the current `pytest` test count.

## What is in progress

- VERIFIED (code: `src/ichnos/playbooks/detection.py`): deterministic Defender detection reports, including process correlation, DNS-by-host matching, and network grouping by program filename and time, are implemented.
- TODO (author): describe any active work that is not represented in the repository yet.

## Next steps

- TODO (author): add `coverage_gaps(start, end)` that brings together sensor-health events, the active Sysmon configuration hash, and the oldest available record for each collection run.
- TODO (author): add collectors for Security/System log clearing, Sysmon service state changes, process termination, browser history (moved to Phase 2, optional plugin), and persistence snapshots; see `stage-needs.md`.
- TODO (author): add evidence deduplication before counts, schema/collector-version tracking, and format-drift warnings.
- TODO (author): evaluate the deterministic playbook against scenario answer keys before comparing an AI investigator with it.

## Next (system-level first)

See the detailed order and “done when” criteria in [docs/plan.md](plan.md), Phase 1.5. The sequence is:

1. Scan Zone.Identifier download tags in the user's Downloads folder.
2. Parse Sysmon process termination (ID 5) and service state (ID 4).
3. Collect Security/System log-clear events (1102, 104).
4. Add an opt-in psutil snapshot for processes, connections with owning PID, listeners and startup entries.
5. Collect services and scheduled tasks.
6. Add Security Filtering Platform events 5156/5154 with explicit audit-policy disclosure.
7. Build pivots and the findings engine.
8. Build coverage reporting and the hash chain, run a tamper scenario, and add scenarios.

Browser-history parsers are moved to Phase 2 as optional plugins; Chromium family first, pending format verification.

## Known limitations

- VERIFIED (data): Sysmon can omit events because of its active configuration, queue drops, and circular log retention. “No event” does not establish that an action did not occur.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): the parser currently supports only IDs 1, 3, 11, 12, 13, 15, 22, and 255. Other IDs are counted as unsupported by ingest.
- VERIFIED (data): browser name lookups may not appear as Sysmon ID 22 events; observed network events identify destination addresses, and `DestinationHostname` was a reverse lookup rather than the requested name.
- VERIFIED (data): a short-lived network event can have `Image` equal to `<unknown process>`. TODO (author): make downstream tools treat this as missing identity, not as an image path.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`): `INSERT OR IGNORE` can suppress any SQLite constraint failure, not just duplicate primary keys; inspect the reported duplicate count accordingly.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/collectors/defender.py`): collector output retains raw XML, which can contain sensitive data. The playbook avoids printing raw XML, but the database is not protected by a hash chain or encryption.
- TODO (author): add any further limitations established by current lab runs.

## Master plan

See [plan.md](plan.md) for the product scope, architecture, safeguards, and roadmap.
