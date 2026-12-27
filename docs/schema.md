# Event schema

## Real code schema

The canonical event object is `Event` in `src/ichnos/schema/event.py`.

| Field | Type | Meaning |
| --- | --- | --- |
| `event_id` | `str` | Collector-specific deterministic key; current Windows collector shape is `source:<host>:<EventRecordID>:<sanitised SystemTime>`. |
| `timestamp` | `datetime` | Timezone-aware UTC timestamp normalized from the source event; Sysmon prefers event-data `UtcTime` unless log-time skew exceeds 30 seconds. |
| `host` | `str` | Computer name from the Windows event. |
| `source` | `str` | Collector/source identifier, such as `sysmon`, `defender`, `windows_eventlog`, `powershell_operational`, `windows_security`, `windows_system`, or `windows_wfp`; not always Sysmon. |
| `source_event_id` | `int` | Original event ID from the source collector. |
| `category` | `str` | Source-specific category such as `process_create`, `file_time_change`, `registry_rename`, `powershell_script_block`, `security_logon`, `security_process_create`, `security_service_install`, `security_task_create`, `security_account_create`, `security_group_member_add`, or `system_service_install`. |
| `process_guid` | `str | None` | Sysmon process GUID, when present. |
| `pid` | `int | None` | Process ID, when the event includes one. |
| `image` | `str | None` | Image path for the process related to the event. |
| `command_line` | `str | None` | Bounded process/script text from Sysmon 1, Security 4688 or PowerShell 4104. |
| `user` | `str | None` | User context from the event, if present. |
| `parent_guid` | `str | None` | Parent process GUID for process create events. |
| `parent_image` | `str | None` | Parent image path for process create events. |
| `file_hash` | `str | None` | SHA256 file hash when the event carries one. |
| `details` | `dict` | Extra parsed fields; JSON-safe dictionary for storage. |
| `raw` | `str` | Locally retained source XML, capped at 65,536 characters per event; truncation is marked in `details`. Raw XML is unredacted and never included in reports or sent to external services. |

## Design decisions

- UTC everywhere: the schema enforces timezone-aware UTC timestamps and stores them in a canonical UTC format in SQLite. The reason is simple: ordering and comparisons remain deterministic across hosts and time zones.
- `raw` is retained locally as bounded evidence; oversized XML is truncated with an explicit marker. It can contain secrets and must never be sent to external services or an LLM.
- Why `process_guid` instead of only `pid`: PIDs are reused across time and hosts; a GUID gives a safer identity for a process instance.
- Deterministic `event_id`: Windows collector IDs include source, host, record ID and sanitized log time. Re-reading the same record is stable; a repeated record counter after a log clear or restore can be distinguished by its log time.
- Untrusted fields: `command_line`, file names, URLs, and other event fields are attacker-controlled data. The collector records them as facts, not as trusted conclusions.
- Chain metadata is stored alongside event, audit and collection-run rows in SQLite rather than on the `Event` dataclass. The store implements hash-chain verification and optional HMAC checkpoints; this does not prevent privileged local rewriting.

## Storage behavior

- SQLite serializes `Event` objects into a single table with JSON for `details` and bounded source XML in `raw`. Collection-run `source_metadata_json` stores retained-channel, audit-policy, config-summary and observed-record metadata under the collection-run hash chain.
- `details` is intentionally a plain dictionary; integer-like keys come back as strings when read back from JSON.
- The project keeps strict insert methods for normal use; the bulk duplicate-suppression helper is intentionally a separate path (`add_new`) for ingest scenarios where duplicate event IDs are expected.

## Current implementation details

- VERIFIED (code: `src/ichnos/schema/event.py`): `Event` is a frozen dataclass and enforces a timezone-aware timestamp whose UTC offset is zero. The freeze is shallow; `details` is still a mutable dictionary.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/collectors/defender.py`): current collector IDs use `source:host:EventRecordID:sanitisedLogTime`. `sanitisedLogTime` is the raw `<TimeCreated SystemTime="...">` value with every non-alphanumeric character removed. Example shape: `sysmon:<host>:<record-id>:20261025T2152159370530Z`.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): Sysmon `Event.timestamp` starts from the event-data `UtcTime`. If parsed log `SystemTime` differs by more than 30 seconds, timestamp switches to log time. `details["logged_at_utc"]` stores parsed log time; on a large skew, `details["sysmon_utc_time"]` stores event-data time, `details["clock_skew_seconds"]` stores rounded skew as text, and `details["timestamp_source"]` is `log_time`. Otherwise `timestamp_source` is `sysmon_utc_time`.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): supported Sysmon mapping is IDs 1 (`process_create`), 2 (`file_time_change`), 3 (`network_connect`), 4 (`sensor_state`), 5 (`process_terminate`), 8 (`remote_thread`), 10 (`process_access`), 11 (`file_create`), 12 (`registry_change`), 13 (`registry_set`), 14 (`registry_rename`), 15 (`file_stream`), 16 (`config_change`), 19–21 (`wmi_event`), 22 (`dns_query`), 23/26 (`file_delete`), 25 (`process_tampering`), and 255 (`sensor_health`).
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): additional Sysmon details keys include `MD5`, `IMPHASH`, `target_file`, `stream_name`, `stream_sha256`, `event_type`, `target_object`, `rule_name`, `value_data`, `value_data_truncated`, `sysmon_error_id`, `description`, `timestamp_source`, `logged_at_utc`, `sysmon_utc_time`, and `clock_skew_seconds`. Event 15 zone data may add `zone_id`, `referrer_url`, `host_url`, and `host_url_query_stripped`; non-zone `contents` are capped at 500 characters. Registry `value_data` is capped at 1000 characters.
- VERIFIED (code: `src/ichnos/collectors/windows_telemetry.py`): PowerShell Operational 4104 is `powershell_operational/powershell_script_block`; script text is capped at 8,000 characters and its path, block ID and message numbers are retained separately. Security IDs 4624/4625/4688/4697/4698/4720/4732 use source `windows_security` and distinct categories; System 7045 uses `windows_system/system_service_install`. Security fields are allowlisted and capped; 4688 command line is capped at 8,000 characters.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`, `src/ichnos/query/api.py`): collection-run `source_metadata_json` stores retained-record queries, audit-policy/config summaries, selected-event counts/limits and actual observations. The metadata is part of the collection-run hash chain and is accessible through `Query.latest_source_metadata`.
- VERIFIED (code: `src/ichnos/collectors/defender.py`): Defender category mapping:

| Defender ID | Category | Parsed details |
| --- | --- | --- |
| 1116 | `defender_detection` | `detection_id`, `detection_time`, `threat_id`, `threat_name`, `severity`, `category`, `detection_source`, `origin`, `detection_type`, `action`, `status_code`, `state`, `error_code`, `error_description`, `additional_actions`, `remediation_user`, `intel_version`, `engine_version`; may also include `file_path`, `source_url`, `source_url_query_stripped`, `process_start_utc`, or fallback `path`. |
| 1117 | `defender_action` | Same detail mapping as 1116, when present. |
| 5007 | `defender_config_change` | `old_value`, `old_setting`, `old_setting_value`, `new_value`, `setting`, `setting_value`, and `value_truncated`, when parseable/present. |

- VERIFIED (code: `src/ichnos/collectors/defender.py`): Defender `Path` parsing recognizes `file:_...` and `webfile:_...`; the latter may include URL and `pid:N,ProcessStart:T` tokens. Query and fragment are removed from parsed source URLs. `ProcessStart` is converted from Windows FILETIME (100-nanosecond ticks since 1601-01-01 UTC) to UTC text. SystemTime fractional precision is truncated to six digits for Python datetime parsing.
- VERIFIED (code: `src/ichnos/collectors/defender.py`): raw XML is retained locally up to 65,536 characters; parsed URL redaction does not redact the raw field.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`): timestamps are serialized in fixed-width UTC text using `%Y-%m-%dT%H:%M:%S.%fZ`; window queries are inclusive at start and exclusive at end.

## Unsupported Sysmon IDs

- VERIFIED (code/tests: `src/ichnos/collectors/sysmon.py`): IDs 2 and 14 have mappings; other unlisted IDs are unsupported. IDs 4, 5, 8, 10, 16, 19–21, 23, 25, and 26 are also mapped.
- TODO (author): consider adding source/category fields to this reference table because `Event` also stores Defender events; the earlier schema table's “always sysmon” description applies only to the Sysmon collector.
