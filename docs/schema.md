# Event schema

## Real code schema

The canonical event object is `Event` in `src/ichnos/schema/event.py`.

| Field | Type | Meaning |
| --- | --- | --- |
| `event_id` | `str` | Deterministic key: `sysmon:<host>:<EventRecordID>`. |
| `timestamp` | `datetime` | UTC timestamp from the Sysmon event, timezone-aware. |
| `host` | `str` | Computer name from the Windows event. |
| `source` | `str` | Always `"sysmon"` for this collector. |
| `source_event_id` | `int` | Original Sysmon event ID as an integer. |
| `category` | `str` | Category name such as `process_create`, `network_connect`, `file_create`, `file_stream`, `dns_query`, `registry_change`, `registry_set`, `sensor_health`. |
| `process_guid` | `str | None` | Sysmon process GUID, when present. |
| `pid` | `int | None` | Process ID, when the event includes one. |
| `image` | `str | None` | Image path for the process related to the event. |
| `command_line` | `str | None` | Command line for event 1 only. |
| `user` | `str | None` | User context from the event, if present. |
| `parent_guid` | `str | None` | Parent process GUID for process create events. |
| `parent_image` | `str | None` | Parent image path for process create events. |
| `file_hash` | `str | None` | SHA256 file hash when the event carries one. |
| `details` | `dict` | Extra parsed fields; JSON-safe dictionary for storage. |
| `raw` | `str` | Original XML string as recorded by Sysmon; preserved as evidence. |

## Design decisions

- UTC everywhere: the schema enforces timezone-aware UTC timestamps and stores them in a canonical UTC format in SQLite. The reason is simple: ordering and comparisons remain deterministic across hosts and time zones.
- `raw` is kept: this preserves evidence exactly as captured, including bytes that may later be needed for investigation or audit. The code comment explicitly warns that the raw XML may contain secrets and must never be sent to external services or an LLM.
- Why `process_guid` instead of only `pid`: PIDs are reused across time and hosts; a GUID gives a safer identity for a process instance.
- Deterministic `event_id`: `event_id` is `sysmon:<host>:<EventRecordID>`. That means re-reading the same log does not create duplicates under the same record ID, but the record ID counter can restart if the log is cleared.
- Untrusted fields: `command_line`, file names, URLs, and other event fields are attacker-controlled data. The collector records them as facts, not as trusted conclusions.
- Hash-chain fields are intentionally not added yet: the current schema does not include a cryptographic chain or signed record integrity model.

## Storage behavior

- SQLite serializes `Event` objects into a single table with JSON for `details` and the original XML in `raw`.
- `details` is intentionally a plain dictionary; integer-like keys come back as strings when read back from JSON.
- The project keeps strict insert methods for normal use; the bulk duplicate-suppression helper is intentionally a separate path (`add_new`) for ingest scenarios where duplicate event IDs are expected.

## Current implementation details

- VERIFIED (code: `src/ichnos/schema/event.py`): `Event` is a frozen dataclass and enforces a timezone-aware timestamp whose UTC offset is zero. The freeze is shallow; `details` is still a mutable dictionary.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/collectors/defender.py`): current collector IDs use `source:host:EventRecordID:sanitisedLogTime`. `sanitisedLogTime` is the raw `<TimeCreated SystemTime="...">` value with every non-alphanumeric character removed. Example shape: `sysmon:<host>:<record-id>:20261025T2152159370530Z`.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): Sysmon `Event.timestamp` starts from the event-data `UtcTime`. If parsed log `SystemTime` differs by more than 30 seconds, timestamp switches to log time. `details["logged_at_utc"]` stores parsed log time; on a large skew, `details["sysmon_utc_time"]` stores event-data time, `details["clock_skew_seconds"]` stores rounded skew as text, and `details["timestamp_source"]` is `log_time`. Otherwise `timestamp_source` is `sysmon_utc_time`.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): Sysmon event categories are `process_create` (1), `network_connect` (3), `file_create` (11), `registry_change` (12), `registry_set` (13), `file_stream` (15), `dns_query` (22), and `sensor_health` (255).
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): additional Sysmon details keys include `MD5`, `IMPHASH`, `target_file`, `stream_name`, `stream_sha256`, `event_type`, `target_object`, `rule_name`, `value_data`, `value_data_truncated`, `sysmon_error_id`, `description`, `timestamp_source`, `logged_at_utc`, `sysmon_utc_time`, and `clock_skew_seconds`. Event 15 zone data may add `zone_id`, `referrer_url`, `host_url`, and `host_url_query_stripped`; non-zone `contents` are capped at 500 characters. Registry `value_data` is capped at 1000 characters.
- VERIFIED (code: `src/ichnos/collectors/defender.py`): Defender category mapping:

| Defender ID | Category | Parsed details |
| --- | --- | --- |
| 1116 | `defender_detection` | `detection_id`, `detection_time`, `threat_id`, `threat_name`, `severity`, `category`, `detection_source`, `origin`, `detection_type`, `action`, `status_code`, `state`, `error_code`, `error_description`, `additional_actions`, `remediation_user`, `intel_version`, `engine_version`; may also include `file_path`, `source_url`, `source_url_query_stripped`, `process_start_utc`, or fallback `path`. |
| 1117 | `defender_action` | Same detail mapping as 1116, when present. |
| 5007 | `defender_config_change` | `old_value`, `old_setting`, `old_setting_value`, `new_value`, `setting`, `setting_value`, and `value_truncated`, when parseable/present. |

- VERIFIED (code: `src/ichnos/collectors/defender.py`): Defender `Path` parsing recognizes `file:_...` and `webfile:_...`; the latter may include URL and `pid:N,ProcessStart:T` tokens. Query and fragment are removed from parsed source URLs. `ProcessStart` is converted from Windows FILETIME (100-nanosecond ticks since 1601-01-01 UTC) to UTC text. SystemTime fractional precision is truncated to six digits for Python datetime parsing.
- VERIFIED (code: `src/ichnos/collectors/defender.py`): raw XML is retained unchanged; parsed URL redaction does not redact the raw field.
- VERIFIED (code: `src/ichnos/store/sqlite_store.py`): timestamps are serialized in fixed-width UTC text using `%Y-%m-%dT%H:%M:%S.%fZ`; window queries are inclusive at start and exclusive at end.

## Lab-seen unsupported Sysmon IDs

- VERIFIED (data): IDs 2, 4, 5, 8, 10, 14, 16, and 23 were seen in lab logs but are not parsed by the current category map. They are counted as unsupported; other unlisted IDs may also occur.
- TODO (author): consider adding source/category fields to this reference table because `Event` also stores Defender events; the earlier schema table's “always sysmon” description applies only to the Sysmon collector.
