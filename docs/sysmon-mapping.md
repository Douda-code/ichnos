# Sysmon mapping

This document describes the supported Sysmon IDs as implemented in `src/ichnos/collectors/sysmon.py`.

## Supported event IDs

| Sysmon ID | Category | Notes |
| --- | --- | --- |
| 1 | `process_create` | Process creation event. Parses `Hashes`, `CommandLine`, parent process metadata, and process fields. |
| 2 | `file_time_change` | File creation-time change; common process fields and target/old/new creation-time details. |
| 3 | `network_connect` | Network connection; stores common process fields and event-specific details. |
| 4 | `sensor_state` | Sysmon service state (`State`, `Version`, `SchemaVersion`, `service_process_id`); no user process fields populated. |
| 5 | `process_terminate` | Process termination (`ProcessGuid` required); stores optional `RuleName`. |
| 8 | `remote_thread` | CreateRemoteThread; source process fields populate the top-level process fields, and target/thread fields are retained in `details`. |
| 10 | `process_access` | ProcessAccess event. |
| 11 | `file_create` | File creation; stores `TargetFilename` and process fields. |
| 12 | `registry_change` | Registry change; records `EventType`, `TargetObject`, optional `RuleName`. No `Details` for this event ID. |
| 13 | `registry_set` | Registry set value; records `EventType`, `TargetObject`, optional `RuleName`, and `Details` as `value_data` with truncation flag. |
| 14 | `registry_rename` | Registry key/value rename; records `TargetObject`, `NewName`, and normalized `EventType=rename`. |
| 15 | `file_stream` | File stream creation; handles ADS names, stream hash, zone transfer URL stripping, and `Hash` singular format. |
| 16 | `config_change` | Sysmon configuration state change. |
| 19 | `wmi_event` | WMI filter registration. |
| 20 | `wmi_event` | WMI consumer registration. |
| 21 | `wmi_event` | WMI consumer-to-filter binding. |
| 22 | `dns_query` | DNS query; stores query name and results. |
| 23 | `file_delete` | File deletion event. |
| 25 | `process_tampering` | Process tampering event. |
| 26 | `file_delete` | File deletion detected. |
| 255 | `sensor_health` | Sysmon error report; stores `sysmon_error_id` and `description`. |

## Field mapping rules

### Event 1 (`process_create`)

- Sysmon field `ProcessGuid` -> `Event.process_guid`
- Sysmon field `ProcessId` -> `Event.pid`
- Sysmon field `Image` -> `Event.image`
- Sysmon field `User` -> `Event.user`
- Sysmon field `CommandLine` -> `Event.command_line`
- Sysmon field `ParentProcessGuid` -> `Event.parent_guid`
- Sysmon field `ParentImage` -> `Event.parent_image`
- Sysmon field `Hashes` -> `file_hash` is the SHA256 value, `details["MD5"]`, `details["IMPHASH"]`

### Event 3 (`network_connect`)

- Common process mapping as above.
- All non-UTC, non-process fields are copied into `details` as plain strings.

### Event 2 (`file_time_change`)

- Common process fields map to the top-level process fields.
- `TargetFilename`, `CreationUtcTime`, `PreviousCreationUtcTime`, and other non-process fields are retained in bounded `details`.

### Event 14 (`registry_rename`)

- Common process fields map to the top-level process fields.
- `TargetObject` and `NewName` are required and mapped to bounded `target_object` and `new_name`; `event_type` is normalized to `rename`.

### Event 8 (`remote_thread`)

- `SourceProcessGuid`, `SourceProcessId`, `SourceImage`, and `SourceUser` map to the top-level process fields.
- Other event fields, including target process and thread-start metadata, are copied to `details`; `TargetImage` is normalized when present.

### Event 11 (`file_create`)

- Common process mapping as above.
- `TargetFilename` -> `details["TargetFilename"]`

### Event 12 (`registry_change`)

- Common process mapping as above.
- `EventType` -> `details["event_type"]`
- `TargetObject` -> `details["target_object"]` (required)
- `RuleName` -> `details["rule_name"]` if not empty and not `"-"`
- No `Details` field is recorded.

### Event 13 (`registry_set`)

- Common process mapping as above.
- `EventType` -> `details["event_type"]`
- `TargetObject` -> `details["target_object"]` (required)
- `RuleName` -> `details["rule_name"]` if not empty and not `"-"`
- `Details` -> `details["value_data"]`, capped at 1000 chars.
- If truncated: `details["value_data_truncated"] = "true"`.

### Event 15 (`file_stream`)

- Common process mapping as above.
- `TargetFilename` -> `details["target_file"]` without any alternate data stream suffix, and `details["stream_name"]` if present.
- `Hash` (singular, for example `MD5=...,SHA256=...,IMPHASH=...`) -> `file_hash` is SHA256 for plain-file entries; for ADS entries, `details["stream_sha256"]` is used and `file_hash` stays `None`.
- `MD5` and `IMPHASH` go into `details` as `MD5` and `IMPHASH` for both plain and ADS events.
- `Contents` -> if it contains `[ZoneTransfer]`, parse `ZoneId`, `ReferrerUrl`, and `HostUrl` using the regex `r"(ZoneId|ReferrerUrl|HostUrl)=([\S]*)"`. Strip query strings and fragments from both URL values before storing. Set `details["host_url_query_stripped"] = "true"` when anything was removed. Otherwise store `details["contents"]` truncated to 500 chars.

### Event 22 (`dns_query`)

- Common process mapping as above.
- All non-UTC, non-process fields are copied into `details` as plain strings.

### Event 255 (`sensor_health`)

- `ID` -> `details["sysmon_error_id"]`
- `Description` -> `details["description"]`
- No process fields are populated.

## Special handling

- SHA256 extraction: the project reuses `_split_hashes` to read `Hash` and `Hashes` strings, which look like `MD5=...,SHA256=...,IMPHASH=...`.
- Alternate data streams: the parser looks for a colon after the drive letter, so `C:\path\file.exe:Zone.Identifier` becomes `target_file = "C:\\path\\file.exe"` and `stream_name = "Zone.Identifier"`.
- URL stripping: the URL parser removes the query string and fragment before storing `referrer_url` and `host_url`; the code sets `host_url_query_stripped` as a marker when anything was removed.
- Truncation: `value_data` is capped at 1000 chars, and `contents` is capped at 500 chars.

## Not yet supported

- Other Sysmon event IDs not in the `parse_sysmon_xml` category map. Parser support does not imply that active Sysmon configuration records an event type.

## Current parser and identity notes

- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): the complete current category map is 1 `process_create`, 2 `file_time_change`, 3 `network_connect`, 4 `sensor_state`, 5 `process_terminate`, 8 `remote_thread`, 10 `process_access`, 11 `file_create`, 12 `registry_change`, 13 `registry_set`, 14 `registry_rename`, 15 `file_stream`, 16 `config_change`, 19–21 `wmi_event`, 22 `dns_query`, 23/26 `file_delete`, 25 `process_tampering`, and 255 `sensor_health`.
- VERIFIED (code: `src/ichnos/sanitize.py`, `src/ichnos/collectors/sysmon.py`): `<unknown process>` in `Image` or `ParentImage` is normalized to `None`.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): `event_id` has the form `sysmon:<Computer>:<EventRecordID>:<sanitised SystemTime>`. The collector removes all non-alphanumeric characters from the raw `TimeCreated/@SystemTime` value. The same raw event yields the same ID; a repeated record number with a different log time yields a different ID.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): parser `Event.timestamp` normally uses event-data `UtcTime`. When parsed log `SystemTime` differs by more than 30 seconds, it uses log time instead. `details["logged_at_utc"]` is the parsed log timestamp; on a large skew, `details["sysmon_utc_time"]` retains original event-data time, `details["clock_skew_seconds"]` contains rounded skew text, and `details["timestamp_source"]` is `log_time`. Otherwise `timestamp_source` is `sysmon_utc_time`.
- VERIFIED (code: `src/ichnos/collectors/sysmon.py`): event 1 may add `MD5` and `IMPHASH`; event 15 may add `target_file`, `stream_name`, `stream_sha256`, `zone_id`, `referrer_url`, `host_url`, and `host_url_query_stripped`; events 12/13 use `event_type`, `target_object`, and optional `rule_name`; event 13 uses `value_data` and `value_data_truncated`; event 255 uses `sysmon_error_id` and `description`. These keys are conditional on source fields being present.
- VERIFIED (code/tests): IDs 2 and 14 are now parsed with fixture-backed mappings. Other IDs outside the category map remain unsupported and are counted.
- UNVERIFIED: existing entries in this file marked as supported remain the parser's supported list; verify configuration-specific fields against representative records when the Sysmon schema or config changes.
