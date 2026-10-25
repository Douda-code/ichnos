# Sysmon mapping

This document describes the supported Sysmon IDs as implemented in `src/ichnos/collectors/sysmon.py`.

## Supported event IDs

| Sysmon ID | Category | Notes |
| --- | --- | --- |
| 1 | `process_create` | Process creation event. Parses `Hashes`, `CommandLine`, parent process metadata, and process fields. |
| 3 | `network_connect` | Network connection; stores common process fields and event-specific details. |
| 11 | `file_create` | File creation; stores `TargetFilename` and process fields. |
| 12 | `registry_change` | Registry change; records `EventType`, `TargetObject`, optional `RuleName`. No `Details` for this event ID. |
| 13 | `registry_set` | Registry set value; records `EventType`, `TargetObject`, optional `RuleName`, and `Details` as `value_data` with truncation flag. |
| 15 | `file_stream` | File stream creation; handles ADS names, stream hash, zone transfer URL stripping, and `Hash` singular format. |
| 22 | `dns_query` | DNS query; stores query name and results. |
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

- IDs 2, 4, 5, 8, 10, 14, and other Sysmon event IDs not in the `parse_sysmon_xml` category map.
- The project does not yet implement a larger classifier or coverage-gap report for missing Sysmon data.
