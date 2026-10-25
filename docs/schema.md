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
