# Ichnos notes

## Lab rules

- No real malware ever. Use harmless stand-ins such as the EICAR test file and official installers.
- VM adapter NAT only when needed; never Bridged.
- Keep the VM disconnected for snapshots and scenarios, unless a task explicitly requires network access.
- No shared folders.
- Before any scenario with possibly dangerous software, turn OFF clipboard and drag-and-drop first, and reopen them only after reverting to a clean snapshot.
- Treat anything coming out of the VM as untrusted data; never run it on the host.
- Snapshots: `clean-base` (updates + Sysmon + Python, offline) and `ichnos-ready` (plus Ichnos). Revert, never edit snapshots.

## Lessons learned

- Comparing `tzinfo` (an object) with a `timedelta` never matches even if both print as UTC / `0:00:00`. Compare types and offsets, not the printed form. The correct check is `utcoffset() != timedelta(0)`.
- `0:00:00` is the UTC offset, not a time of day. Store UTC and convert to local time only for display.
- `frozen=True` on `Event` is shallow: the `details` dict can still be mutated.
- `wevtutil` returns events newest first; query by timestamp, not log order.
- UNVERIFIED: network events seem to be logged slightly later than they happened (Sysmon `TimeCreated` vs `UtcTime` differed by about 16 seconds once).
- Ancestor chains stop where the parent `process_create` is not in the database (only the newest N events are read). That is a coverage limit, not a bug; the investigator must report incomplete chains.
- Encoding: `wevtutil` piped output uses the system ANSI code page (verified: umlauts arrive as single bytes). Characters outside that code page (tested with Greek) arrive as literal `?` and cannot be recovered. Known limitation; planned fix: read events via the Windows Event Log API (`EvtQuery`) instead of `wevtutil`. Only `read_sysmon_events` would change.
- The rendered `Message` text of an event is unsafe to parse: Windows substitutes `%1/%2/%3` in the message template, which corrupted URLs containing `%3A` and `%2F`. Always parse the XML.
- `.strip()` on field values slightly alters evidence; `raw` keeps the original.
- `_split_event_xml` uses string searching; fine for `wevtutil` output but fragile.
- UNVERIFIED: `SQLiteStore.add_new` uses `INSERT OR IGNORE`, which would also ignore non-duplicate constraint failures and count them as duplicates. Review `add_new` and decide.
- `details` must be JSON-safe; integer dict keys come back as strings.
- Future service: SQLite connections are per-thread; consider WAL mode.
- Missing test: a duplicate inside `add_many` should roll back the whole batch.
- Routine noise exists. Example: VMware Tools (`vmtoolsd.exe`) starts `cmd.exe`, which runs `ipconfig.exe`; Edge deleting its own Run key value is routine. The analyzer must separate routine activity from user-caused activity.
- Sysmon can only record from install time onward.
- Sysmon config (hash prefix `055FEBC6`) is mostly include-based for registry, file create, stream hash, network, and process terminate: for those types, "no event" means "no rule matched", not "it did not happen". `ProcessCreate` and `DnsQuery` are exclude-based, so excluded processes are invisible to Ichnos.
- Sysmon dropped events from its driver queue during VM setup (sensor_health category, ID 255 "QUEUE"); none were near the 7-Zip scenario. Ichnos must store the Sysmon config hash with the data and report coverage gaps.
- UNVERIFIED/unexplained: `-c` reported image loading disabled, yet drop reports list `ImageLoad`; "media is write protected" configuration errors preceded several queue drops.
- For file_stream (ID 15), the `Hash` of a `:Zone.Identifier` event is the hash of the stream, not the file; the file hash is on the plain event.

## Scenario 1 (7-Zip install) result

- Q1: TODO (author): fill in answered / partly / missing by hand.
- Q2: TODO (author): fill in answered / partly / missing by hand.
- Q3: TODO (author): fill in answered / partly / missing by hand.
- Q4: TODO (author): fill in answered / partly / missing by hand.
