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

## Lessons learned (round 2)

- VERIFIED (data): Sysmon DNS (ID 22) and network (ID 3) events can carry a `UtcTime` days away from the log's `TimeCreated` (observed offset: about 2 days 4.5 hours; process, file, and registry events agreed). Queries using `UtcTime` hid those events. VERIFIED (code: `src/ichnos/collectors/sysmon.py`): when the two clocks differ by more than 30 seconds, `Event.timestamp` uses log time and `details` keeps `sysmon_utc_time`, `logged_at_utc`, `clock_skew_seconds`, and `timestamp_source`. UNEXPLAINED: the cause; snapshot revert is only a guess.
- VERIFIED (data): `EventRecordID` restarts after a snapshot revert (Defender record numbers 503–505 repeated across runs). VERIFIED (code: `src/ichnos/collectors/sysmon.py`, `src/ichnos/collectors/defender.py`): `event_id` includes sanitized log `SystemTime`, so a restarted counter with a different log time does not collide with an existing event ID. The same collision risk applies after log clearing.
- VERIFIED (data): Defender 1116 and 1117 events for one detection share a Detection ID. One incident can have several 1116 events while only one carries PID, process start time, and URL; another observed file path ended in `->eicar.com`. VERIFIED (code: `src/ichnos/query/api.py`, `src/ichnos/playbooks/detection.py`): the playbook groups by `detection_id`, and detection-chain process matching uses the first time-ordered sibling with both PID and process start time. UNVERIFIED: the first event is a finding inside the archive.
- VERIFIED (data): Defender's `Path` field can hold `pid:N,ProcessStart:T`, where `T` is a Windows FILETIME (100-nanosecond ticks since 1601-01-01 UTC). VERIFIED (code: `src/ichnos/collectors/defender.py`, `src/ichnos/query/api.py`): this becomes a process start timestamp and is matched to Sysmon `process_create` by PID and start time, because PIDs are reused.
- VERIFIED (data): Defender `TimeCreated` has seven fractional digits. VERIFIED (code: `src/ichnos/collectors/defender.py`): the parser truncates to six digits for Python datetime parsing.
- VERIFIED (data): most Defender 5007 events were noise; one burst contained about 45 in a second. One observed `ThreatIDDefaultAction\<threat id> = 0x6` value followed the user's “Allow on device” action in both lab runs. The 5007 event has no user or process, so its actor cannot be determined from that event. VERIFIED (doc: https://learn.microsoft.com/en-ca/powershell/module/defender/set-mppreference?view=windowsserver2022-ps): action value 6 means Allow. UNVERIFIED: the per-threat-ID key uses the same codes as severity-level settings. UNEXPLAINED: Defender logged quarantine 35 seconds after the allow setting in the second run, and the threat name changed between runs for the same URL. UNVERIFIED: an allow setting stops Defender reporting that threat; this was not confirmed in the lab.
- VERIFIED (data): for a browser download, Defender pointed to Chromium's quarantine helper (`--utility-sub-type=quarantine.mojom.Quarantine`), not the downloader. VERIFIED (doc: https://chromium.googlesource.com/chromium/src/+/4cae89987177/components/services/quarantine/): Chromium's quarantine README says the service can run in a Windows utility process when the out-of-process feature is enabled.
- VERIFIED (data): Edge made its own name lookups: `msedge.exe` connected to the VM resolver on port 53, visible only as network events without query text; no Sysmon ID 22 event for those Edge lookups appeared. VERIFIED (doc: https://learn.microsoft.com/en-us/answers/questions/1323904/sysmon-dns-query-is-not-working, https://docs.dns0.eu/known-issues/chromium-based-browsers): these sources describe Chromium browsers using a built-in DNS resolver and report missing Sysmon DNS events for Edge. UNVERIFIED (doc link): the SwiftOnSecurity issue URL was inaccessible during this documentation update; TODO (author): check what it establishes.
- VERIFIED (data): Sysmon `DestinationHostname` was a reverse lookup of the destination IP, not the name the program asked for.
- VERIFIED (data): the stock community config observed in the lab logged network connections only for selected “suspicious” paths and tools; Edge in Program Files was not logged. With a config whose only `NetworkConnect` group was an empty exclude, Edge connections were logged. A config with an empty exclude group plus a 20-rule exclude group did not log `curl.exe`. UNEXPLAINED: how Sysmon combines those groups. A short-lived `curl.exe` connection was logged with `Image` `<unknown process>`.
- VERIFIED (data): logging all network events produced about 35 events in one minute of browsing. During lab setup, the Sysmon driver queue overflowed and reported thousands of dropped registry events; none were near the scenario times.
- VERIFIED (data): Sysmon's lab log was circular with a 64 MB cap, so older evidence expires. TODO (author): record the oldest available record on every collection run.
- VERIFIED (data): two real registry records about 50 microseconds apart had different `EventRecordID`s but the same process and key. UNVERIFIED: 32/64-bit registry views caused the duplicate observations. Count distinct activity only after deciding on a deduplication rule.
- VERIFIED (data): Windows rendered `Message` text substituted `%1/%2/%3` inside URLs; the collector must parse XML. VERIFIED (doc: https://system32.eventsentry.com/sysmon/event/15): the ID 15 template uses numbered placeholders.
- VERIFIED (data): in a `Zone.Identifier` ID 15 event, `Hash` was the stream hash, not the file hash; the file hash was on the plain-file event.
- VERIFIED (data): a Defender odd-`Path` fallback once leaked a query string before a test caught it; passing tests did not expose it until the test covered that case. VERIFIED (process): review `git diff` and run pytest from the project root; verify that guard tests fail when guarded behavior is broken. Pasted scripts can contain leading spaces and cause `IndentationError`; prompt-like `C:\...>` text is not a PowerShell command. Running from the project root also keeps the database path where expected.

## Scenario results

- Scenario 1 (normal 7-Zip install): VERIFIED (data): answered the download origin (browser process, referrer page, file host, installer SHA256), installer registry writes (context-menu handlers, uninstall publisher), and a later program launch (compatibility-store entries). Partly answered network activity because the config matched only some programs. Missing: installer-written files beyond matched `file_create` rules, services, and scheduled tasks.
- Scenario 2 (EICAR download, Defender quarantine, user selects Allow): VERIFIED (data): answered detection and quarantine times, threat name, source URL, process by PID and start time, and a `ThreatIDDefaultAction = 0x6` change. Missing: who changed the setting and which browser connection was the download, because the destination names were unavailable.
- TODO (author): rewrite the lessons in your own words.
