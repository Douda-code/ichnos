# References

| Topic | URL | Type | Date read |
| --- | --- | --- | --- |
| Sysmon events, filtering, process GUID, and event ID 4 | https://learn.microsoft.com/sysinternals/downloads/sysmon | Primary | TODO (author) |
| Sysmon event descriptions, including service state change (ID 4) | https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events | Primary | TODO (author) |
| Security log clear (event 1102) | https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102 | Primary | TODO (author) |
| Log-clear analytics (1102, 104, stopping Event Log service, deleting `.evtx`) | https://car.mitre.org/analytics/CAR-2016-04-002/ | Secondary | TODO (author) |
| Defender per-threat action codes (6 = Allow) | https://learn.microsoft.com/en-ca/powershell/module/defender/set-mppreference?view=windowsserver2022-ps | Primary | TODO (author) |
| Same action codes, practical notes | https://www.saotn.org/windows-server/windows-defender-turn-off-routine-remediation-disableroutinelytakingaction/ | Secondary | TODO (author) |
| Chromium quarantine service and Windows utility-process note | https://chromium.googlesource.com/chromium/src/+/4cae89987177/components/services/quarantine/ | Primary source code | TODO (author) |
| Chromium quarantine source URL supplied in the original research notes; this revision was not accessible during this documentation update | https://chromium.googlesource.com/chromium/src/+/82fcc3cffb3179a0b4f76241b34f4f0256eedd54/components/services/quarantine | Unverified source link | TODO (author) |
| Sysmon ID 15 event template | https://system32.eventsentry.com/sysmon/event/15 | Secondary | TODO (author) |
| Sysmon DNS query troubleshooting thread (Edge ID 22 observation) | https://learn.microsoft.com/en-us/answers/questions/1323904/sysmon-dns-query-is-not-working | Secondary, forum | TODO (author) |
| SwiftOnSecurity config issue cited in lab notes; link availability and evidentiary value need author review | https://git.tdem.in/SwiftOnSecurity/sysmon-config/issues/177 | Unverified secondary, forum | TODO (author) |
| Chromium built-in DNS resolver notes | https://docs.dns0.eu/known-issues/chromium-based-browsers | Secondary | TODO (author) |
| Filtering Platform Connection audit, 5156 and 5154, default and volume | https://learn.microsoft.com/fr-fr/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd772749(v=ws.10) | Primary | TODO (author) |
| Event 5156 fields | https://system32.eventsentry.com/security/event/5156 | Secondary | TODO (author) |
| SNI and Encrypted Client Hello | https://en.wikipedia.org/wiki/Server_Name_Indication | Secondary | TODO (author) |
| ECH coverage in browsers (conflicting) | https://blog.send.win/how-encrypted-client-hello-protects-your-browsing-privacy/ | Secondary | TODO (author) |

## Source notes

- VERIFIED (doc: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102): event 1102 is generated when the Windows Security audit log is cleared and carries subject account fields.
- VERIFIED (doc: https://car.mitre.org/analytics/CAR-2016-04-002/): the reference discusses System event 104 and removal of `.evtx` files after stopping the Event Log service.
- VERIFIED (doc: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon): Sysmon event 4 reports service state, ID 1 includes a process GUID, and event filtering can omit matching event types.
- VERIFIED (doc: https://learn.microsoft.com/en-ca/powershell/module/defender/set-mppreference?view=windowsserver2022-ps): `ThreatIDDefaultAction_Actions` value 6 is Allow.
- VERIFIED (doc: https://chromium.googlesource.com/chromium/src/+/4cae89987177/components/services/quarantine/): Chromium's quarantine service README says it runs in a Windows utility process when its out-of-process quarantine feature is enabled.
- VERIFIED (doc: https://docs.dns0.eu/known-issues/chromium-based-browsers): this source describes Chromium-based browsers using a built-in DNS resolver by default. It does not establish what the Ichnos lab captured; that observation is recorded separately as VERIFIED (data).
- VERIFIED (doc: https://system32.eventsentry.com/sysmon/event/15): the ID 15 event template uses numbered insertion placeholders. The lab observation that Windows rendered messages altered URL characters is recorded separately as VERIFIED (data).
- VERIFIED (doc: https://learn.microsoft.com/en-us/answers/questions/1323904/sysmon-dns-query-is-not-working): a Microsoft Q&A thread documents a missing ID 22 report for Edge and discusses DNS query configuration. The thread alone does not prove a general browser limitation.
- UNVERIFIED: the originally supplied Chromium commit `82fcc3cffb3179a0b4f76241b34f4f0256eedd54` was inaccessible in the research tool; the working Chromium source link above is a different revision. TODO (author): confirm whether the originally cited revision is required.
- UNVERIFIED: the originally supplied Microsoft Defender URL used `remove-msft-mppreference`, but the verified action-value documentation is the `Set-MpPreference` reference above. TODO (author): review the intended source citation.

## DFIR, Windows Telemetry & AI-SOC Research Notes (2026-12-27)

- **Windows DFIR Execution & Persistence (SANS FOR500/FOR508, Harlan Carvey *Windows Forensic Analysis Toolkit*, Velociraptor):** Core non-log artifacts required when logs wrap or Sysmon is absent include Prefetch (`C:\Windows\Prefetch\*.pf` run counts and last/prior run times), `Amcache.hve` (SHA-1 and binary metadata), Shimcache/`AppCompatCache`, SRUM (`SRUDB.dat` network bytes per app/SID), LNK/JumpLists, USN Journal (`$UsnJrnl`), WMI `root\subscription`, and BITS jobs (`Get-BitsTransfer`).
- **Sysmon & Native Windows Logs (Sigma / MITRE CAR best practices):** High-signal telemetry beyond basic process/network events includes Sysmon IDs `8` (`CreateRemoteThread`), `10` (`ProcessAccess`), `16` (`ConfigStateChanged`), `19–21` (WMI persistence), `23`/`26` (`FileDelete`), `25` (`ProcessTampering`); PowerShell Operational ID `4104` (Script Block Logging captures de-obfuscated executed code); and Security/System IDs `4624`/`4625` (Logon Type & Sub-Status), `4688` (process creation fallback), `4697`/`7045` (service install), `4698` (scheduled task XML), and `4720`/`4732` (account/admin group changes).
- **Chromium Browser Forensics:** Edge (`%LOCALAPPDATA%\Microsoft\Edge\User Data\<Profile>\History`) and Chrome (`...\Google\Chrome\User Data\<Profile>\History`) share SQLite tables `downloads`, `downloads_url_chains` (redirect provenance), `urls`, and `visits` using Chromium WebKit microsecond epochs (since `1601-01-01 UTC`); live browsers lock `History`, requiring a read-only copy alongside `-wal`/`-shm`.
- **Agentic SOC/DFIR & Anti-Hallucination (*DFIR-Metric*, *ProvSEEK*, Elastic Security Labs, Gemini Titanium Dec 2026):** LLM agents fail on raw logs due to entity disjointedness, context rot, and tool-output hallucination. Structured Evidence Graphs (typed entity/relation nodes queried via bounded tools, explicit `"insufficient context"` outputs, and deterministic citation/fact-checking) plus sharp deterministic tools (echoing Gemini Titanium's ~40% fewer tool calls via structured tooling) are prerequisites before adding an AI layer. Gemini Titanium itself is access-controlled under Google's Fairwind Beacon program; Ichnos stays independent, local-first, and model-agnostic.
