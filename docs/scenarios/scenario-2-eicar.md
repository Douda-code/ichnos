# Scenario 2 Answer Key — EICAR Download, Quarantine, and Allow Setting

- Scenario ID: `scenario-2-eicar`
- Scenario name: EICAR test file download, Defender detection/quarantine, user Allow setting
- Reference notes: [notes.md](../notes.md#L65)
- Expected outcome: `av_detection_present`

## Questions Ichnos should answer

- **Q1 (Step A — What arrived?):** What source URL and file path were recorded for the detected download?
  - Expected status: `answered`
  - Required rule: `download_source`
  - Required evidence: Defender 1116 `source_url` (and Zone.Identifier if present)
- **Q2 (Step B — What ran / AV detection?):** What did Defender detect/do and which process matched?
  - Expected status: `answered`
  - Required rules: `av_detection`, `process_activity`
  - Required evidence: Defender 1116, Defender 1117, matched Sysmon `process_create`
- **Q3 (Step C — Network):** What connections occurred near the download, and what cannot be confirmed?
  - Expected status: `partly`
  - Required rule: `network_activity`
  - Required caveat: program-name-and-time joins are weaker than process-instance or full-path/hash matches; destination names may be reverse lookups or unlogged DNS
- **Q4 (Step D — What changed?):** Did Defender's per-threat default action change, and is the actor known?
  - Expected status: `partly` (setting change `ThreatIDDefaultAction` recorded, actor unknown)
  - Required rule: `threat_setting_changed`
  - Required claim: `no user or process`
