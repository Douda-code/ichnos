# Scenario 1 Answer Key — Normal 7-Zip Install

- Scenario ID: `scenario-1-7zip`
- Scenario name: Normal 7-Zip installer download and installation (no AV detection)
- Reference notes: [notes.md](../notes.md#L64)
- Expected outcome: `indicators_present` (download origin, process execution, and installer system writes are recorded; no AV verdict)

## Questions Ichnos should answer

- **Q1 (Step A — What arrived?):** Where did the 7-Zip installer come from?
  - Expected status: `answered`
  - Required rule: `download_source`
  - Required evidence: Zone.Identifier (`download_tag`) and/or Sysmon ID 15 (`file_stream`)
- **Q2 (Step B — What ran?):** Which process ran the installer and what was its parent?
  - Expected status: `answered`
  - Required rule: `process_activity`
  - Required evidence: Sysmon ID 1 (`process_create`) for installer and termination (`process_terminate`) if logged
- **Q3 (Step C — Network):** What network activity occurred near the download?
  - Expected status: `partly` (this scenario's connection is only tied to the time window, not the installer process; config only matched selected programs and destination hostnames may be reverse lookups or absent)
  - Required rule: `network_activity`
  - Required caveat: program-name-and-time joins are weaker than process-instance or full-path/hash matches; Sysmon config coverage limits still apply
- **Q4 (Step D — What changed?):** What registry keys, files, services, or tasks were created/modified?
  - Expected status: `answered`
  - Required rules: `persistence_writes`, `system_changes`
