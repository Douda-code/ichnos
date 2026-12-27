# Forensic & Architectural Gap Analysis (Pre-AI Readiness)

This audit compares the current Ichnos implementation (`src/ichnos/`) against standard Windows DFIR methodology (SANS FOR500/FOR508, Harlan Carvey's *Windows Forensic Analysis*, Sysmon/Sigma best practices, RFC 3227) and agentic SOC/DFIR research (Structured Evidence Graphs, *DFIR-Metric*, *ProvSEEK*, and frontier security AI architectures such as Gemini Titanium's emphasis on deterministic tool grounding).

Core premise: **an AI summarizer or planner is only as reliable as the deterministic evidence, entity resolution, and coverage truth beneath it.**

---

## 1. Telemetry & Collector Blind Spots

| Area | Current State in Codebase | Gap vs. DFIR Literature | Impact if Unfixed |
| --- | --- | --- | --- |
| **Sysmon Event IDs** (`src/ichnos/collectors/sysmon.py`) | Parses `{1, 3, 4, 5, 11, 12, 13, 15, 22, 255}`. | Missing **ID 8** (`CreateRemoteThread`), **ID 10** (`ProcessAccess`), **ID 16** (`ConfigStateChanged`), **IDs 19–21** (`WmiEvent`), **IDs 23/26** (`FileDelete`), **ID 25** (`ProcessTampering`). | Process injection, hollowing/tampering, LSASS memory reads, WMI fileless persistence, mid-window config changes, and payload self-deletion are invisible. |
| **Script & LOLBin Execution** | Only `process_create` command lines (when Sysmon is active). | No **PowerShell Operational ID 4104** (Script Block Logging). | Base64-encoded or in-memory PowerShell payloads (`-enc`, `IEX`, `DownloadString`) stay opaque. |
| **Native Windows Security/System Events** | `winlog.py` reads 1102/104 only; `wfp.py` reads 5156/5154 opt-in. | Missing **4624/4625** (logon types 2/3/10/9, failed logons), **4688** (fallback process creation without Sysmon), **4697 / System 7045** (service installation timestamps), **4698** (scheduled task creation XML), **4720 / 4732** (local account/admin group changes). | No authentication context (RDP/network vs interactive), no timestamped service/task creation events when Sysmon wasn't present, and no fallback process log without Sysmon. |
| **Retroactive Execution & Persistence** (`download_tags.py`, `services.py`, `scheduled_tasks.py`, `live.py`) | Top-level `Downloads` `Zone.Identifier`, current services/tasks, `Run`/`RunOnce` + Startup folders. | Missing **Prefetch (`*.pf`)**, **Amcache (`Amcache.hve`)**, **Shimcache (`AppCompatCache`)**, **LNK/JumpLists**, **WMI `root\subscription`**, **BITS jobs**, **Chromium `History`** (`downloads`, `downloads_url_chains`, `visits`), and extended Registry persistence (`Winlogon`, `IFEO`, `AppInit_DLLs`). | If Sysmon was absent or its circular log wrapped, Ichnos has zero execution history and cannot trace multi-hop download URL chains or browser page context. |
| **Encoding & Log-Start Truth** (`sysmon.py`, `defender.py`, `coverage.py`) | `wevtutil` uses `mbcs`/`utf-8` pipe; `coverage.py` tracks `oldest_stored` in SQLite and `config_hash` across `collection_runs`. | Non-ANSI path characters can be lost via `wevtutil` (`docs/notes.md`); `collection_runs` records oldest *fetched* event rather than true oldest event in the `.evtx` log (`/rd:false /c:1`), and Sysmon XML rule coverage isn't summarized. `coverage.py` `_SOURCES` omits `windows_wfp`, `windows_services`, `scheduled_tasks`, `targeted_analysis`. | A "covered" window may still silently omit categories due to Sysmon config exclusions or non-ANSI path corruption. |

---

## 2. Storage, Pivoting & Evidence-Graph Gaps ("Garbage In -> Garbage AI Out")

- **Thin Facts Layer (`src/ichnos/findings/facts.py`):** Currently contains only `related_processes()`. There is no typed **Structured Evidence Graph** uniting disparate records (e.g., matching a Defender `webfile:_...` event, a `Zone.Identifier` tag, a Chromium `downloads_url_chains` row, a Sysmon ID 1 `process_create`, a `signature_check` `tool_analysis` event, and a Prefetch entry into one canonical file/process/endpoint entity). Research on agentic SOC/DFIR (*ProvSEEK*, *DFIR-Metric*) shows entity disjointedness is a primary driver of LLM correlation hallucinations.
- **No Event Deduplication or Burst Grouping (`src/ichnos/findings/rules.py`):** Repeated records (e.g., 50µs-apart 32/64-bit registry events or 45 Defender 5007 changes/sec observed in lab runs) are not collapsed before counting/scoring.
- **Python Linear Scans in Pivots (`src/ichnos/store/sqlite_store.py`, `src/ichnos/query/api.py`):** `events` has indexes on `timestamp`, `process_guid`, `parent_guid`, `category`, and `chain_seq`, but none on `source`, `image`, `file_hash`, `pid`, or `user`. `events_for_file`, `events_for_program`, and `events_for_destination` filter windows in Python; `events_for_user` and `events_for_pid_near` do not exist yet.

---

## 3. Findings Engine, Baseline & Targeted Triage Gaps

- **Minimal Baseline (`src/ichnos/findings/baseline.py`):** Contains only 2 lab entries (`Edge autostart reset`, `VMware Tools console child`). Without a richer data-driven baseline (e.g., verified Microsoft/OS-signed publishers in protected directories + documented updater/OS noise), investigations over real Windows hosts generate noise that overwhelms non-experts and AI summarizers alike.
- **Missing Behavioral Rules (`src/ichnos/findings/rules.py`):** No deterministic rules yet for:
  1. **LOLBin / Encoded Script Execution** (e.g., `powershell -enc`, `mshta`, `rundll32`, `regsvr32`, `certutil -urlcache`, `bitsadmin`).
  2. **Unsigned or Newly Downloaded Executables Running from User-Writable Paths** (`Downloads`, `Temp`, `AppData`, `Users\Public`) correlated with `signature_check` and `Zone.Identifier`.
  3. **Process Injection / Tampering / Credential Access** (Sysmon 8, 10, 25).
  4. **Persistence Creation & Anomaly Scoring** (new service 4697/7045, task 4698, WMI 19–21, suspicious `Run` targets in user-writable folders).
  5. **Logon & Account Changes** (4624 remote/network logons, 4625 bursts, 4720/4732 account/admin additions).
- **Limited PE Triage (`src/ichnos/targeted.py`):** Has `hash_file`, `signature_check`, and `yara_scan`, but lacks lightweight pure-Python PE metadata inspection (compile timestamp, section entropy, imported DLLs/APIs, signature-vs-path mismatch) and opt-in external hash lookup.

---

## 4. Lessons from AI-SOC Research & Gemini Titanium

- **Frontier Security AI (e.g., Gemini Titanium, Dec 2026):** Achieves higher accuracy with ~40% fewer tool calls because it operates over crisp, structured security primitives and multi-step verification rather than raw dumps. (Gemini Titanium itself is access-controlled under Google's Fairwind Beacon program; Ichnos remains local-first and model-agnostic.)
- **Anti-Hallucination Architecture:** Agentic DFIR benchmarks (*DFIR-Metric*, Elastic Security Labs) confirm that LLMs should query a **Structured Evidence Graph** via bounded deterministic tools, emit explicit `"insufficient evidence"` when graph paths are missing, and pass every claim through a deterministic citation checker (`event_id` + graph node verification).

---

## 5. Recommended Pre-AI Upgrade Sequence (Revised Phase 2)

1. **Phase 2A — Deeper Native Telemetry & Coverage Truth:** Expand Sysmon (`8, 10, 16, 19–21, 23/26, 25`), add PowerShell `4104` and Security/System (`4624, 4625, 4688, 4697/7045, 4698, 4720/4732`), query true oldest `.evtx` log timestamp (`/rd:false /c:1`), and inspect active Sysmon rule coverage.
2. **Phase 2B — Retroactive Disk, Execution & Browser Artifacts:** Add Chromium-family `History` plugin (`downloads`, `downloads_url_chains`, `visits` via locked-file-safe copy), Prefetch/LNK/WMI/BITS/Amcache-or-Shimcache triage, and lightweight PE metadata inspection (`targeted.py`).
3. **Phase 2C — Structured Evidence Graph, Deduplication & Behavioral Rules:** Add SQLite indexes + `events_for_user` pivot, event deduplication/burst collapsing, typed `facts.py` entity-relation graph, expanded data-driven `baseline.py`, behavioral findings rules (LOLBins, unsigned user-writable binaries, injection/tampering, persistence/auth), opt-in external hash lookup, and expanded scenario answer keys.
