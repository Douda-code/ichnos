# Ichnos

Ichnos is a small Python package for storing and querying event records in SQLite.

## Project layout

- `src/ichnos/` - package source
- `tests/` - test suite

## Setup

From the project root, create and activate a virtual environment if you want an isolated environment:

```bash
python -m venv .venv
.venv\Scripts\activate
```

Then install the project in editable mode:

```bash
python -m pip install -e .
```

## Run tests

```bash
python -m pytest -q
```

## Example usage

```python
from ichnos.schema.event import Event
from ichnos.store import SQLiteStore

# see tests/test_store.py for full examples
```

## Offline evidence bundles

Copy evidence artifacts into a new, checksummed bundle, then verify or import it:

```powershell
ichnos bundle create .\copied-evidence .\evidence-bundle --source-host LAB-HOST
ichnos bundle verify .\evidence-bundle
ichnos collect-offline .\evidence-bundle
```

The bundle operation never changes the copied source files and refuses to overwrite an existing output. Import verifies the manifest and every artifact before parsing. Current history support reads copied Chromium `History` databases under `browser\chromium\...`, imports download rows and URL redirect chains only, and strips URL credentials, query strings, and fragments. It does not parse visits, LNK/Jump Lists, native WMI/BITS data, or registry hives. Prefetch support currently validates only raw, uncompressed headers. PE and OOXML metadata are available through the audited, level-2 `file_metadata` tool; all parsing is local and bounded.

## Deterministic investigation protocol

Run a standard local evidence check with `ichnos run`. Collection is included; you do not need to run `ichnos collect` first. The UTC lookback defaults to the last hour and accepts `--hours N` (up to 8,760). For example, `ichnos run --hours 6` checks the last six hours. Default output gives one of three states—recorded evidence in the window, possible results with incomplete coverage, or no match from implemented checks—then shows at most two main findings, only relevant coverage gaps, and one next action. Wording describes recorded evidence and does not establish malicious activity. Secondary findings and detailed checks remain available in `ichnos run --json`, which prints the complete versioned JSON result (schema version 2), including raw findings, checks, stages, citations, and coverage details. `ichnos protocol list` remains available for debugging and shows the ordered stages, dependencies, and internally routed subprotocols. The command uses configured bounded collectors, continues when an individual collection source fails, verifies integrity before exposing evidence, reports coverage and limitations, then runs the existing deterministic findings rules. Service and scheduled-task inventory snapshots alone are not treated as registration changes. It does not call AI, external plugins, network feeds, or state-changing tools. A later scheduler can invoke this same CLI command; continuous monitoring is not implemented.

Results use a versioned JSON schema and distinguish findings requiring review from no notable findings under observed coverage and insufficient/unknown coverage; no outcome claims that the device is normal or safe. Checkpoints and citations are included in the JSON result. A privacy-minimized comparison snapshot is stored locally as `protocol-state.json` under the configured data directory; host/database identity and finding fingerprints are hashed, and raw event fields are not copied into the snapshot. Snapshots are not encrypted. Local CVE/advisory reference data can be loaded for triage only; no live feed fetching is performed.

## Optional AI foundation

`ichnos ask "question" --allow-ai` is an explicit opt-in entry point. The current default provider is deliberately unavailable, so the command reports that no provider is configured and never falls back to a network service. The provider interface, bounded/redacted context builder, read-only audited tool-plan boundary, and citation verifier are available for local deterministic tests and future provider integrations. No raw XML, command lines, file paths, credentials, or provider telemetry are sent by this foundation. See [docs/status.md](docs/status.md) and [docs/threat-model.md](docs/threat-model.md).

## Notes

This project uses a `src` layout, so installing the package is the recommended way to make `import ichnos` work reliably.

## Project plan

See [docs/plan.md](docs/plan.md) for the master plan and roadmap.
