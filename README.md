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

## Optional AI foundation

`ichnos ask "question" --allow-ai` is an explicit opt-in entry point. The current default provider is deliberately unavailable, so the command reports that no provider is configured and never falls back to a network service. The provider interface, bounded/redacted context builder, read-only audited tool-plan boundary, and citation verifier are available for local deterministic tests and future provider integrations. No raw XML, command lines, file paths, credentials, or provider telemetry are sent by this foundation. See [docs/status.md](docs/status.md) and [docs/threat-model.md](docs/threat-model.md).

## Notes

This project uses a `src` layout, so installing the package is the recommended way to make `import ichnos` work reliably.

## Project plan

See [docs/plan.md](docs/plan.md) for the master plan and roadmap.
