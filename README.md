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

## Notes

This project uses a `src` layout, so installing the package is the recommended way to make `import ichnos` work reliably.

## Project plan

See [docs/plan.md](docs/plan.md) for the master plan and roadmap.
