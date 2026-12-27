from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ichnos.config import Settings
from ichnos.query.api import Query
from ichnos.store.sqlite_store import SQLiteStore
from ichnos.sanitize import clean_text as _clean
from ichnos.tools.audit import params_to_json, utc_now_text
from ichnos.tools.registry import CONTEXT_HANDLERS, HANDLERS, TOOLS
from ichnos.tools.spec import ParamSpec, ToolResult


class _ParameterError(ValueError):
    pass


def _validate_params(spec_params: tuple[ParamSpec, ...], supplied: dict[str, object]) -> dict[str, object]:
    expected = {item.name: item for item in spec_params}
    unknown = sorted(set(supplied) - set(expected), key=str)
    if unknown:
        raise _ParameterError(f"unknown parameter: {unknown[0]}")
    values: dict[str, object] = {}
    for name, spec in expected.items():
        if name not in supplied:
            if spec.required:
                raise _ParameterError(f"missing required parameter: {name}")
            continue
        value = supplied[name]
        if not _has_exact_type(value, spec.type):
            raise _ParameterError(f"parameter {name} must be {spec.type}")
        if spec.type == "datetime":
            value = _validated_datetime(name, value)
        elif spec.type == "str":
            if spec.max_len is not None and len(value) > spec.max_len:  # type: ignore[arg-type]
                raise _ParameterError(f"parameter {name} exceeds {spec.max_len} characters")
        elif spec.type in {"int", "float"}:
            if spec.min is not None and value < spec.min:  # type: ignore[operator]
                raise _ParameterError(f"parameter {name} is below {spec.min}")
            if spec.max is not None and value > spec.max:  # type: ignore[operator]
                raise _ParameterError(f"parameter {name} is above {spec.max}")
        values[name] = value

    if "start" in values and "end" in values:
        start = values["start"]
        end = values["end"]
        if end <= start:  # type: ignore[operator]
            raise _ParameterError("end must be after start")
        if end - start > timedelta(days=31):  # type: ignore[operator]
            raise _ParameterError("window must not exceed 31 days")
    return values


def _has_exact_type(value: object, expected: str) -> bool:
    if expected == "str":
        return isinstance(value, str)
    if expected == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "float":
        return isinstance(value, float)
    if expected == "datetime":
        return isinstance(value, datetime)
    return False


def _validated_datetime(name: str, value: object) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise _ParameterError(f"parameter {name} must be a UTC-aware datetime")
    return value


def _result_count(data: dict[str, object] | list[object]) -> int:
    if isinstance(data, list):
        return len(data)
    if isinstance(data.get("connections"), list) or isinstance(data.get("listeners"), list):
        connections = data.get("connections")
        listeners = data.get("listeners")
        return (len(connections) if isinstance(connections, list) else 0) + (
            len(listeners) if isinstance(listeners, list) else 0
        )
    for key in ("items", "findings", "sources", "checks", "matches"):
        value = data.get(key)
        if isinstance(value, list):
            return len(value)
    return 1 if data else 0


def call_tool(
    store: SQLiteStore,
    settings: Settings,
    name: str,
    params: dict[str, object],
    caller: str = "user",
) -> ToolResult:
    """Validate, authorize, execute, and always record one call attempt."""
    integrity = store.verify_integrity()
    spec = TOOLS.get(name)
    result = ToolResult(ok=False, error=f"unknown tool: {_clean(str(name))[:200]}") if spec is None else ToolResult(ok=False)
    clean_params = params if isinstance(params, dict) else {"invalid_params": str(params)}
    level = spec.level if spec else 0
    targeted_run_started: datetime | None = None
    integrity_valid = integrity.ok
    if not integrity_valid:
        result = ToolResult(
            ok=False,
            error=f"evidence integrity failure: {integrity.summary}",
        )
    try:
        if not integrity_valid:
            pass
        elif spec is None:
            pass
        elif settings.granted_level < spec.level:
            result = ToolResult(ok=False, error=f"needs permission level {spec.level}")
        elif not spec.implemented:
            result = ToolResult(ok=False, error="tool is planned but not implemented")
        else:
            if not isinstance(params, dict):
                raise _ParameterError("params must be an object")
            validated = _validate_params(spec.params, params)
            if name in {"hash_file", "signature_check", "yara_scan", "file_metadata"}:
                targeted_run_started = datetime.now(timezone.utc)
            try:
                if name in HANDLERS:
                    data, truncated = HANDLERS[name](Query(store), validated)
                else:
                    data, truncated = CONTEXT_HANDLERS[name](store, settings, validated)
            except Exception as exc:
                result = ToolResult(ok=False, error=type(exc).__name__)
            else:
                result = ToolResult(ok=True, data=data, truncated=truncated)
            finally:
                if targeted_run_started is not None:
                    completed_at = datetime.now(timezone.utc)
                    errors = [result.error or "targeted analysis failed"] if not result.ok else []
                    store.record_collection_run(
                        source="targeted_analysis",
                        collected_at=targeted_run_started,
                        oldest_available=None,
                        newest_available=None,
                        recording_start=targeted_run_started,
                        recording_end=completed_at,
                        started_at=targeted_run_started,
                        completed_at=completed_at,
                        config_hash=None,
                        inserted=1 if result.ok else 0,
                        duplicates=0,
                        errors=errors,
                        status="success" if result.ok else "failed",
                    )
    except _ParameterError as exc:
        result = ToolResult(ok=False, error=_clean(str(exc))[:300])
    except Exception as exc:
        # Keep unexpected failures useful without copying exception text or evidence into output.
        result = ToolResult(ok=False, error=type(exc).__name__)
    finally:
        if integrity_valid:
            store.audit_append({
                "time": utc_now_text(),
                "caller": _clean(str(caller))[:200],
                "tool": _clean(str(name))[:200],
                "level": level,
                "params": clean_params,
                "ok": result.ok,
                "error": _clean(result.error)[:200] if result.error else None,
                "result_count": _result_count(result.data) if result.ok else 0,
            })
    return result
