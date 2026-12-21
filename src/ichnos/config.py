from __future__ import annotations

import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

def _default_sources() -> tuple[str, ...]:
    # Keep source defaults aligned with the registry so new collectors need one entry.
    from ichnos.collectors.registry import available_sources

    return available_sources()


def _default_data_dir() -> Path:
    if sys.platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            return Path(local_app_data).expanduser() / "Ichnos"
        return Path.home() / "AppData" / "Local" / "Ichnos"
    return Path.home() / ".ichnos"


def _default_downloads_root() -> Path | None:
    candidate = Path.home() / "Downloads"
    return candidate if candidate.is_dir() else None


@dataclass(frozen=True)
class Settings:
    data_dir: Path = field(default_factory=_default_data_dir)
    db_path: Path | str = "ichnos.db"
    max_events: int = 5000
    downloads_root: Path | str | None = field(default_factory=_default_downloads_root)
    enabled_sources: tuple[str, ...] = field(default_factory=_default_sources)
    warnings: tuple[str, ...] = ()
    granted_level: int = 0
    yara_rules_path: Path | str | None = None

    def __post_init__(self) -> None:
        data_dir = Path(self.data_dir).expanduser().resolve()
        db_path = Path(self.db_path).expanduser()
        if not db_path.is_absolute():
            # Relative database paths must not depend on whichever folder launched a script.
            db_path = data_dir / db_path
        object.__setattr__(self, "data_dir", data_dir)
        object.__setattr__(self, "db_path", db_path.resolve())
        if self.downloads_root is not None:
            object.__setattr__(
                self,
                "downloads_root",
                Path(self.downloads_root).expanduser(),
            )
        object.__setattr__(self, "enabled_sources", tuple(self.enabled_sources))
        warnings = list(self.warnings)
        if isinstance(self.granted_level, bool) or not isinstance(self.granted_level, int):
            granted_level = 0
            warnings.append("granted_level must be an integer from 0 to 3; using 0")
        else:
            granted_level = min(3, max(0, self.granted_level))
            if granted_level != self.granted_level:
                warnings.append(f"granted_level was clamped to {granted_level}")
        # Higher levels need explicit user opt-in because they inspect live state or change it.
        object.__setattr__(self, "granted_level", granted_level)
        if self.yara_rules_path is not None:
            yara_path = Path(self.yara_rules_path).expanduser()
            if not yara_path.is_absolute():
                yara_path = data_dir / yara_path
            object.__setattr__(self, "yara_rules_path", yara_path)
        object.__setattr__(self, "warnings", tuple(warnings))


def load_settings(path: str | Path | None = None) -> Settings:
    """Load settings from TOML, falling back safely and recording invalid values."""
    if path is None:
        base_dir = _default_data_dir()
        config_path = base_dir / "config.toml"
    else:
        config_path = Path(path).expanduser().resolve()
        base_dir = config_path.parent

    raw: dict[str, Any] = {}
    warnings: list[str] = []
    try:
        with config_path.open("rb") as stream:
            loaded = tomllib.load(stream)
        if isinstance(loaded, dict):
            raw = loaded
    except FileNotFoundError:
        # A missing optional config is the normal first-run case.
        pass
    except (OSError, tomllib.TOMLDecodeError) as exc:
        warnings.append(f"Could not read config file: {type(exc).__name__}")

    data_dir_value = raw.get("data_dir", str(base_dir))
    if isinstance(data_dir_value, str) and data_dir_value.strip():
        data_dir = Path(data_dir_value).expanduser()
        if not data_dir.is_absolute():
            data_dir = base_dir / data_dir
    else:
        warnings.append("data_dir must be a non-empty string; using default")
        data_dir = base_dir

    db_value = raw.get("db_path", "ichnos.db")
    if isinstance(db_value, str) and db_value.strip():
        db_path = Path(db_value).expanduser()
    else:
        warnings.append("db_path must be a non-empty string; using default")
        db_path = Path("ichnos.db")
    if not db_path.is_absolute():
        db_path = data_dir / db_path

    max_events_value = raw.get("max_events", 5000)
    if isinstance(max_events_value, int) and not isinstance(max_events_value, bool) and max_events_value > 0:
        max_events = max_events_value
    else:
        warnings.append("max_events must be a positive integer; using default")
        max_events = 5000

    if "downloads_root" not in raw:
        downloads_root = _default_downloads_root()
    else:
        downloads_value = raw["downloads_root"]
        if downloads_value is None:
            downloads_root = None
        elif isinstance(downloads_value, str) and downloads_value.strip():
            downloads_root = Path(downloads_value).expanduser()
            if not downloads_root.is_absolute():
                downloads_root = base_dir / downloads_root
        else:
            warnings.append("downloads_root must be a non-empty string or None; using default")
            downloads_root = _default_downloads_root()

    default_sources = _default_sources()
    sources_value = raw.get("enabled_sources", list(default_sources))
    if isinstance(sources_value, list) and all(
        isinstance(source, str) and source.strip() for source in sources_value
    ):
        enabled_sources = tuple(sources_value)
    else:
        warnings.append("enabled_sources must be a list of non-empty strings; using default")
        enabled_sources = default_sources

    granted_level_value = raw.get("granted_level", 0)
    if isinstance(granted_level_value, int) and not isinstance(granted_level_value, bool):
        granted_level = min(3, max(0, granted_level_value))
        if granted_level != granted_level_value:
            warnings.append(f"granted_level was clamped to {granted_level}")
    else:
        warnings.append("granted_level must be an integer from 0 to 3; using 0")
        granted_level = 0

    if "yara_rules_path" not in raw or raw["yara_rules_path"] is None:
        yara_rules_path: Path | None = None
    else:
        yara_value = raw["yara_rules_path"]
        if isinstance(yara_value, str) and yara_value.strip():
            yara_rules_path = Path(yara_value).expanduser()
            if not yara_rules_path.is_absolute():
                yara_rules_path = base_dir / yara_rules_path
        else:
            warnings.append("yara_rules_path must be a non-empty string or None; ignoring")
            yara_rules_path = None

    return Settings(
        data_dir=data_dir,
        db_path=db_path,
        max_events=max_events,
        downloads_root=downloads_root,
        enabled_sources=enabled_sources,
        warnings=tuple(warnings),
        granted_level=granted_level,
        yara_rules_path=yara_rules_path,
    )
