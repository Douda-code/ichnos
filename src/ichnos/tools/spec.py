from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

ParamType = Literal["str", "int", "float", "datetime"]
TargetKind = Literal["window", "process", "file", "detection", "none"]
ToolCost = Literal["low", "medium", "high"]


@dataclass(frozen=True)
class ParamSpec:
    name: str
    type: ParamType
    required: bool
    min: int | float | None = None
    max: int | float | None = None
    max_len: int | None = None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    level: int
    target_kind: TargetKind
    read_only: bool
    cost: ToolCost
    params: tuple[ParamSpec, ...]
    implemented: bool
    privacy_note: str


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    data: dict[str, object] | list[object] = field(default_factory=dict)
    truncated: bool = False
    error: str | None = None
