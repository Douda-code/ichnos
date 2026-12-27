from __future__ import annotations

from dataclasses import dataclass
from inspect import Parameter, signature
from typing import Callable

from ichnos.collectors.wfp import WFP_HIGH_VOLUME_DISCLOSURE
from ichnos.config import Settings
from ichnos.ingest import (
    IngestReport,
    ingest_defender,
    ingest_download_tags,
    ingest_scheduled_tasks,
    ingest_services,
    ingest_sysmon,
    ingest_wfp,
    ingest_winlog,
    ingest_powershell,
    ingest_windows_security,
    ingest_windows_system,
)
from ichnos.store.sqlite_store import SQLiteStore


@dataclass(frozen=True)
class CollectorSpec:
    name: str
    description: str
    requires_admin: bool
    privacy_note: str
    ingest: Callable[[SQLiteStore, Settings], IngestReport]
    opt_in: bool = False


def _configured_ingest(function: Callable[..., IngestReport]) -> Callable[[SQLiteStore, Settings], IngestReport]:
    parameters = signature(function).parameters

    def run(store: SQLiteStore, settings: Settings) -> IngestReport:
        args: list[object] = [store]
        kwargs: dict[str, object] = {}
        if "root" in parameters:
            if settings.downloads_root is None:
                raise RuntimeError("Downloads folder is unavailable")
            args.append(str(settings.downloads_root))
        if "max_events" in parameters:
            kwargs["max_events"] = settings.max_events
        accepts_extra_keywords = any(
            parameter.kind is Parameter.VAR_KEYWORD
            for parameter in parameters.values()
        )
        if "max_files" in parameters or ("root" in parameters and accepts_extra_keywords):
            kwargs["max_files"] = settings.max_events
        return function(*args, **kwargs)  # type: ignore[arg-type]

    return run


COLLECTORS: dict[str, CollectorSpec] = {
    "sysmon": CollectorSpec(
        name="sysmon",
        description="Selected Sysmon operational events",
        requires_admin=True,
        privacy_note="Reads selected local Sysmon event records, including raw XML.",
        ingest=_configured_ingest(ingest_sysmon),
    ),
    "defender": CollectorSpec(
        name="defender",
        description="Selected Microsoft Defender operational events",
        requires_admin=True,
        privacy_note="Reads selected local Defender event records, including raw XML.",
        ingest=_configured_ingest(ingest_defender),
    ),
    "winlog": CollectorSpec(
        name="winlog",
        description="Security and System log-clear events only",
        requires_admin=True,
        privacy_note="Queries only Security 1102 and System 104 log-clear records.",
        ingest=_configured_ingest(ingest_winlog),
    ),
    "powershell": CollectorSpec(
        name="powershell",
        description="PowerShell Operational Script Block Logging (4104)",
        requires_admin=False,
        privacy_note="Reads bounded PowerShell 4104 script text locally; Script Block Logging policy may be off.",
        ingest=_configured_ingest(ingest_powershell),
    ),
    "windows_security": CollectorSpec(
        name="windows_security",
        description="Selected Security authentication, process, service, task, and account records",
        requires_admin=True,
        privacy_note="Reads selected Security events; audit-policy coverage is recorded and never changed.",
        ingest=_configured_ingest(ingest_windows_security),
    ),
    "windows_system": CollectorSpec(
        name="windows_system",
        description="System service-install records (7045)",
        requires_admin=True,
        privacy_note="Reads selected System 7045 service-install records without changing audit policy.",
        ingest=_configured_ingest(ingest_windows_system),
    ),
    "download_tags": CollectorSpec(
        name="download_tags",
        description="Zone.Identifier tags on selected files in Downloads",
        requires_admin=False,
        privacy_note="Reads download-tag streams and paths; target contents are not read.",
        ingest=_configured_ingest(ingest_download_tags),
    ),
    "services": CollectorSpec(
        name="services",
        description="Registered Windows services (read-only)",
        requires_admin=False,
        privacy_note="Reads service names, binary paths, accounts, start types, and status.",
        ingest=_configured_ingest(ingest_services),
    ),
    "scheduled_tasks": CollectorSpec(
        name="scheduled_tasks",
        description="Registered Windows scheduled tasks (read-only)",
        requires_admin=False,
        privacy_note="Reads scheduled task XML definitions, actions, triggers, and run accounts.",
        ingest=_configured_ingest(ingest_scheduled_tasks),
    ),
    "filtering_platform": CollectorSpec(
        name="filtering_platform",
        description="Security 5156/5154 Filtering Platform connection events (opt-in; high volume)",
        requires_admin=True,
        privacy_note=WFP_HIGH_VOLUME_DISCLOSURE,
        ingest=lambda store, settings: ingest_wfp(store, max_events=settings.max_events, opt_in=True),
        opt_in=True,
    ),
}


def available_sources() -> tuple[str, ...]:
    return tuple(name for name, spec in COLLECTORS.items() if not spec.opt_in)
