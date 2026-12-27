from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MAX_FILE_BYTES = 5_000_000
_MAX_ADVISORIES = 10_000


@dataclass(frozen=True)
class Advisory:
    identifier: str
    summary: str
    affected_products: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    source: str = "local reference data"


@dataclass(frozen=True)
class ReferenceCatalog:
    advisories: tuple[Advisory, ...]

    def by_identifier(self, identifier: str) -> Advisory | None:
        normalized = identifier.strip().casefold()
        return next(
            (item for item in self.advisories if item.identifier.casefold() == normalized),
            None,
        )

    def triage(self, identifier: str) -> "AdvisoryTriage | None":
        advisory = self.by_identifier(identifier)
        if advisory is None:
            return None
        return AdvisoryTriage(
            advisory=advisory,
            disposition="reference_for_review",
            caveat=(
                "A local advisory match directs attention only; it does not establish that "
                "a product is present, vulnerable, exploited, or compromised."
            ),
        )


@dataclass(frozen=True)
class AdvisoryTriage:
    advisory: Advisory
    disposition: str
    caveat: str


def load_reference_data(path: str | Path) -> ReferenceCatalog:
    """Load bounded provider-neutral advisory records from a local JSON file only."""
    source_path = Path(path)
    if source_path.stat().st_size > _MAX_FILE_BYTES:
        raise ValueError("local reference-data file exceeds 5 MB")
    document = json.loads(source_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise ValueError("unsupported local reference-data schema")
    records = document.get("advisories")
    if not isinstance(records, list) or len(records) > _MAX_ADVISORIES:
        raise ValueError("advisories must be a list containing at most 10000 records")

    advisories: list[Advisory] = []
    identifiers: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("each advisory must be an object")
        identifier = record.get("id")
        summary = record.get("summary")
        if not isinstance(identifier, str) or not _IDENTIFIER.fullmatch(identifier):
            raise ValueError("advisory id must be a bounded alphanumeric identifier")
        if identifier.casefold() in identifiers:
            raise ValueError(f"duplicate advisory id: {identifier}")
        identifiers.add(identifier.casefold())
        if not isinstance(summary, str) or not summary.strip() or len(summary) > 2000:
            raise ValueError(f"advisory {identifier} must have a non-empty summary of at most 2000 characters")
        products = _string_list(record.get("affected_products", []), "affected_products", 200)
        references = _string_list(record.get("references", []), "references", 50)
        source = record.get("source", "local reference data")
        if not isinstance(source, str) or len(source) > 200:
            raise ValueError(f"advisory {identifier} has an invalid source label")
        advisories.append(Advisory(
            identifier=identifier,
            summary=summary.strip(),
            affected_products=tuple(products),
            references=tuple(references),
            source=source,
        ))
    return ReferenceCatalog(tuple(advisories))


def _string_list(value: object, field: str, maximum: int) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{field} must be a list containing at most {maximum} strings")
    if any(not isinstance(item, str) or not item.strip() or len(item) > 2000 for item in value):
        raise ValueError(f"{field} entries must be non-empty strings of at most 2000 characters")
    return [item.strip() for item in value]
