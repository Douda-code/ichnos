from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

_ZONE_FIELDS_RE = re.compile(r"(ZoneId|ReferrerUrl|HostUrl)=(\S*)")
_UNKNOWN_PROCESS_MARKERS = frozenset({"<unknown process>"})


def clean_text(text: str, max_len: int = 300) -> str:
    """Normalize control characters, collapse whitespace, and cap string length."""
    normalized = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in text)
    normalized = " ".join(normalized.split())
    if len(normalized) <= max_len:
        return normalized
    if max_len <= 3:
        return normalized[:max_len]
    return normalized[: max_len - 3] + "..."


def bound_raw_evidence(text: str, max_len: int = 65536) -> tuple[str, bool]:
    """Bound locally retained raw evidence without interpreting or redacting it."""
    return (text[:max_len], len(text) > max_len)


def normalize_image(image: str | None) -> str | None:
    """Treat empty or Sysmon '<unknown process>' values as missing identity."""
    if image is None:
        return None
    stripped = image.strip()
    if not stripped or stripped.casefold() in _UNKNOWN_PROCESS_MARKERS:
        return None
    return stripped


def strip_url_secrets(url: str) -> tuple[str, bool]:
    """Remove query strings, fragments, and userinfo from a URL when parseable."""
    if url == "":
        return "", False
    try:
        parsed = urlsplit(url)
        if not parsed.scheme and not parsed.netloc and not parsed.path:
            return url, False

        hostname = parsed.hostname
        if hostname is None:
            netloc = ""
        else:
            host = f"[{hostname}]" if ":" in hostname else hostname
            port = f":{parsed.port}" if parsed.port is not None else ""
            netloc = host + port

        sanitized = urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
        removed = bool(
            parsed.query
            or parsed.fragment
            or parsed.username is not None
            or parsed.password is not None
        )
        return sanitized, removed
    except ValueError:
        cleaned = url.split("?", 1)[0].split("#", 1)[0]
        return cleaned, cleaned != url


def parse_zone_fields(
    text: str,
    *,
    stripped_flag_key: str = "url_query_stripped",
) -> dict[str, str]:
    """Extract Zone.Identifier fields and strip URL query/fragment/userinfo."""
    if "[ZoneTransfer]" not in text:
        return {}

    fields = {key: value for key, value in _ZONE_FIELDS_RE.findall(text)}
    result: dict[str, str] = {}
    if "ZoneId" in fields:
        result["zone_id"] = fields["ZoneId"]

    stripped_any = False
    for source_key, result_key in (
        ("ReferrerUrl", "referrer_url"),
        ("HostUrl", "host_url"),
    ):
        value = fields.get(source_key)
        if value is None:
            continue
        cleaned, stripped = strip_url_secrets(value)
        result[result_key] = cleaned
        stripped_any = stripped_any or stripped

    if stripped_any:
        result[stripped_flag_key] = "true"
    return result
