from __future__ import annotations

from ichnos.sanitize import clean_text, normalize_image, parse_zone_fields, strip_url_secrets


def test_clean_text_normalizes_control_chars_and_caps_length() -> None:
    assert clean_text("a\t\nb\x7fc") == "a b c"
    assert clean_text("x" * 15, max_len=10) == "xxxxxxx..."
    assert clean_text("abcdef", max_len=3) == "abc"


def test_normalize_image_treats_unknown_process_and_blank_as_none() -> None:
    assert normalize_image(None) is None
    assert normalize_image("   ") is None
    assert normalize_image("<unknown process>") is None
    assert normalize_image(" <Unknown Process> ") is None
    assert normalize_image(r" C:\Tools\app.exe ") == r"C:\Tools\app.exe"


def test_strip_url_secrets_strips_query_fragment_and_userinfo() -> None:
    cleaned, removed = strip_url_secrets("https://alice:pw@example.com:8443/dl/app.exe?token=1#top")
    assert cleaned == "https://example.com:8443/dl/app.exe"
    assert removed is True

    ipv6, removed_v6 = strip_url_secrets("https://[::1]:8080/a?k=v")
    assert ipv6 == "https://[::1]:8080/a"
    assert removed_v6 is True

    bad_port, removed_bad = strip_url_secrets("https://example.com:badport/path?tok=1#frag")
    assert bad_port == "https://example.com:badport/path"
    assert removed_bad is True

    plain, removed_plain = strip_url_secrets("https://example.com/a.exe")
    assert plain == "https://example.com/a.exe"
    assert removed_plain is False


def test_parse_zone_fields_requires_section_and_supports_flag_key() -> None:
    assert parse_zone_fields("ZoneId=3 HostUrl=https://example.com/a") == {}
    parsed = parse_zone_fields(
        "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://ref.test/?a=1\r\nHostUrl=https://dl.test/f.exe#x",
        stripped_flag_key="host_url_query_stripped",
    )
    assert parsed == {
        "zone_id": "3",
        "referrer_url": "https://ref.test/",
        "host_url": "https://dl.test/f.exe",
        "host_url_query_stripped": "true",
    }
