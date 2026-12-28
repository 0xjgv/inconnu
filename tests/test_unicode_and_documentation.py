"""Regression cases for Unicode candidate boundaries and explicit technical context."""

import pytest

from inconnu import redact, redact_json


@pytest.mark.parametrize("separator", ["\u2009", "\u202f", "\u00a0", "\u2003"])
def test_grouped_valid_card_with_unicode_space(separator):
    card = separator.join(["4111"] + ["1111"] * 3)
    text = f"charge: {card} today"
    out, findings = redact(text)
    assert out == "charge: [CARD] today"
    assert [(f["type"], f["start"], f["end"]) for f in findings] == [
        ("CARD", 8, 8 + len(card))
    ]


def test_invalid_unicode_grouped_card_remains_visible():
    text = "4111\u202f1111\u202f1111\u202f1112"
    assert redact(text) == (text, [])


@pytest.mark.parametrize("prefix", ["contact: ", "context " * 35])
@pytest.mark.parametrize(
    "address", ["kontakt@bücher.de", "аlice@exаmple.org", "mail@пример.рф"]
)
def test_unicode_domain_email_redacts_original_span(prefix, address):
    out, findings = redact(prefix + address + " now")
    assert out == prefix + "[EMAIL] now"
    assert [(f["type"], f["start"], f["end"]) for f in findings] == [
        ("EMAIL", len(prefix), len(prefix) + len(address))
    ]


@pytest.mark.parametrize("text", ["compiler version 4.12.3.8", "semver: 2.8.1.7"])
def test_explicit_version_context_stays_visible(text):
    assert redact(text) == (text, [])


def test_version_context_does_not_exempt_another_address():
    assert redact("version 3.8.2.1; host 192.168.10.5")[0] == (
        "version 3.8.2.1; host [IP]"
    )


@pytest.mark.parametrize(
    "text",
    [
        "documentation example '198.51.100.27'",
        "address '192.0.2.91' is documentation only",
        "placeholder test@example.net in the guide",
    ],
)
def test_reserved_documentation_value_with_explicit_context_stays_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ("text", "key", "expected"),
    [
        ("host 198.51.100.27", None, "host [IP]"),
        ("documentation example 10.22.30.40", None, "documentation example [IP]"),
        ("placeholder test@company.net", None, "placeholder [EMAIL]"),
        (
            "documentation example 192.0.2.91",
            "ip_address",
            "documentation example [IP]",
        ),
        ("placeholder test@example.net", "email", "placeholder [EMAIL]"),
        ("version 4.12.3.8", "ip_address", "version [IP]"),
    ],
)
def test_context_exemptions_do_not_override_sensitive_fields(text, key, expected):
    assert redact(text, key=key)[0] == expected


def test_free_text_context_keeps_structured_pii_fields_protected():
    row = {
        "note": "version 3.8.2.1; host 192.168.10.5",
        "ip_address": "version 4.12.3.8",
        "email": "placeholder test@example.net",
        "contact": "контакт@пример.рф",
    }
    assert redact_json(row) == {
        "note": "version 3.8.2.1; host [IP]",
        "ip_address": "version [IP]",
        "email": "placeholder [EMAIL]",
        "contact": "[EMAIL]",
    }
