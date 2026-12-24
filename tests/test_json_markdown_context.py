from datetime import date
from decimal import Decimal

import pytest

from inconnu import _keys, core, redact, redact_json


@pytest.mark.parametrize(
    ("key", "is_cookie", "is_set_cookie"),
    [
        ("cookie", True, False),
        ("Cookie", True, False),
        ("Set-Cookie", True, True),
        ("set_cookie", True, True),
        ("headers.cookie", True, False),
        ("headers.Cookie", True, False),
        ("headers.Set-Cookie", True, True),
        ("headers.set_cookie", True, True),
        ("cookie.count", False, False),
        ("set-cookie.max_age", False, False),
    ],
)
def test_classify_key_cookie_checks_leaf_component(key, is_cookie, is_set_cookie):
    ki = _keys.classify_key(key)
    assert ki.is_cookie is is_cookie
    assert ki.is_set_cookie is is_set_cookie


@pytest.mark.parametrize(
    ("key", "is_phone", "is_ssn", "is_card", "is_non_card"),
    [
        ("users.phone", True, False, False, False),
        ("users.phoneNumber", True, False, False, True),
        ("billing.card_number", False, False, True, False),
        ("employee.ssn", False, True, False, False),
        ("phone.count", False, False, False, True),
        ("card.id", False, False, False, True),
        ("ssn.created_at", False, False, False, False),
    ],
)
def test_classify_key_pii_flags_check_leaf_component(
    key, is_phone, is_ssn, is_card, is_non_card
):
    ki = _keys.classify_key(key)
    assert ki.is_phone is is_phone
    assert ki.is_ssn is is_ssn
    assert ki.is_card is is_card
    assert ki.is_non_card is is_non_card


def test_redact_dotted_cookie_keys_preserve_preferences_and_attributes():
    assert (
        redact("theme=dark; session=ab12ab12; locale=en", key="headers.cookie")[0]
        == "theme=dark; session=[SECRET:cookie]; locale=en"
    )
    assert (
        redact("session=ab12ab12; Path=/; HttpOnly", key="headers.Set-Cookie")[0]
        == "session=[SECRET:cookie]; Path=/; HttpOnly"
    )


@pytest.mark.parametrize(
    ("value", "key", "expected"),
    [
        ("4155552671", "users.phone", "[PHONE]"),
        ("4155552671", "users.phoneNumber", "[PHONE]"),
        ("1234567890123452", "billing.card_number", "[CARD]"),
        ("536221234", "employee.ssn", "[SSN]"),
        ("4155552671", "phone.count", "4155552671"),
        ("4155410724024975523", "card.id", "4155410724024975523"),
        ("536221234", "ssn.created_at", "536221234"),
    ],
)
def test_redact_dotted_pii_keys_check_leaf_only(value, key, expected):
    assert redact(value, key=key)[0] == expected


@pytest.mark.parametrize(
    "payload",
    [
        {"company": {"name": "Morgan Stanley"}},
        {"companies": [{"name": "Morgan Stanley"}]},
        {"organization": {"name": "John Smith"}},
        {"team": {"name": "Jane Doe"}},
    ],
)
def test_redact_json_nested_company_and_team_names_stay_visible(payload):
    assert redact_json(payload) == payload


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        (
            {"organizations": {"contacts": {"name": "Maria Gonzalez"}}},
            {"organizations": {"contacts": {"name": "[PERSON]"}}},
        ),
        (
            {"company": {"users": [{"name": "Maria Gonzalez"}]}},
            {"company": {"users": [{"name": "[PERSON]"}]}},
        ),
    ],
)
def test_redact_json_people_nested_under_company_ancestors_still_redact(
    payload, expected
):
    assert redact_json(payload) == expected


def test_redact_json_nested_cookie_headers_preserve_preferences_and_attributes():
    payload = {
        "headers": {
            "cookie": "theme=dark; session=ab12ab12; locale=en",
            "Set-Cookie": "session=ab12ab12; Path=/; HttpOnly",
        }
    }
    assert redact_json(payload) == {
        "headers": {
            "cookie": "theme=dark; session=[SECRET:cookie]; locale=en",
            "Set-Cookie": "session=[SECRET:cookie]; Path=/; HttpOnly",
        }
    }


def test_redact_json_nested_pii_leaf_vs_non_pii_leaf():
    payload = {
        "phone": {"count": "4155552671", "total": 4155552671},
        "card": {"id": "4155410724024975523"},
        "ssn": {"created_at": "536221234"},
        "users": {"phone": "4155552671"},
        "billing": {"card_number": "1234567890123452"},
        "employee": {"ssn": "536221234"},
    }
    assert redact_json(payload) == {
        "phone": {"count": "4155552671", "total": 4155552671},
        "card": {"id": "4155410724024975523"},
        "ssn": {"created_at": "536221234"},
        "users": {"phone": "[PHONE]"},
        "billing": {"card_number": "[CARD]"},
        "employee": {"ssn": "[SSN]"},
    }


def test_redact_json_cols_none_falls_back_to_columns():
    payload = {
        "cols": None,
        "columns": ["password", "phone"],
        "rows": [["hunter", 4155552671.0]],
    }
    assert redact_json(payload) == {
        "cols": None,
        "columns": ["password", "phone"],
        "rows": [["[SECRET:generic]", "[PHONE]"]],
    }


def test_redact_json_table_column_names_and_fallbacks():
    payload = {
        "company": {
            "cols": ["name", None],
            "rows": [["Maria Gonzalez", "Morgan Stanley", "Jane Doe"]],
        },
        "data": {
            "cols": ["phone"],
            "rows": [["4155552671", "4155552671"]],
        },
    }
    assert redact_json(payload) == {
        "company": {
            "cols": ["name", None],
            "rows": [["[PERSON]", "Morgan Stanley", "Jane Doe"]],
        },
        "data": {
            "cols": ["phone"],
            "rows": [["[PHONE]", "4155552671"]],
        },
    }


def test_redact_json_preserves_scalar_types_and_non_json_values():
    today = date(2025, 1, 1)
    amount = Decimal("12.34")
    payload = {
        "count": [42, "42"],
        "phone": [4155552671, "4155552671"],
        "balance": [4155552671.0, 3.14],
        "flag": True,
        "missing": None,
        "raw": b"bytes",
        "today": today,
        "amount": amount,
        "pair": ("jane.doe@example.org", 7),
    }
    out = redact_json(payload)
    assert out == {
        "count": [42, "42"],
        "phone": ["[PHONE]", "[PHONE]"],
        "balance": [4155552671.0, 3.14],
        "flag": True,
        "missing": None,
        "raw": b"bytes",
        "today": today,
        "amount": amount,
        "pair": ["[EMAIL]", 7],
    }
    assert type(out["count"][0]) is int
    assert type(out["count"][1]) is str
    assert type(out["balance"][0]) is float
    assert type(out["flag"]) is bool


def test_redact_json_respects_monkeypatched_detectors(monkeypatch):
    def custom_find(text, key):
        if text == "sentinel":
            yield 0, len(text), "SECRET:custom", 0.99, "custom"

    monkeypatch.setattr(core, "DETECTORS", (custom_find,))
    assert redact_json({"a": "sentinel", "b": "jane.doe@example.org"}) == {
        "a": "[SECRET:custom]",
        "b": "jane.doe@example.org",
    }


@pytest.mark.parametrize(
    ("header", "cell", "expected_cell"),
    [
        ("SSN", "536221234", "[SSN]"),
        ("_SSN_", "536221234", "[SSN]"),
        ("Card Number", "1234567890123452", "[CARD]"),
        ("**`Card Number`**", "1234567890123452", "[CARD]"),
        ("phoneNumber", "4155552671", "[PHONE]"),
        ("**Phone Number**", "4155552671", "[PHONE]"),
        ("**Password**", "plumviolet", "[SECRET:generic]"),
        ("**Full Name**", "Xovnari Kradel", "[PERSON]"),
        ("Full *Name*", "Xovnari Kradel", "[PERSON]"),
        ("**API** Key", "plumviolet", "[SECRET:generic]"),
        ("`Card` Number", "1234567890123452", "[CARD]"),
        ("first_name", "Xovnari", "[PERSON]"),
        ("Hotel", "1234567", "1234567"),
        ("Cancelled", "1234567", "1234567"),
        ("Telephone Number", "4155552671", "[PHONE]"),
        ("Cell Number", "4155552671", "[PHONE]"),
        ("officeTel", "4155552671", "[PHONE]"),
        ("Company Name", "Xovnari Kradel", "Xovnari Kradel"),
        ("**Company Name**", "Xovnari Kradel", "Xovnari Kradel"),
        (
            "Cookie",
            "theme=dark; sid=ab12ab12",
            "theme=dark; sid=[SECRET:cookie]",
        ),
        (
            "Set-Cookie",
            "sid=ab12ab12; Path=/; HttpOnly",
            "sid=[SECRET:cookie]; Path=/; HttpOnly",
        ),
    ],
)
def test_markdown_table_headers_use_unified_classification_and_strip_formatting(
    header, cell, expected_cell
):
    table = f"| {header} | Note |\n| --- | --- |\n| {cell} | ok |\n"
    expected = f"| {header} | Note |\n| --- | --- |\n| {expected_cell} | ok |\n"
    out, _ = redact(table)
    assert out == expected
    assert redact(out) == (expected, [])


def test_redact_json_dotted_domain_key_does_not_suppress_child_person_name():
    assert redact_json({"example.org": {"name": "John Smith"}}) == {
        "example.org": {"name": "[PERSON]"}
    }
    assert redact_json({"data": {"companies": [{"name": "Morgan Stanley"}]}}) == {
        "data": {"companies": [{"name": "Morgan Stanley"}]}
    }
