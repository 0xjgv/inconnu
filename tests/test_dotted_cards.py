"""Tests for dotted credit card detection and near-miss exclusions."""

import pytest

from inconnu import redact


@pytest.mark.parametrize(
    ("text", "key", "expected"),
    [
        (
            "Card: 4383.6803.6792.4147 exp 08/29",
            None,
            "Card: [CARD] exp 08/29",
        ),
        ("4383.6803.6792.4147", None, "[CARD]"),
        ("Paid with 4383.6803.6792.4147.", None, "Paid with [CARD]."),
        ("card=4383.6803.6792.4147", None, "card=[CARD]"),
        (
            "https://x.example/4383.6803.6792.4147",
            None,
            "https://x.example/[CARD]",
        ),
        ("MC 5233.8908.3863.7942 ok", None, "MC [CARD] ok"),
        ("MC2 2221.0265.4235.1162 ok", None, "MC2 [CARD] ok"),
        ("Amex 3782.155940.78162 ok", None, "Amex [CARD] ok"),
        ("Amex 3412.1849.5931.038 ok", None, "Amex [CARD] ok"),
        ("Diners 3612.413164.7527 ok", None, "Diners [CARD] ok"),
        ("Maestro 5018.5534.1928 ok", None, "Maestro [CARD] ok"),
        ("Visa13 4111.8327.64832 ok", None, "Visa13 [CARD] ok"),
        ("UnionPay 6221.2650.3056.4139.536 ok", None, "UnionPay [CARD] ok"),
        ("Visa19 4532.0176.7242.3884.969 ok", None, "Visa19 [CARD] ok"),
        ("Carte ٤٣٨٣.٦٨٠٣.٦٧٩٢.٤١٤٧ ok", None, "Carte [CARD] ok"),
        ("1234.5678.9012.3452", "card_number", "[CARD]"),
    ],
)
def test_dotted_cards_are_redacted(text, key, expected):
    out, findings = redact(text, key=key)
    assert out == expected
    assert [f["type"] for f in findings] == ["CARD"]


@pytest.mark.parametrize(
    "text",
    [
        "4383.6803.6792.4148",  # fails Luhn
        "4111.1111.1111.1112",  # fails Luhn
        "5233.8908.3863.7941",  # fails Luhn
        "3782.155940.78163",  # fails Luhn
        "6221.2650.3056.4139.537",  # fails Luhn (19-digit)
        "1234.5678.9012.3452",  # unknown issuer without card key
        "4444.4444.4444.4444",  # single repeated digit
        "v2.14.3.1234",  # version string
        "v4383.6803.6792.4147",  # version-prefixed
        "4383.6803.6792.4147-rc1",  # prerelease suffix
        "4111.11.11.1111",  # dotted version shape
        "1.2.3.4.5.6.7.8.9.10.11.12",  # OID / dotted hierarchy
        "4383.6803.6792.4147.1234",  # 20 digits / 5 groups of 4
        "1.4383.6803.6792.4147",  # dot-prefixed hierarchy
        "4383.6803.6792.4147.0",  # 17 digits (invalid Visa length)
        "4111.1111.1112",  # 12-digit Visa prefix (invalid Visa length)
        "4.383680367924147",  # decimal float
        "43836803.67924147",  # decimal float
        "4383.680367924147",  # decimal float
        "438368036792.4147",  # decimal float
        "411.111.111.111",  # IP-like 3-digit groups
        "4111.1111.1111.11₁₁",  # non-decimal Unicode digits
    ],
)
def test_dotted_card_near_misses_stay_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    "text", ["192.168.100.200", "501.100.200.300", "5018.5534.1929"]
)
def test_ip_like_and_non_luhn_dotted_runs_are_never_redacted_as_card(text):
    _, findings = redact(text)
    assert not any(f["type"] == "CARD" for f in findings)
