"""Tests for keeping decimal numbers and CalVer/build strings visible while redacting dotted phones."""

from collections import Counter, defaultdict

import pytest

from inconnu import redact, redact_json


@pytest.mark.parametrize(
    "text",
    [
        "38.947651",
        "96872.59",
        "42500.50",
        "lat=38.947651",
        "Total: $42500.50",
        "avg_latency_ms=462.748437",
        "release 2024.11.25.1145",
        "version 2024.11.25.12",
        "build 66.9.44.6234",
        "build 21.17.82.9024",
        "build 14.12.12345",
        "node 501.100.200.300",
        "ref 5018.5534.1929",
        "01.2.3.4567",
    ],
)
def test_decimals_and_calver_stay_visible_without_phone_context(text):
    assert redact(text) == (text, [])


def test_json_floats_and_decimal_strings_stay_visible_without_phone_key():
    row = {
        "order_id": 10000,
        "lat": 38.947651,
        "lng": -113.678012,
        "amount": 96872.59,
        "price_str": "42500.50",
        "avg_latency_ms": 462.748437,
        "release": "2024.11.25.1145",
    }
    assert redact_json(row) == row


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Call 415.823.5025 now.", "Call [PHONE] now."),
        ("Call 415.823.5025 x123 now.", "Call [PHONE] now."),
        ("Call 415.8235025 x123 now.", "Call [PHONE] now."),
        ("Call (415) 823.5025 now.", "Call [PHONE] now."),
        ("Paris desk 01.42.68.75.11.", "Paris desk [PHONE]."),
        ("Berlin desk 030.1234.5678.", "Berlin desk [PHONE]."),
        ("Berlin direct 030.12345678.", "Berlin direct [PHONE]."),
        ("Munich direct 089.1234567.", "Munich direct [PHONE]."),
        ("London direct 020.79460123.", "London direct [PHONE]."),
        ("London desk 020.7946.0123.", "London desk [PHONE]."),
        ("Zurich desk 044.123.45.67.", "Zurich desk [PHONE]."),
        ("Milan mobile 347.123.4567.", "Milan mobile [PHONE]."),
        ("Madrid mobile 612.345.678.", "Madrid mobile [PHONE]."),
        ("Sao Paulo 11.98765.4321.", "Sao Paulo [PHONE]."),
        ("Intl +1.415.823.5025.", "Intl [PHONE]."),
        ("Intl 00.33.1.42.68.75.11.", "Intl [PHONE]."),
    ],
)
def test_real_dotted_phones_stay_redacted(text, expected):
    out, findings = redact(text)
    assert out == expected
    assert [f["type"] for f in findings] == ["PHONE"]


def test_phone_key_and_label_behavior_is_unchanged():
    assert redact("38.947651", key="phone")[0] == "[PHONE]"
    assert redact("96872.59", key="mobile")[0] == "[PHONE]"
    assert redact("2024.11.25.1145", key="phone_number")[0] == "[PHONE]"
    assert redact_json({"phone": 38.947651, "lat": 38.947651}) == {
        "phone": "[PHONE]",
        "lat": 38.947651,
    }
    assert redact("tel:415.823.5025")[0] == "tel:[PHONE]"
    assert redact("phone: 01.42.68.75.11")[0] == "phone: [PHONE]"
    assert redact("phone: 030.12345678")[0] == "phone: [PHONE]"
    assert redact("tel:030.12345678")[0] == "tel:[PHONE]"
    assert redact("phone: 823.5025")[0] == "phone: [PHONE]"
    assert redact("tel:823.5025")[0] == "tel:[PHONE]"
    assert redact("phone: 98201.12345")[0] == "phone: [PHONE]"


def test_decimals_and_dotted_phones_hard_cases_seeds_1_to_10():
    pytest.importorskip("faker")
    from evals import hard_cases

    base_leaks = {
        "pos:hard:azure-and-signed-urls": 0,
        "pos:hard:cloud-saas-keys": 71,
        "pos:hard:connection-strings": 0,
        "pos:hard:http-and-cli": 0,
        "pos:hard:json-escaped-pem": 0,
        "pos:hard:labeled-values": 0,
        "pos:hard:multiline-mixed-pii": 0,
        "pos:hard:non-english-names": 300,
        "pos:hard:tricky-cards": 0,
        "pos:hard:tricky-emails-and-ips": 0,
        "pos:hard:tricky-phones": 0,
        "pos:hard:unicode-emails": 0,
        "pos:hard:unicode-spaced-cards": 0,
    }
    base_fp = {
        "neg:hard:cloud-infra-yaml": 0,
        "neg:hard:code-expressions": 0,
        "neg:hard:company-legal-names": 0,
        "neg:hard:git-and-lockfiles": 110,
        "neg:hard:numeric-lookalikes": 0,
        "neg:hard:observability-traces": 0,
        "neg:hard:product-and-tech-names": 200,
        "neg:hard:public-certs-and-keys": 260,
    }
    agg: dict[str, Counter[str]] = defaultdict(Counter)
    for seed in range(1, 11):
        report = hard_cases.evaluate(hard_cases.build(seed=seed, per_category=60))
        for cat, st in report["categories"].items():
            agg[cat]["leaks"] += st["leaks"]
            agg[cat]["fp"] += st["fp"]
            agg[cat]["gold"] += st["gold"]
            agg[cat]["rows"] += st["rows"]

    assert agg["pos:hard:dotted-phones"]["gold"] == 600
    assert agg["pos:hard:dotted-phones"]["leaks"] == 0
    assert agg["neg:hard:decimals-and-calver"]["rows"] == 600
    assert agg["neg:hard:decimals-and-calver"]["fp"] == 0
    for cat, limit in base_leaks.items():
        assert agg[cat]["leaks"] <= limit, cat
    for cat, limit in base_fp.items():
        assert agg[cat]["fp"] <= limit, cat
