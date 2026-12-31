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
    "address",
    [
        "kontakt@bücher.de",
        "аlice@exаmple.org",
        "mail@пример.рф",
        "mail@xn--e1afmkfd.xn--p1ai",
        "mail@उदाहरण.भारत",
        "उपयोगकर्ता@उदाहरण.भारत",
        "mail@ఉదాహరణ.భారత్",
        "mail@ตัวอย่าง.ไทย",
        "kontakt@bu\u0308cher.de",
        "か\u3099@example.com",
    ],
)
def test_unicode_domain_email_redacts_original_span(prefix, address):
    out, findings = redact(prefix + address + " now")
    assert out == prefix + "[EMAIL] now"
    assert [(f["type"], f["start"], f["end"]) for f in findings] == [
        ("EMAIL", len(prefix), len(prefix) + len(address))
    ]


def test_ascii_text_with_punycode_tld_redacts_whole_address():
    assert redact("mail user@example.xn--p1ai now")[0] == "mail [EMAIL] now"


@pytest.mark.parametrize("filler", ["谢" * 80, "ปัญหามี" * 12])
def test_email_inside_unspaced_script_is_redacted_whole(filler):
    text = f"{filler}user@example.com{filler}"
    ((start, end),) = [(f["start"], f["end"]) for f in redact(text)[1]]
    assert start <= len(filler)
    assert end == len(filler) + len("user@example.com")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("联系alice@example.com和bob@example.com谢谢", "[EMAIL]和[EMAIL]谢谢"),
        ("mail@उदाहरण.भारतuser@example.com", "[EMAIL][EMAIL]"),
        ("mail@example.оrg now", "[EMAIL] now"),
        ("é mail@example.xn--p1ai now", "é [EMAIL] now"),
        ("mail@example.co\u043c now", "[EMAIL] now"),
        ("mail@example.äöland now", "[EMAIL] now"),
        ("mail@example.\u043e\u0440g, now", "[EMAIL], now"),
        ("mail@пример.рфuser@example.com", "[EMAIL][EMAIL]"),
        ("mail@example.vermögensberater now", "[EMAIL] now"),
        ("mail@example.việt now", "[EMAIL] now"),
        ("mail@example.vi\u1dc4et now", "[EMAIL] now"),
        ("mail@example.vermo\u0308gensberater now", "[EMAIL] now"),
    ],
)
def test_run_together_and_mixed_script_addresses_are_redacted(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize("address", ["81.2.69.142", "4.12.3.8", "192.168.10.5"])
@pytest.mark.parametrize("label", ["Client version: ", "semver "])
def test_address_after_version_label_is_redacted(label, address):
    assert redact(label + address)[0] == f"{label}[IP]"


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
    ],
)
def test_context_exemptions_do_not_override_sensitive_fields(text, key, expected):
    assert redact(text, key=key)[0] == expected


def test_free_text_context_keeps_structured_pii_fields_protected():
    row = {
        "note": "documentation example 192.0.2.91; host 192.168.10.5",
        "ip_address": "documentation example 192.0.2.91",
        "email": "placeholder test@example.net",
        "contact": "контакт@пример.рф",
    }
    assert redact_json(row) == {
        "note": "documentation example 192.0.2.91; host [IP]",
        "ip_address": "documentation example [IP]",
        "email": "placeholder [EMAIL]",
        "contact": "[EMAIL]",
    }


@pytest.mark.parametrize("separator", ["\u2009", "\u202f", "\u00a0"])
@pytest.mark.parametrize("grouping", [" ", "\u2009"])
def test_pan_before_unrelated_unicode_separated_digits(separator, grouping):
    card = grouping.join(["4111"] + ["1111"] * 3)
    text = f"charge: {card}{separator}12"
    out, findings = redact(text)
    assert out == f"charge: [CARD]{separator}12"
    assert [(f["type"], f["start"], f["end"]) for f in findings] == [
        ("CARD", 8, 8 + len(card))
    ]


@pytest.mark.parametrize("separator", ["\n", "\r", "\r\n"])
def test_card_does_not_span_line_boundary(separator):
    text = f"4111\u20091111{separator}1111\u20091111"
    assert not any(f["type"] == "CARD" for f in redact(text)[1])
    assert redact(text) == (text, [])


def test_nested_context_keeps_structured_pii_fields_protected():
    row = {
        "event": {
            "Note": "documentation example 192.0.2.91; host 192.168.10.5",
            "message": "placeholder test@example.net",
            "ip_address": "documentation example 192.0.2.91",
            "email": "placeholder test@example.net",
        }
    }
    assert redact_json(row) == {
        "event": {
            "Note": "documentation example 192.0.2.91; host [IP]",
            "message": "placeholder test@example.net",
            "ip_address": "documentation example [IP]",
            "email": "placeholder [EMAIL]",
        }
    }


@pytest.mark.parametrize("prefix", ["12", "123456"])
@pytest.mark.parametrize("suffix", ["", "\u20093"])
def test_pan_after_unrelated_unicode_separated_digits(prefix, suffix):
    card = "\u2009".join(["4111"] + ["1111"] * 3)
    text = f"{prefix}\u2009{card}{suffix}"
    assert redact(text)[0] == f"{prefix}\u2009[CARD]{suffix}"


def test_card_does_not_retry_inside_contiguous_digit_run():
    text = "411111111111111112"
    assert redact(text) == (text, [])
