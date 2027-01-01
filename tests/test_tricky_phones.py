"""Tests for tel: URI and 00-prefixed international phone detection."""

import time
from collections import Counter, defaultdict

import pytest

from inconnu import redact


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Click tel:+1-415-823-5025 to call support.",
            "Click tel:[PHONE] to call support.",
        ),
        (
            "Click tel:+1-415-555-5025 to call support.",
            "Click tel:[PHONE] to call support.",
        ),
        (
            "Click tel:+1-555-555-5025 to call support.",
            "Click tel:[PHONE] to call support.",
        ),
        (
            "Click tel:+1-415-000-5025 to call support.",
            "Click tel:[PHONE] to call support.",
        ),
        (
            "Click tel:+999-123-456-789 to call support.",
            "Click tel:[PHONE] to call support.",
        ),
        (
            "Click tel:+1-415-555-123 to call support.",
            "Click tel:[PHONE] to call support.",
        ),
        ("Click TEL:+44-20-7946-0123 now.", "Click TEL:[PHONE] now."),
        ("Click tel://+1-415-823-5025 now.", "Click tel://[PHONE] now."),
        ("Dial tel:+14158235025 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:+1.415.823.5025 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:+44 (0) 20 7946 0123 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:+33 (0)1 42 68 75 11 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:00 33 1 42 68 75 11 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:00-33-1-42-68-75-11 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:415-823-5025 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:(415) 823-5025 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:(415)823-5025 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:+1 (415) 823-5025 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:555-0199 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:1-800-555-0199 today.", "Dial tel:[PHONE] today."),
        ("Dial tel:+1-415-823-5025;ext=123 today.", "Dial tel:[PHONE] today."),
        (
            "Dial tel:+1-415-823-5025;phone-context=+1 today.",
            "Dial tel:[PHONE];phone-context=+1 today.",
        ),
        ('<a href="tel:+1-415-823-5025">call</a>', '<a href="tel:[PHONE]">call</a>'),
        ("[call](tel:+1-415-823-5025)", "[call](tel:[PHONE])"),
        ("Click tel:+1-415-823-5025 2 times.", "Click tel:[PHONE] 2 times."),
        ("Click tel:+1-415-823-5025 24/7.", "Click tel:[PHONE] 24/7."),
        ("tel: +999-123-456-789", "tel: [PHONE]"),
        ("phone:+1-415-823-5025", "phone:[PHONE]"),
        ("fax:+44-20-7946-0123", "fax:[PHONE]"),
        ("联系tel:+1-415-823-5025客服", "联系tel:[PHONE]客服"),
        ("Phone: 4158235025/cell", "Phone: [PHONE]/cell"),
        ("tel:4158235025:home", "tel:[PHONE]:home"),
    ],
)
def test_tel_links_and_compact_phone_labels_are_redacted(text, expected):
    out, findings = redact(text)
    assert out == expected
    assert [f["type"] for f in findings] == ["PHONE"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Paris desk 00 33 1 42 68 75 11.", "Paris desk [PHONE]."),
        ("Paris desk 00-33-1-42-68-75-11.", "Paris desk [PHONE]."),
        ("Paris desk 00.33.1.42.68.75.11.", "Paris desk [PHONE]."),
        ("Paris desk 00 33 (0) 1 42 68 75 11.", "Paris desk [PHONE]."),
        ("Paris desk 00 33 (0)1 42 68 75 11.", "Paris desk [PHONE]."),
        ("UK desk 00 44 (0) 20 7946 0123.", "UK desk [PHONE]."),
        ("Berlin desk 00 49 30 12 34 56 78.", "Berlin desk [PHONE]."),
        ("London desk 00 44 20 7946 0123.", "London desk [PHONE]."),
        ("Équipe 00 33 1 42 68 75 11.", "Équipe [PHONE]."),
    ],
)
def test_00_prefixed_international_phones_with_separators_are_redacted(text, expected):
    out, findings = redact(text)
    assert out == expected
    assert [f["type"] for f in findings] == ["PHONE"]


@pytest.mark.parametrize(
    "text",
    [
        "hotel:123-456-7890",
        "intel:+1-415-823-5025",
        "my-tel:+1-415-823-5025",
        "tel:2024-01-15",
        "phone: 2024-01-15",
        "tel:12345",
        "tel:911",
        "tel:example",
        "cell: 0-999999",
        "cell: 1-1000000",
        "cell: 1.2.3.4567",
        "00-01-02-03-04-05",
        "00-00-00-00-00-00",
        "00 01 02 03 04 05",
        "00.01.02.03",
    ],
)
def test_tel_and_00_near_misses_stay_visible(text):
    assert redact(text) == (text, [])


def test_ip_after_phone_like_label_stays_ip():
    out, findings = redact("cell: 10.20.30.40")
    assert out == "cell: [IP]"
    assert [f["type"] for f in findings] == ["IP"]


def test_many_labeled_ips_stay_within_cpu_budget():
    copies = 28_000  # ~450 KB
    text = "cell:10.20.30.40\n" * copies
    started = time.process_time()
    out, findings = redact(text)
    elapsed = time.process_time() - started
    assert out == "cell:[IP]\n" * copies
    assert len(findings) == copies
    assert elapsed < 2.0, f"{elapsed:.3f} CPU seconds"


def test_tricky_phones_hard_cases_seeds_1_to_10():
    pytest.importorskip("faker")
    from evals import hard_cases

    # Baseline counts measured at c352ad3 over seeds 1-10 (600 rows/category).
    base_leaks = {
        "pos:hard:azure-and-signed-urls": 0,
        "pos:hard:cloud-saas-keys": 71,
        "pos:hard:connection-strings": 0,
        "pos:hard:http-and-cli": 0,
        "pos:hard:json-escaped-pem": 0,
        "pos:hard:labeled-values": 0,
        "pos:hard:multiline-mixed-pii": 0,
        "pos:hard:non-english-names": 300,
        "pos:hard:tricky-cards": 145,
        "pos:hard:tricky-emails-and-ips": 0,
        "pos:hard:tricky-phones": 283,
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

    assert agg["pos:hard:tricky-phones"]["leaks"] <= int(
        base_leaks["pos:hard:tricky-phones"] * 0.1
    )
    for cat, limit in base_leaks.items():
        assert agg[cat]["leaks"] <= limit, cat
    for cat, limit in base_fp.items():
        assert agg[cat]["fp"] <= limit, cat
