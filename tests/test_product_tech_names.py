"""Tests for keeping product and tech names visible while catching people with tech-word names."""

import re
from collections import Counter, defaultdict

import pytest

from inconnu import person, redact

_ORIG_NON_PERSON_WORDS = frozenset(
    "dashboard portal billing customer credentials scripting injection traversal redirect forgery "
    "disclosure exposure validation encryption bypass overflow escalation misconfiguration "
    "broken hardcoded cross site web cloud app api core infra ops analytics payments platform "
    "service engine console gateway cluster pipeline storage network database monitor scanner "
    "tracker widget module plugin theme layout template".split()
)


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("Spring Boot", None),
        ("Spring Boot", "name"),
        ("Deploy Spring Boot to production cluster.", None),
        ("Google Cloud", None),
        ("Google Cloud", "name"),
        ("Deploy Google Cloud to production cluster.", None),
        ("Visual Studio", "name"),
        ("Apache Kafka", "name"),
        ("Ruby Rails", "name"),
        ("Postgres Primary", "name"),
        ("Stripe Checkout", "name"),
        ("Docker Compose", "name"),
        ("Jasper Reports", None),
        ("Jasper Reports", "name"),
        ("Logan Server", None),
        ("Logan Server", "name"),
        ("Jade Templates", None),
        ("Jade Templates", "name"),
        ("Oracle Cloud", None),
        ("Terraform Cloud", None),
        ("Vercel Edge", None),
        ("Neon Branch", None),
        ("Maria Primary", None),
        ("Travis Build", None),
        ("Spring Batch", None),
        ("Spring Data", None),
        ("JetBrains PyCharm", "name"),
        ("TimescaleDB Hypertable", "name"),
        ("Using Victor Engines in prod.", None),
        ("Using Elena Templates here.", None),
    ],
)
def test_product_and_tech_names_stay_visible(text, key):
    assert redact(text, key=key) == (text, [])


@pytest.mark.parametrize(
    "name",
    [
        "April Spring",
        "Grant Cloud",
        "Spring Johnson",
        "Mary Boot",
        "Tom Cloud",
        "Ruby Jenkins",
        "Grace Cloud",
        "Jade Thirlwall",
        "Jordan Peele",
        "Cassandra Clare",
    ],
)
@pytest.mark.parametrize(
    ("template", "key"),
    [
        ("{}", None),
        ("Ask {} about it.", None),
        ("Deploy {} to production.", None),
        ("{}", "name"),
    ],
)
def test_real_people_stay_redacted_across_contexts(name, template, key):
    text = template.format(name)
    out, findings = redact(text, key=key)
    assert name not in out
    assert any(f["type"] == "PERSON" for f in findings)


@pytest.mark.parametrize(
    ("text", "key", "expected"),
    [
        ("Spring Chen", None, "[PERSON]"),
        ("Spring Chen", "name", "[PERSON]"),
        ("David Spring", None, "[PERSON]"),
        ("Alice Cloud", None, "[PERSON]"),
        ("Ruby Martinez", None, "[PERSON]"),
        ("Ruby Lindqvist", "name", "[PERSON]"),
        ("Thomas Ruby", None, "[PERSON]"),
        ("Hannah Swift", None, "[PERSON]"),
        ("Peter Rust", None, "[PERSON]"),
        ("Sarah Branch", None, "[PERSON]"),
        ("David Edge", None, "[PERSON]"),
        ("Claire Beam", None, "[PERSON]"),
        ("Sarah Boot", None, "[PERSON]"),
        ("Martin Kafka", None, "[PERSON]"),
        ("John Docker", None, "[PERSON]"),
        ("Priya Docker", "name", "[PERSON]"),
        ("Elena Spark", None, "[PERSON]"),
        ("Assigned to Spring Nkrumah.", None, "Assigned to [PERSON]."),
        ("Aayush Choudhary", "name", "[PERSON]"),
        ("Jay Koning", "name", "[PERSON]"),
        ("Mark van Ghoerle", "name", "[PERSON]"),
        ("Elif van Noordeloos", "name", "[PERSON]"),
        ("JoAnn Smith", "name", "[PERSON]"),
        ("MaryAnn Jones", "name", "[PERSON]"),
        ("Robert VanDyke", "name", "[PERSON]"),
        ("Ella FitzGerald", "name", "[PERSON]"),
        ("Pierre DuBois", "name", "[PERSON]"),
        ("RuthAnn Miller", "name", "[PERSON]"),
        ("Anna VonTrapp", "name", "[PERSON]"),
        ("Will Branch", "name", "[PERSON]"),
        ("Will Branch", None, "[PERSON]"),
        ("Mark Cloud", "name", "[PERSON]"),
        ("Mark Cloud", None, "[PERSON]"),
        ("Page Branch", "name", "[PERSON]"),
        ("Page Branch", None, "[PERSON]"),
        ("John Smith2", "name", "[PERSON]"),
    ],
)
def test_people_with_product_or_tech_words_are_still_redacted(text, key, expected):
    out, findings = redact(text, key=key)
    assert out == expected
    assert [f["type"] for f in findings] == ["PERSON"]


def test_product_and_tech_names_hard_cases_seeds_1_to_10():
    pytest.importorskip("faker")
    from evals import hard_cases

    added_words = (
        (person._NON_PERSON_NAME_WORDS - _ORIG_NON_PERSON_WORDS)
        | person._AMBIGUOUS_TECH_WORDS
        | person._TECH_VENDOR_WORDS
    )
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
    unseen_texts: set[str] = set()
    for seed in range(1, 11):
        records = hard_cases.build(seed=seed, per_category=60)
        for row in records:
            if row["category"] == "neg:hard:unseen-tech-products":
                unseen_texts.add(row["text"])
        report = hard_cases.evaluate(records)
        for cat, st in report["categories"].items():
            agg[cat]["leaks"] += st["leaks"]
            agg[cat]["fp"] += st["fp"]
            agg[cat]["gold"] += st["gold"]
            agg[cat]["rows"] += st["rows"]

    assert len(unseen_texts) >= 50
    for txt in unseen_texts:
        for word in re.findall(r"[A-Za-z]+", txt):
            assert word.lower() not in added_words, (txt, word)

    assert agg["neg:hard:product-and-tech-names"]["fp"] <= int(
        base_fp["neg:hard:product-and-tech-names"] * 0.1
    )
    assert agg["pos:hard:people-with-tech-names"]["gold"] == 600
    assert agg["pos:hard:people-with-tech-names"]["leaks"] == 0
    assert agg["neg:hard:unseen-tech-products"]["rows"] == 600
    # At least 70% cut from 570 baseline FPs on unseen-tech-products (<= 171; minimal rule reaches 90).
    assert agg["neg:hard:unseen-tech-products"]["fp"] <= 171
    for cat, limit in base_leaks.items():
        assert agg[cat]["leaks"] <= limit, cat
    for cat, limit in base_fp.items():
        assert agg[cat]["fp"] <= limit, cat
