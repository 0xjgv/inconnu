"""Leak and false-redaction limits for every hard_cases category, summed over seeds 1-10."""

import gzip
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

import pytest

pytest.importorskip("faker")

from evals import hard_cases  # noqa: E402
from inconnu import person  # noqa: E402

# Most leaks (pos) or false redactions (neg) allowed in each category's 600 rows.
LIMITS = {
    "pos:hard:azure-and-signed-urls": 0,
    "pos:hard:cloud-saas-keys": 71,
    "pos:hard:connection-strings": 0,
    "pos:hard:dotted-phones": 0,
    "pos:hard:http-and-cli": 0,
    "pos:hard:json-escaped-pem": 0,
    "pos:hard:labeled-values": 0,
    "pos:hard:multiline-mixed-pii": 0,
    "pos:hard:non-english-names": 0,
    "pos:hard:people-with-tech-names": 0,
    "pos:hard:tricky-cards": 0,
    "pos:hard:tricky-emails-and-ips": 0,
    "pos:hard:tricky-phones": 0,
    "pos:hard:unicode-emails": 0,
    "pos:hard:unicode-spaced-cards": 0,
    "pos:hard:unseen-non-english-names": 50,
    "neg:hard:cloud-infra-yaml": 0,
    "neg:hard:code-expressions": 0,
    "neg:hard:company-legal-names": 0,
    "neg:hard:decimals-and-calver": 0,
    "neg:hard:git-and-lockfiles": 110,
    "neg:hard:non-english-near-misses": 0,
    "neg:hard:numeric-lookalikes": 0,
    "neg:hard:observability-traces": 0,
    "neg:hard:product-and-tech-names": 0,
    "neg:hard:public-certs-and-keys": 260,
    "neg:hard:unseen-tech-products": 180,
}

# Categories whose rows each hold exactly one value to redact.
ONE_SPAN = {
    "pos:hard:dotted-phones",
    "pos:hard:people-with-tech-names",
    "pos:hard:unseen-non-english-names",
}


@pytest.fixture(scope="module")
def runs():
    """Records by category, and counts by category, over the ten seeds."""
    rows, counts = defaultdict(list), defaultdict(Counter)
    for seed in range(1, 11):
        records = hard_cases.build(seed=seed, per_category=60)
        for row in records:
            rows[row["category"]].append(row)
        for cat, st in hard_cases.evaluate(records)["categories"].items():
            counts[cat].update({k: st[k] for k in ("leaks", "fp", "rows", "gold")})
    return rows, counts


def test_every_category_has_a_limit(runs):
    assert set(runs[1]) == set(LIMITS)


@pytest.mark.parametrize("category", LIMITS)
def test_category_stays_within_its_limit(runs, category):
    count = runs[1][category]
    assert count["rows"] == 600
    if category.startswith("pos:"):
        if category in ONE_SPAN:
            assert count["gold"] == 600
        assert count["gold"] >= 600
        assert count["leaks"] <= LIMITS[category]
    else:
        assert count["fp"] <= LIMITS[category]


def test_unseen_products_are_in_no_word_list(runs):
    listed = (
        person._NON_PERSON_NAME_WORDS
        | person._AMBIGUOUS_TECH_WORDS
        | person._TECH_VENDOR_WORDS
    )
    people = {row["text"] for row in runs[0]["pos:hard:people-with-tech-names"]}
    unlisted = [
        t
        for t in people
        if not {w.lower() for w in re.findall(r"[A-Za-z]+", t)} & listed
    ]
    assert len(unlisted) >= 50
    texts = {row["text"] for row in runs[0]["neg:hard:unseen-tech-products"]}
    assert len(texts) >= 50
    for text in texts:
        assert not {w.lower() for w in re.findall(r"[A-Za-z]+", text)} & listed, text


def test_unseen_names_are_in_no_word_list_or_other_corpus(runs):
    unseen = {"pos:hard:unseen-non-english-names", "neg:hard:non-english-near-misses"}
    with gzip.open(Path("evals/frozen/v1.jsonl.gz"), "rt") as f:
        known = {json.loads(line)["text"] for line in f if line.strip()}
    known |= {r["text"] for cat, rs in runs[0].items() if cat not in unseen for r in rs}

    for cat in unseen:
        texts = {row["text"] for row in runs[0][cat]}
        assert len(texts) >= 50
        assert not texts & known
    known_text = "\n".join(known)
    for row in runs[0]["pos:hard:unseen-non-english-names"]:
        span = row["spans"][0]
        name = row["text"][span["start"] : span["end"]]
        assert name not in known_text
        assert name[0] not in person._ZH_SURNAMES | person._KO_SURNAMES
        assert name[:2] not in (
            person._ZH_COMPOUND_SURNAMES
            | person._JA_SURNAMES
            | person._KO_COMPOUND_SURNAMES
        )
        assert name[:3] not in person._JA_SURNAMES
        assert name.split()[0] not in person._AR_GIVEN_NAMES
