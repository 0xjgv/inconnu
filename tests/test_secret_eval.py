from collections import Counter

import pytest

from inconnu import redact_json


@pytest.fixture(scope="module")
def counts():
    pytest.importorskip("faker")
    from evals import hard_cases

    totals = {}
    for seed in range(1, 11):
        report = hard_cases.evaluate(hard_cases.build(seed=seed))
        for category, stats in report["categories"].items():
            totals.setdefault(category, Counter()).update(
                {k: stats[k] for k in ("rows", "gold", "fp", "leaks")}
            )
    return totals


def test_secret_categories(counts):
    for category in (
        "neg:hard:git-and-lockfiles",
        "neg:hard:public-certs-and-keys",
        "pos:hard:cloud-saas-keys",
    ):
        stats = counts[category]
        print(category, stats)
        assert stats["rows"] == 600
        assert stats["fp"] == stats["leaks"] == 0, (category, stats)


@pytest.mark.parametrize("family", ["pgpassword", "sql-tables", "pod-names"])
def test_secret_context_pairs(counts, family):
    positive = counts[f"pos:hard:{family}"]
    negative = counts[f"neg:hard:{family}"]
    print(family, positive, negative)
    assert positive["rows"] == positive["gold"] == negative["rows"] == 600
    assert positive["leaks"] == negative["fp"] == 0


def test_secret_siblings():
    pytest.importorskip("faker")
    from evals.hard_cases import build

    values = [
        row["text"]
        for seed in range(1, 11)
        for row in build(seed=seed)
        if row["key"] == "PGPASSWORD"
    ]
    assert len(values) == 300
    env = [{"name": "DB_PASSWORD", "value": v} for v in values]
    leaks = sum(row["value"] != "[SECRET:generic]" for row in redact_json(env))
    print("JSON sibling leaks", leaks, "of", len(values))
    assert leaks == 0


def test_categories_do_not_regress(counts):
    limits = {
        "neg:hard:product-and-tech-names": 200,
        "pos:hard:non-english-names": 300,
        "pos:hard:tricky-cards": 145,
        "pos:hard:tricky-phones": 283,
    }
    for category, stats in counts.items():
        assert stats["fp"] + stats["leaks"] <= limits.get(category, 0), (
            category,
            stats,
        )
