from collections import Counter

import pytest


@pytest.fixture(scope="module")
def counts():
    hard_cases = pytest.importorskip("evals.hard_cases")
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


def test_other_original_categories_do_not_regress(counts):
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
