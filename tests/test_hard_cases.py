"""Sanity and determinism tests for the hard real-world stress eval suite."""

import pytest

pytest.importorskip("faker")

from evals import hard_cases  # noqa: E402


def test_hard_cases_is_deterministic_and_well_formed():
    a = hard_cases.build(seed=1, per_category=10)
    b = hard_cases.build(seed=1, per_category=10)
    assert a == b
    assert len(a) == 270
    pos_cats = {r["category"] for r in a if r["category"].startswith("pos:")}
    neg_cats = {r["category"] for r in a if r["category"].startswith("neg:")}
    assert len(pos_cats) == 16
    assert len(neg_cats) == 11
    for row in a:
        text = row["text"]
        assert isinstance(text, str) and text
        if row["category"].startswith("neg:"):
            assert row["spans"] == []
        else:
            assert row["spans"]
            for span in row["spans"]:
                assert 0 <= span["start"] < span["end"] <= len(text)


def test_hard_cases_evaluate_runs_cleanly():
    records = hard_cases.build(seed=2, per_category=5)
    report = hard_cases.evaluate(records)
    assert report["rows"] == len(records)
    assert 0.0 <= report["score"] <= 100.0
    assert report["negatives"] == 55
    assert len(report["categories"]) == 27
