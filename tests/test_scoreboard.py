import json
from copy import deepcopy

import pytest

from evals import scoreboard as board


def sample():
    gold = {"jwt": 100, "CARD": 10, "PERSON": 20}
    return {
        "gold": gold,
        "leaks": {"jwt": 0, "CARD": 0, "PERSON": 0},
        "original": [1, 100],
        "added": [2, 10],
        "deps": ["a"],
        "timing": [
            {"base": {"p99": 100, "batch": 1}, "candidate": {"p99": 100, "batch": 1}}
            for _ in range(5)
        ],
        "commit": "1" * 40,
        "passed": True,
        "corpus": "first",
    }


def test_cost_uses_full_spans_and_counts_each_false_row_once():
    row = sample()
    row["leaks"].update(jwt=1, CARD=1, PERSON=1)
    cost, score, secret, pii = board.totals(row)
    assert (cost, secret, pii) == (36, 1, 2)
    assert score == pytest.approx(100 * (1 - 36 / 2160))
    row["leaks"] = row["gold"]
    row["original"][0] = row["added"][0] = 0
    assert board.totals(row)[1] == 0


def test_gate_boundaries_use_exact_counts_and_parent_vs_baseline():
    baseline = sample()
    parent = deepcopy(baseline)
    parent["leaks"]["jwt"] = 3
    row = deepcopy(parent)
    row["leaks"]["jwt"] = 4
    for pair in row["timing"]:
        pair["candidate"]["p99"] = 125
    assert all(flag for flag, _ in board.gates(row, baseline, parent).values())
    row["leaks"]["jwt"] = 5
    for pair in row["timing"]:
        pair["candidate"]["p99"] = 125.1
    row["original"][0] = 2
    row["deps"].append("b")
    assert all(not flag for flag, _ in board.gates(row, baseline, parent).values())
    assert board.dependencies(
        "[project]\ndependencies=[\"My_Pkg[extra]>=1; python_version > '3'\"]"
    ) == ["my-pkg"]


def test_epoch_remeasures_parent_and_keeps_failed_row_failed(tmp_path, monkeypatch):
    monkeypatch.setattr(board, "paired_timing", lambda *a, **kw: sample()["timing"])
    md = tmp_path / "score.md"
    md.write_text("# Benchmark\n")
    monkeypatch.setattr(board, "BOARD", md)
    monkeypatch.setattr(board, "ROOT", tmp_path)
    monkeypatch.setattr(board, "git", lambda *args: b"")
    (tmp_path / "evals").mkdir()
    previous = sample()
    new = deepcopy(previous)
    new["commit"] = "2" * 40
    new["leaks"]["jwt"] = 2
    versions = {r["commit"]: r for r in (previous, new)}
    monkeypatch.setattr(
        board,
        "snapshot",
        lambda corpus, revision, **kwargs: deepcopy(versions[revision]),
    )
    monkeypatch.setattr(
        board, "nearest", lambda rows, *args, **kwargs: rows[-1] if rows else None
    )
    corpus = tmp_path / "dev"
    corpus.write_text("epoch 1")
    assert board.evaluate("append", corpus, previous["commit"], "Baseline") == 0
    corpus.write_text("epoch 2")
    with pytest.raises(SystemExit, match="REASON"):
        board.evaluate("append", corpus, new["commit"], "Candidate")
    assert (
        board.evaluate(
            "append", corpus, new["commit"], "Candidate", "Audit the regression"
        )
        == 1
    )
    first, baseline, candidate = board.history(md.read_text())
    assert first["corpus"] != baseline["corpus"] == candidate["corpus"]
    assert baseline["commit"] == first["commit"]
    assert not candidate["passed"]
    with pytest.raises(SystemExit, match="already has a row"):
        board.evaluate("append", corpus, new["commit"], "Duplicate")

    corpus.write_text("epoch 1")
    third = {**deepcopy(previous), "commit": "3" * 40}
    versions[third["commit"]] = third
    assert board.evaluate("append", corpus, third["commit"], "Return") == 0
    text = md.read_text()
    assert text.count("## Dev epoch") == 2
    assert [r["commit"][0] for r in board.history(text)] == ["1", "3", "1", "2"]


def test_gates_compare_with_the_chosen_baseline_row(tmp_path, monkeypatch):
    first = {**sample(), "original": [9, 100]}
    chosen = {**sample(), "commit": "2" * 40}
    current = {**sample(), "commit": "3" * 40, "original": [2, 100]}
    md = tmp_path / "score.md"
    md.write_text(
        "".join(
            board.render(row, "old", board.gates(row, row, row))
            for row in (first, chosen)
        )
    )
    monkeypatch.setattr(board, "BOARD", md)
    monkeypatch.setattr(board, "git", lambda *args: b"")
    monkeypatch.setattr(board, "nearest", lambda *a, **kw: chosen)
    monkeypatch.setattr(board, "snapshot", lambda *a, **kw: deepcopy(current))
    timed = []

    def paired_timing(corpus, revision, baseline, **kwargs):
        timed.append(baseline)
        return sample()["timing"]

    monkeypatch.setattr(board, "paired_timing", paired_timing)
    corpus = tmp_path / "dev"
    corpus.write_text("epoch 1")

    def score():
        return board.evaluate(
            "score", corpus, current["commit"], "Candidate", dev_digest="first"
        )

    monkeypatch.setattr(board, "BASELINE", chosen["commit"])
    assert score() == 1
    monkeypatch.setattr(board, "BASELINE", "4" * 40)  # no row in this epoch
    assert score() == 0
    assert timed == [chosen["commit"], first["commit"]]


@pytest.mark.parametrize("revision", [None, "1" * 40])
def test_append_refuses_uncommitted_evaluator(tmp_path, monkeypatch, revision):
    monkeypatch.setattr(board, "BOARD", tmp_path / "score.md")
    (tmp_path / "score.md").write_text("# Benchmark\n")
    corpus = tmp_path / "dev"
    corpus.write_text("epoch 1")

    def git(*args):
        dirty = args[:2] == ("status", "--porcelain") and "evals/run.py" in args
        return b" M evals/run.py\n" if dirty else b""

    monkeypatch.setattr(board, "git", git)
    monkeypatch.setattr(
        board, "snapshot", lambda *a, **kw: pytest.fail("measured a dirty evaluator")
    )
    with pytest.raises(SystemExit, match="evaluator"):
        board.evaluate(
            "append", corpus, "1" * 40, "Candidate", working=revision is None
        )


def test_holdout_uses_one_fresh_sample_for_all_versions_and_does_not_append(
    tmp_path, monkeypatch
):
    corpus = tmp_path / "dev"
    corpus.write_text("new seed")
    base = sample()
    parent = {**base, "commit": "2" * 40}
    current = {**base, "commit": "3" * 40}
    monkeypatch.setattr(board, "paired_timing", lambda *a, **kw: sample()["timing"])
    md = tmp_path / "score.md"
    md.write_text(
        "".join(
            board.render(row, "old", board.gates(row, base, base))
            for row in (base, parent)
        )
    )
    original = md.read_bytes()
    monkeypatch.setattr(board, "BOARD", md)
    monkeypatch.setattr(board, "nearest", lambda *a, **kw: parent)
    measured = []

    def snapshot(path, revision, **kw):
        measured.append((path, revision))
        return {**current, "commit": revision}

    monkeypatch.setattr(board, "snapshot", snapshot)
    assert (
        board.evaluate(
            "holdout",
            corpus,
            current["commit"],
            "Holdout",
            holdout_seed=7,
            dev_digest="first",
        )
        == 0
    )
    assert measured == [(corpus, r["commit"]) for r in (current, base, parent)]
    assert md.read_bytes() == original


def test_detectors_take_turns_every_round(monkeypatch, tmp_path):
    from contextlib import nullcontext

    calls = []
    monkeypatch.setattr(board, "detector_tree", lambda rev, *a: nullcontext(rev))
    monkeypatch.setattr(board, "TIMING_PAIRS", 2)
    monkeypatch.setattr(board, "TIMING_ROUNDS", 3)

    def latency_worker(corpus, rev):
        assert corpus == tmp_path
        times = iter([(9, 1.0), (8, 5.0), (7, 2.0)])

        def time_round():
            calls.append(rev)
            p99, batch = next(times)
            return {"p99": p99, "batch": batch}

        return nullcontext(time_round)

    monkeypatch.setattr(board, "latency_worker", latency_worker)
    samples = board.paired_timing(tmp_path, "B", "A")
    assert "".join(calls) == "ABBAAB" + "BAABBA"
    assert (
        samples == [dict.fromkeys(("base", "candidate"), {"p99": 7, "batch": 2.0})] * 2
    )


def test_latency_worker_times_each_round(tmp_path):
    corpus = tmp_path / "dev"
    corpus.write_text(
        "".join(
            json.dumps({"text": text, "key": None, "category": category}) + "\n"
            for text, category in (("hello", "neg:prose"), ("a@b.co", "pos:EMAIL"))
        )
    )
    with board.latency_worker(corpus, board.ROOT) as time_round:
        rounds = [time_round(), time_round()]
    assert all(r["p99"] > 0 and r["batch"] > 0 for r in rounds)


@pytest.mark.parametrize(
    ("batch", "p99", "verdict"),
    [
        ([1.16] * 5, [1] * 5, False),
        ([1.0, 1.16, 1.16, 1.16, 1.16], [1] * 5, None),  # wide, and crosses the limit
        ([4.5, 4.8, 4.8, 4.8, 5.1], [1] * 5, False),  # wide, but all over the limit
        ([1.16] * 5, [0.9, 1, 1, 1, 1.2], False),  # a failure outranks an unstable p99
        ([1] * 5, [0.9, 1, 1, 1, 1.2], None),
    ],
)
def test_latency_verdicts(batch, p99, verdict):
    samples = [
        {"base": {"batch": 1, "p99": 1}, "candidate": {"batch": b, "p99": p}}
        for b, p in zip(batch, p99, strict=True)
    ]
    assert board.latency_gate(samples)[0] is verdict
