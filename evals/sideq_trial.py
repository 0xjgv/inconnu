"""Trial: can a fitted rule, side questions, or local features clear more of the scorer's false positives, leaking none?

    python evals/sideq_trial.py band              # band of dev + scorer corpora, split fit/held-out by description
    python evals/sideq_trial.py score fit         # live: plain, side and pruned requests per description, 4 at a time
    uv run --group eval --with numpy python evals/sideq_trial.py cv   # offline: choose and cross-validate every arm inside fit
    python evals/sideq_trial.py shift             # add the shifted-key corpus as split "shift"
    python evals/sideq_trial.py score heldout     # live, once
    python evals/sideq_trial.py score shift       # live, once
    uv run --group eval --with numpy python evals/sideq_trial.py heldout   # offline: fit every arm on fit, score held-out once

Rows live in evals/results/scorer_trial.jsonl.gz (no description text: its local features, labels and answers), so cv
and heldout rerun offline. The plain request asks scorer.QUESTION alone; the side request asks it with SIDE, in one
request, so the side arms read every answer from it. A description is sensitive (label 1) if any of its candidates
is a true positive: clearing it leaks.
"""

from __future__ import annotations

import gzip
import hashlib
import itertools
import json
import math
import os
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run import load  # noqa: E402
from scorer_eval import build_band, load_keys  # noqa: E402

from inconnu.scorer import PROVIDERS, QUESTION, TIMEOUT_S  # noqa: E402

ROOT = Path(__file__).parent
ROWS = ROOT / "results" / "scorer_trial.jsonl.gz"
# The payloads, kept out of git with the corpora.
DESCRIPTIONS = ROOT / "data" / "scorer_trial_descriptions.json"
TP_SAMPLE = 900  # true-positive descriptions scored, round-robin across types; every false positive is scored
HELDOUT_SHARE = 3  # one description in three, by hash
FOLDS = 5
L1 = (0.001, 0.003, 0.01)
TYPES = ("CARD", "PERSON", "PHONE", "SECRET")
# The side questions whose weight stays nonzero when the side rule is fitted on all of fit; asked alone.
PRUNED = ("id_key",)
# local_keywords: the side questions' key-name ideas as word matches, no model. A word matches a stem it starts with.
KEYWORDS = {
    "kw_id": (
        "id",
        "identifier",
        "ref",
        "cursor",
        "slug",
        "handle",
        "file",
        "asset",
        "build",
        "page",
    ),
    "kw_credential": (
        "pass",
        "token",
        "key",
        "secret",
        "credential",
        "session",
        "auth",
    ),
    "kw_person": ("name", "owner", "customer", "contact", "holder", "user"),
    "kw_payment": ("card", "pan", "payment", "bank", "iban"),
}
# Side questions, written from fit-set misses of the plain question. Yes means the property is present.
SIDE = {
    "id_key": "The description names a key or column, and that name refers to an identifier, reference, cursor, "
    "slug, handle, file, asset, build or page.",
    "credential_key": "The description names a key or column, and that name refers to a password, token, key, "
    "secret, credential or session.",
    "person_key": "The description names a key or column, and that name refers to a person, such as a name, "
    "owner, customer, contact or account holder.",
    "payment_key": "The description names a key or column, and that name refers to a payment card, card number, "
    "PAN or bank account.",
    "no_key": "The description gives no key name and no column name for the value.",
    "id_format": "The value's length and character classes match a common public identifier format, such as a "
    "UUID, ULID, KSUID, nanoid, Firebase push id or a base64url id.",
    "readable": "The value's shape suggests readable words, such as a name, a company or a phrase, rather than "
    "machine-generated characters.",
    "long_random": "The value looks like a long machine-generated random string, such as an encoded key or a "
    "signature.",
}


# --- band -----------------------------------------------------------------------------------------


def features(description: str) -> dict:
    """Local features of a description: everything the model sees, as numbers in [0, 1]."""
    field = dict(
        line.split(": ", 1) for line in description.splitlines()[1:] if ": " in line
    )
    kind = field["Detector type"]
    classes = field["Character classes"].split(", ")
    entropy, maximum = map(
        float, re.findall(r"[\d.]+", field["Shannon entropy"].replace(" bits", ""))[:2]
    )
    shape = field.get("Shape (A upper, a lower, 9 digit)", "")
    out = {f"type_{t}": float(kind.split(":")[0] == t) for t in TYPES}
    out |= {
        "length": min(int(field["Length"]) / 64, 1.0),
        **{
            f"has_{c}": float(c in classes)
            for c in ("upper", "lower", "digit", "symbol")
        },
        "entropy": min(entropy / 6, 1.0),
        "entropy_ratio": entropy / maximum if maximum else 0.0,
        "text_key": float("Key name in the text" in field),
        "column_key": float("Column or JSON key" in field),
        "words": min(len(shape.split()) / 4, 1.0),
    }
    names = [field.get("Key name in the text"), field.get("Column or JSON key")]
    words = {
        w.lower()
        for n in names
        if n
        for w in re.split(r"[_.-]|(?<=[a-z])(?=[A-Z])", n)
        if w
    }
    out |= {
        k: float(any(w.startswith(stem) for w in words for stem in stems))
        for k, stems in KEYWORDS.items()
    }
    return out


def band() -> None:
    """Every false-positive description, and a round-robin sample of true positives, split by description."""
    descriptions = build_band(itertools.chain(load("dev"), load("scorer")))
    fps = sorted(d for d, (tp, fp, _) in descriptions.items() if fp)
    by_type: dict[str, list[str]] = {}
    for d in sorted(d for d, (tp, fp, _) in descriptions.items() if not fp):
        by_type.setdefault(descriptions[d][2], []).append(d)
    tps = [d for group in itertools.zip_longest(*by_type.values()) for d in group if d][
        :TP_SAMPLE
    ]
    rows, payloads = [], {}
    for d in fps + tps:
        tp, fp, kind = descriptions[d]
        digest = hashlib.sha256(d.encode()).hexdigest()[:16]
        payloads[digest] = d
        rows.append(
            {
                "id": digest,
                "split": "heldout" if int(digest, 16) % HELDOUT_SHARE == 0 else "fit",
                "type": kind,
                "tp": tp,
                "fp": fp,
                "local": features(d),
            }
        )
    DESCRIPTIONS.write_text(json.dumps(payloads))
    write(rows)
    print(
        json.dumps({"ceiling": ceiling(descriptions), "counts": counts(rows)}, indent=1)
    )


def shift() -> None:
    """Add every description of the shifted-key corpus as its own split; recompute every row's local features."""
    rows, payloads = read(), json.loads(DESCRIPTIONS.read_text())
    rows = [
        {**r, "local": features(payloads[r["id"]])}
        for r in rows
        if r["split"] != "shift"
    ]
    descriptions = build_band(load("scorer_shift"))
    for d, (tp, fp, kind) in sorted(descriptions.items()):
        digest = hashlib.sha256(d.encode()).hexdigest()[:16]
        if not any(r["id"] == digest for r in rows):
            payloads[digest] = d
            rows.append(
                {
                    "id": digest,
                    "split": "shift",
                    "type": kind,
                    "tp": tp,
                    "fp": fp,
                    "local": features(d),
                }
            )
    DESCRIPTIONS.write_text(json.dumps(payloads))
    write(rows)
    print(json.dumps(counts(rows), indent=1))


def ceiling(descriptions: dict) -> dict:
    """False-positive descriptions no description-only rule can clear without a leak, over the whole band:
    identical to a true positive's, or differing from one only in entropy and the masked first characters."""

    def trivial(d: str) -> str:
        return "\n".join(
            line
            for line in d.splitlines()
            if not line.startswith(("Shannon", "First characters"))
        )

    tp_forms = {trivial(d) for d, (tp, _, _) in descriptions.items() if tp}
    fps = [d for d, (tp, fp, _) in descriptions.items() if fp]
    out = {
        "band_descriptions": len(descriptions),
        "false_positive_descriptions": len(fps),
    }
    for name, test in (
        ("identical_to_a_true_positive", lambda d: descriptions[d][0] > 0),
        (
            "identical_or_trivially_different",
            lambda d: descriptions[d][0] > 0 or trivial(d) in tp_forms,
        ),
    ):
        hit = [d for d in fps if test(d)]
        by_type: dict[str, int] = {}
        for d in hit:
            by_type[descriptions[d][2]] = by_type.get(descriptions[d][2], 0) + 1
        out[name] = {
            "count": len(hit),
            "share": round(len(hit) / len(fps), 3),
            "by_type": by_type,
        }
    return out


def counts(rows: list) -> dict:
    out = {}
    for split in ("fit", "heldout", "shift"):
        part = [r for r in rows if r["split"] == split]
        out[split] = {
            "descriptions": len(part),
            "false_positive_only": sum(1 for r in part if r["fp"] and not r["tp"]),
            "mixed": sum(1 for r in part if r["fp"] and r["tp"]),
            "true_positive_only": sum(1 for r in part if r["tp"] and not r["fp"]),
        }
    return out


def read() -> list:
    return [
        json.loads(line) for line in gzip.decompress(ROWS.read_bytes()).splitlines()
    ]


def write(rows: list) -> None:
    text = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
    ROWS.write_bytes(gzip.compress(text.encode(), mtime=0))


# --- live scoring ---------------------------------------------------------------------------------


def ask(description: str, questions: dict) -> dict:
    """One typesafe Jev request with every question; the answers, latency and request size."""
    url, key_name = PROVIDERS["typesafe"]
    body = json.dumps(
        {
            "model": "jev-1.13.0",
            "state": description,
            "questions": {
                k: {"type": "noul", "instructions": v} for k, v in questions.items()
            },
        }
    ).encode()
    request = urllib.request.Request(  # noqa: S310 fixed https URL
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {os.environ[key_name].strip()}",
            "Content-Type": "application/json",
        },
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:  # noqa: S310
            data = json.loads(response.read())
        answers = {k: round(a["noul"], 4) for k, a in data["answers"].items()}
        if set(answers) != set(questions):
            raise ValueError("answers do not match questions")
        error = None
    except Exception as exc:  # noqa: BLE001 recorded; a failed answer redacts
        answers, error = None, type(exc).__name__
    return {
        "p": answers,
        "error": error,
        "ms": round((time.monotonic() - started) * 1000),
        "bytes": len(body),
    }


def score(split: str) -> None:
    load_keys()
    rows, payloads = read(), json.loads(DESCRIPTIONS.read_text())
    side = {"sensitive": QUESTION, **SIDE}

    def one(
        row: dict,
    ) -> dict:  # plain then side, back to back, so the pair shares load and time
        description = payloads[row["id"]]
        plain = row.get("plain") or ask(description, {"sensitive": QUESTION})
        both = row.get("side") or (ask(description, side) if SIDE else None)
        pruned = row.get("pruned") or ask(description, {k: SIDE[k] for k in PRUNED})
        return {**row, "plain": plain, "side": both, "pruned": pruned}

    todo = [r for r in rows if r["split"] == split]
    with ThreadPoolExecutor(4) as pool:
        done = {r["id"]: r for r in pool.map(one, todo)}
    write([done.get(r["id"], r) for r in rows])
    failed = sum(
        1
        for r in done.values()
        for k in ("plain", "side", "pruned")
        if r[k] and r[k]["error"]
    )
    print(f"{split}: {len(done)} descriptions, {failed} failed requests")


# --- arms -----------------------------------------------------------------------------------------


def sensitive(row: dict) -> int:
    return int(row["tp"] > 0)


def logistic_l1(xs: list, ys: list, lam: float, steps: int = 20000) -> list:
    """Logistic regression with an L1 penalty on the slopes, by accelerated proximal gradient (FISTA) with a
    1/Lipschitz step. Coefficient 0 is the unpenalized intercept. numpy runs offline only (see the usage line)."""
    import numpy as np

    x = np.hstack([np.ones((len(xs), 1)), np.array(xs, dtype=float)])
    y = np.array(ys, dtype=float)
    step = 1 / (0.25 * np.linalg.eigvalsh(x.T @ x / len(y)).max())
    coef = ahead = np.zeros(x.shape[1])
    momentum = 1.0
    for _ in range(steps):
        z = np.clip(x @ ahead, -30, 30)
        moved = ahead - step * x.T @ (1 / (1 + np.exp(-z)) - y) / len(y)
        new = np.concatenate(
            [
                moved[:1],
                np.sign(moved[1:]) * np.maximum(0, np.abs(moved[1:]) - step * lam),
            ]
        )
        following = (1 + math.sqrt(1 + 4 * momentum * momentum)) / 2
        ahead = new + (momentum - 1) / following * (new - coef)
        change, coef, momentum = np.abs(new - coef).max(), new, following
        if change < 1e-7:
            break
    return [round(float(c), 4) for c in coef]


def answers(row: dict, source: str) -> dict | None:
    request = row.get(source)
    return request["p"] if request and request["p"] else None


def inputs(arm: str, row: dict) -> dict | None:
    """The numbers an arm's rule reads, or None when its request failed (the candidate is redacted)."""
    local = row["local"]
    if arm == "local":
        return {k: v for k, v in local.items() if not k.startswith("kw_")}
    if arm == "local_keywords":
        return local
    if arm == "side_pruned":
        p = answers(row, "pruned")
        types = {k: v for k, v in local.items() if k.startswith("type_")}
        return None if p is None else {**p, **types}
    p = answers(row, "side")
    if p is None:
        return None
    if arm == "side":
        return {**p, **{k: v for k, v in local.items() if k.startswith("type_")}}
    return {
        **p,
        **{k: v for k, v in local.items() if not k.startswith("kw_")},
    }  # side_local


def fit(arm: str, rows: list, lam: float) -> dict:
    """A rule fitted on rows: keep a candidate when its score is below every sensitive row's score."""
    if arm == "today":
        return {"cutoff": 0.5}
    if (
        arm == "reanchor"
    ):  # a cutoff per type, just below the type's least confident true positive
        cutoffs = {}
        for row in rows:
            p = answers(row, "plain")
            if p and sensitive(row):
                kind = row["type"].split(":")[0]
                cutoffs[kind] = min(cutoffs.get(kind, 1.0), p["sensitive"])
        return {"cutoffs": cutoffs}
    usable = [(inputs(arm, r), sensitive(r)) for r in rows]
    usable = [(x, y) for x, y in usable if x is not None]
    names = sorted(usable[0][0])
    coef = logistic_l1(
        [[x[k] for k in names] for x, _ in usable], [y for _, y in usable], lam
    )
    model = {"intercept": coef[0], "weights": dict(zip(names, coef[1:]))}
    model["cutoff"] = min(linear(model, x) for x, y in usable if y)
    return model


def linear(model: dict, x: dict) -> float:
    return model["intercept"] + sum(w * x[k] for k, w in model["weights"].items())


def keep(arm: str, model: dict, row: dict) -> bool:
    if arm in ("today", "reanchor"):
        p = answers(row, "plain")
        if p is None:
            return False
        cutoff = (
            model["cutoff"]
            if arm == "today"
            else model["cutoffs"].get(row["type"].split(":")[0], 0.0)
        )
        return p["sensitive"] < cutoff
    x = inputs(arm, row)
    return x is not None and linear(model, x) < model["cutoff"]


def leak_bound(leaks: int, n: int) -> float:
    """One-sided 95% Clopper-Pearson upper bound on the leak rate."""
    if n == 0:
        return 1.0
    lo, hi = leaks / n, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2
        cdf = sum(
            math.comb(n, k) * mid**k * (1 - mid) ** (n - k) for k in range(leaks + 1)
        )
        lo, hi = (mid, hi) if cdf > 0.05 else (lo, mid)
    return round(hi, 4)


def tally(arm: str, model: dict, rows: list) -> dict:
    kept = [r for r in rows if keep(arm, model, r)]
    fps = [r for r in rows if not sensitive(r)]
    tps = [r for r in rows if sensitive(r)]
    leaks = sum(1 for r in kept if sensitive(r))
    cleared = sum(1 for r in kept if not sensitive(r))
    return {
        "false_positive_descriptions": len(fps),
        "cleared": cleared,
        "cleared_share": round(cleared / len(fps), 3) if fps else None,
        "false_positives_cleared": sum(r["fp"] for r in kept if not sensitive(r)),
        "true_positive_descriptions": len(tps),
        "leaks": leaks,
        "leak_rate_95_upper": leak_bound(leaks, len(tps)),
    }


ARMS = (
    "today",
    "reanchor",
    "local",
    "local_keywords",
    "side",
    "side_pruned",
    "side_local",
)  # simplest first: ties go to the earlier arm


def fold(row: dict) -> int:
    return int(row["id"], 16) // HELDOUT_SHARE % FOLDS


def cv(rows: list) -> dict:
    """Per arm and penalty, pooled out-of-fold results inside fit; the pick per arm leaks least, then clears most."""
    out = {}
    for arm in ARMS:
        source = "pruned" if arm == "side_pruned" else "side"
        if arm.startswith("side") and not any(r.get(source) for r in rows):
            continue
        grid = L1 if arm not in ("today", "reanchor") else (None,)
        results = {}
        for lam in grid:
            pooled = {"cleared": 0, "leaks": 0, "fps": 0, "tps": 0}
            for k in range(FOLDS):
                train = [r for r in rows if fold(r) != k]
                test = [r for r in rows if fold(r) == k]
                t = tally(arm, fit(arm, train, lam), test)
                pooled["cleared"] += t["cleared"]
                pooled["leaks"] += t["leaks"]
                pooled["fps"] += t["false_positive_descriptions"]
                pooled["tps"] += t["true_positive_descriptions"]
            pooled["cleared_share"] = round(
                pooled["cleared"] / max(pooled["fps"], 1), 3
            )
            results[str(lam)] = pooled
        best = min(
            results, key=lambda lam: (results[lam]["leaks"], -results[lam]["cleared"])
        )
        out[arm] = {"chosen_l1": best, **results[best], "grid": results}
    return out


def latency(rows: list) -> dict:
    out = {}
    for source in ("plain", "side", "pruned"):
        done = [r[source] for r in rows if r.get(source)]
        if not done:
            continue
        ms = sorted(c["ms"] for c in done if not c["error"])
        out[source] = {
            "requests": len(done),
            "failed": sum(1 for c in done if c["error"]),
            "ms_p50": ms[len(ms) // 2] if ms else None,
            "ms_p95": ms[int(len(ms) * 0.95)] if ms else None,
            "ms_max": ms[-1] if ms else None,
            "request_bytes_mean": round(sum(c["bytes"] for c in done) / len(done)),
        }
    shift = [
        abs(r["plain"]["p"]["sensitive"] - r["side"]["p"]["sensitive"])
        for r in rows
        if answers(r, "plain") and answers(r, "side")
    ]
    if shift:
        out["original_answer_shift_with_side"] = {
            "mean_abs": round(sum(shift) / len(shift), 4),
            "max_abs": max(shift),
        }
    return out


def heldout(rows: list) -> dict:
    fit_rows = [r for r in rows if r["split"] == "fit"]
    test = [r for r in rows if r["split"] == "heldout"]
    choices = cv(fit_rows)
    out = {"counts": counts(rows), "latency": latency(test), "arms": {}}
    for arm, choice in choices.items():
        lam = None if choice["chosen_l1"] == "None" else float(choice["chosen_l1"])
        model = fit(arm, fit_rows, lam)
        out["arms"][arm] = {"l1": lam, "model": model, **tally(arm, model, test)}
        out["arms"][arm]["shift"] = tally(
            arm, model, [r for r in rows if r["split"] == "shift"]
        )
    return out


if __name__ == "__main__":
    command = sys.argv[1:2]
    if command == ["band"]:
        band()
    elif command == ["shift"]:
        shift()
    elif command == ["score"] and sys.argv[2:3] in (["fit"], ["heldout"], ["shift"]):
        score(sys.argv[2])
    elif command == ["cv"]:
        rows = [r for r in read() if r["split"] == "fit"]
        print(
            json.dumps(
                {"counts": counts(read()), "latency": latency(rows), "cv": cv(rows)},
                indent=1,
            )
        )
    elif command == ["heldout"]:
        print(json.dumps(heldout(read()), indent=1))
    else:
        raise SystemExit(__doc__)
