"""Provider credentials in compound identifiers and literal expressions."""

import random
import string

import pytest

from inconnu import redact


def _tokens(seed):
    rng = random.Random(seed)  # noqa: S311 - deterministic synthetic test data
    return (
        (
            "aws-access-key",
            "AKIA" + "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", k=16)),
        ),
        (
            "github-token",
            "ghp_" + "".join(rng.choices(string.ascii_letters + string.digits, k=36)),
        ),
        (
            "stripe-key",
            "sk_live_"
            + "".join(rng.choices(string.ascii_letters + string.digits, k=32)),
        ),
    )


@pytest.mark.parametrize("seed", [17, 81, 630])
def test_provider_keys_after_underscore_boundary(seed):
    for kind, value in _tokens(seed):
        prefix = "audit_"
        assert value not in redact(prefix + value)[0]
        out, findings = redact(prefix + value, key="trace_id")
        assert out == f"{prefix}[SECRET:{kind}]"
        assert [(f["type"], f["start"], f["end"]) for f in findings] == [
            (f"SECRET:{kind}", len(prefix), len(prefix) + len(value))
        ]


@pytest.mark.parametrize("seed", [20, 74, 190])
def test_provider_key_split_across_literal_terms(seed):
    for kind, value in _tokens(seed):
        parts = [value[:2], value[2:6], value[6:11], value[11:16], value[16:]]
        expression = " + ".join(f'"{part}"' for part in parts)
        prefix = "const key = "
        out, findings = redact(prefix + expression)
        assert out == f"{prefix}[SECRET:{kind}]"
        assert [(f["type"], f["start"], f["end"]) for f in findings] == [
            (f"SECRET:{kind}", len(prefix), len(prefix) + len(expression))
        ]


@pytest.mark.parametrize(
    "text",
    [
        "audit_sk_live_client_secret_configuration",
        "audit_sk_live_clientSecretConfiguration",
        "audit_sk_live_schema_2027_migration",
        "audit_sk_live_version2027migration_history",
        "audit_AKIA_2027_credential_reference",
        "audit_ghp_configuration_2027_value",
        '"sk_" + "live_" + settings.token',
        '"ghp_" + user_input',
        '"foo_" + "bar_" + "2027"',
        '"sk_" +\n"live_" + "configuration"',
        "package@latest",
    ],
)
def test_noncredential_lookalikes_stay_visible(text):
    assert redact(text) == (text, [])


def test_labeled_embedded_stripe_shape_needs_mixed_suffix():
    text = "export_" + "sk_live_" + "release_snapshot_" + "b8e4a6f2c9d1"
    assert redact(text)[0] == "export_[SECRET:stripe-key]"


def test_literal_reconstruction_does_not_cross_dynamic_terms_or_lines():
    for _, value in _tokens(91):
        left, right = value[:4], value[4:]
        dynamic = f'"{left}" + variable + "{right}"'
        lines = f'"{left}" +\n"{right}"'
        for text in (dynamic, lines):
            assert not any(
                f["start"] == 0 and f["end"] == len(text) for f in redact(text)[1]
            )


def test_literal_reconstruction_with_single_and_double_quotes():
    kind, value = _tokens(64)[0]
    expression = f"'{value[:3]}' + \"{value[3:9]}\" + '{value[9:]}'"
    assert redact(expression)[0] == f"[SECRET:{kind}]"


def test_seeded_credential_boundary_matrix():
    # Separate seed from the focused fixtures: 300 embedded, 300 split, 800 controls.
    rng = random.Random(229031)  # noqa: S311 - deterministic synthetic test data
    for i in range(100):
        aws = "AKIA" + "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", k=16))
        stripe = "sk_live_" + "".join(
            rng.choices(string.ascii_letters + string.digits, k=32)
        )
        gh = "ghp_" + "".join(rng.choices(string.ascii_letters + string.digits, k=36))
        prefix = rng.choice(["audit_", "owner_", "exported_", "record_", "snapshot_"])
        for value in (aws, stripe, gh):
            assert value not in redact(prefix + value)[0]
        for value in (aws, stripe, gh):
            cuts = [0, *sorted(rng.sample(range(1, len(value)), 4)), len(value)]
            terms = [value[s:e] for s, e in zip(cuts, cuts[1:])]
            text = " + ".join(f'"{term}"' for term in terms)
            assert any(
                f["type"].startswith("SECRET:")
                and f["start"] == 0
                and f["end"] == len(text)
                for f in redact(text)[1]
            )
        for text in (
            f"{prefix}sk_live_schema_{2020 + i}_migration",
            f"{prefix}sk_live_client_secret_configuration",
            f"{prefix}sk_live_version{2020 + i}migration_history",
            f"{prefix}AKIA_{i}_credential_reference",
            f"{prefix}ghp_configuration_{i}_value",
            '"sk_" + "live_" + settings.token',
            '"ghp_" + user_input',
            '"foo_" + "bar_" + "2027"',
        ):
            assert redact(text) == (text, [])
