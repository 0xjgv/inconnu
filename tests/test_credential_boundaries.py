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


def test_seeded_credential_boundary_matrix():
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


def test_fine_grained_pat_trailing_underscore():
    rng = random.Random(123)  # noqa: S311 - deterministic synthetic test data
    alphabet = string.ascii_letters + string.digits + "_"
    kind, value = "github-token", "github_pat_" + "".join(rng.choices(alphabet, k=82))
    prefix, suffix = "audit_", "_record"
    text = prefix + value + suffix
    assert redact(text, key="trace_id")[0] == prefix + f"[SECRET:{kind}]" + suffix
    assert redact(text, key="trace_id")[1][0]["end"] == len(prefix) + len(value)
    assert redact(value + "x", key="trace_id") == (value + "x", [])
