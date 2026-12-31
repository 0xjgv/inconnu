import time

import pytest

from inconnu import redact

HEX64 = "5ff071e56ce3a845a4597dee9596940a3dc5eeeb61233c4ec5fe16efc9b58501"
VAULT = "hvs." + "V1lotTjwFIsfG0tnTDbsZZNL"
TELEGRAM = "106873284:AA" + "yMapMOK00N5Mq4ruGb2eV1ZKcllaXI7-V"


@pytest.mark.parametrize(
    ("token", "kind"),
    [
        ("dop_v1_" + HEX64, "digitalocean-token"),
        ("doo_v1_" + HEX64, "digitalocean-token"),
        ("dor_v1_" + HEX64, "digitalocean-token"),
        (VAULT, "vault-token"),
        (TELEGRAM, "telegram-bot-token"),
    ],
)
def test_provider_token_in_prose_is_redacted_whole(token, kind):
    assert redact(f"config loaded: {token} (prod)")[0] == (
        f"config loaded: [SECRET:{kind}] (prod)"
    )


def test_telegram_token_in_api_url_is_redacted():
    assert TELEGRAM not in redact(f"https://api.telegram.org/bot{TELEGRAM}/getMe")[0]


@pytest.mark.parametrize(
    "text",
    [
        "dop_v1_" + HEX64[:-1],
        "hvs.length",
        "ratio 106873284:AA",
    ],
)
def test_provider_prefix_without_a_token_stays_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "curl -s -u admin:N9y6s6d4NpbsGw https://api.internal.example/v1/jobs",
            "curl -s -u admin:[SECRET:basic-auth] https://api.internal.example/v1/jobs",
        ),
        ("curl -su admin:hunter2 x", "curl -su admin:[SECRET:basic-auth] x"),
        ("curl -uadmin:hunter2 x", "curl -uadmin:[SECRET:basic-auth] x"),
        ("curl --user=admin:hunter2 x", "curl --user=admin:[SECRET:basic-auth] x"),
        ("curl -U px:hunter2 x", "curl -U px:[SECRET:basic-auth] x"),
        (
            'curl "https://a.io/?a=1&b=2" -u "admin:two words" x',
            'curl "https://a.io/?a=1&b=2" -u "admin:[SECRET:basic-auth]" x',
        ),
        ("curl x \\\n  -u 'a:hunter2'", "curl x \\\n  -u 'a:[SECRET:basic-auth]'"),
        ("run `curl -u a:hunter2`", "run `curl -u a:[SECRET:basic-auth]`"),
    ],
)
def test_curl_user_password_is_redacted(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    "text",
    [
        "curl -u admin https://a.io",
        'curl -u "$USER:$PASS" https://a.io',
        "curl -u admin:${PASS} https://a.io",
        'curl -u "admin:$(cat secret.txt)" https://a.io',
        "curl https://a.io | docker run -u 1000:1000 img",
        "curl https://a.io && docker run -u 1000:1000 img",
    ],
)
def test_curl_without_a_literal_password_stays_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize("unit", ["curl ", "curl -u a", 'curl "', "curl -u a:$("])
def test_repeated_curl_scans_in_bounded_time(unit):
    text = unit * (16_000 // len(unit))
    started = time.perf_counter()
    redact(text)
    assert time.perf_counter() - started < 0.5
