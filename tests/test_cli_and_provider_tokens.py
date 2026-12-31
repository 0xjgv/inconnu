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


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("audit_dop_v1_" + HEX64, "audit_[SECRET:digitalocean-token]"),
        ("audit_" + VAULT, "audit_[SECRET:vault-token]"),
        (f"令牌{VAULT}谢谢", "令牌[SECRET:vault-token]谢谢"),
        (f"令牌{TELEGRAM}谢谢", "令牌[SECRET:telegram-bot-token]谢谢"),
    ],
)
def test_provider_token_next_to_other_text_is_redacted(text, expected):
    assert redact(text)[0] == expected


def test_telegram_token_in_api_url_is_redacted():
    assert redact(f"https://api.telegram.org/bot{TELEGRAM}/getMe")[0] == (
        "https://api.telegram.org/bot[SECRET:telegram-bot-token]"
    )


@pytest.mark.parametrize(
    "text",
    [
        "dop_v1_" + HEX64[:-1],
        "hvs.length",
        "hvs.get_something_from_store()",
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
            "curl --proxy-user px:hunter2 x",
            "curl --proxy-user px:[SECRET:basic-auth] x",
        ),
        (
            "curl -u a:hunter2 -U p:otherpass x",
            "curl -u a:[SECRET:basic-auth] -U p:[SECRET:basic-auth] x",
        ),
        ("curl -u a:hunter2; echo done", "curl -u a:[SECRET:basic-auth]; echo done"),
        ("curl -u a:hunter2&& echo", "curl -u a:[SECRET:basic-auth]&& echo"),
        ("curl -u a:hunter2|jq .", "curl -u a:[SECRET:basic-auth]|jq ."),
        ("curl -u \\\n  a:hunter2 x", "curl -u \\\n  a:[SECRET:basic-auth] x"),
        ("curl -u a:'two words' x", "curl -u a:'[SECRET:basic-auth]' x"),
        ('curl -u "a:pa\\"ssword" x', 'curl -u "a:[SECRET:basic-auth]" x'),
        ("curl -u a:pa'ss wo'rd x", "curl -u a:[SECRET:basic-auth] x"),
        ('curl -u "a:hunter2', 'curl -u "a:[SECRET:basic-auth]'),
        (
            "curl https://a.io/?a=1&b=2 -u a:hunter2",
            "curl https://a.io/?a=1&b=2 -u a:[SECRET:basic-auth]",
        ),
        (
            f"curl -d '{'x' * 5000}' {'-v ' * 400}-u a:hunter2",
            f"curl -d '{'x' * 5000}' {'-v ' * 400}-u a:[SECRET:basic-auth]",
        ),
        (
            "curl isn't slow: curl -u a:hunter2 x. It isn't.",
            "curl isn't slow: curl -u a:[SECRET:basic-auth] x. It isn't.",
        ),
        (
            'curl "https://a.io/?a=1&b=2" -u "admin:two words" x',
            'curl "https://a.io/?a=1&b=2" -u "admin:[SECRET:basic-auth]" x',
        ),
        ("curl x \\\n  -u 'a:hunter2'", "curl x \\\n  -u 'a:[SECRET:basic-auth]'"),
        ("x=$(curl -u a:hunter2)", "x=$(curl -u a:[SECRET:basic-auth])"),
        ('x="$(curl -u a:hunter2)"', 'x="$(curl -u a:[SECRET:basic-auth])"'),
        ("curl -u a:hunter\\\n2 x", "curl -u a:[SECRET:basic-auth] x"),
        (
            "curl -s 2>/dev/null -u a:hunter2",
            "curl -s 2>/dev/null -u a:[SECRET:basic-auth]",
        ),
        ("curl -u 'a:Blue(2026)' x", "curl -u 'a:[SECRET:basic-auth]' x"),
        ("curl -u a:Blue[71] x", "curl -u a:[SECRET:basic-auth] x"),
        ('curl "$(curl -u a:hunter2 x)"', 'curl "$(curl -u a:[SECRET:basic-auth] x)"'),
        ("curl.exe -u a:hunter2", "curl.exe -u a:[SECRET:basic-auth]"),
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
        "curl -u admin:$(cat secret.txt) https://a.io",
        "curl -u admin: https://a.io",
        "curl https://a.io | docker run -u 1000:1000 img",
        "curl https://a.io && docker run -u 1000:1000 img",
    ],
)
def test_curl_without_a_literal_password_stays_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    "unit",
    [
        "curl ",
        "curl -u a",
        'curl "',
        "curl '",
        'curl \\"',
        "curl -u a:$(",
        "curl -u a:b ",
        "curl-:",
        "curl >",
        "curl )$('",
        "\\)$(-u curl ",
        "curl a:\\\n",
    ],
)
def test_repeated_curl_scans_in_bounded_time(unit):
    text = ":" + unit * (100_000 // len(unit))  # the scan needs a colon
    started = time.perf_counter()
    redact(text)
    assert time.perf_counter() - started < 0.5
