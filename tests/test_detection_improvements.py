"""Regression tests for detection coverage, false-positive fixes, and batch isolation."""

import base64
import time

import pytest

from inconnu import _keys, core, redact, redact_batch, redact_json


def test_sendgrid_key_ending_in_hyphen_is_redacted_whole():
    token = (
        "SG."
        + "f8nsL9Kx1qMDpmH9BK1GZZ"
        + "."
        + "To9ydAHo-ad4Ya7L51JX3mPBAV5afPk0fDtsGjc_kc-"
    )
    out, findings = redact(f"export SERVICE_KEY={token}")
    assert out == "export SERVICE_KEY=[SECRET:sendgrid-key]"
    assert [(f["type"], f["start"], f["end"]) for f in findings] == [
        ("SECRET:sendgrid-key", 19, 19 + len(token))
    ]


@pytest.mark.parametrize(
    ("text", "key", "expected"),
    [
        ("password: nQ_85)JjVZp1Cg(qAiB", None, "password: [SECRET:generic]"),
        ("auth_token=S14ZNi6V7)T(Hu!$9", None, "auth_token=[SECRET:generic]"),
        (
            "aws_secret_access_key: C$M+IePSP4uP(Z_r#K",
            None,
            "aws_secret_access_key: [SECRET:generic]",
        ),
        (
            "client_secret: $AjNTAin42OjRNPXz",
            None,
            "client_secret: [SECRET:generic]",
        ),
        ("$AjNTAin42OjRNPXz", "client_secret", "[SECRET:generic]"),
    ],
)
def test_generic_secrets_with_parens_or_leading_dollar_are_redacted(
    text, key, expected
):
    assert redact(text, key=key)[0] == expected


@pytest.mark.parametrize(
    "text",
    [
        "export GITHUB_TOKEN=$(gh auth token)",
        "password=$PASSWORD",
        "password=$db_password",
        "password = getpass.getpass()",
        'password = os.environ["DB_PASSWORD"]',
        "password = foo(bar/baz)",
        'password = getenv("PW", "default")',
        'password = vault.getSecret("prod/db")',
    ],
)
def test_shell_substitutions_and_env_placeholders_stay_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ("text", "key", "expected"),
    [
        ("pan=4218443043170967086", None, "pan=[CARD]"),
        ("card 4147731161309791060 exp 12/29", None, "card [CARD] exp 12/29"),
        ("4556510472641419909", None, "[CARD]"),
        ("585575383583", None, "[CARD]"),
        ("Paid with 060421095823.", None, "Paid with [CARD]."),
    ],
)
def test_valid_19_digit_visa_and_12_digit_maestro_cards_are_redacted(
    text, key, expected
):
    assert redact(text, key=key)[0] == expected


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("487164471699", None),  # 12-digit Visa-prefix integer (invalid Visa length)
        ("261005076904", "id"),  # 12-digit MC-prefix integer (invalid MC length)
        ("535445423119", None),  # 12-digit MC-prefix integer
        ("371189030872", "id"),  # 12-digit Amex-prefix integer (invalid Amex length)
        ("4155410724024975523", "project_id"),  # 19-digit integer under ID column
    ],
)
def test_invalid_issuer_length_and_id_column_integers_stay_visible(text, key):
    assert redact(text, key=key) == (text, [])


def test_non_ascii_digits_do_not_crash_validators():
    assert redact("١٠.٠.٠.١")[0] == "١٠.٠.٠.١"
    assert redact("٤١١١١١١١١١١١١١١١", key="card_number")[0] == "[CARD]"


@pytest.mark.parametrize(
    ("value", "key"),
    [
        ("664261870", "phone_number"),  # 9-digit national number (PL/ES)
        ("37747363399", "mobile"),  # 11-digit national number (IT)
    ],
)
def test_international_subscriber_numbers_in_phone_columns_are_redacted(value, key):
    assert redact(value, key=key)[0] == "[PHONE]"


def test_date_in_phone_column_stays_visible():
    assert redact("2024-01-15", key="phone") == ("2024-01-15", [])


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (
            "pYDIwwy_5da5wSDRo4lWGIglnkgloDcoyIlYgy",
            "pYDIwwy_5da5wSDRo4lWGIglnkgloDcoyIlYgy",
        ),
        (
            "Rotated UUgCTXPNoAys_TGHAyokfgrT after the incident.",
            "UUgCTXPNoAys_TGHAyokfgrT",
        ),
        (
            "use 6VMYPTEM10dnLuOYNBS9YdjP8zopnDIBn7C for staging",
            "6VMYPTEM10dnLuOYNBS9YdjP8zopnDIBn7C",
        ),
        (
            " n00RLALQomwnLTXaeopDVTdTMMdftdSdVlobv4aEOQ== ",
            "n00RLALQomwnLTXaeopDVTdTMMdftdSdVlobv4aEOQ==",
        ),
        (
            "meta-v1.HW41sxerARzyxWjBNlrP8hriljldgiwY.data-v1",
            "HW41sxerARzyxWjBNlrP8hriljldgiwY",
        ),
    ],
)
def test_high_entropy_secrets_across_lengths_and_padding_are_redacted(text, secret):
    out, findings = redact(text)
    assert secret not in out
    assert any(f["type"] == "SECRET:entropy" for f in findings)


@pytest.mark.parametrize(
    "text",
    [
        "LoginProjectQueueBranch_v2",
        "pathColumnKeyLimitRule_401",
        "HTTPSConnectionHandlerFactory",
        "GetScanIssueActionForProject290",
        "ProjectMapBranchAuth_401",
    ],
)
def test_code_identifiers_with_digits_or_acronyms_stay_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ("text", "key", "expected"),
    [
        (
            "Reviewed by pani Dagmara Duniec on 2024-10-11.",
            None,
            "Reviewed by [PERSON] on 2024-10-11.",
        ),
        (
            "Toribio Iván Manrique Machado (Security Lead) asked for an export.",
            None,
            "[PERSON] (Security Lead) asked for an export.",
        ),
        (
            "Sig. Piermaria Casadei (Security Lead) asked for an export.",
            None,
            "[PERSON] (Security Lead) asked for an export.",
        ),
        (
            "Reviewed by Dipl.-Ing. Eugenie Kade B.Sc. on 2024-10-11.",
            None,
            "Reviewed by [PERSON] on 2024-10-11.",
        ),
        ("cc Carola Dussen van", None, "cc [PERSON]"),
        (
            "Thanks Bilal van 't Riet for the report!",
            None,
            "Thanks [PERSON] for the report!",
        ),
        ("Assigned to Max Voisin yesterday.", None, "Assigned to [PERSON] yesterday."),
        ("Achille Filzi approved the fix.", None, "[PERSON] approved the fix."),
        ("Casper Recers", "name", "[PERSON]"),
        ("Puck van de Water", "name", "[PERSON]"),
    ],
)
def test_international_person_names_titles_particles_and_predicates(
    text, key, expected
):
    assert redact(text, key=key)[0] == expected


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("Upgrade BranchLoginEventRetry2 to 7.1.5 to fix Path Traversal.", None),
        ("Alejandro Flor Arias S.A.", None),
        ("Permissive Regular Expression", "name"),
    ],
)
def test_camelcase_corporate_suffixes_and_non_person_name_cells_stay_visible(text, key):
    assert redact(text, key=key) == (text, [])


def test_redact_batch_isolates_finding_dicts_and_respects_keys():
    results = redact_batch(
        ["jane.doe@example.org", "jane.doe@example.org", "hunter", "hunter"],
        ["email", "email", "password", "note"],
    )
    assert results[0][0] == "[EMAIL]"
    assert results[1][0] == "[EMAIL]"
    assert results[0][1] == results[1][1]
    assert results[0][1] is not results[1][1]
    assert results[0][1][0] is not results[1][1][0]
    results[0][1][0]["type"] = "MUTATED"
    assert results[1][1][0]["type"] == "EMAIL"
    assert results[2][0] == "[SECRET:generic]"
    assert results[3][0] == "hunter"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "İ" * 20 + " password=super_secret_token_99",
            "İ" * 20 + " password=[SECRET:generic]",
        ),
        (
            "İ" * 20 + " api_key=xK9pQ2mN7vR4wL8jT3yB6zF1cH5dG0aS",
            "İ" * 20 + " api_key=[SECRET:entropy]",
        ),
        (
            "İ" * 20 + " user@example.com",
            "İ" * 20 + " [EMAIL]",
        ),
        (
            "İ" * 20 + " Reviewed by Xovnari Kradel yesterday",
            "İ" * 20 + " Reviewed by [PERSON] yesterday",
        ),
    ],
)
def test_unicode_case_expansion_preserves_span_offsets(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    ("text", "expected_type"),
    [
        (
            "Authorization: Bearer\neyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "SECRET:jwt",
        ),
        ("Bearer\u00a0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789", "SECRET:bearer"),
    ],
)
def test_auth_headers_with_non_space_whitespace_are_redacted(text, expected_type):
    _, findings = redact(text)
    assert any(f["type"] == expected_type for f in findings)


@pytest.mark.parametrize(
    ("text", "key", "expected"),
    [
        ("0014155552671", None, "[PHONE]"),
        ("060421095823", None, "[PHONE]"),
        ("060421095823", "card", "[CARD]"),
        ("home 060421095823", "phone", "home [PHONE]"),
        ("call 060421095823", None, "call [PHONE]"),
        ("4532015112830366120", "pan_number", "[CARD]"),
        ("4532015112830366120", "visa_number", "[CARD]"),
        ("4532015112830366", "cc_number", "[CARD]"),
        ("6221260000000000001", None, "[CARD]"),
        ("6221260000000000001", "project_id", "6221260000000000001"),
    ],
)
def test_phone_and_card_disambiguation_and_card_key_aliases(text, key, expected):
    assert redact(text, key=key)[0] == expected


@pytest.mark.parametrize("text", ["+4111111²²²²²", "4111-1111-1111-11₁₁"])
def test_non_decimal_unicode_digits_do_not_crash(text):
    assert redact(text) == (text, [])


def test_key_classification_retains_no_global_cache():
    assert not hasattr(_keys, "_classify_key_cached")
    out = redact_json(
        {
            "alice@example.com": "hi",
            "sk_live_1234567890abcdef": "x",
            "user_name": "John Smith",
            "company_name.name": "Maria Gonzalez",
            "org_name.name": "John Smith",
        }
    )
    assert out["user_name"] == "[PERSON]"
    assert out["company_name.name"] == "Maria Gonzalez"
    assert out["org_name.name"] == "John Smith"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Reviewed by\tXovnari Kradel yesterday", "Reviewed by\t[PERSON] yesterday"),
        ("Reviewed by\nXovnari Kradel yesterday", "Reviewed by\n[PERSON] yesterday"),
        ("Reviewed by John McDonald yesterday", "Reviewed by [PERSON] yesterday"),
        ("Assigned to Pieter DeVries today", "Assigned to [PERSON] today"),
        ("Contact Marc LeBlanc for details", "Contact [PERSON] for details"),
        ("Approved by Claire MacArthur", "Approved by [PERSON]"),
        (
            "Reviewed by Eugenie Kade Ph.D. yesterday.",
            "Reviewed by [PERSON] yesterday.",
        ),
        (
            "Reviewed by Dr. Zuzanna Niewiadomska Ph.D. yesterday.",
            "Reviewed by [PERSON] yesterday.",
        ),
        ("Reviewed by Dr. 张伟 Ph.D. yesterday.", "Reviewed by [PERSON] yesterday."),
        ("Achille Filzi Jr. approved the fix.", "[PERSON] approved the fix."),
        (
            "Reviewed by Luiz Otávio Werl-Arnsberg, van today.",
            "Reviewed by [PERSON] today.",
        ),
    ],
)
def test_mixed_case_surnames_post_nominals_and_whitespace_cues(text, expected):
    assert redact(text)[0] == expected


def test_bare_name_column_keeps_short_surnames_ending_in_able():
    assert redact("Tanay Wable", key="name")[0] == "[PERSON]"


def test_padded_base64_random_token_is_redacted():
    out, findings = redact("3hyIUMTPFOGBiLmysqERSA==")
    assert out == "[SECRET:entropy]"
    assert any(f["type"] == "SECRET:entropy" for f in findings)


def test_unspaced_dotted_secret_literal_stays_redacted():
    assert redact("password=settings.SECRET_KEY")[0] == "password=[SECRET:generic]"
    assert redact("password = settings.SECRET_KEY") == (
        "password = settings.SECRET_KEY",
        [],
    )


def test_entropy_encoded_text_uses_python_310_compatible_base64():
    import inspect

    from inconnu import entropy

    assert "strict_mode" not in inspect.getsource(entropy._encoded_text)
    out, findings = redact("6VMYPTEM10dnLuOYNBS9YdjP8zopnDIBn7C")
    assert out == "[SECRET:entropy]"
    assert any(f["type"] == "SECRET:entropy" for f in findings)
    sentence = base64.b64encode(b"This is a plain English test sentence.").decode()
    assert redact(sentence) == (sentence, [])


@pytest.mark.parametrize(
    "ws",
    [" ", "  ", "\t", "\n", "\r"],
)
def test_jwt_with_leading_json_whitespace_in_header_is_redacted(ws):
    header = (
        base64.urlsafe_b64encode((ws + '{"alg":"HS256","typ":"JWT"}').encode())
        .decode()
        .rstrip("=")
    )
    payload = base64.urlsafe_b64encode(b'{"sub":"123"}').decode().rstrip("=")
    token = f"{header}.{payload}.sig_abcdef123456"
    out, findings = redact(f"token={token}")
    assert out == "token=[SECRET:jwt]"
    assert [(f["type"], f["start"], f["end"]) for f in findings] == [
        ("SECRET:jwt", 6, 6 + len(token))
    ]


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("Maria Gonzalez Ltd.", None),
        ("Maria Gonzalez, Inc.", None),
        ("Contact Maria Gonzalez, Inc.", None),
        ("Assigned to Maria Gonzalez Ltd.", None),
        ("Rohan Sharma Pvt. Ltd.", None),
        ("Jan Kowalski Sp. z o.o.", None),
        ("Hans Mueller GmbH", None),
        ("Hans Mueller GmbH", "name"),
        ("Hans Mueller GmbH", "full_name"),
        ("Cross-Site Scripting", "name"),
        ("Billing Dashboard", "name"),
        ("Payment Service", "name"),
    ],
)
def test_corporate_suffixes_and_technical_name_labels_stay_visible(text, key):
    assert redact(text, key=key) == (text, [])


def test_long_email_domain_beyond_260_chars_is_redacted_whole():
    email = (
        "alice@"
        + "a" * 60
        + "."
        + "b" * 60
        + "."
        + "c" * 60
        + "."
        + "d" * 60
        + "."
        + "e" * 30
        + ".com"
    )
    out, findings = redact(f"contact {email} today")
    assert out == "contact [EMAIL] today"
    assert [(f["start"], f["end"]) for f in findings] == [(8, 8 + len(email))]


@pytest.mark.parametrize(
    "sample",
    [
        "password=536-22-1234",
        "token=4532015112830366",
        "api_key=alice@example.com",
    ],
)
def test_fast_path_matches_detector_loop_fallback(monkeypatch, sample):
    fast = redact(sample)
    monkeypatch.setattr(core, "DETECTORS", list(core.DETECTORS))
    fallback = redact(sample)
    assert fast == fallback


@pytest.mark.parametrize(
    "payload",
    [
        "10.0.0.1 " * 10_000,
        "536-22-1234 " * 10_000,
        ("AKIA" + "Z7Q2" * 4 + " ") * 10_000,
        "user_123456789012345@example.com " * 10_000,
        "a.b." + "C" * 50_000,
    ],
)
def test_dense_repeated_findings_scale_linearly(payload):
    t0 = time.perf_counter()
    redact(payload)
    assert time.perf_counter() - t0 < 1.0


def test_unicode_ssn_and_individually_spaced_pan_are_redacted():
    assert redact("٥٣٦-٢٢-١٢٣٤")[0] == "[SSN]"
    assert redact("4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1")[0] == "[CARD]"


def test_large_whitespace_prefixed_jwt_header_is_redacted():
    header = (
        base64.urlsafe_b64encode(
            (' {"alg":"HS256","pad":"' + "a" * 5000 + '"}').encode()
        )
        .decode()
        .rstrip("=")
    )
    payload = base64.urlsafe_b64encode(b'{"sub":"123"}').decode().rstrip("=")
    token = f"{header}.{payload}.sig_abcdef123456"
    assert redact(f"token={token}")[0] == "token=[SECRET:jwt]"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("John\fSmith", "[PERSON]"),
        ("John\vSmith", "[PERSON]"),
        ("Contact: John Smith corporation", "Contact: John Smith corporation"),
        ("Contact: John Smith Company", "Contact: John Smith Company"),
        ("John Smith Corporation", "John Smith Corporation"),
    ],
)
def test_ascii_control_whitespace_names_and_full_corp_suffixes(text, expected):
    assert redact(text)[0] == expected
