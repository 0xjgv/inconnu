import pytest

from inconnu import pii, redact


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Maria Gonzalez Review", "[PERSON] Review"),
        ("John Smith Settings", "[PERSON] Settings"),
        ("John Smith Update", "[PERSON] Update"),
        ("John Smith Updates", "[PERSON] Updates"),
        ("John Smith Report", "[PERSON] Report"),
        ("John Smith Issue", "[PERSON] Issue"),
        ("John Smith Request", "[PERSON] Request"),
        ("John Smith Access", "[PERSON] Access"),
        ("John Smith Admin", "[PERSON] Admin"),
        ("John Smith Report Settings", "[PERSON] Report Settings"),
        ("Mr Smith Approved Review", "[PERSON] Approved Review"),
        ("Mr Smith Review", "[PERSON] Review"),
        ("Mr John Smith Review", "[PERSON] Review"),
        (
            "Maria Gonzalez Update Review John Smith",
            "[PERSON] Update Review [PERSON]",
        ),
        ("Dr. Christopher Approved Review", "[PERSON] Approved Review"),
    ],
)
def test_trailing_ui_words_do_not_suppress_person_names(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("Mark Access", None),
        ("May Update", None),
        ("Mr Access", None),
        ("Acme Corp", None),
        ("Acme Corp Review", None),
        ("Morgan Stanley Financial", None),
        ("Morgan Stanley Financial Update", None),
        ("John Settings", "name"),
        ("Maria Review", "full_name"),
    ],
)
def test_org_suffixes_and_ui_labels_stay_visible(text, key):
    assert redact(text, key=key) == (text, [])


@pytest.mark.parametrize(
    "text",
    [
        "Contact: Alejandro Flor Arias S.A.",
        "Assigned to John Smith B.V.",
        "Reviewed by Maria Rossi S.r.l.",
        "Contact: Taro Yamada K.K.",
        "Contact: Jan Kowalski Sp. z o.o.",
        "Contact: Jean Dupont S.A.R.L.",
        "Contact: Mario Rossi S.p.A.",
        "Contact: Pieter DeVries N.V.",
        "Contact: Carlos Lopez S.L.",
        "pani Kowalska S.A.",
        "pan Kowalski GmbH",
        "pani Kowalska B.V.",
        "pan Kowalski LLC",
    ],
)
def test_dotted_corp_suffixes_in_mentions_and_single_word_titles_stay_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Contact: John Smith Ph.D.", "Contact: [PERSON]"),
        ("pani Kowalska", "[PERSON]"),
    ],
)
def test_non_corporate_mentions_and_single_word_titles_still_redact(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    "sep",
    ["\x1c", "\x1d", "\x1e", "\x1f", "\v", "\f"],
)
def test_ascii_control_whitespace_separates_person_names(sep):
    assert redact(f"John{sep}Smith")[0] == "[PERSON]"


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("٠٠٠-٠٠-٠٠٠٠", None),
        ("٠٠٠-١٢-٣٤٥٦", None),
        ("０００-１２-３４５６", None),
        ("٠٠٠٠٠٠٠٠٠", "ssn"),
        ("٦٦٦١٢٣٤٥٦", "ssn"),
        ("٩٠٠١٢٣٤٥٦", "ssn"),
        ("٥٣٦٠٠١٢٣٤", "ssn"),
        ("٥٣٦٢٢٠٠٠٠", "ssn"),
    ],
)
def test_invalid_unicode_ssn_stays_visible(text, key):
    assert redact(text, key=key) == (text, [])


@pytest.mark.parametrize(
    "text",
    [
        "٦٦٦-١٢-٣٤٥٦",
        "٩٠٠-١٢-٣٤٥٦",
        "٥٣٦-٠٠-١٢٣٤",
        "٥٣٦-٢٢-٠٠٠٠",
        "६६६-१२-३४५६",
    ],
)
def test_invalid_dashed_unicode_ssn_is_not_redacted_as_ssn(text):
    assert not pii._ssn(text)
    out, findings = redact(text)
    assert out != "[SSN]"
    assert not any(f["type"] == "SSN" for f in findings)


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("٥٣٦-٢٢-١٢٣٤", None),
        ("٥٣٦٢٢١٢٣٤", "ssn"),
    ],
)
def test_valid_unicode_ssn_is_redacted(text, key):
    assert redact(text, key=key)[0] == "[SSN]"


def test_phone_validator_has_no_global_lru_cache():
    assert not hasattr(pii._phone, "cache_info")
    assert redact("+1 415-555-2671")[0] == "[PHONE]"
    assert redact("4155552671", key="phone")[0] == "[PHONE]"


@pytest.mark.parametrize(
    "text",
    [
        "Contact: John Smith Inc Review",
        "Contact: John Smith GmbH Team",
        "Assigned to John Smith Ltd Report",
        "Reviewed by Maria Rossi S.r.l. Billing",
    ],
)
def test_mentions_with_corp_suffix_before_trailing_words_stay_visible(text):
    assert redact(text) == (text, [])
