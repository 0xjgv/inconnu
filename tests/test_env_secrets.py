import pytest

from inconnu import redact, redact_json


def test_env_value_uses_only_its_own_secret_name():
    payload = {
        "env": [
            {"name": "LOG_LEVEL", "value": "debug"},
            {"value": "hunter2", "name": "DB_PASSWORD"},
            {"name": "apiKey", "value": "debug"},
            {"name": "LABEL", "value": "hunter2"},
            {"name": "cookie", "value": "theme=dark; sid=ab12ab12"},
        ]
    }
    expected = {
        "env": [
            {"name": "LOG_LEVEL", "value": "debug"},
            {"value": "[SECRET:generic]", "name": "DB_PASSWORD"},
            {"name": "apiKey", "value": "[SECRET:generic]"},
            {"name": "LABEL", "value": "hunter2"},
            {"name": "cookie", "value": "theme=dark; sid=[SECRET:cookie]"},
        ]
    }
    assert redact_json(payload) == expected
    assert redact_json(expected) == expected


@pytest.mark.parametrize(
    "entry",
    [
        {"name": "DB_PASSWORD", "value": ["hunter2"]},
        {"name": "DB_PASSWORD", "value": 1234},
        {"name": ["DB_PASSWORD"], "value": "hunter2"},
        {"name": "DB_PASSWORD", "value": "${DB_PASSWORD}"},
        {"name": "PGPASSWORD_FILE", "value": "/run/secrets/pg"},
        {"name": "phone", "value": "4155552671"},
    ],
)
def test_non_string_pairs_placeholders_and_unrelated_names_stay_visible(entry):
    assert redact_json(entry) == entry


@pytest.mark.parametrize(
    "name,marker", [("token", "required"), ("password", "optional")]
)
def test_form_metadata_is_local_to_the_pair(name, marker):
    assert redact_json(
        [
            {"name": name, "value": marker},
            {"name": "token", "value": "hunter2"},
            {name: marker},
        ]
    ) == [
        {"name": name, "value": marker},
        {"name": "token", "value": "[SECRET:generic]"},
        {name: "[SECRET:generic]"},
    ]
    assert redact("token=required")[0] == "token=[SECRET:generic]"


def test_pgpassword_in_json():
    assert redact_json({"PGPASSWORD": "hunter2"}) == {"PGPASSWORD": "[SECRET:generic]"}
    assert redact_json({"name": "PGPASSWORD", "value": "hunter2"}) == {
        "name": "PGPASSWORD",
        "value": "[SECRET:generic]",
    }


def test_pgpassword_in_shell_command():
    assert redact("mypgPassword=hunter2")[0] == "mypgPassword=[SECRET:generic]"
    assert (
        redact("PGPASSWORD=hunter2 psql -h db.internal")[0]
        == "PGPASSWORD=[SECRET:generic] psql -h db.internal"
    )
    assert redact("PGPASSWORD_FILE=/run/secrets/pg") == (
        "PGPASSWORD_FILE=/run/secrets/pg",
        [],
    )
