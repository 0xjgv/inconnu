import pytest

from inconnu import redact, redact_json

POD = "worker-5c6c98b69d-w29f2"


@pytest.mark.parametrize(
    "value",
    [POD, "billing-95bffb5d7c-gg9ng", "mary-99466fc5-4fvfb", "mary-bbbf964b8-l2kj4"],
)
def test_pod_names_stay_visible_outside_secret_fields(value):
    data = {"metadata": {"name": value}, "podName": value, "name": value, "pod": value}
    assert redact_json(data) == data
    command = f"kubectl logs {value}"
    assert redact(command) == (command, [])
    assert value not in redact_json({"token": value})["token"]


def test_kubectl_rows_and_adjacent_secret():
    rows = f"{POD}   1/1   Running\n  {POD}\t0/2\tCrashLoopBackOff   3   1h"
    assert redact(f"{rows}\ntoken={POD}")[0] == f"{rows}\ntoken=[SECRET:entropy]"


@pytest.mark.parametrize(
    "text",
    [
        f"token={POD} 1/1 Running",
        f"--token {POD}",
        f"Authorization: {POD}",
        f"PHPSESSID={POD}",
        f"connect.sid={POD}",
    ],
)
def test_secret_context_still_redacts_pod_shaped_tokens(text):
    assert POD not in redact(text)[0]


@pytest.mark.parametrize(
    "value", ["worker-3c6c98b69d-w29f2", "worker-5c6c98b69d-y29f2"]
)
def test_metadata_name_requires_both_pod_alphabets(value):
    assert redact(value, key="metadata.name")[0] == "[SECRET:entropy]"
