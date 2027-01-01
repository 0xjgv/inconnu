import pytest

from inconnu import redact, redact_json

POD = "worker-5c6c98b69d-w29f2"


@pytest.mark.parametrize("value", [POD, "billing-95bffb5d7c-gg9ng"])
def test_pod_names_stay_visible_outside_secret_fields(value):
    data = {"metadata": {"name": value}, "podName": value, "name": value, "pod": value}
    assert redact_json(data) == data
    assert value not in redact_json({"token": value})["token"]


def test_kubectl_rows_and_adjacent_secret():
    rows = f"{POD}   1/1   Running\n  {POD}\t0/2\tCrashLoopBackOff   3   1h"
    assert redact(f"{rows}\ntoken={POD}")[0] == f"{rows}\ntoken=[SECRET:entropy]"


@pytest.mark.parametrize(
    "text",
    [
        f"{POD} 1/1",
        f"{POD} Running",
        f"token={POD} 1/1 Running",
        f"{POD}\n1/1 Running",
    ],
)
def test_pod_shape_in_unrelated_text_does_not_exempt_entropy(text):
    assert POD not in redact(text)[0]


@pytest.mark.parametrize(
    "value", ["worker-3c6c98b69d-w29f2", "worker-5c6c98b69d-y29f2"]
)
def test_metadata_name_requires_both_pod_alphabets(value):
    assert redact(value, key="metadata.name")[0] == "[SECRET:entropy]"
