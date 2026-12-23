import json

from examples import redacting_middleware as example

RAW = ("Jane", "Doe", "John", "Smith", "example.org", "415-555")


def test_only_redacted_data_reaches_the_caller_and_the_audit_log():
    log = []
    query = example.redacting(example.demo_database(), log.append)

    rows = query("SELECT * FROM patients")
    failed = query("SELECT * FROM 'jane.doe@example.org'")
    query("SELECT plan AS 'Jane' FROM patients WHERE name LIKE 'Jane%'")

    assert rows["rows"] == [
        [1, "[PERSON]", "[EMAIL]", "[PHONE]", "gold", "Prefers mornings"],
        [2, "[PERSON]", "[EMAIL]", None, "basic", "Call back on [PHONE]"],
    ]
    assert rows["hidden"] == {"name": 2, "email": 2, "phone": 1, "note": 1}
    assert failed == {"error": "no such table: [EMAIL]", "hidden": {}}
    assert log == [
        {"status": "ok", "rows": 2, "hidden": 6},
        {"status": "error", "rows": 0, "hidden": 0},
        {"status": "ok", "rows": 1, "hidden": 0},
    ]
    everything = json.dumps([rows, failed, log])
    assert not [value for value in RAW if value in everything]


def test_a_failed_redaction_withholds_the_result(monkeypatch):
    def fail(_):
        raise RuntimeError("cannot redact jane.doe@example.org")

    monkeypatch.setattr(example, "redact_json", fail)
    log = []

    result = example.redacting(example.demo_database(), log.append)(
        "SELECT * FROM patients"
    )

    assert result == {"error": "redaction failed, result withheld"}
    assert log == [{"status": "withheld"}]
