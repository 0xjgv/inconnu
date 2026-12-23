"""Put inconnu between a sensitive database and an AI agent, analyst or support tool.

Every row and error message leaves through one function, which redacts it or withholds it.
Run it with: uv run python examples/redacting_middleware.py
"""

import json
import sqlite3
from collections import Counter

from inconnu import redact_json


def redacting(run_query, audit):
    """Wrap run_query(sql) -> {"columns": [...], "rows": [...]} so that only redacted data leaves."""

    def guarded(sql):
        try:
            result = run_query(sql)
        except Exception as exc:  # a database error can quote the row it failed on
            result = {"error": str(exc)}
        try:
            # Drivers return dates, bytes and decimals, which redact_json would leave alone.
            result = json.loads(json.dumps(result, default=str, allow_nan=False))
            safe = redact_json(result)
        except Exception:  # fail closed: no redaction, no result
            audit({"status": "withheld"})
            return {"error": "redaction failed, result withheld"}
        hidden = Counter(
            column
            for raw_row, safe_row in zip(result.get("rows", []), safe.get("rows", []))
            for column, raw, clean in zip(safe["columns"], raw_row, safe_row)
            if raw != clean
        )
        status = "error" if "error" in result else "ok"
        # Counts only: SQL text and column aliases can hold the values someone searched for.
        rows = len(safe.get("rows", []))
        audit({"status": status, "rows": rows, "hidden": sum(hidden.values())})
        return {**safe, "hidden": dict(hidden)}

    return guarded


def demo_database():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE patients (id, name, email, phone, plan, note)")
    db.executemany(
        "INSERT INTO patients VALUES (?, ?, ?, ?, ?, ?)",
        [
            (
                1,
                "Jane Doe",
                "jane.doe@example.org",
                "+1 415-555-2671",
                "gold",
                "Prefers mornings",
            ),
            (
                2,
                "John Smith",
                "john@example.org",
                None,
                "basic",
                "Call back on +1 415-555-2672",
            ),
        ],
    )
    db.commit()
    db.execute("PRAGMA query_only = ON")

    def run_query(sql):
        cursor = db.execute(sql)
        return {
            "columns": [c[0] for c in cursor.description],
            "rows": cursor.fetchall(),
        }

    return run_query


if __name__ == "__main__":
    query = redacting(
        demo_database(), audit=lambda entry: print("audit ", json.dumps(entry))
    )
    for sql in (
        "SELECT * FROM patients",
        "SELECT plan, count(*) AS patients FROM patients GROUP BY plan",
        "SELECT id FROM patients WHERE email = 'jane.doe@example.org'",
        "SELECT * FROM 'jane.doe@example.org'",
    ):
        print("caller", json.dumps(query(sql)))
