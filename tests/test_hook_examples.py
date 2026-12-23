"""Run the hook examples as the agents do: the documented layout and the shipped config's command."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HOOKS = Path(__file__).parents[1] / "examples" / "hooks"
CONFIG = {"claude": "claude-settings.json", "codex": "codex-hooks.json"}

CSV = "name,email,phone\nJane Doe,jane.doe@example.org,+1 415-555-2671"
SAFE_CSV = "name,email,phone\n[PERSON],[EMAIL],[PHONE]"
RAW = ("Jane", "Doe", "example.org", "415-555", "hunter")

# "hunter" is a secret only because its column is named password.
QUERY = {"columns": ["name", "password"], "rows": [["Jane Doe", "hunter"]]}
SAFE_QUERY = {
    "columns": ["name", "password"],
    "rows": [["[PERSON]", "[SECRET:generic]"]],
}


def read_result(content):
    file = {
        "filePath": "/data/patients.csv",
        "content": content,
        "numLines": 2,
        "startLine": 1,
        "totalLines": 2,
    }
    return {"type": "text", "file": file}


def codex_mcp_result(rows):
    return {
        "content": [{"type": "text", "text": json.dumps(rows)}],
        "structuredContent": rows,
    }


def run_hook(agent, project, tool_name, tool_response, first_on_path=None):
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    scripts = project / f".{agent}" / "hooks"
    scripts.mkdir(parents=True)
    shutil.copy(HOOKS / "redact_tool_output.py", scripts)
    config = json.loads((HOOKS / CONFIG[agent]).read_text())
    command = config["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
    path = [first_on_path, Path(sys.executable).parent, os.environ["PATH"]]
    result = subprocess.run(
        ["sh", "-c", command],
        input=json.dumps({"tool_name": tool_name, "tool_response": tool_response}),
        capture_output=True,
        text=True,
        cwd=project,
        env={
            **os.environ,
            "CLAUDE_PROJECT_DIR": str(project),
            "PATH": os.pathsep.join(str(entry) for entry in path if entry),
        },
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def replaced_output(stdout):
    assert not [value for value in RAW if value in stdout]
    reply = json.loads(stdout)["hookSpecificOutput"]
    assert reply["hookEventName"] == "PostToolUse"
    return reply["updatedToolOutput"]


def block_reason(stdout):
    assert not [value for value in RAW if value in stdout]
    reply = json.loads(stdout)
    assert reply["decision"] == "block"
    return reply["reason"]


def test_claude_reads_redacted_output_in_the_same_shape(tmp_path):
    read = run_hook("claude", tmp_path / "read", "Read", read_result(CSV))
    query = run_hook("claude", tmp_path / "mcp", "mcp__db__query", json.dumps(QUERY))

    assert replaced_output(read) == read_result(SAFE_CSV)
    assert json.loads(replaced_output(query)) == SAFE_QUERY


def test_codex_reads_redacted_output(tmp_path):
    bash = run_hook("codex", tmp_path / "bash", "Bash", CSV)
    query = run_hook(
        "codex", tmp_path / "mcp", "mcp__db__query", codex_mcp_result(QUERY)
    )

    assert block_reason(bash).endswith("\n" + SAFE_CSV)
    output = json.loads(block_reason(query).split("\n", 1)[1])
    assert json.loads(output["content"][0]["text"]) == SAFE_QUERY
    assert output["structuredContent"] == SAFE_QUERY


@pytest.mark.parametrize(
    "agent, tool_name, tool_response",
    [
        ("claude", "Read", read_result("plan,seats\ngold,3")),
        ("claude", "mcp__db__query", '{"columns": ["plan"],  "rows": [["gold"]]}'),
        ("codex", "Bash", "plan,seats\ngold,3"),
    ],
)
def test_clean_output_passes_through(tmp_path, agent, tool_name, tool_response):
    assert run_hook(agent, tmp_path, tool_name, tool_response) == ""


def test_a_failed_redaction_withholds_the_output(tmp_path):
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "inconnu").write_text("#!/bin/sh\ncat\nexit 1\n")
    (fake / "inconnu").chmod(0o755)
    by_email = {"jane.doe@example.org": {"plan": "gold"}}

    read = replaced_output(
        run_hook("claude", tmp_path / "read", "Read", read_result(CSV), fake)
    )
    query = replaced_output(
        run_hook("claude", tmp_path / "mcp", "mcp__db__query", by_email, fake)
    )
    bash = block_reason(run_hook("codex", tmp_path / "bash", "Bash", CSV, fake))

    assert "withheld" in query
    assert "withheld" in bash
    assert read["type"] == "text"
    assert "withheld" in read["file"]["content"]
    assert {key: type(value) for key, value in read["file"].items()} == {
        key: type(value) for key, value in read_result(CSV)["file"].items()
    }


def test_a_repeated_json_key_withholds_the_output(tmp_path):
    joined = '{"email": "jane.doe@example.org", "email": null}'
    stdout = run_hook("claude", tmp_path, "mcp__db__query", joined)

    assert "withheld" in replaced_output(stdout)
