"""PostToolUse hook: redact a tool's output with inconnu before Claude Code or Codex reads it.

It reads the hook event on stdin and prints the agent's reply. A clean output prints nothing.
Run it with: python3 redact_tool_output.py claude|codex
"""

import json
import subprocess
import sys

WITHHELD = "The tool ran, but inconnu could not redact its output, so it is withheld."


def reject_repeated_keys(pairs):
    parsed = dict(pairs)
    if len(parsed) < len(pairs):
        # inconnu would check only the last value. Not a ValueError, which means "not JSON" below.
        raise KeyError("repeated key")
    return parsed


def parse_embedded_json(node):
    if isinstance(node, dict):
        return {key: parse_embedded_json(value) for key, value in node.items()}
    if isinstance(node, list):
        return [parse_embedded_json(value) for value in node]
    if isinstance(node, str):
        try:
            parsed = json.loads(node, object_pairs_hook=reject_repeated_keys)
        except ValueError:
            return node
        return parsed if isinstance(parsed, (dict, list)) else node
    return node


def restore_embedded_json(original, redacted):
    # inconnu can rename a key but keeps the order, so pair values by position.
    if isinstance(original, dict):
        values = map(restore_embedded_json, original.values(), redacted.values())
        return dict(zip(redacted, values))
    if isinstance(original, list):
        return list(map(restore_embedded_json, original, redacted))
    if isinstance(original, str) and not isinstance(redacted, str):
        return json.dumps(redacted, ensure_ascii=False)
    return redacted


def redact(output):
    decoded = parse_embedded_json(output)
    done = subprocess.run(
        ["inconnu", "--json"],  # noqa: S607
        input=json.dumps(decoded),
        capture_output=True,
        text=True,
        check=True,
        timeout=50,  # below the hook's 60: Claude Code shows the original when a hook times out
    )
    redacted = json.loads(done.stdout)
    return output if redacted == decoded else restore_embedded_json(output, redacted)


def withhold_values(node, key=None):
    if isinstance(node, dict):
        return {name: withhold_values(value, name) for name, value in node.items()}
    if isinstance(node, list):
        return [withhold_values(value) for value in node]
    if isinstance(node, str):
        return node if key in ("type", "mode") else WITHHELD
    return node if node is None or isinstance(node, bool) else 0


def claude_reply(event, redacted):
    if redacted is None:
        # Claude Code shows the original when a built-in tool's output changes structure.
        # An MCP server picks its own keys, and a key can hold data, so keep nothing.
        mcp = event.get("tool_name", "mcp__").startswith("mcp__")
        redacted = WITHHELD if mcp else withhold_values(event.get("tool_response"))
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": redacted,
        }
    }


def codex_reply(redacted):
    if redacted is None:
        return {"decision": "block", "reason": WITHHELD}
    if not isinstance(redacted, str):
        redacted = json.dumps(redacted, ensure_ascii=False)
    # Codex labels a replaced result "Script failed", so say that the tool ran.
    reason = f"The tool ran. inconnu redacted its output:\n{redacted}"
    return {"decision": "block", "reason": reason}


def main(agent):
    event = {}
    try:
        event = json.load(sys.stdin.buffer)
        redacted = redact(event["tool_response"])
        if redacted == event["tool_response"]:
            return
    except Exception:  # fail closed: after a crash Claude Code shows the original
        redacted = None
    reply = (
        claude_reply(event, redacted) if agent == "claude" else codex_reply(redacted)
    )
    print(json.dumps(reply))


if __name__ == "__main__":
    main(sys.argv[1])
