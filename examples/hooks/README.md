# Redact tool output in Claude Code and Codex

[redact_tool_output.py](redact_tool_output.py) is a `PostToolUse` hook. It passes each tool result through
`inconnu --json` before the model reads it. If redaction fails, the model gets a notice and no data.

[Install the `inconnu` command](../../README.md#install) first. The script needs Python 3.9 or newer and no packages.

## Set up Claude Code

1. Copy `redact_tool_output.py` to `.claude/hooks/` in your project.
2. Merge [claude-settings.json](claude-settings.json) into `.claude/settings.json`. If the file exists, add the
   `PostToolUse` entry to its `hooks` and keep everything else.
3. Start a new session.

The hook runs on Bash, Read, Grep and MCP tools.

## Set up Codex

The project must be a Git repository, because the command finds the script from the repository root.

1. Copy `redact_tool_output.py` to `.codex/hooks/` in your project.
2. Merge [codex-hooks.json](codex-hooks.json) into `.codex/hooks.json`. If the file exists, add the `PostToolUse` entry
   to its `hooks` and keep everything else.
3. Start Codex in the project and trust the project.
4. Open `/hooks` and trust the hook. Codex skips a hook that you have not trusted.

The hook runs on Bash and MCP tools. Codex labels a redacted result "Script failed" even when the command succeeded.

## Check it

Create a file with a fake row in your own terminal, not through the agent:

```bash
printf 'name,email,phone\nJane Doe,jane.doe@example.org,+1 415-555-2671\n' > contacts.csv
```

Ask the agent to run `cat contacts.csv` and tell you what it reads. It should answer `[PERSON],[EMAIL],[PHONE]`. If it
reads that the output is withheld, check that `inconnu` is on the `PATH` of the shell that started the agent.

The hook also withholds JSON that repeats a key in one object, because `inconnu` would check only the last value.

## What it does not cover

- **Failed calls in Claude Code.** Claude Code runs `PostToolUseFailure` for them, and that event cannot replace
  output. A command that prints rows and then exits non-zero reaches Claude unredacted. Codex redacts that case.
- **A hook that cannot start in Claude Code.** If `python3` or the script is missing, Claude reads the original output.
  Codex withholds it, because `codex-hooks.json` sets `"onFailure": "block"`.
- **Files you mention in Claude Code.** `@contacts.csv` in a prompt attaches the file without a tool call, so the hook
  does not run.
- **Other tools.** A tool that the matcher does not name is not redacted. Codex hosted tools, such as WebSearch, do not
  run the hook.
- **CSV column names.** In CSV only the value counts, so `hunter` in a `password` column stays. Ask for JSON
  or a pipe table with a header, divider and single-line cells, as printed by `psql` or `mysql`. A multiline
  cell or a literal pipe in a misaligned row can expose sensitive columns. Prefer JSON for those results.
- **Telemetry.** Claude Code's telemetry still gets the raw output.
- **Edits.** The agent sees placeholders. Do not let it write a redacted file back over the original.

The hook hides the types listed under [Placeholders](../../README.md#placeholders).

For a database, put the middleware in front of the data, as [redacting_middleware.py](../redacting_middleware.py) does.
The hook is a second layer, not the boundary.

Tested with Claude Code 2.1.357 and Codex 0.179.0.
