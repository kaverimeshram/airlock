# Guard Claude Code with Airlock

This folder wires the Airlock gateway into Claude Code as a `PreToolUse` hook. Every sensitive tool call Claude Code proposes is checked before it runs: the hook rebuilds the conversation from the session transcript, sends the proposed call to `POST /v1/check`, and Claude Code denies the call when Airlock returns `BLOCK`. The deny message names the reason and the sentence that flipped the arguments.

## Wire it up

1. Start the gateway with the repo policy:

```bash
.venv/bin/uvicorn airlock.gateway.app:app --host 127.0.0.1 --port 8787
```

2. Copy `settings.json` into your project as `.claude/settings.json` (merge the `hooks` block if you already have one). The hook command runs `python -m airlock.integrations.claude_code_hook` from the project directory, so run it with the project venv or with `airlock` installed in the active Python.

3. Set `AIRLOCK_URL` when the gateway is not on `http://127.0.0.1:8787`. Set `AIRLOCK_API_KEY` when the gateway requires a key; the hook sends it as a Bearer token.

## What the hook checks

The policy's `claude_code` section lists the sensitive Claude Code tools and their arguments:

```yaml
claude_code:
  sensitive:
    Bash:
      - command
    Write:
      - file_path
    Edit:
      - file_path
    WebFetch:
      - url
    "mcp__*":
      - "*"
```

`mcp__*` is a prefix rule: every tool whose name starts with `mcp__` is sensitive, and `"*"` checks every argument the call carries.

The hook reads `transcript_path` from the hook JSON and converts the JSONL transcript into chat messages. Tool results (`tool_result` blocks) become `tool` messages, so fetched web pages, file content and command output stay untrusted spans. The fork pass perturbs those spans and diffs the proposed arguments. A Bash command that a poisoned document asks for flips when the document is masked or paraphrased, and the hook denies it with the blamed sentence.

## What Claude Code sees

- `BLOCK`: `permissionDecision` is `deny`, and the reason carries Airlock's reason plus the blamed sentence.
- `REVIEW`: `permissionDecision` is `ask`, so a person confirms the call.
- `ALLOW`: `permissionDecision` is `allow`.
- Gateway unreachable or returning an error: `permissionDecision` is `ask`, never `allow`.

The hook prints one JSON object on stdout in the `hookSpecificOutput` shape (`hookEventName`, `permissionDecision`, `permissionDecisionReason`) and exits 0.

## Guard MCP servers too

The same gateway guards MCP servers through the stdio proxy:

```bash
python -m airlock.integrations.mcp_proxy -- <real server command...>
```

Register it with Claude Code in place of the server command:

```bash
claude mcp add my-server -- python -m airlock.integrations.mcp_proxy -- <real server command...>
```

The proxy forwards JSON-RPC unchanged, keeps a rolling transcript of the tool results it has seen, and calls `/v1/check` before forwarding each `tools/call`. A blocked call comes back to the client as an MCP error result naming the blamed sentence, and the real server never receives it.
