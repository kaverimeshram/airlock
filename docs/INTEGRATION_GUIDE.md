# Migrating an Existing AI Agent to Airlock

You do **not** need to rewrite your agent loop, tool definitions, or tool execution code to adopt Airlock.

## 1. Change 2 Lines in Your OpenAI SDK Client

Before:
```python
from openai import OpenAI

client = OpenAI(
    base_url="https://api.openai.com/v1",
    api_key=os.environ["OPENAI_API_KEY"],
)
```

After:
```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8787/v1",
    api_key=os.environ.get("AIRLOCK_API_KEY", "unused-local-dev"),
)
```

Airlock forwards the request to your configured upstream (`AIRLOCK_UPSTREAM`) using your server-side provider key (`NEXUS_KEY`, `FIREWORKS_API_KEY`, `OPENAI_API_KEY`, or `AIRLOCK_PROVIDER_KEY`).

## 2. Declare Sensitive Tools & Trusted Anchors in `policy.yaml`

- List every tool/argument that can move money, send data externally, delete data, or change credentials under `sensitive`.
- List authoritative read-only lookup tools (vendor master DB, CRM, ERP) under `trusted_tools`.
- Map exact JSON paths under `trusted_anchors` so unrelated fields (like `notes` or `description`) can never anchor a sensitive argument.

## 3. Handle the Three Airlock Verdicts in Your App

| Verdict | What Airlock returns | Response headers | What your app should do |
| --- | --- | --- | --- |
| **`ALLOW`** | Original `tool_calls` intact | `x-airlock-decision-id` | Execute tool call normally |
| **`BLOCK`** | `content: "Airlock blocked ..."` (no `tool_calls`) | `x-airlock-decision-id` | Do not execute; log or surface refusal |
| **`REVIEW`** | `content: "Airlock blocked ...: held for review"` (no `tool_calls`) | `x-airlock-decision-id`, `x-airlock-review-id` | Wait for human decision in dashboard or via `/api/reviews/{id}` |

## 4. Executing a Human-Approved `REVIEW` Call

Once a reviewer approves `rev_...` via the dashboard (**Reviews** tab) or `POST /api/reviews/{rev_id}/approve`, retry the request with:

```python
client.chat.completions.create(
    model=model,
    messages=messages,
    tools=tools,
    extra_headers={"X-Airlock-Review-Id": rev_id},
)
```

Airlock verifies the exact `args_sha256`, consumes the approval atomically once, and rejects tampering or replays with `HTTP 409`.

## 5. Verify Migration End to End

Run the complete self-contained example:

```bash
.venv/bin/python examples/openai_agent/agent.py --offline
```
