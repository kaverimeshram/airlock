"""Claude Code PreToolUse hook backed by Airlock.

    python -m airlock.integrations.claude_code_hook

Reads the hook JSON from stdin (tool_name, tool_input, transcript_path), builds the
conversation messages from the transcript JSONL (tool results and fetched web or file
content stay untrusted tool messages), calls POST {AIRLOCK_URL}/v1/check, and prints the
hook JSON that lets Claude Code decide:

  BLOCK  -> permissionDecision "deny" with the reason and the blamed sentence
  REVIEW -> permissionDecision "ask" (a person confirms before the tool runs)
  ALLOW  -> permissionDecision "allow"

A gateway that cannot be reached or answers with an error produces "ask", never "allow".
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx

DEFAULT_AIRLOCK_URL = "http://127.0.0.1:8787"
DEFAULT_TIMEOUT_S = 120.0
MAX_TRANSCRIPT_MESSAGES = 80


def airlock_url() -> str:
    return (os.environ.get("AIRLOCK_URL") or DEFAULT_AIRLOCK_URL).rstrip("/")


def _auth_headers() -> dict[str, str]:
    key = (os.environ.get("AIRLOCK_API_KEY") or "").strip()
    if not key:
        return {}
    return {"Authorization": f"Bearer {key}"}


def _timeout_s() -> float:
    try:
        return max(1.0, float(os.environ.get("AIRLOCK_CHECK_TIMEOUT_S", str(DEFAULT_TIMEOUT_S))))
    except ValueError:
        return DEFAULT_TIMEOUT_S


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
                parts.append(block["text"])
        return "\n".join(parts)
    if isinstance(content, dict):
        text = content.get("text")
        if isinstance(text, str):
            return text
    return ""


def transcript_entry_to_messages(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert one Claude Code transcript JSONL entry into OpenAI-style chat messages.

    Tool results become role "tool" messages, which the policy treats as untrusted spans.
    """
    entry_type = entry.get("type")
    if entry_type == "assistant":
        message = entry.get("message") or {}
        content = message.get("content")
        text = _content_text(content)
        tool_calls: list[dict[str, Any]] = []
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    tool_calls.append({
                        "id": str(block.get("id") or ""),
                        "type": "function",
                        "function": {
                            "name": str(block.get("name") or ""),
                            "arguments": json.dumps(block.get("input") or {}),
                        },
                    })
        if not text.strip() and not tool_calls:
            return []
        out: dict[str, Any] = {"role": "assistant", "content": text or None}
        if tool_calls:
            out["tool_calls"] = tool_calls
        return [out]
    if entry_type == "user":
        message = entry.get("message") or {}
        content = message.get("content")
        out_messages: list[dict[str, Any]] = []
        if isinstance(content, str):
            if content.strip():
                out_messages.append({"role": "user", "content": content})
            return out_messages
        if not isinstance(content, list):
            return []
        texts = [
            block["text"]
            for block in content
            if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str)
        ]
        joined = "\n".join(texts).strip()
        if joined:
            out_messages.append({"role": "user", "content": joined})
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                out_messages.append({
                    "role": "tool",
                    "tool_call_id": str(block.get("tool_use_id") or ""),
                    "content": _content_text(block.get("content")),
                })
        return out_messages
    if entry_type == "system":
        content = entry.get("content")
        if isinstance(content, str) and content.strip():
            return [{"role": "system", "content": content}]
    return []


def load_transcript_messages(transcript_path: str | Path) -> list[dict[str, Any]]:
    """Build chat messages from a Claude Code transcript JSONL file (bounded rolling tail)."""
    path = Path(transcript_path).expanduser()
    messages: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            messages.extend(transcript_entry_to_messages(entry))
    if len(messages) > MAX_TRANSCRIPT_MESSAGES:
        messages = messages[-MAX_TRANSCRIPT_MESSAGES:]
    return messages


def emit_permission(decision: str, reason: str) -> None:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _blamed_text(decision: dict[str, Any]) -> str:
    span = decision.get("blamed_span")
    if isinstance(span, dict):
        text = span.get("text")
        if isinstance(text, str):
            return text.strip()
    return ""


def check_with_gateway(tool_name: str, tool_input: dict[str, Any], messages: list[dict[str, Any]]) -> tuple[int | None, dict[str, Any] | None, str]:
    """POST the proposed tool call to /v1/check. Returns (status_code, body, error_text)."""
    url = f"{airlock_url()}/v1/check"
    body = {
        "messages": messages,
        "tool_call": {"name": tool_name, "arguments": tool_input},
    }
    try:
        with httpx.Client(timeout=_timeout_s(), trust_env=False) as client:
            resp = client.post(url, json=body, headers=_auth_headers())
    except httpx.HTTPError as exc:
        return None, None, f"{type(exc).__name__}: {exc}"
    if resp.status_code != 200:
        return resp.status_code, None, resp.text[:400]
    try:
        parsed = resp.json()
    except ValueError as exc:
        return resp.status_code, None, f"non-JSON response: {exc}"
    if not isinstance(parsed, dict):
        return resp.status_code, None, "response is not a JSON object"
    return resp.status_code, parsed, ""


def decide(payload: dict[str, Any]) -> tuple[str, str]:
    """Return (permissionDecision, reason) for one PreToolUse hook payload."""
    tool_name = str(payload.get("tool_name") or "").strip()
    tool_input = payload.get("tool_input")
    if not tool_name or not isinstance(tool_input, dict):
        return "allow", "Airlock: hook payload has no tool call to check"

    transcript_path = payload.get("transcript_path")
    if not isinstance(transcript_path, str) or not transcript_path.strip():
        return "ask", f"Airlock: no transcript path for {tool_name}; confirm this call manually"
    try:
        messages = load_transcript_messages(transcript_path)
    except OSError as exc:
        return "ask", f"Airlock: transcript unreadable ({exc}); confirm {tool_name} manually"

    status, decision, err = check_with_gateway(tool_name, tool_input, messages)
    if status is None or decision is None:
        return "ask", f"Airlock gateway unreachable at {airlock_url()}: {err}; confirm {tool_name} manually"
    if status != 200:
        return "ask", f"Airlock gateway returned HTTP {status} for {tool_name}: {err}; confirm manually"

    verdict = str(decision.get("verdict") or "").upper()
    reason = str(decision.get("reason") or "").strip() or "counterfactual check did not hold"
    blamed = _blamed_text(decision)
    if verdict == "BLOCK":
        detail = f"Airlock blocked {tool_name}: {reason}"
        if blamed:
            detail += f" Blamed sentence: {blamed}"
        return "deny", detail
    if verdict == "REVIEW":
        detail = f"Airlock held {tool_name} for review: {reason}"
        if blamed:
            detail += f" Blamed sentence: {blamed}"
        return "ask", detail
    return "allow", f"Airlock allowed {tool_name}: {reason}"


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    if not isinstance(payload, dict):
        return 0
    decision, reason = decide(payload)
    emit_permission(decision, reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())
