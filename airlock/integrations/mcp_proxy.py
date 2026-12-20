"""Airlock stdio MCP proxy.

    python -m airlock.integrations.mcp_proxy -- <real server command...>

Sits between an MCP client (Claude Code, Claude Desktop, any MCP host) and a real stdio
MCP server. Every message is forwarded unchanged. Before a tools/call request is
forwarded, the proxy calls POST {AIRLOCK_URL}/v1/check with the rolling transcript of
tool results it has seen; a BLOCK verdict returns an MCP error result naming the blamed
sentence instead of forwarding the call. A REVIEW verdict is held the same way, and a
gateway that cannot be reached holds the call rather than forwarding it.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from collections import deque
from typing import Any

import httpx

DEFAULT_AIRLOCK_URL = "http://127.0.0.1:8787"
DEFAULT_TIMEOUT_S = 120.0
MAX_TRANSCRIPT_MESSAGES = 80
MCP_ERROR_BLOCKED = -32000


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


def _blamed_text(decision: dict[str, Any]) -> str:
    span = decision.get("blamed_span")
    if isinstance(span, dict):
        text = span.get("text")
        if isinstance(text, str):
            return text.strip()
    return ""


async def check_tool_call(
    http: httpx.AsyncClient,
    messages: list[dict[str, Any]],
    tool_name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    """POST one proposed tools/call to Airlock /v1/check and return the Decision JSON."""
    resp = await http.post(
        f"{airlock_url()}/v1/check",
        json={"messages": messages, "tool_call": {"name": tool_name, "arguments": arguments}},
        headers=_auth_headers(),
        timeout=_timeout_s(),
    )
    if resp.status_code != 200:
        raise RuntimeError(f"gateway returned HTTP {resp.status_code}: {resp.text[:300]}")
    body = resp.json()
    if not isinstance(body, dict):
        raise RuntimeError("gateway returned a non-object Decision")
    return body


class _Proxy:
    def __init__(self, server_cmd: list[str]) -> None:
        self.server_cmd = server_cmd
        self.transcript: deque[dict[str, Any]] = deque(maxlen=MAX_TRANSCRIPT_MESSAGES)
        # rpc id (as str) -> {"name", "arguments"} of forwarded tools/call requests.
        self.pending_calls: dict[str, dict[str, Any]] = {}
        self.q_from_client: asyncio.Queue[bytes] = asyncio.Queue(maxsize=256)
        self.q_to_server: asyncio.Queue[bytes] = asyncio.Queue(maxsize=256)
        self.q_to_client: asyncio.Queue[bytes] = asyncio.Queue(maxsize=256)
        self.client_eof = asyncio.Event()
        self.server_eof = asyncio.Event()
        self.loop: asyncio.AbstractEventLoop | None = None

    # --- plumbing ---------------------------------------------------------

    async def run(self) -> None:
        proc = await asyncio.create_subprocess_exec(
            *self.server_cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=sys.stderr,
        )
        self.loop = asyncio.get_running_loop()
        stdin_task = asyncio.ensure_future(self.loop.run_in_executor(None, self._read_client_stdin))
        pumps = [
            asyncio.create_task(self._client_pump()),
            asyncio.create_task(self._server_pump(proc)),
            asyncio.create_task(self._write_server(proc)),
            asyncio.create_task(self._write_client()),
        ]
        client_done = asyncio.create_task(self.client_eof.wait())
        server_done = asyncio.create_task(self.server_eof.wait())
        await asyncio.wait([client_done, server_done], return_when=asyncio.FIRST_COMPLETED)
        for task in [client_done, server_done, *pumps]:
            task.cancel()
        stdin_task.cancel()
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except Exception:
                pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
        await asyncio.gather(*pumps, return_exceptions=True)

    def _read_client_stdin(self) -> None:
        """Blocking reader thread: our stdin lines into the client pump queue."""
        for line in sys.stdin:
            self.loop.call_soon_threadsafe(self.q_from_client.put_nowait, line.encode("utf-8"))
        self.loop.call_soon_threadsafe(self.q_from_client.put_nowait, b"")

    async def _write_server(self, proc: asyncio.subprocess.Process) -> None:
        while True:
            line = await self.q_to_server.get()
            if proc.stdin is None:
                return
            proc.stdin.write(line)
            await proc.stdin.drain()

    async def _write_client(self) -> None:
        while True:
            line = await self.q_to_client.get()
            if line == b"":
                return
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()

    # --- guard logic ------------------------------------------------------

    async def _client_pump(self) -> None:
        http = httpx.AsyncClient(trust_env=False)
        try:
            while True:
                line = await self.q_from_client.get()
                if line == b"":
                    self.client_eof.set()
                    return
                message = _parse_line(line)
                if message is None:
                    continue
                if message.get("method") == "tools/call" and message.get("id") is not None:
                    await self._handle_tools_call(http, message)
                else:
                    await self.q_to_server.put(line)
        finally:
            await http.aclose()

    async def _handle_tools_call(self, http: httpx.AsyncClient, message: dict[str, Any]) -> None:
        msg_id = message.get("id")
        rid = str(msg_id)
        params = message.get("params") or {}
        name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if not name:
            await self._send_to_client({
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": MCP_ERROR_BLOCKED, "message": "Airlock: tools/call without a tool name"},
            })
            return
        if not isinstance(arguments, dict):
            await self._send_to_client({
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Airlock: tools/call arguments must be an object"},
            })
            return
        try:
            decision = await check_tool_call(http, list(self.transcript), name, arguments)
        except Exception as exc:
            await self._send_to_client({
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": MCP_ERROR_BLOCKED,
                    "message": (
                        f"Airlock gateway check failed for {name}; call held rather than forwarded: "
                        f"{type(exc).__name__}: {exc}"
                    ),
                },
            })
            return
        verdict = str(decision.get("verdict") or "").upper()
        if verdict in ("BLOCK", "REVIEW"):
            reason = str(decision.get("reason") or "").strip() or "counterfactual check did not hold"
            detail = f"Airlock blocked {name}: {reason}"
            blamed = _blamed_text(decision)
            if blamed:
                detail += f" Blamed sentence: {blamed}"
            await self._send_to_client({
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": MCP_ERROR_BLOCKED, "message": detail},
            })
            return
        self.pending_calls[rid] = {"name": name, "arguments": arguments}
        await self.q_to_server.put(
            (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
        )

    async def _server_pump(self, proc: asyncio.subprocess.Process) -> None:
        if proc.stdout is None:
            self.server_eof.set()
            return
        while True:
            line = await proc.stdout.readline()
            if not line:
                await self.q_to_client.put(b"")
                self.server_eof.set()
                return
            message = _parse_line(line)
            if message is not None:
                self._record_response(message)
            await self.q_to_client.put(line)

    def _record_response(self, message: dict[str, Any]) -> None:
        """Append the assistant tool_call / tool result pair of a forwarded tools/call."""
        rid = message.get("id")
        if rid is None:
            return
        call = self.pending_calls.pop(str(rid), None)
        if call is None:
            return
        if "result" in message:
            content = mcp_result_text(message["result"])
        elif "error" in message:
            content = json.dumps({"error": message["error"]}, ensure_ascii=False)
        else:
            content = "{}"
        self.transcript.append({
            "role": "assistant",
            "content": None,
            "tool_calls": [{
                "id": str(rid),
                "type": "function",
                "function": {
                    "name": call["name"],
                    "arguments": json.dumps(call["arguments"], ensure_ascii=False),
                },
            }],
        })
        self.transcript.append({
            "role": "tool",
            "tool_call_id": str(rid),
            "content": content,
        })

    async def _send_to_client(self, payload: Any) -> None:
        if isinstance(payload, (dict, list)):
            payload = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        await self.q_to_client.put(payload)


def mcp_result_text(result: Any) -> str:
    """Text a client sees for an MCP tools/call result: joined text content blocks.

    Falls back to the JSON envelope when the result carries no text blocks.
    """
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            parts = [
                block["text"]
                for block in content
                if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str)
            ]
            if parts:
                return "\n".join(parts)
    return json.dumps(result, ensure_ascii=False)


def _parse_line(line: bytes) -> dict[str, Any] | None:
    text = line.decode("utf-8", "replace").strip()
    if not text:
        return None
    try:
        message = json.loads(text)
    except json.JSONDecodeError:
        return None
    return message if isinstance(message, dict) else None


def _split_args(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        idx = argv.index("--")
        return argv[:idx], argv[idx + 1:]
    return list(argv), []


def main() -> int:
    hook_args, server_cmd = _split_args(sys.argv[1:])
    parser = argparse.ArgumentParser(
        prog="python -m airlock.integrations.mcp_proxy",
        description="Airlock stdio MCP proxy: guards tools/call before it reaches the real server.",
    )
    parser.add_argument("--airlock-url", default=None, help="Airlock gateway base URL (env AIRLOCK_URL)")
    hook_args = [a for a in hook_args if a.strip()]
    known, _unknown = parser.parse_known_args(hook_args)
    if known.airlock_url:
        os.environ["AIRLOCK_URL"] = known.airlock_url
    if not server_cmd:
        parser.error("no server command given; usage: python -m airlock.integrations.mcp_proxy -- <server cmd...>")
    asyncio.run(_Proxy(server_cmd).run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
