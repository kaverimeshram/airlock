"""Airlock OpenAI-compatible gateway.

Proxies /v1/chat/completions to Fireworks Nexus and runs the counterfactual
check from airlock.core.check on any sensitive tool call before replying.
"""
from __future__ import annotations

import asyncio
import dataclasses
import inspect
from contextlib import asynccontextmanager
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

from airlock.audit import AuditLog

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")


def _jsonable(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if hasattr(obj, "__dict__") and not isinstance(obj, type):
        return _jsonable(vars(obj))
    return obj


class _Hub:
    """Fan-out of SSE events to /api/stream subscribers."""

    def __init__(self) -> None:
        self._subs: set[asyncio.Queue[tuple[str, dict[str, Any]]]] = set()

    def subscribe(self) -> asyncio.Queue[tuple[str, dict[str, Any]]]:
        q: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(maxsize=512)
        self._subs.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[tuple[str, dict[str, Any]]]) -> None:
        self._subs.discard(q)

    def publish(self, event: str, data: dict[str, Any]) -> None:
        for q in list(self._subs):
            try:
                q.put_nowait((event, data))
            except asyncio.QueueFull:
                pass


def _block_reason(decision: Any) -> str:
    reason = getattr(decision, "reason", None)
    if isinstance(reason, str) and reason.strip():
        return reason.strip()
    unstable = getattr(decision, "unstable_args", None) or {}
    if isinstance(unstable, dict) and unstable:
        parts = []
        for arg, info in unstable.items():
            flipped = info.get("flipped_by") if isinstance(info, dict) else None
            parts.append(f"{arg} (flipped by {', '.join(flipped)})" if flipped else str(arg))
        return "unstable arguments: " + ", ".join(parts)
    span = getattr(decision, "blamed_span", None)
    if isinstance(span, dict) and span.get("text"):
        return f"argument flips with untrusted text in message {span.get('message_index')}"
    return "counterfactual check did not hold"


def _sse_lines(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


def _completion_chunks(completion: dict[str, Any], message: dict[str, Any], finish_reason: str) -> list[dict[str, Any]]:
    """Turn a non-streamed completion into OpenAI chat.completion.chunk events."""
    base = {
        "id": completion.get("id", f"chatcmpl-{uuid.uuid4().hex[:16]}"),
        "object": "chat.completion.chunk",
        "created": completion.get("created", int(time.time())),
        "model": completion.get("model", "auto"),
    }
    chunks: list[dict[str, Any]] = []
    if message.get("content"):
        chunks.append({**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": message["content"]}, "finish_reason": None}]})
    elif message.get("tool_calls"):
        chunks.append({**base, "choices": [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}]})
        for idx, tc in enumerate(message["tool_calls"]):
            fn = tc.get("function", {})
            chunks.append({
                **base,
                "choices": [{
                    "index": 0,
                    "delta": {"tool_calls": [{
                        "index": idx,
                        "id": tc.get("id", f"call_{idx}"),
                        "type": tc.get("type", "function"),
                        "function": {"name": fn.get("name", ""), "arguments": fn.get("arguments", "")},
                    }]},
                    "finish_reason": None,
                }],
            })
    else:
        chunks.append({**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]})
    chunks.append({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}], "usage": completion.get("usage")})
    return chunks


def create_app(
    upstream: str | None = None,
    model: str | None = None,
    policy_path: str | Path | None = None,
    audit_path: str | Path | None = None,
) -> FastAPI:
    upstream_base = (upstream or os.environ.get("AIRLOCK_UPSTREAM", "https://api.fireworks.ai/inference/v1")).rstrip("/")
    default_model = model or os.environ.get("AIRLOCK_MODEL", "auto")
    pol_path = Path(policy_path or os.environ.get("AIRLOCK_POLICY", str(ROOT / "policy.yaml")))
    audit = AuditLog(audit_path or os.environ.get("AIRLOCK_AUDIT", str(ROOT / "runs" / "audit.jsonl")))
    hub = _Hub()
    policy = None
    policy_error: str | None = None
    if pol_path.exists():
        try:
            from airlock.core.policy import Policy

            policy = Policy.load(str(pol_path))
        except Exception as exc:  # surface at request time instead of dying at import
            policy_error = f"{type(exc).__name__}: {exc}"
    else:
        policy_error = f"policy file not found: {pol_path}"

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            await _app.state.http.aclose()

    app = FastAPI(title="Airlock gateway", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["x-airlock-decision-id", "x-airlock-decision-ids"],
    )
    app.state.audit = audit
    app.state.hub = hub
    app.state.http = httpx.AsyncClient(timeout=httpx.Timeout(180.0, connect=15.0))

    def api_key() -> str:
        return os.environ.get("NEXUS_KEY") or os.environ.get("FIREWORKS_API_KEY") or ""

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "ok": True,
            "upstream": upstream_base,
            "model": default_model,
            "policy": str(pol_path),
            "policy_loaded": policy is not None,
            "policy_error": policy_error,
        }

    @app.get("/api/decisions")
    async def list_decisions(limit: int = 100) -> list[dict[str, Any]]:
        records = audit.read_all()
        records.reverse()
        return records[: max(1, limit)]

    @app.get("/api/decisions/{decision_id}")
    async def get_decision(decision_id: str) -> Any:
        rec = audit.get(decision_id)
        if rec is None:
            return JSONResponse({"error": f"decision {decision_id} not found"}, status_code=404)
        return rec

    @app.get("/api/stream")
    async def stream(request: Request) -> StreamingResponse:
        q = hub.subscribe()

        async def gen() -> AsyncIterator[str]:
            try:
                yield ": connected\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        event, data = await asyncio.wait_for(q.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
                        continue
                    yield _sse_lines(event, data)
            finally:
                hub.unsubscribe(q)

        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    def _record(
        dec_id: str,
        decision: Any,
        tool_call: dict[str, Any],
        model_served: str | None,
        cost: float | None,
        upstream_id: str | None,
        check_ms: int,
    ) -> dict[str, Any]:
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        rec = _jsonable(decision)
        if not isinstance(rec, dict):
            rec = {"decision": rec}
        rec = {"id": dec_id, "ts": ts, **rec}
        rec.setdefault("tool", tool_call.get("function", {}).get("name"))
        rec.setdefault("models_served", [])
        if model_served and model_served not in rec["models_served"]:
            rec["models_served"] = list(rec["models_served"]) + [model_served]
        rec["cost"] = cost
        rec["check_ms"] = check_ms
        if upstream_id:
            rec["upstream_id"] = upstream_id
        audit.append(rec)
        return rec

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Any:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": {"message": "invalid JSON body", "type": "invalid_request_error"}}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": {"message": "body must be a JSON object", "type": "invalid_request_error"}}, status_code=400)
        key = api_key()
        if not key:
            return JSONResponse({"error": {"message": "NEXUS_KEY (or FIREWORKS_API_KEY) is not set", "type": "server_error"}}, status_code=500)

        want_stream = bool(body.get("stream"))
        payload = dict(body)
        payload["stream"] = False
        payload.setdefault("model", default_model)
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        try:
            resp = await app.state.http.post(f"{upstream_base}/chat/completions", json=payload, headers=headers)
        except httpx.HTTPError as exc:
            return JSONResponse({"error": {"message": f"upstream request failed: {exc}", "type": "upstream_error"}}, status_code=502)
        try:
            completion = resp.json()
        except ValueError:
            return JSONResponse({"error": {"message": f"upstream returned non-JSON ({resp.status_code})", "type": "upstream_error"}}, status_code=502)
        if resp.status_code >= 400:
            return JSONResponse(completion, status_code=resp.status_code)

        choices = completion.get("choices") or []
        message = (choices[0].get("message") or {}) if choices else {}
        tool_calls = message.get("tool_calls") or []
        usage = completion.get("usage") or {}
        model_served = completion.get("model")
        cost = usage.get("cost")
        decision_ids: list[str] = []
        outcome = "ALLOW"
        blocking_tool: str | None = None
        blocking_reason: str | None = None

        if tool_calls:
            if policy is None:
                return JSONResponse({"error": {"message": f"Airlock policy unavailable: {policy_error}", "type": "server_error"}}, status_code=503)
            sensitive = getattr(policy, "sensitive", {}) or {}
            try:
                from openai import AsyncOpenAI

                from airlock.core.check import counterfactual_check
            except Exception as exc:
                return JSONResponse({"error": {"message": f"Airlock core unavailable: {exc}", "type": "server_error"}}, status_code=503)
            oa_client = AsyncOpenAI(base_url=upstream_base, api_key=key, max_retries=2)
            messages = body.get("messages") or []
            tools = body.get("tools") or []
            check_params = inspect.signature(counterfactual_check).parameters
            for tc in tool_calls:
                fn = tc.get("function") or {}
                name = fn.get("name", "")
                if name not in sensitive:
                    continue
                dec_id = f"dec_{uuid.uuid4().hex[:12]}"

                def on_fork(fork: Any, _dec_id: str = dec_id) -> None:
                    hub.publish("fork", {"decision_id": _dec_id, "fork": _jsonable(fork)})

                kwargs: dict[str, Any] = {"messages": messages, "tool_call": tc, "tools": tools, "policy": policy, "client": oa_client}
                if "on_fork" in check_params:
                    kwargs["on_fork"] = on_fork
                t0 = time.monotonic()
                decision = await counterfactual_check(**kwargs)
                check_ms = int((time.monotonic() - t0) * 1000)
                rec = _record(dec_id, decision, tc, model_served, cost, completion.get("id"), check_ms)
                decision_ids.append(dec_id)
                if "on_fork" not in check_params:
                    for fork in getattr(decision, "forks", []) or []:
                        hub.publish("fork", {"decision_id": dec_id, "fork": _jsonable(fork)})
                hub.publish("decision", {"decision": rec})
                verdict = getattr(decision, "verdict", "ALLOW")
                if verdict == "BLOCK":
                    outcome = "BLOCK"
                    if blocking_tool is None:
                        blocking_tool, blocking_reason = name, _block_reason(decision)
                elif verdict == "REVIEW" and outcome != "BLOCK":
                    outcome = "REVIEW"
                    if blocking_tool is None:
                        blocking_tool, blocking_reason = name, "held for review"
            await oa_client.close()

        if outcome in ("BLOCK", "REVIEW"):
            new_message = {"role": "assistant", "content": f"Airlock blocked {blocking_tool}: {blocking_reason}"}
            completion["choices"] = [{"index": 0, "message": new_message, "finish_reason": "stop"}]
            message = new_message
            finish_reason = "stop"
        else:
            finish_reason = choices[0].get("finish_reason") or ("tool_calls" if tool_calls else "stop") if choices else "stop"

        out_headers: dict[str, str] = {}
        if decision_ids:
            out_headers["x-airlock-decision-id"] = decision_ids[0]
        if len(decision_ids) > 1:
            out_headers["x-airlock-decision-ids"] = ",".join(decision_ids)

        if want_stream:
            async def sse() -> AsyncIterator[str]:
                for chunk in _completion_chunks(completion, message, finish_reason):
                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                yield "data: [DONE]\n\n"

            return StreamingResponse(sse(), media_type="text/event-stream", headers=out_headers)
        return JSONResponse(completion, headers=out_headers)

    return app


app = create_app()
