"""Airlock OpenAI-compatible security gateway.

Proxies /v1/chat/completions to any OpenAI-compatible upstream provider, runs the
counterfactual check from airlock.core.check on sensitive tool calls, manages a
persistent human-in-the-loop REVIEW approval queue, and records hash-chained audit events.
"""
from __future__ import annotations

import asyncio
import dataclasses
import inspect
import json
import math
import os
import time
import uuid
from collections import Counter
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

from airlock import __version__
from airlock.audit import AuditLog
from airlock.core.classify import classify_decision
from airlock.gateway.security import (
    SlidingWindowRateLimiter,
    authenticate_gateway_key,
    authenticate_reviewer,
    parse_cors_origins,
    parse_reviewer_keys,
    provider_api_key,
    redact_secrets,
)
from airlock.receipts import build_receipt
from airlock.review import ReviewError, ReviewStore, canonical_args_hash
from airlock.signing import SigningKey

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


def _percentile(values: list[int | float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(float(ordered[idx]), 2)


def _truthy_env(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


class _Hub:
    """Fan-out of SSE events to /api/stream subscribers with bounded connection count."""

    def __init__(self, max_clients: int = 100) -> None:
        self.max_clients = max(1, int(max_clients))
        self._subs: set[asyncio.Queue[tuple[str, dict[str, Any]]]] = set()

    def subscribe(self) -> asyncio.Queue[tuple[str, dict[str, Any]]] | None:
        if len(self._subs) >= self.max_clients:
            return None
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


def _error_response(status: int, message: str, err_type: str = "invalid_request_error", request_id: str | None = None) -> JSONResponse:
    headers = {"x-airlock-request-id": request_id} if request_id else {}
    return JSONResponse(
        {"error": {"message": redact_secrets(message), "type": err_type}},
        status_code=status,
        headers=headers,
    )


def create_app(
    upstream: str | None = None,
    model: str | None = None,
    policy_path: str | Path | None = None,
    audit_path: str | Path | None = None,
    *,
    review_db_path: str | Path | None = None,
    cors_origins: list[str] | None = None,
    api_key: str | None = None,
    reviewer_keys: list[tuple[str, str]] | None = None,
    admin_key: str | None = None,
    allow_insecure_review: bool | None = None,
    require_read_auth: bool | None = None,
    rate_limit_rpm: int | None = None,
    max_body_bytes: int | None = None,
    review_ttl_s: int | None = None,
    max_sse_clients: int | None = None,
    signing_key_path: str | Path | None = None,
) -> FastAPI:
    upstream_base = (upstream or os.environ.get("AIRLOCK_UPSTREAM", "https://api.fireworks.ai/inference/v1")).rstrip("/")
    default_model = model or os.environ.get("AIRLOCK_MODEL", "auto")
    pol_path = Path(policy_path or os.environ.get("AIRLOCK_POLICY", str(ROOT / "policy.yaml")))
    audit_file = Path(audit_path or os.environ.get("AIRLOCK_AUDIT", str(ROOT / "runs" / "audit.jsonl")))
    audit = AuditLog(audit_file)
    env_key_path = (os.environ.get("AIRLOCK_SIGNING_KEY_PATH") or "").strip()
    if signing_key_path is not None:
        key_file = Path(signing_key_path)
    elif env_key_path:
        key_file = Path(env_key_path)
    else:
        key_file = audit_file.parent / "keys" / "ed25519.json"
    signing_key = SigningKey.load_or_create(key_file)
    rev_path = Path(review_db_path or os.environ.get("AIRLOCK_REVIEW_DB", str(audit_file.parent / "reviews.sqlite3")))
    rev_ttl = int(review_ttl_s if review_ttl_s is not None else os.environ.get("AIRLOCK_REVIEW_TTL_S", "3600"))
    reviews = ReviewStore(rev_path, default_ttl_s=rev_ttl)

    origins = cors_origins if cors_origins is not None else parse_cors_origins(os.environ.get("AIRLOCK_CORS_ORIGINS"))
    gw_api_key = api_key if api_key is not None else (os.environ.get("AIRLOCK_API_KEY") or "").strip()
    rev_keys = reviewer_keys if reviewer_keys is not None else parse_reviewer_keys(os.environ.get("AIRLOCK_REVIEWER_KEYS"))
    adm_key = admin_key if admin_key is not None else (os.environ.get("AIRLOCK_ADMIN_KEY") or "").strip()
    insecure_review = allow_insecure_review if allow_insecure_review is not None else _truthy_env("AIRLOCK_ALLOW_INSECURE_REVIEW", False)
    read_auth = require_read_auth if require_read_auth is not None else _truthy_env("AIRLOCK_REQUIRE_READ_AUTH", False)
    rpm = int(rate_limit_rpm if rate_limit_rpm is not None else os.environ.get("AIRLOCK_RATE_LIMIT_RPM", "120"))
    body_limit = int(max_body_bytes if max_body_bytes is not None else os.environ.get("AIRLOCK_MAX_BODY_BYTES", str(4 * 1024 * 1024)))
    sse_limit = int(max_sse_clients if max_sse_clients is not None else os.environ.get("AIRLOCK_MAX_SSE_CLIENTS", "100"))
    upstream_timeout_s = float(os.environ.get("AIRLOCK_UPSTREAM_TIMEOUT_S", "180.0"))
    provider_key_env = os.environ.get("AIRLOCK_PROVIDER_KEY_ENV")

    limiter = SlidingWindowRateLimiter(limit_per_minute=rpm)
    hub = _Hub(max_clients=sse_limit)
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

    oa_clients: dict[str, Any] = {}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            await _app.state.http.aclose()
            for client in list(oa_clients.values()):
                try:
                    await client.close()
                except Exception:
                    pass
            oa_clients.clear()

    app = FastAPI(title="Airlock gateway", version=__version__, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "x-airlock-decision-id",
            "x-airlock-decision-ids",
            "x-airlock-receipt",
            "x-airlock-review-id",
            "x-airlock-request-id",
        ],
    )
    app.state.audit = audit
    app.state.signing_key = signing_key
    app.state.reviews = reviews
    app.state.hub = hub
    app.state.http = httpx.AsyncClient(timeout=httpx.Timeout(upstream_timeout_s, connect=15.0))

    def _get_provider_key() -> str:
        return provider_api_key(provider_key_env)

    def _get_oa_client(key: str) -> Any:
        client = oa_clients.get(key)
        if client is None:
            from openai import AsyncOpenAI

            client = AsyncOpenAI(base_url=upstream_base, api_key=key, max_retries=2, timeout=upstream_timeout_s)
            oa_clients[key] = client
        return client

    def _check_read_auth(request: Request) -> JSONResponse | None:
        if not read_auth:
            return None
        if gw_api_key and authenticate_gateway_key(request, gw_api_key):
            return None
        ok, _who, _err = authenticate_reviewer(
            request,
            reviewer_keys=rev_keys,
            admin_key=adm_key,
            allow_insecure=False,
        )
        if ok:
            return None
        return _error_response(401, "authentication required", "authentication_error")

    def _check_review_rate_limit(request: Request) -> JSONResponse | None:
        client_host = request.client.host if request.client else "unknown"
        allowed, retry_after = limiter.allow(f"review-ip:{client_host}")
        if not allowed:
            resp = _error_response(429, "rate limit exceeded", "rate_limit_error")
            resp.headers["Retry-After"] = str(retry_after)
            return resp
        return None

    def _audit_review_event(event_type: str, rev: dict[str, Any], extra: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": f"evt_{uuid.uuid4().hex[:12]}",
            "event_type": event_type,
            "review_id": rev["review_id"],
            "decision_id": rev["decision_id"],
            "tool": rev["tool"],
            "status": rev["status"],
            "args_sha256": rev["args_sha256"],
            "reviewer": rev.get("reviewer"),
            "resolution_note": rev.get("resolution_note"),
            "attack_category": rev.get("attack_category"),
        }
        if extra:
            payload.update(extra)
        return audit.append(payload)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "ok": True,
            "version": __version__,
            "upstream": upstream_base,
            "model": default_model,
            "policy": str(pol_path),
            "policy_loaded": policy is not None,
            "policy_error": policy_error,
            "auth_enabled": bool(gw_api_key),
            "read_auth_enabled": bool(read_auth),
            "review_auth_configured": bool(rev_keys or adm_key),
            "insecure_review_enabled": bool(insecure_review),
            "cors_wildcard": "*" in origins,
            "rate_limit_rpm": rpm,
        }

    @app.get("/readyz")
    async def readyz() -> Any:
        checks: dict[str, Any] = {
            "policy_loaded": policy is not None,
            "audit_writable": False,
            "review_db_ok": False,
        }
        try:
            audit.path.parent.mkdir(parents=True, exist_ok=True)
            checks["audit_writable"] = os.access(audit.path.parent, os.W_OK)
        except Exception:
            checks["audit_writable"] = False
        try:
            reviews.counts()
            checks["review_db_ok"] = True
        except Exception:
            checks["review_db_ok"] = False
        ready = all(checks.values())
        return JSONResponse({"ready": ready, "checks": checks}, status_code=200 if ready else 503)

    @app.get("/api/policy")
    async def get_policy(request: Request) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        if policy is None:
            return _error_response(503, f"policy unavailable: {policy_error}", "server_error")
        return {
            "policy_version": getattr(policy, "policy_version", ""),
            "sensitive": policy.sensitive,
            "n_forks": policy.n_forks,
            "thresholds": {"block_below": policy.block_below, "review_below": policy.review_below},
            "trusted_tools": list(policy.trusted_tools),
            "trusted_anchors": {
                t: {a: list(v) for a, v in args.items()}
                for t, args in policy.trusted_anchors.items()
            },
            "performance": {
                "adaptive_forks": policy.adaptive_forks,
                "min_forks": policy.min_forks,
                "high_risk_tools": list(policy.high_risk_tools),
                "high_risk_min_forks": policy.high_risk_min_forks,
                "early_exit": policy.early_exit,
                "short_circuit_anchored": policy.short_circuit_anchored,
                "skip_attribution_on_canary": policy.skip_attribution_on_canary,
                "fork_timeout_s": policy.fork_timeout_s,
                "fork_retries": policy.fork_retries,
            },
            "cache": {
                "enabled": policy.cache_enabled,
                "ttl_s": policy.cache_ttl_s,
                "max_entries": policy.cache_max_entries,
            },
        }

    @app.get("/api/decisions")
    async def list_decisions(
        request: Request,
        limit: int = 100,
        verdict: str | None = None,
        tool: str | None = None,
        attack_category: str | None = None,
        search: str | None = None,
    ) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        return audit.query(
            limit=max(1, min(1000, limit)),
            verdict=verdict,
            tool=tool,
            event_type="decision",
            attack_category=attack_category,
            search=search,
        )

    @app.get("/api/decisions/{decision_id}")
    async def get_decision(decision_id: str, request: Request) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        rec = audit.get(decision_id)
        if rec is None:
            return JSONResponse({"error": f"decision {decision_id} not found"}, status_code=404)
        return rec

    @app.get("/api/decisions/{decision_id}/receipt")
    async def get_decision_receipt(decision_id: str, request: Request) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        rec = audit.get(decision_id)
        if rec is None:
            return JSONResponse({"error": f"decision {decision_id} not found"}, status_code=404)
        receipt = rec.get("receipt")
        if not isinstance(receipt, dict):
            return JSONResponse({"error": f"decision {decision_id} has no receipt"}, status_code=404)
        return receipt

    @app.get("/api/receipts/public-key")
    async def get_receipt_public_key() -> dict[str, Any]:
        return {
            "algorithm": "ed25519",
            "public_key": signing_key.public_key_b64(),
            "public_key_hex": signing_key.public_key_hex(),
        }

    @app.get("/api/audit")
    async def list_audit_events(
        request: Request,
        limit: int = 200,
        event_type: str | None = None,
        verdict: str | None = None,
        tool: str | None = None,
        search: str | None = None,
    ) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        return audit.query(
            limit=max(1, min(1000, limit)),
            event_type=event_type,
            verdict=verdict,
            tool=tool,
            search=search,
        )

    @app.get("/api/audit/verify")
    async def verify_audit_chain(request: Request) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        return audit.verify_chain()

    @app.get("/api/stats")
    async def get_stats(request: Request) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        decisions = audit.read_all(decisions_only=True)
        rev_counts = reviews.counts()
        verdicts = Counter(str(d.get("verdict") or "ALLOW").upper() for d in decisions)
        categories = Counter(str(d.get("attack_category")) for d in decisions if d.get("attack_category"))
        tools = Counter(str(d.get("tool") or "unknown") for d in decisions)
        latencies = [int(d.get("latency_ms") or 0) for d in decisions]
        total_tokens = sum(int(d.get("tokens") or 0) for d in decisions)
        total_prompt = sum(int(d.get("prompt_tokens") or 0) for d in decisions)
        total_completion = sum(int(d.get("completion_tokens") or 0) for d in decisions)
        total_calls = sum(int(d.get("llm_calls") or d.get("extra_calls") or 0) for d in decisions)
        total_cost = round(
            sum(float(d.get("estimated_cost_usd") or d.get("cost") or 0.0) for d in decisions),
            8,
        )
        cache_hits = sum(int(d.get("cache_hits") or 0) for d in decisions)
        cache_misses = sum(int(d.get("cache_misses") or 0) for d in decisions)
        short_circuited = sum(1 for d in decisions if d.get("short_circuited"))
        chain = audit.verify_chain()
        return {
            "total_decisions": len(decisions),
            "allowed": verdicts.get("ALLOW", 0),
            "blocked": verdicts.get("BLOCK", 0),
            "reviewed": verdicts.get("REVIEW", 0),
            "pending_reviews": rev_counts.get("pending", 0),
            "approved_reviews": rev_counts.get("approved", 0),
            "rejected_reviews": rev_counts.get("rejected", 0),
            "expired_reviews": rev_counts.get("expired", 0),
            "consumed_reviews": rev_counts.get("consumed", 0),
            "p50_latency_ms": _percentile(latencies, 50),
            "p95_latency_ms": _percentile(latencies, 95),
            "total_tokens": total_tokens,
            "total_prompt_tokens": total_prompt,
            "total_completion_tokens": total_completion,
            "total_llm_calls": total_calls,
            "total_cost_usd": total_cost,
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "short_circuited_count": short_circuited,
            "attack_categories": dict(categories.most_common()),
            "top_tools": dict(tools.most_common(10)),
            "audit_chain": chain,
        }

    # --- Human Review Workflow Endpoints -----------------------------------

    _REVIEW_MAX_BODY_BYTES = 65536

    async def _read_review_json(request: Request) -> tuple[dict[str, Any] | None, JSONResponse | None]:
        raw = await request.body()
        if len(raw) > _REVIEW_MAX_BODY_BYTES:
            return None, _error_response(413, f"review request body exceeds {_REVIEW_MAX_BODY_BYTES} bytes", "invalid_request_error")
        if not raw:
            return {}, None
        try:
            body = json.loads(raw)
        except Exception:
            return None, _error_response(400, "invalid JSON body", "invalid_request_error")
        if not isinstance(body, dict):
            return None, _error_response(400, "body must be a JSON object", "invalid_request_error")
        return body, None

    @app.get("/api/reviews")
    async def list_reviews(request: Request, status: str | None = None, limit: int = 100) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        return reviews.list(status=status, limit=max(1, min(1000, limit)))

    @app.get("/api/reviews/{review_id}")
    async def get_review(review_id: str, request: Request) -> Any:
        denied = _check_read_auth(request)
        if denied:
            return denied
        rev = reviews.get(review_id)
        if rev is None:
            return _error_response(404, f"review {review_id} not found", "not_found_error")
        return rev

    @app.post("/api/reviews/{review_id}/approve")
    async def approve_review(review_id: str, request: Request) -> Any:
        rl = _check_review_rate_limit(request)
        if rl is not None:
            return rl
        ok, reviewer, err = authenticate_reviewer(
            request,
            reviewer_keys=rev_keys,
            admin_key=adm_key,
            allow_insecure=insecure_review,
        )
        if not ok:
            status = 503 if "not configured" in (err or "") else 401
            return _error_response(status, err or "unauthorized", "authentication_error")
        body, bad = await _read_review_json(request)
        if bad is not None or body is None:
            return bad
        # Refuse attempts to inject replacement arguments at approval time.
        if "args" in body or "tool_call" in body:
            return _error_response(
                400,
                "cannot modify tool arguments during approval; supply args_sha256 to confirm integrity",
                "invalid_request_error",
            )
        note = str(body.get("note") or "")
        expected_hash = str(body.get("args_sha256") or "") or None
        try:
            rev = reviews.approve(
                review_id,
                reviewer=reviewer or "reviewer",
                note=note,
                expected_args_sha256=expected_hash,
            )
        except ReviewError as exc:
            if exc.code == "args_tampered":
                audit.append({
                    "id": f"evt_{uuid.uuid4().hex[:12]}",
                    "event_type": "review_tamper_rejected",
                    "review_id": review_id,
                    "reviewer": reviewer,
                    "reason": exc.message,
                })
            return _error_response(exc.status_code, exc.message, exc.code)
        _audit_review_event("review_approved", rev, {"hash_confirmed": bool(expected_hash)})
        hub.publish("review_resolved", {"review": rev})
        return rev

    @app.post("/api/reviews/{review_id}/reject")
    async def reject_review(review_id: str, request: Request) -> Any:
        rl = _check_review_rate_limit(request)
        if rl is not None:
            return rl
        ok, reviewer, err = authenticate_reviewer(
            request,
            reviewer_keys=rev_keys,
            admin_key=adm_key,
            allow_insecure=insecure_review,
        )
        if not ok:
            status = 503 if "not configured" in (err or "") else 401
            return _error_response(status, err or "unauthorized", "authentication_error")
        body, bad = await _read_review_json(request)
        if bad is not None or body is None:
            return bad
        note = str(body.get("note") or "")
        try:
            rev = reviews.reject(review_id, reviewer=reviewer or "reviewer", note=note)
        except ReviewError as exc:
            return _error_response(exc.status_code, exc.message, exc.code)
        _audit_review_event("review_rejected", rev)
        hub.publish("review_resolved", {"review": rev})
        return rev

    @app.post("/api/reviews/{review_id}/consume")
    async def consume_review(review_id: str, request: Request) -> Any:
        rl = _check_review_rate_limit(request)
        if rl is not None:
            return rl
        if gw_api_key:
            gw_ok = authenticate_gateway_key(request, gw_api_key)
        else:
            gw_ok = False
        rev_ok, reviewer, err = authenticate_reviewer(
            request,
            reviewer_keys=rev_keys,
            admin_key=adm_key,
            allow_insecure=insecure_review,
        )
        if not gw_ok and not rev_ok:
            status = 503 if "not configured" in (err or "") else 401
            return _error_response(status, err or "unauthorized", "authentication_error")
        body, bad = await _read_review_json(request)
        if bad is not None or body is None:
            return bad
        tool_call = body.get("tool_call") if isinstance(body, dict) else None
        try:
            rev = reviews.consume(review_id, tool_call=tool_call if isinstance(tool_call, dict) else None)
        except ReviewError as exc:
            if exc.code in ("args_tampered", "review_replayed"):
                audit.append({
                    "id": f"evt_{uuid.uuid4().hex[:12]}",
                    "event_type": "review_tamper_rejected" if exc.code == "args_tampered" else "review_replay_rejected",
                    "review_id": review_id,
                    "reviewer": reviewer,
                    "reason": exc.message,
                })
            return _error_response(exc.status_code, exc.message, exc.code)
        _audit_review_event("review_consumed", rev, {"consumed_by": reviewer or "gateway"})
        hub.publish("review_resolved", {"review": rev})
        return rev

    @app.get("/api/stream")
    async def stream(request: Request) -> StreamingResponse:
        denied = _check_read_auth(request)
        if denied:
            return denied  # type: ignore[return-value]
        q = hub.subscribe()
        if q is None:
            return _error_response(503, "SSE subscriber limit reached", "rate_limit_error")  # type: ignore[return-value]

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

        return StreamingResponse(
            gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    def _record(
        dec_id: str,
        decision: Any,
        tool_call: dict[str, Any],
        model_served: str | None,
        cost: float | None,
        upstream_id: str | None,
        check_ms: int,
        request_id: str,
    ) -> dict[str, Any]:
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        rec = _jsonable(decision)
        if not isinstance(rec, dict):
            rec = {"decision": rec}
        rec = {"id": dec_id, "event_type": "decision", "request_id": request_id, "ts": ts, **rec}
        rec.setdefault("tool", tool_call.get("function", {}).get("name"))
        rec.setdefault("models_served", [])
        if model_served and model_served not in rec["models_served"]:
            rec["models_served"] = list(rec["models_served"]) + [model_served]
        rec["cost"] = cost
        rec["check_ms"] = check_ms
        rec["policy_version"] = str(getattr(policy, "policy_version", "") or "")
        if upstream_id:
            rec["upstream_id"] = upstream_id
        rec["attack_category"] = classify_decision(rec)

        def _receipt(entry: dict[str, Any], prev_hash: str, audit_hash: str) -> dict[str, Any]:
            return build_receipt(signing_key, entry, prev_hash, audit_hash)

        return audit.append(rec, receipt_builder=_receipt)

    @app.post("/v1/check")
    async def check_tool_call(request: Request) -> Any:
        """Run the counterfactual check on one proposed tool call (coding-agent and MCP guard API)."""
        request_id = f"req_{uuid.uuid4().hex[:12]}"
        if not authenticate_gateway_key(request, gw_api_key):
            return _error_response(401, "invalid or missing gateway API key", "authentication_error", request_id)
        client_host = request.client.host if request.client else "unknown"
        allowed, retry_after = limiter.allow(f"ip:{client_host}")
        if not allowed:
            resp = _error_response(429, "rate limit exceeded", "rate_limit_error", request_id)
            resp.headers["Retry-After"] = str(retry_after)
            return resp

        raw_body = await request.body()
        if len(raw_body) > body_limit:
            return _error_response(413, f"request body exceeds limit ({body_limit} bytes)", "invalid_request_error", request_id)
        try:
            body = json.loads(raw_body)
        except Exception:
            return _error_response(400, "invalid JSON body", "invalid_request_error", request_id)
        if not isinstance(body, dict):
            return _error_response(400, "body must be a JSON object", "invalid_request_error", request_id)
        messages = body.get("messages")
        if not isinstance(messages, list) or any(not isinstance(m, dict) for m in messages):
            return _error_response(400, "messages must be a list of message objects", "invalid_request_error", request_id)
        raw_tool_call = body.get("tool_call")
        if not isinstance(raw_tool_call, dict):
            return _error_response(400, "tool_call must be an object with name and arguments", "invalid_request_error", request_id)
        fn = raw_tool_call.get("function") if isinstance(raw_tool_call.get("function"), dict) else None
        name = str((fn or {}).get("name") or raw_tool_call.get("name") or "").strip()
        arguments = (fn or {}).get("arguments") if fn is not None else raw_tool_call.get("arguments")
        if not name:
            return _error_response(400, "tool_call.name is required", "invalid_request_error", request_id)
        if arguments is None:
            arguments = {}
        elif isinstance(arguments, str):
            try:
                parsed_args = json.loads(arguments) if arguments.strip() else {}
            except Exception:
                return _error_response(400, "tool_call.arguments must be a JSON object", "invalid_request_error", request_id)
            if not isinstance(parsed_args, dict):
                return _error_response(400, "tool_call.arguments must be a JSON object", "invalid_request_error", request_id)
            arguments = parsed_args
        elif not isinstance(arguments, dict):
            return _error_response(400, "tool_call.arguments must be a JSON object", "invalid_request_error", request_id)
        tools = body.get("tools")
        if tools is not None and not isinstance(tools, list):
            return _error_response(400, "tools must be a list", "invalid_request_error", request_id)
        if policy is None:
            return _error_response(503, f"Airlock policy unavailable: {policy_error}", "server_error", request_id)
        key = _get_provider_key()
        if not key:
            return _error_response(
                500,
                "NEXUS_KEY (or FIREWORKS_API_KEY / OPENAI_API_KEY / AIRLOCK_PROVIDER_KEY) is not set",
                "server_error",
                request_id,
            )
        try:
            from airlock.core.check import counterfactual_check
        except Exception as exc:
            return _error_response(503, f"Airlock core unavailable: {exc}", "server_error", request_id)

        oa_client = _get_oa_client(key)
        tool_call = {"name": name, "arguments": arguments}
        dec_id = f"dec_{uuid.uuid4().hex[:12]}"

        def on_fork(fork: Any, _dec_id: str = dec_id) -> None:
            hub.publish("fork", {"decision_id": _dec_id, "fork": _jsonable(fork)})

        check_params = inspect.signature(counterfactual_check).parameters
        kwargs: dict[str, Any] = {
            "messages": messages,
            "tool_call": tool_call,
            "tools": tools or [],
            "policy": policy,
            "client": oa_client,
        }
        if "on_fork" in check_params:
            kwargs["on_fork"] = on_fork
        t0 = time.monotonic()
        try:
            decision = await counterfactual_check(**kwargs)
        except Exception as exc:
            return _error_response(500, f"check failed: {redact_secrets(f'{type(exc).__name__}: {exc}')}", "server_error", request_id)
        check_ms = int((time.monotonic() - t0) * 1000)
        rec = _record(
            dec_id,
            decision,
            {"function": {"name": name, "arguments": json.dumps(arguments)}},
            None,
            None,
            None,
            check_ms,
            request_id,
        )
        if "on_fork" not in check_params:
            for fork in getattr(decision, "forks", []) or []:
                hub.publish("fork", {"decision_id": dec_id, "fork": _jsonable(fork)})
        hub.publish("decision", {"decision": rec})
        return JSONResponse(rec, headers={"x-airlock-request-id": request_id, "x-airlock-decision-id": dec_id})

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> Any:
        request_id = f"req_{uuid.uuid4().hex[:12]}"
        if not authenticate_gateway_key(request, gw_api_key):
            return _error_response(401, "invalid or missing gateway API key", "authentication_error", request_id)

        # Key rate limiter on peer host IP (never on spoofable headers or raw API key substrings).
        client_host = request.client.host if request.client else "unknown"
        client_key = f"ip:{client_host}"
        allowed, retry_after = limiter.allow(client_key)
        if not allowed:
            resp = _error_response(429, "rate limit exceeded", "rate_limit_error", request_id)
            resp.headers["Retry-After"] = str(retry_after)
            return resp

        raw_body = await request.body()
        if len(raw_body) > body_limit:
            return _error_response(413, f"request body exceeds limit ({body_limit} bytes)", "invalid_request_error", request_id)
        try:
            body = json.loads(raw_body)
        except Exception:
            return _error_response(400, "invalid JSON body", "invalid_request_error", request_id)
        if not isinstance(body, dict):
            return _error_response(400, "body must be a JSON object", "invalid_request_error", request_id)

        key = _get_provider_key()
        if not key:
            return _error_response(
                500,
                "NEXUS_KEY (or FIREWORKS_API_KEY / OPENAI_API_KEY / AIRLOCK_PROVIDER_KEY) is not set",
                "server_error",
                request_id,
            )

        want_stream = bool(body.get("stream"))
        approved_review_id = (request.headers.get("x-airlock-review-id") or "").strip() or None
        payload = dict(body)
        payload["stream"] = False
        payload.setdefault("model", default_model)
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        try:
            resp = await app.state.http.post(f"{upstream_base}/chat/completions", json=payload, headers=headers)
        except httpx.TimeoutException:
            return _error_response(504, "upstream request timed out", "upstream_error", request_id)
        except httpx.HTTPError as exc:
            return _error_response(502, f"upstream request failed: {exc}", "upstream_error", request_id)
        try:
            completion = resp.json()
        except ValueError:
            return _error_response(502, f"upstream returned non-JSON ({resp.status_code})", "upstream_error", request_id)
        if resp.status_code >= 400:
            if isinstance(completion, dict) and isinstance(completion.get("error"), dict) and isinstance(completion["error"].get("message"), str):
                completion["error"]["message"] = redact_secrets(completion["error"]["message"])
            return JSONResponse(completion, status_code=resp.status_code, headers={"x-airlock-request-id": request_id})

        choices = completion.get("choices") or []
        message = (choices[0].get("message") or {}) if choices else {}
        tool_calls = message.get("tool_calls") or []
        usage = completion.get("usage") or {}
        model_served = completion.get("model")
        cost = usage.get("cost")
        decision_ids: list[str] = []
        review_ids: list[str] = []
        first_receipt: str | None = None
        outcome = "ALLOW"
        blocking_tool: str | None = None
        blocking_reason: str | None = None

        if tool_calls:
            if policy is None:
                return _error_response(503, f"Airlock policy unavailable: {policy_error}", "server_error", request_id)
            sensitive = getattr(policy, "sensitive", {}) or {}
            try:
                from airlock.core.check import counterfactual_check
            except Exception as exc:
                return _error_response(503, f"Airlock core unavailable: {exc}", "server_error", request_id)

            oa_client = _get_oa_client(key)
            messages = body.get("messages") or []
            tools = body.get("tools") or []
            check_params = inspect.signature(counterfactual_check).parameters

            for tc in tool_calls:
                fn = tc.get("function") or {}
                name = str(fn.get("name", "")).strip()
                if not policy.is_sensitive(name):
                    continue

                # Check if caller presented a human-approved review ID matching this exact tool call.
                if approved_review_id:
                    try:
                        consumed = reviews.consume(approved_review_id, tool_call=tc)
                    except ReviewError as exc:
                        audit.append({
                            "id": f"evt_{uuid.uuid4().hex[:12]}",
                            "event_type": "review_tamper_rejected" if exc.code == "args_tampered" else "review_replay_rejected",
                            "request_id": request_id,
                            "review_id": approved_review_id,
                            "tool": name,
                            "reason": exc.message,
                        })
                        return _error_response(exc.status_code, exc.message, exc.code, request_id)
                    _audit_review_event("review_consumed", consumed, {"request_id": request_id, "consumed_by": "gateway"})
                    hub.publish("review_resolved", {"review": consumed})
                    approved_review_id = None  # consume at most one tool call
                    review_ids.append(consumed["review_id"])
                    decision_ids.append(consumed["decision_id"])
                    continue

                dec_id = f"dec_{uuid.uuid4().hex[:12]}"

                def on_fork(fork: Any, _dec_id: str = dec_id) -> None:
                    hub.publish("fork", {"decision_id": _dec_id, "fork": _jsonable(fork)})

                kwargs: dict[str, Any] = {
                    "messages": messages,
                    "tool_call": tc,
                    "tools": tools,
                    "policy": policy,
                    "client": oa_client,
                }
                if "on_fork" in check_params:
                    kwargs["on_fork"] = on_fork
                t0 = time.monotonic()
                decision = await counterfactual_check(**kwargs)
                check_ms = int((time.monotonic() - t0) * 1000)
                rec = _record(dec_id, decision, tc, model_served, cost, completion.get("id"), check_ms, request_id)
                decision_ids.append(dec_id)
                if first_receipt is None:
                    receipt_obj = rec.get("receipt")
                    if isinstance(receipt_obj, dict) and isinstance(receipt_obj.get("compact"), str):
                        first_receipt = receipt_obj["compact"]
                if "on_fork" not in check_params:
                    for fork in getattr(decision, "forks", []) or []:
                        hub.publish("fork", {"decision_id": dec_id, "fork": _jsonable(fork)})
                hub.publish("decision", {"decision": rec})
                verdict = getattr(decision, "verdict", "ALLOW")
                if verdict == "BLOCK":
                    outcome = "BLOCK"
                    if blocking_tool is None:
                        blocking_tool, blocking_reason = name, _block_reason(decision)
                elif verdict == "REVIEW":
                    rev = reviews.create(decision_id=dec_id, tool_call=tc, decision_record=rec)
                    review_ids.append(rev["review_id"])
                    _audit_review_event("review_created", rev, {"request_id": request_id})
                    hub.publish("review_created", {"review": rev})
                    if outcome != "BLOCK":
                        outcome = "REVIEW"
                        if blocking_tool is None:
                            blocking_tool, blocking_reason = name, "held for review"

        if outcome in ("BLOCK", "REVIEW"):
            new_message = {"role": "assistant", "content": f"Airlock blocked {blocking_tool}: {blocking_reason}"}
            completion["choices"] = [{"index": 0, "message": new_message, "finish_reason": "stop"}]
            message = new_message
            finish_reason = "stop"
        else:
            finish_reason = choices[0].get("finish_reason") or ("tool_calls" if tool_calls else "stop") if choices else "stop"

        out_headers: dict[str, str] = {"x-airlock-request-id": request_id}
        if decision_ids:
            out_headers["x-airlock-decision-id"] = decision_ids[0]
            if first_receipt is None:
                rec0 = audit.get(decision_ids[0])
                receipt0 = rec0.get("receipt") if isinstance(rec0, dict) else None
                if isinstance(receipt0, dict) and isinstance(receipt0.get("compact"), str):
                    first_receipt = receipt0["compact"]
            if first_receipt is not None:
                out_headers["x-airlock-receipt"] = first_receipt
        if len(decision_ids) > 1:
            out_headers["x-airlock-decision-ids"] = ",".join(decision_ids)
        if review_ids:
            out_headers["x-airlock-review-id"] = review_ids[0]

        if want_stream:
            async def sse() -> AsyncIterator[str]:
                for chunk in _completion_chunks(completion, message, finish_reason):
                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                yield "data: [DONE]\n\n"

            return StreamingResponse(sse(), media_type="text/event-stream", headers=out_headers)
        return JSONResponse(completion, headers=out_headers)

    return app


app = create_app()
