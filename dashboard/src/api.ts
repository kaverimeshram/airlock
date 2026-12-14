import type { AuditEvent, Decision, GatewayStats, ReviewRecord } from "./types";

const TOKEN_STORAGE_KEY = "airlock_reviewer_token";

export function getSessionToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setSessionToken(token: string): void {
  try {
    const trimmed = token.trim();
    if (trimmed) sessionStorage.setItem(TOKEN_STORAGE_KEY, trimmed);
    else sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    /* sessionStorage unavailable */
  }
}

export function authHeaders(extra?: Record<string, string>, tokenOverride?: string): Record<string, string> {
  const headers: Record<string, string> = { ...(extra ?? {}) };
  const token = (tokenOverride ?? getSessionToken()).trim();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  return headers;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function gatewayBase(): string {
  const param = new URLSearchParams(window.location.search).get("api");
  if (param) return param.replace(/\/$/, "");
  const env = import.meta.env.VITE_GATEWAY_URL as string | undefined;
  if (env) return env.replace(/\/$/, "");
  const port = window.location.port;
  if (port === "5173" || port === "4173") return "http://localhost:8787";
  return window.location.origin;
}

export function parseTs(ts?: string): Date | null {
  if (!ts) return null;
  const normalized = ts.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const d = new Date(normalized);
  return Number.isNaN(d.getTime()) ? null : d;
}

async function readError(res: Response, label: string): Promise<string> {
  try {
    const body = await res.json();
    const msg = body?.error?.message ?? body?.error;
    if (typeof msg === "string" && msg.trim()) return `${label} (${res.status}): ${msg}`;
  } catch {
    /* ignore non-JSON */
  }
  return `${label} (${res.status})`;
}

export async function fetchDecisions(base: string, params?: { limit?: number; verdict?: string; search?: string }): Promise<Decision[]> {
  const qs = new URLSearchParams();
  if (params?.limit) qs.set("limit", String(params.limit));
  if (params?.verdict && params.verdict !== "ALL") qs.set("verdict", params.verdict);
  if (params?.search?.trim()) qs.set("search", params.search.trim());
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await fetch(`${base}/api/decisions${suffix}`, { headers: authHeaders() });
  if (!res.ok) throw new ApiError(res.status, await readError(res, "GET /api/decisions"));
  const data = await res.json();
  return Array.isArray(data) ? data : (data.decisions ?? []);
}

export async function fetchDecision(base: string, id: string): Promise<Decision> {
  const res = await fetch(`${base}/api/decisions/${encodeURIComponent(id)}`, { headers: authHeaders() });
  if (!res.ok) throw new ApiError(res.status, await readError(res, `GET /api/decisions/${id}`));
  return (await res.json()) as Decision;
}

export async function fetchStats(base: string): Promise<GatewayStats> {
  const res = await fetch(`${base}/api/stats`, { headers: authHeaders() });
  if (!res.ok) throw new ApiError(res.status, await readError(res, "GET /api/stats"));
  return (await res.json()) as GatewayStats;
}

export async function fetchReviews(base: string, status?: string): Promise<ReviewRecord[]> {
  const qs = status && status !== "all" ? `?status=${encodeURIComponent(status)}` : "";
  const res = await fetch(`${base}/api/reviews${qs}`, { headers: authHeaders() });
  if (!res.ok) throw new ApiError(res.status, await readError(res, "GET /api/reviews"));
  return (await res.json()) as ReviewRecord[];
}

export async function fetchAuditEvents(base: string, params?: { limit?: number; event_type?: string; search?: string }): Promise<AuditEvent[]> {
  const qs = new URLSearchParams();
  if (params?.limit) qs.set("limit", String(params.limit));
  if (params?.event_type && params.event_type !== "all") qs.set("event_type", params.event_type);
  if (params?.search?.trim()) qs.set("search", params.search.trim());
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await fetch(`${base}/api/audit${suffix}`, { headers: authHeaders() });
  if (!res.ok) throw new ApiError(res.status, await readError(res, "GET /api/audit"));
  return (await res.json()) as AuditEvent[];
}

export async function approveReview(
  base: string,
  reviewId: string,
  options: { token: string; argsSha256: string; note?: string },
): Promise<ReviewRecord> {
  const headers = authHeaders({ "Content-Type": "application/json" }, options.token);
  const res = await fetch(`${base}/api/reviews/${encodeURIComponent(reviewId)}/approve`, {
    method: "POST",
    headers,
    body: JSON.stringify({ args_sha256: options.argsSha256, note: options.note ?? "" }),
  });
  if (!res.ok) throw new ApiError(res.status, await readError(res, "Approve failed"));
  return (await res.json()) as ReviewRecord;
}

export async function rejectReview(
  base: string,
  reviewId: string,
  options: { token: string; note?: string },
): Promise<ReviewRecord> {
  const headers = authHeaders({ "Content-Type": "application/json" }, options.token);
  const res = await fetch(`${base}/api/reviews/${encodeURIComponent(reviewId)}/reject`, {
    method: "POST",
    headers,
    body: JSON.stringify({ note: options.note ?? "" }),
  });
  if (!res.ok) throw new ApiError(res.status, await readError(res, "Reject failed"));
  return (await res.json()) as ReviewRecord;
}

export interface StreamHandlers {
  onOpen: () => void;
  onError: (status?: number) => void;
  onEvent: (event: string, data: string) => void;
}

/**
 * Header-authenticated SSE client built on fetch() + ReadableStream.
 * Never passes credentials in URL query parameters (fixes AUD-08).
 */
export function subscribeStream(base: string, handlers: StreamHandlers): () => void {
  const controller = new AbortController();
  let stopped = false;
  let retryTimer: number | null = null;
  let attempt = 0;

  const scheduleRetry = () => {
    if (stopped) return;
    const delay = Math.min(10_000, 1_000 * Math.pow(2, attempt));
    attempt = Math.min(attempt + 1, 5);
    retryTimer = window.setTimeout(() => void connect(), delay);
  };

  const connect = async () => {
    if (stopped) return;
    try {
      const res = await fetch(`${base}/api/stream`, {
        method: "GET",
        headers: authHeaders({ Accept: "text/event-stream" }),
        signal: controller.signal,
        cache: "no-store",
      });
      if (!res.ok) {
        handlers.onError(res.status);
        // Do not loop aggressively on authentication failures; wait for user sign-in.
        if (res.status === 401 || res.status === 403) return;
        scheduleRetry();
        return;
      }
      if (!res.body) {
        handlers.onError();
        scheduleRetry();
        return;
      }
      attempt = 0;
      handlers.onOpen();

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let eventName = "message";
      let dataLines: string[] = [];

      const flush = () => {
        if (dataLines.length > 0) {
          handlers.onEvent(eventName, dataLines.join("\n"));
          dataLines = [];
        }
        eventName = "message";
      };

      while (!stopped) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let nl = buffer.indexOf("\n");
        while (nl >= 0) {
          const line = buffer.slice(0, nl).replace(/\r$/, "");
          buffer = buffer.slice(nl + 1);
          if (line === "") {
            flush();
          } else if (line.startsWith(":")) {
            // SSE comment / keepalive ping
          } else if (line.startsWith("event:")) {
            eventName = line.slice(6).trim() || "message";
          } else if (line.startsWith("data:")) {
            dataLines.push(line.slice(5).trimStart());
          }
          nl = buffer.indexOf("\n");
        }
      }
      if (!stopped) {
        handlers.onError();
        scheduleRetry();
      }
    } catch (err) {
      if (stopped || (err instanceof DOMException && err.name === "AbortError")) return;
      handlers.onError();
      scheduleRetry();
    }
  };

  void connect();

  return () => {
    stopped = true;
    if (retryTimer !== null) window.clearTimeout(retryTimer);
    controller.abort();
  };
}
