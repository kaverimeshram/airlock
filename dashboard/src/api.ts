import type { Decision } from "./types";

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

export async function fetchDecisions(base: string): Promise<Decision[]> {
  const res = await fetch(`${base}/api/decisions`);
  if (!res.ok) throw new Error(`GET /api/decisions ${res.status}`);
  const data = await res.json();
  const list: Decision[] = Array.isArray(data) ? data : (data.decisions ?? []);
  return list;
}

export async function fetchDecision(base: string, id: string): Promise<Decision> {
  const res = await fetch(`${base}/api/decisions/${encodeURIComponent(id)}`);
  if (!res.ok) throw new Error(`GET /api/decisions/${id} ${res.status}`);
  return (await res.json()) as Decision;
}
