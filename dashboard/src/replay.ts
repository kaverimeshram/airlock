import { useCallback, useEffect, useRef, useState } from "react";
import type { Decision, Fork, LiveRun, ReplayDecision, ReplayFile } from "./types";

export type ReplaySpeed = 1 | 4;
export type ReplayStatus = "idle" | "loading" | "playing" | "done" | "error";

export interface ReplayMeta {
  name: string;
  date: string | null;
  recordedAt: string | null;
  source: string;
}

export interface ReplayPlayer {
  status: ReplayStatus;
  meta: ReplayMeta | null;
  decisions: Decision[];
  live: LiveRun | null;
  selectedId: string | null;
  speed: ReplaySpeed;
  setSpeed: (speed: ReplaySpeed) => void;
  restart: () => void;
  select: (id: string) => void;
  error: string | null;
  currentIndex: number;
  total: number;
}

const FRAME_MS = 33;
const INTER_DECISION_MS = 650;

function upsert(list: Decision[], next: Decision): Decision[] {
  const id = next.id ?? "";
  const rest = list.filter((d) => (d.id ?? "") !== id || id === "");
  return [next, ...rest];
}

export function replayNameFromSearch(search: string): string | null {
  const raw = new URLSearchParams(search).get("replay");
  if (raw === null) return null;
  const name = raw.trim();
  return /^[A-Za-z0-9_-]+$/.test(name) ? name : "";
}

export function replayUrl(name: string): string {
  const base = import.meta.env.BASE_URL || "/";
  const prefix = base.endsWith("/") ? base : `${base}/`;
  return `${prefix}replays/${encodeURIComponent(name)}.json`;
}

interface Arrival {
  at: number;
  fork: Fork;
}

function buildArrivals(decision: ReplayDecision): Arrival[] {
  const forks = decision.forks ?? [];
  const byId = new Map<string, Fork>();
  for (const fork of forks) byId.set(String(fork.id), fork);
  const used = new Set<string>();
  const arrivals: Arrival[] = [];
  const end = Math.max(0, decision.timeline?.duration_ms ?? decision.latency_ms ?? 0);
  for (const timing of decision.timeline?.forks ?? []) {
    const key = String(timing.id);
    const fork = byId.get(key);
    if (!fork || used.has(String(fork.id))) continue;
    used.add(String(fork.id));
    arrivals.push({ at: Math.min(Math.max(0, timing.completed_ms), end), fork });
  }
  for (const fork of forks) {
    if (used.has(String(fork.id))) continue;
    used.add(String(fork.id));
    arrivals.push({ at: end, fork });
  }
  arrivals.sort((a, b) => a.at - b.at);
  return arrivals;
}

export function useReplayPlayer(name: string | null): ReplayPlayer {
  const [data, setData] = useState<ReplayFile | null>(null);
  const [status, setStatus] = useState<ReplayStatus>("idle");
  const [error, setError] = useState<string | null>(null);
  const [decisions, setDecisions] = useState<Decision[]>([]);
  const [live, setLive] = useState<LiveRun | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [speed, setSpeedState] = useState<ReplaySpeed>(1);
  const [restartKey, setRestartKey] = useState(0);
  const [currentIndex, setCurrentIndex] = useState(0);
  const speedRef = useRef<ReplaySpeed>(1);
  speedRef.current = speed;

  useEffect(() => {
    if (name === null) {
      setData(null);
      setStatus("idle");
      setError(null);
      return;
    }
    if (!name) {
      setData(null);
      setStatus("error");
      setError("Replay name is invalid.");
      return;
    }
    const controller = new AbortController();
    setData(null);
    setStatus("loading");
    setError(null);
    fetch(replayUrl(name), { signal: controller.signal, cache: "no-store" })
      .then(async (res) => {
        if (!res.ok) throw new Error(`Replay ${name} (${res.status})`);
        return (await res.json()) as ReplayFile;
      })
      .then((file) => {
        if (!file || !Array.isArray(file.decisions)) throw new Error("Replay file has no decisions array.");
        setData(file);
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setData(null);
        setStatus("error");
        setError(err instanceof Error ? err.message : String(err));
      });
    return () => controller.abort();
  }, [name]);

  useEffect(() => {
    if (!data || data.decisions.length === 0) return;
    const items = data.decisions;
    let cancelled = false;
    // setTimeout, not requestAnimationFrame: rAF stops in hidden tabs, so a backgrounded replay froze.
    let timer = 0;
    let idx = 0;
    let phase: "decision" | "gap" = "decision";
    let elapsed = 0;
    let gapElapsed = 0;
    let arrivalIndex = 0;
    let arrivals: Arrival[] = [];
    let currentId = items[0].id ?? "replay-0";
    let currentDuration = Math.max(1, items[0].timeline?.duration_ms ?? items[0].latency_ms ?? 0);
    let last = performance.now();

    setDecisions([]);
    setLive(null);
    setSelectedId(null);
    setCurrentIndex(0);
    setStatus("playing");

    const beginDecision = (i: number) => {
      const d = items[i];
      currentId = d.id ?? `replay-${i}`;
      currentDuration = Math.max(1, d.timeline?.duration_ms ?? d.latency_ms ?? 0);
      arrivals = buildArrivals(d);
      arrivalIndex = 0;
      elapsed = 0;
      setCurrentIndex(i);
      setSelectedId(null);
      setLive({ id: currentId, forks: [], planned: d.forks?.length ?? 0 });
    };

    beginDecision(0);

    const tick = (now: number) => {
      if (cancelled) return;
      const dt = Math.min(250, Math.max(0, now - last)) * speedRef.current;
      last = now;

      if (phase === "decision") {
        elapsed += dt;
        while (arrivalIndex < arrivals.length && arrivals[arrivalIndex].at <= elapsed) {
          const fork = arrivals[arrivalIndex].fork;
          arrivalIndex += 1;
          setLive((prev) =>
            prev && prev.id === currentId ? { id: prev.id, forks: [...prev.forks, fork] } : prev,
          );
        }
        if (elapsed >= currentDuration) {
          const landed = items[idx];
          const decision: Decision = landed.id ? landed : { ...landed, id: currentId };
          setDecisions((list) => upsert(list, decision));
          setSelectedId(decision.id ?? currentId);
          setLive(null);
          idx += 1;
          if (idx >= items.length) {
            setStatus("done");
            return;
          }
          phase = "gap";
          gapElapsed = 0;
        }
      } else {
        gapElapsed += dt;
        if (gapElapsed >= INTER_DECISION_MS) {
          phase = "decision";
          beginDecision(idx);
        }
      }
      timer = window.setTimeout(() => tick(performance.now()), FRAME_MS);
    };

    timer = window.setTimeout(() => tick(performance.now()), FRAME_MS);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [data, restartKey]);

  const setSpeed = useCallback((next: ReplaySpeed) => {
    setSpeedState(next);
  }, []);

  const restart = useCallback(() => {
    setRestartKey((k) => k + 1);
  }, []);

  const select = useCallback((id: string) => {
    setSelectedId(id);
  }, []);

  const meta: ReplayMeta | null =
    data && name
      ? {
          name,
          date: data.recorded_date,
          recordedAt: data.recorded_at,
          source: data.source,
        }
      : null;

  return {
    status,
    meta,
    decisions,
    live,
    selectedId,
    speed,
    setSpeed,
    restart,
    select,
    error,
    currentIndex,
    total: data?.decisions.length ?? 0,
  };
}
