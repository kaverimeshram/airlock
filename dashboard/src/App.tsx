import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { fetchDecision, fetchDecisions, gatewayBase } from "./api";
import type { Decision, Fork } from "./types";
import { ArgDiff } from "./components/ArgDiff";
import { BlamedSpan } from "./components/BlamedSpan";
import { ForkGrid, movedKeys } from "./components/ForkGrid";
import { HistoryRail } from "./components/HistoryRail";
import { VerdictHero } from "./components/VerdictHero";

type Conn = "connecting" | "live" | "offline";

interface LiveRun {
  id: string;
  forks: Fork[];
}

function upsert(list: Decision[], next: Decision): Decision[] {
  const id = next.id ?? "";
  const rest = list.filter((d) => (d.id ?? "") !== id || id === "");
  return [next, ...rest];
}

export default function App() {
  const base = useMemo(() => gatewayBase(), []);
  const [decisions, setDecisions] = useState<Decision[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [conn, setConn] = useState<Conn>("connecting");
  const [error, setError] = useState<string | null>(null);
  const [live, setLive] = useState<LiveRun | null>(null);

  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedId;
  const knownRef = useRef<Set<string>>(new Set());

  const refresh = useCallback(() => {
    return fetchDecisions(base)
      .then((list) => {
        knownRef.current = new Set(list.map((d) => d.id ?? ""));
        setDecisions(list);
        if (list.length && !selectedRef.current) setSelectedId(list[0].id ?? null);
        setError(null);
      })
      .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)));
  }, [base]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const es = new EventSource(`${base}/api/stream`);
    es.onopen = () => {
      setConn("live");
      setError(null);
      void refresh();
    };
    es.onerror = () => setConn("offline");

    const onFork = (ev: Event) => {
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as { decision_id: string; fork: Fork };
        if (!payload?.fork || !payload.decision_id) return;
        if (knownRef.current.has(payload.decision_id)) return;
        setLive((prev) =>
          prev && prev.id === payload.decision_id
            ? { id: prev.id, forks: [...prev.forks, payload.fork] }
            : { id: payload.decision_id, forks: [payload.fork] },
        );
        setSelectedId(null);
      } catch {
        /* malformed event ignored */
      }
    };

    const onDecision = (ev: Event) => {
      try {
        const payload = JSON.parse((ev as MessageEvent).data) as { decision: Decision };
        const d = payload?.decision;
        if (!d) return;
        if (d.id) knownRef.current.add(d.id);
        setDecisions((list) => upsert(list, d));
        setSelectedId(d.id ?? null);
        setLive((prev) => (prev && prev.id === d.id ? null : prev));
        setError(null);
      } catch {
        /* malformed event ignored */
      }
    };

    es.addEventListener("fork", onFork);
    es.addEventListener("decision", onDecision);
    return () => es.close();
  }, [base, refresh]);

  const select = useCallback(
    (id: string) => {
      setSelectedId(id);
      const local = decisions.find((d) => d.id === id);
      if (!local) {
        fetchDecision(base, id)
          .then((d) => setDecisions((list) => upsert(list, d)))
          .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)));
      }
    },
    [base, decisions],
  );

  const selected = decisions.find((d) => d.id === selectedId) ?? null;
  const isLive = !selected && Boolean(live);
  const lastForks = decisions[0]?.forks.length || 16;

  const livePartial: Decision | null =
    isLive && live
      ? {
          id: live.id,
          verdict: "ALLOW",
          tool: "pending",
          args: {},
          forks: live.forks,
          unstable_args: {},
          blamed_span: null,
          latency_ms: 0,
          tokens: 0,
          models_served: [],
        }
      : null;
  const active: Decision | null = selected ?? livePartial;

  const movedArgs = active
    ? Object.values(active.unstable_args ?? {}).filter((u) => (u.flipped_by?.length ?? 0) > 0).length
    : 0;
  const totalArgs = active && !isLive ? Object.keys(active.args ?? {}).length : 0;
  const flippedForks = active
    ? active.forks.filter((f) => movedKeys(active.args, f.proposed_args).length > 0).length
    : 0;
  const totalForks = isLive ? Math.max(16, lastForks, live?.forks.length ?? 0) : active?.forks.length ?? 0;

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <svg className="brand__mark" viewBox="0 0 24 24" aria-hidden="true">
            <rect x="3" y="3" width="18" height="18" rx="3" fill="none" stroke="currentColor" strokeWidth="1.6" />
            <path d="M12 3v18" stroke="currentColor" strokeWidth="1.6" />
            <circle cx="12" cy="12" r="3" fill="var(--accent)" />
            <path d="M7 7h2M7 17h2M15 7h2M15 17h2" stroke="currentColor" strokeWidth="1.4" />
          </svg>
          <span className="brand__name">AIRLOCK</span>
          <span className="brand__sub">decision console</span>
        </div>
        <div className="topbar__right">
          <span className="gateway mono" title={base || window.location.origin}>
            {base || window.location.origin}
          </span>
          <span className={`conn conn--${conn}`}>
            <i className="conn__dot" />
            {conn === "live" ? "stream live" : conn === "offline" ? "stream offline" : "connecting"}
          </span>
        </div>
      </header>

      {error && (
        <div className="banner" role="alert">
          <strong>Gateway unreachable:</strong> {error}. Retrying on the stream.
        </div>
      )}

      <div className="layout">
        <HistoryRail decisions={decisions} selectedId={selectedId} onSelect={select} />

        <main className="chamber">
          {!active ? (
            <section className="panel idle">
              <span className="eyebrow">Idle</span>
              <h1>Waiting for a tool call</h1>
              <p>
                Point an agent at the gateway. When it proposes a sensitive tool call, Airlock re-runs the
                decision under perturbation and every fork lands here live.
              </p>
              <code className="idle__cmd mono">base_url = {base || window.location.origin}/v1</code>
            </section>
          ) : (
            <>
              <VerdictHero
                decision={active}
                live={isLive}
                forksLanded={active.forks.length}
                totalForks={totalForks}
                movedArgs={movedArgs}
                totalArgs={totalArgs}
                flippedForks={flippedForks}
              />
              <ForkGrid
                decision={isLive ? undefined : active}
                liveForks={isLive ? active.forks : undefined}
                liveId={isLive ? active.id : null}
              />
              {!isLive && (
                <>
                  <BlamedSpan decision={active} />
                  <ArgDiff decision={active} />
                </>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
