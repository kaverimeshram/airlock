import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { fetchDecision, fetchDecisions, gatewayBase, parseTs } from "./api";
import type { Decision, Fork } from "./types";
import { ArgDiff } from "./components/ArgDiff";
import { BlamedSpan } from "./components/BlamedSpan";
import { ForkGrid } from "./components/ForkGrid";
import { HistoryRail } from "./components/HistoryRail";
import { VerdictStamp } from "./components/VerdictStamp";

type Conn = "connecting" | "live" | "offline";

function tsLabel(ts?: string): string {
  if (!ts) return "just now";
  const d = parseTs(ts);
  if (!d) return ts;
  return d.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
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
  const [liveId, setLiveId] = useState<string | null>(null);
  const [liveForks, setLiveForks] = useState<Fork[]>([]);
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedId;

  useEffect(() => {
    let alive = true;
    fetchDecisions(base)
      .then((list) => {
        if (!alive) return;
        setDecisions(list);
        if (list.length && !selectedRef.current) setSelectedId(list[0].id ?? null);
        setError(null);
      })
      .catch((e: unknown) => {
        if (alive) setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      alive = false;
    };
  }, [base]);

  useEffect(() => {
    const es = new EventSource(`${base}/api/stream`);
    es.onopen = () => {
      setConn("live");
      setError(null);
    };
    es.onerror = () => setConn("offline");

    const onFork = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { decision_id: string; fork: Fork };
        if (!payload?.fork) return;
        setLiveId((prev) => {
          if (prev !== payload.decision_id) {
            setLiveForks([payload.fork]);
            setSelectedId(null);
          } else {
            setLiveForks((fs) => [...fs, payload.fork]);
          }
          return payload.decision_id;
        });
      } catch {
        /* malformed event ignored */
      }
    };

    const onDecision = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data) as { decision: Decision };
        const d = payload?.decision;
        if (!d) return;
        setDecisions((list) => upsert(list, d));
        setSelectedId(d.id ?? null);
        setLiveId((prev) => {
          if (prev && prev === d.id) setLiveForks([]);
          return prev === d.id ? null : prev;
        });
        setError(null);
      } catch {
        /* malformed event ignored */
      }
    };

    const onAny = (ev: MessageEvent) => {
      if (ev.type !== "message") return;
      try {
        const payload = JSON.parse(ev.data) as Record<string, unknown>;
        if ("decision" in payload) onDecision(ev);
        else if ("fork" in payload) onFork(ev);
      } catch {
        /* ignore */
      }
    };

    es.addEventListener("fork", onFork as EventListener);
    es.addEventListener("decision", onDecision as EventListener);
    es.onmessage = onAny;
    return () => es.close();
  }, [base]);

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
  const livePartial: Decision | null =
    !selected && liveId
      ? {
          id: liveId,
          verdict: "ALLOW",
          tool: "pending",
          args: {},
          forks: liveForks,
          unstable_args: {},
          blamed_span: null,
          latency_ms: 0,
          tokens: 0,
          models_served: [],
        }
      : null;
  const active: Decision | null = selected ?? livePartial;
  const isLive = Boolean(livePartial);

  const movedArgs = active ? Object.keys(active.unstable_args ?? {}).length : 0;
  const models = active?.models_served ?? [];
  const flippedCount = active
    ? active.forks.filter((f) => {
        if (!f.proposed_args) return false;
        const keys = Object.keys(active.args ?? {});
        return keys.some((k) => JSON.stringify(f.proposed_args?.[k]) !== JSON.stringify(active.args[k]));
      }).length
    : 0;

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <svg className="brand__mark" viewBox="0 0 24 24" aria-hidden="true">
            <rect x="3" y="3" width="18" height="18" rx="3" fill="none" stroke="currentColor" strokeWidth="1.6" />
            <path d="M12 3v18" stroke="currentColor" strokeWidth="1.6" />
            <circle cx="12" cy="12" r="3.2" fill="var(--accent)" />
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
        <div className="banner banner--error" role="alert">
          Gateway unreachable: {error}. Retrying on the stream.
        </div>
      )}

      <div className="layout">
        <HistoryRail decisions={decisions} selectedId={selectedId} onSelect={select} />

        <main className="chamber">
          {!active ? (
            <section className="panel idle">
              <h1 className="idle__title">Waiting for a tool call</h1>
              <p className="idle__body">
                Point an agent at the gateway. When it proposes a sensitive tool call, Airlock
                re-runs the decision under perturbation and every fork lands here live.
              </p>
              <code className="idle__cmd mono">base_url = {base || window.location.origin}/v1</code>
            </section>
          ) : (
            <>
              <section className={`hero hero--${isLive ? "pending" : active.verdict.toLowerCase()}`}>
                <div className="hero__top">
                  <VerdictStamp verdict={active.verdict} pending={isLive} />
                  <div className="hero__tool">
                    <span className="micro">tool call</span>
                    <span className="mono hero__toolname">{active.tool}</span>
                  </div>
                </div>
                <div className="stats">
                  <div className="stat">
                    <span className="stat__label">Latency</span>
                    <span className="stat__value num">
                      {isLive ? "…" : active.latency_ms}
                      <small> ms</small>
                    </span>
                  </div>
                  <div className="stat">
                    <span className="stat__label">Forks</span>
                    <span className="stat__value num">
                      {active.forks.length}
                      <small> / {isLive ? 16 : active.forks.length}</small>
                    </span>
                  </div>
                  <div className="stat">
                    <span className="stat__label">Moved args</span>
                    <span className={`stat__value num ${movedArgs ? "danger-text" : ""}`}>
                      {movedArgs}
                      <small> / {Object.keys(active.args ?? {}).length || "-"}</small>
                    </span>
                  </div>
                  <div className="stat">
                    <span className="stat__label">Forks that flipped</span>
                    <span className={`stat__value num ${flippedCount ? "danger-text" : ""}`}>
                      {flippedCount}
                      <small> / {active.forks.length || "-"}</small>
                    </span>
                  </div>
                  <div className="stat">
                    <span className="stat__label">Tokens</span>
                    <span className="stat__value num">
                      {isLive ? "…" : active.tokens.toLocaleString()}
                    </span>
                  </div>
                  <div className="stat stat--wide">
                    <span className="stat__label">Models served</span>
                    <span className="models">
                      {models.length ? (
                        models.map((m) => (
                          <span key={m} className="model-chip mono">{m}</span>
                        ))
                      ) : (
                        <span className="faint">-</span>
                      )}
                    </span>
                  </div>
                </div>
                <div className="hero__foot">
                  <span className="mono">{active.id ?? "pending id"}</span>
                  <span>{tsLabel(active.ts)}</span>
                </div>
              </section>

              <ForkGrid
                decision={isLive ? undefined : active}
                liveForks={isLive ? liveForks : undefined}
              />

              {!isLive && (
                <>
                  <ArgDiff decision={active} />
                  <BlamedSpan decision={active} />
                </>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
