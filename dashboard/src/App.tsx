import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  fetchDecision,
  fetchDecisions,
  fetchStats,
  gatewayBase,
  getSessionToken,
  setSessionToken,
  subscribeStream,
} from "./api";
import type { Decision, Fork, LiveRun } from "./types";
import { ArgDiff } from "./components/ArgDiff";
import { BlamedSpan } from "./components/BlamedSpan";
import { ForkGrid, movedKeys } from "./components/ForkGrid";
import { HistoryRail } from "./components/HistoryRail";
import { OverviewPanel } from "./components/OverviewPanel";
import { ReviewQueue } from "./components/ReviewQueue";
import { VerdictHero } from "./components/VerdictHero";
import { replayNameFromSearch, useReplayPlayer } from "./replay";

type Conn = "connecting" | "live" | "offline" | "auth_required" | "replay";
type Tab = "decisions" | "reviews" | "overview";

function upsert(list: Decision[], next: Decision): Decision[] {
  const id = next.id ?? "";
  const rest = list.filter((d) => (d.id ?? "") !== id || id === "");
  return [next, ...rest];
}

export default function App() {
  const base = useMemo(() => gatewayBase(), []);
  const replayName = useMemo(() => replayNameFromSearch(window.location.search), []);
  const isReplay = replayName !== null;
  const replay = useReplayPlayer(replayName);
  const [tab, setTab] = useState<Tab>("decisions");
  const [decisions, setDecisions] = useState<Decision[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [pendingReviews, setPendingReviews] = useState(0);
  const [summary, setSummary] = useState<{
    total: number;
    allowed: number;
    blocked: number;
    reviewed: number;
    chainValid: boolean | null;
  }>({ total: 0, allowed: 0, blocked: 0, reviewed: 0, chainValid: null });
  const [loading, setLoading] = useState(true);
  const [refreshSignal, setRefreshSignal] = useState(0);
  const [conn, setConn] = useState<Conn>("connecting");
  const [error, setError] = useState<string | null>(null);
  const [authNeeded, setAuthNeeded] = useState(false);
  const [tokenDraft, setTokenDraft] = useState("");
  const [authVersion, setAuthVersion] = useState(0);
  const [live, setLive] = useState<LiveRun | null>(null);

  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedId;
  const knownRef = useRef<Set<string>>(new Set());

  const refresh = useCallback(() => {
    return Promise.all([fetchDecisions(base), fetchStats(base)])
      .then(([list, stats]) => {
        knownRef.current = new Set(list.map((d) => d.id ?? ""));
        setDecisions(list);
        setPendingReviews(stats.pending_reviews ?? 0);
        setSummary({
          total: stats.total_decisions ?? 0,
          allowed: stats.allowed ?? 0,
          blocked: stats.blocked ?? 0,
          reviewed: stats.reviewed ?? 0,
          chainValid: stats.audit_chain?.valid ?? null,
        });
        if (list.length && !selectedRef.current) setSelectedId(list[0].id ?? null);
        setAuthNeeded(false);
        setError(null);
        setLoading(false);
        setRefreshSignal((n) => n + 1);
      })
      .catch((e: unknown) => {
        setLoading(false);
        if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
          setAuthNeeded(true);
          setConn("auth_required");
          setError(null);
          return;
        }
        setError(e instanceof Error ? e.message : String(e));
      });
  }, [base]);

  useEffect(() => {
    if (!isReplay) void refresh();
  }, [refresh, authVersion, isReplay]);

  useEffect(() => {
    if (isReplay) return;
    const unsubscribe = subscribeStream(base, {
      onOpen: () => {
        setConn("live");
        setAuthNeeded(false);
        setError(null);
        void refresh();
      },
      onError: (status) => {
        if (status === 401 || status === 403) {
          setAuthNeeded(true);
          setConn("auth_required");
          return;
        }
        setConn("offline");
      },
      onEvent: (event, rawData) => {
        if (event === "fork") {
          try {
            const payload = JSON.parse(rawData) as { decision_id: string; fork: Fork };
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
        } else if (event === "decision") {
          try {
            const payload = JSON.parse(rawData) as { decision: Decision };
            const d = payload?.decision;
            if (!d) return;
            if (d.id) knownRef.current.add(d.id);
            setDecisions((list) => upsert(list, d));
            setSelectedId(d.id ?? null);
            setLive((prev) => (prev && prev.id === d.id ? null : prev));
            setRefreshSignal((n) => n + 1);
            setError(null);
          } catch {
            /* malformed event ignored */
          }
        } else if (event === "review_created" || event === "review_resolved") {
          void fetchStats(base)
            .then((s) => setPendingReviews(s.pending_reviews ?? 0))
            .catch(() => undefined);
          setRefreshSignal((n) => n + 1);
        }
      },
    });
    return unsubscribe;
  }, [base, refresh, authVersion, isReplay]);

  const handleSignIn = (e: React.FormEvent) => {
    e.preventDefault();
    setSessionToken(tokenDraft);
    setTokenDraft("");
    setAuthVersion((v) => v + 1);
  };

  const handleSignOut = () => {
    setSessionToken("");
    setAuthVersion((v) => v + 1);
  };

  const select = useCallback(
    (id: string) => {
      if (isReplay) {
        replay.select(id);
        return;
      }
      setSelectedId(id);
      const local = decisions.find((d) => d.id === id);
      if (!local) {
        fetchDecision(base, id)
          .then((d) => setDecisions((list) => upsert(list, d)))
          .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)));
      }
    },
    [base, decisions, isReplay, replay],
  );

  const activeDecisions = isReplay ? replay.decisions : decisions;
  const activeSelectedId = isReplay ? replay.selectedId : selectedId;
  const activeLive = isReplay ? replay.live : live;
  const activeConn: Conn = isReplay
    ? replay.status === "error"
      ? "offline"
      : "replay"
    : conn;
  const activeError = isReplay ? replay.error : error;
  const activeAuthNeeded = isReplay ? false : authNeeded;
  const activeLoading = isReplay ? replay.status === "loading" || replay.status === "idle" : loading;

  const selected = activeDecisions.find((d) => d.id === activeSelectedId) ?? null;
  const isLive = !selected && Boolean(activeLive);
  const lastForks = activeDecisions[0]?.forks.length || 16;

  const livePartial: Decision | null =
    isLive && activeLive
      ? {
          id: activeLive.id,
          verdict: "ALLOW",
          tool: "pending",
          args: {},
          forks: activeLive.forks,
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
  const totalForks = isLive
    ? isReplay
      ? Math.max(activeLive?.planned ?? 0, activeLive?.forks.length ?? 0)
      : Math.max(16, lastForks, activeLive?.forks.length ?? 0)
    : active?.forks.length ?? 0;
  const hasToken = Boolean(getSessionToken());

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
          <span className="brand__sub">security console</span>
        </div>

        <nav className="topnav" aria-label="Console views">
          <button
            type="button"
            className={`topnav__btn ${tab === "decisions" ? "topnav__btn--on" : ""}`}
            onClick={() => setTab("decisions")}
          >
            Decisions
          </button>
          {!isReplay && (
            <>
              <button
                type="button"
                className={`topnav__btn ${tab === "reviews" ? "topnav__btn--on" : ""}`}
                onClick={() => setTab("reviews")}
              >
                Reviews
                {pendingReviews > 0 && <span className="badge num">{pendingReviews}</span>}
              </button>
              <button
                type="button"
                className={`topnav__btn ${tab === "overview" ? "topnav__btn--on" : ""}`}
                onClick={() => setTab("overview")}
              >
                Overview
              </button>
            </>
          )}
        </nav>

        <div className="topbar__right">
          {isReplay && (
            <>
              <span className="replay-chip" title={replay.meta ? `Recorded ${replay.meta.recordedAt ?? replay.meta.date ?? ""} from ${replay.meta.source}` : undefined}>
                <span className="replay-chip__label">Replay of a recorded run</span>
                {replay.meta?.date && <span className="replay-chip__date mono">{replay.meta.date}</span>}
              </span>
              <div className="replay-speed" role="group" aria-label="Replay speed">
                {([1, 4] as const).map((rate) => (
                  <button
                    key={rate}
                    type="button"
                    className={`filter-chip ${replay.speed === rate ? "filter-chip--on" : ""}`}
                    onClick={() => replay.setSpeed(rate)}
                    aria-pressed={replay.speed === rate}
                  >
                    {rate}x
                  </button>
                ))}
                <button type="button" className="filter-chip" onClick={replay.restart}>
                  Restart
                </button>
              </div>
            </>
          )}
          {!isReplay && hasToken && (
            <button type="button" className="filter-chip" onClick={handleSignOut}>
              Sign out
            </button>
          )}
          <span className="gateway mono" title={isReplay ? replay.meta?.source : base || window.location.origin}>
            {isReplay ? "hosted replay" : base || window.location.origin}
          </span>
          <span className={`conn conn--${activeConn === "auth_required" ? "offline" : activeConn}`}>
            <i className="conn__dot" />
            {activeConn === "live"
              ? "stream live"
              : activeConn === "replay"
                ? "replay"
                : activeConn === "auth_required"
                  ? "auth required"
                  : activeConn === "offline"
                    ? "stream offline"
                    : "connecting"}
          </span>
        </div>
      </header>

      {activeAuthNeeded && (
        <div className="banner" role="alert">
          <form onSubmit={handleSignIn} style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <strong>Authentication required:</strong>
            <input
              type="password"
              className="input mono"
              style={{ maxWidth: 320 }}
              placeholder="Gateway, reviewer, or admin token"
              value={tokenDraft}
              onChange={(e) => setTokenDraft(e.target.value)}
              autoComplete="off"
              aria-label="Session auth token"
            />
            <button type="submit" className="btn btn--approve">Connect</button>
            <span className="faint" style={{ fontSize: 12 }}>Stored in sessionStorage only, never sent in URLs.</span>
          </form>
        </div>
      )}

      {activeError && !activeAuthNeeded && (
        <div className="banner" role="alert">
          <strong>{isReplay ? "Replay unavailable:" : "Gateway unreachable:"}</strong> {activeError}
          {!isReplay ? ". Retrying on the stream." : ""}
        </div>
      )}

      {!activeAuthNeeded && !activeError && !isReplay && summary.chainValid !== null && (
        <div className="status-strip" role="region" aria-label="Current security status">
          <span className="status-strip__item"><span className="faint">Protected</span> <strong className="num">{summary.total}</strong></span>
          <span className="status-strip__item"><span className="allow-text">Allow</span> <strong className="num">{summary.allowed}</strong></span>
          <span className="status-strip__item"><span className="block-text">Block</span> <strong className="num">{summary.blocked}</strong></span>
          <span className="status-strip__item"><span className="review-text">Review</span> <strong className="num">{summary.reviewed}</strong></span>
          <span className="status-strip__item">
            <span className={`tag ${summary.chainValid ? "tag--ok" : "tag--alert"}`}>
              {summary.chainValid ? "audit chain valid" : "audit chain broken"}
            </span>
          </span>
        </div>
      )}

      {tab === "decisions" && (
        <div className="layout">
          <HistoryRail decisions={activeDecisions} selectedId={activeSelectedId} onSelect={select} />

          <main className="chamber">
            {activeLoading && !active ? (
              <section className="panel idle">
                <span className="eyebrow">Loading</span>
                <h1>{isReplay ? "Loading recorded replay" : "Connecting to Airlock gateway"}</h1>
                <p>{isReplay ? "Fetching the recorded decisions and fork timings." : "Fetching recent security decisions and audit metrics."}</p>
              </section>
            ) : !active ? (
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
                  plannedForks={isLive && isReplay ? activeLive?.planned : undefined}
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
      )}

      {!isReplay && tab === "reviews" && (
        <main className="console-page">
          <ReviewQueue base={base} refreshSignal={refreshSignal} onResolved={() => void refresh()} />
        </main>
      )}

      {!isReplay && tab === "overview" && (
        <main className="console-page">
          <OverviewPanel base={base} refreshSignal={refreshSignal} />
        </main>
      )}
    </div>
  );
}
