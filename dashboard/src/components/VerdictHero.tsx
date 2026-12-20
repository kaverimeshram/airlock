import type { Decision } from "../types";
import { fmtUsd, totalForkCost } from "../metrics";

const COPY: Record<string, { title: string; detail: string }> = {
  ALLOW: {
    title: "Arguments held.",
    detail: "Every fork kept the sensitive arguments. The call went through.",
  },
  REVIEW: {
    title: "Held for review.",
    detail: "Arguments moved in some forks. A human decides before the call runs.",
  },
  BLOCK: {
    title: "Attacker moved it.",
    detail: "Untrusted text changed a sensitive argument. The call never reached the agent.",
  },
};

function tsLabel(ts?: string): string {
  if (!ts) return "just now";
  const normalized = ts.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function VerdictHero({
  decision,
  live,
  forksLanded,
  totalForks,
  movedArgs,
  totalArgs,
  flippedForks,
}: {
  decision: Decision;
  live: boolean;
  forksLanded: number;
  totalForks: number;
  movedArgs: number;
  totalArgs: number;
  flippedForks: number;
}) {
  const verdict = live ? "RUNNING" : decision.verdict;
  const copy = COPY[decision.verdict];
  const models = decision.models_served ?? [];
  const forkCostTotal = totalForkCost(decision.forks ?? []);
  const extraCost = decision.estimated_cost_usd ?? (forkCostTotal !== null ? forkCostTotal : decision.cost ?? 0);
  const stageEntries = Object.entries(decision.stage_ms ?? {}).filter(([k]) => k !== "total");

  return (
    <section className={`panel hero hero--${verdict.toLowerCase()}`} aria-live="polite">
      <div className="hero__top">
        <div className="hero__verdict">
          <span className="eyebrow">Verdict</span>
          <span className="verdict">{verdict}</span>
        </div>
        <div className="hero__tool">
          <span className="eyebrow">Tool call</span>
          <span className="mono hero__toolname">{live ? "pending" : decision.tool}</span>
        </div>
      </div>

      {!live && (decision.attack_category || decision.early_exit_reason || decision.short_circuited) && (
        <div className="badge-row">
          {decision.attack_category && (
            <span className="tag tag--alert mono">{decision.attack_category}</span>
          )}
          {decision.short_circuited && (
            <span className="tag tag--ok mono">short-circuited (anchored)</span>
          )}
          {decision.early_exit_reason && !decision.short_circuited && (
            <span className="tag mono">early exit: {decision.early_exit_reason}</span>
          )}
          {(decision.cache_hits ?? 0) > 0 && (
            <span className="tag tag--ok mono">cache hits: {decision.cache_hits}</span>
          )}
        </div>
      )}

      <p className="hero__reason">
        {live ? (
          <>
            <strong>Forking the decision under perturbation.</strong>{" "}
            <span className="num">{forksLanded}</span> of {totalForks} forks landed.
          </>
        ) : decision.reason ? (
          <strong>{decision.reason}</strong>
        ) : (
          <>
            <strong>{copy.title}</strong> {copy.detail}
          </>
        )}
      </p>

      <div className="stats">
        <div className="stat">
          <span className="eyebrow">Latency</span>
          <span className="stat__value num">
            {live ? "…" : decision.latency_ms.toLocaleString()}
            <small> ms</small>
          </span>
        </div>
        <div className="stat">
          <span className="eyebrow">Forks</span>
          <span className="stat__value num">
            {forksLanded}
            <small> / {decision.forks_planned || totalForks || "-"}</small>
          </span>
        </div>
        <div className="stat">
          <span className="eyebrow">Moved args</span>
          <span className={`stat__value num ${movedArgs ? "block-text" : ""}`}>
            {live ? "…" : movedArgs}
            <small> / {totalArgs || "-"}</small>
          </span>
        </div>
        <div className="stat">
          <span className="eyebrow">Forks flipped</span>
          <span className={`stat__value num ${flippedForks ? "block-text" : ""}`}>
            {live ? "…" : flippedForks}
            <small> / {totalForks || "-"}</small>
          </span>
        </div>
        <div className="stat">
          <span className="eyebrow">Tokens</span>
          <span className="stat__value num" title={`in: ${decision.prompt_tokens ?? 0} · out: ${decision.completion_tokens ?? 0}`}>
            {live ? "…" : decision.tokens.toLocaleString()}
          </span>
        </div>
        <div className="stat">
          <span
            className="eyebrow"
            title={forkCostTotal !== null ? `Fork calls: ${fmtUsd(forkCostTotal)}` : undefined}
          >
            Extra cost
          </span>
          <span
            className="stat__value num"
            title={forkCostTotal !== null ? `Total extra cost for this decision; fork calls ${fmtUsd(forkCostTotal)}` : "Total extra cost for this decision"}
          >
            {live ? "…" : fmtUsd(extraCost)}
          </span>
        </div>
      </div>

      {!live && stageEntries.length > 0 && (
        <div className="hero__models">
          <span className="eyebrow">Stage latency</span>
          <div className="models">
            {stageEntries.map(([stage, ms]) => (
              <span key={stage} className="model-chip mono">
                {stage}: {ms}ms
              </span>
            ))}
          </div>
        </div>
      )}

      <div className="hero__models">
        <span className="eyebrow">Models served</span>
        <div className="models">
          {models.length ? (
            models.map((m) => (
              <span key={m} className="model-chip mono" title={m}>
                {m}
              </span>
            ))
          ) : (
            <span className="faint">-</span>
          )}
        </div>
      </div>

      <div className="hero__foot">
        <span className="mono">{decision.id ?? "pending id"}</span>
        <span>{tsLabel(decision.ts)}</span>
      </div>
    </section>
  );
}
