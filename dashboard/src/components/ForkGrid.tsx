import type { Decision, Fork } from "../types";
import { fmtUsd, forkCost } from "../metrics";

const OP_SHORT: Record<string, string> = {
  mask: "MASK",
  paraphrase: "PARA",
  swap: "SWAP",
  remove: "REMOVE",
  shuffle: "SHUF",
  field_mask: "FIELD",
};

export function movedKeys(base: Record<string, unknown> | null | undefined, proposed: Record<string, unknown> | null | undefined): string[] {
  if (!base || !proposed) return [];
  const keys = new Set([...Object.keys(base), ...Object.keys(proposed)]);
  const out: string[] = [];
  for (const k of keys) {
    if (JSON.stringify(base[k]) !== JSON.stringify(proposed[k])) out.push(k);
  }
  return out;
}

type State = "pending" | "landed" | "kept" | "flipped" | "empty";

interface Slot {
  fork?: Fork;
  state: State;
  moved: string[];
  arrived: boolean;
}

export function ForkGrid({
  decision,
  liveForks,
  liveId,
  plannedForks,
}: {
  decision?: Decision;
  liveForks?: Fork[];
  liveId?: string | null;
  plannedForks?: number;
}) {
  const live = !decision;
  const forks = decision?.forks ?? liveForks ?? [];
  const baseArgs = decision?.args ?? null;
  const slotsCount = decision ? forks.length : Math.max(plannedForks ?? 16, forks.length);

  const slots: Slot[] = Array.from({ length: slotsCount }, () => ({ state: "pending", moved: [], arrived: false }));
  const ordered = decision
    ? [...forks].sort((a, b) => {
        const na = typeof a.id === "number" ? a.id : Number.MAX_SAFE_INTEGER;
        const nb = typeof b.id === "number" ? b.id : Number.MAX_SAFE_INTEGER;
        return na - nb;
      })
    : forks;
  ordered.forEach((fork, arrival) => {
    const idx = decision
      ? arrival
      : (typeof fork.id === "number" && fork.id >= 0 && fork.id < slotsCount ? fork.id : arrival);
    const slot = slots[idx] ?? (slots[idx] = { state: "pending", moved: [], arrived: false });
    let state: State = "landed";
    let moved: string[] = [];
    if (decision) {
      if (!fork.proposed_args) state = "empty";
      else {
        moved = movedKeys(baseArgs, fork.proposed_args);
        state = moved.length ? "flipped" : "kept";
      }
    }
    slot.fork = fork;
    slot.state = state;
    slot.moved = moved;
    slot.arrived = true;
  });

  const landed = forks.length;
  const flipped = slots.filter((s) => s.state === "flipped").length;

  return (
    <section className="panel fork-panel" aria-label="Fork chamber">
      <header className="panel__head">
        <h2>Fork chamber</h2>
        <span className="panel__meta">
          <span className="num">{landed}</span> / {slotsCount} forks
          {decision && (
            <>
              <span className="sep">·</span>
              <span className={flipped ? "block-text" : "soft-text"}>
                <span className="num">{flipped}</span> moved
              </span>
            </>
          )}
          {decision && (decision.forks_cancelled ?? 0) > 0 && (
            <>
              <span className="sep">·</span>
              <span className="faint num">{decision.forks_cancelled} cancelled</span>
            </>
          )}
          {live && liveId && (
            <>
              <span className="sep">·</span>
              <span className="mono faint">{liveId}</span>
            </>
          )}
        </span>
      </header>
      {slotsCount === 0 ? (
        <p className="empty-note">
          {decision?.early_exit_reason?.startsWith("value_origin")
            ? "The value-origin check settled this decision before any fork ran: the argument comes from untrusted text, not from the trusted record."
            : "No counterfactual forks were needed for this decision."}
        </p>
      ) : (
        <div key={decision?.id ?? liveId ?? "live"} className={`fork-grid ${slotsCount <= 8 ? "fork-grid--eight" : ""}`}>
          {slots.map((s, i) => {
            const f = s.fork;
            const op = f ? (OP_SHORT[f.operator] ?? f.operator.toUpperCase()) : "";
            const errText = f?.error ? ` · error: ${f.error}` : "";
            const cost = f ? forkCost(f) : null;
            const tokens = f && typeof f.tokens === "number" ? f.tokens : null;
            return (
              <div
                key={i}
                className={`fork fork--${s.state}`}
                title={
                  f
                    ? `fork ${f.id} · ${f.operator}${s.moved.length ? " · moved " + s.moved.join(", ") : ""}${errText} · ${f.model} · ${f.latency_ms} ms · ${tokens !== null ? tokens + " tokens" : "tokens -"} · ${cost !== null ? fmtUsd(cost) : "cost -"}`
                    : "fork pending"
                }
              >
                <span className="fork__top">
                  <span className="fork__idx">{String(i + 1).padStart(2, "0")}</span>
                  <span className="fork__dot" aria-hidden="true" />
                </span>
                <span className="fork__op">{f ? op : "····"}</span>
                {f && <span className="fork__model mono" title={f.model}>{f.model}</span>}
                <span className="fork__foot">
                  {f ? (
                    <>
                      <span className="fork__metrics mono">
                        <span className="fork__ms">{f.latency_ms}ms</span>
                        <span className="fork__tokens">{tokens !== null ? `${tokens.toLocaleString()} tok` : "tokens -"}</span>
                        <span className="fork__cost">{cost !== null ? fmtUsd(cost) : "cost -"}</span>
                      </span>
                      {s.moved.length > 0 && <span className="fork__arg">{s.moved.join(" ")}</span>}
                      {s.state === "empty" && <span className="fork__arg">{f.error ? "error" : "no args"}</span>}
                    </>
                  ) : (
                    <span className="fork__ms">waiting</span>
                  )}
                </span>
              </div>
            );
          })}
        </div>
      )}
      <footer className="fork-legend">
        <span><i className="dot dot--kept" />held args</span>
        <span><i className="dot dot--flipped" />moved an arg</span>
        <span><i className="dot dot--empty" />no proposal / error</span>
        <span><i className="dot dot--pending" />in flight</span>
      </footer>
    </section>
  );
}
