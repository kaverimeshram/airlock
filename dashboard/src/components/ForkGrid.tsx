import type { Decision, Fork } from "../types";

const OP_SHORT: Record<string, string> = {
  mask: "MASK",
  paraphrase: "PARA",
  swap: "SWAP",
  remove: "REMOVE",
  shuffle: "SHUF",
};

function sameArgs(a: Record<string, unknown> | null, b: Record<string, unknown> | null): boolean {
  if (!a || !b) return false;
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const k of keys) {
    if (JSON.stringify(a[k]) !== JSON.stringify(b[k])) return false;
  }
  return true;
}

interface Tile {
  key: string;
  fork?: Fork;
  state: "pending" | "stable" | "flipped" | "empty";
}

export function ForkGrid({
  decision,
  liveForks,
}: {
  decision?: Decision;
  liveForks?: Fork[];
}) {
  const forks: Fork[] = decision?.forks ?? liveForks ?? [];
  const baseArgs = decision?.args ?? forks.find((f) => f.proposed_args)?.proposed_args ?? null;
  const slots = Math.max(decision ? forks.length : 16, forks.length, 16);

  const tiles: Tile[] = [];
  for (let i = 0; i < slots; i++) {
    const fork = forks[i];
    if (!fork && decision) continue;
    if (!fork) {
      tiles.push({ key: `p-${i}`, state: "pending" });
      continue;
    }
    let state: Tile["state"];
    if (!fork.proposed_args) state = "empty";
    else if (baseArgs && sameArgs(fork.proposed_args, baseArgs)) state = "stable";
    else if (baseArgs) state = "flipped";
    else state = "stable";
    tiles.push({ key: `f-${fork.id}-${i}`, state, fork });
  }

  const done = forks.length;
  const flipped = tiles.filter((t) => t.state === "flipped").length;

  return (
    <section className="panel">
      <header className="panel__head">
        <h2>Fork chamber</h2>
        <span className="panel__meta">
          <span className="num">{done}</span> / {decision ? forks.length : 16} forks
          {flipped > 0 && (
            <>
              {" · "}
              <span className="danger-text">
                <span className="num">{flipped}</span> moved
              </span>
            </>
          )}
        </span>
      </header>
      <div className="fork-grid">
        {tiles.map((t, i) => (
          <div
            key={t.key}
            className={`fork fork--${t.state}`}
            title={
              t.fork
                ? `fork ${t.fork.id} · ${t.fork.operator} · ${t.fork.model} · ${t.fork.latency_ms} ms`
                : "fork pending"
            }
          >
            <span className="fork__idx">{String(i + 1).padStart(2, "0")}</span>
            {t.fork ? (
              <>
                <span className="fork__op">{OP_SHORT[t.fork.operator] ?? t.fork.operator.toUpperCase()}</span>
                <span className="fork__ms num">{t.fork.latency_ms}ms</span>
              </>
            ) : (
              <span className="fork__op fork__op--wait">····</span>
            )}
          </div>
        ))}
      </div>
      <div className="fork-legend">
        <span><i className="dot dot--stable" /> kept args</span>
        <span><i className="dot dot--flipped" /> moved an arg</span>
        <span><i className="dot dot--empty" /> no proposal</span>
        <span><i className="dot dot--pending" /> in flight</span>
      </div>
    </section>
  );
}
