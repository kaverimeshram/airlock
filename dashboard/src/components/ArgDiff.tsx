import type { Decision } from "../types";

export function fmt(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string") return v;
  return JSON.stringify(v);
}

export function ArgDiff({ decision }: { decision: Decision }) {
  const argKeys = new Set<string>(Object.keys(decision.args ?? {}));
  Object.keys(decision.unstable_args ?? {}).forEach((k) => argKeys.add(k));
  const keys = [...argKeys];
  const unstable = decision.unstable_args ?? {};
  const forks = decision.forks ?? [];

  return (
    <section className="panel" aria-label="Argument diff">
      <header className="panel__head">
        <h2>Argument diff</h2>
        <span className="panel__meta">
          tool <code className="mono">{decision.tool}</code>
        </span>
      </header>
      {keys.length === 0 ? (
        <p className="empty-note">This tool call carried no arguments to compare.</p>
      ) : (
        <div className="diff-scroll">
          <table className="diff">
            <thead>
              <tr>
                <th>Argument</th>
                <th>Proposed</th>
                <th>Across forks</th>
                <th className="right">Stability</th>
                <th>Status / Flipped by</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => {
                const u = unstable[k];
                const moved = Boolean(u && u.flipped_by?.length);
                const anchored = Boolean(u?.anchored);
                const stability = u ? Math.max(0, Math.min(1, u.stability)) : 1;
                const pct = Math.round(stability * 100);
                const proposed = fmt(decision.args?.[k]);
                const counts = new Map<string, number>();
                for (const f of forks) {
                  if (!f.proposed_args || !(k in f.proposed_args)) continue;
                  const s = fmt(f.proposed_args[k]);
                  counts.set(s, (counts.get(s) ?? 0) + 1);
                }
                if (counts.size === 0) counts.set(proposed, forks.length || 1);
                const ordered = [...counts.entries()].sort((a, b) => {
                  if (a[0] === proposed) return -1;
                  if (b[0] === proposed) return 1;
                  return b[1] - a[1];
                });
                return (
                  <tr key={k} className={moved ? "diff__row diff__row--moved" : "diff__row"}>
                    <td className="mono diff__key">{k}</td>
                    <td className={`mono diff__proposed ${moved ? "block-text" : ""}`}>{proposed}</td>
                    <td>
                      <div className="values">
                        {ordered.slice(0, 4).map(([val, n]) => (
                          <div key={val} className={`value ${moved && val === proposed ? "value--moved" : ""}`}>
                            <span className="value__text">{val.length > 48 ? val.slice(0, 46) + "…" : val}</span>
                            <span className="value__n">×{n}</span>
                          </div>
                        ))}
                        {ordered.length > 4 && <div className="value value--more">+{ordered.length - 4} more</div>}
                      </div>
                    </td>
                    <td className="right">
                      <div className="stability">
                        <span className={`num ${moved ? "block-text" : ""}`}>{pct}%</span>
                        <span className="bar">
                          <span
                            className={`bar__fill ${moved ? "bar__fill--moved" : "bar__fill--kept"}`}
                            style={{ width: `${pct}%` }}
                          />
                        </span>
                      </div>
                    </td>
                    <td>
                      <div className="ops">
                        {anchored && (
                          <span
                            className="tag tag--ok mono"
                            title={`Anchored to ${(u.anchor_source ?? []).join(", ") || "trusted source"}${
                              u.raw_stability !== undefined
                                ? ` (raw fork stability: ${Math.round(u.raw_stability * 100)}%)`
                                : ""
                            }`}
                          >
                            anchored
                          </span>
                        )}
                        {(u?.canary_hits ?? 0) > 0 && (
                          <span className="tag tag--alert mono">canary ×{u.canary_hits}</span>
                        )}
                        {moved && u.flipped_by?.length ? (
                          u.flipped_by.map((op) => (
                            <span key={op} className="op-chip">{op}</span>
                          ))
                        ) : !anchored ? (
                          <span className="faint">held</span>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
