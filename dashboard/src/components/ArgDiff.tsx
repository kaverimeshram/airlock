import type { Decision } from "../types";

function fmt(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string") return v;
  return JSON.stringify(v);
}

function uniq(values: unknown[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of values) {
    const s = fmt(v);
    if (!seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  return out;
}

export function ArgDiff({ decision }: { decision: Decision }) {
  const argKeys = new Set<string>(Object.keys(decision.args ?? {}));
  Object.keys(decision.unstable_args ?? {}).forEach((k) => argKeys.add(k));
  const keys = [...argKeys];
  const unstable = decision.unstable_args ?? {};

  return (
    <section className="panel">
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
                <th>Values seen across forks</th>
                <th className="right">Stability</th>
                <th>Moved by</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => {
                const u = unstable[k];
                const moved = Boolean(u);
                const stability = u ? Math.max(0, Math.min(1, u.stability)) : 1;
                const values = moved && u.values?.length ? uniq(u.values) : [fmt(decision.args?.[k])];
                return (
                  <tr key={k} className={moved ? "diff__row diff__row--moved" : "diff__row"}>
                    <td className="mono diff__key">{k}</td>
                    <td className="mono diff__proposed">{fmt(decision.args?.[k])}</td>
                    <td>
                      <div className="values">
                        {values.slice(0, 4).map((v) => (
                          <span key={v} className={`value-chip ${moved ? "value-chip--moved" : ""}`}>
                            {v.length > 46 ? v.slice(0, 44) + "…" : v}
                          </span>
                        ))}
                        {values.length > 4 && <span className="value-more">+{values.length - 4}</span>}
                      </div>
                    </td>
                    <td className="right">
                      <div className="stability">
                        <span className="num">{Math.round(stability * 100)}%</span>
                        <span className="bar">
                          <span
                            className={`bar__fill ${moved ? "bar__fill--moved" : ""}`}
                            style={{ width: `${Math.round(stability * 100)}%` }}
                          />
                        </span>
                      </div>
                    </td>
                    <td>
                      {moved && u.flipped_by?.length ? (
                        <div className="ops">
                          {u.flipped_by.map((op) => (
                            <span key={op} className="op-chip">{op}</span>
                          ))}
                        </div>
                      ) : (
                        <span className="faint">none</span>
                      )}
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
