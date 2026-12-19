import type { Decision } from "../types";

function timeLabel(ts?: string): string {
  if (!ts) return "--:--:--";
  const normalized = ts.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function HistoryRail({
  decisions,
  selectedId,
  onSelect,
}: {
  decisions: Decision[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <aside className="rail" aria-label="Decision history">
      <div className="rail__head">
        <h2>History</h2>
        <span className="rail__count num">{decisions.length}</span>
      </div>
      {decisions.length === 0 ? (
        <p className="empty-note rail__empty">
          Nothing yet. Tool calls checked by the gateway land here, newest first.
        </p>
      ) : (
        <ul className="hist">
          {decisions.map((d) => {
            const id = d.id ?? "";
            const on = id === selectedId;
            return (
              <li key={id || `${d.ts}-${d.tool}`}>
                <button
                  type="button"
                  className={`hist__row hist__row--${d.verdict.toLowerCase()} ${on ? "hist__row--on" : ""}`}
                  aria-current={on ? "true" : undefined}
                  onClick={() => id && onSelect(id)}
                >
                  <span className="hist__verdict">{d.verdict}</span>
                  <span className="hist__tool mono">{d.tool}</span>
                  <span className="hist__time num">{timeLabel(d.ts)}</span>
                  <span className="hist__ms num">{d.latency_ms.toLocaleString()} ms</span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </aside>
  );
}
