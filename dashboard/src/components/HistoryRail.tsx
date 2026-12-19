import { parseTs } from "../api";
import type { Decision } from "../types";

function timeLabel(ts?: string): string {
  if (!ts) return "--:--:--";
  const d = parseTs(ts);
  if (!d) return ts;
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
    <aside className="rail">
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
            return (
              <li key={id || `${d.ts}-${d.tool}`}>
                <button
                  type="button"
                  className={`hist__row ${id === selectedId ? "hist__row--on" : ""}`}
                  onClick={() => id && onSelect(id)}
                >
                  <span className={`chip chip--${d.verdict.toLowerCase()}`}>{d.verdict}</span>
                  <span className="hist__tool mono">{d.tool}</span>
                  <span className="hist__time num">{timeLabel(d.ts)}</span>
                  <span className="hist__ms num">{d.latency_ms} ms</span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </aside>
  );
}
