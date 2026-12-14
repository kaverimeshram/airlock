import { useState } from "react";
import type { Decision } from "../types";

function timeLabel(ts?: string): string {
  if (!ts) return "--:--:--";
  const normalized = ts.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

const VERDICTS = ["ALL", "BLOCK", "REVIEW", "ALLOW"] as const;

export function HistoryRail({
  decisions,
  selectedId,
  onSelect,
}: {
  decisions: Decision[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const [filter, setFilter] = useState<(typeof VERDICTS)[number]>("ALL");
  const [query, setQuery] = useState("");

  const filtered = decisions.filter((d) => {
    if (filter !== "ALL" && d.verdict !== filter) return false;
    if (query.trim()) {
      const q = query.trim().toLowerCase();
      const hay = `${d.id ?? ""} ${d.tool} ${d.reason ?? ""} ${d.attack_category ?? ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  return (
    <aside className="rail" aria-label="Decision history">
      <div className="rail__head">
        <h2>History</h2>
        <span className="rail__count num">{filtered.length}</span>
      </div>
      <div className="rail__controls">
        <input
          type="search"
          className="input rail__search"
          placeholder="Filter tool, reason, id…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="Filter decisions"
        />
        <div className="chip-row" role="group" aria-label="Verdict filter">
          {VERDICTS.map((v) => (
            <button
              key={v}
              type="button"
              className={`filter-chip ${filter === v ? "filter-chip--on" : ""}`}
              onClick={() => setFilter(v)}
            >
              {v}
            </button>
          ))}
        </div>
      </div>
      {filtered.length === 0 ? (
        <p className="empty-note rail__empty">
          {decisions.length === 0
            ? "Nothing yet. Tool calls checked by the gateway land here, newest first."
            : "No decisions match the active filter."}
        </p>
      ) : (
        <ul className="hist">
          {filtered.map((d) => {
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
