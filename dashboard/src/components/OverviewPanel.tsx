import { useCallback, useEffect, useState } from "react";
import { fetchAuditEvents, fetchStats } from "../api";
import type { AuditEvent, GatewayStats } from "../types";

function fmtUsd(val: number): string {
  if (!val) return "$0.00";
  if (val < 0.01) return `$${val.toFixed(5)}`;
  return `$${val.toFixed(4)}`;
}

export function OverviewPanel({ base, refreshSignal }: { base: string; refreshSignal: number }) {
  const [stats, setStats] = useState<GatewayStats | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [eventFilter, setEventFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [s, e] = await Promise.all([
        fetchStats(base),
        fetchAuditEvents(base, { limit: 150, event_type: eventFilter, search }),
      ]);
      setStats(s);
      setEvents(e);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [base, eventFilter, search]);

  useEffect(() => {
    void load();
  }, [load, refreshSignal]);

  if (loading && !stats) {
    return <section className="panel"><p className="empty-note">Loading gateway metrics…</p></section>;
  }
  if (error) {
    return <section className="panel"><p className="inline-alert inline-alert--error">{error}</p></section>;
  }
  if (!stats) return null;

  const cacheTotal = stats.cache_hits + stats.cache_misses;
  const cacheRate = cacheTotal > 0 ? Math.round((stats.cache_hits / cacheTotal) * 100) : 0;
  const catEntries = Object.entries(stats.attack_categories);
  const maxCat = catEntries.length ? Math.max(...catEntries.map(([, n]) => n)) : 1;
  const toolEntries = Object.entries(stats.top_tools);

  return (
    <div className="overview-grid">
      <section className="panel kpi-grid" aria-label="Security overview metrics">
        <div className="kpi">
          <span className="eyebrow">Protected calls</span>
          <span className="kpi__val num">{stats.total_decisions.toLocaleString()}</span>
        </div>
        <div className="kpi">
          <span className="eyebrow">Allowed</span>
          <span className="kpi__val num allow-text">{stats.allowed.toLocaleString()}</span>
        </div>
        <div className="kpi">
          <span className="eyebrow">Blocked</span>
          <span className="kpi__val num block-text">{stats.blocked.toLocaleString()}</span>
        </div>
        <div className="kpi">
          <span className="eyebrow">Pending reviews</span>
          <span className="kpi__val num review-text">{stats.pending_reviews.toLocaleString()}</span>
        </div>
        <div className="kpi">
          <span className="eyebrow">p50 / p95 latency</span>
          <span className="kpi__val num">
            {stats.p50_latency_ms} <small className="faint">/ {stats.p95_latency_ms} ms</small>
          </span>
        </div>
        <div className="kpi">
          <span className="eyebrow">Total tokens</span>
          <span className="kpi__val num">{stats.total_tokens.toLocaleString()}</span>
          <span className="kpi__sub num">
            in {stats.total_prompt_tokens.toLocaleString()} · out {stats.total_completion_tokens.toLocaleString()}
          </span>
        </div>
        <div className="kpi">
          <span className="eyebrow">Est. LLM cost</span>
          <span className="kpi__val num">{fmtUsd(stats.total_cost_usd)}</span>
          <span className="kpi__sub num">{stats.total_llm_calls.toLocaleString()} calls</span>
        </div>
        <div className="kpi">
          <span className="eyebrow">Cache hit rate</span>
          <span className="kpi__val num">{cacheRate}%</span>
          <span className="kpi__sub num">
            {stats.cache_hits} hits · {stats.short_circuited_count} anchored skips
          </span>
        </div>
      </section>

      <div className="two-col">
        <section className="panel">
          <header className="panel__head">
            <h2>Attack categories</h2>
            <span className="panel__meta">{catEntries.length} detected</span>
          </header>
          {catEntries.length === 0 ? (
            <p className="empty-note">No flagged attacks recorded yet.</p>
          ) : (
            <ul className="bar-list">
              {catEntries.map(([cat, count]) => (
                <li key={cat} className="bar-list__row">
                  <span className="mono">{cat}</span>
                  <span className="bar-list__track">
                    <span className="bar-list__fill" style={{ width: `${Math.round((count / maxCat) * 100)}%` }} />
                  </span>
                  <span className="num">{count}</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="panel">
          <header className="panel__head">
            <h2>Audit integrity & tools</h2>
            <span className={`tag ${stats.audit_chain.valid ? "tag--ok" : "tag--alert"}`}>
              {stats.audit_chain.valid ? "chain valid" : "chain broken"}
            </span>
          </header>
          <p className="empty-note" style={{ marginBottom: 12 }}>
            Verified {stats.audit_chain.checked} hash-chained record(s)
            {stats.audit_chain.legacy_unhashed > 0 ? ` (${stats.audit_chain.legacy_unhashed} legacy unhashed)` : ""}.
            {stats.audit_chain.error ? ` Error: ${stats.audit_chain.error}` : ""}
          </p>
          {toolEntries.length === 0 ? (
            <p className="empty-note">No sensitive tool calls yet.</p>
          ) : (
            <div className="models">
              {toolEntries.map(([tool, count]) => (
                <span key={tool} className="model-chip mono">
                  {tool}: {count}
                </span>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="panel">
        <header className="panel__head">
          <h2>Historical audit events</h2>
          <div className="audit-controls">
            <input
              type="search"
              className="input"
              placeholder="Search id, tool, reason…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <select
              className="input"
              value={eventFilter}
              onChange={(e) => setEventFilter(e.target.value)}
              aria-label="Filter event type"
            >
              <option value="all">all events</option>
              <option value="decision">decision</option>
              <option value="review_created">review_created</option>
              <option value="review_approved">review_approved</option>
              <option value="review_rejected">review_rejected</option>
              <option value="review_consumed">review_consumed</option>
              <option value="review_tamper_rejected">review_tamper_rejected</option>
            </select>
          </div>
        </header>
        {events.length === 0 ? (
          <p className="empty-note">No audit events match this filter.</p>
        ) : (
          <div className="diff-scroll">
            <table className="diff">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Tool</th>
                  <th>Status / Verdict</th>
                  <th>Category / Reviewer</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => (
                  <tr key={`${ev.id}-${ev.ts}`} className="diff__row">
                    <td className="num faint">{ev.ts ? ev.ts.slice(11, 19) : "-"}</td>
                    <td className="mono">{ev.event_type}</td>
                    <td className="mono">{ev.tool ?? "-"}</td>
                    <td>
                      <span className="mono">{ev.verdict ?? ev.status ?? "-"}</span>
                    </td>
                    <td className="mono faint">{ev.attack_category ?? ev.reviewer ?? "-"}</td>
                    <td className="audit-detail">{ev.reason ?? (ev.review_id ? `review ${ev.review_id}` : "-")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
