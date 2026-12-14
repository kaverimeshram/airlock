import { useCallback, useEffect, useState } from "react";
import { approveReview, fetchReviews, rejectReview } from "../api";
import type { ReviewRecord } from "../types";

const STATUS_TABS = ["pending", "approved", "rejected", "consumed", "expired", "all"] as const;

function fmtExpiry(expiresAt: number): string {
  const delta = Math.round(expiresAt - Date.now() / 1000);
  if (delta <= 0) return "expired";
  if (delta < 60) return `${delta}s left`;
  if (delta < 3600) return `${Math.floor(delta / 60)}m left`;
  return `${Math.floor(delta / 3600)}h ${Math.floor((delta % 3600) / 60)}m left`;
}

function fmtEpoch(ts: number | null): string {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString();
}

export function ReviewQueue({
  base,
  refreshSignal,
  onResolved,
}: {
  base: string;
  refreshSignal: number;
  onResolved: () => void;
}) {
  const [statusFilter, setStatusFilter] = useState<(typeof STATUS_TABS)[number]>("pending");
  const [items, setItems] = useState<ReviewRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [token, setToken] = useState(() => sessionStorage.getItem("airlock_reviewer_token") ?? "");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await fetchReviews(base, statusFilter);
      setItems(list);
      setError(null);
      if (list.length > 0 && !list.some((r) => r.review_id === selectedId)) {
        setSelectedId(list[0].review_id);
      } else if (list.length === 0) {
        setSelectedId(null);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [base, statusFilter, selectedId]);

  useEffect(() => {
    void load();
  }, [load, refreshSignal]);

  const selected = items.find((r) => r.review_id === selectedId) ?? null;

  const persistToken = (val: string) => {
    setToken(val);
    if (val) sessionStorage.setItem("airlock_reviewer_token", val);
    else sessionStorage.removeItem("airlock_reviewer_token");
  };

  const handleAction = async (kind: "approve" | "reject") => {
    if (!selected) return;
    setBusy(true);
    setActionMsg(null);
    setError(null);
    try {
      const updated =
        kind === "approve"
          ? await approveReview(base, selected.review_id, {
              token,
              argsSha256: selected.args_sha256,
              note,
            })
          : await rejectReview(base, selected.review_id, { token, note });
      setActionMsg(
        kind === "approve"
          ? `Approved ${updated.review_id} as ${updated.reviewer ?? "reviewer"}. Pass X-Airlock-Review-Id to execute once.`
          : `Rejected ${updated.review_id} as ${updated.reviewer ?? "reviewer"}.`,
      );
      setNote("");
      await load();
      onResolved();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="review-layout">
      <section className="panel review-list" aria-label="Review queue">
        <div className="panel__head">
          <h2>Review queue</h2>
          <span className="rail__count num">{items.length}</span>
        </div>
        <div className="chip-row" role="group" aria-label="Review status filter">
          {STATUS_TABS.map((tab) => (
            <button
              key={tab}
              type="button"
              className={`filter-chip ${statusFilter === tab ? "filter-chip--on" : ""}`}
              onClick={() => setStatusFilter(tab)}
            >
              {tab}
            </button>
          ))}
        </div>
        {loading ? (
          <p className="empty-note">Loading reviews…</p>
        ) : items.length === 0 ? (
          <p className="empty-note">No {statusFilter === "all" ? "" : statusFilter + " "}reviews right now.</p>
        ) : (
          <ul className="hist">
            {items.map((r) => (
              <li key={r.review_id}>
                <button
                  type="button"
                  className={`hist__row hist__row--${r.status === "pending" ? "review" : r.status === "approved" || r.status === "consumed" ? "allow" : "block"} ${r.review_id === selectedId ? "hist__row--on" : ""}`}
                  onClick={() => {
                    setSelectedId(r.review_id);
                    setActionMsg(null);
                  }}
                >
                  <span className="hist__verdict">{r.status.toUpperCase()}</span>
                  <span className="hist__tool mono">{r.tool}</span>
                  <span className="hist__time mono faint">{r.review_id}</span>
                  <span className="hist__ms num">{r.status === "pending" ? fmtExpiry(r.expires_at) : fmtEpoch(r.resolved_at)}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="panel review-detail" aria-label="Review detail">
        {error && (
          <div className="inline-alert inline-alert--error" role="alert">
            {error}
          </div>
        )}
        {actionMsg && (
          <div className="inline-alert inline-alert--ok" role="status">
            {actionMsg}
          </div>
        )}
        {!selected ? (
          <p className="empty-note">Select a review from the queue to inspect arguments, evidence, and approve or reject.</p>
        ) : (
          <>
            <header className="panel__head">
              <div>
                <span className="eyebrow">Review {selected.review_id}</span>
                <h2 className="mono">{selected.tool}</h2>
              </div>
              <div className="badge-row">
                <span className={`tag ${selected.status === "pending" ? "tag--warn" : selected.status === "approved" || selected.status === "consumed" ? "tag--ok" : "tag--alert"}`}>
                  {selected.status.toUpperCase()}
                </span>
                {selected.attack_category && (
                  <span className="tag tag--alert mono">{selected.attack_category}</span>
                )}
              </div>
            </header>

            <p className="review-reason"><strong>Why flagged:</strong> {selected.reason}</p>

            <div className="review-meta">
              <div>
                <span className="eyebrow">Args SHA-256 (immutable)</span>
                <code className="mono review-hash">{selected.args_sha256}</code>
              </div>
              <div>
                <span className="eyebrow">Expires</span>
                <span className="num">{fmtEpoch(selected.expires_at)} ({fmtExpiry(selected.expires_at)})</span>
              </div>
              <div>
                <span className="eyebrow">Decision ID</span>
                <code className="mono">{selected.decision_id}</code>
              </div>
              <div>
                <span className="eyebrow">Reviewer</span>
                <span>{selected.reviewer ?? "—"}</span>
              </div>
            </div>

            <div className="review-block">
              <span className="eyebrow">Proposed tool arguments (locked snapshot)</span>
              <pre className="code-box mono">{JSON.stringify(selected.args, null, 2)}</pre>
            </div>

            {selected.blamed_span && (
              <div className="review-block">
                <span className="eyebrow">Suspicious source text (message {selected.blamed_span.message_index})</span>
                <blockquote className="blamed">
                  <p>{selected.blamed_span.text}</p>
                </blockquote>
              </div>
            )}

            {selected.spans.length > 0 && !selected.blamed_span && (
              <div className="review-block">
                <span className="eyebrow">Untrusted source spans</span>
                <pre className="code-box mono">{selected.spans.map((s) => `[msg ${s.message_index}] ${s.text}`).join("\n\n")}</pre>
              </div>
            )}

            <div className="review-block">
              <span className="eyebrow">Fork evidence ({selected.forks.length} forks)</span>
              <div className="models">
                {selected.forks.map((f) => (
                  <span key={String(f.id)} className="model-chip mono">
                    #{f.id} {f.operator}: {f.error ? `ERR` : f.proposed_args ? "proposal" : "empty"} ({f.latency_ms}ms)
                  </span>
                ))}
              </div>
            </div>

            {selected.resolution_note && (
              <p className="review-reason"><strong>Resolution note:</strong> {selected.resolution_note}</p>
            )}

            {selected.status === "pending" && (
              <div className="review-actions">
                <label className="field">
                  <span className="eyebrow">Reviewer auth token (session only)</span>
                  <input
                    type="password"
                    className="input mono"
                    placeholder="AIRLOCK_REVIEWER_KEYS or AIRLOCK_ADMIN_KEY secret"
                    value={token}
                    onChange={(e) => persistToken(e.target.value)}
                    autoComplete="off"
                  />
                </label>
                <label className="field">
                  <span className="eyebrow">Decision note (optional)</span>
                  <input
                    type="text"
                    className="input"
                    placeholder="Reason for approval or rejection…"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                  />
                </label>
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn btn--approve"
                    disabled={busy}
                    onClick={() => void handleAction("approve")}
                  >
                    Approve exact arguments
                  </button>
                  <button
                    type="button"
                    className="btn btn--reject"
                    disabled={busy}
                    onClick={() => void handleAction("reject")}
                  >
                    Reject
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}
