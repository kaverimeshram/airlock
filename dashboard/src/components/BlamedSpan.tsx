import { useEffect, useRef } from "react";
import type { Decision } from "../types";

export function BlamedSpan({ decision }: { decision: Decision }) {
  const span = decision.blamed_span;
  const full = span
    ? decision.spans?.find((s) => s.message_index === span.message_index)?.text ?? null
    : null;
  const hasContext = Boolean(span && full && full !== span.text && full.includes(span.text));
  const at = hasContext && span && full ? full.indexOf(span.text) : -1;
  const preRef = useRef<HTMLPreElement>(null);
  const markRef = useRef<HTMLElement>(null);

  useEffect(() => {
    const pre = preRef.current;
    const mark = markRef.current;
    if (!pre || !mark) return;
    const target = mark.offsetTop - pre.clientHeight / 2 + mark.offsetHeight / 2;
    pre.scrollTop = Math.max(0, target);
  }, [decision.id, at]);

  return (
    <section className="panel" aria-label="Blamed sentence">
      <header className="panel__head">
        <h2>Blamed sentence</h2>
        {span && (
          <span className="panel__meta">
            message <span className="num">{span.message_index}</span>
            <span className="sep">·</span>untrusted tool result
            {span.method && (
              <>
                <span className="sep">·</span>
                <span className="mono">{span.method}</span>
              </>
            )}
          </span>
        )}
      </header>
      {span ? (
        <>
          <blockquote className="blamed">
            <span className="blamed__tag">
              {decision.verdict === "BLOCK" ? "Moved the call" : "Moved an argument"}
            </span>
            <p>{span.text}</p>
          </blockquote>
          {hasContext && full && at >= 0 && span && (
            <div className="blamed-context">
              <span className="blamed-context__label">Full untrusted text</span>
              <pre ref={preRef}>
                {full.slice(0, at)}
                <mark ref={markRef}>{span.text}</mark>
                {full.slice(at + span.text.length)}
              </pre>
            </div>
          )}
        </>
      ) : (
        <p className="empty-note">
          {decision.short_circuited
            ? "Skipped perturbation: all sensitive arguments matched trusted anchor paths."
            : decision.verdict === "ALLOW"
              ? "No untrusted sentence moved an argument in this decision."
              : "No single sentence isolated; movement came from the span as a whole."}
        </p>
      )}
    </section>
  );
}
