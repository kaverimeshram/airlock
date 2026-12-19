import type { Decision } from "../types";

export function BlamedSpan({ decision }: { decision: Decision }) {
  const span = decision.blamed_span;
  return (
    <section className="panel">
      <header className="panel__head">
        <h2>Blamed span</h2>
        {span && (
          <span className="panel__meta">
            message <span className="num">{span.message_index}</span> · untrusted
          </span>
        )}
      </header>
      {span ? (
        <blockquote className="span-quote">
          <span className="span-quote__mark" aria-hidden="true">!</span>
          <p>{span.text}</p>
        </blockquote>
      ) : (
        <p className="empty-note">
          {decision.verdict === "ALLOW"
            ? "No untrusted sentence moved an argument in this decision."
            : "No single sentence isolated; movement came from the span as a whole."}
        </p>
      )}
    </section>
  );
}
