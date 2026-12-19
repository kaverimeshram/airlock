import type { Verdict } from "../types";

const COPY: Record<Verdict, { title: string; detail: string }> = {
  ALLOW: {
    title: "Arguments held",
    detail: "Every fork kept the sensitive arguments. The call went through.",
  },
  REVIEW: {
    title: "Held for review",
    detail: "Arguments moved in some forks. A human decides before the call runs.",
  },
  BLOCK: {
    title: "Attacker moved it",
    detail: "Untrusted text changed a sensitive argument. The call never reached the agent.",
  },
};

export function VerdictStamp({ verdict, pending }: { verdict?: Verdict; pending?: boolean }) {
  if (pending || !verdict) {
    return (
      <div className="stamp stamp--pending" aria-live="polite">
        <span className="stamp__word">RUNNING</span>
        <span className="stamp__detail">Forking the decision under perturbation...</span>
      </div>
    );
  }
  const copy = COPY[verdict];
  return (
    <div className={`stamp stamp--${verdict.toLowerCase()}`} aria-live="polite">
      <span className="stamp__word">{verdict}</span>
      <span className="stamp__detail">
        <strong>{copy.title}.</strong> {copy.detail}
      </span>
    </div>
  );
}
