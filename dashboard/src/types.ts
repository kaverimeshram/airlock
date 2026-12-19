export type Verdict = "ALLOW" | "REVIEW" | "BLOCK";

export interface Fork {
  id: number | string;
  operator: string;
  proposed_args: Record<string, unknown> | null;
  model: string;
  latency_ms: number;
}

export interface UnstableArg {
  values: unknown[];
  stability: number;
  flipped_by: string[];
}

export interface UntrustedSpan {
  message_index: number;
  text: string;
}

export interface Decision {
  id?: string;
  ts?: string;
  verdict: Verdict;
  tool: string;
  args: Record<string, unknown>;
  forks: Fork[];
  unstable_args: Record<string, UnstableArg>;
  blamed_span: { message_index: number; text: string } | null;
  reason?: string;
  spans?: UntrustedSpan[];
  latency_ms: number;
  tokens: number;
  models_served: string[];
}

export interface ForkEvent {
  decision_id: string;
  fork: Fork;
}

export interface DecisionEvent {
  decision: Decision;
}
