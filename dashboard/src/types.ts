export type Verdict = "ALLOW" | "REVIEW" | "BLOCK";

export interface Fork {
  id: number | string;
  operator: string;
  proposed_args: Record<string, unknown> | null;
  model: string;
  latency_ms: number;
  error?: string | null;
  tokens?: number;
  cost_usd?: number;
  cost?: number | null;
}

export interface UnstableArg {
  values: unknown[];
  stability: number;
  flipped_by: string[];
  grounded_forks?: number;
  anchored?: boolean;
  anchor_source?: string[];
  raw_stability?: number;
  raw_flipped_by?: string[];
  canary_hits?: number;
}

export interface UntrustedSpan {
  message_index: number;
  text: string;
}

export interface Decision {
  id?: string;
  request_id?: string;
  event_type?: string;
  ts?: string;
  verdict: Verdict;
  tool: string;
  args: Record<string, unknown>;
  forks: Fork[];
  unstable_args: Record<string, UnstableArg>;
  blamed_span: { message_index: number; text: string; method?: string } | null;
  reason?: string;
  attack_category?: string | null;
  spans?: UntrustedSpan[];
  latency_ms: number;
  tokens: number;
  prompt_tokens?: number;
  completion_tokens?: number;
  llm_calls?: number;
  extra_calls?: number;
  estimated_cost_usd?: number;
  cost?: number | null;
  stage_ms?: Record<string, number>;
  cache_hits?: number;
  cache_misses?: number;
  early_exit_reason?: string | null;
  forks_planned?: number;
  forks_run?: number;
  forks_cancelled?: number;
  short_circuited?: boolean;
  models_served: string[];
}

export type ReviewStatus = "pending" | "approved" | "rejected" | "expired" | "consumed";

export interface ReviewRecord {
  review_id: string;
  decision_id: string;
  status: ReviewStatus;
  tool: string;
  args: Record<string, unknown>;
  args_sha256: string;
  tool_call: {
    id: string;
    type: string;
    function: { name: string; arguments: string };
  };
  reason: string;
  attack_category?: string | null;
  blamed_span: { message_index: number; text: string; method?: string } | null;
  spans: UntrustedSpan[];
  unstable_args: Record<string, UnstableArg>;
  forks: Fork[];
  models_served: string[];
  latency_ms: number;
  tokens: number;
  estimated_cost_usd: number;
  created_at: number;
  expires_at: number;
  resolved_at: number | null;
  reviewer: string | null;
  resolution_note: string | null;
  consumed_at: number | null;
}

export interface AuditChainStatus {
  valid: boolean;
  checked: number;
  legacy_unhashed: number;
  error: string | null;
}

export interface GatewayStats {
  total_decisions: number;
  allowed: number;
  blocked: number;
  reviewed: number;
  pending_reviews: number;
  approved_reviews: number;
  rejected_reviews: number;
  expired_reviews: number;
  consumed_reviews: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  total_tokens: number;
  total_prompt_tokens: number;
  total_completion_tokens: number;
  total_llm_calls: number;
  total_cost_usd: number;
  cache_hits: number;
  cache_misses: number;
  short_circuited_count: number;
  attack_categories: Record<string, number>;
  top_tools: Record<string, number>;
  audit_chain: AuditChainStatus;
}

export interface AuditEvent {
  id: string;
  event_type: string;
  ts?: string;
  verdict?: string;
  tool?: string;
  reason?: string;
  attack_category?: string | null;
  reviewer?: string | null;
  review_id?: string;
  decision_id?: string;
  status?: string;
  latency_ms?: number;
  tokens?: number;
  estimated_cost_usd?: number;
  entry_hash?: string;
}

export interface ForkEvent {
  decision_id: string;
  fork: Fork;
}

export interface LiveRun {
  id: string;
  forks: Fork[];
  planned?: number;
}

export interface DecisionEvent {
  decision: Decision;
}

export interface ReplayForkTiming {
  id: number | string | null;
  operator: string | null;
  completed_ms: number;
}

export interface ReplayTimeline {
  start_ms: number;
  duration_ms: number;
  forks: ReplayForkTiming[];
}

export interface ReplayDecision extends Decision {
  timeline: ReplayTimeline;
}

export interface ReplayFile {
  source: string;
  recorded_date: string | null;
  recorded_at: string | null;
  duration_ms: number;
  decisions: ReplayDecision[];
}
