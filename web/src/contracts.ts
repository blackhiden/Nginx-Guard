export interface DaemonStatus {
  version: string;
  started_at: string;
  mode: "observe" | "manual" | "enforce";
  health: {
    state: string;
    database: string;
    ingestion: string;
    firewall: string;
  };
  queue: {
    depth: number;
    capacity: number;
    dropped: number;
  };
  enforcement: {
    state: string;
    reason: string;
  };
}

export interface SourceStatus {
  id: string;
  topology: "direct" | "proxied" | "observe_only";
  enabled: boolean;
  default_vhost?: string;
  state: string;
  offset: number;
  file_identity?: string;
  events_total: number;
  decisions_total: number;
  recommendations_total: number;
  invalid_total: number;
  invalid_by_code?: Record<string, number>;
  dropped_total: number;
  read_errors_total: number;
  oversized_total: number;
  rotations_total: number;
  truncations_total: number;
  last_event_at?: string;
  last_error_code?: string;
  last_error_at?: string;
}

export interface EventSummary {
  occurred_at: string;
  received_at: string;
  source_id: string;
  client_ip: string;
  peer_ip?: string;
  vhost?: string;
  method: string;
  uri_path: string;
  status: number;
  ingestion_lag_ms: number;
}

export interface DiagnosticCheck {
  name: string;
  state: string;
  detail: string;
}

export interface Diagnostics {
  overall: string;
  checks: DiagnosticCheck[];
}

export interface StatusResponse {
  status: DaemonStatus;
}

export interface SourcesResponse {
  sources: SourceStatus[];
}

export interface EventsResponse {
  events: EventSummary[];
}

export interface DiagnosticsResponse {
  diagnostics: Diagnostics;
}

export interface PolicyStatus {
  id: string;
  version: number;
  mode: "observe";
  default_scope: "host" | "vhost";
  window_ms: number;
  vhost_overrides: number;
  tracked_keys: number;
  evicted_keys_total: number;
  dropped_events_total: number;
  decision_capacity: number;
}

export interface SignalSummary {
  code: string;
  description: string;
  observed: number;
  threshold: number;
  window_ms: number;
  weight: number;
}

export interface DecisionSummary {
  occurred_at: string;
  policy_id: string;
  policy_version: number;
  source_id: string;
  vhost?: string;
  scope: "host" | "vhost";
  client_ip: string;
  peer_ip?: string;
  action: "allow" | "observe" | "recommend_block";
  score: number;
  reason_code: string;
  explanation: string;
  signals: SignalSummary[];
}

export interface PolicyResponse {
  policy: PolicyStatus;
}

export interface DecisionsResponse {
  decisions: DecisionSummary[];
}

export type Role = "admin" | "operator" | "viewer";

export interface Principal {
  user_id: string;
  username: string;
  role: Role;
  session_id: string;
}

export interface SessionResponse {
  principal: Principal;
}

export interface LoginResponse {
  principal: Principal;
  expires_at: string;
}

export interface Block {
  id: string;
  family: 4 | 6;
  target: string;
  state: "pending" | "active" | "expired" | "revoked" | "failed";
  origin: "manual";
  reason_code: string;
  reason: string;
  created_by: string;
  created_at: string;
  applied_at?: string;
  expires_at?: string;
  revoked_at?: string;
  sync_error?: string;
}

export interface BlocksResponse {
  blocks: Block[];
}

export interface BlockResponse {
  block: Block;
}

export interface AllowEntry {
  id: string;
  family: 4 | 6;
  target: string;
  reason: string;
  created_by: string;
  created_at: string;
}

export interface AllowsResponse {
  allows: AllowEntry[];
}

export interface AllowResponse {
  allow: AllowEntry;
}
