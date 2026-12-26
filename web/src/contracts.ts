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
  threat_intelligence?: ThreatIntelligenceStatus;
}

export interface ThreatIntelligenceStatus {
  enabled: boolean;
  state: string;
  indicator_count: number;
  loaded_at?: string;
  detail: string;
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
  last_error_detail?: string;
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

export interface ReconciliationStatus {
  state: string;
  detail: string;
  checked_at?: string;
  desired_elements: number;
  observed_elements: number;
  missing_elements: number;
  unknown_elements: number;
}

export interface ReconciliationResponse {
  reconciliation: ReconciliationStatus;
}

export interface AutomaticCandidate {
  decision_id: string;
  target: string;
  source_id: string;
  vhost?: string;
  reason_code: string;
  reason: string;
  eligibility: string;
  detail?: string;
  duration_ms?: number;
}

export interface AutomaticPlan {
  mode: "observe" | "manual" | "enforce";
  firewall_ready: boolean;
  plan_authorized: boolean;
  reconciliation: ReconciliationStatus;
  candidates: AutomaticCandidate[];
}

export interface AutomaticPlanResponse {
  plan: AutomaticPlan;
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
  mode: "observe" | "manual" | "enforce";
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
  threat_matches?: ThreatMatch[];
  ai_advice_status?: "pending" | "ready" | "failed" | "skipped";
  ai_advice?: string;
  ai_advice_error_code?: string;
}

export interface ThreatMatch {
  source: string;
  indicator: string;
  expires_at: string;
}

export interface PolicyResponse {
  policy: PolicyStatus;
}

export interface ModePreview {
  current_mode: "observe" | "manual" | "enforce";
  requested_mode: "observe" | "manual" | "enforce";
  eligible_direct_sources: number;
  firewall_ready: boolean;
  plan_authorized: boolean;
  safe: boolean;
  reason: string;
}

export interface ModePreviewResponse {
  preview: ModePreview;
}

export interface AuditRecord {
  id: string;
  occurred_at: string;
  actor: string;
  actor_uid?: number;
  actor_user_id?: string;
  operation: string;
  target_type: string;
  target_id?: string;
  reason?: string;
  request_id?: string;
}

export interface AuditResponse {
  records: AuditRecord[];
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
  origin: "manual" | "automatic";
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

export interface UpdateHistory {
  id: string;
  from_version: string;
  to_version: string;
  state: string;
  actor: string;
  occurred_at: string;
  detail?: string;
}

export interface UpdateProgress {
  stage: string;
  percent: number;
  message?: string;
  updated_at: string;
}

export interface UpdateStatus {
  enabled: boolean;
  online_available: boolean;
  source_build_available: boolean;
  state: string;
  current_version: string;
  staged_version?: string;
  channel: string;
  last_check_at?: string;
  last_error?: string;
  last_error_code?: string;
  progress?: UpdateProgress;
  updated_at: string;
  history?: UpdateHistory[];
}

export interface UpdateAvailability {
  status: string;
  reason: string;
  current_version: string;
  manifest_version?: string;
  channel: string;
  pinned_version?: string;
  checked_at: string;
  detail?: string;
}

export interface UpdateStatusResponse {
  update: UpdateStatus;
}

export interface UpdateAvailabilityResponse {
  availability: UpdateAvailability;
}

export interface UpdateDownloadResult {
  state: string;
  version: string;
  manifest_hash: string;
  staged_at: string;
}

export interface UpdateDownloadResponse {
  download: UpdateDownloadResult;
}

export interface UpdateApplyResult {
  state: string;
  version: string;
  manifest_hash: string;
  issued_at: string;
}

export interface UpdateApplyResponse {
  apply: UpdateApplyResult;
}

export interface UpdateRollbackResult {
  state: string;
  version: string;
  manifest_hash: string;
  issued_at: string;
}

export interface UpdateRollbackResponse {
  rollback: UpdateRollbackResult;
}

export interface IngestionSettings {
  queue_capacity: number;
  max_record_bytes: number;
  poll_interval_ms: number;
  recent_events: number;
}

export interface SourceSettings {
  id: string;
  path: string;
  enabled: boolean;
  topology: "direct" | "proxied" | "observe_only";
  default_vhost?: string;
}

export interface AISettings {
  enabled: boolean;
  base_url: string;
  model: string;
  api_key_set: boolean;
  timeout_seconds: number;
  max_tokens: number;
  trigger_score: number;
}

export interface AISettingsUpdate {
  enabled: boolean;
  base_url: string;
  model: string;
  api_key: string;
  clear_api_key: boolean;
  timeout_seconds: number;
  max_tokens: number;
  trigger_score: number;
}

export interface AITestResult {
  reachable: boolean;
  model: string;
  latency_ms: number;
  reply_preview: string;
}

export interface AITestResponse {
  result: AITestResult;
}

export interface PolicySignalSettings {
  threshold: number;
  weight: number;
}

export interface PolicyStatusRatioSettings {
  status: number;
  threshold: number;
  weight: number;
}

export interface PolicyMethodBurstSettings {
  method: string;
  threshold: number;
  weight: number;
}

export interface PolicySettings {
  id: string;
  version: number;
  source: "sqlite" | "rules_file" | "builtin";
  scope: "host" | "vhost";
  window_seconds: number;
  request_rate?: PolicySignalSettings;
  path_diversity?: PolicySignalSettings;
  connection_burst?: PolicySignalSettings;
  status_ratios: PolicyStatusRatioSettings[];
  method_bursts: PolicyMethodBurstSettings[];
  observe_score: number;
  recommendation_score: number;
  require_multiple_signals: boolean;
  vhost_overrides: number;
  minimum_ban_duration_seconds: number;
  default_ban_duration_seconds: number;
  maximum_ban_duration_seconds: number;
  cooldown_seconds: number;
  maximum_active_bans: number;
}

export interface PolicySettingsUpdate {
  scope: "host" | "vhost";
  window_seconds: number;
  request_rate?: PolicySignalSettings;
  path_diversity?: PolicySignalSettings;
  connection_burst?: PolicySignalSettings;
  status_ratios: PolicyStatusRatioSettings[];
  method_bursts: PolicyMethodBurstSettings[];
  observe_score: number;
  recommendation_score: number;
  require_multiple_signals: boolean;
  minimum_ban_duration_seconds: number;
  default_ban_duration_seconds: number;
  maximum_ban_duration_seconds: number;
  cooldown_seconds: number;
  maximum_active_bans: number;
}

export interface RuntimeSettings {
  nftables_enabled: boolean;
  nftables_source: "sqlite";
  ingestion: IngestionSettings;
  sources: SourceSettings[];
  ai: AISettings;
  policy?: PolicySettings;
  updated_at?: string;
  updated_by?: string;
  restart_required: boolean;
}

export interface RuntimeSettingsResponse {
  settings: RuntimeSettings;
}

export interface RuntimeSettingsUpdateRequest {
  nftables_enabled: boolean;
  ingestion: IngestionSettings;
  sources: SourceSettings[];
  ai: AISettingsUpdate;
  policy: PolicySettingsUpdate;
}

export interface SystemRestartResponse {
  restarting: boolean;
}

export interface FirewallPlan {
  table: { family: string; name: string; ownership_marker: string };
  integration: {
    mode: string;
    chain: string;
    hook?: string;
    priority?: number;
  };
  sets: {
    name: string;
    address_family: string;
    default_timeout_ms: number;
    maximum_elements: number;
  }[];
  rules: { address_family: string; set_name: string; action: string }[];
  eligible_direct_sources: number;
  ineligible_source_count: number;
  dry_run: boolean;
  mutation_allowed: boolean;
}

export interface FirewallStatus {
  state: string;
  read_only: boolean;
  mutation_allowed: boolean;
  table: {
    exists?: boolean;
    ownership: string;
    detail: string;
    chains?: {
      name: string;
      base: boolean;
      hook?: string;
      priority?: number;
    }[];
    sets?: {
      name: string;
      address_family?: string;
      has_timeout?: boolean;
      default_timeout_ms?: number;
      element_count?: number;
    }[];
  };
  conflicts?: { code: string; severity: string; detail: string }[];
}

export interface FirewallPlanResponse {
  result: { plan: FirewallPlan; preflight: FirewallStatus };
  plan_fingerprint: string;
}

export interface FirewallAuthorizationResponse {
  plan_fingerprint: string;
}

export interface UpdateAutoResponse {
  auto: { state: string };
}

export interface UpdateSourceResponse {
  source: { state: string };
}
