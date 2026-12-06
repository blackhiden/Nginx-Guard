import type {
  DaemonStatus,
  DecisionSummary,
  DiagnosticCheck,
  PolicyStatus,
  SourceStatus,
} from "./contracts";

export const fixtureStatus: DaemonStatus = {
  version: "fixture",
  started_at: "",
  mode: "observe",
  health: {
    state: "ready",
    database: "ready",
    ingestion: "running",
    firewall: "not_configured",
  },
  queue: {
    depth: 0,
    capacity: 4096,
    dropped: 0,
  },
  enforcement: {
    state: "unavailable",
    reason:
      "Fixture preview: M2 recommendations are informational. Browser-to-daemon forwarding is not available.",
  },
};

export const fixtureSources: SourceStatus[] = [
  {
    id: "nginx-main",
    topology: "direct",
    enabled: true,
    default_vhost: "example.invalid",
    state: "ready",
    offset: 0,
    events_total: 24,
    decisions_total: 24,
    recommendations_total: 1,
    invalid_total: 0,
    dropped_total: 0,
    read_errors_total: 0,
    oversized_total: 0,
    rotations_total: 0,
    truncations_total: 0,
  },
];

export const fixturePolicy: PolicyStatus = {
  id: "web-abuse-default",
  version: 1,
  mode: "observe",
  default_scope: "host",
  window_ms: 60000,
  vhost_overrides: 1,
  tracked_keys: 3,
  evicted_keys_total: 0,
  dropped_events_total: 0,
  decision_capacity: 512,
};

export const fixtureDecisions: DecisionSummary[] = [
  {
    occurred_at: "2026-12-06T10:05:12Z",
    policy_id: "web-abuse-default",
    policy_version: 1,
    source_id: "nginx-main",
    vhost: "example.invalid",
    scope: "host",
    client_ip: "203.0.113.44",
    peer_ip: "203.0.113.44",
    action: "recommend_block",
    score: 80,
    reason_code: "recommendation_threshold_met",
    explanation:
      "Fixture only: the configured signals reached the recommendation threshold. No block was attempted.",
    signals: [
      {
        code: "request_rate_exceeded",
        description: "Fixture request-rate signal.",
        observed: 200,
        threshold: 180,
        window_ms: 60000,
        weight: 30,
      },
      {
        code: "path_diversity_exceeded",
        description: "Fixture path-diversity signal.",
        observed: 30,
        threshold: 25,
        window_ms: 60000,
        weight: 25,
      },
      {
        code: "status_ratio_404_exceeded",
        description: "Fixture HTTP 404 ratio signal.",
        observed: 0.6,
        threshold: 0.5,
        window_ms: 60000,
        weight: 25,
      },
    ],
  },
];

export const fixtureChecks: DiagnosticCheck[] = [
  {
    name: "configuration",
    state: "pass",
    detail: "Fixture preview of successful strict configuration validation.",
  },
  {
    name: "operating_mode",
    state: "pass",
    detail: "Fixture preview of observe-only startup.",
  },
  {
    name: "ingestion",
    state: "pass",
    detail:
      "Fixture preview of bounded source tailers, parser validation, and canonical in-memory event retention.",
  },
  {
    name: "firewall",
    state: "not_run",
    detail:
      "Fixture preview: firewall inspection is deliberately deferred to M3.",
  },
];
