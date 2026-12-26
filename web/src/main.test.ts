import { afterEach, describe, expect, it, vi } from "vitest";

const dashboardResponses: Record<string, unknown> = {
  "/api/v1/status": {
    status: {
      version: "test",
      started_at: "2026-12-07T12:00:00Z",
      mode: "observe",
      health: {
        state: "ready",
        database: "ready",
        ingestion: "running",
        firewall: "ready",
      },
      queue: { depth: 0, capacity: 4096, dropped: 0 },
      enforcement: {
        state: "manual_ready",
        reason: "Manual blocks require explicit authorization.",
      },
    },
  },
  "/api/v1/sources": {
    sources: [
      {
        id: "nginx-main",
        topology: "direct",
        enabled: true,
        state: "running",
        offset: 0,
        events_total: 1,
        decisions_total: 1,
        recommendations_total: 0,
        invalid_total: 0,
        dropped_total: 0,
        read_errors_total: 0,
        oversized_total: 0,
        rotations_total: 0,
        truncations_total: 0,
      },
    ],
  },
  "/api/v1/policy": {
    policy: {
      id: "default",
      version: 1,
      mode: "observe",
      default_scope: "host",
      window_ms: 60000,
      vhost_overrides: 0,
      tracked_keys: 1,
      evicted_keys_total: 0,
      dropped_events_total: 0,
      decision_capacity: 512,
    },
  },
  "/api/v1/decisions": { decisions: [] },
  "/api/v1/diagnostics": {
    diagnostics: {
      overall: "ready",
      checks: [
        {
          name: "configuration",
          state: "pass",
          detail: "configuration was strictly validated before startup",
        },
        {
          name: "operating_mode",
          state: "pass",
          detail: "daemon is running in observe mode",
        },
        {
          name: "database",
          state: "pass",
          detail: "SQLite migrations and foreign-key enforcement are ready",
        },
        {
          name: "ingestion",
          state: "pass",
          detail: "bounded source tailers and parser worker are running",
        },
        {
          name: "firewall",
          state: "pending",
          detail:
            "nftables.enabled is false; M3 inspection and planning are disabled",
        },
      ],
    },
  },
  "/api/v1/automatic?limit=50": {
    plan: {
      mode: "observe",
      firewall_ready: false,
      plan_authorized: false,
      reconciliation: {
        state: "disabled",
        detail: "nftables inspection is disabled",
        desired_elements: 0,
        observed_elements: 0,
        missing_elements: 0,
        unknown_elements: 0,
      },
      candidates: [],
    },
  },
  "/api/v1/firewall/reconcile": {
    reconciliation: {
      state: "disabled",
      detail: "nftables inspection is disabled",
      desired_elements: 0,
      observed_elements: 0,
      missing_elements: 0,
      unknown_elements: 0,
    },
  },
  "/api/v1/firewall/status": {
    firewall: {
      state: "disabled",
      read_only: true,
      mutation_allowed: false,
      table: { ownership: "not_inspected", detail: "nftables disabled" },
    },
  },
  "/api/v1/firewall/plan": {
    result: {
      plan: {
        table: {
          family: "inet",
          name: "nginx_guard",
          ownership_marker: "nginx-guard:owned",
        },
        integration: {
          mode: "managed_base_chain",
          chain: "input",
          hook: "input",
          priority: -10,
        },
        sets: [
          {
            name: "blocked_v4",
            address_family: "ipv4",
            default_timeout_ms: 600000,
            maximum_elements: 500,
          },
          {
            name: "blocked_v6",
            address_family: "ipv6",
            default_timeout_ms: 600000,
            maximum_elements: 500,
          },
        ],
        rules: [
          { address_family: "ipv4", set_name: "blocked_v4", action: "drop" },
          { address_family: "ipv6", set_name: "blocked_v6", action: "drop" },
        ],
        eligible_direct_sources: 1,
        ineligible_source_count: 0,
        dry_run: true,
        mutation_allowed: false,
      },
      preflight: {
        state: "disabled",
        read_only: true,
        mutation_allowed: false,
        table: { ownership: "not_inspected", detail: "nftables disabled" },
      },
    },
    plan_fingerprint:
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  },
  "/api/v1/settings": {
    settings: {
      nftables_enabled: false,
      nftables_source: "sqlite",
      ingestion: {
        queue_capacity: 4096,
        max_record_bytes: 65536,
        poll_interval_ms: 250,
        recent_events: 512,
      },
      sources: [
        {
          id: "nginx-main",
          path: "/var/log/nginx/nginx-guard.json",
          enabled: true,
          topology: "direct",
          default_vhost: "example.test",
        },
      ],
      ai: {
        enabled: false,
        base_url: "",
        model: "",
        api_key_set: false,
        timeout_seconds: 30,
        max_tokens: 512,
        trigger_score: 70,
      },
      policy: {
        id: "m2-observe-default",
        version: 1,
        source: "builtin",
        scope: "host",
        window_seconds: 60,
        request_rate: { threshold: 180, weight: 30 },
        path_diversity: { threshold: 25, weight: 25 },
        status_ratios: [
          { status: 401, threshold: 0.5, weight: 25 },
          { status: 403, threshold: 0.5, weight: 25 },
          { status: 404, threshold: 0.5, weight: 25 },
          { status: 429, threshold: 0.25, weight: 10 },
        ],
        method_bursts: [],
        observe_score: 25,
        recommendation_score: 70,
        require_multiple_signals: true,
        vhost_overrides: 0,
        minimum_ban_duration_seconds: 60,
        default_ban_duration_seconds: 600,
        maximum_ban_duration_seconds: 86400,
        cooldown_seconds: 300,
        maximum_active_bans: 500,
      },
      restart_required: false,
    },
  },
};

function response(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  document.body.innerHTML = "";
  document.documentElement.dataset.theme = "";
  window.location.hash = "";
  window.localStorage.clear();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.resetModules();
});

describe("authenticated WebUI", () => {
  it("renders sign-in, authenticates an operator, and submits a temporary block through the API", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    let authenticated = false;
    const fetchMock = vi.fn((input: string, options?: RequestInit) => {
      if (input === "/api/v1/auth/session") {
        return Promise.resolve(
          authenticated
            ? response({
                principal: {
                  user_id: "operator",
                  username: "operator",
                  role: "operator",
                  session_id: "session",
                },
              })
            : response(
                {
                  code: "unauthenticated",
                  message: "authentication is required",
                },
                401,
              ),
        );
      }
      if (input === "/api/v1/auth/login") {
        authenticated = true;
        return Promise.resolve(
          response({
            principal: {
              user_id: "operator",
              username: "operator",
              role: "operator",
              session_id: "session",
            },
            expires_at: "2026-12-07T13:00:00Z",
          }),
        );
      }
      if (input === "/api/v1/blocks" && options?.method === "POST") {
        return Promise.resolve(
          response(
            {
              block: {
                id: "block-1",
                family: 4,
                target: "203.0.113.8/32",
                state: "active",
                origin: "manual",
                reason_code: "manual_operator_request",
                reason: "incident",
                created_by: "user:operator",
                created_at: "2026-12-07T12:00:00Z",
                expires_at: "2026-12-07T12:10:00Z",
              },
            },
            201,
          ),
        );
      }
      if (input === "/api/v1/blocks") {
        return Promise.resolve(response({ blocks: [] }));
      }
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("Operator sign in"),
    );
    expect(document.body.textContent).toContain("HTTP; protect network access");
    const loginForm = document.querySelector<HTMLFormElement>(
      "[data-form='login']",
    );
    if (!loginForm) throw new Error("login form missing");
    const username =
      loginForm.querySelector<HTMLInputElement>("[name='username']");
    const password =
      loginForm.querySelector<HTMLInputElement>("[name='password']");
    if (!username || !password) throw new Error("login fields missing");
    username.value = "operator";
    password.value = "correct-horse-battery";
    loginForm.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );

    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("operator · operator"),
    );
    window.location.hash = "#/blocks";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("Address-level intervention"),
    );
    const blockForm = document.querySelector<HTMLFormElement>(
      "[data-form='block']",
    );
    if (!blockForm) throw new Error("block form missing");
    const target = blockForm.querySelector<HTMLInputElement>("[name='target']");
    const duration =
      blockForm.querySelector<HTMLInputElement>("[name='duration']");
    const reason =
      blockForm.querySelector<HTMLTextAreaElement>("[name='reason']");
    if (!target || !duration || !reason)
      throw new Error("block inputs missing");
    target.value = "203.0.113.8";
    duration.value = "10";
    reason.value = "incident";
    blockForm.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );

    await vi.waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/blocks",
        expect.objectContaining({
          method: "POST",
          headers: expect.objectContaining({
            "X-Nginx-Guard-CSRF": "test-csrf",
          }),
        }),
      ),
    );
  });

  it("keeps manual actions out of the viewer presentation while the server remains authoritative", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => {
        if (input === "/api/v1/auth/session")
          return Promise.resolve(
            response({
              principal: {
                user_id: "viewer",
                username: "viewer",
                role: "viewer",
                session_id: "session",
              },
            }),
          );
        if (input === "/api/v1/blocks")
          return Promise.resolve(response({ blocks: [] }));
        return Promise.resolve(response(dashboardResponses[input]));
      }),
    );

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("viewer · viewer"),
    );
    window.location.hash = "#/blocks";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("READ-ONLY ROLE"),
    );
    expect(document.body.textContent).not.toContain("Confirm temporary block");
  });

  it("renders a daemon error state instead of fixture data when authenticated reads fail", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => {
        if (input === "/api/v1/auth/session")
          return Promise.resolve(
            response({
              principal: {
                user_id: "operator",
                username: "operator",
                role: "operator",
                session_id: "session",
              },
            }),
          );
        return Promise.resolve(
          response(
            {
              code: "service_unavailable",
              message: "the daemon cannot complete this request",
            },
            503,
          ),
        );
      }),
    );

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("Daemon data is unavailable"),
    );
    expect(document.body.textContent).not.toContain("FIXTURE PREVIEW");
  });

  it("renders threat-intelligence matches as informational decision context", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    const responses: Record<string, unknown> = {
      ...dashboardResponses,
      "/api/v1/status": {
        status: {
          ...(dashboardResponses["/api/v1/status"] as { status: object })
            .status,
          threat_intelligence: {
            enabled: true,
            state: "ready",
            indicator_count: 1,
            loaded_at: "2026-12-07T12:00:00Z",
            detail: "bounded local feed is loaded",
          },
        },
      },
      "/api/v1/decisions": {
        decisions: [
          {
            occurred_at: "2026-12-07T12:00:00Z",
            policy_id: "default",
            policy_version: 1,
            source_id: "nginx-main",
            scope: "host",
            client_ip: "203.0.113.8",
            action: "allow",
            score: 0,
            reason_code: "no_policy_threshold_met",
            explanation: "No threshold was met.",
            signals: [],
            ai_advice_status: "ready",
            ai_advice: "Check the authentication logs and observe before blocking.",
            threat_matches: [
              {
                source: "reviewed-feed",
                indicator: "203.0.113.8/32",
                expires_at: "2026-12-07T13:00:00Z",
              },
            ],
          },
        ],
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => {
        if (input === "/api/v1/auth/session")
          return Promise.resolve(
            response({
              principal: {
                user_id: "viewer",
                username: "viewer",
                role: "viewer",
                session_id: "session",
              },
            }),
          );
        return Promise.resolve(response(responses[input]));
      }),
    );

    await import("./main");
    window.location.hash = "#/decisions";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain(
        "Informational threat-intelligence matches",
      ),
    );
    expect(document.body.textContent).toContain("reviewed-feed");
    expect(document.body.textContent).toContain(
      "do not change score, action, eligibility, or firewall state",
    );
    expect(document.body.textContent).toContain("AI advisory guidance");
    expect(document.body.textContent).toContain(
      "Check the authentication logs and observe before blocking.",
    );
    expect(document.body.textContent).toContain(
      "Advisory only. It does not change policy, mode, bans, or firewall state",
    );
  });

  it("shows update state and admin controls, and checks for updates", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    let updateState = "staged";
    const fetchMock = vi.fn((input: string) => {
      if (input === "/api/v1/auth/session")
        return Promise.resolve(
          response({
            principal: {
              user_id: "admin",
              username: "admin",
              role: "admin",
              session_id: "session",
            },
          }),
        );
      if (input === "/api/v1/update/check")
        return Promise.resolve(
          response({
            availability: {
              status: "available",
              reason: "newer_available",
              current_version: "v1.0.0",
              manifest_version: "v1.1.0",
              channel: "stable",
              checked_at: "2026-12-13T00:00:00Z",
            },
          }),
        );
      if (input === "/api/v1/update/apply") {
        updateState = "applying";
        return Promise.resolve(
          response({
            apply: {
              state: "applying",
              version: "v1.1.0",
              manifest_hash: "abc",
              issued_at: "2026-12-13T00:00:00Z",
            },
          }),
        );
      }
      if (input === "/api/v1/update")
        return Promise.resolve(
          response({
            update: {
              enabled: true,
              state: updateState,
              current_version: "v1.0.0",
              staged_version: "v1.1.0",
              channel: "stable",
              updated_at: "2026-12-13T00:00:00Z",
              history: [
                {
                  id: "history-1",
                  from_version: "v1.0.0",
                  to_version: "v1.1.0",
                  state: "staged",
                  actor: "admin",
                  occurred_at: "2026-12-13T00:00:00Z",
                  detail: "staged verified bundle",
                },
              ],
            },
          }),
        );
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(window, "confirm").mockReturnValue(true);

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("admin · admin"),
    );
    window.location.hash = "#/update";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("v1.1.0"),
    );
    expect(document.body.textContent).toContain("Authorized release actions");
    expect(document.body.textContent).toContain("staged verified bundle");

    const checkButton = document.querySelector<HTMLButtonElement>(
      "[data-action='check-update']",
    );
    if (!checkButton) throw new Error("check update button missing");
    checkButton.click();
    await vi.waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/update/check",
        expect.objectContaining({ method: "POST" }),
      ),
    );

    const applyButton = document.querySelector<HTMLButtonElement>(
      "[data-action='apply-update']",
    );
    if (!applyButton) throw new Error("apply update button missing");
    applyButton.click();
    await vi.waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/update/apply",
        expect.objectContaining({ method: "POST" }),
      ),
    );
  });

  it("keeps update controls out of the viewer presentation", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => {
        if (input === "/api/v1/auth/session")
          return Promise.resolve(
            response({
              principal: {
                user_id: "viewer",
                username: "viewer",
                role: "viewer",
                session_id: "session",
              },
            }),
          );
        if (input === "/api/v1/update")
          return Promise.resolve(
            response({
              update: {
                enabled: true,
                state: "idle",
                current_version: "v1.0.0",
                channel: "stable",
                updated_at: "2026-12-13T00:00:00Z",
              },
            }),
          );
        return Promise.resolve(response(dashboardResponses[input]));
      }),
    );

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("viewer · viewer"),
    );
    window.location.hash = "#/update";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("v1.0.0"),
    );
    expect(document.body.textContent).toContain("READ-ONLY ROLE");
    expect(document.body.textContent).not.toContain(
      "Authorized release actions",
    );
    expect(document.body.textContent).not.toContain("Check for updates");
  });
  it("disables apply and shows an in-flight banner while an update is applying", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => {
        if (input === "/api/v1/auth/session")
          return Promise.resolve(
            response({
              principal: {
                user_id: "admin",
                username: "admin",
                role: "admin",
                session_id: "session",
              },
            }),
          );
        if (input === "/api/v1/update")
          return Promise.resolve(
            response({
              update: {
                enabled: true,
                state: "applying",
                current_version: "v1.0.0",
                staged_version: "v1.1.0",
                channel: "stable",
                updated_at: "2026-12-13T00:00:00Z",
              },
            }),
          );
        return Promise.resolve(response(dashboardResponses[input]));
      }),
    );

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("admin · admin"),
    );
    window.location.hash = "#/update";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("Applying the update"),
    );

    const applyButton = document.querySelector<HTMLButtonElement>(
      "[data-action='apply-update']",
    );
    if (!applyButton) throw new Error("apply update button missing");
    expect(applyButton.disabled).toBe(true);
    const checkButton = document.querySelector<HTMLButtonElement>(
      "[data-action='check-update']",
    );
    if (!checkButton) throw new Error("check update button missing");
    expect(checkButton.disabled).toBe(true);
    expect(document.body.textContent).not.toContain("Update applied");
  });

  it("shows the last error code and the rollback result after a failed apply", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => {
        if (input === "/api/v1/auth/session")
          return Promise.resolve(
            response({
              principal: {
                user_id: "admin",
                username: "admin",
                role: "admin",
                session_id: "session",
              },
            }),
          );
        if (input === "/api/v1/update")
          return Promise.resolve(
            response({
              update: {
                enabled: true,
                state: "failed",
                current_version: "v1.0.0",
                channel: "stable",
                last_error: "readiness gate failed",
                last_error_code: "readiness_failed",
                updated_at: "2026-12-13T00:00:00Z",
                history: [
                  {
                    id: "history-1",
                    from_version: "v1.0.0",
                    to_version: "v1.1.0",
                    state: "failed",
                    actor: "update-helper",
                    occurred_at: "2026-12-13T00:00:00Z",
                    detail: "readiness gate failed",
                  },
                ],
              },
            }),
          );
        return Promise.resolve(response(dashboardResponses[input]));
      }),
    );

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("admin · admin"),
    );
    window.location.hash = "#/update";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("Update failed"),
    );

    expect(document.body.textContent).toContain("readiness_failed");
    expect(document.body.textContent).toContain("readiness gate failed");
    expect(document.body.textContent).toContain("was restored");
    expect(document.body.textContent).not.toContain("Update applied");
    const applyButton = document.querySelector<HTMLButtonElement>(
      "[data-action='apply-update']",
    );
    if (!applyButton) throw new Error("apply update button missing");
    expect(applyButton.disabled).toBe(true);
  });

  it("polls the update state while an update is in flight and stops when it settles", async () => {
    vi.useFakeTimers();
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    let updateState = "applying";
    let updateFetches = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => {
        if (input === "/api/v1/auth/session")
          return Promise.resolve(
            response({
              principal: {
                user_id: "admin",
                username: "admin",
                role: "admin",
                session_id: "session",
              },
            }),
          );
        if (input === "/api/v1/update") {
          updateFetches += 1;
          return Promise.resolve(
            response({
              update: {
                enabled: true,
                state: updateState,
                current_version: "v1.0.0",
                staged_version: "v1.1.0",
                channel: "stable",
                updated_at: "2026-12-13T00:00:00Z",
              },
            }),
          );
        }
        return Promise.resolve(response(dashboardResponses[input]));
      }),
    );

    await import("./main");
    await vi.advanceTimersByTimeAsync(0);
    window.location.hash = "#/update";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.advanceTimersByTimeAsync(0);
    expect(updateFetches).toBeGreaterThanOrEqual(1);

    const before = updateFetches;
    await vi.advanceTimersByTimeAsync(2000);
    expect(updateFetches).toBeGreaterThan(before);

    updateState = "applied";
    await vi.advanceTimersByTimeAsync(2000);
    const settled = updateFetches;
    await vi.advanceTimersByTimeAsync(6000);
    expect(updateFetches).toBe(settled);
  });

  it("lets an administrator save ingestion and firewall settings and restart the daemon", async () => {
    vi.useFakeTimers();
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    let savedSettings = {
      nftables_enabled: false,
      nftables_source: "sqlite",
      ingestion: {
        queue_capacity: 4096,
        max_record_bytes: 65536,
        poll_interval_ms: 250,
        recent_events: 512,
      },
      sources: [
        {
          id: "nginx-main",
          path: "/var/log/nginx/nginx-guard.json",
          enabled: true,
          topology: "direct",
          default_vhost: "example.test",
        },
      ],
      ai: {
        enabled: false,
        base_url: "",
        model: "",
        api_key_set: false,
        timeout_seconds: 30,
        max_tokens: 512,
        trigger_score: 70,
      },
      policy: {
        id: "m2-observe-default",
        version: 1,
        source: "builtin",
        scope: "host",
        window_seconds: 60,
        request_rate: { threshold: 180, weight: 30 },
        path_diversity: { threshold: 25, weight: 25 },
        status_ratios: [
          { status: 401, threshold: 0.5, weight: 25 },
          { status: 403, threshold: 0.5, weight: 25 },
          { status: 404, threshold: 0.5, weight: 25 },
          { status: 429, threshold: 0.25, weight: 10 },
        ],
        method_bursts: [],
        observe_score: 25,
        recommendation_score: 70,
        require_multiple_signals: true,
        vhost_overrides: 0,
        minimum_ban_duration_seconds: 60,
        default_ban_duration_seconds: 600,
        maximum_ban_duration_seconds: 86400,
        cooldown_seconds: 300,
        maximum_active_bans: 500,
      },
      restart_required: false,
    };
    const fetchMock = vi.fn((input: string, options?: RequestInit) => {
      if (input === "/api/v1/auth/session")
        return Promise.resolve(
          response({
            principal: {
              user_id: "admin",
              username: "admin",
              role: "admin",
              session_id: "session",
            },
          }),
        );
      if (input === "/api/v1/settings" && options?.method === "POST") {
        const body = JSON.parse(String(options.body)) as {
          nftables_enabled: boolean;
          ingestion: typeof savedSettings.ingestion;
          sources: typeof savedSettings.sources;
          ai: {
            enabled: boolean;
            base_url: string;
            model: string;
            api_key: string;
            timeout_seconds: number;
            max_tokens: number;
            trigger_score: number;
          };
          policy: Omit<
            typeof savedSettings.policy,
            "id" | "version" | "source" | "vhost_overrides"
          >;
        };
        savedSettings = {
          ...savedSettings,
          nftables_enabled: body.nftables_enabled,
          nftables_source: "sqlite",
          ingestion: body.ingestion,
          sources: body.sources,
          ai: {
            enabled: body.ai.enabled,
            base_url: body.ai.base_url,
            model: body.ai.model,
            api_key_set: body.ai.api_key !== "",
            timeout_seconds: body.ai.timeout_seconds,
            max_tokens: body.ai.max_tokens,
            trigger_score: body.ai.trigger_score,
          },
          policy: {
            ...savedSettings.policy,
            ...body.policy,
            version: savedSettings.policy.version + 1,
            source: "sqlite",
          },
          restart_required: true,
        };
        return Promise.resolve(response({ settings: savedSettings }));
      }
      if (input === "/api/v1/settings")
        return Promise.resolve(response({ settings: savedSettings }));
      if (input === "/api/v1/ai/test")
        return Promise.resolve(
          response({
            result: {
              reachable: true,
              model: "gpt-4o-mini",
              latency_ms: 42,
              reply_preview: "ok",
            },
          }),
        );
      if (input === "/api/v1/system/restart")
        return Promise.resolve(response({ restarting: true }));
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(window, "confirm").mockReturnValue(true);

    await import("./main");
    await vi.advanceTimersByTimeAsync(0);
    expect(document.body.textContent).toContain("admin · admin");
    window.location.hash = "#/system";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.advanceTimersByTimeAsync(0);
    expect(document.body.textContent).toContain(
      "Ingestion and firewall settings",
    );

    const nftables = document.querySelector<HTMLInputElement>(
      "[name='nftables_enabled']",
    );
    if (!nftables) throw new Error("nftables toggle missing");
    nftables.checked = true;
    const queueCapacity = document.querySelector<HTMLInputElement>(
      "[name='queue_capacity']",
    );
    if (!queueCapacity) throw new Error("queue capacity input missing");
    queueCapacity.value = "256";
    const sourcePath = document.querySelector<HTMLInputElement>(
      "[name='source_path']",
    );
    if (!sourcePath) throw new Error("source path input missing");
    sourcePath.value = "/var/log/nginx/fixed.json";
    const aiEnabled = document.querySelector<HTMLInputElement>(
      "[name='ai_enabled']",
    );
    if (!aiEnabled) throw new Error("AI enable toggle missing");
    aiEnabled.checked = true;
    const aiBaseURL = document.querySelector<HTMLInputElement>(
      "[name='ai_base_url']",
    );
    if (!aiBaseURL) throw new Error("AI base URL input missing");
    aiBaseURL.value = "https://api.openai.com/v1";
    const aiModel = document.querySelector<HTMLInputElement>("[name='ai_model']");
    if (!aiModel) throw new Error("AI model input missing");
    aiModel.value = "gpt-4o-mini";
    const aiAPIKey = document.querySelector<HTMLInputElement>(
      "[name='ai_api_key']",
    );
    if (!aiAPIKey) throw new Error("AI API key input missing");
    aiAPIKey.value = "sk-test-key";
    const aiTriggerScore = document.querySelector<HTMLInputElement>(
      "[name='ai_trigger_score']",
    );
    if (!aiTriggerScore) throw new Error("AI trigger score input missing");
    aiTriggerScore.value = "55";
    const policyWindow = document.querySelector<HTMLInputElement>(
      "[name='policy_window_seconds']",
    );
    if (!policyWindow) throw new Error("policy window input missing");
    policyWindow.value = "120";
    const policyRequestRate = document.querySelector<HTMLInputElement>(
      "[name='policy_request_rate_threshold']",
    );
    if (!policyRequestRate)
      throw new Error("policy request rate input missing");
    policyRequestRate.value = "90";

    const form = document.querySelector<HTMLFormElement>(
      "[data-form='settings']",
    );
    if (!form) throw new Error("settings form missing");
    form.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    );
    await vi.advanceTimersByTimeAsync(0);
    expect(document.body.textContent).toContain(
      "Configuration saved. Restart nginx-guardd.service to apply the changes.",
    );
    const settingsCall = fetchMock.mock.calls.find(
      ([input, options]) =>
        input === "/api/v1/settings" &&
        (options as RequestInit | undefined)?.method === "POST",
    );
    if (!settingsCall) throw new Error("settings update was not submitted");
    expect(
      JSON.parse(String((settingsCall[1] as RequestInit).body)),
    ).toMatchObject({
      nftables_enabled: true,
      ingestion: { queue_capacity: 256 },
      sources: [{ id: "nginx-main", path: "/var/log/nginx/fixed.json" }],
      ai: {
        enabled: true,
        base_url: "https://api.openai.com/v1",
        model: "gpt-4o-mini",
        api_key: "sk-test-key",
        trigger_score: 55,
      },
      policy: {
        scope: "host",
        window_seconds: 120,
        request_rate: { threshold: 90, weight: 30 },
        observe_score: 25,
        recommendation_score: 70,
        require_multiple_signals: true,
        minimum_ban_duration_seconds: 60,
        default_ban_duration_seconds: 600,
        maximum_ban_duration_seconds: 86400,
        cooldown_seconds: 300,
        maximum_active_bans: 500,
      },
    });

    const testAIButton = document.querySelector<HTMLButtonElement>(
      "[data-action='test-ai']",
    );
    if (!testAIButton) throw new Error("AI connectivity test button missing");
    testAIButton.click();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/ai/test",
      expect.objectContaining({ method: "POST" }),
    );
    expect(document.body.textContent).toContain(
      "Connected to gpt-4o-mini in 42 ms. Reply: ok",
    );

    const restartButton = document.querySelector<HTMLButtonElement>(
      "[data-action='restart-service']",
    );
    if (!restartButton) throw new Error("restart button missing");
    restartButton.click();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/system/restart",
      expect.objectContaining({ method: "POST" }),
    );
    expect(document.body.textContent).toContain(
      "Restart requested. Waiting for the daemon to come back…",
    );
    await vi.advanceTimersByTimeAsync(2000);
    expect(document.body.textContent).toContain("Daemon restarted.");
  });

  it("keeps settings editing and service restart out of the viewer presentation", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    const fetchMock = vi.fn((input: string) => {
      if (input === "/api/v1/auth/session")
        return Promise.resolve(
          response({
            principal: {
              user_id: "viewer",
              username: "viewer",
              role: "viewer",
              session_id: "session",
            },
          }),
        );
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("viewer · viewer"),
    );
    window.location.hash = "#/system";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain(
        "Ingestion and firewall settings",
      ),
    );
    expect(document.querySelector("[data-form='settings']")).toBeNull();
    expect(document.body.textContent).toContain("Detection policy");
    expect(
      document.querySelector("[data-action='restart-service']"),
    ).toBeNull();
    expect(
      document.querySelector("[data-action='provision-firewall']"),
    ).toBeNull();
    expect(document.body.textContent).toContain(
      "Only administrators can restart the daemon service.",
    );
    expect(document.body.textContent).toContain(
      "Only administrators can create or authorize the owned nftables foundation.",
    );
  });

  it("lets an administrator start an automatic update without uploading a bundle", async () => {
    vi.useFakeTimers();
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    let updateState = "idle";
    const fetchMock = vi.fn((input: string) => {
      if (input === "/api/v1/auth/session")
        return Promise.resolve(
          response({
            principal: {
              user_id: "admin",
              username: "admin",
              role: "admin",
              session_id: "session",
            },
          }),
        );
      if (input === "/api/v1/update/auto") {
        updateState = "checking";
        return Promise.resolve(response({ auto: { state: "checking" } }));
      }
      if (input === "/api/v1/update")
        return Promise.resolve(
          response({
            update: {
              enabled: true,
              state: updateState,
              current_version: "v1.0.0",
              channel: "stable",
              updated_at: "2026-12-13T00:00:00Z",
            },
          }),
        );
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(window, "confirm").mockReturnValue(true);

    await import("./main");
    await vi.advanceTimersByTimeAsync(0);
    window.location.hash = "#/update";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.advanceTimersByTimeAsync(0);
    const autoButton = document.querySelector<HTMLButtonElement>(
      "[data-action='auto-update']",
    );
    if (!autoButton) throw new Error("auto update button missing");
    autoButton.click();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/update/auto",
      expect.objectContaining({ method: "POST" }),
    );
    expect(document.body.textContent).toContain(
      "Automatic update started (checking)",
    );
  });

  it("lets an administrator start a fetch and build update and shows progress", async () => {
    vi.useFakeTimers();
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    let updateState = "idle";
    const fetchMock = vi.fn((input: string) => {
      if (input === "/api/v1/auth/session")
        return Promise.resolve(
          response({
            principal: {
              user_id: "admin",
              username: "admin",
              role: "admin",
              session_id: "session",
            },
          }),
        );
      if (input === "/api/v1/update/source") {
        updateState = "fetching";
        return Promise.resolve(response({ source: { state: "fetching" } }));
      }
      if (input === "/api/v1/update")
        return Promise.resolve(
          response({
            update: {
              enabled: true,
              online_available: true,
              source_build_available: true,
              state: updateState,
              current_version: "v1.0.0",
              channel: "stable",
              progress: {
                stage: "building",
                percent: 55,
                message: "Building WebUI assets",
                updated_at: "2026-12-13T00:00:00Z",
              },
              updated_at: "2026-12-13T00:00:00Z",
            },
          }),
        );
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(window, "confirm").mockReturnValue(true);

    await import("./main");
    await vi.advanceTimersByTimeAsync(0);
    window.location.hash = "#/update";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.advanceTimersByTimeAsync(0);
    expect(document.body.textContent).toContain("FETCH AND BUILD");
    expect(document.body.textContent).toContain("55%");
    expect(document.body.textContent).toContain("Building WebUI assets");
    const progressBar = document.querySelector("[role='progressbar']");
    if (!progressBar) throw new Error("update progress bar missing");
    expect(progressBar.getAttribute("aria-valuenow")).toBe("55");

    const sourceButton = document.querySelector<HTMLButtonElement>(
      "[data-action='source-build-update']",
    );
    if (!sourceButton) throw new Error("source build button missing");
    expect(sourceButton.disabled).toBe(false);
    sourceButton.click();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/update/source",
      expect.objectContaining({ method: "POST" }),
    );
    expect(document.body.textContent).toContain(
      "Source build update started (fetching)",
    );
  });

  it("shows the specific source error detail for a degraded ingestion source", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    const fetchMock = vi.fn((input: string) => {
      if (input === "/api/v1/auth/session")
        return Promise.resolve(
          response({
            principal: {
              user_id: "viewer",
              username: "viewer",
              role: "viewer",
              session_id: "session",
            },
          }),
        );
      if (input === "/api/v1/sources")
        return Promise.resolve(
          response({
            sources: [
              {
                id: "nginx-main",
                topology: "observe_only",
                enabled: true,
                state: "degraded",
                offset: 0,
                events_total: 0,
                decisions_total: 0,
                recommendations_total: 0,
                invalid_total: 0,
                dropped_total: 0,
                read_errors_total: 3,
                oversized_total: 0,
                rotations_total: 0,
                truncations_total: 0,
                last_error_code: "source_not_found",
                last_error_detail:
                  "open /var/log/nginx/nginx-guard.json: no such file or directory",
                last_error_at: "2026-12-22T21:00:00Z",
              },
            ],
          }),
        );
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("viewer · viewer"),
    );
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("source_not_found"),
    );
    expect(document.body.textContent).toContain("no such file or directory");
  });

  it("lets an administrator authorize the verified firewall plan", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    const firewallStatus = {
      state: "review_required",
      read_only: true,
      mutation_allowed: false,
      table: {
        ownership: "structural_candidate",
        detail:
          "the table matches the M3 structural signature; typed mutations require an explicit plan authorization",
      },
    };
    const plan = {
      result: {
        plan: {
          table: {
            family: "inet",
            name: "nginx_guard",
            ownership_marker: "nginx-guard:owned",
          },
          integration: {
            mode: "managed_base_chain",
            chain: "input",
            hook: "input",
            priority: -10,
          },
          sets: [],
          rules: [],
          eligible_direct_sources: 1,
          ineligible_source_count: 0,
          dry_run: true,
          mutation_allowed: false,
        },
        preflight: firewallStatus,
      },
      plan_fingerprint: "fingerprint-1234567890",
    };
    let planAuthorized = false;
    const fetchMock = vi.fn((input: string) => {
      if (input === "/api/v1/auth/session")
        return Promise.resolve(
          response({
            principal: {
              user_id: "admin",
              username: "admin",
              role: "admin",
              session_id: "session",
            },
          }),
        );
      if (input === "/api/v1/firewall/status")
        return Promise.resolve(response({ firewall: firewallStatus }));
      if (input === "/api/v1/firewall/plan")
        return Promise.resolve(response(plan));
      if (input === "/api/v1/firewall/authorize") {
        planAuthorized = true;
        return Promise.resolve(
          response({ plan_fingerprint: "fingerprint-1234567890" }),
        );
      }
      if (input === "/api/v1/automatic?limit=50") {
        const base = dashboardResponses["/api/v1/automatic?limit=50"] as {
          plan: Record<string, unknown>;
        };
        return Promise.resolve(
          response({ plan: { ...base.plan, plan_authorized: planAuthorized } }),
        );
      }
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(window, "confirm").mockReturnValue(true);

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("admin · admin"),
    );
    window.location.hash = "#/system";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("Authorize firewall plan"),
    );
    expect(document.body.textContent).toContain("not authorized");
    const button = document.querySelector<HTMLButtonElement>(
      "[data-action='authorize-firewall']",
    );
    if (!button) throw new Error("authorize button missing");
    button.click();
    await vi.waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/firewall/authorize",
        expect.objectContaining({ method: "POST" }),
      ),
    );
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain(
        "The current firewall plan is authorized for typed mutations.",
      ),
    );
    expect(
      document.querySelector("[data-action='authorize-firewall']"),
    ).toBeNull();
  });

  it("lets an administrator create the owned nftables foundation when the table is absent", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    const firewallStatus = {
      state: "review_required",
      read_only: true,
      mutation_allowed: false,
      table: { ownership: "absent", detail: "the dedicated table is absent" },
      conflicts: [
        {
          code: "no_eligible_direct_sources",
          severity: "warning",
          detail: "no enabled direct source is eligible",
        },
      ],
    };
    const plan = {
      result: {
        plan: {
          table: {
            family: "inet",
            name: "nginx_guard",
            ownership_marker: "nginx-guard:owned",
          },
          integration: {
            mode: "managed_base_chain",
            chain: "input",
            hook: "input",
            priority: -10,
          },
          sets: [
            {
              name: "blocked_v4",
              address_family: "ipv4",
              default_timeout_ms: 600000,
              maximum_elements: 500,
            },
            {
              name: "blocked_v6",
              address_family: "ipv6",
              default_timeout_ms: 600000,
              maximum_elements: 500,
            },
          ],
          rules: [],
          eligible_direct_sources: 1,
          ineligible_source_count: 0,
          dry_run: true,
          mutation_allowed: false,
        },
        preflight: firewallStatus,
      },
      plan_fingerprint: "fingerprint-1234567890",
    };
    const fetchMock = vi.fn((input: string) => {
      if (input === "/api/v1/auth/session")
        return Promise.resolve(
          response({
            principal: {
              user_id: "admin",
              username: "admin",
              role: "admin",
              session_id: "session",
            },
          }),
        );
      if (input === "/api/v1/firewall/status")
        return Promise.resolve(response({ firewall: firewallStatus }));
      if (input === "/api/v1/firewall/plan")
        return Promise.resolve(response(plan));
      if (input === "/api/v1/firewall/provision")
        return Promise.resolve(new Response(null, { status: 204 }));
      return Promise.resolve(response(dashboardResponses[input]));
    });
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(window, "confirm").mockReturnValue(true);

    await import("./main");
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("admin · admin"),
    );
    window.location.hash = "#/system";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain(
        "Create owned nftables foundation",
      ),
    );
    expect(document.body.textContent).toContain("no_eligible_direct_sources");
    const button = document.querySelector<HTMLButtonElement>(
      "[data-action='provision-firewall']",
    );
    if (!button) throw new Error("provision button missing");
    button.click();
    await vi.waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/firewall/provision",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ plan_fingerprint: "fingerprint-1234567890" }),
        }),
      ),
    );
  });
});
