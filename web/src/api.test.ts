import { afterEach, describe, expect, it, vi } from "vitest";

import { APIError, api } from "./api";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("API client", () => {
  it("returns typed daemon status responses", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ status: { mode: "observe" } }), {
          status: 200,
        }),
      ),
    );

    await expect(api.status()).resolves.toEqual({
      status: { mode: "observe" },
    });
  });

  it("requests bounded event snapshots from the versioned route", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          events: [
            {
              source_id: "nginx-main",
              uri_path: "/safe",
              status: 200,
            },
          ],
        }),
        { status: 200 },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.events()).resolves.toMatchObject({
      events: [{ source_id: "nginx-main", uri_path: "/safe", status: 200 }],
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/events",
      expect.objectContaining({
        method: "GET",
        headers: { Accept: "application/json" },
      }),
    );
  });

  it("requests typed policy and decision contracts", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            policy: { id: "web-abuse-default", mode: "observe" },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            decisions: [
              { action: "observe", reason_code: "observe_threshold_met" },
            ],
          }),
          { status: 200 },
        ),
      );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.policy()).resolves.toMatchObject({
      policy: { id: "web-abuse-default" },
    });
    await expect(api.decisions()).resolves.toMatchObject({
      decisions: [{ action: "observe" }],
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/policy",
      expect.anything(),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/decisions",
      expect.anything(),
    );
  });

  it("requests server-side mode preview and audit records", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            preview: { requested_mode: "enforce", safe: false },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ records: [{ operation: "policy.mode.change" }] }),
          { status: 200 },
        ),
      );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.modePreview("enforce")).resolves.toMatchObject({
      preview: { requested_mode: "enforce", safe: false },
    });
    await expect(api.audit()).resolves.toMatchObject({
      records: [{ operation: "policy.mode.change" }],
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/policy/mode?mode=enforce",
      expect.anything(),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/audit",
      expect.anything(),
    );
  });

  it("returns a stable error when the API is unavailable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("offline")));

    await expect(api.status()).rejects.toEqual(expect.any(APIError));
  });

  it("requests automatic simulation, fresh reconciliation, and rollback contracts", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ plan: { mode: "manual", candidates: [] } }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ reconciliation: { state: "ready" } }), {
          status: 200,
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ blocks: [] }), { status: 200 }),
      );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.automaticPlan()).resolves.toMatchObject({
      plan: { mode: "manual" },
    });
    await expect(api.reconcile()).resolves.toMatchObject({
      reconciliation: { state: "ready" },
    });
    await expect(api.rollbackAutomatic()).resolves.toEqual({ blocks: [] });
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/automatic?limit=50",
      expect.anything(),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/firewall/reconcile",
      expect.anything(),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/v1/automatic/rollback",
      expect.objectContaining({ method: "POST" }),
    );
  });

  it("requests the update lifecycle and forwards a binary bundle for staging", async () => {
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            update: {
              enabled: true,
              state: "staged",
              current_version: "v1.0.0",
              staged_version: "v1.1.0",
              channel: "stable",
              updated_at: "2026-12-13T00:00:00Z",
            },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            availability: {
              status: "available",
              reason: "newer_available",
              current_version: "v1.0.0",
              manifest_version: "v1.1.0",
              channel: "stable",
              checked_at: "2026-12-13T00:00:00Z",
            },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            download: {
              state: "staged",
              version: "v1.1.0",
              manifest_hash: "abc",
              staged_at: "2026-12-13T00:00:00Z",
            },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            apply: {
              state: "applying",
              version: "v1.1.0",
              manifest_hash: "abc",
              issued_at: "2026-12-13T00:00:00Z",
            },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            rollback: {
              state: "applying",
              version: "v1.0.0",
              manifest_hash: "def",
              issued_at: "2026-12-13T00:00:00Z",
            },
          }),
          { status: 200 },
        ),
      );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.updateStatus()).resolves.toMatchObject({
      update: { state: "staged", staged_version: "v1.1.0" },
    });
    await expect(api.checkUpdate()).resolves.toMatchObject({
      availability: { status: "available" },
    });
    const bundle = new Blob(["bundle-bytes"], { type: "application/gzip" });
    await expect(api.downloadUpdate(bundle)).resolves.toMatchObject({
      download: { version: "v1.1.0" },
    });
    await expect(api.applyUpdate()).resolves.toMatchObject({
      apply: { state: "applying" },
    });
    await expect(api.rollbackUpdate()).resolves.toMatchObject({
      rollback: { version: "v1.0.0" },
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/update",
      expect.objectContaining({ method: "GET" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/update/check",
      expect.objectContaining({ method: "POST" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/v1/update/download",
      expect.objectContaining({
        method: "POST",
        body: bundle,
        headers: expect.objectContaining({
          "Content-Type": "application/octet-stream",
          "X-Nginx-Guard-CSRF": "test-csrf",
        }),
      }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      4,
      "/api/v1/update/apply",
      expect.objectContaining({ method: "POST" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      5,
      "/api/v1/update/rollback",
      expect.objectContaining({ method: "POST" }),
    );
  });

  it("requests runtime settings and the service restart route", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            settings: {
              nftables_enabled: false,
              nftables_source: "sqlite",
              ingestion: {
                queue_capacity: 4096,
                max_record_bytes: 65536,
                poll_interval_ms: 250,
                recent_events: 512,
              },
              sources: [],
              restart_required: false,
            },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            settings: {
              nftables_enabled: true,
              nftables_source: "sqlite",
              ingestion: {
                queue_capacity: 256,
                max_record_bytes: 4096,
                poll_interval_ms: 50,
                recent_events: 25,
              },
              sources: [],
              restart_required: true,
            },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ restarting: true }), { status: 200 }),
      );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.settings()).resolves.toMatchObject({
      settings: { nftables_source: "sqlite" },
    });
    await expect(
      api.updateSettings({
        nftables_enabled: true,
        ingestion: {
          queue_capacity: 256,
          max_record_bytes: 4096,
          poll_interval_ms: 50,
          recent_events: 25,
        },
        sources: [],
        ai: {
          enabled: true,
          base_url: "https://api.openai.com/v1",
          model: "gpt-4o-mini",
          api_key: "",
          clear_api_key: false,
          timeout_seconds: 30,
          max_tokens: 512,
          trigger_score: 45,
        },
        policy: {
          scope: "host",
          window_seconds: 60,
          request_rate: { threshold: 180, weight: 30 },
          path_diversity: { threshold: 25, weight: 25 },
          status_ratios: [{ status: 404, threshold: 0.5, weight: 25 }],
          method_bursts: [],
          observe_score: 25,
          recommendation_score: 70,
          require_multiple_signals: true,
          minimum_ban_duration_seconds: 60,
          default_ban_duration_seconds: 600,
          maximum_ban_duration_seconds: 86400,
          cooldown_seconds: 300,
          maximum_active_bans: 500,
        },
      }),
    ).resolves.toMatchObject({ settings: { restart_required: true } });
    await expect(api.restartService()).resolves.toEqual({ restarting: true });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/settings",
      expect.objectContaining({ method: "GET" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/settings",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({
          nftables_enabled: true,
          ingestion: {
            queue_capacity: 256,
            max_record_bytes: 4096,
            poll_interval_ms: 50,
            recent_events: 25,
          },
          sources: [],
          ai: {
            enabled: true,
            base_url: "https://api.openai.com/v1",
            model: "gpt-4o-mini",
            api_key: "",
            clear_api_key: false,
            timeout_seconds: 30,
            max_tokens: 512,
            trigger_score: 45,
          },
          policy: {
            scope: "host",
            window_seconds: 60,
            request_rate: { threshold: 180, weight: 30 },
            path_diversity: { threshold: 25, weight: 25 },
            status_ratios: [{ status: 404, threshold: 0.5, weight: 25 }],
            method_bursts: [],
            observe_score: 25,
            recommendation_score: 70,
            require_multiple_signals: true,
            minimum_ban_duration_seconds: 60,
            default_ban_duration_seconds: 600,
            maximum_ban_duration_seconds: 86400,
            cooldown_seconds: 300,
            maximum_active_bans: 500,
          },
        }),
      }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/v1/system/restart",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ confirm: true }),
      }),
    );
  });

  it("requests the bounded AI connectivity check", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          result: {
            reachable: true,
            model: "gpt-4o-mini",
            latency_ms: 42,
            reply_preview: "ok",
          },
        }),
        { status: 200 },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.testAI()).resolves.toMatchObject({
      result: { reachable: true, model: "gpt-4o-mini" },
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/ai/test",
      expect.objectContaining({ method: "POST" }),
    );
  });

  it("requests the firewall plan, provisions the owned foundation, and starts an automatic update", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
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
              preflight: {
                state: "ready",
                read_only: true,
                mutation_allowed: false,
                table: { ownership: "absent", detail: "absent" },
              },
            },
            plan_fingerprint: "fingerprint",
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ auto: { state: "checking" } }), {
          status: 200,
        }),
      );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.firewallPlan()).resolves.toMatchObject({
      plan_fingerprint: "fingerprint",
    });
    await expect(api.provisionFirewall("fingerprint")).resolves.toBeUndefined();
    await expect(api.autoUpdate()).resolves.toEqual({
      auto: { state: "checking" },
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/firewall/plan",
      expect.objectContaining({ method: "GET" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/firewall/provision",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ plan_fingerprint: "fingerprint" }),
      }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      "/api/v1/update/auto",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ confirm: true }),
      }),
    );
  });

  it("requests a confirmed source build update", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ source: { state: "fetching" } }), {
        status: 200,
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.sourceBuildUpdate()).resolves.toEqual({
      source: { state: "fetching" },
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/update/source",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ confirm: true }),
      }),
    );
  });

  it("authorizes the current firewall plan", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ plan_fingerprint: "fingerprint" }), {
        status: 200,
      }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.authorizeFirewall()).resolves.toEqual({
      plan_fingerprint: "fingerprint",
    });
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/firewall/authorize",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({}),
      }),
    );
  });

  it("sends the CSRF cookie value only on state-changing typed requests", async () => {
    document.cookie = "nginx_guard_csrf=test-csrf; path=/";
    const fetchMock = vi
      .fn()
      .mockResolvedValue(
        new Response(JSON.stringify({ block: {} }), { status: 201 }),
      );
    vi.stubGlobal("fetch", fetchMock);

    await api.addBlock("203.0.113.8", 60000, "incident");
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/blocks",
      expect.objectContaining({
        method: "POST",
        credentials: "same-origin",
        headers: expect.objectContaining({ "X-Nginx-Guard-CSRF": "test-csrf" }),
      }),
    );
  });
});
