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
