import { afterEach, describe, expect, it, vi } from "vitest";

function apiResponse(path: string): Response {
  const responses: Record<string, unknown> = {
    "/api/v1/status": {
      status: {
        mode: "observe",
        health: {
          state: "ready",
          database: "ready",
          ingestion: "running",
          firewall: "not_configured",
        },
        queue: { depth: 0, capacity: 4096, dropped: 0 },
        enforcement: {
          state: "unavailable",
          reason: "M3 permits inspection and dry-run planning only.",
        },
      },
    },
    "/api/v1/sources": { sources: [] },
    "/api/v1/policy": {
      policy: {
        id: "web-abuse-default",
        version: 1,
        mode: "observe",
        default_scope: "host",
        window_ms: 60000,
        vhost_overrides: 0,
        tracked_keys: 0,
        evicted_keys_total: 0,
        dropped_events_total: 0,
        decision_capacity: 512,
      },
    },
    "/api/v1/decisions": { decisions: [] },
    "/api/v1/diagnostics": { diagnostics: { overall: "ready", checks: [] } },
  };
  return new Response(JSON.stringify(responses[path]), { status: 200 });
}

afterEach(() => {
  document.body.innerHTML = "";
  document.documentElement.dataset.theme = "";
  window.location.hash = "";
  window.localStorage.clear();
  vi.restoreAllMocks();
  vi.resetModules();
});

describe("WebUI foundation", () => {
  it("labels fixtures, supports navigation and theme switching, and handles its local API action", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    vi.stubGlobal(
      "fetch",
      vi.fn((input: string) => Promise.resolve(apiResponse(input))),
    );

    await import("./main");

    expect(document.body.textContent).toContain("FIXTURE PREVIEW");
    expect(document.body.textContent).toContain("not live daemon telemetry");

    window.location.hash = "#/system";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(document.body.textContent).toContain("Current safety posture.");

    window.location.hash = "#/decisions";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(document.body.textContent).toContain(
      "See why a recommendation appeared.",
    );

    document.querySelector<HTMLButtonElement>("[data-action='theme']")?.click();
    expect(document.documentElement.dataset.theme).toBe("dark");

    document
      .querySelector<HTMLButtonElement>("[data-action='load-api']")
      ?.click();
    await vi.waitFor(() =>
      expect(document.body.textContent).toContain("No decisions are retained"),
    );
  });

  it("renders the disconnected decision state when the HTTP API cannot be reached", async () => {
    document.body.innerHTML = '<div id="app"></div>';
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("offline")));

    await import("./main");
    window.location.hash = "#/decisions";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    document
      .querySelector<HTMLButtonElement>("[data-action='load-api']")
      ?.click();

    await vi.waitFor(() =>
      expect(document.body.textContent).toContain(
        "Decision data is unavailable",
      ),
    );
  });
});
