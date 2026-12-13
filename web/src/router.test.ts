import { describe, expect, it } from "vitest";

import { hrefForRoute, routeFromHash } from "./router";

describe("router", () => {
  it("maps known routes and safely falls back", () => {
    expect(routeFromHash("#/system")).toBe("system");
    expect(routeFromHash("#/blocks")).toBe("blocks");
    expect(routeFromHash("#/allows")).toBe("allows");
    expect(routeFromHash("#/update")).toBe("update");
    expect(routeFromHash("#/not-a-route")).toBe("overview");
    expect(hrefForRoute("overview")).toBe("#/overview");
    expect(hrefForRoute("update")).toBe("#/update");
  });
});
