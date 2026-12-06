import { describe, expect, it } from "vitest";

import {
  fixtureChecks,
  fixtureDecisions,
  fixturePolicy,
  fixtureSources,
  fixtureStatus,
} from "./fixtures";

describe("M2 fixture preview", () => {
  it("contains only observe-only, bounded recommendation state", () => {
    expect(fixtureStatus.mode).toBe("observe");
    expect(fixtureStatus.enforcement.state).toBe("unavailable");
    expect(fixtureStatus.queue.capacity).toBeGreaterThan(0);
    expect(fixtureSources).toHaveLength(1);
    expect(fixtureSources[0].decisions_total).toBeGreaterThan(0);
    expect(fixturePolicy.mode).toBe("observe");
    expect(fixturePolicy.decision_capacity).toBeGreaterThan(0);
    expect(fixtureDecisions[0].action).toBe("recommend_block");
    expect(fixtureDecisions[0].explanation).toContain("Fixture only");
    expect(
      fixtureChecks.find((check) => check.name === "firewall")?.state,
    ).toBe("not_run");
  });
});
