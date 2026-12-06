import { describe, expect, it } from "vitest";

import { applyTheme, loadTheme, saveTheme } from "./theme";

describe("theme", () => {
  it("persists and applies a selected theme", () => {
    const storage = window.localStorage;
    storage.clear();
    saveTheme("dark", storage);
    expect(loadTheme(storage)).toBe("dark");

    const root = document.createElement("html");
    applyTheme("dark", root);
    expect(root.dataset.theme).toBe("dark");
  });
});
