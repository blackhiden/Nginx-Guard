export type Theme = "light" | "dark";

const storageKey = "nginx-guard-theme";

export function loadTheme(storage: Storage = window.localStorage): Theme {
  const saved = storage.getItem(storageKey);
  return saved === "dark" ? "dark" : "light";
}

export function applyTheme(
  theme: Theme,
  documentRoot: HTMLElement = document.documentElement,
): void {
  documentRoot.dataset.theme = theme;
  documentRoot.style.colorScheme = theme;
}

export function saveTheme(
  theme: Theme,
  storage: Storage = window.localStorage,
): void {
  storage.setItem(storageKey, theme);
}
