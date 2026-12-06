export type Route = "overview" | "decisions" | "system";

const fallbackRoute: Route = "overview";

export function routeFromHash(hash: string): Route {
  const path = hash.replace(/^#\/?/, "").split("?")[0];
  if (path === "decisions" || path === "system") {
    return path;
  }
  return fallbackRoute;
}

export function hrefForRoute(route: Route): string {
  return `#/${route}`;
}
