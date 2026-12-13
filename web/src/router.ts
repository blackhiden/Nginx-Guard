export type Route =
  | "overview"
  | "decisions"
  | "blocks"
  | "allows"
  | "system"
  | "update";

const fallbackRoute: Route = "overview";

export function routeFromHash(hash: string): Route {
  const path = hash.replace(/^#\/?/, "").split("?")[0];
  if (
    path === "decisions" ||
    path === "blocks" ||
    path === "allows" ||
    path === "system" ||
    path === "update"
  ) {
    return path;
  }
  return fallbackRoute;
}

export function hrefForRoute(route: Route): string {
  return `#/${route}`;
}
