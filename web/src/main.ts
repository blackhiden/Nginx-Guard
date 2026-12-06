import { APIError, api } from "./api";
import type {
  DaemonStatus,
  DecisionSummary,
  DiagnosticCheck,
  PolicyStatus,
  SourceStatus,
} from "./contracts";
import {
  fixtureChecks,
  fixtureDecisions,
  fixturePolicy,
  fixtureSources,
  fixtureStatus,
} from "./fixtures";
import { hrefForRoute, routeFromHash, type Route } from "./router";
import { applyTheme, loadTheme, saveTheme, type Theme } from "./theme";
import "./styles.css";

type LoadState = "loading" | "fixture" | "ready" | "disconnected" | "empty";

interface DashboardModel {
  state: LoadState;
  status?: DaemonStatus;
  policy?: PolicyStatus;
  sources: SourceStatus[];
  decisions: DecisionSummary[];
  checks: DiagnosticCheck[];
  error?: string;
}

const rootElement = document.querySelector<HTMLDivElement>("#app");
if (!rootElement) {
  throw new Error("WebUI root element is missing.");
}
const appRoot: HTMLDivElement = rootElement;

let currentRoute = routeFromHash(window.location.hash);
let currentTheme: Theme = loadTheme();
let dashboard: DashboardModel = fixtureDashboard();
let activeRequest: AbortController | undefined;

applyTheme(currentTheme);
render();

window.addEventListener("hashchange", () => {
  currentRoute = routeFromHash(window.location.hash);
  render();
});

async function loadDashboard(): Promise<void> {
  activeRequest?.abort();
  activeRequest = new AbortController();
  dashboard = { state: "loading", sources: [], decisions: [], checks: [] };
  render();

  try {
    const [
      statusResponse,
      sourcesResponse,
      policyResponse,
      decisionsResponse,
      diagnosticsResponse,
    ] = await Promise.all([
      api.status(activeRequest.signal),
      api.sources(activeRequest.signal),
      api.policy(activeRequest.signal),
      api.decisions(activeRequest.signal),
      api.diagnostics(activeRequest.signal),
    ]);
    dashboard = {
      state: sourcesResponse.sources.length === 0 ? "empty" : "ready",
      status: statusResponse.status,
      policy: policyResponse.policy,
      sources: sourcesResponse.sources,
      decisions: decisionsResponse.decisions,
      checks: diagnosticsResponse.diagnostics.checks,
    };
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      return;
    }
    dashboard = {
      state: "disconnected",
      sources: [],
      decisions: [],
      checks: [],
      error:
        error instanceof APIError
          ? error.message
          : "The WebUI could not load foundation data.",
    };
  }
  render();
}

function fixtureDashboard(): DashboardModel {
  return {
    state: "fixture",
    status: fixtureStatus,
    policy: fixturePolicy,
    sources: fixtureSources,
    decisions: fixtureDecisions,
    checks: fixtureChecks,
  };
}

function render(): void {
  appRoot.innerHTML = `
    <a class="skip-link" href="#workspace">Skip to workspace</a>
    <div class="app-shell">
      <aside class="sidebar" aria-label="Primary navigation">
        <a class="wordmark" href="${hrefForRoute("overview")}" aria-label="nginx-guard overview">
          <span class="wordmark-mark" aria-hidden="true">NG</span>
          <span>nginx-guard</span>
        </a>
        <nav class="nav-list">
          ${navLink("overview", "Overview")}
          ${navLink("decisions", "Decisions")}
          ${navLink("system", "System")}
        </nav>
        <div class="sidebar-note">
          <span class="mode-label">M2 observe mode</span>
          <p>Recommendations explain observed behavior. No firewall changes are available.</p>
        </div>
      </aside>
      <div class="workspace-frame">
        <header class="topbar">
          <div>
            <p class="eyebrow">LOCAL CONTROL PLANE</p>
            <p class="topbar-context">${topbarContext()}</p>
          </div>
          <div class="topbar-actions">
            <span class="connection-state ${dashboard.state}" aria-live="polite">${connectionLabel()}</span>
            <button class="icon-button" type="button" data-action="theme" aria-label="Switch to ${currentTheme === "light" ? "dark" : "light"} theme">
              ${currentTheme === "light" ? "Dark workspace" : "Light workspace"}
            </button>
          </div>
        </header>
        <main class="workspace" id="workspace" tabindex="-1">
          ${currentRoute === "overview" ? overviewView() : currentRoute === "decisions" ? decisionsView() : systemView()}
        </main>
      </div>
    </div>
  `;
  bindInteractions();
}

function navLink(route: Route, label: string): string {
  const active = currentRoute === route;
  return `<a class="nav-link${active ? " is-active" : ""}" href="${hrefForRoute(route)}"${active ? ' aria-current="page"' : ""}>${label}</a>`;
}

function overviewView(): string {
  return `
    <section class="page-heading" aria-labelledby="overview-title">
      <div>
        <p class="eyebrow">SERVICE STATE</p>
        <h1 id="overview-title">Observe safely before enforcing.</h1>
        <p class="lede">This foundation validates configuration, preserves durable control-plane state, and keeps firewall mutation unavailable.</p>
      </div>
      <button class="primary-button" type="button" data-action="load-api">Attempt local API</button>
    </section>
    ${dashboardStateView()}
  `;
}

function dashboardStateView(): string {
  switch (dashboard.state) {
    case "loading":
      return panel(
        "Loading daemon state",
        "Checking the local HTTP API for configured sources and daemon readiness.",
        "loading",
      );
    case "fixture":
      return `${fixtureNotice()}${readyDashboard()}`;
    case "disconnected":
      return panel(
        "Daemon API is not connected",
        `${dashboard.error ?? "The WebUI cannot retrieve daemon status."} Start nginx-guardd, then refresh this view.`,
        "error",
        true,
      );
    case "empty":
      return panel(
        "No configured sources",
        "The daemon is reachable but it has no sources to show. Add a source to the YAML configuration and restart the daemon.",
        "empty",
      );
    case "ready":
      return readyDashboard();
  }
}

function fixtureNotice(): string {
  return `
    <section class="fixture-notice" aria-label="Fixture preview notice">
      <div>
        <p class="eyebrow">FIXTURE PREVIEW</p>
        <p>These values illustrate the M1 layout. They are not live daemon telemetry.</p>
      </div>
      <button class="secondary-button" type="button" data-action="load-api">Attempt local API</button>
    </section>
  `;
}

function readyDashboard(): string {
  const status = dashboard.status;
  if (!status) {
    return panel(
      "Daemon state is incomplete",
      "The daemon response did not contain a status payload. Refresh this view to try again.",
      "error",
      true,
    );
  }
  return `
    <section class="focus-panel" aria-labelledby="service-summary-title">
      <div class="focus-copy">
        <p class="eyebrow">CURRENT OPERATING MODE</p>
        <h2 id="service-summary-title">${escapeHTML(status.mode)}</h2>
        <p>${escapeHTML(status.enforcement.reason)}</p>
      </div>
      <dl class="service-facts">
        <div><dt>Daemon health</dt><dd>${escapeHTML(status.health.state)}</dd></div>
        <div><dt>Database</dt><dd>${escapeHTML(status.health.database)}</dd></div>
        <div><dt>Ingestion</dt><dd>${escapeHTML(status.health.ingestion)}</dd></div>
        <div><dt>Queue</dt><dd>${status.queue.depth} / ${status.queue.capacity}</dd></div>
        <div><dt>Dropped</dt><dd>${status.queue.dropped}</dd></div>
      </dl>
    </section>
    <section class="content-section" aria-labelledby="sources-title">
      <div class="section-heading">
        <div>
          <p class="eyebrow">CONFIGURATION</p>
          <h2 id="sources-title">Configured sources</h2>
        </div>
        <a class="text-link" href="${hrefForRoute("system")}">Review diagnostics</a>
      </div>
      <div class="source-list">
        ${dashboard.sources.map(sourceRow).join("")}
      </div>
    </section>
    ${recommendationSummary()}
  `;
}

function sourceRow(source: SourceStatus): string {
  return `
    <article class="source-row">
      <div>
        <h3>${escapeHTML(source.id)}</h3>
        <p>${escapeHTML(source.default_vhost || "No default vhost")}</p>
      </div>
      <dl class="source-meta">
        <div><dt>Topology</dt><dd>${escapeHTML(source.topology)}</dd></div>
        <div><dt>State</dt><dd>${escapeHTML(source.state)}</dd></div>
        <div><dt>Events</dt><dd>${source.events_total}</dd></div>
        <div><dt>Decisions</dt><dd>${source.decisions_total}</dd></div>
        <div><dt>Recommendations</dt><dd>${source.recommendations_total}</dd></div>
        <div><dt>Invalid</dt><dd>${source.invalid_total}</dd></div>
      </dl>
    </article>
  `;
}

function recommendationSummary(): string {
  const recommendations = dashboard.decisions.filter(
    (decision) => decision.action === "recommend_block",
  );
  const policy = dashboard.policy;
  return `
    <section class="content-section recommendation-section" aria-labelledby="recommendation-title">
      <div class="section-heading">
        <div>
          <p class="eyebrow">DETECTION SUMMARY</p>
          <h2 id="recommendation-title">Observe-mode recommendations</h2>
        </div>
        <a class="text-link" href="${hrefForRoute("decisions")}">Inspect decisions</a>
      </div>
      <div class="recommendation-panel">
        <div>
          <p class="recommendation-count">${recommendations.length}</p>
          <p class="recommendation-detail">Recent records at or above the recommendation threshold. They do not create blocks.</p>
        </div>
        ${policy ? `<dl class="policy-facts"><div><dt>Policy</dt><dd>${escapeHTML(policy.id)} v${policy.version}</dd></div><div><dt>Window</dt><dd>${formatWindow(policy.window_ms)}</dd></div><div><dt>Scope</dt><dd>${escapeHTML(policy.default_scope)}</dd></div></dl>` : ""}
      </div>
    </section>
  `;
}

function decisionsView(): string {
  return `
    <section class="page-heading compact" aria-labelledby="decisions-title">
      <div>
        <p class="eyebrow">DECISION EXPLORER</p>
        <h1 id="decisions-title">See why a recommendation appeared.</h1>
        <p class="lede">Recent decisions retain only normalized addresses, vhost context, scores, and bounded signal evidence. They do not retain raw log lines or query strings.</p>
      </div>
      <button class="primary-button" type="button" data-action="load-api">Attempt local API</button>
    </section>
    ${decisionStateView()}
  `;
}

function decisionStateView(): string {
  if (dashboard.state === "loading") {
    return panel(
      "Loading recent decisions",
      "Requesting the bounded policy decision snapshot.",
      "loading",
    );
  }
  if (dashboard.state === "disconnected") {
    return panel(
      "Decision data is unavailable",
      "The WebUI cannot retrieve daemon policy data. Start nginx-guardd, then retry this read-only view.",
      "error",
      true,
    );
  }
  if (dashboard.decisions.length === 0) {
    return panel(
      "No decisions are retained",
      "The daemon has not processed canonical events into the bounded decision buffer yet. Generate traffic or replay a policy from the CLI to inspect results.",
      "empty",
    );
  }
  return `${dashboard.state === "fixture" ? fixtureNotice() : ""}${decisionExplorer()}`;
}

function decisionExplorer(): string {
  const policy = dashboard.policy;
  return `
    ${policy ? `<section class="decision-policy-bar"><span>Policy ${escapeHTML(policy.id)} v${policy.version}</span><span>${escapeHTML(policy.default_scope)} scope</span><span>${formatWindow(policy.window_ms)} window</span><span>${policy.vhost_overrides} vhost override${policy.vhost_overrides === 1 ? "" : "s"}</span></section>` : ""}
    <section class="decision-list" aria-label="Recent decisions">
      ${dashboard.decisions.map(decisionRow).join("")}
    </section>
  `;
}

function decisionRow(decision: DecisionSummary): string {
  const signalRows =
    decision.signals.length === 0
      ? '<p class="signal-empty">No threshold signal contributed to this decision.</p>'
      : `<ul class="signal-list">${decision.signals.map((signal) => `<li><code>${escapeHTML(signal.code)}</code><span>${formatValue(signal.observed)} / ${formatValue(signal.threshold)} in ${formatWindow(signal.window_ms)}, weight ${signal.weight}</span></li>`).join("")}</ul>`;
  return `
    <article class="decision-row">
      <header>
        <div><p class="decision-time">${escapeHTML(formatTimestamp(decision.occurred_at))}</p><h2>${escapeHTML(decision.client_ip)}</h2><p>${escapeHTML(decision.vhost || "No vhost")}, ${escapeHTML(decision.source_id)}</p></div>
        <div class="decision-state"><span class="status-label state-${escapeHTML(decision.action)}">${escapeHTML(decision.action.replace("_", " "))}</span><strong>${decision.score}</strong><span>score</span></div>
      </header>
      <p class="decision-explanation"><code>${escapeHTML(decision.reason_code)}</code> ${escapeHTML(decision.explanation)}</p>
      ${signalRows}
    </article>
  `;
}

function systemView(): string {
  return `
    <section class="page-heading compact" aria-labelledby="system-title">
      <div>
        <p class="eyebrow">DIAGNOSTICS</p>
        <h1 id="system-title">Current safety posture.</h1>
        <p class="lede">Checks are read-only. Firewall inspection and dry-run planning are available through the daemon; browser forwarding remains deferred.</p>
      </div>
      <button class="primary-button" type="button" data-action="load-api">Attempt local API</button>
    </section>
    ${systemStateView()}
  `;
}

function systemStateView(): string {
  if (dashboard.state === "loading") {
    return panel(
      "Loading diagnostics",
      "Requesting the bounded daemon diagnostic checks.",
      "loading",
    );
  }
  if (dashboard.state === "fixture") {
    return `${fixtureNotice()}${diagnosticList()}`;
  }
  if (dashboard.state === "disconnected") {
    return panel(
      "Diagnostics are unavailable",
      "Start nginx-guardd, then run the checks again. The browser cannot access SQLite or nftables directly.",
      "error",
      true,
    );
  }
  if (dashboard.checks.length === 0) {
    return panel(
      "No diagnostic checks returned",
      "The daemon returned no diagnostic records. Refresh the view after checking daemon logs.",
      "empty",
    );
  }
  return diagnosticList();
}

function diagnosticList(): string {
  return `
      <section class="diagnostic-list" aria-label="Diagnostic checks">
        ${dashboard.checks.map(diagnosticRow).join("")}
      </section>
      <section class="foundation-note">
        <p class="eyebrow">MILESTONE BOUNDARY</p>
        <p>Manual blocks, enforcement plans, browser authentication, and API forwarding are not presented as available until their required safety controls are implemented.</p>
      </section>
    `;
}

function diagnosticRow(check: DiagnosticCheck): string {
  return `
    <article class="diagnostic-row">
      <div><h2>${escapeHTML(check.name)}</h2><p>${escapeHTML(check.detail)}</p></div>
      <span class="status-label state-${escapeHTML(check.state)}">${escapeHTML(check.state)}</span>
    </article>
  `;
}

function panel(
  title: string,
  detail: string,
  kind: "loading" | "error" | "empty",
  includeRetry = false,
): string {
  return `
    <section class="state-panel state-${kind}" aria-live="polite">
      <div>
        <p class="eyebrow">${kind === "loading" ? "CONTACTING DAEMON" : kind === "error" ? "CONNECTION REQUIRED" : "CONFIGURATION REQUIRED"}</p>
        <h2>${escapeHTML(title)}</h2>
        <p>${escapeHTML(detail)}</p>
      </div>
      ${includeRetry ? '<button class="secondary-button" type="button" data-action="retry">Retry connection</button>' : ""}
    </section>
  `;
}

function connectionLabel(): string {
  switch (dashboard.state) {
    case "ready":
    case "empty":
      return "daemon connected";
    case "fixture":
      return "fixture preview";
    case "loading":
      return "checking daemon";
    case "disconnected":
      return "daemon unavailable";
  }
}

function topbarContext(): string {
  if (currentRoute === "overview") {
    return "Operational overview";
  }
  if (currentRoute === "decisions") {
    return "Decision explorer";
  }
  return "System posture";
}

function formatWindow(milliseconds: number): string {
  if (milliseconds % 60000 === 0) {
    return `${milliseconds / 60000}m`;
  }
  if (milliseconds % 1000 === 0) {
    return `${milliseconds / 1000}s`;
  }
  return `${milliseconds}ms`;
}

function formatValue(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(2);
}

function formatTimestamp(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toISOString().replace("T", " ").replace(".000Z", "Z");
}

function bindInteractions(): void {
  document
    .querySelector<HTMLButtonElement>("[data-action='theme']")
    ?.addEventListener("click", () => {
      currentTheme = currentTheme === "light" ? "dark" : "light";
      applyTheme(currentTheme);
      saveTheme(currentTheme);
      render();
    });
  document
    .querySelectorAll<HTMLButtonElement>(
      "[data-action='retry'], [data-action='load-api']",
    )
    .forEach((button) => {
      button.addEventListener("click", () => void loadDashboard());
    });
}

function escapeHTML(value: string): string {
  return value.replace(
    /[&<>'"]/g,
    (character) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        "'": "&#39;",
        '"': "&quot;",
      })[character] ?? character,
  );
}
