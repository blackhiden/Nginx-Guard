import { APIError, api } from "./api";
import type {
  AllowEntry,
  Block,
  DaemonStatus,
  DecisionSummary,
  DiagnosticCheck,
  AuditRecord,
  AutomaticPlan,
  PolicyStatus,
  Principal,
  ReconciliationStatus,
  SourceStatus,
} from "./contracts";
import { hrefForRoute, routeFromHash, type Route } from "./router";
import { applyTheme, loadTheme, saveTheme, type Theme } from "./theme";
import "./styles.css";

type SessionState = "checking" | "unauthenticated" | "authenticated" | "error";
type DataState = "idle" | "loading" | "ready" | "empty" | "error";

interface DashboardModel {
  state: DataState;
  status?: DaemonStatus;
  policy?: PolicyStatus;
  sources: SourceStatus[];
  decisions: DecisionSummary[];
  checks: DiagnosticCheck[];
  audit: AuditRecord[];
  automaticPlan?: AutomaticPlan;
  reconciliation?: ReconciliationStatus;
  firewall?: {
    state: string;
    read_only: boolean;
    mutation_allowed: boolean;
    table: { ownership: string; detail: string };
  };
  error?: string;
}

interface OperationsModel {
  blocks: Block[];
  allows: AllowEntry[];
  blocksState: DataState;
  allowsState: DataState;
  error?: string;
  notice?: string;
}

const rootElement = document.querySelector<HTMLDivElement>("#app");
if (!rootElement) {
  throw new Error("WebUI root element is missing.");
}

const appRoot = rootElement;
let currentRoute = routeFromHash(window.location.hash);
let currentTheme: Theme = loadTheme();
let sessionState: SessionState = "checking";
let principal: Principal | undefined;
let sessionError = "";
let dashboard: DashboardModel = emptyDashboard("idle");
let operations: OperationsModel = {
  blocks: [],
  allows: [],
  blocksState: "idle",
  allowsState: "idle",
};
let activeRequest: AbortController | undefined;
let pollTimer: number | undefined;

applyTheme(currentTheme);
render();
void bootstrapSession();

window.addEventListener("hashchange", () => {
  currentRoute = routeFromHash(window.location.hash);
  render();
  if (sessionState === "authenticated") {
    void loadRouteData();
  }
});

async function bootstrapSession(): Promise<void> {
  sessionState = "checking";
  sessionError = "";
  render();
  try {
    const response = await api.session();
    principal = response.principal;
    sessionState = "authenticated";
    startPolling();
    await loadRouteData();
  } catch (error) {
    principal = undefined;
    sessionState =
      error instanceof APIError && error.status === 401
        ? "unauthenticated"
        : "error";
    sessionError = apiMessage(
      error,
      "The WebUI cannot verify the current session.",
    );
    render();
  }
}

async function login(form: HTMLFormElement): Promise<void> {
  const formData = new FormData(form);
  const username = String(formData.get("username") || "");
  const password = String(formData.get("password") || "");
  const errorElement = form.querySelector<HTMLElement>("[data-login-error]");
  const submit = form.querySelector<HTMLButtonElement>("button[type='submit']");
  if (errorElement) errorElement.textContent = "";
  if (submit) {
    submit.disabled = true;
    submit.textContent = "Signing in…";
  }
  try {
    const response = await api.login(username, password);
    principal = response.principal;
    sessionState = "authenticated";
    startPolling();
    await loadRouteData();
  } catch (error) {
    if (errorElement)
      errorElement.textContent = apiMessage(
        error,
        "The sign-in request could not be completed.",
      );
    if (submit) {
      submit.disabled = false;
      submit.textContent = "Sign in";
    }
  }
}

async function logout(): Promise<void> {
  try {
    await api.logout();
  } finally {
    stopPolling();
    principal = undefined;
    sessionState = "unauthenticated";
    dashboard = emptyDashboard("idle");
    operations = {
      blocks: [],
      allows: [],
      blocksState: "idle",
      allowsState: "idle",
    };
    render();
  }
}

async function loadRouteData(): Promise<void> {
  if (currentRoute === "blocks") {
    await loadBlocks();
    return;
  }
  if (currentRoute === "allows") {
    await loadAllows();
    return;
  }
  await loadDashboard();
}

async function loadDashboard(): Promise<void> {
  activeRequest?.abort();
  activeRequest = new AbortController();
  dashboard = emptyDashboard("loading");
  render();
  try {
    const [
      statusResponse,
      sourcesResponse,
      policyResponse,
      decisionsResponse,
      diagnosticsResponse,
      automaticPlanResponse,
      reconciliationResponse,
      firewallResponse,
    ] = await Promise.all([
      api.status(activeRequest.signal),
      api.sources(activeRequest.signal),
      api.policy(activeRequest.signal),
      api.decisions(activeRequest.signal),
      api.diagnostics(activeRequest.signal),
      api.automaticPlan(activeRequest.signal),
      api.reconcile(activeRequest.signal),
      api.firewallStatus(activeRequest.signal),
    ]);
    dashboard = {
      state: sourcesResponse.sources.length === 0 ? "empty" : "ready",
      status: statusResponse.status,
      policy: policyResponse.policy,
      sources: sourcesResponse.sources,
      decisions: decisionsResponse.decisions,
      checks: diagnosticsResponse.diagnostics.checks,
      audit: [],
      automaticPlan: automaticPlanResponse.plan,
      reconciliation: reconciliationResponse.reconciliation,
      firewall: firewallResponse.firewall,
    };
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") return;
    handleDataError(error, "The WebUI could not load daemon data.");
    return;
  }
  try {
    const auditResponse = await api.audit();
    dashboard.audit = auditResponse.records;
  } catch {
    dashboard.audit = [];
  }
  render();
}

async function loadBlocks(): Promise<void> {
  operations = { ...operations, blocksState: "loading", error: undefined };
  render();
  try {
    const response = await api.blocks();
    operations = {
      ...operations,
      blocks: response.blocks,
      blocksState: response.blocks.length === 0 ? "empty" : "ready",
    };
  } catch (error) {
    if (error instanceof APIError && error.status === 401) {
      expireSession();
      render();
      return;
    }
    operations = {
      ...operations,
      blocksState: "error",
      error: apiMessage(error, "The block list could not be loaded."),
    };
  }
  render();
}

async function loadAllows(): Promise<void> {
  operations = { ...operations, allowsState: "loading", error: undefined };
  render();
  try {
    const response = await api.allows();
    operations = {
      ...operations,
      allows: response.allows,
      allowsState: response.allows.length === 0 ? "empty" : "ready",
    };
  } catch (error) {
    if (error instanceof APIError && error.status === 401) {
      expireSession();
      render();
      return;
    }
    operations = {
      ...operations,
      allowsState: "error",
      error: apiMessage(error, "The allowlist could not be loaded."),
    };
  }
  render();
}

async function addBlock(form: HTMLFormElement): Promise<void> {
  const formData = new FormData(form);
  const target = String(formData.get("target") || "");
  const durationMinutes = Number(formData.get("duration") || 0);
  const reason = String(formData.get("reason") || "");
  await performOperation(form, async () => {
    await api.addBlock(target, durationMinutes * 60_000, reason);
    operations.notice =
      "The daemon confirmed the temporary block in its owned firewall set.";
    await loadBlocks();
  });
}

async function removeBlock(target: string): Promise<void> {
  const reason = window.prompt(`Reason for revoking ${target}:`);
  if (!reason) return;
  operations = { ...operations, error: undefined, notice: undefined };
  render();
  try {
    await api.removeBlock(target, reason);
    operations.notice =
      "The daemon confirmed that the address was removed from its owned firewall set.";
    await loadBlocks();
  } catch (error) {
    operations = {
      ...operations,
      error: apiMessage(error, "The block could not be revoked."),
    };
    render();
  }
}

async function addAllow(form: HTMLFormElement): Promise<void> {
  const formData = new FormData(form);
  const target = String(formData.get("target") || "");
  const reason = String(formData.get("reason") || "");
  await performOperation(form, async () => {
    await api.addAllow(target, reason);
    operations.notice =
      "The allowlist exemption is active. It does not create or change a block.";
    await loadAllows();
  });
}

async function removeAllow(target: string): Promise<void> {
  const reason = window.prompt(
    `Reason for removing ${target} from the allowlist:`,
  );
  if (!reason) return;
  operations = { ...operations, error: undefined, notice: undefined };
  render();
  try {
    await api.removeAllow(target, reason);
    operations.notice =
      "The allowlist exemption was removed. No block was created.";
    await loadAllows();
  } catch (error) {
    operations = {
      ...operations,
      error: apiMessage(error, "The allowlist entry could not be removed."),
    };
    render();
  }
}

async function performOperation(
  form: HTMLFormElement,
  operation: () => Promise<void>,
): Promise<void> {
  const errorElement = form.querySelector<HTMLElement>("[data-form-error]");
  const submit = form.querySelector<HTMLButtonElement>("button[type='submit']");
  if (errorElement) errorElement.textContent = "";
  if (submit) submit.disabled = true;
  try {
    await operation();
    form.reset();
  } catch (error) {
    if (errorElement)
      errorElement.textContent = apiMessage(
        error,
        "The operation could not be completed.",
      );
  } finally {
    if (submit) submit.disabled = false;
  }
}

function handleDataError(error: unknown, fallback: string): void {
  if (error instanceof APIError && error.status === 401) {
    expireSession();
    render();
    return;
  }
  dashboard = emptyDashboard("error");
  dashboard.error = apiMessage(error, fallback);
  render();
}

function expireSession(): void {
  stopPolling();
  principal = undefined;
  sessionState = "unauthenticated";
  dashboard = emptyDashboard("idle");
  operations = {
    blocks: [],
    allows: [],
    blocksState: "idle",
    allowsState: "idle",
  };
}

function emptyDashboard(state: DataState): DashboardModel {
  return { state, sources: [], decisions: [], checks: [], audit: [] };
}

function startPolling(): void {
  if (pollTimer !== undefined) return;
  pollTimer = window.setInterval(() => {
    if (sessionState === "authenticated") void loadRouteData();
  }, 30_000);
}

function stopPolling(): void {
  if (pollTimer === undefined) return;
  window.clearInterval(pollTimer);
  pollTimer = undefined;
}

function render(): void {
  if (sessionState !== "authenticated" || !principal) {
    appRoot.innerHTML = loginView();
    bindInteractions();
    return;
  }
  appRoot.innerHTML = `
    <a class="skip-link" href="#workspace">Skip to workspace</a>
    <div class="app-shell">
      <aside class="sidebar" aria-label="Primary navigation">
        <a class="wordmark" href="${hrefForRoute("overview")}" aria-label="nginx-guard overview"><span class="wordmark-mark" aria-hidden="true">NG</span><span>nginx-guard</span></a>
        <nav class="nav-list">
          ${navLink("overview", "Overview")}
          ${navLink("decisions", "Decisions")}
          ${navLink("blocks", "Blocks")}
          ${navLink("allows", "Allowlists")}
          ${navLink("system", "System")}
        </nav>
        <div class="sidebar-note"><span class="mode-label">${escapeHTML(principal.role)} session</span><p>Every operational action is authorized and audited by the daemon.</p></div>
      </aside>
      <div class="workspace-frame">
        <header class="topbar">
          <div><p class="eyebrow">LOCAL CONTROL PLANE</p><p class="topbar-context">${topbarContext()}</p></div>
          <div class="topbar-actions"><span class="connection-state ready">${escapeHTML(principal.username)} · ${escapeHTML(principal.role)}</span><button class="icon-button" type="button" data-action="logout">Sign out</button><button class="icon-button" type="button" data-action="theme" aria-label="Switch to ${currentTheme === "light" ? "dark" : "light"} theme">${currentTheme === "light" ? "Dark workspace" : "Light workspace"}</button></div>
        </header>
        <main class="workspace" id="workspace" tabindex="-1">${routeView()}</main>
      </div>
    </div>
  `;
  bindInteractions();
}

function loginView(): string {
  const title =
    sessionState === "checking"
      ? "Checking local session"
      : sessionState === "error"
        ? "Local control plane unavailable"
        : "Sign in to the local control plane";
  const detail =
    sessionState === "checking"
      ? "Verifying the daemon-backed browser session."
      : sessionState === "error"
        ? sessionError
        : "Use a local nginx-guard account. Browser credentials are verified by the daemon; this process does not open SQLite or nftables.";
  return `
    <main class="login-layout" aria-labelledby="login-title">
      <section class="login-context"><p class="eyebrow">NGINX-GUARD</p><h1 id="login-title">${escapeHTML(title)}</h1><p>${escapeHTML(detail)}</p><dl><div><dt>Control boundary</dt><dd>Unix socket</dd></div><div><dt>Firewall privilege</dt><dd>Daemon only</dd></div><div><dt>Browser transport</dt><dd>HTTP; protect network access</dd></div></dl></section>
      <section class="login-panel">
        ${sessionState === "checking" ? `<div class="state-panel state-loading"><div><p class="eyebrow">CONTACTING DAEMON</p><h2>Checking session</h2><p>Waiting for the local authenticated API.</p></div></div>` : `<form class="login-card" data-form="login"><p class="eyebrow">LOCAL ACCOUNT</p><h2>Operator sign in</h2><p class="form-copy">A successful sign-in creates a server-side session. Passwords are never stored in this browser.</p><label>Username<input name="username" autocomplete="username" required minlength="3" maxlength="64"></label><label>Password<input name="password" type="password" autocomplete="current-password" required minlength="12" maxlength="256"></label><p class="form-error" data-login-error aria-live="polite"></p><button class="primary-button" type="submit">Sign in</button></form>`}
      </section>
    </main>
  `;
}

function routeView(): string {
  switch (currentRoute) {
    case "blocks":
      return blocksView();
    case "allows":
      return allowsView();
    case "decisions":
      return decisionsView();
    case "system":
      return systemView();
    default:
      return overviewView();
  }
}

function navLink(route: Route, label: string): string {
  const active = currentRoute === route;
  return `<a class="nav-link${active ? " is-active" : ""}" href="${hrefForRoute(route)}"${active ? ' aria-current="page"' : ""}>${label}</a>`;
}

function overviewView(): string {
  return `<section class="page-heading" aria-labelledby="overview-title"><div><p class="eyebrow">SERVICE STATE</p><h1 id="overview-title">Observe safely. Intervene deliberately.</h1><p class="lede">The daemon owns policy, durable state, authorization, audit records, and firewall confirmation.</p></div><button class="primary-button" type="button" data-action="refresh">Refresh live state</button></section>${dashboardStateView()}`;
}

function dashboardStateView(): string {
  if (dashboard.state === "loading")
    return panel(
      "Loading daemon state",
      "Checking authenticated local control-plane data.",
      "loading",
    );
  if (dashboard.state === "error")
    return panel(
      "Daemon data is unavailable",
      dashboard.error || "The authenticated API could not return daemon state.",
      "error",
      true,
    );
  if (dashboard.state === "empty")
    return panel(
      "No configured sources",
      "The daemon is reachable but no sources are available to this session. Add a source in YAML, then restart the daemon.",
      "empty",
    );
  const status = dashboard.status;
  if (!status)
    return panel(
      "Daemon state is incomplete",
      "Refresh this view to request the authenticated daemon status again.",
      "error",
      true,
    );
  const feed = status.threat_intelligence;
  const feedSummary = feed
    ? `<section class="content-section threat-intel-summary" aria-labelledby="threat-intel-title"><div class="section-heading"><div><p class="eyebrow">OPTIONAL ENRICHMENT</p><h2 id="threat-intel-title">Threat-intelligence feed</h2></div><span class="status-label state-${escapeHTML(feed.state)}">${escapeHTML(feed.state)}</span></div><p>${escapeHTML(feed.detail)}</p>${feed.enabled ? `<dl class="service-facts"><div><dt>Active indicators</dt><dd>${feed.indicator_count}</dd></div><div><dt>Loaded</dt><dd>${feed.loaded_at ? escapeHTML(formatTimestamp(feed.loaded_at)) : "Not loaded"}</dd></div><div><dt>Authority</dt><dd>Informational only</dd></div></dl>` : ""}</section>`
    : "";
  return `<section class="focus-panel" aria-labelledby="service-summary-title"><div class="focus-copy"><p class="eyebrow">CURRENT OPERATING MODE</p><h2 id="service-summary-title">${escapeHTML(status.mode)}</h2><p>${escapeHTML(status.enforcement.reason)}</p></div><dl class="service-facts"><div><dt>Daemon health</dt><dd>${escapeHTML(status.health.state)}</dd></div><div><dt>Database</dt><dd>${escapeHTML(status.health.database)}</dd></div><div><dt>Ingestion</dt><dd>${escapeHTML(status.health.ingestion)}</dd></div><div><dt>Firewall</dt><dd>${escapeHTML(status.health.firewall)}</dd></div><div><dt>Queue</dt><dd>${status.queue.depth} / ${status.queue.capacity}</dd></div><div><dt>Dropped</dt><dd>${status.queue.dropped}</dd></div></dl></section><section class="content-section" aria-labelledby="sources-title"><div class="section-heading"><div><p class="eyebrow">CONFIGURATION</p><h2 id="sources-title">Configured sources</h2></div><a class="text-link" href="${hrefForRoute("system")}">Review diagnostics</a></div><div class="source-list">${dashboard.sources.map(sourceRow).join("")}</div></section>${feedSummary}${automaticPlanSummary()}${recommendationSummary()}`;
}

function automaticPlanSummary(): string {
  const plan = dashboard.automaticPlan;
  if (!plan) return "";
  const eligible = plan.candidates.filter(
    (candidate) => candidate.eligibility === "eligible",
  ).length;
  return `<section class="content-section" aria-labelledby="automatic-plan-title"><div class="section-heading"><div><p class="eyebrow">AUTOMATIC MITIGATION PREVIEW</p><h2 id="automatic-plan-title">${eligible} candidate${eligible === 1 ? "" : "s"} would pass current gates</h2></div><a class="text-link" href="${hrefForRoute("system")}">Review safety posture</a></div><div class="recommendation-panel"><div><p class="recommendation-detail">Mode <strong>${escapeHTML(plan.mode)}</strong>. Firewall ${escapeHTML(plan.firewall_ready ? "ready" : "not ready")}; plan ${escapeHTML(plan.plan_authorized ? "authorized" : "not authorized")}; reconciliation ${escapeHTML(plan.reconciliation.state)}.</p></div><dl class="policy-facts"><div><dt>Simulated</dt><dd>${plan.candidates.length}</dd></div><div><dt>Eligible</dt><dd>${eligible}</dd></div><div><dt>Skipped</dt><dd>${plan.candidates.length - eligible}</dd></div></dl></div></section>`;
}

function sourceRow(source: SourceStatus): string {
  return `<article class="source-row"><div><h3>${escapeHTML(source.id)}</h3><p>${escapeHTML(source.default_vhost || "No default vhost")}</p></div><dl class="source-meta"><div><dt>Topology</dt><dd>${escapeHTML(source.topology)}</dd></div><div><dt>State</dt><dd>${escapeHTML(source.state)}</dd></div><div><dt>Events</dt><dd>${source.events_total}</dd></div><div><dt>Decisions</dt><dd>${source.decisions_total}</dd></div><div><dt>Recommendations</dt><dd>${source.recommendations_total}</dd></div><div><dt>Invalid</dt><dd>${source.invalid_total}</dd></div></dl></article>`;
}

function recommendationSummary(): string {
  const recommendations = dashboard.decisions.filter(
    (decision) => decision.action === "recommend_block",
  );
  const policy = dashboard.policy;
  return `<section class="content-section recommendation-section" aria-labelledby="recommendation-title"><div class="section-heading"><div><p class="eyebrow">DETECTION SUMMARY</p><h2 id="recommendation-title">Observe-mode recommendations</h2></div><a class="text-link" href="${hrefForRoute("decisions")}">Inspect decisions</a></div><div class="recommendation-panel"><div><p class="recommendation-count">${recommendations.length}</p><p class="recommendation-detail">Recent policy records at or above the recommendation threshold. They do not create automatic blocks.</p></div>${policy ? `<dl class="policy-facts"><div><dt>Policy</dt><dd>${escapeHTML(policy.id)} v${policy.version}</dd></div><div><dt>Window</dt><dd>${formatWindow(policy.window_ms)}</dd></div><div><dt>Scope</dt><dd>${escapeHTML(policy.default_scope)}</dd></div></dl>` : ""}</div></section>`;
}

function decisionsView(): string {
  return `<section class="page-heading compact" aria-labelledby="decisions-title"><div><p class="eyebrow">DECISION EXPLORER</p><h1 id="decisions-title">See why a recommendation appeared.</h1><p class="lede">Recent decisions retain normalized addresses, bounded signal evidence, and explainable scores. They do not retain raw log lines or query strings.</p></div><button class="primary-button" type="button" data-action="refresh">Refresh decisions</button></section>${decisionStateView()}`;
}

function decisionStateView(): string {
  if (dashboard.state === "loading")
    return panel(
      "Loading recent decisions",
      "Requesting the bounded policy decision snapshot.",
      "loading",
    );
  if (dashboard.state === "error")
    return panel(
      "Decision data is unavailable",
      dashboard.error || "Retry the authenticated control-plane request.",
      "error",
      true,
    );
  if (dashboard.decisions.length === 0)
    return panel(
      "No decisions are retained",
      "The daemon has not processed canonical events into the bounded decision buffer yet.",
      "empty",
    );
  return decisionExplorer();
}

function decisionExplorer(): string {
  const policy = dashboard.policy;
  return `${policy ? `<section class="decision-policy-bar"><span>Policy ${escapeHTML(policy.id)} v${policy.version}</span><span>${escapeHTML(policy.default_scope)} scope</span><span>${formatWindow(policy.window_ms)} window</span><span>${policy.vhost_overrides} vhost override${policy.vhost_overrides === 1 ? "" : "s"}</span></section>` : ""}<section class="decision-list" aria-label="Recent decisions">${dashboard.decisions.map(decisionRow).join("")}</section>`;
}

function decisionRow(decision: DecisionSummary): string {
  const signals =
    decision.signals.length === 0
      ? '<p class="signal-empty">No threshold signal contributed to this decision.</p>'
      : `<ul class="signal-list">${decision.signals.map((signal) => `<li><code>${escapeHTML(signal.code)}</code><span>${formatValue(signal.observed)} / ${formatValue(signal.threshold)} in ${formatWindow(signal.window_ms)}, weight ${signal.weight}</span></li>`).join("")}</ul>`;
  const threatMatches = decision.threat_matches ?? [];
  const enrichment =
    threatMatches.length === 0
      ? ""
      : `<section class="decision-enrichment" aria-label="Threat-intelligence matches"><strong>Informational threat-intelligence matches</strong><ul>${threatMatches.map((match) => `<li><code>${escapeHTML(match.indicator)}</code><span>${escapeHTML(match.source)}, expires ${escapeHTML(formatTimestamp(match.expires_at))}</span></li>`).join("")}</ul><p>Feed matches do not change score, action, eligibility, or firewall state.</p></section>`;
  return `<article class="decision-row"><header><div><p class="decision-time">${escapeHTML(formatTimestamp(decision.occurred_at))}</p><h2>${escapeHTML(decision.client_ip)}</h2><p>${escapeHTML(decision.vhost || "No vhost")}, ${escapeHTML(decision.source_id)}</p></div><div class="decision-state"><span class="status-label state-${escapeHTML(decision.action)}">${escapeHTML(decision.action.replace("_", " "))}</span><strong>${decision.score}</strong><span>score</span></div></header><p class="decision-explanation"><code>${escapeHTML(decision.reason_code)}</code> ${escapeHTML(decision.explanation)}</p>${enrichment}${signals}</article>`;
}

function blocksView(): string {
  const canManage = canManageOperations();
  return `<section class="page-heading compact" aria-labelledby="blocks-title"><div><p class="eyebrow">MANUAL MITIGATION</p><h1 id="blocks-title">Temporary blocks with confirmed kernel state.</h1><p class="lede">A block becomes active only after the daemon verifies its typed update in the owned IPv4 or IPv6 timeout set.</p></div><button class="primary-button" type="button" data-action="refresh-blocks">Refresh blocks</button></section>${operationsNotice()}${canManage ? blockForm() : permissionNote("Only operators and administrators can add or revoke temporary blocks.")}${blocksStateView()}`;
}

function blockForm(): string {
  return `<section class="operation-form"><div><p class="eyebrow">ADD TEMPORARY BLOCK</p><h2>Address-level intervention</h2><p>Host addresses and explicit <code>/32</code> or <code>/128</code> forms only. The current owned firewall foundation does not accept broader prefixes.</p></div><form data-form="block"><label>Address or host CIDR<input name="target" placeholder="203.0.113.8 or 2001:db8::8" required></label><label>Duration (minutes)<input name="duration" type="number" min="1" step="1" value="10" required></label><label>Reason<textarea name="reason" maxlength="512" required placeholder="Describe the operator-reviewed reason"></textarea></label><p class="form-error" data-form-error aria-live="polite"></p><button class="primary-button" type="submit">Confirm temporary block</button></form></section>`;
}

function blocksStateView(): string {
  if (operations.blocksState === "loading")
    return panel(
      "Loading manual blocks",
      "Reading durable block state and confirmed enforcement results.",
      "loading",
    );
  if (operations.blocksState === "error")
    return panel(
      "Blocks are unavailable",
      operations.error || "Retry the authenticated block request.",
      "error",
      true,
    );
  if (operations.blocksState === "empty")
    return panel(
      "No manual blocks",
      "No temporary blocks are currently retained. An operator can add a validated address-level block above.",
      "empty",
    );
  return `<section class="operation-list" aria-label="Manual blocks">${operations.blocks.map(blockRow).join("")}</section>`;
}

function blockRow(block: Block): string {
  const action =
    canManageOperations() && block.state === "active"
      ? `<button class="secondary-button" type="button" data-remove-block="${escapeAttribute(block.target)}">Revoke block</button>`
      : "";
  return `<article class="operation-row"><div><div class="operation-row-heading"><code>${escapeHTML(block.target)}</code><span class="status-label state-${escapeHTML(block.state)}">${escapeHTML(block.state)}</span></div><p>${escapeHTML(block.reason)}</p><dl class="operation-meta"><div><dt>Expiry</dt><dd>${block.expires_at ? escapeHTML(formatTimestamp(block.expires_at)) : "Not recorded"}</dd></div><div><dt>Created by</dt><dd>${escapeHTML(block.created_by)}</dd></div><div><dt>Firewall result</dt><dd>${block.sync_error ? escapeHTML(block.sync_error) : "confirmed"}</dd></div></dl></div>${action}</article>`;
}

function allowsView(): string {
  const canManage = canManageOperations();
  return `<section class="page-heading compact" aria-labelledby="allows-title"><div><p class="eyebrow">ADDRESS EXEMPTIONS</p><h1 id="allows-title">Protect known addresses before blocking.</h1><p class="lede">Allowlists are evaluated by the daemon before a manual block is created. Removing an exemption never creates a block.</p></div><button class="primary-button" type="button" data-action="refresh-allows">Refresh allowlists</button></section>${operationsNotice()}${canManage ? allowForm() : permissionNote("Only operators and administrators can manage address exemptions.")}${allowsStateView()}`;
}

function allowForm(): string {
  return `<section class="operation-form"><div><p class="eyebrow">ADD ALLOWLIST ENTRY</p><h2>Persistent exemption</h2><p>Enter a canonical address or CIDR that must be excluded from future manual and automatic mitigation decisions.</p></div><form data-form="allow"><label>Address or CIDR<input name="target" placeholder="2001:db8::/64" required></label><label>Reason<textarea name="reason" maxlength="512" required placeholder="Describe why this range must remain protected"></textarea></label><p class="form-error" data-form-error aria-live="polite"></p><button class="primary-button" type="submit">Add exemption</button></form></section>`;
}

function allowsStateView(): string {
  if (operations.allowsState === "loading")
    return panel(
      "Loading exemptions",
      "Reading current daemon-managed allowlist entries.",
      "loading",
    );
  if (operations.allowsState === "error")
    return panel(
      "Allowlists are unavailable",
      operations.error || "Retry the authenticated allowlist request.",
      "error",
      true,
    );
  if (operations.allowsState === "empty")
    return panel(
      "No allowlist entries",
      "No operator-managed exemptions are configured in durable state.",
      "empty",
    );
  return `<section class="operation-list" aria-label="Allowlist entries">${operations.allows.map(allowRow).join("")}</section>`;
}

function allowRow(entry: AllowEntry): string {
  const action = canManageOperations()
    ? `<button class="secondary-button" type="button" data-remove-allow="${escapeAttribute(entry.target)}">Remove exemption</button>`
    : "";
  return `<article class="operation-row"><div><div class="operation-row-heading"><code>${escapeHTML(entry.target)}</code><span class="status-label state-allow">allowlisted</span></div><p>${escapeHTML(entry.reason)}</p><dl class="operation-meta"><div><dt>Created by</dt><dd>${escapeHTML(entry.created_by)}</dd></div><div><dt>Created</dt><dd>${escapeHTML(formatTimestamp(entry.created_at))}</dd></div></dl></div>${action}</article>`;
}

function systemView(): string {
  return `<section class="page-heading compact" aria-labelledby="system-title"><div><p class="eyebrow">DIAGNOSTICS</p><h1 id="system-title">Current safety posture.</h1><p class="lede">Diagnostics reflect daemon state and firewall preflight without exposing implementation details to the browser.</p></div><button class="primary-button" type="button" data-action="refresh">Refresh diagnostics</button></section>${systemStateView()}`;
}

function systemStateView(): string {
  if (dashboard.state === "loading")
    return panel(
      "Loading diagnostics",
      "Requesting current daemon diagnostic checks.",
      "loading",
    );
  if (dashboard.state === "error")
    return panel(
      "Diagnostics are unavailable",
      dashboard.error || "Retry the authenticated control-plane request.",
      "error",
      true,
    );
  if (dashboard.checks.length === 0)
    return panel(
      "No diagnostic checks returned",
      "The daemon returned no diagnostic records for this session.",
      "empty",
    );
  return `${modeControls()}${firewallPosture()}${automaticRollbackControl()}<section class="diagnostic-list" aria-label="Diagnostic checks">${dashboard.checks.map(diagnosticRow).join("")}</section>${auditPanel()}`;
}

function firewallPosture(): string {
  const firewall = dashboard.firewall;
  const reconciliation = dashboard.reconciliation;
  if (!firewall || !reconciliation) return "";
  return `<section class="content-section" aria-labelledby="firewall-posture-title"><div class="section-heading"><div><p class="eyebrow">FIREWALL POSTURE</p><h2 id="firewall-posture-title">Owned resources and drift</h2></div></div><div class="focus-panel posture-panel"><dl class="service-facts"><div><dt>Inspection</dt><dd>${escapeHTML(firewall.state)}</dd></div><div><dt>Ownership</dt><dd>${escapeHTML(firewall.table.ownership)}</dd></div><div><dt>Reconciliation</dt><dd>${escapeHTML(reconciliation.state)}</dd></div><div><dt>Desired</dt><dd>${reconciliation.desired_elements}</dd></div><div><dt>Observed</dt><dd>${reconciliation.observed_elements}</dd></div><div><dt>Unknown</dt><dd>${reconciliation.unknown_elements}</dd></div></dl><p class="posture-detail">${escapeHTML(reconciliation.detail || firewall.table.detail)}</p></div></section>`;
}

function automaticRollbackControl(): string {
  if (principal?.role !== "admin") return "";
  return `<section class="operation-form"><div><p class="eyebrow">RECOVERY</p><h2>Rollback automatic blocks</h2><p>Remove active automatic blocks through the daemon's typed batch mutator. Unknown or drifted firewall state is refused server-side.</p></div><div><button class="secondary-button" type="button" data-action="rollback-automatic">Review and rollback automatic blocks</button><p class="form-error" data-rollback-error aria-live="polite"></p></div></section>`;
}

function modeControls(): string {
  const canManage = principal?.role === "admin";
  return `<section class="operation-form"><div><p class="eyebrow">OPERATING MODE</p><h2>Automatic mitigation gate</h2><p>Observe and manual modes never create automatic blocks. Enforce requires server-side topology, ownership, and plan authorization checks.</p></div>${canManage ? `<form data-form="mode"><label>Requested mode<select name="mode"><option value="observe">observe</option><option value="manual">manual</option><option value="enforce">enforce</option></select></label><p class="form-error" data-form-error aria-live="polite"></p><button class="primary-button" type="submit">Preview and apply mode</button></form>` : permissionNote("Only administrators can change the operating mode.")}</section>`;
}

function auditPanel(): string {
  if (dashboard.audit.length === 0)
    return panel(
      "No audit records returned",
      "State-changing activity will appear here after the daemon records it.",
      "empty",
    );
  return `<section class="content-section" aria-labelledby="audit-title"><div class="section-heading"><div><p class="eyebrow">AUDIT HISTORY</p><h2 id="audit-title">Recent state changes</h2></div></div><div class="operation-list">${dashboard.audit
    .slice(0, 20)
    .map(
      (record) =>
        `<article class="operation-row"><div><div class="operation-row-heading"><code>${escapeHTML(record.operation)}</code><span class="status-label state-observe">${escapeHTML(record.target_type)}</span></div><p>${escapeHTML(record.reason || "No reason recorded")}</p><dl class="operation-meta"><div><dt>Actor</dt><dd>${escapeHTML(record.actor)}</dd></div><div><dt>Occurred</dt><dd>${escapeHTML(formatTimestamp(record.occurred_at))}</dd></div></dl></div></article>`,
    )
    .join("")}</div></section>`;
}

function diagnosticRow(check: DiagnosticCheck): string {
  return `<article class="diagnostic-row"><div><h2>${escapeHTML(check.name)}</h2><p>${escapeHTML(check.detail)}</p></div><span class="status-label state-${escapeHTML(check.state)}">${escapeHTML(check.state)}</span></article>`;
}

function operationsNotice(): string {
  const messages = [operations.notice, operations.error].filter(Boolean);
  return messages.length === 0
    ? ""
    : `<section class="operation-notice${operations.error ? " is-error" : ""}" aria-live="polite">${escapeHTML(messages.join(" "))}</section>`;
}

function permissionNote(detail: string): string {
  return `<section class="permission-note"><p class="eyebrow">READ-ONLY ROLE</p><p>${escapeHTML(detail)}</p></section>`;
}

function panel(
  title: string,
  detail: string,
  kind: "loading" | "error" | "empty",
  includeRetry = false,
): string {
  return `<section class="state-panel state-${kind}" aria-live="polite"><div><p class="eyebrow">${kind === "loading" ? "CONTACTING DAEMON" : kind === "error" ? "ACTION REQUIRED" : "NO CURRENT DATA"}</p><h2>${escapeHTML(title)}</h2><p>${escapeHTML(detail)}</p></div>${includeRetry ? '<button class="secondary-button" type="button" data-action="refresh">Retry connection</button>' : ""}</section>`;
}

function canManageOperations(): boolean {
  return principal?.role === "admin" || principal?.role === "operator";
}

function topbarContext(): string {
  switch (currentRoute) {
    case "decisions":
      return "Decision explorer";
    case "blocks":
      return "Manual mitigation";
    case "allows":
      return "Address exemptions";
    case "system":
      return "System posture";
    default:
      return "Operational overview";
  }
}

function formatWindow(milliseconds: number): string {
  if (milliseconds % 60_000 === 0) return `${milliseconds / 60_000}m`;
  if (milliseconds % 1000 === 0) return `${milliseconds / 1000}s`;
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

function apiMessage(error: unknown, fallback: string): string {
  if (error instanceof APIError) {
    if (error.status === 403)
      return "This account is not permitted to perform that operation.";
    if (error.status === 401)
      return "Your session is no longer valid. Sign in again.";
    return error.message;
  }
  return fallback;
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
    .querySelector<HTMLButtonElement>("[data-action='logout']")
    ?.addEventListener("click", () => void logout());
  document
    .querySelectorAll<HTMLButtonElement>("[data-action='refresh']")
    .forEach((button) =>
      button.addEventListener("click", () => void loadDashboard()),
    );
  document
    .querySelector<HTMLFormElement>("[data-form='mode']")
    ?.addEventListener("submit", (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (!(form instanceof HTMLFormElement)) return;
      void changeMode(form);
    });
  document
    .querySelector<HTMLButtonElement>("[data-action='refresh-blocks']")
    ?.addEventListener("click", () => void loadBlocks());
  document
    .querySelector<HTMLButtonElement>("[data-action='refresh-allows']")
    ?.addEventListener("click", () => void loadAllows());
  document
    .querySelector<HTMLFormElement>("[data-form='login']")
    ?.addEventListener("submit", (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (form instanceof HTMLFormElement) void login(form);
    });
  document
    .querySelector<HTMLFormElement>("[data-form='block']")
    ?.addEventListener("submit", (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (form instanceof HTMLFormElement) void addBlock(form);
    });
  document
    .querySelector<HTMLFormElement>("[data-form='allow']")
    ?.addEventListener("submit", (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (form instanceof HTMLFormElement) void addAllow(form);
    });
  document
    .querySelectorAll<HTMLButtonElement>("[data-remove-block]")
    .forEach((button) =>
      button.addEventListener(
        "click",
        () => void removeBlock(button.dataset.removeBlock || ""),
      ),
    );
  document
    .querySelectorAll<HTMLButtonElement>("[data-remove-allow]")
    .forEach((button) =>
      button.addEventListener(
        "click",
        () => void removeAllow(button.dataset.removeAllow || ""),
      ),
    );
  document
    .querySelector<HTMLButtonElement>("[data-action='rollback-automatic']")
    ?.addEventListener("click", () => void rollbackAutomatic());
}

async function rollbackAutomatic(): Promise<void> {
  const errorElement = document.querySelector<HTMLElement>(
    "[data-rollback-error]",
  );
  if (errorElement) errorElement.textContent = "";
  if (
    !window.confirm(
      "Rollback every active automatic block after reviewing the recovery path?",
    )
  )
    return;
  try {
    const response = await api.rollbackAutomatic();
    operations.notice = `The daemon revoked ${response.blocks.length} automatic block${response.blocks.length === 1 ? "" : "s"}.`;
    await loadDashboard();
  } catch (error) {
    if (errorElement)
      errorElement.textContent = apiMessage(
        error,
        "Automatic rollback could not be completed.",
      );
  }
}

async function changeMode(form: HTMLFormElement): Promise<void> {
  const mode = String(new FormData(form).get("mode") || "") as
    | "observe"
    | "manual"
    | "enforce";
  const errorElement = form.querySelector<HTMLElement>("[data-form-error]");
  const submit = form.querySelector<HTMLButtonElement>("button[type='submit']");
  if (errorElement) errorElement.textContent = "";
  if (submit) submit.disabled = true;
  try {
    const preview = await api.modePreview(mode);
    if (mode === "enforce" && !preview.preview.safe) {
      throw new APIError(preview.preview.reason, 409, "conflict");
    }
    if (
      mode === "enforce" &&
      !window.confirm(
        "Enable automatic mitigation after reviewing the server safety checks?",
      )
    )
      return;
    await api.setMode(mode);
    await loadDashboard();
  } catch (error) {
    if (errorElement)
      errorElement.textContent = apiMessage(
        error,
        "The operating mode could not be changed.",
      );
  } finally {
    if (submit) submit.disabled = false;
  }
}

function escapeHTML(value: string): string {
  return value.replace(
    /[&<>'"]/g,
    (character) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" })[
        character
      ] ?? character,
  );
}

function escapeAttribute(value: string): string {
  return escapeHTML(value);
}
