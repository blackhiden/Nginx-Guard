import { APIError, api } from "./api";
import type {
  AISettings,
  AllowEntry,
  Block,
  DaemonStatus,
  DecisionSummary,
  DiagnosticCheck,
  AuditRecord,
  AutomaticPlan,
  PolicySettings,
  PolicySignalSettings,
  PolicyStatus,
  PolicyStatusRatioSettings,
  PolicyMethodBurstSettings,
  Principal,
  ReconciliationStatus,
  RuntimeSettings,
  SourceSettings,
  RuntimeSettingsUpdateRequest,
  FirewallPlanResponse,
  SourceStatus,
  UpdateAvailability,
  UpdateStatus,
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
  settings?: RuntimeSettings;
  firewallPlan?: FirewallPlanResponse;
  notice?: string;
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

interface UpdateModel {
  state: DataState;
  status?: UpdateStatus;
  availability?: UpdateAvailability;
  error?: string;
  notice?: string;
  submitting?: boolean;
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
let update: UpdateModel = { state: "idle" };
let activeRequest: AbortController | undefined;
let pollTimer: number | undefined;
const UPDATE_POLL_INTERVAL_MS = 2000;
const UPDATE_POLL_MAX_ATTEMPTS = 150; // 5 minutes at 2s
let updatePollTimer: number | undefined;
let updatePollAttempts = 0;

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
    update = { state: "idle" };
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
  if (currentRoute === "update") {
    await loadUpdate();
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
      settingsResponse,
      firewallPlanResponse,
    ] = await Promise.all([
      api.status(activeRequest.signal),
      api.sources(activeRequest.signal),
      api.policy(activeRequest.signal),
      api.decisions(activeRequest.signal),
      api.diagnostics(activeRequest.signal),
      api.automaticPlan(activeRequest.signal),
      api.reconcile(activeRequest.signal),
      api.firewallStatus(activeRequest.signal),
      api.settings(activeRequest.signal),
      api.firewallPlan(activeRequest.signal),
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
      settings: settingsResponse.settings,
      firewallPlan: firewallPlanResponse,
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

async function loadUpdate(): Promise<void> {
  const hasStatus = Boolean(update.status);
  if (!hasStatus) {
    update = { ...update, state: "loading", error: undefined };
    render();
  }
  try {
    const response = await api.updateStatus();
    update = {
      ...update,
      status: response.update,
      state: "ready",
      error: undefined,
    };
    if (isUpdateInFlight(response.update.state)) {
      startUpdatePolling();
    } else {
      stopUpdatePolling();
    }
  } catch (error) {
    if (error instanceof APIError && error.status === 401) {
      expireSession();
      render();
      return;
    }
    if (isUpdateInFlight(update.status?.state)) {
      // The daemon may be restarting to apply the update. Keep the last
      // known in-flight state and keep polling instead of flashing an error.
      update = {
        ...update,
        notice: "Waiting for the daemon to report the update result…",
      };
      startUpdatePolling();
      render();
      return;
    }
    update = {
      ...update,
      state: "error",
      error: apiMessage(error, "The update status could not be loaded."),
    };
    stopUpdatePolling();
  }
  render();
}

async function checkUpdate(): Promise<void> {
  update = { ...update, error: undefined, notice: undefined };
  render();
  try {
    const response = await api.checkUpdate();
    update = {
      ...update,
      availability: response.availability,
      notice: `Update check completed: ${response.availability.status}.`,
    };
    await loadUpdate();
  } catch (error) {
    update = {
      ...update,
      error: apiMessage(error, "The update check could not be completed."),
    };
    render();
  }
}

async function stageUpdate(form: HTMLFormElement): Promise<void> {
  const input = form.querySelector<HTMLInputElement>("[name='bundle']");
  const file = input?.files?.[0];
  if (!file) {
    update = { ...update, error: "Select a release bundle before staging." };
    render();
    return;
  }
  if (
    !window.confirm(
      `Stage ${file.name} after the daemon verifies its signature and checksums?`,
    )
  )
    return;
  await performUpdateOperation(form, async () => {
    const response = await api.downloadUpdate(file);
    update.notice = `Verified bundle ${response.download.version} is staged.`;
    await loadUpdate();
  });
}

async function applyUpdate(): Promise<void> {
  if (update.submitting) return;
  if (
    !window.confirm(
      "Apply the staged release? The daemon will authorize a privileged helper to restart the services.",
    )
  )
    return;
  update = { ...update, error: undefined, notice: undefined, submitting: true };
  render();
  try {
    const response = await api.applyUpdate();
    update = {
      ...update,
      submitting: false,
      notice: `Apply authorized for ${response.apply.version}. Waiting for the helper to complete; this page refreshes automatically.`,
    };
    await loadUpdate();
  } catch (error) {
    update = {
      ...update,
      submitting: false,
      error: apiMessage(error, "The update could not be applied."),
    };
    render();
  }
}

async function rollbackUpdate(): Promise<void> {
  if (update.submitting) return;
  if (
    !window.confirm(
      "Roll back to the previous installed version? Migrations are forward-only; only binaries are restored.",
    )
  )
    return;
  update = { ...update, error: undefined, notice: undefined, submitting: true };
  render();
  try {
    const response = await api.rollbackUpdate();
    update = {
      ...update,
      submitting: false,
      notice: `Rollback authorized for ${response.rollback.version}. Waiting for the helper to complete; this page refreshes automatically.`,
    };
    await loadUpdate();
  } catch (error) {
    update = {
      ...update,
      submitting: false,
      error: apiMessage(error, "The rollback could not be completed."),
    };
    render();
  }
}

async function autoUpdate(): Promise<void> {
  if (update.submitting) return;
  if (
    !window.confirm(
      "Check for a newer release, download and verify it, and authorize the privileged helper to apply it?",
    )
  )
    return;
  update = { ...update, error: undefined, notice: undefined, submitting: true };
  render();
  try {
    const response = await api.autoUpdate();
    update = {
      ...update,
      submitting: false,
      notice: `Automatic update started (${response.auto.state}). This page refreshes automatically.`,
    };
    await loadUpdate();
  } catch (error) {
    update = {
      ...update,
      submitting: false,
      error: apiMessage(error, "The automatic update could not be started."),
    };
    render();
  }
}

async function sourceBuildUpdate(): Promise<void> {
  if (update.submitting) return;
  if (
    !window.confirm(
      "Fetch the configured branch, build the release locally, and authorize the privileged helper to apply it?",
    )
  )
    return;
  update = { ...update, error: undefined, notice: undefined, submitting: true };
  render();
  try {
    const response = await api.sourceBuildUpdate();
    update = {
      ...update,
      submitting: false,
      notice: `Source build update started (${response.source.state}). This page refreshes automatically.`,
    };
    await loadUpdate();
  } catch (error) {
    update = {
      ...update,
      submitting: false,
      error: apiMessage(error, "The source build update could not be started."),
    };
    render();
  }
}

async function performUpdateOperation(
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
        "The update operation could not be completed.",
      );
  } finally {
    if (submit) submit.disabled = false;
  }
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
  stopUpdatePolling();
  principal = undefined;
  sessionState = "unauthenticated";
  dashboard = emptyDashboard("idle");
  operations = {
    blocks: [],
    allows: [],
    blocksState: "idle",
    allowsState: "idle",
  };
  update = { state: "idle" };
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
  stopUpdatePolling();
}

function isUpdateInFlight(state?: string): boolean {
  return (
    state === "checking" ||
    state === "fetching" ||
    state === "building" ||
    state === "downloading" ||
    state === "applying"
  );
}

function startUpdatePolling(): void {
  if (updatePollTimer !== undefined) return;
  updatePollAttempts = 0;
  updatePollTimer = window.setInterval(() => {
    updatePollAttempts += 1;
    if (updatePollAttempts > UPDATE_POLL_MAX_ATTEMPTS) {
      stopUpdatePolling();
      return;
    }
    void loadUpdate();
  }, UPDATE_POLL_INTERVAL_MS);
}

function stopUpdatePolling(): void {
  if (updatePollTimer === undefined) return;
  window.clearInterval(updatePollTimer);
  updatePollTimer = undefined;
  updatePollAttempts = 0;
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
          ${navLink("update", "Updates")}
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
    case "update":
      return updateView();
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
      "The daemon is reachable but no sources are available to this session. Add a source in System settings, then restart the daemon.",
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
  const lastError = source.last_error_code
    ? `<p class="source-error">Last error: <code>${escapeHTML(source.last_error_code)}</code>${source.last_error_detail ? ` — ${escapeHTML(source.last_error_detail)}` : ""}${source.last_error_at ? ` (${escapeHTML(formatTimestamp(source.last_error_at))})` : ""}</p>`
    : "";
  return `<article class="source-row"><div><h3>${escapeHTML(source.id)}</h3><p>${escapeHTML(source.default_vhost || "No default vhost")}</p>${lastError}</div><dl class="source-meta"><div><dt>Topology</dt><dd>${escapeHTML(source.topology)}</dd></div><div><dt>State</dt><dd>${escapeHTML(source.state)}</dd></div><div><dt>Events</dt><dd>${source.events_total}</dd></div><div><dt>Decisions</dt><dd>${source.decisions_total}</dd></div><div><dt>Recommendations</dt><dd>${source.recommendations_total}</dd></div><div><dt>Invalid</dt><dd>${source.invalid_total}</dd></div></dl></article>`;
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
  return `<article class="decision-row"><header><div><p class="decision-time">${escapeHTML(formatTimestamp(decision.occurred_at))}</p><h2>${escapeHTML(decision.client_ip)}</h2><p>${escapeHTML(decision.vhost || "No vhost")}, ${escapeHTML(decision.source_id)}</p></div><div class="decision-state"><span class="status-label state-${escapeHTML(decision.action)}">${escapeHTML(decision.action.replace("_", " "))}</span><strong>${decision.score}</strong><span>score</span></div></header><p class="decision-explanation"><code>${escapeHTML(decision.reason_code)}</code> ${escapeHTML(decision.explanation)}</p>${enrichment}${decisionAIAdvice(decision)}${signals}</article>`;
}

function decisionAIAdvice(decision: DecisionSummary): string {
  const status = decision.ai_advice_status;
  if (!status) return "";
  if (status === "ready" && decision.ai_advice)
    return `<section class="decision-enrichment" aria-label="AI advisory guidance"><strong>AI advisory guidance</strong><p>${escapeHTML(decision.ai_advice)}</p><p>Advisory only. It does not change policy, mode, bans, or firewall state; an operator decides the next step.</p></section>`;
  if (status === "pending")
    return `<section class="decision-enrichment" aria-label="AI advisory guidance"><strong>AI advisory guidance</strong><p>Generating advisory guidance for this decision. Refresh shortly.</p></section>`;
  if (status === "skipped")
    return `<section class="decision-enrichment" aria-label="AI advisory guidance"><strong>AI advisory guidance</strong><p>Advisory guidance was skipped (${escapeHTML(decision.ai_advice_error_code || "skipped")}).</p></section>`;
  return `<section class="decision-enrichment" aria-label="AI advisory guidance"><strong>AI advisory guidance</strong><p>Advisory guidance failed (${escapeHTML(decision.ai_advice_error_code || "ai_advice_failed")}).</p></section>`;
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
  return `${dashboardNotice()}${modeControls()}${firewallPosture()}${settingsPanel()}${serviceControlPanel()}${automaticRollbackControl()}<section class="diagnostic-list" aria-label="Diagnostic checks">${dashboard.checks.map(diagnosticRow).join("")}</section>${auditPanel()}`;
}

function updateView(): string {
  const canManage = principal?.role === "admin";
  return `<section class="page-heading compact" aria-labelledby="update-title"><div><p class="eyebrow">RELEASE LIFECYCLE</p><h1 id="update-title">Check, stage, apply, and roll back deliberately.</h1><p class="lede">The daemon verifies the signed manifest and every artifact checksum before staging an online update, or builds and verifies a source update when that opt-in mode is enabled. A privileged helper performs the apply and rollback; this process never gains root or firewall capability.</p></div><button class="primary-button" type="button" data-action="refresh-update">Refresh update state</button></section>${updateNotice()}${canManage ? updateControls() : permissionNote("Only administrators can check, stage, apply, or roll back a release. This view is read-only for your role.")}${updateStateView()}`;
}

function updateNotice(): string {
  const messages = [update.notice, update.error].filter(Boolean);
  return messages.length === 0
    ? ""
    : `<section class="operation-notice${update.error ? " is-error" : ""}" aria-live="polite">${escapeHTML(messages.join(" "))}</section>`;
}

function updateControls(): string {
  const status = update.status;
  const inFlight =
    isUpdateInFlight(status?.state) || Boolean(update.submitting);
  const staged = status?.state === "staged" && Boolean(status.staged_version);
  const applied = status?.state === "applied";
  const onlineAvailable = status?.online_available !== false;
  const sourceAvailable = status?.source_build_available === true;
  const autoDisabled = inFlight || !onlineAvailable ? " disabled" : "";
  const sourceDisabled = inFlight || !sourceAvailable ? " disabled" : "";
  const checkDisabled = inFlight || !onlineAvailable ? " disabled" : "";
  const stageDisabled = inFlight || !onlineAvailable ? " disabled" : "";
  const applyDisabled = staged && !inFlight ? "" : " disabled";
  const rollbackDisabled = applied && !inFlight ? "" : " disabled";
  const onlineNote = onlineAvailable
    ? "Download the signed release bundle, verify it, stage it, and authorize the privileged helper to apply it."
    : "Online update is not configured. Set update.manifest_url and update.public_key to enable it.";
  const sourceNote = sourceAvailable
    ? "Fetch the configured branch, build the release locally, stage it, and authorize the privileged helper to apply it."
    : "Fetch and build is disabled. Enable update.source_build in the daemon configuration.";
  return `<section class="operation-form"><div><p class="eyebrow">ADMIN CONTROLS</p><h2>Authorized release actions</h2><p>Choose an update method. Both methods are authorized and audited by the daemon. The privileged helper performs the install and restart; this process never gains root or firewall capability.</p></div><div class="update-controls"><div class="update-option-grid"><article class="update-option"><p class="eyebrow">ONLINE UPDATE</p><h3>Download and install the signed bundle</h3><p>${onlineNote}</p><div class="update-action-row"><button class="primary-button" type="button" data-action="auto-update"${autoDisabled}>Update now</button><button class="secondary-button" type="button" data-action="check-update"${checkDisabled}>Check for updates</button></div></article><article class="update-option"><p class="eyebrow">FETCH AND BUILD</p><h3>Build from the configured branch</h3><p>${sourceNote}</p><div class="update-action-row"><button class="primary-button" type="button" data-action="source-build-update"${sourceDisabled}>Fetch &amp; build</button></div></article></div><form data-form="stage-update"><label>Manual bundle staging (optional)<input name="bundle" type="file" accept=".tar.gz,.tgz,application/gzip,application/octet-stream" required${stageDisabled}></label><p class="form-error" data-form-error aria-live="polite"></p><button class="secondary-button" type="submit"${stageDisabled}>Verify and stage bundle</button></form><div class="update-action-row"><button class="primary-button" type="button" data-action="apply-update"${applyDisabled}>Apply staged release</button><button class="secondary-button" type="button" data-action="rollback-update"${rollbackDisabled}>Roll back installed release</button></div><p class="form-error" data-update-error aria-live="polite"></p></div></section>`;
}

function updateProgressView(status: UpdateStatus): string {
  const progress = status.progress;
  if (!progress) return "";
  const percent = Math.max(0, Math.min(100, Math.round(progress.percent)));
  const stage = progress.stage || status.state;
  const message = progress.message || "";
  return `<section class="update-progress" role="status" aria-live="polite" aria-label="Update progress"><div class="update-progress-heading"><span class="eyebrow">UPDATE PROGRESS</span><span class="update-progress-percent">${percent}%</span></div><div class="update-progress-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${percent}" aria-valuetext="${escapeAttribute(stage)}"><div class="update-progress-fill" style="width: ${percent}%"></div></div><p class="update-progress-detail"><strong>${escapeHTML(stage)}</strong>${message ? ` — ${escapeHTML(message)}` : ""}</p></section>`;
}

function updateStateBanner(status: UpdateStatus): string {
  const state = status.state;
  let title = "";
  let detail = "";
  let kind = "pending";
  switch (state) {
    case "checking":
      title = "Checking for updates";
      detail =
        "The daemon is checking the configured manifest source. This page refreshes automatically.";
      kind = "pending";
      break;
    case "fetching":
      title = "Fetching the configured branch";
      detail =
        "The daemon is fetching the configured repository and branch. This page refreshes automatically.";
      kind = "pending";
      break;
    case "building":
      title = "Building the release";
      detail =
        "The daemon is building the binaries and WebUI assets, then staging the verified result.";
      kind = "pending";
      break;
    case "downloading":
      title = "Downloading and verifying the bundle";
      detail =
        "The daemon is verifying the signed manifest and every artifact checksum before staging.";
      kind = "pending";
      break;
    case "staged":
      title = "Update staged and ready to apply";
      detail =
        "A verified bundle is staged. Apply it when you are ready; the daemon will authorize a privileged helper.";
      kind = "ready";
      break;
    case "applying":
      title = "Applying the update";
      detail =
        "The privileged helper is applying the update. The daemon will restart; this page refreshes automatically.";
      kind = "pending";
      break;
    case "applied":
      title = "Update applied";
      detail = "The new version is running and ready.";
      kind = "ready";
      break;
    case "failed":
      title = "Update failed";
      detail = `The apply failed${status.last_error_code ? ` (${status.last_error_code})` : ""}. The previous version (${status.current_version || "unknown"}) was restored. See the durable history below for the rollback result.`;
      kind = "fail";
      break;
    case "rolled_back":
      title = "Update rolled back";
      detail =
        "The previous version was restored. See the durable history below for the rollback result.";
      kind = "revoked";
      break;
    default:
      return "";
  }
  return `<section class="update-banner update-banner-${kind}" role="status" aria-live="polite"><div><p class="eyebrow">UPDATE ${escapeHTML(state.toUpperCase())}</p><h2>${escapeHTML(title)}</h2><p>${escapeHTML(detail)}</p></div></section>`;
}

function updateStateView(): string {
  if (update.state === "loading")
    return panel(
      "Loading update state",
      "Reading the durable update lifecycle from the daemon.",
      "loading",
    );
  if (update.state === "error")
    return panel(
      "Update state is unavailable",
      update.error || "Retry the authenticated update request.",
      "error",
      true,
    );
  const status = update.status;
  if (!status)
    return panel(
      "No update state returned",
      "The daemon returned no update lifecycle record for this session.",
      "empty",
    );
  const availability = update.availability;
  const availabilityView = availability
    ? `<section class="content-section" aria-labelledby="update-availability-title"><div class="section-heading"><div><p class="eyebrow">LAST CHECK RESULT</p><h2 id="update-availability-title">${escapeHTML(availability.status)}</h2></div><span class="status-label ${updateStateClass(availability.status)}">${escapeHTML(availability.reason)}</span></div><dl class="service-facts"><div><dt>Current version</dt><dd>${escapeHTML(availability.current_version)}</dd></div><div><dt>Available version</dt><dd>${escapeHTML(availability.manifest_version || "None")}</dd></div><div><dt>Channel</dt><dd>${escapeHTML(availability.channel)}</dd></div><div><dt>Pinned version</dt><dd>${escapeHTML(availability.pinned_version || "Not pinned")}</dd></div><div><dt>Checked</dt><dd>${escapeHTML(formatTimestamp(availability.checked_at))}</dd></div></dl><p class="posture-detail">${escapeHTML(availability.detail || "No additional detail was returned.")}</p></section>`
    : "";
  const errorRow = status.last_error_code
    ? `<div><dt>Last error</dt><dd><code class="error-code">${escapeHTML(status.last_error_code)}</code>${status.last_error ? `<span class="error-detail">${escapeHTML(status.last_error)}</span>` : ""}</dd></div>`
    : `<div><dt>Last error</dt><dd>No error recorded</dd></div>`;
  return `${updateProgressView(status)}${updateStateBanner(status)}<section class="focus-panel" aria-labelledby="update-summary-title"><div class="focus-copy"><p class="eyebrow">CURRENT UPDATE STATE</p><h2 id="update-summary-title">${escapeHTML(status.state)}</h2><p>${status.enabled ? "The opt-in update feature is enabled." : "The opt-in update feature is disabled. Enable it in the daemon configuration before checking for releases."}</p></div><dl class="service-facts"><div><dt>Current version</dt><dd>${escapeHTML(status.current_version || "Unknown")}</dd></div><div><dt>Staged version</dt><dd>${escapeHTML(status.staged_version || "None")}</dd></div><div><dt>Channel</dt><dd>${escapeHTML(status.channel || "Unknown")}</dd></div><div><dt>Last check</dt><dd>${status.last_check_at ? escapeHTML(formatTimestamp(status.last_check_at)) : "Never"}</dd></div>${errorRow}<div><dt>Updated</dt><dd>${escapeHTML(formatTimestamp(status.updated_at))}</dd></div></dl></section>${availabilityView}${updateHistoryView(status)}`;
}

function updateHistoryView(status: UpdateStatus): string {
  const history = status.history ?? [];
  if (history.length === 0)
    return panel(
      "No update history",
      "The daemon has not recorded an update lifecycle event yet.",
      "empty",
    );
  return `<section class="content-section" aria-labelledby="update-history-title"><div class="section-heading"><div><p class="eyebrow">DURABLE HISTORY</p><h2 id="update-history-title">Recent update lifecycle</h2></div></div><div class="operation-list">${history
    .slice(0, 20)
    .map(
      (record) =>
        `<article class="operation-row"><div><div class="operation-row-heading"><code>${escapeHTML(record.from_version || "unknown")} → ${escapeHTML(record.to_version || "unknown")}</code><span class="status-label ${updateStateClass(record.state)}">${escapeHTML(record.state)}</span></div><p>${escapeHTML(record.detail || "No detail recorded")}</p><dl class="operation-meta"><div><dt>Actor</dt><dd>${escapeHTML(record.actor)}</dd></div><div><dt>Occurred</dt><dd>${escapeHTML(formatTimestamp(record.occurred_at))}</dd></div></dl></div></article>`,
    )
    .join("")}</div></section>`;
}

function updateStateClass(state: string): string {
  switch (state) {
    case "applied":
    case "staged":
    case "available":
      return "state-ready";
    case "checking":
    case "fetching":
    case "building":
    case "downloading":
    case "applying":
      return "state-pending";
    case "failed":
      return "state-fail";
    case "rolled_back":
      return "state-revoked";
    default:
      return "state-allow";
  }
}

function dashboardNotice(): string {
  if (!dashboard.notice) return "";
  return `<section class="operation-notice" aria-live="polite">${escapeHTML(dashboard.notice)}</section>`;
}

function settingsPanel(): string {
  const settings = dashboard.settings;
  if (!settings) return "";
  const description = `<div><p class="eyebrow">CONFIGURATION</p><h2>Ingestion and firewall settings</h2><p>Changes are validated by the daemon, saved to the complete configuration stored in SQLite, and audited. Restart the daemon to apply them.</p></div>`;
  if (principal?.role !== "admin") {
    return `<section class="operation-form">${description}<div class="settings-readonly">${settingsSummary(settings)}</div></section>`;
  }
  return `<section class="operation-form">${description}${settingsForm(settings)}</section>`;
}

function aiSettings(settings: RuntimeSettings): AISettings {
  const ai: AISettings | undefined = settings.ai;
  return (
    ai ?? {
      enabled: false,
      base_url: "",
      model: "",
      api_key_set: false,
      timeout_seconds: 30,
      max_tokens: 512,
      trigger_score: 70,
    }
  );
}

function policySettings(settings: RuntimeSettings): PolicySettings {
  const policy: PolicySettings | undefined = settings.policy;
  return (
    policy ?? {
      id: "m2-observe-default",
      version: 1,
      source: "builtin",
      scope: "host",
      window_seconds: 60,
      request_rate: { threshold: 180, weight: 30 },
      path_diversity: { threshold: 25, weight: 25 },
      status_ratios: [
        { status: 401, threshold: 0.5, weight: 25 },
        { status: 403, threshold: 0.5, weight: 25 },
        { status: 404, threshold: 0.5, weight: 25 },
        { status: 429, threshold: 0.25, weight: 10 },
      ],
      method_bursts: [],
      observe_score: 25,
      recommendation_score: 70,
      require_multiple_signals: true,
      vhost_overrides: 0,
      minimum_ban_duration_seconds: 60,
      default_ban_duration_seconds: 600,
      maximum_ban_duration_seconds: 86400,
      cooldown_seconds: 300,
      maximum_active_bans: 50000,
    }
  );
}

function settingsSummary(settings: RuntimeSettings): string {
  const ai = aiSettings(settings);
  const policy = policySettings(settings);
  return `<dl class="service-facts"><div><dt>nftables.enabled</dt><dd>${settings.nftables_enabled ? "true" : "false"} (${escapeHTML(settings.nftables_source)})</dd></div><div><dt>Queue capacity</dt><dd>${settings.ingestion.queue_capacity}</dd></div><div><dt>Max record bytes</dt><dd>${settings.ingestion.max_record_bytes}</dd></div><div><dt>Poll interval</dt><dd>${settings.ingestion.poll_interval_ms} ms</dd></div><div><dt>Recent events</dt><dd>${settings.ingestion.recent_events}</dd></div><div><dt>Sources</dt><dd>${settings.sources.length}</dd></div><div><dt>AI integration</dt><dd>${ai.enabled ? "enabled" : "disabled"}</dd></div><div><dt>AI endpoint</dt><dd>${escapeHTML(ai.base_url || "Not configured")}</dd></div><div><dt>AI model</dt><dd>${escapeHTML(ai.model || "Not configured")}</dd></div><div><dt>AI API key</dt><dd>${ai.api_key_set ? "stored" : "not set"}</dd></div><div><dt>AI trigger score</dt><dd>${ai.trigger_score}</dd></div><div><dt>Detection policy</dt><dd>${escapeHTML(policy.id)} v${policy.version} (${escapeHTML(policy.source)})</dd></div><div><dt>Policy window</dt><dd>${policy.window_seconds} s (${escapeHTML(policy.scope)})</dd></div><div><dt>Decision scores</dt><dd>observe ${policy.observe_score} / recommend ${policy.recommendation_score}</dd></div><div><dt>Ban bounds</dt><dd>${policy.minimum_ban_duration_seconds}s / ${policy.default_ban_duration_seconds}s / ${policy.maximum_ban_duration_seconds}s</dd></div><div><dt>Cooldown</dt><dd>${policy.cooldown_seconds} s</dd></div><div><dt>Maximum active bans</dt><dd>${policy.maximum_active_bans}</dd></div></dl>`;
}

function aiSettingsFieldset(settings: RuntimeSettings): string {
  const ai = aiSettings(settings);
  const keyPlaceholder = ai.api_key_set
    ? "Stored. Enter a new key to replace it."
    : "Enter the API key for the endpoint";
  return `<fieldset class="settings-group"><legend>AI (OpenAI-compatible)</legend><p class="settings-hint">Point the daemon at any OpenAI-compatible chat completions endpoint. Enter the API root including the version prefix, for example <code>https://api.openai.com/v1</code>; the daemon calls <code>/chat/completions</code> on it. A full <code>/chat/completions</code> URL is also accepted. HTTP is accepted only for a loopback host. The API key is stored write-only and is never returned to the browser.</p><label class="checkbox-label"><input type="checkbox" name="ai_enabled"${ai.enabled ? " checked" : ""}> Enable the AI integration</label><div class="settings-grid"><label>Base URL<input name="ai_base_url" type="url" maxlength="512" value="${escapeAttribute(ai.base_url)}" placeholder="https://api.openai.com/v1"></label><label>Model<input name="ai_model" maxlength="128" value="${escapeAttribute(ai.model)}" placeholder="gpt-4o-mini"></label><label>API key<input name="ai_api_key" type="password" maxlength="4096" autocomplete="new-password" placeholder="${escapeAttribute(keyPlaceholder)}"></label><label>Timeout (s)<input name="ai_timeout_seconds" type="number" min="1" max="120" value="${ai.timeout_seconds}" required></label><label>Max tokens<input name="ai_max_tokens" type="number" min="1" max="8192" value="${ai.max_tokens}" required></label><label>AI trigger score<input name="ai_trigger_score" type="number" min="1" max="1000" value="${ai.trigger_score}" required></label></div><p class="settings-hint">AI advisory guidance is requested for decisions whose weighted score reaches the AI trigger score (default 70). Advice is informational only and never changes policy, mode, bans, or firewall state.</p><label class="checkbox-label"><input type="checkbox" name="ai_clear_api_key"> Clear the stored API key</label><div class="update-action-row"><button class="secondary-button" type="button" data-action="test-ai">Test saved AI connection</button></div><p class="settings-hint" data-ai-test-result aria-live="polite"></p></fieldset>`;
}

function policyMethodRow(burst: PolicyMethodBurstSettings): string {
  return `<div class="source-edit-row" data-policy-method-row><label>HTTP method<input name="policy_method_name" value="${escapeAttribute(burst.method)}" maxlength="16" placeholder="POST"></label><label>Threshold<input name="policy_method_threshold" type="number" min="0" max="1000000" value="${burst.threshold}"></label><label>Weight<input name="policy_method_weight" type="number" min="0" max="100" value="${burst.weight}"></label><button class="secondary-button" type="button" data-action="remove-policy-method">Remove</button></div>`;
}

function policySettingsFieldset(settings: RuntimeSettings): string {
  const policy = policySettings(settings);
  const requestRate = policy.request_rate ?? { threshold: 0, weight: 0 };
  const pathDiversity = policy.path_diversity ?? { threshold: 0, weight: 0 };
  const connectionBurst = policy.connection_burst ?? { threshold: 0, weight: 0 };
  const ratioFor = (status: number): PolicyStatusRatioSettings =>
    policy.status_ratios.find((ratio) => ratio.status === status) ?? {
      status,
      threshold: 0,
      weight: 0,
    };
  const ratioRows = [401, 403, 404, 429]
    .map((status) => {
      const ratio = ratioFor(status);
      return `<label>${status} threshold<input name="policy_status_${status}_threshold" type="number" min="0" max="1" step="0.05" value="${ratio.threshold}"></label><label>${status} weight<input name="policy_status_${status}_weight" type="number" min="0" max="100" value="${ratio.weight}"></label>`;
    })
    .join("");
  const methodRows = policy.method_bursts.map(policyMethodRow).join("");
  return `<fieldset class="settings-group"><legend>Detection policy</legend><p class="settings-hint">The daemon validates these values against the policy schema, stores the document in SQLite, and increments the policy version when rules change. A count signal with threshold 0 and weight 0 is disabled. Changes apply after the daemon restarts.</p><div class="settings-grid"><label>Policy ID<input value="${escapeAttribute(policy.id)}" disabled></label><label>Version<input value="${policy.version}" disabled></label><label>Source<input value="${escapeAttribute(policy.source)}" disabled></label><label>Scope<select name="policy_scope"><option value="host"${policy.scope === "host" ? " selected" : ""}>host</option><option value="vhost"${policy.scope === "vhost" ? " selected" : ""}>vhost</option></select></label><label>Window (s)<input name="policy_window_seconds" type="number" min="1" max="3600" value="${policy.window_seconds}" required></label><label>Request rate threshold<input name="policy_request_rate_threshold" type="number" min="0" max="1000000" value="${requestRate.threshold}"></label><label>Request rate weight<input name="policy_request_rate_weight" type="number" min="0" max="100" value="${requestRate.weight}"></label><label>Path diversity threshold<input name="policy_path_diversity_threshold" type="number" min="0" max="1000000" value="${pathDiversity.threshold}"></label><label>Path diversity weight<input name="policy_path_diversity_weight" type="number" min="0" max="100" value="${pathDiversity.weight}"></label><label>Connection burst threshold<input name="policy_connection_burst_threshold" type="number" min="0" max="1000000" value="${connectionBurst.threshold}"></label><label>Connection burst weight<input name="policy_connection_burst_weight" type="number" min="0" max="100" value="${connectionBurst.weight}"></label></div><h3>Status ratios</h3><div class="settings-grid">${ratioRows}</div><h3>Method bursts</h3><div class="source-edit-list" data-policy-method-list>${methodRows}</div><button class="secondary-button" type="button" data-action="add-policy-method">Add method burst</button>
<template data-policy-method-template>${policyMethodRow({ method: "", threshold: 0, weight: 0 })}</template><h3>Decision thresholds</h3><div class="settings-grid"><label>Observe score<input name="policy_observe_score" type="number" min="1" max="1000" value="${policy.observe_score}" required></label><label>Recommendation score<input name="policy_recommendation_score" type="number" min="1" max="1000" value="${policy.recommendation_score}" required></label><label class="checkbox-label"><input type="checkbox" name="policy_require_multiple_signals"${policy.require_multiple_signals ? " checked" : ""}> Require multiple signals</label></div><h3>Mitigation bounds</h3><div class="settings-grid"><label>Minimum ban (s)<input name="policy_minimum_ban_duration_seconds" type="number" min="1" max="2592000" value="${policy.minimum_ban_duration_seconds}" required></label><label>Default ban (s)<input name="policy_default_ban_duration_seconds" type="number" min="1" max="2592000" value="${policy.default_ban_duration_seconds}" required></label><label>Maximum ban (s)<input name="policy_maximum_ban_duration_seconds" type="number" min="1" max="2592000" value="${policy.maximum_ban_duration_seconds}" required></label><label>Cooldown (s)<input name="policy_cooldown_seconds" type="number" min="0" max="86400" value="${policy.cooldown_seconds}" required></label><label>Maximum active bans<input name="policy_maximum_active_bans" type="number" min="1" max="100000" value="${policy.maximum_active_bans}" required></label></div></fieldset>`;
}

function settingsForm(settings: RuntimeSettings): string {
  const ingestion = settings.ingestion;
  return `<form data-form="settings"><fieldset class="settings-group"><legend>Firewall</legend><label class="checkbox-label"><input type="checkbox" name="nftables_enabled"${settings.nftables_enabled ? " checked" : ""}> Enable nftables inspection and planning</label><p class="settings-hint">Enabling nftables lets the daemon inspect and plan its owned table. Enforcement still requires an explicit operating-mode transition and plan authorization.</p></fieldset><fieldset class="settings-group"><legend>Ingestion</legend><div class="settings-grid"><label>Queue capacity<input name="queue_capacity" type="number" min="1" max="65536" value="${ingestion.queue_capacity}" required></label><label>Max record bytes<input name="max_record_bytes" type="number" min="1024" max="1048576" value="${ingestion.max_record_bytes}" required></label><label>Poll interval (ms)<input name="poll_interval_ms" type="number" min="10" max="10000" value="${ingestion.poll_interval_ms}" required></label><label>Recent events<input name="recent_events" type="number" min="1" max="5000" value="${ingestion.recent_events}" required></label></div></fieldset><fieldset class="settings-group"><legend>Sources</legend><div class="source-edit-list" data-source-list>${settings.sources.map(sourceEditRow).join("")}</div><button class="secondary-button" type="button" data-action="add-source">Add source</button><template data-source-template>${sourceEditRow({ id: "", path: "", enabled: true, topology: "observe_only", default_vhost: "" })}</template></fieldset>${policySettingsFieldset(settings)}${aiSettingsFieldset(settings)}<p class="form-error" data-form-error aria-live="polite"></p><button class="primary-button" type="submit">Save configuration</button></form>`;
}

function sourceEditRow(source: SourceSettings): string {
  const topology = source.topology;
  return `<div class="source-edit-row" data-source-row><label>Source ID<input name="source_id" value="${escapeAttribute(source.id)}" maxlength="64" required></label><label>Log path<input name="source_path" value="${escapeAttribute(source.path)}" required></label><label>Topology<select name="source_topology"><option value="direct"${topology === "direct" ? " selected" : ""}>direct</option><option value="proxied"${topology === "proxied" ? " selected" : ""}>proxied</option><option value="observe_only"${topology === "observe_only" ? " selected" : ""}>observe_only</option></select></label><label>Default vhost<input name="source_vhost" value="${escapeAttribute(source.default_vhost || "")}" maxlength="253"></label><label class="checkbox-label"><input type="checkbox" name="source_enabled"${source.enabled ? " checked" : ""}> Enabled</label><button class="secondary-button" type="button" data-action="remove-source">Remove</button></div>`;
}

function serviceControlPanel(): string {
  const canManage = principal?.role === "admin";
  const description = `<div><p class="eyebrow">SERVICE CONTROL</p><h2>Restart nginx-guardd</h2><p>Restart the daemon service after saving configuration changes. The daemon exits cleanly and systemd starts it again; this page reconnects automatically.</p></div>`;
  if (!canManage) {
    return `<section class="operation-form">${description}<div><p class="settings-hint">Only administrators can restart the daemon service.</p></div></section>`;
  }
  return `<section class="operation-form">${description}<div><button class="secondary-button" type="button" data-action="restart-service">Restart nginx-guardd.service</button><p class="form-error" data-restart-error aria-live="polite"></p></div></section>`;
}

function firewallPosture(): string {
  const firewall = dashboard.firewall;
  const reconciliation = dashboard.reconciliation;
  if (!firewall || !reconciliation) return "";
  const plan = dashboard.firewallPlan;
  const planView = plan ? firewallPlanView(plan) : "";
  return `<section class="content-section" aria-labelledby="firewall-posture-title"><div class="section-heading"><div><p class="eyebrow">FIREWALL POSTURE</p><h2 id="firewall-posture-title">Owned resources and drift</h2></div></div><div class="focus-panel posture-panel"><dl class="service-facts"><div><dt>Inspection</dt><dd>${escapeHTML(firewall.state)}</dd></div><div><dt>Ownership</dt><dd>${escapeHTML(firewall.table.ownership)}</dd></div><div><dt>Reconciliation</dt><dd>${escapeHTML(reconciliation.state)}</dd></div><div><dt>Desired</dt><dd>${reconciliation.desired_elements}</dd></div><div><dt>Observed</dt><dd>${reconciliation.observed_elements}</dd></div><div><dt>Unknown</dt><dd>${reconciliation.unknown_elements}</dd></div></dl><p class="posture-detail">${escapeHTML(reconciliation.detail || firewall.table.detail)}</p></div>${planView}</section>`;
}

function firewallPlanView(plan: FirewallPlanResponse): string {
  const definition = plan.result.plan;
  const integration = definition.integration;
  const hook = integration.hook
    ? ` hook ${escapeHTML(integration.hook)} priority ${integration.priority ?? 0}`
    : "";
  const sets = definition.sets
    .map(
      (set) =>
        `<li><code>${escapeHTML(set.name)}</code> ${escapeHTML(set.address_family)} timeout ${set.default_timeout_ms} ms, max ${set.maximum_elements}</li>`,
    )
    .join("");
  const planAuthorized = dashboard.automaticPlan?.plan_authorized ?? false;
  const canProvision =
    principal?.role === "admin" &&
    (plan.result.preflight.state === "ready" ||
      plan.result.preflight.state === "review_required") &&
    plan.result.preflight.table.ownership === "absent" &&
    Boolean(plan.plan_fingerprint);
  const canAuthorize =
    principal?.role === "admin" &&
    plan.result.preflight.table.ownership === "structural_candidate" &&
    plan.result.preflight.state !== "conflict" &&
    plan.result.preflight.state !== "unavailable";
  const conflicts = (plan.result.preflight.conflicts ?? [])
    .map(
      (conflict) =>
        `<li><code>${escapeHTML(conflict.code)}</code> (${escapeHTML(conflict.severity)}) ${escapeHTML(conflict.detail)}</li>`,
    )
    .join("");
  const conflictView = conflicts
    ? `<ul class="firewall-conflict-list">${conflicts}</ul>`
    : "";
  let control: string;
  if (canProvision) {
    control = `<div class="firewall-provision"><button class="primary-button" type="button" data-action="provision-firewall">Create owned nftables foundation</button><p class="form-error" data-provision-error aria-live="polite"></p></div>`;
  } else if (planAuthorized) {
    control = `<p class="settings-hint">The current firewall plan is authorized for typed mutations.</p>`;
  } else if (canAuthorize) {
    control = `<div class="firewall-provision"><button class="secondary-button" type="button" data-action="authorize-firewall">Authorize firewall plan</button><p class="form-error" data-authorize-error aria-live="polite"></p></div>`;
  } else if (principal?.role === "admin") {
    control = `<p class="settings-hint">Create the owned foundation when the dedicated table is absent and preflight has no error conflicts, then authorize the verified plan before typed mutations are allowed.</p>`;
  } else {
    control = `<p class="settings-hint">Only administrators can create or authorize the owned nftables foundation.</p>`;
  }
  return `<div class="firewall-plan"><p class="eyebrow">TYPED FIREWALL PLAN</p><dl class="service-facts"><div><dt>Table</dt><dd><code>${escapeHTML(definition.table.family)} ${escapeHTML(definition.table.name)}</code></dd></div><div><dt>Chain</dt><dd><code>${escapeHTML(integration.chain)}</code> (${escapeHTML(integration.mode)}${hook})</dd></div><div><dt>Preflight</dt><dd>${escapeHTML(plan.result.preflight.state)}</dd></div><div><dt>Authorization</dt><dd>${planAuthorized ? "authorized" : "not authorized"}</dd></div><div><dt>Plan fingerprint</dt><dd><code>${escapeHTML(plan.plan_fingerprint.slice(0, 16))}…</code></dd></div></dl><ul class="firewall-set-list">${sets}</ul>${conflictView}<p class="settings-hint">Creating the foundation adds only the owned <code>${escapeHTML(definition.table.name)}</code> table, its chain, and its two timeout sets. Existing nftables tables, chains, and rules are left untouched.</p>${control}</div>`;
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
    case "update":
      return "Release lifecycle";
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
  document
    .querySelector<HTMLButtonElement>("[data-action='refresh-update']")
    ?.addEventListener("click", () => void loadUpdate());
  document
    .querySelector<HTMLButtonElement>("[data-action='check-update']")
    ?.addEventListener("click", () => void checkUpdate());
  document
    .querySelector<HTMLButtonElement>("[data-action='apply-update']")
    ?.addEventListener("click", () => void applyUpdate());
  document
    .querySelector<HTMLButtonElement>("[data-action='rollback-update']")
    ?.addEventListener("click", () => void rollbackUpdate());
  document
    .querySelector<HTMLFormElement>("[data-form='stage-update']")
    ?.addEventListener("submit", (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (form instanceof HTMLFormElement) void stageUpdate(form);
    });
  document
    .querySelector<HTMLFormElement>("[data-form='settings']")
    ?.addEventListener("submit", (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (form instanceof HTMLFormElement) void saveSettings(form);
    });
  document
    .querySelector<HTMLButtonElement>("[data-action='add-source']")
    ?.addEventListener("click", () => addSourceRow());
  document
    .querySelectorAll<HTMLButtonElement>("[data-action='remove-source']")
    .forEach((button) =>
      button.addEventListener("click", () => {
        button.closest("[data-source-row]")?.remove();
      }),
    );
  document
    .querySelector<HTMLButtonElement>("[data-action='add-policy-method']")
    ?.addEventListener("click", () => addPolicyMethodRow());
  document
    .querySelectorAll<HTMLButtonElement>("[data-action='remove-policy-method']")
    .forEach((button) =>
      button.addEventListener("click", () => {
        button.closest("[data-policy-method-row]")?.remove();
      }),
    );
  document
    .querySelector<HTMLButtonElement>("[data-action='restart-service']")
    ?.addEventListener("click", () => void restartService());
  document
    .querySelector<HTMLButtonElement>("[data-action='test-ai']")
    ?.addEventListener("click", () => void testAIConnection());
  document
    .querySelector<HTMLButtonElement>("[data-action='auto-update']")
    ?.addEventListener("click", () => void autoUpdate());
  document
    .querySelector<HTMLButtonElement>("[data-action='source-build-update']")
    ?.addEventListener("click", () => void sourceBuildUpdate());
  document
    .querySelector<HTMLButtonElement>("[data-action='provision-firewall']")
    ?.addEventListener("click", () => void provisionFirewall());
  document
    .querySelector<HTMLButtonElement>("[data-action='authorize-firewall']")
    ?.addEventListener("click", () => void authorizeFirewall());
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

function policySignalFromForm(
  formData: FormData,
  prefix: string,
): PolicySignalSettings | undefined {
  const threshold = Number(formData.get(`${prefix}_threshold`) || 0);
  const weight = Number(formData.get(`${prefix}_weight`) || 0);
  if (threshold <= 0 && weight <= 0) return undefined;
  return { threshold, weight };
}

async function saveSettings(form: HTMLFormElement): Promise<void> {
  const formData = new FormData(form);
  const sources: SourceSettings[] = [];
  form.querySelectorAll<HTMLElement>("[data-source-row]").forEach((row) => {
    const id =
      row.querySelector<HTMLInputElement>("[name='source_id']")?.value.trim() ||
      "";
    const path =
      row
        .querySelector<HTMLInputElement>("[name='source_path']")
        ?.value.trim() || "";
    const topology = (row.querySelector<HTMLSelectElement>(
      "[name='source_topology']",
    )?.value || "observe_only") as SourceSettings["topology"];
    const defaultVHost =
      row
        .querySelector<HTMLInputElement>("[name='source_vhost']")
        ?.value.trim() || "";
    const enabled =
      row.querySelector<HTMLInputElement>("[name='source_enabled']")?.checked ??
      false;
    sources.push({
      id,
      path,
      enabled,
      topology,
      default_vhost: defaultVHost,
    });
  });
  const statusRatios: PolicyStatusRatioSettings[] = [];
  for (const status of [401, 403, 404, 429]) {
    const threshold = Number(
      formData.get(`policy_status_${status}_threshold`) || 0,
    );
    const weight = Number(formData.get(`policy_status_${status}_weight`) || 0);
    if (threshold <= 0 && weight <= 0) continue;
    statusRatios.push({ status, threshold, weight });
  }
  const methodBursts: PolicyMethodBurstSettings[] = [];
  form
    .querySelectorAll<HTMLElement>("[data-policy-method-row]")
    .forEach((row) => {
      const method =
        row
          .querySelector<HTMLInputElement>("[name='policy_method_name']")
          ?.value.trim()
          .toUpperCase() || "";
      const threshold = Number(
        row.querySelector<HTMLInputElement>("[name='policy_method_threshold']")
          ?.value || 0,
      );
      const weight = Number(
        row.querySelector<HTMLInputElement>("[name='policy_method_weight']")
          ?.value || 0,
      );
      if (method && (threshold > 0 || weight > 0))
        methodBursts.push({ method, threshold, weight });
    });
  const request: RuntimeSettingsUpdateRequest = {
    nftables_enabled: formData.get("nftables_enabled") === "on",
    ingestion: {
      queue_capacity: Number(formData.get("queue_capacity") || 0),
      max_record_bytes: Number(formData.get("max_record_bytes") || 0),
      poll_interval_ms: Number(formData.get("poll_interval_ms") || 0),
      recent_events: Number(formData.get("recent_events") || 0),
    },
    sources,
    ai: {
      enabled: formData.get("ai_enabled") === "on",
      base_url: String(formData.get("ai_base_url") || "").trim(),
      model: String(formData.get("ai_model") || "").trim(),
      api_key: String(formData.get("ai_api_key") || "").trim(),
      clear_api_key: formData.get("ai_clear_api_key") === "on",
      timeout_seconds: Number(formData.get("ai_timeout_seconds") || 0),
      max_tokens: Number(formData.get("ai_max_tokens") || 0),
      trigger_score: Number(formData.get("ai_trigger_score") || 0),
    },
    policy: {
      scope: (String(formData.get("policy_scope") || "host") as "host" | "vhost"),
      window_seconds: Number(formData.get("policy_window_seconds") || 0),
      request_rate: policySignalFromForm(formData, "policy_request_rate"),
      path_diversity: policySignalFromForm(formData, "policy_path_diversity"),
      connection_burst: policySignalFromForm(
        formData,
        "policy_connection_burst",
      ),
      status_ratios: statusRatios,
      method_bursts: methodBursts,
      observe_score: Number(formData.get("policy_observe_score") || 0),
      recommendation_score: Number(
        formData.get("policy_recommendation_score") || 0,
      ),
      require_multiple_signals:
        formData.get("policy_require_multiple_signals") === "on",
      minimum_ban_duration_seconds: Number(
        formData.get("policy_minimum_ban_duration_seconds") || 0,
      ),
      default_ban_duration_seconds: Number(
        formData.get("policy_default_ban_duration_seconds") || 0,
      ),
      maximum_ban_duration_seconds: Number(
        formData.get("policy_maximum_ban_duration_seconds") || 0,
      ),
      cooldown_seconds: Number(formData.get("policy_cooldown_seconds") || 0),
      maximum_active_bans: Number(
        formData.get("policy_maximum_active_bans") || 0,
      ),
    },
  };
  const errorElement = form.querySelector<HTMLElement>("[data-form-error]");
  const submit = form.querySelector<HTMLButtonElement>("button[type='submit']");
  if (errorElement) errorElement.textContent = "";
  if (submit) submit.disabled = true;
  try {
    const response = await api.updateSettings(request);
    dashboard.settings = response.settings;
    dashboard.notice = response.settings.restart_required
      ? "Configuration saved. Restart nginx-guardd.service to apply the changes."
      : "Configuration saved.";
    render();
  } catch (error) {
    if (errorElement)
      errorElement.textContent = apiMessage(
        error,
        "The configuration could not be saved.",
      );
  } finally {
    if (submit) submit.disabled = false;
  }
}

async function restartService(): Promise<void> {
  if (principal?.role !== "admin") return;
  if (
    !window.confirm(
      "Restart nginx-guardd.service? The daemon restarts and the WebUI reconnects automatically.",
    )
  )
    return;
  const errorElement = document.querySelector<HTMLElement>(
    "[data-restart-error]",
  );
  if (errorElement) errorElement.textContent = "";
  try {
    await api.restartService();
    dashboard.notice =
      "Restart requested. Waiting for the daemon to come back…";
    render();
    void waitForDaemonRestart();
  } catch (error) {
    if (errorElement)
      errorElement.textContent = apiMessage(
        error,
        "The restart request could not be completed.",
      );
  }
}

async function testAIConnection(): Promise<void> {
  if (principal?.role !== "admin") return;
  const resultElement = document.querySelector<HTMLElement>(
    "[data-ai-test-result]",
  );
  const button = document.querySelector<HTMLButtonElement>(
    "[data-action='test-ai']",
  );
  if (resultElement) resultElement.textContent = "";
  if (button) button.disabled = true;
  try {
    const response = await api.testAI();
    const reply = response.result.reply_preview || "(empty reply)";
    if (resultElement)
      resultElement.textContent = `Connected to ${response.result.model} in ${response.result.latency_ms} ms. Reply: ${reply}`;
  } catch (error) {
    if (resultElement)
      resultElement.textContent =
        error instanceof APIError && error.code
          ? `${error.code}: ${apiMessage(error, error.message)}`
          : apiMessage(
              error,
              "The AI connection test could not be completed.",
            );
  } finally {
    if (button) button.disabled = false;
  }
}

async function waitForDaemonRestart(): Promise<void> {
  const attempts = 30;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    await new Promise((resolve) => window.setTimeout(resolve, 2000));
    try {
      await api.status();
      await loadDashboard();
      dashboard.notice = "Daemon restarted.";
      render();
      return;
    } catch {
      // The daemon is still restarting; keep waiting.
    }
  }
  dashboard.notice =
    "The daemon did not report back yet. Refresh this page after checking the service.";
  render();
}

function addSourceRow(): void {
  const template = document.querySelector<HTMLTemplateElement>(
    "[data-source-template]",
  );
  const list = document.querySelector<HTMLElement>("[data-source-list]");
  if (!template || !list) return;
  list.appendChild(template.content.cloneNode(true));
  const rows = list.querySelectorAll<HTMLElement>("[data-source-row]");
  const added = rows[rows.length - 1];
  added
    ?.querySelector<HTMLButtonElement>("[data-action='remove-source']")
    ?.addEventListener("click", () => added.remove());
}

function addPolicyMethodRow(): void {
  const template = document.querySelector<HTMLTemplateElement>(
    "[data-policy-method-template]",
  );
  const list = document.querySelector<HTMLElement>("[data-policy-method-list]");
  if (!template || !list) return;
  list.appendChild(template.content.cloneNode(true));
  const rows = list.querySelectorAll<HTMLElement>("[data-policy-method-row]");
  const added = rows[rows.length - 1];
  added
    ?.querySelector<HTMLButtonElement>("[data-action='remove-policy-method']")
    ?.addEventListener("click", () => added.remove());
}

async function provisionFirewall(): Promise<void> {
  if (principal?.role !== "admin") return;
  const plan = dashboard.firewallPlan;
  if (!plan || !plan.plan_fingerprint) return;
  if (
    !window.confirm(
      "Create the owned inet nginx_guard table, chain, and timeout sets? Existing nftables tables and rules are not modified.",
    )
  )
    return;
  const errorElement = document.querySelector<HTMLElement>(
    "[data-provision-error]",
  );
  if (errorElement) errorElement.textContent = "";
  try {
    await api.provisionFirewall(plan.plan_fingerprint);
    await loadDashboard();
    dashboard.notice =
      "The owned nftables foundation was created and confirmed.";
    render();
  } catch (error) {
    if (errorElement)
      errorElement.textContent = apiMessage(
        error,
        "The owned nftables foundation could not be created.",
      );
  }
}

async function authorizeFirewall(): Promise<void> {
  if (principal?.role !== "admin") return;
  const plan = dashboard.firewallPlan;
  if (!plan || !plan.plan_fingerprint) return;
  if (
    !window.confirm(
      `Authorize the current firewall plan (${plan.plan_fingerprint.slice(0, 16)}…) for typed set-element mutations?`,
    )
  )
    return;
  const errorElement = document.querySelector<HTMLElement>(
    "[data-authorize-error]",
  );
  if (errorElement) errorElement.textContent = "";
  try {
    await api.authorizeFirewall();
    await loadDashboard();
    dashboard.notice =
      "The current firewall plan is authorized for typed mutations.";
    render();
  } catch (error) {
    if (errorElement)
      errorElement.textContent = apiMessage(
        error,
        "The firewall plan could not be authorized.",
      );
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
