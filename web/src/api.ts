import type {
  AITestResponse,
  AllowResponse,
  AutomaticPlanResponse,
  AllowsResponse,
  Block,
  BlockResponse,
  BlocksResponse,
  DiagnosticsResponse,
  DecisionsResponse,
  EventsResponse,
  LoginResponse,
  AuditResponse,
  ModePreviewResponse,
  PolicyResponse,
  ReconciliationResponse,
  SessionResponse,
  SourcesResponse,
  StatusResponse,
  UpdateApplyResponse,
  UpdateAvailabilityResponse,
  UpdateDownloadResponse,
  UpdateRollbackResponse,
  UpdateStatusResponse,
  RuntimeSettingsResponse,
  RuntimeSettingsUpdateRequest,
  SystemRestartResponse,
  FirewallPlanResponse,
  FirewallAuthorizationResponse,
  FirewallStatus,
  UpdateAutoResponse,
  UpdateSourceResponse,
} from "./contracts";

export class APIError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = "APIError";
  }
}

interface APIErrorPayload {
  code?: string;
  message?: string;
}

function csrfToken(): string {
  const entry = document.cookie
    .split(";")
    .map((value) => value.trim())
    .find((value) => value.startsWith("nginx_guard_csrf="));
  return entry
    ? decodeURIComponent(entry.slice("nginx_guard_csrf=".length))
    : "";
}

async function request<T>(
  method: "GET" | "POST" | "DELETE",
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  let response: Response;
  try {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      headers["X-Nginx-Guard-CSRF"] = csrfToken();
    }
    response = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  } catch {
    throw new APIError("The WebUI cannot reach its HTTP API.");
  }

  if (!response.ok) {
    let payload: APIErrorPayload = {};
    try {
      payload = (await response.json()) as APIErrorPayload;
    } catch {
      // Use a stable local error when a proxy or daemon response has no JSON body.
    }
    throw new APIError(
      payload.message || "The HTTP API did not accept this request.",
      response.status,
      payload.code,
    );
  }

  if (response.status === 204) {
    return undefined as T;
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new APIError(
      "The HTTP API returned an invalid response.",
      response.status,
    );
  }
}

function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  return request<T>("GET", path, undefined, signal);
}

async function requestBinary<T>(path: string, body: Blob): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/octet-stream",
        "X-Nginx-Guard-CSRF": csrfToken(),
      },
      credentials: "same-origin",
      body,
    });
  } catch {
    throw new APIError("The WebUI cannot reach its HTTP API.");
  }

  if (!response.ok) {
    let payload: APIErrorPayload = {};
    try {
      payload = (await response.json()) as APIErrorPayload;
    } catch {
      // Use a stable local error when a proxy or daemon response has no JSON body.
    }
    throw new APIError(
      payload.message || "The HTTP API did not accept this request.",
      response.status,
      payload.code,
    );
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new APIError(
      "The HTTP API returned an invalid response.",
      response.status,
    );
  }
}

export const api = {
  status: (signal?: AbortSignal) =>
    get<StatusResponse>("/api/v1/status", signal),
  sources: (signal?: AbortSignal) =>
    get<SourcesResponse>("/api/v1/sources", signal),
  events: (signal?: AbortSignal) =>
    get<EventsResponse>("/api/v1/events", signal),
  policy: (signal?: AbortSignal) =>
    get<PolicyResponse>("/api/v1/policy", signal),
  modePreview: (mode: "observe" | "manual" | "enforce", signal?: AbortSignal) =>
    get<ModePreviewResponse>(
      `/api/v1/policy/mode?mode=${encodeURIComponent(mode)}`,
      signal,
    ),
  setMode: (mode: "observe" | "manual" | "enforce") =>
    request<ModePreviewResponse>("POST", "/api/v1/policy/mode", { mode }),
  decisions: (signal?: AbortSignal) =>
    get<DecisionsResponse>("/api/v1/decisions", signal),
  diagnostics: (signal?: AbortSignal) =>
    get<DiagnosticsResponse>("/api/v1/diagnostics", signal),
  automaticPlan: (signal?: AbortSignal) =>
    get<AutomaticPlanResponse>("/api/v1/automatic?limit=50", signal),
  reconcile: (signal?: AbortSignal) =>
    get<ReconciliationResponse>("/api/v1/firewall/reconcile", signal),
  firewallStatus: (signal?: AbortSignal) =>
    get<{ firewall: FirewallStatus }>("/api/v1/firewall/status", signal),
  firewallPlan: (signal?: AbortSignal) =>
    get<FirewallPlanResponse>("/api/v1/firewall/plan", signal),
  provisionFirewall: (fingerprint: string) =>
    request<void>("POST", "/api/v1/firewall/provision", {
      plan_fingerprint: fingerprint,
    }),
  authorizeFirewall: () =>
    request<FirewallAuthorizationResponse>(
      "POST",
      "/api/v1/firewall/authorize",
      {},
    ),
  session: (signal?: AbortSignal) =>
    get<SessionResponse>("/api/v1/auth/session", signal),
  login: (username: string, password: string) =>
    request<LoginResponse>("POST", "/api/v1/auth/login", {
      username,
      password,
    }),
  logout: () => request<void>("POST", "/api/v1/auth/logout", {}),
  blocks: (signal?: AbortSignal) =>
    get<BlocksResponse>("/api/v1/blocks", signal),
  addBlock: (target: string, durationMS: number, reason: string) =>
    request<BlockResponse>("POST", "/api/v1/blocks", {
      target,
      duration_ms: durationMS,
      reason,
    }),
  removeBlock: (target: string, reason: string) =>
    request<BlockResponse>("DELETE", "/api/v1/blocks", { target, reason }),
  allows: (signal?: AbortSignal) =>
    get<AllowsResponse>("/api/v1/allows", signal),
  addAllow: (target: string, reason: string) =>
    request<AllowResponse>("POST", "/api/v1/allows", { target, reason }),
  removeAllow: (target: string, reason: string) =>
    request<void>("DELETE", "/api/v1/allows", { target, reason }),
  audit: (signal?: AbortSignal) => get<AuditResponse>("/api/v1/audit", signal),
  rollbackAutomatic: () =>
    request<{ blocks: Block[] }>("POST", "/api/v1/automatic/rollback", {}),
  updateStatus: (signal?: AbortSignal) =>
    get<UpdateStatusResponse>("/api/v1/update", signal),
  checkUpdate: () =>
    request<UpdateAvailabilityResponse>("POST", "/api/v1/update/check", {}),
  downloadUpdate: (bundle: Blob) =>
    requestBinary<UpdateDownloadResponse>("/api/v1/update/download", bundle),
  applyUpdate: () =>
    request<UpdateApplyResponse>("POST", "/api/v1/update/apply", {
      confirm: true,
    }),
  rollbackUpdate: () =>
    request<UpdateRollbackResponse>("POST", "/api/v1/update/rollback", {
      confirm: true,
    }),
  autoUpdate: () =>
    request<UpdateAutoResponse>("POST", "/api/v1/update/auto", {
      confirm: true,
    }),
  sourceBuildUpdate: () =>
    request<UpdateSourceResponse>("POST", "/api/v1/update/source", {
      confirm: true,
    }),
  settings: (signal?: AbortSignal) =>
    get<RuntimeSettingsResponse>("/api/v1/settings", signal),
  updateSettings: (requestBody: RuntimeSettingsUpdateRequest) =>
    request<RuntimeSettingsResponse>("POST", "/api/v1/settings", requestBody),
  testAI: () => request<AITestResponse>("POST", "/api/v1/ai/test", {}),
  restartService: () =>
    request<SystemRestartResponse>("POST", "/api/v1/system/restart", {
      confirm: true,
    }),
};
