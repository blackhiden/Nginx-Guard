import type {
  DiagnosticsResponse,
  DecisionsResponse,
  EventsResponse,
  PolicyResponse,
  SourcesResponse,
  StatusResponse,
} from "./contracts";

export class APIError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "APIError";
  }
}

async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      headers: { Accept: "application/json" },
      signal,
    });
  } catch {
    throw new APIError("The WebUI cannot reach its HTTP API.");
  }

  if (!response.ok) {
    throw new APIError(
      "The HTTP API did not accept this request.",
      response.status,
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
  decisions: (signal?: AbortSignal) =>
    get<DecisionsResponse>("/api/v1/decisions", signal),
  diagnostics: (signal?: AbortSignal) =>
    get<DiagnosticsResponse>("/api/v1/diagnostics", signal),
};
