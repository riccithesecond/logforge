// Typed API client. Every network call in the UI goes through here — no raw
// fetch() elsewhere — so headers, error shapes and the CSRF posture (JSON
// bodies, same-origin, no cookies) live in one place.

import type {
  IAppConfig,
  IManifest,
  IRowsPage,
  IScenarioExample,
  ISchemaView,
  ISessionSummary,
  ISessionView,
  ISettings,
  IShipResult,
  ITimelineEvent,
  TAgentEvent,
  TRowKind,
} from "./types";

export class ApiError extends Error {
  readonly status: number;
  /** Structured payload (ship problems, findings) when the server sent one. */
  readonly payload: unknown;
  constructor(status: number, message: string, payload: unknown) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

function isErrorBody(v: unknown): v is { error: string } {
  return typeof v === "object" && v !== null && typeof (v as { error?: unknown }).error === "string";
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const init: RequestInit = { method, credentials: "omit", headers };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let parsed: unknown;
  try {
    parsed = text ? (JSON.parse(text) as unknown) : undefined;
  } catch {
    parsed = undefined;
  }
  // 207 is a partial ship: the body carries per-table results.
  if (!res.ok && res.status !== 207) {
    throw new ApiError(res.status, isErrorBody(parsed) ? parsed.error : `Request failed (${res.status})`, parsed);
  }
  return parsed as T;
}

const sid = (id: string): string => `/api/sessions/${encodeURIComponent(id)}`;

export const api = {
  config: () => request<IAppConfig>("GET", "/api/config"),
  schema: () => request<ISchemaView>("GET", "/api/schema"),
  refreshSchema: () => request<ISchemaView>("POST", "/api/schema/refresh", {}),
  scenarios: () => request<IScenarioExample[]>("GET", "/api/scenarios"),

  listSessions: () => request<ISessionSummary[]>("GET", "/api/sessions"),
  createSession: (title: string, settings?: Partial<ISettings>) => request<ISessionView>("POST", "/api/sessions", { title, settings }),
  getSession: (id: string) => request<ISessionView>("GET", sid(id)),
  patchSession: (id: string, patch: { title?: string; settings?: Partial<ISettings> }) => request<ISessionView>("PATCH", sid(id), patch),
  deleteSession: (id: string) => request<void>("DELETE", sid(id)),

  sendMessage: (id: string, msg: { text: string; scenario_file?: string; threat_intel?: string }) =>
    request<{ accepted: boolean }>("POST", `${sid(id)}/messages`, msg),
  cancel: (id: string) => request<{ cancelled: boolean }>("POST", `${sid(id)}/cancel`, {}),

  rows: (id: string, table: string, opts: { kind?: TRowKind | ""; offset?: number; limit?: number } = {}) => {
    const q = new URLSearchParams({ table, offset: String(opts.offset ?? 0), limit: String(opts.limit ?? 200) });
    if (opts.kind) q.set("kind", opts.kind);
    return request<IRowsPage>("GET", `${sid(id)}/rows?${q.toString()}`);
  },
  timeline: (id: string) => request<ITimelineEvent[]>("GET", `${sid(id)}/timeline`),
  manifest: (id: string) => request<IManifest>("GET", `${sid(id)}/manifest`),
  ship: (id: string, body: { tables: string[]; skip_injection_scan?: boolean; allow_unvalidated?: boolean }) =>
    request<{ results: IShipResult[] }>("POST", `${sid(id)}/ship`, body),
  verify: (id: string) => request<ISessionView>("POST", `${sid(id)}/verify`, {}),
  reanchor: (id: string, minutesAgo: number) => request<ISessionView>("POST", `${sid(id)}/reanchor`, { minutes_ago: minutesAgo }),

  downloadTableUrl: (id: string, table: string): string => `${sid(id)}/download?table=${encodeURIComponent(table)}`,
  downloadManifestUrl: (id: string): string => `${sid(id)}/manifest?download=1`,

  /**
   * Subscribe to a session's live events. EventSource reconnects by itself;
   * onReconnect lets the caller re-fetch a snapshot of anything it missed.
   */
  subscribe: (id: string, onEvent: (e: TAgentEvent) => void, onReconnect: () => void): (() => void) => {
    const es = new EventSource(`${sid(id)}/events`);
    let opened = false;
    es.onopen = () => {
      if (opened) onReconnect();
      opened = true;
    };
    es.onmessage = (m: MessageEvent<string>) => {
      try {
        onEvent(JSON.parse(m.data) as TAgentEvent);
      } catch {
        // A malformed frame is dropped rather than tearing down the stream.
      }
    };
    return () => es.close();
  },
};
