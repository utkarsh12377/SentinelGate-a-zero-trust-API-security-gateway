/**
 * API client. Every request carries `Authorization: DPoP <token>` plus a fresh proof.
 *
 * - The access token lives only in memory (never localStorage).
 * - The refresh token is an HttpOnly cookie the page cannot read; refreshing also
 *   needs a DPoP proof from the same non-extractable key.
 * - Refreshes are single-flight: refresh tokens are one-time-use and reuse revokes
 *   the session, so two parallel refreshes would log the user out.
 */
import { createProof, resetKey } from "./dpop";
import type {
  AuditReport,
  Ban,
  EventFilters,
  EventPage,
  MfaChallenge,
  SecurityEvent,
  SessionInfo,
  Stats,
  TokenResponse,
  User,
} from "./types";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
  }
}

let accessToken: string | null = null;
let currentUser: User | null = null;
let refreshing: Promise<User | null> | null = null;
let refreshTimer: number | undefined;

async function errorFrom(response: Response): Promise<ApiError> {
  let code = `http_${response.status}`;
  try {
    const body = await response.json();
    const detail = body?.detail;
    if (typeof detail?.code === "string") code = detail.code;
    else if (typeof detail === "string") code = detail;
  } catch {
    /* non-JSON error body */
  }
  return new ApiError(response.status, code);
}

function acceptTokens(tokens: TokenResponse): User {
  accessToken = tokens.access_token;
  currentUser = tokens.user;
  window.clearTimeout(refreshTimer);
  // Refresh shortly before expiry so the dashboard never shows a gap.
  refreshTimer = window.setTimeout(() => void refreshSession(), tokens.expires_in * 800);
  return tokens.user;
}

async function postWithProof(path: string, body?: unknown): Promise<Response> {
  return fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      DPoP: await createProof("POST", path),
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

export async function login(username: string, password: string): Promise<User | MfaChallenge> {
  const response = await postWithProof("/auth/login", { username, password });
  if (!response.ok) throw await errorFrom(response);
  const body = (await response.json()) as TokenResponse | MfaChallenge;
  return "mfa_required" in body ? body : acceptTokens(body);
}

export async function submitMfa(mfaToken: string, code: string): Promise<User> {
  const response = await postWithProof("/auth/login/mfa", { mfa_token: mfaToken, code });
  if (!response.ok) throw await errorFrom(response);
  return acceptTokens((await response.json()) as TokenResponse);
}

export function refreshSession(): Promise<User | null> {
  refreshing ??= (async () => {
    try {
      const response = await postWithProof("/auth/refresh");
      if (!response.ok) {
        accessToken = null;
        currentUser = null;
        return null;
      }
      return acceptTokens((await response.json()) as TokenResponse);
    } finally {
      refreshing = null;
    }
  })();
  return refreshing;
}

export async function logout(): Promise<void> {
  try {
    if (accessToken) await request("POST", "/auth/logout");
  } finally {
    accessToken = null;
    currentUser = null;
    window.clearTimeout(refreshTimer);
    await resetKey();
  }
}

export function user(): User | null {
  return currentUser;
}

async function authorised(method: string, path: string, init: RequestInit = {}): Promise<Response> {
  const send = async () =>
    fetch(path, {
      ...init,
      method,
      credentials: "same-origin",
      headers: {
        ...(init.headers ?? {}),
        Authorization: `DPoP ${accessToken ?? ""}`,
        DPoP: await createProof(method, path, accessToken ?? undefined),
      },
    });
  let response = await send();
  if (response.status === 401 && (await refreshSession())) response = await send();
  return response;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await authorised(method, path, {
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) throw await errorFrom(response);
  return (response.status === 204 ? undefined : await response.json()) as T;
}

export const api = {
  stats: (minutes: number) => request<Stats>("GET", `/admin/stats?minutes=${minutes}`),
  events: (filters: EventFilters, minutes: number, beforeId?: number) => {
    const query = new URLSearchParams({ limit: "50", since_minutes: String(minutes) });
    if (filters.type) query.set("type", filters.type);
    if (filters.min_severity) query.set("min_severity", filters.min_severity);
    if (filters.ip) query.set("ip", filters.ip);
    if (beforeId) query.set("before_id", String(beforeId));
    return request<EventPage>("GET", `/admin/events?${query}`);
  },
  verifyAudit: () => request<AuditReport>("GET", "/admin/audit/verify"),
  bans: () => request<Ban[]>("GET", "/admin/bans"),
  liftBan: (ip: string) => request<void>("DELETE", `/admin/bans/${encodeURIComponent(ip)}`),
  sessions: () => request<SessionInfo[]>("GET", "/auth/sessions"),
  endSession: (id: string) => request<void>("DELETE", `/auth/sessions/${id}`),
};

/**
 * Live feed over server-sent events. EventSource cannot send DPoP headers, so this
 * reads the stream with fetch() and parses the SSE frames itself.
 */
export async function streamEvents(
  onEvent: (event: SecurityEvent) => void,
  signal: AbortSignal,
  onOpen: () => void,
): Promise<void> {
  const response = await authorised("GET", "/admin/events/stream", { signal });
  if (!response.ok || !response.body) throw await errorFrom(response);
  onOpen();
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buffer += value;
    let boundary = buffer.indexOf("\n\n");
    while (boundary !== -1) {
      const frame = buffer.slice(0, boundary);
      buffer = buffer.slice(boundary + 2);
      const data = frame
        .split("\n")
        .filter((line) => line.startsWith("data: "))
        .map((line) => line.slice(6))
        .join("\n");
      if (data) onEvent(JSON.parse(data) as SecurityEvent);
      boundary = buffer.indexOf("\n\n");
    }
  }
}
