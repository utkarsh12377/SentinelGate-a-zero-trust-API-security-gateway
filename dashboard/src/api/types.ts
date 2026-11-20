export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface User {
  id: string;
  username: string;
  role: "user" | "admin";
}

export interface TokenResponse {
  access_token: string;
  token_type: "DPoP";
  expires_in: number;
  user: User;
}

export interface MfaChallenge {
  mfa_required: true;
  mfa_token: string;
  expires_in: number;
}

export interface SecurityEvent {
  id: number;
  occurred_at: string;
  type: string;
  severity: Severity;
  action: "blocked" | "detected" | "allowed";
  ip: string | null;
  method: string | null;
  path: string | null;
  user_id: string | null;
  detail: Record<string, unknown>;
  hash: string;
}

export interface EventPage {
  events: SecurityEvent[];
  next_before_id: number | null;
}

export interface TimelinePoint {
  minute: string;
  allowed: number;
  blocked: number;
}

export interface Stats {
  window_minutes: number;
  timeline: TimelinePoint[];
  totals: { allowed: number; blocked: number };
  by_type: { type: string; count: number }[];
  top_ips: { ip: string; count: number }[];
  by_severity: Record<Severity, number>;
}

export interface AuditReport {
  ok: boolean;
  checked: number;
  head_id: number | null;
  broken_at_id: number | null;
  reason: string | null;
}

export interface Ban {
  ip: string;
  seconds_left: number;
  reason: string;
}

export interface SessionInfo {
  id: string;
  created_at: string;
  last_used_at: string;
  ip: string | null;
  user_agent: string | null;
  current: boolean;
}

export interface EventFilters {
  type: string;
  min_severity: Severity | "";
  ip: string;
}
