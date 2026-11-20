import { type FormEvent, useState } from "react";
import { ApiError, login, submitMfa } from "../api/client";
import type { User } from "../api/types";

const MESSAGES: Record<string, string> = {
  invalid_credentials: "Wrong username or password.",
  login_throttled: "Too many failed attempts. Wait a moment and try again.",
  rate_limited: "Too many requests. Wait a moment and try again.",
  invalid_mfa: "That code did not work. Check your authenticator app.",
  ip_banned: "This address is temporarily blocked.",
};

function describe(error: unknown): string {
  if (error instanceof ApiError) return MESSAGES[error.code] ?? `Sign-in failed (${error.code}).`;
  return "Could not reach SentinelGate.";
}

export function Login({ onSignedIn }: { onSignedIn: (user: User) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async (event: FormEvent, step: () => Promise<void>) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await step();
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  };

  const signIn = (event: FormEvent) =>
    run(event, async () => {
      const result = await login(username, password);
      setPassword("");
      if ("mfa_required" in result) setMfaToken(result.mfa_token);
      else onSignedIn(result);
    });

  const verify = (event: FormEvent) =>
    run(event, async () => onSignedIn(await submitMfa(mfaToken!, code.trim())));

  return (
    <main className="centered">
      <div className="card narrow">
        <h1 className="brand">SentinelGate</h1>
        <p className="muted">Live attack monitor</p>
        {mfaToken === null ? (
          <form onSubmit={signIn} className="stack">
            <label>
              Username
              <input
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </label>
            <label>
              Password
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </label>
            <button type="submit" disabled={busy}>
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </form>
        ) : (
          <form onSubmit={verify} className="stack">
            <label>
              Authenticator code or recovery code
              <input
                autoComplete="one-time-code"
                inputMode="text"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                required
                autoFocus
              />
            </label>
            <button type="submit" disabled={busy}>
              {busy ? "Verifying…" : "Verify"}
            </button>
          </form>
        )}
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
      </div>
    </main>
  );
}
