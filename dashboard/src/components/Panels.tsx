import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { AuditReport, Ban, SessionInfo } from "../api/types";

function usePolling<T>(load: () => Promise<T>, everyMs: number): [T | null, () => void] {
  const [value, setValue] = useState<T | null>(null);
  const refresh = useCallback(() => {
    load().then(setValue).catch(() => undefined);
  }, [load]);
  useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, everyMs);
    return () => window.clearInterval(timer);
  }, [refresh, everyMs]);
  return [value, refresh];
}

export function AuditStatus() {
  const [report, refresh] = usePolling<AuditReport>(api.verifyAudit, 30_000);
  return (
    <section className="card">
      <h2>Audit log integrity</h2>
      {report === null ? (
        <p className="muted">Checking…</p>
      ) : report.ok ? (
        <p className="status status-good">
          <span aria-hidden="true">✔</span> Chain intact: {report.checked} events verified
        </p>
      ) : (
        <p className="status status-critical" role="alert">
          <span aria-hidden="true">✖</span> Tampering detected at event #{report.broken_at_id} (
          {report.reason?.replace(/_/g, " ")})
        </p>
      )}
      <p className="muted small">
        Every event stores the SHA-256 of the one before it, so editing or deleting a stored
        event breaks the chain.
      </p>
      <button className="secondary" onClick={refresh}>
        Verify now
      </button>
    </section>
  );
}

export function BanList() {
  const [bans, refresh] = usePolling<Ban[]>(api.bans, 10_000);
  const lift = async (ip: string) => {
    await api.liftBan(ip).catch(() => undefined);
    refresh();
  };
  return (
    <section className="card">
      <h2>Banned IPs</h2>
      {!bans || bans.length === 0 ? (
        <p className="muted">No active bans.</p>
      ) : (
        <ul className="rows">
          {bans.map((b) => (
            <li key={b.ip}>
              <span className="mono">{b.ip}</span>
              <span className="muted small">
                {b.reason} · {Math.ceil(b.seconds_left / 60)} min left
              </span>
              <button className="secondary small" onClick={() => lift(b.ip)}>
                Lift
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function Sessions() {
  const [sessions, refresh] = usePolling<SessionInfo[]>(api.sessions, 60_000);
  const end = async (id: string) => {
    await api.endSession(id).catch(() => undefined);
    refresh();
  };
  return (
    <section className="card">
      <h2>Your sessions</h2>
      <ul className="rows">
        {(sessions ?? []).map((s) => (
          <li key={s.id}>
            <span>
              {s.current ? "This browser" : (s.user_agent ?? "Unknown client").slice(0, 40)}
            </span>
            <span className="muted small">
              {s.ip ?? "?"} · last used {new Date(s.last_used_at).toLocaleString()}
            </span>
            {!s.current && (
              <button className="secondary small" onClick={() => end(s.id)}>
                Log out
              </button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
