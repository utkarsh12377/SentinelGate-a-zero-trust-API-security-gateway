import type { SecurityEvent } from "../api/types";
import { SeverityBadge } from "./Severity";

function when(iso: string): string {
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function summary(detail: Record<string, unknown>): string {
  return Object.entries(detail)
    .map(([k, v]) => `${k}=${String(v)}`)
    .join(" · ");
}

export function EventFeed({
  events,
  fresh,
  onPickIp,
  onPickType,
  onLoadMore,
  canLoadMore,
}: {
  events: SecurityEvent[];
  fresh: Set<number>;
  onPickIp: (ip: string) => void;
  onPickType: (type: string) => void;
  onLoadMore: () => void;
  canLoadMore: boolean;
}) {
  if (events.length === 0) {
    return <p className="muted empty">No security events match these filters.</p>;
  }
  return (
    <div className="table-wrap">
      <table className="feed">
        <thead>
          <tr>
            <th>Time</th>
            <th>Severity</th>
            <th>Event</th>
            <th>Action</th>
            <th>Source IP</th>
            <th>Request</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id} className={fresh.has(e.id) ? "fresh" : undefined}>
              <td className="num">{when(e.occurred_at)}</td>
              <td>
                <SeverityBadge severity={e.severity} />
              </td>
              <td>
                <button className="link" onClick={() => onPickType(e.type)}>
                  {e.type.replace(/_/g, " ")}
                </button>
              </td>
              <td>{e.action}</td>
              <td>
                {e.ip ? (
                  <button className="link mono" onClick={() => onPickIp(e.ip!)}>
                    {e.ip}
                  </button>
                ) : (
                  "–"
                )}
              </td>
              <td className="mono">
                {e.method} {e.path}
              </td>
              <td className="detail">{summary(e.detail)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {canLoadMore && (
        <button className="secondary" onClick={onLoadMore}>
          Load older events
        </button>
      )}
    </div>
  );
}
