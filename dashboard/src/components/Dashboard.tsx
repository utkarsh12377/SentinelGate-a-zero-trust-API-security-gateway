import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, streamEvents } from "../api/client";
import type { EventFilters, SecurityEvent, Severity, Stats, User } from "../api/types";
import { whole } from "../theme";
import { RankedBars, TrafficChart } from "./Charts";
import { EventFeed } from "./EventFeed";
import { AuditStatus, BanList, Sessions } from "./Panels";

const WINDOWS = [
  { minutes: 15, label: "Last 15 minutes" },
  { minutes: 60, label: "Last hour" },
  { minutes: 180, label: "Last 3 hours" },
];
const SEVERITY_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];
const NO_FILTERS: EventFilters = { type: "", min_severity: "", ip: "" };

function matches(event: SecurityEvent, filters: EventFilters): boolean {
  if (filters.type && event.type !== filters.type) return false;
  if (filters.ip && event.ip !== filters.ip) return false;
  if (
    filters.min_severity &&
    SEVERITY_ORDER.indexOf(event.severity) < SEVERITY_ORDER.indexOf(filters.min_severity)
  ) {
    return false;
  }
  return true;
}

type Live = "connecting" | "live" | "reconnecting";

export function Dashboard({ user, onSignOut }: { user: User; onSignOut: () => void }) {
  const [minutes, setMinutes] = useState(60);
  const [filters, setFilters] = useState<EventFilters>(NO_FILTERS);
  const [stats, setStats] = useState<Stats | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [nextBefore, setNextBefore] = useState<number | null>(null);
  const [fresh, setFresh] = useState<Set<number>>(new Set());
  const [live, setLive] = useState<Live>("connecting");
  const filtersRef = useRef(filters);
  filtersRef.current = filters;

  const loadStats = useCallback(() => {
    api.stats(minutes).then(setStats).catch(() => undefined);
  }, [minutes]);

  useEffect(() => {
    loadStats();
    const timer = window.setInterval(loadStats, 10_000);
    return () => window.clearInterval(timer);
  }, [loadStats]);

  useEffect(() => {
    api
      .events(filters, minutes)
      .then((page) => {
        setEvents(page.events);
        setNextBefore(page.next_before_id);
      })
      .catch(() => undefined);
  }, [filters, minutes]);

  // Live feed with reconnect + backoff.
  useEffect(() => {
    const controller = new AbortController();
    let delay = 1000;
    const connect = async () => {
      while (!controller.signal.aborted) {
        try {
          setLive("connecting");
          await streamEvents(
            (event) => {
              if (!matches(event, filtersRef.current)) return;
              setEvents((current) => [event, ...current].slice(0, 500));
              setFresh((current) => new Set(current).add(event.id));
              window.setTimeout(
                () =>
                  setFresh((current) => {
                    const next = new Set(current);
                    next.delete(event.id);
                    return next;
                  }),
                4000,
              );
            },
            controller.signal,
            () => {
              setLive("live");
              delay = 1000;
            },
          );
        } catch {
          /* fall through to the reconnect delay */
        }
        if (controller.signal.aborted) return;
        setLive("reconnecting");
        await new Promise((resolve) => window.setTimeout(resolve, delay));
        delay = Math.min(delay * 2, 30_000);
      }
    };
    void connect();
    return () => controller.abort();
  }, []);

  const loadMore = () => {
    if (!nextBefore) return;
    api
      .events(filters, minutes, nextBefore)
      .then((page) => {
        setEvents((current) => [...current, ...page.events]);
        setNextBefore(page.next_before_id);
      })
      .catch(() => undefined);
  };

  const typeOptions = useMemo(() => (stats?.by_type ?? []).map((t) => t.type), [stats]);
  const critical = (stats?.by_severity.critical ?? 0) + (stats?.by_severity.high ?? 0);

  return (
    <div className="app">
      <header className="topbar">
        <div>
          <h1 className="brand">SentinelGate</h1>
          <span className={`live live-${live}`}>
            <span className="dot" aria-hidden="true" />
            {live === "live" ? "Live" : live === "connecting" ? "Connecting" : "Reconnecting"}
          </span>
        </div>
        <div className="who">
          <span className="muted">{user.username}</span>
          <button className="secondary" onClick={onSignOut}>
            Sign out
          </button>
        </div>
      </header>

      <div className="filters" role="group" aria-label="Filters">
        <label>
          Time range
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            {WINDOWS.map((w) => (
              <option key={w.minutes} value={w.minutes}>
                {w.label}
              </option>
            ))}
          </select>
        </label>
        <label>
          Minimum severity
          <select
            value={filters.min_severity}
            onChange={(e) =>
              setFilters({ ...filters, min_severity: e.target.value as Severity | "" })
            }
          >
            <option value="">Any</option>
            {SEVERITY_ORDER.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label>
          Event type
          <select value={filters.type} onChange={(e) => setFilters({ ...filters, type: e.target.value })}>
            <option value="">All types</option>
            {typeOptions.map((t) => (
              <option key={t} value={t}>
                {t.replace(/_/g, " ")}
              </option>
            ))}
          </select>
        </label>
        <label>
          Source IP
          <input
            value={filters.ip}
            placeholder="any"
            onChange={(e) => setFilters({ ...filters, ip: e.target.value.trim() })}
          />
        </label>
        {(filters.type || filters.ip || filters.min_severity) && (
          <button className="secondary" onClick={() => setFilters(NO_FILTERS)}>
            Clear filters
          </button>
        )}
      </div>

      <section className="tiles">
        <div className="tile hero">
          <span className="tile-label">Requests blocked</span>
          <span className="tile-value">{whole.format(stats?.totals.blocked ?? 0)}</span>
        </div>
        <div className="tile">
          <span className="tile-label">Requests allowed</span>
          <span className="tile-value">{whole.format(stats?.totals.allowed ?? 0)}</span>
        </div>
        <div className="tile">
          <span className="tile-label">High and critical events</span>
          <span className="tile-value">{whole.format(critical)}</span>
        </div>
        <div className="tile">
          <span className="tile-label">Distinct attack types</span>
          <span className="tile-value">{whole.format(stats?.by_type.length ?? 0)}</span>
        </div>
      </section>

      <section className="grid">
        <div className="card wide">
          <TrafficChart points={stats?.timeline ?? []} />
        </div>
        <div className="card">
          <RankedBars
            title="Attacks by type"
            labelHeader="Event type"
            emptyText="No attacks in this time range."
            rows={(stats?.by_type ?? []).map((t) => ({ label: t.type, count: t.count }))}
            onSelect={(type) => setFilters({ ...filters, type })}
          />
        </div>
        <div className="card">
          <RankedBars
            title="Top source IPs (blocked)"
            labelHeader="IP address"
            emptyText="Nothing blocked in this time range."
            rows={(stats?.top_ips ?? []).map((t) => ({ label: t.ip, count: t.count }))}
            onSelect={(ip) => setFilters({ ...filters, ip })}
          />
        </div>
      </section>

      <section className="layout">
        <div className="card feed-card">
          <h2>Security events</h2>
          <EventFeed
            events={events}
            fresh={fresh}
            onPickIp={(ip) => setFilters({ ...filters, ip })}
            onPickType={(type) => setFilters({ ...filters, type })}
            onLoadMore={loadMore}
            canLoadMore={nextBefore !== null}
          />
        </div>
        <aside className="side">
          <AuditStatus />
          <BanList />
          <Sessions />
        </aside>
      </section>
    </div>
  );
}
