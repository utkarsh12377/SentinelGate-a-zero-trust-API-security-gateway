import {
  Bar,
  BarChart,
  CartesianGrid,
  LabelList,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { TimelinePoint } from "../api/types";
import { compact, useChartTheme, whole } from "../theme";

function timeLabel(iso: string): string {
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

/** Allowed vs blocked requests per minute: two series, one axis, legend + tooltip. */
export function TrafficChart({ points }: { points: TimelinePoint[] }) {
  const theme = useChartTheme();
  const data = points.map((p) => ({ ...p, label: timeLabel(p.minute) }));
  const axisTick = { fill: theme.muted, fontSize: 12 };
  return (
    <figure className="chart">
      <figcaption>Requests per minute: allowed vs blocked</figcaption>
      <ResponsiveContainer width="100%" height={240}>
        <LineChart data={data} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
          <CartesianGrid vertical={false} stroke={theme.grid} />
          <XAxis
            dataKey="label"
            tick={axisTick}
            stroke={theme.axis}
            tickLine={false}
            minTickGap={32}
          />
          <YAxis
            allowDecimals={false}
            tick={axisTick}
            stroke={theme.axis}
            tickLine={false}
            axisLine={false}
            width={44}
            tickFormatter={(v: number) => (v >= 10_000 ? compact.format(v) : whole.format(v))}
          />
          <Tooltip
            cursor={{ stroke: theme.axis, strokeWidth: 1 }}
            contentStyle={{ background: theme.surface, borderColor: theme.grid, borderRadius: 8 }}
            labelStyle={{ color: theme.textSecondary }}
            formatter={(value, name) => [whole.format(Number(value ?? 0)), String(name)]}
          />
          <Legend iconType="plainline" wrapperStyle={{ color: theme.textSecondary, fontSize: 13 }} />
          <Line
            type="monotone"
            dataKey="allowed"
            name="Allowed"
            stroke={theme.series1}
            strokeWidth={2}
            dot={false}
            activeDot={{ r: 4, stroke: theme.surface, strokeWidth: 2 }}
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="blocked"
            name="Blocked"
            stroke={theme.series2}
            strokeWidth={2}
            dot={false}
            activeDot={{ r: 4, stroke: theme.surface, strokeWidth: 2 }}
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
      <details>
        <summary>Show as table</summary>
        <table>
          <thead>
            <tr>
              <th>Minute</th>
              <th className="num">Allowed</th>
              <th className="num">Blocked</th>
            </tr>
          </thead>
          <tbody>
            {data
              .filter((p) => p.allowed || p.blocked)
              .map((p) => (
                <tr key={p.minute}>
                  <td>{p.label}</td>
                  <td className="num">{whole.format(p.allowed)}</td>
                  <td className="num">{whole.format(p.blocked)}</td>
                </tr>
              ))}
          </tbody>
        </table>
      </details>
    </figure>
  );
}

/** Ranked horizontal bars for a single series (attacks by type, top source IPs). */
export function RankedBars({
  title,
  rows,
  labelHeader,
  emptyText,
  onSelect,
}: {
  title: string;
  rows: { label: string; count: number }[];
  labelHeader: string;
  emptyText: string;
  onSelect?: (label: string) => void;
}) {
  const theme = useChartTheme();
  const height = Math.max(120, rows.length * 32 + 16);
  return (
    <figure className="chart">
      <figcaption>{title}</figcaption>
      {rows.length === 0 ? (
        <p className="muted empty">{emptyText}</p>
      ) : (
        <ResponsiveContainer width="100%" height={height}>
          <BarChart
            data={rows}
            layout="vertical"
            margin={{ top: 4, right: 48, bottom: 4, left: 0 }}
            barCategoryGap={8}
          >
            <XAxis type="number" hide allowDecimals={false} />
            <YAxis
              type="category"
              dataKey="label"
              width={176}
              tick={{ fill: theme.textSecondary, fontSize: 12 }}
              tickLine={false}
              axisLine={{ stroke: theme.axis }}
            />
            <Tooltip
              cursor={{ fill: theme.hover }}
              contentStyle={{ background: theme.surface, borderColor: theme.grid, borderRadius: 8 }}
              formatter={(value) => [whole.format(Number(value ?? 0)), "Events"]}
            />
            <Bar
              dataKey="count"
              fill={theme.series1}
              barSize={16}
              radius={[0, 4, 4, 0]}
              isAnimationActive={false}
              cursor={onSelect ? "pointer" : undefined}
              onClick={(bar) => {
                const label = (bar.payload as { label?: string } | undefined)?.label;
                if (label) onSelect?.(label);
              }}
            >
              <LabelList
                dataKey="count"
                position="right"
                fill={theme.textSecondary}
                fontSize={12}
                formatter={(v) => whole.format(Number(v ?? 0))}
              />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
      <details>
        <summary>Show as table</summary>
        <table>
          <thead>
            <tr>
              <th>{labelHeader}</th>
              <th className="num">Events</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.label}>
                <td>{r.label}</td>
                <td className="num">{whole.format(r.count)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </figure>
  );
}
