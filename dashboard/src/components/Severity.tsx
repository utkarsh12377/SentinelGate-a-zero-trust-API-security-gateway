import type { Severity } from "../api/types";

/** Severity is never shown by colour alone: each level has its own shape and label. */
const SHAPES: Record<Severity, string> = {
  critical: "M2 5 L5 2 L11 2 L14 5 L14 11 L11 14 L5 14 L2 11 Z", // octagon
  high: "M8 2 L14.5 14 L1.5 14 Z", // triangle
  medium: "M8 1.5 L14.5 8 L8 14.5 L1.5 8 Z", // diamond
  low: "M8 3 A5 5 0 1 1 7.99 3 Z", // circle
  info: "M8 3 A5 5 0 1 1 7.99 3 Z M8 5.5 A2.5 2.5 0 1 0 8.01 5.5 Z", // ring
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`severity severity-${severity}`}>
      <svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true">
        <path d={SHAPES[severity]} fillRule="evenodd" />
      </svg>
      {severity}
    </span>
  );
}
