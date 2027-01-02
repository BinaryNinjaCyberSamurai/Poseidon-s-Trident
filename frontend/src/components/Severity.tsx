import type { Rating } from '../types';

const NAMES: Record<Rating, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'For information',
  unrated: 'Not rated',
};

/**
 * Hazard symbols. Each severity has its own outline as well as its own colour,
 * so they can be told apart without seeing colour.
 */
export function Hazard({ severity, r = 7 }: { severity: Rating; r?: number }) {
  const colour = `var(--${severity === 'info' || severity === 'unrated' ? 'muted' : severity})`;
  const ring = { stroke: 'var(--hazard-ring, transparent)', strokeWidth: 2, paintOrder: 'stroke' } as const;
  switch (severity) {
    case 'critical': {
      const arm = r * 0.5;
      return (
        <g>
          <circle r={r} fill={colour} {...ring} />
          <path
            d={`M${-arm} ${-arm}L${arm} ${arm}M${arm} ${-arm}L${-arm} ${arm}`}
            stroke="var(--ground)"
            strokeWidth={Math.max(2, r * 0.28)}
            strokeLinecap="round"
          />
        </g>
      );
    }
    case 'high':
      return (
        <path
          d={`M0 ${-r}L${r * 0.98} ${r * 0.74}H${-r * 0.98}Z`}
          fill={colour}
          strokeLinejoin="round"
          {...ring}
        />
      );
    case 'medium':
      return (
        <path d={`M0 ${-r}L${r} 0 0 ${r} ${-r} 0Z`} fill={colour} strokeLinejoin="round" {...ring} />
      );
    case 'low':
      return (
        <g>
          <circle r={r * 0.78} fill="var(--ground)" {...ring} />
          <circle r={r * 0.66} fill="none" stroke={colour} strokeWidth={Math.max(2, r * 0.3)} />
        </g>
      );
    default:
      return <circle r={r * 0.4} fill={colour} />;
  }
}

export function Severity({ value }: { value: Rating }) {
  return (
    <span className="severity">
      <svg width="16" height="16" viewBox="-8 -8 16 16" aria-hidden="true">
        <Hazard severity={value} />
      </svg>
      {NAMES[value]}
    </span>
  );
}
