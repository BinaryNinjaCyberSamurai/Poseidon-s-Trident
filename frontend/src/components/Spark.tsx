import { useWidth } from '../hooks';

/** A small line without axes. The current value is printed next to it. */
export function Spark({ values, top }: { values: number[]; top?: number }) {
  const [box, width] = useWidth<HTMLDivElement>();
  const height = 40;
  const ceiling = Math.max(top ?? 0, ...values, 1);
  const points = values.map(
    (value, index) => [
      values.length > 1 ? 4 + (index / (values.length - 1)) * (width - 8) : width - 4,
      height - 5 - (value / ceiling) * (height - 10),
    ] as const,
  );
  const line = points.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join('L');
  const last = points.at(-1);
  return (
    <div ref={box} aria-hidden="true">
      {width > 0 && last && (
        <svg width={width} height={height}>
          <path d={`M${line}L${last[0]} ${height}H4Z`} fill="var(--link)" opacity="0.12" />
          <path d={`M${line}`} fill="none" stroke="var(--link)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
          <circle cx={last[0]} cy={last[1]} r="4" fill="var(--link)" stroke="var(--ground)" strokeWidth="2" />
        </svg>
      )}
    </div>
  );
}
