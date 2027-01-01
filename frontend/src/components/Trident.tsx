import { useId } from 'react';
import { useWidth } from '../hooks';

const SHAPE =
  'M321 36 390 92C364 113 342 130 342 160V212C342 246 386 250 399 227L426 190 398 163 437 128 480 168 441 209 431 203 403 238C396 252 424 258 481 238 456 292 410 320 354 320L321 356 288 320C232 320 186 292 161 238 218 258 246 252 239 238L211 203 201 209 162 168 205 128 244 163 216 190 243 227C256 250 300 246 300 212V160C300 130 278 113 252 92Z';

function Gold({ id }: { id: string }) {
  return (
    <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stopColor="#f6f1a9" />
      <stop offset=".55" stopColor="#e2cf66" />
      <stop offset="1" stopColor="#bf9f3a" />
    </linearGradient>
  );
}

/** The project's trident, redrawn from trident.png so it stays sharp. */
export function TridentMark() {
  const gold = useId();
  return (
    <svg viewBox="141 18 360 360" aria-hidden="true">
      <defs>
        <Gold id={gold} />
      </defs>
      <path d={SHAPE} fill={`url(#${gold})`} stroke="#8f6d1f" strokeWidth="7" strokeLinejoin="round" />
    </svg>
  );
}

/**
 * The same trident stretched across the page: a tine above each of the three
 * columns below it, reaching up into the water of the depth sounder.
 */
export function TridentHead() {
  const [box, width] = useWidth<HTMLDivElement>();
  const gold = useId();
  const height = 74;
  const middle = width / 2;
  const side = width / 3;
  const left = middle - side;
  const right = middle + side;
  const blade = [
    `M${left - 62} 40`,
    `C${left - 30} 50 ${left - 12} 50 ${left} 46`,
    `C${left + 60} 58 ${middle - 90} 55 ${middle - 5} 52`,
    `H${middle + 5}`,
    `C${middle + 90} 55 ${right - 60} 58 ${right} 46`,
    `C${right + 12} 50 ${right + 30} 50 ${right + 62} 40`,
    `C${right + 20} 64 ${middle + 120} 64 ${middle + 14} 64`,
    `L${middle} 73 ${middle - 14} 64`,
    `C${middle - 120} 64 ${left - 20} 64 ${left - 62} 40Z`,
  ].join(' ');
  return (
    <div ref={box} className="head-of-trident" aria-hidden="true">
      {width > 0 && (
        <svg width={width} height={height}>
          <defs>
            <Gold id={gold} />
          </defs>
          <g fill={`url(#${gold})`} stroke="#8f6d1f" strokeWidth="1" strokeLinejoin="round">
            <path d={`M${left - 2.5} 50V26L${left - 9} 18 ${left} 8 ${left + 9} 18 ${left + 2.5} 26V50Z`} />
            <path d={`M${right - 2.5} 50V26L${right - 9} 18 ${right} 8 ${right + 9} 18 ${right + 2.5} 26V50Z`} />
            <path d={`M${middle - 4} 56V24C${middle - 4} 18 ${middle - 14} 16 ${middle - 14} 13L${middle} 1 ${middle + 14} 13C${middle + 14} 16 ${middle + 4} 18 ${middle + 4} 24V56Z`} />
            <path d={blade} />
          </g>
        </svg>
      )}
    </div>
  );
}
