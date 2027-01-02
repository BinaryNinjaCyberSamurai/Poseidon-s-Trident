import { useId } from 'react';
import { useWidth } from '../hooks';

const HEIGHT = 92;

/** Each prong is drawn around x = 0 as two bevelled faces. The light comes from the left. */
const SPEAR = {
  left: 'M0 2 L-12 36 L-5.5 31.5 V66 H0Z',
  right: 'M0 2 L12 36 L5.5 31.5 V66 H0Z',
};
const HOOK = {
  outer: 'M-15 9 C-9 20 -7 30 -7 42 V72 L0 65.5 V31 C-3 23 -8 15 -15 9Z',
  inner: 'M-15 9 C-1 16 11 27 14 42 L6 37 V60 L0 65.5 V31 C-3 23 -8 15 -15 9Z',
};

/**
 * The trident of the logo, as wide as the page: one prong for each of the three
 * columns below it, reaching up into the water of the depth sounder.
 */
export function TridentHead() {
  const [box, width] = useWidth<HTMLDivElement>();
  const id = useId();
  const middle = Math.round(width / 2);
  const reach = Math.round(width / 3);
  const light = `url(#${id}light)`;
  const shade = `url(#${id}shade)`;

  const top = `M${-reach - 7} 72 L${-reach + 6} 60 C${-reach / 2} 66 -70 63 -16 57 L0 66 16 57 C70 63 ${reach / 2} 66 ${reach - 6} 60 L${reach + 7} 72`;
  const below = `C${reach / 2} 82 70 80 15 78 L6 84 0 91 -6 84 -15 78 C-70 80 ${-reach / 2} 82 ${-reach - 7} 72Z`;
  const ridge = `M${-reach - 7} 72 C${-reach / 2} 74 -70 72 -12 68 L0 74 12 68 C70 72 ${reach / 2} 74 ${reach + 7} 72`;

  return (
    <div ref={box} className="head-of-trident" aria-hidden="true">
      {width > 0 && (
        <svg width={width} height={HEIGHT}>
          <defs>
            <linearGradient id={`${id}light`} x1="0" y1="0" x2="0" y2="70" gradientUnits="userSpaceOnUse">
              <stop offset="0" stopColor="#ffffff" />
              <stop offset="1" stopColor="#b9c1c6" />
            </linearGradient>
            <linearGradient id={`${id}shade`} x1="0" y1="0" x2="0" y2="90" gradientUnits="userSpaceOnUse">
              <stop offset="0" stopColor="#a4adb3" />
              <stop offset="1" stopColor="#434c52" />
            </linearGradient>
          </defs>
          <g transform={`translate(${middle})`} stroke="#0c1317" strokeWidth="1.2" strokeLinejoin="round">
            <g transform={`translate(${-reach})`}>
              <path d={HOOK.outer} fill={light} />
              <path d={HOOK.inner} fill={shade} />
            </g>
            <g transform={`translate(${reach}) scale(-1 1)`}>
              <path d={HOOK.outer} fill={shade} />
              <path d={HOOK.inner} fill={light} />
            </g>
            <path d={SPEAR.left} fill={light} />
            <path d={SPEAR.right} fill={shade} />
            <path d={top + below} fill={light} />
            <path d={ridge + below} fill={shade} />
          </g>
        </svg>
      )}
    </div>
  );
}
