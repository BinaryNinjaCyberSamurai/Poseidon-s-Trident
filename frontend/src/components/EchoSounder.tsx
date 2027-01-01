import { useMemo, useRef, useState } from 'react';
import { count, time } from '../format';
import { useWidth } from '../hooks';
import type { Severity, SounderEvent } from '../types';
import { Hazard } from './Severity';

const LANES: Severity[] = ['low', 'medium', 'high', 'critical'];
const NAMES = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };
const HOUR = 3_600_000;

export interface Echo {
  severity: Severity;
  x: number;
  y: number;
  r: number;
  events: SounderEvent[];
}

/** Gather events that would land on top of each other into one echo. */
export function gather(events: SounderEvent[], now: number, width: number, left: number, lane: number): Echo[] {
  const span = width - left - 18;
  const slot = Math.max(24, span / 72);
  const slots = Math.floor(span / slot);
  const bins = new Map<string, SounderEvent[]>();
  for (const event of events) {
    const age = now - new Date(event.at).getTime();
    if (age < 0 || age > 24 * HOUR) continue;
    const place = Math.min(slots - 1, Math.floor((1 - age / (24 * HOUR)) * slots));
    const key = `${event.severity} ${place}`;
    bins.set(key, [...(bins.get(key) ?? []), event]);
  }
  return [...bins].map(([key, group]) => {
    const [severity, place] = key.split(' ') as [Severity, string];
    return {
      severity,
      x: left + (Number(place) + 0.5) * slot,
      y: (LANES.indexOf(severity) + 0.5) * lane,
      // The area follows the number of events, up to what fits in a lane.
      r: Math.min(lane * 0.36, 6.5 * Math.sqrt(1 + (group.length - 1) * 0.35)),
      events: group,
    };
  }).sort((a, b) => a.x - b.x || a.y - b.y);
}

function wave(width: number, y: number, phase: number): string {
  let path = `M0 ${y}`;
  for (let x = 0; x < width; x += 120) {
    const lift = Math.sin(x / 150 + phase) * 5;
    path += `C${x + 40} ${y + lift} ${x + 80} ${y - lift} ${x + 120} ${y}`;
  }
  return path;
}

function summary(events: SounderEvent[]): [string, number][] {
  const totals = new Map<string, number>();
  for (const event of events) totals.set(event.title, (totals.get(event.title) ?? 0) + 1);
  return [...totals].sort((a, b) => b[1] - a[1]);
}

/**
 * The last day as a depth sounder draws it: time runs to the right, and the more
 * serious something is, the deeper it lies.
 */
export function EchoSounder({ events, now }: { events: SounderEvent[]; now: string }) {
  const [box, width] = useWidth<HTMLDivElement>();
  const [active, setActive] = useState<number | null>(null);
  const buttons = useRef<(HTMLButtonElement | null)[]>([]);
  const narrow = width < 620;
  const lane = narrow ? 58 : 68;
  const left = narrow ? 12 : 104;
  const height = lane * 4;
  const end = new Date(now).getTime();
  const echoes = useMemo(
    () => (width ? gather(events, end, width, left, lane) : []),
    [events, end, width, left, lane],
  );

  const ticks: { x: number; text: string }[] = [];
  const step = narrow ? 8 : 4;
  const first = new Date(end - 24 * HOUR);
  first.setMinutes(0, 0, 0);
  for (let at = first.getTime() + HOUR; at < end; at += HOUR) {
    const x = left + (1 - (end - at) / (24 * HOUR)) * (width - left - 18);
    if (new Date(at).getHours() % step === 0 && x > left + 20 && x < width - 90) ticks.push({ x, text: time(at) });
  }

  const move = (by: number) => {
    const next = Math.max(0, Math.min(echoes.length - 1, (active ?? (by > 0 ? -1 : echoes.length)) + by));
    buttons.current[next]?.focus();
  };
  const shown = active === null ? undefined : echoes[active];

  return (
    <div ref={box} className="sounder">
      {width > 0 && (
        <svg width={width} height={height + 34} role="img" aria-label="Events in the last 24 hours, by severity. Use the buttons after this picture to read each one.">
          {LANES.map((severity, index) => (
            <rect key={severity} y={index * lane} width={width} height={lane} fill={`var(--band-${severity})`} />
          ))}
          {ticks.map(({ x, text }) => (
            <g key={x}>
              <line className="tick" x1={x} x2={x} y1={0} y2={height} />
              <text className="axis" x={x} y={height + 23} textAnchor="middle">
                {text}
              </text>
            </g>
          ))}
          <text className="axis" x={width - 18} y={height + 23} textAnchor="end">
            Now
          </text>
          {[0, 1, 2].map((index) => (
            <path key={index} className="contour" d={wave(width, (index + 1) * lane, index * 2)} />
          ))}
          <line className="contour" x1={0} x2={width} y1={height} y2={height} />
          {LANES.map((severity, index) => (
            <text key={severity} className="lane-name" x={narrow ? 12 : 18} y={index * lane + (narrow ? 18 : lane / 2 + 5)}>
              {NAMES[severity]}
            </text>
          ))}
          <g style={{ ['--hazard-ring' as string]: 'var(--ground)' }}>
            {echoes.map((echo) => (
              <g key={`${echo.severity}${echo.x}`} transform={`translate(${echo.x} ${echo.y})`}>
                <Hazard severity={echo.severity} r={echo.r} />
              </g>
            ))}
          </g>
        </svg>
      )}
      {echoes.length > 0 && (
        <div
          role="group"
          aria-label="Events by time"
          onKeyDown={(event) => {
            if (event.key === 'ArrowRight') move(1);
            else if (event.key === 'ArrowLeft') move(-1);
            else if (event.key === 'Escape') setActive(null);
            else return;
            event.preventDefault();
          }}
        >
          {echoes.map((echo, index) => {
            const incident = echo.events.find((event) => event.incident_id)?.incident_id;
            const names = summary(echo.events).map(([title, total]) => (total > 1 ? `${title}, ${total} times` : title));
            return (
              <button
                key={`${echo.severity}${echo.x}`}
                ref={(element) => {
                  buttons.current[index] = element;
                }}
                type="button"
                className="echo"
                style={{ left: echo.x, top: echo.y, width: echo.r * 2 + 12, height: echo.r * 2 + 12 }}
                tabIndex={index === (active ?? echoes.length - 1) ? 0 : -1}
                aria-label={`${time(echo.events.at(-1)!.at)}, ${NAMES[echo.severity]}: ${names.join('; ')}`}
                onPointerEnter={() => setActive(index)}
                onPointerLeave={() => setActive(null)}
                onFocus={() => setActive(index)}
                onBlur={() => setActive(null)}
                onClick={() => {
                  location.hash = incident ? `#incident-${incident}` : '#intrusions';
                }}
              />
            );
          })}
        </div>
      )}
      {shown && (
        <div
          className="tip"
          style={{
            left: Math.max(0, Math.min(width - 300, shown.x - 130)),
            ...(shown.y > height / 2 ? { bottom: height + 34 - shown.y + shown.r + 12 } : { top: shown.y + shown.r + 12 }),
          }}
        >
          <strong>{count(shown.events.length, 'event')}</strong>
          <span className="muted">
            {NAMES[shown.severity]}, {time(shown.events[0]!.at)}
            {time(shown.events[0]!.at) !== time(shown.events.at(-1)!.at) && ` to ${time(shown.events.at(-1)!.at)}`}
          </span>
          <ul>
            {summary(shown.events)
              .slice(0, 4)
              .map(([title, total]) => (
                <li key={title}>{total > 1 ? `${title}, ${total} times` : title}</li>
              ))}
          </ul>
        </div>
      )}
      {width > 0 && echoes.length === 0 && (
        <div className="quiet-water">
          <h3>Nothing in the last 24 hours</h3>
          <p className="muted">Attacks will show up here, the serious ones at the bottom.</p>
        </div>
      )}
    </div>
  );
}
