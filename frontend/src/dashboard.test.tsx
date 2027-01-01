import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { gather } from './components/EchoSounder';
import { Severity } from './components/Severity';
import { demo } from './demo';
import { ago, bytes, count, duration, until } from './format';
import type { SounderEvent } from './types';

const NOW = new Date('2027-01-01T12:00:00Z').getTime();
const event = (id: number, hoursAgo: number, severity: SounderEvent['severity'] = 'low'): SounderEvent => ({
  id,
  at: new Date(NOW - hoursAgo * 3_600_000).toISOString(),
  severity,
  title: 'Port scan',
  src_ip: null,
  incident_id: null,
});

afterEach(cleanup);

describe('the depth sounder', () => {
  it('puts newer events further right and serious ones deeper', () => {
    const [old, recent] = gather([event(1, 20), event(2, 1, 'critical')], NOW, 1100, 100, 68);
    expect(old!.x).toBeLessThan(recent!.x);
    expect(old!.y).toBeLessThan(recent!.y);
  });

  it('gathers events that would overlap, without losing any', () => {
    const many = Array.from({ length: 500 }, (_, index) => event(index, (index % 24) + 0.01));
    const echoes = gather(many, NOW, 1100, 100, 68);
    expect(echoes.reduce((sum, echo) => sum + echo.events.length, 0)).toBe(500);
    const places = echoes.map((echo) => echo.x).sort((a, b) => a - b);
    places.slice(1).forEach((x, index) => expect(x - places[index]!).toBeGreaterThanOrEqual(24));
    for (const echo of echoes) expect(echo.r).toBeLessThanOrEqual(68 * 0.36);
  });

  it('leaves out what is older than a day', () => {
    expect(gather([event(1, 25), event(2, -1)], NOW, 1100, 100, 68)).toEqual([]);
  });
});

describe('words and numbers', () => {
  it('reads naturally', () => {
    expect(count(1, 'event')).toBe('1 event');
    expect(count(2, 'event')).toBe('2 events');
    expect(ago(new Date(NOW - 20_000).toISOString(), NOW)).toBe('just now');
    expect(ago(new Date(NOW - 3 * 3_600_000).toISOString(), NOW)).toBe('3 hours ago');
    expect(until(new Date(NOW + 600_000).toISOString(), NOW)).toBe('in 10 min');
    expect(duration(3300)).toBe('55 minutes');
    expect(bytes(1_500_000)).toBe('1.5 MB');
  });

  it('names a severity in text, not only in colour', () => {
    render(<Severity value="critical" />);
    expect(screen.getByText('Critical')).toBeTruthy();
  });
});

describe('the demo', () => {
  const ask = async (method: 'GET' | 'POST' | 'PATCH', path: string, body = {}) => {
    const response = await demo.request(method, path, body);
    return { status: response.status, data: await response.json() };
  };

  it('ends its sample day now', async () => {
    const { data } = await ask('GET', '/overview');
    const newest = new Date(data.events.at(-1).at).getTime();
    expect(Date.now() - newest).toBeLessThan(3 * 3_600_000);
  });

  it('follows an incident until it is resolved', async () => {
    const before = (await ask('GET', '/overview')).data.active;
    await ask('PATCH', `/incidents/${before[0].id}`, { status: 'resolved' });
    const after = (await ask('GET', '/overview')).data.active;
    expect(after).toHaveLength(before.length - 1);
    expect((await ask('GET', `/incidents/${before[0].id}`)).data.timeline.at(-1).text).toContain('resolved');
  });

  it('applies firewall rules like the real one', async () => {
    const test = { protocol: 'tcp', port: 22 };
    expect((await ask('POST', '/firewall/test', { ...test, source: '192.168.20.9' })).data.allowed).toBe(true);
    expect((await ask('POST', '/firewall/test', { ...test, source: '8.8.8.8' })).data.allowed).toBe(false);
  });

  it('says so when it cannot do something', async () => {
    const { status, data } = await ask('POST', '/encryption/text', { text: 'x' });
    expect(status).toBe(400);
    expect(data.error).toContain('run Trident yourself');
  });
});
