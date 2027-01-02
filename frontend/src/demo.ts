import type { Backend, Body } from './api';
import recording from './demo-data.json';
import type { FirewallState, Incident, IncidentRow, Intel, Overview, Rules, Session, Status } from './types';

/*
 * The online demo has no server. It replays answers that the real API gave about
 * a day of sample data, and keeps small changes until the page is closed.
 */

const shift = Date.now() - new Date(recording.recorded_at).getTime();
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/;

/** Move every time in the recording, so that the sample day ends now. */
const answers = JSON.parse(JSON.stringify(recording.answers), (key, value: unknown) => {
  if (typeof value === 'string' && TIME.test(value)) return new Date(new Date(value).getTime() + shift).toISOString();
  return key === 'up_since' ? (value as number) + shift / 1000 : value;
}) as Record<string, unknown>;

const read = <T>(path: string) => answers[`GET ${path}`] as T;
const overview = read<Overview>('/overview');
const firewall = read<FirewallState>('/firewall');
const rules = read<Rules>('/rules');
const intel = read<Intel>('/intel');
let session = read<Session>('/session');
let counter = 1000;

const incidents = new Map<number, Incident>();
for (const [key, value] of Object.entries(answers)) {
  const found = /^GET \/incidents\/(\d+)$/.exec(key);
  if (found) incidents.set(Number(found[1]), value as Incident);
}

class Refusal extends Error {
  constructor(
    message: string,
    readonly status = 400,
  ) {
    super(message);
  }
}

const unavailable = () => {
  throw new Refusal("The demo can't do this. It works when you run Trident yourself.");
};

function row(incident: Incident): IncidentRow {
  const { summary: _s, advice: _a, timeline: _t, events: _e, blocked: _b, blocked_until: _u, ...rest } = incident;
  return rest;
}

function list(resolved: boolean) {
  const all = [...incidents.values()].sort((a, b) => b.id - a.id);
  const isResolved = (item: Incident) => item.status === 'resolved';
  return {
    incidents: all.filter((item) => isResolved(item) === resolved).map(row),
    next: null,
    counts: { active: all.filter((item) => !isResolved(item)).length, resolved: all.filter(isResolved).length },
  };
}

function currentOverview(): Overview {
  const rank = ['critical', 'high', 'medium', 'low'];
  const active = [...incidents.values()]
    .filter((item) => item.status !== 'resolved')
    .sort((a, b) => rank.indexOf(a.severity) - rank.indexOf(b.severity) || a.opened_at.localeCompare(b.opened_at));
  return {
    ...overview,
    now: new Date().toISOString(),
    active: active.map(row),
    detect: { ...overview.detect, rules_on: rules.rules.filter((rule) => rule.enabled).length },
    protect: { ...overview.protect, rules: firewall.rules.length, blocked: firewall.blocked.length },
  };
}

function write(incident: Incident, kind: string, text: string) {
  const at = new Date().toISOString();
  incident.timeline.push({ id: ++counter, at, actor: session.user!.username, kind, text, outcome: 'done' });
  incident.updated_at = at;
}

function block(address: string, reason: string, minutes: number | null, incident: number | null) {
  if (!/^[\da-f.:]+(\/\d+)?$/i.test(address)) throw new Refusal(`'${address}' isn't an address or network. Try 192.168.1.0/24.`);
  firewall.blocked = firewall.blocked.filter((item) => item.address !== address);
  firewall.blocked.unshift({
    id: ++counter,
    address,
    reason: reason || 'Blocked by hand',
    created_by: session.user!.username,
    created_at: new Date().toISOString(),
    expires_at: minutes ? new Date(Date.now() + minutes * 60_000).toISOString() : null,
    incident_id: incident,
  });
}

function changeIncident(incident: Incident, action: string | undefined, body: Record<string, unknown>) {
  if (action === 'notes') write(incident, 'note', String(body.text));
  else if (action === 'block') {
    block(incident.src_ip!, `Incident ${incident.id}`, Number(body.minutes), incident.id);
    incident.blocked = true;
    incident.blocked_until = firewall.blocked[0]!.expires_at;
    write(incident, 'response', `Blocked ${incident.src_ip}.`);
  } else {
    const status = body.status as Status | undefined;
    if (status && status !== incident.status) {
      write(incident, 'change', `Changed the status from ${incident.status} to ${status}.`);
      incident.status = status;
      incident.closed_at = status === 'resolved' ? new Date().toISOString() : null;
    }
    if (body.assignee !== undefined) {
      incident.assignee = (body.assignee as string) || null;
      write(incident, 'change', incident.assignee ? `Assigned it to ${incident.assignee}.` : 'Unassigned it.');
    }
  }
  return incident;
}

function addRule(text: string, note: string) {
  const found = /^(ALLOW|DENY) (tcp|udp) (\d{1,5})(?: from (\S+))?$/.exec(text);
  const port = Number(found?.[3]);
  if (!found || port < 1 || port > 65535) throw new Refusal('Port must be between 1 and 65535.');
  const [, action, protocol, , source = ''] = found;
  firewall.rules = firewall.rules.filter((rule) => !(rule.protocol === protocol && rule.port === port && rule.source === source));
  firewall.rules.push({
    id: ++counter,
    text,
    action: action as 'ALLOW' | 'DENY',
    protocol: protocol!,
    port,
    source,
    note,
    created_by: session.user!.username,
  });
  firewall.rules.sort((a, b) => Number(!a.source) - Number(!b.source) || a.port - b.port);
}

function testConnection(protocol: string, port: number, source: string) {
  const inside = (network: string) => {
    const [base = '', bits = '32'] = network.split('/');
    const number = (address: string) => address.split('.').reduce((sum, part) => sum * 256 + Number(part), 0);
    const size = 2 ** (32 - Number(bits));
    return Math.floor(number(source) / size) === Math.floor(number(base) / size);
  };
  if (source && firewall.blocked.some((item) => inside(item.address))) {
    return { allowed: false, reason: `${source} is on the blocked list.` };
  }
  const rule = firewall.rules.find(
    (item) => item.protocol === protocol && item.port === port && (!item.source || (source && inside(item.source))),
  );
  return rule
    ? { allowed: rule.action === 'ALLOW', reason: `Matched the rule ${rule.text}.` }
    : { allowed: false, reason: 'No rule allows it, so it is denied by default.' };
}

function lookUp(value: string) {
  const text = value.trim().toLowerCase();
  const host = /^https?:\/\/([^/:]+)/.exec(text)?.[1] ?? text;
  const hits = intel.indicators.filter((item) => host === item.value || host.endsWith(`.${item.value}`));
  const kind = /^https?:/.test(text) ? 'url' : /^[\d.]+$/.test(text) ? 'ip' : 'domain';
  return {
    value: text,
    kind,
    matches: hits.map((item) => ({ indicator: item.value, sources: ['Added by hand'] })),
    indicators: intel.indicators.length,
  };
}

function answer(method: string, path: string, body: Record<string, unknown>): unknown {
  const key = `${method} ${path}`;
  const incident = /^\/incidents\/(\d+)(?:\/(\w+))?$/.exec(path);
  if (incident) {
    const found = incidents.get(Number(incident[1]));
    if (!found) throw new Refusal("That incident doesn't exist.", 404);
    return method === 'GET' ? found : changeIncident(found, incident[2], body);
  }
  const rule = /^\/rules\/([\w-]+)$/.exec(path);
  if (rule) {
    rules.rules.find((item) => item.id === rule[1])!.enabled = Boolean(body.enabled);
    return rules;
  }
  const removed = /^\/(firewall\/rules|blocked)\/(\d+)$/.exec(path);
  if (removed) {
    const id = Number(removed[2]);
    firewall.rules = firewall.rules.filter((item) => item.id !== id);
    firewall.blocked = firewall.blocked.filter((item) => item.id !== id);
    return firewall;
  }
  switch (key) {
    case 'GET /session':
      return session;
    case 'POST /login':
      session = read<Session>('/session');
      return session;
    case 'POST /logout':
      session = { ...session, user: null };
      return { ok: true };
    case 'GET /overview':
      return currentOverview();
    case 'GET /incidents?status=active':
      return list(false);
    case 'GET /incidents?status=resolved':
      return list(true);
    case 'POST /incidents': {
      const now = new Date().toISOString();
      const id = Math.max(...incidents.keys()) + 1;
      incidents.set(id, {
        id,
        title: String(body.title),
        severity: body.severity as Incident['severity'],
        status: 'open',
        source: 'manual',
        rule_id: null,
        src_ip: (body.src_ip as string) || null,
        technique: (body.technique as string) || null,
        event_count: 1,
        assignee: null,
        opened_at: now,
        updated_at: now,
        closed_at: null,
        summary: String(body.summary ?? ''),
        advice: String(body.advice ?? ''),
        timeline: [{ id: ++counter, at: now, actor: session.user!.username, kind: 'opened', text: 'Opened by hand.', outcome: 'done' }],
        events: [],
        blocked: false,
        blocked_until: null,
      });
      return { id };
    }
    case 'POST /traffic/check':
      return body.sample ? answers[`${key} ${String(body.sample)}`] : unavailable();
    case 'POST /check-log':
      return body.sample ? answers[key] : unavailable();
    case 'POST /dlp':
      if (!String(body.text ?? '').includes('Dana Whitfield')) {
        throw new Refusal('The demo only knows the sample text. Choose “Try a sample” to see how it works.');
      }
      return answers[key];
    case 'POST /intel/lookup':
      return lookUp(String(body.value));
    case 'POST /firewall/rules':
      addRule(String(body.rule), String(body.note ?? ''));
      return firewall;
    case 'POST /firewall/test':
      return testConnection(String(body.protocol), Number(body.port), String(body.source ?? ''));
    case 'POST /blocked':
      block(String(body.address).trim(), String(body.reason ?? ''), body.minutes as number | null, null);
      return firewall;
    default:
      return method === 'GET' && key in answers ? answers[key] : unavailable();
  }
}

const pause = () => new Promise((resolve) => setTimeout(resolve, 120));

export const demo: Backend = {
  async request(method, path, body?: Body) {
    await pause();
    try {
      const result = answer(method, path, body instanceof FormData ? {} : (body ?? {}));
      return new Response(JSON.stringify(result), { status: 200 });
    } catch (problem) {
      if (!(problem instanceof Refusal)) throw problem;
      return new Response(JSON.stringify({ error: problem.message, code: 'demo' }), { status: problem.status });
    }
  },
};
