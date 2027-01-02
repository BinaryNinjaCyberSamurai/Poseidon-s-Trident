export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type Rating = Severity | 'info' | 'unrated';
export type Status = 'open' | 'investigating' | 'contained' | 'resolved';

export interface User {
  username: string;
  role: 'admin' | 'user';
  email: string | null;
  two_factor: boolean;
  must_change_password: boolean;
}

export interface Session {
  set_up: boolean;
  registration: boolean;
  password_min_length: number;
  session_timeout: number;
  user: User | null;
  csrf_token?: string;
}

export interface SounderEvent {
  id: number;
  at: string;
  severity: Severity;
  title: string;
  src_ip: string | null;
  incident_id: number | null;
}

export interface IncidentRow {
  id: number;
  title: string;
  severity: Severity;
  status: Status;
  source: string;
  rule_id: string | null;
  src_ip: string | null;
  technique: string | null;
  event_count: number;
  assignee: string | null;
  opened_at: string;
  updated_at: string;
  closed_at: string | null;
}

export interface EventRow extends SounderEvent {
  source: string;
  rule_id: string;
  detail: string;
  technique: string | null;
}

export interface TimelineLine {
  id: number;
  at: string;
  actor: string;
  kind: string;
  text: string;
  outcome: 'done' | 'skipped' | 'failed';
}

export interface Incident extends IncidentRow {
  summary: string;
  advice: string;
  timeline: TimelineLine[];
  events: EventRow[];
  blocked: boolean;
  blocked_until: string | null;
}

export interface Reading {
  at: number;
  cpu: number;
  memory: number;
  disk: number;
  sent_per_second: number;
  received_per_second: number;
}

export interface Overview {
  now: string;
  events: SounderEvent[];
  counts: Record<Severity, number>;
  active: Pick<
    IncidentRow,
    'id' | 'title' | 'severity' | 'status' | 'src_ip' | 'event_count' | 'assignee' | 'opened_at' | 'updated_at'
  >[];
  detect: {
    rules_on: number;
    rules_total: number;
    indicators: number;
    feeds: { name: string; error: string | null }[];
    log_files: number;
    last_scan: {
      id: number;
      target: string;
      finished_at: string;
      findings: number;
      serious: number;
    } | null;
  };
  protect: {
    rules: number;
    enforcing: boolean;
    blocked: number;
    admins: number;
    admins_with_2fa: number;
  };
  respond: {
    auto_block: boolean;
    email_ready: boolean;
    resolved_30_days: number;
    typical_seconds: number | null;
  };
  machine: {
    name: string;
    system: string;
    up_since: number;
    limited: string | null;
    history: Reading[];
  };
}

export interface Rule {
  id: string;
  name: string;
  severity: Severity;
  sources: string[];
  technique: string | null;
  advice: string;
  condition: string;
  enabled: boolean;
}

export interface Rules {
  rules: Rule[];
  log_files: { path: string; error: string | null }[];
}

export interface LogReport {
  name: string;
  lines: number;
  recognised: number;
  total: number;
  alerts: {
    rule_id: string;
    title: string;
    severity: Severity;
    at: string;
    src_ip: string | null;
    detail: string;
    technique: string | null;
    advice: string;
  }[];
}

export interface Verdict {
  source: string;
  start: string;
  target: string;
  label: string;
  confidence: number;
  threat: boolean;
  severity: Severity | null;
  technique: string | null;
  advice: string;
  reasons: string[];
  values: Record<string, number>;
}

export interface TrafficReport {
  name: string;
  windows: number;
  threats: number;
  verdicts: Verdict[];
}

export interface Model {
  origin: string;
  rows: number;
  trained_at: string;
  accuracy: number;
  classes: { label: string; rows: number; precision: number; recall: number }[];
  importance: Record<string, number>;
}

export interface Feed {
  key: string;
  name: string;
  credit: string;
  url: string;
  enabled: boolean;
  indicators: number;
  refreshed_at: string | null;
  error: string | null;
}

export interface Intel {
  feeds: Feed[];
  indicators: { id: number; value: string; kind: string; note: string; created_at: string }[];
  connections: { program: string; address: string; port: number; known_bad: boolean }[];
  limited: string | null;
}

export interface Lookup {
  value: string;
  kind: string;
  matches: { indicator: string; sources: string[] }[];
  indicators: number;
}

export interface Scan {
  id: number;
  kind: 'ports' | 'packages';
  target: string;
  engine: string;
  status: 'running' | 'done' | 'failed';
  error: string | null;
  summary: string;
  started_by: string;
  started_at: string;
  finished_at: string | null;
  findings: {
    id: number;
    title: string;
    severity: Rating;
    detail: string;
    fix: string;
    reference: string;
  }[];
}

export interface Scans {
  scans: Scan[];
  allowed: string[];
}

export interface FirewallState {
  rules: {
    id: number;
    text: string;
    action: 'ALLOW' | 'DENY';
    protocol: string;
    port: number;
    source: string;
    note: string;
    created_by: string;
  }[];
  blocked: {
    id: number;
    address: string;
    reason: string;
    created_by: string;
    created_at: string;
    expires_at: string | null;
    incident_id: number | null;
  }[];
  state: 'off' | 'waiting' | 'on';
  unavailable: string | null;
  ruleset: string;
}

export interface DlpReport {
  name: string;
  redacted: string;
  matches: {
    kind: string;
    label: string;
    severity: Severity;
    line: number;
    column: number;
    preview: string;
  }[];
}

export interface Activity {
  entries: { id: number; at: string; actor: string; action: string; detail: string; ip: string | null }[];
  next: number | null;
}

export interface Account {
  id: number;
  username: string;
  role: 'admin' | 'user';
  email: string | null;
  disabled: boolean;
  two_factor: boolean;
  must_change_password: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface Settings {
  policy: {
    auto_block: boolean;
    high_block_minutes: number;
    critical_block_minutes: number;
    email_from: Severity;
  };
  email: { missing: string[]; server: string; to: string };
  cloudwatch: { group: string; error: string | null };
}

export interface Tokens {
  scopes: Record<string, string>;
  tokens: {
    id: number;
    name: string;
    scope: string;
    created_at: string;
    expires_at: string;
    last_used_at: string | null;
  }[];
}
