import { useState } from 'react';
import { call, fileForm, get, type Body } from '../api';
import { Severity } from '../components/Severity';
import { Button, Empty, FileDrop, PageHead, Problem, Ready, Switch, Tabs, Time } from '../components/ui';
import { count, number } from '../format';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { EventRow, LogReport, Rules } from '../types';

type View = 'events' | 'rules' | 'check';

export function IntrusionsPage() {
  const [view, setView] = useState<View>('events');
  return (
    <>
      <PageHead title="Intrusion detection">
        Trident compares web requests, sign-ins, connections and log lines with rules that describe known attacks.
      </PageHead>
      <Tabs
        label="Intrusion detection"
        value={view}
        onChange={setView}
        options={[
          ['events', 'Events'],
          ['rules', 'Rules'],
          ['check', 'Check a log file'],
        ]}
      />
      {view === 'events' && <Events />}
      {view === 'rules' && <RuleList />}
      {view === 'check' && <CheckLog />}
    </>
  );
}

function Events() {
  const events = useData<{ events: EventRow[]; next: number | null }>('/events', 10);
  const [older, setOlder] = useState<EventRow[]>([]);
  const [next, setNext] = useState<number | null>();
  const more = useAction(async () => {
    const page = await get<{ events: EventRow[]; next: number | null }>(`/events?before=${next ?? events.data?.next}`);
    setOlder([...older, ...page.events]);
    setNext(page.next);
  });
  return (
    <Ready source={events}>
      {(data) => {
        const newest = new Set(data.events.map((event) => event.id));
        const rows = [...data.events, ...older.filter((event) => !newest.has(event.id))];
        const following = next === undefined ? data.next : next;
        if (!rows.length) {
          return (
            <Empty title="Nothing noticed yet">
              <p>
                Trident already watches its own requests and sign-ins. To watch a web server or SSH as well, list its log
                files under “watch” in ids_config.yaml.
              </p>
            </Empty>
          );
        }
        return (
          <>
            <div className="scroll">
              <table className="fold">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Severity</th>
                    <th>Event</th>
                    <th>Address</th>
                    <th>Incident</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((event) => (
                    <tr key={event.id}>
                      <td>
                        <Time at={event.at} />
                      </td>
                      <td>
                        <Severity value={event.severity} />
                      </td>
                      <td>
                        <div>
                          <strong>{event.title}</strong>
                          <span className="evidence">{event.detail}</span>
                        </div>
                      </td>
                      <td data-name="Address" className="address">
                        {event.src_ip ?? 'This machine'}
                      </td>
                      <td data-name="Incident">
                        {event.incident_id && <a href={`#incident-${event.incident_id}`}>{event.incident_id}</a>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Problem>{more.error}</Problem>
            {following && (
              <p style={{ marginTop: 16 }}>
                <Button busy={more.busy} onClick={() => void more.run()}>
                  Show older events
                </Button>
              </p>
            )}
          </>
        );
      }}
    </Ready>
  );
}

function RuleList() {
  const { isAdmin } = useSession();
  const rules = useData<Rules>('/rules');
  const change = useAction(async (id: string, enabled: boolean) => {
    rules.set(await call<Rules>('PATCH', `/rules/${id}`, { enabled }));
  });
  return (
    <Ready source={rules}>
      {(data) => (
        <>
          <Problem>{change.error}</Problem>
          <div className="scroll">
            <table className="fold">
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>When it fires</th>
                  <th>Technique</th>
                  <th>On</th>
                </tr>
              </thead>
              <tbody>
                {data.rules.map((rule) => (
                  <tr key={rule.id}>
                    <th scope="row">
                      {rule.name}
                      <span className="hidden">, {rule.id}</span>
                    </th>
                    <td>
                      <Severity value={rule.severity} />
                    </td>
                    <td data-name="When">{rule.condition || 'Every time it is seen'}</td>
                    <td data-name="Technique">
                      {rule.technique && (
                        <a href={`https://attack.mitre.org/techniques/${rule.technique.replace('.', '/')}/`} target="_blank" rel="noreferrer">
                          {rule.technique}
                        </a>
                      )}
                    </td>
                    <td data-name="On">
                      <Switch label={rule.name} on={rule.enabled} disabled={!isAdmin || change.busy} onChange={(on) => void change.run(rule.id, on)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <section>
            <h2>Watched log files</h2>
            <p>Add files under “watch” in ids_config.yaml and restart Trident. New lines are checked within seconds.</p>
            {data.log_files.length ? (
              <ul className="stack">
                {data.log_files.map((file) => (
                  <li key={file.path}>
                    <code>{file.path}</code> {file.error ? <Problem>{file.error}</Problem> : <span className="muted">is being watched</span>}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted">No log files are watched.</p>
            )}
          </section>
        </>
      )}
    </Ready>
  );
}

function CheckLog() {
  const [report, setReport] = useState<LogReport | null>(null);
  const check = useAction(async (body: Body) => {
    setReport(null);
    setReport(await call<LogReport>('POST', '/check-log', body));
  });
  return (
    <>
      <div className="stack">
        <FileDrop
          title={check.busy ? 'Checking…' : 'Choose a log file'}
          hint="Web server logs, SSH logs or any other text log. Nothing is stored or blocked."
          disabled={check.busy}
          onFiles={([file]) => void check.run(fileForm(file!))}
        />
        <p>
          No log at hand?{' '}
          <button type="button" className="link" disabled={check.busy} onClick={() => void check.run({ sample: 'web-server' })}>
            Check a sample web server log
          </button>
        </p>
        <Problem>{check.error}</Problem>
      </div>
      {report && (
        <section aria-live="polite">
          <h2>{report.total ? `${count(report.total, 'attack sign')} in ${report.name}` : `Nothing suspicious in ${report.name}`}</h2>
          <p>
            Checked {count(report.lines, 'line')}.
            {report.recognised < report.lines && ` ${number(report.lines - report.recognised)} were in a format Trident doesn't know, so only their text was checked.`}
          </p>
          {report.alerts.length > 0 && (
            <div className="scroll">
              <table className="fold">
                <thead>
                  <tr>
                    <th>Time in the log</th>
                    <th>Severity</th>
                    <th>What it looks like</th>
                    <th>Address</th>
                  </tr>
                </thead>
                <tbody>
                  {report.alerts.map((alert, index) => (
                    <tr key={index}>
                      <td>
                        <Time at={alert.at} />
                      </td>
                      <td>
                        <Severity value={alert.severity} />
                      </td>
                      <td>
                        <div>
                          <strong>{alert.title}</strong>
                          <span className="evidence">{alert.detail}</span>
                        </div>
                      </td>
                      <td data-name="Address" className="address">
                        {alert.src_ip}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </>
  );
}
