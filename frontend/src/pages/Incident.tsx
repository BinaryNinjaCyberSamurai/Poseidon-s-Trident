import { useState, type FormEvent } from 'react';
import { call } from '../api';
import { Severity } from '../components/Severity';
import { Button, Choice, Dialog, Field, PageHead, Problem, Ready, Time } from '../components/ui';
import { count, until } from '../format';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { Incident, Status } from '../types';
import { STATUS } from './Incidents';

const SOURCES: Record<string, string> = {
  http: 'Web requests',
  auth: 'Sign-ins',
  network: 'Network traffic',
  host: 'This machine',
  log: 'Log files',
  manual: 'Reported by a person',
};

export function IncidentPage({ id }: { id: number }) {
  const incident = useData<Incident>(`/incidents/${id}`, 15);
  return (
    <Ready source={incident}>{(data) => <Loaded data={data} onChange={incident.set} />}</Ready>
  );
}

function Loaded({ data, onChange }: { data: Incident; onChange: (incident: Incident) => void }) {
  const { user, isAdmin } = useSession();
  const people = useData<{ people: string[] }>('/people');
  const [note, setNote] = useState('');
  const [blocking, setBlocking] = useState(false);
  const update = useAction(async (change: { status?: Status; assignee?: string }) => {
    onChange(await call<Incident>('PATCH', `/incidents/${data.id}`, change));
  });
  const addNote = useAction(async () => {
    onChange(await call<Incident>('POST', `/incidents/${data.id}/notes`, { text: note }));
    setNote('');
  });
  const names = [...new Set([...(people.data?.people ?? []), ...(data.assignee ? [data.assignee] : [])])];
  return (
    <>
      <PageHead
        title={data.title}
        action={
          data.status === 'resolved' ? (
            <Button busy={update.busy} onClick={() => void update.run({ status: 'open' })}>
              Open it again
            </Button>
          ) : (
            <Button primary busy={update.busy} onClick={() => void update.run({ status: 'resolved' })}>
              Mark as resolved
            </Button>
          )
        }
      >
        <Severity value={data.severity} />. Incident {data.id}, opened <Time at={data.opened_at} relative />.
      </PageHead>
      <Problem>{update.error}</Problem>

      <div className="split wide-left">
        <div>
          <section>
            <h2>What happened</h2>
            <p style={{ color: 'inherit', overflowWrap: 'anywhere', whiteSpace: 'pre-line' }}>{data.summary || 'No details were given.'}</p>
            <dl className="facts">
              <div>
                <dt>Address</dt>
                <dd>
                  {data.src_ip ?? 'None'}
                  {data.blocked && (
                    <span className="muted">
                      , blocked{data.blocked_until && `, ends ${until(data.blocked_until)}`}
                    </span>
                  )}
                </dd>
              </div>
              <div>
                <dt>Noticed in</dt>
                <dd>{SOURCES[data.source] ?? data.source}</dd>
              </div>
              <div>
                <dt>Seen</dt>
                <dd>{count(data.event_count, 'time')}</dd>
              </div>
              {data.technique && (
                <div>
                  <dt>MITRE ATT&CK technique</dt>
                  <dd>
                    <a href={`https://attack.mitre.org/techniques/${data.technique.replace('.', '/')}/`} target="_blank" rel="noreferrer">
                      {data.technique}
                    </a>
                  </dd>
                </div>
              )}
            </dl>
          </section>
          {data.advice && (
            <section>
              <h2>What to do</h2>
              <p style={{ color: 'inherit' }}>{data.advice}</p>
              {isAdmin && data.src_ip && !data.blocked && <Button onClick={() => setBlocking(true)}>Block {data.src_ip}</Button>}
            </section>
          )}
          {data.events.length > 0 && (
            <section>
              <h2>Events</h2>
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Evidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.events.slice(0, 20).map((event) => (
                      <tr key={event.id}>
                        <td>
                          <Time at={event.at} />
                        </td>
                        <td>
                          <span className="evidence">{event.detail}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>
        <div>
          <section>
            <h2>Handling</h2>
            <div className="row end">
              <Choice
                label="Status"
                value={data.status}
                disabled={update.busy}
                options={Object.entries(STATUS) as [Status, string][]}
                onValue={(status) => void update.run({ status })}
              />
              <Choice
                label="Handled by"
                value={data.assignee ?? ''}
                disabled={update.busy}
                options={[['', 'Nobody yet'], ...names.map((name) => [name, name === user.username ? `${name} (you)` : name] as const)]}
                onValue={(assignee) => void update.run({ assignee })}
              />
            </div>
          </section>
          <section>
            <h2>Timeline</h2>
            <ol className="log">
              {data.timeline.map((line) => (
                <li key={line.id} data-outcome={line.outcome} data-kind={line.kind}>
                  <p>{line.text}</p>
                  <small>
                    {line.actor}, <Time at={line.at} />
                  </small>
                </li>
              ))}
            </ol>
            <form
              className="stack"
              onSubmit={(event: FormEvent) => {
                event.preventDefault();
                void addNote.run();
              }}
            >
              <Problem>{addNote.error}</Problem>
              <Field label="Add a note">
                {(props) => (
                  <textarea {...props} className="input" style={{ minHeight: 84 }} value={note} maxLength={4000} required onChange={(event) => setNote(event.target.value)} />
                )}
              </Field>
              <div>
                <Button type="submit" busy={addNote.busy} busyText="Saving…">
                  Save note
                </Button>
              </div>
            </form>
          </section>
        </div>
      </div>
      {blocking && <Block data={data} onChange={onChange} onClose={() => setBlocking(false)} />}
    </>
  );
}

function Block({ data, onChange, onClose }: { data: Incident; onChange: (incident: Incident) => void; onClose: () => void }) {
  const [minutes, setMinutes] = useState('1440');
  const block = useAction(async () => {
    onChange(await call<Incident>('POST', `/incidents/${data.id}/block`, { minutes: Number(minutes) }));
    onClose();
  });
  return (
    <Dialog title={`Block ${data.src_ip}`} onClose={onClose}>
      <div className="stack">
        <p>Trident refuses every request from this address until the block ends. You can end it earlier under Firewall.</p>
        <Problem>{block.error}</Problem>
        <Choice
          label="For how long?"
          value={minutes}
          onValue={setMinutes}
          options={[
            ['60', '1 hour'],
            ['1440', '1 day'],
            ['10080', '1 week'],
            ['43200', '30 days'],
          ]}
        />
        <div className="row">
          <Button primary busy={block.busy} onClick={() => void block.run()}>
            Block address
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </div>
    </Dialog>
  );
}
