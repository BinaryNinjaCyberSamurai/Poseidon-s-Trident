import { useState, type FormEvent } from 'react';
import { call } from '../api';
import { Severity } from '../components/Severity';
import { Button, Choice, Dialog, Empty, Field, PageHead, Problem, Ready, Tabs, TextField, Time } from '../components/ui';
import { number } from '../format';
import { useAction, useData } from '../hooks';
import type { IncidentRow, Severity as Level, Status } from '../types';

export const STATUS: Record<Status, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  resolved: 'Resolved',
};

interface List {
  incidents: IncidentRow[];
  next: number | null;
  counts: { active: number; resolved: number };
}

export function IncidentsPage() {
  const [show, setShow] = useState<'active' | 'resolved'>('active');
  const [reporting, setReporting] = useState(false);
  const list = useData<List>(`/incidents?status=${show}`, 15);
  const counts = list.data?.counts;
  return (
    <>
      <PageHead title="Incidents" action={<Button onClick={() => setReporting(true)}>Report an incident</Button>}>
        Trident opens an incident when something needs a person. Small things only go to the event list.
      </PageHead>
      <Tabs
        label="Which incidents"
        value={show}
        onChange={setShow}
        options={[
          ['active', counts ? `Active (${number(counts.active)})` : 'Active'],
          ['resolved', counts ? `Resolved (${number(counts.resolved)})` : 'Resolved'],
        ]}
      />
      <Ready source={list}>
        {(data) =>
          data.incidents.length ? (
            <IncidentTable rows={data.incidents} />
          ) : show === 'active' ? (
            <Empty title="No active incidents">
              <p>When an attack is serious enough, it appears here with what Trident did about it.</p>
            </Empty>
          ) : (
            <Empty title="Nothing resolved yet">
              <p>Incidents move here when you set their status to resolved.</p>
            </Empty>
          )
        }
      </Ready>
      {reporting && <Report onClose={() => setReporting(false)} />}
    </>
  );
}

function IncidentTable({ rows }: { rows: IncidentRow[] }) {
  return (
    <div className="scroll">
      <table className="fold">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Incident</th>
            <th>Address</th>
            <th className="number">Events</th>
            <th>Status</th>
            <th>Handled by</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((item) => (
            <tr key={item.id}>
              <td>
                <Severity value={item.severity} />
              </td>
              <th scope="row">
                <a href={`#incident-${item.id}`}>{item.title}</a>
              </th>
              <td data-name="Address" className="address">
                {item.src_ip ?? <span className="muted">None</span>}
              </td>
              <td data-name="Events" className="number">
                {number(item.event_count)}
              </td>
              <td data-name="Status">{STATUS[item.status]}</td>
              <td data-name="Handled by">{item.assignee ?? <span className="muted">Nobody yet</span>}</td>
              <td data-name="Last seen">
                <Time at={item.updated_at} relative />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Report({ onClose }: { onClose: () => void }) {
  const [title, setTitle] = useState('');
  const [severity, setSeverity] = useState<Level>('medium');
  const [summary, setSummary] = useState('');
  const [address, setAddress] = useState('');
  const save = useAction(async () => {
    const { id } = await call<{ id: number }>('POST', '/incidents', {
      title,
      severity,
      summary,
      src_ip: address.trim(),
    });
    location.hash = `#incident-${id}`;
  });
  return (
    <Dialog title="Report an incident" onClose={onClose}>
      <form
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          void save.run();
        }}
      >
        <Problem>{save.error}</Problem>
        <TextField label="What happened?" placeholder="Phishing email to the finance team" value={title} onValue={setTitle} maxLength={160} required autoFocus />
        <Choice
          label="How serious is it?"
          value={severity}
          onValue={setSeverity}
          options={[
            ['low', 'Low'],
            ['medium', 'Medium'],
            ['high', 'High'],
            ['critical', 'Critical'],
          ]}
        />
        <Field label="Details">
          {(props) => (
            <textarea {...props} className="input" style={{ minHeight: 110 }} value={summary} maxLength={4000} onChange={(event) => setSummary(event.target.value)} />
          )}
        </Field>
        <TextField label="Address, if you know it" placeholder="203.0.113.7" value={address} onValue={setAddress} maxLength={64} />
        <div className="row">
          <Button primary type="submit" busy={save.busy} busyText="Saving…">
            Report incident
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  );
}
