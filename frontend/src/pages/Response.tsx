import { useState, type FormEvent } from 'react';
import { call } from '../api';
import { Button, Choice, PageHead, Problem, Ready, Switch } from '../components/ui';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { Settings, Severity } from '../types';

const TIMES = [
  ['15', '15 minutes'],
  ['60', '1 hour'],
  ['360', '6 hours'],
  ['1440', '1 day'],
  ['10080', '1 week'],
] as const;

function withCurrent(minutes: number): (readonly [string, string])[] {
  const key = String(minutes);
  return TIMES.some(([value]) => value === key) ? [...TIMES] : [[key, `${minutes} minutes`], ...TIMES];
}

export function ResponsePage() {
  const settings = useData<Settings>('/settings');
  return (
    <>
      <PageHead title="Automatic response">
        What Trident does by itself when an incident opens, before anyone has looked at it.
      </PageHead>
      <Ready source={settings}>{(data) => <Loaded data={data} set={settings.set} />}</Ready>
    </>
  );
}

function Loaded({ data, set }: { data: Settings; set: (data: Settings) => void }) {
  const { isAdmin } = useSession();
  const [policy, setPolicy] = useState(data.policy);
  const [saved, setSaved] = useState(false);
  const save = useAction(async () => {
    set(await call<Settings>('PUT', '/settings/response', policy));
    setSaved(true);
  });
  const [sent, setSent] = useState('');
  const test = useAction(async () => {
    setSent('');
    setSent((await call<{ sent_to: string }>('POST', '/settings/test-email')).sent_to);
  });
  const change = (part: Partial<Settings['policy']>) => {
    setSaved(false);
    setPolicy({ ...policy, ...part });
  };
  return (
    <div className="split">
      <form
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          void save.run();
        }}
      >
        <h2>Blocking</h2>
        <div className="row" style={{ flexWrap: 'nowrap', alignItems: 'start' }}>
          <Switch label="Block attackers automatically" on={policy.auto_block} disabled={!isAdmin} onChange={(auto_block) => change({ auto_block })} />
          <p>
            <strong>Block attackers automatically</strong>
            <br />
            <span className="muted">
              This machine, its router and the addresses that admins are signed in from are never blocked.
            </span>
          </p>
        </div>
        <Choice label="After a high incident, block for" value={String(policy.high_block_minutes)} disabled={!isAdmin || !policy.auto_block} options={withCurrent(policy.high_block_minutes)} onValue={(value) => change({ high_block_minutes: Number(value) })} />
        <Choice label="After a critical incident, block for" value={String(policy.critical_block_minutes)} disabled={!isAdmin || !policy.auto_block} options={withCurrent(policy.critical_block_minutes)} onValue={(value) => change({ critical_block_minutes: Number(value) })} />
        <Choice
          label="Send an email for"
          value={policy.email_from}
          disabled={!isAdmin}
          options={[
            ['medium', 'Medium, high and critical incidents'],
            ['high', 'High and critical incidents'],
            ['critical', 'Critical incidents only'],
          ] as [Severity, string][]}
          onValue={(email_from) => change({ email_from })}
        />
        <Problem>{save.error}</Problem>
        {isAdmin && (
          <div className="row">
            <Button primary type="submit" busy={save.busy} busyText="Saving…">
              Save
            </Button>
            <span role="status">{saved && 'Saved'}</span>
          </div>
        )}
      </form>
      <div>
        <section>
          <h2>Email</h2>
          {data.email.missing.length ? (
            <>
              <p>Email isn't set up, so nobody is told when they aren't looking at this dashboard.</p>
              <p>
                Set {data.email.missing.map((name, index) => (
                  <span key={name}>
                    {index > 0 && (index === data.email.missing.length - 1 ? ' and ' : ', ')}
                    <code>{name}</code>
                  </span>
                ))} in the .env file and restart Trident.
              </p>
            </>
          ) : (
            <>
              <p>
                Alerts go to {data.email.to} through {data.email.server}.
              </p>
              {isAdmin && (
                <div className="stack">
                  <div>
                    <Button busy={test.busy} busyText="Sending…" onClick={() => void test.run()}>
                      Send a test email
                    </Button>
                  </div>
                  <Problem>{test.error}</Problem>
                  <p role="status">{sent && `Sent to ${sent}. Check that it arrived.`}</p>
                </div>
              )}
            </>
          )}
        </section>
        <section>
          <h2>AWS CloudWatch</h2>
          <p>
            {data.cloudwatch.group
              ? data.cloudwatch.error
                ? `Events should go to ${data.cloudwatch.group}, but AWS refused them: ${data.cloudwatch.error}`
                : `Every event is copied to the log group ${data.cloudwatch.group}.`
              : 'Set CLOUDWATCH_LOG_GROUP to copy every event to CloudWatch, where you can keep them longer and combine them with others.'}
          </p>
        </section>
      </div>
    </div>
  );
}
