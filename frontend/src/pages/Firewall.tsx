import { useEffect, useState, type FormEvent } from 'react';
import { call } from '../api';
import { Button, Choice, Confirm, Copy, Empty, PageHead, Problem, Ready, TextField, Time } from '../components/ui';
import { until } from '../format';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { FirewallState } from '../types';

export function FirewallPage() {
  const firewall = useData<FirewallState>('/firewall', 20);
  return (
    <>
      <PageHead title="Firewall">
        Say which connections are welcome. Everything without a rule is refused, and the most specific rule wins.
      </PageHead>
      <Ready source={firewall}>{(data) => <Loaded data={data} set={firewall.set} />}</Ready>
    </>
  );
}

function Loaded({ data, set }: { data: FirewallState; set: (data: FirewallState) => void }) {
  const { isAdmin } = useSession();
  const remove = useAction(async (id: number) => set(await call<FirewallState>('DELETE', `/firewall/rules/${id}`)));
  return (
    <>
      <Enforcement data={data} set={set} />
      <div className="split wide-left gap">
        <section>
          <h2>Rules</h2>
          <Problem>{remove.error}</Problem>
          {data.rules.length ? (
            <div className="scroll">
              <table className="fold">
                <thead>
                  <tr>
                    <th>Connections to</th>
                    <th>From</th>
                    <th>Are</th>
                    <th>Note</th>
                    {isAdmin && <th><span className="hidden">Actions</span></th>}
                  </tr>
                </thead>
                <tbody>
                  {data.rules.map((rule) => (
                    <tr key={rule.id}>
                      <th scope="row" className="nowrap">
                        {rule.protocol.toUpperCase()} port {rule.port}
                      </th>
                      <td data-name="From">{rule.source || 'Anywhere'}</td>
                      <td data-name="Are">{rule.action === 'ALLOW' ? 'Allowed' : 'Refused'}</td>
                      <td data-name="Note">{rule.note}</td>
                      {isAdmin && (
                        <td className="actions">
                          <Button small disabled={remove.busy} aria-label={`Remove the rule ${rule.text}`} onClick={() => void remove.run(rule.id)}>
                            Remove
                          </Button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty title="No rules yet">
              <p>Without rules, every connection would be refused. Start with the ports your services need, such as TCP 443 for a website.</p>
            </Empty>
          )}
          {isAdmin && <AddRule set={set} />}
        </section>
        <TestConnection />
      </div>
      <Blocked data={data} set={set} />
      <section>
        <details>
          <summary>See these rules as an nftables script</summary>
          <div className="stack">
            <div>
              <Copy text={data.ruleset} label="Copy script" />
            </div>
            <pre className="output code" tabIndex={0} aria-label="nftables script">
              {data.ruleset}
            </pre>
          </div>
        </details>
      </section>
    </>
  );
}

function Enforcement({ data, set }: { data: FirewallState; set: (data: FirewallState) => void }) {
  const { isAdmin } = useSession();
  const [asking, setAsking] = useState(false);
  const act = useAction(async (what: 'apply' | 'keep' | 'stop') => {
    set(await call<FirewallState>('POST', `/firewall/${what}`));
    setAsking(false);
  });
  // The server removes new rules after a minute unless someone keeps them.
  const waiting = data.state === 'waiting';
  const [left, setLeft] = useState(60);
  useEffect(() => {
    if (!waiting) return;
    setLeft(60);
    const timer = setInterval(() => setLeft((value) => Math.max(0, value - 1)), 1000);
    return () => clearInterval(timer);
  }, [waiting]);

  return (
    <>
      <div className="notice" role="status">
        {data.state === 'on' ? (
          <p>
            <strong>This machine enforces these rules.</strong> Changes take effect right away.
          </p>
        ) : waiting ? (
          <p>
            <strong>The rules are active for {left} more seconds.</strong> If you can still reach everything you need, keep
            them. Otherwise they are removed by themselves.
          </p>
        ) : (
          <p>
            <strong>These rules are a plan and aren't enforced yet.</strong>{' '}
            {data.unavailable ?? 'You can apply them to this machine when you are ready.'} Blocked addresses are always kept out
            of Trident itself.
          </p>
        )}
        {isAdmin &&
          (waiting ? (
            <div className="row">
              <Button primary busy={act.busy} onClick={() => void act.run('keep')}>
                Keep rules
              </Button>
              <Button disabled={act.busy} onClick={() => void act.run('stop')}>
                Remove them
              </Button>
            </div>
          ) : data.state === 'on' ? (
            <Button busy={act.busy} onClick={() => void act.run('stop')}>
              Stop enforcing
            </Button>
          ) : (
            !data.unavailable && (
              <Button primary onClick={() => setAsking(true)}>
                Apply rules
              </Button>
            )
          ))}
      </div>
      {!asking && <Problem>{act.error}</Problem>}
      {asking && (
        <Confirm title="Apply these rules?" action="Apply rules" busy={act.busy} error={act.error} onYes={() => void act.run('apply')} onClose={() => setAsking(false)}>
          <p>
            New connections without a matching rule will be refused on this machine, for example SSH if you have no rule for
            port 22. Trident removes the rules after a minute unless you choose to keep them.
          </p>
        </Confirm>
      )}
    </>
  );
}

function AddRule({ set }: { set: (data: FirewallState) => void }) {
  const [action, setAction] = useState<'ALLOW' | 'DENY'>('ALLOW');
  const [protocol, setProtocol] = useState<'tcp' | 'udp'>('tcp');
  const [port, setPort] = useState('');
  const [source, setSource] = useState('');
  const [note, setNote] = useState('');
  const add = useAction(async () => {
    const from = source.trim() ? ` from ${source.trim()}` : '';
    set(await call<FirewallState>('POST', '/firewall/rules', { rule: `${action} ${protocol} ${port.trim()}${from}`, note }));
    setPort('');
    setSource('');
    setNote('');
  });
  return (
    <form
      className="stack gap"
      onSubmit={(event: FormEvent) => {
        event.preventDefault();
        void add.run();
      }}
    >
      <h3>Add a rule</h3>
      <div className="row end">
        <Choice label="Action" value={action} onValue={setAction} options={[['ALLOW', 'Allow'], ['DENY', 'Refuse']]} />
        <Choice label="Protocol" value={protocol} onValue={setProtocol} options={[['tcp', 'TCP'], ['udp', 'UDP']]} />
        <TextField label="Port" className="short" inputMode="numeric" pattern="[0-9]{1,5}" title="A number between 1 and 65535" placeholder="443" value={port} onValue={setPort} required />
        <TextField label="From" placeholder="Anywhere" value={source} onValue={setSource} maxLength={64} spellCheck={false} />
        <TextField label="Note" placeholder="Website" value={note} onValue={setNote} maxLength={200} />
        <Button type="submit" busy={add.busy} busyText="Adding…">
          Add rule
        </Button>
      </div>
      <Problem>{add.error}</Problem>
    </form>
  );
}

function TestConnection() {
  const [protocol, setProtocol] = useState<'tcp' | 'udp'>('tcp');
  const [port, setPort] = useState('');
  const [source, setSource] = useState('');
  const [answer, setAnswer] = useState<{ allowed: boolean; reason: string } | null>(null);
  const test = useAction(async () => {
    setAnswer(null);
    setAnswer(await call('POST', '/firewall/test', { protocol, port: Number(port), source: source.trim() }));
  });
  return (
    <section>
      <h2>Test a connection</h2>
      <p>See what the rules would do, without sending anything.</p>
      <form
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          void test.run();
        }}
      >
        <div className="row end">
          <Choice label="Protocol" value={protocol} onValue={setProtocol} options={[['tcp', 'TCP'], ['udp', 'UDP']]} />
          <TextField label="Port" className="short" inputMode="numeric" pattern="[0-9]{1,5}" title="A number between 1 and 65535" placeholder="22" value={port} onValue={setPort} required />
        </div>
        <TextField label="From address" placeholder="Any address" value={source} onValue={setSource} maxLength={64} spellCheck={false} />
        <div>
          <Button type="submit" busy={test.busy}>
            Test
          </Button>
        </div>
      </form>
      <div aria-live="polite" className="stack" style={{ marginTop: 14 }}>
        <Problem>{test.error}</Problem>
        {answer && (
          <div className="answer">
            <h3>{answer.allowed ? 'Allowed' : 'Refused'}</h3>
            <p>{answer.reason}</p>
          </div>
        )}
      </div>
    </section>
  );
}

function Blocked({ data, set }: { data: FirewallState; set: (data: FirewallState) => void }) {
  const { isAdmin } = useSession();
  const [address, setAddress] = useState('');
  const [minutes, setMinutes] = useState('1440');
  const [reason, setReason] = useState('');
  const block = useAction(async () => {
    const body = { address, reason, minutes: minutes ? Number(minutes) : null };
    set(await call<FirewallState>('POST', '/blocked', body));
    setAddress('');
    setReason('');
  });
  const unblock = useAction(async (id: number) => set(await call<FirewallState>('DELETE', `/blocked/${id}`)));
  return (
    <section>
      <h2>Blocked addresses</h2>
      <p>Trident adds attackers here by itself. They can't reach this dashboard or its API.</p>
      <Problem>{unblock.error}</Problem>
      {data.blocked.length > 0 ? (
        <div className="scroll">
          <table className="fold">
            <thead>
              <tr>
                <th>Address</th>
                <th>Reason</th>
                <th>Blocked by</th>
                <th>Since</th>
                <th>Ends</th>
                {isAdmin && <th><span className="hidden">Actions</span></th>}
              </tr>
            </thead>
            <tbody>
              {data.blocked.map((item) => (
                <tr key={item.id}>
                  <th scope="row" className="address">
                    {item.address}
                  </th>
                  <td data-name="Reason">
                    {item.incident_id ? <a href={`#incident-${item.incident_id}`}>{item.reason}</a> : item.reason}
                  </td>
                  <td data-name="Blocked by">{item.created_by}</td>
                  <td data-name="Since">
                    <Time at={item.created_at} relative />
                  </td>
                  <td data-name="Ends" className="nowrap">
                    {item.expires_at ? until(item.expires_at) : 'Never'}
                  </td>
                  {isAdmin && (
                    <td className="actions">
                      <Button small disabled={unblock.busy} aria-label={`Unblock ${item.address}`} onClick={() => void unblock.run(item.id)}>
                        Unblock
                      </Button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty title="Nobody is blocked" />
      )}
      {isAdmin && (
        <form
          className="stack"
          style={{ marginTop: 20 }}
          onSubmit={(event: FormEvent) => {
            event.preventDefault();
            void block.run();
          }}
        >
          <h3>Block an address</h3>
          <div className="row end">
            <TextField label="Address or network" placeholder="203.0.113.0/24" value={address} onValue={setAddress} maxLength={64} spellCheck={false} required />
            <TextField label="Reason" value={reason} onValue={setReason} maxLength={255} />
            <Choice
              label="For how long?"
              value={minutes}
              onValue={setMinutes}
              options={[
                ['60', '1 hour'],
                ['1440', '1 day'],
                ['10080', '1 week'],
                ['43200', '30 days'],
                ['', 'Until I unblock it'],
              ]}
            />
            <Button type="submit" busy={block.busy} busyText="Blocking…">
              Block
            </Button>
          </div>
          <Problem>{block.error}</Problem>
        </form>
      )}
    </section>
  );
}
