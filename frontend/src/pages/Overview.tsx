import { EchoSounder } from '../components/EchoSounder';
import { Severity } from '../components/Severity';
import { Spark } from '../components/Spark';
import { TridentHead } from '../components/Trident';
import { PageHead, Ready, Time } from '../components/ui';
import { ago, bytes, count, duration, number } from '../format';
import { useData } from '../hooks';
import { useSession } from '../session';
import type { Overview } from '../types';

export function OverviewPage() {
  const overview = useData<Overview>('/overview', 10);
  return <Ready source={overview}>{(data) => <Loaded data={data} />}</Ready>;
}

function headline({ active }: Overview): string {
  if (!active.length) return 'All clear';
  return active.length === 1 ? 'One incident needs attention' : `${number(active.length)} incidents need attention`;
}

function Loaded({ data }: { data: Overview }) {
  const { isAdmin } = useSession();
  const worst = data.active[0];
  const { detect, protect, respond, machine } = data;
  const seen = Object.values(data.counts).reduce((sum, value) => sum + value, 0);
  const failing = detect.feeds.filter((feed) => feed.error);
  return (
    <>
      <PageHead
        title={headline(data)}
        action={
          worst && (
            <a className="button primary" href={`#incident-${worst.id}`}>
              Open the most serious one
            </a>
          )
        }
      >
        {worst
          ? `The most serious is “${worst.title}”${worst.src_ip ? ` from ${worst.src_ip}` : ''}, last seen ${ago(worst.updated_at)}.`
          : seen
            ? `Trident noticed ${count(seen, 'event')} in the last 24 hours and none of them needs you.`
            : 'Trident is watching this machine, its own sign-ins and every request it gets.'}
      </PageHead>

      <EchoSounder events={data.events} now={data.now} />
      <TridentHead />

      <div className="tines">
        <section>
          <h2>Detect</h2>
          <dl className="facts">
            <Fact name="Detection rules" href="#intrusions">
              {detect.rules_on === detect.rules_total
                ? `${detect.rules_on} on`
                : `${detect.rules_on} of ${detect.rules_total} on`}
            </Fact>
            <Fact name="Known-bad addresses" href="#intelligence">
              {failing.length ? 'A feed stopped working' : detect.feeds.length ? number(detect.indicators) : 'No feed is on'}
            </Fact>
            <Fact name="Latest scan" href="#vulnerabilities">
              {detect.last_scan
                ? detect.last_scan.serious
                  ? count(detect.last_scan.serious, 'serious finding')
                  : count(detect.last_scan.findings, 'finding')
                : 'Not done yet'}
            </Fact>
          </dl>
        </section>
        <section>
          <h2>Protect</h2>
          <dl className="facts">
            <Fact name="Firewall rules" href="#firewall">
              {count(protect.rules, 'rule')}, {protect.enforcing ? 'enforced' : 'not enforced'}
            </Fact>
            <Fact name="Blocked addresses" href="#firewall">
              {number(protect.blocked)}
            </Fact>
            <Fact name="Admins with two-factor sign-in" href={isAdmin ? '#people' : undefined}>
              {protect.admins_with_2fa} of {protect.admins}
            </Fact>
          </dl>
        </section>
        <section>
          <h2>Respond</h2>
          <dl className="facts">
            <Fact name="Automatic blocking" href="#response">
              {respond.auto_block ? 'On' : 'Off'}
            </Fact>
            <Fact name="Email alerts" href="#response">
              {respond.email_ready ? 'On' : 'Not set up'}
            </Fact>
            <Fact name="Typical time to resolve" href="#incidents">
              {respond.typical_seconds === null ? 'Nothing resolved yet' : duration(respond.typical_seconds)}
            </Fact>
          </dl>
        </section>
      </div>

      {data.active.length > 0 && (
        <section>
          <h2>Active incidents</h2>
          <div className="scroll">
            <table className="fold">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Incident</th>
                  <th>Address</th>
                  <th className="number">Events</th>
                  <th>Handled by</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {data.active.slice(0, 6).map((item) => (
                  <tr key={item.id}>
                    <td>
                      <Severity value={item.severity} />
                    </td>
                    <th scope="row">
                      <a href={`#incident-${item.id}`}>{item.title}</a>
                    </th>
                    <td data-name="Address" className="address">
                      {item.src_ip ?? 'This machine'}
                    </td>
                    <td data-name="Events" className="number">
                      {number(item.event_count)}
                    </td>
                    <td data-name="Handled by">{item.assignee ?? <span className="muted">Nobody yet</span>}</td>
                    <td data-name="Last seen">
                      <Time at={item.updated_at} relative />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {data.active.length > 6 && (
            <p style={{ marginTop: 12 }}>
              <a href="#incidents">See all {number(data.active.length)}</a>
            </p>
          )}
        </section>
      )}

      <section>
        <h2>This machine</h2>
        <p>
          {machine.name}, {machine.system}, up for {duration(Date.now() / 1000 - machine.up_since)}.{machine.limited && ` ${machine.limited}`}
        </p>
        <Machine history={machine.history} />
      </section>
    </>
  );
}

function Fact({ name, href, children }: { name: string; href?: string; children: React.ReactNode }) {
  return (
    <div>
      <dt>{name}</dt>
      <dd>{href ? <a href={href}>{children}</a> : children}</dd>
    </div>
  );
}

function Machine({ history }: { history: Overview['machine']['history'] }) {
  const latest = history.at(-1);
  if (!latest) return <p className="muted">The first measurement arrives in a few seconds.</p>;
  return (
    <dl className="gauges">
      <Gauge name="Processor" value={`${Math.round(latest.cpu)}%`}>
        <Spark values={history.map((item) => item.cpu)} top={100} />
      </Gauge>
      <Gauge name="Memory" value={`${Math.round(latest.memory)}%`}>
        <Spark values={history.map((item) => item.memory)} top={100} />
      </Gauge>
      <Gauge name="Disk in use" value={`${Math.round(latest.disk)}%`}>
        <span className="meter" style={{ marginTop: 16 }}>
          <span style={{ width: `${latest.disk}%` }} />
        </span>
      </Gauge>
      <Gauge name="Receiving" value={`${bytes(latest.received_per_second)} a second`}>
        <Spark values={history.map((item) => item.received_per_second)} />
      </Gauge>
    </dl>
  );
}

function Gauge({ name, value, children }: { name: string; value: string; children: React.ReactNode }) {
  return (
    <div className="gauge">
      <dt>{name}</dt>
      <dd>
        {value}
        {children}
      </dd>
    </div>
  );
}
