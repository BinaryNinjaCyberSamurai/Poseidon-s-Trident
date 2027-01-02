import { useState } from 'react';
import { call, fileForm, type Body } from '../api';
import { Severity } from '../components/Severity';
import { Button, Choice, Empty, FileDrop, PageHead, Problem, Ready, Time } from '../components/ui';
import { bytes, count, number, percent } from '../format';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { Model, TrafficReport, Verdict } from '../types';

const FEATURES: Record<string, string> = {
  connections: 'Connections',
  hosts: 'Different machines',
  ports: 'Different ports',
  packets_per_second: 'Packets a second',
  bytes_sent: 'Sent',
  bytes_received: 'Received',
  average_packet: 'Average packet size',
  unanswered_share: 'Connections without an answer',
  login_share: 'Connections to sign-in ports',
  sent_share: 'Share of traffic going out',
};

function measured(name: string, value: number): string {
  if (name.startsWith('bytes') || name === 'average_packet') return bytes(value);
  return name.endsWith('share') ? percent(value) : number(Math.round(value));
}

export function TrafficPage() {
  const { isAdmin } = useSession();
  const [report, setReport] = useState<TrafficReport | null>(null);
  const [seconds, setSeconds] = useState('15');
  const check = useAction(async (body: Body) => {
    setReport(null);
    setReport(await call<TrafficReport>('POST', '/traffic/check', body));
  });
  const record = useAction(async () => {
    setReport(null);
    setReport(await call<TrafficReport>('POST', '/traffic/record', { seconds: Number(seconds) }));
  });
  const busy = check.busy || record.busy;
  return (
    <>
      <PageHead title="Traffic analysis">
        A machine learning model looks at who starts connections, how many and where to. It recognises port scans, password
        guessing, floods and large amounts of data leaving.
      </PageHead>
      <div className="split">
        <section>
          <h2>Check a recording</h2>
          <p>Nothing is stored or blocked.</p>
          <FileDrop
            title={check.busy ? 'Analysing…' : 'Choose a capture file'}
            hint=".pcap or .pcapng, for example from Wireshark or tcpdump"
            accept=".pcap,.pcapng,.cap"
            disabled={busy}
            onFiles={([file]) => void check.run(fileForm(file!))}
          />
          <p style={{ marginTop: 14 }}>Or try a recording of:</p>
          <div className="row">
            {(
              [
                ['port-scan', 'A port scan'],
                ['password-guessing', 'Password guessing'],
                ['everyday-browsing', 'Everyday browsing'],
              ] as const
            ).map(([sample, label]) => (
              <Button key={sample} small disabled={busy} onClick={() => void check.run({ sample })}>
                {label}
              </Button>
            ))}
          </div>
        </section>
        {isAdmin && (
          <section>
            <h2>Record this machine</h2>
            <p>Trident records live traffic, judges it, and opens an incident for every threat. It needs administrator rights.</p>
            <div className="row end">
              <Choice
                label="For how long?"
                value={seconds}
                onValue={setSeconds}
                disabled={busy}
                options={[
                  ['15', '15 seconds'],
                  ['30', '30 seconds'],
                  ['60', '1 minute'],
                ]}
              />
              <Button busy={record.busy} busyText="Recording…" disabled={check.busy} onClick={() => void record.run()}>
                Start recording
              </Button>
            </div>
          </section>
        )}
      </div>
      <div className="stack" style={{ marginTop: 20 }}>
        <Problem>{check.error || record.error}</Problem>
      </div>
      {report && <Report report={report} />}
      <HowItDecides />
    </>
  );
}

function Report({ report }: { report: TrafficReport }) {
  if (!report.windows) {
    return (
      <Empty title={`No connections in ${report.name}`}>
        <p>The recording holds no IP traffic that Trident can judge.</p>
      </Empty>
    );
  }
  return (
    <section aria-live="polite">
      <h2>{report.threats ? `${count(report.threats, 'threat')} in ${report.name}` : `No threats in ${report.name}`}</h2>
      <p>Each result covers what one address did within one minute.</p>
      <ul className="stack">
        {report.verdicts.slice(0, 50).map((verdict, index) => (
          <VerdictCard key={index} verdict={verdict} />
        ))}
      </ul>
    </section>
  );
}

function VerdictCard({ verdict }: { verdict: Verdict }) {
  const open = useAction(async () => {
    const { id } = await call<{ id: number }>('POST', '/incidents', {
      title: `${verdict.label[0]!.toUpperCase()}${verdict.label.slice(1)} from ${verdict.source}`,
      severity: verdict.severity,
      summary: verdict.reasons.join(' '),
      src_ip: verdict.source,
      technique: verdict.technique,
      advice: verdict.advice,
    });
    location.hash = `#incident-${id}`;
  });
  const sure = `${percent(verdict.confidence)} sure`;
  return (
    <li className="answer">
      <div className="row" style={{ justifyContent: 'space-between' }}>
        <h3>
          {verdict.threat
            ? `${verdict.label[0]!.toUpperCase()}${verdict.label.slice(1)}`
            : verdict.label === 'normal'
              ? 'Normal traffic'
              : `Might be ${verdict.label}, but the model isn't sure`}
        </h3>
        {verdict.severity && <Severity value={verdict.severity} />}
      </div>
      <p>
        {verdict.source} to {verdict.target}, <Time at={verdict.start} />, {sure}.
      </p>
      {verdict.reasons.length > 0 && (
        <ul style={{ marginTop: 10, paddingLeft: 20, listStyle: 'disc' }}>
          {verdict.reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      )}
      <details style={{ marginTop: 6 }}>
        <summary>All measurements</summary>
        <dl className="facts" style={{ maxWidth: 460 }}>
          {Object.entries(verdict.values).map(([name, value]) => (
            <div key={name}>
              <dt>{FEATURES[name] ?? name}</dt>
              <dd>{measured(name, value)}</dd>
            </div>
          ))}
        </dl>
      </details>
      <Problem>{open.error}</Problem>
      {verdict.threat && (
        <div style={{ marginTop: 10 }}>
          <Button small busy={open.busy} onClick={() => void open.run()}>
            Open an incident
          </Button>
        </div>
      )}
    </li>
  );
}

function HowItDecides() {
  const model = useData<Model>('/traffic/model');
  return (
    <section>
      <h2>How the model decides</h2>
      <Ready source={model}>
        {(data) => {
          const weights = Object.entries(data.importance).sort((a, b) => b[1] - a[1]);
          const heaviest = weights[0]?.[1] ?? 1;
          return (
            <>
              <p>
                It is a Random Forest that learned from {number(data.rows)} minutes of {data.origin}.
                {data.origin === 'generated traffic' &&
                  ' The scores below come from that same kind of traffic, so expect lower ones on a real network. Set TRAINING_DATA to your own labelled traffic to fit the model to your network.'}
              </p>
              <div className="split">
                <div className="scroll">
                  <table>
                    <caption className="hidden">How well each kind of traffic was recognised</caption>
                    <thead>
                      <tr>
                        <th>Kind of traffic</th>
                        <th className="number">Right when it says so</th>
                        <th className="number">Cases it finds</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.classes.map((item) => (
                        <tr key={item.label}>
                          <th scope="row">{item.label[0]!.toUpperCase() + item.label.slice(1)}</th>
                          <td className="number">{(item.precision * 100).toFixed(1)}%</td>
                          <td className="number">{(item.recall * 100).toFixed(1)}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <figure>
                  <figcaption className="muted" style={{ marginBottom: 10 }}>
                    What the model pays most attention to
                  </figcaption>
                  <dl className="stack" style={{ gap: 9 }}>
                    {weights.slice(0, 6).map(([name, weight]) => (
                      <div key={name}>
                        <dt style={{ display: 'flex', justifyContent: 'space-between' }}>
                          {FEATURES[name]} <span>{percent(weight)}</span>
                        </dt>
                        <dd className="meter" style={{ marginTop: 4 }}>
                          <span style={{ width: `${(weight / heaviest) * 100}%` }} />
                        </dd>
                      </div>
                    ))}
                  </dl>
                </figure>
              </div>
            </>
          );
        }}
      </Ready>
    </section>
  );
}
