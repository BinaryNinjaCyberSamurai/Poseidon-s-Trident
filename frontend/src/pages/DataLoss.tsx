import { useState } from 'react';
import { call, fileForm, type Body } from '../api';
import { Severity } from '../components/Severity';
import { Button, Copy, Empty, Field, FileDrop, PageHead, Problem } from '../components/ui';
import { count } from '../format';
import { useAction } from '../hooks';
import type { DlpReport } from '../types';

const SAMPLE = `Hi team,

Please refund order 4471-2200-18. The customer is Dana Whitfield
(dana.whitfield@example.com, phone 780-555-0142).
Card: 4111 1111 1111 1111, expires 09/29

The new server uses password=Harbour-Light-42
and the key AKIAIOSFODNN7EXAMPLE.`;

export function DataLossPage() {
  const [text, setText] = useState('');
  const [report, setReport] = useState<DlpReport | null>(null);
  const scan = useAction(async (body: Body) => {
    setReport(null);
    setReport(await call<DlpReport>('POST', '/dlp', body));
  });
  return (
    <>
      <PageHead title="Data loss prevention">
        Check a message or file before you send it. Trident finds card numbers, passwords, keys and personal data, and gives
        you a copy with all of it masked. Nothing you check is stored.
      </PageHead>
      <div className="split">
        <section className="stack">
          <Field label="Text to check">
            {(props) => (
              <textarea
                {...props}
                className="input"
                placeholder="Paste an email, a chat message or part of a file"
                value={text}
                maxLength={1_000_000}
                onChange={(event) => setText(event.target.value)}
              />
            )}
          </Field>
          <div className="row">
            <Button primary busy={scan.busy} busyText="Checking…" disabled={!text} onClick={() => void scan.run({ text })}>
              Check text
            </Button>
            <Button
              disabled={scan.busy}
              onClick={() => {
                setText(SAMPLE);
                void scan.run({ text: SAMPLE });
              }}
            >
              Try a sample
            </Button>
          </div>
          <FileDrop title="Or choose a text file" hint="CSV, log, JSON, code or any other text" disabled={scan.busy} onFiles={([file]) => void scan.run(fileForm(file!))} />
          <Problem>{scan.error}</Problem>
        </section>
        <section aria-live="polite">
          {report ? (
            report.matches.length ? (
              <>
                <h2>{count(report.matches.length, 'thing')} to take out first</h2>
                <p>{report.name && `In ${report.name}.`}</p>
                <div className="scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Severity</th>
                        <th>Found</th>
                        <th className="number">Line</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.matches.slice(0, 200).map((match, index) => (
                        <tr key={index}>
                          <td>
                            <Severity value={match.severity} />
                          </td>
                          <td>
                            {match.label}
                            <span className="evidence">{match.preview}</span>
                          </td>
                          <td className="number">{match.line}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="row" style={{ margin: '24px 0 10px', justifyContent: 'space-between' }}>
                  <h3>Safe copy</h3>
                  <Copy text={report.redacted} label="Copy text" />
                </div>
                <pre className="output" tabIndex={0} aria-label="Masked text">
                  {report.redacted.slice(0, 20_000)}
                </pre>
              </>
            ) : (
              <Empty title="Nothing sensitive found">
                <p>Trident looks for patterns, so it can miss things that only a person would recognise, such as a secret plan.</p>
              </Empty>
            )
          ) : (
            <Empty title="Results show up here">
              <p>
                Payment cards, bank accounts, US Social Security numbers, Canadian SINs, passwords, private keys, access tokens,
                email addresses and phone numbers.
              </p>
            </Empty>
          )}
        </section>
      </div>
    </>
  );
}
