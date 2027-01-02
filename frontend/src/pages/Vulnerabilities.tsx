import { useEffect, useState, type FormEvent } from 'react';
import { call } from '../api';
import { Severity } from '../components/Severity';
import { Button, Empty, FileDrop, PageHead, Problem, Ready, TextField, Time } from '../components/ui';
import { count } from '../format';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { Rating, Scan, Scans } from '../types';

const ORDER: Rating[] = ['critical', 'high', 'medium', 'low', 'info', 'unrated'];
const WORDS: Record<Rating, string> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
  info: 'for information',
  unrated: 'not rated',
};

export function VulnerabilitiesPage() {
  const { isAdmin } = useSession();
  const [fast, setFast] = useState(false);
  const scans = useData<Scans>('/scans', fast ? 2 : 20);
  const [target, setTarget] = useState('localhost');
  const running = scans.data?.scans.some((scan) => scan.status === 'running') ?? false;
  useEffect(() => setFast(running), [running]);
  const start = useAction(async (body: FormData | { target: string }) => {
    await call('POST', '/scans', body);
    await scans.reload();
  });
  const allowed = scans.data?.allowed ?? [];
  return (
    <>
      <PageHead title="Vulnerabilities">
        Find services that shouldn't be reachable, and packages with known security problems.
      </PageHead>
      {isAdmin && (
        <div className="split">
          <section>
            <h2>Scan a machine</h2>
            <p>Looks for open ports. Only scan machines you own or have permission to test.</p>
            <form
              className="row end"
              onSubmit={(event: FormEvent) => {
                event.preventDefault();
                void start.run({ target });
              }}
            >
              <div style={{ flex: '1 1 200px' }}>
                <TextField
                  label="Address or host name"
                  hint={`Trident may scan ${allowed.join(', ') || 'this machine'}. SCAN_ALLOWED_TARGETS adds more.`}
                  value={target}
                  onValue={setTarget}
                  maxLength={253}
                  spellCheck={false}
                  autoCapitalize="none"
                  required
                />
              </div>
              <Button primary type="submit" busy={start.busy} style={{ alignSelf: 'start', marginTop: 27 }}>
                Scan
              </Button>
            </form>
          </section>
          <section>
            <h2>Check packages</h2>
            <p>Looks up the exact versions in the advisories of PyPI and npm.</p>
            <FileDrop
              title="Choose dependency files"
              hint="requirements.txt or package-lock.json"
              accept=".txt,.json"
              multiple
              disabled={start.busy}
              onFiles={(files) => {
                const form = new FormData();
                for (const file of files) form.append('files', file);
                void start.run(form);
              }}
            />
          </section>
        </div>
      )}
      <div className="stack" style={{ marginTop: 16 }}>
        <Problem>{start.error}</Problem>
      </div>
      <Ready source={scans}>
        {(data) =>
          data.scans.length ? (
            <>
              <section aria-live="polite">
                <ScanReport scan={data.scans[0]!} />
              </section>
              {data.scans.length > 1 && (
                <section>
                  <h2>Earlier scans</h2>
                  {data.scans.slice(1).map((scan) => (
                    <details key={scan.id}>
                      <summary>
                        {scan.target}, <Time at={scan.started_at} />, {scan.status === 'done' ? count(scan.findings.length, 'finding') : scan.status === 'failed' ? 'failed' : 'running'}
                      </summary>
                      <ScanReport scan={scan} />
                    </details>
                  ))}
                </section>
              )}
            </>
          ) : (
            <div className="gap">
              <Empty title="No scans yet">
                <p>{isAdmin ? 'Start with this machine. It takes less than a minute.' : 'Ask an admin to run the first scan.'}</p>
              </Empty>
            </div>
          )
        }
      </Ready>
    </>
  );
}

function tally(scan: Scan): string {
  return ORDER.map((rating) => [rating, scan.findings.filter((finding) => finding.severity === rating).length] as const)
    .filter(([, total]) => total)
    .map(([rating, total]) => `${total} ${WORDS[rating]}`)
    .join(', ');
}

function ScanReport({ scan }: { scan: Scan }) {
  if (scan.status === 'running') {
    return (
      <>
        <h2>Scanning {scan.target}</h2>
        <p>Started <Time at={scan.started_at} relative /> with {scan.engine}. You can leave this page.</p>
      </>
    );
  }
  if (scan.status === 'failed') {
    return (
      <>
        <h2>The scan of {scan.target} failed</h2>
        <Problem>{scan.error}</Problem>
      </>
    );
  }
  return (
    <>
      <h2>{scan.findings.length ? `${count(scan.findings.length, 'finding')} for ${scan.target}` : `Nothing found for ${scan.target}`}</h2>
      <p>
        {scan.findings.length > 0 && `${tally(scan)}. `}
        Scanned <Time at={scan.started_at} relative /> with {scan.engine}.{scan.summary && ` ${scan.summary}.`}
      </p>
      <ul className="findings">
        {scan.findings.map((finding) => (
          <li key={finding.id}>
            <Severity value={finding.severity} />
            <div>
              <h3>{finding.title}</h3>
              <p>{finding.detail}</p>
              {finding.fix && <p>{finding.fix}</p>}
              {finding.reference.startsWith('https://') && (
                <a href={finding.reference} target="_blank" rel="noreferrer">
                  Read the advisory
                  <span className="hidden"> for {finding.title}</span>
                </a>
              )}
            </div>
          </li>
        ))}
      </ul>
    </>
  );
}
