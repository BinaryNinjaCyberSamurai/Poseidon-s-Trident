import { useState } from 'react';
import { download, get } from '../api';
import { Button, PageHead, Problem, Ready, Time } from '../components/ui';
import { count } from '../format';
import { useAction, useData } from '../hooks';
import type { Activity } from '../types';

export function ActivityPage() {
  const activity = useData<Activity>('/activity', 20);
  const [older, setOlder] = useState<Activity['entries']>([]);
  const [next, setNext] = useState<number | null>();
  const [check, setCheck] = useState<{ intact: boolean; checked: number; broken_at: number | null } | null>(null);
  const more = useAction(async () => {
    const page = await get<Activity>(`/activity?before=${next ?? activity.data?.next}`);
    setOlder([...older, ...page.entries]);
    setNext(page.next);
  });
  const verify = useAction(async () => setCheck(await get('/activity/verify')));
  const save = useAction(async () => {
    await download('GET', '/activity/export');
    await activity.reload();
  });
  return (
    <>
      <PageHead
        title="Activity log"
        action={
          <>
            <Button busy={verify.busy} busyText="Checking…" onClick={() => void verify.run()}>
              Check for tampering
            </Button>
            <Button busy={save.busy} busyText="Exporting…" onClick={() => void save.run()}>
              Export as CSV
            </Button>
          </>
        }
      >
        Who did what. Every entry is signed together with the one before it, so a changed or deleted entry shows.
      </PageHead>
      <div className="stack">
        <Problem>{verify.error || save.error}</Problem>
        <div aria-live="polite">
          {check &&
            (check.intact ? (
              <div className="answer">
                <h3>Nobody changed the log</h3>
                <p>All {count(check.checked, 'signature')} are right.</p>
              </div>
            ) : (
              <Problem>
                <strong>The log was changed.</strong> Entry {check.broken_at} doesn't match its signature. Compare it with an
                earlier export or a database backup.
              </Problem>
            ))}
        </div>
      </div>
      <Ready source={activity}>
        {(data) => {
          const newest = new Set(data.entries.map((entry) => entry.id));
          const rows = [...data.entries, ...older.filter((entry) => !newest.has(entry.id))];
          const following = next === undefined ? data.next : next;
          return (
            <>
              <div className="scroll">
                <table className="fold">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Who</th>
                      <th>What</th>
                      <th>From</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((entry) => (
                      <tr key={entry.id}>
                        <td>
                          <Time at={entry.at} />
                        </td>
                        <td data-name="Who">{entry.actor}</td>
                        <td>
                          <div>
                            {entry.action}
                            {entry.detail && <span className="muted" style={{ display: 'block', overflowWrap: 'anywhere' }}>{entry.detail}</span>}
                          </div>
                        </td>
                        <td data-name="From" className="address">
                          {entry.ip}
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
                    Show older entries
                  </Button>
                </p>
              )}
            </>
          );
        }}
      </Ready>
    </>
  );
}
