import { useState, type FormEvent } from 'react';
import { call } from '../api';
import { Button, Empty, PageHead, Problem, Ready, Switch, TextField, Time } from '../components/ui';
import { count, number } from '../format';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { Intel, Lookup } from '../types';

const KINDS: Record<string, string> = {
  ip: 'address',
  network: 'network',
  domain: 'domain',
  url: 'link',
  hash: 'file hash',
};

export function IntelligencePage() {
  const intel = useData<Intel>('/intel', 30);
  return (
    <>
      <PageHead title="Threat intelligence">
        Lists of addresses, domains and files that are known to be bad. Trident checks every visitor and every connection of
        this machine against them.
      </PageHead>
      <LookUp />
      <Ready source={intel}>{(data) => <Lists data={data} set={intel.set} reload={intel.reload} />}</Ready>
    </>
  );
}

function LookUp() {
  const [value, setValue] = useState('');
  const [answer, setAnswer] = useState<Lookup | null>(null);
  const look = useAction(async () => {
    setAnswer(null);
    setAnswer(await call<Lookup>('POST', '/intel/lookup', { value }));
  });
  return (
    <section className="stack" aria-label="Look something up">
      <form
        className="row end"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          void look.run();
        }}
      >
        <div style={{ flex: '1 1 320px', maxWidth: 560 }}>
          <TextField label="Is this known to be bad?" placeholder="An address, domain, link or file hash" value={value} onValue={setValue} maxLength={512} spellCheck={false} autoCapitalize="none" required />
        </div>
        <Button primary type="submit" busy={look.busy} busyText="Looking…">
          Look up
        </Button>
      </form>
      <Problem>{look.error}</Problem>
      <div aria-live="polite">
        {answer && (
          <div className="answer">
            <h3 style={{ overflowWrap: 'anywhere' }}>
              {answer.matches.length ? `${answer.value} is known to be bad` : `${answer.value} isn't on any list`}
            </h3>
            {answer.matches.length ? (
              answer.matches.map((match) => {
                const lists = match.sources.filter((source) => source !== 'Added by hand');
                return (
                  <p key={match.indicator}>
                    {lists.length ? `Listed by ${lists.join(' and ')}` : 'Someone added it by hand'}
                    {match.indicator !== answer.value && ` as ${match.indicator}`}.
                  </p>
                );
              })
            ) : (
              <p>
                {answer.indicators
                  ? `Trident compared this ${KINDS[answer.kind]} with ${number(answer.indicators)} known-bad entries. That doesn't prove it is safe.`
                  : 'Trident has nothing to compare it with yet. Turn on a list below first.'}
              </p>
            )}
          </div>
        )}
      </div>
    </section>
  );
}

function Lists({ data, set, reload }: { data: Intel; set: (data: Intel) => void; reload: () => Promise<void> }) {
  const { isAdmin } = useSession();
  const [pending, setPending] = useState('');
  const [value, setValue] = useState('');
  const [note, setNote] = useState('');
  const change = useAction(async (key: string, enabled: boolean) => {
    setPending(key);
    try {
      set(await call<Intel>('PUT', `/intel/feeds/${key}`, { enabled }));
    } finally {
      setPending('');
    }
  });
  const add = useAction(async () => {
    await call('POST', '/intel/indicators', { value, note });
    setValue('');
    setNote('');
    await reload();
  });
  const remove = useAction(async (id: number) => {
    await call('DELETE', `/intel/indicators/${id}`);
    await reload();
  });
  const bad = data.connections.filter((item) => item.known_bad).length;
  return (
    <>
      <section>
        <h2>Public lists</h2>
        <p>Free lists, kept up to date by others. Trident downloads the ones you turn on once a day.</p>
        <Problem>{change.error}</Problem>
        <div className="scroll">
          <table className="fold">
            <thead>
              <tr>
                <th>List</th>
                <th className="number">Entries</th>
                <th>Updated</th>
                <th>On</th>
              </tr>
            </thead>
            <tbody>
              {data.feeds.map((feed) => (
                <tr key={feed.key}>
                  <th scope="row">
                    <div>
                      {feed.name}
                      <span className="muted" style={{ display: 'block', fontWeight: 400 }}>
                        {feed.credit}
                      </span>
                      {feed.error && <Problem>{feed.error}</Problem>}
                    </div>
                  </th>
                  <td data-name="Entries" className="number">
                    {feed.enabled ? number(feed.indicators) : ''}
                  </td>
                  <td data-name="Updated">
                    {pending === feed.key ? 'Downloading…' : feed.enabled && feed.refreshed_at ? <Time at={feed.refreshed_at} relative /> : ''}
                  </td>
                  <td data-name="On">
                    <Switch label={feed.name} on={feed.enabled} disabled={!isAdmin || change.busy} onChange={(on) => void change.run(feed.key, on)} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="split gap">
        <section>
          <h2>Connections of this machine</h2>
          <p>
            {data.limited ??
              (data.connections.length
                ? bad
                  ? `${count(bad, 'connection goes', 'connections go')} to a known-bad address.`
                  : 'None of them goes to a known-bad address.'
                : 'This machine has no connections to other machines right now.')}
          </p>
          {data.connections.length > 0 && (
            <div className="scroll">
              <table>
                <thead>
                  <tr>
                    <th>Program</th>
                    <th>Connected to</th>
                  </tr>
                </thead>
                <tbody>
                  {data.connections.slice(0, 15).map((item) => (
                    <tr key={`${item.program}${item.address}${item.port}`}>
                      <td>{item.program}</td>
                      <td>
                        {item.address} port {item.port}
                        {item.known_bad && <strong> Known to be bad</strong>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
        <section>
          <h2>Added by hand</h2>
          <p>For addresses, domains, links and file hashes that you know are bad.</p>
          {isAdmin && (
            <form
              className="stack"
              onSubmit={(event: FormEvent) => {
                event.preventDefault();
                void add.run();
              }}
            >
              <TextField label="What to add" placeholder="bad-site.example" value={value} onValue={setValue} maxLength={512} spellCheck={false} autoCapitalize="none" required />
              <TextField label="Why?" placeholder="Used in the phishing email of 3 June" value={note} onValue={setNote} maxLength={255} />
              <Problem>{add.error || remove.error}</Problem>
              <div>
                <Button type="submit" busy={add.busy} busyText="Adding…">
                  Add
                </Button>
              </div>
            </form>
          )}
          {data.indicators.length ? (
            <table style={{ marginTop: 16 }}>
              <tbody>
                {data.indicators.map((item) => (
                  <tr key={item.id}>
                    <td style={{ overflowWrap: 'anywhere' }}>
                      <strong>{item.value}</strong>
                      {item.note && <span className="muted" style={{ display: 'block' }}>{item.note}</span>}
                    </td>
                    {isAdmin && (
                      <td className="actions">
                        <Button small disabled={remove.busy} aria-label={`Remove ${item.value}`} onClick={() => void remove.run(item.id)}>
                          Remove
                        </Button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            !isAdmin && <Empty title="Nothing added yet" />
          )}
        </section>
      </div>
    </>
  );
}
