import { useState, type FormEvent } from 'react';
import { call } from '../api';
import { Button, Choice, Copy, Dialog, PageHead, PasswordField, Problem, Ready, TextField, Time } from '../components/ui';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { Tokens } from '../types';

export function AccountPage() {
  const { user } = useSession();
  return (
    <>
      <PageHead title="Your account">
        Signed in as {user.username}, {user.role === 'admin' ? 'an admin' : 'a user'}.
      </PageHead>
      <div className="split">
        <Password />
        <TwoFactor />
      </div>
      <ApiTokens />
    </>
  );
}

function Password() {
  const { session } = useSession();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [saved, setSaved] = useState(false);
  const change = useAction(async () => {
    setSaved(false);
    await call('POST', '/account/password', { current, new: next });
    setCurrent('');
    setNext('');
    setSaved(true);
  });
  return (
    <section>
      <h2>Password</h2>
      <p>Changing it signs you out everywhere else and ends your API tokens.</p>
      <form
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          void change.run();
        }}
      >
        <PasswordField label="Current password" value={current} onValue={setCurrent} autoComplete="current-password" required />
        <PasswordField label="New password" hint={`At least ${session.password_min_length} characters.`} value={next} onValue={setNext} autoComplete="new-password" minLength={session.password_min_length} required />
        <Problem>{change.error}</Problem>
        <div className="row">
          <Button type="submit" busy={change.busy} busyText="Saving…">
            Change password
          </Button>
          <span role="status">{saved && 'Password changed'}</span>
        </div>
      </form>
    </section>
  );
}

function TwoFactor() {
  const { user } = useSession();
  const [open, setOpen] = useState(false);
  return (
    <section>
      <h2>Two-factor sign-in</h2>
      <p>
        {user.two_factor
          ? 'It is on. Signing in takes your password and a code from your phone.'
          : 'It is off. With it, a stolen password is not enough to get into your account.'}
      </p>
      <Button primary={!user.two_factor} onClick={() => setOpen(true)}>
        {user.two_factor ? 'Turn off' : 'Turn on'}
      </Button>
      {open && (user.two_factor ? <TurnOff onClose={() => setOpen(false)} /> : <TurnOn onClose={() => setOpen(false)} />)}
    </section>
  );
}

function TurnOff({ onClose }: { onClose: () => void }) {
  const { refresh } = useSession();
  const [password, setPassword] = useState('');
  const stop = useAction(async () => {
    await call('POST', '/account/two-factor/stop', { password });
    onClose();
    await refresh();
  });
  return (
    <Dialog title="Turn off two-factor sign-in?" onClose={onClose}>
      <form
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          void stop.run();
        }}
      >
        <p>After this, anyone with your password can sign in as you.</p>
        <PasswordField label="Your password" value={password} onValue={setPassword} autoComplete="current-password" required autoFocus />
        <Problem>{stop.error}</Problem>
        <div className="row">
          <Button primary type="submit" busy={stop.busy}>
            Turn off
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  );
}

function TurnOn({ onClose }: { onClose: () => void }) {
  const { refresh } = useSession();
  const [password, setPassword] = useState('');
  const [key, setKey] = useState<{ secret: string; picture: string } | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[]>([]);
  const start = useAction(async () => setKey(await call('POST', '/account/two-factor/start', { password })));
  const finish = useAction(async () => {
    setCodes((await call<{ recovery_codes: string[] }>('POST', '/account/two-factor/finish', { code })).recovery_codes);
  });
  const close = () => {
    onClose();
    if (codes.length) void refresh();
  };
  const steps = (work: () => Promise<unknown>) => (event: FormEvent) => {
    event.preventDefault();
    void work();
  };
  if (codes.length) {
    return (
      <Dialog title="Save your recovery codes" onClose={close}>
        <div className="stack">
          <p>
            Two-factor sign-in is on. If you lose your phone, each of these codes lets you in once. Keep them somewhere safe. They
            won't be shown again.
          </p>
          <ul className="once codes">
            {codes.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
          <div className="row">
            <Copy text={codes.join('\n')} label="Copy codes" />
            <Button small primary onClick={close}>
              I saved them
            </Button>
          </div>
        </div>
      </Dialog>
    );
  }
  return (
    <Dialog title="Turn on two-factor sign-in" onClose={close}>
      {key ? (
        <form onSubmit={steps(finish.run)}>
          <p>Scan this with an authenticator app, such as Aegis, Google Authenticator or 1Password.</p>
          <img className="qr" src={key.picture} alt="QR code for your authenticator app" />
          <p className="muted">
            Can't scan it? Type this key instead: <code>{key.secret}</code>
          </p>
          <TextField label="The six digits it shows now" inputMode="numeric" autoComplete="one-time-code" maxLength={7} value={code} onValue={setCode} required autoFocus />
          <Problem>{finish.error}</Problem>
          <div>
            <Button primary type="submit" busy={finish.busy} busyText="Checking…">
              Turn on
            </Button>
          </div>
        </form>
      ) : (
        <form onSubmit={steps(start.run)}>
          <p>You need an authenticator app on your phone. First, confirm that it is you.</p>
          <PasswordField label="Your password" value={password} onValue={setPassword} autoComplete="current-password" required autoFocus />
          <Problem>{start.error}</Problem>
          <div className="row">
            <Button primary type="submit" busy={start.busy}>
              Continue
            </Button>
            <Button onClick={onClose}>Cancel</Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

function ApiTokens() {
  const tokens = useData<Tokens>('/account/tokens');
  const [name, setName] = useState('');
  const [scope, setScope] = useState('events');
  const [days, setDays] = useState('90');
  const [made, setMade] = useState('');
  const create = useAction(async () => {
    const answer = await call<{ token: string }>('POST', '/account/tokens', { name, scope, days: Number(days) });
    setMade(answer.token);
    setName('');
    await tokens.reload();
  });
  const revoke = useAction(async (id: number) => tokens.set(await call<Tokens>('DELETE', `/account/tokens/${id}`)));
  return (
    <section>
      <h2>API tokens</h2>
      <p>For scripts that use Trident for you, such as one that sends the logs of another server.</p>
      <Ready source={tokens}>
        {(data) => (
          <>
            {data.tokens.length > 0 && (
              <div className="scroll">
                <table className="fold">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>May</th>
                      <th>Last used</th>
                      <th>Expires</th>
                      <th>
                        <span className="hidden">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.tokens.map((item) => (
                      <tr key={item.id}>
                        <th scope="row">{item.name}</th>
                        <td data-name="May">{data.scopes[item.scope]}</td>
                        <td data-name="Last used">{item.last_used_at ? <Time at={item.last_used_at} relative /> : <span className="muted">Never</span>}</td>
                        <td data-name="Expires">
                          <Time at={item.expires_at} />
                        </td>
                        <td className="actions">
                          <Button small disabled={revoke.busy} aria-label={`Revoke ${item.name}`} onClick={() => void revoke.run(item.id)}>
                            Revoke
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <form
              className="stack"
              style={{ marginTop: 18 }}
              onSubmit={(event: FormEvent) => {
                event.preventDefault();
                void create.run();
              }}
            >
              <div className="row end">
                <TextField label="Name" placeholder="Web server logs" value={name} onValue={setName} maxLength={80} required />
                <Choice label="It may" value={scope} onValue={setScope} options={Object.entries(data.scopes).reverse()} />
                <Choice label="Expires after" value={days} onValue={setDays} options={[['30', '30 days'], ['90', '90 days'], ['365', '1 year']]} />
                <Button type="submit" busy={create.busy} busyText="Creating…">
                  Create token
                </Button>
              </div>
              <Problem>{create.error || revoke.error}</Problem>
            </form>
          </>
        )}
      </Ready>
      {made && (
        <Dialog title="Copy your token now" onClose={() => setMade('')}>
          <div className="stack">
            <p>It won't be shown again. Anyone who has it can do what it allows, so treat it like a password.</p>
            <div className="once">{made}</div>
            <div className="row">
              <Copy text={made} label="Copy token" />
              <Button small primary onClick={() => setMade('')}>
                Done
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </section>
  );
}
