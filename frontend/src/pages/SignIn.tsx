import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { ApiError, call, session as askSession } from '../api';
import { Button, PasswordField, Problem, TextField } from '../components/ui';
import { useAction } from '../hooks';
import logo from '../logo-large.webp';
import type { Session } from '../types';

function Gate({ title, intro, children }: { title: string; intro: ReactNode; children: ReactNode }) {
  useEffect(() => {
    document.title = `${title}, Poseidon's Trident`;
  }, [title]);
  return (
    <div className="gate">
      <aside className="art" aria-label="Poseidon's Trident">
        <img src={logo} width="1000" height="1000" alt="Poseidon with his trident, behind a shield that carries a trident over waves" />
        <p>Secure your digital waters</p>
      </aside>
      <main>
        <h1>{title}</h1>
        <p>{intro}</p>
        {children}
      </main>
    </div>
  );
}

const submit = (work: () => Promise<unknown>) => (event: FormEvent) => {
  event.preventDefault();
  void work();
};

export function SignIn({
  session,
  message,
  onDone,
  onRegister,
}: {
  session: Session;
  message: string;
  onDone: (session: Session) => void;
  onRegister: () => void;
}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [asksCode, setAsksCode] = useState(false);
  const [forgot, setForgot] = useState(false);
  const signIn = useAction(async () => {
    try {
      onDone(await askSession('/login', { username, password, code }));
    } catch (problem) {
      if (problem instanceof ApiError && problem.code === 'code_needed') {
        setAsksCode(true);
        return;
      }
      setCode('');
      throw problem;
    }
  });

  if (asksCode) {
    return (
      <Gate title="Enter your code" intro="Open your authenticator app and type the six digits it shows for Poseidon's Trident.">
        <form onSubmit={submit(signIn.run)}>
          <Problem>{signIn.error}</Problem>
          <TextField
            key="code"
            label="Code"
            hint="Lost your phone? Type one of your recovery codes instead."
            value={code}
            onValue={setCode}
            autoComplete="one-time-code"
            autoFocus
            required
            maxLength={24}
          />
          <Button primary type="submit" busy={signIn.busy} busyText="Checking…">
            Sign in
          </Button>
          <button
            type="button"
            className="link"
            style={{ justifySelf: 'start' }}
            onClick={() => {
              setAsksCode(false);
              setPassword('');
              signIn.clear();
            }}
          >
            Use another account
          </button>
        </form>
      </Gate>
    );
  }

  return (
    <Gate title="Sign in" intro={message || 'Detect attacks, block them and keep the record.'}>
      <form onSubmit={submit(signIn.run)}>
        <Problem>{signIn.error}</Problem>
        <TextField label="User name" value={username} onValue={setUsername} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus required />
        <PasswordField label="Password" value={password} onValue={setPassword} autoComplete="current-password" required />
        <Button primary type="submit" busy={signIn.busy} busyText="Checking…">
          Sign in
        </Button>
      </form>
      <div className="after">
        <button type="button" className="link" aria-expanded={forgot} onClick={() => setForgot(!forgot)}>
          Forgot your password?
        </button>
        {forgot && (
          <p>
            Ask an admin to reset it under People. If nobody can sign in any more, run{' '}
            <code>python auth.py reset-password your-name</code> on the server.
          </p>
        )}
        {session.registration && (
          <p>
            No account yet?{' '}
            <button type="button" className="link" onClick={onRegister}>
              Create one
            </button>
          </p>
        )}
      </div>
    </Gate>
  );
}

function NameAndPassword({
  session,
  username,
  password,
  onUsername,
  onPassword,
}: {
  session: Session;
  username: string;
  password: string;
  onUsername: (value: string) => void;
  onPassword: (value: string) => void;
}) {
  return (
    <>
      <TextField label="User name" value={username} onValue={onUsername} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus required />
      <PasswordField
        label="Password"
        hint={`At least ${session.password_min_length} characters. A few unrelated words work well.`}
        value={password}
        onValue={onPassword}
        autoComplete="new-password"
        minLength={session.password_min_length}
        required
      />
    </>
  );
}

export function SetUp({ session, onDone }: { session: Session; onDone: (session: Session) => void }) {
  const code = useRef(/^#setup=([\w-]+)$/.exec(location.hash)?.[1] ?? '').current;
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const create = useAction(async () => {
    const next = await askSession('/setup', { code, username, password });
    history.replaceState(null, '', '#overview');
    onDone(next);
  });
  if (!code) {
    return (
      <Gate title="Almost there" intro="Trident is running, but nobody has an account yet.">
        <p className="after">
          When Trident started, it printed a link for creating the first admin account. Open that link. With Docker, you
          can find it with <code>docker compose logs</code>.
        </p>
      </Gate>
    );
  }
  return (
    <Gate title="Create your admin account" intro="This account can change everything, so choose a password you don't use anywhere else.">
      <form onSubmit={submit(create.run)}>
        <Problem>{create.error}</Problem>
        <NameAndPassword session={session} username={username} password={password} onUsername={setUsername} onPassword={setPassword} />
        <Button primary type="submit" busy={create.busy} busyText="Creating…">
          Create account
        </Button>
      </form>
    </Gate>
  );
}

export function Register({ session, onDone }: { session: Session; onDone: (message: string) => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const create = useAction(async () => {
    await call('POST', '/register', { username, password });
    onDone('Your account is ready. Sign in to start.');
  });
  return (
    <Gate title="Create an account" intro="You can look at everything and use the tools. An admin can give you more rights.">
      <form onSubmit={submit(create.run)}>
        <Problem>{create.error}</Problem>
        <NameAndPassword session={session} username={username} password={password} onUsername={setUsername} onPassword={setPassword} />
        <Button primary type="submit" busy={create.busy} busyText="Creating…">
          Create account
        </Button>
        <button type="button" className="link" style={{ justifySelf: 'start' }} onClick={() => onDone('')}>
          Back to sign in
        </button>
      </form>
    </Gate>
  );
}

export function NewPassword({ session, onDone }: { session: Session; onDone: () => Promise<void> }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const change = useAction(async () => {
    await call('POST', '/account/password', { current, new: next });
    await onDone();
  });
  return (
    <Gate title="Choose a new password" intro="You signed in with a temporary password. Replace it with one that only you know.">
      <form onSubmit={submit(change.run)}>
        <Problem>{change.error}</Problem>
        <PasswordField label="Temporary password" value={current} onValue={setCurrent} autoComplete="current-password" required />
        <PasswordField
          label="New password"
          hint={`At least ${session.password_min_length} characters. A few unrelated words work well.`}
          value={next}
          onValue={setNext}
          autoComplete="new-password"
          minLength={session.password_min_length}
          required
        />
        <Button primary type="submit" busy={change.busy} busyText="Saving…">
          Save password
        </Button>
      </form>
    </Gate>
  );
}
