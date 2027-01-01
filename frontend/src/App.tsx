import { useCallback, useEffect, useRef, useState, type ComponentType } from 'react';
import { call, get, readable, session as askSession } from './api';
import { TridentMark } from './components/Trident';
import { Button, Dialog, Problem } from './components/ui';
import { duration } from './format';
import { useRoute } from './hooks';
import { AccountPage } from './pages/Account';
import { ActivityPage } from './pages/Activity';
import { DataLossPage } from './pages/DataLoss';
import { EncryptionPage } from './pages/Encryption';
import { FirewallPage } from './pages/Firewall';
import { IncidentPage } from './pages/Incident';
import { IncidentsPage } from './pages/Incidents';
import { IntelligencePage } from './pages/Intelligence';
import { IntrusionsPage } from './pages/Intrusions';
import { OverviewPage } from './pages/Overview';
import { PeoplePage } from './pages/People';
import { ResponsePage } from './pages/Response';
import { NewPassword, Register, SetUp, SignIn } from './pages/SignIn';
import { TrafficPage } from './pages/Traffic';
import { VulnerabilitiesPage } from './pages/Vulnerabilities';
import { SessionContext } from './session';
import type { Overview, Session } from './types';

interface Page {
  title: string;
  view: ComponentType<{ id: number }>;
  admin?: boolean;
}

const PAGES: Record<string, Page> = {
  overview: { title: 'Overview', view: OverviewPage },
  incidents: { title: 'Incidents', view: IncidentsPage },
  incident: { title: 'Incident', view: IncidentPage },
  intrusions: { title: 'Intrusion detection', view: IntrusionsPage },
  traffic: { title: 'Traffic analysis', view: TrafficPage },
  intelligence: { title: 'Threat intelligence', view: IntelligencePage },
  vulnerabilities: { title: 'Vulnerabilities', view: VulnerabilitiesPage },
  firewall: { title: 'Firewall', view: FirewallPage },
  'data-loss': { title: 'Data loss prevention', view: DataLossPage },
  encryption: { title: 'Encryption', view: EncryptionPage },
  response: { title: 'Automatic response', view: ResponsePage },
  activity: { title: 'Activity log', view: ActivityPage, admin: true },
  people: { title: 'People', view: PeoplePage, admin: true },
  account: { title: 'Your account', view: AccountPage },
};

const MENU: [string, string[]][] = [
  ['', ['overview', 'incidents']],
  ['Detect', ['intrusions', 'traffic', 'intelligence', 'vulnerabilities']],
  ['Protect', ['firewall', 'data-loss', 'encryption']],
  ['Respond', ['response', 'activity', 'people']],
];

export function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [registering, setRegistering] = useState(false);

  const load = useCallback(async () => {
    try {
      setSession(await askSession());
      setError('');
    } catch (problem) {
      setError(readable(problem));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const signedIn = Boolean(session?.user);
  useEffect(() => {
    if (!signedIn) return;
    const ended = () => {
      setMessage('You were signed out. Sign in to go on where you were.');
      void load();
    };
    addEventListener('signed-out', ended);
    return () => removeEventListener('signed-out', ended);
  }, [signedIn, load]);

  if (!session) {
    return (
      <div className="loading" role="status">
        {error ? (
          <div className="stack">
            <Problem>{error}</Problem>
            <Button onClick={() => void load()}>Try again</Button>
          </div>
        ) : (
          'Loading…'
        )}
      </div>
    );
  }
  const enter = (next: Session) => {
    setMessage('');
    setSession(next);
  };
  if (!session.set_up) return <SetUp session={session} onDone={enter} />;
  if (!session.user) {
    return registering ? (
      <Register
        session={session}
        onDone={(text) => {
          setRegistering(false);
          setMessage(text);
        }}
      />
    ) : (
      <SignIn session={session} message={message} onDone={enter} onRegister={() => setRegistering(true)} />
    );
  }
  if (session.user.must_change_password) return <NewPassword session={session} onDone={load} />;

  return (
    <SessionContext value={{ session, user: session.user, isAdmin: session.user.role === 'admin', refresh: load }}>
      <Frame
        session={session}
        onSignOut={async () => {
          await call('POST', '/logout').catch(() => undefined);
          setMessage('');
          await load();
        }}
      />
    </SessionContext>
  );
}

function Frame({ session, onSignOut }: { session: Session; onSignOut: () => Promise<void> }) {
  const route = useRoute();
  const [open, setOpen] = useState(false);
  const active = useActiveIncidents();
  const page = PAGES[route.name] ?? PAGES.overview!;
  const user = session.user!;
  const allowed = !page.admin || user.role === 'admin';
  const View = allowed ? page.view : OverviewPage;

  useEffect(() => {
    document.title = `${page.title}, Poseidon's Trident`;
    setOpen(false);
    window.scrollTo(0, 0);
  }, [page.title, route.id]);

  const item = (name: string) => {
    const current = route.name === name || (name === 'incidents' && route.name === 'incident');
    return (
      <li key={name}>
        <a href={`#${name}`} aria-current={current ? 'page' : undefined} onClick={() => setOpen(false)}>
          {PAGES[name]!.title}
          {name === 'incidents' && active > 0 && (
            <span className="tally">
              {active}
              <span className="hidden"> active</span>
            </span>
          )}
        </a>
      </li>
    );
  };

  return (
    <>
      <a className="skip" href="#main" onClick={(event) => {
        event.preventDefault();
        document.querySelector<HTMLElement>('main h1')?.focus();
      }}>
        Skip to the page
      </a>
      {import.meta.env.MODE === 'demo' && (
        <div className="demo-bar">
          This is a demo with sample data. Nothing here is real, and nothing you change is kept.
        </div>
      )}
      <div className="frame">
        <header className="topbar">
          <Brand />
          <Button small aria-expanded={open} aria-controls="menu" onClick={() => setOpen(true)}>
            Menu
          </Button>
        </header>
        <aside className={`rail ${open ? 'open' : ''}`} id="menu" aria-label="Menu">
          <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'nowrap', paddingRight: 16 }}>
            <Brand />
            {open && (
              <Button small onClick={() => setOpen(false)}>
                Close
              </Button>
            )}
          </div>
          <nav aria-label="Pages">
            {MENU.map(([heading, names]) => (
              <div key={heading}>
                {heading && <h2>{heading}</h2>}
                <ul>{names.filter((name) => !PAGES[name]!.admin || user.role === 'admin').map(item)}</ul>
              </div>
            ))}
          </nav>
          <footer>
            <span>
              Signed in as <strong>{user.username}</strong>
            </span>
            <a href="#account" aria-current={route.name === 'account' ? 'page' : undefined}>
              Your account
            </a>
            <ThemeButton />
            <button type="button" onClick={() => void onSignOut()}>
              Sign out
            </button>
          </footer>
        </aside>
        <main id="main">
          <View key={`${route.name}${route.id}`} id={route.id} />
        </main>
      </div>
      <IdleWatch seconds={session.session_timeout} onSignOut={onSignOut} />
    </>
  );
}

function Brand() {
  return (
    <a className="brand" href="#overview">
      <TridentMark />
      <span>
        Poseidon's
        <br />
        Trident
      </span>
    </a>
  );
}

/** How many incidents need attention, for the menu. */
function useActiveIncidents(): number {
  const [active, setActive] = useState(0);
  useEffect(() => {
    const ask = () => {
      if (document.hidden) return;
      get<Overview>('/overview', true).then(
        (overview) => setActive(overview.active.length),
        () => undefined,
      );
    };
    ask();
    const timer = setInterval(ask, 20_000);
    return () => clearInterval(timer);
  }, []);
  return active;
}

function ThemeButton() {
  const read = () =>
    document.documentElement.dataset.theme ?? (matchMedia('(prefers-color-scheme: light)').matches ? 'day' : 'night');
  const [theme, setTheme] = useState(read);
  const other = theme === 'day' ? 'night' : 'day';
  return (
    <button
      type="button"
      onClick={() => {
        document.documentElement.dataset.theme = other;
        setTheme(other);
        try {
          localStorage.setItem('trident-theme', other);
        } catch {
          // The choice then lasts until the page is closed.
        }
      }}
    >
      Switch to {other} colours
    </button>
  );
}

/**
 * The server signs people out when it hasn't heard from them for a while. This
 * tells it about people who are only reading, and warns before time runs out.
 */
function IdleWatch({ seconds, onSignOut }: { seconds: number; onSignOut: () => Promise<void> }) {
  const last = useRef(Date.now());
  const told = useRef(Date.now());
  const [left, setLeft] = useState(seconds);
  const warning = Math.min(60, seconds / 2);
  const asking = left <= warning;
  const isAsking = useRef(asking);
  isAsking.current = asking;

  const stay = useCallback(() => {
    last.current = told.current = Date.now();
    setLeft(seconds);
    void askSession().catch(() => undefined);
  }, [seconds]);

  useEffect(() => {
    const active = () => {
      if (isAsking.current) return;
      last.current = Date.now();
      if (Date.now() - told.current > 60_000) stay();
    };
    const names = ['pointerdown', 'pointermove', 'keydown', 'scroll'] as const;
    for (const name of names) addEventListener(name, active, { passive: true });
    const timer = setInterval(() => setLeft(Math.round(seconds - (Date.now() - last.current) / 1000)), 1000);
    return () => {
      for (const name of names) removeEventListener(name, active);
      clearInterval(timer);
    };
  }, [seconds, stay]);

  const over = left <= 0;
  useEffect(() => {
    if (over) void onSignOut();
  }, [over, onSignOut]);

  if (!asking || over) return null;
  return (
    <Dialog title="Are you still there?" onClose={stay}>
      <div className="stack">
        <p>
          You haven't done anything for a while. To protect your account, Trident signs you out in{' '}
          <strong>{duration(left)}</strong>.
        </p>
        <div>
          <Button primary autoFocus onClick={stay}>
            Stay signed in
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
