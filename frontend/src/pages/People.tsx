import { useState, type FormEvent } from 'react';
import { call } from '../api';
import { Button, Choice, Confirm, Copy, Dialog, PageHead, Problem, Ready, TextField, Time } from '../components/ui';
import { useAction, useData } from '../hooks';
import { useSession } from '../session';
import type { Account } from '../types';

type Role = Account['role'];
const ROLES = [
  ['user', 'User'],
  ['admin', 'Admin'],
] as const;

export function PeoplePage() {
  const users = useData<{ users: Account[] }>('/users');
  const [adding, setAdding] = useState(false);
  const [managing, setManaging] = useState<Account | null>(null);
  const { user } = useSession();
  return (
    <>
      <PageHead title="People" action={<Button primary onClick={() => setAdding(true)}>Add someone</Button>}>
        Users can see everything and work on incidents. Admins can also change the firewall, rules, lists and accounts.
      </PageHead>
      <Ready source={users}>
        {(data) => (
          <div className="scroll">
            <table className="fold">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Role</th>
                  <th>Two-factor sign-in</th>
                  <th>Last signed in</th>
                  <th>
                    <span className="hidden">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {data.users.map((item) => (
                  <tr key={item.id}>
                    <th scope="row">
                      <div>
                        {item.username}
                        {item.disabled && <span className="muted"> (switched off)</span>}
                        {item.email && <span className="muted" style={{ display: 'block', fontWeight: 400 }}>{item.email}</span>}
                      </div>
                    </th>
                    <td data-name="Role">{item.role === 'admin' ? 'Admin' : 'User'}</td>
                    <td data-name="Two-factor sign-in">{item.two_factor ? 'On' : 'Off'}</td>
                    <td data-name="Last signed in">{item.last_login_at ? <Time at={item.last_login_at} relative /> : <span className="muted">Never</span>}</td>
                    <td className="actions">
                      {item.username === user.username ? (
                        <a href="#account">Your account</a>
                      ) : (
                        <Button small aria-label={`Manage ${item.username}`} onClick={() => setManaging(item)}>
                          Manage
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Ready>
      {adding && <Add onClose={() => setAdding(false)} onChange={users.reload} />}
      {managing && <Manage person={managing} onClose={() => setManaging(null)} onChange={users.reload} />}
    </>
  );
}

function Temporary({ name, password, onClose }: { name: string; password: string; onClose: () => void }) {
  return (
    <div className="stack">
      <p>
        Give {name} this temporary password. They choose their own when they sign in. You won't see it again.
      </p>
      <div className="once">{password}</div>
      <div className="row">
        <Copy text={password} label="Copy password" />
        <Button small primary onClick={onClose}>
          Done
        </Button>
      </div>
    </div>
  );
}

function Add({ onClose, onChange }: { onClose: () => void; onChange: () => Promise<void> }) {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<Role>('user');
  const [password, setPassword] = useState('');
  const add = useAction(async () => {
    const answer = await call<{ temporary_password: string }>('POST', '/users', { username, email, role });
    setPassword(answer.temporary_password);
    await onChange();
  });
  return (
    <Dialog title={password ? 'The account is ready' : 'Add someone'} onClose={onClose}>
      {password ? (
        <Temporary name={username} password={password} onClose={onClose} />
      ) : (
        <form
          onSubmit={(event: FormEvent) => {
            event.preventDefault();
            void add.run();
          }}
        >
          <Problem>{add.error}</Problem>
          <TextField label="User name" value={username} onValue={setUsername} maxLength={64} autoComplete="off" autoCapitalize="none" spellCheck={false} required autoFocus />
          <TextField label="Email, if you like" type="email" value={email} onValue={setEmail} maxLength={254} autoComplete="off" />
          <Choice label="Role" value={role} onValue={setRole} options={ROLES} />
          <div className="row">
            <Button primary type="submit" busy={add.busy} busyText="Creating…">
              Create account
            </Button>
            <Button onClick={onClose}>Cancel</Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

function Manage({ person, onClose, onChange }: { person: Account; onClose: () => void; onChange: () => Promise<void> }) {
  const [role, setRole] = useState(person.role);
  const [password, setPassword] = useState('');
  const [deleting, setDeleting] = useState(false);
  const act = useAction(async (work: () => Promise<unknown>, stay = false) => {
    await work();
    await onChange();
    if (!stay) onClose();
  });
  const path = `/users/${person.id}`;
  if (password) {
    return (
      <Dialog title="Temporary password" onClose={onClose}>
        <Temporary name={person.username} password={password} onClose={onClose} />
      </Dialog>
    );
  }
  if (deleting) {
    return (
      <Confirm title={`Delete ${person.username}?`} action="Delete account" busy={act.busy} error={act.error} onClose={onClose} onYes={() => void act.run(() => call('DELETE', path))}>
        <p>The account and its API tokens are gone for good. What they did stays in the activity log.</p>
      </Confirm>
    );
  }
  return (
    <Dialog title={person.username} onClose={onClose}>
      <div className="stack">
        <Problem>{act.error}</Problem>
        <div className="row end">
          <Choice label="Role" value={role} onValue={setRole} options={ROLES} />
          <Button busy={act.busy} disabled={role === person.role} onClick={() => void act.run(() => call('PATCH', path, { role }))}>
            Save role
          </Button>
        </div>
        <div className="row">
          <Button
            disabled={act.busy}
            onClick={() =>
              void act.run(async () => {
                setPassword((await call<{ temporary_password: string }>('POST', `${path}/reset-password`)).temporary_password);
              }, true)
            }
          >
            Reset password
          </Button>
          {person.two_factor && (
            <Button disabled={act.busy} onClick={() => void act.run(() => call('POST', `${path}/reset-two-factor`))}>
              Turn off two-factor sign-in
            </Button>
          )}
          <Button disabled={act.busy} onClick={() => void act.run(() => call('PATCH', path, { disabled: !person.disabled }))}>
            {person.disabled ? 'Switch account on' : 'Switch account off'}
          </Button>
          <Button disabled={act.busy} onClick={() => setDeleting(true)}>
            Delete account
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
