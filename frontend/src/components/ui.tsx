import {
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
} from 'react';
import { ago, fullTime, moment } from '../format';
import type { Loaded } from '../hooks';

/** The heading of a page. It takes the focus, so screen readers announce it. */
export function PageHead({ title, children, action }: { title: ReactNode; children?: ReactNode; action?: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus({ preventScroll: true }), []);
  return (
    <header className="page-head">
      <div>
        <h1 ref={heading} tabIndex={-1}>
          {title}
        </h1>
        {children && <p>{children}</p>}
      </div>
      {action && <div className="row">{action}</div>}
    </header>
  );
}

export function Button({
  primary,
  small,
  busy,
  busyText = 'One moment…',
  className = '',
  children,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  primary?: boolean;
  small?: boolean;
  busy?: boolean;
  busyText?: string;
}) {
  const look = `button ${primary ? 'primary' : ''} ${small ? 'small' : ''} ${className}`;
  return (
    <button type="button" {...rest} className={look.trim()} disabled={rest.disabled || busy} aria-busy={busy || undefined}>
      {busy ? busyText : children}
    </button>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: ReactNode;
  children: (props: { id: string; 'aria-describedby'?: string }) => ReactNode;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({ id, 'aria-describedby': hint ? `${id}-hint` : undefined })}
      {hint && <small id={`${id}-hint`}>{hint}</small>}
    </div>
  );
}

export function TextField({
  label,
  hint,
  onValue,
  className = '',
  ...rest
}: Omit<InputHTMLAttributes<HTMLInputElement>, 'onChange'> & {
  label: string;
  hint?: ReactNode;
  onValue: (value: string) => void;
}) {
  return (
    <Field label={label} hint={hint}>
      {(props) => (
        <input {...props} {...rest} className={`input ${className}`} onChange={(event) => onValue(event.target.value)} />
      )}
    </Field>
  );
}

export function PasswordField(props: Parameters<typeof TextField>[0]) {
  const [visible, setVisible] = useState(false);
  const { label, hint, onValue, ...rest } = props;
  return (
    <Field label={label} hint={hint}>
      {(aria) => (
        <span className="with-button">
          <input
            {...aria}
            {...rest}
            type={visible ? 'text' : 'password'}
            className="input"
            onChange={(event) => onValue(event.target.value)}
          />
          <Button aria-pressed={visible} aria-label={`${visible ? 'Hide' : 'Show'} ${label.toLowerCase()}`} onClick={() => setVisible(!visible)}>
            {visible ? 'Hide' : 'Show'}
          </Button>
        </span>
      )}
    </Field>
  );
}

export function Choice<T extends string>({
  label,
  value,
  options,
  onValue,
  disabled,
}: {
  label: string;
  value: T;
  options: readonly (readonly [T, string])[];
  onValue: (value: T) => void;
  disabled?: boolean;
}) {
  return (
    <Field label={label}>
      {(props) => (
        <select {...props} className="input" value={value} disabled={disabled} onChange={(event) => onValue(event.target.value as T)}>
          {options.map(([key, text]) => (
            <option key={key} value={key}>
              {text}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}

export function Switch({
  label,
  on,
  onChange,
  disabled,
}: {
  label: string;
  on: boolean;
  onChange: (on: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      className="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!on)}
    />
  );
}

export function Tabs<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: readonly (readonly [T, string])[];
  onChange: (value: T) => void;
}) {
  return (
    <div className="tabs" role="group" aria-label={label}>
      {options.map(([key, text]) => (
        <button key={key} type="button" aria-pressed={key === value} onClick={() => onChange(key)}>
          {text}
        </button>
      ))}
    </div>
  );
}

export function Problem({ children }: { children: ReactNode }) {
  if (!children) return null;
  return (
    <div className="problem" role="alert">
      <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true">
        <path d="M9 1.5 17 16H1Z" fill="var(--high)" />
        <path d="M9 7v4.2M9 13.4v.2" stroke="var(--ground)" strokeWidth="1.9" strokeLinecap="round" />
      </svg>
      <div>{children}</div>
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <strong>{title}</strong>
      {children}
    </div>
  );
}

/** Show data once it is there, and keep showing it if a refresh fails. */
export function Ready<T>({ source, children }: { source: Loaded<T>; children: (data: T) => ReactNode }) {
  if (source.data === null) {
    return source.error ? (
      <div className="stack">
        <Problem>{source.error}</Problem>
        <div>
          <Button onClick={() => void source.reload()}>Try again</Button>
        </div>
      </div>
    ) : (
      <p className="muted" role="status">
        Loading…
      </p>
    );
  }
  return (
    <>
      {source.error && (
        <div className="stack">
          <Problem>{source.error} You are looking at older information.</Problem>
          <span />
        </div>
      )}
      {children(source.data)}
    </>
  );
}

/** Holds a wide table. When it doesn't fit, the keyboard can scroll it too. */
export function Scroll({ children }: { children: ReactNode }) {
  const box = useRef<HTMLDivElement>(null);
  const [wide, setWide] = useState(false);
  useEffect(() => {
    const element = box.current!;
    const watcher = new ResizeObserver(() => setWide(element.scrollWidth > element.clientWidth));
    for (const part of [element, ...element.children]) watcher.observe(part);
    return () => watcher.disconnect();
  }, []);
  return (
    <div ref={box} className="scroll" {...(wide && { tabIndex: 0, role: 'region', 'aria-label': 'Scrolls sideways' })}>
      {children}
    </div>
  );
}

export function Time({ at, relative }: { at: string; relative?: boolean }) {
  return (
    <time dateTime={at} title={fullTime(at)} className="nowrap">
      {relative ? ago(at) : moment(at)}
    </time>
  );
}

export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const heading = useId();
  useEffect(() => {
    const element = dialog.current;
    if (element && !element.open) element.showModal();
  }, []);
  return (
    <dialog
      ref={dialog}
      aria-labelledby={heading}
      onClose={onClose}
      onClick={(event) => {
        if (event.target === dialog.current) dialog.current.close();
      }}
    >
      <h2 id={heading}>{title}</h2>
      {children}
    </dialog>
  );
}

/** Ask before something that is hard to undo. */
export function Confirm({
  title,
  children,
  action,
  onYes,
  onClose,
  busy,
  error,
}: {
  title: string;
  children: ReactNode;
  action: string;
  onYes: () => void;
  onClose: () => void;
  busy?: boolean;
  error?: string;
}) {
  return (
    <Dialog title={title} onClose={onClose}>
      <div className="stack">
        <div>{children}</div>
        <Problem>{error}</Problem>
        <div className="row">
          <Button primary busy={busy} onClick={onYes}>
            {action}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </div>
    </Dialog>
  );
}

export function Copy({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [state, setState] = useState('');
  useEffect(() => {
    if (!state) return;
    const timer = setTimeout(() => setState(''), 2500);
    return () => clearTimeout(timer);
  }, [state]);
  return (
    <Button
      small
      onClick={() =>
        navigator.clipboard.writeText(text).then(
          () => setState('Copied'),
          () => setState('Select the text to copy it'),
        )
      }
    >
      <span aria-live="polite">{state || label}</span>
    </Button>
  );
}

export function FileDrop({
  title,
  hint,
  accept,
  multiple,
  disabled,
  onFiles,
}: {
  title: string;
  hint: string;
  accept?: string;
  multiple?: boolean;
  disabled?: boolean;
  onFiles: (files: File[]) => void;
}) {
  const [over, setOver] = useState(false);
  const take = (list: FileList | null) => {
    const files = [...(list ?? [])];
    if (files.length && !disabled) onFiles(multiple ? files : files.slice(0, 1));
  };
  return (
    <label
      className={`drop ${over ? 'over' : ''}`}
      onDragOver={(event) => {
        event.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(event) => {
        event.preventDefault();
        setOver(false);
        take(event.dataTransfer.files);
      }}
    >
      <input
        type="file"
        className="hidden"
        accept={accept}
        multiple={multiple}
        disabled={disabled}
        onChange={(event) => {
          take(event.target.files);
          event.target.value = '';
        }}
      />
      <strong>{title}</strong>
      <span className="muted">{hint}</span>
    </label>
  );
}
