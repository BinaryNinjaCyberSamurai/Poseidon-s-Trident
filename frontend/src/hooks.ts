import { useCallback, useEffect, useRef, useState } from 'react';
import { get, readable } from './api';

export interface Loaded<T> {
  data: T | null;
  error: string;
  reload: () => Promise<void>;
  /** Use an answer that another request already returned. */
  set: (data: T) => void;
}

/** Load something from the API, and keep it fresh while the page is visible. */
export function useData<T>(path: string, every = 0): Loaded<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState('');
  const latest = useRef(0);

  const load = useCallback(
    async (background: boolean) => {
      const turn = ++latest.current;
      try {
        const answer = await get<T>(path, background);
        if (turn === latest.current) {
          setData(answer);
          setError('');
        }
      } catch (problem) {
        if (turn === latest.current) setError(readable(problem));
      }
    },
    [path],
  );

  useEffect(() => {
    setData(null);
    void load(false);
    if (!every) return;
    const timer = setInterval(() => {
      if (!document.hidden) void load(true);
    }, every * 1000);
    return () => clearInterval(timer);
  }, [load, every]);

  const reload = useCallback(() => load(false), [load]);
  const set = useCallback((answer: T) => {
    latest.current += 1;
    setData(answer);
    setError('');
  }, []);
  return { data, error, reload, set };
}

export interface Action<A extends unknown[]> {
  run: (...args: A) => Promise<boolean>;
  busy: boolean;
  error: string;
  clear: () => void;
}

/** Wrap something that changes data: one at a time, with its error kept. */
export function useAction<A extends unknown[]>(work: (...args: A) => Promise<void>): Action<A> {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const current = useRef(work);
  current.current = work;
  const run = useCallback(async (...args: A) => {
    setBusy(true);
    setError('');
    try {
      await current.current(...args);
      return true;
    } catch (problem) {
      setError(readable(problem));
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  const clear = useCallback(() => setError(''), []);
  return { run, busy, error, clear };
}

/** The page in the address bar: `#firewall`, or `#incident-12` with a number. */
export function useRoute(): { name: string; id: number } {
  const read = () => {
    const [, name = '', id = ''] = /^#([a-z-]+?)(?:-(\d+))?$/.exec(location.hash) ?? [];
    return { name: name || 'overview', id: Number(id) };
  };
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const change = () => setRoute(read());
    addEventListener('hashchange', change);
    return () => removeEventListener('hashchange', change);
  }, []);
  return route;
}

/** The current width of an element. */
export function useWidth<T extends Element>(): [React.RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    if (!ref.current) return;
    const watcher = new ResizeObserver(([entry]) => setWidth(Math.round(entry!.contentRect.width)));
    watcher.observe(ref.current);
    return () => watcher.disconnect();
  }, []);
  return [ref, width];
}
