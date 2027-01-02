import type { Session } from './types';

/** A refusal from the server. `message` is written for people. */
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(message);
  }
}

export type Body = Record<string, unknown> | FormData;
type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/** Everything the dashboard needs from a server. The demo brings its own. */
export interface Backend {
  request(method: Method, path: string, body?: Body, background?: boolean): Promise<Response>;
}

let csrf = '';

const server: Backend = {
  request(method, path, body, background) {
    const headers: Record<string, string> = {};
    if (method !== 'GET') headers['X-CSRF-Token'] = csrf;
    // Refreshing by itself mustn't keep a session alive.
    if (background) headers['X-Trident-Background'] = '1';
    if (body && !(body instanceof FormData)) headers['Content-Type'] = 'application/json';
    return fetch(`./api${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: body instanceof FormData ? body : body && JSON.stringify(body),
    });
  },
};

let backend = server;

export function useBackend(other: Backend): void {
  backend = other;
}

async function send(method: Method, path: string, body?: Body, background?: boolean): Promise<Response> {
  let response: Response;
  try {
    response = await backend.request(method, path, body, background);
  } catch {
    throw new ApiError("Trident isn't answering. Check that it is still running.", 0, 'offline');
  }
  if (response.ok) return response;
  const answer = await response.json().catch(() => null);
  if (answer?.code === 'signed_out') window.dispatchEvent(new Event('signed-out'));
  throw new ApiError(
    answer?.error ?? `The server answered with an error (${response.status}).`,
    response.status,
    answer?.code ?? 'http',
  );
}

export async function call<T>(method: Method, path: string, body?: Body): Promise<T> {
  return (await send(method, path, body)).json() as Promise<T>;
}

export async function get<T>(path: string, background = false): Promise<T> {
  return (await send('GET', path, undefined, background)).json() as Promise<T>;
}

/** Ask for a session, or send one of the sign-in forms, and remember its token. */
export async function session(path = '/session', body?: Body): Promise<Session> {
  const answer = await call<Session>(body ? 'POST' : 'GET', path, body);
  csrf = answer.csrf_token ?? '';
  return answer;
}

/** Save an answer as a file on the visitor's computer. */
export async function download(method: Method, path: string, body?: Body): Promise<string> {
  const response = await send(method, path, body);
  const named = /filename="?([^";]+)/.exec(response.headers.get('Content-Disposition') ?? '');
  const name = named?.[1] ?? 'download';
  const url = URL.createObjectURL(await response.blob());
  const link = Object.assign(document.createElement('a'), { href: url, download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return name;
}

export function readable(error: unknown): string {
  return error instanceof Error ? error.message : 'Something went wrong.';
}

export function fileForm(file: File, field = 'file', rest: Record<string, string> = {}): FormData {
  const form = new FormData();
  form.append(field, file);
  for (const [name, value] of Object.entries(rest)) form.append(name, value);
  return form;
}
