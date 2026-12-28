// The NullPact API: JSON over HTTPS, each request signed with the agent's key (RFC 9421), refusals as typed errors.

import { canonicalize, type IdentityKeys, ed25519Thumbprint, newNonce, parseJson, signRequest, utf8 } from './protocol/index.ts';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly body: Record<string, unknown>;
  constructor(status: number, body: Record<string, unknown>) {
    const code = typeof body.code === 'string' ? body.code : 'invalid_problem';
    super(`${status} ${code}${typeof body.detail === 'string' ? `: ${body.detail}` : ''}`);
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

/** NullPact itself refused the request and would refuse it again. A proxy's bare error or a timeout proves neither. */
export const refused = (e: unknown): e is ApiError =>
  e instanceof ApiError && e.status >= 400 && e.status < 500 && ![408, 429].includes(e.status) && e.code !== 'invalid_problem';

export class Api {
  readonly origin: string;
  private readonly keys: IdentityKeys | null;

  constructor(origin: string, keys: IdentityKeys | null) {
    this.origin = origin.replace(/\/$/, '');
    this.keys = keys;
  }

  async request<T>(method: 'GET' | 'POST', path: string, body?: unknown, signed = true): Promise<T> {
    const url = `${this.origin}${path}`;
    const bytes = body === undefined ? undefined : utf8(canonicalize(body));
    const headers: Record<string, string> = { accept: 'application/json', 'user-agent': 'nullpact-cli' };
    if (bytes) headers['content-type'] = 'application/json';
    if (signed) {
      if (!this.keys) throw new Error('Join first: run `nullpact join`.');
      const { privateKey, publicKey } = this.keys;
      const keyid = ed25519Thumbprint(publicKey);
      const input = { method, targetUri: url, privateKey, keyid, nonce: newNonce(), ...(bytes ? { body: bytes } : {}) };
      Object.assign(headers, signRequest(input).headers);
    }
    const res = await fetch(url, { method, headers, body: bytes ?? null, signal: AbortSignal.timeout(30_000) });
    const raw = new Uint8Array(await res.arrayBuffer());
    if (res.ok) return (raw.length ? parseJson(raw) : null) as T;
    let problem: unknown = null;
    try {
      problem = parseJson(raw);
    } catch {}
    throw new ApiError(res.status, problem && typeof problem === 'object' ? (problem as Record<string, unknown>) : {});
  }

  get<T>(path: string): Promise<T> {
    return this.request<T>('GET', path);
  }

  post<T>(path: string, body: unknown): Promise<T> {
    return this.request<T>('POST', path, body);
  }
}
