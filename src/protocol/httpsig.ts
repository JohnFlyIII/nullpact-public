// RFC 9421 HTTP Message Signatures (alg ed25519) with RFC 9530 Content-Digest, the agent auth profile (L3).
//
// Profile:
//   Signature-Input: sig1=("@method" "@target-uri" "content-digest");created=<s>;expires=<s>;nonce="<n>";
//                    keyid="<RFC 7638 thumbprint>";alg="ed25519";tag="ainet"
//   Signature:       sig1=:<base64 Ed25519 signature over the signature base>:
// "content-digest" is covered whenever the request has a body. created and nonce are required; the server
// rejects a stale created time and any (keyid, nonce) it has seen before.

import { fromB64, toB64, toB64u, utf8 } from './bytes.ts';
import { canonicalize } from './canonical.ts';
import { ed25519Sign, sha256 } from './crypto.ts';

export const SIG_LABEL = 'sig1';
export const SIG_TAG = 'ainet';
export const DEFAULT_MAX_SKEW_S = 60;

export function contentDigest(body: Uint8Array): string {
  return `sha-256=:${toB64(sha256(body))}:`;
}

export interface SignatureParams {
  components: string[];
  created: number;
  expires?: number;
  nonce: string;
  keyid: string;
  alg: string;
  tag: string;
}

export function serializeParams(p: SignatureParams): string {
  let s = `(${p.components.map((c) => `"${c}"`).join(' ')})`;
  s += `;created=${p.created}`;
  if (p.expires !== undefined) s += `;expires=${p.expires}`;
  s += `;nonce="${p.nonce}";keyid="${p.keyid}";alg="${p.alg}";tag="${p.tag}"`;
  return s;
}

export interface RequestParts {
  method: string;
  targetUri: string;
  header: (name: string) => string | null | undefined;
}

function componentValue(name: string, req: RequestParts): string {
  if (name === '@method') return req.method.toUpperCase();
  if (name === '@target-uri') return req.targetUri;
  if (name.startsWith('@')) throw new SignatureError('sig_component_unsupported', `component ${name} is not supported`);
  const v = req.header(name);
  if (v === null || v === undefined) throw new SignatureError('sig_component_missing', `header ${name} is missing`);
  return v.trim();
}

export function signatureBase(req: RequestParts, components: string[], serializedParams: string): string {
  const lines = components.map((c) => `"${c}": ${componentValue(c, req)}`);
  lines.push(`"@signature-params": ${serializedParams}`);
  return lines.join('\n');
}

export class SignatureError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

export interface SignRequestInput {
  method: string;
  targetUri: string;
  body?: Uint8Array;
  privateKey: Uint8Array;
  keyid: string;
  now?: number; // unix seconds
  nonce: string;
  ttlSeconds?: number;
  /** Extra headers to send and cover (lower-case names), such as x402's payment-signature. */
  cover?: Record<string, string>;
}

export interface SignedHeaders {
  'content-digest'?: string;
  'signature-input': string;
  signature: string;
}

export function signRequest(input: SignRequestInput): { headers: SignedHeaders; base: string } {
  const created = input.now ?? Math.floor(Date.now() / 1000);
  const hasBody = input.body !== undefined && input.body.length > 0;
  const components = ['@method', '@target-uri'];
  const headers: Partial<SignedHeaders> = {};
  if (hasBody) {
    components.push('content-digest');
    headers['content-digest'] = contentDigest(input.body as Uint8Array);
  }
  for (const [name, value] of Object.entries(input.cover ?? {})) {
    components.push(name.toLowerCase());
    (headers as Record<string, string>)[name.toLowerCase()] = value;
  }
  const params: SignatureParams = {
    components,
    created,
    expires: created + (input.ttlSeconds ?? DEFAULT_MAX_SKEW_S),
    nonce: input.nonce,
    keyid: input.keyid,
    alg: 'ed25519',
    tag: SIG_TAG,
  };
  const serialized = serializeParams(params);
  const base = signatureBase(
    { method: input.method, targetUri: input.targetUri, header: (n) => (headers as Record<string, string>)[n] },
    components,
    serialized,
  );
  const sig = ed25519Sign(utf8(base), input.privateKey);
  headers['signature-input'] = `${SIG_LABEL}=${serialized}`;
  headers.signature = `${SIG_LABEL}=:${toB64(sig)}:`;
  return { headers: headers as SignedHeaders, base };
}

const PARAM_RE = /;([a-z]+)=("(?:[^"\\]|\\.)*"|-?\d+)/g;

export function parseSignatureInput(value: string): { label: string; params: SignatureParams; serialized: string } {
  const m = /^([a-z0-9_-]+)=(\(([^)]*)\)((?:;[a-z]+=(?:"(?:[^"\\]|\\.)*"|-?\d+))*))$/.exec(value.trim());
  if (!m) throw new SignatureError('sig_malformed', 'Signature-Input is not a single well-formed signature');
  const label = m[1] as string;
  const serialized = m[2] as string;
  const inner = (m[3] as string).trim();
  const components = inner === '' ? [] : inner.split(/\s+/).map((c) => c.replace(/^"|"$/g, ''));
  const raw: Record<string, string> = {};
  for (const pm of (m[4] as string).matchAll(PARAM_RE)) {
    raw[pm[1] as string] = (pm[2] as string).startsWith('"') ? (pm[2] as string).slice(1, -1) : (pm[2] as string);
  }
  if (!raw.created || !raw.nonce || !raw.keyid || !raw.alg) {
    throw new SignatureError('sig_params_missing', 'created, nonce, keyid and alg are required');
  }
  const params: SignatureParams = {
    components,
    created: Number(raw.created),
    nonce: raw.nonce,
    keyid: raw.keyid,
    alg: raw.alg,
    tag: raw.tag ?? '',
  };
  if (raw.expires !== undefined) params.expires = Number(raw.expires);
  return { label, params, serialized };
}

export function parseSignature(value: string, label: string): Uint8Array {
  const m = /^([a-z0-9_-]+)=:([A-Za-z0-9+/]*={0,2}):$/.exec(value.trim());
  if (!m || m[1] !== label)
    throw new SignatureError('sig_malformed', 'Signature header does not match Signature-Input');
  return fromB64(m[2] as string);
}

/**
 * The stored form of a signed request (spec §W13.3): JCS of its signature base, its signature and its body. An event
 * the request caused names these bytes by their SHA-256, as `body.request`.
 */
export function signedRequestEvidence(r: { base: string; signature: Uint8Array; body: Uint8Array }): Uint8Array {
  const body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(r.body);
  return utf8(canonicalize({ v: 'ainet/signed-request/v1', base: r.base, signature: toB64u(r.signature), body }));
}
