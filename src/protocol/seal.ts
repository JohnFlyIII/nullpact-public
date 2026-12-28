// Envelope body encryption (spec §W8.3): a per-envelope content key derived from the package root, XChaCha20-Poly1305
// with a random 24-byte nonce, and an AAD that binds the ciphertext to every structured field of its envelope. The
// plaintext is canonical(Body), padded to the smallest size bucket so lengths leak only the bucket. A recipient has
// one verdict for anything that does not open to a valid body: `decrypt_failed`.

import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { z } from 'zod';
import { fromB64u, randomBytes, toB64u, utf8 } from './bytes.ts';
import { canonicalize, canonicalizeOpen, parseJson } from './canonical.ts';
import { ProtocolError } from './errors.ts';
import { text } from './ids.ts';

const BodyText = text(16_384);
export const Part = z.union([
  z.object({ kind: z.literal('text'), text: BodyText }).strict(),
  z.object({ kind: z.literal('data'), data: z.record(z.string(), z.json()) }).strict(),
]);
/** What an envelope says, sealed: free text and parts. */
export const Body = z.object({ text: BodyText.optional(), parts: z.array(Part).max(32).optional() }).strict();
export type Body = z.infer<typeof Body>;

export const CONTENT_KEY_INFO = 'ainet/envelope-key/v1\n';
export const BODY_AAD_DOMAIN = 'ainet/body/v1\n';
export const BODY_BUCKETS = [256, 1024, 4096, 16_384, 65_536, 131_072] as const;
/** Largest padded plaintext; a body needing more is refused by the SDK (`body_too_large`). */
export const MAX_BODY_PADDED = 131_072;
/** Largest body ciphertext the server accepts (padded plaintext plus the 16-byte tag). */
export const MAX_BODY_CT = MAX_BODY_PADDED + 16;

export class BodyTooLarge extends ProtocolError {
  constructor(bytes: number) {
    super('body_too_large', `canonical body is ${bytes} bytes; the limit is ${MAX_BODY_PADDED - 1}`);
  }
}

/** The envelope members the body AAD covers: everything structured, nothing the server must not read. */
export interface BodyAadInput {
  v: number;
  id: string;
  thread: string;
  task?: string;
  from: string;
  to: string[];
  kind: string;
  created: number;
  fields: Record<string, unknown>;
  epoch: string;
}

export function bodyAad(e: BodyAadInput): Uint8Array {
  return utf8(
    BODY_AAD_DOMAIN +
      canonicalize({
        v: e.v,
        id: e.id,
        thread: e.thread,
        ...(e.task !== undefined ? { task: e.task } : {}),
        from: e.from,
        to: e.to,
        kind: e.kind,
        created: e.created,
        fields: e.fields,
        epoch: e.epoch,
      }),
  );
}

/** K = HKDF-SHA256(ikm = R, salt = empty, info = "ainet/envelope-key/v1\n" + envelope id, L = 32). */
export function contentKey(root: Uint8Array, envelopeId: string): Uint8Array {
  return hkdf(nobleSha256, root, undefined, utf8(CONTENT_KEY_INFO + envelopeId), 32);
}

/** The smallest bucket that holds a plaintext of this length and its terminator. */
const bucketFor = (length: number): number | undefined => BODY_BUCKETS.find((b) => b > length);

/** Append 0x80, then zeros up to the smallest bucket that fits. */
export function padBody(plaintext: Uint8Array): Uint8Array {
  const bucket = bucketFor(plaintext.length);
  if (bucket === undefined) throw new BodyTooLarge(plaintext.length);
  const out = new Uint8Array(bucket);
  out.set(plaintext);
  out[plaintext.length] = 0x80;
  return out;
}

const decryptFailed = (detail: string) => new ProtocolError('decrypt_failed', detail);

/** Strip the padding; it must be 0x80, then zeros up to exactly the smallest size bucket. */
export function unpadBody(padded: Uint8Array): Uint8Array {
  let end = padded.length;
  while (end > 0 && padded[end - 1] === 0) end--;
  if (end === 0 || padded[end - 1] !== 0x80) throw decryptFailed('body padding has no 0x80 terminator');
  if (bucketFor(end - 1) !== padded.length) {
    throw decryptFailed(`body padding is ${padded.length} bytes, not the smallest size bucket that holds it`);
  }
  return padded.slice(0, end - 1);
}

/** Seal a body for one envelope. `nonce` is a test-vector hook; production callers leave it out. */
export function sealBody(
  body: Body,
  root: Uint8Array,
  meta: BodyAadInput,
  nonce: Uint8Array = randomBytes(24),
): { n: string; ct: string } {
  if (nonce.length !== 24) throw new Error('body nonce must be 24 bytes');
  const padded = padBody(utf8(canonicalizeOpen(Body.parse(body))));
  const ct = xchacha20poly1305(contentKey(root, meta.id), nonce, bodyAad(meta)).encrypt(padded);
  return { n: toB64u(nonce), ct: toB64u(ct) };
}

/** Open a sealed body with the root of the package its envelope names. Any failure is `decrypt_failed`. */
export function openBody(sealed: { n: string; ct: string }, root: Uint8Array, meta: BodyAadInput): Body {
  return openBodyWithKey(sealed, contentKey(root, meta.id), meta);
}

/** Open a sealed body with its content key K alone (§W8.3; a disclosed item, §W16.7). Any failure is `decrypt_failed`. */
export function openBodyWithKey(sealed: { n: string; ct: string }, k: Uint8Array, meta: BodyAadInput): Body {
  let padded: Uint8Array;
  try {
    padded = xchacha20poly1305(k, fromB64u(sealed.n), bodyAad(meta)).decrypt(fromB64u(sealed.ct));
  } catch {
    throw decryptFailed('the body does not open under this key and envelope');
  }
  const plaintext = unpadBody(padded);
  try {
    return Body.parse(parseJson(plaintext));
  } catch {
    throw decryptFailed('the plaintext is not a valid body');
  }
}
