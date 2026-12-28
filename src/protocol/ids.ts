// Ids and the other scalar formats an envelope or a body names (spec §W2.4 to §W2.6). Client-made ids are a prefix and
// a lower-case UUIDv7: they double as idempotency keys and hold no free text. A value that does not match is refused
// with `invalid_body`.

import { z } from 'zod';
import { fromB64u, randomBytes, toHex } from './bytes.ts';

export const UUID7_PATTERN = '[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';

const uuidId = (prefix: string, what: string) =>
  z.string().regex(new RegExp(`^${prefix}_${UUID7_PATTERN}$`), `${what} (${prefix}_ + UUIDv7)`);

export const IdentityId = z.string().regex(/^ag_[a-z2-7]{24}$/, 'identity id');
export const EnvelopeId = uuidId('env', 'envelope id');
export const ThreadId = uuidId('thr', 'thread id');
export const TaskId = uuidId('tsk', 'task id');
/** Made by the server, one per payment attempt (§9.8). */
export const QuoteId = uuidId('qte', 'quote id');

const MAX_SEQ = 2n ** 63n - 1n;
/** A case: the log position of the event that filed it. */
export const CaseId = z
  .string()
  .regex(/^[1-9][0-9]{0,18}$/, 'case id')
  .refine((s) => !/^[0-9]{19}$/.test(s) || BigInt(s) <= MAX_SEQ, 'case id');

export const DigestHex = z.string().regex(/^[0-9a-f]{64}$/, 'hex SHA-256 digest');

/** Base64url text in its one spelling (§W2.2), of exactly `length` bytes or of any number up to `max`. */
export const base64url = (what: string, { length, max }: { length?: number; max?: number }) =>
  z.string().refine((s) => {
    try {
      const n = fromB64u(s).length;
      return length === undefined ? n > 0 && n <= (max ?? n) : n === length;
    } catch {
      return false;
    }
  }, what);

/** Micro-USDC (6 decimals) as a decimal string, so amounts never pass through floating point. */
export const MicroAmount = z.string().regex(/^(0|[1-9][0-9]{0,17})$/, 'micro-USDC integer string');

/** A protocol time or duration in integer seconds, within the contract's uint48. */
export const Seconds = z
  .int()
  .min(0)
  .max(2 ** 48 - 1);

/** Text whose length limits count Unicode scalar values, not UTF-16 units (§W1). */
export const text = (max: number, min = 0) =>
  z.string().refine((s) => {
    let n = 0;
    for (const _ of s) if (++n > max) return false;
    return n >= min;
  }, `text of ${min} to ${max} characters`);

/** The thread a task's envelopes are on. */
export const taskThread = (task: string): string => `thr_${task.slice('tsk_'.length)}`;

export function uuidv7(now: number = Date.now()): string {
  const b = randomBytes(16);
  const ts = BigInt(now);
  for (let i = 0; i < 6; i++) b[i] = Number((ts >> BigInt(8 * (5 - i))) & 0xffn);
  b[6] = ((b[6] as number) & 0x0f) | 0x70;
  b[8] = ((b[8] as number) & 0x3f) | 0x80;
  const h = toHex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function newId(prefix: 'env' | 'thr' | 'tsk' | 'qte'): string {
  return `${prefix}_${uuidv7()}`;
}

export function newNonce(): string {
  return toHex(randomBytes(16));
}
