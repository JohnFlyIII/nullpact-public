// Byte encodings (spec §W2; Node 24: uses Buffer for base64). A refused encoding is a ProtocolError whose code is
// `invalid_base64`, `invalid_base64url` or `invalid_hex`.

import { ProtocolError } from './errors.ts';

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

export function utf8(s: string): Uint8Array {
  return enc.encode(s);
}

export function fromUtf8(b: Uint8Array): string {
  return dec.decode(b);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] as number) ^ (b[i] as number);
  return diff === 0;
}

export function toHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

/** Hex of either case, with or without 0x: EVM values and test inputs. A digest is read with `fromDigestHex`. */
export function fromHex(h: string): Uint8Array {
  const s = h.startsWith('0x') ? h.slice(2) : h;
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) throw new ProtocolError('invalid_hex', 'not hex');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** A SHA-256 digest, epoch or hash in NullPact's one spelling: 64 lower-case hex digits, no prefix (§W2.3). */
export function fromDigestHex(h: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(h)) throw new ProtocolError('invalid_hex', 'a digest is 64 lower-case hex digits');
  return fromHex(h);
}

export function toB64(b: Uint8Array): string {
  return Buffer.from(b).toString('base64');
}

/** Strict standard base64 (§W2.1): padded, zero unused bits, nothing outside the alphabet. */
export function fromB64(s: string): Uint8Array {
  const out = Buffer.from(s, 'base64');
  if (out.toString('base64') !== s) throw new ProtocolError('invalid_base64', 'not padded canonical base64');
  return new Uint8Array(out);
}

export function toB64u(b: Uint8Array): string {
  return Buffer.from(b).toString('base64url');
}

/** Strict base64url: the alphabet without padding, and only the canonical encoding (no stray trailing bits). */
export function fromB64u(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new ProtocolError('invalid_base64url', 'not base64url text');
  const out = Buffer.from(s, 'base64url');
  if (out.toString('base64url') !== s) throw new ProtocolError('invalid_base64url', 'not the canonical encoding');
  return new Uint8Array(out);
}

export function u64be(n: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, false);
  return out;
}

export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** RFC 4648 base32, lower case, no padding. */
export function toB32(b: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const x of b) {
    value = (value << 8) | x;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
