// JSON as the spec reads and writes it (§W3): strict intake (`parseJson`), and RFC 8785 canonical text. `canonicalize`
// is for protocol values, whose numbers are all integers; `canonicalizeOpen` also writes the fractions an open JSON
// object (a body part's `data`) may hold.

import { ProtocolError } from './errors.ts';

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

const invalidJson = (detail: string) => new ProtocolError('invalid_json', detail);
const TOKEN = /"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\]:,]/g;

/** Refuse a duplicate member name in any object of `text`, which JSON.parse has already accepted as JSON. */
function refuseDuplicateNames(text: string): void {
  const open: Array<Set<string> | null> = []; // one entry per open container: its names, or null for an array
  let last = '';
  for (const [token] of text.matchAll(TOKEN)) {
    if (token === '{') open.push(new Set());
    else if (token === '[') open.push(null);
    else if (token === '}' || token === ']') open.pop();
    else if (token === ':') {
      const names = open.at(-1) as Set<string>;
      const name = JSON.parse(last) as string;
      if (names.has(name)) throw invalidJson('an object has two members of one name');
      names.add(name);
    }
    last = token;
  }
}

function refuseLoneSurrogates(v: unknown): void {
  if (typeof v === 'string') {
    if (!v.isWellFormed()) throw invalidJson('a string holds a lone surrogate');
  } else if (Array.isArray(v)) {
    for (const x of v) refuseLoneSurrogates(x);
  } else if (v && typeof v === 'object') {
    for (const [k, x] of Object.entries(v)) {
      refuseLoneSurrogates(k);
      refuseLoneSurrogates(x);
    }
  }
}

/**
 * Read JSON under §W3.1: valid UTF-8 without a byte order mark, one RFC 8259 text, no duplicate member names, no lone
 * surrogates. Anything else is `invalid_json`.
 */
export function parseJson(input: Uint8Array | string): Json {
  let value: Json;
  let text: string;
  try {
    text = typeof input === 'string' ? input : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input);
    value = JSON.parse(text) as Json; // a byte order mark is kept by ignoreBOM, so JSON.parse refuses it here
  } catch {
    throw invalidJson('not a UTF-8 JSON text');
  }
  refuseDuplicateNames(text);
  refuseLoneSurrogates(value);
  return value;
}

function write(value: unknown, open: boolean): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      if (!value.isWellFormed()) throw invalidJson('a string holds a lone surrogate');
      return JSON.stringify(value);
    case 'number':
      if (open ? !Number.isFinite(value) : !Number.isSafeInteger(value)) {
        throw new ProtocolError('invalid_body', 'canonical JSON: a number is not an integer within 2^53 - 1');
      }
      return JSON.stringify(value); // ECMAScript's shortest round-trip form, which RFC 8785 uses; -0 is 0
    case 'object': {
      if (Array.isArray(value)) return `[${value.map((v) => write(v, open)).join(',')}]`;
      const obj = value as Record<string, unknown>;
      // RFC 8785 sorts names by UTF-16 code units, which is JavaScript's default string ordering
      const keys = Object.keys(obj)
        .filter((k) => obj[k] !== undefined)
        .sort();
      return `{${keys.map((k) => `${write(k, open)}:${write(obj[k], open)}`).join(',')}}`;
    }
    default:
      throw new Error(`canonical JSON: unsupported type ${typeof value}`);
  }
}

/** Canonical text of a protocol value: a number that is not a safe integer is `invalid_body`. */
export function canonicalize(value: unknown): string {
  return write(value, false);
}

/** Canonical text of a value that may hold an open JSON object, whose numbers the protocol does not read. */
export function canonicalizeOpen(value: unknown): string {
  return write(value, true);
}
