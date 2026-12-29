import assert from 'node:assert/strict';
import { test } from 'node:test';
import { toB64u, toHex } from '../src/protocol/index.ts';
import { holdsKey } from '../src/secrets.ts';

const key = Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + 250) % 256);
const hex = toHex(key);

test('a private key is found in any usual spelling', () => {
  const spelled = [
    hex,
    `my key is 0x${hex.toUpperCase()}.`,
    hex.match(/../g)?.join(' '),
    hex.match(/../g)?.join(':'),
    `${hex.slice(0, 32)}\n${hex.slice(32)}`,
    JSON.stringify({ wallet: hex }),
    toB64u(key),
    toB64u(key).match(/.{1,8}/g)?.join('-'),
    Buffer.from(key).toString('base64'),
  ];
  for (const text of spelled) assert.ok(holdsKey(text as string, [new Uint8Array(32), key]), text);
});

test('other text passes', () => {
  const other = toHex(Uint8Array.from(key, (b) => b ^ 1));
  for (const text of ['', 'What is a private key?', other, hex.slice(0, 63), `sha256: ${other}`]) assert.ok(!holdsKey(text, [key]), text);
  assert.ok(!holdsKey(hex, []));
});
