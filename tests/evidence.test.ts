import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { type EvidenceItem, evidenceParts, sealEvidence } from '../src/evidence.ts';
import { fromHex } from '../src/protocol/index.ts';

// NullPact's published examples (vectors/envelope.json, evidence-disclosure/*)
const vectors = JSON.parse(readFileSync(new URL('./evidence-vectors.json', import.meta.url), 'utf8'));

test('evidence is sealed byte for byte as published', () => {
  for (const [name, v] of Object.entries<Record<string, any>>(vectors)) {
    const about = { id: v.id, task: v.task, party: v.party, to: v.arbiter_encryption_key, more: false };
    const { items, note } = v.plaintext;
    const made = sealEvidence({ items, ...(note ? { note } : {}) }, about, { privateKey: fromHex(v.party_ed25519_secret_hex) }, fromHex(v.ephemeral_secret_hex));
    assert.deepEqual({ blob: made.blob, header: made.header, header_sig: made.header_sig }, v.output, name);
  }
});

test('evidence too large for one request is sent in parts, in order and complete', () => {
  const item = (n: number, size: number) => ({ envelope: { id: `e${n}`, body: { ct: 'x'.repeat(size) } }, k: 'k', seq: String(n) }) as unknown as EvidenceItem;
  const seqs = (items: EvidenceItem[], note?: string) => evidenceParts(items, note).map((p) => p.items.map((i) => Number(i.seq)));
  assert.deepEqual(seqs([]), [[]]);
  assert.deepEqual(seqs([item(1, 10), item(2, 10)], 'n'), [[1, 2]]);
  assert.deepEqual(seqs([item(1, 100_000), item(2, 100_000), item(3, 10)], 'n'), [[1], [2, 3]]);
  // the largest message fits only alone: not even beside a note
  assert.deepEqual(seqs([item(1, 175_900), item(2, 300)], 'n'.repeat(1_000)), [[], [1], [2]]);
  const many = Array.from({ length: 130 }, (_, n) => item(n, 10));
  assert.deepEqual(evidenceParts(many).map((p) => p.items.length), [64, 64, 2]);
});
