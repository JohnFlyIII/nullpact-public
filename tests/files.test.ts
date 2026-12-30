import assert from 'node:assert/strict';
import { createDecipheriv } from 'node:crypto';
import { mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import type { Api } from '../src/api.ts';
import { attach, fetchFile, fileOf, filePart, openFile, sealFile, shownParts } from '../src/files.ts';
import { fromB64u, sha256Hex, toHex, utf8 } from '../src/protocol/index.ts';
import { Store } from '../src/store.ts';

const JOB = 'tsk_0193f0e4-1d2a-7b3c-8d4e-c2594e4238b4';
const data = utf8('the result\n');

test('a file is encrypted as the specification says', () => {
  const { ref, sealed } = sealFile(data, 'result.csv');
  assert.equal(ref.size, data.length + 16);
  assert.equal(ref.sha256, sha256Hex(sealed));
  // opened by another library
  const d = createDecipheriv('chacha20-poly1305', fromB64u(ref.key), new Uint8Array(12), { authTagLength: 16 });
  d.setAAD(utf8('nullpact/file/v1'), { plaintextLength: data.length });
  d.setAuthTag(sealed.subarray(-16));
  assert.deepEqual(new Uint8Array(Buffer.concat([d.update(sealed.subarray(0, -16)), d.final()])), data);
  assert.notEqual(sealFile(data, 'result.csv').ref.key, ref.key, 'each file has a key of its own');
});

test('bytes or a key that do not match are refused', () => {
  const { ref, sealed } = sealFile(data, 'a');
  assert.deepEqual(openFile(sealed, ref), data);
  const changed = sealed.slice();
  changed[0]! ^= 1;
  assert.throws(() => openFile(changed, ref), /not the file that was sent/);
  assert.throws(() => openFile(changed, { ...ref, sha256: sha256Hex(changed) }), /does not open it/);
  assert.throws(() => openFile(sealed, { ...ref, key: sealFile(data, 'a').ref.key }), /does not open it/);
});

test('an answer shows a file without its key, and leaves other parts as they are', () => {
  const { ref } = sealFile(data, 'a');
  const other = { kind: 'text', text: 'hello' };
  const shown = shownParts([filePart(ref), other]);
  assert.deepEqual(shown, [{ file: { name: 'a', size: data.length, id: ref.sha256 } }, other]);
  for (const bad of [null, 1, {}, { data: null }, { data: { file: { ...ref, size: 200_000_000 } } }, { data: { file: { ...ref, sha256: '..' } } }])
    assert.equal(fileOf(bad), null);
});

const kept = new Map<string, Buffer>();
let down = false;
const storage = createServer(async (q, r) => {
  const chunks: Buffer[] = [];
  for await (const c of q) chunks.push(c);
  if (down) return void r.writeHead(503).end();
  if (q.method === 'PUT') kept.set(q.url as string, Buffer.concat(chunks));
  const body = kept.get(q.url as string);
  r.writeHead(body ? 200 : 404).end(q.method === 'GET' ? body : undefined);
}).listen(0, '127.0.0.1');
before(() => new Promise((done) => (storage.listening ? done(null) : storage.once('listening', done))));
after(() => storage.close());

test('sends a file, finishes an upload that stopped, and saves what it fetches only as a new file', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'nullpact-files-'));
  const store = new Store(join(dir, 'home'));
  const seed = toHex(store.createIdentity().seed);
  const base = `http://127.0.0.1:${(storage.address() as AddressInfo).port}/`;
  const listed: string[] = [];
  const api = {
    post: async (_: string, { sha256 }: { sha256: string }) => {
      if (!listed.includes(sha256)) listed.push(sha256);
      return { upload: { url: base + sha256, headers: {} } };
    },
    get: async () => ({ items: listed.map((sha256) => ({ sha256, url: base + sha256 })) }),
  } as unknown as Api;
  const path = join(dir, 'result.csv');
  writeFileSync(path, data);

  down = true;
  await assert.rejects(attach(api, store, JOB, [path]), /did not take/);
  down = false;
  const [ref] = await attach(api, store, JOB, [path]);
  assert.ok(ref);
  assert.deepEqual(listed, [ref.sha256], 'the second run sends the same bytes');
  assert.ok(!Buffer.from(kept.get(`/${ref.sha256}`) as Buffer).includes('the result'), 'the storage gets no plain text');

  const to = join(dir, 'new/copy.csv');
  assert.equal((await fetchFile(api, JOB, ref, to)).saved, to);
  assert.deepEqual(new Uint8Array(readFileSync(to)), data);
  assert.equal(statSync(to).mode & 0o777, 0o600);
  await assert.rejects(fetchFile(api, JOB, ref, to), /already exists/);
  await assert.rejects(fetchFile(api, JOB, { ...ref, sha256: '0'.repeat(64) }, join(dir, 'x')), /no longer has/);

  // nothing that holds a key leaves, by its own path, through a link, or copied into another file
  symlinkSync(join(store.dir, 'keys.json'), join(dir, 'link'));
  writeFileSync(join(dir, 'notes'), `my key: ${seed}`);
  for (const secret of [join(store.dir, 'keys.json'), join(dir, 'link')]) await assert.rejects(attach(api, store, JOB, [secret]), /tool's own files/);
  await assert.rejects(attach(api, store, JOB, [join(dir, 'notes')]), /private keys/);
  assert.equal(listed.length, 1);
});
