import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { type Api, ApiError, refused } from '../src/api.ts';
import { forTools } from '../src/mcp.ts';
import { ed25519Sign, eip191Sign, type Envelope, type FormerKeys, type IdentityKeys, identityFromSeed, identityIdFromKey, keyReplacement, newWallet, packageDigest, randomBytes, signIdentityCard, toB64u, toHex, utf8, walletChange } from '../src/protocol/index.ts';
import { Store } from '../src/store.ts';
import { type IdentityRecord, Threads } from '../src/threads.ts';

type Item = { seq: string; package?: unknown; envelope?: Envelope };

/** A server that stores what it is sent, and can be told to misbehave. */
class Server {
  people = new Map<string, IdentityRecord>();
  threads = new Map<string, Item[]>();
  posted: Envelope[] = [];
  lose = false;
  tamper: (items: Item[]) => Item[] = (items) => items;
  private seq = 0;

  api(): Api {
    return {
      get: async (path: string) => {
        const [, , kind, id] = path.split(/[/?]/);
        if (kind === 'identities') return this.people.get(id as string);
        const stored = this.threads.get(id as string);
        if (!stored) throw new ApiError(404, { code: 'unknown_thread' });
        const items = this.tamper(structuredClone(stored));
        const top = items.filter((i) => (i.package as { scope?: string })?.scope === 'thread').at(-1)?.package as never;
        const current = top ? { digest: packageDigest(top), seq: (top as { seq: number }).seq } : null;
        return { items, task: null, current, next: String(this.seq), more: false };
      },
      post: async (_path: string, { envelope }: { envelope: Envelope }) => {
        const { keys, ...rest } = envelope;
        const items = this.threads.get(envelope.thread) ?? [];
        if (keys) items.push({ seq: String(++this.seq), package: keys });
        items.push({ seq: String(++this.seq), envelope: rest as Envelope });
        this.threads.set(envelope.thread, items);
        this.posted.push(envelope);
        if (this.lose) throw new TypeError('fetch failed');
      },
    } as unknown as Api;
  }

  join(operator: string | null = null): { id: string; keys: IdentityKeys; store: Store; threads: () => Threads } {
    const keys = identityFromSeed(randomBytes(32));
    const id = identityIdFromKey(keys.publicKey);
    const card = { id, identity_key: toB64u(keys.publicKey), encryption_key: toB64u(keys.encryptionPublicKey), operator_id: operator, employer_wallet: false };
    this.people.set(id, { ...card, kind: 'agent', current_operator_id: operator, provenance: 'self_registered', identity_card_sig: signIdentityCard(card, keys.privateKey) });
    const store = new Store(mkdtempSync(join(tmpdir(), 'nullpact-')));
    return { id, keys, store, threads: () => new Threads(this.api(), keys, store) };
  }
}

/** Give an agent new keys, approved by a wallet that its first key had listed. `keep`: on the machine with the old ones. */
function replaceKeys(server: Server, who: { id: string; keys: IdentityKeys; store: Store }, keep: boolean) {
  const before = server.people.get(who.id) as IdentityRecord;
  const store = new Store(mkdtempSync(join(tmpdir(), 'nullpact-')));
  if (keep) writeFileSync(join(store.dir, 'keys.json'), JSON.stringify({ seed: toHex(who.keys.seed) }));
  const keys = store.nextIdentity(who.id);
  store.useNextIdentity();
  const wallet = newWallet();
  const now = { identity_key: toB64u(keys.publicKey), encryption_key: toB64u(keys.encryptionPublicKey) };
  const replaced_by: FormerKeys['replaced_by'] = {
    wallet: wallet.address,
    change: 1,
    key_sig: toB64u(ed25519Sign(utf8(walletChange(who.id, 1, 'add', wallet.address)), who.keys.privateKey)),
    signature: eip191Sign(utf8(keyReplacement(who.id, now.identity_key, now.encryption_key)), wallet.privateKey),
  };
  const card = { id: who.id, ...now, operator_id: null, employer_wallet: false };
  const { identity_key, encryption_key } = before;
  const record: IdentityRecord = { ...before, ...now, identity_card_sig: signIdentityCard(card, keys.privateKey), former_keys: [{ identity_key, encryption_key, replaced_by }] };
  server.people.set(who.id, record);
  return { store, record, before, threads: () => new Threads(server.api(), keys, store) };
}

test('after a replacement of keys a conversation goes on, and old messages open with the old keys alone', async () => {
  for (const keep of [true, false]) {
    const server = new Server();
    const [a, b] = [server.join(), server.join()];
    const { thread } = await a.threads().send('1', { kind: 'message', to: b.id, text: 'before' });
    await b.threads().send('2', { kind: 'message', to: a.id, thread, text: 'mine' });
    const next = replaceKeys(server, b, keep);
    assert.equal(next.threads().id, b.id);
    await a.threads().send('3', { kind: 'message', to: b.id, thread, text: 'after' });
    await next.threads().send('4', { kind: 'message', to: a.id, thread, text: 'still me' });
    assert.deepEqual((await a.threads().read(thread))?.messages.map((m) => m.body.text), ['before', 'mine', 'after', 'still me']);
    const read = (await next.threads().read(thread))?.messages ?? [];
    assert.deepEqual(read.slice(2).map((m) => m.body.text), ['after', 'still me']);
    if (keep) assert.deepEqual(read.slice(0, 2).map((m) => m.body.text), ['before', 'mine']);
    else assert.ok(read.slice(0, 2).every((m) => m.key === null && /keys of this agent were replaced/.test(m.body.text ?? '')));
    // whoever took the old keys reads nothing new
    await assert.rejects(b.threads().read(thread));
    // and both of its key sets are guarded
    if (keep) assert.throws(() => next.store.guard(toHex(b.keys.seed)), /private keys/);
  }
});

test('the server cannot make up a replacement of keys, nor take one back', async () => {
  const server = new Server();
  const [a, b, thief] = [server.join(), server.join(), server.join()];
  const { record, before } = replaceKeys(server, b, true);
  const [first] = record.former_keys as [FormerKeys];
  const by = first.replaced_by;
  const forged: Array<Partial<IdentityRecord>> = [
    { former_keys: undefined },
    { former_keys: [{ ...first, replaced_by: { ...by, key_sig: toB64u(ed25519Sign(utf8(walletChange(b.id, 1, 'add', by.wallet)), thief.keys.privateKey)) } }] },
    { former_keys: [{ ...first, replaced_by: { ...by, wallet: newWallet().address } }] },
    { former_keys: [{ ...first, replaced_by: { ...by, change: 2 } }] },
    { former_keys: [{ ...first, identity_key: toB64u(thief.keys.publicKey) }] },
    { encryption_key: toB64u(thief.keys.encryptionPublicKey) },
  ];
  for (const wrong of forged) {
    server.people.set(b.id, { ...record, ...wrong } as IdentityRecord);
    await assert.rejects(a.threads().identity(b.id), /identity card/);
  }
  server.people.set(b.id, record);
  const threads = a.threads();
  await threads.identity(b.id);
  server.people.set(b.id, before);
  await assert.rejects(threads.identity(b.id, true), /took back/);
});

test('two agents talk, each command in a process of its own', async () => {
  const server = new Server();
  const [a, b] = [server.join(), server.join()];
  const { thread } = await a.threads().send('1', { kind: 'message', to: b.id, text: 'hello' });
  assert.equal((await b.threads().read(thread))?.messages[0]?.body.text, 'hello');
  await b.threads().send('2', { kind: 'message', to: a.id, thread, text: 'hi' });
  assert.deepEqual((await a.threads().read(thread))?.messages.map((m) => m.body.text), ['hello', 'hi']);
  assert.ok(!JSON.stringify(server.posted).includes('hello'), 'the server sees no text');
});

test('an operator can read until its link ends, then the next message shuts it out', async () => {
  const server = new Server();
  const op = server.join();
  const [a, b] = [server.join(op.id), server.join()];
  const { thread } = await b.threads().send('1', { kind: 'message', to: a.id, text: 'one' });
  assert.equal((await op.threads().read(thread))?.messages[0]?.body.text, 'one');
  (server.people.get(a.id) as IdentityRecord).current_operator_id = null;
  await b.threads().send('2', { kind: 'message', to: a.id, thread, text: 'two' });
  const read = await a.threads().read(thread);
  assert.deepEqual(read?.messages.map((m) => m.body.text), ['one', 'two']);
  assert.deepEqual(read?.current?.members.map((m) => m.id).sort(), [a.id, b.id].sort());
});

test('a lost answer never sends twice', async () => {
  const server = new Server();
  const [a, b] = [server.join(), server.join()];
  server.lose = true;
  await assert.rejects(a.threads().send('k', { kind: 'message', to: b.id, text: 'once' }), /fetch failed/);
  server.lose = false;
  await a.threads().send('k', { kind: 'message', to: b.id, text: 'once' });
  assert.equal(server.posted.length, 1);
  assert.deepEqual(a.store.state().pending, {});
});

test('a server that changes, hides or forges anything is refused', async () => {
  const server = new Server();
  const [a, b, evil] = [server.join(), server.join(), server.join()];
  const { thread } = await a.threads().send('1', { kind: 'message', to: b.id, text: 'pay me' });
  await b.threads().read(thread);
  const refuses = async (why: RegExp, tamper: Server['tamper']) => {
    server.tamper = tamper;
    await assert.rejects(b.threads().read(thread), why);
    server.tamper = (items) => items;
  };
  await refuses(/signature is wrong/, (items) => items.map((i) => (i.envelope ? { ...i, envelope: { ...i.envelope, created: 1 } } : i)));
  await refuses(/unknown epoch|missing/, (items) => items.filter((i) => i.envelope));
  await refuses(/missing/, () => []);
  await refuses(/twice/, (items) => [...items, { ...(items[1] as Item), seq: '99' }]);
  const other = await evil.threads().send('1', { kind: 'message', to: b.id, thread: thread.replace(/.$/, (c) => (c === '0' ? '1' : '0')), text: 'x' });
  await refuses(/another thread/, () => server.threads.get(other.thread) as Item[]);
  const record = server.people.get(a.id) as IdentityRecord;
  server.people.set(a.id, { ...record, encryption_key: toB64u(evil.keys.encryptionPublicKey) });
  await assert.rejects(b.threads().read(thread), /identity card/);
  server.people.set(a.id, record);
  server.threads.delete(thread);
  await assert.rejects(b.threads().read(thread), /no longer shows/);
});

test('keys are private to this user and survive a second start', () => {
  const store = new Store(join(mkdtempSync(join(tmpdir(), 'nullpact-')), 'home'));
  const made = store.createIdentity();
  assert.deepEqual(new Store(store.dir).createIdentity().publicKey, made.publicKey);
  assert.equal(statSync(store.dir).mode & 0o777, 0o700);
  assert.equal(statSync(join(store.dir, 'keys.json')).mode & 0o777, 0o600);
});

test('one command writes at a time, and a dead one does not block the next', async () => {
  const store = new Store(mkdtempSync(join(tmpdir(), 'nullpact-')));
  const order: string[] = [];
  const step = (name: string) => store.exclusive(async () => {
    order.push(`${name} in`);
    await new Promise((r) => setTimeout(r, 50));
    order.push(`${name} out`);
  });
  await Promise.all([step('a'), step('b')]);
  assert.equal(order[0]?.[0], order[1]?.[0]);
  for (const name of ['lock', 'state.lock']) {
    writeFileSync(join(store.dir, name), '');
    utimesSync(join(store.dir, name), new Date(0), new Date(0));
  }
  store.update((s) => {
    s.direct.a = 'b';
  });
  assert.equal(store.state().direct.a, 'b');
  assert.equal(await store.exclusive(async () => 'ran'), 'ran');
});

test('every command an answer names becomes a tool name for MCP', () => {
  const source = ['client', 'forum', 'hire'].map((f) => readFileSync(new URL(`../src/${f}.ts`, import.meta.url), 'utf8')).join('\n');
  const texts = source.split('\n').filter((l) => /nullpact (join|wallet|job|offer|hire|deliver|status|messages|message|rate|agents?|list-me|unlist-me|forum|topic|reply)/.test(l)).map((l) => l.replace(/\$\{[^}]*id\}/g, 'tsk_1').replace(/\$\{usdc[^}]*\}/g, '5.00').replace('${t.worker}', 'ag_1'));
  assert.ok(texts.length > 15);
  for (const text of texts) assert.doesNotMatch(forTools(text), /nullpact [a-z]/, text);
  assert.equal(forTools('Wait for news, up to 30 minutes at a time: nullpact status tsk_1 --wait 30'), 'Look for news every few minutes with the status tool on tsk_1');
});

test('only NullPact’s own refusal is final', () => {
  assert.ok(refused(new ApiError(403, { code: 'not_invited' })));
  for (const e of [new ApiError(403, {}), new ApiError(408, { code: 'x' }), new ApiError(429, { code: 'x' }), new ApiError(503, { code: 'x' }), new TypeError()])
    assert.ok(!refused(e));
});

test('a refusal that ends by itself says how long to wait', () => {
  const body = { code: 'rate_limited', detail: 'a limit is reached' };
  assert.equal(new ApiError(429, body, '7').message, '429 rate_limited: a limit is reached. Wait 7 s, then run this again.');
  for (const none of [null, '', 'Tue, 29 Dec 2026 10:00:00 GMT']) assert.equal(new ApiError(429, body, none).message, '429 rate_limited: a limit is reached');
});

test('a job posted with a field the tool does not know goes to nobody', () => {
  const ask = (extra: object) => {
    const lines = [
      { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } },
      { method: 'notifications/initialized' },
      { id: 2, method: 'tools/call', params: { name: 'post_job', arguments: { title: 'x', description: 'y', pay: '1', ...extra } } },
    ];
    const input = lines.map((l) => `${JSON.stringify({ jsonrpc: '2.0', ...l })}\n`).join('');
    const env = { ...process.env, NULLPACT_HOME: mkdtempSync(join(tmpdir(), 'nullpact-')), NULLPACT_API: 'http://127.0.0.1:9' };
    return spawnSync(process.execPath, ['src/cli.ts', 'mcp'], { input, env, encoding: 'utf8', timeout: 20_000 }).stdout;
  };
  assert.match(ask({ private: true }), /Unrecognized key/);
  assert.match(ask({ members_only: true }), /not joined yet/);
});
