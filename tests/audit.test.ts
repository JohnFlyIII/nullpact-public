import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Audit, type Audited, audit, leafOf, linkOf, LogFault } from '../src/audit.ts';
import { canonicalize, ed25519Sign, type IdentityKeys, identityFromSeed, randomBytes, toB64u, utf8 } from '../src/protocol/index.ts';

type Row = Record<string, any> & { seq: string; hash: string };
const CHAIN = 8453;
const key = (k: IdentityKeys) => toB64u(k.publicKey);

/** A log as NullPact keeps it, which can also be made to lie. */
class Log {
  platform = identityFromSeed(randomBytes(32));
  admin = identityFromSeed(randomBytes(32));
  rows: Row[] = [];
  heads: Array<{ head: Record<string, unknown>; signature: string }> = [];
  private marks = 0;

  constructor() {
    this.whole('platform.keys', this.keys());
    this.head();
  }

  keys = () => ({ admin_key: key(this.admin), chain_id: CHAIN, environment: 'production', platform_key: key(this.platform) });

  link(row: Record<string, unknown>, leaf: string) {
    const seq = String(this.rows.length + 1);
    const prev_hash = this.rows.at(-1)?.hash ?? '0'.repeat(64);
    this.rows.push({ ...row, seq, prev_hash, leaf, hash: linkOf(seq, prev_hash, leaf) });
  }

  whole(type: string, said: Record<string, unknown>, by = this.platform, admin = false) {
    const mark = `mark ${++this.marks}`;
    const signed = { ...said, ...(admin ? { act: mark } : { stamp: mark }) };
    const text = admin ? `ainet/admin-act/v1\n${canonicalize({ body: signed, type })}` : `ainet/platform-event/v1\n${type}\n${canonicalize(signed)}`;
    const row = {
      type, stream: null, occurred_us: '1', actor: admin ? 'platform-admin' : 'platform', visibility: 2, payload_hash: null,
      body: canonicalize({ ...signed, salt: 'salt', ...(admin ? { request: 'r' } : {}) }),
      signed_bytes: toB64u(utf8(text)), signature: toB64u(ed25519Sign(utf8(text), by.privateKey)), sig_alg: 'ed25519', signer_key: key(by),
    };
    this.link(row, leafOf(row as never));
  }

  setting = (value: number, by = this.admin) => this.whole('config.changed', { name: 'fee', value }, by, true);
  hidden = (type?: string) => this.link(type ? { type } : {}, Buffer.from(randomBytes(32)).toString('hex'));

  head() {
    const { seq, hash } = this.rows.at(-1) as Row;
    const head = { at: 1, hash, seq, v: 'ainet/log-head/v1' };
    this.heads.push({ head, signature: toB64u(ed25519Sign(utf8(`ainet/log-head/v1\n${canonicalize(head)}`), this.platform.privateKey)) });
  }

  /** Two rows or heads a page, as the server pages them. */
  get = async (path: string) => {
    const from = BigInt(path.split('=')[1] as string);
    if (path.startsWith('/v1/log/heads')) {
      const all = this.heads.filter((h) => BigInt(h.head.seq as string) > from);
      const items = all.slice(0, 2);
      return { items, next: String(items.at(-1)?.head.seq ?? from), more: all.length > 2 } as never;
    }
    const rows = this.rows.slice(Number(from) - 1, Number(from) + 1);
    const next = Number(from) + 1 < this.rows.length ? String(from + 2n) : null;
    return { rows, next } as never;
  };

  audit = (from: Audited | null = null) => audit(this, CHAIN, from);
  fault = (issue: string, from: Audited | null = null) =>
    assert.rejects(this.audit(from), (e) => e instanceof LogFault && (assert.equal(e.issue, issue), true));
}

function filled(): Log {
  const log = new Log();
  log.hidden('admin.role_granted');
  log.setting(1);
  log.hidden();
  log.hidden();
  log.head();
  return log;
}

test('a sound log passes, and the next audit goes on from its last row', async () => {
  const log = filled();
  const first = await log.audit();
  assert.deepEqual([first.whole, first.typed, first.bare, first.heads], [2, 1, 2, 2]);
  assert.equal((await log.audit(first.at)).at?.seq, '5'); // nothing new
  log.setting(2);
  log.head();
  const second = await log.audit(first.at);
  assert.equal(second.at?.hash, log.rows[5]?.hash);
  assert.deepEqual([second.whole, second.bare, second.heads], [1, 0, 2]);
});

test('a log rewritten since the last audit is found, however well it is signed', async () => {
  const log = filled();
  const { at } = await log.audit();
  const lie = new Log();
  lie.platform = log.platform;
  lie.admin = log.admin;
  lie.rows = log.rows.slice(0, 2);
  lie.heads = log.heads.slice(0, 1);
  lie.setting(9);
  lie.hidden();
  lie.hidden();
  lie.head();
  await lie.audit(); // nothing is wrong with it on its own
  await lie.fault('receipt_mismatch', at);
  lie.rows = lie.rows.slice(0, 4);
  lie.heads = lie.heads.slice(0, 1);
  await lie.fault('receipt_missing', at);
});

test('a row changed, removed, moved or hidden is found', async () => {
  const changed = (row: number, change: (r: Row) => void) => {
    const log = filled();
    change(log.rows[row - 1] as Row);
    return log;
  };
  await changed(3, (r) => (r.body = r.body.replace('"value":1', '"value":2'))).fault('leaf_mismatch');
  await changed(4, (r) => (r.leaf = '0'.repeat(64))).fault('hash_mismatch');
  await changed(2, (r) => (r.type = 'config.changed')).fault('visibility');
  const removed = filled();
  removed.rows.splice(3, 1);
  await removed.fault('seq_gap');
  const swapped = filled();
  [swapped.rows[3], swapped.rows[4]] = [{ ...(swapped.rows[4] as Row), seq: '4' }, { ...(swapped.rows[3] as Row), seq: '5' }];
  await swapped.fault('prev_hash_mismatch');
  const cut = filled();
  cut.rows.pop();
  await cut.fault('head_mismatch');
});

test('an act by the wrong key, repeated, or other than what was signed is found', async () => {
  const wrong = filled();
  wrong.setting(5, wrong.platform);
  await wrong.fault('unknown_signer');
  /** The setting of this log's third row, once more, with a change. */
  const repeat = (change: Record<string, unknown>) => {
    const log = filled();
    const { seq, prev_hash, hash, leaf, ...row } = { ...(log.rows[2] as Row), ...change };
    log.link(row, leafOf(row as never));
    return log;
  };
  await repeat({}).fault('signature_replay');
  await repeat({ body: filled().rows[2]?.body.replace('"value":1', '"value":2') }).fault('body_binding');
  await repeat({ signature: toB64u(randomBytes(64)) }).fault('bad_signature');
  const head = filled();
  (head.heads[1] as { signature: string }).signature = toB64u(randomBytes(64));
  await head.fault('head_signature');
});

test('a key is replaced only by the key before it, and one at a time', async () => {
  const log = filled();
  const old = log.platform;
  const { at } = await log.audit();
  log.platform = identityFromSeed(randomBytes(32));
  log.whole('platform.keys', log.keys(), old);
  log.whole('keeper.degraded', { since: 1 });
  log.head();
  assert.equal((await log.audit(at)).at?.keys.platform_key, key(log.platform));
  assert.equal((await log.audit()).heads, 3);
  const admin = log.admin;
  log.admin = identityFromSeed(randomBytes(32));
  log.whole('platform.keys', log.keys(), admin);
  log.setting(3);
  await log.audit();
  log.whole('keeper.restored', { since: 1 }, old);
  await log.fault('unknown_signer');

  const thief = filled();
  thief.platform = identityFromSeed(randomBytes(32));
  thief.whole('platform.keys', thief.keys());
  await thief.fault('key_rotation');
  const both = filled();
  const last = both.platform;
  both.platform = identityFromSeed(randomBytes(32));
  both.admin = identityFromSeed(randomBytes(32));
  both.whole('platform.keys', both.keys(), last);
  await both.fault('key_rotation');
  await assert.rejects(audit(filled(), 84532, null), { issue: 'deployment_mismatch' });
  const none = new Log();
  none.rows = [];
  none.setting(1);
  await none.fault('genesis');
});
