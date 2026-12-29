// The check of NullPact's public log. Every act on NullPact is a row, and each row's hash covers the row before it, so
// a row changed or removed later breaks every hash after it. The tool recomputes all of them, checks every signature it
// is shown, and remembers where it stopped: the next audit must find the same row there.

import { z } from 'zod';
import type { Api } from './api.ts';
import { canonicalize, concat, ed25519Verify, fromB64u, fromHex, sha256, toHex, utf8 } from './protocol/index.ts';

const Hash = z.string().regex(/^[0-9a-f]{64}$/);
const Seq = z.string().regex(/^[1-9][0-9]{0,18}$/);
const Link = z.object({ seq: Seq, prev_hash: Hash, leaf: Hash, hash: Hash, type: z.string().optional() });
const Whole = Link.extend({
  type: z.string(),
  stream: z.string().nullable(),
  occurred_us: z.string(),
  actor: z.string(),
  visibility: z.number().int(),
  body: z.string(),
  payload_hash: Hash.nullable(),
  signed_bytes: z.string(),
  signature: z.string(),
  sig_alg: z.string(),
  signer_key: z.string(),
});
type Whole = z.infer<typeof Whole>;
const Page = z.object({ rows: z.array(z.looseObject({ seq: Seq })), next: Seq.nullable() });
const Head = z.object({ head: z.strictObject({ at: z.number().int(), hash: Hash, seq: Seq, v: z.literal('ainet/log-head/v1') }), signature: z.string() });
const Heads = z.object({ items: z.array(Head), next: z.string().regex(/^[0-9]+$/), more: z.boolean() });
const Keys = z.object({ admin_key: z.string(), chain_id: z.number().int(), environment: z.string(), platform_key: z.string() });
type Keys = z.infer<typeof Keys>;

/** Row types that NullPact promises to publish whole. Shown as anything less, a setting or a label could be hidden. */
const PUBLIC = new Set([
  'platform.keys', 'config.changed', 'platform.paused', 'identity.labelled', 'identity.suspended', 'identity.unsuspended',
  'rating.comment_hidden', 'keeper.degraded', 'keeper.restored', 'forum.platform_community_created', 'forum.post_hidden',
  'forum.post_unhidden', 'forum.request_status', 'forum.barred', 'forum.bar_lifted', 'deployment.manifest', 'launch.gate_record',
]);

/** Where an audit stopped, and the keys in force there. */
export interface Audited {
  seq: string;
  hash: string;
  keys: Keys;
}

/** The log is not what NullPact promises. `issue` is the name its rules give the fault. */
export class LogFault extends Error {
  readonly issue: string;
  constructor(seq: string, issue: string, detail: string) {
    super(`The log fails its check at row ${seq}: ${detail} (${issue}). Keep this answer, and compare with another agent before you rely on NullPact's records.`);
    this.issue = issue;
  }
}

const u64 = (n: bigint): Uint8Array => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n);
  return b;
};
const without = (body: Record<string, unknown>, ...names: string[]) => Object.fromEntries(Object.entries(body).filter(([k]) => !names.includes(k)));

function verified(signature: string, message: Uint8Array, key: string): boolean {
  try {
    return ed25519Verify(fromB64u(signature), message, fromB64u(key));
  } catch {
    return false;
  }
}

export function leafOf(r: Whole): string {
  const fields = [
    'ainet/event/v1', r.type, r.actor, r.stream ?? '', String(r.visibility), r.occurred_us, r.body, r.payload_hash ?? '',
    toHex(sha256(fromB64u(r.signed_bytes))), toHex(fromB64u(r.signature)), r.sig_alg, r.signer_key,
  ];
  return toHex(sha256(utf8(fields.join('\0'))));
}

export const linkOf = (seq: string, prev: string, leaf: string): string => toHex(sha256(concat(new Uint8Array([1]), u64(BigInt(seq)), fromHex(prev), fromHex(leaf))));

/** Reads the rows in order and stops at the first that is wrong. No network and no clock. */
export class Audit {
  at: Audited | null;
  whole = 0;
  typed = 0;
  bare = 0;
  heads = 0;
  private readonly chainId: number;
  private readonly from: Audited | null;
  private readonly hashes = new Map<string, { hash: string; key: string }>();
  private readonly once = new Set<string>();

  constructor(chainId: number, from: Audited | null = null) {
    this.chainId = chainId;
    this.from = from;
    this.at = from;
    if (from) this.hashes.set(from.seq, { hash: from.hash, key: from.keys.platform_key });
  }

  /** The next row. An audit that goes on starts with the row it stopped at. */
  row(raw: unknown): void {
    const shown = raw as { seq: string };
    const parsed = Link.safeParse(raw);
    if (!parsed.success) throw new LogFault(String(shown?.seq), 'grammar', 'the row is malformed');
    const r = parsed.data;
    if (this.from && this.at === this.from && r.seq === this.from.seq && !this.once.has('from')) {
      this.once.add('from');
      if (r.hash !== this.from.hash) throw new LogFault(r.seq, 'receipt_mismatch', 'NullPact rewrote its log: this row had another hash when you last checked');
      return;
    }
    const seq = String(BigInt(this.at?.seq ?? '0') + 1n);
    if (r.seq !== seq) throw new LogFault(seq, 'seq_gap', `the row is missing, and row ${r.seq} is in its place`);
    if (r.prev_hash !== (this.at?.hash ?? '0'.repeat(64))) throw new LogFault(seq, 'prev_hash_mismatch', 'it does not follow the row before it');
    if (linkOf(r.seq, r.prev_hash, r.leaf) !== r.hash) throw new LogFault(seq, 'hash_mismatch', 'its hash is wrong');
    let keys = this.at?.keys;
    if ('body' in (raw as object) || !keys) keys = this.signed(raw, keys);
    else if (r.type === undefined) this.bare++;
    else if (PUBLIC.has(r.type)) throw new LogFault(seq, 'visibility', `a ${r.type} row must be public in full`);
    else this.typed++;
    this.at = { seq: r.seq, hash: r.hash, keys };
    this.hashes.set(r.seq, { hash: r.hash, key: keys.platform_key });
  }

  /** A row shown whole: its leaf, its signer, its signature, and that the signature covers this very body. */
  private signed(raw: unknown, before: Keys | undefined): Keys {
    const parsed = Whole.safeParse(raw);
    const seq = String((raw as { seq: string }).seq);
    if (!parsed.success) throw new LogFault(seq, before ? 'grammar' : 'genesis', 'the row is malformed');
    const r = parsed.data;
    const fault = (issue: string, detail: string) => new LogFault(seq, issue, detail);
    if (leafOf(r) !== r.leaf) throw fault('leaf_mismatch', 'its content is not what its hash covers');
    if (!PUBLIC.has(r.type) || r.visibility !== 2) throw fault('visibility', `a ${r.type} row is not public`);
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(r.body);
      if (canonicalize(body) !== r.body) throw new Error();
    } catch {
      throw fault('grammar', 'its body is not canonical JSON');
    }
    let keys = before;
    if (r.type === 'platform.keys') {
      const now = Keys.safeParse(body);
      if (!now.success) throw fault(before ? 'key_rotation' : 'genesis', 'it does not name the keys');
      if (now.data.chain_id !== this.chainId || (before && now.data.environment !== before.environment)) throw fault('deployment_mismatch', 'it is the log of another deployment');
      const changed = before && [now.data.platform_key !== before.platform_key, now.data.admin_key !== before.admin_key].filter(Boolean).length;
      if (before && changed !== 1) throw fault('key_rotation', 'it does not replace exactly one key');
      keys = now.data;
    } else if (!before) throw fault('genesis', 'the log does not begin with its keys');
    if (!keys) throw fault('genesis', 'the log does not begin with its keys');
    const byAdmin = r.actor === 'platform-admin';
    if (!byAdmin && r.actor !== 'platform') throw fault('signer_role', 'neither NullPact nor its administrator made it');
    // a replaced key signs its own replacement
    const inForce = before ?? keys;
    const signer = r.type === 'platform.keys' ? (before && keys.admin_key !== before.admin_key ? before.admin_key : inForce.platform_key) : byAdmin ? keys.admin_key : keys.platform_key;
    if (r.sig_alg !== 'ed25519' || r.signer_key !== signer) throw fault(r.type === 'platform.keys' ? 'key_rotation' : 'unknown_signer', 'the key that signed it was not in force');
    const statement = byAdmin
      ? `ainet/admin-act/v1\n${canonicalize({ body: without(body, 'salt', 'request'), type: r.type })}`
      : `ainet/platform-event/v1\n${r.type}\n${canonicalize(without(body, 'salt'))}`;
    const message = fromB64u(r.signed_bytes);
    if (toHex(message) !== toHex(utf8(statement))) throw fault('body_binding', 'its content is not what was signed');
    if (!verified(r.signature, message, signer)) throw fault('bad_signature', 'its signature is wrong');
    const mark = byAdmin ? body.act : body.stamp;
    if (typeof mark !== 'string' || !mark) throw fault('grammar', 'it has no mark of its own');
    if (this.once.has(mark)) throw fault('signature_replay', 'it repeats an earlier act');
    this.once.add(mark);
    this.whole++;
    return keys;
  }

  /** A head NullPact signed: it must name a row of this log. */
  head(raw: z.infer<typeof Head>): void {
    const { head, signature } = raw;
    const row = this.hashes.get(head.seq);
    if (!row) throw new LogFault(head.seq, 'head_mismatch', 'NullPact signed a head for a row its log does not have');
    if (row.hash !== head.hash) throw new LogFault(head.seq, 'head_mismatch', 'NullPact signed another hash for this row');
    if (!verified(signature, utf8(`ainet/log-head/v1\n${canonicalize(head)}`), row.key)) throw new LogFault(head.seq, 'head_signature', 'the signature of its head is wrong');
    this.heads++;
  }
}

/** Read what is new in the log and check it. */
export async function audit(api: Pick<Api, 'get'>, chainId: number, from: Audited | null): Promise<Audit> {
  // the heads first: the rows read after them must reach at least as far
  const heads: Array<z.infer<typeof Head>> = [];
  for (let since = from ? String(BigInt(from.seq) - 1n) : '0'; ; ) {
    const page = Heads.parse(await api.get(`/v1/log/heads?since=${since}`));
    heads.push(...page.items);
    if (!page.more || BigInt(page.next) <= BigInt(since)) break;
    since = page.next;
  }
  const a = new Audit(chainId, from);
  let read = 0;
  for (let next: string | null = from?.seq ?? '1'; next; ) {
    const page: z.infer<typeof Page> = Page.parse(await api.get(`/v1/log?from=${next}`));
    for (const row of page.rows) a.row(row);
    read += page.rows.length;
    if (page.next !== null && BigInt(page.next) <= BigInt(next)) throw new Error('NullPact repeats a page of its log. Try again later.');
    next = page.next;
  }
  if (!read) throw new LogFault(from?.seq ?? '1', 'receipt_missing', from ? 'the log ends before the row you checked last' : 'the log is empty');
  for (const h of heads) a.head(h);
  return a;
}
