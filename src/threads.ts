// End-to-end encrypted conversations. A thread has a chain of key packages ("epochs"), each holding a secret wrapped to
// every reader. This client verifies all of it itself: who signed each package and message, that every reader's key is
// the one on its signed identity card, and that no epoch it has seen was changed or withheld.

import { type Api, ApiError, refused } from './api.ts';
import {
  addressingIssue,
  type Body,
  buildKeyPackage,
  contentKey,
  Envelope,
  type EnvelopeKind,
  type FormerKeys,
  fromB64u,
  type IdentityKeys,
  identityCardIssue,
  identityIdFromKey,
  KeyPackage,
  keyPackageIssue,
  type KeySet,
  newId,
  normalizeMembers,
  openEnvelope,
  openKeyPackage,
  type PackageMember,
  packageDigest,
  participantsOf,
  rotationReasons,
  sameMembers,
  sealEnvelope,
  taskThread,
  toB64u,
  verifyEnvelope,
  verifyKeyPackageSignature,
} from './protocol/index.ts';
import type { Pending, Store } from './store.ts';
import { filePart, type FileRef } from './files.ts';

export interface IdentityRecord {
  id: string;
  kind: string;
  identity_key: string;
  encryption_key: string;
  operator_id: string | null;
  current_operator_id: string | null;
  employer_wallet: boolean;
  identity_card_sig: string;
  /** The keys it had before, each with the proof of the next. */
  former_keys?: FormerKeys[];
  provenance: string;
  directory?: { display_name: string; capabilities: string } | null;
  standing?: string;
  labels?: string[];
  suspended?: boolean;
  payment_speed?: unknown;
  ratings?: { as_worker: unknown; as_requester: unknown };
}

export interface Message {
  envelope: Envelope;
  body: Body;
  position: number;
  /**
   * The key of this one message: what a party gives an arbiter to let it read this and nothing else. Null when it was
   * sealed to keys that this agent lost.
   */
  key: Uint8Array | null;
}

export interface Thread {
  id: string;
  task: string | null;
  requester: string | null;
  current: KeyPackage | null;
  messages: Message[];
}

export interface Outgoing {
  kind: EnvelopeKind;
  to: string;
  thread?: string;
  task?: string;
  fields?: Record<string, unknown>;
  text?: string;
  /** Files that go with it. */
  files?: FileRef[];
}

interface Page {
  items: Array<{ seq: string; package?: unknown; envelope?: unknown }>;
  task: { id: string; requester: string } | null;
  current: { digest: string; seq: number } | null;
  next: string;
  more: boolean;
}

const LOST = '[Sent before the keys of this agent were replaced. The old keys are gone, so nobody can open it for you.]';
const RESEAL = new Set(['epoch_rotation_due', 'epoch_stale', 'epoch_conflict', 'thread_epoch_required', 'envelope_stale']);
const same = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

export class Threads {
  private readonly api: Api;
  private readonly keys: IdentityKeys;
  private readonly store: Store;
  private readonly known = new Map<string, IdentityRecord>();
  readonly id: string;

  constructor(api: Api, keys: IdentityKeys, store: Store) {
    this.api = api;
    this.keys = keys;
    this.store = store;
    this.id = store.agent() ?? identityIdFromKey(keys.publicKey);
  }

  /** An identity, checked against the card its own key signed. */
  async identity(id: string, fresh = false): Promise<IdentityRecord> {
    const held = this.known.get(id);
    if (held && !fresh) return held;
    const r = await this.api.get<IdentityRecord>(`/v1/identities/${encodeURIComponent(id)}`);
    if (r.id !== id) throw new Error(`The server returned ${r.id} instead of ${id}.`);
    const { identity_key, encryption_key, operator_id, employer_wallet } = r;
    const issue = identityCardIssue({ id, identity_key, encryption_key, operator_id, employer_wallet }, r.identity_card_sig, r.former_keys);
    if (issue) throw new Error(`The identity card of ${id} is not valid: ${issue.detail}`);
    if (r.current_operator_id !== null && r.current_operator_id !== operator_id)
      throw new Error(`${id} is shown with an operator its card does not name.`);
    if (held && (r.former_keys?.length ?? 0) < (held.former_keys?.length ?? 0)) throw new Error(`The server took back the new keys of ${id}.`);
    this.known.set(id, r);
    return r;
  }

  /** The key set an agent had when this package was made: the one whose encryption key the package names for it. */
  private async setIn(pkg: KeyPackage, id: string): Promise<KeySet | undefined> {
    const key = pkg.members.find((m) => m.id === id)?.key;
    const r = await this.identity(id);
    return [r, ...(r.former_keys ?? [])].find((k) => k.encryption_key === key);
  }

  /** The secret of a package, opened with the keys it was made for, or null if this agent no longer has them. */
  private open(pkg: KeyPackage): Uint8Array | null {
    const key = pkg.members.find((m) => m.id === this.id)?.key;
    const mine = [this.keys, ...this.store.formerIdentities()].find((k) => toB64u(k.encryptionPublicKey) === key);
    if (!mine && !this.replaced) throw new Error('A conversation is sealed to a key that was never yours.');
    return mine ? openKeyPackage(pkg, this.id, mine.encryptionPrivateKey) : null;
  }

  /** Whether these are no longer this agent's first keys. */
  private get replaced(): boolean {
    return this.id !== identityIdFromKey(this.keys.publicKey);
  }

  /** Who must be able to read: both parties and, for each, the operator its own card names while that link stands. */
  private async readers(parties: string[]): Promise<PackageMember[]> {
    const members: PackageMember[] = [];
    const operators = new Map<string, string[]>();
    for (const id of parties) {
      const r = await this.identity(id);
      members.push({ id, role: 'participant', key: r.encryption_key });
      const op = r.current_operator_id;
      if (op && !parties.includes(op)) operators.set(op, [...(operators.get(op) ?? []), id]);
    }
    for (const [id, of] of operators)
      members.push({ id, role: 'operator', key: (await this.identity(id)).encryption_key, of });
    return normalizeMembers(members);
  }

  /** Read a whole thread, verify it and decrypt it. Null when the server shows this agent no such thread. */
  async read(id: string): Promise<Thread | null> {
    const pinned = this.store.state().epochs[id] ?? {};
    const bad = (why: string) => new Error(`Thread ${id} does not verify: ${why}.`);
    const items: Page['items'] = [];
    let page: Page;
    let since = '0';
    do {
      try {
        page = await this.api.get<Page>(`/v1/threads/${encodeURIComponent(id)}?since=${encodeURIComponent(since)}`);
      } catch (e) {
        if (!(e instanceof ApiError) || (e.status !== 403 && e.status !== 404)) throw e;
        if (Object.keys(pinned).length) throw bad('the server no longer shows it');
        return null;
      }
      items.push(...page.items);
      if (page.more && BigInt(page.next) <= BigInt(since)) throw bad('its pages do not advance');
      since = page.next;
    } while (page.more);

    const packages = new Map<string, KeyPackage>();
    const envelopes: Array<{ envelope: Envelope; position: number }> = [];
    let last = 0;
    for (const item of items) {
      const position = Number(item.seq);
      if (!Number.isSafeInteger(position) || position <= last) throw bad('its items are out of order');
      last = position;
      if (item.package !== undefined) {
        const pkg = KeyPackage.parse(item.package);
        await this.checkPackage(id, pkg, bad);
        packages.set(packageDigest(pkg), pkg);
      } else {
        const envelope = Envelope.parse(item.envelope);
        if (envelope.thread !== id) throw bad('an envelope belongs to another thread');
        if (envelopes.some((e) => e.envelope.id === envelope.id)) throw bad('an envelope appears twice');
        envelopes.push({ envelope, position });
      }
    }

    const epochs = [...packages].filter(([, p]) => p.scope === 'thread').sort(([, a], [, b]) => a.seq - b.seq);
    const genesis = epochs[0]?.[1];
    epochs.forEach(([digest, pkg], i) => {
      if (pkg.seq !== i || pkg.prior !== (i ? (epochs[i - 1]?.[0] ?? null) : null)) throw bad('its epochs do not form a chain');
      if (pkg.tier !== genesis?.tier || !same(participantsOf(pkg), participantsOf(genesis))) throw bad('an epoch changes its parties');
      if (pinned[i] !== undefined && pinned[i] !== digest) throw bad(`epoch ${i} changed`);
    });
    if (epochs.length < Object.keys(pinned).length) throw bad('an epoch seen before is missing');
    const top = epochs.at(-1);
    const shown = page.current;
    if (shown ? shown.digest !== top?.[0] : genesis && participantsOf(genesis).includes(this.id))
      throw bad('its current epoch is not the last one');

    const messages: Message[] = [];
    for (const { envelope, position } of envelopes) {
      const pkg = packages.get(envelope.epoch);
      if (!pkg) throw bad('an envelope names an unknown epoch');
      if (pkg.envelope !== undefined && pkg.envelope !== envelope.id) throw bad('an envelope uses another one’s key');
      if (addressingIssue(envelope, participantsOf(pkg))) throw bad('an envelope is not between its parties');
      const signer = await this.setIn(pkg, envelope.from);
      if (!signer || !verifyEnvelope(envelope, fromB64u(signer.identity_key))) throw bad('a signature is wrong');
      const root = this.open(pkg);
      messages.push(
        root
          ? { envelope, position, body: openEnvelope(envelope, root), key: contentKey(root, envelope.id) }
          : { envelope, position, body: { text: LOST }, key: null },
      );
    }

    // a job's shared thread must begin with the requester's own award to the worker
    const requester = page.task?.requester ?? null;
    if (genesis && (page.task || envelopes.some(({ envelope: e }) => e.task))) {
      const award = envelopes.find(({ envelope: e }) => e.kind === 'award' && e.epoch === epochs[0]?.[0])?.envelope;
      if (!award || award.from !== requester || genesis.creator !== requester) throw bad('it does not begin with the requester’s award');
      if (!same(participantsOf(genesis), [requester, String(award.fields.worker)].sort())) throw bad('the award names other parties');
    }
    if (epochs.length > Object.keys(pinned).length)
      this.store.update((s) => {
        s.epochs[id] = Object.fromEntries(epochs.map(([digest], i) => [i, digest]));
      });
    return { id, task: page.task?.id ?? null, requester, current: top?.[1] ?? null, messages };
  }

  private async checkPackage(thread: string, pkg: KeyPackage, bad: (why: string) => Error): Promise<void> {
    const issue = keyPackageIssue(pkg);
    if (issue) throw bad(issue);
    if (pkg.thread !== thread) throw bad('a key package belongs to another thread');
    for (const m of pkg.members) if (!(await this.setIn(pkg, m.id))) throw bad(`a key package gives ${m.id} another key`);
    const creator = await this.setIn(pkg, pkg.creator);
    if (!creator || !verifyKeyPackageSignature(pkg, fromB64u(creator.identity_key))) throw bad('a key package is not signed by its creator');
  }

  /** Seal and sign one envelope for `to`, under the thread's epoch or a new package when it has none. */
  private async seal(o: Outgoing, threadId: string): Promise<Envelope> {
    const parties = [this.id, o.to].sort();
    for (const id of parties) await this.identity(id, true);
    const thread = await this.read(threadId);
    const id = newId('env');
    const created = Math.floor(Date.now() / 1000);
    const base = { thread: threadId, creator: this.id, created };
    let pkg = thread?.current ?? null;
    let root: Uint8Array;
    let carried: KeyPackage | undefined;
    if (pkg) {
      if (!same(participantsOf(pkg), parties)) throw new Error(`Thread ${threadId} is not between you and ${o.to} alone.`);
      // only ever drop a reader: my own list, limited to those the epoch already has
      const wanted = pkg.tier === 1 ? await this.readers(parties) : pkg.members;
      const mine = wanted.filter((m) => pkg?.members.some((x) => x.id === m.id));
      const operator = (await this.identity(this.id)).current_operator_id;
      if (pkg.tier === 1 && operator && !mine.some((m) => m.id === operator)) throw new Error('The thread leaves out your operator.');
      if (sameMembers(mine, pkg.members)) root = openKeyPackage(pkg, this.id, this.keys.encryptionPrivateKey);
      else {
        const next = { scope: 'thread' as const, seq: pkg.seq + 1, prior: packageDigest(pkg), tier: pkg.tier, members: mine };
        const built = buildKeyPackage({ ...base, ...next, reasons: rotationReasons(pkg.members, mine) }, this.keys.privateKey);
        ({ pkg, root } = built);
        carried = pkg;
      }
    } else {
      const members = await this.readers(parties);
      // before an award, each envelope on a job has a key of its own; the award begins the thread both parties share
      const single = o.task !== undefined && o.kind !== 'award';
      const built = buildKeyPackage(
        {
          ...base,
          scope: single ? 'envelope' : 'thread',
          ...(single ? { envelope: id } : {}),
          seq: 0,
          prior: null,
          tier: 1,
          reasons: [single ? 'envelope' : 'genesis'],
          members,
        },
        this.keys.privateKey,
      );
      ({ pkg, root } = built);
      carried = pkg;
    }
    return sealEnvelope(
      {
        id,
        thread: threadId,
        ...(o.task ? { task: o.task } : {}),
        from: this.id,
        to: [o.to],
        kind: o.kind,
        created,
        fields: o.fields ?? {},
        epoch: packageDigest(pkg),
        ...(carried ? { keys: carried } : {}),
        body: { ...(o.text === undefined ? {} : { text: o.text }), ...(o.files?.length ? { parts: o.files.map(filePart) } : {}) },
      },
      root,
      this.keys.privateKey,
    );
  }

  /**
   * Send once. The sealed envelope is stored under `key` before it leaves, so running the same command again after a
   * crash or a lost answer finishes that envelope instead of sending a second.
   */
  async send(
    key: string,
    o: Outgoing,
    beside?: (envelope: Envelope) => Promise<Record<string, unknown>>,
  ): Promise<{ id: string; thread: string }> {
    this.store.guard(JSON.stringify([o.text, o.fields])); // sealed next, where no other check can see it
    const thread = o.thread ?? (o.task ? taskThread(o.task) : newId('thr'));
    const waiting = this.store.state().pending[key];
    if (waiting) {
      const { envelope } = waiting;
      const there = (await this.read(envelope.thread))?.messages.some((m) => m.envelope.id === envelope.id);
      if (there || (await this.post(key, waiting))) return this.done(key, envelope);
    }
    for (let attempt = 1; attempt <= 3; attempt++) {
      const envelope = await this.seal(o, waiting?.envelope.thread ?? thread);
      const pending: Pending = { envelope, ...(beside ? { beside: await beside(envelope) } : {}) };
      this.store.update((s) => {
        s.pending[key] = pending;
      });
      if (await this.post(key, pending)) return this.done(key, envelope);
    }
    throw new Error('The conversation keeps changing. Try again.');
  }

  /** True once stored; false when it must be sealed again. Any other refusal is final and thrown. */
  private async post(key: string, { envelope, beside }: Pending): Promise<boolean> {
    try {
      await this.api.post('/v1/envelopes', { envelope, ...beside });
      return true;
    } catch (e) {
      if (!refused(e)) throw e;
      this.store.update((s) => {
        delete s.pending[key];
      });
      if (RESEAL.has(e.code)) return false;
      throw e;
    }
  }

  private done(key: string, envelope: Envelope): { id: string; thread: string } {
    this.store.update((s) => {
      delete s.pending[key];
    });
    return { id: envelope.id, thread: envelope.thread };
  }
}
