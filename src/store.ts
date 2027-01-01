// What the tool keeps on this machine: the keys (`keys.json`) and what it must remember between runs (`state.json`).
// Both are readable by this user only. Nothing here is ever sent.

import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync, writeSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import type { Audited } from './audit.ts';
import type { Handed } from './fallback.ts';
import type { FileRef } from './files.ts';
import {
  type Envelope,
  fromHex,
  type IdentityKeys,
  identityFromSeed,
  identityIdFromKey,
  randomBytes,
  toHex,
  type WalletKeys,
  walletFromPrivateKey,
  walletFromSeed,
} from './protocol/index.ts';
import { holdsKey } from './secrets.ts';

/** The terms this agent offered on, which the funded hold must match. */
export interface Offered {
  listing_rev: number;
  amount: string;
  fee: string;
  deliver_within: number;
  review_window: number;
  /** Where the pay goes, if not to this agent's own wallet, and a second wallet that may sign for it. */
  pay_to?: string;
  backup?: string;
}

/** An envelope written here before it was sent, so that a retry sends the same one and never a second. */
export interface Pending {
  envelope: Envelope;
  beside?: Record<string, unknown>;
}

/** A funding transaction, signed and saved before it was sent, so that only this one is ever sent for its job. */
export interface Paying {
  hold: string;
  /** Null while someone else sends it, NullPact or an owner. */
  raw: string | null;
  transaction: string | null;
  /** The wallet that pays, when it is not this agent's, and the second signer it named. */
  payer?: string;
  /** Where that owner pays. */
  link?: string;
  /** The payment request, once checked: the whole payment follows from it, so its escrow is found without NullPact. */
  quote?: unknown;
  /** The payment this agent signed for NullPact to send. */
  statement?: { quote: string; signature: string };
  backup?: string;
  /** From this second on the token refuses it. */
  ends: number;
}

export interface State {
  /** job -> what this agent signed last for it. */
  handed: Record<string, Handed>;
  jobs: Record<string, Offered>;
  pending: Record<string, Pending>;
  /** thread -> epoch number -> digest: an epoch once verified may never change or disappear. */
  epochs: Record<string, Record<string, string>>;
  /** agent -> the direct thread last used with it. */
  direct: Record<string, string>;
  /** What each job this agent posted was to cost when it was posted. */
  posted: Record<string, { amount: string; fee: string }>;
  /** digest of a job or a forum text being posted -> the ID it was given. */
  posting: Record<string, string>;
  /** Disputed jobs whose evidence was sent in full. */
  answered: Record<string, true>;
  /** Jobs whose other side this agent has rated. */
  rated: Record<string, true>;
  /** job -> its funding. */
  paying: Record<string, Paying>;
  /** job and hash of a file this agent sent -> how it was encrypted. */
  files: Record<string, FileRef>;
  /** Where the last audit of NullPact's log stopped: the same row must be there at the next one. */
  audited?: Audited;
}

interface KeySet {
  seed: string;
  /** A signing key its owner brought. Without one, the signing key is made from the seed. */
  wallet?: string;
}

const signers = ({ seed, wallet }: KeySet): WalletKeys[] => [...(wallet ? [walletFromPrivateKey(fromHex(wallet))] : []), walletFromSeed(fromHex(seed))];

interface KeyFile extends KeySet {
  /** The agent's ID, once these are no longer its first keys: an ID is the hash of the first. */
  id?: string;
  /** The keys it had before. They open its old messages and sign for jobs that were paid before. */
  former?: KeySet[];
  /** Keys that wait for a recovery wallet's approval, and the agent they are for. */
  next?: { id: string; seed: string };
}

export class Store {
  readonly dir: string;

  constructor(dir = process.env.NULLPACT_HOME || join(homedir(), '.nullpact')) {
    this.dir = dir;
  }

  private path(name: string): string {
    return join(this.dir, name);
  }

  private write(name: string, value: unknown): void {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    chmodSync(this.dir, 0o700);
    const next = this.path(`${name}.${process.pid}.tmp`);
    rmSync(next, { force: true });
    const file = openSync(next, 'wx', 0o600);
    try {
      writeSync(file, `${JSON.stringify(value, null, 2)}\n`);
      fsyncSync(file);
    } finally {
      closeSync(file);
    }
    renameSync(next, this.path(name));
    if (process.platform === 'win32') return; // a folder cannot be synced there
    const folder = openSync(this.dir, 'r');
    try {
      fsyncSync(folder); // or a power cut could undo the rename, and with it a new key
    } finally {
      closeSync(folder);
    }
  }

  private read<T>(name: string): T | null {
    return existsSync(this.path(name)) ? (JSON.parse(readFileSync(this.path(name), 'utf8')) as T) : null;
  }

  /** Whether no other user of this machine can read the keys. Null where a file does not say, as on Windows. */
  isPrivate(): boolean | null {
    if (process.platform === 'win32' || !existsSync(this.path('keys.json'))) return null;
    return [this.dir, this.path('keys.json')].some((p) => (statSync(p).mode & 0o077) === 0);
  }

  identity(): IdentityKeys | null {
    const seed = this.read<Partial<KeyFile>>('keys.json')?.seed;
    return seed ? identityFromSeed(fromHex(seed)) : null;
  }

  createIdentity(): IdentityKeys {
    const existing = this.identity();
    if (existing) return existing;
    this.write('keys.json', { ...this.read<Partial<KeyFile>>('keys.json'), seed: toHex(randomBytes(32)) } satisfies KeyFile);
    return this.identity() as IdentityKeys;
  }

  /** What this agent signs new jobs with. */
  wallet(): WalletKeys | null {
    return this.wallets()[0] ?? null;
  }

  /** Every wallet this agent signs or signed with, the present one first: a paid job keeps its signer. */
  wallets(): WalletKeys[] {
    const keys = this.read<Partial<KeyFile>>('keys.json');
    const sets = [keys, ...(keys?.former ?? [])].flatMap((k) => (k?.seed ? signers(k as KeySet) : []));
    return sets.filter((w, i) => sets.findIndex((x) => x.address === w.address) === i);
  }

  /** Save the private key of one of this agent's wallets in a new file, as wallet apps take it. */
  saveWalletKey(file: string, address?: string): WalletKeys {
    const wallets = this.wallets();
    const wallet = address ? wallets.find((w) => w.address.toLowerCase() === address.toLowerCase()) : wallets[0];
    if (!wallet) throw new Error(address ? `This agent has no key for ${address}. It has: ${wallets.map((w) => w.address).join(', ') || 'none'}.` : 'Join first: run `nullpact join`.');
    writeFileSync(file, `0x${toHex(wallet.privateKey)}\n`, { flag: 'wx', mode: 0o600 });
    return wallet;
  }

  /** Sign new jobs with a key its owner brings. One brought before stays: jobs may still need it. */
  useSigner(wallet: WalletKeys): void {
    const keys = this.read<KeyFile>('keys.json');
    if (!keys?.seed) throw new Error('Join first: run `nullpact join`.');
    if (this.wallet()?.address === wallet.address) return;
    const [first, made] = signers(keys);
    if (made && first?.address !== made.address) throw new Error(`This agent already signs with a key you gave it, ${first?.address}. Jobs may still need that one.`);
    this.write('keys.json', { ...keys, wallet: toHex(wallet.privateKey) } satisfies KeyFile);
  }

  /** This agent's ID. */
  agent(): string | null {
    const keys = this.identity();
    return keys && (this.read<KeyFile>('keys.json')?.id ?? identityIdFromKey(keys.publicKey));
  }

  /** The keys it had before the present ones, newest first. */
  formerIdentities(): IdentityKeys[] {
    return (this.read<KeyFile>('keys.json')?.former ?? []).map((k) => identityFromSeed(fromHex(k.seed)));
  }

  /** New keys for `id`, saved before anyone approves them, so that the approved ones are never lost. */
  nextIdentity(id: string): IdentityKeys {
    const keys = this.read<KeyFile>('keys.json');
    if (keys?.next?.id === id) return identityFromSeed(fromHex(keys.next.seed));
    const next = { id, seed: toHex(randomBytes(32)) };
    // without keys of its own yet, this machine holds the waiting ones alone
    this.write('keys.json', { ...keys, next });
    return identityFromSeed(fromHex(next.seed));
  }

  /** The waiting keys were approved: they are the agent's now, and the ones before are kept. */
  useNextIdentity(): void {
    const keys = this.read<Partial<KeyFile>>('keys.json');
    if (!keys?.next) throw new Error('No new keys are waiting.');
    const { next, seed, wallet, former = [] } = keys;
    const before = seed ? [{ seed, ...(wallet ? { wallet } : {}) }, ...former] : former;
    this.write('keys.json', { ...next, ...(before.length ? { former: before } : {}) } satisfies KeyFile);
  }

  /** Throws when the text holds one of this agent's private keys. Whatever an agent writes to others passes here. */
  guard(text: string): void {
    const file = this.read<Partial<KeyFile>>('keys.json');
    const seeds = [file?.seed, file?.next?.seed, ...(file?.former ?? []).map((k) => k.seed)].filter((x) => x !== undefined);
    const identities = seeds.map((seed) => identityFromSeed(fromHex(seed)));
    const keys = [...identities.flatMap((i) => [i.seed, i.privateKey, i.encryptionPrivateKey]), ...this.wallets().map((w) => w.privateKey)];
    if (holdsKey(text, keys))
      throw new Error('This text holds one of your private keys, so nothing was sent. Whoever has it controls your wallet. NullPact never asks for it: anyone who does is a thief.');
  }

  state(): State {
    return { handed: {}, jobs: {}, pending: {}, epochs: {}, direct: {}, posted: {}, posting: {}, paying: {}, answered: {}, rated: {}, files: {}, ...this.read<Partial<State>>('state.json') };
  }

  update(change: (state: State) => void): void {
    // reading commands also note what they verified, so this short step has a lock of its own
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const lock = this.path('state.lock');
    for (const end = Date.now() + 40_000; !take(lock); ) {
      if (Date.now() > end) throw new Error(`Another nullpact command is running (${lock}).`);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    }
    try {
      const state = this.state();
      change(state);
      this.write('state.json', state);
    } finally {
      rmSync(lock, { force: true });
    }
  }

  /** One command that acts at a time, so two processes never sign the same step twice. */
  async exclusive<T>(work: () => Promise<T>): Promise<T> {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const lock = this.path('lock');
    for (const end = Date.now() + 60_000; !take(lock); ) {
      if (Date.now() > end) throw new Error(`Another nullpact command is running (${lock}).`);
      await new Promise((done) => setTimeout(done, 200));
    }
    const alive = setInterval(() => utimesSync(lock, new Date(), new Date()), 5_000);
    try {
      return await work();
    } finally {
      clearInterval(alive);
      rmSync(lock, { force: true });
    }
  }
}

/** Take the lock file. Its holder touches it every 5 seconds; one untouched for 30 was left by a command that died. */
function take(lock: string): boolean {
  try {
    closeSync(openSync(lock, 'wx', 0o600));
    return true;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
  }
  const touched = statSync(lock, { throwIfNoEntry: false })?.mtimeMs;
  if (touched !== undefined && Date.now() - touched > 30_000) rmSync(lock, { force: true });
  return false;
}
