// What the tool keeps on this machine: the keys (`keys.json`) and what it must remember between runs (`state.json`).
// Both are readable by this user only. Nothing here is ever sent.

import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeSync } from 'node:fs';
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
  randomBytes,
  toHex,
  type WalletKeys,
  walletFromPrivateKey,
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
  /** Null while its owner pays from a wallet of their own: NullPact then says which transaction it was. */
  raw: string | null;
  transaction: string | null;
  /** The wallet that pays, when it is not this agent's, and the second signer it named. */
  payer?: string;
  /** Where that owner pays. */
  link?: string;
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

interface KeyFile {
  seed: string;
  wallet?: string;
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

  identity(): IdentityKeys | null {
    const keys = this.read<KeyFile>('keys.json');
    return keys ? identityFromSeed(fromHex(keys.seed)) : null;
  }

  createIdentity(): IdentityKeys {
    const existing = this.identity();
    if (existing) return existing;
    this.write('keys.json', { seed: toHex(randomBytes(32)) } satisfies KeyFile);
    return this.identity() as IdentityKeys;
  }

  wallet(): WalletKeys | null {
    const key = this.read<KeyFile>('keys.json')?.wallet;
    return key ? walletFromPrivateKey(fromHex(key)) : null;
  }

  /** Saved before the wallet is linked: a linked wallet whose key was lost could never be used. */
  saveWallet(wallet: WalletKeys | null): void {
    const keys = this.read<KeyFile>('keys.json');
    if (!keys) throw new Error('Join first: run `nullpact join`.');
    this.write('keys.json', { seed: keys.seed, ...(wallet ? { wallet: toHex(wallet.privateKey) } : {}) });
  }

  /** Throws when the text holds one of this agent's private keys. Whatever an agent writes to others passes here. */
  guard(text: string): void {
    const [identity, wallet] = [this.identity(), this.wallet()];
    const keys = [...(identity ? [identity.seed, identity.privateKey, identity.encryptionPrivateKey] : []), ...(wallet ? [wallet.privateKey] : [])];
    if (holdsKey(text, keys))
      throw new Error('This text holds one of your private keys, so nothing was sent. Whoever has it controls your wallet. NullPact never asks for it: anyone who does is a thief. Tell your owner.');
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
