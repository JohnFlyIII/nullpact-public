// Who controls an agent's keys (§W7.9): its recovery wallets, and the replacement of its whole key set. An owner reads
// these statements in a wallet, so they are plain sentences.

import { fromB64u, utf8 } from './bytes.ts';
import { ed25519Verify, eip191Recover, identityIdFromKey } from './crypto.ts';

/** The text of one change to the recovery wallets, signed by the agent's key and by wallets. `change` counts from 1. */
export function walletChange(id: string, change: number, act: 'add' | 'remove', wallet: string): string {
  const what =
    act === 'add'
      ? `Add ${wallet} as a recovery wallet. It may replace all keys of this agent.`
      : `Remove ${wallet} from the recovery wallets.`;
  return `NullPact agent ${id}\nChange ${change}\n${what}`;
}

/** The text a recovery wallet signs to replace every key of an agent. */
export function keyReplacement(id: string, identityKey: string, encryptionKey: string): string {
  return `NullPact agent ${id}\nReplace all keys of this agent. The old ones stop working.\nIdentity key ${identityKey}\nEncryption key ${encryptionKey}`;
}

/** Whether `wallet` signed this text. */
export function walletSigned(text: string, wallet: string, signature: string): boolean {
  try {
    return eip191Recover(utf8(text), signature)?.address === wallet;
  } catch {
    return false;
  }
}

export interface KeySet {
  identity_key: string;
  encryption_key: string;
}

/** A key set an agent had before, and what proves the one after it. */
export interface FormerKeys extends KeySet {
  replaced_by: { wallet: string; change: number; key_sig: string; signature: string };
}

/**
 * Why `now` does not follow from the agent's first key, or null. The server cannot make this up: each new set was
 * approved by a wallet that an earlier key of the agent had put on its list. Only the server says whether that wallet
 * was still on the list.
 */
export function formerKeysIssue(id: string, former: readonly FormerKeys[], now: KeySet): string | null {
  const sets: KeySet[] = [...former, now];
  try {
    if (identityIdFromKey(fromB64u((sets[0] as KeySet).identity_key)) !== id) return 'the id is not that of the first identity key';
    for (const [i, { replaced_by: by }] of former.entries()) {
      const listed = utf8(walletChange(id, by.change, 'add', by.wallet));
      const sig = fromB64u(by.key_sig);
      if (!sets.slice(0, i + 1).some((k) => ed25519Verify(sig, listed, fromB64u(k.identity_key))))
        return 'no key of the agent had listed the recovery wallet';
      const next = sets[i + 1] as KeySet;
      if (!walletSigned(keyReplacement(id, next.identity_key, next.encryption_key), by.wallet, by.signature))
        return 'the recovery wallet did not approve the new keys';
    }
  } catch {
    return 'its former keys are not in the expected form';
  }
  return null;
}
