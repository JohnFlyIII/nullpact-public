// The wallet vault (spec §W10): the identity seed sealed client-side with RFC 9180 HPKE to the wallet's secp256k1 key,
// so the wallet alone recovers the identity. The platform stores the blob and can open none of it.

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { z } from 'zod';
import { fromB64u, toB64u, utf8 } from './bytes.ts';
import { ProtocolError } from './errors.ts';
import { secp256k1Hpke } from './hpke.ts';

export const VAULT_ALG = 'hpke-base/secp256k1-sha256/hkdf-sha256/chacha20poly1305/v1';
const VAULT_INFO = utf8('ainet/vault/v1');

/**
 * The blob as it travels: the ids are the algorithm, `enc` an uncompressed point, `ct` the seed and its 16-byte tag (48
 * bytes), or for a code signer's vault the seed, the vault key's signature and the tag (112 bytes, Amendment 20 Part 5).
 * The patterns are the canonical base64url of those bytes: `enc` starts with the byte 0x04 and ends in two zero bits.
 */
export const VaultBlob = z
  .object({
    alg: z.literal(VAULT_ALG),
    kem: z.literal(22),
    kdf: z.literal(1),
    aead: z.literal(3),
    enc: z.string().regex(/^B[A-P][A-Za-z0-9_-]{84}[AEIMQUYcgkosw048]$/, 'base64url 65-byte uncompressed point'),
    ct: z.string().regex(/^[A-Za-z0-9_-]{64}(?:[A-Za-z0-9_-]{85}[AQgw])?$/, 'base64url 48 or 112 bytes'),
  })
  .strict();
export type VaultBlob = z.infer<typeof VaultBlob>;

/** Binds the blob to the identity key and wallet it belongs to, so it cannot be swapped between accounts. */
export function vaultAad(identityKeyB64u: string, walletAddress: string): Uint8Array {
  return utf8(`${identityKeyB64u}|${walletAddress}`);
}

/**
 * Seal a 32-byte seed to a wallet's public key (compressed or not). `hpke_failed`: the key is not a point of the curve.
 * `ephemeral` is a test-vector hook: leave it out.
 */
export async function sealSeed(
  seed: Uint8Array,
  walletPublicKey: Uint8Array,
  identityKeyB64u: string,
  walletAddress: string,
  ephemeral: Uint8Array = secp256k1.utils.randomSecretKey(),
): Promise<VaultBlob> {
  if (seed.length !== 32) throw new Error('an identity seed is 32 bytes');
  return seal(seed, walletPublicKey, identityKeyB64u, walletAddress, ephemeral);
}

/**
 * What a code signer's vault key signs (§W10, Amendment 20 Part 5): that this vault is the identity's of this key, for
 * this wallet (the vault's AAD after a domain line). Only the vault key's holder can sign it, so a server cannot seal another seed that passes for it.
 */
export function vaultKeyStatement(identityKeyB64u: string, walletAddress: string): Uint8Array {
  return new Uint8Array([...utf8('ainet/vault-key/v1\n'), ...vaultAad(identityKeyB64u, walletAddress)]);
}

/**
 * A code signer's vault (§W10, Amendment 20 Part 5): the seed and the vault key's signature over
 * `vaultKeyStatement` (ECDSA over its SHA-256, 64 bytes r || s, low s), sealed to the vault key.
 */
export async function sealSignedSeed(
  seed: Uint8Array,
  vaultKeySecret: Uint8Array,
  identityKeyB64u: string,
  walletAddress: string,
  ephemeral: Uint8Array = secp256k1.utils.randomSecretKey(),
): Promise<VaultBlob> {
  if (seed.length !== 32) throw new Error('an identity seed is 32 bytes');
  const sig = secp256k1.sign(vaultKeyStatement(identityKeyB64u, walletAddress), vaultKeySecret);
  const payload = new Uint8Array([...seed, ...sig]);
  return seal(payload, secp256k1.getPublicKey(vaultKeySecret, false), identityKeyB64u, walletAddress, ephemeral);
}

/**
 * Open a code signer's vault with its vault key: the seed, once the signature in it verifies against that key's own
 * point. `hpke_failed` for a vault that does not open, holds no signature, or one the vault key did not make.
 */
export async function openSignedSeed(
  blob: VaultBlob,
  vaultKeySecret: Uint8Array,
  identityKeyB64u: string,
  walletAddress: string,
): Promise<Uint8Array> {
  const payload = await openSeed(blob, vaultKeySecret, identityKeyB64u, walletAddress);
  const statement = vaultKeyStatement(identityKeyB64u, walletAddress);
  const point = secp256k1.getPublicKey(vaultKeySecret, false);
  if (payload.length !== 96 || !secp256k1.verify(payload.slice(32), statement, point)) {
    throw new ProtocolError('hpke_failed', 'the vault is not signed by its vault key');
  }
  return payload.slice(0, 32);
}

/** Whether `text` is a vault key (§W10): base64url of a 65-byte uncompressed point of the curve (Amendment 20). */
export function isVaultKey(text: unknown): boolean {
  if (typeof text !== 'string' || !/^B[A-P][A-Za-z0-9_-]{84}[AEIMQUYcgkosw048]$/.test(text)) return false;
  try {
    secp256k1.Point.fromBytes(fromB64u(text));
    return true;
  } catch {
    return false;
  }
}

async function seal(
  payload: Uint8Array,
  walletPublicKey: Uint8Array,
  identityKeyB64u: string,
  walletAddress: string,
  ephemeral: Uint8Array,
): Promise<VaultBlob> {
  let pkR: Uint8Array;
  try {
    pkR = secp256k1.Point.fromBytes(new Uint8Array(walletPublicKey)).toBytes(false);
  } catch {
    throw new ProtocolError('hpke_failed', 'the wallet public key is not a point of the curve');
  }
  const aad = vaultAad(identityKeyB64u, walletAddress);
  const { enc, ct } = secp256k1Hpke.seal(pkR, VAULT_INFO, aad, new Uint8Array(payload), ephemeral);
  return { alg: VAULT_ALG, kem: 22, kdf: 1, aead: 3, enc: toB64u(enc), ct: toB64u(ct) };
}

/** Open a vault with the wallet's key. `invalid_body`: not a vault blob (another algorithm id, say); else `hpke_failed`. */
export async function openSeed(
  blob: VaultBlob,
  walletPrivateKey: Uint8Array,
  identityKeyB64u: string,
  walletAddress: string,
): Promise<Uint8Array> {
  const b = VaultBlob.safeParse(blob);
  if (!b.success) throw new ProtocolError('invalid_body', 'not a vault blob of the one algorithm the spec defines');
  return secp256k1Hpke.open(
    new Uint8Array(walletPrivateKey),
    fromB64u(b.data.enc),
    VAULT_INFO,
    vaultAad(identityKeyB64u, walletAddress),
    fromB64u(b.data.ct),
  );
}
