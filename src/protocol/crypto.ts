// Key material and signatures: Ed25519 identity keys, X25519 encryption keys, secp256k1 wallet keys (EOA),
// RFC 7638 thumbprints.

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { concat, fromHex, toB32, toB64u, toHex, utf8 } from './bytes.ts';

export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

export function sha256Hex(data: Uint8Array | string): string {
  return toHex(sha256(typeof data === 'string' ? utf8(data) : data));
}

// ---------------------------------------------------------------- identity (Ed25519 + X25519)

export interface IdentityKeys {
  seed: Uint8Array; // 32-byte identity seed; the only secret the vault protects
  privateKey: Uint8Array; // Ed25519 signing key
  publicKey: Uint8Array;
  encryptionPrivateKey: Uint8Array; // X25519 key the thread roots are wrapped to (M2, Amendment 6)
  encryptionPublicKey: Uint8Array;
}

export const IDENTITY_KEY_INFO = 'ainet/identity/ed25519/v1';
export const ENCRYPTION_KEY_INFO = 'ainet/identity/x25519/v1';

/** Derive both key pairs from the identity seed (HKDF-SHA256, salt empty, one label per key). */
export function identityFromSeed(input: Uint8Array): IdentityKeys {
  if (input.length !== 32) throw new Error('identity seed must be 32 bytes');
  const seed = new Uint8Array(input); // our own plain copy: the caller may pass a Buffer, or wipe it later
  const privateKey = hkdf(nobleSha256, seed, undefined, utf8(IDENTITY_KEY_INFO), 32);
  const encryptionPrivateKey = hkdf(nobleSha256, seed, undefined, utf8(ENCRYPTION_KEY_INFO), 32);
  return {
    seed,
    privateKey,
    publicKey: ed25519.getPublicKey(privateKey),
    encryptionPrivateKey,
    encryptionPublicKey: x25519.getPublicKey(encryptionPrivateKey),
  };
}

const X25519_P = 2n ** 255n - 19n;

/**
 * True if an X25519 public key is one the spec accepts (§W4.5): 32 bytes, the canonical encoding of its u-coordinate
 * (below 2^255 - 19), and not of small order (X25519 with it is not all zero, RFC 7748 §6.1).
 */
export function isUsableX25519PublicKey(publicKey: Uint8Array): boolean {
  if (publicKey.length !== 32) return false;
  if (BigInt(`0x${toHex(publicKey.toReversed())}`) >= X25519_P) return false;
  try {
    return x25519.getSharedSecret(new Uint8Array(32).fill(1), publicKey).some((b) => b !== 0);
  } catch {
    return false; // noble refuses the small-order points before the ladder
  }
}

/**
 * True if an Ed25519 key may be registered (§W4.4): the canonical encoding of a point that is not of small order. A
 * key that fails is `weak_identity_key`. Signature verification stays ZIP-215 and does not check this.
 */
export function isUsableIdentityKey(publicKey: Uint8Array): boolean {
  try {
    return !ed25519.Point.fromBytes(publicKey, false).isSmallOrder();
  } catch {
    return false;
  }
}

export function ed25519Sign(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  return ed25519.sign(message, privateKey);
}

export function ed25519Verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/** RFC 7638 JWK thumbprint of an Ed25519 public key (OKP). Used as the RFC 9421 keyid. */
export function ed25519Thumbprint(publicKey: Uint8Array): string {
  const jwk = `{"crv":"Ed25519","kty":"OKP","x":"${toB64u(publicKey)}"}`;
  return toB64u(sha256(utf8(jwk)));
}

/** Stable identity id: never changes when keys or wallets rotate. */
export function identityIdFromKey(publicKey: Uint8Array): string {
  return `ag_${toB32(sha256(concat(utf8('ainet/id/v1'), publicKey)).slice(0, 15))}`;
}

// ---------------------------------------------------------------- wallet (secp256k1 EOA)

export interface WalletKeys {
  privateKey: Uint8Array;
  publicKey: Uint8Array; // compressed, 33 bytes
  address: string; // 0x-prefixed lower-case EVM address
}

export function walletFromPrivateKey(input: Uint8Array): WalletKeys {
  const privateKey = new Uint8Array(input); // our own plain copy: the caller may pass a Buffer, or wipe it later
  const publicKey = secp256k1.getPublicKey(privateKey, true);
  return { privateKey, publicKey, address: addressFromPublicKey(publicKey) };
}

/** The wallet an agent signs with, made from its seed: keeping the seed keeps both. */
export function walletFromSeed(seed: Uint8Array): WalletKeys {
  return walletFromPrivateKey(secp256k1.utils.randomSecretKey(hkdf(nobleSha256, seed, undefined, utf8('ainet/base-signer/v1'), 48)));
}

export function newWallet(): WalletKeys {
  return walletFromPrivateKey(secp256k1.utils.randomSecretKey());
}

export function addressFromPublicKey(publicKey: Uint8Array): string {
  const point = secp256k1.Point.fromBytes(publicKey);
  const uncompressed = point.toBytes(false);
  return `0x${toHex(keccak_256(uncompressed.slice(1)).slice(12))}`;
}

export function isAddress(s: string): boolean {
  return /^0x[0-9a-f]{40}$/.test(s);
}

/** EIP-191 personal_sign digest. */
export function eip191Digest(message: Uint8Array): Uint8Array {
  return keccak_256(concat(utf8(`\x19Ethereum Signed Message:\n${message.length}`), message));
}

/** EIP-191 signature in Ethereum layout r || s || v (v = 27 or 28), hex. */
export function eip191Sign(message: Uint8Array, privateKey: Uint8Array): string {
  const sig = secp256k1.sign(eip191Digest(message), privateKey, { prehash: false, format: 'recovered' });
  // noble 'recovered' layout is recovery || r || s
  const rec = sig[0] as number;
  return `0x${toHex(sig.slice(1))}${(27 + rec).toString(16)}`;
}

/**
 * The address and compressed public key that made a wallet signature over `digest`, or null. The one accepted form is
 * §W6's: 65 bytes r || s || v, v 27 or 28 (never the raw 0 or 1), s in the lower half of the curve order.
 */
export function recoverWalletSigner(
  digest: Uint8Array,
  signature: Uint8Array,
): { publicKey: Uint8Array; address: string } | null {
  const v = signature[64];
  if (signature.length !== 65 || (v !== 27 && v !== 28)) return null;
  try {
    if (secp256k1.Signature.fromBytes(signature.slice(0, 64), 'compact').hasHighS()) return null;
    const recovered = concat(new Uint8Array([v - 27]), signature.slice(0, 64)); // noble's layout: recovery || r || s
    const publicKey = secp256k1.recoverPublicKey(recovered, digest, { prehash: false });
    return { publicKey, address: addressFromPublicKey(publicKey) };
  } catch {
    return null;
  }
}

/** Recover the signer of an EIP-191 signature (`0x` and 130 hex digits), or null. */
export function eip191Recover(
  message: Uint8Array,
  signatureHex: string,
): { publicKey: Uint8Array; address: string } | null {
  if (!/^0x[0-9a-fA-F]{130}$/.test(signatureHex)) return null;
  return recoverWalletSigner(eip191Digest(message), fromHex(signatureHex));
}
