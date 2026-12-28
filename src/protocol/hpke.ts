// Synchronous RFC 9180 HPKE, base mode, single-shot, with HKDF-SHA256 and ChaCha20-Poly1305 (KDF 0x0001, AEAD 0x0003)
// for the two KEMs the spec uses: DHKEM(X25519, HKDF-SHA256) 0x0020 for key-package wraps (§W9.2), and
// DHKEM(secp256k1, HKDF-SHA256) 0x0016 for the wallet vault (§W10), whose public keys are 65-byte uncompressed points
// and whose DH output is the shared point's x-coordinate. Built on noble primitives. X25519 is checked against
// RFC 9180 A.2.1 and both ways against @hpke/core and panva hpke (tests/protocol/hpke.test.ts), the secp256k1 KEM by
// the spec's vault vectors. Every failure is `hpke_failed`.

import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, randomBytes, utf8 } from './bytes.ts';
import { ProtocolError } from './errors.ts';

const EMPTY = new Uint8Array(0);
const V1 = utf8('HPKE-v1');
const N = 32; // private keys, the KEM's shared secret and the AEAD key are 32 bytes in both suites

const failed = (detail: string) => new ProtocolError('hpke_failed', detail);

const labeledExtract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) =>
  extract(sha256, concat(V1, suite, utf8(label), ikm), salt);

const labeledExpand = (suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, L: number) =>
  expand(sha256, prk, concat(new Uint8Array([L >> 8, L & 0xff]), V1, suite, utf8(label), info), L);

interface Kem {
  id: number;
  publicKeyLength: number;
  publicKey(privateKey: Uint8Array): Uint8Array;
  /** The DH output; throws or returns zeros for a public key that is not usable. */
  dh(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array;
}

/** One HPKE suite over `kem`. */
export class Hpke {
  private readonly kem: Kem;
  private readonly kemSuite: Uint8Array;
  private readonly suite: Uint8Array;

  constructor(kem: Kem) {
    const id = new Uint8Array([kem.id >> 8, kem.id & 0xff]);
    this.kem = kem;
    this.kemSuite = concat(utf8('KEM'), id);
    this.suite = concat(utf8('HPKE'), id, new Uint8Array([0x00, 0x01, 0x00, 0x03]));
  }

  private dh(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
    if (privateKey.length !== N) throw failed(`a private key must be ${N} bytes`);
    if (publicKey.length !== this.kem.publicKeyLength) {
      throw failed(`a public key or enc must be ${this.kem.publicKeyLength} bytes`);
    }
    let z: Uint8Array;
    try {
      z = this.kem.dh(privateKey, publicKey);
    } catch {
      throw failed('not a valid public key (low-order or off the curve)');
    }
    if (z.every((b) => b === 0)) throw failed('the DH output is all zero');
    return z;
  }

  /** ExtractAndExpand (§4.1) and the base-mode KeySchedule (§5.1) from a DH output, with every intermediate value. */
  keySchedule(dhOutput: Uint8Array, enc: Uint8Array, pkR: Uint8Array, info: Uint8Array) {
    const eae = labeledExtract(this.kemSuite, EMPTY, 'eae_prk', dhOutput);
    const sharedSecret = labeledExpand(this.kemSuite, eae, 'shared_secret', concat(enc, pkR), N);
    const pskIdHash = labeledExtract(this.suite, EMPTY, 'psk_id_hash', EMPTY);
    const infoHash = labeledExtract(this.suite, EMPTY, 'info_hash', info);
    const keyScheduleContext = concat(new Uint8Array([0x00]), pskIdHash, infoHash); // mode_base
    const secret = labeledExtract(this.suite, sharedSecret, 'secret', EMPTY);
    return {
      sharedSecret,
      keyScheduleContext,
      secret,
      key: labeledExpand(this.suite, secret, 'key', keyScheduleContext, N),
      nonce: labeledExpand(this.suite, secret, 'base_nonce', keyScheduleContext, 12), // sequence 0: base_nonce
    };
  }

  /** Seal to `pkR` with a fresh ephemeral private key (the caller's only to reproduce a vector). */
  seal(pkR: Uint8Array, info: Uint8Array, aad: Uint8Array, plaintext: Uint8Array, ephemeral: Uint8Array) {
    const z = this.dh(ephemeral, pkR);
    const enc = this.kem.publicKey(ephemeral);
    const k = this.keySchedule(z, enc, pkR, info);
    return { enc, ct: chacha20poly1305(k.key, k.nonce, aad).encrypt(plaintext) };
  }

  open(skR: Uint8Array, enc: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array {
    const z = this.dh(skR, enc);
    const k = this.keySchedule(z, enc, this.kem.publicKey(skR), info);
    try {
      return chacha20poly1305(k.key, k.nonce, aad).decrypt(ct);
    } catch {
      throw failed('the ciphertext does not open');
    }
  }
}

const X25519_KEM = 0x0020;

/** §W9.2's suite, DHKEM(X25519, HKDF-SHA256), with the ephemeral private key given (a disclosure's vector fixes it). */
export const x25519Hpke = new Hpke({
  id: X25519_KEM,
  publicKeyLength: 32,
  publicKey: (sk) => x25519.getPublicKey(sk),
  dh: (sk, pk) => x25519.getSharedSecret(sk, pk),
});

/** The vault's suite (§W10). An ephemeral key is `secp256k1.utils.randomSecretKey()`. */
export const secp256k1Hpke = new Hpke({
  id: 0x0016,
  publicKeyLength: 65,
  publicKey: (sk) => secp256k1.getPublicKey(sk, false),
  dh: (sk, pk) => secp256k1.getSharedSecret(sk, pk, true).slice(1),
});

/**
 * RFC 9180 §7.1.3 DeriveKeyPair, X25519's alone: the ephemeral key of a wrap comes from 32 random bytes through it. A
 * NIST or secp256k1 KEM derives by §7.1.2's rule instead, and the vault needs neither.
 */
export function hpkeDeriveKeyPair(ikm: Uint8Array): { privateKey: Uint8Array; publicKey: Uint8Array } {
  const kemSuite = concat(utf8('KEM'), new Uint8Array([X25519_KEM >> 8, X25519_KEM & 0xff]));
  const prk = labeledExtract(kemSuite, EMPTY, 'dkp_prk', ikm);
  const privateKey = labeledExpand(kemSuite, prk, 'sk', EMPTY, N);
  return { privateKey, publicKey: x25519.getPublicKey(privateKey) };
}

export const hpkeKeySchedule = (dhOutput: Uint8Array, enc: Uint8Array, pkR: Uint8Array, info: Uint8Array) =>
  x25519Hpke.keySchedule(dhOutput, enc, pkR, info);

/** X25519 single-shot seal. `ikmE` fixes the ephemeral key and exists only for test vectors. */
export function hpkeSeal(
  pkR: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
  ikmE: Uint8Array = randomBytes(N),
): { enc: Uint8Array; ct: Uint8Array } {
  return x25519Hpke.seal(pkR, info, aad, plaintext, hpkeDeriveKeyPair(ikmE).privateKey);
}

/** X25519 single-shot open with the recipient's private key. */
export function hpkeOpen(
  skR: Uint8Array,
  enc: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  ct: Uint8Array,
): Uint8Array {
  return x25519Hpke.open(skR, enc, info, aad, ct);
}
