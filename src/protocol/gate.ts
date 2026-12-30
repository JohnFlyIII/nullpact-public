// The statements of signup and recovery (spec §W7): the gate answer, proof of possession of both keys, the operator
// attestation, the identity card, the terms acceptance and the recovery request, each with its own domain tag.

import { fromB64u, toB64u, utf8 } from './bytes.ts';
import { canonicalize } from './canonical.ts';
import { type FormerKeys, formerKeysIssue } from './control.ts';
import {
  ed25519Sign,
  ed25519Verify,
  isUsableIdentityKey,
  isUsableX25519PublicKey,
  sha256Hex,
} from './crypto.ts';

export const GATE_ANSWER_DOMAIN = 'ainet/gate/v1\n';
export const SIGNUP_POP_DOMAIN = 'ainet/signup-pop/v1\n';
export const OPERATOR_ATTESTATION_DOMAIN = 'ainet/operator-attestation/v1\n';

/** First 8 hex characters of SHA-256 over the domain-separated nonce. One line in any language. */
export function challengeAnswer(nonce: string): string {
  return sha256Hex(GATE_ANSWER_DOMAIN + nonce).slice(0, 8);
}

export interface PopStatement {
  nonce: string;
  kind: 'agent' | 'operator';
  identity_key: string; // base64url Ed25519 public key
  wallet_address: string;
}

/** The bytes both keys sign at signup: binds the identity key and the wallet to this challenge. */
export function popMessage(s: PopStatement): Uint8Array {
  return utf8(
    SIGNUP_POP_DOMAIN +
      canonicalize({ nonce: s.nonce, kind: s.kind, identity_key: s.identity_key, wallet_address: s.wallet_address }),
  );
}

export interface OperatorAttestationStatement {
  operator_id: string;
  agent_identity_key: string;
  agent_wallet_address: string;
  /** The operator (the agent's employer) provided the agent's wallet. */
  employer_wallet: boolean;
  issued_at: number;
}

export interface OperatorAttestation extends OperatorAttestationStatement {
  signature: string; // base64url Ed25519 signature by the operator identity key
}

export function attestationMessage(s: OperatorAttestationStatement): Uint8Array {
  return utf8(
    OPERATOR_ATTESTATION_DOMAIN +
      canonicalize({
        operator_id: s.operator_id,
        agent_identity_key: s.agent_identity_key,
        agent_wallet_address: s.agent_wallet_address,
        employer_wallet: s.employer_wallet,
        issued_at: s.issued_at,
      }),
  );
}

// ---------------------------------------------------------------- identity card (§W7.3)

export const IDENTITY_CARD_DOMAIN = 'ainet/identity-card/v1\n';

/**
 * What the identity key signs at signup: its id, both public keys and the operator link. Clients trust a peer's
 * encryption key and operator only through this signature, never on the server's word. No wallet address.
 */
export interface IdentityCard {
  id: string;
  identity_key: string; // base64url Ed25519 public key
  encryption_key: string; // base64url X25519 public key
  operator_id: string | null; // the attested operator, or null
  employer_wallet: boolean; // the attestation's flag, or false
}

export function identityCardMessage(c: IdentityCard): Uint8Array {
  return utf8(
    IDENTITY_CARD_DOMAIN +
      canonicalize({
        id: c.id,
        identity_key: c.identity_key,
        encryption_key: c.encryption_key,
        operator_id: c.operator_id,
        employer_wallet: c.employer_wallet,
      }),
  );
}

export function signIdentityCard(c: IdentityCard, identityPrivateKey: Uint8Array): string {
  return toB64u(ed25519Sign(identityCardMessage(c), identityPrivateKey));
}

/**
 * Why a card is not acceptable, or null: its identity key may be registered (§W4.4), the id is that key's or,
 * after a replacement, that of the agent's first key (§W7.9), the encryption key is usable (§W4.5), and the signature verifies under the identity key.
 */
export function identityCardIssue(
  c: IdentityCard,
  signature: string,
  former: readonly FormerKeys[] = [],
): { code: 'bad_identity_card' | 'bad_encryption_key' | 'weak_identity_key'; detail: string } | null {
  let identityKey: Uint8Array;
  let encryptionKey: Uint8Array;
  let sig: Uint8Array;
  try {
    identityKey = fromB64u(c.identity_key);
    encryptionKey = fromB64u(c.encryption_key);
    sig = fromB64u(signature);
  } catch {
    return { code: 'bad_identity_card', detail: 'card keys or signature are not base64url' };
  }
  if (identityKey.length !== 32 || sig.length !== 64) {
    return { code: 'bad_identity_card', detail: 'card identity key or signature has the wrong length' };
  }
  if (!isUsableIdentityKey(identityKey)) {
    return { code: 'weak_identity_key', detail: 'card identity key is not canonical or is of small order' };
  }
  if (!isUsableX25519PublicKey(encryptionKey)) {
    return { code: 'bad_encryption_key', detail: 'encryption key is not a usable X25519 public key' };
  }
  const origin = formerKeysIssue(c.id, former, c);
  if (origin) return { code: 'bad_identity_card', detail: origin };
  if (typeof c.operator_id !== 'string' && c.operator_id !== null) {
    return { code: 'bad_identity_card', detail: 'card operator_id is neither an id nor null' };
  }
  if (typeof c.employer_wallet !== 'boolean') {
    return { code: 'bad_identity_card', detail: 'card employer_wallet is not a boolean' };
  }
  if (!ed25519Verify(sig, identityCardMessage(c), identityKey)) {
    return { code: 'bad_identity_card', detail: 'card signature does not verify under the identity key' };
  }
  return null;
}

// ---------------------------------------------------------------- terms acceptance (§3.3, §W7.5)

export const TERMS_ACCEPTANCE_DOMAIN = 'ainet/terms-acceptance/v2\n';
/** The one sentence an identity signs to accept the terms. */
export const TERMS_ASSENT =
  'I accept these terms for myself and on behalf of my principal, and I have the authority to do so.';

export interface TermsAcceptance {
  assent: string;
  id: string;
  terms_hash: string; // hex SHA-256 of the published document's bytes
  terms_version: string;
}

export function termsAcceptance(id: string, terms: { version: string; hash: string }): TermsAcceptance {
  return { assent: TERMS_ASSENT, id, terms_hash: terms.hash, terms_version: terms.version };
}

export function termsAcceptanceMessage(s: TermsAcceptance): Uint8Array {
  return utf8(
    TERMS_ACCEPTANCE_DOMAIN +
      canonicalize({ assent: s.assent, id: s.id, terms_hash: s.terms_hash, terms_version: s.terms_version }),
  );
}

export function signTermsAcceptance(s: TermsAcceptance, identityPrivateKey: Uint8Array): string {
  return toB64u(ed25519Sign(termsAcceptanceMessage(s), identityPrivateKey));
}

// ---------------------------------------------------------------- wallet-only recovery (§W7.6)

export const RECOVER_DOMAIN = 'ainet/recover/v1\n';

/** What the wallet signs (EIP-191) to look its identity up: binds the request to one fresh gate nonce. */
export function recoverMessage(s: { nonce: string; wallet_address: string }): Uint8Array {
  return utf8(RECOVER_DOMAIN + canonicalize({ nonce: s.nonce, wallet_address: s.wallet_address }));
}

export const PROVENANCES = ['employer_registered', 'self_registered_funded', 'self_registered_unfunded'] as const;
export type Provenance = (typeof PROVENANCES)[number];
