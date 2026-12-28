// Key packages (spec §W9): a random root R per package, wrapped to every member's X25519 key with
// RFC 9180 HPKE, committed by kc = HKDF(R, "ainet/kc/v1"), and signed by the participant who creates it. A package
// is either a thread epoch (scope "thread", seq 0, 1, 2... chained by `prior`) or seals one pre-award envelope (scope
// "envelope"). The digest (hex SHA-256 of the signing input) is what an envelope's `epoch` names.

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { z } from 'zod';
import { fromB64u, randomBytes, toB64u, utf8 } from './bytes.ts';
import { canonicalize } from './canonical.ts';
import { ed25519Sign, ed25519Verify, isUsableX25519PublicKey, sha256Hex } from './crypto.ts';
import { ProtocolError } from './errors.ts';
import { hpkeOpen, hpkeSeal } from './hpke.ts';
import { base64url, DigestHex, EnvelopeId, IdentityId, Seconds, ThreadId } from './ids.ts';

export const KEYS_DOMAIN = 'ainet/keys/v1\n';
export const KC_INFO = 'ainet/kc/v1';
export const WRAP_INFO = 'ainet/wrap/v1';
export const WRAP_AAD_DOMAIN = 'ainet/wrap/v1\n';
export const MAX_PACKAGE_MEMBERS = 40;

/** Reasons a package may carry. */
export const PACKAGE_REASONS = ['envelope', 'genesis', 'member_changed', 'member_removed'] as const;
/** Reasons the format reserves; refused until an amendment defines them. */
export const RESERVED_PACKAGE_REASONS = ['grant', 'grant_ended', 'member_added', 'rekey'] as const;
export type PackageReason = (typeof PACKAGE_REASONS)[number];
export type MemberRole = 'participant' | 'operator';

const B64u32 = base64url('base64url 32 bytes', { length: 32 });

const Member = z
  .object({
    id: IdentityId,
    role: z.enum(['participant', 'operator']),
    key: B64u32,
    of: z.array(IdentityId).min(1).max(MAX_PACKAGE_MEMBERS).optional(),
  })
  .strict();
const Wrap = z
  .object({
    id: IdentityId,
    enc: B64u32,
    ct: base64url('base64url 48 bytes', { length: 48 }), // 32-byte root + 16-byte tag
  })
  .strict();

/** The package's members and their formats, closed. `keyPackageIssue` checks what they must say together. */
export const KeyPackage = z
  .object({
    v: z.literal(1),
    scope: z.enum(['thread', 'envelope']),
    thread: ThreadId,
    envelope: EnvelopeId.optional(),
    seq: z.int().min(0),
    prior: DigestHex.nullable(),
    tier: z.union([z.literal(1), z.literal(2)]),
    reasons: z.array(z.string().min(1).max(32)).min(1).max(8),
    creator: IdentityId,
    created: Seconds,
    members: z.array(Member).min(1).max(MAX_PACKAGE_MEMBERS),
    kc: B64u32,
    wraps_hash: DigestHex,
    wraps: z.array(Wrap).min(1).max(MAX_PACKAGE_MEMBERS),
    sig: base64url('base64url Ed25519 signature', { length: 64 }),
  })
  .strict();
export type KeyPackage = z.infer<typeof KeyPackage>;
export type PackageMember = KeyPackage['members'][number];
export type PackageWrap = KeyPackage['wraps'][number];
export type KeyPackageHeader = Omit<KeyPackage, 'wraps' | 'sig'>;

export function packageHeader(pkg: KeyPackage | KeyPackageHeader): KeyPackageHeader {
  const { wraps: _w, sig: _s, ...header } = pkg as KeyPackage;
  return header;
}

export function packageSigningInput(pkg: KeyPackage | KeyPackageHeader): Uint8Array {
  return utf8(KEYS_DOMAIN + canonicalize(packageHeader(pkg)));
}

/** The package digest an envelope's `epoch` names: hex SHA-256 of the signing input. */
export function packageDigest(pkg: KeyPackage | KeyPackageHeader): string {
  return sha256Hex(packageSigningInput(pkg));
}

export function keyCommitment(root: Uint8Array): string {
  return toB64u(hkdf(nobleSha256, root, undefined, utf8(KC_INFO), 32));
}

export function wrapsHash(wraps: PackageWrap[]): string {
  return sha256Hex(canonicalize(wraps));
}

/** The AAD of one member's wrap: binds it to its thread, position, root commitment and recipient. */
export function wrapAad(
  h: KeyPackageHeader | PackageInput,
  kc: string,
  member: { id: string; key: string },
): Uint8Array {
  return utf8(
    WRAP_AAD_DOMAIN +
      canonicalize({
        thread: h.thread,
        scope: h.scope,
        ...(h.envelope !== undefined ? { envelope: h.envelope } : {}),
        seq: h.seq,
        prior: h.prior,
        kc,
        id: member.id,
        key: member.key,
      }),
  );
}

export interface PackageInput {
  scope: 'thread' | 'envelope';
  thread: string;
  envelope?: string;
  seq: number;
  prior: string | null;
  tier: 1 | 2;
  reasons: string[];
  creator: string;
  created: number;
  members: PackageMember[];
}

/** Test-vector hooks: a fixed root and a fixed HPKE ephemeral seed per member. Production callers pass nothing. */
export interface PackageFixtures {
  root?: Uint8Array;
  ikmE?: (memberId: string) => Uint8Array;
}

const byId = <T extends { id: string }>(a: T, b: T) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

/** Normalize a member list: sorted by id, `of` sorted, optional fields omitted when absent. */
export function normalizeMembers(members: PackageMember[]): PackageMember[] {
  return [...members]
    .map((m) => ({
      id: m.id,
      role: m.role,
      key: m.key,
      ...(m.of ? { of: [...m.of].sort() } : {}),
    }))
    .sort(byId);
}

/** The participant ids of a package, sorted. */
export function participantsOf(h: { members: PackageMember[] }): string[] {
  return h.members
    .filter((m) => m.role === 'participant')
    .map((m) => m.id)
    .sort();
}

/** Two member lists name the same members with the same roles, keys and `of`. */
export function sameMembers(a: PackageMember[], b: PackageMember[]): boolean {
  return canonicalize(normalizeMembers(a)) === canonicalize(normalizeMembers(b));
}

/**
 * The reasons a rotation from `prior` to `next` carries: member_removed when an id leaves, member_changed when an id
 * stays with a different role, key or `of`. A rotation never adds a member (§6.1).
 */
export function rotationReasons(prior: PackageMember[], next: PackageMember[]): string[] {
  const reasons = new Set<string>();
  const nextById = new Map(normalizeMembers(next).map((m) => [m.id, m]));
  for (const m of normalizeMembers(prior)) {
    const n = nextById.get(m.id);
    if (!n) reasons.add('member_removed');
    else if (canonicalize(n) !== canonicalize(m)) reasons.add('member_changed');
  }
  return [...reasons].sort();
}

/** Build and sign a package: a fresh root wrapped to every member. Returns the package and the root. */
export function buildKeyPackage(
  input: PackageInput,
  creatorPrivateKey: Uint8Array,
  fixtures: PackageFixtures = {},
): { pkg: KeyPackage; root: Uint8Array } {
  const members = normalizeMembers(input.members);
  const root = fixtures.root ?? randomBytes(32);
  if (root.length !== 32) throw new Error('package root must be 32 bytes');
  const kc = keyCommitment(root);
  const base = { ...input, members, reasons: [...input.reasons].sort() };
  const wraps = members.map((m) => {
    const { enc, ct } = hpkeSeal(fromB64u(m.key), utf8(WRAP_INFO), wrapAad(base, kc, m), root, fixtures.ikmE?.(m.id));
    return { id: m.id, enc: toB64u(enc), ct: toB64u(ct) };
  });
  const header: KeyPackageHeader = {
    v: 1,
    scope: input.scope,
    thread: input.thread,
    ...(input.envelope !== undefined ? { envelope: input.envelope } : {}),
    seq: input.seq,
    prior: input.prior,
    tier: input.tier,
    reasons: base.reasons,
    creator: input.creator,
    created: input.created,
    members,
    kc,
    wraps_hash: wrapsHash(wraps),
  };
  const sig = toB64u(ed25519Sign(packageSigningInput(header), creatorPrivateKey));
  return { pkg: { ...header, wraps, sig }, root };
}

function usableKey(key: string): boolean {
  try {
    return isUsableX25519PublicKey(fromB64u(key));
  } catch {
    return false;
  }
}

/**
 * Why a package is not well-formed on its own, or null. Checks what needs no thread state: shape, sorted unique
 * members with usable keys, roles, one wrap per member in the same order, wraps_hash, and scope/seq/prior/reasons
 * consistency (§W9.4). The creator signature and thread rules are checked separately.
 */
export function keyPackageIssue(input: unknown): string | null {
  const parsed = KeyPackage.safeParse(input);
  if (!parsed.success) {
    const i = parsed.error.issues[0];
    return `package schema: ${i?.path.join('.') || '(package)'}: ${i?.message}`;
  }
  const p = parsed.data;
  for (let i = 0; i < p.members.length; i++) {
    const m = p.members[i] as PackageMember;
    if (i > 0 && byId(p.members[i - 1] as PackageMember, m) >= 0) return 'members are not sorted by unique id';
    if (!usableKey(m.key)) return `member ${m.id} has an unusable encryption key`;
    if (m.role === 'operator') {
      if (!m.of) return `operator ${m.id} names no participant in of`;
      const sorted = [...m.of].sort();
      if (sorted.some((x, j) => x !== m.of?.[j] || (j > 0 && x === sorted[j - 1]))) return 'of is not a sorted set';
      for (const x of m.of) {
        if (!p.members.some((q) => q.id === x && q.role === 'participant')) return `of names ${x}, not a participant`;
      }
    } else if (m.of) return 'of is for operator members only';
  }
  if (!p.members.some((m) => m.id === p.creator && m.role === 'participant'))
    return 'creator is not a participant member';
  if (p.wraps.length !== p.members.length || p.wraps.some((w, i) => w.id !== p.members[i]?.id)) {
    return 'wraps are not one per member, in member order';
  }
  if (wrapsHash(p.wraps) !== p.wraps_hash) return 'wraps_hash does not match the wraps';
  const reasons = p.reasons;
  if (reasons.some((r, i) => i > 0 && r <= (reasons[i - 1] as string))) return 'reasons are not a sorted set';
  for (const r of reasons) {
    if ((RESERVED_PACKAGE_REASONS as readonly string[]).includes(r)) return `reason ${r} is reserved`;
    if (!(PACKAGE_REASONS as readonly string[]).includes(r)) return `unknown reason ${r}`;
  }
  if (p.scope === 'envelope') {
    if (p.envelope === undefined) return 'an envelope-scope package names its envelope';
    if (p.seq !== 0 || p.prior !== null) return 'an envelope-scope package has seq 0 and no prior';
    if (reasons.length !== 1 || reasons[0] !== 'envelope') return 'an envelope-scope package has reasons ["envelope"]';
  } else {
    if (p.envelope !== undefined) return 'a thread-scope package names no envelope';
    if (p.seq === 0) {
      if (p.prior !== null) return 'a genesis package has no prior';
      if (reasons.length !== 1 || reasons[0] !== 'genesis') return 'a genesis package has reasons ["genesis"]';
    } else {
      if (p.prior === null) return 'a rotation names its prior';
      if (reasons.some((r) => r === 'genesis' || r === 'envelope')) return 'a rotation has rotation reasons only';
    }
  }
  return null;
}

export function verifyKeyPackageSignature(pkg: KeyPackage, creatorIdentityKey: Uint8Array): boolean {
  try {
    return ed25519Verify(fromB64u(pkg.sig), packageSigningInput(pkg), creatorIdentityKey);
  } catch {
    return false;
  }
}

/**
 * Unwrap the root as member `memberId` with its X25519 private key, and check the key commitment. `hpke_failed` if
 * the wrap does not open, `kc_mismatch` if the root is not the one `kc` commits to (a creator that wrapped different
 * roots to different members).
 */
export function openKeyPackage(pkg: KeyPackage, memberId: string, encryptionPrivateKey: Uint8Array): Uint8Array {
  const member = pkg.members.find((m) => m.id === memberId);
  const wrap = pkg.wraps.find((w) => w.id === memberId);
  if (!member || !wrap) throw new Error(`not a member of package ${packageDigest(pkg).slice(0, 12)}`);
  const root = hpkeOpen(
    encryptionPrivateKey,
    fromB64u(wrap.enc),
    utf8(WRAP_INFO),
    wrapAad(pkg, pkg.kc, member),
    fromB64u(wrap.ct),
  );
  if (keyCommitment(root) !== pkg.kc) {
    throw new ProtocolError('kc_mismatch', 'the unwrapped root does not match the key commitment');
  }
  return root;
}
