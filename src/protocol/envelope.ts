// The envelope (spec §W8): one signed object for messages, task steps, ratings and tips. The body is always sealed
// under the key package that `epoch` names, and the sender signs H, the envelope with its body replaced by a hash and
// without its inline key package, so signed bytes never hold ciphertext. `fields` are not sealed: the platform and the
// envelope's audience can read them.

import { z } from 'zod';
import { fromB64u, toB64u, utf8 } from './bytes.ts';
import { canonicalize } from './canonical.ts';
import { ed25519Sign, ed25519Verify, isAddress, sha256Hex } from './crypto.ts';
import {
  base64url,
  DigestHex,
  EnvelopeId,
  IdentityId,
  MicroAmount,
  QuoteId,
  Seconds,
  TaskId,
  ThreadId,
  taskThread,
  text,
} from './ids.ts';
import { KeyPackage } from './keys.ts';
import { type Body, MAX_BODY_CT, openBody, sealBody } from './seal.ts';

export const ENVELOPE_V2_DOMAIN = 'ainet/envelope/v2\n';

const Revision = z.int().min(1);
/** A wallet that an offer names for one job: lower case, as everything signed is. */
const Wallet = z.string().refine(isAddress);
const TaskTerms = {
  amount: MicroAmount.optional(),
  deliver_within: Seconds.optional(),
  review_window: Seconds.optional(),
};

/** The fields of each kind (§W8.1, §W16.2); any other member is refused. */
export const KIND_FIELDS = {
  message: z.object({}).strict(),
  offer: z
    .object({ amount: MicroAmount, listing_rev: Revision, signer: Wallet.optional(), pay_to: Wallet.optional(), backup_signer: Wallet.optional() })
    .strict(),
  award: z.object({ worker: IdentityId, offer: EnvelopeId, listing_rev: Revision, ...TaskTerms }).strict(),
  amend: z.object(TaskTerms).strict(),
  accept: z.object({ rev: Revision, quote: QuoteId, amend: EnvelopeId.optional() }).strict(),
  deliver: z.object({ quote: QuoteId }).strict(),
  confirm: z.object({ payment: QuoteId.optional() }).strict(),
  rate: z.object({ ratee: IdentityId, score: z.int().min(1).max(5), comment: text(280, 1).optional() }).strict(),
  tip: z
    .object({
      amount: MicroAmount,
      note_shareable: z.boolean(),
      has_note: z.boolean().optional(),
    })
    .strict(),
} as const;
export type EnvelopeKind = keyof typeof KIND_FIELDS;
export const ENVELOPE_KINDS = Object.keys(KIND_FIELDS) as EnvelopeKind[];
/** Kinds that only exist on a task's thread. */
export const TASK_KINDS: readonly EnvelopeKind[] = ['offer', 'award', 'amend', 'accept', 'deliver', 'confirm', 'rate'];

const SealedBody = z
  .object({
    n: base64url('base64url 24-byte nonce', { length: 24 }),
    ct: base64url('base64url ciphertext, not too large', { max: MAX_BODY_CT }),
  })
  .strict();

const shape = {
  v: z.literal(2),
  id: EnvelopeId,
  thread: ThreadId,
  task: TaskId.optional(),
  from: IdentityId,
  to: z
    .array(IdentityId)
    .min(1)
    .max(16)
    .refine((to) => new Set(to).size === to.length, 'an id appears in to more than once'),
  kind: z.enum(ENVELOPE_KINDS as [EnvelopeKind, ...EnvelopeKind[]]),
  created: Seconds,
  fields: z.record(z.string(), z.json()),
  epoch: DigestHex,
  keys: KeyPackage.optional(),
  body: SealedBody,
};

const WRONG_THREAD = 'thread_task_mismatch';

function refine(env: { kind: EnvelopeKind; fields: unknown; task?: string; thread: string }, ctx: z.RefinementCtx) {
  if (!KIND_FIELDS[env.kind].safeParse(env.fields).success) {
    ctx.addIssue({ code: 'custom', path: ['fields'], message: `fields do not match kind ${env.kind}` });
  }
  if (TASK_KINDS.includes(env.kind) && !env.task) {
    ctx.addIssue({ code: 'custom', path: ['task'], message: `kind ${env.kind} requires task` });
  }
  if (env.task && env.thread !== taskThread(env.task)) {
    ctx.addIssue({ code: 'custom', path: ['thread'], message: WRONG_THREAD });
  }
}

/** An envelope before it is signed. Closed: version 1, unknown members and the reserved ones are refused. */
export const UnsignedEnvelope = z.object(shape).strict().superRefine(refine);
export type UnsignedEnvelope = z.infer<typeof UnsignedEnvelope>;

export const Envelope = z
  .object({ ...shape, sig: base64url('base64url Ed25519 signature', { length: 64 }) })
  .strict()
  .superRefine(refine);
export type Envelope = z.infer<typeof Envelope>;

/** Why an envelope is not well-formed on its own (§W8.2), or null. Its signature and its epoch are checked apart. */
export function envelopeIssue(
  input: unknown,
): { code: 'invalid_body' | 'thread_task_mismatch'; detail: string } | null {
  const r = Envelope.safeParse(input);
  if (r.success) return null;
  const other = r.error.issues.find((i) => i.message !== WRONG_THREAD);
  return other
    ? { code: 'invalid_body', detail: `${other.path.join('.') || '(envelope)'}: ${other.message}` }
    : { code: 'thread_task_mismatch', detail: "the envelope names a task and is not on that task's thread" };
}

/**
 * Why an envelope may not be sent on a thread whose epoch has these participants, or null (§6.1): it is addressed to
 * every participant but its sender, and a tip goes only where there are exactly two.
 */
export function addressingIssue(
  env: { from: string; to: string[]; kind: EnvelopeKind },
  participants: string[],
): 'recipient_not_participant' | 'tip_one_recipient' | null {
  if (env.kind === 'tip' && (env.to.length !== 1 || participants.length !== 2)) return 'tip_one_recipient';
  const named = new Set([env.from, ...env.to]);
  const exact = named.size === participants.length && participants.every((p) => named.has(p));
  return exact ? null : 'recipient_not_participant';
}

/** H (§W8.4): the envelope without `sig` and `keys` (which `epoch` binds), its body replaced by `body_hash`. */
export function envelopeHeader(env: Record<string, unknown>): Record<string, unknown> {
  const { sig: _sig, keys: _keys, body, ...rest } = env;
  return { ...rest, body_hash: sha256Hex(canonicalize(body)) };
}

export function envelopeSigningInput(env: UnsignedEnvelope | Envelope): Uint8Array {
  return utf8(ENVELOPE_V2_DOMAIN + canonicalize(envelopeHeader(env)));
}

export function signEnvelope(env: UnsignedEnvelope, privateKey: Uint8Array): Envelope {
  return { ...env, sig: toB64u(ed25519Sign(envelopeSigningInput(env), privateKey)) };
}

export function verifyEnvelope(env: Envelope, publicKey: Uint8Array): boolean {
  try {
    return ed25519Verify(fromB64u(env.sig), envelopeSigningInput(env), publicKey);
  } catch {
    return false;
  }
}

export interface SealInput {
  id: string;
  thread: string;
  task?: string;
  from: string;
  to: string[];
  kind: EnvelopeKind;
  created: number;
  fields: Record<string, unknown>;
  /** Digest of the package whose root seals the body. */
  epoch: string;
  /** The package, when this envelope carries it inline. */
  keys?: KeyPackage;
  body: Body;
}

/**
 * Seal the body under `root` (the root of the package `epoch` names) and sign. Synchronous. `nonce` is a test-vector
 * hook; production callers leave it out. The structure is the caller's to check (`envelopeIssue`).
 */
export function sealEnvelope(input: SealInput, root: Uint8Array, privateKey: Uint8Array, nonce?: Uint8Array): Envelope {
  const meta = {
    v: 2 as const,
    id: input.id,
    thread: input.thread,
    ...(input.task !== undefined ? { task: input.task } : {}),
    from: input.from,
    to: input.to,
    kind: input.kind,
    created: input.created,
    fields: input.fields as UnsignedEnvelope['fields'],
    epoch: input.epoch,
  };
  const body = sealBody(input.body, root, meta, nonce);
  return signEnvelope({ ...meta, ...(input.keys ? { keys: input.keys } : {}), body }, privateKey);
}

/** Open an envelope's body with the root of the package its `epoch` names; `decrypt_failed` if it does not open. */
export function openEnvelope(env: UnsignedEnvelope | Envelope, root: Uint8Array): Body {
  return openBody(env.body, root, env);
}
