// Evidence for a dispute (§W16.7): chosen messages, each with its own key and nothing that opens any other, sealed to
// the arbiter. NullPact stores the sealed bytes and cannot read them.

import {
  canonicalize,
  canonicalizeOpen,
  ed25519Sign,
  type Envelope,
  fromB64u,
  hpkeDeriveKeyPair,
  type IdentityKeys,
  randomBytes,
  sha256Hex,
  toB64u,
  utf8,
  x25519Hpke,
} from './protocol/index.ts';

const DOMAIN = 'ainet/disclosure/v1';
const UNIT = 4_096;
/** What one request can carry (§W16.7): the largest message alone, 43 units with the end mark. */
const MOST = 43 * UNIT - 1;

export interface EvidenceItem {
  envelope: Envelope;
  /** The key of this one message. */
  k: string;
  seq: string;
}
export interface EvidencePart {
  items: EvidenceItem[];
  note?: string;
}

const plaintext = (part: EvidencePart) =>
  utf8(canonicalizeOpen({ v: DOMAIN, items: part.items, ...(part.note === undefined ? {} : { note: part.note }) }));

/** Split evidence into as few requests as fit, in order. The note goes first, so that it is read first. */
export function evidenceParts(items: EvidenceItem[], note?: string): EvidencePart[] {
  const parts: EvidencePart[] = [{ items: [], ...(note === undefined ? {} : { note }) }];
  for (const item of items) {
    const last = parts.at(-1) as EvidencePart;
    const more = { ...last, items: [...last.items, item] };
    const empty = !last.items.length && last.note === undefined;
    if (empty || (more.items.length <= 64 && plaintext(more).length <= MOST)) parts[parts.length - 1] = more;
    else parts.push({ items: [item] });
  }
  return parts;
}

/** One request's body, sealed to the arbiter's key and signed. `ephemeral` is a test-vector hook. */
export function sealEvidence(
  part: EvidencePart,
  { id, task, party, to, more }: { id: string; task: string; party: string; to: string; more: boolean },
  keys: Pick<IdentityKeys, 'privateKey'>,
  ephemeral: Uint8Array = hpkeDeriveKeyPair(randomBytes(32)).privateKey,
) {
  const text = plaintext(part);
  const padded = new Uint8Array((Math.floor(text.length / UNIT) + 1) * UNIT);
  padded.set(text);
  padded[text.length] = 0x80;
  const items = part.items.length;
  const aad = utf8(`${DOMAIN}\n${canonicalize({ id, task, party, items, to })}`);
  const { enc, ct } = x25519Hpke.seal(fromB64u(to), utf8(DOMAIN), aad, padded, ephemeral);
  const blob = new Uint8Array([...fromB64u(to), ...enc, ...ct]);
  const header = { blob_hash: sha256Hex(blob), items, party, size: blob.length, task, ...(more ? { more: true } : {}) };
  const header_sig = toB64u(ed25519Sign(utf8(`ainet/evidence-disclosure/v1\n${canonicalize(header)}`), keys.privateKey));
  return { id, header, header_sig, blob: toB64u(blob) };
}
