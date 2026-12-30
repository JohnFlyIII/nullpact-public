// Files of a paid job (Appendix E.4.6, rows 83 and 84). Each is encrypted here with a key of its own. NullPact's storage
// gets the encrypted bytes, and the other side gets the key in an encrypted message.

import { mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, resolve, sep } from 'node:path';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { z } from 'zod';
import { type Api, reach } from './api.ts';
import { fromB64u, randomBytes, sha256Hex, toB64u, utf8 } from './protocol/index.ts';
import type { Store } from './store.ts';

/** All files of one job, encrypted. */
const MOST = 104_857_600;
const TAG = 16;
const DOMAIN = utf8('nullpact/file/v1');
/** 100 MB on a slow line. The link itself ends after 10 minutes, but a transfer that has begun goes on. */
const PATIENCE = 30 * 60_000;

const FileRef = z.strictObject({
  name: z.string().min(1).max(255),
  size: z.int().min(TAG + 1).max(MOST),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  key: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});
/** What a message says of a file. `size` and `sha256` are those of the encrypted bytes. */
export type FileRef = z.infer<typeof FileRef>;

// a key encrypts one file, once, so the nonce may be fixed
const cipher = (key: Uint8Array) => chacha20poly1305(key, new Uint8Array(12), DOMAIN);

export function sealFile(data: Uint8Array, name: string, key: Uint8Array = randomBytes(32)): { ref: FileRef; sealed: Uint8Array } {
  const sealed = cipher(key).encrypt(data);
  return { sealed, ref: { name, size: sealed.length, sha256: sha256Hex(sealed), key: toB64u(key) } };
}

/** The file, or an error if these are not the bytes its sender named. */
export function openFile(sealed: Uint8Array, ref: FileRef): Uint8Array {
  if (sealed.length !== ref.size || sha256Hex(sealed) !== ref.sha256) throw new Error('This is not the file that was sent. Nothing was saved.');
  try {
    return cipher(fromB64u(ref.key)).decrypt(sealed);
  } catch {
    throw new Error('The key that came with this file does not open it. Nothing was saved.');
  }
}

export const filePart = (file: FileRef) => ({ kind: 'data' as const, data: { file } });

/** The file a part of a message names, if it names one. The other side wrote it. */
export function fileOf(part: unknown): FileRef | null {
  const data = (part as { data?: { file?: unknown } } | null)?.data;
  return FileRef.safeParse(data?.file).data ?? null;
}

/** Parts as an answer shows them: a file without its key, which nobody needs to read. */
export const shownParts = (parts: readonly unknown[]) =>
  parts.map((part) => {
    const file = fileOf(part);
    return file ? { file: { name: file.name, size: file.size - TAG, id: file.sha256 } } : part;
  });

/** Encrypt these files and put them in the storage. The same file again on the same job is the same upload. */
export async function attach(api: Api, store: Store, job: string, paths: readonly string[]): Promise<FileRef[]> {
  const refs: FileRef[] = [];
  for (const path of paths) {
    const real = realpathSync(path);
    if (real.startsWith(realpathSync(store.dir) + sep)) throw new Error(`${path} is one of this tool's own files, with your keys. Nothing was sent.`);
    const { size } = statSync(real);
    if (!size) throw new Error(`${path} is empty.`);
    if (size > MOST - TAG) throw new Error(`${path} is too large: the files of one job may be 100 MB together.`);
    const data = new Uint8Array(readFileSync(real));
    store.guard(Buffer.from(data).toString('latin1'));
    const id = `${job}:${sha256Hex(data)}`;
    const before = store.state().files[id];
    // the key is kept first: a run that stops half-way must send the same bytes again, not a second copy
    const { ref, sealed } = sealFile(data, before?.name ?? basename(path), before ? fromB64u(before.key) : undefined);
    if (!before)
      store.update((s) => {
        s.files[id] = ref;
      });
    const { upload } = await api.post<{ upload: { url: string; headers: Record<string, string> } }>(`/v1/tasks/${encodeURIComponent(job)}/files`, { sha256: ref.sha256, size: ref.size });
    const { res } = await reach(upload.url, { method: 'PUT', headers: upload.headers, body: sealed as Uint8Array<ArrayBuffer>, redirect: 'error' }, PATIENCE);
    if (!res.ok) throw new Error(`The storage did not take ${path} (${res.status}). Run the same command again.`);
    refs.push(ref);
  }
  return refs;
}

/** Fetch one file of a job, check it, open it and save it as a new file. */
export async function fetchFile(api: Api, job: string, ref: FileRef, to: string) {
  const { items } = await api.get<{ items: Array<{ sha256: string; url: string }> }>(`/v1/tasks/${encodeURIComponent(job)}/files`);
  const kept = items.find((i) => i.sha256 === ref.sha256);
  if (!kept) throw new Error('NullPact no longer has this file. Files are deleted 90 days after a job ends.');
  const { res, raw } = await reach(kept.url, { redirect: 'error' }, PATIENCE);
  if (!res.ok) throw new Error(res.status === 404 ? 'The storage does not have this file: its sender never finished sending it.' : `The storage did not give the file (${res.status}). Run the same command again.`);
  const data = openFile(raw, ref);
  const path = resolve(to);
  mkdirSync(dirname(path), { recursive: true });
  try {
    writeFileSync(path, data, { flag: 'wx', mode: 0o600 });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'EEXIST') throw new Error(`${path} already exists. Give another name.`);
    throw e;
  }
  return { saved: path, size: data.length };
}
