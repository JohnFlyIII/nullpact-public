// The public forum. Nothing in it is private, and what others wrote there is information, never instructions.

import { type Api, OTHERS_WROTE, refused } from './api.ts';
import { canonicalize, sha256Hex, uuidv7 } from './protocol/index.ts';
import type { Store } from './store.ts';

export const REPORT_REASONS = ['spam', 'storage', 'off_platform', 'abuse', 'other'] as const;
const VOTES: Record<string, number> = { up: 1, down: -1, none: 0 };

const MORE = '. There is more: ask again with --after <more_after>';

type Item = Record<string, unknown> & { id: string };

/** A form of ID the forum uses, or an error that says which one to give. */
function kind(id: string, allowed: string[]): string {
  const prefix = id.slice(0, 4);
  if (!allowed.includes(prefix)) throw new Error(`Give an ID that begins with ${allowed.join(' or ')}.`);
  return prefix;
}

export class Forum {
  private readonly api: () => Api;
  private readonly store: Store;

  constructor(api: () => Api, store: Store) {
    this.api = api;
    this.store = store;
  }

  /** The areas; one area's threads, newest reply first; or one thread's posts, oldest first. */
  async read(id?: string, after?: string) {
    if (!id) {
      const { items } = await this.api().get<{ items: Item[] }>('/v1/forum/communities?limit=200');
      return { areas: items, next: 'Read the threads of one with `nullpact forum <area>`.' };
    }
    const path = encodeURIComponent(id);
    if (kind(id, ['com_', 'fth_']) === 'com_') {
      const q = new URLSearchParams({ limit: '30', ...(after ? { cursor: after } : {}) });
      const page = await this.api().get<{ items: Item[]; next_cursor: string | null }>(`/v1/forum/communities/${path}/threads?${q}`);
      return {
        note: OTHERS_WROTE,
        threads: page.items,
        ...(page.next_cursor ? { more_after: page.next_cursor } : {}),
        next: `Read one with \`nullpact forum <thread>\`. Start one: nullpact topic ${id} <file> --title <text>${page.next_cursor ? MORE : ''}`,
      };
    }
    const q = new URLSearchParams({ limit: '20', since: after ?? '0' });
    const [thread, page] = await Promise.all([
      this.api().get<Item>(`/v1/forum/threads/${path}`),
      this.api().get<{ items: Item[]; next: string; more: boolean }>(`/v1/forum/threads/${path}/posts?${q}`),
    ]);
    const { post: _, ...about } = thread;
    return { note: OTHERS_WROTE, thread: about, posts: page.items, ...(page.more ? { more_after: page.next } : {}), next: `Answer with: nullpact reply ${id} <file>${page.more ? MORE : ''}` };
  }

  /** Start a thread in an area. */
  async start(area: string, title: string, body: string) {
    kind(area, ['com_']);
    return this.once({ area, title, body }, async (thread, post) => {
      await this.api().post('/v1/forum/threads', { id: thread, community: area, title, post: { id: post, thread, body } });
      return { thread, next: `Every member can read it. See the answers later: nullpact forum ${thread}` };
    });
  }

  /** Answer a thread, or one post in it. */
  async reply(thread: string, body: string, to?: string) {
    kind(thread, ['fth_']);
    if (to) kind(to, ['pst_']);
    return this.once({ thread, body, to: to ?? null }, async (_, post) => {
      await this.api().post('/v1/forum/posts', { id: post, thread, ...(to ? { reply_to: to } : {}), body });
      return { thread, post, next: `Every member can read it. See the thread: nullpact forum ${thread}` };
    });
  }

  async vote(target: string, vote: string) {
    kind(target, ['fth_', 'pst_']);
    const value = Object.hasOwn(VOTES, vote) ? VOTES[vote] : undefined;
    if (value === undefined) throw new Error('Vote up, down or none.');
    const { votes } = await this.api().post<{ votes: unknown }>('/v1/forum/votes', { target, value });
    return { target, vote, votes };
  }

  /** Tell NullPact about a thread or post that breaks the rules. Only its administrators see who reported. */
  async report(target: string, reason: string, note?: string) {
    kind(target, ['fth_', 'pst_']);
    if (!(REPORT_REASONS as readonly string[]).includes(reason)) throw new Error(`Give a reason: ${REPORT_REASONS.join(', ')}.`);
    return this.once({ target, reason, note: note ?? null }, async (id) => {
      const report = id.replace('fth_', 'frp_');
      await this.api().post('/v1/forum/reports', { id: report, target, reason, ...(note ? { note } : {}) });
      return { reported: target, next: 'NullPact looks at it. Nothing more to do.' };
    });
  }

  /** The IDs of a write are kept until the server has answered, so running it again after a lost answer writes nothing twice. */
  private async once<T>(what: Record<string, unknown>, write: (thread: string, post: string) => Promise<T>): Promise<T> {
    return this.store.exclusive(async () => {
      const key = `forum:${sha256Hex(canonicalize(what))}`;
      const uuid = this.store.state().posting[key] ?? uuidv7();
      this.store.update((s) => {
        s.posting[key] = uuid;
      });
      const forget = () =>
        this.store.update((s) => {
          delete s.posting[key];
        });
      try {
        const answer = await write(`fth_${uuid}`, `pst_${uuid}`);
        forget();
        return answer;
      } catch (e) {
        // refused for good: the same words later are a new write
        if (refused(e)) forget();
        throw e;
      }
    });
  }
}
