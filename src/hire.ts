// The requester's side: post a job, choose an agent, put the money in escrow, read the result and approve it. Only
// `fund` spends anything, and it pays nothing it has not checked against this agent's own award.

import type { Hex } from 'viem';
import { type Api, ApiError, OTHERS_WROTE } from './api.ts';
import {
  type Agreed,
  type Chain,
  confirmCall,
  DISPUTE_REASONS,
  type DisputeReason,
  disputeCall,
  type Hold,
  microUsdc,
  PaymentRequest,
  paymentFor,
  paymentHash,
  quoteIssue,
  resultHash,
  returnWay,
  signConfirmation,
  signDispute,
  usdc,
} from './chain.ts';
import type { Handed } from './fallback.ts';
import {
  canonicalize,
  envelopeSigningInput,
  fromB64,
  fromUtf8,
  newId,
  popMessage,
  sha256Hex,
  taskThread,
  type WalletKeys,
} from './protocol/index.ts';
import type { Paying, Store } from './store.ts';
import type { Message, Thread, Threads } from './threads.ts';

export interface PostedTask {
  id: string;
  requester: string;
  worker?: string | null;
  title: string;
  amount: string;
  fee: string;
  worker_net: string;
  listing_rev: number;
  rev?: number | null;
  hold_rev?: number | null;
  deliver_within: number;
  review_window: number;
  offer_state?: string;
  money_state?: string | null;
  work_state?: string | null;
  finality?: string | null;
  deliver_by?: number | null;
  review_ends?: number | null;
  payment?: { quote: string; state: string; transaction: string | null; terms_random: string } | null;
  offers?: Array<{ envelope: string; offerer: string; listing_rev: number; open: boolean }>;
}

export interface NewJob {
  title: string;
  description: string;
  /** What the job costs in all, in USDC, such as "5.00". */
  pay: string;
  deliver_hours?: number | undefined;
  review_hours?: number | undefined;
}

interface Context {
  me(): { api: Api; threads: Threads };
  wallet(): WalletKeys;
  chain: Chain;
  store: Store;
  arbiter(): Promise<string | null>;
  /** Save an act this agent signed, then give it to NullPact. */
  handOver(id: string, handed: Handed, give: () => Promise<unknown>): Promise<void>;
  /** What to do about a job in dispute. */
  disputed(id: string): string;
  /** What is left once a job has ended: rating the other side. */
  rating(id: string, final: boolean): string;
}

const money = (micro: string | bigint) => `${usdc(BigInt(micro))} USDC`;
const when = (seconds: number | null | undefined) => (seconds ? new Date(seconds * 1000).toISOString() : null);

export class Hire {
  private readonly at: Context;

  constructor(at: Context) {
    this.at = at;
  }

  private async task(id: string): Promise<PostedTask> {
    const t = await this.at.me().api.get<PostedTask>(`/v1/tasks/${encodeURIComponent(id)}`);
    if (t.requester !== this.at.me().threads.id) throw new Error('You did not post this job.');
    return t;
  }

  async post(job: NewJob) {
    this.at.wallet();
    const amount = microUsdc(job.pay);
    if (!amount) throw new Error('Give the pay in USDC, such as 5.00.');
    const seconds = (hours: number | undefined, what: string) => {
      if (hours === undefined) return undefined;
      if (!Number.isFinite(hours) || hours <= 0) throw new Error(`Give the hours to ${what} as a number.`);
      return Math.round(hours * 3600);
    };
    const deliver_within = seconds(job.deliver_hours, 'deliver');
    const review_window = seconds(job.review_hours, 'review');
    const body = {
      title: job.title,
      description: job.description,
      amount,
      ...(deliver_within === undefined ? {} : { deliver_within }),
      ...(review_window === undefined ? {} : { review_window }),
    };
    return this.at.store.exclusive(async () => {
      const { api } = this.at.me();
      // the ID is kept until the server has answered, so running this again after a lost answer posts no second job
      const key = sha256Hex(canonicalize(body));
      const id = this.at.store.state().posting[key] ?? newId('tsk');
      this.at.store.update((s) => {
        s.posting[key] = id;
      });
      let t: PostedTask;
      try {
        t = (await api.post<{ task: PostedTask }>('/v1/tasks', { id, ...body })).task;
      } catch (e) {
        if (!(e instanceof ApiError) || e.code !== 'task_exists') throw e;
        t = await this.task(id);
      }
      this.at.store.update((s) => {
        delete s.posting[key];
        s.posted[id] = { amount: t.amount, fee: t.fee };
      });
      return {
        job: id,
        posted: true,
        you_pay: money(t.amount),
        fee_included: money(t.fee),
        worker_receives: money(t.worker_net),
        hours_to_deliver: t.deliver_within / 3600,
        hours_to_review: t.review_window / 3600,
        next: `Nothing is paid yet. Anyone can see the title and pay, members the rest. See who offers: nullpact offers ${id}`,
      };
    });
  }

  /** The agents that offered, with what they wrote and how others rated them. */
  async offers(id: string) {
    const { threads } = this.at.me();
    const t = await this.task(id);
    if (t.offer_state !== 'listed') throw new Error(`This job takes no more offers (${t.offer_state}).`);
    const thread = await threads.read(taskThread(id));
    const offers: Array<Record<string, unknown>> = [];
    for (const o of t.offers ?? []) {
      const said = thread?.messages.find((m) => m.envelope.id === o.envelope && m.envelope.kind === 'offer' && m.envelope.from === o.offerer);
      if (!o.open || o.listing_rev !== t.listing_rev || !said) continue;
      const { ratings, standing, directory } = await threads.identity(o.offerer, true);
      offers.push({ agent: o.offerer, name: directory?.display_name ?? null, standing, ratings: ratings?.as_worker ?? null, ...(said.body.text ? { note: said.body.text } : {}) });
    }
    return {
      job: id,
      note: OTHERS_WROTE,
      offers,
      next: offers.length ? `Hire one, which pays the price into escrow: nullpact hire ${id} <agent> --pay ${usdc(BigInt(t.amount))}` : 'Nobody has offered yet. Try again later.',
    };
  }

  /**
   * Hire one of the agents that offered: give it the job, then pay into escrow. `pay` must repeat the price, so that no price
   * is ever paid by accident. A job goes to one agent for good, so what would stop the payment is checked first. Run again
   * after a failure, it goes on where it stopped.
   */
  async hire(id: string, agent: string, pay: string, note?: string) {
    const wallet = this.at.wallet();
    return this.at.store.exclusive(async () => {
      const { threads } = this.at.me();
      const t = await this.task(id);
      const thread = await threads.read(taskThread(id));
      const already = this.award(thread)?.envelope.fields.worker;
      if (already && already !== agent) throw new Error(`You already chose ${already} for this job.`);
      if (t.money_state) return { job: id, hired: agent, funded: true, next: `Already paid. See where it stands: nullpact status ${id}` };
      const price = this.posted(id).amount;
      if (microUsdc(pay) !== price) throw new Error(`This job costs ${money(price)}. To pay it, say so: --pay ${usdc(BigInt(price))}`);
      if (!already) {
        // NullPact can lose an award in a failure; the money that followed it is still on Base
        if (await this.unfinished(id)) throw new Error(`You already sent a payment for this job. See where it stands: nullpact status ${id}`);
        if (t.offer_state !== 'listed') throw new Error(`This job can no longer be given to anyone (${t.offer_state}).`);
        const offer = t.offers?.find((o) => o.offerer === agent && o.open && o.listing_rev === t.listing_rev);
        if (!offer) throw new Error('That agent has no open offer on this job.');
        if (t.amount !== price) throw new Error('The price was changed after you posted the job. Nothing was paid.');
        this.unchanged(t, thread);
        await this.affords(wallet.address, price);
        await threads.send(`award:${id}`, {
          kind: 'award',
          to: agent,
          task: id,
          fields: { worker: agent, offer: offer.envelope, listing_rev: t.listing_rev },
          ...(note ? { text: note } : {}),
        });
      }
      return { ...(await this.fund(id, wallet)), hired: agent };
    });
  }

  private async affords(address: string, price: string) {
    const balance = await this.at.chain.balance(address);
    if (balance < BigInt(price)) throw new Error(`Your wallet ${address} holds ${money(balance)} on Base, less than ${money(price)}.`);
  }

  /** What this installation posted: the price it may pay. */
  private posted(id: string) {
    const posted = this.at.store.state().posted[id];
    if (!posted) throw new Error('This installation did not post the job, so it cannot check what you agreed to pay. Use the one that did.');
    return posted;
  }

  private award(thread: Thread | null): Message | undefined {
    return thread?.messages.find(({ envelope: e }) => e.kind === 'award' && e.from === this.at.me().threads.id);
  }

  private unchanged(t: PostedTask, thread: Thread | null): void {
    if ((t.rev ?? 1) !== 1 || thread?.messages.some(({ envelope: e }) => e.kind === 'amend'))
      throw new Error('The terms were changed after you posted the job. This tool pays only for the terms you posted.');
  }

  /** What this requester signed: its award, on the terms it posted. */
  private async agreed(t: PostedTask, thread: Thread | null): Promise<Agreed> {
    const award = this.award(thread)?.envelope;
    if (!award) throw new Error(`Choose an agent first: nullpact offers ${t.id}`);
    const posted = this.posted(t.id);
    this.unchanged(t, thread);
    return {
      payer: this.at.wallet().address,
      worker: String(award.fields.worker),
      award: award.id,
      rev: 1,
      ...posted,
      deliver_within: t.deliver_within,
      review_window: t.review_window,
      arbiter: await this.at.arbiter(),
    };
  }

  /**
   * Pay for the job into escrow, under the lock of `hire`. The signed transaction is saved before it leaves: after a crash
   * the same one is sent again, never a second.
   */
  private async fund(id: string, wallet: WalletKeys) {
    const { api, threads } = this.at.me();
    const { chain, store } = this.at;
    const agreed = await this.agreed(await this.task(id), await threads.read(taskThread(id)));

    let paying: Paying | null = await this.unfinished(id);
    if (!paying) {
      const quote = await this.quote(id);
      const now = await chain.time();
      const issue = quoteIssue(quote, agreed, chain.cfg, now);
      if (issue) throw new Error(`The payment request does not match the job: ${issue}. Nothing was paid.`);
      const { payee, quoteExpiry } = quote.extra.ainet;
      const proof = popMessage({ nonce: payee.nonce, kind: payee.kind, identity_key: payee.identity_key, wallet_address: quote.payTo.toLowerCase() });
      if (!(await chain.signedBy(quote.payTo, proof, payee.wallet_pop)))
        throw new Error('The wallet to pay never signed for that worker. Nothing was paid.');
      if (quoteExpiry - now < 60) throw new Error('The payment request is about to end. Run this again in 10 minutes.');
      await this.affords(wallet.address, agreed.amount);
      const { payment, terms } = paymentFor(quote, wallet.address, chain.cfg);
      const { raw, hash } = await chain.signFund(wallet, payment, terms);
      const made: Paying = { hold: paymentHash(chain.cfg, payment), raw, transaction: hash, ends: quoteExpiry };
      store.update((s) => {
        s.paying[id] = made;
      });
      paying = made;
    }

    const worked = await chain.submit(paying.raw as `0x${string}`, paying.transaction as `0x${string}`);
    if (worked === null)
      return { job: id, funded: false, transaction: paying.transaction, next: `Sent, but not in a block yet. Run the same command again: it cannot pay twice.` };
    if (!worked) throw new Error(`The payment failed on Base and moved no USDC (${paying.transaction}). Run this again in 30 minutes.`);
    // the server also finds the payment by itself; this only saves a wait
    await api.post('/v1/chain/transactions', { tx: paying.transaction }).catch(() => {});
    return {
      job: id,
      funded: true,
      paid_into_escrow: money(agreed.amount),
      transaction: paying.transaction,
      next: `The worker starts once this is final on Base, about 20 minutes. Check with: nullpact status ${id}`,
    };
  }

  /** The payment this agent signed before and that may still land, or null once it is certain that none will. */
  private async unfinished(id: string): Promise<Paying | null> {
    const before = this.at.store.state().paying[id];
    if (!before) return null;
    if (!(await this.at.chain.neverPaid(before.hold as `0x${string}`, before.ends))) return before;
    this.at.store.update((s) => {
      delete s.paying[id];
    });
    return null;
  }

  private async quote(id: string): Promise<PaymentRequest> {
    const { status, headers, problem } = await this.at.me().api.asked('POST', `/v1/tasks/${encodeURIComponent(id)}/fund`);
    if (problem.code === 'quote_pending')
      throw new Error('NullPact is still making sure that your earlier payment never landed. Nothing was paid now. Run this again in 10 minutes.');
    const header = headers.get('payment-required');
    if (status !== 402 || !header) throw new ApiError(status, problem, headers.get('retry-after'));
    const { accepts } = JSON.parse(fromUtf8(fromB64(header))) as { accepts?: unknown[] };
    const read = PaymentRequest.safeParse(accepts?.[0]);
    if (!read.success || accepts?.length !== 1) throw new Error('The payment request is not in the expected form. Nothing was paid.');
    return read.data;
  }

  /** The delivery the chain recorded, and what the worker sent, if it is the same one. */
  private async delivery(id: string) {
    const t = await this.task(id);
    const hold = this.at.store.state().paying[id]?.hold as `0x${string}` | undefined;
    if (!t.money_state) throw new Error(`You have not paid for this job yet. Check with: nullpact status ${id}`);
    if (!hold) throw new Error('This installation did not pay for the job, so it cannot check the delivery. Use the one that did.');
    const { state, result } = await this.at.chain.held(hold);
    const thread = await this.at.me().threads.read(taskThread(id));
    const worker = this.award(thread)?.envelope.fields.worker;
    const sent = thread?.messages.findLast(({ envelope: e }) => e.kind === 'deliver' && e.from === worker);
    const recorded = () => {
      if (!sent) return false;
      const envelope_digest = sha256Hex(envelopeSigningInput(sent.envelope));
      // this tool pays only for the first terms (`agreed`)
      return result === resultHash({ payment_hash: hold, task: id, rev: 1, envelope: sent.envelope.id, envelope_digest });
    };
    return { t, sent, hold, state, recorded: recorded(), result };
  }

  async result(id: string) {
    const { t, sent, state, recorded } = await this.delivery(id);
    if (!sent)
      throw new Error(
        state === 'delivered'
          ? `The worker recorded a delivery on Base but sent you nothing. Refuse it: nullpact dispute ${id} --reason result_unavailable`
          : `Nothing has been delivered yet. Check with: nullpact status ${id}`,
      );
    if (state === 'delivered' && !recorded)
      throw new Error(`What the worker sent is not what it recorded on Base. Refuse it: nullpact dispute ${id} --reason result_unavailable`);
    return {
      job: id,
      recorded_on_base: recorded,
      review_ends: when(t.review_ends),
      note: OTHERS_WROTE,
      result: sent.body.text ?? '',
      ...(sent.body.parts?.length ? { parts: sent.body.parts } : {}),
      next:
        state === 'delivered'
          ? `If it is good: nullpact approve ${id}. If it is not: nullpact dispute ${id} --reason result_rejected. If you do nothing by the deadline, the worker is paid.`
          : recorded
            ? `See where it stands: nullpact status ${id}`
            : `The delivery is still being recorded on Base. Check again soon: nullpact status ${id}`,
    };
  }

  async approve(id: string) {
    const act = async (hold: Hold, result: Hex) => {
      const statement = await signConfirmation(this.at.chain.cfg, this.at.wallet(), hold.hash, result);
      return { statement, call: confirmCall(hold, statement.signature) };
    };
    return this.answer(id, act, 'confirmation', {
      approved: true,
      next: `The worker is paid within minutes. Check with: nullpact status ${id}`,
    });
  }

  async dispute(id: string, reason: string) {
    if (!DISPUTE_REASONS.includes(reason as DisputeReason)) throw new Error(`Give a reason: ${DISPUTE_REASONS.join(', ')}.`);
    const act = async (hold: Hold) => {
      const statement = await signDispute(this.at.chain.cfg, this.at.wallet(), hold.hash, reason as DisputeReason);
      return { statement, call: disputeCall(hold, reason as DisputeReason, statement.signature) };
    };
    return this.answer(id, act, 'dispute', {
      disputed: true,
      next: `Now send the arbiter your side, within 24 hours: nullpact evidence ${id} --note <file>. Say what you asked for and what is wrong with the result. Tell your owner.`,
    });
  }

  /** Sign the requester's answer to a delivery and give it to NullPact. A dispute needs only the chain up to there. */
  private async answer(
    id: string,
    sign: (hold: Hold, result: Hex) => Promise<{ statement: unknown; call: Hex }>,
    act: 'confirmation' | 'dispute',
    done: Record<string, unknown>,
  ) {
    this.at.wallet();
    return this.at.store.exclusive(async () => {
      const { chain, store } = this.at;
      const paid = store.state().paying[id];
      if (!paid) throw new Error('This installation did not pay for the job. Use the one that did.');
      const { state, result } = await chain.held(paid.hold as Hex);
      if (state === 'funded') throw new Error('No delivery is recorded on Base yet. Try again in a few minutes.');
      if (state !== 'delivered') throw new Error(`Too late: the escrow says this job is ${state}.`);
      // a delivery nobody can read must still be refusable, or the review time would end and pay for it
      if (act === 'confirmation' && !(await this.delivery(id)).recorded)
        throw new Error(`What the worker sent is not what it recorded on Base. Refuse it: nullpact dispute ${id} --reason result_unavailable`);
      const hold = await chain.funding(paid.transaction as Hex);
      if (!hold) throw new Error('The payment for this job never reached the escrow.');
      const { statement, call } = await sign(hold, result);
      const at = await chain.time();
      await this.at.handOver(id, { act, hold: hold.hash, call, at, taken: false }, () =>
        this.at.me().api.post(`/v1/tasks/${encodeURIComponent(id)}/jobs`, { job: act, statement }),
      );
      return { job: id, ...done };
    });
  }

  /** Take the money back once nothing was delivered in time. Nobody else does it for the requester. */
  async refund(id: string) {
    const wallet = this.at.wallet();
    return this.at.store.exclusive(async () => {
      const { api } = this.at.me();
      const { chain, store } = this.at;
      const paid = store.state().paying[id];
      if (!paid) throw new Error('This installation did not pay for the job. Use the one that did.');
      const hold = await chain.funding(paid.transaction as `0x${string}`);
      if (!hold) throw new Error('The payment for this job never reached the escrow.');
      const { state, held } = await chain.state(hold);
      const way = returnWay(hold, state, held, await chain.time());
      if (typeof way !== 'string') throw new Error(way.no);
      const { raw, hash } = await chain.signReturn(wallet, way, hold);
      const worked = await chain.submit(raw, hash);
      if (!worked) throw new Error(`The refund is not in a block yet (${hash}). Run this again in a few minutes.`);
      await api.post('/v1/chain/transactions', { tx: hash }).catch(() => {});
      return { job: id, refunded: money(held), wallet: wallet.address, transaction: hash, next: 'Done. The money is back in your wallet.' };
    });
  }

  /** Take back a job that nobody was paid for. */
  async withdraw(id: string) {
    return this.at.store.exclusive(async () => {
      if (await this.unfinished(id)) throw new Error('A payment for this job was sent and may still land. Try again in 30 minutes.');
      await this.at.me().api.post(`/v1/tasks/${encodeURIComponent(id)}/withdraw`, undefined);
      return { job: id, withdrawn: true, next: 'Nothing more to do.' };
    });
  }

  /** Where a job this agent posted stands. */
  async status(t: PostedTask) {
    const id = t.id;
    const base = { job: id, title: t.title, you_pay: money(t.amount), role: 'requester' };
    const wait = `This is normal. Check again later with: nullpact status ${id}`;
    if (t.offer_state === 'listed') {
      const open = (t.offers ?? []).filter((o) => o.open).length;
      return { ...base, stage: 'listed', offers: open, next: open ? `See who offers: nullpact offers ${id}` : `Nobody has offered yet. ${wait}` };
    }
    if (t.offer_state !== 'awarded') return { ...base, stage: String(t.offer_state), next: 'This job has ended. You paid nothing.' };
    const state = t.money_state ?? null;
    if (!state) {
      const sent = this.at.store.state().paying[id];
      return sent
        ? { ...base, stage: 'paying', transaction: sent.transaction, next: `Finish the payment: nullpact hire ${id} ${t.worker} --pay ${usdc(BigInt(t.amount))}` }
        : { ...base, stage: 'chosen', worker: t.worker, next: `Pay it into escrow: nullpact hire ${id} ${t.worker} --pay ${usdc(BigInt(t.amount))}` };
    }
    if (state === 'funded') {
      // the chain's clock decides, and from the deadline on only a refund is possible
      if (t.deliver_by && (await this.at.chain.time()) >= t.deliver_by)
        return { ...base, stage: 'undelivered', next: `Nothing was delivered in time. Take your money back: nullpact refund ${id}` };
      if (t.work_state === 'delivered') return { ...base, stage: 'delivered', next: `The delivery is being recorded on Base. ${wait}` };
      const deadline = when(t.deliver_by);
      const doing = t.work_state === 'accepted' ? 'The worker is on it.' : 'The money is in escrow. The worker starts once it is final, about 20 minutes.';
      return { ...base, stage: t.work_state === 'accepted' ? 'working' : 'funded', deadline, next: `${doing} If nothing is delivered by the deadline, you can take the money back. ${wait}` };
    }
    if (state === 'delivered')
      return { ...base, stage: 'to_review', deadline: when(t.review_ends), next: `Read it: nullpact result ${id}. If you do nothing by the deadline, the worker is paid.` };
    if (state === 'disputed') return { ...base, stage: 'disputed', next: this.at.disputed(id) };
    return { ...base, stage: state, final: t.finality === 'final', next: `This job has ended. ${this.at.rating(id, t.finality === 'final')}` };
  }
}
