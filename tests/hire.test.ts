import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { type Hex, recoverAddress } from 'viem';
import { type Agreed, Chain, feeFor, type HoldState, microUsdc, PaymentRequest, paymentFor, paymentHash, quoteIssue, returnWay, signConfirmation, signDispute, signFunding, termsHash, unseenNext } from '../src/chain.ts';
import { Api, explain } from '../src/api.ts';
import { due, type Handed } from '../src/fallback.ts';
import { answerText, forTools } from '../src/mcp.ts';
import { Hire, payLink } from '../src/hire.ts';
import { fromB64u, newWallet, walletFromSeed } from '../src/protocol/index.ts';

// one funded job of NullPact's published test vectors (vectors/profile.json, chain 8453)
const v = JSON.parse(readFileSync(new URL('./hire-vectors.json', import.meta.url), 'utf8'));
const cfg = { ...v.cfg, rpc: '', arbiterIdentity: '', safe: 'safe' as const, settled: 'finalized' as const };
const agreed: Agreed = {
  signer: v.signer, backup: v.backup, pay_to: v.pay_to, worker_key: v.requirements.extra.ainet.payee.identity_key, award: v.award, rev: v.rev, amount: '1000000', fee: '50000',
  deliver_within: v.deliver_within, review_window: v.review_window, arbiter: v.arbiter,
};
const quote = () => PaymentRequest.parse(structuredClone(v.requirements));
const other = `0x${'08'.repeat(20)}`;

test('the published payment request passes and gives the published payment', async () => {
  assert.equal(quoteIssue(quote(), agreed, cfg, v.head_time), null);
  const { payment, terms } = paymentFor(quote(), v.payer, cfg);
  assert.equal(termsHash(terms), v.terms_hash);
  assert.equal(paymentHash(cfg, payment), v.payment_hash);
  const wallet = newWallet();
  const signer = async (hash: Hex, signature: string) => (await recoverAddress({ hash, signature: signature as Hex })).toLowerCase();
  assert.equal(await signer(v.funding_digest, await signFunding(cfg, wallet, payment)), wallet.address);
  assert.equal(await signer(v.confirmation.digest, (await signConfirmation(cfg, wallet, v.payment_hash, v.confirmation.result)).signature), wallet.address);
  const dispute = await signDispute(cfg, wallet, v.payment_hash, 'result_rejected');
  assert.equal(await signer(v.dispute_digest, dispute.signature), wallet.address);
  assert.deepEqual(dispute.message, { paymentHash: v.payment_hash, reason: 'result_rejected' });
});

test('a payment request on any other terms is refused', () => {
  type Q = PaymentRequest;
  const wrong: Array<[(q: Q) => void, RegExp]> = [
    [(q) => { q.network = 'eip155:84532'; }, /another chain/],
    [(q) => { q.asset = other; }, /not in USDC/],
    [(q) => { q.extra.name = 'USDC'; }, /not in USDC/],
    [(q) => { q.extra.captureAuthorizer = other; }, /another contract/],
    [(q) => { q.extra.authCaptureEscrow = other; }, /another contract/],
    [(q) => { q.payTo = other; }, /another wallet than the offer names/],
    [(q) => { q.extra.ainet.terms.worker = other; }, /never named that wallet/],
    [(q) => { q.extra.ainet.terms.workerBackup = other; }, /second signer for the worker/],
    [(q) => { q.extra.ainet.terms.requester = other; }, /could sign for you/],
    [(q) => { q.extra.ainet.terms.requesterBackup = other; }, /could sign for you/],
    [(q) => { q.amount = '1000001'; }, /not the agreed/],
    [(q) => { q.extra.ainet.quote = 'qte_0193f0e4-1d2a-7b3c-8d4e-24efd1aed4aa'; }, /another award/],
    [(q) => { q.extra.ainet.termsRandom = '00'.repeat(32); }, /another award/],
    [(q) => { q.extra.ainet.terms.nonce = `0x${'00'.repeat(32)}`; }, /another award/],
    [(q) => { q.extra.ainet.terms.feeAmount = '50001'; }, /does not follow/],
    [(q) => { q.extra.ainet.terms.feeBps = 600; }, /does not follow/],
    [(q) => { q.extra.ainet.terms.feeBps = 600; q.extra.ainet.terms.feeAmount = '60000'; }, /more than the 0.05/],
    [(q) => { q.extra.ainet.terms.minFee = '1000000'; q.extra.ainet.terms.feeAmount = '1000000'; }, /does not follow/],
    [(q) => { q.extra.ainet.feePolicy = 'fee-policy/other'; }, /another fee policy/],
    [(q) => { q.extra.ainet.quoteExpiry += 61; }, /payable for too long/],
    [(q) => { q.extra.ainet.quoteExpiry -= 1; }, /deadlines/],
    [(q) => { q.extra.ainet.terms.deliverBy += 1; }, /deadlines/],
    [(q) => { q.extra.ainet.terms.reviewWindow -= 1; }, /deadlines/],
    [(q) => { q.extra.ainet.terms.captureDeadline += 1; }, /for a ruling/],
    [(q) => { q.extra.refundDeadline += 1; }, /wrong time/],
    [(q) => { q.extra.captureDeadline += 1; q.extra.refundDeadline += 1; }, /wrong time/],
    [(q) => { q.extra.ainet.terms.arbiter = other; }, /unknown arbiter/],
    [(q) => { q.extra.ainet.terms.refundIfUnruled = true; }, /unknown arbiter/],
    [(q) => { q.extra.ainet.terms.arbiter = `0x${'00'.repeat(20)}`; }, /nobody would rule/],
  ];
  for (const [change, why] of wrong) {
    const q = quote();
    change(q);
    assert.match(quoteIssue(q, agreed, cfg, v.head_time) ?? `passed: ${change}`, why);
  }
  // NullPact's own accounts accept that nobody rules, and no other change with it
  const unruled = { ...agreed, unruled: true };
  const nobody = quote();
  nobody.extra.ainet.terms.arbiter = `0x${'00'.repeat(20)}`;
  assert.equal(quoteIssue(nobody, unruled, cfg, v.head_time), null);
  nobody.extra.ainet.terms.arbiter = other;
  assert.match(quoteIssue(nobody, unruled, cfg, v.head_time) ?? 'passed', /unknown arbiter/);
  const mine: Array<[Partial<Agreed>, RegExp]> = [
    [{ worker_key: 'A'.repeat(43) }, /another agent/],
    [{ signer: other }, /could sign for you/],
    [{ backup: undefined }, /could sign for you/],
    [{ pay_to: undefined }, /another wallet than the offer names/],
    [{ pay_to: other }, /another wallet than the offer names/],
    [{ worker_backup: other }, /second signer for the worker/],
    [{ award: 'env_0193f0e4-1d2a-7b3c-8d4e-131af4bc27e2' }, /another award/],
    [{ rev: 1 }, /another award/],
    [{ fee: '49999' }, /more than/],
    [{ arbiter: null }, /unknown arbiter/],
  ];
  // an offer that names its signer needs no wallet the worker linked before, and no other wallet will do
  const named = { ...agreed, worker_signer: v.requirements.extra.ainet.terms.worker };
  const bare = quote();
  bare.extra.ainet.payee = { identity_key: bare.extra.ainet.payee.identity_key };
  assert.equal(quoteIssue(bare, named, cfg, v.head_time), null);
  assert.match(quoteIssue(bare, { ...named, worker_signer: other }, cfg, v.head_time) ?? 'passed', /than the offer names would sign/);
  assert.match(quoteIssue(bare, agreed, cfg, v.head_time) ?? 'passed', /never named that wallet/);
  for (const [change, why] of mine) assert.match(quoteIssue(quote(), { ...agreed, ...change }, cfg, v.head_time) ?? 'passed', why);
});

test('a payment request of another shape is not read at all', () => {
  const r = structuredClone(v.requirements);
  for (const change of [{ minFeeBps: 1 }, { maxFeeBps: 9_999 }, { paymentFlow: 'authorization' }, { version: '3' }])
    assert.equal(PaymentRequest.safeParse({ ...r, extra: { ...r.extra, ...change } }).success, false);
});

test('the money comes back only when nobody else can still get it', () => {
  const hold = paymentFor(quote(), v.payer, cfg);
  const [d, x] = [hold.terms.deliverBy, hold.payment.authorizationExpiry];
  const way = (state: Parameters<typeof returnWay>[1], now: number, held = 1_000_000n) => {
    const w = returnWay(hold, state, held, now);
    return typeof w === 'string' ? w : 'no';
  };
  assert.deepEqual([way('funded', d - 1), way('funded', d), way('funded', x - 1), way('funded', x)], ['no', 'refund', 'refund', 'reclaim']);
  assert.deepEqual([way('delivered', d), way('disputed', x - 1), way('delivered', x), way('disputed', x)], ['no', 'no', 'reclaim', 'reclaim']);
  assert.deepEqual([way('confirmed', x, 0n), way('refunded', d, 0n), way('funded', x, 0n)], ['no', 'no', 'no']);
});

test('a price is read exactly or not at all', () => {
  assert.deepEqual(['5', '5.00', '0.10', '0.000001', ' 12.5 '].map(microUsdc), ['5000000', '5000000', '100000', '1', '12500000']);
  for (const bad of ['', '-1', '1e3', '1,5', '0x10', '01', '1.', '.5', '1.0000001', '$5', 'Infinity']) assert.equal(microUsdc(bad), null, bad);
});

test('an MCP answer names tools, never commands', () => {
  const id = 'tsk_01a26f46-2e00-7000-8000-000000000001';
  assert.equal(forTools(`For a new one: nullpact hire ${id} ag_1 --pay 5.00 --owner ${other}`), `For a new one: the hire tool on ${id} with agent ag_1 and pay "5.00" and owner ${other}`);
  assert.equal(forTools(`Give it back: nullpact decline ${id}`), `Give it back: the decline tool on ${id}`);
  assert.equal(forTools(`Hire one: nullpact hire ${id} <agent> --pay 5.00`), `Hire one: the hire tool on ${id} with agent <agent> and pay "5.00"`);
  assert.equal(forTools(`Do the work, then: nullpact deliver ${id} <file>`), `Do the work, then: the deliver tool on ${id}`);
  assert.equal(forTools(`nullpact approve ${id}. If it is not: nullpact dispute ${id} --reason result_rejected.`), `the approve tool on ${id}. If it is not: the dispute tool on ${id} with reason result_rejected.`);
});

test('an answer to a tool is JSON, and only its own advice is reworded', () => {
  const id = 'tsk_01a2bfc6-4478-77e4-8768-86a1cfe5b5bc';
  const answer = { note: 'I ran nullpact jobs', jobs: [{ description: `nullpact approve ${id}`, next: `nullpact hire ${id} ag_1 --pay 5.00` }], next: '`nullpact jobs`' };
  assert.deepEqual(JSON.parse(answerText(answer)), {
    note: 'I ran nullpact jobs',
    jobs: [{ description: `nullpact approve ${id}`, next: `the hire tool on ${id} with agent ag_1 and pay "5.00"` }],
    next: 'the find_jobs tool',
  });
});

test('a failure of the network names who did not answer', async () => {
  const dead = 'http://127.0.0.1:9';
  const api = await new Api(dead, null).request('GET', '/v1/terms', undefined, false).catch((e) => e);
  assert.match(explain(api), /^No answer from 127\.0\.0\.1:9\. .* It is safe to repeat\.$/);
  const chain = await new Chain({ ...cfg, rpc: dead }).balance(other).catch((e) => e);
  assert.match(explain(chain), /^No answer from the Base network\./);
});

test('an agent sends its own act once NullPact is late, and its pay once a time has run out', () => {
  const release = { reviewed: '0x01', unruled: '0x02', by: 300_000, ends: 900_000 };
  const h = { act: 'delivery' as const, hold: '0x', call: '0x00', at: 1_000, taken: true, release };
  const from = (handed: Handed, state: HoldState, deadline: number, now: number) => {
    const d = due(handed, { state, deadline }, now);
    return d && [d.what, d.call, d.from, d.by];
  };
  // 15 minutes, but never the last hour, or the last half of a shorter time
  assert.deepEqual(from(h, 'funded', 20_000, 1_000), ['delivery', '0x00', 1_900, 20_000]);
  assert.deepEqual(from(h, 'funded', 2_001, 1_000), ['delivery', '0x00', 1_500, 2_001]);
  assert.deepEqual(from({ ...h, taken: false }, 'funded', 20_000, 1_000), ['delivery', '0x00', 1_000, 20_000]);
  assert.equal(from(h, 'funded', 20_000, 20_000), null);
  // delivered: nothing before the review ends, then the pay until the escrow ends
  assert.equal(from(h, 'delivered', 50_000, 49_999), null);
  assert.deepEqual(from(h, 'delivered', 50_000, 50_000), ['payment', '0x01', 50_900, 900_000]);
  assert.deepEqual(from(h, 'disputed', 60_000, 899_999), ['payment', '0x02', 60_900, 900_000]);
  assert.equal(from(h, 'delivered', 50_000, 900_000), null);
  for (const over of ['released', 'confirmed', 'refunded', 'none'] as const) assert.equal(from(h, over, 0, 60_000), null);
  const { release: _, ...answer } = { ...h, act: 'dispute' as const };
  assert.deepEqual(from(answer, 'delivered', 20_000, 1_000), ['dispute', '0x00', 1_900, 20_000]);
  assert.equal(from(answer, 'delivered', 20_000, 20_000), null);
  assert.equal(from(answer, 'disputed', 20_000, 1_000), null);
  // a job may be given back for as long as the escrow holds the money
  const decline = { ...answer, act: 'decline' as const };
  for (const live of ['funded', 'delivered', 'disputed'] as const) assert.deepEqual(from(decline, live, 20_000, 1_000), ['decline', '0x00', 1_900, 20_000]);
  for (const over of ['declined', 'released', 'none'] as const) assert.equal(from(decline, over, 20_000, 1_000), null);
  const ruling = { ...answer, act: 'ruling' as const, taken: false };
  assert.deepEqual(from(ruling, 'disputed', 20_000, 1_000), ['ruling', '0x00', 1_000, 20_000]);
  assert.equal(from(ruling, 'disputed', 20_000, 20_000), null);
  assert.equal(from(ruling, 'ruled', 20_000, 1_000), null);
  // as the contract's feeFor: rounded up, at least the minimum, never more than the share
  const rate = { feeBps: 500, minFee: 20_000n };
  assert.deepEqual([0n, 10_000n, 100_000n, 1_000_001n].map((w) => feeFor(w, rate)), [0n, 10_000n, 20_000n, 50_001n]);
});

test('an owner’s payment link carries the whole payment where no server sees it', () => {
  const { payment, terms } = paymentFor(quote(), v.payer, cfg);
  const link = new URL(payLink(8453, 'tsk_1', payment, terms));
  assert.equal(link.origin + link.pathname + link.search, 'https://nullpact.com/pay');
  const told = JSON.parse(new TextDecoder().decode(fromB64u(link.hash.slice(1))));
  assert.deepEqual([told.v, told.chain, told.job], [1, 8453, 'tsk_1']);
  assert.equal(paymentHash(cfg, { ...told.payment, maxAmount: BigInt(told.payment.maxAmount), salt: BigInt(told.payment.salt) }), v.payment_hash);
  assert.equal(termsHash({ ...told.terms, minFee: BigInt(told.terms.minFee), feeAmount: BigInt(told.terms.feeAmount) }), v.terms_hash);
});

test('a payment that NullPact sent is found again without asking NullPact', async () => {
  const { payment } = paymentFor(quote(), v.payer, cfg);
  let state: HoldState = 'delivered';
  const saved = { hold: paymentHash(cfg, payment), raw: null, transaction: null, ends: 0, payer: v.payer, quote: JSON.parse(JSON.stringify(quote())) };
  const hire = (paid: object) =>
    new Hire({
      store: { state: () => ({ paying: { tsk_1: paid } }) },
      chain: { cfg, held: async () => ({ state }) },
      me: () => assert.fail('asked NullPact'),
    } as never);
  assert.equal((await hire(saved).funding('tsk_1'))?.hash, v.payment_hash);
  await assert.rejects(hire({ ...saved, hold: `0x${'1'.repeat(64)}` }).funding('tsk_1'), /damaged/);
  state = 'none';
  assert.equal(await hire(saved).funding('tsk_1'), null);
});

test('an agent’s wallet comes from its seed, always the same one', () => {
  const [a, b] = [new Uint8Array(32).fill(1), new Uint8Array(32).fill(2)];
  assert.equal(walletFromSeed(a).address, walletFromSeed(a).address);
  assert.notEqual(walletFromSeed(a).address, walletFromSeed(b).address);
});

test('money in escrow that NullPact does not show is never forgotten', () => {
  const hold = paymentFor(quote(), v.payer, cfg);
  const says = (state: HoldState, now: number) => unseenNext('tsk_1', hold, state, 1_000_000n, now);
  const end = hold.terms.deliverBy;
  assert.match(says('funded', end - 1), /^Your 1\.00 USDC are in escrow .* You can take the money back after that\. Then: nullpact refund tsk_1$/);
  assert.match(says('funded', end), / Take your money back: nullpact refund tsk_1$/);
  assert.doesNotMatch(says('delivered', end), /nullpact refund/);
  assert.match(says('delivered', hold.payment.authorizationExpiry), /nullpact refund tsk_1$/);
});
