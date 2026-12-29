import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { type ChainConfig, chainConfig, holdIssue, type Payment, paymentHash, resultHash, signDelivery, type Terms, termsHash, termsNonce, usdc } from '../src/chain.ts';
import { fromHex, walletFromPrivateKey } from '../src/protocol/index.ts';

// made by NullPact's own server-side code from the same inputs
const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
const address = (n: number) => `0x${n.toString(16).padStart(2, '0').repeat(20)}` as const;
const word = (n: number) => `0x${n.toString(16).padStart(2, '0').repeat(32)}` as const;
const terms: Terms = {
  nonce: word(1), feePolicyVersion: word(2), feeBps: 500, minFee: 50_000n, feeAmount: 50_000n, deliverBy: 1_800_014_400,
  reviewWindow: 14_400, captureDeadline: 1_800_244_800, arbiter: address(9), refundIfUnruled: false,
};
const payment: Payment = {
  operator: address(1), payer: address(2), receiver: address(3), token: address(4), maxAmount: 1_000_000n,
  preApprovalExpiry: 1_800_000_000, authorizationExpiry: 1_800_849_600, refundExpiry: 1_800_849_600, minFeeBps: 0,
  maxFeeBps: 1_000, feeReceiver: address(5), salt: BigInt(vectors.termsHash),
};
const cfg: ChainConfig = { chainId: 31337, rpc: '', escrow: address(6), collector: address(7), token: address(4), operator: address(1), tokenName: 'USDC', arbiterIdentity: '', settled: 'latest' };
const agreed = { wallet: address(3), amount: '1000000', fee: '50000', deliver_within: 14_400, review_window: 14_400, nonce: word(1), arbiter: address(9) };

test('hashes and the delivery signature match NullPact’s own', async () => {
  assert.equal(termsHash(terms), vectors.termsHash);
  assert.equal(paymentHash(cfg, payment), vectors.paymentHash);
  const result = resultHash({
    payment_hash: vectors.paymentHash, task: 'tsk_01a26f46-2e00-7000-8000-000000000001', rev: 1,
    envelope: 'env_01a26f46-2e00-7000-8000-000000000002', envelope_digest: 'ab'.repeat(32),
  });
  assert.equal(result, vectors.resultHash);
  const nonce = termsNonce({ award: 'env_01a26f46-2e00-7000-8000-000000000003', rev: 2, quote: 'qte_01a26f46-2e00-7000-8000-000000000004', random: 'cd'.repeat(32) });
  assert.equal(nonce, vectors.termsNonce);
  const wallet = walletFromPrivateKey(fromHex('07'.repeat(32)));
  const signed = await signDelivery(cfg, wallet, { payment, terms, hash: vectors.paymentHash, block: 1n }, result);
  assert.equal(signed.signature, vectors.signature);
});

test('a hold on the agreed terms passes', () => {
  assert.equal(holdIssue({ payment, terms }, agreed, cfg), null);
  assert.equal(holdIssue({ payment, terms: { ...terms, arbiter: address(0) } }, agreed, cfg), null);
  assert.equal(holdIssue({ payment, terms: { ...terms, feeAmount: 40_000n } }, agreed, cfg), null);
});

test('a hold on any other terms is refused', () => {
  const p = (change: Partial<Payment>) => ({ payment: { ...payment, ...change }, terms });
  const t = (change: Partial<Terms>) => ({ payment, terms: { ...terms, ...change } });
  const wrong: Array<[Parameters<typeof holdIssue>[0], RegExp]> = [
    [p({ receiver: address(8) }), /another wallet/],
    [p({ operator: address(8) }), /not held by the NullPact contract/],
    [p({ token: address(8) }), /not in USDC/],
    [p({ maxAmount: 999_999n }), /it holds 0.999999 USDC/],
    [p({ authorizationExpiry: terms.captureDeadline }), /too early/],
    [t({ nonce: word(3) }), /another award/],
    [t({ feeAmount: 50_001n }), /its fee/],
    [t({ deliverBy: terms.deliverBy - 1 }), /deadlines/],
    [t({ reviewWindow: 14_401 }), /deadlines/],
    [t({ captureDeadline: terms.captureDeadline - 1 }), /too early/],
    [t({ arbiter: address(8) }), /unknown arbiter/],
    [t({ refundIfUnruled: true }), /back to the requester/],
  ];
  for (const [hold, why] of wrong) assert.match(holdIssue(hold, agreed, cfg) ?? 'passed', why);
  assert.match(holdIssue({ payment, terms }, { ...agreed, arbiter: null }, cfg) ?? 'passed', /unknown arbiter/);
});

test('a test chain can never be Base mainnet', () => {
  const file = join(mkdtempSync(join(tmpdir(), 'nullpact-')), 'chain.json');
  writeFileSync(file, JSON.stringify({ ...cfg, chainId: 8453 }));
  assert.throws(() => chainConfig({ NULLPACT_TEST_CHAIN: file }), /cannot describe Base/);
  assert.equal(chainConfig({}).chainId, 8453);
  assert.equal(chainConfig({}).settled, 'finalized');
});

test('amounts read as dollars', () => {
  assert.deepEqual([usdc(950_000n), usdc(1_000_000n), usdc(1n), usdc(12_345_678n)], ['0.95', '1.00', '0.000001', '12.345678']);
});
