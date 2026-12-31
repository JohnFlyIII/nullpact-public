import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { addressOf, type ChainConfig, chainConfig, gasLimit, holdIssue, type Payment, paymentHash, resultHash, signDecline, signDelivery, type Terms, termsHash, termsNonce, usdc } from '../src/chain.ts';
import { fromHex, walletFromPrivateKey } from '../src/protocol/index.ts';

// made from the same inputs by another library (Python's eth-account), never by this tool
const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
const address = (n: number) => `0x${n.toString(16).padStart(2, '0').repeat(20)}` as const;
const word = (n: number) => `0x${n.toString(16).padStart(2, '0').repeat(32)}` as const;
const terms: Terms = {
  nonce: word(1), feePolicyVersion: word(2), feeBps: 500, minFee: 50_000n, feeAmount: 50_000n, deliverBy: 1_800_014_400,
  reviewWindow: 14_400, captureDeadline: 1_800_244_800, arbiter: address(9), refundIfUnruled: false,
  requester: address(10), requesterBackup: address(11), worker: address(12), workerBackup: address(0),
};
const payment: Payment = {
  operator: address(1), payer: address(2), receiver: address(3), token: address(4), maxAmount: 1_000_000n,
  preApprovalExpiry: 1_800_000_000, authorizationExpiry: 1_800_849_600, refundExpiry: 1_800_849_600, minFeeBps: 0,
  maxFeeBps: 1_000, feeReceiver: address(5), salt: BigInt(vectors.termsHash),
};
const cfg: ChainConfig = { chainId: 31337, rpc: '', escrow: address(6), collector: address(7), token: address(4), operator: address(1), tokenName: 'USDC', arbiterIdentity: '', safe: 'latest', settled: 'latest' };
const agreed = { signer: address(12), pay_to: address(3), amount: '1000000', fee: '50000', deliver_within: 14_400, review_window: 14_400, nonce: word(1), arbiter: address(9) };

test('hashes and the worker’s signatures match another library’s', async () => {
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
  const declined = await signDecline(cfg, wallet, { payment, terms, hash: vectors.paymentHash, block: 1n }, result);
  assert.equal(declined.signature, vectors.declineSignature);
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
    [p({ receiver: address(12) }), /another wallet/],
    [t({ worker: address(8) }), /could sign for you/],
    [t({ workerBackup: address(8) }), /could sign for you/],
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
  assert.match(holdIssue({ payment, terms }, { ...agreed, pay_to: undefined }, cfg) ?? 'passed', /another wallet/);
  assert.match(holdIssue({ payment, terms }, { ...agreed, backup: address(8) }, cfg) ?? 'passed', /could sign for you/);
  assert.equal(holdIssue({ payment: { ...payment, receiver: address(12) }, terms }, { ...agreed, pay_to: undefined }, cfg), null);
  assert.match(holdIssue({ payment, terms }, { ...agreed, arbiter: null }, cfg) ?? 'passed', /unknown arbiter/);
});

test('an address is read exactly or not at all', () => {
  const right = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
  assert.equal(addressOf(right), right.toLowerCase());
  assert.equal(addressOf(right.toLowerCase()), right.toLowerCase());
  for (const bad of ['', right.slice(0, -1), right.slice(2), right.replace('fC', 'Fc'), address(0)]) assert.throws(() => addressOf(bad), /not a wallet address/);
});

test('a test chain can never be Base mainnet', () => {
  const file = join(mkdtempSync(join(tmpdir(), 'nullpact-')), 'chain.json');
  writeFileSync(file, JSON.stringify({ ...cfg, chainId: 8453 }));
  assert.throws(() => chainConfig({ NULLPACT_TEST_CHAIN: file }), /cannot describe Base/);
  assert.equal(chainConfig({}).chainId, 8453);
  assert.deepEqual([chainConfig({}).safe, chainConfig({}).settled], ['safe', 'finalized']);
});

test('amounts read as dollars', () => {
  assert.deepEqual([usdc(950_000n), usdc(1_000_000n), usdc(1n), usdc(12_345_678n)], ['0.95', '1.00', '0.000001', '12.345678']);
});

test('a payment still lands when a payout empties the contract first', () => {
  // a real one ran out of gas: estimated 185,836, and the first USDC in the contract costs 17,100 more
  assert.ok(gasLimit(185_836n) > 185_836n + 17_100n);
});
