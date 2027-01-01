// The escrow contract on Base, read directly from the chain. The addresses are fixed here, so neither the server nor a
// requester can point this wallet at another contract. It sends only calls of that contract about this agent's own jobs.

import { readFileSync } from 'node:fs';
import {
  type Address,
  BaseError,
  createPublicClient,
  createWalletClient,
  decodeEventLog,
  encodeFunctionData,
  getAbiItem,
  encodeAbiParameters,
  getAddress,
  type Hex,
  hashStruct,
  http,
  isAddress,
  keccak256,
  type PublicClient,
  parseAbi,
  parseAbiParameters,
  stringToHex,
  toBytes,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { z } from 'zod';
import { offline } from './api.ts';
import {
  canonicalize,
  DigestHex,
  ed25519Verify,
  fromB64u,
  MicroAmount,
  popMessage,
  QuoteId,
  sha256Hex,
  toHex,
  type WalletKeys,
} from './protocol/index.ts';

export interface ChainConfig {
  chainId: number;
  rpc: string;
  escrow: Address;
  collector: Address;
  token: Address;
  operator: Address;
  /** Who rules on disputes: evidence is sealed to this identity and no other. */
  arbiterIdentity: string;
  /** The token's own name in what a payer signs. */
  tokenName: string;
  /** The block a funding must be in or below before work on it starts: Base has written it to Ethereum. */
  safe: 'safe' | 'latest';
  /** The block that can no longer change, for what must never happen twice. */
  settled: 'finalized' | 'latest';
}

const BASE: ChainConfig = {
  chainId: 8453,
  rpc: 'https://mainnet.base.org',
  escrow: getAddress('0xf96815976523e00e65be8f34ca5e64b4f41eb19c'),
  collector: getAddress('0x8612dfdc421f80336cd14e8ef9cb1e765db5ab88'),
  token: getAddress('0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'),
  operator: getAddress('0x740cae4fb23583bcd385be2190470b7b5e8eb297'),
  arbiterIdentity: 'ag_4o4jwviefwhykuwk3oeo5lz7',
  tokenName: 'USD Coin',
  safe: 'safe',
  settled: 'finalized',
};

/** Base, or a test chain from NULLPACT_TEST_CHAIN (a JSON file), which can never be Base itself. */
export function chainConfig(env: NodeJS.ProcessEnv = process.env): ChainConfig {
  if (!env.NULLPACT_TEST_CHAIN) return { ...BASE, rpc: env.NULLPACT_RPC || BASE.rpc };
  const c = JSON.parse(readFileSync(env.NULLPACT_TEST_CHAIN, 'utf8')) as ChainConfig;
  if (c.chainId === BASE.chainId) throw new Error('NULLPACT_TEST_CHAIN cannot describe Base mainnet.');
  const at = (a: string) => getAddress(a);
  return { ...c, tokenName: c.tokenName ?? 'USDC', escrow: at(c.escrow), collector: at(c.collector), token: at(c.token), operator: at(c.operator), safe: 'latest', settled: 'latest' };
}

const NOBODY: Address = `0x${'00'.repeat(20)}`;
const PAYMENT =
  '(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)';
const TERMS =
  '(bytes32 nonce,bytes32 feePolicyVersion,uint16 feeBps,uint120 minFee,uint120 feeAmount,uint48 deliverBy,uint48 reviewWindow,uint48 captureDeadline,address arbiter,bool refundIfUnruled,address requester,address requesterBackup,address worker,address workerBackup)';
const abi = parseAbi([
  'function paymentState(bytes32) view returns (bool hasCollectedPayment, uint120 capturableAmount, uint120 refundableAmount)',
  'function holds(bytes32) view returns (uint8 state, uint48 deadline, bytes32 resultHash)',
  'function balanceOf(address) view returns (uint256)',
  `event PaymentAuthorized(bytes32 indexed paymentInfoHash, ${PAYMENT} paymentInfo, uint256 amount, address tokenCollector)`,
  `event HoldFunded(bytes32 indexed paymentHash, ${TERMS} terms)`,
  `function fund(${PAYMENT} payment, ${TERMS} terms, bytes requesterAuthorization)`,
  `function refund(${PAYMENT} payment, ${TERMS} terms)`,
  `function reclaim(${PAYMENT} paymentInfo)`,
  `function deliver(${PAYMENT} payment, ${TERMS} terms, bytes32 resultHash, address signer, bytes workerSignature)`,
  `function decline(${PAYMENT} payment, ${TERMS} terms, bytes32 resultHash, address signer, bytes workerSignature)`,
  `function confirm(${PAYMENT} payment, ${TERMS} terms, uint256 feeAmount, address signer, bytes requesterSignature)`,
  `function dispute(${PAYMENT} payment, ${TERMS} terms, address party, bytes32 reason, bytes partySignature)`,
  `function rule(${PAYMENT} payment, ${TERMS} terms, uint256 workerShare, uint256 feeAmount, bytes arbiterSignature)`,
  `function releaseAfterReview(${PAYMENT} payment, ${TERMS} terms, uint256 feeAmount)`,
  `function releaseUnruled(${PAYMENT} payment, ${TERMS} terms, uint256 feeAmount)`,
]);
const HOLD_FUNDED = getAbiItem({ abi, name: 'HoldFunded' });
const TERMS_TYPES = {
  Terms: [
    { name: 'nonce', type: 'bytes32' },
    { name: 'feePolicyVersion', type: 'bytes32' },
    { name: 'feeBps', type: 'uint16' },
    { name: 'minFee', type: 'uint120' },
    { name: 'feeAmount', type: 'uint120' },
    { name: 'deliverBy', type: 'uint48' },
    { name: 'reviewWindow', type: 'uint48' },
    { name: 'captureDeadline', type: 'uint48' },
    { name: 'arbiter', type: 'address' },
    { name: 'refundIfUnruled', type: 'bool' },
    { name: 'requester', type: 'address' },
    { name: 'requesterBackup', type: 'address' },
    { name: 'worker', type: 'address' },
    { name: 'workerBackup', type: 'address' },
  ],
} as const;

export interface Payment {
  operator: Address;
  payer: Address;
  receiver: Address;
  token: Address;
  maxAmount: bigint;
  preApprovalExpiry: number;
  authorizationExpiry: number;
  refundExpiry: number;
  minFeeBps: number;
  maxFeeBps: number;
  feeReceiver: Address;
  salt: bigint;
}
export interface Terms {
  nonce: Hex;
  feePolicyVersion: Hex;
  feeBps: number;
  minFee: bigint;
  feeAmount: bigint;
  deliverBy: number;
  reviewWindow: number;
  captureDeadline: number;
  arbiter: Address;
  refundIfUnruled: boolean;
  /** Whose signature decides for each side, and an optional second one; the zero address for none. */
  requester: Address;
  requesterBackup: Address;
  worker: Address;
  workerBackup: Address;
}
export interface Hold {
  payment: Payment;
  terms: Terms;
  hash: Hex;
  block: bigint;
}
/** The same money, for whoever does not need to know when it arrived. */
export type Escrowed = Omit<Hold, 'block'>;

export const termsHash = (terms: Terms): Hex => hashStruct({ primaryType: 'Terms', types: TERMS_TYPES, data: terms });

export function paymentHash(cfg: Pick<ChainConfig, 'chainId' | 'escrow'>, payment: Payment): Hex {
  const type = keccak256(toBytes(`PaymentInfo${PAYMENT}`));
  const inner = keccak256(encodeAbiParameters(parseAbiParameters(`bytes32,${PAYMENT}`), [type, payment]));
  return keccak256(encodeAbiParameters(parseAbiParameters('uint256,address,bytes32'), [BigInt(cfg.chainId), cfg.escrow, inner]));
}

/** What a hold's nonce commits to: which award and which revision of its terms this money is for. */
export const termsNonce = (s: { award: string; rev: number; quote: string; random: string }): Hex =>
  `0x${sha256Hex(`ainet/terms-nonce/v1\n${canonicalize(s)}`)}`;

/** What a delivery signature commits to: one encrypted envelope, for one funded job. */
export const resultHash = (s: { payment_hash: string; task: string; rev: number; envelope: string; envelope_digest: string }): Hex =>
  `0x${sha256Hex(`ainet/delivery/v1\n${canonicalize(s)}`)}`;

export const PROFILE = 'ainet-task-operator/v3';
const accountOf = (wallet: WalletKeys) => privateKeyToAccount(`0x${toHex(wallet.privateKey)}`);

/** A statement about one hold, signed by a party. NullPact puts it on the chain and pays the gas. */
async function statement(cfg: ChainConfig, wallet: WalletKeys, type: string, second: string, hash: Hex, value: Hex, shown: string = value) {
  const signature = await accountOf(wallet).signTypedData({
    domain: { name: 'TaskOperator', version: '3', chainId: cfg.chainId, verifyingContract: cfg.operator },
    types: { [type]: [{ name: 'paymentHash', type: 'bytes32' }, { name: second, type: 'bytes32' }] },
    primaryType: type,
    message: { paymentHash: hash, [second]: value },
  });
  const operator = cfg.operator.toLowerCase();
  return { profile: PROFILE, type, chain_id: cfg.chainId, operator, message: { paymentHash: hash, [second]: shown }, signature };
}

/** The worker says that it delivered. It can move no money. */
export const signDelivery = (cfg: ChainConfig, wallet: WalletKeys, hold: Hold, result: Hex) =>
  statement(cfg, wallet, 'Delivery', 'resultHash', hold.hash, result);

/** The worker gives the job back: the requester gets everything. `result` is the delivery on Base, or zeros. */
export const signDecline = (cfg: ChainConfig, wallet: WalletKeys, hold: Hold, result: Hex) =>
  statement(cfg, wallet, 'Decline', 'resultHash', hold.hash, result);

/** The requester accepts the delivery recorded as `result`. It pays the worker. */
export const signConfirmation = (cfg: ChainConfig, wallet: WalletKeys, hash: Hex, result: Hex) =>
  statement(cfg, wallet, 'Confirmation', 'resultHash', hash, result);

export const DISPUTE_REASONS = ['result_unavailable', 'result_unreadable', 'result_rejected'] as const;
export type DisputeReason = (typeof DISPUTE_REASONS)[number];

/** The requester refuses the delivery: an arbiter rules on it. */
export const signDispute = (cfg: ChainConfig, wallet: WalletKeys, hash: Hex, reason: DisputeReason) =>
  statement(cfg, wallet, 'Dispute', 'reason', hash, stringToHex(reason, { size: 32 }), reason);

type Held = Pick<Hold, 'payment' | 'terms'>;
/** The same acts as calls to the contract, which takes them from anyone: for when NullPact does not send them. */
export const deliverCall = ({ payment, terms }: Held, result: Hex, signature: Hex): Hex =>
  encodeFunctionData({ abi, functionName: 'deliver', args: [payment, terms, result, terms.worker, signature] });
export const declineCall = ({ payment, terms }: Held, result: Hex, signature: Hex): Hex =>
  encodeFunctionData({ abi, functionName: 'decline', args: [payment, terms, result, terms.worker, signature] });
export const confirmCall = ({ payment, terms }: Held, signature: Hex): Hex =>
  encodeFunctionData({ abi, functionName: 'confirm', args: [payment, terms, terms.feeAmount, terms.requester, signature] });
export const disputeCall = ({ payment, terms }: Held, reason: DisputeReason, signature: Hex): Hex =>
  encodeFunctionData({ abi, functionName: 'dispute', args: [payment, terms, terms.requester, stringToHex(reason, { size: 32 }), signature] });
/** The arbiter's signed ruling: the worker gets `share`, less the fee on it, and the requester the rest. */
export const ruleCall = ({ payment, terms }: Held, share: bigint, signature: Hex): Hex =>
  encodeFunctionData({ abi, functionName: 'rule', args: [payment, terms, share, feeFor(share, terms), signature] });

/** The contract's `feeFor`. */
export function feeFor(share: bigint, { feeBps, minFee }: Pick<Terms, 'feeBps' | 'minFee'>): bigint {
  const rate = (share * BigInt(feeBps) + 9_999n) / 10_000n;
  const fee = rate > minFee ? rate : minFee;
  return fee < share ? fee : share;
}

/** The two calls that pay the worker once a time has run out: the review's, or the arbiter's. */
export const releaseCalls = ({ payment, terms }: Held): { reviewed: Hex; unruled: Hex } => ({
  reviewed: encodeFunctionData({ abi, functionName: 'releaseAfterReview', args: [payment, terms, terms.feeAmount] }),
  unruled: encodeFunctionData({ abi, functionName: 'releaseUnruled', args: [payment, terms, terms.feeAmount] }),
});

/** The payer's signature that lets the escrow, and nobody else, collect exactly this payment before its quote ends. */
export const signFunding = (cfg: ChainConfig, wallet: WalletKeys, payment: Payment) =>
  accountOf(wallet).signTypedData({
    domain: { name: cfg.tokenName, version: '2', chainId: cfg.chainId, verifyingContract: cfg.token },
    types: {
      ReceiveWithAuthorization: [
        { name: 'from', type: 'address' },
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' },
        { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'ReceiveWithAuthorization',
    message: {
      from: payment.payer,
      to: cfg.collector,
      value: payment.maxAmount,
      validAfter: 0n,
      validBefore: BigInt(payment.preApprovalExpiry),
      nonce: paymentHash(cfg, { ...payment, payer: NOBODY }),
    },
  });

export const HOLD_STATES = [
  'none', 'funded', 'delivered', 'disputed', 'confirmed', 'cancelled', 'split_agreed', 'ruled', 'released', 'released_unruled', 'refunded',
  'declined',
] as const;
export type HoldState = (typeof HOLD_STATES)[number];

export class Chain {
  readonly cfg: ChainConfig;
  private readonly client: PublicClient;

  constructor(cfg = chainConfig()) {
    this.cfg = cfg;
    this.client = createPublicClient({ transport: http(cfg.rpc, { timeout: 20_000 }) });
  }

  async time(): Promise<number> {
    return Number((await this.client.getBlock()).timestamp);
  }

  /** How far Base has gone with a block: enough to start work on it, and beyond any change. */
  async reached(block: bigint): Promise<{ safe: boolean; final: boolean }> {
    const [safe, settled] = await Promise.all([this.cfg.safe, this.cfg.settled].map((blockTag) => this.client.getBlock({ blockTag })));
    return { safe: !!safe && safe.number >= block, final: !!settled && settled.number >= block };
  }

  /** Wait up to a minute for someone else's transaction to put this payment in escrow. */
  async arrives(hash: Hex, look = 4_000): Promise<boolean> {
    for (let i = 0; i < 15; i++) {
      if ((await this.held(hash)).state !== 'none') return true;
      await new Promise((done) => setTimeout(done, look));
    }
    return false;
  }

  /** The transaction that put this payment in escrow within the last 20 minutes. Null when the endpoint does not say. */
  async fundedBy(hash: Hex): Promise<Hex | null> {
    try {
      const head = await this.client.getBlockNumber();
      const [log] = await this.client.getLogs({ address: this.cfg.operator, event: HOLD_FUNDED, args: { paymentHash: hash }, fromBlock: head > 600n ? head - 600n : 0n, toBlock: head });
      return log?.transactionHash ?? null;
    } catch {
      return null;
    }
  }

  async balance(wallet: string): Promise<bigint> {
    return this.client.readContract({ address: this.cfg.token, abi, functionName: 'balanceOf', args: [getAddress(wallet)] });
  }

  async state(hold: Escrowed): Promise<{ state: HoldState; held: bigint }> {
    return this.held(hold.hash);
  }

  /** What the contracts hold under this payment hash, and the delivery they recorded: now, or at a block. */
  async held(hash: Hex, blockNumber?: bigint): Promise<{ state: HoldState; held: bigint; result: Hex; deadline: number }> {
    const at = blockNumber === undefined ? {} : { blockNumber };
    const [state, deadline, result] = await this.client.readContract({ address: this.cfg.operator, abi, functionName: 'holds', args: [hash], ...at });
    const [, held] = await this.client.readContract({ address: this.cfg.escrow, abi, functionName: 'paymentState', args: [hash], ...at });
    return { state: HOLD_STATES[state] ?? 'none', held, result, deadline };
  }

  /** ETH for gas, in wei. A worker needs some only to send its own act when NullPact does not. */
  async gas(wallet: string): Promise<bigint> {
    return this.client.getBalance({ address: getAddress(wallet) });
  }

  /** Whether `wallet` signed `message`: a plain key, or a smart wallet asked on the chain. */
  async signedBy(wallet: string, message: Uint8Array, signature: string): Promise<boolean> {
    return this.client.verifyMessage({ address: getAddress(wallet), message: { raw: message }, signature: signature as Hex });
  }

  /** The funding transaction, tried out against the chain and signed, but not sent. */
  async signFund(wallet: WalletKeys, payment: Payment, terms: Terms, signature: Hex): Promise<{ raw: Hex; hash: Hex }> {
    return this.sign(wallet, this.cfg.operator, encodeFunctionData({ abi, functionName: 'fund', args: [payment, terms, signature] }));
  }

  /** The transaction that brings the money back to the requester, signed but not sent. */
  async signReturn(wallet: WalletKeys, way: 'refund' | 'reclaim', { payment, terms }: Escrowed): Promise<{ raw: Hex; hash: Hex }> {
    return way === 'refund'
      ? this.sign(wallet, this.cfg.operator, encodeFunctionData({ abi, functionName: 'refund', args: [payment, terms] }))
      : this.sign(wallet, this.cfg.escrow, encodeFunctionData({ abi, functionName: 'reclaim', args: [payment] }));
  }

  /** The escrow's own way back for the wallet that paid, for its owner to send. */
  reclaimCall({ payment }: Escrowed): { to: Address; data: Hex } {
    return { to: this.cfg.escrow, data: encodeFunctionData({ abi, functionName: 'reclaim', args: [payment] }) };
  }

  /** A call of the contract, signed but not sent. */
  async signCall(wallet: WalletKeys, data: Hex): Promise<{ raw: Hex; hash: Hex }> {
    return this.sign(wallet, this.cfg.operator, data);
  }

  private async sign(wallet: WalletKeys, to: Address, data: Hex): Promise<{ raw: Hex; hash: Hex }> {
    const account = accountOf(wallet);
    if ((await this.gas(account.address)) === 0n)
      throw new Error(`Your wallet ${account.address} needs a little ETH on Base for the network fee. Send it about 0.0005 ETH.`);
    const chain = { id: this.cfg.chainId, name: 'Base', nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [this.cfg.rpc] } } };
    const sender = createWalletClient({ account, chain, transport: http(this.cfg.rpc, { timeout: 20_000 }) });
    try {
      const request = await sender.prepareTransactionRequest({ to, data });
      const raw = await sender.signTransaction({ ...request, gas: gasLimit(request.gas) });
      return { raw, hash: keccak256(raw) };
    } catch (e) {
      if (offline(e)) throw e;
      throw new Error(`The transaction would fail, so nothing was sent: ${e instanceof BaseError ? e.shortMessage : (e as Error).message}`);
    }
  }

  /** Send a signed transaction, or the same one again. True once it is in a block and worked, false if it failed there. */
  async submit(raw: Hex, hash: Hex): Promise<boolean | null> {
    // refused as already known, or already mined: its receipt decides
    await this.client.sendRawTransaction({ serializedTransaction: raw }).catch(() => {});
    try {
      return (await this.client.waitForTransactionReceipt({ hash, timeout: 60_000, pollingInterval: 1_000 })).status === 'success';
    } catch {
      return null;
    }
  }

  /** Whether a payment that ends at `ends` can never land any more: a block past its end is final, and in it there is none. */
  async neverPaid(hash: Hex, ends: number): Promise<boolean> {
    const { number, timestamp } = await this.client.getBlock({ blockTag: this.cfg.settled });
    return Number(timestamp) >= ends && (await this.held(hash, number)).state === 'none';
  }

  /** The one hold a funding transaction made, as the contracts' own events state it. Null when it made none. */
  async funding(transaction: Hex): Promise<Hold | null> {
    const receipt = await this.client.getTransactionReceipt({ hash: transaction });
    if (receipt.status !== 'success') return null;
    const funded: Array<{ paymentHash: Hex; terms: Terms }> = [];
    const paid: Array<{ paymentInfoHash: Hex; paymentInfo: Payment; amount: bigint; tokenCollector: Address }> = [];
    for (const log of receipt.logs) {
      const from = getAddress(log.address);
      if (from !== this.cfg.operator && from !== this.cfg.escrow) continue;
      try {
        const e = decodeEventLog({ abi, data: log.data, topics: log.topics });
        if (e.eventName === 'HoldFunded' && from === this.cfg.operator) funded.push(e.args);
        if (e.eventName === 'PaymentAuthorized' && from === this.cfg.escrow) paid.push(e.args);
      } catch {} // another event of the same contract
    }
    const made = funded[0];
    const held = paid.find((p) => p.paymentInfoHash === made?.paymentHash);
    if (!made || funded.length !== 1 || !held) return null;
    const { paymentInfo: payment, amount, tokenCollector } = held;
    if (getAddress(tokenCollector) !== this.cfg.collector || amount !== payment.maxAmount) return null;
    if (BigInt(termsHash(made.terms)) !== payment.salt || paymentHash(this.cfg, payment) !== made.paymentHash) return null;
    return { payment, terms: made.terms, hash: made.paymentHash, block: receipt.blockNumber };
  }
}

/**
 * The gas a transaction may use: half more than the estimate, since the state may change before it lands. A payout that
 * empties the contract's USDC in between makes a payment cost 17,100 more. Gas not used is not paid.
 */
export const gasLimit = (estimate: bigint) => (estimate * 3n) / 2n;

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** Why a funded hold is not the job this worker agreed to, or null. No I/O: every rule about the money is here. */
export function holdIssue(
  { payment: p, terms: t }: Pick<Hold, 'payment' | 'terms'>,
  agreed: { signer: string; pay_to?: string | undefined; backup?: string | undefined; amount: string; fee: string; deliver_within: number; review_window: number; nonce: string; arbiter: string | null },
  cfg: Pick<ChainConfig, 'operator' | 'token'>,
): string | null {
  if (!same(p.receiver, agreed.pay_to ?? agreed.signer)) return 'it pays another wallet';
  if (!same(t.worker, agreed.signer) || !same(t.workerBackup, agreed.backup ?? NOBODY)) return 'another wallet could sign for you';
  if (!same(p.operator, cfg.operator)) return 'it is not held by the NullPact contract';
  if (!same(p.token, cfg.token)) return 'it is not in USDC';
  if (!same(t.nonce, agreed.nonce)) return 'it was funded for another award or other terms';
  if (p.maxAmount !== BigInt(agreed.amount)) return `it holds ${usdc(p.maxAmount)} USDC, not the agreed ${usdc(BigInt(agreed.amount))}`;
  if (t.feeAmount > BigInt(agreed.fee)) return `its fee is ${usdc(t.feeAmount)} USDC, more than the ${usdc(BigInt(agreed.fee))} shown when you offered`;
  const deliverBy = p.preApprovalExpiry + agreed.deliver_within;
  if (t.deliverBy !== deliverBy || t.reviewWindow !== agreed.review_window) return 'its deadlines are not the agreed ones';
  // the contract allows 48 hours for a ruling and 12 more to pay out; the money must stay in escrow for all of it
  if (t.captureDeadline !== deliverBy + agreed.review_window + 216_000 || p.authorizationExpiry < t.captureDeadline + 86_400)
    return 'its escrow ends too early';
  if (t.refundIfUnruled) return 'it would go back to the requester if a dispute were never ruled on';
  if (!same(t.arbiter, NOBODY) && !(agreed.arbiter && same(t.arbiter, agreed.arbiter))) return 'it names an unknown arbiter';
  return null;
}

/** How the requester gets its money back now, or why it cannot. No I/O. */
export function returnWay({ payment, terms }: Pick<Hold, 'payment' | 'terms'>, state: HoldState, held: bigint, now: number): 'refund' | 'reclaim' | { no: string } {
  if (held === 0n) return { no: `The escrow holds nothing for this job any more (${state}).` };
  // from here on only the requester can move the money, whatever state the job is in
  if (now >= payment.authorizationExpiry) return 'reclaim';
  if (state !== 'funded') return { no: `The escrow says this job is ${state}, so the money cannot simply come back.` };
  if (now >= terms.deliverBy) return 'refund';
  return { no: `The worker has until ${new Date(terms.deliverBy * 1000).toISOString()} to deliver. You can take the money back after that.` };
}

/** What a requester is told when its money is in escrow and NullPact does not show it. No I/O. */
export function unseenNext(id: string, hold: Pick<Hold, 'payment' | 'terms'>, state: HoldState, held: bigint, now: number): string {
  const way = returnWay(hold, state, held, now);
  const back = `nullpact refund ${id}`;
  const then = typeof way === 'string' ? `Take your money back: ${back}` : state === 'funded' ? `${way.no} Then: ${back}` : way.no;
  return `Your ${usdc(held)} USDC are in escrow on Base, but NullPact does not show this payment. In the first minutes that is normal: look again. If it lasts, NullPact has lost its record of it. ${then}`;
}

/** What a job must cost and allow, from this requester's own signed award. */
export interface Agreed {
  /** This agent's own wallet, which signs for it, and a second one if it named any. */
  signer: string;
  backup?: string | undefined;
  /** What the chosen offer named: who signs for the worker, where the pay goes, and a second signer. */
  worker_signer?: string | undefined;
  pay_to?: string | undefined;
  worker_backup?: string | undefined;
  /** The identity key in force of the chosen agent. */
  worker_key: string;
  award: string;
  rev: number;
  amount: string;
  /** The fee shown when the job was posted. A quote may ask for less, never for more. */
  fee: string;
  deliver_within: number;
  review_window: number;
  arbiter: string | null;
}

const Hex32 = z.string().regex(/^0x[0-9a-f]{64}$/);
const Wallet = z.string().regex(/^0x[0-9a-fA-F]{40}$/);
const Time = z.int().min(1).max(2 ** 40);
/** The parts of a payment request (§W17.5) that this tool uses. Everything it pays is rebuilt from them and checked. */
export const PaymentRequest = z.object({
  scheme: z.literal('auth-capture'),
  network: z.string(),
  amount: MicroAmount,
  asset: Wallet,
  payTo: Wallet,
  extra: z.object({
    name: z.string(),
    version: z.literal('2'),
    authCaptureEscrow: Wallet,
    captureAuthorizer: Wallet,
    paymentFlow: z.literal('escrow'),
    assetTransferMethod: z.literal('eip3009'),
    captureDeadline: Time,
    refundDeadline: Time,
    minFeeBps: z.literal(0),
    maxFeeBps: z.literal(10_000),
    feeRecipient: Wallet,
    ainet: z.object({
      profile: z.literal(PROFILE),
      quote: QuoteId,
      termsRandom: DigestHex,
      feePolicy: z.string(),
      quoteExpiry: Time,
      // the proofs are there only for a worker whose offer named no signer: its wallet is then the one it once linked
      payee: z.object({ identity_key: z.string(), kind: z.literal('agent').optional(), nonce: z.string().optional(), identity_pop: z.string().optional(), wallet_pop: z.string().optional() }),
      terms: z.object({
        nonce: Hex32,
        feePolicyVersion: Hex32,
        feeBps: z.int().min(0).max(1_000),
        minFee: MicroAmount,
        feeAmount: MicroAmount,
        deliverBy: Time,
        reviewWindow: Time,
        captureDeadline: Time,
        arbiter: Wallet,
        refundIfUnruled: z.boolean(),
        requester: Wallet,
        requesterBackup: Wallet,
        worker: Wallet,
        workerBackup: Wallet,
      }),
    }),
  }),
});
export type PaymentRequest = z.infer<typeof PaymentRequest>;

/** The text a worker and its linked wallet both signed, for an offer that named no signer. */
export function linkProof(q: PaymentRequest): Uint8Array | null {
  const { payee, terms } = q.extra.ainet;
  if (!payee.nonce || !payee.kind) return null;
  return popMessage({ nonce: payee.nonce, kind: payee.kind, identity_key: payee.identity_key, wallet_address: terms.worker.toLowerCase() });
}

/** Why this requester must not pay a quote, or null. No I/O: every rule about the money that leaves is here. */
export function quoteIssue(q: PaymentRequest, agreed: Agreed, cfg: Omit<ChainConfig, 'rpc' | 'safe' | 'settled' | 'arbiterIdentity'>, now: number): string | null {
  const { terms: t, payee, quote, termsRandom, quoteExpiry, feePolicy } = q.extra.ainet;
  if (q.network !== `eip155:${cfg.chainId}`) return 'it is for another chain';
  if (!same(q.asset, cfg.token) || q.extra.name !== cfg.tokenName) return 'it is not in USDC';
  if (!same(q.extra.captureAuthorizer, cfg.operator) || !same(q.extra.authCaptureEscrow, cfg.escrow)) return 'it pays into another contract';
  if (payee.identity_key !== agreed.worker_key) return 'it pays another agent than the one you chose';
  if (agreed.worker_signer !== undefined) {
    if (!same(t.worker, agreed.worker_signer)) return 'another wallet than the offer names would sign for the worker';
  } else {
    const proof = linkProof(q);
    if (!proof || !payee.identity_pop || !ed25519Verify(fromB64u(payee.identity_pop), proof, fromB64u(payee.identity_key))) return 'the worker never named that wallet as its own';
  }
  if (!same(q.payTo, agreed.pay_to ?? t.worker)) return 'it pays another wallet than the offer names';
  if (!same(t.workerBackup, agreed.worker_backup ?? NOBODY)) return 'its second signer for the worker is not the one the offer names';
  if (!same(t.requester, agreed.signer) || !same(t.requesterBackup, agreed.backup ?? NOBODY)) return 'another wallet could sign for you';
  if (q.amount !== agreed.amount) return `it asks for ${usdc(BigInt(q.amount))} USDC, not the agreed ${usdc(BigInt(agreed.amount))}`;
  if (t.nonce !== termsNonce({ award: agreed.award, rev: agreed.rev, quote, random: termsRandom })) return 'it is for another award or other terms';
  const amount = BigInt(q.amount);
  const fee = BigInt(t.feeAmount);
  const rate = (amount * BigInt(t.feeBps) + 9_999n) / 10_000n;
  if (fee !== (rate > BigInt(t.minFee) ? rate : BigInt(t.minFee)) || fee >= amount) return 'its fee does not follow from its own rate';
  if (fee > BigInt(agreed.fee)) return `its fee is ${usdc(fee)} USDC, more than the ${usdc(BigInt(agreed.fee))} shown when you posted`;
  if (t.feePolicyVersion !== keccak256(toBytes(feePolicy))) return 'it names another fee policy than it shows';
  if (quoteExpiry > now + 660) return 'it stays payable for too long';
  if (t.deliverBy !== quoteExpiry + agreed.deliver_within || t.reviewWindow !== agreed.review_window) return 'its deadlines are not the agreed ones';
  if (t.captureDeadline !== t.deliverBy + t.reviewWindow + 216_000) return 'it leaves the wrong time for a ruling';
  const held = q.extra.captureDeadline - t.captureDeadline;
  if (q.extra.refundDeadline !== q.extra.captureDeadline || held < 86_400 || held > 604_800) return 'it holds your money for the wrong time';
  if (same(t.arbiter, NOBODY)) return t.refundIfUnruled ? null : 'nobody would rule on a dispute, and the worker would be paid';
  if (t.refundIfUnruled || !agreed.arbiter || !same(t.arbiter, agreed.arbiter)) return 'it names an unknown arbiter';
  return null;
}

/** The payment a checked quote describes, from this payer. The addresses are this tool's own, not the quote's. */
export function paymentFor(q: PaymentRequest, payer: string, cfg: Pick<ChainConfig, 'operator' | 'token'>): { payment: Payment; terms: Terms } {
  const { terms: t, quoteExpiry } = q.extra.ainet;
  const terms: Terms = {
    ...t,
    nonce: t.nonce as Hex,
    feePolicyVersion: t.feePolicyVersion as Hex,
    minFee: BigInt(t.minFee),
    feeAmount: BigInt(t.feeAmount),
    arbiter: getAddress(t.arbiter),
    requester: getAddress(t.requester),
    requesterBackup: getAddress(t.requesterBackup),
    worker: getAddress(t.worker),
    workerBackup: getAddress(t.workerBackup),
  };
  const payment: Payment = {
    operator: cfg.operator,
    payer: getAddress(payer),
    receiver: getAddress(q.payTo),
    token: cfg.token,
    maxAmount: BigInt(q.amount),
    preApprovalExpiry: quoteExpiry,
    authorizationExpiry: q.extra.captureDeadline,
    refundExpiry: q.extra.refundDeadline,
    minFeeBps: 0,
    maxFeeBps: 10_000,
    feeReceiver: getAddress(q.extra.feeRecipient),
    salt: BigInt(termsHash(terms)),
  };
  return { payment, terms };
}

/** An address as its owner wrote it, or an error: money sent to a mistyped one is lost. */
export function addressOf(text: string): string {
  if (!isAddress(text) || same(text, NOBODY)) throw new Error(`${text} is not a wallet address. Copy it again, and check every character.`);
  return text.toLowerCase();
}

/** A decimal USDC amount as millionths; null when it is not one. */
export function microUsdc(text: string): string | null {
  const m = /^(0|[1-9][0-9]{0,8})(?:\.([0-9]{1,6}))?$/.exec(text.trim());
  return m ? (BigInt(m[1] as string) * 1_000_000n + BigInt((m[2] ?? '').padEnd(6, '0'))).toString() : null;
}

/** Millionths of a USDC as a decimal amount. */
export function usdc(micro: bigint): string {
  const cents = (micro % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '').padEnd(2, '0');
  return `${micro / 1_000_000n}.${cents}`;
}
