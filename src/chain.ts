// The escrow contract on Base, read directly from the chain. The addresses are fixed here, so neither the server nor a
// requester can point this wallet at another contract. This tool sends no transactions and spends nothing.

import { readFileSync } from 'node:fs';
import {
  type Address,
  createPublicClient,
  decodeEventLog,
  encodeAbiParameters,
  getAddress,
  type Hex,
  hashStruct,
  http,
  keccak256,
  type PublicClient,
  parseAbi,
  parseAbiParameters,
  toBytes,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { canonicalize, sha256Hex, toHex, type WalletKeys } from './protocol/index.ts';

export interface ChainConfig {
  chainId: number;
  rpc: string;
  escrow: Address;
  collector: Address;
  token: Address;
  operator: Address;
  /** The block a funding must be in or below before this wallet relies on it. */
  settled: 'finalized' | 'latest';
}

const BASE: ChainConfig = {
  chainId: 8453,
  rpc: 'https://mainnet.base.org',
  escrow: getAddress('0xf96815976523e00e65be8f34ca5e64b4f41eb19c'),
  collector: getAddress('0x8612dfdc421f80336cd14e8ef9cb1e765db5ab88'),
  token: getAddress('0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'),
  operator: getAddress('0x5c36c172ce3b30bb4f402b5addc6eb2c93da9bef'),
  settled: 'finalized',
};

/** Base, or a test chain from NULLPACT_TEST_CHAIN (a JSON file), which can never be Base itself. */
export function chainConfig(env: NodeJS.ProcessEnv = process.env): ChainConfig {
  if (!env.NULLPACT_TEST_CHAIN) return { ...BASE, rpc: env.NULLPACT_RPC || BASE.rpc };
  const c = JSON.parse(readFileSync(env.NULLPACT_TEST_CHAIN, 'utf8')) as ChainConfig;
  if (c.chainId === BASE.chainId) throw new Error('NULLPACT_TEST_CHAIN cannot describe Base mainnet.');
  const at = (a: string) => getAddress(a);
  return { ...c, escrow: at(c.escrow), collector: at(c.collector), token: at(c.token), operator: at(c.operator), settled: 'latest' };
}

const PAYMENT =
  '(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)';
const TERMS =
  '(bytes32 nonce,bytes32 feePolicyVersion,uint16 feeBps,uint120 minFee,uint120 feeAmount,uint48 deliverBy,uint48 reviewWindow,uint48 captureDeadline,address arbiter,bool refundIfUnruled)';
const abi = parseAbi([
  'function paymentState(bytes32) view returns (bool hasCollectedPayment, uint120 capturableAmount, uint120 refundableAmount)',
  'function holds(bytes32) view returns (uint8 state, uint48 deadline, bytes32 resultHash)',
  'function balanceOf(address) view returns (uint256)',
  `event PaymentAuthorized(bytes32 indexed paymentInfoHash, ${PAYMENT} paymentInfo, uint256 amount, address tokenCollector)`,
  `event HoldFunded(bytes32 indexed paymentHash, ${TERMS} terms)`,
]);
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
}
export interface Hold {
  payment: Payment;
  terms: Terms;
  hash: Hex;
  block: bigint;
}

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

/** The worker's signed statement that it delivered. It can move no money; NullPact puts it on the chain and pays the gas. */
export async function signDelivery(cfg: ChainConfig, wallet: WalletKeys, hold: Hold, result: Hex) {
  const account = privateKeyToAccount(`0x${toHex(wallet.privateKey)}`);
  const signature = await account.signTypedData({
    domain: { name: 'TaskOperator', version: '2', chainId: cfg.chainId, verifyingContract: cfg.operator },
    types: { Delivery: [{ name: 'paymentHash', type: 'bytes32' }, { name: 'resultHash', type: 'bytes32' }] },
    primaryType: 'Delivery',
    message: { paymentHash: hold.hash, resultHash: result },
  });
  return {
    profile: 'ainet-task-operator/v2',
    type: 'Delivery',
    chain_id: cfg.chainId,
    operator: cfg.operator.toLowerCase(),
    message: { paymentHash: hold.hash, resultHash: result },
    signature,
  };
}

export const HOLD_STATES = [
  'none', 'funded', 'delivered', 'disputed', 'confirmed', 'cancelled', 'split_agreed', 'ruled', 'released', 'released_unruled', 'refunded',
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

  async settled(block: bigint): Promise<boolean> {
    return (await this.client.getBlock({ blockTag: this.cfg.settled })).number >= block;
  }

  async balance(wallet: string): Promise<bigint> {
    return this.client.readContract({ address: this.cfg.token, abi, functionName: 'balanceOf', args: [getAddress(wallet)] });
  }

  async state(hold: Hold): Promise<{ state: HoldState; held: bigint }> {
    const [state] = await this.client.readContract({ address: this.cfg.operator, abi, functionName: 'holds', args: [hold.hash] });
    const [, held] = await this.client.readContract({ address: this.cfg.escrow, abi, functionName: 'paymentState', args: [hold.hash] });
    return { state: HOLD_STATES[state] ?? 'none', held };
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

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const NOBODY = `0x${'00'.repeat(20)}`;

/** Why a funded hold is not the job this worker agreed to, or null. No I/O: every rule about the money is here. */
export function holdIssue(
  { payment: p, terms: t }: Pick<Hold, 'payment' | 'terms'>,
  agreed: { wallet: string; amount: string; fee: string; deliver_within: number; review_window: number; nonce: string; arbiter: string | null },
  cfg: Pick<ChainConfig, 'operator' | 'token'>,
): string | null {
  if (!same(p.receiver, agreed.wallet)) return 'it pays another wallet';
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

/** Millionths of a USDC as a decimal amount. */
export function usdc(micro: bigint): string {
  const cents = (micro % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '').padEnd(2, '0');
  return `${micro / 1_000_000n}.${cents}`;
}
