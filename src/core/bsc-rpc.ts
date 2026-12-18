import { bytesToUtf8Strict, equalBytes, hexToBytesStrict, isStrictLowerHex } from './bytes.js';
import { serializeB, type BPublicData } from './crypto.js';
import type { FetchLike } from './zcash-rpc.js';

export const BSC_ALLOWED_ORIGINS = [
  'https://bsc-dataseed.bnbchain.org',
  'https://bsc-rpc.publicnode.com',
  'https://bscrpc.pancakeswap.finance',
] as const;

export type BscAllowedOrigin = (typeof BSC_ALLOWED_ORIGINS)[number];

const ALLOWED_SET = new Set<string>(BSC_ALLOWED_ORIGINS);

export const BSC_ISSUANCE_ORIGINS: readonly [BscAllowedOrigin, BscAllowedOrigin] = [
  'https://bsc-dataseed.bnbchain.org',
  'https://bsc-rpc.publicnode.com',
];

export const BSC_RECHECK_ORIGINS: readonly [BscAllowedOrigin, BscAllowedOrigin] = [
  'https://bsc-rpc.publicnode.com',
  'https://bscrpc.pancakeswap.finance',
];

export const BSC_CHAIN_ID = 56n;
export const BSC_CONTRACTS = {
  zec: '0x1ba42e5193dfa8b03d15dd1b86a3113bbbef8eeb',
  wbnb: '0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c',
  factory: '0xca143ce32fe78f1f7019d7d551a6402fc5350c73',
  pair: '0xfcb75a61c89634b38983ee366810804a4d760d0e',
  bnbUsdFeed: '0x0567f2323251f0aab15c8dfb1967e4e8a7d42aee',
} as const;

const PAD32_ZEC = BSC_CONTRACTS.zec.slice(2).padStart(64, '0');
const PAD32_WBNB = BSC_CONTRACTS.wbnb.slice(2).padStart(64, '0');

export const BSC_FIXED_CALLS = {
  zecSymbol: { to: BSC_CONTRACTS.zec, data: '0x95d89b41' },
  zecDecimals: { to: BSC_CONTRACTS.zec, data: '0x313ce567' },
  zecTotalSupply: { to: BSC_CONTRACTS.zec, data: '0x18160ddd' },
  wbnbDecimals: { to: BSC_CONTRACTS.wbnb, data: '0x313ce567' },
  factoryGetPair: { to: BSC_CONTRACTS.factory, data: `0xe6a43905${PAD32_ZEC}${PAD32_WBNB}` },
  pairFactory: { to: BSC_CONTRACTS.pair, data: '0xc45a0155' },
  pairToken0: { to: BSC_CONTRACTS.pair, data: '0x0dfe1681' },
  pairToken1: { to: BSC_CONTRACTS.pair, data: '0xd21220a7' },
  pairGetReserves: { to: BSC_CONTRACTS.pair, data: '0x0902f1ac' },
  feedDescription: { to: BSC_CONTRACTS.bnbUsdFeed, data: '0x7284e416' },
  feedDecimals: { to: BSC_CONTRACTS.bnbUsdFeed, data: '0x313ce567' },
  feedLatestRoundData: { to: BSC_CONTRACTS.bnbUsdFeed, data: '0xfeaf968c' },
} as const;

const RPC_TIMEOUT_MS = 6000;
const MAX_UINT112 = (1n << 112n) - 1n;
const MAX_UINT80 = (1n << 80n) - 1n;
const MAX_UINT32 = 0xffffffffn;
const TWO_255 = 1n << 255n;
const TWO_256 = 1n << 256n;

export type BscRpcErrorCategory = 'transport' | 'historical_unavailable' | 'format' | 'conflict';

export class BscRpcError extends Error {
  readonly category: BscRpcErrorCategory;
  constructor(category: BscRpcErrorCategory, message: string) {
    super(message);
    this.name = 'BscRpcError';
    this.category = category;
  }
}

export function isBscConflictError(err: unknown): err is BscRpcError {
  return err instanceof BscRpcError && err.category === 'conflict';
}

function isBscFallbackEligibleError(err: unknown): boolean {
  return (
    err instanceof BscRpcError &&
    (err.category === 'transport' || err.category === 'historical_unavailable')
  );
}

/**
 * §2.2 BSC issuance freshness window: hold when blockTime <= nowSec - 120s or blockTime >= nowSec + 30s.
 */
export function isBscFreshForIssuance(bBlockTime: bigint, nowSec: bigint): boolean {
  return bBlockTime > nowSec - 120n && bBlockTime < nowSec + 30n;
}

export function assertAllowedBscOrigin(origin: string): BscAllowedOrigin {
  if (!ALLOWED_SET.has(origin)) {
    throw new Error(`Disallowed BSC RPC origin: ${origin}`);
  }
  return origin as BscAllowedOrigin;
}

function strip0xLower(hex: string): string {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('Expected 0x-prefixed non-empty hex');
  }
  return hex.slice(2).toLowerCase();
}

function decodeHexQuantity(hex: unknown): bigint {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(hex)) {
    throw new Error('Invalid JSON-RPC hex quantity');
  }
  return BigInt(hex);
}

function readWord(hexNoPrefix: string, wordIndex: number): string {
  const start = wordIndex * 64;
  if (hexNoPrefix.length < start + 64) {
    throw new Error('Truncated ABI word');
  }
  return hexNoPrefix.slice(start, start + 64);
}

export function decodeAbiUint(hex: string, maxBits = 256): bigint {
  const clean = strip0xLower(hex);
  if (clean.length !== 64) {
    throw new Error(`Expected 32-byte ABI uint, got ${clean.length / 2} bytes`);
  }
  const v = BigInt('0x' + clean);
  if (maxBits < 256 && v >= 1n << BigInt(maxBits)) {
    throw new Error(`ABI uint overflows uint${maxBits}`);
  }
  return v;
}

export function decodeAbiAddress(hex: string): string {
  const clean = strip0xLower(hex);
  if (clean.length !== 64) {
    throw new Error('Expected 32-byte ABI address');
  }
  if (!/^0{24}[0-9a-f]{40}$/.test(clean)) {
    throw new Error('Non-zero upper padding in ABI address');
  }
  return '0x' + clean.slice(24);
}

export function decodeAbiString(hex: string): string {
  const clean = strip0xLower(hex);
  if (clean.length < 128 || clean.length % 64 !== 0) {
    throw new Error('Invalid ABI string length');
  }
  const offset = BigInt('0x' + readWord(clean, 0));
  if (offset !== 32n) {
    throw new Error('Unexpected ABI string offset');
  }
  const byteLen = BigInt('0x' + readWord(clean, 1));
  const dataHex = clean.slice(128);
  const paddedByteLen = Math.ceil(Number(byteLen) / 32) * 32;
  if (byteLen > 1024n || dataHex.length !== paddedByteLen * 2) {
    throw new Error('ABI string byte length mismatch');
  }
  const strHex = dataHex.slice(0, Number(byteLen) * 2);
  const padHex = dataHex.slice(Number(byteLen) * 2);
  if (!/^0*$/.test(padHex)) {
    throw new Error('Non-zero trailing padding in ABI string');
  }
  return bytesToUtf8Strict(hexToBytesStrict(strHex));
}

export function decodeAbiReserves(hex: string): { r0: bigint; r1: bigint; tp: bigint } {
  const clean = strip0xLower(hex);
  if (clean.length !== 192) {
    throw new Error('Expected 96-byte getReserves ABI payload');
  }
  const r0 = BigInt('0x' + readWord(clean, 0));
  const r1 = BigInt('0x' + readWord(clean, 1));
  const tp = BigInt('0x' + readWord(clean, 2));
  if (r0 > MAX_UINT112 || r1 > MAX_UINT112 || tp > MAX_UINT32) {
    throw new Error('getReserves word overflow');
  }
  return { r0, r1, tp };
}

export function decodeAbiLatestRoundData(hex: string): {
  roundId: bigint;
  answer: bigint;
  startedAt: bigint;
  updatedAt: bigint;
  answeredInRound: bigint;
} {
  const clean = strip0xLower(hex);
  if (clean.length !== 320) {
    throw new Error('Expected 160-byte latestRoundData ABI payload');
  }
  const roundId = BigInt('0x' + readWord(clean, 0));
  const rawAnswer = BigInt('0x' + readWord(clean, 1));
  const answer = rawAnswer >= TWO_255 ? rawAnswer - TWO_256 : rawAnswer;
  const startedAt = BigInt('0x' + readWord(clean, 2));
  const updatedAt = BigInt('0x' + readWord(clean, 3));
  const answeredInRound = BigInt('0x' + readWord(clean, 4));
  if (roundId > MAX_UINT80 || answeredInRound > MAX_UINT80) {
    throw new Error('latestRoundData uint80 overflow');
  }
  return { roundId, answer, startedAt, updatedAt, answeredInRound };
}

export interface BscQuoteResult {
  ok: true;
  pPegUnits: bigint;
  zZatoshi: bigint;
  usdReference: string;
}

export interface BscQuoteFailure {
  ok: false;
  reason: string;
}

/**
 * Exact BigInt PancakeSwap V2 single-pool fee formula per §2.2:
 * - Policy: 0 < 100 * w <= Rw, (blockTime - tp) mod 2^32 <= 86400s,
 *   roundId > 0, answer > 0, 0 < startedAt <= updatedAt <= blockTime,
 *   blockTime - updatedAt <= 3600s.
 * - p = floor(Rz * w * 10000 / ((Rw - w) * 9975)) + 1
 * - z = ceil(p / 10^10)
 */
export function computeBscQuote(b: BPublicData, wWei: bigint): BscQuoteResult | BscQuoteFailure {
  if (wWei <= 0n) return { ok: false, reason: 'Order WBNB amount must be positive' };
  if (b.rz <= 0n || b.rw <= 0n) return { ok: false, reason: 'Zero pool reserve' };
  if (wWei >= b.rw || 100n * wWei > b.rw) {
    return { ok: false, reason: 'Order exceeds 1% pool reserve cap' };
  }
  const poolAge = (b.blockTime - b.tp) & MAX_UINT32;
  if (poolAge > 86_400n) {
    return { ok: false, reason: 'Pool reserve timestamp is stale (>24h)' };
  }
  if (b.roundId <= 0n || b.answer <= 0n) {
    return { ok: false, reason: 'Invalid non-positive Chainlink roundId or answer' };
  }
  if (b.startedAt <= 0n || b.startedAt > b.updatedAt || b.updatedAt > b.blockTime) {
    return { ok: false, reason: 'Invalid Chainlink timestamp ordering' };
  }
  if (b.blockTime - b.updatedAt > 3600n) {
    return { ok: false, reason: 'Chainlink BNB/USD feed is stale (>1h)' };
  }

  const numerator = b.rz * wWei * 10_000n;
  const denominator = (b.rw - wWei) * 9975n;
  const pPegUnits = numerator / denominator + 1n;
  const tenPow10 = 10_000_000_000n;
  const zZatoshi = (pPegUnits + tenPow10 - 1n) / tenPow10;
  if (zZatoshi <= 0n || zZatoshi > 2_100_000_000_000_000n) {
    return { ok: false, reason: 'Computed ZEC zatoshi out of range' };
  }
  return {
    ok: true,
    pPegUnits,
    zZatoshi,
    usdReference: formatUsdReference(wWei, b.answer),
  };
}

/**
 * Formats w * answer / 10^26 rounded half-up to 2 decimal places (display only).
 */
export function formatUsdReference(wWei: bigint, answer1e8: bigint): string {
  const scaled = wWei * answer1e8;
  // Convert 10^26 to cents (10^24 divisor) with half-up rounding
  const div = 10n ** 24n;
  const cents = (scaled + div / 2n) / div;
  const dollars = cents / 100n;
  const rem = (cents % 100n).toString().padStart(2, '0');
  return `$${dollars.toString()}.${rem}`;
}

export function formatTokenUnitsExact(raw: bigint, decimals: number): string {
  const factor = 10n ** BigInt(decimals);
  const whole = raw / factor;
  const frac = (raw % factor).toString().padStart(decimals, '0').replace(/0+$/, '');
  const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return frac.length > 0 ? `${wholeFormatted}.${frac}` : wholeFormatted;
}

export function parseWbnbToWei(amount: string): bigint {
  if (typeof amount !== 'string' || !/^[0-9]+(?:\.[0-9]{1,18})?$/.test(amount)) {
    throw new Error('Invalid WBNB amount');
  }
  const parts = amount.split('.');
  const whole = BigInt(parts[0]!);
  const frac = (parts[1] ?? '').padEnd(18, '0');
  const wei = whole * 10n ** 18n + BigInt(frac);
  if (wei <= 0n) throw new Error('WBNB amount must be positive');
  return wei;
}

export interface JsonRpcRequestItem {
  jsonrpc: '2.0';
  id: number;
  method: string;
  params: unknown[];
}

export interface JsonRpcResponseItem {
  jsonrpc?: string;
  id?: number;
  result?: unknown;
  error?: { code: number; message: string };
}

async function postJsonRpcOnce(
  origin: BscAllowedOrigin,
  payload: JsonRpcRequestItem | JsonRpcRequestItem[],
  fetchFn: FetchLike,
  signal?: AbortSignal
): Promise<unknown> {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(new Error('BSC RPC timeout')), RPC_TIMEOUT_MS);
  const onParentAbort = () => controller.abort(signal?.reason);
  if (signal) {
    if (signal.aborted) {
      clearTimeout(timeoutId);
      throw new Error('Request aborted');
    }
    signal.addEventListener('abort', onParentAbort, { once: true });
  }
  try {
    let res: Response;
    try {
      res = await fetchFn(origin, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        signal: controller.signal,
      });
    } catch (err) {
      throw new BscRpcError(
        'transport',
        err instanceof Error ? err.message : 'BSC RPC network failure'
      );
    }
    if (res.status !== 200) {
      const isTransient = res.status === 408 || res.status === 429 || (res.status >= 500 && res.status <= 599);
      throw new BscRpcError(isTransient ? 'transport' : 'format', `BSC RPC HTTP ${res.status}`);
    }
    try {
      return await res.json();
    } catch (err) {
      throw new BscRpcError(
        'format',
        err instanceof Error ? `Invalid BSC JSON-RPC response: ${err.message}` : 'Invalid BSC JSON-RPC response'
      );
    }
  } finally {
    clearTimeout(timeoutId);
    if (signal) signal.removeEventListener('abort', onParentAbort);
  }
}

function classifyJsonRpcItemError(code: number, message: string): BscRpcErrorCategory {
  if (/missing trie node|state.*not available|pruned|header not found|block not found|unknown block|historical|archive|distance to target block/i.test(message)) {
    return 'historical_unavailable';
  }
  if (code === -32005 || /rate limit|too many requests|timeout|temporarily unavailable|busy|try again/i.test(message)) {
    return 'transport';
  }
  if (code === -32600 || code === -32601 || code === -32602 || code === -32700) {
    return 'format';
  }
  return 'historical_unavailable';
}

export async function callBscJsonRpcBatch(
  origin: string,
  requests: readonly JsonRpcRequestItem[],
  options?: { fetchFn?: FetchLike; signal?: AbortSignal }
): Promise<Map<number, unknown>> {
  const safeOrigin = assertAllowedBscOrigin(origin);
  const fetchFn = options?.fetchFn ?? globalThis.fetch;
  const expectedIds = new Set(requests.map((r) => r.id));
  if (expectedIds.size !== requests.length) {
    throw new BscRpcError('format', 'Duplicate JSON-RPC request ids');
  }

  let lastErr: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    if (options?.signal?.aborted) throw new BscRpcError('transport', 'Request aborted');
    try {
      const body = requests.length === 1 ? requests[0]! : [...requests];
      const raw = await postJsonRpcOnce(safeOrigin, body, fetchFn, options?.signal);
      const items: JsonRpcResponseItem[] = Array.isArray(raw) ? raw : [raw as JsonRpcResponseItem];
      if (items.length !== requests.length) {
        throw new BscRpcError(
          'format',
          `JSON-RPC batch length mismatch: expected ${requests.length}, got ${items.length}`
        );
      }
      const results = new Map<number, unknown>();
      for (const item of items) {
        if (!item || typeof item !== 'object') {
          throw new BscRpcError('format', 'Invalid JSON-RPC response item');
        }
        if (item.jsonrpc !== '2.0') {
          throw new BscRpcError('format', 'Invalid JSON-RPC version');
        }
        if (typeof item.id !== 'number' || !expectedIds.has(item.id)) {
          throw new BscRpcError('format', 'Unexpected JSON-RPC response id');
        }
        if (results.has(item.id)) {
          throw new BscRpcError('format', `Duplicate JSON-RPC response id ${item.id}`);
        }
        if (item.error) {
          const msg = typeof item.error.message === 'string' ? item.error.message : 'RPC error';
          const cat = classifyJsonRpcItemError(item.error.code, msg);
          throw new BscRpcError(cat, `BSC RPC error (${item.error.code}): ${msg}`);
        }
        if (!('result' in item)) {
          throw new BscRpcError('format', 'Missing JSON-RPC result field');
        }
        results.set(item.id, item.result);
      }
      if (results.size !== expectedIds.size) {
        throw new BscRpcError('format', 'Missing JSON-RPC response id(s)');
      }
      return results;
    } catch (err) {
      lastErr = err;
      if (options?.signal?.aborted) throw err;
      const isTransientTransport = err instanceof BscRpcError && err.category === 'transport';
      if (!isTransientTransport) {
        throw err;
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : new BscRpcError('transport', 'BSC RPC batch failed');
}

interface RawBlockHeader {
  number: bigint;
  hashHex: string;
  hashBytes: Uint8Array;
  timestamp: bigint;
}

function parseBlockHeader(raw: unknown, expectedBlockNumber?: bigint): RawBlockHeader {
  if (raw === null) {
    throw new BscRpcError('historical_unavailable', 'BSC block not available on provider');
  }
  if (!raw || typeof raw !== 'object') {
    throw new BscRpcError('format', 'Missing BSC block object');
  }
  const obj = raw as Record<string, unknown>;
  const number = decodeHexQuantity(obj.number);
  const timestamp = decodeHexQuantity(obj.timestamp);
  if (typeof obj.hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(obj.hash)) {
    throw new BscRpcError('format', 'Invalid BSC block hash');
  }
  const hashHex = obj.hash.slice(2).toLowerCase();
  if (!isStrictLowerHex(hashHex, 32)) throw new BscRpcError('format', 'Invalid BSC block hash');
  if (expectedBlockNumber !== undefined && number !== expectedBlockNumber) {
    throw new BscRpcError('conflict', 'BSC block number mismatch');
  }
  return {
    number,
    hashHex,
    hashBytes: hexToBytesStrict(hashHex, 32),
    timestamp,
  };
}

export interface BscProviderObservation {
  origin: BscAllowedOrigin;
  bData: BPublicData;
  bBytes: Uint8Array;
}

/**
 * Reads the exact 12 pinned contract values at a fixed block tag on one BSC provider,
 * plus pre- and post-read block hash verification.
 */
export async function fetchBscAtBlock(
  origin: BscAllowedOrigin,
  blockNumber: bigint,
  options?: { fetchFn?: FetchLike; signal?: AbortSignal }
): Promise<BscProviderObservation> {
  const tag = '0x' + blockNumber.toString(16);

  // Batch 1: chainId + initial block header
  const headMap = await callBscJsonRpcBatch(
    origin,
    [
      { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
      { jsonrpc: '2.0', id: 2, method: 'eth_getBlockByNumber', params: [tag, false] },
    ],
    options
  );
  const chainId = decodeHexQuantity(headMap.get(1));
  if (chainId !== BSC_CHAIN_ID) {
    throw new BscRpcError('conflict', `Wrong BSC chainId: ${chainId.toString()}`);
  }
  const blockBefore = parseBlockHeader(headMap.get(2), blockNumber);

  // 12 fixed eth_calls split in batches of 3 (proven reliable across dataseed, PublicNode, PancakeSwap RPC)
  const callGroups: Array<Array<{ id: number; to: string; data: string }>> = [
    [
      { id: 10, ...BSC_FIXED_CALLS.zecSymbol },
      { id: 11, ...BSC_FIXED_CALLS.zecDecimals },
      { id: 12, ...BSC_FIXED_CALLS.zecTotalSupply },
    ],
    [
      { id: 13, ...BSC_FIXED_CALLS.wbnbDecimals },
      { id: 14, ...BSC_FIXED_CALLS.factoryGetPair },
      { id: 15, ...BSC_FIXED_CALLS.pairFactory },
    ],
    [
      { id: 16, ...BSC_FIXED_CALLS.pairToken0 },
      { id: 17, ...BSC_FIXED_CALLS.pairToken1 },
      { id: 18, ...BSC_FIXED_CALLS.pairGetReserves },
    ],
    [
      { id: 19, ...BSC_FIXED_CALLS.feedDescription },
      { id: 20, ...BSC_FIXED_CALLS.feedDecimals },
      { id: 21, ...BSC_FIXED_CALLS.feedLatestRoundData },
    ],
  ];

  const allResults = new Map<number, string>();
  for (const group of callGroups) {
    const res = await callBscJsonRpcBatch(
      origin,
      group.map((c) => ({
        jsonrpc: '2.0',
        id: c.id,
        method: 'eth_call',
        params: [{ to: c.to, data: c.data }, tag],
      })),
      options
    );
    for (const c of group) {
      const v = res.get(c.id);
      if (typeof v !== 'string' || v === '0x') {
        throw new BscRpcError('conflict', `Empty or invalid eth_call result for call ${c.id}`);
      }
      allResults.set(c.id, v);
    }
  }

  // Final block hash verification to catch mid-read reorgs
  const postMap = await callBscJsonRpcBatch(
    origin,
    [{ jsonrpc: '2.0', id: 30, method: 'eth_getBlockByNumber', params: [tag, false] }],
    options
  );
  const blockAfter = parseBlockHeader(postMap.get(30), blockNumber);
  if (!equalBytes(blockBefore.hashBytes, blockAfter.hashBytes)) {
    throw new BscRpcError('conflict', 'BSC block hash changed during reads');
  }

  // Validate pinned contracts & normalize token0/token1 reserves by address
  const zecSymbol = decodeAbiString(allResults.get(10)!);
  if (zecSymbol !== 'ZEC') throw new BscRpcError('conflict', `Unexpected ZEC symbol "${zecSymbol}"`);

  const zecDecimals = decodeAbiUint(allResults.get(11)!, 8);
  if (zecDecimals !== 18n) throw new BscRpcError('conflict', `Unexpected ZEC decimals ${zecDecimals}`);

  const totalSupply = decodeAbiUint(allResults.get(12)!, 256);
  if (totalSupply <= 0n) throw new BscRpcError('conflict', 'ZEC totalSupply must be positive');

  const wbnbDecimals = decodeAbiUint(allResults.get(13)!, 8);
  if (wbnbDecimals !== 18n) throw new BscRpcError('conflict', `Unexpected WBNB decimals ${wbnbDecimals}`);

  const factoryPair = decodeAbiAddress(allResults.get(14)!);
  if (factoryPair !== BSC_CONTRACTS.pair) {
    throw new BscRpcError('conflict', `Factory getPair mismatch: ${factoryPair}`);
  }

  const pairFactory = decodeAbiAddress(allResults.get(15)!);
  if (pairFactory !== BSC_CONTRACTS.factory) {
    throw new BscRpcError('conflict', `Pair factory mismatch: ${pairFactory}`);
  }

  const token0 = decodeAbiAddress(allResults.get(16)!);
  const token1 = decodeAbiAddress(allResults.get(17)!);
  const { r0, r1, tp } = decodeAbiReserves(allResults.get(18)!);

  let rz: bigint;
  let rw: bigint;
  if (token0 === BSC_CONTRACTS.zec && token1 === BSC_CONTRACTS.wbnb) {
    rz = r0;
    rw = r1;
  } else if (token0 === BSC_CONTRACTS.wbnb && token1 === BSC_CONTRACTS.zec) {
    rz = r1;
    rw = r0;
  } else {
    throw new BscRpcError('conflict', `Unexpected pair tokens: ${token0}, ${token1}`);
  }
  if (rz <= 0n || rw <= 0n) {
    throw new BscRpcError('conflict', 'Zero pair reserve');
  }

  const feedDesc = decodeAbiString(allResults.get(19)!);
  if (feedDesc !== 'BNB / USD') {
    throw new BscRpcError('conflict', `Unexpected Chainlink description "${feedDesc}"`);
  }

  const feedDecimals = decodeAbiUint(allResults.get(20)!, 8);
  if (feedDecimals !== 8n) {
    throw new BscRpcError('conflict', `Unexpected Chainlink decimals ${feedDecimals}`);
  }

  const round = decodeAbiLatestRoundData(allResults.get(21)!);
  if (round.roundId <= 0n || round.answer <= 0n) {
    throw new BscRpcError('conflict', 'Invalid Chainlink roundId or non-positive answer');
  }
  if (round.startedAt <= 0n || round.startedAt > round.updatedAt || round.updatedAt > blockBefore.timestamp) {
    throw new BscRpcError('conflict', 'Invalid Chainlink timestamps relative to block timestamp');
  }

  const bData: BPublicData = {
    chainId,
    blockNumber: blockBefore.number,
    blockHash: blockBefore.hashBytes,
    blockTime: blockBefore.timestamp,
    totalSupply,
    rz,
    rw,
    tp,
    roundId: round.roundId,
    answer: round.answer,
    startedAt: round.startedAt,
    updatedAt: round.updatedAt,
    answeredInRound: round.answeredInRound,
  };

  return {
    origin,
    bData,
    bBytes: serializeB(bData),
  };
}

export type BscConsensusOutcome =
  | { status: 'ok'; bData: BPublicData; bBytes: Uint8Array; origins: BscAllowedOrigin[] }
  | { status: 'mismatch'; reason: string }
  | { status: 'stale'; reason: string }
  | {
      status: 'single_source';
      origin: BscAllowedOrigin;
      bData: BPublicData;
      bBytes: Uint8Array;
      fallbackOrigin?: BscAllowedOrigin;
      reason: string;
    }
  | { status: 'unavailable'; reason: string };

/**
 * Issuance path: dataseed + PublicNode, chainId=0x38, tip diff <= 64, select min(tip) - 12,
 * block time strictly inside (now - 120s, now + 30s) per §2.2, all 12 reads identical.
 */
export async function fetchBscForIssuance(options?: {
  fetchFn?: FetchLike;
  signal?: AbortSignal;
  nowSec?: number;
  origins?: readonly [BscAllowedOrigin, BscAllowedOrigin];
}): Promise<BscConsensusOutcome> {
  const nowSec = BigInt(options?.nowSec ?? Math.floor(Date.now() / 1000));
  const origins = options?.origins ?? BSC_ISSUANCE_ORIGINS;

  const tipResults = await Promise.allSettled(
    origins.map(async (origin) => {
      const m = await callBscJsonRpcBatch(
        origin,
        [
          { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
          { jsonrpc: '2.0', id: 2, method: 'eth_blockNumber', params: [] },
        ],
        options
      );
      const chainId = decodeHexQuantity(m.get(1));
      if (chainId !== BSC_CHAIN_ID) {
        throw new BscRpcError('conflict', `Wrong chainId ${chainId}`);
      }
      const tip = decodeHexQuantity(m.get(2));
      return { origin, tip };
    })
  );

  for (const r of tipResults) {
    if (r.status === 'rejected' && isBscConflictError(r.reason)) {
      return { status: 'mismatch', reason: r.reason.message };
    }
  }

  const okTips = tipResults
    .filter((r): r is PromiseFulfilledResult<{ origin: BscAllowedOrigin; tip: bigint }> => r.status === 'fulfilled')
    .map((r) => r.value);

  if (okTips.length === 0) {
    return { status: 'unavailable', reason: 'Both BSC providers failed to respond' };
  }
  if (okTips.length === 1) {
    const only = okTips[0]!;
    const target = only.tip > 12n ? only.tip - 12n : only.tip;
    try {
      const obs = await fetchBscAtBlock(only.origin, target, options);
      return {
        status: 'single_source',
        origin: only.origin,
        bData: obs.bData,
        bBytes: obs.bBytes,
        reason: 'Only one BSC provider responded',
      };
    } catch (err) {
      if (isBscConflictError(err)) {
        return { status: 'mismatch', reason: err.message };
      }
      return {
        status: 'unavailable',
        reason: err instanceof Error ? err.message : 'Single BSC provider read failed',
      };
    }
  }

  const tipA = okTips[0]!;
  const tipB = okTips[1]!;
  const diff = tipA.tip >= tipB.tip ? tipA.tip - tipB.tip : tipB.tip - tipA.tip;
  if (diff > 64n) {
    return { status: 'mismatch', reason: `BSC tip difference ${diff.toString()} exceeds limit 64` };
  }
  const minTip = tipA.tip < tipB.tip ? tipA.tip : tipB.tip;
  if (minTip < 12n) {
    return { status: 'unavailable', reason: 'BSC block height too low' };
  }
  const targetBlock = minTip - 12n;

  const obsResults = await Promise.allSettled(
    okTips.map((t) => fetchBscAtBlock(t.origin, targetBlock, options))
  );

  for (const r of obsResults) {
    if (r.status === 'rejected' && isBscConflictError(r.reason)) {
      return { status: 'mismatch', reason: r.reason.message };
    }
  }

  const okObs = obsResults
    .filter((r): r is PromiseFulfilledResult<BscProviderObservation> => r.status === 'fulfilled')
    .map((r) => r.value);

  if (okObs.length === 0) {
    return { status: 'unavailable', reason: 'Failed to read BSC contracts from both providers' };
  }
  if (okObs.length === 1) {
    return {
      status: 'single_source',
      origin: okObs[0]!.origin,
      bData: okObs[0]!.bData,
      bBytes: okObs[0]!.bBytes,
      reason: 'Only one BSC provider completed contract reads',
    };
  }

  const obsA = okObs[0]!;
  const obsB = okObs[1]!;
  if (!equalBytes(obsA.bBytes, obsB.bBytes)) {
    return { status: 'mismatch', reason: 'BSC providers disagreed on block or contract state' };
  }
  if (!isBscFreshForIssuance(obsA.bData.blockTime, nowSec)) {
    return { status: 'stale', reason: 'BSC block timestamp outside issuance freshness window' };
  }

  return {
    status: 'ok',
    bData: obsA.bData,
    bBytes: obsA.bBytes,
    origins: [obsA.origin, obsB.origin],
  };
}

/**
 * Historical verification path: PublicNode + PancakeSwap RPC by default.
 * Any consistency conflict (wrong chainId, block hash change, wrong factory/pair/tokens,
 * or differing data) immediately returns 'mismatch' with ZERO fallback suggestion.
 * Fallback to the remaining allowlisted host is offered ONLY when exactly one host failed
 * transport or lacked historical state, while preserving whichever host actually succeeded.
 */
export async function verifyBscHistorical(
  expectedBBytes: Uint8Array,
  targetBlockNumber: bigint,
  options?: {
    fetchFn?: FetchLike;
    signal?: AbortSignal;
    origins?: readonly [BscAllowedOrigin, BscAllowedOrigin];
  }
): Promise<BscConsensusOutcome> {
  const origins = options?.origins ?? BSC_RECHECK_ORIGINS;
  const remainingFallback = BSC_ALLOWED_ORIGINS.find((o) => !origins.includes(o));

  const obsResults = await Promise.allSettled(
    origins.map((origin) => fetchBscAtBlock(origin, targetBlockNumber, options))
  );

  for (const r of obsResults) {
    if (r.status === 'rejected' && isBscConflictError(r.reason)) {
      return { status: 'mismatch', reason: r.reason.message };
    }
  }

  const okObs = obsResults
    .filter((r): r is PromiseFulfilledResult<BscProviderObservation> => r.status === 'fulfilled')
    .map((r) => r.value);

  if (okObs.length === 0) {
    return {
      status: 'unavailable',
      reason: 'Historical BSC contract state unavailable from both providers',
    };
  }
  if (okObs.length === 1) {
    const only = okObs[0]!;
    if (!equalBytes(only.bBytes, expectedBBytes)) {
      return { status: 'mismatch', reason: 'BSC provider disagreed with receipt B bytes' };
    }
    const failed = obsResults.find((r): r is PromiseRejectedResult => r.status === 'rejected');
    const canOfferFallback = Boolean(failed && isBscFallbackEligibleError(failed.reason));
    return {
      status: 'single_source',
      origin: only.origin,
      bData: only.bData,
      bBytes: only.bBytes,
      ...(canOfferFallback && remainingFallback ? { fallbackOrigin: remainingFallback } : {}),
      reason: 'Only one BSC provider confirmed historical contract state',
    };
  }

  const obsA = okObs[0]!;
  const obsB = okObs[1]!;
  if (!equalBytes(obsA.bBytes, obsB.bBytes)) {
    return { status: 'mismatch', reason: 'BSC providers disagreed on historical state' };
  }
  if (!equalBytes(obsA.bBytes, expectedBBytes)) {
    return { status: 'mismatch', reason: 'Receipt B bytes do not match live BSC records' };
  }
  return {
    status: 'ok',
    bData: obsA.bData,
    bBytes: obsA.bBytes,
    origins: [obsA.origin, obsB.origin],
  };
}
