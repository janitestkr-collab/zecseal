import {
  asciiToBytes,
  bytesToUtf8Strict,
  decodeBase64UrlUnpaddedStrict,
  encodeBase64UrlUnpadded,
} from './bytes.js';
import { inspectZip316 } from './zip316.js';

export const MAX_ZATOSHI = 2_100_000_000_000_000n;
export const ZATOSHI_PER_ZEC = 100_000_000n;
export const MAX_ZIP321_URI_BYTES = 16_384;
export const MAX_ZIP302_MEMO_BYTES = 512;
export const ZS1_RAW_MEMO_BYTES = 91;
export const ZS1_B64URL_MEMO_CHARS = 122;

export function parseZecAmountToZatoshi(amount: string, options?: { allowZero?: boolean }): bigint {
  if (typeof amount !== 'string' || amount.length === 0 || amount.length > 64) {
    throw new Error('Invalid ZEC amount string');
  }
  if (!/^[0-9]+(?:\.[0-9]{1,8})?$/.test(amount)) {
    throw new Error('ZEC amount must be a positive decimal with up to 8 fractional digits');
  }
  const parts = amount.split('.');
  const intPart = parts[0]!;
  const fracPart = (parts[1] ?? '').padEnd(8, '0');
  const zatoshi = BigInt(intPart) * ZATOSHI_PER_ZEC + BigInt(fracPart);
  if (!options?.allowZero && zatoshi <= 0n) {
    throw new Error('ZEC amount must be positive');
  }
  if (zatoshi > MAX_ZATOSHI) {
    throw new Error('ZEC amount exceeds 21,000,000 ZEC maximum');
  }
  return zatoshi;
}

export function formatZatoshiToZec(zatoshi: bigint): string {
  if (zatoshi <= 0n || zatoshi > MAX_ZATOSHI) {
    throw new RangeError('Zatoshi out of valid range');
  }
  const intPart = zatoshi / ZATOSHI_PER_ZEC;
  const fracPart = (zatoshi % ZATOSHI_PER_ZEC).toString().padStart(8, '0').replace(/0+$/, '');
  return fracPart.length > 0 ? `${intPart.toString()}.${fracPart}` : intPart.toString();
}

export interface Zs1MemoParts {
  salt: Uint8Array;
  m: Uint8Array;
  saltB64: string;
  mB64: string;
  memoText: string;
  memoParam: string;
}

export function buildZs1Memo(salt32: Uint8Array, m32: Uint8Array): Zs1MemoParts {
  if (salt32.length !== 32 || m32.length !== 32) {
    throw new Error('ZS1 memo requires exact 32-byte salt and 32-byte M');
  }
  const saltB64 = encodeBase64UrlUnpadded(salt32);
  const mB64 = encodeBase64UrlUnpadded(m32);
  if (saltB64.length !== 43 || mB64.length !== 43) {
    throw new Error('Unexpected base64url length for 32-byte value');
  }
  const memoText = `ZS1.${saltB64}.${mB64}`;
  const rawBytes = asciiToBytes(memoText);
  if (rawBytes.length !== ZS1_RAW_MEMO_BYTES) {
    throw new Error('Unexpected ZS1 memo byte length');
  }
  const memoParam = encodeBase64UrlUnpadded(rawBytes);
  if (memoParam.length !== ZS1_B64URL_MEMO_CHARS) {
    throw new Error('Unexpected ZS1 base64url memo parameter length');
  }
  return { salt: salt32, m: m32, saltB64, mB64, memoText, memoParam };
}

export function padMemoTo512(rawBytes: Uint8Array): Uint8Array {
  if (rawBytes.length > MAX_ZIP302_MEMO_BYTES) {
    throw new Error('Memo exceeds 512 bytes');
  }
  const padded = new Uint8Array(MAX_ZIP302_MEMO_BYTES);
  padded.set(rawBytes, 0);
  return padded;
}

export type Zip302MemoClassification =
  | { kind: 'zs1'; text: string; salt: Uint8Array; m: Uint8Array; saltB64: string; mB64: string; padded512: Uint8Array }
  | { kind: 'utf8_text'; text: string; padded512: Uint8Array }
  | { kind: 'empty'; padded512: Uint8Array }
  | { kind: 'proprietary_binary'; firstByte: number }
  | { kind: 'arbitrary_binary'; firstByte: number }
  | { kind: 'reserved'; firstByte: number }
  | { kind: 'invalid'; reason: string };

export function inspectZip302MemoBytes(rawBytes: Uint8Array): Zip302MemoClassification {
  if (rawBytes.length === 0) {
    return { kind: 'invalid', reason: 'Empty memo byte sequence' };
  }
  if (rawBytes.length > MAX_ZIP302_MEMO_BYTES) {
    return { kind: 'invalid', reason: 'Memo exceeds 512 bytes' };
  }
  const first = rawBytes[0]!;
  if (first === 0xf6) {
    for (let i = 1; i < rawBytes.length; i++) {
      if (rawBytes[i] !== 0) {
        return { kind: 'invalid', reason: 'Empty-memo marker 0xF6 followed by non-zero bytes' };
      }
    }
    return { kind: 'empty', padded512: padMemoTo512(rawBytes) };
  }
  if (first === 0xf5) {
    return { kind: 'proprietary_binary', firstByte: first };
  }
  if (first === 0xff) {
    return { kind: 'arbitrary_binary', firstByte: first };
  }
  if (first >= 0xf7 && first <= 0xfe) {
    return { kind: 'reserved', firstByte: first };
  }

  // <= 0xF4: UTF-8 text per ZIP-302; strip trailing 0x00 padding
  let end = rawBytes.length;
  while (end > 0 && rawBytes[end - 1] === 0x00) {
    end--;
  }
  const content = rawBytes.subarray(0, end);
  let text: string;
  try {
    text = bytesToUtf8Strict(content);
  } catch {
    return { kind: 'invalid', reason: 'Invalid UTF-8 in ZIP-302 text memo' };
  }

  // Reject interior NUL bytes for ZS1
  if (content.includes(0x00)) {
    return { kind: 'utf8_text', text, padded512: padMemoTo512(rawBytes) };
  }

  const match = /^ZS1\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$/.exec(text);
  if (match && content.length === ZS1_RAW_MEMO_BYTES) {
    try {
      const salt = decodeBase64UrlUnpaddedStrict(match[1]!);
      const m = decodeBase64UrlUnpaddedStrict(match[2]!);
      if (salt.length === 32 && m.length === 32) {
        return {
          kind: 'zs1',
          text,
          salt,
          m,
          saltB64: match[1]!,
          mB64: match[2]!,
          padded512: padMemoTo512(rawBytes),
        };
      }
    } catch {
      return { kind: 'invalid', reason: 'Malformed ZS1 base64url components' };
    }
  }

  return { kind: 'utf8_text', text, padded512: padMemoTo512(rawBytes) };
}

export function parseZs1MemoTextStrict(text: string): Zs1MemoParts {
  const bytes = new TextEncoder().encode(text);
  const inspected = inspectZip302MemoBytes(bytes);
  if (inspected.kind !== 'zs1') {
    throw new Error('Memo is not a valid ZS1.<salt43>.<M43> memo');
  }
  return buildZs1Memo(inspected.salt, inspected.m);
}

export function formatZip321SinglePaymentUri(ua: string, zatoshi: bigint, memoParam: string): string {
  const uaInfo = inspectZip316(ua);
  if (!uaInfo.ok || !uaInfo.canIssueMainnetUa) {
    throw new Error('Cannot format ZIP-321 URI for non-issuable address');
  }
  const decodedMemo = decodeBase64UrlUnpaddedStrict(memoParam);
  const memoInfo = inspectZip302MemoBytes(decodedMemo);
  if (memoInfo.kind !== 'zs1') {
    throw new Error('Cannot format ZIP-321 URI without valid ZS1 memo');
  }
  const amountStr = formatZatoshiToZec(zatoshi);
  return `zcash:${uaInfo.normalized}?amount=${amountStr}&memo=${memoParam}`;
}

export type Zip321ParseResult =
  | {
      ok: true;
      address: string;
      zatoshi: bigint;
      amountCanonical: string;
      memoParam: string;
      memo: Extract<Zip302MemoClassification, { kind: 'zs1' }>;
      canonicalUri: string;
    }
  | {
      ok: false;
      code: 'INVALID_URI' | 'INVALID_REQUIRED_PARAM' | 'UNSUPPORTED_PROFILE' | 'TRANSPARENT_OR_UNSUPPORTED_ADDRESS';
      message: string;
    };

function isValidParamIndex(idx: string): boolean {
  if (!/^[1-9][0-9]*$/.test(idx)) return false;
  const n = Number(idx);
  return Number.isSafeInteger(n) && n >= 1 && n <= 2100;
}

function looksTransparentOrSprout(addr: string): boolean {
  const lower = addr.toLowerCase();
  return lower.startsWith('t1') || lower.startsWith('t3') || lower.startsWith('tm') || lower.startsWith('t2') || lower.startsWith('zc') || lower.startsWith('zt');
}

export function parseZip321Uri(uri: string): Zip321ParseResult {
  if (typeof uri !== 'string' || uri.length === 0) {
    return { ok: false, code: 'INVALID_URI', message: 'Empty URI' };
  }
  const byteLen = new TextEncoder().encode(uri).length;
  if (byteLen > MAX_ZIP321_URI_BYTES) {
    return { ok: false, code: 'INVALID_URI', message: 'URI exceeds 16 KiB limit' };
  }
  if (/[\s\x00-\x1f\x7f]/.test(uri)) {
    return { ok: false, code: 'INVALID_URI', message: 'URI contains whitespace or control characters' };
  }
  if (uri.includes('#')) {
    return { ok: false, code: 'INVALID_URI', message: 'URI fragments are not allowed' };
  }
  if (!uri.slice(0, 6).toLowerCase().startsWith('zcash:')) {
    return { ok: false, code: 'INVALID_URI', message: 'URI must use zcash: scheme' };
  }
  const rest = uri.slice(6);
  if (rest.startsWith('//')) {
    return { ok: false, code: 'INVALID_URI', message: 'zcash:// authority syntax is invalid in ZIP-321' };
  }

  const qIdx = rest.indexOf('?');
  const pathAddr = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  const query = qIdx >= 0 ? rest.slice(qIdx + 1) : '';

  const seenKeys = new Set<string>();
  const addressesByIdx = new Map<string, string>();
  const paramsByIdx = new Map<string, Map<string, string>>();

  if (pathAddr.length > 0) {
    addressesByIdx.set('', pathAddr);
  }

  if (qIdx >= 0) {
    if (query.length === 0) {
      return { ok: false, code: 'INVALID_URI', message: 'Empty query string' };
    }
    const pairs = query.split('&');
    for (const pair of pairs) {
      const eq = pair.indexOf('=');
      if (eq <= 0) {
        return { ok: false, code: 'INVALID_URI', message: 'Malformed query parameter' };
      }
      const rawKey = pair.slice(0, eq);
      const rawVal = pair.slice(eq + 1);
      if (seenKeys.has(rawKey)) {
        return { ok: false, code: 'INVALID_URI', message: `Duplicate parameter "${rawKey}"` };
      }
      seenKeys.add(rawKey);

      const dotIdx = rawKey.indexOf('.');
      const baseKey = dotIdx >= 0 ? rawKey.slice(0, dotIdx) : rawKey;
      const paramIdx = dotIdx >= 0 ? rawKey.slice(dotIdx + 1) : '';
      if (dotIdx >= 0 && !isValidParamIndex(paramIdx)) {
        return { ok: false, code: 'INVALID_URI', message: `Invalid parameter index "${paramIdx}"` };
      }
      if (!/^[a-zA-Z0-9+-]+$/.test(baseKey)) {
        return { ok: false, code: 'INVALID_URI', message: `Invalid parameter name "${baseKey}"` };
      }

      if (baseKey === 'address') {
        if (rawVal.length === 0) {
          return { ok: false, code: 'INVALID_URI', message: 'Empty address parameter' };
        }
        if (addressesByIdx.has(paramIdx)) {
          return { ok: false, code: 'INVALID_URI', message: 'Duplicate address for same payment index' };
        }
        addressesByIdx.set(paramIdx, rawVal);
      } else {
        let bucket = paramsByIdx.get(paramIdx);
        if (!bucket) {
          bucket = new Map();
          paramsByIdx.set(paramIdx, bucket);
        }
        bucket.set(baseKey, rawVal);
      }
    }
  }

  // Validate per-index rules before profile classification
  const knownOptionalKeys = new Set(['amount', 'memo', 'label', 'message']);
  for (const [idx, bucket] of paramsByIdx.entries()) {
    // Reject params without an address for that index
    if (!addressesByIdx.has(idx)) {
      return { ok: false, code: 'INVALID_URI', message: `Parameters present without address for index "${idx || '0'}"` };
    }
    // Check req-* keys and amount + req-asset violation
    const hasAmount = bucket.has('amount');
    const hasReqAsset = bucket.has('req-asset');
    if (hasAmount && hasReqAsset) {
      return { ok: false, code: 'INVALID_URI', message: 'amount and req-asset cannot both be specified' };
    }
    for (const key of bucket.keys()) {
      if (key.startsWith('req-')) {
        if (key === 'req-asset') continue; // handled below as unsupported profile
        return { ok: false, code: 'INVALID_REQUIRED_PARAM', message: `Unsupported required parameter "${key}"` };
      }
    }
  }

  if (addressesByIdx.size === 0) {
    return { ok: false, code: 'INVALID_URI', message: 'No address in ZIP-321 URI' };
  }

  // Check transparent/Sprout + memo violation on any index
  for (const [idx, addr] of addressesByIdx.entries()) {
    const bucket = paramsByIdx.get(idx);
    if (looksTransparentOrSprout(addr)) {
      if (bucket?.has('memo')) {
        return { ok: false, code: 'INVALID_URI', message: 'Transparent or Sprout address cannot carry a memo' };
      }
      return { ok: false, code: 'TRANSPARENT_OR_UNSUPPORTED_ADDRESS', message: 'Transparent or Sprout addresses are not supported' };
    }
  }

  // Distinguish valid multi-payment or extra optional fields / req-asset as UNSUPPORTED_PROFILE
  if (addressesByIdx.size > 1 || !addressesByIdx.has('')) {
    return { ok: false, code: 'UNSUPPORTED_PROFILE', message: 'Multi-payment or indexed ZIP-321 URIs are outside ZecSeal single-payment profile' };
  }

  const mainBucket = paramsByIdx.get('') ?? new Map<string, string>();
  if (mainBucket.has('req-asset')) {
    return { ok: false, code: 'UNSUPPORTED_PROFILE', message: 'Non-ZEC req-asset URIs are outside ZecSeal profile' };
  }
  for (const key of mainBucket.keys()) {
    if (key === 'label' || key === 'message' || !knownOptionalKeys.has(key)) {
      return { ok: false, code: 'UNSUPPORTED_PROFILE', message: `Optional parameter "${key}" is outside ZecSeal single-payment profile` };
    }
  }

  const rawAddress = addressesByIdx.get('')!;
  // Do NOT percent-decode address, amount, or memo
  if (rawAddress.includes('%') || rawAddress.includes('+')) {
    return { ok: false, code: 'INVALID_URI', message: 'Address must not be percent-encoded' };
  }

  const uaInfo = inspectZip316(rawAddress);
  if (!uaInfo.ok || !uaInfo.canIssueMainnetUa) {
    return {
      ok: false,
      code: 'TRANSPARENT_OR_UNSUPPORTED_ADDRESS',
      message: uaInfo.ok ? `Address blocked for issuance (${uaInfo.blockReason})` : uaInfo.message,
    };
  }

  const rawAmount = mainBucket.get('amount');
  if (rawAmount === undefined) {
    return { ok: false, code: 'INVALID_URI', message: 'Missing amount parameter' };
  }
  if (rawAmount.includes('%') || rawAmount.includes('+')) {
    return { ok: false, code: 'INVALID_URI', message: 'Amount must not be percent-encoded or signed' };
  }
  let zatoshi: bigint;
  try {
    zatoshi = parseZecAmountToZatoshi(rawAmount);
  } catch (err) {
    return { ok: false, code: 'INVALID_URI', message: err instanceof Error ? err.message : 'Invalid amount' };
  }

  const rawMemo = mainBucket.get('memo');
  if (rawMemo === undefined) {
    return { ok: false, code: 'INVALID_URI', message: 'Missing memo parameter' };
  }
  let decodedMemo: Uint8Array;
  try {
    decodedMemo = decodeBase64UrlUnpaddedStrict(rawMemo);
  } catch (err) {
    return { ok: false, code: 'INVALID_URI', message: err instanceof Error ? err.message : 'Invalid memo base64url' };
  }

  const memoInfo = inspectZip302MemoBytes(decodedMemo);
  if (memoInfo.kind !== 'zs1') {
    return { ok: false, code: 'INVALID_URI', message: 'Memo is not a valid ZS1 commitment memo' };
  }

  const amountCanonical = formatZatoshiToZec(zatoshi);
  const canonicalUri = `zcash:${uaInfo.normalized}?amount=${amountCanonical}&memo=${rawMemo}`;

  return {
    ok: true,
    address: uaInfo.normalized,
    zatoshi,
    amountCanonical,
    memoParam: rawMemo,
    memo: memoInfo,
    canonicalUri,
  };
}
