import {
  bytesToHex,
  decodeBase64UrlUnpaddedStrict,
  encodeBase64UrlUnpadded,
  equalBytes,
  wipeBytes,
} from './bytes.js';
import { computeBscQuote, isBscFreshForIssuance } from './bsc-rpc.js';
import {
  ackSigningMessage,
  computeK,
  computeM,
  generateEphemeralKeypair,
  generateRandomBytes,
  parseBscAccountToBytes,
  requestSigningMessage,
  serializeB,
  serializeZ,
  signZcashMessage,
  verifyZecSealSignature,
  type BPublicData,
  type ReceiptMode,
  type ZPublicData,
} from './crypto.js';
import {
  parseReceiptJsonStrict,
  serializeReceiptJson,
  verifyReceiptLocal,
  type ParsedReceipt,
  type ZecSealReceipt,
} from './receipt.js';
import { isZcashFreshForIssuance } from './zcash-rpc.js';
import { inspectZip316 } from './zip316.js';
import {
  buildZs1Memo,
  formatZip321SinglePaymentUri,
  inspectZip302MemoBytes,
  MAX_ZIP302_MEMO_BYTES,
  padMemoTo512,
  parseZecAmountToZatoshi,
  parseZip321Uri,
  parseZs1MemoTextStrict,
} from './zip321.js';

export const REQUEST_EXPIRY_WINDOW_SEC = 600n;

export function checkIssuanceFreshness(
  zTime: bigint,
  bBlockTime: bigint,
  nowSec: bigint = BigInt(Math.floor(Date.now() / 1000))
): { ok: true } | { ok: false; reason: string } {
  if (!isZcashFreshForIssuance(zTime, nowSec)) {
    return { ok: false, reason: 'Zcash block timestamp is outside issuance freshness window.' };
  }
  if (!isBscFreshForIssuance(bBlockTime, nowSec)) {
    return { ok: false, reason: 'BSC block timestamp is outside issuance freshness window.' };
  }
  if (isRequestExpired(bBlockTime, nowSec)) {
    return { ok: false, reason: 'Request expired. Create a new request.' };
  }
  return { ok: true };
}

export interface IssueReceiptParams {
  mode: ReceiptMode;
  ua: string;
  bscAccount: string;
  wWei: bigint;
  /** For real 'order' mode, merchant must independently provide agreed ZEC zatoshi matching pool quote z */
  agreedZatoshi?: bigint;
  zData: ZPublicData;
  bData: BPublicData;
  /** Wall-clock UTC seconds used to enforce Z/B issuance freshness and 600s expiry right before signing */
  nowSec?: bigint | number;
  customRng?: (n: number) => Uint8Array;
}

export interface IssuedReceiptBundle {
  receipt: ZecSealReceipt;
  receiptJson: string;
  /** Ephemeral secret key kept ONLY in worker memory for optional same-tab merchant acknowledgment (order mode) */
  ephemeralSecretKey: Uint8Array | null;
  mB64: string;
  saltB64: string;
  memoText: string;
  memoParam: string;
  /** Never displayed or linked in UI for 'sample' mode; preserved in memory for local sample detail check */
  paymentUri: string;
  zZatoshi: bigint;
  usdReference: string;
  expiresAtSec: bigint;
}

export function issueReceipt(params: IssueReceiptParams): IssuedReceiptBundle {
  const uaInfo = inspectZip316(params.ua);
  if (!uaInfo.ok || !uaInfo.canIssueMainnetUa) {
    throw new Error(uaInfo.ok ? `Address blocked: ${uaInfo.blockReason}` : uaInfo.message);
  }
  if (params.mode === 'order' && uaInfo.isPublicExample) {
    throw new Error('Public example Zcash address cannot be used for a live order');
  }
  parseBscAccountToBytes(params.bscAccount);

  const quote = computeBscQuote(params.bData, params.wWei);
  if (!quote.ok) {
    throw new Error(quote.reason);
  }

  const zZatoshi = quote.zZatoshi;
  if (params.mode === 'order') {
    if (params.agreedZatoshi === undefined || params.agreedZatoshi !== zZatoshi) {
      throw new Error('The agreed amount differs from the pool reference.');
    }
  }

  // Re-check Z and B issuance freshness + 600s request expiry right before generating keys or signing
  const nowSec =
    params.nowSec !== undefined ? BigInt(params.nowSec) : BigInt(Math.floor(Date.now() / 1000));
  const freshness = checkIssuanceFreshness(params.zData.time, params.bData.blockTime, nowSec);
  if (!freshness.ok) {
    throw new Error(freshness.reason);
  }

  const zBytes = serializeZ(params.zData);
  const bBytes = serializeB(params.bData);

  const salt = generateRandomBytes(32, params.customRng);
  const { secretKey, publicKey } = generateEphemeralKeypair(params.customRng);

  const kBytes = computeK({
    salt,
    bscAccount: params.bscAccount,
    w: params.wWei,
    z: zZatoshi,
    ua: uaInfo.normalized,
  });
  const mBytes = computeM(params.mode, publicKey, zBytes, bBytes, kBytes);

  const memo = buildZs1Memo(salt, mBytes);
  const paymentUri = formatZip321SinglePaymentUri(uaInfo.normalized, zZatoshi, memo.memoParam);

  // Round-trip parse & verify URI consistency before signing
  const reparsed = parseZip321Uri(paymentUri);
  if (!reparsed.ok) {
    wipeBytes(secretKey);
    throw new Error(`Issued URI failed round-trip check: ${reparsed.message}`);
  }
  if (
    reparsed.address !== uaInfo.normalized ||
    reparsed.zatoshi !== zZatoshi ||
    !equalBytes(reparsed.memo.salt, salt) ||
    !equalBytes(reparsed.memo.m, mBytes)
  ) {
    wipeBytes(secretKey);
    throw new Error('Issued URI round-trip values diverged');
  }

  const reqMsg = requestSigningMessage(mBytes);
  const reqSigBytes = signZcashMessage(reqMsg, secretKey);

  const receipt: ZecSealReceipt = {
    v: '1',
    mode: params.mode,
    kind: 'request',
    z: bytesToHex(zBytes),
    b: bytesToHex(bBytes),
    k: bytesToHex(kBytes),
    pk: bytesToHex(publicKey),
    requestSig: bytesToHex(reqSigBytes),
  };
  const receiptJson = serializeReceiptJson(receipt);

  // Self-verify using both Noir SDK and noble before returning
  const selfVerify = verifyReceiptLocal(receiptJson);
  if (!selfVerify.ok) {
    wipeBytes(secretKey);
    throw new Error(`Self-verification failed: ${selfVerify.errorMessage}`);
  }

  // Sample mode never keeps signing key (sample cannot sign ack)
  let keptKey: Uint8Array | null = null;
  if (params.mode === 'order') {
    keptKey = secretKey;
  } else {
    wipeBytes(secretKey);
  }

  return {
    receipt,
    receiptJson,
    ephemeralSecretKey: keptKey,
    mB64: memo.mB64,
    saltB64: memo.saltB64,
    memoText: memo.memoText,
    memoParam: memo.memoParam,
    paymentUri,
    zZatoshi,
    usdReference: quote.usdReference,
    expiresAtSec: params.bData.blockTime + REQUEST_EXPIRY_WINDOW_SEC,
  };
}

export function isRequestExpired(bBlockTime: bigint, nowSec: bigint): boolean {
  return nowSec > bBlockTime + REQUEST_EXPIRY_WINDOW_SEC;
}

/**
 * Extracts a 32-byte saved reference M from either:
 * - exact 43-char base64url M
 * - full ZS1.<salt43>.<M43> memo string
 * - full ZIP-321 payment URI carrying a ZS1 memo
 * Rejects short/abbreviated references or non-canonical values.
 */
export function extractSavedReferenceM(input: string): Uint8Array | null {
  const trimmed = input.trim();
  if (trimmed.length === 0) return null;

  if (trimmed.length === 43 && /^[A-Za-z0-9_-]{43}$/.test(trimmed)) {
    try {
      const m = decodeBase64UrlUnpaddedStrict(trimmed);
      return m.length === 32 ? m : null;
    } catch {
      return null;
    }
  }

  if (trimmed.startsWith('ZS1.')) {
    try {
      const parsed = parseZs1MemoTextStrict(trimmed);
      return parsed.m;
    } catch {
      return null;
    }
  }

  if (trimmed.slice(0, 6).toLowerCase() === 'zcash:') {
    const uriRes = parseZip321Uri(trimmed);
    return uriRes.ok ? uriRes.memo.m : null;
  }

  return null;
}

export type ReferenceCompareResult =
  | { status: 'missing' }
  | { status: 'invalid_format' }
  | { status: 'match'; mB64: string }
  | { status: 'mismatch' };

export function compareSavedReference(parsed: ParsedReceipt, savedReferenceInput: string): ReferenceCompareResult {
  const trimmed = savedReferenceInput.trim();
  if (trimmed.length === 0) return { status: 'missing' };
  const refM = extractSavedReferenceM(trimmed);
  if (!refM) return { status: 'invalid_format' };
  if (equalBytes(refM, parsed.mBytes)) {
    return { status: 'match', mB64: encodeBase64UrlUnpadded(parsed.mBytes) };
  }
  return { status: 'mismatch' };
}

export interface PrivateDetailCheckResult {
  ok: boolean;
  failureKind?: 'reference' | 'details';
  reason?: string;
  zZatoshi?: bigint;
  usdReference?: string;
}

/**
 * Full private order detail comparison (Holding Scenario 3 in §2.5):
 * If any non-empty separate savedReference is supplied alongside private details,
 * validates savedReference FIRST and immediately rejects on mismatch or malformed format.
 * Reconstructs salt, UA, and z from the original payment URI, checks exact B-block quote,
 * recomputes K and M, and verifies exact match with the receipt.
 */
export function comparePrivateOrderDetails(
  parsed: ParsedReceipt,
  originalUri: string,
  originalBscAccount: string,
  originalWWei: bigint,
  savedReference?: string
): PrivateDetailCheckResult {
  if (savedReference !== undefined && savedReference.trim().length > 0) {
    const refCmp = compareSavedReference(parsed, savedReference);
    if (refCmp.status !== 'match') {
      return {
        ok: false,
        failureKind: 'reference',
        reason:
          refCmp.status === 'invalid_format'
            ? 'Saved memo reference has an invalid format'
            : 'Saved memo reference does not match receipt',
      };
    }
  }

  const uriRes = parseZip321Uri(originalUri);
  if (!uriRes.ok) {
    return { ok: false, failureKind: 'details', reason: uriRes.message };
  }
  try {
    parseBscAccountToBytes(originalBscAccount);
  } catch (err) {
    return {
      ok: false,
      failureKind: 'details',
      reason: err instanceof Error ? err.message : 'Invalid BSC account',
    };
  }

  // Verify the memo's M matches receipt M
  if (!equalBytes(uriRes.memo.m, parsed.mBytes)) {
    return { ok: false, failureKind: 'details', reason: 'URI memo reference M does not match receipt' };
  }

  // Recompute quote at the recorded block B (never today's price)
  const quote = computeBscQuote(parsed.bData, originalWWei);
  if (!quote.ok) {
    return { ok: false, failureKind: 'details', reason: quote.reason };
  }
  if (quote.zZatoshi !== uriRes.zatoshi) {
    return {
      ok: false,
      failureKind: 'details',
      reason: 'URI ZEC amount differs from recorded block pool calculation',
    };
  }

  // Recompute K and M from restored private inputs
  const recomputedK = computeK({
    salt: uriRes.memo.salt,
    bscAccount: originalBscAccount,
    w: originalWWei,
    z: uriRes.zatoshi,
    ua: uriRes.address,
  });
  if (!equalBytes(recomputedK, parsed.kBytes)) {
    return {
      ok: false,
      failureKind: 'details',
      reason: 'Order commitment K does not match private order details',
    };
  }

  const recomputedM = computeM(
    parsed.receipt.mode,
    parsed.pkBytes,
    parsed.zBytes,
    parsed.bBytes,
    recomputedK
  );
  if (!equalBytes(recomputedM, parsed.mBytes)) {
    return { ok: false, failureKind: 'details', reason: 'Recomputed M does not match receipt' };
  }

  return {
    ok: true,
    zZatoshi: uriRes.zatoshi,
    usdReference: quote.usdReference,
  };
}

export interface SignAckParams {
  requestReceiptJson: string;
  ephemeralSecretKey: Uint8Array | null;
  expectedZatoshi: bigint;
  expectedMemoText: string;
  walletAmountZec: string;
  walletMemoText: string;
  explicitConsent: boolean;
}

export interface SignedAckResult {
  receipt: ZecSealReceipt;
  receiptJson: string;
}

/**
 * Signs a merchant acknowledgment strictly when:
 * - mode === 'order' and kind === 'request'
 * - same-tab ephemeral signing key is still available in memory
 * - wallet-confirmed amount & 512-byte padded memo match exact original order
 * - merchant explicitly checked the confirmation checkbox
 * Immediately wipes the ephemeral secret key after signing!
 */
export function signMerchantAcknowledgment(params: SignAckParams): SignedAckResult {
  if (!params.ephemeralSecretKey || params.ephemeralSecretKey.length !== 32) {
    throw new Error('Signing key unavailable.');
  }
  if (!params.explicitConsent) {
    throw new Error('Explicit merchant confirmation is required.');
  }
  const verified = verifyReceiptLocal(params.requestReceiptJson);
  if (!verified.ok || !verified.parsed) {
    throw new Error('Original request receipt is invalid.');
  }
  const parsed = verified.parsed;
  if (parsed.receipt.mode !== 'order' || parsed.receipt.kind !== 'request') {
    throw new Error('Acknowledgments are only allowed for live order requests.');
  }

  let receivedZatoshi: bigint;
  try {
    receivedZatoshi = parseZecAmountToZatoshi(params.walletAmountZec.trim());
  } catch {
    throw new Error('The wallet entry differs from this order.');
  }
  if (receivedZatoshi !== params.expectedZatoshi) {
    throw new Error('The wallet entry differs from this order.');
  }

  // Exact 512-byte ZIP-302 comparison on raw UTF-8 bytes: NEVER trim whitespace/newlines;
  // allow ONLY trailing 0x00 NUL padding per ZIP-302 before touching the signing key.
  const walletRawBytes = new TextEncoder().encode(params.walletMemoText);
  const expectedRawBytes = new TextEncoder().encode(params.expectedMemoText);
  if (walletRawBytes.length === 0 || walletRawBytes.length > MAX_ZIP302_MEMO_BYTES) {
    throw new Error('The wallet entry differs from this order.');
  }
  if (expectedRawBytes.length === 0 || expectedRawBytes.length > MAX_ZIP302_MEMO_BYTES) {
    throw new Error('The wallet entry differs from this order.');
  }

  const walletInspected = inspectZip302MemoBytes(walletRawBytes);
  const expectedInspected = inspectZip302MemoBytes(expectedRawBytes);
  if (walletInspected.kind !== 'zs1' || expectedInspected.kind !== 'zs1') {
    throw new Error('The wallet entry differs from this order.');
  }

  const walletPadded = padMemoTo512(walletRawBytes);
  const expectedPadded = padMemoTo512(expectedRawBytes);
  if (!equalBytes(walletPadded, expectedPadded)) {
    throw new Error('The wallet entry differs from this order.');
  }

  const ackMsg = ackSigningMessage(parsed.mBytes, parsed.requestSigBytes);
  const ackSigBytes = signZcashMessage(ackMsg, params.ephemeralSecretKey);
  const ackSigHex = bytesToHex(ackSigBytes);

  // Verify the new ack signature before discarding key
  const check = verifyZecSealSignature(ackMsg, ackSigHex, parsed.receipt.pk);
  wipeBytes(params.ephemeralSecretKey);
  if (!check.valid) {
    throw new Error('Acknowledgment self-verification failed.');
  }

  const ackReceipt: ZecSealReceipt = {
    ...parsed.receipt,
    kind: 'ack',
    ackSig: ackSigHex,
  };
  const receiptJson = serializeReceiptJson(ackReceipt);

  // Full local round-trip verification of both signatures
  const fullCheck = verifyReceiptLocal(receiptJson);
  if (!fullCheck.ok) {
    throw new Error(fullCheck.errorMessage ?? 'Acknowledgment receipt failed verification');
  }
  return { receipt: ackReceipt, receiptJson };
}

/**
 * Strips ackSig from an ack receipt to produce the underlying request receipt (T43).
 */
export function stripAckToRequest(receipt: ZecSealReceipt): ZecSealReceipt {
  const parsed = parseReceiptJsonStrict(serializeReceiptJson(receipt));
  return {
    v: parsed.receipt.v,
    mode: parsed.receipt.mode,
    kind: 'request',
    z: parsed.receipt.z,
    b: parsed.receipt.b,
    k: parsed.receipt.k,
    pk: parsed.receipt.pk,
    requestSig: parsed.receipt.requestSig,
  };
}
