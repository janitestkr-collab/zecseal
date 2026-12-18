import { bytesToHex, hexToBytesStrict, isStrictLowerHex } from './bytes.js';
import {
  B_BYTE_LENGTH,
  Z_BYTE_LENGTH,
  ackSigningMessage,
  computeM,
  deserializeB,
  deserializeZ,
  isValidUncompressedPubkeyBytes,
  requestSigningMessage,
  verifyZecSealSignature,
  type BPublicData,
  type ReceiptMode,
  type ZPublicData,
} from './crypto.js';

export const MAX_RECEIPT_JSON_BYTES = 4096;

export type ReceiptKind = 'request' | 'ack';

export interface ZecSealReceipt {
  v: '1';
  mode: ReceiptMode;
  kind: ReceiptKind;
  z: string;
  b: string;
  k: string;
  pk: string;
  requestSig: string;
  ackSig?: string;
}

export interface ParsedReceipt {
  receipt: ZecSealReceipt;
  zBytes: Uint8Array;
  bBytes: Uint8Array;
  zData: ZPublicData;
  bData: BPublicData;
  kBytes: Uint8Array;
  pkBytes: Uint8Array;
  requestSigBytes: Uint8Array;
  ackSigBytes?: Uint8Array;
  mBytes: Uint8Array;
}

const REQUEST_KEYS = new Set(['v', 'mode', 'kind', 'z', 'b', 'k', 'pk', 'requestSig']);
const ACK_KEYS = new Set(['v', 'mode', 'kind', 'z', 'b', 'k', 'pk', 'requestSig', 'ackSig']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Strict flat JSON parser for ZecSeal receipts:
 * - Rejects BOM, >4 KiB UTF-8, duplicate keys, escape sequences in keys/values,
 *   nested objects/arrays, non-string values, trailing tokens, and prototype keys.
 */
function parseStrictFlatStringObject(raw: string | Uint8Array): Map<string, string> {
  let bytes: Uint8Array;
  if (typeof raw === 'string') {
    if (raw.charCodeAt(0) === 0xfeff) {
      throw new Error('UTF-8 BOM is not allowed');
    }
    bytes = new TextEncoder().encode(raw);
  } else {
    bytes = raw;
  }

  if (bytes.length === 0) throw new Error('Empty receipt JSON');
  if (bytes.length > MAX_RECEIPT_JSON_BYTES) {
    throw new Error(`Receipt exceeds ${MAX_RECEIPT_JSON_BYTES} byte limit`);
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new Error('UTF-8 BOM is not allowed');
  }

  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  let pos = 0;
  const len = text.length;

  const skipWs = (): void => {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos++;
      } else {
        break;
      }
    }
  };

  const readPlainAsciiString = (kindLabel: string): string => {
    if (pos >= len || text.charCodeAt(pos) !== 0x22) {
      throw new Error(`Expected JSON string for ${kindLabel}`);
    }
    pos++;
    const start = pos;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        const value = text.slice(start, pos);
        pos++;
        return value;
      }
      if (c === 0x5c) {
        throw new Error(`Escape sequences are not permitted in receipt ${kindLabel}`);
      }
      if (c < 0x20 || c > 0x7e) {
        throw new Error(`Non-printable or non-ASCII character in receipt ${kindLabel}`);
      }
      pos++;
    }
    throw new Error(`Unterminated string in receipt ${kindLabel}`);
  };

  skipWs();
  if (pos >= len || text.charCodeAt(pos) !== 0x7b) {
    throw new Error('Receipt root must be a JSON object');
  }
  pos++;
  skipWs();

  const map = new Map<string, string>();
  if (pos < len && text.charCodeAt(pos) === 0x7d) {
    pos++;
    skipWs();
    if (pos !== len) throw new Error('Trailing data after JSON object');
    return map;
  }

  while (true) {
    skipWs();
    const key = readPlainAsciiString('key');
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`Forbidden key "${key}"`);
    }
    if (map.has(key)) {
      throw new Error(`Duplicate key "${key}"`);
    }
    skipWs();
    if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
      throw new Error('Expected ":" after object key');
    }
    pos++;
    skipWs();
    const value = readPlainAsciiString('value');
    map.set(key, value);
    skipWs();
    if (pos >= len) throw new Error('Unexpected end of JSON object');
    const sep = text.charCodeAt(pos);
    if (sep === 0x2c) {
      pos++;
      continue;
    }
    if (sep === 0x7d) {
      pos++;
      break;
    }
    throw new Error('Expected "," or "}" in JSON object');
  }

  skipWs();
  if (pos !== len) {
    throw new Error('Trailing characters after JSON object');
  }
  return map;
}

export function parseReceiptJsonStrict(raw: string | Uint8Array): ParsedReceipt {
  const map = parseStrictFlatStringObject(raw);

  const v = map.get('v');
  const mode = map.get('mode');
  const kind = map.get('kind');
  const z = map.get('z');
  const b = map.get('b');
  const k = map.get('k');
  const pk = map.get('pk');
  const requestSig = map.get('requestSig');
  const ackSig = map.get('ackSig');

  if (v !== '1') throw new Error('Unsupported receipt version');
  if (mode !== 'sample' && mode !== 'order') throw new Error('Invalid receipt mode');
  if (kind !== 'request' && kind !== 'ack') throw new Error('Invalid receipt kind');
  if (mode === 'sample' && kind === 'ack') {
    throw new Error('Sample receipts cannot carry a merchant acknowledgment');
  }

  const allowedKeys = kind === 'ack' ? ACK_KEYS : REQUEST_KEYS;
  if (map.size !== allowedKeys.size) {
    throw new Error('Receipt key set does not match required fields');
  }
  for (const key of map.keys()) {
    if (!allowedKeys.has(key)) {
      throw new Error(`Unexpected key "${key}"`);
    }
  }

  if (!z || !isStrictLowerHex(z, Z_BYTE_LENGTH)) throw new Error('Invalid z hex field');
  if (!b || !isStrictLowerHex(b, B_BYTE_LENGTH)) throw new Error('Invalid b hex field');
  if (!k || !isStrictLowerHex(k, 32)) throw new Error('Invalid k hex field');
  if (!pk || !isStrictLowerHex(pk, 65)) throw new Error('Invalid pk hex field');
  if (!requestSig || !isStrictLowerHex(requestSig, 65)) throw new Error('Invalid requestSig hex field');
  if (kind === 'ack' && (!ackSig || !isStrictLowerHex(ackSig, 65))) {
    throw new Error('Invalid ackSig hex field');
  }

  const zBytes = hexToBytesStrict(z, Z_BYTE_LENGTH);
  const bBytes = hexToBytesStrict(b, B_BYTE_LENGTH);
  const kBytes = hexToBytesStrict(k, 32);
  const pkBytes = hexToBytesStrict(pk, 65);
  const requestSigBytes = hexToBytesStrict(requestSig, 65);
  const ackSigBytes = ackSig ? hexToBytesStrict(ackSig, 65) : undefined;

  if (!isValidUncompressedPubkeyBytes(pkBytes)) {
    throw new Error('Invalid uncompressed secp256k1 public key in receipt');
  }

  const zData = deserializeZ(zBytes);
  const bData = deserializeB(bBytes);
  if (bData.chainId !== 56n) {
    throw new Error('Unsupported BNB Chain ID in receipt');
  }
  if (bData.answer <= 0n || bData.rz <= 0n || bData.rw <= 0n || bData.totalSupply <= 0n || bData.roundId <= 0n) {
    throw new Error('Non-positive numeric values in B');
  }
  if (bData.startedAt <= 0n || bData.startedAt > bData.updatedAt || bData.updatedAt > bData.blockTime) {
    throw new Error('Invalid oracle timestamps in B');
  }

  const mBytes = computeM(mode, pkBytes, zBytes, bBytes, kBytes);

  const receipt: ZecSealReceipt =
    kind === 'ack'
      ? { v: '1', mode, kind, z, b, k, pk, requestSig, ackSig }
      : { v: '1', mode, kind, z, b, k, pk, requestSig };

  return {
    receipt,
    zBytes,
    bBytes,
    zData,
    bData,
    kBytes,
    pkBytes,
    requestSigBytes,
    ackSigBytes,
    mBytes,
  };
}

export interface LocalReceiptVerification {
  ok: boolean;
  parsed?: ParsedReceipt;
  errorCode?: 'FORMAT_ERROR' | 'REQUEST_SIG_FAILED' | 'ACK_SIG_FAILED';
  errorMessage?: string;
}

export function verifyReceiptLocal(raw: string | Uint8Array): LocalReceiptVerification {
  let parsed: ParsedReceipt;
  try {
    parsed = parseReceiptJsonStrict(raw);
  } catch (err) {
    return {
      ok: false,
      errorCode: 'FORMAT_ERROR',
      errorMessage: err instanceof Error ? err.message : 'Invalid receipt format',
    };
  }

  const reqMsg = requestSigningMessage(parsed.mBytes);
  const reqCheck = verifyZecSealSignature(reqMsg, parsed.receipt.requestSig, parsed.receipt.pk);
  if (!reqCheck.valid) {
    return {
      ok: false,
      parsed,
      errorCode: 'REQUEST_SIG_FAILED',
      errorMessage: reqCheck.reason ?? 'Request signature verification failed',
    };
  }

  if (parsed.receipt.kind === 'ack') {
    const ackMsg = ackSigningMessage(parsed.mBytes, parsed.requestSigBytes);
    const ackCheck = verifyZecSealSignature(ackMsg, parsed.receipt.ackSig!, parsed.receipt.pk);
    if (!ackCheck.valid) {
      return {
        ok: false,
        parsed,
        errorCode: 'ACK_SIG_FAILED',
        errorMessage: ackCheck.reason ?? 'Acknowledgment signature verification failed',
      };
    }
  }

  return { ok: true, parsed };
}

export function serializeReceiptJson(receipt: ZecSealReceipt): string {
  const ordered: Record<string, string> = {
    v: receipt.v,
    mode: receipt.mode,
    kind: receipt.kind,
    z: receipt.z,
    b: receipt.b,
    k: receipt.k,
    pk: receipt.pk,
    requestSig: receipt.requestSig,
  };
  if (receipt.kind === 'ack' && receipt.ackSig) {
    ordered.ackSig = receipt.ackSig;
  }
  return JSON.stringify(ordered, null, 2) + '\n';
}

/**
 * Returns a fresh copy of the receipt with one byte's LSB in `k` flipped,
 * preserving the original signature unchanged so signature verification fails deterministically.
 */
export function tamperReceiptKLastByteLsb(receipt: ZecSealReceipt): ZecSealReceipt {
  const kBytes = hexToBytesStrict(receipt.k, 32);
  kBytes[31] = kBytes[31]! ^ 0x01;
  const tampered: ZecSealReceipt = {
    ...receipt,
    k: bytesToHex(kBytes),
  };
  return tampered;
}
