import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { verifyMessageSignature } from '@noir-wallet/sdk/chains/zcash';
import {
  asciiToBytes,
  bytesToHex,
  concatBytes,
  decodeUintBE,
  encodeCompactSize,
  encodeUintBE,
  equalBytes,
  hexToBytesStrict,
  isStrictLowerHex,
  utf8ToBytes,
} from './bytes.js';

export const SECP256K1_N = secp256k1.CURVE.n;
export const SECP256K1_HALF_N = SECP256K1_N >> 1n;

export const Z_BYTE_LENGTH = 108;
export const B_BYTE_LENGTH = 232;

export type ReceiptMode = 'sample' | 'order';

export interface ZPublicData {
  height: bigint;
  /** Display-order 32-byte block hash (same hex as TreeState.hash) */
  hash: Uint8Array;
  time: bigint;
  saplingTreeDigest: Uint8Array;
  orchardTreeDigest: Uint8Array;
}

export interface BPublicData {
  chainId: bigint;
  blockNumber: bigint;
  blockHash: Uint8Array;
  blockTime: bigint;
  totalSupply: bigint;
  rz: bigint;
  rw: bigint;
  tp: bigint;
  roundId: bigint;
  answer: bigint;
  startedAt: bigint;
  updatedAt: bigint;
  answeredInRound: bigint;
}

export interface PrivateOrderInputs {
  salt: Uint8Array;
  /** Lowercase 0x + 40 hex chars, non-zero */
  bscAccount: string;
  /** WBNB wei (u256 > 0) */
  w: bigint;
  /** ZEC zatoshi (u64 > 0) */
  z: bigint;
  /** Lowercase normalized shielded mainnet UA */
  ua: string;
}

export function sha256Bytes(data: Uint8Array): Uint8Array {
  return sha256(data);
}

export function domainPrefix(tag: 'order' | 'memo' | 'ack'): Uint8Array {
  return concatBytes(asciiToBytes(`ZecSeal/v1/${tag}`), new Uint8Array([0x00]));
}

export function parseBscAccountToBytes(account: string): Uint8Array {
  if (typeof account !== 'string' || !/^0x[0-9a-f]{40}$/.test(account)) {
    throw new Error('BSC account must be lowercase 0x + 40 hex characters');
  }
  const bytes = hexToBytesStrict(account.slice(2), 20);
  if (bytes.every((b) => b === 0)) {
    throw new Error('Zero BSC account is not allowed');
  }
  return bytes;
}

export function serializeZ(z: ZPublicData): Uint8Array {
  if (z.hash.length !== 32 || z.saplingTreeDigest.length !== 32 || z.orchardTreeDigest.length !== 32) {
    throw new Error('Z hash and tree digests must each be 32 bytes');
  }
  const out = concatBytes(
    encodeUintBE(z.height, 8),
    z.hash,
    encodeUintBE(z.time, 4),
    z.saplingTreeDigest,
    z.orchardTreeDigest
  );
  if (out.length !== Z_BYTE_LENGTH) throw new Error('Invalid Z serialized length');
  return out;
}

export function deserializeZ(bytes: Uint8Array): ZPublicData {
  if (bytes.length !== Z_BYTE_LENGTH) {
    throw new Error(`Z must be exactly ${Z_BYTE_LENGTH} bytes`);
  }
  return {
    height: decodeUintBE(bytes, 0, 8),
    hash: bytes.slice(8, 40),
    time: decodeUintBE(bytes, 40, 4),
    saplingTreeDigest: bytes.slice(44, 76),
    orchardTreeDigest: bytes.slice(76, 108),
  };
}

export function serializeB(b: BPublicData): Uint8Array {
  if (b.blockHash.length !== 32) {
    throw new Error('B blockHash must be 32 bytes');
  }
  if (b.answer <= 0n) {
    throw new Error('Chainlink answer must be positive before serialization');
  }
  if (b.roundId <= 0n || b.totalSupply <= 0n || b.rz <= 0n || b.rw <= 0n) {
    throw new Error('B reserves, totalSupply, and roundId must be positive');
  }
  const out = concatBytes(
    encodeUintBE(b.chainId, 4),
    encodeUintBE(b.blockNumber, 8),
    b.blockHash,
    encodeUintBE(b.blockTime, 8),
    encodeUintBE(b.totalSupply, 32),
    encodeUintBE(b.rz, 14),
    encodeUintBE(b.rw, 14),
    encodeUintBE(b.tp, 4),
    encodeUintBE(b.roundId, 10),
    encodeUintBE(b.answer, 32),
    encodeUintBE(b.startedAt, 32),
    encodeUintBE(b.updatedAt, 32),
    encodeUintBE(b.answeredInRound, 10)
  );
  if (out.length !== B_BYTE_LENGTH) throw new Error('Invalid B serialized length');
  return out;
}

export function deserializeB(bytes: Uint8Array): BPublicData {
  if (bytes.length !== B_BYTE_LENGTH) {
    throw new Error(`B must be exactly ${B_BYTE_LENGTH} bytes`);
  }
  let off = 0;
  const take = (n: number): Uint8Array => {
    const slice = bytes.slice(off, off + n);
    off += n;
    return slice;
  };
  const takeU = (n: number): bigint => {
    const v = decodeUintBE(bytes, off, n);
    off += n;
    return v;
  };
  return {
    chainId: takeU(4),
    blockNumber: takeU(8),
    blockHash: take(32),
    blockTime: takeU(8),
    totalSupply: takeU(32),
    rz: takeU(14),
    rw: takeU(14),
    tp: takeU(4),
    roundId: takeU(10),
    answer: takeU(32),
    startedAt: takeU(32),
    updatedAt: takeU(32),
    answeredInRound: takeU(10),
  };
}

export function serializeP(p: PrivateOrderInputs): Uint8Array {
  if (p.salt.length !== 32) {
    throw new Error('Salt must be 32 bytes');
  }
  if (p.w <= 0n || p.z <= 0n) {
    throw new Error('w and z must be positive');
  }
  const acctBytes = parseBscAccountToBytes(p.bscAccount);
  const uaLower = p.ua.toLowerCase();
  if (uaLower !== p.ua) {
    throw new Error('UA in P must be lowercase normalized');
  }
  const uaBytes = asciiToBytes(uaLower);
  return concatBytes(
    p.salt,
    acctBytes,
    encodeUintBE(p.w, 32),
    encodeUintBE(p.z, 8),
    encodeUintBE(BigInt(uaBytes.length), 2),
    uaBytes
  );
}

export function computeK(p: PrivateOrderInputs): Uint8Array {
  return sha256(concatBytes(domainPrefix('order'), serializeP(p)));
}

export function computeM(
  mode: ReceiptMode,
  pk65: Uint8Array,
  z108: Uint8Array,
  b232: Uint8Array,
  k32: Uint8Array
): Uint8Array {
  if (pk65.length !== 65 || pk65[0] !== 0x04) {
    throw new Error('pk must be 65-byte uncompressed secp256k1 public key');
  }
  if (z108.length !== Z_BYTE_LENGTH) throw new Error('Invalid Z length');
  if (b232.length !== B_BYTE_LENGTH) throw new Error('Invalid B length');
  if (k32.length !== 32) throw new Error('Invalid K length');
  const modeByte = new Uint8Array([mode === 'sample' ? 0x00 : 0x01]);
  return sha256(concatBytes(domainPrefix('memo'), modeByte, pk65, z108, b232, k32));
}

export function requestSigningMessage(m32: Uint8Array): string {
  if (m32.length !== 32) throw new Error('M must be 32 bytes');
  return `ZecSeal/v1/request/${bytesToHex(m32)}`;
}

export function ackSigningMessage(m32: Uint8Array, requestSig65: Uint8Array): string {
  if (m32.length !== 32) throw new Error('M must be 32 bytes');
  if (requestSig65.length !== 65) throw new Error('requestSig must be 65 bytes');
  const digest = sha256(concatBytes(domainPrefix('ack'), m32, requestSig65));
  return `ZecSeal/v1/ack/${bytesToHex(digest)}`;
}

const ZCASH_MSG_PREFIX = utf8ToBytes('Zcash Signed Message:\n');

export function buildZcashSignedMessagePayload(message: string): Uint8Array {
  const msgBytes = utf8ToBytes(message);
  return concatBytes(
    encodeCompactSize(ZCASH_MSG_PREFIX.length),
    ZCASH_MSG_PREFIX,
    encodeCompactSize(msgBytes.length),
    msgBytes
  );
}

export function zcashSignedMessageDigest(message: string): Uint8Array {
  return sha256(sha256(buildZcashSignedMessagePayload(message)));
}

export function isValidUncompressedPubkeyBytes(pk: Uint8Array): boolean {
  if (pk.length !== 65 || pk[0] !== 0x04) return false;
  try {
    const pt = secp256k1.ProjectivePoint.fromHex(pk);
    pt.assertValidity();
    return true;
  } catch {
    return false;
  }
}

export function generateRandomBytes(length: number, customRng?: (n: number) => Uint8Array): Uint8Array {
  if (customRng) {
    const out = customRng(length);
    if (!(out instanceof Uint8Array) || out.length !== length) {
      throw new Error('CSPRNG failed to produce requested bytes');
    }
    return out;
  }
  if (typeof globalThis.crypto?.getRandomValues !== 'function') {
    throw new Error('CSPRNG unavailable');
  }
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function generateEphemeralKeypair(
  customRng?: (n: number) => Uint8Array
): { secretKey: Uint8Array; publicKey: Uint8Array } {
  let secretKey: Uint8Array;
  if (customRng) {
    // Reject invalid keys if custom RNG fails or outputs zero/invalid scalar
    let attempts = 0;
    while (true) {
      if (++attempts > 16) throw new Error('CSPRNG failed to produce a valid secp256k1 secret key');
      const candidate = generateRandomBytes(32, customRng);
      if (secp256k1.utils.isValidPrivateKey(candidate)) {
        secretKey = candidate;
        break;
      }
    }
  } else {
    if (typeof globalThis.crypto?.getRandomValues !== 'function') {
      throw new Error('CSPRNG unavailable');
    }
    secretKey = secp256k1.utils.randomSecretKey();
  }
  const publicKey = secp256k1.getPublicKey(secretKey, false);
  return { secretKey, publicKey };
}

export function signZcashMessage(message: string, secretKey32: Uint8Array): Uint8Array {
  if (secretKey32.length !== 32 || !secp256k1.utils.isValidPrivateKey(secretKey32)) {
    throw new Error('Invalid secp256k1 secret key');
  }
  const digest = zcashSignedMessageDigest(message);
  const sig = secp256k1.sign(digest, secretKey32, { prehash: false, lowS: true });
  if (sig.recovery === undefined || sig.recovery < 0 || sig.recovery > 3) {
    throw new Error('Missing recovery id');
  }
  const compact = sig.toCompactRawBytes();
  const out = new Uint8Array(65);
  out[0] = 27 + sig.recovery;
  out.set(compact, 1);
  return out;
}

export interface DualSignatureVerifyResult {
  valid: boolean;
  reason?: string;
}

/**
 * Verifies a ZecSeal v1 signature strictly using both @noir-wallet/sdk/chains/zcash
 * verifyMessageSignature AND @noble/curves/secp256k1, enforcing:
 * - expected uncompressed 65-byte pubkey (never omitted, never compressed)
 * - header byte strictly 27..30 (uncompressed recovery id 0..3)
 * - 1 <= r < n and 1 <= s <= floor(n/2) (strict low-S)
 * - Never exposes, logs, or returns recoveredAddress.
 */
export function verifyZecSealSignature(
  message: string,
  signatureHex: string,
  expectedPubkeyHex: string
): DualSignatureVerifyResult {
  if (!message || typeof message !== 'string') {
    return { valid: false, reason: 'Empty message' };
  }
  if (!expectedPubkeyHex || !isStrictLowerHex(expectedPubkeyHex, 65)) {
    return { valid: false, reason: 'Expected public key must be 65-byte lowercase hex' };
  }
  if (!signatureHex || !isStrictLowerHex(signatureHex, 65)) {
    return { valid: false, reason: 'Signature must be 65-byte lowercase hex' };
  }

  const pkBytes = hexToBytesStrict(expectedPubkeyHex, 65);
  if (!isValidUncompressedPubkeyBytes(pkBytes)) {
    return { valid: false, reason: 'Invalid uncompressed secp256k1 public key point' };
  }

  const sigBytes = hexToBytesStrict(signatureHex, 65);
  const header = sigBytes[0]!;
  if (header < 27 || header > 30) {
    return { valid: false, reason: `Unsupported signature header byte ${header} (v1 requires 27..30)` };
  }
  const compact = sigBytes.subarray(1, 65);
  const r = decodeUintBE(compact, 0, 32);
  const s = decodeUintBE(compact, 32, 32);
  if (r < 1n || r >= SECP256K1_N) {
    return { valid: false, reason: 'Signature r out of range' };
  }
  if (s < 1n || s > SECP256K1_HALF_N) {
    return { valid: false, reason: 'Signature s is not canonical low-S' };
  }

  // 1. Verify via @noir-wallet/sdk/chains/zcash
  const sdkRes = verifyMessageSignature({
    message,
    signature: signatureHex,
    pubkey: expectedPubkeyHex,
    network: 'mainnet',
  });
  if (!sdkRes.valid || sdkRes.pubkeyMatch !== true) {
    return { valid: false, reason: 'Noir SDK signature verification failed' };
  }
  if (!isStrictLowerHex(sdkRes.recoveredPubkey, 65)) {
    return { valid: false, reason: 'Noir SDK recovered public key format mismatch' };
  }
  const recoveredBytes = hexToBytesStrict(sdkRes.recoveredPubkey, 65);
  if (!equalBytes(recoveredBytes, pkBytes)) {
    return { valid: false, reason: 'Recovered public key bytes do not match expected key' };
  }

  // 2. Cross-verify directly with noble secp256k1 over the exact double-SHA256 digest
  const digest = zcashSignedMessageDigest(message);
  const nobleValid = secp256k1.verify(compact, digest, pkBytes, { prehash: false, lowS: true });
  if (!nobleValid) {
    return { valid: false, reason: 'Noble secp256k1 verification failed' };
  }

  return { valid: true };
}
