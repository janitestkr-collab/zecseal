const HEX_LUT: string[] = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += HEX_LUT[bytes[i]!]!;
  }
  return out;
}

export function isStrictLowerHex(s: string, expectedBytes?: number): boolean {
  if (typeof s !== 'string') return false;
  if (expectedBytes !== undefined && s.length !== expectedBytes * 2) return false;
  if (s.length % 2 !== 0) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const isDigit = c >= 0x30 && c <= 0x39;
    const isLowerHex = c >= 0x61 && c <= 0x66;
    if (!isDigit && !isLowerHex) return false;
  }
  return true;
}

export function hexToBytesStrict(hex: string, expectedBytes?: number): Uint8Array {
  if (!isStrictLowerHex(hex, expectedBytes)) {
    throw new Error('Invalid lowercase hex');
  }
  const len = hex.length / 2;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function hexToBytesAnyCase(hex: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const len = hex.length / 2;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function reverseBytes(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = bytes[bytes.length - 1 - i]!;
  }
  return out;
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function wipeBytes(buf: Uint8Array | null | undefined): void {
  if (buf) buf.fill(0);
}

export function encodeUintBE(value: bigint, byteLength: number): Uint8Array {
  if (value < 0n) {
    throw new RangeError(`Unsigned integer cannot be negative: ${value}`);
  }
  const max = (1n << BigInt(byteLength * 8)) - 1n;
  if (value > max) {
    throw new RangeError(`Integer exceeds ${byteLength} bytes`);
  }
  const out = new Uint8Array(byteLength);
  let v = value;
  for (let i = byteLength - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function decodeUintBE(bytes: Uint8Array, offset = 0, length = bytes.length - offset): bigint {
  if (offset < 0 || length < 0 || offset + length > bytes.length) {
    throw new RangeError('Out of bounds integer read');
  }
  let v = 0n;
  for (let i = 0; i < length; i++) {
    v = (v << 8n) | BigInt(bytes[offset + i]!);
  }
  return v;
}

export function asciiToBytes(str: string): Uint8Array {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code > 0x7f) throw new Error('Non-ASCII character');
    out[i] = code;
  }
  return out;
}

const utf8Encoder = new TextEncoder();
const utf8DecoderFatal = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function utf8ToBytes(str: string): Uint8Array {
  return utf8Encoder.encode(str);
}

export function bytesToUtf8Strict(bytes: Uint8Array): string {
  return utf8DecoderFatal.decode(bytes);
}

export function encodeCompactSize(n: number | bigint): Uint8Array {
  const v = typeof n === 'bigint' ? n : BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) {
    throw new RangeError('CompactSize out of range');
  }
  if (v <= 252n) {
    return new Uint8Array([Number(v)]);
  }
  if (v <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = 0xfd;
    out[1] = Number(v & 0xffn);
    out[2] = Number((v >> 8n) & 0xffn);
    return out;
  }
  if (v <= 0xffffffffn) {
    const out = new Uint8Array(5);
    out[0] = 0xfe;
    out[1] = Number(v & 0xffn);
    out[2] = Number((v >> 8n) & 0xffn);
    out[3] = Number((v >> 16n) & 0xffn);
    out[4] = Number((v >> 24n) & 0xffn);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = 0xff;
  let tmp = v;
  for (let i = 1; i <= 8; i++) {
    out[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return out;
}

export interface CompactSizeResult {
  value: bigint;
  nextOffset: number;
}

export function decodeCompactSize(bytes: Uint8Array, offset: number): CompactSizeResult {
  if (offset < 0 || offset >= bytes.length) {
    throw new Error('Unexpected end of buffer reading CompactSize');
  }
  const first = bytes[offset]!;
  if (first <= 252) {
    return { value: BigInt(first), nextOffset: offset + 1 };
  }
  if (first === 0xfd) {
    if (offset + 3 > bytes.length) throw new Error('Truncated CompactSize (u16)');
    const v = BigInt(bytes[offset + 1]! | (bytes[offset + 2]! << 8));
    if (v <= 252n) throw new Error('Non-minimal CompactSize (u16)');
    return { value: v, nextOffset: offset + 3 };
  }
  if (first === 0xfe) {
    if (offset + 5 > bytes.length) throw new Error('Truncated CompactSize (u32)');
    const v =
      BigInt(bytes[offset + 1]!) |
      (BigInt(bytes[offset + 2]!) << 8n) |
      (BigInt(bytes[offset + 3]!) << 16n) |
      (BigInt(bytes[offset + 4]!) << 24n);
    if (v <= 0xffffn) throw new Error('Non-minimal CompactSize (u32)');
    return { value: v, nextOffset: offset + 5 };
  }
  if (offset + 9 > bytes.length) throw new Error('Truncated CompactSize (u64)');
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    v |= BigInt(bytes[offset + 1 + i]!) << BigInt(i * 8);
  }
  if (v <= 0xffffffffn) throw new Error('Non-minimal CompactSize (u64)');
  return { value: v, nextOffset: offset + 9 };
}

const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64URL_DECODE = new Int8Array(128).fill(-1);
for (let i = 0; i < B64URL_ALPHABET.length; i++) {
  B64URL_DECODE[B64URL_ALPHABET.charCodeAt(i)] = i;
}

export function encodeBase64UrlUnpadded(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63]! +
      B64URL_ALPHABET[(n >>> 12) & 63]! +
      B64URL_ALPHABET[(n >>> 6) & 63]! +
      B64URL_ALPHABET[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += B64URL_ALPHABET[(n >>> 18) & 63]! + B64URL_ALPHABET[(n >>> 12) & 63]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63]! +
      B64URL_ALPHABET[(n >>> 12) & 63]! +
      B64URL_ALPHABET[(n >>> 6) & 63]!;
  }
  return out;
}

export function decodeBase64UrlUnpaddedStrict(input: string): Uint8Array {
  if (typeof input !== 'string') {
    throw new Error('Base64url input must be a string');
  }
  const len = input.length;
  const rem = len % 4;
  if (rem === 1) {
    throw new Error('Invalid unpadded base64url length');
  }
  const outLen = Math.floor(len / 4) * 3 + (rem === 0 ? 0 : rem - 1);
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  let i = 0;

  const charVal = (idx: number): number => {
    const code = input.charCodeAt(idx);
    if (code >= 128) throw new Error('Invalid base64url character');
    const v = B64URL_DECODE[code]!;
    if (v < 0) throw new Error('Invalid base64url character');
    return v;
  };

  for (; i + 3 < len; i += 4) {
    const n = (charVal(i) << 18) | (charVal(i + 1) << 12) | (charVal(i + 2) << 6) | charVal(i + 3);
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
  }

  if (rem === 2) {
    const a = charVal(i);
    const b = charVal(i + 1);
    if ((b & 0x0f) !== 0) {
      throw new Error('Non-canonical base64url trailing bits');
    }
    out[outIdx++] = (a << 2) | (b >>> 4);
  } else if (rem === 3) {
    const a = charVal(i);
    const b = charVal(i + 1);
    const c = charVal(i + 2);
    if ((c & 0x03) !== 0) {
      throw new Error('Non-canonical base64url trailing bits');
    }
    out[outIdx++] = (a << 2) | (b >>> 4);
    out[outIdx++] = ((b & 0x0f) << 4) | (c >>> 2);
  }

  // Round-trip canonical verification
  if (encodeBase64UrlUnpadded(out) !== input) {
    throw new Error('Non-canonical base64url encoding');
  }
  return out;
}
