import { Bech32mError, BECH32_MAX_ASCII_CHARS, decodeBech32m, encodeBech32m } from './bech32m.js';
import { asciiToBytes, concatBytes, decodeCompactSize, encodeCompactSize, equalBytes, wipeBytes } from './bytes.js';
import { F4JUMBLE_APP_MAX_LENGTH, F4JumbleError, f4Jumble, f4JumbleInv } from './f4jumble.js';
import { PUBLIC_EXAMPLE_UAS } from './vectors.js';

export const ZIP316_MAX_FIELD_VALUE = 0x02000000n;

export type UnifiedKind = 'ua' | 'ufvk';
export type UnifiedNetwork = 'mainnet' | 'testnet';

export type Zip316ErrorCode =
  | 'INVALID_FORMAT'
  | 'UNSUPPORTED_HRP'
  | 'RESOURCE_LIMIT'
  | 'REQUIRED_UNKNOWN_ITEM';

export interface UnifiedItemSummary {
  typecode: number;
  length: number;
  kind: 'p2pkh' | 'p2sh' | 'sapling' | 'orchard' | 'unknown' | 'metadata';
  transparent: boolean;
  shielded: boolean;
  recognized: boolean;
}

export interface Zip316InspectSuccess {
  ok: true;
  container: UnifiedKind;
  network: UnifiedNetwork;
  hrp: string;
  normalized: string;
  wasUppercase: boolean;
  items: UnifiedItemSummary[];
  hasTransparent: boolean;
  hasShielded: boolean;
  hasUnknown: boolean;
  hasMetadata: boolean;
  isPublicExample: boolean;
  canIssueMainnetUa: boolean;
  blockReason:
    | null
    | 'TRANSPARENT_RECEIVER'
    | 'TESTNET_INSPECT_ONLY'
    | 'NOT_UA'
    | 'NO_SHIELDED_RECEIVER'
    | 'UNSUPPORTED_ITEM_FOR_ISSUANCE';
}

export interface Zip316InspectFailure {
  ok: false;
  code: Zip316ErrorCode;
  message: string;
  hrp?: string;
}

export type Zip316InspectResult = Zip316InspectSuccess | Zip316InspectFailure;

export interface RawUnifiedItem {
  typecode: number;
  value: Uint8Array;
}

const ACTIVE_HRPS: Record<string, { container: UnifiedKind; network: UnifiedNetwork }> = {
  u: { container: 'ua', network: 'mainnet' },
  utest: { container: 'ua', network: 'testnet' },
  uview: { container: 'ufvk', network: 'mainnet' },
  uviewtest: { container: 'ufvk', network: 'testnet' },
};

const UNSUPPORTED_KNOWN_HRPS = new Set([
  'uivk',
  'uivktest',
  'uivkregtest',
  'uregtest',
  'uviewregtest',
  'zu',
  'tu',
  'uvf',
  'uvftest',
]);

function isMetadataTypecode(t: number): boolean {
  // ZIP-316 metadata items occupy 0xC0..0xFF (and 0xE0..0xFC are must-understand)
  return t >= 0xc0 && t <= 0xff;
}

function isMustUnderstandTypecode(t: number): boolean {
  return t >= 0xe0 && t <= 0xfc;
}

function classifyItem(
  container: UnifiedKind,
  typecode: number,
  length: number
): { ok: true; summary: UnifiedItemSummary } | { ok: false; code: Zip316ErrorCode; message: string } {
  if (container === 'ua') {
    if (typecode === 0x00) {
      if (length !== 20) {
        return { ok: false, code: 'INVALID_FORMAT', message: 'P2PKH receiver must be 20 bytes' };
      }
      return {
        ok: true,
        summary: { typecode, length, kind: 'p2pkh', transparent: true, shielded: false, recognized: true },
      };
    }
    if (typecode === 0x01) {
      if (length !== 20) {
        return { ok: false, code: 'INVALID_FORMAT', message: 'P2SH receiver must be 20 bytes' };
      }
      return {
        ok: true,
        summary: { typecode, length, kind: 'p2sh', transparent: true, shielded: false, recognized: true },
      };
    }
    if (typecode === 0x02) {
      if (length !== 43) {
        return { ok: false, code: 'INVALID_FORMAT', message: 'Sapling receiver must be 43 bytes' };
      }
      return {
        ok: true,
        summary: { typecode, length, kind: 'sapling', transparent: false, shielded: true, recognized: true },
      };
    }
    if (typecode === 0x03) {
      if (length !== 43) {
        return { ok: false, code: 'INVALID_FORMAT', message: 'Orchard receiver must be 43 bytes' };
      }
      return {
        ok: true,
        summary: { typecode, length, kind: 'orchard', transparent: false, shielded: true, recognized: true },
      };
    }
  } else {
    // Rev 0 UFVK: 0x00 (65B), 0x02 (128B), 0x03 (96B). 0x01 is UNRECOGNIZED for Rev 0 UFVK consumers!
    if (typecode === 0x00) {
      if (length !== 65) {
        return { ok: false, code: 'INVALID_FORMAT', message: 'Transparent FVK item must be 65 bytes' };
      }
      return {
        ok: true,
        summary: { typecode, length, kind: 'p2pkh', transparent: true, shielded: false, recognized: true },
      };
    }
    if (typecode === 0x01) {
      return {
        ok: true,
        summary: { typecode, length, kind: 'unknown', transparent: false, shielded: false, recognized: false },
      };
    }
    if (typecode === 0x02) {
      if (length !== 128) {
        return { ok: false, code: 'INVALID_FORMAT', message: 'Sapling FVK item must be 128 bytes' };
      }
      return {
        ok: true,
        summary: { typecode, length, kind: 'sapling', transparent: false, shielded: true, recognized: true },
      };
    }
    if (typecode === 0x03) {
      if (length !== 96) {
        return { ok: false, code: 'INVALID_FORMAT', message: 'Orchard FVK item must be 96 bytes' };
      }
      return {
        ok: true,
        summary: { typecode, length, kind: 'orchard', transparent: false, shielded: true, recognized: true },
      };
    }
  }

  if (isMustUnderstandTypecode(typecode)) {
    return {
      ok: false,
      code: 'REQUIRED_UNKNOWN_ITEM',
      message: `Unsupported must-understand ZIP-316 item type 0x${typecode.toString(16)}`,
    };
  }
  if (isMetadataTypecode(typecode)) {
    return {
      ok: true,
      summary: { typecode, length, kind: 'metadata', transparent: false, shielded: false, recognized: false },
    };
  }
  return {
    ok: true,
    summary: { typecode, length, kind: 'unknown', transparent: false, shielded: false, recognized: false },
  };
}

/**
 * Decodes and inspects a ZIP-316 Rev 0 Unified Address or Unified Full Viewing Key.
 * Never exposes raw UFVK item bytes in the returned summary.
 */
export function inspectZip316(input: string, maxByteLength = F4JUMBLE_APP_MAX_LENGTH): Zip316InspectResult {
  if (typeof input !== 'string' || input.length === 0) {
    return { ok: false, code: 'INVALID_FORMAT', message: 'Empty input' };
  }
  if (input.length > BECH32_MAX_ASCII_CHARS) {
    return { ok: false, code: 'RESOURCE_LIMIT', message: 'Input exceeds 8,192 ASCII character limit' };
  }

  let decoded;
  try {
    decoded = decodeBech32m(input, BECH32_MAX_ASCII_CHARS);
  } catch (err) {
    if (err instanceof Bech32mError) {
      return { ok: false, code: err.code, message: err.message };
    }
    return { ok: false, code: 'INVALID_FORMAT', message: 'Invalid Bech32m encoding' };
  }

  const hrp = decoded.hrp;
  const active = ACTIVE_HRPS[hrp];
  if (!active) {
    wipeBytes(decoded.bytes);
    if (UNSUPPORTED_KNOWN_HRPS.has(hrp)) {
      return {
        ok: false,
        code: 'UNSUPPORTED_HRP',
        hrp,
        message: `Unsupported ZIP-316 HRP "${hrp}" (only Rev 0 u/utest/uview/uviewtest are supported)`,
      };
    }
    return { ok: false, code: 'UNSUPPORTED_HRP', hrp, message: `Unsupported HRP "${hrp}"` };
  }

  let unjumbled: Uint8Array | null = null;
  try {
    unjumbled = f4JumbleInv(decoded.bytes, maxByteLength);
  } catch (err) {
    wipeBytes(decoded.bytes);
    if (err instanceof F4JumbleError) {
      return {
        ok: false,
        code: err.code === 'RESOURCE_LIMIT' ? 'RESOURCE_LIMIT' : 'INVALID_FORMAT',
        hrp,
        message: err.message,
      };
    }
    return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'F4Jumble inverse failed' };
  } finally {
    wipeBytes(decoded.bytes);
  }

  try {
    if (unjumbled.length < 16) {
      return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'Payload too short for HRP padding' };
    }

    const expectedPadding = new Uint8Array(16);
    const hrpBytes = asciiToBytes(hrp);
    if (hrpBytes.length > 16) {
      return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'HRP exceeds 16 bytes' };
    }
    expectedPadding.set(hrpBytes, 0);

    const actualPadding = unjumbled.subarray(unjumbled.length - 16);
    if (!equalBytes(actualPadding, expectedPadding)) {
      return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'Trailing 16-byte HRP padding mismatch' };
    }

    const tlv = unjumbled.subarray(0, unjumbled.length - 16);
    let offset = 0;
    let prevType = -1;
    let hasP2pkh = false;
    let hasP2sh = false;
    let hasNonMetadata = false;
    const items: UnifiedItemSummary[] = [];

    while (offset < tlv.length) {
      let typeRes;
      let lenRes;
      try {
        typeRes = decodeCompactSize(tlv, offset);
        lenRes = decodeCompactSize(tlv, typeRes.nextOffset);
      } catch (err) {
        return {
          ok: false,
          code: 'INVALID_FORMAT',
          hrp,
          message: err instanceof Error ? err.message : 'Invalid CompactSize',
        };
      }

      if (typeRes.value > ZIP316_MAX_FIELD_VALUE || lenRes.value > ZIP316_MAX_FIELD_VALUE) {
        return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'ZIP-316 type or length exceeds 0x02000000' };
      }

      const typecode = Number(typeRes.value);
      const length = Number(lenRes.value);
      const valueStart = lenRes.nextOffset;
      const valueEnd = valueStart + length;

      if (valueEnd > tlv.length) {
        return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'Truncated ZIP-316 item value' };
      }
      if (typecode <= prevType) {
        return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'Duplicate or out-of-order ZIP-316 item typecode' };
      }
      prevType = typecode;

      const classified = classifyItem(active.container, typecode, length);
      if (!classified.ok) {
        return { ok: false, code: classified.code, hrp, message: classified.message };
      }

      if (active.container === 'ua') {
        if (typecode === 0x00) hasP2pkh = true;
        if (typecode === 0x01) hasP2sh = true;
        if (hasP2pkh && hasP2sh) {
          return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'UA cannot contain both P2PKH and P2SH' };
        }
      }

      if (classified.summary.kind !== 'metadata') {
        hasNonMetadata = true;
      }
      items.push(classified.summary);
      offset = valueEnd;
    }

    if (items.length === 0 || !hasNonMetadata) {
      return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'ZIP-316 container has no non-metadata items' };
    }

    const hasTransparent = items.some((it) => it.transparent);
    const hasShielded = items.some((it) => it.shielded);
    const hasUnknown = items.some((it) => it.kind === 'unknown');
    const hasMetadata = items.some((it) => it.kind === 'metadata');

    if (active.container === 'ua' && !hasShielded && !hasUnknown) {
      // Transparent-only UA is invalid under ZIP-316 (must include at least one shielded receiver)
      return { ok: false, code: 'INVALID_FORMAT', hrp, message: 'UA must include at least one shielded receiver' };
    }

    const normalized = decoded.wasUppercase ? input.toLowerCase() : input;

    let blockReason: Zip316InspectSuccess['blockReason'] = null;
    if (active.container !== 'ua') {
      blockReason = 'NOT_UA';
    } else if (active.network !== 'mainnet') {
      blockReason = 'TESTNET_INSPECT_ONLY';
    } else if (hasTransparent) {
      blockReason = 'TRANSPARENT_RECEIVER';
    } else if (!hasShielded) {
      blockReason = 'NO_SHIELDED_RECEIVER';
    } else if (hasUnknown || hasMetadata) {
      blockReason = 'UNSUPPORTED_ITEM_FOR_ISSUANCE';
    }

    return {
      ok: true,
      container: active.container,
      network: active.network,
      hrp,
      normalized,
      wasUppercase: decoded.wasUppercase,
      items,
      hasTransparent,
      hasShielded,
      hasUnknown,
      hasMetadata,
      isPublicExample: PUBLIC_EXAMPLE_UAS.has(normalized),
      canIssueMainnetUa: blockReason === null,
      blockReason,
    };
  } finally {
    wipeBytes(unjumbled);
  }
}

/**
 * Decodes raw UA items (only for UA — never call on live UFVKs in UI).
 */
export function decodeRawUnifiedItems(
  input: string,
  maxByteLength = F4JUMBLE_APP_MAX_LENGTH
): { hrp: string; items: RawUnifiedItem[] } {
  const decoded = decodeBech32m(input, BECH32_MAX_ASCII_CHARS);
  const unjumbled = f4JumbleInv(decoded.bytes, maxByteLength);
  const expectedPadding = new Uint8Array(16);
  expectedPadding.set(asciiToBytes(decoded.hrp), 0);
  if (!equalBytes(unjumbled.subarray(unjumbled.length - 16), expectedPadding)) {
    throw new Error('Trailing 16-byte HRP padding mismatch');
  }
  const tlv = unjumbled.subarray(0, unjumbled.length - 16);
  let offset = 0;
  const items: RawUnifiedItem[] = [];
  while (offset < tlv.length) {
    const typeRes = decodeCompactSize(tlv, offset);
    const lenRes = decodeCompactSize(tlv, typeRes.nextOffset);
    const len = Number(lenRes.value);
    const start = lenRes.nextOffset;
    const end = start + len;
    if (end > tlv.length) throw new Error('Truncated TLV item');
    items.push({ typecode: Number(typeRes.value), value: tlv.slice(start, end) });
    offset = end;
  }
  return { hrp: decoded.hrp, items };
}

/**
 * Encodes a ZIP-316 Rev 0 container from sorted raw items.
 */
export function encodeUnifiedContainer(hrp: string, items: readonly RawUnifiedItem[]): string {
  const sorted = [...items].sort((a, b) => a.typecode - b.typecode);
  const parts: Uint8Array[] = [];
  for (let i = 0; i < sorted.length; i++) {
    const it = sorted[i]!;
    if (i > 0 && it.typecode === sorted[i - 1]!.typecode) {
      throw new Error('Duplicate ZIP-316 typecode');
    }
    parts.push(encodeCompactSize(it.typecode));
    parts.push(encodeCompactSize(it.value.length));
    parts.push(it.value);
  }
  const padding = new Uint8Array(16);
  const hrpBytes = asciiToBytes(hrp);
  if (hrpBytes.length > 16) throw new Error('HRP exceeds 16 bytes');
  padding.set(hrpBytes, 0);
  parts.push(padding);
  const raw = concatBytes(...parts);
  const jumbled = f4Jumble(raw, F4JUMBLE_APP_MAX_LENGTH);
  return encodeBech32m(hrp, jumbled);
}

/**
 * Generates a deterministic synthetic Rev 0 mainnet UFVK from zero-filled dummy bytes
 * for local offline structural inspection only. Contains zero real or test-vector key material.
 */
export function createSyntheticStructuralUfvk(): string {
  return encodeUnifiedContainer('uview', [
    { typecode: 0x00, value: new Uint8Array(65) },
    { typecode: 0x02, value: new Uint8Array(128) },
    { typecode: 0x03, value: new Uint8Array(96) },
  ]);
}
