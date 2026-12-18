import {
  bytesToHex,
  bytesToUtf8Strict,
  equalBytes,
  hexToBytesAnyCase,
  isStrictLowerHex,
  reverseBytes,
} from './bytes.js';
import { deserializeZ, serializeZ, sha256Bytes, type ZPublicData } from './crypto.js';

export const ZCASH_ALLOWED_ORIGINS = [
  'https://zjs.zec.rocks',
  'https://zcashwebrpc.deltarpc.com',
] as const;

export type ZcashAllowedOrigin = (typeof ZCASH_ALLOWED_ORIGINS)[number];

const ALLOWED_SET = new Set<string>(ZCASH_ALLOWED_ORIGINS);

export const ZCASH_STREAM_LIMITS = {
  GetLightdInfo: 64 * 1024,
  GetLatestBlock: 64 * 1024,
  GetTreeState: 256 * 1024,
  GetBlock: 8 * 1024 * 1024,
  trailer: 8 * 1024,
} as const;

export type ZcashRpcMethod = 'GetLightdInfo' | 'GetLatestBlock' | 'GetBlock' | 'GetTreeState';

const RPC_BASE_PATH = '/cash.z.wallet.sdk.rpc.CompactTxStreamer/';
const RPC_TIMEOUT_MS = 6000;

export type ZcashRpcErrorCategory = 'transport' | 'unavailable' | 'format' | 'conflict';

export class ZcashRpcError extends Error {
  readonly category: ZcashRpcErrorCategory;
  constructor(category: ZcashRpcErrorCategory, message: string) {
    super(message);
    this.name = 'ZcashRpcError';
    this.category = category;
  }
}

export function isZcashConflictError(err: unknown): err is ZcashRpcError {
  return err instanceof ZcashRpcError && err.category === 'conflict';
}

/**
 * §2.1 Zcash issuance freshness window: past <= 30 min (1800s), future <= 120s.
 */
export function isZcashFreshForIssuance(zTime: bigint, nowSec: bigint): boolean {
  return zTime >= nowSec - 1800n && zTime <= nowSec + 120n;
}

export function assertAllowedZcashOrigin(origin: string): ZcashAllowedOrigin {
  if (!ALLOWED_SET.has(origin)) {
    throw new Error(`Disallowed Zcash RPC origin: ${origin}`);
  }
  return origin as ZcashAllowedOrigin;
}

export function encodeVarint(value: bigint): Uint8Array {
  if (value < 0n || value > 0xffffffffffffffffn) {
    throw new RangeError('Varint out of uint64 range');
  }
  const out: number[] = [];
  let v = value;
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return new Uint8Array(out);
}

export function decodeVarint(bytes: Uint8Array, offset: number): { value: bigint; nextOffset: number } {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  for (let count = 0; count < 10; count++) {
    if (pos >= bytes.length) {
      throw new Error('Truncated protobuf varint');
    }
    const b = bytes[pos++]!;
    if (count === 9 && b > 1) {
      throw new Error('Protobuf uint64 varint overflow');
    }
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return { value: result, nextOffset: pos };
    }
    shift += 7n;
  }
  throw new Error('Protobuf varint exceeded 10 bytes');
}

export function frameGrpcWebRequest(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length);
  out[0] = 0x00;
  const view = new DataView(out.buffer);
  view.setUint32(1, payload.length, false);
  out.set(payload, 5);
  return out;
}

export function encodeEmptyRequest(): Uint8Array {
  return frameGrpcWebRequest(new Uint8Array(0));
}

export function encodeBlockIdRequest(height: bigint): Uint8Array {
  if (height < 0n || height > 0xffffffffffffffffn) {
    throw new RangeError('Invalid Zcash block height');
  }
  const v = encodeVarint(height);
  const payload = new Uint8Array(1 + v.length);
  payload[0] = 0x08; // field 1, wire 0
  payload.set(v, 1);
  return frameGrpcWebRequest(payload);
}

export interface GrpcWebResponseFrames {
  data: Uint8Array;
  trailers: Map<string, string>;
  grpcStatus: number;
}

function parseTrailers(trailerBytes: Uint8Array): { trailers: Map<string, string>; grpcStatus: number } {
  if (trailerBytes.length > ZCASH_STREAM_LIMITS.trailer) {
    throw new ZcashRpcError('format', 'gRPC-Web trailer exceeds 8 KiB limit');
  }
  const text = bytesToUtf8Strict(trailerBytes);
  const lines = text.split(/\r?\n/);
  const trailers = new Map<string, string>();
  let statusCount = 0;
  let grpcStatus = -1;

  for (const rawLine of lines) {
    if (rawLine.length === 0) continue;
    const colon = rawLine.indexOf(':');
    if (colon <= 0) {
      throw new ZcashRpcError('format', 'Malformed gRPC-Web trailer line');
    }
    const key = rawLine.slice(0, colon).trim().toLowerCase();
    const val = rawLine.slice(colon + 1).trim();
    if (key === 'grpc-status') {
      statusCount++;
      if (!/^[0-9]+$/.test(val)) {
        throw new ZcashRpcError('format', 'Invalid grpc-status value');
      }
      grpcStatus = Number(val);
    }
    trailers.set(key, val);
  }

  if (statusCount !== 1) {
    throw new ZcashRpcError('format', `Expected exactly one grpc-status trailer, got ${statusCount}`);
  }
  return { trailers, grpcStatus };
}

/**
 * Parses a gRPC-Web binary response from arbitrary chunks (supports byte-by-byte splitting).
 */
export function parseGrpcWebChunks(
  chunks: Iterable<Uint8Array>,
  maxTotalBytes: number
): GrpcWebResponseFrames {
  let total = 0;
  const collected: Uint8Array[] = [];
  for (const chunk of chunks) {
    total += chunk.length;
    if (total > maxTotalBytes) {
      throw new ZcashRpcError('format', `gRPC-Web stream exceeded ${maxTotalBytes} byte limit`);
    }
    collected.push(chunk);
  }
  const buf = new Uint8Array(total);
  let pos = 0;
  for (const chunk of collected) {
    buf.set(chunk, pos);
    pos += chunk.length;
  }

  let offset = 0;
  let dataFrame: Uint8Array | null = null;
  let trailerFrame: Uint8Array | null = null;

  while (offset < buf.length) {
    if (trailerFrame !== null) {
      throw new ZcashRpcError('format', 'Trailing data after gRPC-Web trailer frame');
    }
    if (offset + 5 > buf.length) {
      throw new ZcashRpcError('format', 'Truncated gRPC-Web frame header');
    }
    const flag = buf[offset]!;
    const frameLen = new DataView(buf.buffer, buf.byteOffset + offset + 1, 4).getUint32(0, false);
    offset += 5;
    if (offset + frameLen > buf.length) {
      throw new ZcashRpcError('format', 'Truncated gRPC-Web frame payload');
    }
    if ((flag & 0x01) !== 0) {
      throw new ZcashRpcError('format', 'Compressed gRPC-Web frames are rejected');
    }
    const slice = buf.subarray(offset, offset + frameLen);
    offset += frameLen;

    if (flag === 0x00) {
      if (dataFrame !== null) {
        throw new ZcashRpcError('format', 'Multiple gRPC-Web data frames are not allowed');
      }
      dataFrame = slice;
    } else if (flag === 0x80) {
      trailerFrame = slice;
    } else {
      throw new ZcashRpcError('format', `Unsupported gRPC-Web frame flag 0x${flag.toString(16)}`);
    }
  }

  if (dataFrame === null) {
    throw new ZcashRpcError('format', 'Missing gRPC-Web data frame');
  }
  if (trailerFrame === null) {
    throw new ZcashRpcError('format', 'Missing gRPC-Web trailer frame');
  }

  const { trailers, grpcStatus } = parseTrailers(trailerFrame);
  if (grpcStatus !== 0) {
    throw new ZcashRpcError('unavailable', `gRPC-Web returned non-zero grpc-status ${grpcStatus}`);
  }
  return { data: dataFrame, trailers, grpcStatus };
}

function skipUnknownField(bytes: Uint8Array, offset: number, wireType: number): number {
  if (wireType === 0) {
    return decodeVarint(bytes, offset).nextOffset;
  }
  if (wireType === 1) {
    if (offset + 8 > bytes.length) throw new Error('Truncated 64-bit protobuf field');
    return offset + 8;
  }
  if (wireType === 2) {
    const lenRes = decodeVarint(bytes, offset);
    if (lenRes.value > BigInt(bytes.length - lenRes.nextOffset)) {
      throw new Error('Truncated length-delimited protobuf field');
    }
    return lenRes.nextOffset + Number(lenRes.value);
  }
  if (wireType === 5) {
    if (offset + 4 > bytes.length) throw new Error('Truncated 32-bit protobuf field');
    return offset + 4;
  }
  throw new Error(`Unsupported protobuf wire type ${wireType}`);
}

interface ProtoField {
  fieldNumber: number;
  wireType: number;
  varint?: bigint;
  bytes?: Uint8Array;
}

function parseProtoFields(bytes: Uint8Array, wantedFields: ReadonlySet<number>): ProtoField[] {
  const fields: ProtoField[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const tagRes = decodeVarint(bytes, offset);
    offset = tagRes.nextOffset;
    if (tagRes.value === 0n) throw new Error('Invalid protobuf tag 0');
    const wireType = Number(tagRes.value & 7n);
    const fieldNumber = Number(tagRes.value >> 3n);
    if (fieldNumber <= 0) throw new Error('Invalid protobuf field number');
    if (wireType === 3 || wireType === 4) {
      throw new Error('Protobuf groups are not supported');
    }

    if (!wantedFields.has(fieldNumber)) {
      offset = skipUnknownField(bytes, offset, wireType);
      continue;
    }

    if (wireType === 0) {
      const v = decodeVarint(bytes, offset);
      offset = v.nextOffset;
      fields.push({ fieldNumber, wireType, varint: v.value });
    } else if (wireType === 2) {
      const lenRes = decodeVarint(bytes, offset);
      offset = lenRes.nextOffset;
      if (lenRes.value > BigInt(bytes.length - offset)) {
        throw new Error('Truncated protobuf bytes field');
      }
      const len = Number(lenRes.value);
      fields.push({ fieldNumber, wireType, bytes: bytes.slice(offset, offset + len) });
      offset += len;
    } else {
      throw new Error(`Unexpected wire type ${wireType} for field ${fieldNumber}`);
    }
  }
  return fields;
}

export function decodeLightdInfo(bytes: Uint8Array): { chainName: string } {
  const fields = parseProtoFields(bytes, new Set([4]));
  let chainName: string | null = null;
  for (const f of fields) {
    if (f.fieldNumber === 4) {
      if (f.wireType !== 2 || !f.bytes) throw new Error('Invalid LightdInfo.chainName wire type');
      if (chainName !== null) throw new Error('Duplicate LightdInfo.chainName');
      chainName = bytesToUtf8Strict(f.bytes);
    }
  }
  if (chainName === null) throw new Error('Missing LightdInfo.chainName');
  return { chainName };
}

export function decodeBlockId(bytes: Uint8Array): { height: bigint; hash: Uint8Array | null } {
  const fields = parseProtoFields(bytes, new Set([1, 2]));
  let height: bigint | null = null;
  let hash: Uint8Array | null = null;
  for (const f of fields) {
    if (f.fieldNumber === 1) {
      if (f.wireType !== 0 || f.varint === undefined) throw new Error('Invalid BlockID.height');
      if (height !== null) throw new Error('Duplicate BlockID.height');
      height = f.varint;
    } else if (f.fieldNumber === 2) {
      if (f.wireType !== 2 || !f.bytes) throw new Error('Invalid BlockID.hash');
      if (hash !== null) throw new Error('Duplicate BlockID.hash');
      if (f.bytes.length !== 32) throw new Error('BlockID.hash must be 32 bytes');
      hash = f.bytes;
    }
  }
  if (height === null) throw new Error('Missing BlockID.height');
  return { height, hash };
}

export interface CompactBlockHeader {
  height: bigint;
  /** Internal byte order (32B) from CompactBlock.hash field 3 */
  rawHash: Uint8Array;
  /** Display-order lowercase 64-char hex (reversed once) */
  displayHashHex: string;
  time: bigint;
}

export function decodeCompactBlock(bytes: Uint8Array): CompactBlockHeader {
  const fields = parseProtoFields(bytes, new Set([2, 3, 5]));
  let height: bigint | null = null;
  let rawHash: Uint8Array | null = null;
  let time: bigint | null = null;

  for (const f of fields) {
    if (f.fieldNumber === 2) {
      if (f.wireType !== 0 || f.varint === undefined) throw new Error('Invalid CompactBlock.height');
      if (height !== null) throw new Error('Duplicate CompactBlock.height');
      height = f.varint;
    } else if (f.fieldNumber === 3) {
      if (f.wireType !== 2 || !f.bytes) throw new Error('Invalid CompactBlock.hash');
      if (rawHash !== null) throw new Error('Duplicate CompactBlock.hash');
      if (f.bytes.length !== 32) throw new Error('CompactBlock.hash must be 32 bytes');
      rawHash = f.bytes;
    } else if (f.fieldNumber === 5) {
      if (f.wireType !== 0 || f.varint === undefined) throw new Error('Invalid CompactBlock.time');
      if (time !== null) throw new Error('Duplicate CompactBlock.time');
      if (f.varint > 0xffffffffn) throw new Error('CompactBlock.time exceeds uint32');
      time = f.varint;
    }
  }
  if (height === null || rawHash === null || time === null) {
    throw new Error('CompactBlock missing height, hash, or time');
  }
  return {
    height,
    rawHash,
    displayHashHex: bytesToHex(reverseBytes(rawHash)),
    time,
  };
}

export interface DecodedTreeState {
  network: string;
  height: bigint;
  hashHex: string;
  time: bigint;
  saplingTreeDigest: Uint8Array;
  orchardTreeDigest: Uint8Array;
}

export function decodeTreeState(bytes: Uint8Array): DecodedTreeState {
  const fields = parseProtoFields(bytes, new Set([1, 2, 3, 4, 5, 6]));
  let network: string | null = null;
  let height: bigint | null = null;
  let hashHex: string | null = null;
  let time: bigint | null = null;
  let saplingHex: string | null = null;
  let orchardHex: string | null = null;

  for (const f of fields) {
    if (f.fieldNumber === 1) {
      if (f.wireType !== 2 || !f.bytes) throw new Error('Invalid TreeState.network');
      if (network !== null) throw new Error('Duplicate TreeState.network');
      network = bytesToUtf8Strict(f.bytes);
    } else if (f.fieldNumber === 2) {
      if (f.wireType !== 0 || f.varint === undefined) throw new Error('Invalid TreeState.height');
      if (height !== null) throw new Error('Duplicate TreeState.height');
      height = f.varint;
    } else if (f.fieldNumber === 3) {
      if (f.wireType !== 2 || !f.bytes) throw new Error('Invalid TreeState.hash');
      if (hashHex !== null) throw new Error('Duplicate TreeState.hash');
      hashHex = bytesToUtf8Strict(f.bytes);
    } else if (f.fieldNumber === 4) {
      if (f.wireType !== 0 || f.varint === undefined) throw new Error('Invalid TreeState.time');
      if (time !== null) throw new Error('Duplicate TreeState.time');
      if (f.varint > 0xffffffffn) throw new Error('TreeState.time exceeds uint32');
      time = f.varint;
    } else if (f.fieldNumber === 5) {
      if (f.wireType !== 2 || !f.bytes) throw new Error('Invalid TreeState.saplingTree');
      if (saplingHex !== null) throw new Error('Duplicate TreeState.saplingTree');
      saplingHex = bytesToUtf8Strict(f.bytes);
    } else if (f.fieldNumber === 6) {
      if (f.wireType !== 2 || !f.bytes) throw new Error('Invalid TreeState.orchardTree');
      if (orchardHex !== null) throw new Error('Duplicate TreeState.orchardTree');
      orchardHex = bytesToUtf8Strict(f.bytes);
    }
  }

  if (!network || height === null || !hashHex || time === null || !saplingHex || !orchardHex) {
    throw new Error('TreeState missing required fields');
  }
  if (!isStrictLowerHex(hashHex, 32)) {
    throw new Error('TreeState.hash must be 64 lowercase hex characters');
  }
  if (saplingHex.length === 0 || saplingHex.length % 2 !== 0) {
    throw new Error('TreeState.saplingTree must be non-empty even-length hex');
  }
  if (orchardHex.length === 0 || orchardHex.length % 2 !== 0) {
    throw new Error('TreeState.orchardTree must be non-empty even-length hex');
  }
  const saplingBytes = hexToBytesAnyCase(saplingHex);
  const orchardBytes = hexToBytesAnyCase(orchardHex);

  return {
    network,
    height,
    hashHex,
    time,
    saplingTreeDigest: sha256Bytes(saplingBytes),
    orchardTreeDigest: sha256Bytes(orchardBytes),
  };
}

export type FetchLike = typeof fetch;

async function postGrpcWebOnce(
  origin: ZcashAllowedOrigin,
  method: ZcashRpcMethod,
  body: Uint8Array,
  fetchFn: FetchLike,
  signal?: AbortSignal
): Promise<Uint8Array> {
  const url = `${origin}${RPC_BASE_PATH}${method}`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(new Error('Zcash RPC timeout')), RPC_TIMEOUT_MS);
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
      res = await fetchFn(url, {
        method: 'POST',
        headers: {
          'content-type': 'application/grpc-web+proto',
          'x-grpc-web': '1',
        },
        body: body as unknown as BodyInit,
        credentials: 'omit',
        redirect: 'error',
        cache: 'no-store',
        signal: controller.signal,
      });
    } catch (err) {
      throw new ZcashRpcError(
        'transport',
        err instanceof Error ? err.message : `Zcash RPC ${method} network error`
      );
    }

    if (res.status !== 200) {
      const isTransient = res.status === 408 || res.status === 429 || (res.status >= 500 && res.status <= 599);
      throw new ZcashRpcError(
        isTransient ? 'transport' : 'format',
        `Zcash RPC ${method} HTTP ${res.status}`
      );
    }
    const headerGrpcStatus = res.headers.get('grpc-status');
    if (headerGrpcStatus !== null && headerGrpcStatus.trim() !== '0') {
      throw new ZcashRpcError(
        'unavailable',
        `Zcash RPC ${method} header grpc-status ${headerGrpcStatus}`
      );
    }
    const rawContentType = res.headers.get('content-type') ?? '';
    const mediaType = rawContentType.split(';', 1)[0]!.trim().toLowerCase();
    if (mediaType !== 'application/grpc-web+proto') {
      throw new ZcashRpcError('format', `Unexpected gRPC-Web content-type: ${rawContentType}`);
    }

    const limit = ZCASH_STREAM_LIMITS[method];
    const chunks: Uint8Array[] = [];
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      let total = 0;
      while (true) {
        let readRes: ReadableStreamReadResult<Uint8Array>;
        try {
          readRes = await reader.read();
        } catch (err) {
          throw new ZcashRpcError(
            'transport',
            err instanceof Error ? err.message : `Zcash RPC ${method} stream read error`
          );
        }
        const { done, value } = readRes;
        if (done) break;
        if (value) {
          total += value.length;
          if (total > limit) {
            await reader.cancel();
            throw new ZcashRpcError('format', `Zcash RPC ${method} exceeded ${limit} byte stream cap`);
          }
          chunks.push(value);
        }
      }
    } else {
      let arr: Uint8Array;
      try {
        arr = new Uint8Array(await res.arrayBuffer());
      } catch (err) {
        throw new ZcashRpcError(
          'transport',
          err instanceof Error ? err.message : `Zcash RPC ${method} body read error`
        );
      }
      if (arr.length > limit) {
        throw new ZcashRpcError('format', `Zcash RPC ${method} exceeded ${limit} byte stream cap`);
      }
      chunks.push(arr);
    }

    return parseGrpcWebChunks(chunks, limit).data;
  } finally {
    clearTimeout(timeoutId);
    if (signal) signal.removeEventListener('abort', onParentAbort);
  }
}

export async function callZcashGrpcWeb(
  origin: string,
  method: ZcashRpcMethod,
  body: Uint8Array,
  options?: { fetchFn?: FetchLike; signal?: AbortSignal }
): Promise<Uint8Array> {
  const safeOrigin = assertAllowedZcashOrigin(origin);
  const fetchFn = options?.fetchFn ?? globalThis.fetch;
  let lastErr: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    if (options?.signal?.aborted) throw new ZcashRpcError('transport', 'Request aborted');
    try {
      return await postGrpcWebOnce(safeOrigin, method, body, fetchFn, options?.signal);
    } catch (err) {
      lastErr = err;
      if (options?.signal?.aborted) throw err;
      const isTransientTransport = err instanceof ZcashRpcError && err.category === 'transport';
      if (!isTransientTransport) {
        throw err;
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : new ZcashRpcError('transport', 'Zcash RPC call failed');
}

export interface ZcashProviderObservation {
  origin: ZcashAllowedOrigin;
  zData: ZPublicData;
  zBytes: Uint8Array;
}

export async function fetchZcashAtHeight(
  origin: ZcashAllowedOrigin,
  targetHeight: bigint,
  options?: {
    fetchFn?: FetchLike;
    signal?: AbortSignal;
    expectedLatestHash?: Uint8Array | null;
    expectedZData?: ZPublicData;
  }
): Promise<ZcashProviderObservation> {
  const infoRaw = await callZcashGrpcWeb(origin, 'GetLightdInfo', encodeEmptyRequest(), options);
  const info = decodeLightdInfo(infoRaw);
  if (info.chainName !== 'main') {
    throw new ZcashRpcError('conflict', `Unexpected Zcash chainName "${info.chainName}"`);
  }

  const req = encodeBlockIdRequest(targetHeight);
  const [blockSettled, treeSettled] = await Promise.allSettled([
    callZcashGrpcWeb(origin, 'GetBlock', req, options),
    callZcashGrpcWeb(origin, 'GetTreeState', req, options),
  ]);

  let block: CompactBlockHeader | null = null;
  let tree: DecodedTreeState | null = null;
  let decodeError: ZcashRpcError | null = null;
  const expectedZ = options?.expectedZData;
  const expectedZHashHex = expectedZ ? bytesToHex(expectedZ.hash) : null;

  // Inspect EVERY already-received response for consistency conflicts BEFORE propagating any fetch error
  if (blockSettled.status === 'fulfilled') {
    try {
      block = decodeCompactBlock(blockSettled.value);
    } catch (err) {
      decodeError ??= new ZcashRpcError(
        'format',
        err instanceof Error ? err.message : 'Invalid CompactBlock payload'
      );
    }
    if (block) {
      if (block.height !== targetHeight) {
        throw new ZcashRpcError('conflict', 'Zcash CompactBlock height mismatch');
      }
      if (options?.expectedLatestHash && !equalBytes(options.expectedLatestHash, block.rawHash)) {
        throw new ZcashRpcError('conflict', 'Latest block hash does not match CompactBlock.hash');
      }
      if (expectedZ && expectedZHashHex) {
        if (block.displayHashHex !== expectedZHashHex || block.time !== expectedZ.time) {
          throw new ZcashRpcError('conflict', 'CompactBlock conflicts with expected receipt Z');
        }
      }
    }
  }

  if (treeSettled.status === 'fulfilled') {
    try {
      tree = decodeTreeState(treeSettled.value);
    } catch (err) {
      decodeError ??= new ZcashRpcError(
        'format',
        err instanceof Error ? err.message : 'Invalid TreeState payload'
      );
    }
    if (tree) {
      if (tree.network !== 'main') {
        throw new ZcashRpcError('conflict', `Unexpected TreeState.network "${tree.network}"`);
      }
      if (tree.height !== targetHeight) {
        throw new ZcashRpcError('conflict', 'Zcash TreeState height mismatch');
      }
      if (expectedZ && expectedZHashHex) {
        if (
          tree.hashHex !== expectedZHashHex ||
          tree.time !== expectedZ.time ||
          !equalBytes(tree.saplingTreeDigest, expectedZ.saplingTreeDigest) ||
          !equalBytes(tree.orchardTreeDigest, expectedZ.orchardTreeDigest)
        ) {
          throw new ZcashRpcError('conflict', 'TreeState conflicts with expected receipt Z');
        }
      }
    }
  }

  if (blockSettled.status === 'rejected' && isZcashConflictError(blockSettled.reason)) {
    throw blockSettled.reason;
  }
  if (treeSettled.status === 'rejected' && isZcashConflictError(treeSettled.reason)) {
    throw treeSettled.reason;
  }
  if (decodeError) {
    throw decodeError;
  }
  if (blockSettled.status === 'rejected') {
    throw blockSettled.reason;
  }
  if (treeSettled.status === 'rejected') {
    throw treeSettled.reason;
  }
  if (!block || !tree) {
    throw new ZcashRpcError('format', 'Missing decoded Zcash block or tree');
  }

  if (block.time !== tree.time) {
    throw new ZcashRpcError('conflict', 'Zcash timestamp mismatch between CompactBlock and TreeState');
  }
  if (block.displayHashHex !== tree.hashHex) {
    throw new ZcashRpcError('conflict', 'Reversed CompactBlock.hash does not match TreeState.hash');
  }

  const displayHashBytes = reverseBytes(block.rawHash);
  const zData: ZPublicData = {
    height: block.height,
    hash: displayHashBytes,
    time: block.time,
    saplingTreeDigest: tree.saplingTreeDigest,
    orchardTreeDigest: tree.orchardTreeDigest,
  };
  return {
    origin,
    zData,
    zBytes: serializeZ(zData),
  };
}

export type ZcashConsensusOutcome =
  | { status: 'ok'; zData: ZPublicData; zBytes: Uint8Array; origins: ZcashAllowedOrigin[] }
  | { status: 'mismatch'; reason: string }
  | { status: 'stale'; reason: string }
  | { status: 'single_source'; origin: ZcashAllowedOrigin; zData: ZPublicData; zBytes: Uint8Array; reason: string }
  | { status: 'unavailable'; reason: string };

/**
 * Issuance path: reads tips from both allowlisted Zcash providers, enforces tip diff <= 3,
 * selects min(tip) - 2, verifies identical Block+Tree across both providers and freshness window.
 */
export async function fetchZcashForIssuance(options?: {
  fetchFn?: FetchLike;
  signal?: AbortSignal;
  nowSec?: number;
}): Promise<ZcashConsensusOutcome> {
  const nowSec = BigInt(options?.nowSec ?? Math.floor(Date.now() / 1000));
  const origins = ZCASH_ALLOWED_ORIGINS;

  const tipResults = await Promise.allSettled(
    origins.map(async (origin) => {
      const infoRaw = await callZcashGrpcWeb(origin, 'GetLightdInfo', encodeEmptyRequest(), options);
      const info = decodeLightdInfo(infoRaw);
      if (info.chainName !== 'main') {
        throw new ZcashRpcError('conflict', `Wrong chainName: ${info.chainName}`);
      }
      const latestRaw = await callZcashGrpcWeb(origin, 'GetLatestBlock', encodeEmptyRequest(), options);
      const latest = decodeBlockId(latestRaw);
      return { origin, latest };
    })
  );

  for (const r of tipResults) {
    if (r.status === 'rejected' && isZcashConflictError(r.reason)) {
      return { status: 'mismatch', reason: r.reason.message };
    }
  }

  const okTips = tipResults
    .filter((r): r is PromiseFulfilledResult<{ origin: ZcashAllowedOrigin; latest: { height: bigint; hash: Uint8Array | null } }> => r.status === 'fulfilled')
    .map((r) => r.value);

  if (okTips.length === 0) {
    return { status: 'unavailable', reason: 'Both Zcash providers failed to respond' };
  }
  if (okTips.length === 1) {
    const only = okTips[0]!;
    try {
      const targetHeight = only.latest.height > 2n ? only.latest.height - 2n : only.latest.height;
      const obs = await fetchZcashAtHeight(only.origin, targetHeight, options);
      return {
        status: 'single_source',
        origin: only.origin,
        zData: obs.zData,
        zBytes: obs.zBytes,
        reason: 'Only one Zcash provider responded',
      };
    } catch (err) {
      if (isZcashConflictError(err)) {
        return { status: 'mismatch', reason: err.message };
      }
      return {
        status: 'unavailable',
        reason: err instanceof Error ? err.message : 'Zcash single provider read failed',
      };
    }
  }

  const tipA = okTips[0]!;
  const tipB = okTips[1]!;
  const diff = tipA.latest.height >= tipB.latest.height
    ? tipA.latest.height - tipB.latest.height
    : tipB.latest.height - tipA.latest.height;
  if (diff > 3n) {
    return { status: 'mismatch', reason: `Zcash tip difference ${diff.toString()} exceeds limit 3` };
  }

  const minTip = tipA.latest.height < tipB.latest.height ? tipA.latest.height : tipB.latest.height;
  if (minTip < 2n) {
    return { status: 'unavailable', reason: 'Zcash tip height too low' };
  }
  const targetHeight = minTip - 2n;

  const obsResults = await Promise.allSettled(
    okTips.map((t) =>
      fetchZcashAtHeight(t.origin, targetHeight, {
        ...options,
        expectedLatestHash: t.latest.height === targetHeight ? t.latest.hash : null,
      })
    )
  );

  for (const r of obsResults) {
    if (r.status === 'rejected' && isZcashConflictError(r.reason)) {
      return { status: 'mismatch', reason: r.reason.message };
    }
  }

  const okObs = obsResults
    .filter((r): r is PromiseFulfilledResult<ZcashProviderObservation> => r.status === 'fulfilled')
    .map((r) => r.value);

  if (okObs.length === 0) {
    return { status: 'unavailable', reason: 'Failed to read Zcash block and tree from both providers' };
  }
  if (okObs.length === 1) {
    return {
      status: 'single_source',
      origin: okObs[0]!.origin,
      zData: okObs[0]!.zData,
      zBytes: okObs[0]!.zBytes,
      reason: 'Only one Zcash provider returned block and tree',
    };
  }

  const obsA = okObs[0]!;
  const obsB = okObs[1]!;
  if (!equalBytes(obsA.zBytes, obsB.zBytes)) {
    return { status: 'mismatch', reason: 'Zcash providers disagreed on block or tree state' };
  }

  if (!isZcashFreshForIssuance(obsA.zData.time, nowSec)) {
    return { status: 'stale', reason: 'Zcash block timestamp is outside issuance freshness window' };
  }

  return {
    status: 'ok',
    zData: obsA.zData,
    zBytes: obsA.zBytes,
    origins: [obsA.origin, obsB.origin],
  };
}

/**
 * Historical verification path: fetches exact recorded height from both Zcash providers
 * without applying issuance freshness rules.
 */
export async function verifyZcashHistorical(
  expectedZBytes: Uint8Array,
  targetHeight: bigint,
  options?: { fetchFn?: FetchLike; signal?: AbortSignal }
): Promise<ZcashConsensusOutcome> {
  let expectedZData: ZPublicData | undefined;
  if (expectedZBytes.length === 108) {
    try {
      expectedZData = deserializeZ(expectedZBytes);
    } catch {
      expectedZData = undefined;
    }
  }

  const obsResults = await Promise.allSettled(
    ZCASH_ALLOWED_ORIGINS.map((origin) =>
      fetchZcashAtHeight(origin, targetHeight, { ...options, expectedZData })
    )
  );

  for (const r of obsResults) {
    if (r.status === 'rejected' && isZcashConflictError(r.reason)) {
      return { status: 'mismatch', reason: r.reason.message };
    }
  }

  const okObs = obsResults
    .filter((r): r is PromiseFulfilledResult<ZcashProviderObservation> => r.status === 'fulfilled')
    .map((r) => r.value);

  if (okObs.length === 0) {
    return { status: 'unavailable', reason: 'Neither Zcash provider returned historical block data' };
  }
  if (okObs.length === 1) {
    const only = okObs[0]!;
    if (!equalBytes(only.zBytes, expectedZBytes)) {
      return { status: 'mismatch', reason: 'Zcash provider disagreed with receipt Z bytes' };
    }
    return {
      status: 'single_source',
      origin: only.origin,
      zData: only.zData,
      zBytes: only.zBytes,
      reason: 'Only one Zcash provider confirmed historical block',
    };
  }

  const obsA = okObs[0]!;
  const obsB = okObs[1]!;
  if (!equalBytes(obsA.zBytes, obsB.zBytes)) {
    return { status: 'mismatch', reason: 'Zcash providers disagreed on historical block' };
  }
  if (!equalBytes(obsA.zBytes, expectedZBytes)) {
    return { status: 'mismatch', reason: 'Receipt Z bytes do not match live Zcash records' };
  }
  return {
    status: 'ok',
    zData: obsA.zData,
    zBytes: obsA.zBytes,
    origins: [obsA.origin, obsB.origin],
  };
}
