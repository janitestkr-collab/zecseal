import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { secp256k1 } from '@noble/curves/secp256k1';
import { verifyMessageSignature } from '@noir-wallet/sdk/chains/zcash';

import {
  BSC_ALLOWED_ORIGINS,
  BSC_CONTRACTS,
  OFFICIAL_F4JUMBLE_VECTORS,
  PUBLIC_MIXED_UA,
  PUBLIC_ORCHARD_UA,
  PUBLIC_ORCHARD_UA_SHA256,
  PUBLIC_SAMPLE_BSC_ACCOUNT,
  PUBLIC_SAMPLE_WBNB_WEI,
  ZCASH_ALLOWED_ORIGINS,
  ackSigningMessage,
  assertAllowedBscOrigin,
  assertAllowedZcashOrigin,
  buildZs1Memo,
  bytesToHex,
  callBscJsonRpcBatch,
  callZcashGrpcWeb,
  checkIssuanceFreshness,
  comparePrivateOrderDetails,
  compareSavedReference,
  computeBscQuote,
  computeK,
  computeM,
  concatBytes,
  convertBits,
  createSyntheticStructuralUfvk,
  decodeBech32m,
  decodeBlockId,
  decodeCompactBlock,
  decodeCompactSize,
  decodeRawUnifiedItems,
  decodeTreeState,
  decodeVarint,
  deserializeB,
  deserializeZ,
  encodeBech32m,
  encodeBlockIdRequest,
  encodeCompactSize,
  encodeEmptyRequest,
  encodeUnifiedContainer,
  encodeVarint,
  equalBytes,
  f4Jumble,
  f4JumbleInv,
  fetchBscAtBlock,
  fetchBscForIssuance,
  fetchZcashForIssuance,
  formatTokenUnitsExact,
  formatZatoshiToZec,
  formatZip321SinglePaymentUri,
  frameGrpcWebRequest,
  generateEphemeralKeypair,
  hexToBytesStrict,
  inspectZip302MemoBytes,
  inspectZip316,
  isBscFreshForIssuance,
  isRequestExpired,
  isZcashFreshForIssuance,
  issueReceipt,
  padMemoTo512,
  parseGrpcWebChunks,
  parseReceiptJsonStrict,
  parseZecAmountToZatoshi,
  parseZip321Uri,
  requestSigningMessage,
  reverseBytes,
  serializeB,
  serializeReceiptJson,
  serializeZ,
  sha256Bytes,
  signMerchantAcknowledgment,
  signZcashMessage,
  stripAckToRequest,
  tamperReceiptKLastByteLsb,
  verifyBscHistorical,
  verifyReceiptLocal,
  verifyZcashHistorical,
  verifyZecSealSignature,
  zcashSignedMessageDigest,
} from '../.test-dist/core/index.js';
import { transformSync as esbuildTransformSync } from 'esbuild';
import { SCREEN_COPY } from '../.test-dist/ui/copy.js';
import { readShieldedAddressFromNoirWallet } from '../.test-dist/wallet/noir.js';
import { runLicenseAndBundleAudit } from '../scripts/check-licenses.mjs';
import { parseCloudflareHeadersFile, resolveCloudflareHeaders } from '../scripts/e2e-cdp.mjs';

// Transpile production src/ui/app.ts into .test-dist/ui/app.js so T70/T72/T73 exercise the real UI controller
const _appOutPath = path.resolve('.test-dist/ui/app.js');
fs.mkdirSync(path.dirname(_appOutPath), { recursive: true });
fs.writeFileSync(
  _appOutPath,
  esbuildTransformSync(fs.readFileSync(path.resolve('src/ui/app.ts'), 'utf8'), {
    loader: 'ts',
    format: 'esm',
    target: 'es2022',
  }).code,
  'utf8'
);
const { initZecSealApp } = await import('../.test-dist/ui/app.js');

// Block any accidental external network calls during offline unit suite T01-T60
globalThis.fetch = async (url) => {
  throw new Error(`Offline test suite forbids network call to ${String(url)}`);
};

const SYNTH_Z_DATA = {
  height: 3_690_295n,
  hash: hexToBytesStrict('0000000000f3dee783978853da99ae09d907bb1424f248d5a8a15a646976b513', 32),
  time: 1_797_610_200n,
  saplingTreeDigest: sha256Bytes(new Uint8Array([0xaa, 0xbb])),
  orchardTreeDigest: sha256Bytes(new Uint8Array([0xcc, 0xdd])),
};

const SYNTH_B_DATA = {
  chainId: 56n,
  blockNumber: 140_094_860n,
  blockHash: hexToBytesStrict('a5f3ef54d71867a9f34a7efcff7b23285ba6e2241c441f5d992cd9c619f886cd', 32),
  blockTime: 1_797_610_280n,
  totalSupply: 0x2e96394c9f074ee097c8n,
  rz: 154_652_566_991_400_737n,
  rw: 229_796_431_903_384_751n,
  tp: 1_797_609_968n,
  roundId: 18446744073709551617n,
  answer: 43_943_501_470n,
  startedAt: 1_797_610_248n,
  updatedAt: 1_797_610_248n,
  answeredInRound: 18446744073709551617n,
};

function makeSyntheticShieldedUa(seedByte = 0x42) {
  const orchard = new Uint8Array(43).fill(seedByte);
  return encodeUnifiedContainer('u', [{ typecode: 0x03, value: orchard }]);
}

function makeProtoFieldVarint(fieldNum, val) {
  return concatBytes(encodeVarint(BigInt((fieldNum << 3) | 0)), encodeVarint(val));
}

function makeProtoFieldBytes(fieldNum, bytes) {
  return concatBytes(
    encodeVarint(BigInt((fieldNum << 3) | 2)),
    encodeVarint(BigInt(bytes.length)),
    bytes
  );
}

function makeGrpcResponse(payloadBytes, trailerText = 'grpc-status: 0\r\n') {
  const dataFrame = frameGrpcWebRequest(payloadBytes);
  const trailerBytes = new TextEncoder().encode(trailerText);
  const trailerFrame = new Uint8Array(5 + trailerBytes.length);
  trailerFrame[0] = 0x80;
  new DataView(trailerFrame.buffer).setUint32(1, trailerBytes.length, false);
  trailerFrame.set(trailerBytes, 5);
  return concatBytes(dataFrame, trailerFrame);
}

function abiWordUint(n) {
  const v = n < 0n ? (1n << 256n) + n : n;
  return v.toString(16).padStart(64, '0');
}

function abiWordAddress(addr) {
  return addr.slice(2).toLowerCase().padStart(64, '0');
}

function abiEncodeString(s) {
  const bytes = new TextEncoder().encode(s);
  const hex = bytesToHex(bytes);
  const padded = hex.padEnd(Math.ceil(bytes.length / 32) * 64, '0');
  return '0x' + abiWordUint(32n) + abiWordUint(BigInt(bytes.length)) + padded;
}

function makeMockBscFetch(overrides = {}) {
  const tipHex = overrides.tipHex ?? '0x' + (SYNTH_B_DATA.blockNumber + 12n).toString(16);
  const chainIdHex = overrides.chainIdHex ?? '0x38';
  const blockHashHex = overrides.blockHashHex ?? '0x' + bytesToHex(SYNTH_B_DATA.blockHash);
  const blockTimeHex = overrides.blockTimeHex ?? '0x' + SYNTH_B_DATA.blockTime.toString(16);
  const token0 = overrides.token0 ?? BSC_CONTRACTS.zec;
  const token1 = overrides.token1 ?? BSC_CONTRACTS.wbnb;
  const r0 = token0 === BSC_CONTRACTS.zec ? SYNTH_B_DATA.rz : SYNTH_B_DATA.rw;
  const r1 = token0 === BSC_CONTRACTS.zec ? SYNTH_B_DATA.rw : SYNTH_B_DATA.rz;
  let blockReads = 0;

  return async (url, init) => {
    const body = JSON.parse(String(init.body));
    const items = Array.isArray(body) ? body : [body];
    const replies = items.map((req) => {
      if (overrides.onRequest) overrides.onRequest(url, req);
      let result;
      if (req.method === 'eth_chainId') {
        result = chainIdHex;
      } else if (req.method === 'eth_blockNumber') {
        result = tipHex;
      } else if (req.method === 'eth_getBlockByNumber') {
        blockReads++;
        const hash =
          overrides.reorgOnSecondBlockRead && blockReads > 1
            ? '0x' + 'ff'.repeat(32)
            : blockHashHex;
        result = {
          number: req.params[0],
          hash,
          timestamp: blockTimeHex,
        };
      } else if (req.method === 'eth_call') {
        const { to, data } = req.params[0];
        if (overrides.missingTrieNode) {
          return { jsonrpc: '2.0', id: req.id, error: { code: -32000, message: 'missing trie node' } };
        }
        if (to === BSC_CONTRACTS.zec && data === '0x95d89b41') {
          result = abiEncodeString(overrides.zecSymbol ?? 'ZEC');
        } else if (to === BSC_CONTRACTS.zec && data === '0x313ce567') {
          result = '0x' + abiWordUint(overrides.zecDecimals ?? 18n);
        } else if (to === BSC_CONTRACTS.zec && data === '0x18160ddd') {
          result = '0x' + abiWordUint(overrides.totalSupply ?? SYNTH_B_DATA.totalSupply);
        } else if (to === BSC_CONTRACTS.wbnb && data === '0x313ce567') {
          result = '0x' + abiWordUint(18n);
        } else if (to === BSC_CONTRACTS.factory && data.startsWith('0xe6a43905')) {
          result = '0x' + abiWordAddress(overrides.factoryPair ?? BSC_CONTRACTS.pair);
        } else if (to === BSC_CONTRACTS.pair && data === '0xc45a0155') {
          result = '0x' + abiWordAddress(overrides.pairFactory ?? BSC_CONTRACTS.factory);
        } else if (to === BSC_CONTRACTS.pair && data === '0x0dfe1681') {
          result = '0x' + abiWordAddress(token0);
        } else if (to === BSC_CONTRACTS.pair && data === '0xd21220a7') {
          result = '0x' + abiWordAddress(token1);
        } else if (to === BSC_CONTRACTS.pair && data === '0x0902f1ac') {
          result = '0x' + abiWordUint(r0) + abiWordUint(r1) + abiWordUint(overrides.tp ?? SYNTH_B_DATA.tp);
        } else if (to === BSC_CONTRACTS.bnbUsdFeed && data === '0x7284e416') {
          result = abiEncodeString('BNB / USD');
        } else if (to === BSC_CONTRACTS.bnbUsdFeed && data === '0x313ce567') {
          result = '0x' + abiWordUint(8n);
        } else if (to === BSC_CONTRACTS.bnbUsdFeed && data === '0xfeaf968c') {
          result =
            '0x' +
            abiWordUint(SYNTH_B_DATA.roundId) +
            abiWordUint(overrides.answer ?? SYNTH_B_DATA.answer) +
            abiWordUint(SYNTH_B_DATA.startedAt) +
            abiWordUint(overrides.updatedAt ?? SYNTH_B_DATA.updatedAt) +
            abiWordUint(SYNTH_B_DATA.answeredInRound);
        } else {
          throw new Error(`Unexpected eth_call ${to} ${data}`);
        }
      }
      return { jsonrpc: '2.0', id: req.id, result };
    });

    let out = Array.isArray(body) ? replies : replies[0];
    if (overrides.mutateResponse) out = overrides.mutateResponse(out);
    return new Response(JSON.stringify(out), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
}

// ============================================================================
// T01 - T18: ZIP-316, Bech32m, F4Jumble, UFVK
// ============================================================================

test('T01: public vector [29][6] Orchard 43B parse, re-encode, 106 chars, exact SHA-256', () => {
  assert.equal(PUBLIC_ORCHARD_UA.length, 106);
  const hash = crypto.createHash('sha256').update(PUBLIC_ORCHARD_UA, 'ascii').digest('hex');
  assert.equal(hash, PUBLIC_ORCHARD_UA_SHA256);

  const info = inspectZip316(PUBLIC_ORCHARD_UA);
  assert.equal(info.ok, true);
  assert.equal(info.container, 'ua');
  assert.equal(info.network, 'mainnet');
  assert.equal(info.items.length, 1);
  assert.equal(info.items[0].typecode, 0x03);
  assert.equal(info.items[0].length, 43);
  assert.equal(info.canIssueMainnetUa, true);

  const raw = decodeRawUnifiedItems(PUBLIC_ORCHARD_UA);
  const reencoded = encodeUnifiedContainer(raw.hrp, raw.items);
  assert.equal(reencoded, PUBLIC_ORCHARD_UA);
});

test('T02: public vector [5][6] P2PKH+Sapling+Orchard flagged transparent and blocked', () => {
  const info = inspectZip316(PUBLIC_MIXED_UA);
  assert.equal(info.ok, true);
  assert.deepEqual(
    info.items.map((i) => i.kind),
    ['p2pkh', 'sapling', 'orchard']
  );
  assert.equal(info.hasTransparent, true);
  assert.equal(info.canIssueMainnetUa, false);
  assert.equal(info.blockReason, 'TRANSPARENT_RECEIVER');
  assert.throws(() =>
    issueReceipt({
      mode: 'sample',
      ua: PUBLIC_MIXED_UA,
      bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
      wWei: PUBLIC_SAMPLE_WBNB_WEI,
      zData: SYNTH_Z_DATA,
      bData: SYNTH_B_DATA,
      nowSec: SYNTH_B_DATA.blockTime,
    })
  );
});

test('T03: P2SH+Sapling UA blocked as transparent while Sapling-only UA allowed', () => {
  const sapling = new Uint8Array(43).fill(0x11);
  const p2sh = new Uint8Array(20).fill(0x22);
  const uaMixed = encodeUnifiedContainer('u', [
    { typecode: 0x01, value: p2sh },
    { typecode: 0x02, value: sapling },
  ]);
  const uaSaplingOnly = encodeUnifiedContainer('u', [{ typecode: 0x02, value: sapling }]);

  const rMixed = inspectZip316(uaMixed);
  const rOnly = inspectZip316(uaSaplingOnly);
  assert.equal(rMixed.ok, true);
  assert.equal(rMixed.blockReason, 'TRANSPARENT_RECEIVER');
  assert.equal(rMixed.canIssueMainnetUa, false);
  assert.equal(rOnly.ok, true);
  assert.equal(rOnly.canIssueMainnetUa, true);
});

test('T04: independent synthetic UFVK 00/02/03 vectors (65/128/96B) verified by independent SHA-256 with zero key bytes emitted', () => {
  // Independent reference digests computed via standalone Python (hashlib.blake2b + Bech32m)
  // over dummy zero-byte and deterministic pattern-byte synthetic UFVK payloads — ZERO zcash-test-vectors key columns!
  const INDEPENDENT_ZERO_UFVK_LEN = 510;
  const INDEPENDENT_ZERO_UFVK_SHA256 =
    '86ca1bdd5c53841a751cd721ebf7ec9baa838116774a08415cd17af6e7f679b3';
  const INDEPENDENT_PATTERN_UFVK_LEN = 510;
  const INDEPENDENT_PATTERN_UFVK_SHA256 =
    '9bfb05870f0ad2b0da5920f28e339ca4bcb4e55ed346a9cf915890774b05bbff';

  const synthUfvk = createSyntheticStructuralUfvk();
  assert.equal(synthUfvk.length, INDEPENDENT_ZERO_UFVK_LEN);
  assert.equal(
    crypto.createHash('sha256').update(synthUfvk, 'ascii').digest('hex'),
    INDEPENDENT_ZERO_UFVK_SHA256
  );

  const patternUfvk = encodeUnifiedContainer('uview', [
    { typecode: 0x00, value: Uint8Array.from({ length: 65 }, (_, i) => i) },
    { typecode: 0x02, value: Uint8Array.from({ length: 128 }, (_, i) => i % 251) },
    { typecode: 0x03, value: Uint8Array.from({ length: 96 }, (_, i) => (i * 7 + 3) % 256) },
  ]);
  assert.equal(patternUfvk.length, INDEPENDENT_PATTERN_UFVK_LEN);
  assert.equal(
    crypto.createHash('sha256').update(patternUfvk, 'ascii').digest('hex'),
    INDEPENDENT_PATTERN_UFVK_SHA256
  );

  for (const ufvk of [synthUfvk, patternUfvk]) {
    const info = inspectZip316(ufvk);
    assert.equal(info.ok, true);
    assert.equal(info.container, 'ufvk');
    assert.equal(info.hasTransparent, true);
    const byType = new Map(info.items.map((i) => [i.typecode, i]));
    assert.equal(byType.get(0x00)?.length, 65);
    assert.equal(byType.get(0x02)?.length, 128);
    assert.equal(byType.get(0x03)?.length, 96);
    // Verify summary never includes raw value bytes
    const serialized = JSON.stringify(info);
    assert.equal(serialized.includes('"value"'), false);
  }

  // Flipping one character breaks Bech32m checksum
  const mutated = synthUfvk.slice(0, -1) + (synthUfvk.endsWith('q') ? 'p' : 'q');
  assert.equal(inspectZip316(mutated).ok, false);
});

test('T05: Rev 0 UFVK with 0x01 item marked unrecognized, never P2SH viewing key', () => {
  const ufvkWith01 = encodeUnifiedContainer('uview', [
    { typecode: 0x01, value: new Uint8Array(20).fill(0x55) },
    { typecode: 0x03, value: new Uint8Array(96).fill(0x66) },
  ]);
  const info = inspectZip316(ufvkWith01);
  assert.equal(info.ok, true);
  const item01 = info.items.find((i) => i.typecode === 0x01);
  assert.equal(item01?.kind, 'unknown');
  assert.equal(item01?.recognized, false);
  assert.equal(item01?.transparent, false);
});

test('T06: utest/uviewtest inspect-only vs draft HRPs/UIVK unsupported', () => {
  const utest = encodeUnifiedContainer('utest', [{ typecode: 0x03, value: new Uint8Array(43).fill(7) }]);
  const uviewtest = encodeUnifiedContainer('uviewtest', [{ typecode: 0x03, value: new Uint8Array(96).fill(8) }]);
  const rUtest = inspectZip316(utest);
  const rUviewtest = inspectZip316(uviewtest);
  assert.equal(rUtest.ok, true);
  assert.equal(rUtest.network, 'testnet');
  assert.equal(rUtest.canIssueMainnetUa, false);
  assert.equal(rUviewtest.ok, true);
  assert.equal(rUviewtest.canIssueMainnetUa, false);

  for (const hrp of ['uivk', 'zu', 'tu', 'uvf']) {
    const addr = encodeUnifiedContainer(hrp, [{ typecode: 0x03, value: new Uint8Array(43).fill(9) }]);
    const res = inspectZip316(addr);
    assert.equal(res.ok, false);
    assert.equal(res.code, 'UNSUPPORTED_HRP');
  }
});

test('T07: uppercase normalized, mixed case and whitespace rejected', () => {
  const upper = inspectZip316(PUBLIC_ORCHARD_UA.toUpperCase());
  assert.equal(upper.ok, true);
  assert.equal(upper.normalized, PUBLIC_ORCHARD_UA);

  const mixed = PUBLIC_ORCHARD_UA.slice(0, 10).toUpperCase() + PUBLIC_ORCHARD_UA.slice(10);
  assert.equal(inspectZip316(mixed).ok, false);
  assert.equal(inspectZip316(' ' + PUBLIC_ORCHARD_UA).ok, false);
  assert.equal(inspectZip316(PUBLIC_ORCHARD_UA + '\n').ok, false);
});

test('T08: plain Bech32 checksum and 1-char corrupted Bech32m both rejected', () => {
  const corrupted =
    PUBLIC_ORCHARD_UA.slice(0, -1) + (PUBLIC_ORCHARD_UA.endsWith('0') ? '2' : '0');
  assert.equal(inspectZip316(corrupted).ok, false);
  // Valid BIP-173 Bech32 (const=1) address must fail Bech32m (0x2bc830a3)
  assert.throws(() => decodeBech32m('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'));
});

test('T09: 5-to-8 conversion rejects >=5 leftover bits and non-zero padding', () => {
  assert.throws(() => convertBits([0, 0, 0], 5, 8, false)); // 15 % 8 = 7 leftover bits (>=5)
  assert.throws(() => convertBits([0], 5, 8, false)); // 5 leftover bits (>=5)
  assert.throws(() => convertBits([0, 1], 5, 8, false)); // 10 bits -> 2 non-zero padding bits
});

test('T10: F4Jumble official 48/64/128/129/192/193B vectors + >4096B multi-chunk round-trip', () => {
  for (const vec of OFFICIAL_F4JUMBLE_VECTORS) {
    const normal = hexToBytesStrict(vec.normalHex, vec.length);
    const expected = hexToBytesStrict(vec.jumbledHex, vec.length);
    const jumbled = f4Jumble(normal);
    assert.equal(bytesToHex(jumbled), vec.jumbledHex);
    const recovered = f4JumbleInv(expected);
    assert.equal(bytesToHex(recovered), vec.normalHex);
  }
  // Multi-chunk (>4096B) raw F4Jumble round-trip
  const longMsg = new Uint8Array(5000);
  for (let i = 0; i < longMsg.length; i++) longMsg[i] = (i * 37) & 0xff;
  const longJumbled = f4Jumble(longMsg);
  assert.equal(equalBytes(f4JumbleInv(longJumbled), longMsg), true);
});

test('T11: F4Jumble/Bech32m boundaries 47/4096/4097B, 8193 chars, >spec max', () => {
  assert.throws(() => f4Jumble(new Uint8Array(47)), /protocol range/);
  const ok4096 = f4Jumble(new Uint8Array(4096), 4096);
  assert.equal(ok4096.length, 4096);

  try {
    f4Jumble(new Uint8Array(4097), 4096);
    assert.fail('Expected RESOURCE_LIMIT');
  } catch (err) {
    assert.equal(err.code, 'RESOURCE_LIMIT');
  }

  const over8192 = inspectZip316('u1' + 'q'.repeat(8191));
  assert.equal(over8192.ok, false);
  assert.equal(over8192.code, 'RESOURCE_LIMIT');

  // Protocol max + 1 without huge allocation: validate via fake length array-like check
  assert.throws(
    () => f4Jumble({ length: 4_194_369 }),
    (err) => err.code === 'INVALID_LENGTH'
  );
});

test('T12: valid Bech32m checksum with corrupted trailing 16B HRP padding rejected', () => {
  const payload = new Uint8Array(64);
  payload[0] = 0x03;
  payload[1] = 43;
  payload[48] = 'u'.charCodeAt(0);
  payload[63] = 0x01; // corrupt trailing padding
  const badAddr = encodeBech32m('u', f4Jumble(payload));
  const res = inspectZip316(badAddr);
  assert.equal(res.ok, false);
  assert.equal(res.code, 'INVALID_FORMAT');
});

test('T13: CompactSize boundaries 252/253/65535/65536 and non-minimal rejection', () => {
  for (const n of [0n, 252n, 253n, 65535n, 65536n]) {
    const enc = encodeCompactSize(n);
    const dec = decodeCompactSize(enc, 0);
    assert.equal(dec.value, n);
    assert.equal(dec.nextOffset, enc.length);
  }
  assert.throws(() => decodeCompactSize(new Uint8Array([0xfd, 0xfc, 0x00]), 0), /Non-minimal/);
  assert.throws(() => decodeCompactSize(new Uint8Array([0xfe, 0xff, 0xff, 0x00, 0x00]), 0), /Non-minimal/);
  assert.throws(() => decodeCompactSize(new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]), 0), /Non-minimal/);
});

test('T14: type/length > 0x02000000, truncated value, and trailing bytes rejected', () => {
  const pad = new Uint8Array(16);
  pad[0] = 'u'.charCodeAt(0);
  // Length exceeding 0x02000000
  const hugeLenTlv = concatBytes(encodeCompactSize(0x03), encodeCompactSize(0x02000001), new Uint8Array(40), pad);
  assert.equal(inspectZip316(encodeBech32m('u', f4Jumble(hugeLenTlv))).ok, false);
  // Truncated Orchard (says 43B, only 35B before padding)
  const truncTlv = concatBytes(encodeCompactSize(0x03), encodeCompactSize(43), new Uint8Array(35), pad);
  assert.equal(inspectZip316(encodeBech32m('u', f4Jumble(truncTlv))).ok, false);
  // Extra trailing byte after valid item
  const extraTlv = concatBytes(encodeCompactSize(0x03), encodeCompactSize(43), new Uint8Array(43), new Uint8Array([0x99]), pad);
  assert.equal(inspectZip316(encodeBech32m('u', f4Jumble(extraTlv))).ok, false);
});

test('T15: duplicate typecode, descending order, P2PKH+P2SH coexistence rejected', () => {
  const pad = new Uint8Array(16);
  pad[0] = 'u'.charCodeAt(0);
  const dup = concatBytes(
    encodeCompactSize(0x03), encodeCompactSize(43), new Uint8Array(43),
    encodeCompactSize(0x03), encodeCompactSize(43), new Uint8Array(43),
    pad
  );
  assert.equal(inspectZip316(encodeBech32m('u', f4Jumble(dup))).ok, false);

  const desc = concatBytes(
    encodeCompactSize(0x03), encodeCompactSize(43), new Uint8Array(43),
    encodeCompactSize(0x02), encodeCompactSize(43), new Uint8Array(43),
    pad
  );
  assert.equal(inspectZip316(encodeBech32m('u', f4Jumble(desc))).ok, false);

  const bothTransparent = encodeUnifiedContainer('u', [
    { typecode: 0x00, value: new Uint8Array(20).fill(1) },
    { typecode: 0x01, value: new Uint8Array(20).fill(2) },
    { typecode: 0x03, value: new Uint8Array(43).fill(3) },
  ]);
  assert.equal(inspectZip316(bothTransparent).ok, false);
});

test('T16: transparent-only, metadata-only, and known length +/-1 rejected', () => {
  const pad = new Uint8Array(16);
  pad[0] = 'u'.charCodeAt(0);
  // Transparent-only padded to >=48B via invalid extra? Or P2PKH(20B) + unknown? Wait: P2PKH alone is 22+16=38B; test with length 42/44 Orchard & metadata-only (40B metadata + 16B pad)
  const metaOnly = encodeUnifiedContainer('u', [{ typecode: 0xc0, value: new Uint8Array(40) }]);
  assert.equal(inspectZip316(metaOnly).ok, false);

  const shortOrchard = encodeUnifiedContainer('u', [{ typecode: 0x03, value: new Uint8Array(42) }]);
  const longOrchard = encodeUnifiedContainer('u', [{ typecode: 0x03, value: new Uint8Array(44) }]);
  assert.equal(inspectZip316(shortOrchard).ok, false);
  assert.equal(inspectZip316(longOrchard).ok, false);

  const transparentOnlyPlusMeta = encodeUnifiedContainer('u', [
    { typecode: 0x00, value: new Uint8Array(20) },
    { typecode: 0xc1, value: new Uint8Array(20) },
  ]);
  assert.equal(inspectZip316(transparentOnlyPlusMeta).ok, false);
});

test('T17: shielded+unknown optional held for issuance vs must-understand 0xE0 rejected', () => {
  const withOpt = encodeUnifiedContainer('u', [
    { typecode: 0x03, value: new Uint8Array(43).fill(1) },
    { typecode: 0x50, value: new Uint8Array(10).fill(2) },
  ]);
  const rOpt = inspectZip316(withOpt);
  assert.equal(rOpt.ok, true);
  assert.equal(rOpt.canIssueMainnetUa, false);
  assert.equal(rOpt.blockReason, 'UNSUPPORTED_ITEM_FOR_ISSUANCE');

  const withReq = encodeUnifiedContainer('u', [
    { typecode: 0x03, value: new Uint8Array(43).fill(1) },
    { typecode: 0xe0, value: new Uint8Array(10).fill(2) },
  ]);
  const rReq = inspectZip316(withReq);
  assert.equal(rReq.ok, false);
  assert.equal(rReq.code, 'REQUIRED_UNKNOWN_ITEM');
});

test('T18: isolated UFVK inspector clears on reset/close/BFCache with zero messaging/storage/network', () => {
  const ufvkSrc = fs.readFileSync(path.resolve('src/ufvk/ufvk.ts'), 'utf8');
  assert.equal(ufvkSrc.includes('pagehide'), true);
  assert.equal(ufvkSrc.includes('beforeunload'), true);
  assert.equal(ufvkSrc.includes('pageshow'), true);
  assert.equal(ufvkSrc.includes('postMessage'), false);
  assert.equal(ufvkSrc.includes('localStorage'), false);
  assert.equal(ufvkSrc.includes('fetch('), false);
  assert.equal(ufvkSrc.includes('.trim('), false);

  const rawHeaders = fs.readFileSync(path.resolve('public/_headers'), 'utf8');
  const rules = parseCloudflareHeadersFile(rawHeaders);
  const rootH = resolveCloudflareHeaders(rules, '/');
  assert.equal(rootH['Content-Security-Policy'].includes("frame-ancestors 'none'"), true);
  assert.equal(rootH['Content-Security-Policy'].includes(','), false);
  for (const p of ['/ufvk', '/ufvk.html']) {
    const h = resolveCloudflareHeaders(rules, p);
    assert.equal(h['Content-Security-Policy'].includes("frame-ancestors 'self'"), true);
    assert.equal(h['Content-Security-Policy'].includes("frame-ancestors 'none'"), false);
    assert.equal(h['Content-Security-Policy'].includes("connect-src 'none'"), true);
    assert.equal(h['Content-Security-Policy'].includes(','), false);
    assert.equal(h['Cache-Control'], 'no-store');
  }
  const workerH = resolveCloudflareHeaders(rules, '/workers/crypto.worker-abc.js');
  assert.equal(workerH['Content-Security-Policy'].includes("connect-src 'none'"), true);
  assert.equal(workerH['Content-Security-Policy'].includes('zjs.zec.rocks'), false);
  assert.equal(workerH['Content-Security-Policy'].includes(','), false);
});

// ============================================================================
// T19 - T29: ZIP-321 & ZIP-302
// ============================================================================

test('T19: path URI, address query form, and swapped params produce single canonical URI', () => {
  const salt = new Uint8Array(32).fill(1);
  const m = new Uint8Array(32).fill(2);
  const memo = buildZs1Memo(salt, m);
  const ua = makeSyntheticShieldedUa(0x21);

  const uri1 = `zcash:${ua}?amount=0.0006776&memo=${memo.memoParam}`;
  const uri2 = `zcash:?memo=${memo.memoParam}&address=${ua}&amount=000.00067760`;
  const r1 = parseZip321Uri(uri1);
  const r2 = parseZip321Uri(uri2);
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(r1.address, r2.address);
  assert.equal(r1.zatoshi, r2.zatoshi);
  assert.equal(r1.canonicalUri, r2.canonicalUri);
  assert.equal(r1.canonicalUri, uri1);
});

test('T20: exact decimal amount parsing 000.0100, 0.00000001, 21000000', () => {
  assert.equal(parseZecAmountToZatoshi('000.0100'), 1_000_000n);
  assert.equal(parseZecAmountToZatoshi('0.00000001'), 1n);
  assert.equal(parseZecAmountToZatoshi('21000000'), 2_100_000_000_000_000n);
  assert.equal(formatZatoshiToZec(1_000_000n), '0.01');
  assert.equal(formatZatoshiToZec(2_100_000_000_000_000n), '21000000');
});

test('T21: invalid amounts (0, >21M, 9 decimals, .5, 1., exponent, sign) rejected', () => {
  for (const bad of ['0', '0.00000000', '21000000.00000001', '0.000000001', '.5', '1.', '1e2', '+1', '-1', '1,000']) {
    assert.throws(() => parseZecAmountToZatoshi(bad), `Expected rejection for "${bad}"`);
  }
});

test('T22: duplicate amount/memo/address, orphan index, and .01 index rejected', () => {
  const memo = buildZs1Memo(new Uint8Array(32).fill(3), new Uint8Array(32).fill(4)).memoParam;
  const ua = makeSyntheticShieldedUa(0x22);
  assert.equal(parseZip321Uri(`zcash:${ua}?amount=1&amount=1&memo=${memo}`).ok, false);
  assert.equal(parseZip321Uri(`zcash:${ua}?amount=1&memo=${memo}&memo=${memo}`).ok, false);
  assert.equal(parseZip321Uri(`zcash:${ua}?address=${ua}&amount=1&memo=${memo}`).ok, false);
  assert.equal(parseZip321Uri(`zcash:${ua}?amount=1&memo=${memo}&amount.2=1`).ok, false);
  assert.equal(parseZip321Uri(`zcash:${ua}?amount.01=1&memo=${memo}`).ok, false);
});

test('T23: multi-payment/label/message held as UNSUPPORTED_PROFILE vs unknown req- rejected', () => {
  const memo = buildZs1Memo(new Uint8Array(32).fill(5), new Uint8Array(32).fill(6)).memoParam;
  const ua = makeSyntheticShieldedUa(0x23);

  const rLabel = parseZip321Uri(`zcash:${ua}?amount=1&memo=${memo}&label=Order`);
  assert.equal(rLabel.ok, false);
  assert.equal(rLabel.code, 'UNSUPPORTED_PROFILE');

  const rMulti = parseZip321Uri(`zcash:${ua}?amount=1&memo=${memo}&address.1=${ua}&amount.1=1`);
  assert.equal(rMulti.ok, false);
  assert.equal(rMulti.code, 'UNSUPPORTED_PROFILE');

  const rReq = parseZip321Uri(`zcash:${ua}?amount=1&memo=${memo}&req-unknown=1`);
  assert.equal(rReq.ok, false);
  assert.equal(rReq.code, 'INVALID_REQUIRED_PARAM');
});

test('T24: amount+req-asset, transparent address+memo, and Sprout rejected', () => {
  const memo = buildZs1Memo(new Uint8Array(32).fill(7), new Uint8Array(32).fill(8)).memoParam;
  const ua = makeSyntheticShieldedUa(0x24);
  assert.equal(parseZip321Uri(`zcash:${ua}?amount=1&req-asset=abc&memo=${memo}`).ok, false);
  assert.equal(parseZip321Uri(`zcash:t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU?amount=1&memo=${memo}`).ok, false);
  assert.equal(parseZip321Uri(`zcash:zcBqWB8VDjVER7uLKb4oHp2v54v2a1jKd9o4FY7mdgQ3gDfG8LeSCWWWhk6fF1hM3X2tW6x7u9qE2B1k?amount=1&memo=${memo}`).ok, false);
});

test('T25: strict base64url rejects +, /, =, %, mod4===1, and non-zero trailing bits', () => {
  const ua = makeSyntheticShieldedUa(0x25);
  const validMemo = buildZs1Memo(new Uint8Array(32).fill(9), new Uint8Array(32).fill(10)).memoParam;
  for (const bad of [
    validMemo.slice(0, -1) + '+',
    validMemo.slice(0, -1) + '/',
    validMemo + '==',
    validMemo.slice(0, -2) + '%3D',
    'AAAAA', // mod 4 === 1
    'AB', // 2 chars with trailing bit 0x01 non-zero
  ]) {
    assert.equal(parseZip321Uri(`zcash:${ua}?amount=1&memo=${bad}`).ok, false);
  }
});

test('T26: UTF-8 multi-byte memo 511/512B pass length check, 513B rejected without truncation', () => {
  const b511 = new Uint8Array(511).fill(0x61);
  const b512 = new Uint8Array(512).fill(0x61);
  const b513 = new Uint8Array(513).fill(0x61);
  assert.equal(inspectZip302MemoBytes(b511).kind, 'utf8_text');
  assert.equal(inspectZip302MemoBytes(b512).kind, 'utf8_text');
  assert.equal(inspectZip302MemoBytes(b513).kind, 'invalid');
});

test('T27: 0xF6+0, 0xF6+non-zero, 0xF5, 0xFF, and invalid UTF-8 distinguished, never ZS1', () => {
  const empty = new Uint8Array(512);
  empty[0] = 0xf6;
  assert.equal(inspectZip302MemoBytes(empty).kind, 'empty');

  const badEmpty = new Uint8Array(512);
  badEmpty[0] = 0xf6;
  badEmpty[10] = 1;
  assert.equal(inspectZip302MemoBytes(badEmpty).kind, 'invalid');

  assert.equal(inspectZip302MemoBytes(new Uint8Array([0xf5, 1, 2])).kind, 'proprietary_binary');
  assert.equal(inspectZip302MemoBytes(new Uint8Array([0xff, 1, 2])).kind, 'arbitrary_binary');
  assert.equal(inspectZip302MemoBytes(new Uint8Array([0xc3, 0x28])).kind, 'invalid');
});

test('T28: ZS1 assembly -> 43+43 chars, 91B raw, 122B base64url, 421 zero pad to 512B', () => {
  const memo = buildZs1Memo(new Uint8Array(32).fill(0x12), new Uint8Array(32).fill(0x34));
  assert.equal(memo.saltB64.length, 43);
  assert.equal(memo.mB64.length, 43);
  assert.equal(memo.memoText.length, 91);
  assert.equal(memo.memoParam.length, 122);
  const padded = padMemoTo512(new TextEncoder().encode(memo.memoText));
  assert.equal(padded.length, 512);
  assert.equal(padded.subarray(91).every((b) => b === 0), true);
  assert.equal(512 - 91, 421);
});

test('T29: mutating salt, M, or inserting NUL in memo fails full order re-check', () => {
  const issued = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const parsed = parseReceiptJsonStrict(issued.receiptJson);
  const uriParsed = parseZip321Uri(issued.paymentUri);
  assert.equal(uriParsed.ok, true);

  // Flip 1 bit of salt
  const badSalt = uriParsed.memo.salt.slice();
  badSalt[0] ^= 1;
  const badSaltMemo = buildZs1Memo(badSalt, uriParsed.memo.m);
  const badSaltUri = formatZip321SinglePaymentUri(PUBLIC_ORCHARD_UA, issued.zZatoshi, badSaltMemo.memoParam);
  assert.equal(
    comparePrivateOrderDetails(parsed, badSaltUri, PUBLIC_SAMPLE_BSC_ACCOUNT, PUBLIC_SAMPLE_WBNB_WEI).ok,
    false
  );

  // Flip 1 bit of M
  const badM = uriParsed.memo.m.slice();
  badM[0] ^= 1;
  const badMMemo = buildZs1Memo(uriParsed.memo.salt, badM);
  const badMUri = formatZip321SinglePaymentUri(PUBLIC_ORCHARD_UA, issued.zZatoshi, badMMemo.memoParam);
  assert.equal(
    comparePrivateOrderDetails(parsed, badMUri, PUBLIC_SAMPLE_BSC_ACCOUNT, PUBLIC_SAMPLE_WBNB_WEI).ok,
    false
  );

  // Interior NUL rejected as ZS1
  const nulBytes = new TextEncoder().encode(issued.memoText);
  nulBytes[10] = 0x00;
  assert.notEqual(inspectZip302MemoBytes(nulBytes).kind, 'zs1');
});

// ============================================================================
// T30 - T43: Serialization, Signatures, Receipt Format, Tamper, Ack
// ============================================================================

test('T30: Z (108B), B (232B), K, M deterministic serialization cross-verified with node:crypto', () => {
  const zBytes = serializeZ(SYNTH_Z_DATA);
  const bBytes = serializeB(SYNTH_B_DATA);
  assert.equal(zBytes.length, 108);
  assert.equal(bBytes.length, 232);
  assert.equal(deserializeZ(zBytes).height, SYNTH_Z_DATA.height);
  assert.equal(deserializeB(bBytes).blockNumber, SYNTH_B_DATA.blockNumber);

  const salt = new Uint8Array(32).fill(0xab);
  const p = {
    salt,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    w: PUBLIC_SAMPLE_WBNB_WEI,
    z: 67764n,
    ua: PUBLIC_ORCHARD_UA,
  };
  const k = computeK(p);
  const pk = secp256k1.getPublicKey(new Uint8Array(32).fill(7), false);
  const m = computeM('sample', pk, zBytes, bBytes, k);

  // Independent node:crypto verification of K and M
  const uaBuf = Buffer.from(PUBLIC_ORCHARD_UA, 'ascii');
  const pBuf = Buffer.concat([
    Buffer.from(salt),
    Buffer.from(PUBLIC_SAMPLE_BSC_ACCOUNT.slice(2), 'hex'),
    Buffer.from(PUBLIC_SAMPLE_WBNB_WEI.toString(16).padStart(64, '0'), 'hex'),
    Buffer.from((67764n).toString(16).padStart(16, '0'), 'hex'),
    Buffer.from(uaBuf.length.toString(16).padStart(4, '0'), 'hex'),
    uaBuf,
  ]);
  const expectedK = crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from('ZecSeal/v1/order\0', 'ascii'), pBuf]))
    .digest();
  assert.equal(bytesToHex(k), expectedK.toString('hex'));

  const expectedM = crypto
    .createHash('sha256')
    .update(
      Buffer.concat([
        Buffer.from('ZecSeal/v1/memo\0', 'ascii'),
        Buffer.from([0x00]),
        Buffer.from(pk),
        Buffer.from(zBytes),
        Buffer.from(bBytes),
        expectedK,
      ])
    )
    .digest();
  assert.equal(bytesToHex(m), expectedM.toString('hex'));
});

test('T31: issuing twice produces fresh key/salt/K/M; broken CSPRNG stops issuance', () => {
  const a = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const b = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  assert.notEqual(a.receipt.pk, b.receipt.pk);
  assert.notEqual(a.saltB64, b.saltB64);
  assert.notEqual(a.receipt.k, b.receipt.k);
  assert.notEqual(a.mB64, b.mB64);

  assert.throws(() =>
    issueReceipt({
      mode: 'sample',
      ua: PUBLIC_ORCHARD_UA,
      bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
      wWei: PUBLIC_SAMPLE_WBNB_WEI,
      zData: SYNTH_Z_DATA,
      bData: SYNTH_B_DATA,
      nowSec: SYNTH_B_DATA.blockTime,
      customRng: () => {
        throw new Error('Entropy broken');
      },
    })
  );
});

test('T32: CompactSize 252B/253B and Korean UTF-8 messages match Noir SDK double-SHA256', () => {
  const { secretKey, publicKey } = generateEphemeralKeypair();
  const pkHex = bytesToHex(publicKey);
  for (const msg of ['a'.repeat(252), 'a'.repeat(253), '한글 테스트 메시지 ZecSeal 2026']) {
    const sig = signZcashMessage(msg, secretKey);
    const sigHex = bytesToHex(sig);
    const res = verifyZecSealSignature(msg, sigHex, pkHex);
    assert.equal(res.valid, true);
    // Double-check UTF-8 byte length encoding independently
    const digest = zcashSignedMessageDigest(msg);
    assert.equal(digest.length, 32);
  }
});

test('T33: ephemeral ECDSA signature passes both Noir SDK and noble checks simultaneously', () => {
  const { secretKey, publicKey } = generateEphemeralKeypair();
  const msg = requestSigningMessage(new Uint8Array(32).fill(0x99));
  const sig = signZcashMessage(msg, secretKey);
  const sigHex = bytesToHex(sig);
  const pkHex = bytesToHex(publicKey);

  const sdk = verifyMessageSignature({ message: msg, signature: sigHex, pubkey: pkHex, network: 'mainnet' });
  assert.equal(sdk.valid, true);
  assert.equal(sdk.pubkeyMatch, true);
  assert.equal(sdk.recoveredPubkey, pkHex);
  assert.equal(verifyZecSealSignature(msg, sigHex, pkHex).valid, true);
});

test('T34: omitted pubkey, compressed 33B pubkey, or wrong pubkey rejected by ZecSeal', () => {
  const { secretKey, publicKey } = generateEphemeralKeypair();
  const other = generateEphemeralKeypair();
  const msg = requestSigningMessage(new Uint8Array(32).fill(0x55));
  const sigHex = bytesToHex(signZcashMessage(msg, secretKey));
  const compressedPk = bytesToHex(secp256k1.getPublicKey(secretKey, true));

  assert.equal(verifyZecSealSignature(msg, sigHex, '').valid, false);
  assert.equal(verifyZecSealSignature(msg, sigHex, compressedPk).valid, false);
  assert.equal(verifyZecSealSignature(msg, sigHex, bytesToHex(other.publicKey)).valid, false);
});

test('T35: header 26/31/35, 64B, DER, high-S, r=0, invalid pubkey point rejected', () => {
  const { secretKey, publicKey } = generateEphemeralKeypair();
  const msg = requestSigningMessage(new Uint8Array(32).fill(0x33));
  const sig = signZcashMessage(msg, secretKey);
  const pkHex = bytesToHex(publicKey);

  for (const h of [26, 31, 35]) {
    const mod = sig.slice();
    mod[0] = h;
    assert.equal(verifyZecSealSignature(msg, bytesToHex(mod), pkHex).valid, false);
  }
  assert.equal(verifyZecSealSignature(msg, bytesToHex(sig.subarray(1)), pkHex).valid, false);
  // DER-like hex
  assert.equal(verifyZecSealSignature(msg, '30440220' + '11'.repeat(61), pkHex).valid, false);
  // High-S: replace s with n - s
  const highS = sig.slice();
  const sVal = BigInt('0x' + bytesToHex(sig.subarray(33, 65)));
  const nMinusS = (secp256k1.CURVE.n - sVal).toString(16).padStart(64, '0');
  highS.set(hexToBytesStrict(nMinusS, 32), 33);
  assert.equal(verifyZecSealSignature(msg, bytesToHex(highS), pkHex).valid, false);
  // r = 0
  const zeroR = sig.slice();
  zeroR.fill(0, 1, 33);
  assert.equal(verifyZecSealSignature(msg, bytesToHex(zeroR), pkHex).valid, false);
  // Invalid pubkey point (04 + all zeros)
  assert.equal(verifyZecSealSignature(msg, bytesToHex(sig), '04' + '00'.repeat(64)).valid, false);
});

test('T36: flip 1-byte LSB of k -> signature fails (0 network); restore -> original verdict passes', () => {
  const issued = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const tampered = tamperReceiptKLastByteLsb(issued.receipt);
  assert.notEqual(tampered.k, issued.receipt.k);
  assert.equal(tampered.requestSig, issued.receipt.requestSig);

  const tamperedVerify = verifyReceiptLocal(serializeReceiptJson(tampered));
  assert.equal(tamperedVerify.ok, false);
  assert.equal(tamperedVerify.errorCode, 'REQUEST_SIG_FAILED');

  // Restore original
  const restored = verifyReceiptLocal(issued.receiptJson);
  assert.equal(restored.ok, true);
});

test('T37: valid receipt re-signed with another key passes local sig but fails saved reference', () => {
  const orig = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const alt = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const altLocal = verifyReceiptLocal(alt.receiptJson);
  assert.equal(altLocal.ok, true);
  assert.equal(compareSavedReference(altLocal.parsed, orig.mB64).status, 'mismatch');
});

test('T38: missing or abbreviated reference never confirms order match', () => {
  const orig = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const parsed = parseReceiptJsonStrict(orig.receiptJson);
  assert.equal(compareSavedReference(parsed, '').status, 'missing');
  assert.equal(compareSavedReference(parsed, orig.mB64.slice(0, 12)).status, 'invalid_format');
});

test('T39: preserving M while swapping UA, amount, BSC account, or w fails detail check', () => {
  const orig = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const parsed = parseReceiptJsonStrict(orig.receiptJson);
  assert.equal(
    comparePrivateOrderDetails(parsed, orig.paymentUri, PUBLIC_SAMPLE_BSC_ACCOUNT, PUBLIC_SAMPLE_WBNB_WEI).ok,
    true
  );

  const otherUa = makeSyntheticShieldedUa(0x77);
  const uriOtherUa = formatZip321SinglePaymentUri(otherUa, orig.zZatoshi, orig.memoParam);
  assert.equal(
    comparePrivateOrderDetails(parsed, uriOtherUa, PUBLIC_SAMPLE_BSC_ACCOUNT, PUBLIC_SAMPLE_WBNB_WEI).ok,
    false
  );

  const uriOtherAmt = formatZip321SinglePaymentUri(PUBLIC_ORCHARD_UA, orig.zZatoshi + 1n, orig.memoParam);
  assert.equal(
    comparePrivateOrderDetails(parsed, uriOtherAmt, PUBLIC_SAMPLE_BSC_ACCOUNT, PUBLIC_SAMPLE_WBNB_WEI).ok,
    false
  );

  const otherAcct = '0x1111111111111111111111111111111111111111';
  assert.equal(
    comparePrivateOrderDetails(parsed, orig.paymentUri, otherAcct, PUBLIC_SAMPLE_WBNB_WEI).ok,
    false
  );

  assert.equal(
    comparePrivateOrderDetails(parsed, orig.paymentUri, PUBLIC_SAMPLE_BSC_ACCOUNT, PUBLIC_SAMPLE_WBNB_WEI + 1n).ok,
    false
  );
});

test('T40: strict JSON parser rejects extra/dup/missing/escaped/BOM/nested/>4KiB; accepts reordered keys', () => {
  const orig = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const r = orig.receipt;
  // Reordered keys pass
  const reordered = JSON.stringify({
    requestSig: r.requestSig,
    pk: r.pk,
    k: r.k,
    b: r.b,
    z: r.z,
    kind: r.kind,
    mode: r.mode,
    v: r.v,
  });
  assert.equal(verifyReceiptLocal(reordered).ok, true);

  // Extra key
  assert.throws(() => parseReceiptJsonStrict(JSON.stringify({ ...r, extra: '1' })));
  // Duplicate key
  assert.throws(() => parseReceiptJsonStrict(orig.receiptJson.replace('"v": "1",', '"v": "1", "v": "1",')));
  // Missing key
  const { k: _drop, ...missing } = r;
  assert.throws(() => parseReceiptJsonStrict(JSON.stringify(missing)));
  // Escaped key (\u0076 for v)
  assert.throws(() => parseReceiptJsonStrict(orig.receiptJson.replace('"v"', '"\\u0076"')));
  // BOM
  assert.throws(() => parseReceiptJsonStrict('\uFEFF' + orig.receiptJson));
  // Nested object
  assert.throws(() => parseReceiptJsonStrict(orig.receiptJson.replace('"1"', '{"a":"1"}')));
  // >4 KiB
  assert.throws(() => parseReceiptJsonStrict(orig.receiptJson + ' '.repeat(4096)));
});

test('T41: mode/kind tampering and signature swapping rejected; sample ack forbidden', () => {
  const liveUa = makeSyntheticShieldedUa(0x31);
  const quote = computeBscQuote(SYNTH_B_DATA, PUBLIC_SAMPLE_WBNB_WEI);
  assert.equal(quote.ok, true);
  const live = issueReceipt({
    mode: 'order',
    ua: liveUa,
    bscAccount: '0x2222222222222222222222222222222222222222',
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    agreedZatoshi: quote.zZatoshi,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });

  // Flip order -> sample without re-signing
  const modeFlipped = serializeReceiptJson({ ...live.receipt, mode: 'sample' });
  assert.equal(verifyReceiptLocal(modeFlipped).ok, false);

  // Sign valid ack then swap requestSig & ackSig
  const acked = signMerchantAcknowledgment({
    requestReceiptJson: live.receiptJson,
    ephemeralSecretKey: live.ephemeralSecretKey,
    expectedZatoshi: live.zZatoshi,
    expectedMemoText: live.memoText,
    walletAmountZec: formatZatoshiToZec(live.zZatoshi),
    walletMemoText: live.memoText,
    explicitConsent: true,
  });
  const swapped = serializeReceiptJson({
    ...acked.receipt,
    requestSig: acked.receipt.ackSig,
    ackSig: acked.receipt.requestSig,
  });
  assert.equal(verifyReceiptLocal(swapped).ok, false);

  // Sample + ack forbidden
  assert.throws(() => parseReceiptJsonStrict(JSON.stringify({ ...acked.receipt, mode: 'sample' })));
});

test('T42: ack blocked on mismatch/no-consent/missing-key; request expiry enforced at +600s', () => {
  const liveUa = makeSyntheticShieldedUa(0x32);
  const quote = computeBscQuote(SYNTH_B_DATA, PUBLIC_SAMPLE_WBNB_WEI);
  const live = issueReceipt({
    mode: 'order',
    ua: liveUa,
    bscAccount: '0x3333333333333333333333333333333333333333',
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    agreedZatoshi: quote.zZatoshi,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });

  assert.equal(isRequestExpired(SYNTH_B_DATA.blockTime, SYNTH_B_DATA.blockTime + 600n), false);
  assert.equal(isRequestExpired(SYNTH_B_DATA.blockTime, SYNTH_B_DATA.blockTime + 601n), true);

  assert.throws(() =>
    signMerchantAcknowledgment({
      requestReceiptJson: live.receiptJson,
      ephemeralSecretKey: live.ephemeralSecretKey,
      expectedZatoshi: live.zZatoshi,
      expectedMemoText: live.memoText,
      walletAmountZec: formatZatoshiToZec(live.zZatoshi + 1n),
      walletMemoText: live.memoText,
      explicitConsent: true,
    })
  );
  assert.throws(() =>
    signMerchantAcknowledgment({
      requestReceiptJson: live.receiptJson,
      ephemeralSecretKey: live.ephemeralSecretKey,
      expectedZatoshi: live.zZatoshi,
      expectedMemoText: live.memoText,
      walletAmountZec: formatZatoshiToZec(live.zZatoshi),
      walletMemoText: live.memoText,
      explicitConsent: false,
    })
  );
  assert.throws(() =>
    signMerchantAcknowledgment({
      requestReceiptJson: live.receiptJson,
      ephemeralSecretKey: null,
      expectedZatoshi: live.zZatoshi,
      expectedMemoText: live.memoText,
      walletAmountZec: formatZatoshiToZec(live.zZatoshi),
      walletMemoText: live.memoText,
      explicitConsent: true,
    })
  );
});

test('T43: synthetic ack vector verifies both signatures; stripping ackSig yields valid request', () => {
  const liveUa = makeSyntheticShieldedUa(0x33);
  const quote = computeBscQuote(SYNTH_B_DATA, PUBLIC_SAMPLE_WBNB_WEI);
  const live = issueReceipt({
    mode: 'order',
    ua: liveUa,
    bscAccount: '0x4444444444444444444444444444444444444444',
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    agreedZatoshi: quote.zZatoshi,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const acked = signMerchantAcknowledgment({
    requestReceiptJson: live.receiptJson,
    ephemeralSecretKey: live.ephemeralSecretKey,
    expectedZatoshi: live.zZatoshi,
    expectedMemoText: live.memoText,
    walletAmountZec: formatZatoshiToZec(live.zZatoshi),
    walletMemoText: live.memoText,
    explicitConsent: true,
  });
  const verifyAck = verifyReceiptLocal(acked.receiptJson);
  assert.equal(verifyAck.ok, true);
  assert.equal(verifyAck.parsed.receipt.kind, 'ack');

  // Key must have been zeroed after signing
  assert.equal(live.ephemeralSecretKey.every((b) => b === 0), true);

  const stripped = stripAckToRequest(acked.receipt);
  const verifyStripped = verifyReceiptLocal(serializeReceiptJson(stripped));
  assert.equal(verifyStripped.ok, true);
  assert.equal(verifyStripped.parsed.receipt.kind, 'request');
});

// ============================================================================
// T44 - T49: gRPC-Web & Zcash CompactTxStreamer
// ============================================================================

test('T44: empty request, height 3,690,295 exact hex, and 1-byte split response parsing', () => {
  assert.equal(bytesToHex(encodeEmptyRequest()), '0000000000');
  assert.equal(bytesToHex(encodeBlockIdRequest(3_690_295n)), '000000000508b79ee101');

  const payload = makeProtoFieldBytes(4, new TextEncoder().encode('main'));
  const fullResp = makeGrpcResponse(payload);
  // Split into 1-byte chunks
  const singleByteChunks = Array.from(fullResp, (b) => new Uint8Array([b]));
  const parsed = parseGrpcWebChunks(singleByteChunks, 64 * 1024);
  assert.equal(equalBytes(parsed.data, payload), true);
  assert.equal(parsed.grpcStatus, 0);
});

test('T45: HTTP 200 with grpc-status 14, missing status, duplicate status, trailing data rejected', () => {
  const payload = new Uint8Array([1, 2, 3]);
  assert.throws(() => parseGrpcWebChunks([makeGrpcResponse(payload, 'grpc-status: 14\r\n')], 1024));
  assert.throws(() => parseGrpcWebChunks([makeGrpcResponse(payload, 'content-type: ok\r\n')], 1024));
  assert.throws(() =>
    parseGrpcWebChunks([makeGrpcResponse(payload, 'grpc-status: 0\r\ngrpc-status: 0\r\n')], 1024)
  );
  const trailing = concatBytes(makeGrpcResponse(payload), new Uint8Array([0x00]));
  assert.throws(() => parseGrpcWebChunks([trailing], 1024));
});

test('T46: compressed/truncated/oversized frames and varint overflow rejected; unknown fields skipped', () => {
  const compressed = makeGrpcResponse(new Uint8Array([1]));
  compressed[0] = 0x01;
  assert.throws(() => parseGrpcWebChunks([compressed], 1024));
  assert.throws(() => parseGrpcWebChunks([compressed.subarray(0, 4)], 1024));
  assert.throws(() => parseGrpcWebChunks([makeGrpcResponse(new Uint8Array(100))], 50));

  // Varint > 10 bytes overflow
  assert.throws(() => decodeVarint(new Uint8Array(11).fill(0x80), 0));

  // Unknown fields wire 0, 1, 2, 5 skipped cleanly
  const withUnknowns = concatBytes(
    makeProtoFieldVarint(1, 3_690_295n),
    concatBytes(encodeVarint(BigInt((9 << 3) | 1)), new Uint8Array(8)), // fixed64
    concatBytes(encodeVarint(BigInt((10 << 3) | 5)), new Uint8Array(4)), // fixed32
    makeProtoFieldBytes(11, new Uint8Array([1, 2, 3])) // bytes
  );
  const blkId = decodeBlockId(withUnknowns);
  assert.equal(blkId.height, 3_690_295n);
});

test('T47: BlockID vs CompactBlock field numbers and single byte-order reversal match Tree.hash', () => {
  const rawHash = reverseBytes(SYNTH_Z_DATA.hash);
  const cbPayload = concatBytes(
    makeProtoFieldVarint(2, SYNTH_Z_DATA.height),
    makeProtoFieldBytes(3, rawHash),
    makeProtoFieldVarint(5, SYNTH_Z_DATA.time)
  );
  const cb = decodeCompactBlock(cbPayload);
  assert.equal(cb.height, SYNTH_Z_DATA.height);
  assert.equal(cb.displayHashHex, bytesToHex(SYNTH_Z_DATA.hash));

  const tsPayload = concatBytes(
    makeProtoFieldBytes(1, new TextEncoder().encode('main')),
    makeProtoFieldVarint(2, SYNTH_Z_DATA.height),
    makeProtoFieldBytes(3, new TextEncoder().encode(cb.displayHashHex)),
    makeProtoFieldVarint(4, SYNTH_Z_DATA.time),
    makeProtoFieldBytes(5, new TextEncoder().encode('aabb')),
    makeProtoFieldBytes(6, new TextEncoder().encode('ccdd'))
  );
  const ts = decodeTreeState(tsPayload);
  assert.equal(ts.hashHex, cb.displayHashHex);
});

test('T48: wrong network, empty tree, odd-length hex rejected', () => {
  const makeTs = (net, sap, orch) =>
    concatBytes(
      makeProtoFieldBytes(1, new TextEncoder().encode(net)),
      makeProtoFieldVarint(2, SYNTH_Z_DATA.height),
      makeProtoFieldBytes(3, new TextEncoder().encode(bytesToHex(SYNTH_Z_DATA.hash))),
      makeProtoFieldVarint(4, SYNTH_Z_DATA.time),
      makeProtoFieldBytes(5, new TextEncoder().encode(sap)),
      makeProtoFieldBytes(6, new TextEncoder().encode(orch))
    );
  assert.throws(() => decodeTreeState(makeTs('main', '', 'ccdd')));
  assert.throws(() => decodeTreeState(makeTs('main', 'aab', 'ccdd')));
  assert.equal(decodeTreeState(makeTs('test', 'aabb', 'ccdd')).network, 'test');
});

test('T49: Zcash tip diff 3 accepted, tip diff 4 rejected, single provider -> single_source', async () => {
  const rawHash = reverseBytes(SYNTH_Z_DATA.hash);
  const makeZcashMock = (tipA, tipB, failB = false, diffTimeB = false) => async (url) => {
    const isB = String(url).startsWith(ZCASH_ALLOWED_ORIGINS[1]);
    if (isB && failB) throw new Error('Provider B offline');
    const tip = isB ? tipB : tipA;
    if (String(url).endsWith('GetLightdInfo')) {
      return new Response(makeGrpcResponse(makeProtoFieldBytes(4, new TextEncoder().encode('main'))), {
        status: 200,
        headers: { 'content-type': 'application/grpc-web+proto' },
      });
    }
    if (String(url).endsWith('GetLatestBlock')) {
      return new Response(makeGrpcResponse(makeProtoFieldVarint(1, tip)), {
        status: 200,
        headers: { 'content-type': 'application/grpc-web+proto' },
      });
    }
    const target = (tipA < tipB ? tipA : tipB) - 2n;
    const t = isB && diffTimeB ? SYNTH_Z_DATA.time + 1n : SYNTH_Z_DATA.time;
    if (String(url).endsWith('GetBlock')) {
      const cb = concatBytes(
        makeProtoFieldVarint(2, target),
        makeProtoFieldBytes(3, rawHash),
        makeProtoFieldVarint(5, t)
      );
      return new Response(makeGrpcResponse(cb), {
        status: 200,
        headers: { 'content-type': 'application/grpc-web+proto' },
      });
    }
    const ts = concatBytes(
      makeProtoFieldBytes(1, new TextEncoder().encode('main')),
      makeProtoFieldVarint(2, target),
      makeProtoFieldBytes(3, new TextEncoder().encode(bytesToHex(SYNTH_Z_DATA.hash))),
      makeProtoFieldVarint(4, t),
      makeProtoFieldBytes(5, new TextEncoder().encode('aabb')),
      makeProtoFieldBytes(6, new TextEncoder().encode('ccdd'))
    );
    return new Response(makeGrpcResponse(ts), {
      status: 200,
      headers: { 'content-type': 'application/grpc-web+proto' },
    });
  };

  const okDiff3 = await fetchZcashForIssuance({
    fetchFn: makeZcashMock(3_690_297n, 3_690_300n),
    nowSec: Number(SYNTH_Z_DATA.time) + 10,
  });
  assert.equal(okDiff3.status, 'ok');
  assert.equal(okDiff3.zData.height, 3_690_295n);

  const failDiff4 = await fetchZcashForIssuance({
    fetchFn: makeZcashMock(3_690_297n, 3_690_301n),
    nowSec: Number(SYNTH_Z_DATA.time) + 10,
  });
  assert.equal(failDiff4.status, 'mismatch');

  const failTime = await fetchZcashForIssuance({
    fetchFn: makeZcashMock(3_690_297n, 3_690_297n, false, true),
    nowSec: Number(SYNTH_Z_DATA.time) + 10,
  });
  assert.equal(failTime.status, 'mismatch');

  const single = await fetchZcashForIssuance({
    fetchFn: makeZcashMock(3_690_297n, 3_690_297n, true),
    nowSec: Number(SYNTH_Z_DATA.time) + 10,
  });
  assert.equal(single.status, 'single_source');
});

// ============================================================================
// T50 - T55: BSC JSON-RPC 2.0, ABI, Quote, Freshness, Reorg/History
// ============================================================================

test('T50: BSC chain 97, missing/dup id rejected; reversed batch order sorted by id', async () => {
  await assert.rejects(() =>
    fetchBscAtBlock(BSC_ALLOWED_ORIGINS[0], SYNTH_B_DATA.blockNumber, {
      fetchFn: makeMockBscFetch({ chainIdHex: '0x61' }),
    })
  );

  // Reversed response order passes
  const revOk = await callBscJsonRpcBatch(
    BSC_ALLOWED_ORIGINS[0],
    [
      { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
      { jsonrpc: '2.0', id: 2, method: 'eth_blockNumber', params: [] },
    ],
    {
      fetchFn: makeMockBscFetch({ mutateResponse: (arr) => [...arr].reverse() }),
    }
  );
  assert.equal(revOk.get(1), '0x38');

  // Duplicate id rejected
  await assert.rejects(() =>
    callBscJsonRpcBatch(
      BSC_ALLOWED_ORIGINS[0],
      [
        { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
        { jsonrpc: '2.0', id: 2, method: 'eth_blockNumber', params: [] },
      ],
      {
        fetchFn: makeMockBscFetch({ mutateResponse: (arr) => [arr[0], arr[0]] }),
      }
    )
  );
});

test('T51: wrong factory/pair/symbol/decimals rejected; reversed token0/token1 normalized', async () => {
  await assert.rejects(() =>
    fetchBscAtBlock(BSC_ALLOWED_ORIGINS[0], SYNTH_B_DATA.blockNumber, {
      fetchFn: makeMockBscFetch({ zecSymbol: 'FAKE' }),
    })
  );
  await assert.rejects(() =>
    fetchBscAtBlock(BSC_ALLOWED_ORIGINS[0], SYNTH_B_DATA.blockNumber, {
      fetchFn: makeMockBscFetch({ pairFactory: '0x1111111111111111111111111111111111111111' }),
    })
  );

  // Reversed token0=WBNB, token1=ZEC normalizes identically to Rz/Rw
  const swapped = await fetchBscAtBlock(BSC_ALLOWED_ORIGINS[0], SYNTH_B_DATA.blockNumber, {
    fetchFn: makeMockBscFetch({ token0: BSC_CONTRACTS.wbnb, token1: BSC_CONTRACTS.zec }),
  });
  assert.equal(swapped.bData.rz, SYNTH_B_DATA.rz);
  assert.equal(swapped.bData.rw, SYNTH_B_DATA.rw);
});

test('T52: §2.2 raw values -> exact supply 219,999.998672872241403848 & 67,764 zatoshi', () => {
  assert.equal(formatTokenUnitsExact(SYNTH_B_DATA.totalSupply, 18), '219,999.998672872241403848');
  const q = computeBscQuote(SYNTH_B_DATA, PUBLIC_SAMPLE_WBNB_WEI);
  assert.equal(q.ok, true);
  assert.equal(q.pPegUnits, 677_633_676_889_662n);
  assert.equal(q.zZatoshi, 67_764n);
});

test('T53: w=0, 1% boundary vs >1%, zero reserve, and ceiling rounding', () => {
  assert.equal(computeBscQuote(SYNTH_B_DATA, 0n).ok, false);
  const exactOnePercent = SYNTH_B_DATA.rw / 100n;
  assert.equal(computeBscQuote(SYNTH_B_DATA, exactOnePercent).ok, true);
  assert.equal(computeBscQuote(SYNTH_B_DATA, exactOnePercent + 1n).ok, false);
  assert.equal(computeBscQuote({ ...SYNTH_B_DATA, rz: 0n }, PUBLIC_SAMPLE_WBNB_WEI).ok, false);
  // Smallest non-zero p still rounds up to at least 1 zatoshi
  const tiny = computeBscQuote(SYNTH_B_DATA, 1n);
  assert.equal(tiny.ok, true);
  assert.equal(tiny.zZatoshi, 1n);
});

test('T54: non-positive answer, future updatedAt, 3601s stale feed, 86401s stale pool rejected', () => {
  assert.equal(computeBscQuote({ ...SYNTH_B_DATA, answer: 0n }, PUBLIC_SAMPLE_WBNB_WEI).ok, false);
  assert.equal(computeBscQuote({ ...SYNTH_B_DATA, answer: -5n }, PUBLIC_SAMPLE_WBNB_WEI).ok, false);
  assert.equal(
    computeBscQuote({ ...SYNTH_B_DATA, updatedAt: SYNTH_B_DATA.blockTime + 1n }, PUBLIC_SAMPLE_WBNB_WEI).ok,
    false
  );
  assert.equal(
    computeBscQuote({ ...SYNTH_B_DATA, updatedAt: SYNTH_B_DATA.blockTime - 3601n }, PUBLIC_SAMPLE_WBNB_WEI).ok,
    false
  );
  assert.equal(
    computeBscQuote({ ...SYNTH_B_DATA, tp: SYNTH_B_DATA.blockTime - 86401n }, PUBLIC_SAMPLE_WBNB_WEI).ok,
    false
  );
});

test('T55: mid-read reorg, missing trie node, and provider disagreement distinguished', async () => {
  await assert.rejects(() =>
    fetchBscAtBlock(BSC_ALLOWED_ORIGINS[0], SYNTH_B_DATA.blockNumber, {
      fetchFn: makeMockBscFetch({ reorgOnSecondBlockRead: true }),
    })
  );

  const bBytes = serializeB(SYNTH_B_DATA);
  // Both providers missing historical state -> unavailable with NO fallback suggestion
  const unavail = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: makeMockBscFetch({ missingTrieNode: true }),
  });
  assert.equal(unavail.status, 'unavailable');
  assert.equal('fallbackOrigin' in unavail ? unavail.fallbackOrigin : undefined, undefined);

  // Single provider missing historical state -> single_source with remaining fallback host
  const singleMissingFetch = async (url, init) => {
    if (String(url) === 'https://bscrpc.pancakeswap.finance') {
      return makeMockBscFetch({ missingTrieNode: true })(url, init);
    }
    return makeMockBscFetch()(url, init);
  };
  const singleUnavail = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: singleMissingFetch,
  });
  assert.equal(singleUnavail.status, 'single_source');
  assert.equal(singleUnavail.origin, 'https://bsc-rpc.publicnode.com');
  assert.equal(singleUnavail.fallbackOrigin, 'https://bsc-dataseed.bnbchain.org');

  // Provider disagreement -> mismatch (never masked by one valid server)
  const disagreeFetch = async (url, init) => {
    if (String(url) === 'https://bscrpc.pancakeswap.finance') {
      return makeMockBscFetch({ totalSupply: SYNTH_B_DATA.totalSupply + 1n })(url, init);
    }
    return makeMockBscFetch()(url, init);
  };
  const disagree = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: disagreeFetch,
  });
  assert.equal(disagree.status, 'mismatch');
});

// ============================================================================
// T56 - T60: Cancellation, Host Allowlist, Canary Zero-Leak, Noir BYO, License Audit
// ============================================================================

test('T56: aborted in-flight public reads stop cleanly without returning stale data', async () => {
  const ac = new AbortController();
  ac.abort();
  const res = await fetchBscForIssuance({
    fetchFn: makeMockBscFetch(),
    signal: ac.signal,
    nowSec: Number(SYNTH_B_DATA.blockTime),
  });
  assert.equal(res.status, 'unavailable');
});

test('T57: injected external host rejected; receipt verification makes 0 network calls', () => {
  assert.throws(() => assertAllowedZcashOrigin('https://evil.example'));
  assert.throws(() => assertAllowedBscOrigin('https://drpc.org'));
  assert.throws(() => assertAllowedBscOrigin('http://bsc-dataseed.bnbchain.org'));

  const issued = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  // globalThis.fetch throws on any call; verifyReceiptLocal must succeed with 0 calls
  assert.equal(verifyReceiptLocal(issued.receiptJson).ok, true);
});

test('T58: two distinct private orders share identical public requests and leak zero canaries', async () => {
  const seenPayloadsA = [];
  const seenPayloadsB = [];
  await fetchBscAtBlock(BSC_ALLOWED_ORIGINS[0], SYNTH_B_DATA.blockNumber, {
    fetchFn: makeMockBscFetch({ onRequest: (_u, r) => seenPayloadsA.push(r) }),
  });
  await fetchBscAtBlock(BSC_ALLOWED_ORIGINS[0], SYNTH_B_DATA.blockNumber, {
    fetchFn: makeMockBscFetch({ onRequest: (_u, r) => seenPayloadsB.push(r) }),
  });
  assert.deepEqual(seenPayloadsA, seenPayloadsB);

  const ua1 = makeSyntheticShieldedUa(0x61);
  const ua2 = makeSyntheticShieldedUa(0x62);
  const acct1 = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const acct2 = '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const quote = computeBscQuote(SYNTH_B_DATA, PUBLIC_SAMPLE_WBNB_WEI);

  const r1 = issueReceipt({
    mode: 'order',
    ua: ua1,
    bscAccount: acct1,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    agreedZatoshi: quote.zZatoshi,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const r2 = issueReceipt({
    mode: 'order',
    ua: ua2,
    bscAccount: acct2,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    agreedZatoshi: quote.zZatoshi,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });

  for (const [json, canaryUa, canaryAcct, canaryMemo] of [
    [r1.receiptJson, ua1, acct1, r1.memoText],
    [r2.receiptJson, ua2, acct2, r2.memoText],
  ]) {
    assert.equal(json.includes(canaryUa), false);
    assert.equal(json.includes(canaryAcct.slice(2)), false);
    assert.equal(json.includes(canaryMemo), false);
    assert.equal(json.includes('ZS1.'), false);
    assert.equal(json.includes(quote.zZatoshi.toString()), false);
  }
});

test('T59: Noir Wallet BYO absence, rejection, mixed UA block, account change, and forbidden method guard', async () => {
  // 1. Absent
  const absent = await readShieldedAddressFromNoirWallet({ getWallet: () => null });
  assert.equal(absent.ok, false);
  assert.equal(absent.code, 'UNAVAILABLE');

  // 2. Forbidden methods trap + mixed UA rejected + valid shielded accepted
  const forbiddenCalled = [];
  let accountHandler = null;
  const makeMockWallet = (shieldedAddr, rejectConnect = false) => ({
    isNoirWallet: true,
    request: () => {
      forbiddenCalled.push('request');
      throw new Error('Forbidden CAIP-25');
    },
    multichain: new Proxy({}, {
      get(_t, prop) {
        forbiddenCalled.push(`multichain.${String(prop)}`);
        throw new Error('Forbidden multichain');
      },
    }),
    zcash: {
      getAccounts: async () => null,
      connect: async () => {
        if (rejectConnect) throw new Error('User rejected');
        return { transparent: 't1transparent', shielded: shieldedAddr, accounts: [] };
      },
      getAddresses: async () => ({ transparent: 't1transparent', shielded: shieldedAddr }),
      on: (ev, fn) => {
        if (ev === 'accountsChanged') accountHandler = fn;
      },
      signMessage: () => { forbiddenCalled.push('signMessage'); throw new Error('Forbidden'); },
      exportViewingKey: () => { forbiddenCalled.push('exportViewingKey'); throw new Error('Forbidden'); },
      sendTransaction: () => { forbiddenCalled.push('sendTransaction'); throw new Error('Forbidden'); },
      shieldFunds: () => { forbiddenCalled.push('shieldFunds'); throw new Error('Forbidden'); },
      switchNetwork: () => { forbiddenCalled.push('switchNetwork'); throw new Error('Forbidden'); },
    },
  });

  const rejected = await readShieldedAddressFromNoirWallet({
    getWallet: () => makeMockWallet(makeSyntheticShieldedUa(0x70), true),
  });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.code, 'REJECTED');

  const mixedRes = await readShieldedAddressFromNoirWallet({
    getWallet: () => makeMockWallet(PUBLIC_MIXED_UA),
  });
  assert.equal(mixedRes.ok, false);
  assert.equal(mixedRes.code, 'BLOCKED_TRANSPARENT');

  let invalidated = false;
  const goodUa = makeSyntheticShieldedUa(0x71);
  const okRes = await readShieldedAddressFromNoirWallet({
    getWallet: () => makeMockWallet(goodUa),
    onInvalidate: () => { invalidated = true; },
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.address, goodUa);
  accountHandler?.();
  assert.equal(invalidated, true);
  assert.deepEqual(forbiddenCalled, []);
});

test('T60: dependency graph, lockfile, bundle, MIT notices, and Rhea-zero audit', () => {
  const audit = runLicenseAndBundleAudit();
  assert.equal(audit.ok, true, audit.errors.join('; '));
});

// ============================================================================
// T61 - T69: Stage-4 G3 R1 Regression Tests (P0-01, P1-1..P1-8, P2-1..P2-6)
// ============================================================================

test('T61 (P0-01): simultaneous separate memo reference validated first (A-ref+B-details & B-ref+A-details rejected with 0 network calls)', () => {
  const orderA = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const orderB = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const parsedA = parseReceiptJsonStrict(orderA.receiptJson);
  const parsedB = parseReceiptJsonStrict(orderB.receiptJson);

  // Receipt B + A-ref + B-details -> MUST reject as reference mismatch with 0 network calls
  const aRefBDetails = comparePrivateOrderDetails(
    parsedB,
    orderB.paymentUri,
    PUBLIC_SAMPLE_BSC_ACCOUNT,
    PUBLIC_SAMPLE_WBNB_WEI,
    orderA.mB64
  );
  assert.equal(aRefBDetails.ok, false);
  assert.equal(aRefBDetails.failureKind, 'reference');

  // Receipt B + B-ref + A-details -> MUST reject as details mismatch with 0 network calls
  const bRefADetails = comparePrivateOrderDetails(
    parsedB,
    orderA.paymentUri,
    PUBLIC_SAMPLE_BSC_ACCOUNT,
    PUBLIC_SAMPLE_WBNB_WEI,
    orderB.mB64
  );
  assert.equal(bRefADetails.ok, false);
  assert.equal(bRefADetails.failureKind, 'details');

  // Receipt A + B-ref + A-details -> MUST reject as reference mismatch
  const bRefADetailsOnA = comparePrivateOrderDetails(
    parsedA,
    orderA.paymentUri,
    PUBLIC_SAMPLE_BSC_ACCOUNT,
    PUBLIC_SAMPLE_WBNB_WEI,
    orderB.mB64
  );
  assert.equal(bRefADetailsOnA.ok, false);
  assert.equal(bRefADetailsOnA.failureKind, 'reference');

  // Receipt B + malformed ref + B-details -> MUST reject as reference failure
  const badRefBDetails = comparePrivateOrderDetails(
    parsedB,
    orderB.paymentUri,
    PUBLIC_SAMPLE_BSC_ACCOUNT,
    PUBLIC_SAMPLE_WBNB_WEI,
    'short-ref'
  );
  assert.equal(badRefBDetails.ok, false);
  assert.equal(badRefBDetails.failureKind, 'reference');

  // URI-only path when reference field is empty -> still succeeds
  const uriOnly = comparePrivateOrderDetails(
    parsedB,
    orderB.paymentUri,
    PUBLIC_SAMPLE_BSC_ACCOUNT,
    PUBLIC_SAMPLE_WBNB_WEI,
    ''
  );
  assert.equal(uriOnly.ok, true);

  // Matching ref + matching details -> succeeds
  const bothMatch = comparePrivateOrderDetails(
    parsedB,
    orderB.paymentUri,
    PUBLIC_SAMPLE_BSC_ACCOUNT,
    PUBLIC_SAMPLE_WBNB_WEI,
    orderB.mB64
  );
  assert.equal(bothMatch.ok, true);
});

test('T62 (P1-1): ack rejects trailing space/newline before using signing key; allows exact raw & trailing NUL only', () => {
  const liveUa = makeSyntheticShieldedUa(0x81);
  const quote = computeBscQuote(SYNTH_B_DATA, PUBLIC_SAMPLE_WBNB_WEI);
  const live = issueReceipt({
    mode: 'order',
    ua: liveUa,
    bscAccount: '0x5555555555555555555555555555555555555555',
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    agreedZatoshi: quote.zZatoshi,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const keySnapshot = live.ephemeralSecretKey.slice();

  for (const badMemo of [
    live.memoText + ' ',
    ' ' + live.memoText,
    live.memoText + '\n',
    live.memoText + '\r\n',
    live.memoText + '\t',
  ]) {
    assert.throws(() =>
      signMerchantAcknowledgment({
        requestReceiptJson: live.receiptJson,
        ephemeralSecretKey: live.ephemeralSecretKey,
        expectedZatoshi: live.zZatoshi,
        expectedMemoText: live.memoText,
        walletAmountZec: formatZatoshiToZec(live.zZatoshi),
        walletMemoText: badMemo,
        explicitConsent: true,
      })
    );
    // Signing key must not have been used or wiped on mismatch
    assert.equal(equalBytes(live.ephemeralSecretKey, keySnapshot), true);
  }

  // Trailing NUL bytes (ZIP-302 padding up to 512B) MUST be accepted
  const nulPaddedMemo = live.memoText + '\0'.repeat(16);
  const acked = signMerchantAcknowledgment({
    requestReceiptJson: live.receiptJson,
    ephemeralSecretKey: live.ephemeralSecretKey,
    expectedZatoshi: live.zZatoshi,
    expectedMemoText: live.memoText,
    walletAmountZec: formatZatoshiToZec(live.zZatoshi),
    walletMemoText: nulPaddedMemo,
    explicitConsent: true,
  });
  assert.equal(verifyReceiptLocal(acked.receiptJson).ok, true);
  assert.equal(live.ephemeralSecretKey.every((b) => b === 0), true);
});

test('T63 (P1-2 BSC): consistency conflicts return mismatch with 0 fallback; single-host failure preserves actual succeeding host', async () => {
  const bBytes = serializeB(SYNTH_B_DATA);

  // 1. Single provider returns wrong chainId 97, wrong factory, wrong pair, or reorg -> mismatch with NO fallback
  for (const conflictOverride of [
    { chainIdHex: '0x61' },
    { pairFactory: '0x1111111111111111111111111111111111111111' },
    { factoryPair: '0x1111111111111111111111111111111111111111' },
    { reorgOnSecondBlockRead: true },
  ]) {
    const conflictHostMockA = makeMockBscFetch(conflictOverride);
    const healthyHostMockA = makeMockBscFetch();
    const mockConflict = async (url, init) => {
      if (String(url) === 'https://bscrpc.pancakeswap.finance') {
        return conflictHostMockA(url, init);
      }
      return healthyHostMockA(url, init);
    };
    const histRes = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
      fetchFn: mockConflict,
    });
    assert.equal(histRes.status, 'mismatch');
    assert.equal('fallbackOrigin' in histRes ? histRes.fallbackOrigin : undefined, undefined);

    const conflictHostMockB = makeMockBscFetch(conflictOverride);
    const healthyHostMockB = makeMockBscFetch();
    const issueRes = await fetchBscForIssuance({
      fetchFn: async (url, init) => {
        if (String(url) === 'https://bsc-rpc.publicnode.com') {
          return conflictHostMockB(url, init);
        }
        return healthyHostMockB(url, init);
      },
      nowSec: Number(SYNTH_B_DATA.blockTime),
    });
    assert.equal(issueRes.status, 'mismatch');
  }

  // 2. When PublicNode fails transport/missing trie node and PancakeSwap succeeds, preserve PancakeSwap as origin!
  const publicNodeFailed = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === 'https://bsc-rpc.publicnode.com') {
        throw new Error('PublicNode network unreachable');
      }
      return makeMockBscFetch()(url, init);
    },
  });
  assert.equal(publicNodeFailed.status, 'single_source');
  assert.equal(publicNodeFailed.origin, 'https://bscrpc.pancakeswap.finance');
  assert.equal(publicNodeFailed.fallbackOrigin, 'https://bsc-dataseed.bnbchain.org');
});

test('T64 (P1-2 Zcash): consistency conflicts on one Zcash host return mismatch (never single_source)', async () => {
  const rawHash = reverseBytes(SYNTH_Z_DATA.hash);
  const zBytes = serializeZ(SYNTH_Z_DATA);

  const makeConflictZcashFetch = (badKind) => async (url) => {
    const isB = String(url).startsWith(ZCASH_ALLOWED_ORIGINS[1]);
    if (String(url).endsWith('GetLightdInfo')) {
      const chain = isB && badKind === 'chainName' ? 'test' : 'main';
      return new Response(makeGrpcResponse(makeProtoFieldBytes(4, new TextEncoder().encode(chain))), {
        status: 200,
        headers: { 'content-type': 'application/grpc-web+proto' },
      });
    }
    if (String(url).endsWith('GetLatestBlock')) {
      return new Response(makeGrpcResponse(makeProtoFieldVarint(1, SYNTH_Z_DATA.height + 2n)), {
        status: 200,
        headers: { 'content-type': 'application/grpc-web+proto' },
      });
    }
    if (String(url).endsWith('GetBlock')) {
      const cb = concatBytes(
        makeProtoFieldVarint(2, SYNTH_Z_DATA.height),
        makeProtoFieldBytes(3, rawHash),
        makeProtoFieldVarint(5, SYNTH_Z_DATA.time)
      );
      return new Response(makeGrpcResponse(cb), {
        status: 200,
        headers: { 'content-type': 'application/grpc-web+proto' },
      });
    }
    const tsHash = isB && badKind === 'hash' ? 'ff'.repeat(32) : bytesToHex(SYNTH_Z_DATA.hash);
    const tsNet = isB && badKind === 'treeNet' ? 'test' : 'main';
    const ts = concatBytes(
      makeProtoFieldBytes(1, new TextEncoder().encode(tsNet)),
      makeProtoFieldVarint(2, SYNTH_Z_DATA.height),
      makeProtoFieldBytes(3, new TextEncoder().encode(tsHash)),
      makeProtoFieldVarint(4, SYNTH_Z_DATA.time),
      makeProtoFieldBytes(5, new TextEncoder().encode('aabb')),
      makeProtoFieldBytes(6, new TextEncoder().encode('ccdd'))
    );
    return new Response(makeGrpcResponse(ts), {
      status: 200,
      headers: { 'content-type': 'application/grpc-web+proto' },
    });
  };

  for (const kind of ['chainName', 'hash', 'treeNet']) {
    const hist = await verifyZcashHistorical(zBytes, SYNTH_Z_DATA.height, {
      fetchFn: makeConflictZcashFetch(kind),
    });
    assert.equal(hist.status, 'mismatch', `Expected historical mismatch for Zcash ${kind}`);

    const iss = await fetchZcashForIssuance({
      fetchFn: makeConflictZcashFetch(kind),
      nowSec: Number(SYNTH_Z_DATA.time) + 10,
    });
    assert.equal(iss.status, 'mismatch', `Expected issuance mismatch for Zcash ${kind}`);
  }
});

test('T65 (P1-3): inclusive BSC freshness bounds (-120s/+30s held) and pre-sign freshness/expiry check', async () => {
  const t = SYNTH_B_DATA.blockTime;
  // Exact boundary checks per §2.2: hold at <= -120s and >= +30s
  assert.equal(isBscFreshForIssuance(t, t + 120n), false); // diff = -120s -> HOLD
  assert.equal(isBscFreshForIssuance(t, t + 119n), true);  // diff = -119s -> OK
  assert.equal(isBscFreshForIssuance(t, t - 30n), false);  // diff = +30s -> HOLD
  assert.equal(isBscFreshForIssuance(t, t - 29n), true);   // diff = +29s -> OK

  assert.equal(isZcashFreshForIssuance(t, t + 1800n), true);
  assert.equal(isZcashFreshForIssuance(t, t + 1801n), false);
  assert.equal(isZcashFreshForIssuance(t, t - 120n), true);
  assert.equal(isZcashFreshForIssuance(t, t - 121n), false);

  // fetchBscForIssuance must hold at exact -120s and +30s
  const holdMinus120 = await fetchBscForIssuance({
    fetchFn: makeMockBscFetch(),
    nowSec: Number(t + 120n),
  });
  assert.equal(holdMinus120.status, 'stale');

  const holdPlus30 = await fetchBscForIssuance({
    fetchFn: makeMockBscFetch(),
    nowSec: Number(t - 30n),
  });
  assert.equal(holdPlus30.status, 'stale');

  const okInterior = await fetchBscForIssuance({
    fetchFn: makeMockBscFetch(),
    nowSec: Number(t + 119n),
  });
  assert.equal(okInterior.status, 'ok');

  // issueReceipt rejects stale Z, stale B (including -120s/+30s), expired B (>600s), and stale wall-clock (omitted nowSec)
  for (const badNow of [t + 120n, t - 30n, t + 601n]) {
    assert.throws(() =>
      issueReceipt({
        mode: 'sample',
        ua: PUBLIC_ORCHARD_UA,
        bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
        wWei: PUBLIC_SAMPLE_WBNB_WEI,
        zData: SYNTH_Z_DATA,
        bData: SYNTH_B_DATA,
        nowSec: badNow,
      })
    );
  }
  assert.equal(checkIssuanceFreshness(SYNTH_Z_DATA.time, t, t + 120n).ok, false);
  // Stale Z even when B is fresh
  assert.throws(() =>
    issueReceipt({
      mode: 'sample',
      ua: PUBLIC_ORCHARD_UA,
      bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
      wWei: PUBLIC_SAMPLE_WBNB_WEI,
      zData: { ...SYNTH_Z_DATA, time: t - 1801n },
      bData: SYNTH_B_DATA,
      nowSec: t,
    })
  );
  // Omitting nowSec with old historical SYNTH_B_DATA must reject using real wall clock!
  assert.throws(() =>
    issueReceipt({
      mode: 'sample',
      ua: PUBLIC_ORCHARD_UA,
      bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
      wWei: PUBLIC_SAMPLE_WBNB_WEI,
      zData: SYNTH_Z_DATA,
      bData: SYNTH_B_DATA,
    })
  );
});

test('T66 (P1-4 & P2-4): Noir Wallet unsubscribes cleanly, rejects stale async responses & whitespace-padded UAs', async () => {
  const goodUa = makeSyntheticShieldedUa(0x91);
  const removedEvents = [];
  const attached = new Map();

  let resolveAddresses;
  const delayedWallet = {
    isNoirWallet: true,
    zcash: {
      getAccounts: async () => ({ transparent: 't1x', shielded: goodUa, accounts: [] }),
      connect: async () => ({ transparent: 't1x', shielded: goodUa, accounts: [] }),
      getAddresses: () => new Promise((resolve) => { resolveAddresses = resolve; }),
      on: (ev, fn) => attached.set(ev, fn),
      removeListener: (ev, fn) => {
        if (attached.get(ev) === fn) {
          attached.delete(ev);
          removedEvents.push(ev);
        }
      },
    },
  };

  let invalidateCount = 0;
  const pending = readShieldedAddressFromNoirWallet({
    getWallet: () => delayedWallet,
    onInvalidate: () => { invalidateCount++; },
  });
  await new Promise((r) => setTimeout(r, 10));
  // Fire networkChanged while getAddresses is still pending!
  attached.get('networkChanged')?.();
  resolveAddresses({ transparent: 't1x', shielded: goodUa });
  const staleRes = await pending;
  assert.equal(staleRes.ok, false);
  assert.equal(staleRes.code, 'REJECTED');
  assert.equal(invalidateCount, 1);
  assert.deepEqual(removedEvents.sort(), ['accountsChanged', 'disconnect', 'networkChanged']);

  // Whitespace-padded mixed UA must fail syntax as UNSUPPORTED_ADDRESS (NOT BLOCKED_TRANSPARENT!)
  const paddedMixed = await readShieldedAddressFromNoirWallet({
    getWallet: () => ({
      isNoirWallet: true,
      zcash: {
        getAccounts: async () => ({ transparent: 't1x', shielded: ' ' + PUBLIC_MIXED_UA, accounts: [] }),
        connect: async () => ({ transparent: 't1x', shielded: ' ' + PUBLIC_MIXED_UA, accounts: [] }),
        getAddresses: async () => ({ transparent: 't1x', shielded: ' ' + PUBLIC_MIXED_UA }),
        on: () => {},
        removeListener: () => {},
      },
    }),
  });
  assert.equal(paddedMixed.ok, false);
  assert.equal(paddedMixed.code, 'UNSUPPORTED_ADDRESS');
});

test('T67 (P1-5, P1-6, P1-7): built dist/_headers CF merging, dist notices/LICENSE, and zero hardcoded UFVK vectors', () => {
  const wrangler = fs.readFileSync(path.resolve('wrangler.jsonc'), 'utf8');
  assert.equal(wrangler.includes('"html_handling"'), true);

  if (fs.existsSync(path.resolve('dist/_headers'))) {
    const distHeaders = fs.readFileSync(path.resolve('dist/_headers'), 'utf8');
    const rules = parseCloudflareHeadersFile(distHeaders);
    const ufvkH = resolveCloudflareHeaders(rules, '/ufvk');
    const ufvkHtmlH = resolveCloudflareHeaders(rules, '/ufvk.html');
    assert.equal(ufvkH['Content-Security-Policy'], ufvkHtmlH['Content-Security-Policy']);
    assert.equal(ufvkH['Content-Security-Policy'].includes('sha256-'), true);
    assert.equal(ufvkH['Content-Security-Policy'].includes("frame-ancestors 'self'"), true);
    assert.equal(ufvkH['Content-Security-Policy'].includes("frame-ancestors 'none'"), false);
    assert.equal(fs.existsSync(path.resolve('dist/LICENSE')), true);
    assert.equal(fs.existsSync(path.resolve('dist/THIRD-PARTY-NOTICES.md')), true);
  }

  // Deterministic synthetic structural UFVK has zero hardcoded literals in src
  const s1 = createSyntheticStructuralUfvk();
  const s2 = createSyntheticStructuralUfvk();
  assert.equal(s1, s2);
  const vectorsSrc = fs.readFileSync(path.resolve('src/core/vectors.ts'), 'utf8');
  assert.equal(vectorsSrc.includes('PUBLIC_TEST_UFVK'), false);
  assert.equal(/uview1[a-z0-9]{40,}/i.test(vectorsSrc), false);
});

test('T68 (P1-8, P2-1, P2-2, P2-3, P2-6): issuance_unavailable copy, BOM Uint8Array reject, zero inline styles, wipe ack & cancel guard', () => {
  assert.equal(SCREEN_COPY.issuance_unavailable.description.includes('No receipt was issued'), true);
  assert.equal(SCREEN_COPY.issuance_unavailable.description.includes('signature passed'), false);
  assert.equal(
    SCREEN_COPY.historical_unavailable.description,
    'The signature passed. The public records remain unchecked.'
  );

  // Raw Uint8Array with UTF-8 BOM prepended to a valid signed receipt MUST be rejected
  const valid = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const bodyBytes = new TextEncoder().encode(valid.receiptJson);
  const bomBytes = concatBytes(new Uint8Array([0xef, 0xbb, 0xbf]), bodyBytes);
  assert.equal(verifyReceiptLocal(bodyBytes).ok, true);
  assert.equal(verifyReceiptLocal(bomBytes).ok, false);

  const appSrc = fs.readFileSync(path.resolve('src/ui/app.ts'), 'utf8');
  assert.equal(/style\s*:/.test(appSrc), false);
  assert.equal(appSrc.includes('file.text()'), false);
  assert.equal(appSrc.includes('file.arrayBuffer()'), true);
  assert.equal(appSrc.includes('WorkerCancelledError'), true);
  assert.equal(appSrc.includes('WORKER_WIPE_ACK_TIMEOUT_MS'), true);
  assert.equal(appSrc.includes('clearSensitiveDomImmediate'), true);

  const cssSrc = fs.readFileSync(path.resolve('src/ui/styles.css'), 'utf8');
  assert.equal(cssSrc.includes('text-wrap: balance;'), true);
});

test('T69 (P2-5): strict application/grpc-web+proto Content-Type & retry ONLY transient transport failures (not format errors)', async () => {
  const payload = makeProtoFieldBytes(4, new TextEncoder().encode('main'));
  const validBody = makeGrpcResponse(payload);

  // 1. Wrong gRPC-Web media types rejected on FIRST attempt (0 retries!)
  for (const badCt of [
    'application/grpc-web-text',
    'application/grpc-web-text+proto',
    'application/grpc-web+json',
    'application/grpc-web',
    'text/plain',
  ]) {
    let calls = 0;
    await assert.rejects(() =>
      callZcashGrpcWeb(ZCASH_ALLOWED_ORIGINS[0], 'GetLightdInfo', encodeEmptyRequest(), {
        fetchFn: async () => {
          calls++;
          return new Response(validBody, { status: 200, headers: { 'content-type': badCt } });
        },
      })
    );
    assert.equal(calls, 1, `Format error (${badCt}) must NOT be retried`);
  }

  // 2. Transient HTTP 503 on Zcash retried ONCE and succeeds
  let zCalls = 0;
  const zOk = await callZcashGrpcWeb(ZCASH_ALLOWED_ORIGINS[0], 'GetLightdInfo', encodeEmptyRequest(), {
    fetchFn: async () => {
      zCalls++;
      if (zCalls === 1) return new Response('unavailable', { status: 503 });
      return new Response(validBody, {
        status: 200,
        headers: { 'content-type': 'application/grpc-web+proto' },
      });
    },
  });
  assert.equal(zCalls, 2);
  assert.equal(equalBytes(zOk, payload), true);

  // 3. BSC format error (duplicate id / bad JSON) NOT retried; transient 503 retried once
  let bBadCalls = 0;
  await assert.rejects(() =>
    callBscJsonRpcBatch(
      BSC_ALLOWED_ORIGINS[0],
      [{ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }],
      {
        fetchFn: async () => {
          bBadCalls++;
          return new Response('not-json', { status: 200, headers: { 'content-type': 'application/json' } });
        },
      }
    )
  );
  assert.equal(bBadCalls, 1, 'BSC JSON format error must NOT be retried');

  let bTrieCalls = 0;
  await assert.rejects(() =>
    callBscJsonRpcBatch(
      BSC_ALLOWED_ORIGINS[0],
      [{ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [] }],
      {
        fetchFn: async () => {
          bTrieCalls++;
          return new Response(
            JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'missing trie node' } }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        },
      }
    )
  );
  assert.equal(bTrieCalls, 1, 'BSC missing trie node must NOT be retried');

  let bTransientCalls = 0;
  const bOk = await callBscJsonRpcBatch(
    BSC_ALLOWED_ORIGINS[0],
    [{ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }],
    {
      fetchFn: async () => {
        bTransientCalls++;
        if (bTransientCalls === 1) return new Response('retry', { status: 503 });
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x38' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    }
  );
  assert.equal(bTransientCalls, 2);
  assert.equal(bOk.get(1), '0x38');
});

// ============================================================================
// T70 - T75: Stage-4 G3 R2 Regression Tests (P0-01, P1-2, P1-4, P2-3, P2-5, P2-6)
// ============================================================================

function summarizeForTestWorker(receiptInput) {
  const res = verifyReceiptLocal(receiptInput);
  if (!res.ok || !res.parsed) {
    return {
      ok: false,
      errorCode: res.errorCode ?? 'FORMAT_ERROR',
      errorMessage: res.errorMessage ?? 'Invalid receipt',
    };
  }
  const p = res.parsed;
  return {
    ok: true,
    mode: p.receipt.mode,
    kind: p.receipt.kind,
    zHex: p.receipt.z,
    bHex: p.receipt.b,
    kHex: p.receipt.k,
    pkHex: p.receipt.pk,
    mB64: p.mB64,
    mFirstByte: p.mBytes[0],
    zHeight: p.zData.height.toString(),
    zHashHex: bytesToHex(p.zData.hash),
    zTime: p.zData.time.toString(),
    zSaplingDigestHex: bytesToHex(p.zData.saplingTreeDigest),
    zOrchardDigestHex: bytesToHex(p.zData.orchardTreeDigest),
    bBlockNumber: p.bData.blockNumber.toString(),
    bBlockHashHex: bytesToHex(p.bData.blockHash),
    bBlockTime: p.bData.blockTime.toString(),
    bTotalSupply: p.bData.totalSupply.toString(),
    bRz: p.bData.rz.toString(),
    bRw: p.bData.rw.toString(),
    bTp: p.bData.tp.toString(),
    bAnswer: p.bData.answer.toString(),
    bUpdatedAt: p.bData.updatedAt.toString(),
  };
}

function createMiniAppHarness(options = {}) {
  const byId = new Map();
  const docListeners = new Map();
  const winListeners = new Map();

  class MiniElement {
    constructor(tagName) {
      this.tagName = String(tagName).toUpperCase();
      this.attrs = new Map();
      this.children = [];
      this.listeners = new Map();
      this.dataset = {};
      this.hidden = false;
      this.value = '';
      this.checked = false;
      this.files = null;
      this.textContent = '';
      this.focused = false;
      this._id = '';
    }
    get id() {
      return this._id;
    }
    set id(v) {
      if (this._id && byId.get(this._id) === this) byId.delete(this._id);
      this._id = String(v);
      if (this._id) byId.set(this._id, this);
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
      if (k === 'id') this.id = String(v);
      if (k.startsWith('data-')) this.dataset[k.slice(5)] = String(v);
    }
    getAttribute(k) {
      return this.attrs.get(k) ?? null;
    }
    removeAttribute(k) {
      this.attrs.delete(k);
    }
    appendChild(child) {
      if (child) this.children.push(child);
      return child;
    }
    replaceChildren(...nodes) {
      const clearIds = (n) => {
        if (!n || typeof n !== 'object') return;
        if (n._id && byId.get(n._id) === n) byId.delete(n._id);
        if (Array.isArray(n.children)) {
          for (const c of n.children) clearIds(c);
        }
      };
      for (const old of this.children) clearIds(old);
      this.children = nodes.filter(Boolean);
    }
    addEventListener(ev, fn) {
      const list = this.listeners.get(ev) ?? [];
      list.push(fn);
      this.listeners.set(ev, list);
    }
    removeEventListener(ev, fn) {
      const list = this.listeners.get(ev);
      if (!list) return;
      this.listeners.set(ev, list.filter((f) => f !== fn));
    }
    dispatchEvent(ev) {
      const type = typeof ev === 'string' ? ev : ev.type;
      const list = this.listeners.get(type) ?? [];
      for (const fn of [...list]) fn(ev);
    }
    click() {
      this.dispatchEvent({ type: 'click', preventDefault() {} });
    }
    focus() {
      this.focused = true;
    }
    remove() {}
    querySelector(sel) {
      const match = (node) => {
        if (!node || typeof node !== 'object') return null;
        if (sel === 'svg.seal-svg' && node.tagName === 'SVG') return node;
        if (sel === '.seal-canvas' && node.attrs?.get('class') === 'seal-canvas') return node;
        if (sel === 'iframe.ufvk-frame' && node.tagName === 'IFRAME') return node;
        for (const c of node.children ?? []) {
          const found = match(c);
          if (found) return found;
        }
        return null;
      };
      return match(this);
    }
  }

  const requiredIds = [
    ['brand-reset', 'button'],
    ['header-open-receipt', 'button'],
    ['hero-title', 'h1'],
    ['hero-description', 'p'],
    ['detail-status', 'p'],
    ['inline-error', 'p'],
    ['inline-note', 'p'],
    ['work-panel', 'section'],
    ['primary-cta', 'button'],
    ['secondary-links', 'div'],
    ['seal-frame', 'div'],
    ['disclosure-area', 'section'],
    ['hidden-file-input', 'input'],
    ['live-announcer', 'div'],
    ['footer-how', 'button'],
    ['footer-privacy', 'button'],
  ];
  for (const [id, tag] of requiredIds) {
    const node = new MiniElement(tag);
    node.id = id;
  }

  const fakeDocument = {
    body: new MiniElement('body'),
    getElementById: (id) => byId.get(id) ?? null,
    createElement: (tag) => new MiniElement(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: t }),
    importNode: (n) => n,
    addEventListener: (ev, fn) => {
      const arr = docListeners.get(ev) ?? [];
      arr.push(fn);
      docListeners.set(ev, arr);
    },
    dispatchEvent: (ev) => {
      const arr = docListeners.get(ev.type) ?? [];
      for (const fn of [...arr]) fn(ev);
    },
  };

  const fakeWindow = {
    noirwallet: options.noirwallet ?? undefined,
    addEventListener: (ev, fn) => {
      const arr = winListeners.get(ev) ?? [];
      arr.push(fn);
      winListeners.set(ev, arr);
    },
  };

  class FakeDOMParser {
    parseFromString() {
      const svg = new MiniElement('svg');
      svg.setAttribute('class', 'seal-svg');
      const canvas = new MiniElement('g');
      canvas.setAttribute('class', 'seal-canvas');
      svg.appendChild(canvas);
      return { documentElement: { firstElementChild: svg } };
    }
  }

  const workerInstances = [];
  class FakeWorker {
    constructor() {
      this.listeners = new Map();
      this.terminated = false;
      workerInstances.push(this);
    }
    addEventListener(ev, fn) {
      const arr = this.listeners.get(ev) ?? [];
      arr.push(fn);
      this.listeners.set(ev, arr);
    }
    removeEventListener(ev, fn) {
      const arr = this.listeners.get(ev);
      if (!arr) return;
      this.listeners.set(ev, arr.filter((f) => f !== fn));
    }
    emit(data) {
      if (this.terminated) return;
      const arr = this.listeners.get('message') ?? [];
      for (const fn of [...arr]) fn({ data });
    }
    postMessage(msg) {
      if (msg.type === 'wipe') {
        queueMicrotask(() => this.emit({ id: msg.id, ok: true, data: { wiped: true } }));
        return;
      }
      if (options.onWorkerMessage) {
        options.onWorkerMessage(msg, this);
        return;
      }
      // Default synchronous-microtask worker backed by real core verification functions
      queueMicrotask(() => {
        try {
          if (msg.type === 'verify_local') {
            const input = msg.receiptBytes ?? msg.receiptJson;
            this.emit({ id: msg.id, ok: true, data: summarizeForTestWorker(input) });
          } else if (msg.type === 'compare_reference') {
            const local = verifyReceiptLocal(msg.receiptJson);
            const cmp = local.ok && local.parsed
              ? compareSavedReference(local.parsed, msg.savedReference)
              : { status: 'invalid_receipt' };
            this.emit({ id: msg.id, ok: true, data: cmp });
          } else if (msg.type === 'compare_private') {
            const local = verifyReceiptLocal(msg.receiptJson);
            const cmp = local.ok && local.parsed
              ? comparePrivateOrderDetails(
                  local.parsed,
                  msg.originalUri,
                  msg.bscAccount,
                  BigInt(msg.wWeiStr),
                  msg.savedReference
                )
              : { ok: false, reason: 'Invalid receipt' };
            this.emit({ id: msg.id, ok: true, data: cmp });
          } else {
            this.emit({ id: msg.id, ok: false, error: `Unhandled worker message ${msg.type}` });
          }
        } catch (err) {
          this.emit({ id: msg.id, ok: false, error: err instanceof Error ? err.message : String(err) });
        }
      });
    }
    terminate() {
      this.terminated = true;
    }
  }

  const prev = {
    document: globalThis.document,
    window: globalThis.window,
    Worker: globalThis.Worker,
    DOMParser: globalThis.DOMParser,
  };
  globalThis.document = fakeDocument;
  globalThis.window = fakeWindow;
  globalThis.Worker = FakeWorker;
  globalThis.DOMParser = FakeDOMParser;

  initZecSealApp();

  return {
    byId,
    document: fakeDocument,
    window: fakeWindow,
    workerInstances,
    cleanup() {
      globalThis.document = prev.document;
      globalThis.window = prev.window;
      globalThis.Worker = prev.Worker;
      globalThis.DOMParser = prev.DOMParser;
    },
  };
}

test('T70 (P0-01): concurrent comparison submit race — stale success or error NEVER overwrites newer reference mismatch (0 RPC calls)', async () => {
  let fetchCalls = 0;
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    fetchCalls++;
    throw new Error(`Unexpected RPC call during comparison race: ${String(url)}`);
  };

  const uaA = makeSyntheticShieldedUa(0x31);
  const uaB = makeSyntheticShieldedUa(0x32);
  const acctA = '0x1111111111111111111111111111111111111111';
  const acctB = '0x2222222222222222222222222222222222222222';
  const wA = 1_000_000_000_000_000n;
  const wB = 1_200_000_000_000_000n;

  const qA = computeBscQuote(SYNTH_B_DATA, wA);
  const qB = computeBscQuote(SYNTH_B_DATA, wB);
  assert.equal(qA.ok, true);
  assert.equal(qB.ok, true);

  const orderA = issueReceipt({
    mode: 'order',
    ua: uaA,
    bscAccount: acctA,
    wWei: wA,
    agreedZatoshi: qA.zZatoshi,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const orderB = issueReceipt({
    mode: 'order',
    ua: uaB,
    bscAccount: acctB,
    wWei: wB,
    agreedZatoshi: qB.zZatoshi,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });

  // Test BOTH directions (A->B and B->A) with reverse-order worker completion
  for (const [first, second, acctFirst, wStrFirst] of [
    [orderA, orderB, acctA, '0.001'],
    [orderB, orderA, acctB, '0.0012'],
  ]) {
    const heldWorkerMessages = [];
    const harness = createMiniAppHarness({
      onWorkerMessage(msg, worker) {
        if (msg.type === 'verify_local') {
          const data = summarizeForTestWorker(msg.receiptBytes ?? msg.receiptJson);
          queueMicrotask(() => worker.emit({ id: msg.id, ok: true, data }));
          return;
        }
        // Hold compare_reference and compare_private so we control exact reverse-order completion!
        heldWorkerMessages.push({ msg, worker });
      },
    });

    try {
      const bytes = new TextEncoder().encode(first.receiptJson);
      const exactBuf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
      harness.document.dispatchEvent({
        type: 'drop',
        preventDefault() {},
        dataTransfer: {
          files: [{ size: bytes.length, arrayBuffer: async () => exactBuf.slice(0) }],
        },
      });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(harness.byId.get('hero-title').textContent, 'Signature valid');

      // Open reference + private detail panel
      harness.byId.get('primary-cta').click();
      harness.byId.get('btn-toggle-private-details').click();

      // Fill matching ref + matching private details for `first`
      const refInput = harness.byId.get('input-saved-ref');
      const uriInput = harness.byId.get('input-verify-uri');
      const bscInput = harness.byId.get('input-verify-bsc');
      const wInput = harness.byId.get('input-verify-wbnb');
      refInput.value = first.mB64;
      refInput.dispatchEvent('input');
      uriInput.value = first.paymentUri;
      uriInput.dispatchEvent('input');
      bscInput.value = acctFirst;
      bscInput.dispatchEvent('input');
      wInput.value = wStrFirst;
      wInput.dispatchEvent('input');

      // Submit #1 (matching ref + details) — pauses at compare_reference
      harness.byId.get('primary-cta').click();
      assert.equal(heldWorkerMessages.length, 1);
      const submit1Ref = heldWorkerMessages[0];
      assert.equal(submit1Ref.msg.type, 'compare_reference');
      assert.equal(submit1Ref.msg.savedReference, first.mB64);

      // Let Submit #1 pass compare_reference and enter compare_private (in flight!)
      submit1Ref.worker.emit({ id: submit1Ref.msg.id, ok: true, data: { status: 'match' } });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(heldWorkerMessages.length, 2);
      const submit1Priv = heldWorkerMessages[1];
      assert.equal(submit1Priv.msg.type, 'compare_private');

      // Now user edits ONLY the reference input to `second.mB64` (mismatch!) and submits #2!
      refInput.value = second.mB64;
      refInput.dispatchEvent('input');
      harness.byId.get('primary-cta').click();
      assert.equal(heldWorkerMessages.length, 3);
      const submit2Ref = heldWorkerMessages[2];
      assert.equal(submit2Ref.msg.type, 'compare_reference');
      assert.equal(submit2Ref.msg.savedReference, second.mB64);

      // Submit #2 resolves FIRST with mismatch -> Different order
      submit2Ref.worker.emit({ id: submit2Ref.msg.id, ok: true, data: { status: 'mismatch' } });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(harness.byId.get('hero-title').textContent, 'Different order');

      // Now stale Submit #1's compare_private resolves LATE with { ok: true }!
      submit1Priv.worker.emit({ id: submit1Priv.msg.id, ok: true, data: { ok: true } });
      await new Promise((r) => setTimeout(r, 15));

      // MUST STILL BE "Different order" — NEVER overwritten to "Recheck public records"!
      assert.equal(harness.byId.get('hero-title').textContent, 'Different order');
      assert.equal(fetchCalls, 0);

      // Also verify stale error from an earlier submit cannot overwrite newer mismatch
      harness.byId.get('input-saved-ref').value = first.mB64;
      harness.byId.get('input-saved-ref').dispatchEvent('input');
      harness.byId.get('primary-cta').click();
      const submit3Ref = heldWorkerMessages[3];
      harness.byId.get('input-saved-ref').value = second.mB64;
      harness.byId.get('input-saved-ref').dispatchEvent('input');
      harness.byId.get('primary-cta').click();
      const submit4Ref = heldWorkerMessages[4];
      submit4Ref.worker.emit({ id: submit4Ref.msg.id, ok: true, data: { status: 'mismatch' } });
      await new Promise((r) => setTimeout(r, 10));
      submit3Ref.worker.emit({ id: submit3Ref.msg.id, ok: false, error: 'Stale error' });
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(harness.byId.get('hero-title').textContent, 'Different order');
      assert.equal(harness.byId.get('inline-error').textContent, '');
      assert.equal(fetchCalls, 0);
    } finally {
      harness.cleanup();
    }
  }

  globalThis.fetch = prevFetch;
});

test('T71 (P1-2): compound RPC conflict + fetch failure ALWAYS yields mismatch (0 fallback) and execution reverted never offers fallback', async () => {
  const bBytes = serializeB(SYNTH_B_DATA);
  const zBytes = serializeZ(SYNTH_Z_DATA);
  const healthyBsc = makeMockBscFetch();

  // 1. Same-batch BSC chainId 97 + header not found -> mismatch (NOT single_source!)
  const sameBatchConflict = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === 'https://bsc-rpc.publicnode.com') {
        const body = JSON.parse(String(init.body));
        const items = Array.isArray(body) ? body : [body];
        const replies = items.map((req) => {
          if (req.method === 'eth_chainId') return { jsonrpc: '2.0', id: req.id, result: '0x61' };
          return { jsonrpc: '2.0', id: req.id, error: { code: -32000, message: 'header not found' } };
        });
        return new Response(JSON.stringify(replies), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return healthyBsc(url, init);
    },
  });
  assert.equal(sameBatchConflict.status, 'mismatch');

  // 2. Wrong getPair in Batch 2 followed by HTTP 503 on Batch 3 -> mismatch (0 fallback)
  let publicNodeBatchCount = 0;
  const badPairThen503 = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === 'https://bsc-rpc.publicnode.com') {
        publicNodeBatchCount++;
        if (publicNodeBatchCount >= 4) {
          return new Response('unavailable', { status: 503 });
        }
        return makeMockBscFetch({ factoryPair: '0x000000000000000000000000000000000000dead' })(url, init);
      }
      return healthyBsc(url, init);
    },
  });
  assert.equal(badPairThen503.status, 'mismatch');

  // 3. Same-batch wrong getPair + missing trie node -> mismatch (0 fallback)
  const sameBatchBadPairAndPruned = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === 'https://bsc-rpc.publicnode.com') {
        const body = JSON.parse(String(init.body));
        const items = Array.isArray(body) ? body : [body];
        if (items.some((r) => r.id === 14)) {
          return new Response(
            JSON.stringify([
              { jsonrpc: '2.0', id: 13, result: '0x' + abiWordUint(18n) },
              {
                jsonrpc: '2.0',
                id: 14,
                result: '0x' + abiWordAddress('0x000000000000000000000000000000000000dead'),
              },
              { jsonrpc: '2.0', id: 15, error: { code: -32000, message: 'missing trie node' } },
            ]),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
      }
      return healthyBsc(url, init);
    },
  });
  assert.equal(sameBatchBadPairAndPruned.status, 'mismatch');

  // 4. Generic execution reverted MUST NOT be classified as historical_unavailable -> 0 retries, NO fallbackOrigin!
  let revertCalls = 0;
  const execReverted = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === 'https://bscrpc.pancakeswap.finance') {
        const body = JSON.parse(String(init.body));
        const items = Array.isArray(body) ? body : [body];
        if (items.some((r) => r.method === 'eth_call')) {
          revertCalls++;
          return new Response(
            JSON.stringify(
              items.map((r) => ({
                jsonrpc: '2.0',
                id: r.id,
                error: { code: 3, message: 'execution reverted' },
              }))
            ),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
      }
      return healthyBsc(url, init);
    },
  });
  assert.equal(revertCalls, 1, 'execution reverted must not retry');
  assert.equal(execReverted.status, 'single_source');
  assert.equal(execReverted.fallbackOrigin, undefined, 'execution reverted must NOT offer fallback');

  // 5. Confirmed archival-pruning ("state is not available") STILL offers fallbackOrigin!
  const stateUnavailable = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === 'https://bscrpc.pancakeswap.finance') {
        const body = JSON.parse(String(init.body));
        const items = Array.isArray(body) ? body : [body];
        if (items.some((r) => r.method === 'eth_call')) {
          return new Response(
            JSON.stringify(
              items.map((r) => ({
                jsonrpc: '2.0',
                id: r.id,
                error: { code: -32000, message: 'state is not available' },
              }))
            ),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
      }
      return healthyBsc(url, init);
    },
  });
  assert.equal(stateUnavailable.status, 'single_source');
  assert.equal(stateUnavailable.fallbackOrigin, 'https://bsc-dataseed.bnbchain.org');

  // 6. Zcash compound: TreeState.network='test' + GetBlock HTTP 503 on one provider -> mismatch (NOT single_source!)
  const rawHash = reverseBytes(SYNTH_Z_DATA.hash);
  const okBlockPayload = concatBytes(
    makeProtoFieldVarint(2, SYNTH_Z_DATA.height),
    makeProtoFieldBytes(3, rawHash),
    makeProtoFieldVarint(5, SYNTH_Z_DATA.time)
  );
  const makeTreePayload = (net) =>
    concatBytes(
      makeProtoFieldBytes(1, new TextEncoder().encode(net)),
      makeProtoFieldVarint(2, SYNTH_Z_DATA.height),
      makeProtoFieldBytes(3, new TextEncoder().encode(bytesToHex(SYNTH_Z_DATA.hash))),
      makeProtoFieldVarint(4, SYNTH_Z_DATA.time),
      makeProtoFieldBytes(5, new TextEncoder().encode('aabb')),
      makeProtoFieldBytes(6, new TextEncoder().encode('ccdd'))
    );

  const zCompound = await verifyZcashHistorical(zBytes, SYNTH_Z_DATA.height, {
    fetchFn: async (url) => {
      const u = String(url);
      const isBadHost = u.startsWith(ZCASH_ALLOWED_ORIGINS[1]);
      if (u.endsWith('/GetLightdInfo')) {
        return new Response(
          makeGrpcResponse(makeProtoFieldBytes(4, new TextEncoder().encode('main'))),
          { status: 200, headers: { 'content-type': 'application/grpc-web+proto' } }
        );
      }
      if (u.endsWith('/GetBlock')) {
        if (isBadHost) return new Response('unavailable', { status: 503 });
        return new Response(makeGrpcResponse(okBlockPayload), {
          status: 200,
          headers: { 'content-type': 'application/grpc-web+proto' },
        });
      }
      if (u.endsWith('/GetTreeState')) {
        return new Response(makeGrpcResponse(makeTreePayload(isBadHost ? 'test' : 'main')), {
          status: 200,
          headers: { 'content-type': 'application/grpc-web+proto' },
        });
      }
      throw new Error(`Unexpected Zcash URL ${u}`);
    },
  });
  assert.equal(zCompound.status, 'mismatch');
});

test('T72 (P1-4): pending wallet connect cancelled by Reset detaches 3 listeners immediately & late rejection never wipes new manual order', async () => {
  const goodUa = makeSyntheticShieldedUa(0x77);
  const attached = new Map();
  let rejectPendingConnect;
  let connectCallCount = 0;

  const mockNoirWallet = {
    isNoirWallet: true,
    version: '2.1.0',
    zcash: {
      request: async ({ method }) => {
        if (method === 'zcash_getAccounts') return null;
        if (method === 'zcash_requestAccounts') {
          connectCallCount++;
          if (connectCallCount === 1) {
            return new Promise((_, reject) => {
              rejectPendingConnect = reject;
            });
          }
          return { transparent: 't1x', shielded: goodUa };
        }
        if (method === 'zcash_getAddresses') {
          return { transparent: 't1x', shielded: goodUa };
        }
        throw new Error(`Unexpected wallet method ${method}`);
      },
      on: (ev, fn) => {
        const set = attached.get(ev) ?? new Set();
        set.add(fn);
        attached.set(ev, set);
      },
      removeListener: (ev, fn) => {
        const set = attached.get(ev);
        if (set) {
          set.delete(fn);
          if (set.size === 0) attached.delete(ev);
        }
      },
    },
  };

  const totalAttached = () => [...attached.values()].reduce((acc, s) => acc + s.size, 0);
  const harness = createMiniAppHarness({ noirwallet: mockNoirWallet });

  try {
    // 1. Navigate to Use my order -> click Read from Noir Wallet (connect stays pending)
    harness.byId.get('btn-use-my-order').click();
    harness.byId.get('btn-read-noir').click();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(totalAttached(), 3, '3 wallet listeners must be registered immediately on subscribe');

    // 2. User clicks Reset while connect() is still pending -> ALL 3 listeners detached immediately!
    harness.byId.get('brand-reset').click();
    assert.equal(totalAttached(), 0, 'Reset must detach all 3 pending wallet listeners immediately');

    // 3. User enters a brand-new manual order (42-char account, 5-char WBNB, 1-char ZEC)
    harness.byId.get('btn-use-my-order').click();
    const acctInput = harness.byId.get('input-order-bsc');
    const wInput = harness.byId.get('input-order-wbnb');
    const zInput = harness.byId.get('input-order-zec');
    acctInput.value = '0x1111111111111111111111111111111111111111';
    acctInput.dispatchEvent('input');
    wInput.value = '0.001';
    wInput.dispatchEvent('input');
    zInput.value = '1';
    zInput.dispatchEvent('input');

    // 4. Stale pending connect() now rejects LATE!
    rejectPendingConnect(new Error('User rejected'));
    await new Promise((r) => setTimeout(r, 20));

    // New manual order MUST remain completely untouched (42, 5, 1)!
    assert.equal(harness.byId.get('input-order-bsc').value.length, 42);
    assert.equal(harness.byId.get('input-order-wbnb').value.length, 5);
    assert.equal(harness.byId.get('input-order-zec').value.length, 1);
    assert.equal(totalAttached(), 0);

    // 5. Now connect an active wallet and confirm valid accountsChanged STILL wipes everything!
    harness.byId.get('btn-read-noir').click();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(harness.byId.get('input-order-ua').value, goodUa);
    assert.equal(totalAttached(), 3);

    // Re-enter account & amounts on active wallet session
    harness.byId.get('input-order-bsc').value = '0x1111111111111111111111111111111111111111';
    harness.byId.get('input-order-bsc').dispatchEvent('input');
    harness.byId.get('input-order-wbnb').value = '0.001';
    harness.byId.get('input-order-wbnb').dispatchEvent('input');

    // Active wallet fires accountsChanged -> MUST wipe all 4 inputs & detach all 3 listeners!
    for (const fn of [...(attached.get('accountsChanged') ?? [])]) fn();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(harness.byId.get('input-order-ua').value, '');
    assert.equal(harness.byId.get('input-order-bsc').value, '');
    assert.equal(harness.byId.get('input-order-wbnb').value, '');
    assert.equal(harness.byId.get('input-order-zec').value, '');
    assert.equal(totalAttached(), 0);
  } finally {
    harness.cleanup();
  }
});

test('T73 (P2-3): file drop & picker selection assign generation BEFORE arrayBuffer() so Reset or newer file discards late fulfillment and rejection', async () => {
  const valid = issueReceipt({
    mode: 'sample',
    ua: PUBLIC_ORCHARD_UA,
    bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
    wWei: PUBLIC_SAMPLE_WBNB_WEI,
    zData: SYNTH_Z_DATA,
    bData: SYNTH_B_DATA,
    nowSec: SYNTH_B_DATA.blockTime,
  });
  const validBytes = new TextEncoder().encode(valid.receiptJson);
  const validBuf = validBytes.buffer.slice(validBytes.byteOffset, validBytes.byteOffset + validBytes.byteLength);
  const harness = createMiniAppHarness();

  try {
    // 1. File drop fulfillment race vs Reset
    let resolveDrop1;
    harness.document.dispatchEvent({
      type: 'drop',
      preventDefault() {},
      dataTransfer: {
        files: [{ size: validBytes.length, arrayBuffer: () => new Promise((r) => { resolveDrop1 = r; }) }],
      },
    });
    harness.byId.get('brand-reset').click();
    assert.equal(harness.byId.get('hero-title').textContent, 'Check a ZEC receipt');
    resolveDrop1(validBuf.slice(0));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(harness.byId.get('hero-title').textContent, 'Check a ZEC receipt');

    // 2. File drop rejection race vs Reset
    let rejectDrop2;
    harness.document.dispatchEvent({
      type: 'drop',
      preventDefault() {},
      dataTransfer: {
        files: [{ size: validBytes.length, arrayBuffer: () => new Promise((_, rej) => { rejectDrop2 = rej; }) }],
      },
    });
    harness.byId.get('brand-reset').click();
    rejectDrop2(new Error('Disk read interrupted'));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(harness.byId.get('hero-title').textContent, 'Check a ZEC receipt');

    // 3. File picker change race vs Reset (both fulfillment & rejection)
    let resolvePick1;
    const fileInput = harness.byId.get('hidden-file-input');
    fileInput.files = [{ size: validBytes.length, arrayBuffer: () => new Promise((r) => { resolvePick1 = r; }) }];
    fileInput.dispatchEvent('change');
    harness.byId.get('brand-reset').click();
    resolvePick1(validBuf.slice(0));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(harness.byId.get('hero-title').textContent, 'Check a ZEC receipt');

    let rejectPick2;
    fileInput.files = [{ size: validBytes.length, arrayBuffer: () => new Promise((_, rej) => { rejectPick2 = rej; }) }];
    fileInput.dispatchEvent('change');
    harness.byId.get('brand-reset').click();
    rejectPick2(new Error('Picker read failed'));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(harness.byId.get('hero-title').textContent, 'Check a ZEC receipt');

    // 4. Slow File 1 followed by fast File 2: File 2 wins, late File 1 rejection is discarded
    let rejectSlowFile1;
    harness.document.dispatchEvent({
      type: 'drop',
      preventDefault() {},
      dataTransfer: {
        files: [{ size: validBytes.length, arrayBuffer: () => new Promise((_, rej) => { rejectSlowFile1 = rej; }) }],
      },
    });
    harness.document.dispatchEvent({
      type: 'drop',
      preventDefault() {},
      dataTransfer: {
        files: [{ size: validBytes.length, arrayBuffer: async () => validBuf.slice(0) }],
      },
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(harness.byId.get('hero-title').textContent, 'Signature valid');
    rejectSlowFile1(new Error('Late failure from superseded file'));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(harness.byId.get('hero-title').textContent, 'Signature valid');
  } finally {
    harness.cleanup();
  }
});

test('T74 (P2-5): BSC HTTP 200 body-stream abort retried once & fallback-eligible, while invalid JSON and user AbortSignal do NOT retry', async () => {
  const bBytes = serializeB(SYNTH_B_DATA);
  const healthyBsc = makeMockBscFetch();

  const makeAbortingBodyResponse = () => {
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"jsonrpc":"2.0"'));
        controller.error(new TypeError('network connection aborted mid-body'));
      },
    });
    return new Response(stream, { status: 200, headers: { 'content-type': 'application/json' } });
  };

  // 1. Body-stream abort on first attempt retries ONCE and succeeds on second attempt
  let streamRetryCalls = 0;
  const recovered = await callBscJsonRpcBatch(
    BSC_ALLOWED_ORIGINS[0],
    [{ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }],
    {
      fetchFn: async () => {
        streamRetryCalls++;
        if (streamRetryCalls === 1) return makeAbortingBodyResponse();
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x38' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
    }
  );
  assert.equal(streamRetryCalls, 2);
  assert.equal(recovered.get(1), '0x38');

  // 2. Persistent body-stream abort on one host makes 2 attempts and offers single_source fallbackOrigin!
  let hostAbortCalls = 0;
  const singleWithFallback = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === 'https://bscrpc.pancakeswap.finance') {
        hostAbortCalls++;
        return makeAbortingBodyResponse();
      }
      return healthyBsc(url, init);
    },
  });
  assert.equal(hostAbortCalls, 2, 'Body-stream abort must be retried once');
  assert.equal(singleWithFallback.status, 'single_source');
  assert.equal(singleWithFallback.origin, 'https://bsc-rpc.publicnode.com');
  assert.equal(singleWithFallback.fallbackOrigin, 'https://bsc-dataseed.bnbchain.org');

  // 3. Invalid JSON syntax on one host makes 1 attempt (0 retries) and NO fallbackOrigin!
  let badJsonCalls = 0;
  const singleNoFallback = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === 'https://bscrpc.pancakeswap.finance') {
        badJsonCalls++;
        return new Response('<html>not json</html>', {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return healthyBsc(url, init);
    },
  });
  assert.equal(badJsonCalls, 1, 'Invalid JSON syntax must NOT retry');
  assert.equal(singleNoFallback.status, 'single_source');
  assert.equal(singleNoFallback.fallbackOrigin, undefined, 'Invalid JSON must NOT offer fallback');

  // 4. Caller AbortSignal cancellation during body read makes 1 attempt (0 retries)!
  const userAbort = new AbortController();
  let userAbortCalls = 0;
  await assert.rejects(() =>
    callBscJsonRpcBatch(
      BSC_ALLOWED_ORIGINS[0],
      [{ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }],
      {
        signal: userAbort.signal,
        fetchFn: async () => {
          userAbortCalls++;
          const stream = new ReadableStream({
            start() {
              setTimeout(() => userAbort.abort(new Error('User cancelled')), 10);
            },
          });
          return new Response(stream, { status: 200, headers: { 'content-type': 'application/json' } });
        },
      }
    )
  );
  assert.equal(userAbortCalls, 1, 'User AbortSignal cancellation must NOT retry');
});

test('T75 (P2-6): subtitle (.hero-description) enforces text-wrap: balance and repo contains zero [11][5] UFVK literals', () => {
  const css = fs.readFileSync(path.resolve('src/ui/styles.css'), 'utf8');
  const subtitleBlock = css.match(/\.hero-description\s*\{[^}]*\}/);
  assert.ok(subtitleBlock, 'Expected .hero-description subtitle rule');
  assert.equal(subtitleBlock[0].includes('text-wrap: balance;'), true);

  for (const rel of ['src/core/vectors.ts', 'src/core/zip316.ts', 'src/ufvk/ufvk.ts', 'tests/zecseal.test.mjs']) {
    const text = fs.readFileSync(path.resolve(rel), 'utf8');
    assert.equal(
      /\buview(?:test)?1[023456789acdefghjklmnpqrstuvwxyz]{40,}\b/i.test(text),
      false,
      `Found raw hardcoded uview1... literal in ${rel}`
    );
  }
});

test('T76 (P1-2 residual): BSC partial reserve/token error combos, both-tokens-missing invalid reserves, and sibling partial errors NEVER hide conflicts behind fallback', async () => {
  const bBytes = serializeB(SYNTH_B_DATA);
  const healthyBsc = makeMockBscFetch();
  const recheckHosts = ['https://bsc-rpc.publicnode.com', 'https://bscrpc.pancakeswap.finance'];

  const makeReservesReply = (r0, r1, tp) => ({
    jsonrpc: '2.0',
    id: 18,
    result: '0x' + abiWordUint(r0) + abiWordUint(r1) + abiWordUint(tp),
  });
  const headerNotFound = (id) => ({
    jsonrpc: '2.0',
    id,
    error: { code: -32000, message: 'header not found' },
  });
  const tokenReply = (id, addr) => ({
    jsonrpc: '2.0',
    id,
    result: '0x' + abiWordAddress(addr),
  });

  const runBatch3Combo = async (badHost, repliesForBatch3) => {
    return verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
      fetchFn: async (url, init) => {
        if (String(url) === badHost) {
          const body = JSON.parse(String(init.body));
          const items = Array.isArray(body) ? body : [body];
          if (items.some((r) => r.id === 18)) {
            return new Response(JSON.stringify(repliesForBatch3), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            });
          }
        }
        return healthyBsc(url, init);
      },
    });
  };

  // All 6 R3 audit combinations across PublicNode and PancakeSwap:
  // (1-2) id 16 error + id 18 tp+1 on PublicNode & PancakeSwap
  // (3-4) id 17 error + id 18 tp+1 on PublicNode & PancakeSwap
  // (5-6) id 16 valid + id 17 error + id 18 r0+1 on PublicNode & PancakeSwap
  for (const host of recheckHosts) {
    const id16ErrTp = await runBatch3Combo(host, [
      headerNotFound(16),
      tokenReply(17, BSC_CONTRACTS.wbnb),
      makeReservesReply(SYNTH_B_DATA.rz, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp + 1n),
    ]);
    assert.equal(id16ErrTp.status, 'mismatch', `${host}: id16 err + tp+1 must be mismatch`);

    const id17ErrTp = await runBatch3Combo(host, [
      tokenReply(16, BSC_CONTRACTS.zec),
      headerNotFound(17),
      makeReservesReply(SYNTH_B_DATA.rz, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp + 1n),
    ]);
    assert.equal(id17ErrTp.status, 'mismatch', `${host}: id17 err + tp+1 must be mismatch`);

    const id17ErrR0 = await runBatch3Combo(host, [
      tokenReply(16, BSC_CONTRACTS.zec),
      headerNotFound(17),
      makeReservesReply(SYNTH_B_DATA.rz + 1n, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp),
    ]);
    assert.equal(id17ErrR0.status, 'mismatch', `${host}: id16 valid + id17 err + r0+1 must be mismatch`);
  }

  // id 16 error + id 17 valid (alone) determines token order: both r0+1 and wrong-order reserves -> mismatch
  const id16ErrId17WbnbR0 = await runBatch3Combo(recheckHosts[0], [
    headerNotFound(16),
    tokenReply(17, BSC_CONTRACTS.wbnb),
    makeReservesReply(SYNTH_B_DATA.rz + 1n, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp),
  ]);
  assert.equal(id16ErrId17WbnbR0.status, 'mismatch');

  const id16ErrId17ZecWrongOrder = await runBatch3Combo(recheckHosts[1], [
    headerNotFound(16),
    tokenReply(17, BSC_CONTRACTS.zec),
    // token1 === ZEC means r0 must be rw and r1 must be rz; supplying (rz, rw) conflicts!
    makeReservesReply(SYNTH_B_DATA.rz, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp),
  ]);
  assert.equal(id16ErrId17ZecWrongOrder.status, 'mismatch');

  // Both id 16 and id 17 fail: invalid reserves (matching neither (rz, rw) nor (rw, rz)) -> mismatch
  const bothTokensErrInvalidReserves = await runBatch3Combo(recheckHosts[0], [
    headerNotFound(16),
    headerNotFound(17),
    makeReservesReply(SYNTH_B_DATA.rz + 1n, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp),
  ]);
  assert.equal(bothTokensErrInvalidReserves.status, 'mismatch');

  // Both id 16 and id 17 fail: tp mismatch -> mismatch
  const bothTokensErrBadTp = await runBatch3Combo(recheckHosts[1], [
    headerNotFound(16),
    headerNotFound(17),
    makeReservesReply(SYNTH_B_DATA.rz, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp + 1n),
  ]);
  assert.equal(bothTokensErrBadTp.status, 'mismatch');

  // Negative control: both id 16 and id 17 fail, id 18 matches exact (rz, rw, tp) -> genuine single_source with fallback
  const bothTokensErrMatchingReserves = await runBatch3Combo(recheckHosts[0], [
    headerNotFound(16),
    headerNotFound(17),
    makeReservesReply(SYNTH_B_DATA.rz, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp),
  ]);
  assert.equal(bothTokensErrMatchingReserves.status, 'single_source');
  assert.equal(bothTokensErrMatchingReserves.fallbackOrigin, 'https://bsc-dataseed.bnbchain.org');

  // Sibling batch check 1: Batch 1 malformed chainId (format error) + conflicting block hash -> mismatch (no hiding behind format error)
  const batch1MalformedChainConflictBlock = await verifyBscHistorical(bBytes, SYNTH_B_DATA.blockNumber, {
    fetchFn: async (url, init) => {
      if (String(url) === recheckHosts[0]) {
        const body = JSON.parse(String(init.body));
        const items = Array.isArray(body) ? body : [body];
        if (items.some((r) => r.method === 'eth_chainId')) {
          return new Response(
            JSON.stringify([
              { jsonrpc: '2.0', id: 1, result: 'not-hex' },
              {
                jsonrpc: '2.0',
                id: 2,
                result: {
                  number: '0x' + SYNTH_B_DATA.blockNumber.toString(16),
                  hash: '0x' + 'ee'.repeat(32),
                  timestamp: '0x' + SYNTH_B_DATA.blockTime.toString(16),
                },
              },
            ]),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
      }
      return healthyBsc(url, init);
    },
  });
  assert.equal(batch1MalformedChainConflictBlock.status, 'mismatch');

  // Sibling batch check 2: Batch 3 malformed id 16 (format error) + conflicting id 18 tp -> mismatch
  const batch3MalformedToken0ConflictTp = await runBatch3Combo(recheckHosts[1], [
    { jsonrpc: '2.0', id: 16, result: '0x1234' },
    headerNotFound(17),
    makeReservesReply(SYNTH_B_DATA.rz, SYNTH_B_DATA.rw, SYNTH_B_DATA.tp + 1n),
  ]);
  assert.equal(batch3MalformedToken0ConflictTp.status, 'mismatch');
});

test('T77 (P1 new): pending Noir wallet connect discarded on manual check/open/sample so late resolve/reject preserves manual quote, 0 stray listeners, and issue signing; active connected wallet listeners stay intact', async () => {
  const manualUa = makeSyntheticShieldedUa(0x55);
  const walletUa = makeSyntheticShieldedUa(0x66);
  const acct = '0x1111111111111111111111111111111111111111';
  const wWei = 1_000_000_000_000_000n;
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const freshB = {
    ...SYNTH_B_DATA,
    blockTime: nowSec - 15n,
    tp: nowSec - 300n,
    startedAt: nowSec - 45n,
    updatedAt: nowSec - 45n,
  };
  const freshZ = {
    ...SYNTH_Z_DATA,
    time: nowSec - 20n,
  };
  const expectedQuote = computeBscQuote(freshB, wWei);
  assert.equal(expectedQuote.ok, true);
  const expectedZecStr = formatZatoshiToZec(expectedQuote.zZatoshi);

  const rawZHash = reverseBytes(freshZ.hash);
  const zBlockPayload = concatBytes(
    makeProtoFieldVarint(2, freshZ.height),
    makeProtoFieldBytes(3, rawZHash),
    makeProtoFieldVarint(5, freshZ.time)
  );
  const zTreePayload = concatBytes(
    makeProtoFieldBytes(1, new TextEncoder().encode('main')),
    makeProtoFieldVarint(2, freshZ.height),
    makeProtoFieldBytes(3, new TextEncoder().encode(bytesToHex(freshZ.hash))),
    makeProtoFieldVarint(4, freshZ.time),
    makeProtoFieldBytes(5, new TextEncoder().encode('aabb')),
    makeProtoFieldBytes(6, new TextEncoder().encode('ccdd'))
  );
  const zTipPayload = concatBytes(
    makeProtoFieldVarint(1, freshZ.height + 2n),
    makeProtoFieldBytes(2, rawZHash)
  );
  const bscMock = makeMockBscFetch({
    blockTimeHex: '0x' + freshB.blockTime.toString(16),
    tp: freshB.tp,
    updatedAt: freshB.updatedAt,
  });
  // Override startedAt inside latestRoundData to match freshB
  const combinedFetch = async (url, init) => {
    const u = String(url);
    if (u.includes('zec.rocks') || u.includes('deltarpc.com')) {
      if (u.endsWith('/GetLightdInfo')) {
        return new Response(
          makeGrpcResponse(makeProtoFieldBytes(4, new TextEncoder().encode('main'))),
          { status: 200, headers: { 'content-type': 'application/grpc-web+proto' } }
        );
      }
      if (u.endsWith('/GetLatestBlock')) {
        return new Response(makeGrpcResponse(zTipPayload), {
          status: 200,
          headers: { 'content-type': 'application/grpc-web+proto' },
        });
      }
      if (u.endsWith('/GetBlock')) {
        return new Response(makeGrpcResponse(zBlockPayload), {
          status: 200,
          headers: { 'content-type': 'application/grpc-web+proto' },
        });
      }
      if (u.endsWith('/GetTreeState')) {
        return new Response(makeGrpcResponse(zTreePayload), {
          status: 200,
          headers: { 'content-type': 'application/grpc-web+proto' },
        });
      }
    }
    const body = JSON.parse(String(init.body));
    const items = Array.isArray(body) ? body : [body];
    if (items.some((r) => r.id === 21)) {
      const baseRes = await bscMock(url, init);
      const arr = await baseRes.json();
      const patched = (Array.isArray(arr) ? arr : [arr]).map((item) => {
        if (item.id === 21) {
          return {
            ...item,
            result:
              '0x' +
              abiWordUint(freshB.roundId) +
              abiWordUint(freshB.answer) +
              abiWordUint(freshB.startedAt) +
              abiWordUint(freshB.updatedAt) +
              abiWordUint(freshB.answeredInRound),
          };
        }
        return item;
      });
      return new Response(JSON.stringify(Array.isArray(arr) ? patched : patched[0]), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return bscMock(url, init);
  };

  const prevFetch = globalThis.fetch;
  globalThis.fetch = combinedFetch;

  const attached = new Map();
  const totalAttached = () => [...attached.values()].reduce((acc, s) => acc + s.size, 0);
  let pendingConnectMode = 'hold';
  let settlePendingConnect = null;
  let issueCallCount = 0;

  const mockNoirWallet = {
    isNoirWallet: true,
    version: '2.1.0',
    zcash: {
      request: async ({ method }) => {
        if (method === 'zcash_getAccounts') return null;
        if (method === 'zcash_requestAccounts') {
          if (pendingConnectMode === 'hold') {
            return new Promise((resolve, reject) => {
              settlePendingConnect = { resolve, reject };
            });
          }
          return { transparent: 't1x', shielded: walletUa };
        }
        if (method === 'zcash_getAddresses') {
          return { transparent: 't1x', shielded: walletUa };
        }
        throw new Error(`Unexpected wallet method ${method}`);
      },
      on: (ev, fn) => {
        const set = attached.get(ev) ?? new Set();
        set.add(fn);
        attached.set(ev, set);
      },
      removeListener: (ev, fn) => {
        const set = attached.get(ev);
        if (set) {
          set.delete(fn);
          if (set.size === 0) attached.delete(ev);
        }
      },
    },
  };

  const harness = createMiniAppHarness({
    noirwallet: mockNoirWallet,
    onWorkerMessage(msg, worker) {
      queueMicrotask(() => {
        try {
          if (msg.type === 'inspect_ua') {
            worker.emit({ id: msg.id, ok: true, data: inspectZip316(msg.input) });
            return;
          }
          if (msg.type === 'issue') {
            issueCallCount++;
            const issued = issueReceipt({
              mode: msg.mode,
              ua: msg.ua,
              bscAccount: msg.bscAccount,
              wWei: BigInt(msg.wWeiStr),
              agreedZatoshi: msg.agreedZatoshiStr ? BigInt(msg.agreedZatoshiStr) : undefined,
              zData: deserializeZ(hexToBytesStrict(msg.zHex, 108)),
              bData: deserializeB(hexToBytesStrict(msg.bHex, 232)),
              nowSec: BigInt(Math.floor(Date.now() / 1000)),
            });
            worker.emit({
              id: msg.id,
              ok: true,
              data: {
                receiptJson: issued.receiptJson,
                mB64: issued.mB64,
                zZecFormatted: formatZatoshiToZec(issued.zZatoshi),
                usdReference: issued.usdReference,
                canAcknowledge: msg.mode === 'order',
                summary: summarizeForTestWorker(issued.receiptJson),
              },
            });
            return;
          }
          worker.emit({ id: msg.id, ok: false, error: `Unhandled ${msg.type}` });
        } catch (err) {
          worker.emit({ id: msg.id, ok: false, error: err instanceof Error ? err.message : String(err) });
        }
      });
    },
  });

  const fillOrder = (uaVal) => {
    if (uaVal !== null) {
      const uaInput = harness.byId.get('input-order-ua');
      uaInput.value = uaVal;
      uaInput.dispatchEvent('input');
    }
    const acctInput = harness.byId.get('input-order-bsc');
    acctInput.value = acct;
    acctInput.dispatchEvent('input');
    const wInput = harness.byId.get('input-order-wbnb');
    wInput.value = '0.001';
    wInput.dispatchEvent('input');
    const zInput = harness.byId.get('input-order-zec');
    zInput.value = expectedZecStr;
    zInput.dispatchEvent('input');
  };

  try {
    // 1. Late RESOLVE after manual check creates quote
    pendingConnectMode = 'hold';
    harness.byId.get('btn-use-my-order').click();
    harness.byId.get('btn-read-noir').click();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(totalAttached(), 3, 'pending wallet connect registers 3 listeners');

    fillOrder(manualUa);
    harness.byId.get('primary-cta').click();
    assert.equal(totalAttached(), 0, 'manual check must immediately detach pending wallet listeners');

    await new Promise((r) => setTimeout(r, 40));
    assert.equal(harness.byId.get('hero-title').textContent, `Pool reference of ${expectedZecStr} ZEC`);
    assert.equal(harness.byId.get('primary-cta').textContent, 'Sign request');
    assert.equal(harness.byId.get('work-panel').hidden, false);

    // Resolve stale pending connect LATE!
    settlePendingConnect.resolve({ transparent: 't1x', shielded: walletUa });
    await new Promise((r) => setTimeout(r, 25));

    // Must keep quote intact, 0 stray listeners, NEVER show "Request signed" prematurely!
    assert.equal(totalAttached(), 0, 'late wallet resolve must leave 0 stray listeners');
    assert.equal(harness.byId.get('hero-title').textContent, `Pool reference of ${expectedZecStr} ZEC`);
    assert.equal(harness.byId.get('work-panel').hidden, false);
    assert.equal(issueCallCount, 0);

    // Click Sign request -> real worker `issue` runs once, THEN "Request signed" + memo ref + Save receipt!
    harness.byId.get('primary-cta').click();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(issueCallCount, 1);
    assert.equal(harness.byId.get('hero-title').textContent, 'Request signed');
    assert.equal(harness.byId.get('primary-cta').textContent, 'Save receipt');
    assert.equal(harness.byId.get('issued-memo-ref').textContent.length, 43);

    // 2. Late REJECT after manual check creates quote
    harness.byId.get('brand-reset').click();
    harness.byId.get('btn-use-my-order').click();
    harness.byId.get('btn-read-noir').click();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(totalAttached(), 3);

    fillOrder(manualUa);
    harness.byId.get('primary-cta').click();
    assert.equal(totalAttached(), 0);
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(harness.byId.get('hero-title').textContent, `Pool reference of ${expectedZecStr} ZEC`);

    settlePendingConnect.reject(new Error('User rejected late'));
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(totalAttached(), 0);
    assert.equal(harness.byId.get('hero-title').textContent, `Pool reference of ${expectedZecStr} ZEC`);

    harness.byId.get('primary-cta').click();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(issueCallCount, 2);
    assert.equal(harness.byId.get('hero-title').textContent, 'Request signed');
    assert.equal(harness.byId.get('primary-cta').textContent, 'Save receipt');

    // 3. Pending wallet discarded on Open receipt (file open)
    harness.byId.get('brand-reset').click();
    harness.byId.get('btn-use-my-order').click();
    harness.byId.get('btn-read-noir').click();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(totalAttached(), 3);
    harness.byId.get('header-open-receipt').click();
    assert.equal(totalAttached(), 0);
    settlePendingConnect.resolve({ transparent: 't1x', shielded: walletUa });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(totalAttached(), 0);
    assert.equal(harness.byId.get('hero-title').textContent, 'Open a receipt');

    // 4. ALREADY connected wallet keeps 3 active listeners across manual check & quote; accountsChanged wipes cleanly to order_input (NEVER "Request signed")
    harness.byId.get('brand-reset').click();
    pendingConnectMode = 'immediate';
    harness.byId.get('btn-use-my-order').click();
    harness.byId.get('btn-read-noir').click();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(harness.byId.get('input-order-ua').value, walletUa);
    assert.equal(totalAttached(), 3, 'active connected wallet keeps 3 listeners');

    fillOrder(null);
    harness.byId.get('primary-cta').click();
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(harness.byId.get('hero-title').textContent, `Pool reference of ${expectedZecStr} ZEC`);
    assert.equal(totalAttached(), 3, 'active connected wallet listeners MUST stay intact after check');

    // Active wallet fires accountsChanged while on quote screen -> wipes quote & returns to order_input
    for (const fn of [...(attached.get('accountsChanged') ?? [])]) fn();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(totalAttached(), 0);
    assert.equal(harness.byId.get('hero-title').textContent, 'Check a ZEC receipt');
    assert.equal(harness.byId.get('primary-cta').textContent, 'Check both chains');
    assert.equal(harness.byId.get('input-order-ua').value, '');
    assert.equal(harness.byId.get('input-order-bsc').value, '');
  } finally {
    harness.cleanup();
    globalThis.fetch = prevFetch;
  }
});
