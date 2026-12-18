import { bytesToHex, encodeBase64UrlUnpadded, hexToBytesStrict, wipeBytes } from '../core/bytes.js';
import { deserializeB, deserializeZ } from '../core/crypto.js';
import {
  parseReceiptJsonStrict,
  serializeReceiptJson,
  tamperReceiptKLastByteLsb,
  verifyReceiptLocal,
} from '../core/receipt.js';
import {
  comparePrivateOrderDetails,
  compareSavedReference,
  isRequestExpired,
  issueReceipt,
  signMerchantAcknowledgment,
} from '../core/verify.js';
import { inspectZip316 } from '../core/zip316.js';
import { formatZatoshiToZec, formatZip321SinglePaymentUri, parseZip321Uri } from '../core/zip321.js';

export type WorkerRequest =
  | { id: number; type: 'inspect_ua'; input: string }
  | {
      id: number;
      type: 'issue';
      mode: 'sample' | 'order';
      ua: string;
      bscAccount: string;
      wWeiStr: string;
      agreedZatoshiStr?: string;
      zHex: string;
      bHex: string;
    }
  | { id: number; type: 'get_order_uri'; nowSec: number }
  | { id: number; type: 'verify_local'; receiptJson?: string; receiptBytes?: Uint8Array }
  | { id: number; type: 'compare_reference'; receiptJson: string; savedReference: string }
  | {
      id: number;
      type: 'compare_private';
      receiptJson: string;
      originalUri: string;
      bscAccount: string;
      wWeiStr: string;
      savedReference?: string;
    }
  | { id: number; type: 'check_sample_details'; receiptJson: string; mutateAmountByOneZat: boolean }
  | { id: number; type: 'tamper_one_byte'; receiptJson: string }
  | {
      id: number;
      type: 'sign_ack';
      requestReceiptJson: string;
      walletAmountZec: string;
      walletMemoText: string;
      explicitConsent: boolean;
    }
  | { id: number; type: 'wipe' };

interface HeldOrderState {
  mode: 'sample' | 'order';
  ephemeralSecretKey: Uint8Array | null;
  paymentUri: string;
  bscAccount: string;
  wWei: bigint;
  zZatoshi: bigint;
  memoText: string;
  expiresAtSec: bigint;
}

let heldState: HeldOrderState | null = null;

function wipeHeldState(): void {
  if (heldState) {
    wipeBytes(heldState.ephemeralSecretKey);
    heldState.ephemeralSecretKey = null;
    heldState.paymentUri = '';
    heldState.bscAccount = '';
    heldState.memoText = '';
    heldState = null;
  }
}

function summarizeParsed(receiptInput: string | Uint8Array) {
  const res = verifyReceiptLocal(receiptInput);
  if (!res.ok || !res.parsed) {
    return {
      ok: false as const,
      errorCode: res.errorCode ?? 'FORMAT_ERROR',
      errorMessage: res.errorMessage ?? 'Invalid receipt',
    };
  }
  const p = res.parsed;
  const mB64 = encodeBase64UrlUnpadded(p.mBytes);
  return {
    ok: true as const,
    mode: p.receipt.mode,
    kind: p.receipt.kind,
    zHex: p.receipt.z,
    bHex: p.receipt.b,
    kHex: p.receipt.k,
    pkHex: p.receipt.pk,
    mB64,
    mFirstByte: p.mBytes[0]!,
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

self.addEventListener('message', (event: MessageEvent<WorkerRequest>) => {
  const req = event.data;
  try {
    switch (req.type) {
      case 'inspect_ua': {
        const result = inspectZip316(req.input);
        self.postMessage({ id: req.id, ok: true, data: result });
        return;
      }

      case 'issue': {
        wipeHeldState();
        const zData = deserializeZ(hexToBytesStrict(req.zHex, 108));
        const bData = deserializeB(hexToBytesStrict(req.bHex, 232));
        const wWei = BigInt(req.wWeiStr);
        const agreedZatoshi = req.agreedZatoshiStr ? BigInt(req.agreedZatoshiStr) : undefined;

        const issued = issueReceipt({
          mode: req.mode,
          ua: req.ua,
          bscAccount: req.bscAccount,
          wWei,
          agreedZatoshi,
          zData,
          bData,
          nowSec: BigInt(Math.floor(Date.now() / 1000)),
        });

        heldState = {
          mode: req.mode,
          ephemeralSecretKey: issued.ephemeralSecretKey,
          paymentUri: issued.paymentUri,
          bscAccount: req.bscAccount,
          wWei,
          zZatoshi: issued.zZatoshi,
          memoText: issued.memoText,
          expiresAtSec: issued.expiresAtSec,
        };

        const summary = summarizeParsed(issued.receiptJson);
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            receiptJson: issued.receiptJson,
            mB64: issued.mB64,
            zZatoshiStr: issued.zZatoshi.toString(),
            zZecFormatted: formatZatoshiToZec(issued.zZatoshi),
            usdReference: issued.usdReference,
            expiresAtSecStr: issued.expiresAtSec.toString(),
            canAcknowledge: req.mode === 'order' && issued.ephemeralSecretKey !== null,
            summary,
          },
        });
        return;
      }

      case 'get_order_uri': {
        if (!heldState || heldState.mode !== 'order') {
          self.postMessage({ id: req.id, ok: false, error: 'Private request URI is not available.' });
          return;
        }
        const bBlockTime = heldState.expiresAtSec - 600n;
        if (isRequestExpired(bBlockTime, BigInt(req.nowSec))) {
          self.postMessage({ id: req.id, ok: false, error: 'Request expired. Create a new request.' });
          return;
        }
        self.postMessage({
          id: req.id,
          ok: true,
          data: { paymentUri: heldState.paymentUri, memoText: heldState.memoText },
        });
        return;
      }

      case 'verify_local': {
        const input = req.receiptBytes !== undefined ? req.receiptBytes : (req.receiptJson ?? '');
        const summary = summarizeParsed(input);
        self.postMessage({ id: req.id, ok: true, data: summary });
        return;
      }

      case 'compare_reference': {
        const local = verifyReceiptLocal(req.receiptJson);
        if (!local.ok || !local.parsed) {
          self.postMessage({
            id: req.id,
            ok: true,
            data: { status: 'invalid_receipt', errorMessage: local.errorMessage },
          });
          return;
        }
        const cmp = compareSavedReference(local.parsed, req.savedReference);
        self.postMessage({ id: req.id, ok: true, data: cmp });
        return;
      }

      case 'compare_private': {
        const local = verifyReceiptLocal(req.receiptJson);
        if (!local.ok || !local.parsed) {
          self.postMessage({
            id: req.id,
            ok: true,
            data: { ok: false, reason: local.errorMessage ?? 'Invalid receipt' },
          });
          return;
        }
        const wWei = BigInt(req.wWeiStr);
        const cmp = comparePrivateOrderDetails(
          local.parsed,
          req.originalUri,
          req.bscAccount,
          wWei,
          req.savedReference
        );
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            ok: cmp.ok,
            failureKind: cmp.failureKind,
            reason: cmp.reason,
            zZatoshiStr: cmp.zZatoshi?.toString(),
            usdReference: cmp.usdReference,
          },
        });
        return;
      }

      case 'check_sample_details': {
        if (!heldState || heldState.mode !== 'sample') {
          self.postMessage({ id: req.id, ok: false, error: 'Sample details unavailable.' });
          return;
        }
        const local = verifyReceiptLocal(req.receiptJson);
        if (!local.ok || !local.parsed) {
          self.postMessage({ id: req.id, ok: true, data: { ok: false, reason: 'Invalid receipt' } });
          return;
        }
        let uriToCheck = heldState.paymentUri;
        if (req.mutateAmountByOneZat) {
          const parsedUri = parseZip321Uri(heldState.paymentUri);
          if (!parsedUri.ok) {
            self.postMessage({ id: req.id, ok: true, data: { ok: false, reason: parsedUri.message } });
            return;
          }
          // Mutate amount on a copy only by +1 zatoshi; original heldState remains untouched
          uriToCheck = formatZip321SinglePaymentUri(
            parsedUri.address,
            parsedUri.zatoshi + 1n,
            parsedUri.memoParam
          );
        }
        const cmp = comparePrivateOrderDetails(
          local.parsed,
          uriToCheck,
          heldState.bscAccount,
          heldState.wWei
        );
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            ok: cmp.ok,
            reason: cmp.reason,
            mutated: req.mutateAmountByOneZat,
          },
        });
        return;
      }

      case 'tamper_one_byte': {
        const parsed = parseReceiptJsonStrict(req.receiptJson);
        const tampered = tamperReceiptKLastByteLsb(parsed.receipt);
        const tamperedJson = serializeReceiptJson(tampered);
        const verify = verifyReceiptLocal(tamperedJson);
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            tamperedJson,
            verifyOk: verify.ok,
            errorCode: verify.errorCode,
            errorMessage: verify.errorMessage,
          },
        });
        return;
      }

      case 'sign_ack': {
        if (!heldState || heldState.mode !== 'order' || !heldState.ephemeralSecretKey) {
          self.postMessage({ id: req.id, ok: false, error: 'Signing key unavailable.' });
          return;
        }
        const signed = signMerchantAcknowledgment({
          requestReceiptJson: req.requestReceiptJson,
          ephemeralSecretKey: heldState.ephemeralSecretKey,
          expectedZatoshi: heldState.zZatoshi,
          expectedMemoText: heldState.memoText,
          walletAmountZec: req.walletAmountZec,
          walletMemoText: req.walletMemoText,
          explicitConsent: req.explicitConsent,
        });
        // Key was wiped inside signMerchantAcknowledgment; clear reference immediately
        heldState.ephemeralSecretKey = null;
        const summary = summarizeParsed(signed.receiptJson);
        self.postMessage({
          id: req.id,
          ok: true,
          data: {
            receiptJson: signed.receiptJson,
            summary,
          },
        });
        return;
      }

      case 'wipe': {
        wipeHeldState();
        self.postMessage({ id: req.id, ok: true, data: { wiped: true } });
        return;
      }
    }
  } catch (err) {
    self.postMessage({
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : 'Worker operation failed',
    });
  }
});
