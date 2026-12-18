import { getNoirWallet, type NoirWalletProvider } from '@noir-wallet/sdk';
import { inspectZip316, type Zip316InspectResult } from '../core/zip316.js';

export interface NoirReadOnlyResult {
  ok: boolean;
  address?: string;
  inspection?: Zip316InspectResult;
  message?: string;
  code?: 'UNAVAILABLE' | 'REJECTED' | 'BLOCKED_TRANSPARENT' | 'UNSUPPORTED_ADDRESS';
  unsubscribe?: () => void;
}

export interface NoirReadOnlyHooks {
  onInvalidate?: () => void;
  onSubscribe?: (unsubscribe: () => void) => void;
  getWallet?: () => NoirWalletProvider | null;
  isStale?: () => boolean;
}

const WALLET_INVALIDATE_EVENTS = ['accountsChanged', 'disconnect', 'networkChanged'] as const;

/**
 * Optional read-only shielded address import via @noir-wallet/sdk's getNoirWallet().
 * Strictly NEVER calls:
 * - signMessage / exportViewingKey / sendTransaction / shieldFunds / switchNetwork
 * - multichain / CAIP-25 createSession / CAIP-27 invokeMethod
 * Discards transparent addresses and other accounts immediately.
 */
export async function readShieldedAddressFromNoirWallet(
  hooks?: NoirReadOnlyHooks
): Promise<NoirReadOnlyResult> {
  const wallet = (hooks?.getWallet ?? getNoirWallet)();
  if (!wallet || !wallet.isNoirWallet || !wallet.zcash) {
    return {
      ok: false,
      code: 'UNAVAILABLE',
      message: 'Wallet unavailable. Enter a shielded address manually.',
    };
  }

  let unsubscribed = false;
  let invalidated = false;
  let attachedHandler: (() => void) | null = null;

  const unsubscribe = (): void => {
    if (unsubscribed) return;
    unsubscribed = true;
    if (!attachedHandler) return;
    const zcashAny = wallet.zcash as unknown as {
      removeListener?: (event: string, handler: (...args: unknown[]) => void) => void;
      off?: (event: string, handler: (...args: unknown[]) => void) => void;
    };
    for (const ev of WALLET_INVALIDATE_EVENTS) {
      try {
        if (typeof zcashAny.removeListener === 'function') {
          zcashAny.removeListener(ev, attachedHandler);
        } else if (typeof zcashAny.off === 'function') {
          zcashAny.off(ev, attachedHandler);
        }
      } catch {
        // ignore listener cleanup errors from external extensions
      }
    }
    attachedHandler = null;
  };

  const invalidate = (): void => {
    if (invalidated) return;
    invalidated = true;
    unsubscribe();
    if (hooks?.isStale?.()) return;
    hooks?.onInvalidate?.();
  };

  const isStaleNow = (): boolean => invalidated || Boolean(hooks?.isStale?.());

  try {
    if (isStaleNow()) {
      return {
        ok: false,
        code: 'REJECTED',
        message: 'Wallet unavailable. Enter a shielded address manually.',
      };
    }

    // Subscribe to account/network/disconnect changes so private form & worker state wipe immediately,
    // and register the unsubscribe handle IMMEDIATELY so reset/supersede detaches listeners even while connect() is pending.
    if (hooks?.onInvalidate && typeof wallet.zcash.on === 'function') {
      attachedHandler = invalidate;
      for (const ev of WALLET_INVALIDATE_EVENTS) {
        wallet.zcash.on(ev, invalidate);
      }
      hooks.onSubscribe?.(unsubscribe);
    }

    const existing = await wallet.zcash.getAccounts();
    if (isStaleNow()) {
      unsubscribe();
      return {
        ok: false,
        code: 'REJECTED',
        message: 'Wallet unavailable. Enter a shielded address manually.',
      };
    }

    if (!existing) {
      await wallet.zcash.connect();
      if (isStaleNow()) {
        unsubscribe();
        return {
          ok: false,
          code: 'REJECTED',
          message: 'Wallet unavailable. Enter a shielded address manually.',
        };
      }
    }

    const addrObj = await wallet.zcash.getAddresses();
    if (isStaleNow()) {
      unsubscribe();
      return {
        ok: false,
        code: 'REJECTED',
        message: 'Wallet unavailable. Enter a shielded address manually.',
      };
    }

    // Pass raw shielded address directly without trimming so leading/trailing whitespace is strictly rejected
    const shieldedRaw = typeof addrObj?.shielded === 'string' ? addrObj.shielded : '';
    // Explicitly ignore transparent and any extra fields
    if (!shieldedRaw) {
      unsubscribe();
      return {
        ok: false,
        code: 'UNSUPPORTED_ADDRESS',
        message: 'Unsupported address or network.',
      };
    }

    const inspection = inspectZip316(shieldedRaw);
    if (!inspection.ok) {
      unsubscribe();
      return {
        ok: false,
        code: 'UNSUPPORTED_ADDRESS',
        inspection,
        message: 'Unsupported address or network.',
      };
    }
    if (inspection.blockReason === 'TRANSPARENT_RECEIVER') {
      unsubscribe();
      return {
        ok: false,
        code: 'BLOCKED_TRANSPARENT',
        inspection,
        message: 'A transparent receiver is present',
      };
    }
    if (!inspection.canIssueMainnetUa) {
      unsubscribe();
      return {
        ok: false,
        code: 'UNSUPPORTED_ADDRESS',
        inspection,
        message: 'Unsupported address or network.',
      };
    }

    return {
      ok: true,
      address: inspection.normalized,
      inspection,
      unsubscribe,
    };
  } catch {
    if (isStaleNow()) {
      unsubscribe();
    } else if (!invalidated) {
      invalidate();
    } else {
      unsubscribe();
    }
    return {
      ok: false,
      code: 'REJECTED',
      message: 'Wallet unavailable. Enter a shielded address manually.',
    };
  }
}
