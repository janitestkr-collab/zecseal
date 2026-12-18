import { getNoirWallet, type NoirWalletProvider } from '@noir-wallet/sdk';
import { inspectZip316, type Zip316InspectResult } from '../core/zip316.js';

export interface NoirReadOnlyResult {
  ok: boolean;
  address?: string;
  inspection?: Zip316InspectResult;
  message?: string;
  code?: 'UNAVAILABLE' | 'REJECTED' | 'BLOCKED_TRANSPARENT' | 'UNSUPPORTED_ADDRESS';
}

export interface NoirReadOnlyHooks {
  onInvalidate?: () => void;
  getWallet?: () => NoirWalletProvider | null;
}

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

  try {
    // Subscribe to account/network/disconnect changes so private form state wipes immediately
    if (hooks?.onInvalidate && typeof wallet.zcash.on === 'function') {
      const invalidate = () => hooks.onInvalidate?.();
      wallet.zcash.on('accountsChanged', invalidate);
      wallet.zcash.on('disconnect', invalidate);
      wallet.zcash.on('networkChanged', invalidate);
    }

    const existing = await wallet.zcash.getAccounts();
    if (!existing) {
      await wallet.zcash.connect();
    }

    const addrObj = await wallet.zcash.getAddresses();
    const shieldedRaw = typeof addrObj?.shielded === 'string' ? addrObj.shielded.trim() : '';
    // Explicitly ignore transparent and any extra fields
    if (!shieldedRaw) {
      return {
        ok: false,
        code: 'UNSUPPORTED_ADDRESS',
        message: 'Unsupported address or network.',
      };
    }

    const inspection = inspectZip316(shieldedRaw);
    if (!inspection.ok) {
      return {
        ok: false,
        code: 'UNSUPPORTED_ADDRESS',
        inspection,
        message: 'Unsupported address or network.',
      };
    }
    if (inspection.blockReason === 'TRANSPARENT_RECEIVER') {
      return {
        ok: false,
        code: 'BLOCKED_TRANSPARENT',
        inspection,
        message: 'A transparent receiver is present',
      };
    }
    if (!inspection.canIssueMainnetUa) {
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
    };
  } catch {
    hooks?.onInvalidate?.();
    return {
      ok: false,
      code: 'REJECTED',
      message: 'Wallet unavailable. Enter a shielded address manually.',
    };
  }
}
