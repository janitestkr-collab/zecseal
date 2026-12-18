import type { SealVisualState } from './guilloche.js';

export type AppScreenId =
  | 'initial'
  | 'sample_input'
  | 'order_input'
  | 'receiver_blocked'
  | 'checking'
  | 'order_confirm_quote'
  | 'sample_issued'
  | 'order_issued'
  | 'open_file'
  | 'local_valid'
  | 'reference_missing'
  | 'recheck_consent'
  | 'request_matches'
  | 'details_match'
  | 'different_order'
  | 'details_differ'
  | 'tamper_failed'
  | 'invalid_receipt'
  | 'public_disagree'
  | 'single_source'
  | 'historical_unavailable'
  | 'issuance_unavailable'
  | 'price_unavailable'
  | 'ack_signed'
  | 'ack_matches';

export interface ScreenCopy {
  title: string;
  description: string;
  primaryCta: string;
  sealState: SealVisualState;
  isFailure?: boolean;
}

/**
 * Verbatim English UI copy from stage2-design-spec.md §3.2.
 */
export const SCREEN_COPY: Record<AppScreenId, ScreenCopy> = {
  initial: {
    title: 'Check a ZEC receipt',
    description: 'Match a shielded payment request to a BNB Chain order.',
    primaryCta: 'Create a sample receipt',
    sealState: 'idle',
  },
  sample_input: {
    title: 'Sample order',
    description: '0.001 WBNB using a public Zcash example address. No funds move.',
    primaryCta: 'Check both chains',
    sealState: 'idle',
  },
  order_input: {
    title: 'Check a ZEC receipt',
    description: 'Match a shielded payment request to a BNB Chain order.',
    primaryCta: 'Check both chains',
    sealState: 'idle',
  },
  receiver_blocked: {
    title: 'A transparent receiver is present',
    description: 'Ask for a new shielded address. No receipt was issued.',
    primaryCta: 'Use a shielded example',
    sealState: 'fail',
    isFailure: true,
  },
  checking: {
    title: 'Checking both chains',
    description: 'Reading public blocks from Zcash and BNB Chain.',
    primaryCta: 'Cancel',
    sealState: 'partial',
  },
  order_confirm_quote: {
    title: 'Request signed',
    description: 'Wrapped and native ZEC can differ in value. Check the amount independently.',
    primaryCta: 'Sign request',
    sealState: 'partial',
  },
  sample_issued: {
    title: 'Sample receipt ready',
    description: 'Keep the memo reference separately. This example cannot accept payments.',
    primaryCta: 'Save receipt',
    sealState: 'match',
  },
  order_issued: {
    title: 'Request signed',
    description: 'Give the private request to the payer. Keep this tab open to acknowledge receipt.',
    primaryCta: 'Save receipt',
    sealState: 'match',
  },
  open_file: {
    title: 'Open a receipt',
    description: 'Choose a ZecSeal JSON file. The signature check runs on this device.',
    primaryCta: 'Choose file',
    sealState: 'idle',
  },
  local_valid: {
    title: 'Signature valid',
    description: 'Compare the reference you saved before receiving this file.',
    primaryCta: 'Compare reference',
    sealState: 'partial',
  },
  reference_missing: {
    title: 'Original reference missing',
    description: 'The signature cannot identify your order by itself.',
    primaryCta: 'Add reference',
    sealState: 'partial',
  },
  recheck_consent: {
    title: 'Recheck public records',
    description:
      'Read Zcash block {height} and BNB Chain block {number}. Providers can see your IP and these heights.',
    primaryCta: 'Recheck both chains',
    sealState: 'partial',
  },
  request_matches: {
    title: 'Request matches',
    description: 'The signature, memo reference and public records agree. Payment remains unconfirmed.',
    primaryCta: 'Change one byte',
    sealState: 'match',
  },
  details_match: {
    title: 'Order details match',
    description: 'The amount, account and shielded address match your private request.',
    primaryCta: 'Change one byte',
    sealState: 'match',
  },
  different_order: {
    title: 'Different order',
    description: 'The signature is valid. Your saved reference differs.',
    primaryCta: 'Check another reference',
    sealState: 'fail',
    isFailure: true,
  },
  details_differ: {
    title: 'Order details differ',
    description: 'Check the original address, amount and BNB Chain account.',
    primaryCta: 'Review order',
    sealState: 'fail',
    isFailure: true,
  },
  tamper_failed: {
    title: 'Signature failed',
    description: 'One byte changed. Do not accept this copy.',
    primaryCta: 'Restore original',
    sealState: 'fail',
    isFailure: true,
  },
  invalid_receipt: {
    title: 'Invalid receipt',
    description: 'The signature or file format failed validation.',
    primaryCta: 'Choose another file',
    sealState: 'fail',
    isFailure: true,
  },
  public_disagree: {
    title: 'Public records disagree',
    description: 'The block or contract data differs. Verification stopped.',
    primaryCta: 'Retry',
    sealState: 'fail',
    isFailure: true,
  },
  single_source: {
    title: 'One source responded',
    description: 'A second source could not confirm the public records.',
    primaryCta: 'Retry',
    sealState: 'partial',
  },
  historical_unavailable: {
    title: 'Historical data unavailable',
    description: 'The signature passed. The public records remain unchecked.',
    primaryCta: 'Retry',
    sealState: 'partial',
  },
  issuance_unavailable: {
    title: 'Public records unavailable',
    description: 'Could not reach both chains. No receipt was issued.',
    primaryCta: 'Retry',
    sealState: 'fail',
    isFailure: true,
  },
  price_unavailable: {
    title: 'Reference unavailable',
    description: 'The pool is too shallow or the data is stale. No request was issued.',
    primaryCta: 'Refresh data',
    sealState: 'fail',
    isFailure: true,
  },
  ack_signed: {
    title: 'Merchant acknowledgment signed',
    description: 'The order key signed a receipt statement. Settlement is unverified.',
    primaryCta: 'Save acknowledgment',
    sealState: 'match',
  },
  ack_matches: {
    title: 'Acknowledgment matches',
    description: 'The same key signed both statements. Settlement is unverified.',
    primaryCta: 'Inspect evidence',
    sealState: 'match',
  },
};

export const UI_LABELS = {
  brand: 'ZecSeal',
  openReceipt: 'Open receipt',
  howItWorks: 'How it works',
  privacy: 'Privacy',
  useMyOrder: 'Use my order',
  tryMixedAddress: 'Try a mixed address',
  checkSampleDetails: 'Check sample details',
  changeSampleAmount: 'Change sample amount',
  replaceAddress: 'Replace address',
  publicServerNote: 'Public servers can see your IP and the block heights.',
  orderDetailsUnchecked: 'Order details unchecked',
  orderDetailsChecked: 'Order details checked',
  shieldedZcashAddress: 'Shielded Zcash address',
  bnbChainAccount: 'BNB Chain account',
  orderInWbnb: 'Order in WBNB',
  agreedAmountInZec: 'Agreed amount in ZEC',
  readFromNoirWallet: 'Read from Noir Wallet',
  checkBothChains: 'Check both chains',
  poolReferenceTpl: 'Pool reference of {zec} ZEC',
  wrappedNativeWarning:
    'Wrapped and native ZEC can differ in value. Check the amount independently.',
  closingTabWarning: 'Closing this tab discards the signing key.',
  signRequest: 'Sign request',
  memoReference: 'Memo reference',
  keepThisReference: 'Keep this reference',
  showPrivateRequest: 'Show private request',
  uriPrivacyWarning:
    'This URI reveals the address and amount. Share it privately with the payer.',
  hideRequest: 'Hide request',
  originalMemoReference: 'Original memo reference',
  checkPrivateDetails: 'Check private details',
  originalPaymentUri: 'Original payment URI',
  compareOrder: 'Compare order',
  inspectEvidence: 'Inspect evidence',
  reset: 'Reset',
  acknowledgeReceipt: 'Acknowledge receipt',
  receivedAmountInZec: 'Received amount in ZEC',
  memoFromWallet: 'Memo from your wallet',
  ackConsent: 'I checked the receiving account and confirmed this entry in my wallet.',
  signAcknowledgment: 'Sign acknowledgment',
  inspectViewingKeyOffline: 'Inspect a viewing key offline',
  viewingKeyWarning: 'A viewing key can reveal account activity. Use a public test vector here.',
  transparentViewingDataPresent: 'Transparent viewing data present',
  clearInspection: 'Clear inspection',
  errUnsupportedAddress: 'Unsupported address or network.',
  errAmountDiffers: 'The agreed amount differs from the pool reference.',
  errWalletUnavailable: 'Wallet unavailable. Enter a shielded address manually.',
  errRequestExpired: 'Request expired. Create a new request.',
  errWalletEntryDiffers: 'The wallet entry differs from this order.',
  errSigningKeyUnavailable: 'Signing key unavailable.',
  evZcashBlock: 'Zcash block',
  evSaplingOrchard: 'Sapling and Orchard fingerprints',
  evBscBlock: 'BNB Chain block',
  evReserves: 'ZEC and WBNB reserves',
  evBnbUsd: 'BNB/USD update',
  evOrderSig: 'Order signature',
  scopeReceipt: 'A receipt verifies a signed statement. Confirm payment in your own wallet.',
  scopePrivacy:
    'The file reveals public block information and a one-time public key. Copies can be linked.',
} as const;
