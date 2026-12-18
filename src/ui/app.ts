import {
  BSC_ALLOWED_ORIGINS,
  BSC_ISSUANCE_ORIGINS,
  BSC_RECHECK_ORIGINS,
  computeBscQuote,
  fetchBscForIssuance,
  formatTokenUnitsExact,
  parseWbnbToWei,
  verifyBscHistorical,
  type BscAllowedOrigin,
} from '../core/bsc-rpc.js';
import { bytesToHex, hexToBytesStrict } from '../core/bytes.js';
import { deserializeB, deserializeZ, parseBscAccountToBytes, type BPublicData, type ZPublicData } from '../core/crypto.js';
import {
  PUBLIC_MIXED_UA,
  PUBLIC_ORCHARD_UA,
  PUBLIC_SAMPLE_BSC_ACCOUNT,
  PUBLIC_SAMPLE_WBNB_WEI,
} from '../core/vectors.js';
import { checkIssuanceFreshness } from '../core/verify.js';
import { fetchZcashForIssuance, verifyZcashHistorical } from '../core/zcash-rpc.js';
import { formatZatoshiToZec, parseZecAmountToZatoshi } from '../core/zip321.js';
import { readShieldedAddressFromNoirWallet } from '../wallet/noir.js';
import { SCREEN_COPY, UI_LABELS, type AppScreenId } from './copy.js';
import { lobesFromDigestByte, mountGuilloche } from './guilloche.js';

interface VerifiedSummary {
  ok: true;
  mode: 'sample' | 'order';
  kind: 'request' | 'ack';
  zHex: string;
  bHex: string;
  kHex: string;
  pkHex: string;
  mB64: string;
  mFirstByte: number;
  zHeight: string;
  zHashHex: string;
  zTime: string;
  zSaplingDigestHex: string;
  zOrchardDigestHex: string;
  bBlockNumber: string;
  bBlockHashHex: string;
  bBlockTime: string;
  bTotalSupply: string;
  bRz: string;
  bRw: string;
  bTp: string;
  bAnswer: string;
  bUpdatedAt: string;
}

class WorkerCancelledError extends Error {
  readonly isCancelled = true;
  constructor() {
    super('Worker wiped');
    this.name = 'WorkerCancelledError';
  }
}

function isWorkerCancelledError(err: unknown): boolean {
  return err instanceof WorkerCancelledError;
}

const WORKER_WIPE_ACK_TIMEOUT_MS = 150;

class CryptoWorkerBridge {
  private worker: Worker | null = null;
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (v: unknown) => void; reject: (e: Error) => void }
  >();

  private ensureWorker(): Worker {
    if (!this.worker) {
      const w = new Worker(new URL('../worker/crypto.worker.ts', import.meta.url), {
        type: 'module',
      });
      this.worker = w;
      w.addEventListener('message', (event: MessageEvent) => {
        if (this.worker !== w) return;
        const msg = event.data as { id: number; ok: boolean; data?: unknown; error?: string };
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg.data);
        } else {
          entry.reject(new Error(msg.error ?? 'Worker error'));
        }
      });
      w.addEventListener('error', (err) => {
        if (this.worker !== w) return;
        for (const [, entry] of this.pending) {
          entry.reject(new Error(err.message || 'Worker failure'));
        }
        this.pending.clear();
      });
    }
    return this.worker;
  }

  call<T>(payload: Record<string, unknown>): Promise<T> {
    const worker = this.ensureWorker();
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      worker.postMessage({ ...payload, id });
    });
  }

  terminateAndWipe(options?: { immediate?: boolean }): void {
    const prevWorker = this.worker;
    this.worker = null;
    for (const [, entry] of this.pending) {
      entry.reject(new WorkerCancelledError());
    }
    this.pending.clear();

    if (!prevWorker) return;

    if (options?.immediate) {
      try {
        prevWorker.postMessage({ id: 0, type: 'wipe' });
      } catch {
        // ignore
      }
      prevWorker.terminate();
      return;
    }

    const wipeId = this.nextId++;
    let finalized = false;
    let timerId: ReturnType<typeof setTimeout> | null = null;

    const finish = () => {
      if (finalized) return;
      finalized = true;
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
      prevWorker.removeEventListener('message', onWipeMessage);
      prevWorker.removeEventListener('error', finish);
      prevWorker.terminate();
    };

    const onWipeMessage = (event: MessageEvent) => {
      const msg = event.data as { id?: number; ok?: boolean; data?: { wiped?: boolean } } | null;
      if (msg && msg.id === wipeId && msg.ok && msg.data?.wiped) {
        finish();
      }
    };

    prevWorker.addEventListener('message', onWipeMessage);
    prevWorker.addEventListener('error', finish);
    timerId = setTimeout(finish, WORKER_WIPE_ACK_TIMEOUT_MS);
    try {
      prevWorker.postMessage({ id: wipeId, type: 'wipe' });
    } catch {
      finish();
    }
  }
}

interface PendingOrderQuote {
  ua: string;
  bscAccount: string;
  wWei: bigint;
  agreedZatoshi: bigint;
  zData: ZPublicData;
  bData: BPublicData;
  zHex: string;
  bHex: string;
  zZecFormatted: string;
  usdReference: string;
}

interface AppState {
  screen: AppScreenId;
  flowOrigin: 'sample' | 'order' | 'verify';
  inlineError: string;
  inlineNote: string;
  disclosure: 'none' | 'evidence' | 'how' | 'privacy';
  ufvkFrameOpen: boolean;

  // Issued or loaded receipt (memory only)
  receiptJson: string | null;
  tamperedReceiptJson: string | null;
  preTamperScreen: AppScreenId | null;
  summary: VerifiedSummary | null;
  canAcknowledge: boolean;
  issuedMRef: string | null;
  issuedZZec: string | null;
  issuedUsdRef: string | null;
  revealedOrderUri: string | null;
  revealedOrderMemo: string | null;

  // Verification inputs & flags
  showReferencePanel: boolean;
  showPrivateDetailsPanel: boolean;
  showAckPanel: boolean;
  savedReferenceInput: string;
  referenceMatched: boolean;
  privateDetailsChecked: boolean;
  publicRecordsConfirmed: boolean;
  singleSourceBscOrigin: BscAllowedOrigin | null;
  fallbackBscOrigin: BscAllowedOrigin | null;
  usedFallbackOrigin: BscAllowedOrigin | null;
  checkPublicOnlyWithoutRef: boolean;

  // Live order form inputs (never persisted)
  orderUa: string;
  orderBscAccount: string;
  orderWbnb: string;
  orderAgreedZec: string;
  pendingQuote: PendingOrderQuote | null;

  // Private detail verify inputs
  verifyUri: string;
  verifyBscAccount: string;
  verifyWbnb: string;

  // Ack form inputs
  ackAmountZec: string;
  ackMemoText: string;
  ackConsent: boolean;
}

function createInitialState(): AppState {
  return {
    screen: 'initial',
    flowOrigin: 'sample',
    inlineError: '',
    inlineNote: '',
    disclosure: 'none',
    ufvkFrameOpen: false,
    receiptJson: null,
    tamperedReceiptJson: null,
    preTamperScreen: null,
    summary: null,
    canAcknowledge: false,
    issuedMRef: null,
    issuedZZec: null,
    issuedUsdRef: null,
    revealedOrderUri: null,
    revealedOrderMemo: null,
    showReferencePanel: false,
    showPrivateDetailsPanel: false,
    showAckPanel: false,
    savedReferenceInput: '',
    referenceMatched: false,
    privateDetailsChecked: false,
    publicRecordsConfirmed: false,
    singleSourceBscOrigin: null,
    fallbackBscOrigin: null,
    usedFallbackOrigin: null,
    checkPublicOnlyWithoutRef: false,
    orderUa: '',
    orderBscAccount: '',
    orderWbnb: '',
    orderAgreedZec: '',
    pendingQuote: null,
    verifyUri: '',
    verifyBscAccount: '',
    verifyWbnb: '',
    ackAmountZec: '',
    ackMemoText: '',
    ackConsent: false,
  };
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string>,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, v);
    }
  }
  if (text !== undefined) node.textContent = text;
  return node;
}

function noLeakInputAttrs(extra?: Record<string, string>): Record<string, string> {
  return {
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    spellcheck: 'false',
    translate: 'no',
    ...extra,
  };
}

export function initZecSealApp(): void {
  const workerBridge = new CryptoWorkerBridge();
  let state = createInitialState();
  let requestGeneration = 0;
  let compareGen = 0;
  let walletConnectGen = 0;
  let walletConnectInFlight = false;
  let activeAbort: AbortController | null = null;
  let detachWalletListeners: (() => void) | null = null;
  const activeObjectUrls = new Set<string>();

  const brandResetBtn = document.getElementById('brand-reset') as HTMLButtonElement;
  const headerOpenBtn = document.getElementById('header-open-receipt') as HTMLButtonElement;
  const heroTitle = document.getElementById('hero-title') as HTMLHeadingElement;
  const heroDesc = document.getElementById('hero-description') as HTMLParagraphElement;
  const detailStatusEl = document.getElementById('detail-status') as HTMLParagraphElement;
  const inlineErrorEl = document.getElementById('inline-error') as HTMLParagraphElement;
  const inlineNoteEl = document.getElementById('inline-note') as HTMLParagraphElement;
  const workPanelEl = document.getElementById('work-panel') as HTMLElement;
  const primaryCtaBtn = document.getElementById('primary-cta') as HTMLButtonElement;
  const secondaryLinksEl = document.getElementById('secondary-links') as HTMLDivElement;
  const sealFrameEl = document.getElementById('seal-frame') as HTMLDivElement;
  const disclosureEl = document.getElementById('disclosure-area') as HTMLElement;
  const fileInput = document.getElementById('hidden-file-input') as HTMLInputElement;
  const liveAnnouncer = document.getElementById('live-announcer') as HTMLDivElement;
  const footerHowBtn = document.getElementById('footer-how') as HTMLButtonElement;
  const footerPrivacyBtn = document.getElementById('footer-privacy') as HTMLButtonElement;

  function revokeAllObjectUrls(): void {
    for (const url of activeObjectUrls) {
      URL.revokeObjectURL(url);
    }
    activeObjectUrls.clear();
  }

  function abortInFlight(): void {
    requestGeneration++;
    compareGen++;
    if (activeAbort) {
      activeAbort.abort();
      activeAbort = null;
    }
  }

  function destroyUfvkFrame(): void {
    const iframe = disclosureEl.querySelector<HTMLIFrameElement>('iframe.ufvk-frame');
    if (iframe) {
      iframe.src = 'about:blank';
      iframe.remove();
    }
    state.ufvkFrameOpen = false;
  }

  function detachWallet(): void {
    walletConnectGen++;
    walletConnectInFlight = false;
    if (detachWalletListeners) {
      const fn = detachWalletListeners;
      detachWalletListeners = null;
      try {
        fn();
      } catch {
        // ignore
      }
    }
  }

  function discardPendingWalletConnect(): void {
    if (!walletConnectInFlight) return;
    detachWallet();
  }

  function clearSensitiveDomImmediate(): void {
    fileInput.value = '';
    workPanelEl.replaceChildren();
    workPanelEl.hidden = true;
    disclosureEl.replaceChildren();
    disclosureEl.hidden = true;
    detailStatusEl.textContent = '';
    detailStatusEl.hidden = true;
    inlineErrorEl.textContent = '';
    inlineErrorEl.hidden = true;
    inlineNoteEl.textContent = '';
    inlineNoteEl.hidden = true;
    secondaryLinksEl.replaceChildren();
  }

  function fullWipe(nextScreen: AppScreenId = 'initial'): void {
    detachWallet();
    abortInFlight();
    revokeAllObjectUrls();
    destroyUfvkFrame();
    workerBridge.terminateAndWipe();
    fileInput.value = '';
    state = createInitialState();
    state.screen = nextScreen;
    render();
  }

  function announce(msg: string): void {
    liveAnnouncer.textContent = '';
    queueMicrotask(() => {
      liveAnnouncer.textContent = msg;
    });
  }

  function downloadReceipt(filename: 'zecseal-request.json' | 'zecseal-ack.json', json: string): void {
    revokeAllObjectUrls();
    const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    activeObjectUrls.add(url);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => {
      URL.revokeObjectURL(url);
      activeObjectUrls.delete(url);
    }, 1500);
  }

  function focusHeadlineOnFailure(): void {
    const copy = SCREEN_COPY[state.screen];
    if (copy.isFailure) {
      queueMicrotask(() => heroTitle.focus());
    }
  }

  function makeQuietButton(label: string, onClick: () => void, id?: string): HTMLButtonElement {
    const btn = el('button', { type: 'button', class: 'quiet-action' }, label);
    if (id) btn.id = id;
    btn.addEventListener('click', onClick);
    return btn;
  }

  function renderEvidenceDisclosure(): void {
    disclosureEl.replaceChildren();
    const s = state.summary;
    if (!s) {
      disclosureEl.hidden = true;
      return;
    }
    const dl = el('dl', { class: 'evidence-list' });
    const addRow = (term: string, val: string) => {
      dl.appendChild(el('dt', undefined, term));
      dl.appendChild(el('dd', undefined, val));
    };

    addRow(UI_LABELS.evZcashBlock, `#${s.zHeight} · ${s.zHashHex.slice(0, 16)}…`);
    addRow(
      UI_LABELS.evSaplingOrchard,
      `${s.zSaplingDigestHex.slice(0, 12)}… / ${s.zOrchardDigestHex.slice(0, 12)}…`
    );
    addRow(UI_LABELS.evBscBlock, `#${s.bBlockNumber} · ${s.bBlockHashHex.slice(0, 16)}…`);
    addRow(
      UI_LABELS.evReserves,
      `${formatTokenUnitsExact(BigInt(s.bRz), 18)} ZEC / ${formatTokenUnitsExact(BigInt(s.bRw), 18)} WBNB`
    );
    addRow(
      UI_LABELS.evBnbUsd,
      `$${formatTokenUnitsExact(BigInt(s.bAnswer), 8)} · ${new Date(Number(s.bUpdatedAt) * 1000).toISOString().replace('.000Z', ' UTC')}`
    );
    addRow(
      UI_LABELS.evOrderSig,
      state.screen === 'tamper_failed'
        ? 'Failed (one byte changed)'
        : s.kind === 'ack'
          ? 'Valid (request + merchant acknowledgment)'
          : 'Valid (request statement)'
    );
    addRow(
      state.privateDetailsChecked ? UI_LABELS.orderDetailsChecked : UI_LABELS.orderDetailsUnchecked,
      state.privateDetailsChecked
        ? 'Private URI, amount, and account matched'
        : 'Only public commitment verified'
    );

    disclosureEl.appendChild(dl);
    disclosureEl.appendChild(el('p', { class: 'scope-text scope-text-spaced' }, UI_LABELS.scopeReceipt));
    disclosureEl.hidden = false;
  }

  function renderHowItWorksDisclosure(): void {
    disclosureEl.replaceChildren();
    disclosureEl.appendChild(
      el(
        'p',
        { class: 'scope-text' },
        'ZecSeal compares public Zcash block and tree states across two servers with PancakeSwap V2 reserves and Chainlink BNB/USD on BNB Chain, then signs a local request commitment.'
      )
    );
    disclosureEl.appendChild(el('p', { class: 'scope-text' }, UI_LABELS.scopeReceipt));

    const toggleBtn = makeQuietButton(
      state.ufvkFrameOpen ? 'Hide offline viewing key inspector' : UI_LABELS.inspectViewingKeyOffline,
      () => {
        if (state.ufvkFrameOpen) {
          destroyUfvkFrame();
        } else {
          state.ufvkFrameOpen = true;
        }
        render();
      },
      'toggle-ufvk-btn'
    );
    disclosureEl.appendChild(toggleBtn);

    if (state.ufvkFrameOpen) {
      const iframe = el('iframe', {
        class: 'ufvk-frame',
        src: '/ufvk.html',
        sandbox: 'allow-scripts',
        title: UI_LABELS.inspectViewingKeyOffline,
        referrerpolicy: 'no-referrer',
      });
      disclosureEl.appendChild(iframe);
    }
    disclosureEl.hidden = false;
  }

  function renderPrivacyDisclosure(): void {
    disclosureEl.replaceChildren();
    disclosureEl.appendChild(el('p', { class: 'scope-text' }, UI_LABELS.scopePrivacy));
    disclosureEl.appendChild(
      el(
        'p',
        { class: 'scope-text' },
        'Exported files omit addresses, amounts, raw memos, and wallet keys. Private calculations run in a network-blocked worker and clear from memory on reset or tab close.'
      )
    );
    disclosureEl.appendChild(el('p', { class: 'scope-text' }, UI_LABELS.publicServerNote));
    disclosureEl.hidden = false;
  }

  function renderWorkPanel(): void {
    workPanelEl.replaceChildren();
    workPanelEl.hidden = true;

    if (state.screen === 'order_input') {
      workPanelEl.hidden = false;

      const uaGroup = el('div', { class: 'field-group' });
      uaGroup.appendChild(el('label', { class: 'field-label', for: 'input-order-ua' }, UI_LABELS.shieldedZcashAddress));
      const uaInput = el('textarea', {
        id: 'input-order-ua',
        class: 'field-textarea',
        ...noLeakInputAttrs({ placeholder: 'u1...' }),
      });
      uaInput.value = state.orderUa;
      uaInput.addEventListener('input', () => {
        state.orderUa = uaInput.value;
        state.pendingQuote = null;
        state.inlineError = '';
      });
      uaGroup.appendChild(uaInput);
      workPanelEl.appendChild(uaGroup);

      const acctGroup = el('div', { class: 'field-group' });
      acctGroup.appendChild(el('label', { class: 'field-label', for: 'input-order-bsc' }, UI_LABELS.bnbChainAccount));
      const acctInput = el('input', {
        id: 'input-order-bsc',
        type: 'text',
        class: 'field-input',
        ...noLeakInputAttrs({ placeholder: '0x...' }),
      });
      acctInput.value = state.orderBscAccount;
      acctInput.addEventListener('input', () => {
        state.orderBscAccount = acctInput.value;
        state.pendingQuote = null;
        state.inlineError = '';
      });
      acctGroup.appendChild(acctInput);
      workPanelEl.appendChild(acctGroup);

      const wGroup = el('div', { class: 'field-group' });
      wGroup.appendChild(el('label', { class: 'field-label', for: 'input-order-wbnb' }, UI_LABELS.orderInWbnb));
      const wInput = el('input', {
        id: 'input-order-wbnb',
        type: 'text',
        inputmode: 'decimal',
        class: 'field-input',
        ...noLeakInputAttrs({ placeholder: '0.001' }),
      });
      wInput.value = state.orderWbnb;
      wInput.addEventListener('input', () => {
        state.orderWbnb = wInput.value;
        state.pendingQuote = null;
        state.inlineError = '';
      });
      wGroup.appendChild(wInput);
      workPanelEl.appendChild(wGroup);

      const zGroup = el('div', { class: 'field-group' });
      zGroup.appendChild(el('label', { class: 'field-label', for: 'input-order-zec' }, UI_LABELS.agreedAmountInZec));
      const zInput = el('input', {
        id: 'input-order-zec',
        type: 'text',
        inputmode: 'decimal',
        class: 'field-input',
        ...noLeakInputAttrs({ placeholder: '0.00067764' }),
      });
      zInput.value = state.orderAgreedZec;
      zInput.addEventListener('input', () => {
        state.orderAgreedZec = zInput.value;
        state.pendingQuote = null;
        state.inlineError = '';
      });
      zGroup.appendChild(zInput);
      workPanelEl.appendChild(zGroup);
      return;
    }

    if (state.screen === 'order_confirm_quote' && state.pendingQuote) {
      workPanelEl.hidden = false;
      workPanelEl.appendChild(
        el(
          'p',
          { class: 'scope-text' },
          UI_LABELS.poolReferenceTpl.replace('{zec}', state.pendingQuote.zZecFormatted) +
            ` (${state.pendingQuote.usdReference} ref)`
        )
      );
      workPanelEl.appendChild(el('p', { class: 'inline-note' }, UI_LABELS.closingTabWarning));
      return;
    }

    if (state.screen === 'sample_issued' || state.screen === 'order_issued') {
      workPanelEl.hidden = false;
      if (state.issuedMRef) {
        workPanelEl.appendChild(el('div', { class: 'field-label' }, UI_LABELS.memoReference));
        workPanelEl.appendChild(
          el('div', { id: 'issued-memo-ref', class: 'reference-value' }, state.issuedMRef)
        );
        workPanelEl.appendChild(el('p', { class: 'inline-note' }, UI_LABELS.keepThisReference));
      }
      if (state.screen === 'order_issued' && state.revealedOrderUri) {
        workPanelEl.appendChild(
          el('p', { class: 'inline-note inline-note-spaced' }, UI_LABELS.uriPrivacyWarning)
        );
        workPanelEl.appendChild(el('div', { class: 'reference-value' }, state.revealedOrderUri));
      }
      if (state.screen === 'order_issued' && state.showAckPanel) {
        const amtGroup = el('div', { class: 'field-group field-group-spaced' });
        amtGroup.appendChild(el('label', { class: 'field-label', for: 'ack-amount' }, UI_LABELS.receivedAmountInZec));
        const amtInput = el('input', {
          id: 'ack-amount',
          type: 'text',
          inputmode: 'decimal',
          class: 'field-input',
          ...noLeakInputAttrs(),
        });
        amtInput.value = state.ackAmountZec;
        amtInput.addEventListener('input', () => {
          state.ackAmountZec = amtInput.value;
        });
        amtGroup.appendChild(amtInput);
        workPanelEl.appendChild(amtGroup);

        const memoGroup = el('div', { class: 'field-group' });
        memoGroup.appendChild(el('label', { class: 'field-label', for: 'ack-memo' }, UI_LABELS.memoFromWallet));
        const memoInput = el('input', {
          id: 'ack-memo',
          type: 'text',
          class: 'field-input',
          ...noLeakInputAttrs({ placeholder: 'ZS1....' }),
        });
        memoInput.value = state.ackMemoText;
        memoInput.addEventListener('input', () => {
          state.ackMemoText = memoInput.value;
        });
        memoGroup.appendChild(memoInput);
        workPanelEl.appendChild(memoGroup);

        const checkLabel = el('label', { class: 'checkbox-row' });
        const cb = el('input', { id: 'ack-consent', type: 'checkbox' });
        cb.checked = state.ackConsent;
        cb.addEventListener('change', () => {
          state.ackConsent = cb.checked;
        });
        checkLabel.appendChild(cb);
        checkLabel.appendChild(document.createTextNode(UI_LABELS.ackConsent));
        workPanelEl.appendChild(checkLabel);
      }
      return;
    }

    if (
      state.showReferencePanel &&
      (state.screen === 'local_valid' ||
        state.screen === 'reference_missing' ||
        state.screen === 'different_order' ||
        state.screen === 'details_differ')
    ) {
      workPanelEl.hidden = false;

      const refGroup = el('div', { class: 'field-group' });
      refGroup.appendChild(
        el('label', { class: 'field-label', for: 'input-saved-ref' }, UI_LABELS.originalMemoReference)
      );
      const refInput = el('input', {
        id: 'input-saved-ref',
        type: 'text',
        class: 'field-input',
        ...noLeakInputAttrs({ placeholder: '43-character reference, ZS1 memo, or payment URI' }),
      });
      refInput.value = state.savedReferenceInput;
      refInput.addEventListener('input', () => {
        compareGen++;
        state.savedReferenceInput = refInput.value;
        state.referenceMatched = false;
        state.privateDetailsChecked = false;
        state.inlineError = '';
      });
      refGroup.appendChild(refInput);
      workPanelEl.appendChild(refGroup);

      if (state.showPrivateDetailsPanel) {
        const uriGroup = el('div', { class: 'field-group' });
        uriGroup.appendChild(
          el('label', { class: 'field-label', for: 'input-verify-uri' }, UI_LABELS.originalPaymentUri)
        );
        const uriInput = el('textarea', {
          id: 'input-verify-uri',
          class: 'field-textarea',
          ...noLeakInputAttrs({ placeholder: 'zcash:u1...?amount=...&memo=...' }),
        });
        uriInput.value = state.verifyUri;
        uriInput.addEventListener('input', () => {
          compareGen++;
          state.verifyUri = uriInput.value;
          state.referenceMatched = false;
          state.privateDetailsChecked = false;
          state.inlineError = '';
        });
        uriGroup.appendChild(uriInput);
        workPanelEl.appendChild(uriGroup);

        const acctGroup = el('div', { class: 'field-group' });
        acctGroup.appendChild(
          el('label', { class: 'field-label', for: 'input-verify-bsc' }, UI_LABELS.bnbChainAccount)
        );
        const acctInput = el('input', {
          id: 'input-verify-bsc',
          type: 'text',
          class: 'field-input',
          ...noLeakInputAttrs({ placeholder: '0x...' }),
        });
        acctInput.value = state.verifyBscAccount;
        acctInput.addEventListener('input', () => {
          compareGen++;
          state.verifyBscAccount = acctInput.value;
          state.referenceMatched = false;
          state.privateDetailsChecked = false;
          state.inlineError = '';
        });
        acctGroup.appendChild(acctInput);
        workPanelEl.appendChild(acctGroup);

        const wGroup = el('div', { class: 'field-group' });
        wGroup.appendChild(
          el('label', { class: 'field-label', for: 'input-verify-wbnb' }, UI_LABELS.orderInWbnb)
        );
        const wInput = el('input', {
          id: 'input-verify-wbnb',
          type: 'text',
          inputmode: 'decimal',
          class: 'field-input',
          ...noLeakInputAttrs({ placeholder: '0.001' }),
        });
        wInput.value = state.verifyWbnb;
        wInput.addEventListener('input', () => {
          compareGen++;
          state.verifyWbnb = wInput.value;
          state.referenceMatched = false;
          state.privateDetailsChecked = false;
          state.inlineError = '';
        });
        wGroup.appendChild(wInput);
        workPanelEl.appendChild(wGroup);
      }
    }
  }

  function render(): void {
    // Guard screen invariants so "Request signed" NEVER renders without an actual issued receipt,
    // and missing pendingQuote returns cleanly to order_input for recheck.
    if (state.screen === 'order_confirm_quote' && !state.pendingQuote) {
      state.screen = 'order_input';
    } else if (
      state.screen === 'order_issued' &&
      (!state.receiptJson || !state.summary || !state.issuedMRef)
    ) {
      state.screen = state.pendingQuote ? 'order_confirm_quote' : 'order_input';
    } else if (
      state.screen === 'sample_issued' &&
      (!state.receiptJson || !state.summary || !state.issuedMRef)
    ) {
      state.screen = 'sample_input';
    } else if (
      state.screen === 'ack_signed' &&
      (!state.receiptJson || !state.summary || state.summary.kind !== 'ack')
    ) {
      state.screen = 'order_input';
    }

    const copy = SCREEN_COPY[state.screen];

    let titleText = copy.title;
    let descText = copy.description;
    let primaryText = copy.primaryCta;

    if (state.screen === 'recheck_consent' && state.summary) {
      descText = descText
        .replace('{height}', state.summary.zHeight)
        .replace('{number}', state.summary.bBlockNumber);
    }
    if (state.screen === 'receiver_blocked' && state.flowOrigin === 'order') {
      primaryText = UI_LABELS.replaceAddress;
    }
    if (state.screen === 'order_confirm_quote' && state.pendingQuote) {
      titleText = UI_LABELS.poolReferenceTpl.replace('{zec}', state.pendingQuote.zZecFormatted);
    }
    if (state.screen === 'order_issued' && state.showAckPanel) {
      primaryText = UI_LABELS.signAcknowledgment;
    }
    if (state.showPrivateDetailsPanel && state.showReferencePanel) {
      primaryText = UI_LABELS.compareOrder;
    }

    heroTitle.textContent = titleText;
    heroDesc.textContent = descText;
    primaryCtaBtn.textContent = primaryText;

    // Order details checked/unchecked badge line (no icons!)
    if (
      state.screen === 'request_matches' ||
      state.screen === 'details_match' ||
      state.screen === 'ack_matches'
    ) {
      detailStatusEl.textContent = state.privateDetailsChecked
        ? UI_LABELS.orderDetailsChecked
        : UI_LABELS.orderDetailsUnchecked;
      detailStatusEl.dataset.tone = state.privateDetailsChecked ? 'ok' : '';
      detailStatusEl.hidden = false;
    } else if (state.screen === 'sample_issued' && state.issuedZZec) {
      detailStatusEl.textContent =
        UI_LABELS.poolReferenceTpl.replace('{zec}', state.issuedZZec) +
        (state.issuedUsdRef ? ` (${state.issuedUsdRef} ref)` : '');
      detailStatusEl.dataset.tone = 'ok';
      detailStatusEl.hidden = false;
    } else {
      detailStatusEl.hidden = true;
      detailStatusEl.textContent = '';
    }

    if (state.inlineError) {
      inlineErrorEl.textContent = state.inlineError;
      inlineErrorEl.hidden = false;
    } else {
      inlineErrorEl.hidden = true;
      inlineErrorEl.textContent = '';
    }

    if (state.screen === 'sample_input' || state.screen === 'order_input') {
      inlineNoteEl.textContent = UI_LABELS.publicServerNote;
      inlineNoteEl.hidden = false;
    } else if (state.inlineNote) {
      inlineNoteEl.textContent = state.inlineNote;
      inlineNoteEl.hidden = false;
    } else {
      inlineNoteEl.hidden = true;
      inlineNoteEl.textContent = '';
    }

    // Guilloché rosette (deterministic lobes 9..13 from M's first byte)
    const lobes = lobesFromDigestByte(state.summary ? state.summary.mFirstByte : null);
    mountGuilloche(sealFrameEl, lobes, copy.sealState);

    renderWorkPanel();

    // Secondary links (strictly quiet text actions — never a second filled button!)
    secondaryLinksEl.replaceChildren();
    switch (state.screen) {
      case 'initial':
        secondaryLinksEl.appendChild(
          makeQuietButton(
            UI_LABELS.useMyOrder,
            () => {
              state.flowOrigin = 'order';
              state.screen = 'order_input';
              state.inlineError = '';
              render();
            },
            'btn-use-my-order'
          )
        );
        break;

      case 'sample_input':
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.tryMixedAddress, () => void runMixedAddressDemo(), 'btn-try-mixed')
        );
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'order_input':
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.readFromNoirWallet, () => void runReadNoirWallet(), 'btn-read-noir')
        );
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'order_confirm_quote':
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.reset, () => fullWipe('order_input'))
        );
        break;

      case 'receiver_blocked':
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'sample_issued':
        secondaryLinksEl.appendChild(
          makeQuietButton(
            UI_LABELS.checkSampleDetails,
            () => void runCheckSampleDetails(false),
            'btn-check-sample-details'
          )
        );
        secondaryLinksEl.appendChild(
          makeQuietButton(
            UI_LABELS.changeSampleAmount,
            () => void runCheckSampleDetails(true),
            'btn-change-sample-amount'
          )
        );
        secondaryLinksEl.appendChild(
          makeQuietButton('Change one byte', () => void runTamperOneByte(), 'btn-tamper-sample')
        );
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.inspectEvidence, () => toggleDisclosure('evidence'), 'btn-inspect-evidence')
        );
        break;

      case 'order_issued':
        secondaryLinksEl.appendChild(
          makeQuietButton(
            state.revealedOrderUri ? UI_LABELS.hideRequest : UI_LABELS.showPrivateRequest,
            () => void toggleOrderUri(),
            'btn-toggle-uri'
          )
        );
        if (state.canAcknowledge) {
          secondaryLinksEl.appendChild(
            makeQuietButton(
              state.showAckPanel ? 'Cancel acknowledgment' : UI_LABELS.acknowledgeReceipt,
              () => {
                state.showAckPanel = !state.showAckPanel;
                state.inlineError = '';
                render();
              },
              'btn-toggle-ack'
            )
          );
        }
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.inspectEvidence, () => toggleDisclosure('evidence'))
        );
        break;

      case 'local_valid':
      case 'reference_missing':
      case 'different_order':
      case 'details_differ':
        if (state.showReferencePanel) {
          secondaryLinksEl.appendChild(
            makeQuietButton(
              state.showPrivateDetailsPanel ? 'Reference only' : UI_LABELS.checkPrivateDetails,
              () => {
                compareGen++;
                state.referenceMatched = false;
                state.privateDetailsChecked = false;
                state.showPrivateDetailsPanel = !state.showPrivateDetailsPanel;
                if (!state.showPrivateDetailsPanel) {
                  state.verifyUri = '';
                  state.verifyBscAccount = '';
                  state.verifyWbnb = '';
                }
                render();
              },
              'btn-toggle-private-details'
            )
          );
        }
        if (state.screen === 'reference_missing' || state.screen === 'local_valid') {
          secondaryLinksEl.appendChild(
            makeQuietButton(
              'Check public records',
              () => {
                compareGen++;
                state.checkPublicOnlyWithoutRef = true;
                state.screen = 'recheck_consent';
                render();
              },
              'btn-check-public-only'
            )
          );
        }
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.inspectEvidence, () => toggleDisclosure('evidence'))
        );
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'recheck_consent':
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.inspectEvidence, () => toggleDisclosure('evidence'))
        );
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'request_matches':
      case 'details_match':
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.inspectEvidence, () => toggleDisclosure('evidence'), 'btn-inspect-evidence')
        );
        if (state.flowOrigin === 'sample' && state.issuedMRef) {
          secondaryLinksEl.appendChild(
            makeQuietButton(
              UI_LABELS.changeSampleAmount,
              () => void runCheckSampleDetails(true),
              'btn-change-sample-amount'
            )
          );
        }
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'tamper_failed':
        secondaryLinksEl.appendChild(
          makeQuietButton(UI_LABELS.inspectEvidence, () => toggleDisclosure('evidence'), 'btn-inspect-evidence')
        );
        break;

      case 'single_source':
      case 'historical_unavailable':
        if (state.screen === 'single_source' && state.flowOrigin === 'verify' && state.fallbackBscOrigin && state.singleSourceBscOrigin) {
          const host = new URL(state.fallbackBscOrigin).host;
          secondaryLinksEl.appendChild(
            makeQuietButton(
              `Retry with ${host}`,
              () => void runRecheckPublicRecords(state.fallbackBscOrigin!),
              'btn-retry-fallback'
            )
          );
        }
        if (state.summary) {
          secondaryLinksEl.appendChild(
            makeQuietButton(UI_LABELS.inspectEvidence, () => toggleDisclosure('evidence'))
          );
        }
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'issuance_unavailable':
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'ack_matches':
        secondaryLinksEl.appendChild(
          makeQuietButton('Change one byte', () => void runTamperOneByte(), 'btn-tamper-ack')
        );
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'ack_signed':
      case 'public_disagree':
      case 'price_unavailable':
      case 'invalid_receipt':
      case 'open_file':
        if (state.summary) {
          secondaryLinksEl.appendChild(
            makeQuietButton(UI_LABELS.inspectEvidence, () => toggleDisclosure('evidence'))
          );
        }
        secondaryLinksEl.appendChild(makeQuietButton(UI_LABELS.reset, () => fullWipe('initial')));
        break;

      case 'checking':
        break;
    }

    // Disclosure area
    if (state.disclosure === 'evidence') {
      renderEvidenceDisclosure();
    } else if (state.disclosure === 'how') {
      renderHowItWorksDisclosure();
    } else if (state.disclosure === 'privacy') {
      renderPrivacyDisclosure();
    } else {
      destroyUfvkFrame();
      disclosureEl.replaceChildren();
      disclosureEl.hidden = true;
    }

    announce(`${titleText}. ${descText}`);
  }

  function toggleDisclosure(target: 'evidence' | 'how' | 'privacy'): void {
    state.disclosure = state.disclosure === target ? 'none' : target;
    if (state.disclosure !== 'how') {
      destroyUfvkFrame();
    }
    render();
  }

  async function runMixedAddressDemo(): Promise<void> {
    discardPendingWalletConnect();
    const myGen = requestGeneration;
    state.flowOrigin = 'sample';
    state.inlineError = '';
    try {
      const res = await workerBridge.call<{ ok: boolean; blockReason?: string }>({
        type: 'inspect_ua',
        input: PUBLIC_MIXED_UA,
      });
      if (myGen !== requestGeneration) return;
      if (res.ok && res.blockReason === 'TRANSPARENT_RECEIVER') {
        state.screen = 'receiver_blocked';
        render();
        focusHeadlineOnFailure();
      }
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration) return;
      state.inlineError = err instanceof Error ? err.message : UI_LABELS.errUnsupportedAddress;
      render();
    }
  }

  async function runReadNoirWallet(): Promise<void> {
    detachWallet();
    const myWalletGen = walletConnectGen;
    walletConnectInFlight = true;
    state.inlineError = '';

    const wipeToManualOrderEntry = (errMsg: string = UI_LABELS.errWalletUnavailable): void => {
      fullWipe('order_input');
      state.flowOrigin = 'order';
      state.inlineError = errMsg;
      render();
    };

    let res;
    try {
      res = await readShieldedAddressFromNoirWallet({
        onSubscribe: (unsub) => {
          if (myWalletGen !== walletConnectGen) {
            unsub();
            return;
          }
          detachWalletListeners = unsub;
        },
        isStale: () => myWalletGen !== walletConnectGen,
        onInvalidate: () => {
          if (myWalletGen !== walletConnectGen) return;
          wipeToManualOrderEntry(UI_LABELS.errWalletUnavailable);
        },
      });
    } finally {
      if (myWalletGen === walletConnectGen) {
        walletConnectInFlight = false;
      }
    }

    if (myWalletGen !== walletConnectGen) {
      res.unsubscribe?.();
      return;
    }

    if (!res.ok) {
      detachWallet();
      if (res.code === 'REJECTED') {
        wipeToManualOrderEntry(res.message ?? UI_LABELS.errWalletUnavailable);
        return;
      }
      if (res.code === 'BLOCKED_TRANSPARENT') {
        state.orderUa = '';
        state.pendingQuote = null;
        state.flowOrigin = 'order';
        state.screen = 'receiver_blocked';
        render();
        focusHeadlineOnFailure();
        return;
      }
      state.inlineError = res.message ?? UI_LABELS.errWalletUnavailable;
      render();
      return;
    }

    if (res.address) {
      detachWalletListeners = res.unsubscribe ?? detachWalletListeners;
      state.orderUa = res.address;
      state.pendingQuote = null;
      if (state.screen === 'order_confirm_quote') {
        state.screen = 'order_input';
      }
      render();
    }
  }

  async function runSampleCheckAndIssue(): Promise<void> {
    discardPendingWalletConnect();
    abortInFlight();
    const myGen = ++requestGeneration;
    activeAbort = new AbortController();
    const signal = activeAbort.signal;

    state.flowOrigin = 'sample';
    state.inlineError = '';
    state.disclosure = 'none';
    state.singleSourceBscOrigin = null;
    state.fallbackBscOrigin = null;
    state.screen = 'checking';
    render();

    try {
      const [zOutcome, bOutcome] = await Promise.all([
        fetchZcashForIssuance({ signal }),
        fetchBscForIssuance({ signal, origins: BSC_ISSUANCE_ORIGINS }),
      ]);
      if (myGen !== requestGeneration || signal.aborted) return;

      if (zOutcome.status === 'mismatch' || bOutcome.status === 'mismatch') {
        state.screen = 'public_disagree';
        render();
        focusHeadlineOnFailure();
        return;
      }
      if (zOutcome.status === 'stale' || bOutcome.status === 'stale') {
        state.screen = 'price_unavailable';
        render();
        focusHeadlineOnFailure();
        return;
      }
      if (zOutcome.status === 'single_source' || bOutcome.status === 'single_source') {
        state.screen = 'single_source';
        render();
        return;
      }
      if (zOutcome.status === 'unavailable' || bOutcome.status === 'unavailable') {
        state.screen = 'issuance_unavailable';
        render();
        focusHeadlineOnFailure();
        return;
      }

      const quote = computeBscQuote(bOutcome.bData, PUBLIC_SAMPLE_WBNB_WEI);
      if (!quote.ok) {
        state.screen = 'price_unavailable';
        render();
        focusHeadlineOnFailure();
        return;
      }

      const freshness = checkIssuanceFreshness(
        zOutcome.zData.time,
        bOutcome.bData.blockTime,
        BigInt(Math.floor(Date.now() / 1000))
      );
      if (!freshness.ok) {
        state.screen = 'price_unavailable';
        render();
        focusHeadlineOnFailure();
        return;
      }

      const issued = await workerBridge.call<{
        receiptJson: string;
        mB64: string;
        zZecFormatted: string;
        usdReference: string;
        canAcknowledge: boolean;
        summary: VerifiedSummary;
      }>({
        type: 'issue',
        mode: 'sample',
        ua: PUBLIC_ORCHARD_UA,
        bscAccount: PUBLIC_SAMPLE_BSC_ACCOUNT,
        wWeiStr: PUBLIC_SAMPLE_WBNB_WEI.toString(),
        zHex: bytesToHex(zOutcome.zBytes),
        bHex: bytesToHex(bOutcome.bBytes),
      });

      if (myGen !== requestGeneration) return;
      state.receiptJson = issued.receiptJson;
      state.tamperedReceiptJson = null;
      state.summary = issued.summary;
      state.issuedMRef = issued.mB64;
      state.issuedZZec = issued.zZecFormatted;
      state.issuedUsdRef = issued.usdReference;
      state.canAcknowledge = false;
      state.referenceMatched = true;
      state.publicRecordsConfirmed = true;
      state.privateDetailsChecked = false;
      state.screen = 'sample_issued';
      render();
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration || signal.aborted) return;
      state.screen = 'issuance_unavailable';
      render();
      focusHeadlineOnFailure();
    } finally {
      if (myGen === requestGeneration) activeAbort = null;
    }
  }

  async function runOrderCheckBothChains(): Promise<void> {
    discardPendingWalletConnect();
    const startGen = requestGeneration;
    state.flowOrigin = 'order';
    state.inlineError = '';

    // 1. Validate private inputs strictly (raw UA without trimming) before any network call
    let uaInfo: {
      ok: boolean;
      canIssueMainnetUa?: boolean;
      blockReason?: string | null;
      isPublicExample?: boolean;
      normalized?: string;
    };
    try {
      uaInfo = await workerBridge.call({ type: 'inspect_ua', input: state.orderUa });
    } catch (err) {
      if (isWorkerCancelledError(err) || startGen !== requestGeneration) return;
      state.inlineError = err instanceof Error ? err.message : UI_LABELS.errUnsupportedAddress;
      render();
      return;
    }
    if (startGen !== requestGeneration) return;

    if (!uaInfo.ok) {
      state.inlineError = UI_LABELS.errUnsupportedAddress;
      render();
      return;
    }
    if (uaInfo.blockReason === 'TRANSPARENT_RECEIVER') {
      state.screen = 'receiver_blocked';
      render();
      focusHeadlineOnFailure();
      return;
    }
    if (!uaInfo.canIssueMainnetUa || uaInfo.isPublicExample || !uaInfo.normalized) {
      state.inlineError = UI_LABELS.errUnsupportedAddress;
      render();
      return;
    }

    const acct = state.orderBscAccount.trim();
    let wWei: bigint;
    let agreedZatoshi: bigint;
    try {
      parseBscAccountToBytes(acct);
      wWei = parseWbnbToWei(state.orderWbnb.trim());
      agreedZatoshi = parseZecAmountToZatoshi(state.orderAgreedZec.trim());
    } catch (err) {
      state.inlineError = err instanceof Error ? err.message : 'Invalid order input.';
      render();
      return;
    }

    abortInFlight();
    const myGen = ++requestGeneration;
    activeAbort = new AbortController();
    const signal = activeAbort.signal;

    state.singleSourceBscOrigin = null;
    state.fallbackBscOrigin = null;
    state.screen = 'checking';
    render();

    try {
      const [zOutcome, bOutcome] = await Promise.all([
        fetchZcashForIssuance({ signal }),
        fetchBscForIssuance({ signal, origins: BSC_ISSUANCE_ORIGINS }),
      ]);
      if (myGen !== requestGeneration || signal.aborted) return;

      if (zOutcome.status === 'mismatch' || bOutcome.status === 'mismatch') {
        state.screen = 'public_disagree';
        render();
        focusHeadlineOnFailure();
        return;
      }
      if (zOutcome.status === 'stale' || bOutcome.status === 'stale') {
        state.screen = 'price_unavailable';
        render();
        focusHeadlineOnFailure();
        return;
      }
      if (zOutcome.status === 'single_source' || bOutcome.status === 'single_source') {
        state.screen = 'single_source';
        render();
        return;
      }
      if (zOutcome.status === 'unavailable' || bOutcome.status === 'unavailable') {
        state.screen = 'issuance_unavailable';
        render();
        focusHeadlineOnFailure();
        return;
      }

      const quote = computeBscQuote(bOutcome.bData, wWei);
      if (!quote.ok) {
        state.screen = 'price_unavailable';
        render();
        focusHeadlineOnFailure();
        return;
      }

      if (quote.zZatoshi !== agreedZatoshi) {
        state.screen = 'order_input';
        state.inlineError = `${UI_LABELS.errAmountDiffers} (${UI_LABELS.poolReferenceTpl.replace('{zec}', formatZatoshiToZec(quote.zZatoshi))})`;
        render();
        return;
      }

      state.pendingQuote = {
        ua: uaInfo.normalized,
        bscAccount: acct,
        wWei,
        agreedZatoshi,
        zData: zOutcome.zData,
        bData: bOutcome.bData,
        zHex: bytesToHex(zOutcome.zBytes),
        bHex: bytesToHex(bOutcome.bBytes),
        zZecFormatted: formatZatoshiToZec(quote.zZatoshi),
        usdReference: quote.usdReference,
      };
      state.screen = 'order_confirm_quote';
      render();
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration || signal.aborted) return;
      state.screen = 'issuance_unavailable';
      render();
      focusHeadlineOnFailure();
    } finally {
      if (myGen === requestGeneration) activeAbort = null;
    }
  }

  async function runOrderSign(): Promise<void> {
    discardPendingWalletConnect();
    if (!state.pendingQuote) {
      state.screen = 'order_input';
      render();
      return;
    }
    const myGen = requestGeneration;
    const pq = state.pendingQuote;

    // Re-check Z and B freshness + 600s request expiry right before signing
    const freshness = checkIssuanceFreshness(
      pq.zData.time,
      pq.bData.blockTime,
      BigInt(Math.floor(Date.now() / 1000))
    );
    if (!freshness.ok) {
      state.pendingQuote = null;
      state.screen = 'price_unavailable';
      render();
      focusHeadlineOnFailure();
      return;
    }

    try {
      const issued = await workerBridge.call<{
        receiptJson: string;
        mB64: string;
        zZecFormatted: string;
        usdReference: string;
        canAcknowledge: boolean;
        summary: VerifiedSummary;
      }>({
        type: 'issue',
        mode: 'order',
        ua: pq.ua,
        bscAccount: pq.bscAccount,
        wWeiStr: pq.wWei.toString(),
        agreedZatoshiStr: pq.agreedZatoshi.toString(),
        zHex: pq.zHex,
        bHex: pq.bHex,
      });

      if (myGen !== requestGeneration) return;
      state.receiptJson = issued.receiptJson;
      state.tamperedReceiptJson = null;
      state.summary = issued.summary;
      state.issuedMRef = issued.mB64;
      state.issuedZZec = issued.zZecFormatted;
      state.issuedUsdRef = issued.usdReference;
      state.canAcknowledge = issued.canAcknowledge;
      state.pendingQuote = null;
      state.screen = 'order_issued';
      render();
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration) return;
      const msg = err instanceof Error ? err.message : 'Unable to sign request.';
      state.pendingQuote = null;
      if (/freshness|expired/i.test(msg)) {
        state.screen = 'price_unavailable';
        render();
        focusHeadlineOnFailure();
        return;
      }
      state.inlineError = msg;
      state.screen = 'order_input';
      render();
    }
  }

  async function toggleOrderUri(): Promise<void> {
    if (state.revealedOrderUri) {
      state.revealedOrderUri = null;
      state.revealedOrderMemo = null;
      render();
      return;
    }
    const myGen = requestGeneration;
    try {
      const res = await workerBridge.call<{ paymentUri: string; memoText: string }>({
        type: 'get_order_uri',
        nowSec: Math.floor(Date.now() / 1000),
      });
      if (myGen !== requestGeneration) return;
      state.revealedOrderUri = res.paymentUri;
      state.revealedOrderMemo = res.memoText;
      state.inlineError = '';
      render();
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration) return;
      state.inlineError = err instanceof Error ? err.message : UI_LABELS.errRequestExpired;
      render();
    }
  }

  async function runSignAck(): Promise<void> {
    discardPendingWalletConnect();
    if (!state.receiptJson) return;
    const myGen = requestGeneration;
    state.inlineError = '';
    try {
      const res = await workerBridge.call<{ receiptJson: string; summary: VerifiedSummary }>({
        type: 'sign_ack',
        requestReceiptJson: state.receiptJson,
        walletAmountZec: state.ackAmountZec,
        walletMemoText: state.ackMemoText,
        explicitConsent: state.ackConsent,
      });
      if (myGen !== requestGeneration) return;
      state.receiptJson = res.receiptJson;
      state.summary = res.summary;
      state.canAcknowledge = false;
      state.showAckPanel = false;
      state.ackAmountZec = '';
      state.ackMemoText = '';
      state.ackConsent = false;
      state.screen = 'ack_signed';
      render();
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration) return;
      state.inlineError = err instanceof Error ? err.message : UI_LABELS.errWalletEntryDiffers;
      render();
    }
  }

  function handleSelectedReceiptFile(file: File): void {
    // Assign a fresh generation token IMMEDIATELY on selection/drop (BEFORE awaiting file.arrayBuffer())
    // so any reset or newer file selection discards both fulfillment and rejection of this read.
    fullWipe('open_file');
    const myGen = requestGeneration;
    state.flowOrigin = 'verify';

    if (file.size > 4096) {
      state.screen = 'invalid_receipt';
      render();
      focusHeadlineOnFailure();
      return;
    }

    void file.arrayBuffer().then(
      (buf) => {
        if (myGen !== requestGeneration) return;
        void handleOpenedReceiptBytes(new Uint8Array(buf), myGen);
      },
      () => {
        if (myGen !== requestGeneration) return;
        state.screen = 'invalid_receipt';
        render();
        focusHeadlineOnFailure();
      }
    );
  }

  async function handleOpenedReceiptBytes(rawBytes: Uint8Array, expectedGen?: number): Promise<void> {
    let myGen: number;
    if (expectedGen !== undefined) {
      if (expectedGen !== requestGeneration) return;
      myGen = expectedGen;
    } else {
      // Opening a new file wipes ALL prior pinned references, receipts, and results!
      fullWipe('open_file');
      myGen = requestGeneration;
      state.flowOrigin = 'verify';
    }

    if (rawBytes.length === 0 || rawBytes.length > 4096) {
      state.screen = 'invalid_receipt';
      render();
      focusHeadlineOnFailure();
      return;
    }

    // Strict local verification inside connect-src 'none' worker on raw bytes (rejects UTF-8 BOM!) — 0 network calls!
    try {
      const res = await workerBridge.call<
        VerifiedSummary | { ok: false; errorCode: string; errorMessage: string }
      >({
        type: 'verify_local',
        receiptBytes: rawBytes,
      });
      if (myGen !== requestGeneration) return;

      if (!res.ok) {
        state.screen = 'invalid_receipt';
        render();
        focusHeadlineOnFailure();
        return;
      }

      const rawText = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(rawBytes);
      state.receiptJson = rawText;
      state.summary = res;
      state.screen = 'local_valid';
      render();
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration) return;
      state.screen = 'invalid_receipt';
      render();
      focusHeadlineOnFailure();
    }
  }

  async function runCompareReferenceOrDetails(): Promise<void> {
    if (!state.receiptJson || !state.summary) return;
    const myReqGen = requestGeneration;
    const myCompareGen = ++compareGen;
    state.inlineError = '';

    if (!state.showReferencePanel) {
      state.showReferencePanel = true;
      render();
      queueMicrotask(() => {
        (document.getElementById('input-saved-ref') as HTMLInputElement | null)?.focus();
      });
      return;
    }

    // Snapshot ALL comparison inputs once at submit time so concurrent edits/submits never cross-contaminate
    const receiptJsonSnapshot = state.receiptJson;
    const refTrimmed = state.savedReferenceInput.trim();
    const hasSavedRef = refTrimmed.length > 0;
    const showPrivateSnapshot = state.showPrivateDetailsPanel;
    const verifyUriTrimmed = state.verifyUri.trim();
    const verifyBscTrimmed = state.verifyBscAccount.trim();
    const verifyWbnbTrimmed = state.verifyWbnb.trim();
    const hasPrivateInputs =
      showPrivateSnapshot &&
      (verifyUriTrimmed.length > 0 || verifyBscTrimmed.length > 0 || verifyWbnbTrimmed.length > 0);

    const isCurrent = (): boolean => myReqGen === requestGeneration && myCompareGen === compareGen;

    state.referenceMatched = false;
    state.privateDetailsChecked = false;

    try {
      // P0-01: Whenever ANY non-empty separate memo reference is supplied, validate it FIRST!
      // If it mismatches or is malformed, reject immediately with 0 network calls even if private details are also entered.
      if (hasSavedRef) {
        const refCmp = await workerBridge.call<{ status: string }>({
          type: 'compare_reference',
          receiptJson: receiptJsonSnapshot,
          savedReference: refTrimmed,
        });
        if (!isCurrent()) return;

        if (refCmp.status !== 'match') {
          state.referenceMatched = false;
          state.privateDetailsChecked = false;
          state.screen = 'different_order';
          render();
          focusHeadlineOnFailure();
          return;
        }
      }

      // If private order details are supplied, run full private check (also passing savedReference into worker)
      if (hasPrivateInputs) {
        let wWei: bigint;
        try {
          parseBscAccountToBytes(verifyBscTrimmed);
          wWei = parseWbnbToWei(verifyWbnbTrimmed);
        } catch {
          if (!isCurrent()) return;
          state.referenceMatched = false;
          state.privateDetailsChecked = false;
          state.screen = 'details_differ';
          render();
          focusHeadlineOnFailure();
          return;
        }

        const priv = await workerBridge.call<{ ok: boolean; failureKind?: 'reference' | 'details'; reason?: string }>({
          type: 'compare_private',
          receiptJson: receiptJsonSnapshot,
          originalUri: verifyUriTrimmed,
          bscAccount: verifyBscTrimmed,
          wWeiStr: wWei.toString(),
          savedReference: hasSavedRef ? refTrimmed : undefined,
        });
        if (!isCurrent()) return;

        if (!priv.ok) {
          state.referenceMatched = false;
          state.privateDetailsChecked = false;
          state.screen = priv.failureKind === 'reference' ? 'different_order' : 'details_differ';
          render();
          focusHeadlineOnFailure();
          return;
        }
        state.referenceMatched = true;
        state.privateDetailsChecked = true;
        state.checkPublicOnlyWithoutRef = false;
        state.showReferencePanel = false;
        state.showPrivateDetailsPanel = false;
        state.screen = 'recheck_consent';
        render();
        return;
      }

      if (!hasSavedRef) {
        state.referenceMatched = false;
        state.privateDetailsChecked = false;
        state.screen = 'reference_missing';
        render();
        return;
      }

      // Saved reference matched and no private detail fields were entered
      state.referenceMatched = true;
      state.privateDetailsChecked = false;
      state.checkPublicOnlyWithoutRef = false;
      state.showReferencePanel = false;
      state.screen = 'recheck_consent';
      render();
    } catch (err) {
      if (isWorkerCancelledError(err) || !isCurrent()) return;
      state.referenceMatched = false;
      state.privateDetailsChecked = false;
      state.inlineError = err instanceof Error ? err.message : 'Unable to compare receipt.';
      render();
    }
  }

  async function runRecheckPublicRecords(explicitFallback?: BscAllowedOrigin): Promise<void> {
    if (!state.summary) return;

    abortInFlight();
    const myGen = ++requestGeneration;
    activeAbort = new AbortController();
    const signal = activeAbort.signal;

    const expectedZBytes = hexToBytesStrict(state.summary.zHex, 108);
    const expectedBBytes = hexToBytesStrict(state.summary.bHex, 232);
    const zData = deserializeZ(expectedZBytes);
    const bData = deserializeB(expectedBBytes);

    // Preserve whichever BSC host actually succeeded when retrying with a user-consented fallback host
    const bscOrigins: readonly [BscAllowedOrigin, BscAllowedOrigin] =
      explicitFallback && state.singleSourceBscOrigin
        ? [state.singleSourceBscOrigin, explicitFallback]
        : BSC_RECHECK_ORIGINS;

    state.screen = 'checking';
    state.inlineError = '';
    render();

    try {
      const [zOutcome, bOutcome] = await Promise.all([
        verifyZcashHistorical(expectedZBytes, zData.height, { signal }),
        verifyBscHistorical(expectedBBytes, bData.blockNumber, { signal, origins: bscOrigins }),
      ]);
      if (myGen !== requestGeneration || signal.aborted) return;

      if (zOutcome.status === 'mismatch' || bOutcome.status === 'mismatch') {
        state.singleSourceBscOrigin = null;
        state.fallbackBscOrigin = null;
        state.screen = 'public_disagree';
        render();
        focusHeadlineOnFailure();
        return;
      }

      if (bOutcome.status === 'single_source') {
        state.singleSourceBscOrigin = bOutcome.origin;
        const fallback = bOutcome.fallbackOrigin ?? null;
        state.fallbackBscOrigin =
          !explicitFallback && fallback && BSC_ALLOWED_ORIGINS.includes(fallback)
            ? fallback
            : null;
      } else {
        state.singleSourceBscOrigin = null;
        state.fallbackBscOrigin = null;
      }

      if (zOutcome.status === 'unavailable' || bOutcome.status === 'unavailable') {
        state.singleSourceBscOrigin = null;
        state.fallbackBscOrigin = null;
        state.screen = 'historical_unavailable';
        render();
        return;
      }
      if (zOutcome.status === 'single_source' || bOutcome.status === 'single_source') {
        state.screen = 'single_source';
        render();
        return;
      }

      // Both Zcash and BSC confirmed by two providers!
      state.publicRecordsConfirmed = true;
      state.singleSourceBscOrigin = null;
      state.fallbackBscOrigin = null;

      // Without a matching saved reference, NEVER claim order match!
      if (!state.referenceMatched || state.checkPublicOnlyWithoutRef) {
        state.inlineNote = 'Public records match. Add your original reference to confirm the order.';
        state.screen = 'reference_missing';
        render();
        return;
      }

      if (state.summary.kind === 'ack') {
        state.screen = 'ack_matches';
      } else if (state.privateDetailsChecked) {
        state.screen = 'details_match';
      } else {
        state.screen = 'request_matches';
      }
      render();
    } catch {
      if (myGen !== requestGeneration || signal.aborted) return;
      state.singleSourceBscOrigin = null;
      state.fallbackBscOrigin = null;
      state.screen = 'historical_unavailable';
      render();
    } finally {
      if (myGen === requestGeneration) activeAbort = null;
    }
  }

  async function runCheckSampleDetails(mutateAmountByOneZat: boolean): Promise<void> {
    if (!state.receiptJson) return;
    const myGen = requestGeneration;
    try {
      const res = await workerBridge.call<{ ok: boolean; reason?: string; mutated?: boolean }>({
        type: 'check_sample_details',
        receiptJson: state.receiptJson,
        mutateAmountByOneZat,
      });
      if (myGen !== requestGeneration) return;
      if (res.ok) {
        state.privateDetailsChecked = true;
        state.screen = 'details_match';
        render();
      } else {
        state.privateDetailsChecked = false;
        state.screen = 'details_differ';
        render();
        focusHeadlineOnFailure();
      }
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration) return;
      state.inlineError = err instanceof Error ? err.message : 'Unable to check sample details.';
      render();
    }
  }

  async function runTamperOneByte(): Promise<void> {
    if (!state.receiptJson) return;
    const myGen = requestGeneration;
    // Run tamper strictly inside worker on a copy; 0 network calls!
    try {
      const res = await workerBridge.call<{ tamperedJson: string; verifyOk: boolean }>({
        type: 'tamper_one_byte',
        receiptJson: state.receiptJson,
      });
      if (myGen !== requestGeneration) return;
      if (!res.verifyOk) {
        state.preTamperScreen = state.screen;
        state.tamperedReceiptJson = res.tamperedJson;
        state.screen = 'tamper_failed';
        render();
        focusHeadlineOnFailure();
      }
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration) return;
      state.inlineError = err instanceof Error ? err.message : 'Unable to run tamper check.';
      render();
    }
  }

  async function runRestoreOriginal(): Promise<void> {
    if (!state.receiptJson) {
      fullWipe('initial');
      return;
    }
    const myGen = requestGeneration;
    try {
      const res = await workerBridge.call<VerifiedSummary | { ok: false }>({
        type: 'verify_local',
        receiptJson: state.receiptJson,
      });
      if (myGen !== requestGeneration) return;
      if (res.ok) {
        state.tamperedReceiptJson = null;
        state.summary = res;
        state.screen = state.preTamperScreen ?? 'request_matches';
        state.preTamperScreen = null;
        render();
      } else {
        state.screen = 'invalid_receipt';
        render();
        focusHeadlineOnFailure();
      }
    } catch (err) {
      if (isWorkerCancelledError(err) || myGen !== requestGeneration) return;
      state.screen = 'invalid_receipt';
      render();
      focusHeadlineOnFailure();
    }
  }

  // Primary CTA router
  primaryCtaBtn.addEventListener('click', () => {
    switch (state.screen) {
      case 'initial':
        discardPendingWalletConnect();
        state.flowOrigin = 'sample';
        state.screen = 'sample_input';
        render();
        break;

      case 'sample_input':
        void runSampleCheckAndIssue();
        break;

      case 'order_input':
        void runOrderCheckBothChains();
        break;

      case 'order_confirm_quote':
        if (!state.pendingQuote) {
          state.screen = 'order_input';
          render();
          break;
        }
        void runOrderSign();
        break;

      case 'receiver_blocked':
        state.inlineError = '';
        state.screen = state.flowOrigin === 'order' ? 'order_input' : 'sample_input';
        render();
        break;

      case 'checking':
        abortInFlight();
        state.screen =
          state.flowOrigin === 'verify'
            ? 'recheck_consent'
            : state.flowOrigin === 'order'
              ? 'order_input'
              : 'sample_input';
        render();
        break;

      case 'sample_issued':
        if (state.receiptJson) downloadReceipt('zecseal-request.json', state.receiptJson);
        break;

      case 'order_issued':
        if (state.showAckPanel) {
          void runSignAck();
        } else if (state.receiptJson) {
          downloadReceipt('zecseal-request.json', state.receiptJson);
        }
        break;

      case 'ack_signed':
        if (state.receiptJson) downloadReceipt('zecseal-ack.json', state.receiptJson);
        break;

      case 'open_file':
      case 'invalid_receipt':
        fileInput.value = '';
        fileInput.click();
        break;

      case 'local_valid':
      case 'reference_missing':
      case 'different_order':
      case 'details_differ':
        if (state.screen === 'details_differ' && state.flowOrigin === 'sample' && state.issuedMRef) {
          void runCheckSampleDetails(false);
        } else {
          void runCompareReferenceOrDetails();
        }
        break;

      case 'recheck_consent':
        void runRecheckPublicRecords();
        break;

      case 'request_matches':
      case 'details_match':
        void runTamperOneByte();
        break;

      case 'tamper_failed':
        void runRestoreOriginal();
        break;

      case 'ack_matches':
        toggleDisclosure('evidence');
        break;

      case 'public_disagree':
      case 'single_source':
      case 'historical_unavailable':
      case 'issuance_unavailable':
      case 'price_unavailable':
        if (state.flowOrigin === 'verify') {
          void runRecheckPublicRecords();
        } else if (state.flowOrigin === 'order') {
          void runOrderCheckBothChains();
        } else {
          void runSampleCheckAndIssue();
        }
        break;
    }
  });

  // Header & Footer buttons
  brandResetBtn.addEventListener('click', () => fullWipe('initial'));
  headerOpenBtn.addEventListener('click', () => {
    detachWallet();
    compareGen++;
    state.disclosure = 'none';
    state.screen = 'open_file';
    render();
  });
  footerHowBtn.addEventListener('click', () => toggleDisclosure('how'));
  footerPrivacyBtn.addEventListener('click', () => toggleDisclosure('privacy'));

  // File picker & drag-and-drop: read raw ArrayBuffer/Uint8Array so UTF-8 BOM is rejected; 0 network calls
  fileInput.addEventListener('change', () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    handleSelectedReceiptFile(file);
  });

  document.addEventListener('dragover', (e) => {
    e.preventDefault();
  });
  document.addEventListener('drop', (e) => {
    e.preventDefault();
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    handleSelectedReceiptFile(file);
  });

  // Immediate DOM/file clear + worker terminate on tab leave / unload / BFCache restore
  const wipeImmediateOnLeave = () => {
    detachWallet();
    abortInFlight();
    revokeAllObjectUrls();
    destroyUfvkFrame();
    clearSensitiveDomImmediate();
    workerBridge.terminateAndWipe({ immediate: true });
    state = createInitialState();
  };
  window.addEventListener('pagehide', wipeImmediateOnLeave);
  window.addEventListener('beforeunload', wipeImmediateOnLeave);
  window.addEventListener('pageshow', (e) => {
    if (e.persisted) {
      fullWipe('initial');
    }
  });

  // Initial mount — zero network calls!
  render();
}
