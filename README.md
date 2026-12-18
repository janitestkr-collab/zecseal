# ZecSeal

**Check a shielded ZEC payment request against a BNB Chain order without sharing wallet history.**

- **Live App:** https://zecseal.quiet-ledger-27a12e8884b5.workers.dev (Cloudflare Workers Static Assets, Version `8ed18603-4b21-4003-81c7-b996d160739d`, deployed from audited commit `96bfb93b2e42618323c3168e82f452d6b41e8f16`)
- **No wallet, login, or gas required** for the sample walkthrough (`Create a sample receipt`).

ZecSeal is a static, client-side TypeScript web application and MIT protocol core built for the **Shielded Labs × NoirWallet — Bringing ZEC to BNB Chain** track. It lets a merchant quoting an order in wrapped BNB (`WBNB`) derive a deterministic single-pool reference amount from PancakeSwap V2, check the Chainlink `BNB / USD` feed, cross-check public Zcash block and tree states across two independent gRPC-Web servers, and issue a portable JSON receipt whose signature can be independently verified in another browser using `@noir-wallet/sdk`.

## What ZecSeal Verifies — and What It Does Not

- **Verifies:**
  - ZIP-316 Rev 0 Unified Address inspection (blocking issuance if any transparent `0x00` P2PKH or `0x01` P2SH receiver is present).
  - Exact BigInt PancakeSwap V2 single-pool fee quote (`0.25%` fee, `1%` reserve cap, `24h` reserve freshness, `1h` Chainlink freshness) at a pinned BNB Chain block (`chainId = 56`).
  - Matching public Zcash `CompactBlock` and `TreeState` observations across two mainnet gRPC-Web providers (`zjs.zec.rocks` and `zcashwebrpc.deltarpc.com`).
  - Dual secp256k1 low-S signature verification via `@noir-wallet/sdk/chains/zcash` (`verifyMessageSignature`) and `@noble/curves/secp256k1`.
  - Exact comparison against a separately saved memo reference (`M`), optional private order-detail comparison (URI + BSC account + WBNB wei), and optional same-tab merchant acknowledgment (`ackSig`).
- **Does not prove:**
  - Payment settlement, note decryption, sender or address ownership, double-spend prevention, BSC trade execution, bridge custody, exchange-rate guarantees, consensus verification, zero-knowledge proofs, or anonymity.
  - **A receipt verifies a signed statement. Confirm payment in your own wallet.**
  - Exported JSON receipts omit addresses, amounts, raw memos, and wallet keys, but do expose public block snapshots, a one-time public key, commitments, and signatures (copies of the same receipt are linkable). Public RPC providers can observe your IP, timestamp, and requested block heights.

## Architecture & Security Boundaries

1. **Static Client-Side App (`dist/`, `wrangler.jsonc`, `public/_headers`)**: Plain Vite + strict TypeScript + plain CSS. Zero React, zero server/Worker execution code, zero KV/DB, zero external fonts/CDNs/QR services, zero sourcemaps.
2. **Public Observation Module (`src/core/zcash-rpc.ts`, `src/core/bsc-rpc.ts`)**: Strictly allowlisted to five HTTPS hosts:
   - Zcash gRPC-Web: `https://zjs.zec.rocks`, `https://zcashwebrpc.deltarpc.com`
   - BNB Chain JSON-RPC 2.0: `https://bsc-dataseed.bnbchain.org`, `https://bsc-rpc.publicnode.com`, `https://bscrpc.pancakeswap.finance`
   - Zero network requests occur before explicit user action; fixed contract addresses and calldata only; `credentials: 'omit'`, `redirect: 'error'`, `cache: 'no-store'`, 6-second timeout, generation cancellation.
3. **Private Local Processing (`src/worker/crypto.worker.ts`, `src/ufvk/ufvk.html`)**:
   - All private order commitments, URI parsing, ephemeral signing, and receipt signature checks run inside a dedicated Web Worker served with `Content-Security-Policy: ... connect-src 'none'`.
   - Offline viewing-key inspection runs inside an isolated static sandboxed iframe (`sandbox="allow-scripts"`, hash-locked CSP, `connect-src 'none'`, zero `postMessage`).
   - Memory-only state wiped on reset, input edit, file open, `pagehide`, `beforeunload`, and BFCache `pageshow`.

## Noir Wallet SDK Integration

ZecSeal pins `@noir-wallet/sdk@2.1.0` (MIT) directly:
- **Core verification**: imports `verifyMessageSignature` from `@noir-wallet/sdk/chains/zcash` and cross-checks with `@noble/curves/secp256k1` while enforcing uncompressed 65-byte `pk`, header byte `27..30`, canonical low-S, and never exposing `recoveredAddress`.
- **Optional read-only address import (`src/wallet/noir.ts`)**: uses `getNoirWallet()` only when the user clicks `Read from Noir Wallet`, reading `.zcash.getAddresses().shielded` after checking `.zcash.getAccounts()` / `.zcash.connect()`, discarding transparent addresses, and never calling `signMessage`, `exportViewingKey`, `sendTransaction`, `shieldFunds`, `switchNetwork`, or CAIP-25/27 session methods.
- **Excluded adapter**: `@rhea-finance/zcash-wallet-adapter` (https://github.com/NoirWallet/zcash-wallet-adapter) is excluded pending a project license decision.

## Receipt Format (`v = "1"`)

UTF-8 JSON (`<= 4 KiB`, no BOM, flat string fields, strict duplicate/escape/prototype rejection):

```json
{
  "v": "1",
  "mode": "sample",
  "kind": "request",
  "z": "<216 lowercase hex chars (108B Zcash snapshot)>",
  "b": "<464 lowercase hex chars (232B BNB Chain snapshot)>",
  "k": "<64 lowercase hex chars (32B SHA-256 order commitment)>",
  "pk": "<130 lowercase hex chars (65B uncompressed ephemeral secp256k1 pubkey)>",
  "requestSig": "<130 lowercase hex chars (65B header 27..30 || r || low-S)>"
}
```

Live merchant acknowledgments (`mode: "order"`, `kind: "ack"`) append `"ackSig"` signed by the same ephemeral order key over `ZecSeal/v1/ack/<SHA-256(D("ack") || M || requestSig)>`.

## Quick Start & Verification

Requires Node.js 22+ (tested on Node 24).

```bash
npm install
npm run typecheck
npm test              # Offline deterministic unit suite T01-T77 (node --test; T01-T60 core + T61-T77 regressions)
npm run build         # Production static bundle + hash-locked ufvk.html CSP
npm run audit:licenses # Dependency graph, MIT license, bundle & Rhea-zero audit
npm run smoke:live    # Read-only mainnet smoke test (Zcash x2 + BSC x3 + Router check)
npm run preview       # Serve dist/ locally on http://127.0.0.1:4173
```

## Live Deployment Verification (`2026-12-18T19:06 UTC`)

Verified against the deployed origin `https://zecseal.quiet-ledger-27a12e8884b5.workers.dev` (zero wallet extensions, zero stored state, zero funds moved, zero deployed contracts):

- **HTTP & CSP Headers (12 routes):** Single `Content-Security-Policy` header per route (`cspCount = 1`), `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and `Permissions-Policy`. `/` (`200`, `frame-ancestors 'none'`), `/index.html` (`307 -> /`), `/ufvk` (`200`, detached hash-locked CSP with `connect-src 'none'`, `frame-ancestors 'self'`), `/ufvk.html` (`307 -> /ufvk`), `/workers/crypto.worker-Bl8_5ElI.js` (`200`, detached `connect-src 'none'`), `/LICENSE` (`200`), `/THIRD-PARTY-NOTICES.md` (`200`), `/_headers` (`404`), `/does-not-exist-check` (`404`).
- **Chrome (L01–L04, L06, L08):** `0` external requests before user click and during mixed-UA blocking; `96` allowlisted requests total (`zjs.zec.rocks`, `zcashwebrpc.deltarpc.com`, `bsc-dataseed.bnbchain.org`, `bsc-rpc.publicnode.com`); `0` console/page/CSP errors. Live sample issuance captured Zcash block `#3690708`, BNB Chain block `#140118300`, reserves `0.154929929776059668 ZEC / 0.229405179368887002 WBNB`, Chainlink `BNB/USD` `$443.92966976` (`2026-12-18T19:06:48 UTC`), reference `0.00068002 ZEC ($0.44 ref)`, `1,125 B` receipt, ephemeral `pk` rotation across two issuances, opaque-origin (`null`) `/ufvk` sandboxed iframe inspection (`3` synthetic items), 1-byte tamper/restore (`0` extra requests, focus shifted to headline), `0px` horizontal overflow at `1440×900`, `1280×800`, `390×844`, and `360×780`, `0` running animations under `prefers-reduced-motion: reduce`, and clean empty storage after reset.
- **Microsoft Edge (L05, L07):** Receipt issued in Chrome opened in a fresh Edge session as `Signature valid` (`0` requests); mismatched 43-char reference returned `Different order` (`0` requests); matching reference + explicit recheck passed live historical verification (`Request matches`). Blocking `bsc-rpc.publicnode.com` surfaced `One source responded` and passed after consenting to `Retry with bsc-dataseed.bnbchain.org`. Blocking one Zcash host surfaced `One source responded`; blocking both surfaced `Historical data unavailable` (`0` false matches; `158` total requests strictly within the 5-host allowlist; `0` console/page errors).
- **Screenshots (captured directly from the live origin):**

| Landing (`1440×900`) | Mixed UA Blocked (`1440×900`) |
| --- | --- |
| ![ZecSeal landing](docs/evidence/desktop-1440-initial.png) | ![Mixed transparent receiver blocked](docs/evidence/desktop-1440-blocked.png) |

| Sample Receipt Issued (`1440×900`) | Live Evidence Drawer (`1440×900`) |
| --- | --- |
| ![Sample receipt ready](docs/evidence/desktop-1440-issued.png) | ![Live evidence drawer](docs/evidence/desktop-1440-evidence.png) |

| 1-Byte Tamper (`1440×900`) | 1-Byte Tamper Mobile (`390×844`) |
| --- | --- |
| ![Signature failed desktop](docs/evidence/desktop-1440-tamper.png) | ![Signature failed mobile](docs/evidence/mobile-390-tamper.png) |

- **Unverified Environments:** Chrome and Microsoft Edge are both Chromium-based; non-Chromium engines (Firefox, WebKit, real iOS Safari), the live Noir Wallet browser extension, and real funded on-chain payments were not tested on this host.

## License

MIT — see [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
