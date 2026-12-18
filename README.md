# ZecSeal

**Check a shielded ZEC payment request against a BNB Chain order without sharing wallet history.**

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
npm test              # Offline deterministic unit suite T01-T60 (node --test)
npm run build         # Production static bundle + hash-locked ufvk.html CSP
npm run audit:licenses # Dependency graph, MIT license, bundle & Rhea-zero audit
npm run smoke:live    # Read-only mainnet smoke test (Zcash x2 + BSC x3 + Router check)
npm run preview       # Serve dist/ locally on http://127.0.0.1:4173
```

## License

MIT — see [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
