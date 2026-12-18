# Contributing to ZecSeal

Thank you for your interest in contributing to ZecSeal.

## Scope & Design Principles

- **Client-side & static only**: ZecSeal ships static HTML, CSS, SVG, and TypeScript bundles with zero server code, zero database/KV storage, zero telemetry, and zero third-party CDNs or fonts.
- **Permissive MIT licensing**: All runtime dependencies and test vectors must carry compatible permissive licenses (MIT / BSD / ISC / Apache-2.0) and be documented in `THIRD-PARTY-NOTICES.md`. Do not add `@rhea-finance/zcash-wallet-adapter` or any package with an undecided license.
- **Protocol honesty**: Never claim payment settlement, note decryption, consensus verification, zero-knowledge proofs, or leak-free anonymity. Keep proof boundaries explicit.
- **No private data**: Never commit seeds, spending keys, viewing keys from live wallets, user addresses, or local machine paths.

## Code Style

- TypeScript strict mode (`npm run typecheck`) with explicit integer bounds (`BigInt` for chain amounts and reserves, `Uint8Array` for binary codecs).
- Follow ZIP-316, ZIP-321, ZIP-302, and librustzcash style conventions for protocol clarity and explicit error categorization (invalid vs. unsupported vs. resource limit).
- Plain CSS using `:root` tokens only (`overflow-x: clip`, `:focus-visible`, `prefers-reduced-motion`).

## Development & Verification

```bash
npm install
npm run typecheck
npm test
npm run build
npm run audit:licenses
```

Every protocol or codec change should add or update deterministic offline unit tests in `tests/zecseal.test.mjs` and verify zero regressions across `T01–T60`.
