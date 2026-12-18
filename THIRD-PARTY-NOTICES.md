# Third-Party Notices

ZecSeal is licensed under the MIT License (see `LICENSE`). It uses the following runtime packages and public test vectors, all distributed under MIT licenses.

## Runtime Dependencies

### @noir-wallet/sdk (2.1.0)
- License: MIT
- Copyright (c) 2026 Noir Wallet contributors
- Registry tarball SHA-256: `00ed828aa425c9b7cf43c3cb00edd69e705d9299a08bff8e5299e232a24482d6`

### @noble/curves (1.9.7)
- License: MIT
- Copyright (c) 2022 Paul Miller (https://paulmillr.com)

### @noble/hashes (1.8.0)
- License: MIT
- Copyright (c) 2022 Paul Miller (https://paulmillr.com)

### bs58 (6.0.0)
- License: MIT
- Copyright (c) 2018 cryptocoinjs

### base-x (5.0.1)
- License: MIT
- Copyright (c) 2018 base-x contributors
- Copyright (c) 2014-2018 The Bitcoin Core developers

## Public Test Vectors

### zcash/zcash-test-vectors
- License: MIT (dual-licensed Apache-2.0 / MIT; used under the MIT License)
- Copyright (c) 2019-2026 Electric Coin Company and Zcash contributors
- Pinned commit: `6a879331667069e13b206aef42d8713fc9011ecf`
- Source: https://github.com/zcash/zcash-test-vectors
- Extracted columns: public Unified Addresses (`unified_address.json` `[5][6]` and `[29][6]`), public Unified Full Viewing Key (`unified_full_viewing_keys.json` `[11][5]`), and public F4Jumble byte pairs (`f4jumble.json`). Zero seeds or spending keys are included.

## Excluded Packages

- `@rhea-finance/zcash-wallet-adapter` (upstream repository: https://github.com/NoirWallet/zcash-wallet-adapter) is intentionally excluded from all dependencies, types, imports, fixtures, and styles because its README states that the project license and copyright holder are pending a maintainer decision.
