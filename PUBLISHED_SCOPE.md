# Security Core 1.0.6 source scope

The mobile reference is TRONOXA application commit `242bb226f0f63a9b3aea722e592f22041a4c43f9`. The commit identifies the source reviewed here. It does not establish which version is running on a device.

## Source mapping

| Public source | Application path under `apps/mobile/` | Verification |
| --- | --- | --- |
| `integrations/mobile/` | Same relative path | Every file in [mobile-files.sha256](provenance/mobile-files.sha256) is byte-identical |
| `integrations/mobile-bsc/` | `src/bsc/` | Entire integration directory, byte-identical |
| `src/security/{app-security,transaction-validation}.ts` | Same paths | Byte-identical |
| `src/signing/signed-transaction.ts` | `src/lib/signed-transaction.ts` | Byte-identical |
| `src/permissions/` | `src/permissions/` | Byte-identical contract types, operations codec, permission types and validator |
| `packages/bsc-core/` | `vendor/tronoxa-bsc-core-0.1.0.tgz` | Extracted package excluding source maps, covered by [BSC provenance](provenance/BSC_PROVENANCE.md) |

## Mobile vault and relay

The native Rust sources cover encrypted storage, migration from the v2 format, transaction decoding, review and signing. Selected Android and iOS sources show device-key access, local verification, foreground policy and the native bridge. The three-minute native grace window is separate from the app's two-minute background authentication and home reset. The app shell and its navigation are outside this snapshot.

The mobile TRON code includes the direct route, fallback policy and pending transfer outbox. On a rate-limited broadcast, the wallet checks visibility by transaction ID before it can forward the same unexpired signed transaction. The tests simulate ambiguous responses and recovery. The relay can see signed transfers and public transaction details.

## Energy-assisted review

The Rust review presentation and platform transaction summaries expose the decoded transaction fields for review. The native energy plan binds a specific transfer to its payment or sponsorship. A signed TRON transfer can be sent to the service for temporary custody and submission even when the phone is offline. Possession of these bytes allows submission of that transaction until it expires. The backend enforces the intended order of payment, resource checks and submission. This public snapshot excludes the backend and cannot establish its behavior. Device secrets and wallet signing keys stay on the device.

## Dependency scope

The standalone package pins Axios 1.22.0 for TronWeb. The mobile application at the recorded commit has a separate dependency lock. The source comparisons above apply only to the listed files. Package audit results do not cover the application or backend dependency trees.

## Compatibility and limits

The standalone entry point under `src/` retains the JavaScript wallet helpers and v2 codec for compatibility. The v2 reference in `src/wallet/storage.ts` also illustrates foreground expiry. The current mobile entry points are in `integrations/mobile/src/wallet/`. The standalone signing example uses a restricted relay and has no persistent mobile outbox.

This release includes reviewable security components and synthetic tests. It excludes general UI, branding, commercial logic, provider configuration, deployment credentials, user data and store signing material. The bridges depend on the application and platform SDKs. The snapshot alone cannot build the full mobile app. Checksums and attestations identify the release files, without certifying an installed app or replacing an independent audit.

## Evidence for the 1.0.6 snapshot

Resolve the public source commit from the `v1.0.6` tag. The application reference at the top of this document identifies the source for each row. Store build and OTA identity require [separate evidence](provenance/STORE_VERIFICATION.md).

| Property | Implementation | What a reviewer can check |
| --- | --- | --- |
| Wallet creation and derivation | [Create](integrations/mobile/native/wallet-vault/src/snapshot/operations.rs), [derive](integrations/mobile/native/wallet-vault/src/account.rs) | [Wallet operation tests](integrations/mobile/native/wallet-vault/src/wallet_ops_tests.rs) cover generated and derived accounts. Randomness quality on a particular device is outside this functional test. |
| Secret buffer lifetime | [Vault](integrations/mobile/native/wallet-vault/src/vault.rs), [FFI release](integrations/mobile/native/wallet-vault/src/ffi.rs), [Android JNI](integrations/mobile/native/wallet-vault/android/vault_jni.cpp), [Apple bridge](integrations/mobile/native/wallet-vault/apple/WalletRuntimeStore.swift) | Trace ownership through decryption, review, signing and disclosure. [ABI tests](integrations/mobile/native/wallet-vault/src/abi_tests.rs) check returned values. |
| Migration after interruption | [Crash tests](integrations/mobile/native/wallet-vault/src/crash_tests.rs) | Interrupt a synthetic migration and reopen. Store-upgrade and hardware-backed key behavior require device tests. |
| Native review and BSC field binding | [Wire review](integrations/mobile/native/wallet-vault/src/wire_review.rs), [mobile signer](integrations/mobile-bsc/signer-session.ts), [signed-field comparison](packages/bsc-core/dist/src/transactions/prepare.js) | [Wire fixtures and tests](integrations/mobile/native/wallet-vault/src/wire_review_tests.rs) exercise chain, gas, recipient and amount decoding. Trace the call sequence below. |
| TRON ambiguous broadcast | [Mobile sender](integrations/mobile/src/lib/tron-transactions.ts), [routing tests](integrations/mobile/scripts/tron-build-fallback-smoke.cjs), [recovery tests](integrations/mobile/scripts/trc20-broadcast-recovery-smoke.cjs) | Simulate rate limiting and a lost response, then reconcile the original transaction ID. |

### Entropy and memory

On the Rust creation path, 12 words consume 16 bytes and 24 words consume 32 bytes. `OsRng.try_fill_bytes` requests randomness from the operating system through the locked rand_core/getrandom dependency. The locked backend, getrandom 0.2.17, uses the kernel getrandom interface on Android, with a device-file fallback on supported older targets, and CCRandomGenerateBytes on iOS. Failure aborts creation. The selected bytes go directly to BIP-39 mnemonic generation. Account derivation uses the normalized seed with an empty passphrase and BIP-32 paths `m/44'/195'/0'/0/index` for TRON and `m/44'/60'/0'/0/index` for BSC. These statements describe the application boundary. A claim about a particular hardware entropy source would require platform evidence.

AES-256-GCM protects the stored record. Decryption and signing require plaintext in process memory. Rust wraps the creation entropy, mnemonic seed, vault encryption key and decrypted record buffers in `Zeroizing`. The native ABI zeroizes its secret output on release through `tv_secret_free`. Android and iOS also clear selected temporary buffers in the platform bridges. These operations cover the buffers they own. Copies in platform strings, UI controls, clipboards, dependency internals and the standalone JavaScript helpers have separate lifetimes. A source review cannot certify complete erasure from device memory.

### From BSC confirmation to broadcast

At the reference application commit, the screen function `BscSendScreen.confirmAndSend` obtains wallet authorization, then calls `executeConfirmedQuote` with an adapter bound to the expected address. The public snapshot starts at that service boundary.

1. The [mobile send service](integrations/mobile-bsc/send-service.ts) builds a quote for BNB or the configured BEP-20 token. Before signing, it validates the quote, serializes sends for that account, checks the pending nonce, balances and the maximum fee. A direct BEP-20 transfer may reuse a matching preflight for up to 30 seconds. A changed nonce or increased maximum fee requires a fresh quote.
2. The [signer session](integrations/mobile-bsc/signer-session.ts) binds the wallet ID and expected address, serializes the unsigned transaction, and calls native `reviewAndSign` with its chain ID and bytes. Follow the [Android](integrations/mobile/native/wallet-vault/android/src/main/java/com/tronoxa/walletvault/WalletRuntimeModule.kt) and [iOS](integrations/mobile/native/wallet-vault/apple/WalletRuntimeModule.swift) entry points into Rust review. The [iOS authorization callback](integrations/mobile/native/wallet-vault/apple/WalletSigningReview.swift) and Android runtime can report progress before the signature is available. Only the matching request ID is sent to the UI. The application navigation and installed binary require separate verification.
3. The adapter verifies the recovered signing address. The BSC package decodes the signed transaction and compares sender, destination, chain ID, nonce, value, calldata, gas limit and fee fields against the prepared request. The mobile service persists signed bytes for recovery before broadcast. The [transport](integrations/mobile-bsc/relay-transport.ts) submits the raw signed transaction. Quote expiry limits when a quote can be signed. It does not impose a two-minute network expiry on signed BSC transfers.

### TRON transfer recovery

The mobile outbox uses AsyncStorage on the device. For a regular TRC-20 payment, its lookup key includes sender, contract, recipient, integer amount and permission ID. Its value is the serialized signed transaction, including transaction ID, contract data, signature and expiration. The sender writes this record before the first broadcast. This data reveals payment details, and someone holding the signed bytes can submit the same transaction while valid. Use synthetic records in tests and public reports.

After an ambiguous response the client retains the record. Recovery checks visibility by transaction ID. A rate-limited primary broadcast on the default mainnet route can query the relay and forward the same signed bytes if still eligible. The cutoff comes from the transaction's own expiration. The client removes the record on accepted or observed submission, a definitive rejection, or an expired transaction established absent by the recovery check. Uncertain expired records can remain pending. Inclusion, finality and submission are distinct observations. The standalone signing example has no equivalent persistent mobile outbox.

The relay receives the transaction ID on a lookup and signed transaction data on submission. On transport failure the mobile sender limits its diagnostic to the transaction ID and bounded transport details. At the reference application commit the TRON RPC pool records upstream outcome, latency, status and an optional error field and can warn about upstream failures. Those source observations do not establish production log contents or retention. To publish a retention statement, verify the deployed application, reverse proxy, telemetry sinks and upstream policy, then record the fields retained, retention period and verification date. Report categories and synthetic examples only.
