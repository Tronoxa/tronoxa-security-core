# TRONOXA Security Core

[![Security](https://github.com/Tronoxa/tronoxa-security-core/actions/workflows/security.yml/badge.svg)](https://github.com/Tronoxa/tronoxa-security-core/actions/workflows/security.yml)
[![Reproducible packages](https://github.com/Tronoxa/tronoxa-security-core/actions/workflows/build.yml/badge.svg)](https://github.com/Tronoxa/tronoxa-security-core/actions/workflows/build.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Tronoxa/tronoxa-security-core/badge)](https://scorecard.dev/viewer/?uri=github.com/Tronoxa/tronoxa-security-core)
[![SPDX SBOM](https://github.com/Tronoxa/tronoxa-security-core/actions/workflows/sbom.yml/badge.svg)](https://github.com/Tronoxa/tronoxa-security-core/actions/workflows/sbom.yml)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-blue.svg)](LICENSE)

This repository publishes the security-sensitive wallet code used by TRONOXA for independent inspection. It contains TRON key derivation, encrypted-vault handling, transaction validation and local signing, plus the **actual BEP-20/BSC core package and mobile integration code** used by the application.

It is not the complete TRONOXA product. UI, branding, pricing, order orchestration, deployment configuration and unrelated backend business logic remain outside this repository. The published security files are open source under MPL-2.0; the vendored BSC package retains Apache-2.0.

## Official identity

- Official website: [tronoxa.com](https://tronoxa.com/)
- Security & Transparency: [tronoxa.com/security](https://tronoxa.com/security)
- Verified official accounts: [tronoxa.com/official-links](https://tronoxa.com/official-links)
- Google Play: [TRONOXA](https://play.google.com/store/apps/details?id=com.tronoxa.app)
- [Latest public release](https://github.com/Tronoxa/tronoxa-security-core/releases/latest), including `SHA256SUMS` and GitHub Build Provenance

Only the website, store listing and accounts linked above should be treated as official TRONOXA identities.

## TRON Energy and Stake 2.0

TRON smart-contract execution consumes on-chain resources. TRC-20 transfers commonly require Energy; when sufficient Energy is unavailable, the TRON protocol may burn TRX for execution costs. TRONOXA's integrated Energy flow is a resource optimization, not custody or an off-chain substitute for the transaction:

1. **Request:** the app requests Energy for the user's public TRON address and the expected resource requirement. No recovery phrase or private key is transmitted.
2. **On-chain delegation:** the resource pool delegates Energy to that public address using TRON Stake 2.0 resource delegation. Delegation does not grant control of the account or signing authority.
3. **Execution:** the user reviews and signs the TRC-20 transfer locally. The signed transaction is broadcast to TRON and consumes available delegated resources according to protocol rules.
4. **Local security:** keys remain on the user's device throughout the flow. TRONOXA cannot reconstruct the wallet, approve the transfer or sign on the user's behalf.

## Mobile security snapshot in 1.0.6

This release covers the native review data, authorization for energy-assisted TRON transfers, biometric checks, BEP-20 preflight reuse and pending-transfer recovery. The standalone JavaScript API and the vendored BSC package retain their previous interfaces.

For eligible transfers the phone signs the reviewed USDT transfer locally and hands the signed transaction to the service before an energy payment is broadcast. The service can submit those exact bytes while the transaction is valid, even if the phone disconnects. The intended policy checks payment or sponsorship and energy availability before broadcast. Users rely on the service to enforce that timing and protect the temporary signed data. A signature alone cannot enforce those conditions.

The [mobile snapshot](integrations/mobile/) includes the Rust v3 vault, selected Android and iOS security bridges, migration checks, local transaction review, TRON routing and recovery of pending transfers. The [scope manifest](PUBLISHED_SCOPE.md) identifies the application revision. Compare files with the [mobile SHA-256 list](provenance/mobile-files.sha256). See [BSC integration](integrations/mobile-bsc/) for the corresponding native signer calls.

The JavaScript exports under `src/` retain the standalone API for existing consumers. The deployed mobile vault uses native code. Run `npm test` for the standalone and mobile routing suites. To run the Rust tests separately, set `CARGO_TARGET_DIR` outside the snapshot and run `cargo test --locked --manifest-path integrations/mobile/native/wallet-vault/Cargo.toml`.

## Security architecture

```mermaid
flowchart TD
    Entropy["OS cryptographic entropy"] --> Phrase["BIP-39 recovery phrase"]
    Phrase --> Tron["TRON path m/44'/195'/0'/0/index"]
    Phrase --> Bsc["BSC path m/44'/60'/0'/0/index"]
    Tron --> Vault["AES-256-GCM encrypted vault"]
    Bsc --> Vault
    Vault --> Auth["PIN / device authorization"]
    Auth --> Sign["Callback-scoped local signer"]
    Sign --> Verify["Verify signed fields and hash"]
    Verify --> Relay["Broadcast signed bytes only"]
```

### Client-side keys

- Recovery phrases follow BIP-39. TRON accounts use the SLIP-44 coin type 195 path `m/44'/195'/0'/0/index`.
- BSC accounts use the Ethereum-compatible coin type 60 path `m/44'/60'/0'/0/index`.
- Private keys and recovery phrases are derived and used on the device. They are never required by the TRONOXA backend, RPC provider or relay.
- The native vault encrypts wallet material using AES-256-GCM. See the [vault implementation](integrations/mobile/native/wallet-vault/src/vault.rs) and platform device-key adapters.
- The mobile signer uses native wallet handles for local authorization. The standalone JavaScript API has different memory and storage boundaries. JavaScript cannot guarantee physical erasure of sensitive data.

### Non-custodial and “zero-knowledge” boundary

TRONOXA is non-custodial: the service has no wallet-secret database and cannot reconstruct a wallet or sign a transaction. A backend exists for non-secret functions such as authenticated RPC relay, notifications and product services, but it receives public addresses, transaction hashes and already-signed raw transactions—not seed phrases or private keys.

“Zero-knowledge” here describes this custody boundary; it does **not** claim use of a formal zero-knowledge proof protocol.

### TRON signing controls

- Transaction meaning is validated before signing.
- Imported/multisig transactions are restricted to reviewed contract types and operations.
- The signed transaction is recovered and checked before broadcast.
- TRC-20 transfers bind token contract, recipient and integer base-unit amount.

### BEP-20/BSC signing controls

The shipped BSC implementation is public in two layers:

- `packages/bsc-core/`: exact executable JavaScript and TypeScript declarations extracted from the vendored `@tronoxa/bsc-core@0.1.0` package used by the app.
- `integrations/mobile-bsc/`: exact application integration source at the recorded application commit, including signer authorization, RPC/relay allowlists, fee and balance guards, quote expiry, nonce coordination, signed-field verification, broadcast-hash comparison and pending-transaction recovery.

Mainnet/testnet chain IDs are closed to 56/97 and checked against RPC responses. BEP-20 transfers use a code-reviewed token allowlist and exact `transfer(address,uint256)` calldata; arbitrary approvals and arbitrary contract calls are out of scope. Only the signed raw transaction can be relayed.

See [BSC provenance](provenance/BSC_PROVENANCE.md) and [threat model](packages/bsc-core/THREAT_MODEL.md).

## Wallet interoperability

A valid 12-word BIP-39 recovery phrase is portable. Importing it into TronLink, Trust Wallet or another TRON wallet that uses the same TRON derivation path should reproduce the same TRON account. BSC wallets must use the coin-type-60 path above. Always verify the first public address before transferring funds; wallets that choose a different account index or derivation path can display a different address from the same phrase.

Never paste a funded recovery phrase into a website, issue, test, screenshot or support chat.

## Install and validate

Requirements: Node.js 20+ and npm.

```bash
git clone https://github.com/Tronoxa/tronoxa-security-core.git
cd tronoxa-security-core
npm ci
npm run build
npm test
npm run verify:provenance
npm run test:package
npm run pack:release
```

These checks use synthetic fixtures only and do not connect to a funded wallet.

### Package 1.0.6

Use `npm run pack:release` to build the distributable archive under `artifacts/`. The packaging script stages the reviewed production dependencies separately after the standard install. The packaged archive bundles TronWeb and its reviewed dependency tree, including ws 8.23.1, axios 1.20.0 and semver 7.8.6. npm only applies overrides from the consuming project's root. The package check installs the archive in an empty project and checks the versions resolved by ethers and TronWeb. Bundled third-party code retains its upstream licenses. Rebuild the package when updating these dependencies.

### TRON relay and local signing

With the default mainnet endpoint, transient failures during transaction construction or signature-weight lookup can use the TRONOXA relay once. A rate-limited primary broadcast (HTTP 429) checks the signed transaction ID through the relay before forwarding the same unexpired signed data. A visible transaction is not sent again. Signing errors and rejected transactions do not trigger a new signature. Custom networks and custom API endpoints do not use this public relay.

The relay can see transaction details, including public addresses, amounts and signatures. The signing key and recovery phrase stay with the local signer. The backend supplies any upstream provider credentials. Do not embed secrets in public environment variables or URLs.

The optional route callback on `sendTrxPayment` and `sendTrc20Transfer` reports the route. If broadcast status is uncertain, reconcile the original transaction ID before initiating another payment. The mobile snapshot includes the persistent TRC-20 outbox in AsyncStorage. The standalone example has no persistent outbox. See [recovery data and retention](PUBLISHED_SCOPE.md#tron-transfer-recovery).

## Supply-chain verification

- The [OpenSSF Scorecard workflow](.github/workflows/scorecard.yml) publishes independently consumable repository-security results and uploads SARIF to GitHub code scanning.
- The [SPDX SBOM workflow](.github/workflows/sbom.yml) generates an SPDX 2.3 software bill of materials directly from the committed npm lockfile and retains it as workflow evidence.
- Third-party GitHub Actions are pinned to full commit SHAs to reduce mutable-tag supply-chain risk.
- Security researchers can use the private disclosure process and good-faith guidance in [SECURITY.md](SECURITY.md). Public credit is recorded only with consent in [Security Acknowledgements](SECURITY_ACKNOWLEDGEMENTS.md).

## Reproducible package verification

Tag builds create deterministic source/package archives, generate `SHA256SUMS` and attach them to the matching GitHub Release. To verify a downloaded artifact:

```bash
sha256sum --check SHA256SUMS
```

The exact BSC archive currently vendored by the application has:

```text
SHA-256  d0f0989fcf708d6f4bd85a28b82e47b11db7124a45c752c38404c2c3f03119df
Git blob ef0a047e9208b3421bb3c8ec2107b407b369c506
```

The extracted public files are independently covered by [bsc-files.sha256](provenance/bsc-files.sha256).

## Scope and trust claims

- Source publication and automated scanning improve verifiability; they do not prove the absence of vulnerabilities.
- No independent paid audit is claimed. Automated reports are evidence, not an audit certificate.
- Follow the [store build verification procedure](provenance/STORE_VERIFICATION.md) to relate a release archive, mobile build and active OTA update.
- Current source fidelity and exclusions are recorded in [PUBLISHED_SCOPE.md](PUBLISHED_SCOPE.md).

## Reporting vulnerabilities

Do not disclose wallet-impacting issues publicly before a fix is available. Follow [SECURITY.md](SECURITY.md) and use GitHub private vulnerability reporting.

## License

TRON security and mobile-integration files are licensed under [MPL-2.0](LICENSE). The exact BSC core snapshot under `packages/bsc-core/` is licensed under its included [Apache-2.0 license](packages/bsc-core/LICENSE).
