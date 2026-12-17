# Security Audit Report

> Evidence template and automated baseline — not an independent professional audit.

## Report metadata

| Field | Value |
| --- | --- |
| Project | TRONOXA Security Core |
| Scope | Published TRON and BSC/BEP-20 security code |
| Source commit | Filled automatically for a tagged report |
| Assessment date | Filled automatically |
| Assessor | GitHub Actions / named reviewer |
| Method | Build, tests, provenance verification, dependency audit, CodeQL and MobSFscan |

## Executive summary

At the time this template was prepared, local build, security smoke tests, BSC provenance verification and `npm audit` completed successfully, with **zero known high or critical dependency vulnerabilities in this public package lockfile**. This statement is deliberately limited to the tools, code and dependency graph listed here. It is not a guarantee that the wallet has zero vulnerabilities.

A release report may state “zero high-risk findings detected” only when its attached CI artifacts show zero open high/critical findings for the exact commit.

## Automated results

| Control | Result | Evidence |
| --- | --- | --- |
| TypeScript production build | Pass | CI job / build log |
| TRON transaction-substitution and multisig tests | Pass | `npm run test:signing` |
| Vault encryption/tamper/reinstall tests | Pass | `npm run test:vault` |
| BSC source/package provenance | Pass | `npm run verify:provenance` |
| Dependency audit | 0 high, 0 critical at template baseline | `npm audit --json` |
| CodeQL JavaScript/TypeScript | Pending CI artifact | GitHub code scanning |
| MobSFscan | Pending CI artifact | `mobsfscan.sarif` |
| Secret-pattern scan | Pending CI artifact | workflow log |
| Independent manual audit | Not performed | No claim made |

## Key-management review

- BIP-39 recovery material is created/validated client-side.
- TRON and BSC use explicit, chain-specific BIP-44 paths.
- The vault uses authenticated AES-256-GCM encryption with separate key/ciphertext storage boundaries.
- Private keys and phrases are not backend or RPC inputs.
- BSC signing is callback-scoped and binds the signer address to the expected wallet.
- Signed BSC transaction fields and locally derived hash are checked before/after broadcast.
- Mutable private-key byte buffers are overwritten when practical; JavaScript memory erasure remains a documented limitation.

## BEP-20 controls reviewed

- Chain ID restricted and verified against RPC.
- RPC method allowlist and HTTPS-only transport.
- Fixed code-reviewed token contract metadata.
- Exact ERC-20 transfer selector; no arbitrary approvals or calls.
- Integer base units and decimal precision enforcement.
- Recipient, amount, nonce, gas, fee and calldata verified after signing.
- Quote expiry/tamper binding and per-account nonce coordination.
- Unknown broadcast outcome retained for recovery rather than blind replay.

## Findings

| ID | Severity | Component | Description | Status |
| --- | --- | --- | --- | --- |
| — | — | — | No findings may be entered until supported by attached evidence | — |

## Residual risk

Automated SAST can miss design flaws, dependency behavior, native-platform weaknesses, malicious build infrastructure and device compromise. RPC availability and correctness, JavaScript memory retention, phishing, unsafe recovery-phrase handling, rooted devices and store-signing custody require operational controls beyond this repository.

## Approval

A release owner must replace all “Pending” fields, link immutable artifacts, record accepted residual risks and sign the report for the exact tag. Do not remove this disclaimer or market this template as a paid/independent audit.

## Local source verification on 2026-12-17

For public source `c77c374ca3b3018bfb923d0967818e0acdbfbcae`, the TypeScript build and `npm test` passed, including mobile TRC-20 recovery and checksum manifests (64 mobile and 46 BSC entries). A byte comparison against application commit `ebd42354d3fdfa80df383065c396e072b5000a3f` matched all 64 files under `integrations/mobile/` and all 14 under `integrations/mobile-bsc/` to their application paths. The host Rust suite passed all 27 tests with `cargo test --locked --manifest-path integrations/mobile/native/wallet-vault/Cargo.toml`. The three release archive hashes matched the attested checksum manifest. This review covered source and release archives. Device behavior, store binary identity and production logging retention remain unverified.

## Proposed independent assessment

The following scope is available for commissioning. Appointment of an assessor, dates, findings and retest results require separate evidence.

| Review area | Evidence requested from the assessor |
| --- | --- |
| Creation, import, disclosure and native key storage | Trace OS entropy and secret ownership across Rust, JNI, Swift and UI. Review clipboard and backup behavior on representative devices. |
| Upgrade and interrupted migration | Use synthetic mnemonic, imported-key and watch-only accounts from prior store versions. Interrupt each persistence phase and verify recovery of the same addresses. |
| Signing and OTA trust boundary | Follow decoded transaction bytes through local confirmation to the signature. Test authorization lifetime, BSC fee/nonce handling, TRON multisig and limits of the JS bridge. |
| Broadcast recovery and privacy | Exercise 429, ambiguous acceptance, expiry and reconnect on a test network. Inspect synthetic telemetry at the client, relay and proxy boundaries. |
| Distribution | Compare retained artifacts, native components and active update identity with the signed release evidence for a specific store build. |

Record the assessor, reviewed commits, platform/build IDs, dates, exclusions and test methods in the completed report. Disclose wallet-impacting findings privately through [SECURITY.md](SECURITY.md), then publish a redacted summary with remediation references and independent retest status. CodeQL, MobSFscan and Scorecard report automated checks. An SPDX SBOM inventories dependencies. Record the actual artifacts and commit for each result.
