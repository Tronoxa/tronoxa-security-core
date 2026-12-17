# Security Core 1.0.4 source scope

The mobile reference is TRONOXA application commit `ebd42354d3fdfa80df383065c396e072b5000a3f`. The commit identifies the source reviewed here. It does not establish which version is running on a device.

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

## Compatibility and limits

The standalone entry point under `src/` retains the JavaScript wallet helpers and v2 codec for compatibility. The v2 reference in `src/wallet/storage.ts` also illustrates foreground expiry. The current mobile entry points are in `integrations/mobile/src/wallet/`. The standalone signing example uses a restricted relay and has no persistent mobile outbox.

This release includes reviewable security components and synthetic tests. It excludes general UI, branding, commercial logic, provider configuration, deployment credentials, user data and store signing material. The bridges depend on the application and platform SDKs. The snapshot alone cannot build the full mobile app. Checksums and attestations identify the release files, without certifying an installed app or replacing an independent audit.
