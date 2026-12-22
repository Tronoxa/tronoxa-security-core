# Verify the security core used by a store build

Resolve the `v1.0.5` source commit from its release tag and check it against the workflow attestation. The mobile source reference is `e70c1269374e23719635fdb0c89d11643bb61bc1`. The public release subjects are archives and their checksum manifest. A store AAB, Play-delivered APK, iOS build and active OTA bundle are separate artifacts.

## Verify the public release

In an empty directory, use a current GitHub CLI with artifact attestation support. Check the manifest's attestation against the repository, build workflow and source commit, then verify every listed archive.

```sh
source_commit=$(gh api repos/Tronoxa/tronoxa-security-core/commits/v1.0.5 --jq .sha)
gh release download v1.0.5 --repo Tronoxa/tronoxa-security-core \
  --pattern SHA256SUMS --pattern '*.tgz' --pattern '*.tar.gz' --pattern '*.sigstore.json'
gh attestation verify SHA256SUMS --repo Tronoxa/tronoxa-security-core \
  --bundle tronoxa-security-core-${source_commit}.sigstore.json \
  --signer-workflow Tronoxa/tronoxa-security-core/.github/workflows/build.yml \
  --source-digest ${source_commit}
sha256sum --check SHA256SUMS
```

In a checkout of the same tag, run `npm run verify:provenance` to check the published file manifests. Review the [mobile source mapping](../PUBLISHED_SCOPE.md#source-mapping) and [BSC package reference](BSC_PROVENANCE.md). The GitHub attestation identifies the workflow and source of its subjects. None of the public v1.0.5 subjects identifies a store binary.

## Match a particular Google Play installation

| Evidence | Producer | Verification |
| --- | --- | --- |
| Package ID, versionCode, application and core commits, build inputs and uploaded AAB digest | Mobile release pipeline | Verify a signed build statement binding these values to the AAB. Compare the upload receipt and calculate the digest on the retained AAB. |
| Delivered APKs and signing certificate | Google Play / device | Record the installed version and each delivered split APK. Verify their signatures against the app-signing certificate for that release. Google generates device-specific APKs from the AAB. |
| Native core and embedded bundle | Mobile build and delivered APKs | Record digests by ABI and bundle and compare the extracted matching components from the AAB and the device splits, accounting for documented delivery transformations. |
| Running update | Device and update release pipeline | Record platform, runtime version and whether the embedded bundle or an OTA ran. For an OTA, bind its update ID and bundle/assets digests to an independently verified build statement. |

For an authorized test device installed from Play, these commands identify the version and split paths. Pull each returned APK and use the Android SDK build tools on it.

```sh
adb shell dumpsys package com.tronoxa.app | grep versionCode
adb shell pm path com.tronoxa.app
# Repeat using each path printed above, without the package: prefix.
adb pull "$DEVICE_APK_PATH" "$LOCAL_APK"
apksigner verify --verbose --print-certs "$LOCAL_APK"
```

Compare the certificate SHA-256 fingerprint to the Play **app signing** certificate for the device and signing-key generation. The upload certificate identifies a different stage. [Google Play App Signing](https://developer.android.com/studio/publish/app-signing)

For iOS, bind the App Store build number, application commit, native component evidence and applicable OTA identity to the retained build submission. Record each platform independently. A byte-for-byte full-app claim requires the full source and build inputs plus a reproducible comparison or independent access to verify them. For this release the store mapping is **unverified** until the mobile release owner supplies that evidence.
