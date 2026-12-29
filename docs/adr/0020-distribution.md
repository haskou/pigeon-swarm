<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0020 — Distribution: native binaries for five platforms, signing and store publication

- Status: **Proposed** (2026-10-24). It becomes Accepted when it has been reviewed for security and the questions of section 9 that block the first release (Q1 to Q5) are answered. In this ADR "the release owner" is the person who decides, opens an account or signs a release; "a user" of the product is an end user.
- Date: 2026-10-24
- Where the values are: **the values of this page are proposals and are in this ADR.** The order of distribution work (D1) is decided (direction of 2026-10-23, section 1).
- Rules this note relies on: one UI for desktop and web (ADR 0005 section 2.1) and the AGPL-3.0 licence (`LICENSE`); crates and dependency rules (ADR 0004 sections 13.1 and 13.2); local key protection (ADR 0002 section 2.1.1); risks and points to verify (threat model section 3.1)
- Inputs: ADR 0005 (web gates), ADR 0007 (`dx` and the desktop smoke test, T8), ADR 0008 (D1 macOS route, K4,
  Linux and Windows factors), ADR 0004 (crate graph, `platform`), ADR 0013 (OS random source on Android and iOS),
  the work on a reproducible release of the node image, on a pinned `dx` toolchain and on a node without Docker, `deny.toml` and `tools/dev/Dockerfile` (as they stand on 2026-10-24)
- Evidence: **no spike.** Sources are the vendor pages of section 10, read on 2026-10-24, and the repository files
  above. Store rules change often; every vendor fact below carries "(source n)" and is re-read by the packaging work that depends on it. Section 8 proposes the spikes that would turn the open build questions into measured ones.

Amended 2026-11-16: open point O1.
Amended 2026-11-22: section 3.1: the third-party notices file of each Linux binary is part of the release contents.
Amended 2026-12-05: section 1 states the repository as of 2026-12-05; the person who decides and signs a release is called the release owner; open point O1 closed (section 1 updated); no value changed.
Amended 2026-12-22: section 4.1: the macOS bundle is made without `dx`; the local bundle without an Apple signature.
Amended 2026-12-22: section 3.1: the client has a third-party notices file.

## 1. Context

The product ships a Dioxus client (`apps/client`, one crate, ADR 0004 section 13.1), an SDK with a Node.js binding, a CLI and a
node. The node is a Docker image (see the [node guide](../guide/node.md)) and its delivery without Docker is separate work, not decided yet; the SDK and CLI are not
store products. This ADR covers the **client** on five native platforms (macOS, Windows, Linux, Android, iOS) and on
the web, plus the one outcome all of them share: an artifact that a user can check against our source.

Direction of 2026-10-23: native binaries come first, and the web is lower priority.
Read narrowly, as this ADR does (question Q1 asks to confirm it), it changes the **order of distribution work** only.
ADR 0005 stays: the web is in v1 behind its six gates and flow F24 stays in the success criterion (ADR 0005 section 2.1).

What the repository has today (2026-12-05): a Debian bookworm dev image pinned by digest (`tools/dev/Dockerfile`), Rust 1.99.1,
the `wasm32-unknown-unknown` target and the Windows and macOS standard libraries used for compile checks, `cargo-deny`, no
Android or iOS toolchain, a CI gate (`.forgejo/workflows/group-run.yml`, `docs/dev.md`), and a client crate
(`apps/client`) that is a placeholder with no Dioxus code yet. So this ADR plans; it cannot measure.

Constraints that shape every choice:

- Priorities are security, then usability (the project's priorities). A signed binary that nobody can verify against source adds
  little for a messenger; the build must be checkable (section 4).
- "No URLs of our own" for bootstrap: the product should not need a server of ours to start. A self-update
  channel or a download host is the first thing that would break this, so section 5 and Q6 leave it to the release owner.
- Only `crates/crypto` depends on cryptographic libraries (ADR 0004 section 13.2). Any updater that verifies a signature is
  therefore either inside `crypto` (a custom construction, threat model section 3) or outside our process (an OS or store updater).
- `apps/client` has no platform `cfg` (ADR 0004 section 13.2). Per-platform packaging config lives in `apps/client` manifests and in
  the release tooling (planned), never in Rust `cfg`.
- Secrets never reach the build stage, the repository, image layers, logs or issue notes (the project's security rules).

## 2. Decision summary

| # | Decision |
|---|---|
| D1 | **Order.** Desktop (macOS, Windows, Linux) first, as decided on 2026-10-23. Android and iOS are prepared (section 6) but **not scheduled**: the mobile client is not placed in any milestone yet, and it moves only if the release owner decides (Q2). The web release artifact is last (Q1). |
| D2 | **Two stages, never mixed.** A *build* stage runs unprivileged and holds no secret. A *sign* stage takes the built artifact, checks its digest against the build record, signs, and holds the only secrets. Automated builders and contributors other than the release owner run the build stage. **Only the release owner runs the sign stage, in their own terminal**; everyone else may prepare the build record and read the signed result, and never invokes signing (section 3.3). |
| D3 | **Build where the vendor lets us.** Linux and Android build inside Docker from digest-pinned images, like the rest of the repo. macOS and iOS need Apple hardware and Xcode (Apple's SDK licence); Windows release builds run on a pinned Windows host with Visual Studio Build Tools. These three are the only builds outside Docker; they run from a clean checkout with every tool version and hash recorded (section 3.2). |
| D4 | **Packaging.** macOS: `.dmg` of a Developer ID signed, notarised, hardened-runtime `.app`. Windows: `.msix` for the Microsoft Store and a signed `.msi` or `.exe` installer for direct download. Linux: `.deb` and an AppImage as first-party artifacts, Flatpak only after the sandbox question of 4.3 is settled. Android: `.aab` for Google Play and a signed `.apk` for direct download. iOS: `.ipa` through App Store Connect only. |
| D5 | **Verification promise.** Each release publishes the digest of the **unsigned** payload, the build recipe and a verify script. Bit-for-bit reproducibility is a target on Linux, Android and the web bundle, a best-effort check "equal after removing the signature" on macOS and Windows, and **not claimed** on iOS (section 4). |
| D6 | **Updates.** Stores and package managers update the app. v1 ships **no self-updater** in the client. Whether the client may tell the user "a new version exists" is Q6; the options are in section 5. |
| D7 | **Keys.** The release identities of section 3.3 are created and held by the release owner. The repository gets a secret-material guard (section 8, follow-up F3). |
| D8 | **Store accounts, budgets, legal entity and the AGPL question for Apple are not decided here** (Q3, Q4, Q7). |

## 3. Rules for every platform

### 3.1 What a release artifact is

One release = one version tag, one source tree, and per platform: the artifact, its SHA-256, an SBOM (the tooling of the node image release, extended per target), a build record (image digest or host tool versions, `rust-toolchain.toml`,
`Cargo.lock` hash, `SOURCE_DATE_EPOCH`) and, where the platform has them, the debug symbols kept **out** of the
artifact. The build record is the input to the sign stage (D2).

Every artifact that contains a Linux binary of the first release (`pigeon-node`, `pigeon-cli`) also carries the
third-party notices file of that binary, listed next to the artifact, its SHA-256 and the SBOM: `notices/pigeon-node.txt`
and `notices/pigeon-cli.txt`, which hold the licence texts that the MIT, BSD and Apache-2.0 dependencies require to be
reproduced with a binary (for `pigeon-cli` also the Zetetic text of SQLCipher and the OpenSSL text). They are generated
by cargo-about (`about.toml`, `about.hbs`) with `just notices`, offline and locked, for the normal and build dependency
closure of the two Linux triples of section 3.2, and regenerated after every change of `Cargo.lock` or of the dependencies or features of a product; `just notices-check`
(stage `product`) fails when a file is stale. The Linux images copy them to
`/usr/share/doc/<package>/third-party-notices.txt`. The client has `notices/pigeon-client.txt`, made the same way for the Linux and macOS triples of section 3.2; it travels beside the macOS app. The Windows bundle adds its file with its packaging work. `docs/dev.md`, "Third-party notices", is the
operating description.

### 3.2 Toolchains

| Target | Rust target triple(s) | Build host | Toolchain pinned by |
|---|---|---|---|
| Linux | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | Docker, bookworm image by digest (a release image derived from `tools/dev/Dockerfile`, its own work) | image digest; apt packages through `snapshot.debian.org` (the rule of the node image release) |
| Android | `aarch64-linux-android` (required), `armv7-linux-androideabi` and `x86_64-linux-android` (open, Q8) | Docker, release image with JDK, Android SDK/NDK, `cargo-ndk`, `dx` | image digest, exact NDK and build-tools versions, Gradle wrapper checksum |
| macOS | `aarch64-apple-darwin`, `x86_64-apple-darwin` (universal binary through `lipo`) | a Mac with a pinned Xcode | Xcode build number and Command Line Tools version in the build record |
| iOS | `aarch64-apple-ios` | a Mac with a pinned Xcode | as macOS; also the iOS SDK version |
| Windows | `x86_64-pc-windows-msvc` (`aarch64-pc-windows-msvc` open, Q8) | a Windows host, pinned Visual Studio Build Tools and Windows SDK | component versions in the build record; `/Brepro` linker flag |
| Web | `wasm32-unknown-unknown` | Docker (the existing image) | digest, the pinned toolchain for `dx`, `wasm-bindgen`, `wasm-opt`, `esbuild` (ADR 0007 T8) |

Facts behind D3 (source numbers in section 10):
- The Apple SDKs are licensed for Apple hardware only, and `dx bundle` builds desktop apps for the host platform only
  (sources 1, 2). So macOS and iOS cannot be built in our Docker daemon.
- Cross-compiling `windows-msvc` from Linux (`cargo-xwin`) downloads the Microsoft CRT and SDK under their licence,
  which cannot be baked into a published image. It may serve as a compile check (follow-up F2); it is not the
  release build.
- libsignal, OpenMLS, libp2p, vendored OpenSSL for SQLCipher (ADR 0004 §6) and `rusqlite` are C or assembly in places,
  so each target needs its C toolchain in the image or host. Whether the whole `crypto`, `store` and `net` set
  builds on the two Android and the iOS triples is **unmeasured** and is the first job of the mobile preparation
  (section 6).

### 3.3 Signing identities and secrets

Identities this ADR needs (each is an account the release owner must open; none exists now):

| Identity | Used for | Where the key may live | Notes |
|---|---|---|---|
| Apple Developer ID Application certificate | macOS direct download | the release Mac's Keychain, non-exportable, or a hardware token | notarisation needs an App Store Connect API key (below) |
| Apple Distribution certificate and provisioning profiles | iOS, Mac App Store (if chosen, Q5) | the release Mac's Keychain | profiles carry the entitlements of 4.1 |
| App Store Connect API key (`.p8`) | `notarytool`, uploads | the release Mac's Keychain or an encrypted file read once into memory | revocable in the console |
| Windows signing | `.msi`/`.exe`/`.msix` for direct download | Azure Artifact Signing (cloud HSM, short-lived certificates) if the release owner qualifies (source 6), otherwise an OV or EV certificate on a hardware token | the Microsoft Store re-signs the MSIX it hosts (source 7) |
| Android upload key | `.aab` upload to Google Play | hardware token or an encrypted keystore, passphrase never in a file | Google holds the app signing key under Play App Signing |
| Android direct-download key | the direct `.apk` | as the upload key, **a different key** | an APK signed by us and an app signed by Play cannot update each other; users choose one channel (4.4) |
| Azure Artifact Signing account credentials (Entra application secret or certificate) | Windows cloud signing, if chosen | the release owner's identity provider and a secret store of the release owner's; never an environment variable of a build or CI job | a stolen credential signs any binary until revoked |
| App Store Connect credentials (API key, Apple ID, app-specific password) | uploads and notarisation | as the App Store Connect API key row | covered by the same rules |
| Google Play service-account JSON and Play Console login | automated or manual upload | the release owner's secret store; manual upload by the release owner is the default | a service account can publish an update |
| Release checksum key | signs the release manifest and the deb repository | offline, hardware token | an `ed25519` key used only by the sign stage; the tool is chosen in a security review (a signing tool is not our crypto, but its choice is reviewed) |

Rules:

1. **No signing material in reach of the build stage or of anyone but the release owner.** Nobody else reads, receives or generates a release key. Issue notes, messages, logs and the build record never contain one. The build stage has no secret mount, no secret
   environment variable and no network credential.
2. **Only the release owner runs the sign stage, in their own terminal.** Nobody else invokes a signing
   command or holds a credential; others prepare the build record and read the signed result. The sign stage never
   builds. Because the artifact and the build record both come from the same unprivileged builder, comparing one with
   the other proves nothing about the source. The sign stage therefore requires:
   (a) **an approved source.** The release record names a source tag and commit that the release owner and an independent
   security reviewer (a person other than the release owner) approved (rule 6), and the release owner **types the
   commit hash** into the sign step; the step builds nothing from any other tree.
   (b) **an independent second build for the reproducible targets** (Linux, Android, web): before signing, a second
   build from the same commit, on a different host or a fresh clean volume, must produce an equal unsigned digest.
   (c) **for macOS, Windows and iOS** no second independent build can be required today (4.1, 4.2, 4.5); the residual
   risk is stated in section 7.
3. **Hardware or OS-protected keys where the platform offers it** (Keychain non-exportable, HSM, token). A key that
   must be a file lives encrypted, and its passphrase is entered by the release owner per release.
4. **Where the sign stage uses Docker (Linux and Android), it runs with `--rm` and a tmpfs for key material.** No
   signing key is ever copied into a named volume or an image layer. Plain Docker cannot restrict the network to named
   hosts, so the stage is not described as "network closed": the container gets the network, or a proxy the release owner
   controls limits the destination hosts (the packaging work decides). The macOS stage (`notarytool`, `codesign`)
   needs a Mac and runs natively, not in Docker; so does the Windows stage unless the cloud service is called from
   a Linux container, which has the same network note.
5. **Timestamping.** Every signature carries an RFC 3161 timestamp so it outlives the certificate (all vendors
   support it). Timestamp and notarisation servers learn the artifact hash and the publisher's IP; both are public data.
6. **A security sign-off by a reviewer other than the release owner before every release signing**, recorded on the
   release record. A key is rotated or revoked
   on any suspicion; the runbook for loss (Apple certificate revoke, Play upload-key reset, Windows certificate
   revoke) is part of follow-up F3.
7. **Repository guard** (F3): refuses `-----BEGIN * PRIVATE KEY-----` blocks and files named `*.p12`, `*.p8`,
   `*.pfx`, `*.jks`, `*.keystore`, `*.mobileprovision`, `*.provisionprofile`, `*.snk`, service-account JSON, with a
   negative control per pattern (each pattern has a fixture that must make the guard fail).

## 4. Per platform

### 4.1 macOS

- **Packaging.** `.app` bundle made as the next bullet says, signed with the Developer ID Application certificate with the
  **hardened runtime** on, notarised with `notarytool`, stapled, shipped in a `.dmg`. Gatekeeper accepts only notarised
  Developer ID software (source 3; author knowledge, unverified).
- **No `dx` for the bundle.** A release build of the client compiles through `clippy-driver`, so that the shipped program is
  the linted program, and stops without it (`docs/dev.md`, "Product builds through clippy-driver"). `dx` 0.7.10 sets
  `RUSTC_WORKSPACE_WRAPPER` to itself, the place of that wrapper, so it cannot build the client, and the lint gate
  stays. `tools/dev/product-artifact-check.sh` builds the program; the committed `apps/client/macos/Info.plist`,
  `sips`, `iconutil`, `plutil` and `codesign` make the bundle. All four tools ship with macOS, so nothing is downloaded and there is
  no `dx` version to pin.
- **Local bundle without an Apple signature.** `docs/dev.md`, "macOS app", makes a bundle with an ad-hoc signature, the
  hardened runtime and no entitlement. It is a development build for the Mac that built it, not a release artifact of section 3.1,
  and it is not passed on. Its identifier `io.github.haskou.pigeonswarm.dev` belongs to this build only: the release gets its own,
  so the two share no stored defaults and no permission that a user gave. It stores no key in the Keychain
  (ADR 0008 section 2.3 rule 3). A new account in it is protected by a key in the security chip (route A below), which needs
  no signature of ours: a second build with another code hash loaded the keys on the same Mac (macOS 27.3.1).
- **Entitlements.** The minimum, listed in the packaging work and reviewed for security: the hardened runtime
  with no `allow-unsigned-executable-memory`, no `disable-library-validation`, no `get-task-allow` in release (that is
  also the macOS anti-attach of `harden_process`). Network client, and the `keychain-access-groups` entitlement for ADR 0008 **on route B only** (next bullet).
- **ADR 0008 consequence (K2 to K4, D1).** The signing dependency belongs to **route B only**. Route A (the Swift
  shim over CryptoKit, `SecureEnclave.P256.KeyAgreement`) is proven on hardware, needs no entitlement, binds the key
  blob to the device and not to the application (K2, K3), and so does not need a Developer ID. Route B
  (`security-framework` persistent keys, K4) needs an app signed with a Developer ID, a provisioning profile and the
  `keychain-access-groups` entitlement, so on route B the T0 tier exists only in builds signed with our identity and
  development and CI builds (ad-hoc signed) fall to T2, because the macOS T1 store is also only for a build with an
  Apple-issued signature (ADR 0008 section 2.3 rule 3). **ADR 0008 D1 chose route A** on 2026-12-23, so
  route B is not built and route A is: a new account on a Mac with Apple silicon uses it. macOS 26 is the documented minimum, macOS
  27.3.1 is the tested version, and a macOS upgrade and a second Mac were not tested. The packaging work must still test, on Apple hardware, which tier a **downloaded,
  notarised, hardened-runtime build** reaches (the hardened runtime and the entitlement list of the previous bullet
  can change what the shim may do; the Rust binding was not run in S6).
- **Mac App Store.** Possible later (Q5). It requires the App Sandbox, which constrains the Keychain access group,
  `mlock`, the process hardening of ADR 0001 section 2.7.4 and the local disk layout; each of them needs its own check. Not planned for v1.
- **Reproducibility.** Compare the universal binary **before** signing and stapling; the signed `.app` embeds a
  signature, a notarisation ticket and a signing time. Target: equal unsigned payload on two clean builds on the same
  Xcode build; if the Apple linker is not deterministic enough, the spike (F1) records what differs and the claim
  is limited to the Rust object files (`cargo` output hash).
- **Update.** No self-updater in v1 (D6). Homebrew cask is a user-run third-party channel and out of our hands.
- **Screen capture** (built, [desktop client, rule 36](../security/desktop-client.md#212-no-switch-weakens-protection)):
  window sharing type none must be verified again in the release package, because the measurement of rule 36
  comes from another test bundle.

### 4.2 Windows

- **Packaging.** Two artifacts. (a) `.msix` for the Microsoft Store: Microsoft hosts, signs and updates it at no
  cost (source 7). (b) A signed `.msi` (or NSIS `.exe`; `dx bundle` supports both) for direct download. Both are
  `x86_64`; Arm64 is Q8.
- **WebView2.** The Dioxus desktop client uses the Evergreen WebView2 runtime. The installer checks for it and
  fails with a clear message instead of downloading it silently (no hidden fetch). The runtime is part of the
  trust base for the UI, and is updated by Windows, not by us.
- **Signing.** Since June 2023 CAs require code-signing keys on FIPS-validated hardware (author's knowledge, re-read when the work starts); certificate lifetimes are
  shortening to about 15 months in 2026 (source 6, a third-party report; unverified against the CA/B Forum text). Azure Artifact Signing avoids a token but is
  open only to organisations in the US, Canada, EU and UK and individuals in the US and Canada, at US$9.99 a month for
  the basic tier (source 6). Whether the release owner qualifies is Q3/Q4. SmartScreen reputation is built by signed
  downloads over time; the Store route avoids it.
- **MSIX caveats to test.** MSIX redirects some writes (registry, `AppData`) into a package container; the encrypted
  store path (`crates/store`) and the `harden_process` crash-dump suppression must be tested in the
  packaged form. TPM/Hello factors (ADR 0008) are not blocked by the full-trust packaged desktop model, but this
  is stated as a test, not assumed.
- **Reproducibility.** `/Brepro`, `--remap-path-prefix`, pinned VS and SDK. Compare after stripping the Authenticode
  signature. Target: equal; the spike (F1) confirms.
- **Update.** The Store updates the MSIX. The direct installer does not self-update in v1 (D6); an App Installer
  `.appinstaller` feed would need a download host of ours (Q6).

### 4.3 Linux

- **Packaging.**
  - `.deb` (amd64, arm64), built in Docker, deterministic (`dpkg-deb` with `SOURCE_DATE_EPOCH`, sorted file list,
    no build path). Depends on `libwebkit2gtk-4.1-0` from the distribution, so the WebKitGTK that renders our UI is
    patched by the distribution, which is a security advantage over bundling it.
  - AppImage: runs on distributions without our `.deb`. It must bundle WebKitGTK or use the host's; bundling freezes a
    web engine with its own CVEs inside our artifact. The packaging work chooses "host WebKitGTK, minimum version
    check" unless the spike shows it does not run. Updates by `AppImageUpdate` need a zsync file on a host of ours (Q6).
  - Flatpak (Flathub): builds from source on Flathub's infrastructure, sandboxed, with a reverse-DNS app id whose
    domain must be verified by a token on a site we control (source 8). **Conflict with ADR 0008:** the Linux
    hardware factor uses the TPM (`/dev/tpmrm0`), and a Flatpak sandbox probably cannot open it without the broad
    `--device=all` permission, which Flathub reviews strictly (author knowledge, unverified; the TPM construction
    itself is research with unverified permissions, ADR 0008 K7). The Secret Service is probably reachable through the
    Secret portal (author knowledge, unverified). So inside Flatpak the likely tiers are T1 and T2 only. Whether Flathub is worth that loss is
    decided at the Flatpak packaging work, with a security review, and that work does not start before it.
- **Signing.** Signed checksum manifest (3.3), signed apt repository if we host one (Q6). AppImage signature through
  the same release key.
- **Reproducibility.** Target: bit-for-bit for `.deb` and AppImage from two clean builds, the same test as the node image release.
- **Screen capture.** Not blockable on Linux (not built yet); the packaged UI repeats the one-line warning.

### 4.4 Android

- **Build and packaging.** Docker release image (3.2). `dx bundle --android` produces the app; the work checks whether it yields the `.aab` Google Play needs or only an `.apk`, and falls back to a Gradle project under
  `apps/client` if not. Dioxus mobile is documented as workable but its Android path is described as experimental in
  parts (source 2); this is the largest technical unknown of the whole plan (F2 measures it).
- **Native libraries.** Every `.so` must be 16 KiB page aligned (Play requires it for apps targeting Android 15 and
  later; NDK r28 aligns by default; source 4; author knowledge, unverified). libsignal's, SQLCipher/OpenSSL's and our own libraries are in scope.
- **Play requirements.** `.aab` upload; new apps and updates must target API level 36 from 2026-08-31 (extension to
  2026-11-01 possible; source 4); Play App Signing is mandatory for new apps (author knowledge, unverified), so **Google holds the signing key of the
  store build** and we hold an upload key. A personal developer account created after November 2023 must run a closed
  test with 12 testers for 14 consecutive days before production access; an organisation account is exempt
  (source 5). The Data safety form, the target audience and content rating, and the user-generated-content policy
  apply (4.7).
- **Developer verification.** Google starts requiring that every app installed on certified devices comes from a
  verified, registered developer, **including direct APKs**, in Brazil, Indonesia, Singapore and Thailand from
  September 2026 and globally from 2027 (source 9, secondary). So the direct-download `.apk` also needs a Google
  developer registration; the "avoid Google" path narrows over 2027. F-Droid-style distribution is affected the
  same way.
- **Platform adapters not yet designed.** Android Keystore/StrongBox for the keystore (ADR 0008 has no mobile
  adapter; the password is mandatory on mobile, ADR 0002 section 2.1.1), `FLAG_SECURE` for capture (not built yet), no background
  node, and **push**, which blocks a useful mobile client (the design of push is not published yet). A mobile ADR is a prerequisite (F5).
- **Reproducibility.** Unsigned APK built in Docker is a realistic bit-for-bit target (the F-Droid practice).
  The Play-delivered APK is re-signed and split by Google, so users compare the **unsigned payload** hash, not the
  installed file. Stated in the verify script.
- **Update.** Play updates the store build. The direct APK does not self-update (D6).

### 4.5 iOS

- **Build and packaging.** A Mac with pinned Xcode; `dx bundle --ios` or an Xcode project wrapper around the Rust
  static library (the spike decides). Output `.ipa`, exported with the Apple Distribution identity, uploaded through
  App Store Connect. Apple publishes only through its store (EU alternative marketplaces and web distribution
  are not planned and are not a v1 or mobile-v1 option here).
- **Apple Developer Program**, annual fee (US$99 at the time of reading, third-party sources; confirm on Apple's page).
  A legal name appears in the store listing; an organisation account needs a D-U-N-S number (Q3).
- **Platform behaviour that limits the design.** No background networking for a P2P identity: the iOS client is a
  client of nodes, never a node. Local-network discovery (mDNS, the bootstrap decision) needs the Local Network permission
  string and Bonjour service declarations. `WKWebView` renders the UI. Capture protection is the view cover on
  resign-active (not built yet). A Secure Enclave adapter is needed (ADR 0008 has none for iOS).
- **Not reproducible.** The App Store re-encrypts and re-signs; we claim only the hash of the Rust static library
  and of the unsigned archive, not of the installed app.
- **Update.** The App Store. TestFlight for pre-release.

### 4.6 Web (lowest priority, D1)

The gates G1 to G6 of ADR 0005 section 2.4 (reasons: ADR 0005) own it. Release artifact: the `dx build --platform web --release`
output as one reproducible tarball (digest published, ADR 0007 T8 and the pinned toolchain), served by the node or
any host the release owner trusts; the threat model section 3.1 warning stays: the origin that serves the code is the trust anchor, so a
published digest and a verify script matter more here than anywhere. No store.

### 4.7 Store requirements that need product or policy work (any store)

| Requirement | Applies to | What it means for us |
|---|---|---|
| User-generated content (report, block, filter, contact route) | Apple App Store Review Guideline 1.2; Google Play UGC policy | A messenger with communities is UGC. E2EE and decentralisation mean we cannot moderate content centrally; stores accept messengers (Signal, Element) with in-app block, report-to-admin and a published contact. Public communities (the communities work, milestone M6) are plaintext and need more. Design before the first store submission, not after rejection. |
| Account deletion in the app | Apple 5.1.1(v), Google Play | The account is a seed with no server record. The UI must offer "delete this device's data and leave", and explain that the identity itself cannot be deleted from the network. |
| Privacy labels | Apple privacy details, Google Data safety, Microsoft Store listing | Truthful answers: no analytics, no accounts on our servers, IP visible to nodes the user connects to, local notifications. A wrong label is a store violation and a trust failure. Every submission gets a security review. |
| Encryption export compliance | Apple (`ITSAppUsesNonExemptEncryption`, annual documentation), Google Play, US EAR, France declaration for apps with cryptography | Strong cryptography is used. Open-source and mass-market classes exist, with notifications or annual reports. **This is a legal filing, not a technical choice**; the ADR asks for advice (Q7), it does not decide. |
| Permissions text and minimum permissions | all | Camera (QR linking, ADR 0025 section 10), local network, notifications; no contacts, no location. Reviewed per store. |
| Target-API, 16 KiB alignment, Xcode/SDK minimums | Google Play, Apple | Tracked by a per-release checklist in the packaging work; they move every year. |
| Licence | Apple | See Q7: AGPL-3.0 terms versus Apple's usage rules. |

## 5. Update strategy

Options for the direct-download builds (store builds are updated by the store and need no choice):

| Option | How it works | Cost and risk |
|---|---|---|
| U0 (recommended for v1) | No updater and no version check. The user updates through the store or the package manager, or downloads the new release. | Users on old versions stay on old versions; a security release depends on the user hearing about it. No server of ours. |
| U1 | The client shows "version X is available" from a **signed release record fetched through the Pigeon network** (a record under a well-known key, like the rendezvous records of ADR 0010), not from an HTTP server. The user installs by hand. | Needs a signature check in `crates/crypto` (a custom construction under review, threat model section 3), a record format versioned under ADR 0012 section 10.1, and a release key held by the release owner. No new server. Reveals nothing beyond an ordinary network read. |
| U2 | A self-updating installer (Sparkle, AppImageUpdate, an `.appinstaller` feed). | Third-party update code in a security product, a signing key online or on a host of ours, a download host of ours, and an IP-revealing request to it. Not recommended. |

If U1 is chosen, its ADR (F8) must specify: the **canonical form** of the signed release record (exact length,
version and type bytes, one encoding per value, validated before any hash or signature is computed, as the project's rules require); **downgrade protection** (a monotonic release number inside the signed bytes, a floor in the client, and a
rule against accepting an older record as new); and that update credentials and the release key never sit in an
environment variable or a CI job.

Recommendation: U0 for v1, U1 designed as an ADR in a later milestone if the release owner wants it (Q6). Security releases
until then are announced through the channels the release owner chooses.

## 6. Mobile preparation that costs little now

If mobile stays unplaced (Q2), the following keeps the door open without product code:
1. A compile gate (F2): `cargo check --locked` for `aarch64-linux-android` and `aarch64-apple-ios` on the crates
   a mobile client links (`crypto`, `store`, `net`, `core`, `sdk`, `platform`). Today nobody knows whether libsignal,
   OpenMLS, vendored SQLCipher/OpenSSL and libp2p QUIC build there. Signal ships libsignal on both, which is
   encouraging, not evidence.
2. ADR 0013 already lists the Android/iOS OS random source; any new `platform` code stays behind its `cfg` (ADR 0004 section 13.2).
3. Decisions that mobile will force and nobody has made: the keystore adapter (Keystore/StrongBox, Secure Enclave),
   push, background behaviour and the node/gateway the mobile client reaches. They are one ADR (F5) written when mobile
   is placed.

## 7. Consequences

Positive: one rule set for all targets (build unprivileged, sign separately); the verification promise is stated
per platform and is honest about iOS and Play; the conflicts with ADR 0008 and with Flatpak are on the table before
any packaging work starts.

Negative / accepted:
- Three builds outside Docker (macOS, iOS, Windows). They are checked by recording tool versions and comparing
  digests across two runs, which is weaker than a pinned image.
- On Play and the App Store the installed app is not the app we built (re-signing, re-encryption). Users who care
  verify the direct builds.
- The macOS T0 tier does not depend on signing (route A of ADR 0008, 4.1); the Linux T0 tier is likely lost in Flatpak (4.3).
- **Residual risk of the sign stage on macOS, Windows and iOS.** These are built outside Docker and cannot yet be
  rebuilt independently bit for bit. Signing therefore trusts that the release owner's host built the approved commit
  (3.3 rule 2a) with the recorded tools. A compromised release host can sign a modified binary. The mitigations are
  the commit hash typed by the release owner, a release host used for nothing else, and the F1 spike, which measures whether two
  builds on two hosts match before signing.
- Store policies move yearly; every number in section 4 has a re-read duty in its packaging work.
- Developer identity is public in the stores (legal name, address in the EU for traders). It is a privacy cost for the
  person behind the project, so it is decided by the release owner (Q3), not by engineering.

## 8. Follow-ups (proposed)

| # | Work | Notes |
|---|---|---|
| F1 | Spike: release builds and the verification claim. Linux `.deb`/AppImage bit-for-bit in Docker; Android unsigned APK in Docker; macOS and Windows pre-signing payload equality on the real hosts; record what differs. Needs an Apple Developer ID only for the notarisation part, which waits for Q3 | a spike with a reproducible command |
| F2 | Mobile compile gate (6.1) and `dx bundle --android` feasibility in a derived image; `cargo-xwin` check for Windows | no accounts needed |
| F3 | Release pipeline skeleton (a folder under `tools/`): build record, sign-stage script that takes the approved commit hash typed by the release owner and refuses without an equal second-build digest on the reproducible targets (3.3 rule 2), runbook for key loss, secret-material guard with negative controls | adds that folder to `REUSE.toml` and `tools/guards/reuse-lint.sh` |
| F4 | Packaging work per platform after the client exists: macOS, Windows, Linux first | each re-reads its vendor facts |
| F5 | Mobile ADR: keystore adapters, push, background behaviour, gateway | when Q2 places mobile |
| F6 | Store compliance pack: privacy answers, UGC and account-deletion design, permissions text | before the first store submission |
| F7 | Flatpak versus the Linux hardware tier | before any Flatpak work. Flatpak separates the pid namespace, so the bus peer has pid 0: T1 there depends on the peer check that reads the uid only (ADR 0008 section 2.7) and on the Secret portal question of 4.3 |
| F8 | Update ADR (U1): canonical record form, downgrade protection, credential handling (section 5) | only if Q6 says yes |

## 9. Open questions

Q1 to Q5 block the first release. Each has a recommendation; none is a value invented here.

| # | Question | Recommendation |
|---|---|---|
| Q1 | Does "the web is lower priority" (2026-10-23) mean only that native packaging comes first and the web artifact last, with ADR 0005 and flow F24 unchanged? Or is the web removed from v1's success criterion (ADR 0005 section 2.1, F24)? | The narrow reading; it needs no change to ADR 0005. |
| Q2 | Does mobile (Android, iOS) get a milestone, and which? Today it is unplaced because push blocks it. | Keep it unplaced for v1; decide when push has a design. Do F2 now (cheap). |
| Q3 | Who publishes: an individual or an organisation, in which country? This sets which store accounts are available (Apple and Google organisation accounts need a D-U-N-S number; Microsoft individual accounts are free and limited to non-business use (a limit read in a search summary of Microsoft Learn; author knowledge, unverified); Artifact Signing availability depends on country), what name and address the stores show, and Google's 12-tester rule. | The release owner chooses. Engineering needs only the answer. |
| Q4 | Budget for recurring costs read in the sources: Apple Developer Program about US$99 a year; Artifact Signing about US$9.99 a month or an OV/EV certificate and token; Google Play registration fee (a one-time fee, amount to confirm); a domain for the Flathub app id. | The release owner sets the ceiling; nothing is bought without it. |
| Q5 | Which channels are in the first desktop release: direct download only, or also the Microsoft Store, Flathub, the Mac App Store? | Direct download on three desktops, plus the Microsoft Store (free, signed by Microsoft). Mac App Store and Flathub later, after the sandbox checks of 4.1 and 4.3. |
| Q6 | Where do direct downloads live (a host of ours conflicts with "no URLs of our own"), and may the client announce new versions (U1)? | Host on a code-hosting release page the release owner already uses; U0 now, U1 later. |
| Q7 | Legal advice on (a) AGPL-3.0 and Apple's App Store terms: libsignal is AGPL-3.0 and its copyright holder is Signal, not us, so we cannot grant an App Store exception for its code (source 10, which concerns an older Signal licence and is no ruling); (b) encryption export filings. | Obtain advice before any iOS or Mac App Store work. We have identified no licence conflict for Google Play or the Microsoft Store (Signal itself is on Play); that is not legal advice, and confirming it is part of the advice asked. |
| Q8 | Which CPU architectures: Windows Arm64, Android `armv7`/`x86_64`, Linux `aarch64`? | Windows x64, Android arm64, Linux x64 and arm64 first. |
| Q9 | Which Mac and Windows host does the release use (the release owner's own machines, or hosted runners that would handle our build inputs but never keys)? The macOS route of ADR 0008 D1 is decided: route A. | The release owner's own machines for the sign stage; hosted runners only for the build stage and only for a public repository. |

## 10. Sources (read 2026-10-24; vendor pages move, re-read when the work starts)

1. Apple SDK and Xcode licence terms; `dx` documentation 0.7 bundle guide (`https://dioxuslabs.com/learn/0.7/guide/bundle`, the URL returned 404 at the time of reading; the search summary says `dx bundle` builds desktop apps for the host only and lists iOS and Android package types).
2. Dioxus mobile guide and `dioxus-mobile` docs (`https://dioxuslabs.com/learn/0.6/guides/mobile/`, `https://docs.rs/dioxus-mobile/`): iOS needs macOS and Xcode; Android support described as experimental and requiring configuration.
3. Apple, "Notarizing macOS software before distribution" and Gatekeeper documentation (from the knowledge of the author; not re-fetched, re-read by the macOS packaging work).
4. Android Developers, "Meet Google Play's target API level requirement" (`https://developer.android.com/google/play/requirements/target-sdk`): API 36 from 2026-08-31, extension to 2026-11-01. 16 KiB page-size and Play App Signing facts are from the author's knowledge, to be re-read.
5. Google Play Console Help, new personal accounts closed-test requirement (`https://support.google.com/googleplay/android-developer/answer/14151465`): 12 testers for 14 days; organisation accounts exempt (third-party summaries).
6. Microsoft Learn, Artifact Signing quickstart (`https://learn.microsoft.com/azure/artifact-signing/quickstart`) and DevClass, 2026-01-14: availability by country and price; CA/B Forum certificate lifetime change (third-party, 460 days from 2026-03-01).
7. Windows Developer Blog, "Free developer registration for individual developers on Microsoft Store", 2025-09-10 (`https://blogs.windows.com/windowsdeveloper/2025/09/10/free-developer-registration-for-individual-developers-on-microsoft-store/`), and Microsoft Learn "get started": free for individuals; MSIX hosted and signed by Microsoft.
8. Flathub documentation, requirements, submission and verification (`https://docs.flathub.org/docs/for-app-authors/requirements`, `.../verification`): app id domain verification by a well-known token; reviewers check permissions.
9. Android developer verification timeline (Hackaday and F-Droid forum threads, 2025-2026; Pinggy 2026-09-24): secondary sources, no official page read.
10. Signal, "License update" (`https://signal.org/blog/license-update/`): an App Store permission for an older GPL library; libsignal is AGPL-3.0 today. No legal analysis.
11. Repository: `tools/dev/Dockerfile`, `rust-toolchain.toml`, `deny.toml`, ADR 0004, 0005, 0007, 0008, 0013.
