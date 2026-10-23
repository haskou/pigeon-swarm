<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0008 — Keystore second factor: hardware PRF per platform and three explicit tiers

- Status: **Accepted** (2026-10-23, card PS-018 Done) for the factor contract, the per-platform mechanisms and the tier policy (technical-director
  decision within spec §3.3 and the S6 row of §8; card PS-018). **Two decisions are open and are not taken here**
  (2.5): the macOS route (Swift shim or signed app) and whether the host may run Rust on macOS hardware. The
  factor derivations are own constructions and need the security-lead's review (spec §9). Card PS-093 adds the
  exact port, byte ids, labels and test vectors by amending this ADR.
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S6 report of CE-PS006 · Reviewer: code-reviewer (card PS-018);
  security-lead reviews the constructions
- Spec: `docs/architecture/v1-design.md` §2.1 (`platform`), §3.3, §3.4, §3.5, §8 (S6), §9
- Inputs: spike S6 report (studio-internal), ADR 0002 §2.6 (the factor port and the unlock labels), ADR 0001 §2.3
  (label style), ADR 0004 (`platform` is a leaf)
- Evidence: Swift probes `spikes/s6/se_probe.swift` and `se_persist_probe.swift` (studio-internal, throwaway),
  captured output `run.out` and `run-persist.out`, run on an Apple M5 host on 2026-10-22. **The Rust bindings were
  not compiled and the Windows and Linux designs were not run**: sections 2.2 to 2.4 for those platforms are
  research, marked unverified.

## 1. Context

Spec §3.3 replaces the current non-extractable WebCrypto key by a "hardware-backed OS keychain: Secure Enclave on
macOS, TPM on Windows/Linux", combined with the password as `HKDF-SHA256(pw_key ‖ factor)`. ADR 0002 §2.6 fixes
the port: the factor is **exactly 32 bytes**, a PRF output over a fixed per-install input, and the unlock labels
are `pigeon.unlock.v1` (password and factor) and `pigeon.unlock.nopw.v1` (factor only, desktop only). The spec's
fail path for S6 is "Keychain without hardware, with a warning in the UI". What is missing is how each platform
produces those 32 bytes and what happens without hardware.

Facts (S6):

| # | Fact |
|---|---|
| K1 | The factor must be deterministic. ECDSA signatures use a fresh nonce each time (two signatures over the same message differed in the probe), so signing is not a factor. ECDH against a fixed peer public key followed by HKDF is deterministic. A TPM2 HMAC with a TPM-resident keyed-hash key is a native deterministic PRF. An RSA PKCS#1 v1.5 signature is deterministic but slow and large. |
| K2 | **macOS, proven on hardware.** A non-exportable P-256 Secure Enclave key made with CryptoKit `SecureEnclave.P256.KeyAgreement.PrivateKey()` (no access-control flags, no UI) yields a stable 32-byte factor `HKDF-SHA256(salt = empty, IKM = ECDH(se_key, peer_pub), info = "pigeon.factor.macos-se.v1", L = 32)` across restarts and across processes. The CryptoKit key is an opaque 284-byte blob (`dataRepresentation`) that only this device's chip can unwrap; a tampered blob does not reproduce the factor. The Security framework refuses to export the private key. No keychain item is created. |
| K3 | The blob is bound to the **device**, not to the application: a different binary loaded the same blob and produced the same factor. A copied database or disk image is useless on another Mac, but malware running as the same user on the same Mac can ask the chip for the factor. |
| K4 | **Trap.** A persistent Secure Enclave key through the Security framework fails with `-34018` (`errSecMissingEntitlement`) for unsigned and ad-hoc signed binaries, with and without `kSecUseDataProtectionKeychain`. The `security-framework` Rust crate sits on that API. The entitlement-free path is CryptoKit, which is Swift-only and unreachable from `objc2-*`. |
| K5 | Intel Macs without a T2 chip have no Secure Enclave (`isAvailable` is false). |
| K6 | **Windows (research).** TPM through CNG "Microsoft Platform Crypto Provider": a persisted P-256 key and `NCryptSecretAgreement`, same construction as macOS. Whether every TPM 2.0 vendor supports ECDH P-256 is unverified (sources conflict); the fallback is a deterministic RSA-2048 PKCS#1 v1.5 signature over a fixed challenge. |
| K7 | **Linux (research).** `tss-esapi` 7.7.0: a primary key with a fixed template, a child keyed-hash (HMAC-SHA256) key created inside the TPM, its blobs stored in the database, `factor = TPM2_HMAC(key, 32-byte per-install input)`. Needs system `tpm2-tss` 4.1.3 or later and access to `/dev/tpmrm0`. HMAC template, `swtpm` behaviour and permissions are unverified. |
| K8 | Software stores exist for the case without hardware: macOS Keychain, Windows Credential Manager, Linux Secret Service. The kernel keyring is session-bound and is not persistent across reboots. |

## 2. Decision

### 2.1 The factor contract

- The factor port returns exactly 32 bytes, a PRF output over a fixed per-install input (ADR 0002 §2.6). It is a
  Rust-allocated zeroizing buffer when it crosses an FFI boundary (card PS-093 states the exact port).
- A factor is never a signature (K1). **`platform` returns only the raw hardware output** (the ECDH shared secret
  or the TPM HMAC) in a Rust-allocated zeroizing buffer, because `platform` never derives, encrypts or signs
  (ADR 0004 §2 rule 2). **`crypto` turns the raw output into the factor**: it runs HKDF with a domain label of
  the form `pigeon.factor.<kind>.v1`, so the output is uniform and tied to its purpose, and it computes every
  other input the hardware needs (the per-install HMAC input, the RFC 9380 peer point of 2.2). The raw output is
  never the factor and never leaves `crypto` and `platform` buffers. These labels sit **below** the port and do not
  touch the ADR 0002 labels. Card PS-093 states the exact port.
- The factor **kind** is a byte id recorded in the wrap header and in the AAD (ADR 0002 §2.5, §2.6), so a
  downgrade is never silent (2.3). PS-093 fixes the ids.
- The state that finds the key (the Secure Enclave blob and the peer public key on macOS, the key name on Windows,
  the TPM blobs on Linux) is stored next to the database, outside SQLCipher because it is needed to open it, in a
  file with mode **0600**. None of it is a secret by itself.

### 2.2 macOS: Secure Enclave factor (proven)

The mechanism of K2 with the label `pigeon.factor.macos-se.v1`, split across the layers as follows. `crypto`
computes the peer point with RFC 9380 `hash_to_curve` (`P256_XMD:SHA-256_SSWU_RO_`, DST
`pigeon.factor.macos-se.peer.v1`), so that no peer private key exists at all (the spike kept the public half of a
random software peer key and discarded the private half; card PS-093 replaces that), and passes the point to the
`platform` adapter. The adapter (the Swift shim or the signed-app route, 2.5 D1) performs only the Secure Enclave
ECDH and returns the raw shared secret in a zeroizing buffer. `crypto` then runs the HKDF of K2 and zeroizes both
buffers. Lifecycle: first run creates the key and stores `{blob, peer_pub}`; unlock loads the blob and runs the
steps above. If the database moves to another Mac, the Secure Enclave is wiped or a migration resets it, the blob
no longer loads: that is **key loss** (2.3 rule 1), unlock fails with a clear message and the user recovers from
the seed (spec §3.5); the UI says so before the user enables the password-free mode.

### 2.3 Tiers and the fallback without hardware

The factor port reports a kind; three tiers exist.

| Tier | Kind | Source of the 32 bytes | UI |
|---|---|---|---|
| T0 | `hw-se`, `hw-tpm-win`, `hw-tpm-linux` | the hardware PRF (2.2, 2.4, 2.5) | label "Hardware-protected" |
| T1 | `os-keychain` | a random 32-byte value in the OS credential store; software, protected by the user's login (exception, rule 7) | notice: "This device has no hardware key store. Your key is protected by your system login only." |
| T2 | `none` | no factor; the password only (Argon2id floor, ADR 0002), unlock label `pigeon.unlock.pwonly.v1` (rule 6) | persistent banner: "No hardware or system key store. Your data depends on your password alone. Use a long password." |

Rules:
1. **Never downgrade silently, and tell key loss from a temporary failure.** The adapter reports one of two error
   classes. *Key loss* (the blob does not load, the chip was wiped or replaced, the TPM was cleared, the database is
   on another machine): unlock fails with "The device key is unavailable; restore from your seed". *Temporary
   failure* (a locked keyring or Keychain, a busy TPM or resource manager, a missing permission on `/dev/tpmrm0`,
   no D-Bus Secret Service yet): unlock fails with a retryable message ("The key store is not available right now;
   unlock it and try again"), the user is **not** sent to the seed, and nothing in the header or the files changes.
   In both cases there is no fallback to T1 or T2 by itself. A failure that cannot be classified is a temporary
   failure, never key loss: a wrong "restore from seed" is the more harmful error.
2. **The password-free mode exists only at T0** (card PS-093 criterion 4). T2 always has a password. S6 had proposed
   allowing T1 without a password after an explicit confirmation (its open question Q2); the card is the later
   source and the spec's "hardware-backed" wording agrees with it, so this ADR follows the card.
3. **Selection order at first run:** T0 if the platform adapter reports `available()`, else T1 if the OS store
   answers, else T2 with a mandatory password. The choice is stored in the header. The user may move from T1 to
   T0 later: a new factor and a re-wrap, both explicit user actions (ADR 0002 §2.6).
4. **Linux without D-Bus Secret Service and without a TPM is T2.** The kernel keyring is not a valid T1 (K8).
5. **Tests (T1, T2 and both error classes of rule 1):** the T1 and T2 paths run in CI on Linux against a `gnome-keyring` or `oo7` test daemon. T0 runs on
   macOS and Windows runners with real hardware (a Secure Enclave may not be exposed in virtualized CI; unverified).
   Failure to reach a T0 runner is never turned into a mock: the real-hardware check stays a manual gate item.
6. **The T2 label is `pigeon.unlock.pwonly.v1`** (card PS-093 criterion 1). T2 is **never** `pigeon.unlock.v1` with a
   zero or empty factor: that would make the all-zero value a valid factor and let a header edit pass as a
   different tier. T2 has its own label and its own kind byte in the header and the AAD. (ADR 0002 §2.6 lists
   `pigeon.unlock.v1` and `pigeon.unlock.nopw.v1`; the amendment that adds `pigeon.unlock.pwonly.v1` belongs to PS-093.)
7. **T1 is an explicit exception to the handbook rule** that no secret rests outside SQLCipher. The random 32-byte
   T1 value lives in the OS credential store (Keychain, Credential Manager, Secret Service), protected by the user's
   login, not in the database. The S6 fail path in spec §8 ("Keychain without hardware, with a warning in the UI")
   allows it, the UI says so (T1 notice), and the value alone is not enough to open the database (the password
   is still required). It is recorded here so that no reviewer reads it as an oversight.

### 2.4 Windows and Linux (designs; validation is a card each)

- **Windows:** the K6 construction with the label `pigeon.factor.windows-tpm.v1`, the `windows` crate (feature
  `Win32_Security_Cryptography`), verified on a real TPM 2.0 by card PS-095. If PCP lacks ECDH, the deterministic
  RSA fallback is used.
- **Linux:** the K7 construction with the label `pigeon.factor.linux-tpm.v1`, `tss-esapi` 7.7.0 (not the 8.0
  alpha), verified against `swtpm` in a derived test image (`libtss2-dev`, `swtpm`) by card PS-096.
- **Same split on both:** the `platform` adapter returns only the raw output (the `NCryptSecretAgreement` secret,
  the deterministic RSA signature of the fallback, or the `TPM2_HMAC` result) in a zeroizing buffer; `crypto` runs
  the HKDF with the label above. Nothing in `platform` hashes or derives (2.1).

### 2.5 Open decisions (not taken here)

| # | Decision | Who | State |
|---|---|---|---|
| D1 | macOS Rust route: **A** a Swift shim (about 60 lines of Swift built by `build.rs` with `swiftc -emit-library -static`, exported with `@_cdecl`), or **B** `security-framework` with a signed app, a Developer ID, a provisioning profile and the `keychain-access-groups` entitlement (dev builds cannot run the real path: K4). S6 and the technical-director recommend A (it is the route proven on hardware). | technical-director and the user | **Open.** Card PS-094 already states "the route chosen by the user" |
| D2 | May the host run Rust on macOS, or is there a macOS CI runner, to compile and run the Rust binding? S6 is research only on the Rust side. | the user | **Open** |
| Q1 | Exact wording and placement of the T1 and T2 warnings. | ux-designer | Open, not blocking |

### 2.6 Crates (research, not compiled; versions of the crates.io API on 2026-10-22)

| Use | Crate | Note |
|---|---|---|
| macOS shim | none (Swift) | route A |
| macOS Security framework | `security-framework` 3.7.0 | route B only; no CryptoKit blob support |
| Windows | `windows` 0.62.2 | a newer release may exist when coding |
| Linux TPM | `tss-esapi` 7.7.0 | needs `tpm2-tss` 4.1.3 or later |
| T1 stores | `keyring` 4.2.0 with `apple-native-keyring-store`, `windows-native-keyring-store`, `secret-service` 5.2.0 | software only |
| Not used | `apple-security-framework` (stale), `linux-keyutils` (session-bound) | |

Each is added by the card that validates it, with an exact pin; all of them live in `crates/platform` (spec §2.1,
the only crate with platform `cfg`) and none in `crates/crypto`. The derivation crates live in `crates/crypto`
(ADR 0004 §2 rule 2): `hkdf` and `sha2` for the factor, and a RustCrypto P-256 implementation with RFC 9380
`hash_to_curve` for the peer point (the `p256` crate with its `hash2curve` feature is the candidate; unverified,
PS-093 pins and tests it against cross-platform known-answer vectors).

## 3. Consequences

Positive:
- A copied database or disk image is useless on another machine at T0 (K3), and the offline attack on the password
  needs the device as well.
- Every weakening is visible: the kind is in the header and the AAD, the UI shows the tier, nothing downgrades by itself.

Negative / accepted:
- Same-user malware on the same machine can ask the chip for the factor: the T0 factor has no authValue and no user
  presence (S6 deliberately disabled them: no UI in the probe). The threat model must say so.
- Intel Macs without T2 are T1 or T2 (K5).
- macOS needs a Swift toolchain on the build and CI hosts (route A) or a signed distribution (route B).
- Windows and Linux T0 are untested designs until PS-095 and PS-096.
- A wiped or replaced chip, a cleared TPM or a moved database ends in recovery from the seed.

## 4. Alternatives rejected

1. **A signature as the factor.** Not deterministic (K1).
2. **The raw ECDH secret as the factor.** No domain separation; HKDF with a label is used.
3. **RSA PKCS#1 v1.5 as the first choice on Windows.** Slow and large; it stays a fallback if PCP has no ECDH.
4. **`security-framework` persistent keys as the default on macOS.** Needs an entitlement that unsigned and
   ad-hoc signed development builds cannot get (K4).
5. **The kernel keyring as T1 on Linux.** Not persistent (K8).
6. **Silent fallback when the hardware is missing.** It would let a stolen or damaged device train users to accept
   a weaker wrap.
7. **Allowing the password-free mode at T1** (S6 question Q2). Card PS-093 limits it to T0 (2.3 rule 2).

## 5. Follow-ups

Existing cards: PS-093 (port, kinds, labels, vectors, amends this ADR), PS-094 (macOS binding), PS-095 (Windows TPM),
PS-096 (Linux TPM against `swtpm`). Proposed new: the Swift toolchain on the macOS CI host (devops-engineer, after
D1); the keychain-store T1 adapters per OS (crypto-engineer, 3 points); a threat-model paragraph on same-user
access to the chip (security-lead, card PS-189, which also decides whether T0 without a password needs user presence).

## 6. References

- S6 report (studio-internal): sections 1 to 5, and its output files `run.out` and `run-persist.out`.
- ADR 0002 §2.5, §2.6 (header, AAD, unlock labels); ADR 0001 §2.3 (label style); ADR 0004 (`platform` is a leaf).
- RFC 9380 (hash to curve): https://www.rfc-editor.org/rfc/rfc9380 · RFC 5869 (HKDF): https://www.rfc-editor.org/rfc/rfc5869
- Apple CryptoKit `SecureEnclave.P256.KeyAgreement`; Microsoft CNG Platform Crypto Provider; TCG TPM 2.0 `TPM2_HMAC`.

## 7. Compliance with the card

- Criterion 1, item "keystore": sections 2.1 to 2.6; the open decisions are listed in 2.5.
- Criterion 2: decision-log row and the S6 row of spec §8 (amendment log below).

## 8. Reproduce

macOS only, on the host (the Secure Enclave is reachable from a native macOS process, so no container and no
image digest): `spikes/s6/run.sh`, as the invoking user, which builds the two probes with `swiftc -O` (2 s, TD-PS089,
2026-10-22) and removes every keychain item it creates. Reviewers who must not write into the repository run it on a
copy of `spikes/s6/`. Expected: the full probe prints `RESULT: PASS`; the permanent-key probe prints `-34018` for
both variants and a residue check of `-25300`.

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written; status Accepted, decisions D1 and D2 open |
| 2026-10-23 | PS-018 (rework) | `platform` returns only the raw hardware output, HKDF and `hash_to_curve` run in `crypto` (2.1, 2.2, 2.6; ADR 0004 rule 2); T2 label `pigeon.unlock.pwonly.v1` (2.3 rule 6); temporary failure vs key loss (rule 1); blob mode 0600 (2.1); T1 recorded as an exception (rule 7) |
