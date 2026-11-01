<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0008 — Keystore second factor: hardware PRF per platform and three explicit tiers

- Status: **Accepted** (2026-10-23, card PS-018 Done) for the factor contract, the per-platform mechanisms and the tier policy (technical-director
  decision within spec §3.3 and the S6 row of §8; card PS-018). **Amended by card PS-093** (marked `[PS-093]`):
  the exact factor port (2.7), the kind byte ids and one construction per kind (2.8), the unlock modes and the
  no-downgrade checks (2.9), the locator file (2.10) and the known-answer vectors (2.11). **Two decisions are
  open and are not taken here** (2.5): the macOS route (Swift shim or signed app) and whether the host may run Rust
  on macOS hardware. **Amended by card PS-226** (marked `[PS-226]`): the third, whether the T0 no-password mode
  needs user presence (2.5 D3), was decided by the user on 2026-10-23: it does. **Amended by card PS-189**
  (marked `[PS-189]`): what same-user malware can do with the chip (2.12). The factor
  derivations are own constructions and need the security-lead's review (spec §9).
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S6 report of CE-PS006; amendment PS-093 by CE-PS093
  (crypto-engineer) · Reviewer: code-reviewer (card PS-018); security-lead (card PS-093 and the constructions)
- Spec: `docs/architecture/v1-design.md` §2.1 (`platform`), §3.3, §3.4, §3.5, §8 (S6), §9
- Inputs: spike S6 report (studio-internal), ADR 0002 §2.5, §2.6 (the factor port and the unlock labels), ADR 0001 §2.3
  (label style and the registry of `pigeon.` strings), ADR 0004 (`platform` is a leaf), the PS-018 security re-review
- Evidence: Swift probes `spikes/s6/se_probe.swift` and `se_persist_probe.swift` (studio-internal, throwaway),
  captured output `run.out` and `run-persist.out`, run on an Apple M5 host on 2026-10-22. **The Rust bindings were
  not compiled and the Windows and Linux designs were not run**: sections 2.2 to 2.4 for those platforms are
  research, marked unverified. **[PS-093]** The known-answer vectors of 2.11 were computed by two independent
  implementations (RustCrypto `p256` and `@noble/curves`), both checked first against RFC 9380 Appendix J.1.1,
  and the HKDF/HMAC rows by OpenSSL 3.6.3; `crates/crypto/tests/factor_vectors.rs` pins the file in CI.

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

- The factor port returns exactly 32 bytes, a PRF output over a fixed input (ADR 0002 §2.6 says "a fixed
  per-install input"). **[PS-093] This ADR narrows that wording:** the per-install secret is the hardware key (or
  the T1 value), and the input is a constant **per kind**, the same on every install (2.8 rule 3); the output is
  still unique per install because the key is. The matching ADR 0002 §2.6 wording is changed by the ADR 0002
  addendum of card PS-210. The factor is a Rust-allocated zeroizing buffer when it crosses an FFI boundary;
  **[PS-093]** the exact port is 2.7.
- A factor is never a signature (K1). **`platform` returns only the raw hardware output** (the ECDH shared secret
  or the TPM HMAC) in a Rust-allocated zeroizing buffer, because `platform` never derives, encrypts or signs
  (ADR 0004 §2 rule 2). **`crypto` turns the raw output into the factor**: it runs HKDF with a domain label of
  the form `pigeon.factor.<kind>.v1`, so the output is uniform and tied to its purpose, and it computes every
  other input the hardware needs (the fixed HMAC input, the RFC 9380 peer point of 2.2). The raw output is
  never the factor and never leaves `crypto` and `platform` buffers. These labels sit **below** the port and do not
  touch the ADR 0002 labels. **[PS-093]** The constructions are 2.8.
- The factor **kind** is a byte id recorded in the wrap header and in the AAD (ADR 0002 §2.5, §2.6), so a
  downgrade is never silent (2.3, 2.9). **[PS-093]** The ids are in 2.8.
- The state that finds the key (the Secure Enclave blob on macOS, the key name on Windows, the TPM blobs on Linux,
  the item name at T1) is stored next to the database, outside SQLCipher because it is needed to open it, in a
  file with mode **0600** (**[PS-093]** 2.10). None of it is a secret by itself. **[PS-093]** The peer point and
  the fixed HMAC and RSA inputs are **not** stored: `crypto` recomputes them from their DST or label at every use
  (2.8 rule 3).

### 2.2 macOS: Secure Enclave factor (proven)

The mechanism of K2 with the label `pigeon.factor.macos-se.v1`, split across the layers as follows. `crypto`
computes the peer point with RFC 9380 `hash_to_curve` (`P256_XMD:SHA-256_SSWU_RO_`, DST
`pigeon.factor.macos-se.peer.v1`, empty message), so that no peer private key exists at all (the spike kept the
public half of a random software peer key and discarded the private half; **[PS-093]** 2.8 replaces that), and
passes the point to the `platform` adapter. The adapter (the Swift shim or the signed-app route, 2.5 D1) performs
only the Secure Enclave ECDH and writes the raw shared secret (the 32-byte x-coordinate, big-endian, which is what
CryptoKit's `SharedSecret` holds and what the S6 probe fed to HKDF) into the Rust buffer of 2.7. `crypto` then
runs the HKDF of K2 and zeroizes both buffers. Lifecycle: first run creates the key and stores **the blob only**
(**[PS-093]**; the S6 draft also stored `peer_pub`); unlock loads the blob, recomputes the peer point and runs the
steps above. If the database moves to another Mac, the Secure Enclave is wiped or a migration resets it, the blob
no longer loads: that is **key loss** (2.3 rule 1), unlock fails with a clear message and the user recovers from
the seed (spec §3.5); the UI says so before the user enables the password-free mode.

### 2.3 Tiers and the fallback without hardware

The factor port reports a kind; three tiers exist. **[PS-093]** Kind names and byte ids are those of 2.8.

| Tier | Kind (id) | Source of the 32 bytes | UI |
|---|---|---|---|
| T0 | `macos-se` (0x01), `windows-tpm` (0x02), `windows-tpm-rsa` (0x03), `linux-tpm` (0x04) | the hardware PRF (2.2, 2.4, 2.8) | label "Hardware-protected" |
| T1 | `os-keychain` (0x10) | a random 32-byte value in the OS credential store; software, protected by the user's login (exception, rule 7) | notice: "This device has no hardware key store. Your key is protected by your system login only." |
| T2 | `none` (0x20) | no factor; the password only (Argon2id floor, ADR 0002), unlock label `pigeon.unlock.pwonly.v1` (rule 6) | persistent banner: "No hardware or system key store. Your data depends on your password alone. Use a long password." |

Rules:
1. **Never downgrade silently, and tell key loss from a temporary failure.** The adapter reports one of two error
   classes. *Key loss* (the blob does not load, the chip was wiped or replaced, the TPM was cleared, the database is
   on another machine): unlock fails with "The device key is unavailable; restore from your seed". *Temporary
   failure* (a locked keyring or Keychain, a busy TPM or resource manager, a missing permission on `/dev/tpmrm0`,
   no D-Bus Secret Service yet): unlock fails with a retryable message ("The key store is not available right now;
   unlock it and try again"), the user is **not** sent to the seed, and nothing in the header or the files changes.
   In both cases there is no fallback to T1 or T2 by itself. A failure that cannot be classified is a temporary
   failure, never key loss: a wrong "restore from seed" is the more harmful error. **[PS-093]** The candidate
   error codes per platform are in 2.7 (table "Error classes"); each binding card pins its own with tests.
   **[PS-093] Restore from seed stays reachable, and nothing is wiped automatically.** On a temporary failure the
   unlock screen still offers "Restore from seed" as a secondary action (the retry is the suggested one), so a
   user whose key store never comes back is not stuck. No failure of either class deletes, truncates, rewrites or
   moves anything: not the database, not the wrapped root key, not the locator file of 2.10, not the keychain
   item, not the TPM or Secure Enclave objects. A restore from the seed creates a **new** profile next to the old
   one; the old files are removed only by an explicit user action after the restore succeeded ("Remove the old
   data from this device"), never by the restore itself and never by a timer or a retry count.
2. **The password-free mode exists only at T0** (card PS-093 criterion 4). T2 always has a password. S6 had proposed
   allowing T1 without a password after an explicit confirmation (its open question Q2); the card is the later
   source and the spec's "hardware-backed" wording agrees with it, so this ADR follows the card. **[PS-093]** The
   writer and the reader enforce it on the pair (mode, kind) before any factor call, HKDF or AEAD (2.9). **[PS-226]**
   The T0 password-free mode also requires user presence at every unlock and is not offered where presence is
   unavailable; mobile has no password-free mode in v1 (2.5 D3, user decision 2026-10-23).
3. **Selection order at first run:** T0 if the platform adapter reports `available()`, else T1 if the OS store
   answers, else T2 with a mandatory password. The choice is stored in the header. The user may move from T1 to
   T0 later: a new factor and a re-wrap, both explicit user actions (ADR 0002 §2.6). **[PS-093]** Only an
   `Absent` answer of `available()` (2.7: no chip, no TPM, no Secret Service) moves the selection to the next tier.
   A `Temporary` answer (busy TPM, `EACCES` on `/dev/tpmrm0`, a locked store) never selects a lower tier by itself:
   first run shows the retryable message of rule 1 and offers the lower tier only as an explicit user choice,
   with that tier's warning.
4. **Linux without D-Bus Secret Service and without a TPM is T2.** The kernel keyring is not a valid T1 (K8).
5. **Tests (T1, T2 and both error classes of rule 1):** the T1 and T2 paths run in CI on Linux against a `gnome-keyring` or `oo7` test daemon. T0 runs on
   macOS and Windows runners with real hardware (a Secure Enclave may not be exposed in virtualized CI; unverified).
   Failure to reach a T0 runner is never turned into a mock: the real-hardware check stays a manual gate item.
   **[PS-093] No mock keyring store in release builds.** `keyring-core` 1.0.1 (under `keyring` 4.2.0) compiles
   its `mock` store **without a feature flag** (docs.rs, 2026-10-23), so a feature switch cannot keep it out.
   Rules for the T1 adapter card: (a) the store is chosen by `cfg(target_os)` in one function that names only the
   native store (`apple-native-keyring-store`, `windows-native-keyring-store`, `dbus-secret-service-keyring-store`
   or `zbus-secret-service-keyring-store`); no runtime injection of a store, and `set_default_store` is never
   called with anything else; (b) `crates/platform/clippy.toml` gets `disallowed-types`/`disallowed-methods`
   entries for `keyring_core::mock` (and the `sample` store), each with a negative-control example (the PS-098
   pattern), so the mock can be named only under `#[cfg(test)]`; (c) the `sample`, `db-keystore` and
   `linux-keyutils-keyring-store` features are never enabled, checked by a guard on the resolved feature set of
   the release build; (d) the T1 tests in CI use a real Secret Service daemon (above), not the mock;
   **[PS-093]** (e) **the T1 item stays on this device.** Windows: `windows-native-keyring-store` 1.1.0 creates
   credentials with `CRED_PERSIST_ENTERPRISE` by default, which roams to the user's other computers; the adapter
   sets persistence to local (`CRED_PERSIST_LOCAL_MACHINE`), and a test reads the stored credential's `Persist`
   attribute back. macOS: the legacy keychain module of `apple-native-keyring-store` 1.0.2, or its `protected`
   module only with a `ThisDeviceOnly` accessibility and never with iCloud sync. Linux Secret Service has no sync of
   its own; a user's desktop sync tool is outside our control and is named in the threat model (rule 7).
6. **The T2 label is `pigeon.unlock.pwonly.v1`** (card PS-093 criterion 1). T2 is **never** `pigeon.unlock.v1`
   with a zero or empty factor. **[PS-093] Reason (reworded after the PS-018 security re-review):** the kind byte
   and the mode are in the AAD (2.9), so editing the header alone to claim T2 only makes the GCM check fail; that
   is not the risk. The risk is an **adapter fault that returns 32 zero bytes** (an unwritten buffer, a swallowed
   error, a stub left in a build): if T2 were `pigeon.unlock.v1` over `pw_key ‖ 0³²`, such a fault on a T0 or T1
   install would derive exactly the T2 wrap key, so a wrap written during the fault (creation, password change,
   re-wrap) would be protected by the password alone while its header still says T0 or T1. With its own label,
   T2 shares no key with any factor value, and `crypto` rejects an all-zero raw output before HKDF (2.8 rule 2),
   so the fault becomes a visible error instead of a silent downgrade. Test
   `password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor` (2.11).
7. **T1 is an explicit exception to the handbook rule** that no secret rests outside SQLCipher. The random 32-byte
   T1 value lives in the OS credential store (Keychain, Credential Manager, Secret Service), protected by the user's
   login, not in the database. The S6 fail path in spec §8 ("Keychain without hardware, with a warning in the UI")
   allows it, the UI says so (T1 notice), and the value alone is not enough to open the database (the password
   is still required). It is recorded here so that no reviewer reads it as an oversight. **[PS-093] Conditions of
   the exception** (PS-018 security re-review):
   (a) the T1 value exists only in the OS credential store and in `crypto`'s zeroizing buffers: never in an
   environment variable, a file (the locator file of 2.10 included), a log, an error, a cache for a retry, or a
   mock or file-backed store;
   (b) **threat model** (security-lead). **Done:** card PS-189 carried it into `docs/security/threat-model.md` section
   2.3, which quotes this sentence verbatim, and card PS-327 carried the presence text of 2.12 into spec §9. The text: an unencrypted
   Secret Service collection (an empty login password, autologin, a collection stored in clear under
   `~/.local/share/keyrings`) reduces T1 to T2, although the UI says "protected by your system login"; and other
   processes of the same user can read the item, because Secret Service and Credential Manager have no per-app
   access control (the macOS Keychain asks only for items created by another signed app);
   (c) after an explicit re-wrap away from T1 (2.9 rule 3), the superseded item is deleted, only once the new wrap
   and its locator are durable (2.10 "Changing the kind"); this is the completion of an explicit user action, so
   2.3 rule 1 still holds.

### 2.4 Windows and Linux (designs; validation is a card each)

- **Windows:** the K6 construction with the label `pigeon.factor.windows-tpm.v1`, the `windows` crate (feature
  `Win32_Security_Cryptography`), verified on a real TPM 2.0 by card PS-095. **[PS-093]** The peer point has its
  own DST (`pigeon.factor.windows-tpm.peer.v1`, 2.8). The raw output is the 32-byte x-coordinate **big-endian**:
  CNG's `NCryptDeriveKey` with `BCRYPT_KDF_RAW_SECRET` returns the secret **little-endian**, so the adapter reverses
  it before writing the buffer, and the 2.11 vector (computed big-endian) catches a missing reversal. Whether the
  Platform Crypto Provider supports `BCRYPT_KDF_RAW_SECRET` at all is unverified (PS-095). If it does not, or if
  PCP lacks ECDH, the deterministic RSA fallback is used, **as its own kind** `windows-tpm-rsa` (0x03, label
  `pigeon.factor.windows-tpm-rsa.v1`): never a CNG-side KDF (`BCRYPT_KDF_HASH`, `BCRYPT_KDF_HMAC`), which would
  derive outside `crypto` with Microsoft's own encoding. **[PS-093] Non-exportable:** both CNG keys (ECDH and RSA)
  are created in the Platform Crypto Provider without `NCRYPT_ALLOW_EXPORT_FLAG` (or any export policy), and the
  RSA key is dedicated to this one digest: it signs nothing else and has no other use.
- **Linux:** the K7 construction with the label `pigeon.factor.linux-tpm.v1`, `tss-esapi` 7.7.0 (not the 8.0
  alpha), verified against `swtpm` in a derived test image (`libtss2-dev`, `swtpm`) by card PS-096.
  **[PS-093]** The HMAC input is the fixed 32-byte ASCII string `pigeon.factor.linux-tpm.input.v1`, the same on
  every install: the per-install secret is the TPM-resident key, so a per-install input adds nothing and, stored
  on disk, would be one more file that changes the factor (2.8 rule 3). **[PS-093] Non-exportable:** the HMAC key
  is generated inside the TPM (`sensitiveDataOrigin`) with `fixedTPM | fixedParent | userWithAuth` and no
  duplication policy, so it cannot leave this TPM. Importing the known HMAC key of 2.11 into `swtpm` is for tests
  only and never exists in a product path.
- **Same split on both:** the `platform` adapter returns only the raw output (the `NCryptSecretAgreement` secret,
  the deterministic RSA signature of the fallback, or the `TPM2_HMAC` result) in a zeroizing buffer; `crypto` runs
  the HKDF with the label above. Nothing in `platform` hashes or derives (2.1).

### 2.5 Open decisions (not taken here)

| # | Decision | Who | State |
|---|---|---|---|
| D1 | macOS Rust route: **A** a Swift shim (about 60 lines of Swift built by `build.rs` with `swiftc -emit-library -static`, exported with `@_cdecl`), or **B** `security-framework` with a signed app, a Developer ID, a provisioning profile and the `keychain-access-groups` entitlement (dev builds cannot run the real path: K4). S6 and the technical-director recommend A (it is the route proven on hardware). | technical-director and the user | **Open.** Card PS-094 already states "the route chosen by the user" |
| D2 | May the host run Rust on macOS, or is there a macOS CI runner, to compile and run the Rust binding? S6 is research only on the Rust side. | the user | **Open** |
| D3 | **[PS-093]** Does the T0 no-password mode require user presence (Touch ID, Windows Hello, a TPM policy), given that same-user malware can ask the chip for the factor (K3)? | security-lead, with the user if it changes UX | **[PS-226] Decided by the user, 2026-10-23: yes.** The no-password mode requires user presence (Touch ID on macOS, Windows Hello on Windows, a TPM policy) at every unlock, enforced by the access policy of the hardware key (Secure Enclave access control, a Windows Hello key, a TPM policy), never by a prompt inside the app. It is **not offered where presence is unavailable**: there is no no-password mode on Linux (a TPM PIN is a password), on the web (ADR 0002 §2.8) or on mobile, where the password is mandatory in v1. Where it is offered, the password is the primary choice and the screen states the risks before the user picks the mode. How each platform attaches the policy to its key is for the binding cards PS-094 to PS-096; the construction of 2.8 does not change, but the pairs of 2.9 do (no `0x04`, `0x03` only with the Windows Hello policy, "presence enforced" reported by the adapter). Card PS-189 carries the residual into the threat model |
| Q1 | Exact wording and placement of the T1 and T2 warnings. | ux-designer | Open, not blocking |

The port of 2.7 does not depend on D1 or D3: both routes of D1 write into the same Rust buffer, and user presence
**is** an access-control flag on the hardware key, not a change of the construction.

### 2.6 Crates (research, not compiled; versions of the crates.io API on 2026-10-22)

| Use | Crate | Note |
|---|---|---|
| macOS shim | none (Swift) | route A |
| macOS Security framework | `security-framework` 3.7.0 | route B only; no CryptoKit blob support |
| Windows | `windows` 0.62.2 | a newer release may exist when coding |
| Linux TPM | `tss-esapi` 7.7.0 | needs `tpm2-tss` 4.1.3 or later |
| T1 stores | `keyring` 4.2.0 with `apple-native-keyring-store`, `windows-native-keyring-store`, `secret-service` 5.2.0 | software only; `keyring-core` 1.0.1 underneath (its `mock` store, 2.3 rule 5) |
| Not used | `apple-security-framework` (stale), `linux-keyutils` (session-bound) | |
| **[PS-093]** Peer point (`crypto`) | `p256` **=0.14.0**, `default-features = false`, features `arithmetic`, `group-digest` | compiled and run (2.11); see below |

Each is added by the card that validates it, with an exact pin; all of them live in `crates/platform` (spec §2.1,
the only crate with platform `cfg`) and none in `crates/crypto`. The derivation crates live in `crates/crypto`
(ADR 0004 §2 rule 2): `hkdf` and `sha2` for the factor, and a RustCrypto P-256 implementation with RFC 9380
`hash_to_curve` for the peer point.

**[PS-093] `p256` pin.** Checked on the crates.io API on 2026-10-23: `p256` 0.14.0 (2026-07-03) is the newest
stable release. The `GroupDigest` implementation for `NistP256` (`HASH_TO_CURVE_ID = "P256_XMD:SHA-256_SSWU_RO_"`,
`ExpandMsg = ExpandMsgXmd<Sha256>`) is behind the feature **`group-digest`**, not `hash2curve` alone
(`src/arithmetic/hash2curve.rs`: `#[cfg(feature = "group-digest")]`); a build with only `hash2curve` has no
`hash_from_bytes` (found by compiling). `group-digest` pulls `hash2curve` 0.14.0 and `sha2` 0.11; resolved
together with `elliptic-curve` 0.14.1, `primeorder` 0.14.0, `primefield` 0.14.0, `digest` 0.11.3, `sha2` 0.11.1,
the same `sha2`/`digest` series as the workspace lock, so no second `sha2` appears among our direct
dependencies (ADR 0001 rule 9 [A3]). `crypto` needs no `ecdh` feature (the hardware does the ECDH); the oracle of
2.11 enables it only to compute the chain vectors. Adding `p256` to `crates/crypto/Cargo.toml` and `Cargo.lock`
is done by card PS-210, which writes the factor module (2.11, section 5).

### 2.7 [PS-093] The factor port

The port is owned by `crates/platform` (it is an operating-system service and `platform` is the leaf, ADR 0004
decision 1); its types carry bytes only, never a derivation, and `zeroize` is not a cryptographic library for the
`Rule::Crypto` guard. Normative shape (the implementing cards may rename items, not change the contract):

```rust
// crates/platform, module `keystore`
#[repr(u8)]
#[non_exhaustive]
pub enum FactorKind { MacosSe = 0x01, WindowsTpm = 0x02, WindowsTpmRsa = 0x03, LinuxTpm = 0x04,
                      OsKeychain = 0x10, None = 0x20 }          // ids of 2.8; `None` has no source

pub enum HardwareInput<'a> {                                     // computed by `crypto`, never read from disk
    EcdhPeer(&'a [u8; 65]),     // SEC1 uncompressed P-256 point from hash_to_curve (2.8)
    HmacMessage(&'a [u8; 32]),  // the fixed `linux-tpm` input
    RsaDigest(&'a [u8; 32]),    // SHA-256 of the fixed `windows-tpm-rsa` input
    Stored,                     // T1: no input, the stored value is returned
}

pub struct RawOutput { /* Rust-owned, zeroizing, capacity 256, length set by `crypto` from the kind */ }

pub enum FactorSourceError { KeyLost(KeyLossReason), Temporary(TemporaryReason) }   // rule 1 of 2.3
// TemporaryReason includes AdapterFault (2.8 rule 2), so the UI never says "unlock your key store" for it.

pub enum Availability { Present, Absent, Temporary(TemporaryReason) }   // 2.3 rule 3: only Absent moves down

pub trait FactorSource: Send + Sync {
    fn kind(&self) -> FactorKind;
    fn available(&self) -> Availability;
    fn presence(&self, locator: &KeyLocator) -> Presence;           // [PS-210] 2.9 rule 1, asked before raw_output
    fn create(&self, locator: &mut KeyLocator, value: Option<&T1Value>) -> Result<(), FactorSourceError>; // [PS-210] rule 5
    fn remove(&self, locator: &KeyLocator) -> Result<(), FactorSourceError>; // [PS-211] undo of a failed creation (2.8 rule 2), 2.3 rule 7 (c)
    fn raw_output(&self, locator: &KeyLocator, input: HardwareInput<'_>, out: &mut RawOutput)
        -> Result<usize, FactorSourceError>;                       // [PS-210] the count written (rule 1)
}
```

```rust
// crates/crypto, module `factor` (no Debug, Display, Clone, Serialize; zeroize on drop)
pub struct Factor(/* Zeroizing<[u8; 32]> in the locked-allocation handle of ADR 0001 rule 11 once PS-080 is Done */);
pub fn derive_factor(source: &dyn FactorSource, locator: &KeyLocator) -> Result<Factor, FactorError>;
```

**[PS-210] As built.** The port is `crates/platform/src/keystore.rs`; `Presence` is the one of
`pigeon_platform::capability` (PS-307). The sketch gains `presence` (the "presence enforced" report of 2.9 rule 1,
asked by `crypto` from the adapter of the wrap's kind before any `raw_output` call, so the gate never takes a
presence claim from a caller), `raw_output` returns the count it wrote, and `create` takes the sealed `T1Value` (a
boxed `Zeroizing<[u8; 32]>` without `Debug`, `Display`, `Clone`, `Copy`, `Serialize`, `Deserialize`, `Default`, `Eq`
or `Hash`, rule 5) instead of a bare `Zeroizing<[u8; 32]>`. The factor module is
`crates/crypto/src/factor.rs` (`Factor`, `derive_factor`); the factor modes of the root-key wrap take the adapter
itself (`pigeon_crypto::local_protection::factor_modes`: `FactorAccess`, `create_with_factor`,
`unlock_with_factor`, `change_password_with_factor`), never a factor or a presence value, and run, in this order,
the kind check of rule 4, the presence report, `check_mode`, the input/mode check and only then the factor call.

Rules:
1. **The buffer is Rust's.** `crypto` allocates the `RawOutput` (through the locked-allocation port of ADR 0001
   rule 11 once PS-080 is Done, `Box<Zeroizing<[u8; 256]>>` until then), sets its length to the kind's raw length
   (2.8) and lends it to the adapter as `&mut`. The adapter writes exactly that many bytes and returns the count;
   `crypto` refuses any other count. Across a C ABI (the Swift shim of D1 route A) the call is
   `fn(blob_ptr, blob_len, peer_ptr, 65, out_ptr, out_len) -> i32 status`: the shim copies the shared secret into
   `out_ptr` and returns a status code; **no buffer allocated by Swift or C crosses the boundary** and there is no
   foreign `free`. Copies inside the foreign library (CryptoKit's `SharedSecret`, `tss-esapi`'s `Digest`, CNG
   buffers) are dropped by the adapter right after the copy; whether they are wiped is the library's (residual
   risk, the same class as ADR 0002 §2.10; PS-094 to PS-096 record what each library does).
2. **The adapter never sees a label.** It receives `HardwareInput` bytes and returns raw bytes. Labels, DSTs,
   HKDF and `hash_to_curve` are in `crypto` only (ADR 0004 rule 2).
3. **T1 values are made by `crypto`.** At creation `crypto` draws 32 bytes from the OS CSPRNG and passes them to
   `create`; the adapter only stores and loads them. **[PS-211]** The 32 bytes are the hedged draw of ADR 0013 row 20 (2.8 row `0x10`), not a bare OS draw. `create` for T0 kinds takes no value (the hardware makes its
   own key).
4. **The kind comes from the header, not from the adapter.** At unlock `crypto` reads the kind from the wrap
   header (2.9) and asks for that kind's adapter; if the adapter for that kind is missing or reports another kind,
   unlock fails as a temporary failure (wrong build or wrong platform), never by trying another kind.
5. **[PS-093] The secret-carrying types are sealed.** `RawOutput`, `Factor` and the type that carries the T1 value
   have no `Debug`, `Display`, `Serialize` or `Clone` (a bare `Zeroizing<T>` is `Clone`, and `Serialize` under
   `zeroize`'s `serde` feature, so neither is used as the public type). PS-210 proves it with compile-fail tests
   (`trybuild`) bound to the real types, the ADR 0001 §2.5 pattern.
6. **[PS-093] The hardware keys are non-exportable** (2.2 K2, 2.4): the Secure Enclave key never leaves the chip,
   the CNG keys have no export flag, the TPM HMAC key is `fixedTPM | fixedParent` without a duplication policy.

**Error classes** (candidates, unverified; each binding card pins its codes with a test per class):

| Platform | Key loss | Temporary failure |
|---|---|---|
| macOS SE | CryptoKit refuses the blob (`init(dataRepresentation:)` throws); `SecureEnclave.isAvailable` false on an install whose header says `macos-se` | any other error, including an unrecognized CryptoKit error |
| Windows TPM | `NTE_BAD_KEYSET` (the named key does not exist) after the provider opened | provider not ready or busy, `TPM_E_*` lockout or retry codes, any unrecognized code |
| Linux TPM | `TPM_RC_INTEGRITY` when loading the key blobs (cleared TPM or another TPM) | `TPM_RC_RETRY`, `TPM_RC_YIELDED`, `TPM_RC_TESTING`, `EBUSY`, `EACCES` on `/dev/tpmrm0`, any unrecognized code |
| T1 store | the item does not exist (`NoEntry`) in an unlocked store | store locked, no storage access, no D-Bus session or Secret Service, platform failure |

### 2.8 [PS-093] Kinds, constructions and labels (one construction per kind)

| Id | Kind | Tier | `crypto` computes and passes | `platform` returns (raw) | Factor label (`info`) |
|---|---|---|---|---|---|
| `0x00` | — | — | never valid: a zeroed header byte selects nothing | — | — |
| `0x01` | `macos-se` | T0 | peer point `hash_to_curve(msg = empty, DST = "pigeon.factor.macos-se.peer.v1")`, SEC1 uncompressed, 65 B | Secure Enclave ECDH x-coordinate, 32 B big-endian | `pigeon.factor.macos-se.v1` (25 B) |
| `0x02` | `windows-tpm` | T0 | peer point, DST `pigeon.factor.windows-tpm.peer.v1`, 65 B | PCP ECDH x-coordinate, 32 B big-endian (reversed from CNG's little-endian, 2.4) | `pigeon.factor.windows-tpm.v1` (28 B) |
| `0x03` | `windows-tpm-rsa` | T0 | `SHA-256("pigeon.factor.windows-tpm-rsa.input.v1")`, 32 B | RSA-2048 PKCS#1 v1.5 signature (SHA-256 `DigestInfo`), 256 B big-endian | `pigeon.factor.windows-tpm-rsa.v1` (32 B) |
| `0x04` | `linux-tpm` | T0 | message `pigeon.factor.linux-tpm.input.v1` (32 ASCII bytes) | `TPM2_HMAC` (SHA-256) by the TPM-resident key, 32 B | `pigeon.factor.linux-tpm.v1` (26 B) |
| `0x10` | `os-keychain` | T1 | at creation only: 32 B **[PS-211]** drawn through the hedged derivation of ADR 0013 §3.2 (row 20: `R` from the OS CSPRNG, `S` = the client hedge key `HK` of the root key, which the set-up makes first, domain `pigeon.random.os-keychain-value.v1`, empty context), refused when all zero (rule 2), given to the store | the stored 32 B | `pigeon.factor.os-keychain.v1` (28 B) |
| `0x20` | `none` | T2 | — | — (no adapter is called) | no factor; unlock label `pigeon.unlock.pwonly.v1` (2.9) |
| other | — | — | refused before any adapter call, HKDF or AEAD | — | — |

The tier is the high nibble (`0x0_` T0, `0x1_` T1, `0x2_` T2) for readability only: the reader matches the
whole byte against this table and refuses anything else. The web factor kinds (passkey PRF, non-extractable
WebCrypto key; ADR 0005 G3) are not assigned here: card PS-186 adds them to this table by amendment.

Rules:
1. **`factor = HKDF-SHA256(salt = none, IKM = raw, info = label, L = 32)`.** "No salt" is RFC 5869's string of
   32 zero bytes, which equals the empty salt of K2 (HMAC pads a short key with zeros), so the S6 construction is
   unchanged. `Hkdf::<Sha256>::new(None, raw)`.
2. **`crypto` validates the raw output before HKDF**: the exact length of its kind (32 or 256) and **not all
   zero** (an OR over the bytes that does not branch on them). An all-zero output is refused with a typed error
   that carries no bytes; it is reported as a temporary failure with its own reason, `AdapterFault` (an adapter
   fault is not evidence of key loss, 2.3 rule 1, and the UI must not tell the user to unlock a key store for it).
   At creation the same refusal aborts the creation and nothing is written (no wrap, no locator, no T1 item). The
   same check runs on the T1 value at creation and at load. Test, in the factor module (card PS-210):
   `derive_factor_rejects_an_all_zero_raw_output` (a source returning 32 zero bytes gets the error and no HKDF
   runs), with real HKDF on the accepted path (2.11). **[PS-093] Determinism at creation:** before any wrap or
   locator is written, `crypto` asks the adapter twice and requires the two factors to be equal (compared in
   constant time); a difference aborts the creation with `AdapterFault` and writes nothing, so an adapter that is
   not deterministic (PSS padding, a randomized ECDH wrapper) can never write a wrap that does not open again. Test
   in PS-210: `creation_aborts_when_the_two_factors_differ`.
3. **Inputs are constants of the kind, recomputed, never stored.** The peer point is recomputed from its DST, and
   the HMAC message and the RSA digest from their strings, at every creation and unlock; none is written to the
   locator file, read from disk or accepted from `platform`. A unit test pins each recomputed value to 2.11
   (`peer_point_is_recomputed_from_the_dst_and_matches_the_vector`). Reasons: a stored point would be one more
   attacker-writable input to the factor; `hash_to_curve` output has no known discrete logarithm, so no peer
   private key exists anywhere (the S6 draft kept a software key pair); and one constant per kind makes the
   vectors cross-platform.
4. **One construction per kind.** Two constructions never share an id or a label (the RSA fallback is its own
   kind, not a mode of `windows-tpm`). Changing a construction means a new id and a new label (`.v2`), never a new
   meaning for an old one (ADR 0001 §2.3 label rule).
5. **Registry.** Every string of this table is registered in ADR 0001 §2.3 [A4] (amendment [A7]): the labels as
   "HKDF info", the two DSTs as "hash-to-curve DST", the two fixed messages as "hardware input".

### 2.9 [PS-093] Unlock modes, header and AAD, no silent downgrade

The wrap format (card PS-021) writes the **mode** (ADR 0002 §2.6) and the **kind byte** (2.8) into the header and
covers both with the AAD; PS-021 fixes their offsets. Only these pairs exist:

| Mode | Allowed kinds | Unlock label | IKM, salt |
|---|---|---|---|
| password and factor | `0x01`-`0x04`, `0x10` | `pigeon.unlock.v1` (ADR 0002) | `pw_key ‖ factor`, 64 B; no salt |
| no password (desktop with user presence only, ADR 0002 §2.6, 2.5 D3) | `0x01`, `0x02`, and `0x03` only if its key carries the Windows Hello presence policy (T0 only, 2.3 rule 2; **[PS-226]** never `0x04`) | `pigeon.unlock.nopw.v1` (ADR 0002) | `factor`, 32 B; per-wrap 16-byte salt |
| password only | `0x20` only | `pigeon.unlock.pwonly.v1` (23 B, new) | `pw_key`, 32 B; no salt (`pw_key` is new for every wrap, its Argon2 salt is, ADR 0002 §2.7) |

Rules:
1. The writer and the reader check the pair with one function (the `check_mode` of ADR 0002 §2.6, extended with
   the kind) **before** any Argon2 work, adapter call, HKDF or AEAD. Refused: an unknown or `0x00` kind; no password with T1 or
   T2; **[PS-226]** no password with `0x04` (`linux-tpm`: no presence prompt, a TPM PIN is a password); no password with
   `0x03` (`windows-tpm-rsa`) unless its key carries the Windows Hello presence policy; password only with any kind but
   `0x20`; `0x20` with any mode but password only; and, as before, no password on the web. **[PS-226]** The adapter
   reports "presence enforced" for the key it uses (the access policy of 2.5 D3), and the writer refuses a no-password
   wrap when it does not report it; this check also runs before any adapter factor call, HKDF or AEAD. Mobile has no
   no-password mode in v1 (platform capability, as on the web).
2. `pigeon.unlock.pwonly.v1` is a new label with its own IKM length, so no pair can share a wrap key with
   another (vectors `pwonly.*` and the zero-factor test of 2.11). The row for the label registry of ADR 0002 §2.6
   is added by the ADR 0002 addendum of card PS-210 (section 5); this ADR defines it meanwhile, and ADR 0001 §2.3 [A7]
   registers it.
3. **No silent downgrade.** A changed kind or mode in the header fails the GCM check. A missing or failing adapter
   is an error of 2.3 rule 1, never a fallback. The kind changes only by an explicit user action that re-wraps
   (T1 to T0, T2 to T1 or T0 when the hardware appears; a move down to T1 or T2, for example before moving the
   profile to a machine without the chip, shows the T1 or T2 warning and asks for confirmation).

### 2.10 [PS-093] The locator file

- **What it holds:** a format version byte, the kind byte, and the kind's locator: the Secure Enclave
  `dataRepresentation` blob (`macos-se`), the CNG key name (`windows-tpm`, `windows-tpm-rsa`), the TPM public and
  private blobs of the HMAC key and the id of the fixed primary-key template (`linux-tpm`), the service and account
  names of the credential-store item (`os-keychain`). Nothing for `none`. **Never** a peer point, an input, a raw
  output, a factor or a wrap key.
- **Where and how:** next to the database (the exact name is PS-021's), outside SQLCipher because it is read before
  the database opens. Created with mode **0600** (`O_CREAT | O_EXCL`, mode 0600, then write, `fsync`, atomic
  rename, `fsync` of the directory), in the per-user data directory; on Windows under the user's profile, whose
  ACL is owner-only (checked by PS-095). A test pins 0600 at creation (PS-021, unix).
- **One file per kind** (**[PS-093]**, after the security review): the file name carries the kind id (for example
  `<database>.locator-01`; the exact name is PS-021's), so the locators of two kinds can exist side by side.
- **Reading it:** the reader opens **the locator whose kind equals the header's kind** and ignores the others. It
  refuses a file larger than **4096 bytes** before parsing (the largest locator, the TPM public and private blobs
  of `linux-tpm`, is well under 2 KiB; the Secure Enclave blob is 284 bytes, K2), and it refuses a kind byte inside
  the file that differs from the name. No locator for the header's kind, a mismatch, an oversized or truncated
  file or an unknown format version is key loss of 2.3 rule 1 (the factor cannot be produced), and like every
  failure it deletes nothing. A wider mode found at read is not refused (the file is not secret): it is reported
  once, and tightened back to 0600 only after a successful unlock.
- **Changing the kind** (an explicit re-wrap, 2.9 rule 3), in this order: (1) create the new key and write the
  new kind's locator (atomic, durable); (2) write the new wrap whose header names the new kind (the atomic replace
  of ADR 0002 §2.5, durable); (3) only then remove the old kind's locator, and the old T1 item or hardware key
  (2.3 rule 7 (c)). A crash at any point leaves a header whose kind has its locator: before step 2 the old wrap
  and the old locator still open; after it, the new ones do. A locator of another kind left by a crash is removed
  only after a successful unlock under the header's kind, as the completion of that explicit action. PS-021
  implements this order and tests a crash between each step.
- **Lifetime:** never deleted, truncated or rewritten automatically (2.3 rule 1), except the completion of an
  explicit re-wrap just described.

### 2.11 [PS-093] Known-answer vectors (normative)

The file `crates/crypto/tests/vectors/factor_kat.txt` is normative; the lines below are its content (the 256-byte
RSA stand-in is shown as `00 01 .. ff`, the file has it in full). The test
`crates/crypto/tests/factor_vectors.rs` checks every HKDF, HMAC and SHA-256 row with the crate's own `hkdf`,
`hmac` and `sha2`, refuses unknown, missing and duplicate keys, and checks that every line below is printed here
verbatim. Inputs are **test values, not keys of any device**: device scalar `40 41 .. 5f`, HMAC key `60 61 .. 7f`,
T1 value `80 81 .. 9f`, common raw output `20 21 .. 3f` (the factor bytes of ADR 0002 §2.9), `pw_key`s of ADR 0002
§2.9 vector A. HKDF everywhere is SHA-256, no salt, L = 32; peer points are SEC1 uncompressed; `raw` is what the
adapter returns; for the ECDH kinds `raw` is the x-coordinate of `device_scalar · peer_pub`, so a platform test can
check its adapter with a software key of that scalar where the hardware cannot import one.

```
device_scalar = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
device_pub = 0468ec7cf08cd4106e43b14de895426522bd0a45150c027e45c7953434d747e7bae3af39a88ebbee8679bb61e7845c3a89cb9b5a3237c3fdb0b0587dbaf415118d
macos-se.peer_dst = pigeon.factor.macos-se.peer.v1
macos-se.peer_pub = 04097de31cc4a842e84eae66a5415d3e5f4449697bb32f95edd9af83ccbb879d590d727c2adf5152c7820a77dc0f4e99a613adfebbe3711a888126c3b036156536
macos-se.raw = 90ea5b080662a67f3d42ef2dcf80947502c9b53d274df3c10ae0c0239d226ce9
macos-se.factor = 387f4a89ef6dd2769735e7494bae29347b3240d62149684936e81b4aea51e756
windows-tpm.peer_dst = pigeon.factor.windows-tpm.peer.v1
windows-tpm.peer_pub = 04a5e94375c9d62aff4f3c3c53ecce57c03a7923eb78a20ba5da77fe9a8d5409bb9a08437c2485e0380881210efd60b74d82ef2b09db0af5beba82438d384747e9
windows-tpm.raw = cde093c5b5c1a6d486d2d04378ca89cd99b745c2cf8708b9676c261ae12656e4
windows-tpm.factor = a1ba4b091a578c7e059515a87bfd2a28d27836c63c3f96cb9c51e8fb5d744eb7
linux-tpm.hmac_key = 606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
linux-tpm.input = 706967656f6e2e666163746f722e6c696e75782d74706d2e696e7075742e7631
linux-tpm.raw = b06eb120cde6a77b5e6c517d9a88c3daf9a40f65ab1313855845c159afb8a035
linux-tpm.factor = 9d9580959193465b9128ff7428ddb1eca00abff5b1363dfcaef5ca7ed5297c1b
windows-tpm-rsa.input = 706967656f6e2e666163746f722e77696e646f77732d74706d2d7273612e696e7075742e7631
windows-tpm-rsa.digest = ab796c1ac5515c1fa6d3a7c2ba8229916013fcd021923d4e231c1c9d9105c69d
windows-tpm-rsa.raw = 00 01 .. ff (256 B stand-in; a real signature vector needs a key fixture, PS-095)
windows-tpm-rsa.factor = 562ae9da8d06ecbfbc6325bd9fa9bc7b4375fcabc770654bdaf8f4a31a3a466c
os-keychain.raw = 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
os-keychain.factor = 769f7e42392e0e99b3a6423f19611ea41acabad5c63044b3a2582a62956e0dd4
common.macos-se.factor = d1a41f1c7218d5d49973314288c81508f405c43ece940c77101eb02e7a261d9e
common.windows-tpm.factor = 646d45c82c97491379a74606158e83a2ab696414eaa7de40509add3d6bc85789
common.windows-tpm-rsa.factor = fbf1d082cf19af26f92601d4cd078e7dea7577b456dd0bba5f6e79fa94926712
common.linux-tpm.factor = f24cf254d0b28294708100319e1808b2fd15e63ed55fefff5a0597461128aba7
common.os-keychain.factor = 82ba0b244c6dadfb77ef54990e86a9ade6fdc2393458ee9c45b4bd19c5a3306b
pwonly.A_256MiB.wrap_key = 7b145503e2d79bb372c9d5a3ee7152d6c86d44ad02983f3700ff80bb653898be
pwonly.A_1MiB.wrap_key = dc47257a7eed99afe038ffeb25c8b27f240afe915a6d8df17a0134bdaea28bfe
chain.A_1MiB.macos-se.unlock_v1.wrap_key = b970f86551f21b9fbeb2d309838e08d5f2e4a2b3b9d6efc18b0792b30d885178
```

`chain.*` is ADR 0002's `pigeon.unlock.v1` over `pw_key (vector A, 1 MiB) ‖ macos-se.factor`: the whole path
from the hardware output to the wrap key.

**Oracles** (all agree on every row; reproduce in section 8):
1. RustCrypto `p256` 0.14.0 (`arithmetic`, `ecdh`, `group-digest`) with `hkdf` 0.13.0, `hmac` 0.13.0, `sha2`
   0.11.1, in the dev image (`factor_kat_rust.sh`).
2. `@noble/curves` 2.4.0 and `@noble/hashes` 2.4.0 (no shared code with RustCrypto), in `node:24-slim` pinned by
   digest, non-root (`factor_kat_noble.mjs`).
3. OpenSSL 3.6.3 on the host for the 18 HMAC, SHA-256 and HKDF checks (`factor_kat_openssl.sh`), including ADR
   0002's accepted `pigeon.unlock.v1` vector A (1 MiB) as a control of the call shape; `--self-test` shows a flipped
   digit and a missing key both fail.

Oracles 1 and 2 first reproduce all five RFC 9380 Appendix J.1.1 vectors of `P256_XMD:SHA-256_SSWU_RO_`
(`rfc9380_j11_p256_ro.tsv`, transcribed from the RFC text) and stop if one differs, so the suite, the
`expand_message_xmd` and the SSWU map are checked against the standard before any Pigeon point is printed.

**Still to bind in the crate:** the peer-point and ECDH rows need `p256` in `crates/crypto`. Card PS-210 writes
the factor module: it adds the dependency (2.6), asserts `macos-se.peer_pub` and `windows-tpm.peer_pub` from the
DSTs in `factor_vectors.rs`, and adds the tests named in 2.8 rules 2 and 3. Every platform binding card (PS-094 to
PS-096) shows that its adapter plus `crypto` reproduces its kind's `raw` and `factor` rows (with the software key
of `device_scalar` where the hardware key cannot be imported).

### 2.12 [PS-189] Same-user malware and the chip (threat note)

Decision: the T0 no-password mode requires user presence (2.5 D3, user decision 2026-10-23). Card PS-307 shipped
the gate: `check_mode` in `crates/crypto/src/local_protection/mode.rs` runs on write and on read, before any factor
call, HKDF or AEAD. It allows the mode only when the build's capability is `PresenceEnforcedOnly` (desktop, never
web or mobile), the kind is `0x01`, `0x02` or `0x03` (never `0x04`) and the adapter reports `Presence::Enforced`.
This card changes no UX and no code. It records what the presence rule does and does not protect.

| Case | What malware running as the same user can do with the chip |
|---|---|
| T0, no-password mode | It can ask the chip, but the hardware key's access policy makes the OS show a Touch ID or Windows Hello prompt. It cannot get the factor silently. It can still try to time its request to a moment when the user expects a prompt. |
| T0, with a password | **The factor carries no presence requirement.** The malware asks the chip silently and gets the factor (K3). The password is the only barrier left: the malware needs it as well (a keylogger gives it). |
| T1 | Any process of the same user reads the item (2.3 rule 7 (b)). Presence does not apply. |
| T2 | There is no factor. The password is the only protection. |

Rules:
1. **Presence protects only the no-password mode.** With a password, T0 protects against a stolen or copied disk or
   database (the chip is not there), not against code running as the user on the same machine. Documents and the UI
   must not say "hardware-protected" in a way that promises more.
2. Requiring presence for the password mode too would be a UX change (a prompt at every unlock). It is not decided.
   It needs a user decision and an amendment here.
3. Presence is enforced by the hardware key's policy, never by a prompt in the app (2.5 D3). "Presence enforced" is
   the adapter's report: cards PS-094 to PS-096 must test on real hardware that a key without the policy reports
   `NotEnforced`.
4. Presence does not help once the app is unlocked. Malware that reads the memory of the running process, or
   replaces the application binary, is outside this protection (same class as ADR 0002 §2.10).
5. The no-password wrap is protected by the factor alone. A user who picks it accepts that anyone who can pass the
   presence check on that device opens the data. The screen states this before the user picks the mode (2.5 D3).

Threat-model text (proposed verbatim for the spec §9 list by PS-189; **applied in spec §9 by PS-327**, 2026-10-30): "The hardware second
factor is bound to the device, not to the application. With a password, the factor needs no user presence, so
malware running as the same user can ask the chip for it and is stopped only by the password. In the no-password
mode (desktop, Touch ID or Windows Hello enforced by the hardware key) the chip answers only after the user
approves. An unencrypted Secret Service collection reduces T1 to T2, and any process of the same user can read the
T1 item (ADR 0008 §2.3 rule 7, §2.12)."

## 3. Consequences

Positive:
- A copied database or disk image is useless on another machine at T0 (K3), and the offline attack on the password
  needs the device as well.
- Every weakening is visible: the kind is in the header and the AAD, the UI shows the tier, nothing downgrades by itself.
- **[PS-093]** An adapter that fails by returning zeros cannot downgrade a wrap; the only files the factor depends
  on are the hardware key and its locator; the vectors let each platform card prove its adapter on its own.

Negative / accepted:
- Same-user malware on the same machine can ask the chip for the factor: the S6 probe disabled authValue and user
  presence on purpose (no UI in the probe). **[PS-226]** Since the user decision on D3 (2026-10-23), the no-password
  mode requires user presence, so there the factor cannot be asked for silently; with a password at T0 the
  factor has no presence requirement (T1 is a software value, T2 has no factor). The threat model must say both (PS-189, 2.5 D3); **[PS-189]** 2.12 says it.
- Intel Macs without T2 are T1 or T2 (K5).
- macOS needs a Swift toolchain on the build and CI hosts (route A) or a signed distribution (route B).
- Windows and Linux T0 are untested designs until PS-095 and PS-096.
- A wiped or replaced chip, a cleared TPM or a moved database ends in recovery from the seed.
- **[PS-093]** `crypto` gains the `p256` family (`elliptic-curve`, `primeorder`, `primefield`, `hash2curve`) for one
  constant point per kind. An adapter fault that returns a constant other than zero is not detectable; the
  vectors, the double derivation at creation and the per-platform tests are the defence.
- **[PS-093]** T1 is only as strong as the user's login collection: an unencrypted Secret Service collection
  makes it T2, and any process of the same user can read the item (2.3 rule 7 (b)).
- **[PS-211] Residual: an orphan T1 item after a failed set-up.** *Causes:* (1) the set-up fails after
  `FactorSource::create` stored the item and the rollback `remove` fails too (the set-up still returns its own
  error); (2) a faulty adapter reports success from `create` but leaves the locator empty, so no item can be named,
  read back or removed (`AdapterFault`, 2.8 rule 2). *Bound:* at most one orphan item of 32 bytes per failed set-up.
  Its exposure is that of a live T1 item to the same user (2.3 rule 7 (b)); it protects no wrap (no wrap was written
  for it), is never read (no locator names it) and is never reused (every `create` makes a new item under a unique
  name). *Tests* (`crates/crypto/src/local_protection/factor_modes/os_keychain/tests.rs`):
  `a_failed_removal_does_not_replace_the_set_ups_error` (exactly one item remains) and
  `a_store_that_leaves_the_locator_empty_is_an_adapter_fault_and_is_not_asked_again`. *Requirements on the adapter
  cards PS-839 and PS-840* (also in the `create` and `remove` docs of `crates/platform/src/keystore.rs`): a unique
  item name per `create`; create-new only, never overwrite; a `create` error leaves nothing behind; `remove` refuses
  an empty locator; a missing item is success for `remove`. *Requirement on the card that calls the set-up from the
  profile flow:* the locator is persisted before the wrap or atomically with it, with a crash test per step as for
  the 2.10 re-wrap; otherwise a crash between the two is key loss, not an orphan.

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
8. **[PS-093] Storing `peer_pub` next to the blob** (the S6 lifecycle). An editable input to the factor, and a
   software peer key pair whose private half someone generated; the DST-derived point has neither problem.
9. **[PS-093] A random per-install HMAC input stored on disk** (K7's wording). The TPM key is already per install;
   the stored input would only add a file that changes the factor.
10. **[PS-093] T2 as `pigeon.unlock.v1` with a zero factor.** The adapter-fault downgrade of 2.3 rule 6.
11. **[PS-093] The RSA fallback as a mode of `windows-tpm`, or a CNG-side KDF.** Two constructions under one label,
    or a derivation outside `crypto` (2.4, 2.8 rule 4).
12. **[PS-093] A mock credential store behind a feature flag.** `keyring-core` compiles its mock without one; only a
    lint plus a fixed native store per OS keeps it out of release builds (2.3 rule 5).

## 5. Follow-ups

Existing cards: PS-094 (macOS binding; reproduces the `macos-se` rows), PS-095 (Windows TPM; endianness, PCP raw-secret
support, the RSA signature vector with a key fixture, the profile ACL), PS-096 (Linux TPM against `swtpm`; the HMAC
key template and an import of the 2.11 HMAC key where `swtpm` allows it), PS-021 (wrap format: mode and kind in
header and AAD, the pair check of 2.9 before Argon2, the per-kind locator files of 2.10 with the 4096-byte cap,
the re-wrap write order with a crash test between each step, and the 0600 test), PS-186 (web factor kinds),
PS-189 (2.5 D3). Proposed new:
- **Card PS-210, factor module in `crates/crypto`** (created by the producer on PS-093): adds `p256` =0.14.0
  (`arithmetic`, `group-digest`) to `crates/crypto/Cargo.toml` and `Cargo.lock`, the `Factor` type and
  `derive_factor` of 2.7, the tests of 2.8 rules 2 and 3 (all-zero refusal, recomputed peer point) and the
  peer-point rows of 2.11, the double-derivation test of 2.8 rule 2, the compile-fail tests of 2.7 rule 5, and
  the ADR 0002 addendum: the `pigeon.unlock.pwonly.v1` row in the label table of §2.6, the kind in `check_mode`,
  and the "per-install" wording narrowed as in 2.1, pointing here.
- **T1 keychain adapters per OS** (crypto-engineer, 3 points), with the rules of 2.3 rule 5 (no mock in release).
- The Swift toolchain on the macOS CI host (devops-engineer, after D1).

## 6. References

- S6 report (studio-internal): sections 1 to 5, and its output files `run.out` and `run-persist.out`.
- ADR 0002 §2.5, §2.6, §2.9 (header, AAD, unlock labels, vectors); ADR 0001 §2.3 (label style, registry [A4],
  [A7]); ADR 0004 (`platform` is a leaf).
- RFC 9380 (hash to curve), Appendix J.1.1: https://www.rfc-editor.org/rfc/rfc9380 ·
  RFC 5869 (HKDF): https://www.rfc-editor.org/rfc/rfc5869
- `p256` 0.14.0: https://crates.io/crates/p256 (crates.io API, 2026-10-23); source read in the cargo registry
  volume (`src/arithmetic/hash2curve.rs`, `Cargo.toml` features).
- `@noble/curves` 2.4.0: https://www.npmjs.com/package/@noble/curves (npm registry, 2026-10-23).
- `keyring-core` 1.0.1, `mock` module without a feature flag: https://docs.rs/keyring-core/latest/keyring_core/
- Apple CryptoKit `SecureEnclave.P256.KeyAgreement`; Microsoft CNG Platform Crypto Provider and
  `BCRYPT_KDF_RAW_SECRET`; TCG TPM 2.0 `TPM2_HMAC`.

## 7. Compliance with the card

PS-018:
- Criterion 1, item "keystore": sections 2.1 to 2.6; the open decisions are listed in 2.5.
- Criterion 2: decision-log row and the S6 row of spec §8 (amendment log below).

**[PS-093]**:
1. Port of 32 bytes in a Rust-allocated zeroizing buffer across FFI: 2.7 rule 1. Kinds as byte ids in the header
   and the AAD: 2.8 table, 2.9. Labels `pigeon.factor.<kind>.v1` and `pigeon.unlock.pwonly.v1`: 2.8, 2.9. No
   silent downgrade: 2.3 rule 1, 2.9 rule 3.
2. `platform` returns only the raw output; HKDF and `hash_to_curve` in `crypto`: 2.1, 2.7 rules 1 and 2, 2.8.
3. Peer point from RFC 9380 with the given suite and DST, no peer private key: 2.2, 2.8 rule 3. One construction
   per kind: 2.8 rule 4. Cross-platform known-answer vectors: 2.11.
4. No-password mode only at T0: 2.3 rule 2, 2.9. Locator file next to the database, outside SQLCipher, 0600: 2.10.
   Temporary failures told from key loss: 2.3 rule 1, 2.7 "Error classes".
5. ADR 0008 states that `crypto` rejects an all-zero factor: 2.8 rule 2 (the test lives in PS-210, section 5). `peer_pub` recomputed,
   not read from disk: 2.1, 2.2, 2.8 rule 3. Restore from seed reachable on a temporary failure, nothing wiped
   automatically: 2.3 rule 1, 2.10. No mock keyring store in release builds: 2.3 rule 5.

## 8. Reproduce

macOS only, on the host (the Secure Enclave is reachable from a native macOS process, so no container and no
image digest): `spikes/s6/run.sh`, as the invoking user, which builds the two probes with `swiftc -O` (2 s, TD-PS089,
2026-10-22) and removes every keychain item it creates. Reviewers who must not write into the repository run it on a
copy of `spikes/s6/`. Expected: the full probe prints `RESULT: PASS`; the permanent-key probe prints `-34018` for
both variants and a residue check of `-25300`.

**[PS-093] Factor vectors (2.11).** From the repository root, on the host (Docker, OpenSSL 3, network for crates.io
and the npm registry):

```sh
crates/crypto/tests/vectors/reproduce.sh <output dir>     # writes only into <output dir>
# knob: PS093_PREFIX=<prefix> names the one container it starts (default pigeon-ps093)
# expected: "PASS rust: 28 rows ...", "PASS noble: 28 rows ...", "PASS openssl: ALL 18 OPENSSL ROWS MATCH", exit 0
crates/crypto/tests/vectors/factor_kat_openssl.sh --self-test <output dir>   # planted-bug controls, writes only there; expected SELF-TEST PASS
./dev cargo nextest run -p pigeon-crypto --locked -E 'binary(factor_vectors)'
```

Oracle 1 runs through `./dev` in a throwaway project under the container's `/tmp` with its own target directory
(never a shared target volume); oracle 2 runs in `node:24-slim@sha256:55fb5f5a527ea2c5c4a95f963e48ef90aa38c7b346054fdc8ee9957a2b55d205`
(multi-arch index, resolved 2026-10-23) as the image's non-root `node` user with a read-only root file system and
the vectors directory mounted read-only. Time on the dev VM (Apple silicon, 2026-10-23), crates and image already
local: 7 s for the whole script, 2 s of it for oracle 1. A cold first run adds the download of about 20 crates and
the node image (one-time pull).

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written; status Accepted, decisions D1 and D2 open |
| 2026-10-23 | PS-018 (rework) | `platform` returns only the raw hardware output, HKDF and `hash_to_curve` run in `crypto` (2.1, 2.2, 2.6; ADR 0004 rule 2); T2 label `pigeon.unlock.pwonly.v1` (2.3 rule 6); temporary failure vs key loss (rule 1); blob mode 0600 (2.1); T1 recorded as an exception (rule 7) |
| 2026-10-23 | PS-093 | Chosen: amend this ADR rather than add a companion, because it already holds the contract and the tier policy and named PS-093 as its completion, so one document stays the source. New 2.7 (port, Rust buffer across FFI, error classes), 2.8 (kind ids, one construction per kind, all-zero refusal, inputs recomputed), 2.9 (mode and kind pairs, `pigeon.unlock.pwonly.v1`), 2.10 (locator file, 0600, never wiped), 2.11 (vectors and oracles); `peer_pub` no longer stored (2.1, 2.2); RSA fallback is its own kind and Windows ECDH is big-endian (2.4); T2 rationale reworded after the PS-018 security re-review (2.3 rule 6); restore from seed stays reachable and nothing is wiped (rule 1); no mock keyring store in release builds (rule 5); D3 user presence open (2.5); `p256` pinned (2.6); ADR 0001 [A7] registers the strings |
| 2026-10-23 | PS-093 (rework, security review SL-PS093) | T1 exception conditions, threat-model sentence and deletion of the superseded item (2.3 rule 7, M1); T1 item stays on the device, Windows local persistence and macOS `ThisDeviceOnly` (rule 5 (e), M2); one locator file per kind, reader picks the header's kind, re-wrap write order, 4096-byte cap (2.10, M3, INFO c); only `Absent` selects a lower tier (2.3 rule 3, 2.7 `Availability`, L1); "per-install" wording narrowed explicitly (2.1, L3); double derivation at creation (2.8 rule 2, L4); non-exportable keys and sealed secret types (2.4, 2.7 rules 5-6, L5); pair check before Argon2 (2.9 rule 1, INFO a); `AdapterFault` reason, creation writes nothing (2.8 rule 2, INFO b); OpenSSL self-test writes only into the output directory (section 8, INFO d) |
| 2026-10-23 | PS-226 | D3 decided by the user: the T0 no-password mode requires user presence and is not offered where presence is unavailable (Linux, the web); the password is mandatory on mobile in v1 (header, 2.3 rule 2, 2.5 D3, section 3). Spec §3.3 and the decision log carry the same text; no change to the constructions of 2.8; the pairs of 2.9 change: the no-password row loses `0x04`, `0x03` needs the Windows Hello presence policy, and the adapter reports "presence enforced" (2.9 rule 1). The code gate is a separate crypto card |
| 2026-10-24 | PS-189 | New 2.12: the no-password presence rule as shipped by PS-307 (`check_mode`), a table of what same-user malware can do per tier, the statement that with a password the T0 factor has no presence requirement and presence protects only the no-password mode, and the threat-model sentence proposed for spec §9 |
| 2026-10-30 | PS-327 (technical-director) | 2.3 rule 7 (b) note marked done (PS-189 put it into `docs/security/threat-model.md` section 2.3); the 2.12 threat-model text is now the last risk bullet of spec §9, which links the threat model. No rule changes |
| 2026-10-31 | PS-210 | Implementation record of 2.7-2.11, no change to a kind, label, DST, construction or vector: the port lives in `crates/platform/src/keystore.rs` and gains `presence(&locator)` (2.9 rule 1, asked before `raw_output`) and the written count as the return of `raw_output` (2.7 rule 1); `create` takes the sealed `T1Value` (2.7 rule 5); the factor module `crates/crypto/src/factor.rs` with `p256` =0.14.0 (`arithmetic`, `group-digest`; resolved with `elliptic-curve` 0.14.3, `hash2curve` 0.14.0, `primeorder` 0.14.0, `primefield` 0.14.0); the tests named in 2.8 rules 2 and 3 and the peer-point rows of 2.11 bound in the crate; the factor modes of the root-key wrap take the adapter, never a presence value |
| 2026-10-31 | PS-211 | 2.8 row `0x10`: the T1 value is the hedged derivation of ADR 0013 row 20 (`S` = `HK`, domain `pigeon.random.os-keychain-value.v1`, known answer `os-keychain-value` in `crates/crypto/tests/vectors/hedge_kat.txt`, OpenSSL oracle `hedge_kat_openssl.sh`), not a bare OS draw; the length, the label, the construction and the vectors of 2.11 are unchanged. The set-up `pigeon_crypto::local_protection::factor_modes::os_keychain::create_with_os_keychain` runs: password and adapter-kind checks, the root key (seed-hedged), the T1 value from its `HK`, the all-zero refusal, `FactorSource::create`, the read-back twice through the PS-210 gate (equal to the factor of the drawn value), then the wrap; on a failure after `create` (load, another value, two different read-backs, the wrap) it removes the item it stored through the new port method `FactorSource::remove(&locator)` (2.8 rule 2: no T1 item is left) and returns its own error, also when the removal fails (the orphan item is then the residual of §3, "Residual: an orphan T1 item after a failed set-up", producer decision 2026-11-01; the removal's outcome is matched exhaustively, never dropped); `remove` is asked only to undo a failed creation and for 2.3 rule 7 (c), never on an unlock failure (2.3 rule 1). A `create` that succeeds with an empty locator is an `AdapterFault` with no read-back and no removal (nothing names the item). The adapter contract for the binding cards PS-839 and PS-840 is in the `create` and `remove` docs of `crates/platform/src/keystore.rs`: a non-empty locator, a unique item per `create`, nothing left on a `create` error, `remove` refuses an empty locator and treats a missing item as success. `create_with_factor` refuses an `os-keychain` adapter, so no caller-made value reaches a wrap (2.7 rule 3); 2.7 rule 3 points at ADR 0013 row 20 |
