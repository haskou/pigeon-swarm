<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0008 — Keystore second factor: hardware PRF per platform and three explicit tiers

- Status: **Accepted** (2026-10-23) for the factor contract, the per-platform mechanisms and the tier policy
  (technical-director decision within spec §3.3 and the S6 row of §8), the exact factor port (2.7), the kind byte
  ids and one construction per kind (2.8), the unlock modes and the no-downgrade checks (2.9), the locator file
  (2.10), the known-answer vectors (2.11) and what same-user malware can do with the chip (2.12). **Two decisions
  are open and are not taken here** (2.5): the macOS route (Swift shim or signed app) and whether the host may run
  Rust on macOS hardware. The third, whether the T0 no-password mode needs user presence (2.5 D3), was decided by
  the user on 2026-10-23: it does. The factor derivations are own constructions and need the security-lead's
  review (spec §9).
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S6 report of CE-PS006; amendment PS-093 by CE-PS093
  (crypto-engineer) · Reviewer: code-reviewer (card PS-018); security-lead (card PS-093 and the constructions)
- Spec: `docs/architecture/v1-design.md` §2.1 (`platform`), §3.3, §3.4, §3.5, §8 (S6), §9
- Inputs: spike S6 report (studio-internal), ADR 0002 §2.5, §2.6 (the factor port and the unlock labels), spec §3.13.2
  (label style and the registry of `pigeon.` strings), ADR 0004 (`platform` is a leaf), the PS-018 security re-review
- Evidence: Swift probes `spikes/s6/se_probe.swift` and `se_persist_probe.swift` (studio-internal, throwaway),
  captured output `run.out` and `run-persist.out`, run on an Apple M5 host on 2026-10-22. **The Rust bindings of the T0
  adapters were not compiled and the Windows and Linux T0 designs were not run**: sections 2.2 to 2.4 for those
  platforms are research, marked unverified. The Linux T1 adapter and the `p256` peer-point code were compiled and
  run (2.6). The known-answer vectors of 2.11 were computed by two independent
  implementations (RustCrypto `p256` and `@noble/curves`), both checked first against RFC 9380 Appendix J.1.1,
  and the HKDF/HMAC rows by OpenSSL 3.6.3; `crates/crypto/tests/it/factor_vectors.rs` pins the file in CI.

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
| K7 | **Linux (research, S6; the construction in force is 2.4 and 2.8 row 0x04).** `tss-esapi` 7.7.0: a primary key with a fixed template, a child keyed-hash (HMAC-SHA256) key created inside the TPM, its public and private blobs kept in the locator file of 2.10, `factor = TPM2_HMAC(key, the fixed 32-byte input of 2.4)`. Needs system `tpm2-tss` 4.1.3 or later and access to `/dev/tpmrm0`. HMAC template, `swtpm` behaviour and permissions are unverified (PS-096). |
| K8 | Software stores exist for the case without hardware: macOS Keychain, Windows Credential Manager, Linux Secret Service. The kernel keyring is session-bound and is not persistent across reboots. |

## 2. Decision

### 2.1 The factor contract

- The factor port returns exactly 32 bytes, a PRF output over a fixed input (ADR 0002 §2.6 says "a fixed
  per-install input"). **This ADR narrows that wording:** the per-install secret is the hardware key (or
  the T1 value), and the input is a constant **per kind**, the same on every install (2.8 rule 3); the output is
  still unique per install because the key is. ADR 0002 §2.6 carries the same narrowing and points here. The factor is a Rust-allocated zeroizing buffer when it crosses an FFI boundary;
  the exact port is 2.7.
- A factor is never a signature (K1). **`platform` returns only the raw hardware output** (the ECDH shared secret
  or the TPM HMAC) in a Rust-allocated zeroizing buffer, because `platform` never derives, encrypts or signs
  (ADR 0004 §2 rule 2). **`crypto` turns the raw output into the factor**: it runs HKDF with a domain label of
  the form `pigeon.factor.<kind>.v1`, so the output is uniform and tied to its purpose, and it computes every
  other input the hardware needs (the fixed HMAC input, the RFC 9380 peer point of 2.2). The raw output is
  never the factor and never leaves `crypto` and `platform` buffers. These labels sit **below** the port and do not
  touch the ADR 0002 labels. The constructions are 2.8.
- The factor **kind** is a byte id recorded in the wrap header and in the AAD (ADR 0002 §2.5, §2.6), so a
  downgrade is never silent (2.3, 2.9). The ids are in 2.8.
- The state that finds the key (the Secure Enclave blob on macOS, the key name on Windows, the TPM blobs on Linux,
  the item name at T1) is stored next to the database, outside SQLCipher because it is needed to open it, in a
  file with mode **0600** (2.10). None of it is a secret by itself. The peer point and
  the fixed HMAC and RSA inputs are **not** stored: `crypto` recomputes them from their DST or label at every use
  (2.8 rule 3).

### 2.2 macOS: Secure Enclave factor (proven)

The mechanism of K2 with the label `pigeon.factor.macos-se.v1`, split across the layers as follows. `crypto`
computes the peer point with RFC 9380 `hash_to_curve` (`P256_XMD:SHA-256_SSWU_RO_`, DST
`pigeon.factor.macos-se.peer.v1`, empty message), so that no peer private key exists at all (2.8 rule 3), and
passes the point to the `platform` adapter. The adapter (the Swift shim or the signed-app route, 2.5 D1) performs
only the Secure Enclave ECDH and writes the raw shared secret (the 32-byte x-coordinate, big-endian, which is what
CryptoKit's `SharedSecret` holds and what the S6 probe fed to HKDF) into the Rust buffer of 2.7. `crypto` then
runs the HKDF of K2 and zeroizes both buffers. Lifecycle: first run creates the key and stores **the blob only** (`peer_pub` is not stored); unlock loads the blob, recomputes the peer point and runs the
steps above. If the database moves to another Mac, the Secure Enclave is wiped or a migration resets it, the blob
no longer loads: that is **key loss** (2.3 rule 1), unlock fails with a clear message and the user recovers from
the seed (spec §3.5); the UI says so before the user enables the password-free mode.

### 2.3 Tiers and the fallback without hardware

The factor port reports a kind; three tiers exist. Kind names and byte ids are those of 2.8.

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
   failure, never key loss: a wrong "restore from seed" is the more harmful error. The candidate
   error codes per platform are in 2.7 (table "Error classes"); each binding card pins its own with tests.
   **Restore from seed stays reachable, and nothing is wiped automatically.** On a temporary failure the
   unlock screen still offers "Restore from seed" as a secondary action (the retry is the suggested one), so a
   user whose key store never comes back is not stuck. No failure of either class deletes, truncates, rewrites or
   moves anything: not the database, not the wrapped root key, not the locator file of 2.10, not the keychain
   item, not the TPM or Secure Enclave objects. A restore from the seed creates a **new** profile next to the old
   one; the old files are removed only by an explicit user action after the restore succeeded ("Remove the old
   data from this device"), never by the restore itself and never by a timer or a retry count.
2. **The password-free mode exists only at T0.** T2 always has a password; the spec's "hardware-backed" wording
   agrees (section 4, alternative 7). The writer and the reader enforce it on the pair (mode, kind) before any factor call, HKDF or AEAD (2.9).
   The T0 password-free mode also requires user presence at every unlock and is not offered where presence is
   unavailable; mobile has no password-free mode in v1 (2.5 D3, user decision 2026-10-23).
3. **Selection order at first run:** T0 if the platform adapter reports `available()`, else T1 if the OS store
   answers, else T2 with a mandatory password. The choice is stored in the header. The user may move from T1 to
   T0 later: a new factor and a re-wrap, both explicit user actions (ADR 0002 §2.6). Only an
   `Absent` answer of `available()` (2.7: no chip, no TPM, no Secret Service) moves the selection to the next tier.
   A `Temporary` answer (busy TPM, `EACCES` on `/dev/tpmrm0`, a locked store) never selects a lower tier by itself:
   first run shows the retryable message of rule 1 and offers the lower tier only as an explicit user choice,
   with that tier's warning.
4. **Linux without D-Bus Secret Service and without a TPM is T2.** The kernel keyring is not a valid T1 (K8).
5. **Tests (T1, T2 and both error classes of rule 1):** the T1 and T2 paths run in CI on Linux against a `gnome-keyring` test daemon. T0 runs on
   macOS and Windows runners with real hardware (a Secure Enclave may not be exposed in virtualized CI; unverified).
   Failure to reach a T0 runner is never turned into a mock: the real-hardware check stays a manual gate item.
   **No mock store and no store crate in any build.** Linux has no store crate: the
   adapter in `crates/platform/src/keystore/secret_service.rs` speaks the Secret Service protocol over `zbus`
   directly (2.6), so `keyring_core` and its `mock` store are not in the lockfile. Rules for the T1 adapters:
   (a) the store is chosen by `cfg(target_os)` in one function, `keystore::os_keychain_source`, and the port is
   sealed, so no product crate can plant a store and none is injected at run time; a test double exists only
   through the `test-support` feature, under `[dev-dependencies]`. macOS and Windows name their native store
   (`apple-native-keyring-store`, `windows-native-keyring-store`), added by their own card; until then they
   report `Absent`; (b) `crates/platform/clippy.toml` bans every way into a bus, 14 `disallowed-methods` rows on `zbus`, and the peer-credential rows of 2.7 (The bus); the two reviewed call sites in `keystore/secret_service/bus.rs` carry an `expect` listed in
   `tools/guards/keylint/suppression-sites.txt`, and `tools/dev/secret-service/ban-control.sh` proves each row fires;
   (c) `deny.toml` bans `keyring`, `keyring-core`, the store crates, `secret-service`, `oo7`, `linux-keyutils`,
   `db-keystore`, `dbus`, `libdbus-sys`, `dbus-secret-service` and `zbus-secret-service` outright, and allows `zbus`
   only below `pigeon-platform` and `zruntime` only below `zbus`, with negative controls in
   `tools/guards/tests/deny_t1_store_bans.rs`; the card of a native store takes its row out in the same change;
   (d) the T1 tests in CI use a real Secret Service daemon: the stage `secret-service` runs them against
   `dbus-daemon` and `gnome-keyring-daemon` in the derived test image, fails when one is missing and checks the
   exact number of tests. Flow F04 (unlock with password and factor) is proven on T1 only by the
   profile tests of that stage (`crates/sdk/tests/os_keychain_profile_daemon.rs`, which go through the product
   entries and count one item per profile by its account attribute); a run of F04 that ends on T2 (the dev image
   has no session bus) proves the password path only, and `crates/sdk/tests/no_session_bus.rs` fails when the
   product-path tests of the sdk could reach a real store. **The end-to-end F04 image** (holder
   SL-HOLD-PS959 S1 to S7): (S1) a test-only sidecar container runs `dbus-daemon` and
   `gnome-keyring-daemon` as uid 65532, the uid of the CLI (the adapter's peer check refuses any other), on a base
   pinned by digest; it is a test image and never a product artifact, the distroless CLI image stays unchanged and
   no fake keyring is used anywhere; (S2) the sidecar has no network, a read-only root file system, every
   capability dropped, `no-new-privileges` and pids and memory caps, and its bus listens on a `unix:path` only (no
   `tcp`, which the adapter refuses too); (S3) the bus socket lies on a named volume (never a bind mount), mounted
   read-only at `/run/user/65532` in the CLI container, with `DBUS_SESSION_BUS_ADDRESS` unset so the default
   resolution of the product is exercised and the product has no test switch; the keyring home is a second
   volume the CLI never mounts, unlocked with a random login password per run that is never printed; (S4) F04
   asserts T1 positively: `<profile>.locator-10` present, kind `0x10` in the key file, one item for the profile
   in the oracle and the T1 notice on standard error, so a broken sidecar (answering `Absent`, giving T2 and a
   password-only unlock) fails F04 instead of passing it; (S5) a wrong factor (the oracle overwrites the item)
   ends with the text of `WrongPasswordOrFactor`, not the retry text, and the profile opens once the value is
   restored; a locked keyring ends with the retry text; (S6) a canary: the T1 value, read through the oracle,
   is absent in raw and in hex from the profile volume, the CLI streams, the node's disk and the packet capture,
   with a planted control that must be found; (S7) every flow run without the sidecar stays on T2, unchanged;
   (e) **the T1 item stays on this device.** Windows: `windows-native-keyring-store` 1.1.0 creates
   credentials with `CRED_PERSIST_ENTERPRISE` by default, which roams to the user's other computers; the adapter
   sets persistence to local (`CRED_PERSIST_LOCAL_MACHINE`), and a test reads the stored credential's `Persist`
   attribute back. macOS: the legacy keychain module of `apple-native-keyring-store` 1.0.2, or its `protected`
   module only with a `ThisDeviceOnly` accessibility and never with iCloud sync. Linux Secret Service has no sync of
   its own; a user's desktop sync tool is outside our control and is named in the threat model (rule 7).
6. **The T2 label is `pigeon.unlock.pwonly.v1`.** T2 is **never** `pigeon.unlock.v1`
   with a zero or empty factor. **Reason:** the kind byte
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
   is still required). It is recorded here so that no reviewer reads it as an oversight. **Conditions of the exception:**
   (a) the T1 value exists only in the OS credential store and in `crypto`'s zeroizing buffers (on Linux also in
   the buffers named by the signed residual of (b)): never in an
   environment variable, a file (the locator file of 2.10 included), a log, an error, a cache for a retry, or a
   mock or file-backed store;
   (b) **threat model** (security-lead). `docs/security/threat-model.md` section 2.3 quotes this sentence verbatim,
   and spec §9 carries the presence text of 2.12. The text: an unencrypted
   Secret Service collection (an empty login password, autologin, a collection stored in clear under
   `~/.local/share/keyrings`) reduces T1 to T2, although the UI says "protected by your system login"; and other
   processes of the same user can read the item, because Secret Service and Credential Manager have no per-app
   access control (the macOS Keychain asks only for items created by another signed app).
   **[PS-839] Signed residual of the Linux adapter** (signed by the user 2026-11-04, on security-lead holder
   SL-HOLD-PS839-r2): "On Linux the 32-byte T1 value crosses the local session bus unencrypted (plain Secret Service session) at set-up and at each unlock. Unwiped copies stay in the D-Bus client buffers of the Pigeon process and in the bus daemon heap until reused, and can reach swap or a hibernation image. A process of the same user or root can read the value on the bus, which it can already do by asking for the item (ADR 0008 2.3 rule 7b). Another user cannot: non-unix addresses are refused and the bus peer uid is checked before the first byte. On a disk stolen without full-disk encryption, such a copy can reduce T1 to T2, password only under Argon2id, never below. The encrypted session is not used: it stops none of these attackers, and its crate form uses a non-cryptographic generator." Closing card: PS-1070 (M5, encrypted Secret Service session and locked buffers for the T1 value), which ends this residual;
   (c) after an explicit re-wrap away from T1 (2.9 rule 3), the superseded item is deleted, only once the new wrap
   and its locator are durable (2.10 "Changing the kind"); this is the completion of an explicit user action, so
   2.3 rule 1 still holds;
   (d) when the profile is removed (the deletion of this device's profile, the discard of a recovery),
   its T1 item goes with it: once the database and the key file are gone, `remove_profile` lists the item's name with
   origin `0x02` before its locator file goes and removes the item through the clean-up of the attempt list (2.10
   "[PS-963] The T1 item goes with the profile"). A store that is not ready at the start refuses the removal with
   nothing removed; what stays when the store stops answering in between is the residual of section 3.

### 2.4 Windows and Linux (designs; validation is a card each)

- **Windows:** the K6 construction with the label `pigeon.factor.windows-tpm.v1`, the `windows` crate (feature
  `Win32_Security_Cryptography`), verified on a real TPM 2.0 by card PS-095. The peer point has its
  own DST (`pigeon.factor.windows-tpm.peer.v1`, 2.8). The raw output is the 32-byte x-coordinate **big-endian**:
  CNG's `NCryptDeriveKey` with `BCRYPT_KDF_RAW_SECRET` returns the secret **little-endian**, so the adapter reverses
  it before writing the buffer, and the 2.11 vector (computed big-endian) catches a missing reversal. Whether the
  Platform Crypto Provider supports `BCRYPT_KDF_RAW_SECRET` at all is unverified (PS-095). If it does not, or if
  PCP lacks ECDH, the deterministic RSA fallback is used, **as its own kind** `windows-tpm-rsa` (0x03, label
  `pigeon.factor.windows-tpm-rsa.v1`): never a CNG-side KDF (`BCRYPT_KDF_HASH`, `BCRYPT_KDF_HMAC`), which would
  derive outside `crypto` with Microsoft's own encoding. **Non-exportable:** both CNG keys (ECDH and RSA)
  are created in the Platform Crypto Provider without `NCRYPT_ALLOW_EXPORT_FLAG` (or any export policy), and the
  RSA key is dedicated to this one digest: it signs nothing else and has no other use.
- **Linux:** the K7 construction with the label `pigeon.factor.linux-tpm.v1`, `tss-esapi` 7.7.0 (not the 8.0
  alpha), verified against `swtpm` in a derived test image (`libtss2-dev`, `swtpm`) by card PS-096.
  The HMAC input is the fixed 32-byte ASCII string `pigeon.factor.linux-tpm.input.v1`, the same on
  every install: the per-install secret is the TPM-resident key, so a per-install input adds nothing and, stored
  on disk, would be one more file that changes the factor (2.8 rule 3). **Non-exportable:** the HMAC key
  is generated inside the TPM (`sensitiveDataOrigin`) with `fixedTPM | fixedParent | userWithAuth` and no
  duplication policy, so it cannot leave this TPM. Importing the known HMAC key of 2.11 into `swtpm` is for tests
  only and never exists in a product path.
- **Same split on both:** the `platform` adapter returns only the raw output (the `NCryptSecretAgreement` secret,
  the deterministic RSA signature of the fallback, or the `TPM2_HMAC` result) in a zeroizing buffer; `crypto` runs
  the HKDF with the label above. Nothing in `platform` hashes or derives (2.1).

### 2.5 Open and decided questions

| # | Decision | Who | State |
|---|---|---|---|
| D1 | macOS Rust route: **A** a Swift shim (about 60 lines of Swift built by `build.rs` with `swiftc -emit-library -static`, exported with `@_cdecl`), or **B** `security-framework` with a signed app, a Developer ID, a provisioning profile and the `keychain-access-groups` entitlement (dev builds cannot run the real path: K4). S6 and the technical-director recommend A (it is the route proven on hardware). | technical-director and the user | **Open.** Card PS-094 already states "the route chosen by the user" |
| D2 | May the host run Rust on macOS, or is there a macOS CI runner, to compile and run the Rust binding? S6 is research only on the Rust side. | the user | **Open** |
| D3 | Does the T0 no-password mode require user presence (Touch ID, Windows Hello, a TPM policy), given that same-user malware can ask the chip for the factor (K3)? | security-lead, with the user if it changes UX | **Decided by the user, 2026-10-23: yes.** The no-password mode requires user presence (Touch ID on macOS, Windows Hello on Windows, a TPM policy) at every unlock, enforced by the access policy of the hardware key (Secure Enclave access control, a Windows Hello key, a TPM policy), never by a prompt inside the app. It is **not offered where presence is unavailable**: there is no no-password mode on Linux (a TPM PIN is a password), on the web (ADR 0002 §2.8) or on mobile, where the password is mandatory in v1. Where it is offered, the password is the primary choice and the screen states the risks before the user picks the mode. How each platform attaches the policy to its key is for the binding cards PS-094 to PS-096; the construction of 2.8 does not change, but the pairs of 2.9 do (no `0x04`, `0x03` only with the Windows Hello policy, "presence enforced" reported by the adapter). The residual is in the threat model (2.12) |
| Q1 | Exact wording and placement of the T1 and T2 warnings. | ux-designer | Open, not blocking |

The port of 2.7 does not depend on D1 or D3: both routes of D1 write into the same Rust buffer, and user presence
**is** an access-control flag on the hardware key, not a change of the construction.

### 2.6 Crates (versions of the crates.io API on 2026-10-22; each row says whether it was compiled)

| Use | Crate | Note |
|---|---|---|
| macOS shim | none (Swift) | route A |
| macOS Security framework | `security-framework` 3.7.0 | route B only; no CryptoKit blob support |
| Windows | `windows` 0.62.2 | a newer release may exist when coding |
| Linux TPM | `tss-esapi` 7.7.0 | needs `tpm2-tss` 4.1.3 or later |
| T1 stores, macOS and Windows | `apple-native-keyring-store`, `windows-native-keyring-store` under `keyring` 4.2.0 | software only; research, their own card decides and takes their rows out of `deny.toml` (2.3 rule 5 (c)) |
| T1 store, Linux | `zbus` **=6.2.1**, `default-features = false`, features exactly `default-rt`, `target_os = "linux"` only; `zruntime` 0.2.2 below it | compiled and run against `dbus-daemon` 1.14.10 and `gnome-keyring` 42.1. Tracing off, plain session (signed residual, 2.3 rule 7 (b)). No `dbus-secret-service`, `libdbus` or store crate. The lockfile gains `endi` 1.1.1, `memoffset` 0.9.1, `ordered-stream` 0.2.0, `serde_repr` 0.1.21, `uds_windows` 1.2.1, `zbus_macros` 6.2.1, `zbus_utils` 6.1.0 and `zcheapstr` 1.2.0; no build script runs in a unit of ours. The exact versions of `zbus` and `zruntime` are rows of the pin table of `Rule::ClippyBans` |
| Not used | `apple-security-framework` (stale), `linux-keyutils` (session-bound) | |
| Peer point (`crypto`) | `p256` **=0.14.0**, `default-features = false`, features `arithmetic`, `group-digest` | compiled and run (2.11); see below |

Each is added by the card that validates it, with an exact pin; all of them live in `crates/platform` (spec §2.1,
the only crate with platform `cfg`) and none in `crates/crypto`. The derivation crates live in `crates/crypto`
(ADR 0004 §2 rule 2): `hkdf` and `sha2` for the factor, and a RustCrypto P-256 implementation with RFC 9380
`hash_to_curve` for the peer point.

**`p256` pin.** Checked on the crates.io API on 2026-10-23: `p256` 0.14.0 (2026-07-03) is the newest
stable release. The `GroupDigest` implementation for `NistP256` (`HASH_TO_CURVE_ID = "P256_XMD:SHA-256_SSWU_RO_"`,
`ExpandMsg = ExpandMsgXmd<Sha256>`) is behind the feature **`group-digest`**, not `hash2curve` alone
(`src/arithmetic/hash2curve.rs`: `#[cfg(feature = "group-digest")]`); a build with only `hash2curve` has no
`hash_from_bytes` (found by compiling). `group-digest` pulls `hash2curve` 0.14.0 and `sha2` 0.11; resolved together with `elliptic-curve` 0.14.3, `primeorder` 0.14.0, `primefield` 0.14.0, `digest` 0.11.3, `sha2` 0.11.1,
the same `sha2`/`digest` series as the workspace lock, so no second `sha2` appears among our direct
dependencies (spec §3.13.5 rule 9). `crypto` needs no `ecdh` feature (the hardware does the ECDH); the oracle of
2.11 enables it only to compute the chain vectors. `crates/crypto/Cargo.toml` and `Cargo.lock` carry `p256` for the factor module of 2.7 (2.11).

### 2.7 The factor port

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
    fn presence(&self, locator: &KeyLocator) -> Presence;           // 2.9 rule 1, asked before raw_output
    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError>; // T1 names the item first; T0: Temporary(WrongAdapter)
    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError>; // rule 5; T1 consumes the RecordedAttempt, returns it on Ok
    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError>; // undo (2.8 rule 2), 2.3 rule 7 (c); typed
    fn raw_output(&self, locator: &KeyLocator, input: HardwareInput<'_>, out: &mut RawOutput)
        -> Result<usize, FactorSourceError>;                       // the count written (rule 1)
}
```

```rust
// crates/crypto, module `factor` (no Debug, Display, Clone, Serialize; zeroize on drop)
pub struct Factor(/* Zeroizing<[u8; 32]> in the locked-allocation handle of spec §3.13.5 rule 11 once PS-080 is Done */);
pub fn derive_factor(source: &dyn FactorSource, locator: &KeyLocator) -> Result<Factor, FactorError>;
```

**As built.** The port is `crates/platform/src/keystore.rs`; `Presence` is the one of
`pigeon_platform::capability`. `presence` is the "presence enforced" report of 2.9 rule 1, asked by `crypto` from
the adapter of the wrap's kind before any `raw_output` call, so the gate never takes a presence claim from a
caller; `raw_output` returns the count it wrote; and `create` takes a `NewKey`, whose `Stored` form carries the
sealed `T1Value` (a boxed `Zeroizing<[u8; 32]>` without `Debug`, `Display`, `Clone`, `Copy`, `Serialize`,
`Deserialize`, `Default`, `Eq` or `Hash`, rule 5), never a bare `Zeroizing<[u8; 32]>`. The factor module is
`crates/crypto/src/factor.rs` (`Factor`, `derive_factor`); the factor modes of the root-key wrap take the adapter
itself (`pigeon_crypto::local_protection::factor_modes`: `FactorAccess`, `create_with_factor`,
`unlock_with_factor`, `change_password_with_factor`), never a factor or a presence value, and run, in this order,
the kind check of rule 4, the presence report, `check_mode`, the input/mode check and only then the factor call.

Rules:
1. **The buffer is Rust's.** `crypto` allocates the `RawOutput` (through the locked-allocation port of spec §3.13.5
   rule 11 once PS-080 is Done, `Box<Zeroizing<[u8; 256]>>` until then), sets its length to the kind's raw length
   (2.8) and lends it to the adapter as `&mut`. The adapter writes exactly that many bytes and returns the count;
   `crypto` refuses any other count. Across a C ABI (the Swift shim of D1 route A) the call is
   `fn(blob_ptr, blob_len, peer_ptr, 65, out_ptr, out_len) -> i32 status`: the shim copies the shared secret into
   `out_ptr` and returns a status code; **no buffer allocated by Swift or C crosses the boundary** and there is no
   foreign `free`. Copies inside the foreign library (CryptoKit's `SharedSecret`, `tss-esapi`'s `Digest`, CNG
   buffers) are dropped by the adapter right after the copy; whether they are wiped is the library's (residual
   risk, the same class as ADR 0002 §2.10). Each platform card, PS-094, PS-095 and PS-096 (M4) and PS-840 (M1.5),
   records what its library does with its copy and closes this residual for its platform: the copy is avoided (the
   library writes into a caller buffer that the adapter wipes) or wiped.
2. **The adapter never sees a label.** It receives `HardwareInput` bytes and returns raw bytes. Labels, DSTs,
   HKDF and `hash_to_curve` are in `crypto` only (ADR 0004 rule 2).
3. **T1 values are made by `crypto`.** At creation `crypto` draws the 32 bytes through the hedged derivation of ADR
   0013 row 20 (2.8 row `0x10`), not a bare OS draw, and passes them to `create`; the adapter only stores and loads
   them. `create` for T0 kinds takes no value (the hardware makes its own key).
4. **The kind comes from the header, not from the adapter.** At unlock `crypto` reads the kind from the wrap
   header (2.9) and asks for that kind's adapter; if the adapter for that kind is missing or reports another kind,
   unlock fails as a temporary failure (wrong build or wrong platform), never by trying another kind.
5. **The secret-carrying types are sealed.** `RawOutput`, `Factor` and the type that carries the T1 value
   have no `Debug`, `Display`, `Serialize` or `Clone` (a bare `Zeroizing<T>` is `Clone`, and `Serialize` under
   `zeroize`'s `serde` feature, so neither is used as the public type). Compile-fail tests (`trybuild`) bound to the real types prove it, the spec §3.13.3 pattern.
6. **The hardware keys are non-exportable** (2.2 K2, 2.4): the Secure Enclave key never leaves the chip,
   the CNG keys have no export flag, the TPM HMAC key is `fixedTPM | fixedParent` without a duplication policy.

**Error classes** (the T0 rows are candidates, unverified, and each binding card pins its codes with a test per class; the T1 store row is pinned and tested):

| Platform | Key loss | Temporary failure |
|---|---|---|
| macOS SE | CryptoKit refuses the blob (`init(dataRepresentation:)` throws); `SecureEnclave.isAvailable` false on an install whose header says `macos-se` | any other error, including an unrecognized CryptoKit error |
| Windows TPM | `NTE_BAD_KEYSET` (the named key does not exist) after the provider opened | provider not ready or busy, `TPM_E_*` lockout or retry codes, any unrecognized code |
| Linux TPM | `TPM_RC_INTEGRITY` when loading the key blobs (cleared TPM or another TPM) | `TPM_RC_RETRY`, `TPM_RC_YIELDED`, `TPM_RC_TESTING`, `EBUSY`, `EACCES` on `/dev/tpmrm0`, any unrecognized code |
| T1 store | the item does not exist in a store that has a default collection, lists at least one collection, every one unlocked, and holds the mark of the store tag of the name (`KeyMissing`; 2.7 Prepare and the store mark) | store locked, no storage access, no D-Bus session or Secret Service, no default collection, no collection listed, platform failure, a proven absence in a store without the mark of the store tag of the name |

**T1 on Linux, pinned.** The adapter opens one connection per port call and asks for no prompt.
- **Bounds:** each bus call waits at most **2 s** and each port operation at most **10 s**, the handshake
  included (five calls of 2 s; user decision 2026-11-04 on the pick of security-lead holder SL-HOLD-PS839-r2, a
  usability value with no security impact). `create` makes six calls under the same 10 s (ruling SL-ASK-PS966 C1;
  the bounds do not change). An absence proof over many collections can need more
  calls and stops at the same deadline, as `Temporary(ServiceUnavailable)`. The constants are `CALL_BOUND` and
  `OPERATION_DEADLINE` in `keystore/secret_service/bus.rs`. A call never blocks the caller past them: it runs on a
  scoped worker, and at the deadline the socket is shut down and the worker joined. A worker thread the OS refuses is
  `Temporary(Unclassified)`, never a panic.
- **The bus:** the address must be `unix:path=` or `unix:abstract=` in every entry, or the whole address is
  refused; an unset address means `$XDG_RUNTIME_DIR/bus`, else `/run/user/<euid>/bus`. The peer uid of the socket must
  equal the euid before the first byte is sent, and a client whose euid is the kernel overflow uid
  (`/proc/sys/kernel/overflowuid`) accepts no peer: an unmapped peer of a foreign user namespace reads as that uid, so
  a uid match proves nothing for it. The file is read once per port call, before any socket, up to 16 bytes, and must be
  one decimal `u32` (digits and at most one trailing newline); a file that cannot be read or does not parse refuses the
  bus the same way (`BusFailure::PeerUncheckable`; ruling SL-ASK-PS023 F4, holder SL-HOLD-PS983). Only the uid is compared and the pid is never read: a
  peer in another pid namespace (Flatpak, bubblewrap, firejail, a container without a shared pid namespace) has pid 0
  in `SO_PEERCRED` and the same uid, and is accepted on the uid alone. The credentials are read through `nix`
  `PeerCredentials`, whose `ucred` holds a plain `pid_t`; `rustix` 1.1.5 `socket_peercred` and `zbus`
  `Connection::peer_creds`, which build a non-zero `Pid` from that 0 (undefined behaviour,
  [rustix issue 1698](https://github.com/bytecodealliance/rustix/issues/1698)), are banned in the crate's
  `clippy.toml` (ruling SL-ASK-PS023, findings F1 and F3). The same `Pid` is built from an `SCM_CREDENTIALS`
  message, which the kernel sends only to a receiver with `SO_PASSCRED` set and which `zbus` drains on every read of
  the bus socket: the setters of that option (`rustix` `set_socket_passcred`, `nix` `setsockopt`; the crate reads
  socket options with `getsockopt` only) and `rustix` `recvmsg` are banned too (review SL-PS982, finding F-A). `tools/dev/secret-service/cross-ns.sh` runs the adapter
  against a bus in another container with its own pid namespace. The first call of an operation goes to
  `org.freedesktop.secrets`; every later call goes to the unique name in the sender header of the first reply (set by
  the bus daemon, no extra call), never to the well-known name again (ruling SL-ASK-PS966, finding MEDIUM). Without it
  the bus routes each message to the current owner, so a provider that takes the name inside one operation would
  answer part of it: a search in the old store and a `Delete` or a mark search in the new one, which reads as
  `Deleted`, `AbsentFinal` or key loss while the item sits in the old store. An owner that leaves mid-operation
  answers `ServiceUnknown` or `NameHasNoOwner` to the pinned calls; on a pinned call these names mean the owner left
  (`OwnerLeft` in `keystore/secret_service/classify.rs`), which is `Temporary(ServiceUnavailable)` in every operation,
  `available()` included, and the record is kept (review SL-PS966 item 1). `available()` never reads it as `Absent`:
  the service answered a call ago, and a first-run `Absent` would set up T2 for good (2.3 rule 3). On the first call of
  an operation the same names still mean no service, `Absent` under `available()`. A first reply without a sender, or
  a first call that failed, sends nothing more (`Temporary(Unclassified)`), except for the first-call race answer of
  `SearchItems` (Create, below): while a repeat is left, that error reply pins nothing and its repeat goes to
  `org.freedesktop.secrets` again as a first call; the first reply that is not a race answer pins its sender. Nothing
  of the race answer is used, and `zbus` 6.2.1 keeps no sender of an `UnknownMethod` reply. A repeat that finds no
  owner is `OwnerLeft`. Not closed by the pin: one provider that switches its backing database under one connection between two
  calls of one operation; a window of milliseconds that still needs the later reboot sequence, inside the physical
  limits of R4 (section 3). Closing card: PS-1071 (M1.6, the store mark read at both ends of every multi-call operation).
- **`available()`:** no reachable bus or no peer of this uid (no socket, a refused address, `ENOENT`, `ECONNREFUSED`, a
  peer of another uid, `ServiceUnknown`, `NameHasNoOwner` on the first call) is `Absent`; the same names on
  a call to the pinned owner are `Temporary(ServiceUnavailable)` (The bus, above). An uncheckable peer (a client that
  runs as the overflow uid, an unreadable overflow uid file) is `Temporary(Unclassified)`, never `Absent`: a bus exists,
  and a first-run `Absent` would set up T2 for good on a transient read failure (2.3 rules 1 and 3). No default collection is
  `Temporary(Unclassified)`, a locked default collection `Temporary(StoreLocked)`, anything else `Temporary`. Only an
  unlocked default collection is `Present`.
- **`prepare_locator`, `create`, `remove`, `raw_output`:** the same failures are `Temporary(ServiceUnavailable)`, never `Absent` and never key
  loss; so are a timed-out call, the deadline and a full backlog (`EAGAIN`). `IsLocked` and a prompt path other than
  `/` are `Temporary(StoreLocked)`, and `Prompt` is never called. No match proves absence only in a store that has a
  default collection and lists at least one collection, every one unlocked. A proven absence is
  `KeyLost(KeyMissing)` on a read only when the store holds the mark of the name's store tag, and
  `Temporary(Unclassified)` otherwise; on `remove` it is `AbsentFinal` only when the name's boot tag is not the current
  boot and the store holds the mark of its store tag, and `AbsentPending` otherwise. No match with any collection locked, or a match only in the locked list, is
  `Temporary(StoreLocked)`, also without a default collection. No match with no default collection or with no collection
  listed is `Temporary(Unclassified)`: nothing is removed and no restore is asked for. Two or more matches are
  `Temporary(Unclassified)`, and nothing is read or removed. `UnknownMethod` (the object is gone) is `Deleted` on `remove` and `Temporary` on a read. `NoSession` is
  `Temporary(AdapterFault)`. A malformed locator is `KeyLost(KeyRejected)` on a read and `Temporary(AdapterFault)` on
  `remove`. Anything else is `Temporary(Unclassified)`.
- **Create:** a service-wide search for the name comes first and any hit refuses, then `CreateItem` with
  `replace = false`. `create` takes a `NewKey::Stored` with a `RecordedAttempt` and stores under exactly
  its name: it never makes a name and writes no locator. The attempt is taken by value and handed back
  in `Created::Stored` only on success; on an error it is dropped, because its entry is already durable. An empty or non-canonical name, a T0 `NewKey::Hardware`, and a
  name whose boot tag is not the current boot are `Temporary(AdapterFault)` before any bus call (a name of another
  boot could land after a removal judged its absence final). A name is created at most once: the search refuses a name
  already in the store, and every attempt prepares a new one. A `CreateItem` the store carries out with its reply past
  a bound (or after the worker gave up: a routed call has no time bound inside one boot, holder SL-HOLD-PS966 F1)
  returns `Temporary(ServiceUnavailable)` and leaves an item under the recorded name, never a second value under a known
  locator; the next clean-up of that name deletes it. Before `CreateItem` the store that answers must hold the mark of
  the name's store tag (ruling SL-ASK-PS966 C1): no mark of that tag is `Temporary(Unclassified)` and the mark only in
  the locked list is `Temporary(StoreLocked)`, with no `CreateItem` sent and the record kept. So no item lands in a
  store other than the one of its mark, and a proven absence in the store of the mark stays a proof after a swap
  between `prepare` and `create`. The bounds are unchanged: `create` is six calls (handshake, `ReadAlias`,
  `OpenSession`, `SearchItems` of the name, `SearchItems` of the mark of the name, `CreateItem`), every one after the
  first pinned to the owner of the first reply, and nothing retries inside an operation
  except the first call, below. `OpenSession` is never the
  first call of a connection (card PS-1100): `gnome-keyring` 42.1 makes the record of a caller from an idle callback
  after its first message, and an `OpenSession` that races it aborts the daemon (the call then answers `NoReply`).
  A first `ReadAlias("default")` or `Service.SearchItems` that races the same record does not abort the daemon: it
  answers `/` or `UnknownMethod`. Only that call, and only on that answer, is sent again, at most `RACE_REPEATS` = 2
  times, each after `RACE_PAUSE` = 50 ms (`keystore/secret_service/bus/first_call.rs`; holder SL-HOLD-PS1173, residual
  R-FCR): `ReadAlias` to the owner its `/` reply pinned, `SearchItems` to `org.freedesktop.secrets`. No other
  call is repeated. The repeats run under the same `CALL_BOUND` and `OPERATION_DEADLINE`. Without the race answer each
  operation sends exactly the calls this section lists. After the last repeat the answer is the one without repeats,
  `Temporary(Unclassified)`, never key loss, never `Absent` and never `Deleted`. A store with no default collection
  answers `/` for real and also gets the repeats: 100 ms more, the same answer.
  **Residual R-FCR (stated, Low, availability only).** A loaded run of the repeat did not reproduce the first-call race,
  so the repeat is proven by its deterministic tests and not yet against a real race. If the repeat does not heal one, the
  operation fails closed as `Temporary(Unclassified)` and a retry is safe. Its closer, a run on the shape of the machine
  where the race was seen, is in milestone M1.4.
  A read searches first and opens its session only on the present path, right before `GetSecret`: four calls for a
  present item, one fewer for a proven absence.
- **Prepare and the store mark:** `prepare_locator` makes a new name, of the layout of 2.10, and stores no T1
  item. It returns the name as a `PreparedLocator` (there is no caller-supplied locator); a boot id that is not canonical is `Temporary(AdapterFault)` before any bus call. Each store holds a mark: one item with exactly the attributes
  `service=pigeon-swarm-store` and `store=<72 lowercase hex digits>`, the label `Pigeon Swarm store mark` and an empty
  secret; it holds no secret, protects no wrap, and Pigeon never deletes it. `prepare` searches the marks service-wide:
  more than `STORE_MARK_CAP` = 3 marks (ruling SL-ASK-PS966 (a): the handshake and the mark search leave three of the
  five call bounds to read tags; a test in `bus.rs` pins the cap to the deadline) (locked and unlocked together) is `Temporary(Unclassified)` before any mark is read,
  marks only in the locked list are `Temporary(StoreLocked)`, two or more unlocked marks (a race, a late landing) are all
  valid and the name takes the smallest tag, and with no mark `prepare` creates one in the default collection. At most
  five calls: the handshake, the mark search, then the tags of the marks or `OpenSession`, `ReadAlias` and the mark's
  `CreateItem`. The mark tells a provider swap from a loss: a name prepared in another store is never key loss and its
  absence never final here (holder F4). A store with more than three marks refuses every new T1 set-up for good
  (marks grow only by blind creates after an empty search: a mark `CreateItem` that lands late, a race of two
  profiles); reads and removals do not depend on the cap, the exact mark search has none (LOW, recorded by
  SL-ASK-PS966).
- **The type chain** (holder SL-HOLD-PS967 notes 1/6 and 7/6): `prepare_locator` returns a `PreparedLocator`,
  made only by a T1 adapter of `platform` (no public constructor in a product build, no `Clone`, `Copy` or `Default`);
  every T0 adapter and the absent source answer `Temporary(WrongAdapter)` and do no I/O. `KeyFiles::record_attempt(&mut
  lock, prepared)` of `pigeon-store` writes the name into the attempt list of 2.10 and returns the `RecordedAttempt<'lock>`,
  which owns the exclusive borrow of the profile lock and the name, so the lock can be neither dropped nor used for
  another write while the attempt lives. `create` consumes the attempt and returns it in `Created::Stored`;
  `KeyFiles::create_t1(attempt, key_file)` re-reads the list (a name no longer listed is `AttemptNotListed`, and nothing
  is written), writes the locator `0x10`, then the key file, and only then drops the entry. The staging database of
  the creation is built under the lock the attempt holds (`create_staging_database_for_attempt`). `KeyFiles::create`
  and `change_kind` refuse a bare T1 locator (`T1LocatorNeedsAnAttempt`). Outside `pigeon-store`, the two list
  writers `pigeon_platform::key_files::record_attempt` and `retire_attempts` and the reborrow
  `RecordedAttempt::lock_mut` are banned by a hand-written block of the member lint files, right after the PS-868
  block and byte-equal in all seven (checked by `tools/guards/tests/clippy_bans.rs`).

### 2.8 Kinds, constructions and labels (one construction per kind)

| Id | Kind | Tier | `crypto` computes and passes | `platform` returns (raw) | Factor label (`info`) |
|---|---|---|---|---|---|
| `0x00` | — | — | never valid: a zeroed header byte selects nothing | — | — |
| `0x01` | `macos-se` | T0 | peer point `hash_to_curve(msg = empty, DST = "pigeon.factor.macos-se.peer.v1")`, SEC1 uncompressed, 65 B | Secure Enclave ECDH x-coordinate, 32 B big-endian | `pigeon.factor.macos-se.v1` (25 B) |
| `0x02` | `windows-tpm` | T0 | peer point, DST `pigeon.factor.windows-tpm.peer.v1`, 65 B | PCP ECDH x-coordinate, 32 B big-endian (reversed from CNG's little-endian, 2.4) | `pigeon.factor.windows-tpm.v1` (28 B) |
| `0x03` | `windows-tpm-rsa` | T0 | `SHA-256("pigeon.factor.windows-tpm-rsa.input.v1")`, 32 B | RSA-2048 PKCS#1 v1.5 signature (SHA-256 `DigestInfo`), 256 B big-endian | `pigeon.factor.windows-tpm-rsa.v1` (32 B) |
| `0x04` | `linux-tpm` | T0 | message `pigeon.factor.linux-tpm.input.v1` (32 ASCII bytes) | `TPM2_HMAC` (SHA-256) by the TPM-resident key, 32 B | `pigeon.factor.linux-tpm.v1` (26 B) |
| `0x10` | `os-keychain` | T1 | at creation only: 32 B drawn through the hedged derivation of ADR 0013 §3.2 (row 20: `R` from the OS CSPRNG, `S` = the client hedge key `HK` of the root key, which the set-up makes first, domain `pigeon.random.os-keychain-value.v1`, context = u64 BE process start time ‖ u64 BE counter of the domain), refused when all zero (rule 2), given to the store; "creation" is also the re-wrap of an existing root key onto T1 (2.10 "Changing the kind"), which draws a new value each time | the stored 32 B | `pigeon.factor.os-keychain.v1` (28 B) |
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
   same check runs on the T1 value at creation and at load. Test, in the factor module:
   `derive_factor_rejects_an_all_zero_raw_output` (a source returning 32 zero bytes gets the error and no HKDF
   runs), with real HKDF on the accepted path (2.11). **Determinism at creation:** before any wrap or
   locator is written, `crypto` asks the adapter twice and requires the two factors to be equal (compared in
   constant time); a difference aborts the creation with `AdapterFault` and writes nothing, so an adapter that is
   not deterministic (PSS padding, a randomized ECDH wrapper) can never write a wrap that does not open again. Test: `creation_aborts_when_the_two_factors_differ`.
3. **Inputs are constants of the kind, recomputed, never stored.** The peer point is recomputed from its DST, and
   the HMAC message and the RSA digest from their strings, at every creation and unlock; none is written to the
   locator file, read from disk or accepted from `platform`. A unit test pins each recomputed value to 2.11
   (`peer_point_is_recomputed_from_the_dst_and_matches_the_vector`). Reasons: a stored point would be one more
   attacker-writable input to the factor; `hash_to_curve` output has no known discrete logarithm, so no peer
   private key exists anywhere; and one constant per kind makes the
   vectors cross-platform.
4. **One construction per kind.** Two constructions never share an id or a label (the RSA fallback is its own
   kind, not a mode of `windows-tpm`). Changing a construction means a new id and a new label (`.v2`), never a new
   meaning for an old one (spec §3.13.2 label rule).
5. **Registry.** Every string of this table is registered in spec §3.13.10 (amendment [A7]): the labels as
   "HKDF info", the two DSTs as "hash-to-curve DST", the two fixed messages as "hardware input".

### 2.9 Unlock modes, header and AAD, no silent downgrade

The wrap format (`crates/crypto/src/local_protection/format.rs`; the header window is ADR 0002 §2.3) writes the
**mode** (ADR 0002 §2.6) and the **kind byte** (2.8) into the header, covers both with the AAD and fixes their
offsets. Only these pairs exist:

| Mode | Allowed kinds | Unlock label | IKM, salt |
|---|---|---|---|
| password and factor | `0x01`-`0x04`, `0x10` | `pigeon.unlock.v1` (ADR 0002) | `pw_key ‖ factor`, 64 B; no salt |
| no password (desktop with user presence only, ADR 0002 §2.6, 2.5 D3) | `0x01`, `0x02`, and `0x03` only if its key carries the Windows Hello presence policy (T0 only, 2.3 rule 2; never `0x04`) | `pigeon.unlock.nopw.v1` (ADR 0002) | `factor`, 32 B; per-wrap 16-byte salt |
| password only | `0x20` only | `pigeon.unlock.pwonly.v1` (23 B, new) | `pw_key`, 32 B; no salt (`pw_key` is new for every wrap, its Argon2 salt is, ADR 0002 §2.7) |

Rules:
1. The writer and the reader check the pair with one function (the `check_mode` of ADR 0002 §2.6, extended with
   the kind) **before** any Argon2 work, adapter call, HKDF or AEAD. Refused: an unknown or `0x00` kind; no password with T1 or
   T2; no password with `0x04` (`linux-tpm`: no presence prompt, a TPM PIN is a password); no password with
   `0x03` (`windows-tpm-rsa`) unless its key carries the Windows Hello presence policy; password only with any kind but
   `0x20`; `0x20` with any mode but password only; and, as before, no password on the web. The adapter
   reports "presence enforced" for the key it uses (the access policy of 2.5 D3), and the writer refuses a no-password
   wrap when it does not report it; this check also runs before any adapter factor call, HKDF or AEAD. Mobile has no
   no-password mode in v1 (platform capability, as on the web).
2. `pigeon.unlock.pwonly.v1` is a new label with its own IKM length, so no pair can share a wrap key with
   another (vectors `pwonly.*` and the zero-factor test of 2.11). ADR 0002 §2.6 carries the row for the label registry, and
   spec §3.13.10 [A7] registers the label.
3. **No silent downgrade.** A changed kind or mode in the header fails the GCM check. A missing or failing adapter
   is an error of 2.3 rule 1, never a fallback. The kind changes only by an explicit user action that re-wraps
   (T1 to T0, T2 to T1 or T0 when the hardware appears; a move down to T1 or T2, for example before moving the
   profile to a machine without the chip, shows the T1 or T2 warning and asks for confirmation).

### 2.10 [PS-093] The locator file

- **What it holds:** a format version byte, the kind byte, and the kind's locator: the Secure Enclave
  `dataRepresentation` blob (`macos-se`), the CNG key name (`windows-tpm`, `windows-tpm-rsa`), the TPM public and
  private blobs of the HMAC key and the id of the fixed primary-key template (`linux-tpm`), the service and account
  names of the credential-store item (`os-keychain`; on Linux the 160 ASCII bytes
  `pigeon-swarm-t1:` followed by 144 lowercase hex digits, the one encoding, unique per attempt and holding no profile
  data: the boot tag (32 digits, the canonical lowercase UUID of `/proc/sys/kernel/random/boot_id` with exactly one
  trailing line feed stripped and the hyphens removed), the store tag (72 digits, the tag of the store mark of 2.7:
  the boot tag of the boot that made the mark, then its clock, process id and counter), then the clock (16), process id
  (8) and process counter (16) of the attempt; no randomness. The item has the attributes `service=pigeon-swarm` and
  `account=<the 144 digits>` and the label `Pigeon Swarm device key`. The 56-byte layout of the first Linux adapter is refused
  (`KeyLost(KeyRejected)` on a read) with no migration: it never shipped, `create_with_os_keychain` has no caller
  outside `crates/crypto`, so refusing it orphans nothing (ruling SL-ASK-PS966); the profile flow writes the 160-byte layout only). Nothing for `none`. **Never** a peer point, an input, a raw
  output, a factor or a wrap key.
- **[PS-966] T1 set-up order** (holder SL-HOLD-PS966 H2, user decision 2026-11-05, option A): (1) `prepare_locator`
  names the item; (2) the caller appends that name to the durable attempt list of the profile (the write rules above:
  0600, `O_CREAT | O_EXCL` temporary, `fsync`, rename, directory `fsync`), at most **8** entries per profile (user
  decision 2026-11-05; a full list makes a new T1 set-up `Temporary` until a clean-up retires an entry), and that write
  mints the `RecordedAttempt` (no public constructor in a product build, no `Clone`, no `Copy`, consumed by value, it
  owns the recorded locator); (3) `create_with_os_keychain` stores, reads back twice and wraps; (4) the locator file and
  the wrap are written; (5) the name is dropped from the list. The profile lock is held through set-up and clean-up.
  A clean-up removes only names on the list, never the name the live locator `0x10` holds (it skips it and drops it from
  the list), never by service-only search, age, pattern or sweep, and never because an unlock failed; it runs after a
  successful unlock, before the open returns (finding F7 of holder SL-HOLD-PS959-r3: the result of the
  open is fixed before the run and the run cannot change it; no list is no bus call, a stalled store costs one
  operation bound of 10 s because the first error stops the run, and 8 × 10 s needs two or more entries that are not
  live and a store slow inside every bound), stops at its first error and is never key loss. An entry is retired only on `Deleted` or
  `AbsentFinal`, and kept on `AbsentPending` and on every error. The attempt names are not secret. The list, its encoding and the clean-up are the next bullet; the profile removal refused while an entry is not
  retired is in it and in the PS-963 bullet below.
- **[PS-967] The attempt list file** (holder SL-HOLD-PS967 notes 2/6 to 4/6 and 7/6, ruling 8/6, user decisions
  2026-11-05). `pigeon-platform` owns this one format, because the `RecordedAttempt` is minted right after the durable
  write of exactly these bytes; no other crate encodes it.
  - *Name and mode:* `<database>.t1-attempts`, beside the database (a reserved name of the profile lock), mode
    **0600**, written by the write rules of this section (temporary, `fsync`, rename, directory `fsync`).
  - *Layout v1:* `version 0x01 ‖ count u8 in 1..=8 ‖ count × (origin u8 ‖ length u16 big-endian in 1..=4096 ‖ name)`.
    Origin `0x01` is an attempt; `0x02` is a T1 name whose locator goes, written only by
    `record_superseded_name` (below), whose one store caller is `PlatformFiles` and whose callers in
    `KeyFiles` are the stray path of `remove_other_locators`, the kind change (away from T1, and onto T1 over a stale
    locator) and the listing of a locator `0x10` without a key file (profile removal, clearing an
    incomplete creation, `record_attempt`, `create_t1`). Entries keep their append order.
  - *Bound and canonical form:* a file above `ATTEMPT_LIST_MAX_LEN` = 32794 bytes (2 + 8 × (3 + 4096)) is refused
    before parsing. One encoding: count 0 (an empty list is no file), a count that differs from the entries, a
    truncated entry, a byte after the last entry, an unknown version or origin, an empty or longer name and two equal
    names are refused. A malformed list is never rewritten or removed: recording, retiring, the clean-up and the
    profile removal refuse it (`AttemptListMalformed`), and it is kept byte for byte.
  - *The writers:* `record_attempt` appends (a full list is `AttemptListFull`, which makes the set-up
    `Temporary`, and a listed name is `AttemptAlreadyListed`; nothing is written) and `retire_attempts` drops exactly the
    names it is given; removing the last entry removes the file and its temporaries. Both read the file themselves
    under the lock and take no list from the caller. Each reaches the file only through the attempt-list target of the
    profile lock, which the raw mutators of `key_files` refuse (`InvalidInput`). The third writer,
    `record_superseded_name`, is the PS-843 bullet below.
  - *Live rule:* an entry is live when the key file has kind `0x10` and the payload of the locator `0x10` equals its
    name. No key file means no live name. A key file that does not decode, or kind `0x10` with a locator that cannot
    be used, is an unknown state: the clean-up fails and removes nothing. A key file of any other kind holds no live
    name, so a listed name in a stray locator `0x10` is removed.
  - *Clean-up order* (`KeyFiles::clean_up_attempts(&mut lock, source)`): (1) a source of another kind than
    `os-keychain` is refused (`KindMismatch`) before any read; (2) no list is done; (3) a malformed list is refused;
    (4) the live rule; (5) a live entry is dropped with no store call; (6) the other entries in list order: retired on
    `Deleted` or `AbsentFinal`, kept on `AbsentPending`, and the run stops at the first error, which keeps that entry
    and every later one; (7) one `retire_attempts` write at the end, whose failure keeps every entry. The caller of
    PS-959 always passes `os_keychain_source()`.
  - *Profile removal:* `remove_profile(lock, source)` refuses with `KeyStoreNotReady` while any entry other than the
    live name is left (user decision 2026-11-05), and while the store of a usable locator `0x10`
    answers `Temporary`; nothing is written or removed on either refusal. Then it drops a live entry, removes the
    files, lists the T1 name and removes its item (the PS-963 bullet below).
  - *Clearing an incomplete creation keeps the list:* `clear_incomplete_creation` refuses nothing for a pending list
    and drops, rewrites or removes no entry; a name it finds already listed stays as it is, with its origin. Its one
    write lists the unlisted name of the locator `0x10` it removes, with origin `0x02` before that file
    goes; a list it cannot write (full, malformed) keeps that locator, and activation goes on. The next creation at
    that path inherits the entries, and its clean-up removes their items.
  - *A failed set-up holds its slot until a later boot:* a set-up that failed after its item may exist keeps its entry;
    a clean-up in the same boot gets `AbsentPending` and keeps it, one in a later boot retires it (the INFO of review
    SL-PS966, accepted). `create_t1` answers `Ok` when only the final drop fails: the entry stays live and the next
    clean-up drops it with no call.
- **[PS-959] The profile flow** (holder notes SL-HOLD-PS959, -r2 and -r3; producer decisions Q0 A, Q1 A and Q2 A).
  One crate-private module of the sdk, `profile::key_protection`, is the only product caller of the root-key
  creation, unlock and re-wrap functions (with `ExistingRootKeyT1Wrap::into_attempt`, which the link needs for its
  `create_t1`), of the T1 store (`available`, `prepare_locator`) and of the attempt-list steps (`record_attempt`,
  `create_t1`, `create_staging_database_for_attempt`, `clean_up_attempts`); the `crates/sdk/clippy.toml` block
  "PS-959 key-protection bans" holds every other site out, and bans `FactorSource::{create, remove, raw_output}`,
  `change_kind` and `change_kind_to_t1` with no product site at all, so the sdk never removes an item and adds no
  kind change. `change_password` and `change_password_with_factor` have one product site, `profile::key_protection::change`
  (card PS-023, flow F05, holder SL-HOLD-PS959 H1): the password change dispatches by the kind byte exactly as the
  unlock does, so no other path of the sdk can re-wrap a root key. It re-wraps under the same factor and the same
  locator, so it stores nothing in and removes nothing from the credential store.
  - *Tier of a first run* (2.3 rule 3): the creation of a profile, the activation of a recovery and the activation of
    a linked device each ask the selection once; `Temporary` refuses with nothing written but, on T1, the record of the
    attempt. The caller's explicit `FirstRunChoice::PasswordOnlyIfStoreCannotAnswer` creates T2 in the same call only
    after a refusal before any write (a store that cannot answer at the selection, `prepare_locator` or `create`; a
    full, malformed or already-listed list; a record no longer listed; an unusable stale locator `0x10`), never on a
    store that answered and never once `create_t1` began writing.
  - *Order* (2.10, T1 set-up order): the clean-up, `prepare_locator`, `record_attempt`, the T1 wrap, the database key, then
    `create_t1`, all under one borrow of the profile lock, which the attempt holds from its record to its key file.
    A link re-wraps the draft root key with `rewrap_onto_os_keychain` and writes the key file from that wrap and the
    draft database-key wrap: the draft T2 wrap is never written on T1, and the draft holds no item.
  - *Clean-up*: after a successful unlock and the removal of the stray locators (never after a refused open, a
    creation or a confirmation by password), before each T1 record, and after each clearing of an activation (also
    one that failed, never before one: a run before the clearing would drop a live name whose locator the clearing
    then removes). It never fails the open or the set-up it runs in and logs only a class and counts.
  - *Unlock* (2.7 rule 4): by the kind byte of the key file, `none` with the password, `os-keychain` with the
    password and the factor over the locator the store read, any other kind `Temporary(WrongAdapter)`.
  - *Classes* (2.3 rule 1): `ProfileError::key_store_class` answers `Temporary` or `KeyLost` by call site: the
    refusals of a creation are `KeyStoreSetUp`, `Temporary`; an unusable locator met at an unlock is `KeyLost`.
- **[PS-843] Superseded names** (holder SL-HOLD-PS843-r2 notes 2/6, 3/6 and 7/6, producer decision Q1 A). A locator
  `0x10` that no longer opens the profile still names a T1 item; it never goes before its name is on the attempt list.
  - *The writer* `pigeon_platform::key_files::record_superseded_name(target, name)`: the target must be the attempt
    list (`WrongTarget`) and the name 1 to 4096 bytes (`Malformed`), both before any I/O; it reads and decodes the file
    itself under the lock (malformed or above the cap: `Malformed`, byte-equal); a name listed with `0x02` is `Ok` with
    no write; a name listed with `0x01` is rewritten in place to `0x02`, also in a full list; a new name in a list of 8
    is `Full`, byte-equal; otherwise it is appended with `0x02`. It writes only through the atomic write of this section
    and answers `Ok` only after it returned. **The `0x01` -> `0x02` rewrite is required:** a T1 creation whose final
    drop failed leaves its live name as `0x01`; after a later change away, that name protected a durable wrap, and the
    remove-anyway of card PS-969 drops only `0x01` entries, so it could otherwise forget an item that opens an old wrap.
  - *The pin of the name:* the store hands the writer a `SupersededName` (private field, no `Clone`, `Copy`,
    `Default` or `Debug`, no test mint) through the required port method `FileSystem::record_superseded_name`; its one
    minting site is the store helper `list_the_stray_t1_name`, which takes no name and whose signature is pinned by a
    constant (through a private core `list_the_t1_locator_name` with two pinned entries, below). The writer is banned outside `pigeon_store` and `pigeon_platform` by the PS-967 block of every other
    `clippy.toml`, which holds four entries.
  - *Precondition of the helper:* the key file reads and decodes and its header kind is not `0x10` (else an error and
    nothing written: a missing, unreadable, oversized or undecodable key file, or kind `0x10`). This is the entry
    `list_the_stray_t1_name`; the entry `list_the_t1_name_without_a_key_file` takes the opposite
    precondition: the key file is not found (a key file that is there, whatever its bytes, is `AlreadyExists`; a read
    error is `Io`; nothing written). Then locator `0x10`:
    none is nothing to list; above 4096 bytes, another version, another inner kind or an empty payload is unusable
    (`LocatorUnusable`, nothing written, the file kept byte for byte); one that decodes has exactly its payload listed.
  - *The stray path* (`remove_other_locators`, after the lock check and the token check of PS-247): under a header kind
    other than `0x10`, the stray's name is listed, and its file is removed only after that write returned; a name that
    cannot be listed keeps the file and returns its data-free error; every other stray kind is still tried, and the
    first failure is returned after the last. No store call: the item goes at the next clean-up, by the one retire rule
    of the list.
- **[PS-963] The T1 item goes with the profile** (holder SL-HOLD-PS963 as amended by SL-HOLD-PS963-r2 notes 1/7 to
  9/7). A locator `0x10` with no key file beside it still names an item; its name is listed before the file goes.
  - *One mint core* (W1): `list_the_t1_locator_name(lock, expected)` in `key_files/superseded.rs` is still the one
    site that mints `SupersededName`, with no name parameter, behind two `pub(super)` entries, each pinned by a
    constant of type `fn(&KeyFiles, &mut ProfileLock) -> Result<StrayT1, StoreError>`: `list_the_stray_t1_name`
    (PS-843, byte for byte) and `list_the_t1_name_without_a_key_file`. The second refuses a key file that is there,
    then reads locator `0x10` as the PS-843 precondition does (none: nothing to list; unusable: `LocatorUnusable`,
    the file kept byte for byte); a name already on the list, of either origin, is left as it is with no write
    (note 8/7 item 3: after a crash before the key file, the name never protected a durable wrap).
  - *Settle* (W2): `remove_profile` and `clear_incomplete_creation` list through that entry and remove the locator
    `0x10` only after the listing returned; a name that cannot be listed keeps the file and returns the error. With
    no locator `0x10` the target is still removed, which only sweeps its write temporaries (card PS-871; note 9/7
    decision a: the writers of locator `0x10` write only the name of a listed attempt and retire it only after the
    rename, so no name is lost).
  - *Record* (W3): `record_attempt`, after the lock check and before the append, lists a stale locator `0x10` with no
    key file (never removes it); an unusable or unlistable one is that error, nothing minted, the list byte for byte.
    Under a key file of another kind it only reads locator `0x10` and refuses an unusable one; a decodable one is not
    listed (no listing without an unlock token, PS-843). With seven entries and a stale name, the stale name is listed
    and the attempt is then `AttemptListFull`; no name is lost.
  - *Create* (W4, W5): `create_t1` runs the entry again after the list re-read and the key file check, before the
    locator write (idempotent: a listed name, no write). `KeyFiles::create` takes no source, refuses a bare `0x10`
    and never reads or writes locator `0x10`.
  - *Removal order* (H2r), under the lock: (1) the lock of another database; (2) a source of another kind than
    `os-keychain` (`KindMismatch`); (3) the pending check, read only (`KeyStoreNotReady`, or the list's error); (4) a
    bounded read of locator `0x10`: none or unusable makes no store call, an I/O error is `Io`, one that decodes asks
    `available()` once and `Temporary` is `KeyStoreNotReady`; (5) the live entry dropped (or the list temporaries
    swept); (6) the database and its sidecars; (7) the key file, the commit point; (8) the hardware locators
    `0x01` to `0x04`, each tried; (9) settle; (10) when a name was listed, `clean_up_attempts(lock, source)`, at most
    one store removal. It answers the `#[must_use]` `ProfileRemoved`: `Complete`, `T1ItemKept` (the item or its name
    stays), `UnusableT1LocatorKept`, or `LocatorKept` (a locator file stays); an error before step 7 leaves the
    profile openable. The sdk maps each outcome by an explicit arm (`OwnExitError::KeyStoreNotReady`,
    `KeyStoreItemKept`, `UnusableLocatorKept`, `LocatorKept`); the discard of a recovery logs only its constant class.
    Both product sites pass `os_keychain_source()` inline.
  - *Clearing order* (H4r): the lock, the database-file refusal, staging, the key file, and only once the key file
    went the hardware locators then settle. No source, no store call, no live drop. A T1 listing error
    (`LocatorUnusable`, `AttemptListFull`, `AttemptListMalformed`) outranks a hardware `Io`; activation logs those
    three and goes on, and returns every other error as `Leftover`.
- **Where and how:** next to the database, outside SQLCipher because it is read before
  the database opens. Created with mode **0600** (`O_CREAT | O_EXCL`, mode 0600, then write, `fsync`, atomic
  rename, `fsync` of the directory), in the per-user data directory; on Windows under the user's profile, whose
  ACL is owner-only (checked by PS-095). A test pins 0600 at creation (unix).
- **One file per kind:** the file name is `<database>.locator-<kind as two hex digits>` (for example
  `<database>.locator-01`), so the locators of two kinds can exist side by side.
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
  (2.3 rule 7 (c)). Away from T1, step 3 is: (3a) list the old T1 name with origin `0x02` (the PS-843
  writer, the header now of the new kind), (3b) remove the locator `0x10`, (3c) run the clean-up with the
  `os-keychain` source `change_kind` is given (required, asked only when the old kind is `0x10`). Every refusal comes
  before step 1 with nothing written: a source of another kind (`KindMismatch`), a malformed list, a full list that
  does not hold the old name, an old locator with no name. After step 2 the kind change never answers an error: it
  answers `Complete` when nothing of the old kind is left (the old name no longer listed), and `OldFactorKept` when a
  locator or a listed name is left for the next unlock or clean-up. An old T1 name whose removal is not
  `Deleted` or `AbsentFinal` stays on the attempt list for the next clean-up (residual R4 of section 3 after a provider
  swap). A move onto T1 goes only through `change_kind_to_t1` from a `RecordedAttempt` (the bare form
  refuses a locator `0x10`). The wrap it is given must be the T1 wrap of the profile's **existing** root key, so the
  stored database key still opens (holder SL-HOLD-PS959-r3 F5), not the T1 set-up of a new profile, which makes a new
  root key. That wrap comes only from `pigeon_crypto::local_protection::factor_modes::os_keychain::rewrap_onto_os_keychain`
  (holder SL-HOLD-PS973): it refuses a password not built for a new wrap, an adapter of another kind, an attempt with no
  name and a current wrap that is not password only (T2) before any derivation; it opens the current wrap with the
  password (the proving open of a password change, ADR 0002 §2.7: no raise, no upgrade gate), so a typo never becomes
  the password of the T1 wrap; it checks that the root key opens the given wrapped database key; only then does it draw
  the T1 value (ADR 0013 row 20, with the process context), store it under the name of the attempt, read it back twice
  and write the new wrap with the `m` of the current header and its authenticated `pinned` flag (ADR 0002 §2.5: every
  re-wrap carries `pinned` unchanged), removing the stored item on any failure after `create`, as the set-up does. It
  returns the token `ExistingRootKeyT1Wrap` (private fields, no constructor, test mint, `Clone` or `Debug`): the new
  wrap, the current wrap it opened, the wrapped database key it checked and the attempt. `change_kind_to_t1` takes only
  that token, and compares the stored wrapped root key and the stored wrapped database key, byte for byte, with the two
  the token was checked against: any difference (the token of another profile, a key file rewritten after the re-wrap,
  for example by a password change) is `StoreError::WrapOfAnotherKeyFile`, before the stray listing and before any
  write. Before step 1 it checks the lock, the locator cap of the name, an old kind that is not
  `0x10`, that binding, a wrap of kind `0x10` and that the name is still listed, then lists a stale locator `0x10` (of a crash, under
  the old header) with origin `0x02`, and writes nothing if it cannot; after step 2 the old T0 locator is removed and the
  entry of the attempt dropped, neither failure an error. A crash at any point leaves a header whose kind has its
  locator: before step 2 the old wrap and the old locator still open; after it, the new ones do. A locator of another
  kind left by a crash is removed only after a successful unlock under the header's kind, as the completion of that
  explicit action; a locator `0x10` is listed first (PS-843 bullet above). A crash test covers each step.
- **Lifetime:** nothing deletes, truncates or rewrites a locator file, a T1 item or a hardware key automatically
  (2.3 rule 1), except: (i) the steps of an explicit re-wrap (Changing the kind, above) and their completion after a
  crash; (ii) after a successful unlock under the kind of the header: the removal of the locators of other kinds (a
  locator `0x10` listed first) and the tightening of a wider mode to 0600; (iii) the clean-up of listed T1 names, at
  the points of [PS-959] The profile flow (after a successful unlock, before each T1 record, after each clearing of
  an activation); (iv) inside a creation: the undo of the item the same set-up stored (2.8 rule 2) and the clearing
  of an incomplete creation at a path that holds no database file; (v) a profile removal the user asked for (2.3
  rule 7 (d)). None of them runs because an unlock failed.

### 2.11 Known-answer vectors (normative)

The file `crates/crypto/tests/vectors/factor_kat.txt` is normative; the lines below are its content (the 256-byte
RSA stand-in is shown as `00 01 .. ff`, the file has it in full). The test
`crates/crypto/tests/it/factor_vectors.rs` checks every HKDF, HMAC and SHA-256 row with the crate's own `hkdf`,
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

**Bound in the crate:** the peer-point rows are asserted from the DSTs in `factor_vectors.rs`
(`macos-se.peer_pub`, `windows-tpm.peer_pub`), and the tests named in 2.8 rules 2 and 3 exist. **Still to bind on
each platform:** every platform binding card (PS-094 to PS-096) shows that its adapter plus `crypto` reproduces its
kind's `raw` and `factor` rows (with the software key of `device_scalar` where the hardware key cannot be
imported).

### 2.12 [PS-189] Same-user malware and the chip (threat note)

Decision: the T0 no-password mode requires user presence (2.5 D3, user decision 2026-10-23). The gate is `check_mode` in `crates/crypto/src/local_protection/mode.rs`; it runs on write and on read, before any factor
call, HKDF or AEAD. It allows the mode only when the build's capability is `PresenceEnforcedOnly` (desktop, never
web or mobile), the kind is `0x01`, `0x02` or `0x03` (never `0x04`) and the adapter reports `Presence::Enforced`.
This section changes no UX and no code. It records what the presence rule does and does not protect.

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

Threat-model text (it opens the hardware-factor risk bullet of spec §9): "The hardware second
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
- An adapter that fails by returning zeros cannot downgrade a wrap; the only files the factor depends
  on are the hardware key and its locator; the vectors let each platform card prove its adapter on its own.

Negative / accepted:
- Same-user malware on the same machine can ask the chip for the factor: the S6 probe disabled authValue and user
  presence on purpose (no UI in the probe). Since the user decision on D3 (2026-10-23), the no-password
  mode requires user presence, so there the factor cannot be asked for silently; with a password at T0 the
  factor has no presence requirement (T1 is a software value, T2 has no factor). The threat model says both (2.5 D3, 2.12).
- Intel Macs without T2 are T1 or T2 (K5).
- macOS needs a Swift toolchain on the build and CI hosts (route A) or a signed distribution (route B).
- Windows and Linux T0 are untested designs until PS-095 and PS-096.
- A wiped or replaced chip, a cleared TPM or a moved database ends in recovery from the seed.
- `crypto` gains the `p256` family (`elliptic-curve`, `primeorder`, `primefield`, `hash2curve`) for one
  constant point per kind. An adapter fault that returns a constant other than zero is not detectable; the
  vectors, the double derivation at creation and the per-platform tests are the defence.
- T1 is only as strong as the user's login collection: an unencrypted Secret Service collection
  makes it T2, and any process of the same user can read the item (2.3 rule 7 (b)).
- **No unnamed T1 item after a failed set-up.** Three causes could leave a T1 item that no record names; the attempt record of 2.10 (user decision 2026-11-05, option A of security-lead holder SL-HOLD-PS966) retires them:
  (1) a failed rollback `remove` keeps the record, and the next clean-up of the recorded name deletes the item; (2) an
  empty locator cannot reach `create`: the caller holds the prepared, recorded locator, and the set-up refuses an
  attempt that names no item before the store is asked; (3) a `CreateItem` that the store runs with its reply past the
  bound leaves the item under the recorded name, deleted by the clean-up when it lands, or retired only on proven
  absence from another boot in the same store. *Tests:* `a_failed_removal_does_not_replace_the_set_ups_error`,
  `an_attempt_that_names_no_item_is_an_adapter_fault_and_the_store_is_not_asked` and
  `a_set_up_whose_create_stalls_keeps_the_record_and_returns_temporary`
  (`crates/crypto/src/local_protection/factor_modes/os_keychain/tests.rs`);
  `a_create_routed_before_a_stop_lands_after_the_resume`,
  `a_stalled_create_leaves_an_item_that_a_remove_of_the_recorded_name_deletes`,
  `a_failed_rollback_remove_is_finished_by_a_later_remove_of_the_recorded_name` and
  `a_remove_of_an_absent_name_of_this_boot_is_pending`
  (`crates/platform/src/keystore/secret_service/daemon_tests.rs`). *Requirements on the T1 adapters (Linux built,
  macOS and Windows PS-840)* (also in the port docs of `crates/platform/src/keystore.rs`): `prepare_locator` names, `create` stores under
  exactly the recorded name and never makes one, create-new only, `remove` refuses an empty locator and answers
  `Deleted`, `AbsentFinal` only when the item can no longer appear, or `AbsentPending`. *Requirement on the profile flow that
  calls the set-up:* the 160-byte locator layout of 2.10 only, the order of 2.10, with the locator persisted before the wrap or
  atomically with it, and a crash test per step (c1 record written, `CreateItem` not sent; c2 sent, no reply; c3
  created, crash before the wrap; c4 wrap durable, name still listed; c5 rollback removal failed).
- **Another Secret Service provider.** The bus name `org.freedesktop.secrets` is owned
  by a new provider with its own collections while the item is in the old store. The new store holds no mark of the
  old one (2.7), so the read is `Temporary(Unclassified)`, not key loss, and a removal is `AbsentPending`: the record
  is kept and retried, and nothing is wiped. A consequence the user accepted with option A: a real loss that also
  takes the mark (a deleted or rebuilt login keyring) reads `Temporary` for good instead of `KeyLost`, and the restore
  stays the secondary action of 2.3 rule 1. Closing card: PS-1072 (M4, the adapter reports its own reason for a store without the mark, shown on the unlock screen, and the user re-signs this consequence). A swap inside one operation cannot mix the two stores: every call after the
  first goes to the owner of the first reply (2.7, The bus), and `create` refuses a store without the mark of the name.
  *Tests* (`crates/platform/src/keystore/secret_service/daemon_tests.rs`):
  `a_new_provider_keeps_the_record_and_reads_temporary_not_key_lost`, `a_provider_swap_inside_a_removal_keeps_the_record`,
  `a_create_whose_store_lacks_the_mark_of_the_name_sends_no_create_item`.
- **[PS-966] Residual R4, signed by the user on 2026-11-05** (security-lead holder SL-HOLD-PS966 note 2), verbatim:
  "After a Secret Service provider swap, a superseded or late-landed T1 item stays in the old store, named by a kept record, and is removed when that store answers again. While the old store is unreachable, an old copy of the wrap plus the password plus the old store files opens the root key: the exposure of T1 before the re-wrap."
  *Test:* `a_new_provider_keeps_the_record_and_reads_temporary_not_key_lost`. Closing card: PS-969 (M1.6): the confirmed remove-anyway of the entries, and the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; the user signs the closing row before the card is Done.
- **[PS-963] Residual of the profile removal, signed by the user on 2026-11-07** (security-lead holder SL-HOLD-PS963-r2
  note 7/7 Q1, option A), verbatim: "When a user deletes this device profile on Linux and the key store locks, stops answering or the process dies after the database and key file are gone and before the T1 item is removed, the T1 item stays in the login keyring and its name stays beside the removed profile, on the attempt list of that path or in its locator file. A store that is not ready at the start refuses the deletion with nothing removed, so this needs the store to change state within that window, or no store to be present. The deletion reports that the item was kept; a crash reports nothing. The item goes at the next clean-up at that path: a T1 creation, an activation, or an unlock of a new profile there. If none runs there, or the store never answers again (no Secret Service, the folder moved to another system), the item and its name stay, and the in-app removal of a later profile at that path is refused until the user deletes the files by hand. Who gains: someone holding an old backup of the database and key file, who knows the password and can read the keyring of that user; that backup then opens with T1 reduced to T2, password only under Argon2id, never below. No transaction spans the file system and the key store. Removing the item first would close this, but a failed file removal would leave a database nothing can unlock, with no retry."
  *Tests* (`crates/store/tests/it/key_file_removal.rs`): R4
  `an_absent_store_still_removes_the_files_and_keeps_the_name_listed`, R5
  `a_store_that_fails_after_it_answered_keeps_the_name_listed`, R15
  `the_name_is_on_the_disk_at_every_crash_point_of_a_removal`, R16
  `a_name_kept_by_a_removal_is_removed_by_the_next_t1_creation_at_that_path`. Closing card: PS-969 (M1.6): the confirmed remove-anyway of the entries, and the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; the user signs the closing row before the card is Done.
- **[PS-959] Residual of a failed T1 set-up, confirmed by the user on 2026-11-07** (security-lead holder
  SL-HOLD-PS959-r3 note 8/8 Q2, option A), verbatim: "A T1 set-up that fails after its item may exist (process killed, store stalled, a later write failed) leaves one 32-byte item in the OS credential store, named by an entry of the attempt list of that profile path. A clean-up removes it at the next T1 creation or the next successful unlock at that path; if neither runs there again, the item and its entry stay. Bound: one item per failed set-up, at most 8 entries per path; a full list makes a T1 set-up Temporary and the password-only choice still creates T2. The item protects no durable wrap and is never read; its exposure is that of a T1 item to the same user (ADR 0008 section 2.3 rule 7 (b))."
  *Tests* (`crates/sdk/src/profile/tests/key_protection.rs`): c1
  `a_crash_after_the_record_before_create_item_leaves_a_listed_name_and_no_item`, c2
  `a_create_item_without_a_reply_leaves_an_item_the_next_clean_up_deletes`, c3
  `a_crash_after_create_before_the_wrap_leaves_an_item_the_next_clean_up_deletes`, c4
  `a_durable_wrap_with_its_name_still_listed_is_dropped_without_a_call`, c5
  `a_failed_rollback_removal_is_finished_by_the_next_clean_up`, C3
  `a_full_list_the_clean_up_cannot_empty_is_temporary_and_the_choice_gives_t2`. Closing card: PS-969 (M1.6): the confirmed remove-anyway of the entries, and the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; the user signs the closing row before the card is Done.

## 4. Alternatives rejected

1. **A signature as the factor.** Not deterministic (K1).
2. **The raw ECDH secret as the factor.** No domain separation; HKDF with a label is used.
3. **RSA PKCS#1 v1.5 as the first choice on Windows.** Slow and large; it stays a fallback if PCP has no ECDH.
4. **`security-framework` persistent keys as the default on macOS.** Needs an entitlement that unsigned and
   ad-hoc signed development builds cannot get (K4).
5. **The kernel keyring as T1 on Linux.** Not persistent (K8).
6. **Silent fallback when the hardware is missing.** It would let a stolen or damaged device train users to accept
   a weaker wrap.
7. **Allowing the password-free mode at T1** (S6 question Q2). It is limited to T0 (2.3 rule 2).
8. **Storing `peer_pub` next to the blob** (the S6 lifecycle). An editable input to the factor, and a
   software peer key pair whose private half someone generated; the DST-derived point has neither problem.
9. **A random per-install HMAC input stored on disk** (the S6 wording of K7). The TPM key is already per install;
   the stored input would only add a file that changes the factor.
10. **T2 as `pigeon.unlock.v1` with a zero factor.** The adapter-fault downgrade of 2.3 rule 6.
11. **The RSA fallback as a mode of `windows-tpm`, or a CNG-side KDF.** Two constructions under one label,
    or a derivation outside `crypto` (2.4, 2.8 rule 4).
12. **A mock credential store behind a feature flag.** `keyring-core` compiles its mock without one; only a
    lint plus a fixed native store per OS keeps it out of release builds (2.3 rule 5).

## 5. Follow-ups

Open work: PS-094 (macOS binding; reproduces the `macos-se` rows), PS-095 (Windows TPM; endianness, PCP raw-secret
support, the RSA signature vector with a key fixture, the profile ACL), PS-096 (Linux TPM against `swtpm`; the HMAC
key template and an import of the 2.11 HMAC key where `swtpm` allows it), PS-186 (web factor kinds), PS-840 (T1 on
the macOS Keychain and the Windows Credential Manager, with the rules of 2.3 rule 5: no mock in release). The Swift
toolchain on the macOS CI host (devops-engineer, after D1). The closing cards of the residuals are named after
their rows (2.3 rule 7 (b), 2.7, section 3).

## 6. References

- S6 report (studio-internal): sections 1 to 5, and its output files `run.out` and `run-persist.out`.
- ADR 0002 §2.5, §2.6, §2.9 (header, AAD, unlock labels, vectors); spec §3.13.2 (label style) and §3.13.10 (registry,
  [A7]); ADR 0004 (`platform` is a leaf).
- RFC 9380 (hash to curve), Appendix J.1.1: https://www.rfc-editor.org/rfc/rfc9380 ·
  RFC 5869 (HKDF): https://www.rfc-editor.org/rfc/rfc5869
- `p256` 0.14.0: https://crates.io/crates/p256 (crates.io API, 2026-10-23); source read in the cargo registry
  volume (`src/arithmetic/hash2curve.rs`, `Cargo.toml` features).
- `@noble/curves` 2.4.0: https://www.npmjs.com/package/@noble/curves (npm registry, 2026-10-23).
- `keyring-core` 1.0.1, `mock` module without a feature flag: https://docs.rs/keyring-core/latest/keyring_core/
- Apple CryptoKit `SecureEnclave.P256.KeyAgreement`; Microsoft CNG Platform Crypto Provider and
  `BCRYPT_KDF_RAW_SECRET`; TCG TPM 2.0 `TPM2_HMAC`.

## 7. Where the contract is stated

- Factor port and tiers: sections 2.1 to 2.6; the open decisions are in 2.5. The decision log is section 9, and
  the S6 row of spec §8 points here.
1. Port of 32 bytes in a Rust-allocated zeroizing buffer across FFI: 2.7 rule 1. Kinds as byte ids in the header
   and the AAD: 2.8 table, 2.9. Labels `pigeon.factor.<kind>.v1` and `pigeon.unlock.pwonly.v1`: 2.8, 2.9. No
   silent downgrade: 2.3 rule 1, 2.9 rule 3.
2. `platform` returns only the raw output; HKDF and `hash_to_curve` in `crypto`: 2.1, 2.7 rules 1 and 2, 2.8.
3. Peer point from RFC 9380 with the given suite and DST, no peer private key: 2.2, 2.8 rule 3. One construction
   per kind: 2.8 rule 4. Cross-platform known-answer vectors: 2.11.
4. No-password mode only at T0: 2.3 rule 2, 2.9. Locator file next to the database, outside SQLCipher, 0600: 2.10.
   Temporary failures told from key loss: 2.3 rule 1, 2.7 "Error classes".
5. `crypto` rejects an all-zero factor: 2.8 rule 2. `peer_pub` recomputed, not read from disk: 2.1, 2.2, 2.8
   rule 3. Restore from seed reachable on a temporary failure, nothing wiped automatically: 2.3 rule 1, 2.10. No
   mock keyring store in release builds: 2.3 rule 5.

## 8. Reproduce

macOS only, on the host (the Secure Enclave is reachable from a native macOS process, so no container and no
image digest): `spikes/s6/run.sh`, as the invoking user, which builds the two probes with `swiftc -O` (2 s, TD-PS089,
2026-10-22) and removes every keychain item it creates. Reviewers who must not write into the repository run it on a
copy of `spikes/s6/`. Expected: the full probe prints `RESULT: PASS`; the permanent-key probe prints `-34018` for
both variants and a residue check of `-25300`.

**Factor vectors (2.11).** From the repository root, on the host (Docker, OpenSSL 3, network for crates.io
and the npm registry):

```sh
crates/crypto/tests/vectors/reproduce.sh <output dir>     # writes only into <output dir>
# knob: PS093_PREFIX=<prefix> names the one container it starts (default pigeon-ps093)
# expected: "PASS rust: 28 rows ...", "PASS noble: 28 rows ...", "PASS openssl: ALL 18 OPENSSL ROWS MATCH", exit 0
crates/crypto/tests/vectors/factor_kat_openssl.sh --self-test <output dir>   # planted-bug controls, writes only there; expected SELF-TEST PASS
./dev cargo nextest run -p pigeon-crypto --locked -E 'binary(it) & test(/^factor_vectors::/)'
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
| 2026-10-23 | PS-093 | Chosen: amend this ADR rather than add a companion, because it already holds the contract and the tier policy and named PS-093 as its completion, so one document stays the source. New 2.7 (port, Rust buffer across FFI, error classes), 2.8 (kind ids, one construction per kind, all-zero refusal, inputs recomputed), 2.9 (mode and kind pairs, `pigeon.unlock.pwonly.v1`), 2.10 (locator file, 0600, never wiped), 2.11 (vectors and oracles); `peer_pub` no longer stored (2.1, 2.2); RSA fallback is its own kind and Windows ECDH is big-endian (2.4); T2 rationale reworded after the PS-018 security re-review (2.3 rule 6); restore from seed stays reachable and nothing is wiped (rule 1); no mock keyring store in release builds (rule 5); D3 user presence open (2.5); `p256` pinned (2.6); ADR 0001 [A7] (now spec §3.13.10) registers the strings |
| 2026-10-23 | PS-093 (rework, security review SL-PS093) | T1 exception conditions, threat-model sentence and deletion of the superseded item (2.3 rule 7, M1); T1 item stays on the device, Windows local persistence and macOS `ThisDeviceOnly` (rule 5 (e), M2); one locator file per kind, reader picks the header's kind, re-wrap write order, 4096-byte cap (2.10, M3, INFO c); only `Absent` selects a lower tier (2.3 rule 3, 2.7 `Availability`, L1); "per-install" wording narrowed explicitly (2.1, L3); double derivation at creation (2.8 rule 2, L4); non-exportable keys and sealed secret types (2.4, 2.7 rules 5-6, L5); pair check before Argon2 (2.9 rule 1, INFO a); `AdapterFault` reason, creation writes nothing (2.8 rule 2, INFO b); OpenSSL self-test writes only into the output directory (section 8, INFO d) |
| 2026-10-23 | PS-226 | D3 decided by the user: the T0 no-password mode requires user presence and is not offered where presence is unavailable (Linux, the web); the password is mandatory on mobile in v1 (header, 2.3 rule 2, 2.5 D3, section 3). Spec §3.3 and the decision log carry the same text; no change to the constructions of 2.8; the pairs of 2.9 change: the no-password row loses `0x04`, `0x03` needs the Windows Hello presence policy, and the adapter reports "presence enforced" (2.9 rule 1). The code gate is a separate crypto card |
| 2026-10-24 | PS-189 | New 2.12: the no-password presence rule as shipped by PS-307 (`check_mode`), a table of what same-user malware can do per tier, the statement that with a password the T0 factor has no presence requirement and presence protects only the no-password mode, and the threat-model sentence proposed for spec §9 |
| 2026-10-30 | PS-327 (technical-director) | 2.3 rule 7 (b) note marked done (PS-189 put it into `docs/security/threat-model.md` section 2.3); the 2.12 threat-model text is now the last risk bullet of spec §9, which links the threat model. No rule changes |
| 2026-10-31 | PS-210 | Implementation record of 2.7-2.11, no change to a kind, label, DST, construction or vector: the port lives in `crates/platform/src/keystore.rs` and gains `presence(&locator)` (2.9 rule 1, asked before `raw_output`) and the written count as the return of `raw_output` (2.7 rule 1); `create` takes the sealed `T1Value` (2.7 rule 5); the factor module `crates/crypto/src/factor.rs` with `p256` =0.14.0 (`arithmetic`, `group-digest`; resolved with `elliptic-curve` 0.14.3, `hash2curve` 0.14.0, `primeorder` 0.14.0, `primefield` 0.14.0); the tests named in 2.8 rules 2 and 3 and the peer-point rows of 2.11 bound in the crate; the factor modes of the root-key wrap take the adapter, never a presence value |
| 2026-10-31 | PS-211 | 2.8 row `0x10`: the T1 value is the hedged derivation of ADR 0013 row 20 (`S` = `HK`, domain `pigeon.random.os-keychain-value.v1`, known answer `os-keychain-value` in `crates/crypto/tests/vectors/hedge_kat.txt`, OpenSSL oracle `hedge_kat_openssl.sh`), not a bare OS draw; the length, the label, the construction and the vectors of 2.11 are unchanged. The set-up `pigeon_crypto::local_protection::factor_modes::os_keychain::create_with_os_keychain` runs: password and adapter-kind checks, the root key (seed-hedged), the T1 value from its `HK`, the all-zero refusal, `FactorSource::create`, the read-back twice through the PS-210 gate (equal to the factor of the drawn value), then the wrap; on a failure after `create` (load, another value, two different read-backs, the wrap) it removes the item it stored through the new port method `FactorSource::remove(&locator)` (2.8 rule 2: no T1 item is left) and returns its own error, also when the removal fails (the orphan item is then the residual of §3, "Residual: an orphan T1 item after a failed set-up", producer decision 2026-11-01; the removal's outcome is matched exhaustively, never dropped); `remove` is asked only to undo a failed creation and for 2.3 rule 7 (c), never on an unlock failure (2.3 rule 1). A `create` that succeeds with an empty locator is an `AdapterFault` with no read-back and no removal (nothing names the item). The adapter contract for the binding cards PS-839 and PS-840 is in the `create` and `remove` docs of `crates/platform/src/keystore.rs`: a non-empty locator, a unique item per `create`, nothing left on a `create` error, `remove` refuses an empty locator and treats a missing item as success. `create_with_factor` refuses an `os-keychain` adapter, so no caller-made value reaches a wrap (2.7 rule 3); 2.7 rule 3 points at ADR 0013 row 20 |
| 2026-11-04 | PS-839 | The Linux T1 adapter: 2.3 rule 5 (a)-(d) rewritten (no store crate on Linux, sealed port, `zbus` bans, deny rows, real daemons), rule 7 (b) gains the residual the user signed on 2026-11-04 (rule 7 (a) names it), 2.6 row split with the exact versions, 2.7 pins the T1 error names and the bounds (2 s per call, 10 s per operation), 2.10 pins the locator bytes. No change to a kind, label, DST, construction or vector |
| 2026-11-05 | PS-839 (rework, security review SL-PS839) | 2.7: absence is proven only with a default collection and at least one listed collection, every one unlocked (security pick A on the user question), and a refused worker thread is temporary. 2.7 no longer calls the stalled `CreateItem` an orphan of 2.10: the case is open, PS-966 looks for a fix, no residual row. Section 3 gains the provider residual the user signed on 2026-11-05, with its pinning test. No change to a kind, label, DST, construction or vector |
| 2026-11-05 | PS-966 | User decision 2026-11-05, option A of security-lead holder SL-HOLD-PS966. 2.7: the port gains `prepare_locator`; `create` takes `NewKey` (`Hardware` for T0, `Stored` with a `RecordedAttempt` for T1) and the T1 adapter stores under exactly the recorded name; `remove` returns `Removal` (`Deleted`, `AbsentFinal`, `AbsentPending`, exhaustive at every caller, `retires_the_record`); the stalled `CreateItem` case is closed by the record; the store mark tells a provider swap from a loss. 2.10: the T1 locator is 160 bytes (boot tag, store tag, clock, process id, counter), the set-up order prepare, record, create, the attempt list cap of 8 per profile (user decision), the clean-up rules, and the re-wrap step 3 keeps a record that is not retired. Section 3: the PS-211 residual is rewritten with its causes 1 to 3 retired, the provider row is rewritten (`Temporary`, not key loss), and residual R4 is added as the user signed it. Ruling SL-ASK-PS966 (security-only, applied by the producer): `STORE_MARK_CAP` = 3; `create` checks the mark of the name before `CreateItem` (six calls, same bounds, H7 amended); every call after the first of an operation goes to the unique sender of the first reply; the 56-byte PS-839 layout never shipped and PS-959 writes only the 160-byte one. The attempt list and its clean-up are card PS-967. No change to a kind, label, DST, construction or vector |
| 2026-11-05 | PS-967 | Security-lead holder SL-HOLD-PS967 notes 1/6 to 7/6 and ruling 8/6, user decisions 2026-11-05 (clearing an incomplete creation keeps the list; the profile removal refuses while an entry is not retired). 2.7: `prepare_locator` returns a `PreparedLocator` (T0 adapters and the absent source answer `Temporary(WrongAdapter)`), `create` takes `NewKey<'_, 'lock>`, consumes the `RecordedAttempt` and returns it in `Created::Stored`; new bullet on the type chain `PreparedLocator` -> `KeyFiles::record_attempt` -> `RecordedAttempt` holding the lock -> `create` -> `KeyFiles::create_t1`, and on the ban block of the member lint files. 2.10: new bullet on the attempt list file (name, layout v1, 32794-byte bound, canonical rules, the two writers, live rule, clean-up order, removal refusal, clearing keeps the list, a failed set-up holds its slot until a later boot; `platform` owns the format). Spec 3.3 unchanged (the cap of 8 is already there). No change to a kind, label, DST, construction or vector |
| 2026-11-06 | PS-843 | Security-lead holder SL-HOLD-PS843 as amended by SL-HOLD-PS843-r2 notes 1/6 to 7/6, producer decision Q1 A (list first). 2.10: new bullet "[PS-843] Superseded names" (the third writer of the attempt list, `record_superseded_name`, with the required `0x01` -> `0x02` rewrite; the `SupersededName` pin through the required port method `FileSystem::record_superseded_name` and one minting site with no name parameter; the helper precondition; the stray path lists the name before the file goes and asks the store nothing); the attempt-list bullet names the writer of origin `0x02` and its callers; "Changing the kind" gains steps 3a to 3c away from T1 (no error after step 2, `KindChanged::Complete` or `OldFactorKept`, the source required on `change_kind`) and the token form onto T1 `change_kind_to_t1` (a stale locator `0x10` listed first; its wrap must be the T1 wrap of the existing root key, from a crypto operation of a separate card, finding F5 of holder SL-HOLD-PS959-r3). The PS-967 block of every `clippy.toml` holds four entries (`record_superseded_name` added). No change to a kind, label, DST, construction or vector |
| 2026-11-06 | PS-973 | Security-lead holder SL-HOLD-PS973 notes 1/7 to 7/7 (findings F1 to F4). 2.8 row `0x10`: the T1 value takes the process context of ADR 0013 row 20 as amended (start time ‖ counter), and "creation" includes the re-wrap of an existing root key onto T1. 2.10 "Changing the kind": the T1 wrap of the existing root key comes only from `rewrap_onto_os_keychain` (s1 refusals before any derivation, the proving open with the password, the database-key check, the shared T1 draw, store and read-back, the new wrap at the current `m` with the authenticated `pinned`, the same undo as the set-up), which returns the token `ExistingRootKeyT1Wrap`; `change_kind_to_t1` takes that token and refuses with `WrapOfAnotherKeyFile`, before the stray listing and any write, a key file whose wrapped root key or wrapped database key is not byte-equal to the ones the token was checked against. No change to a kind, label, DST, construction or length; the `os-keychain-value` known answer of ADR 0013 is recomputed |
| 2026-11-06 | PS-963 | Security-lead holder SL-HOLD-PS963 as amended by SL-HOLD-PS963-r2 notes 1/7 to 9/7. 2.3 rule 7 gains (d): the T1 item goes with the profile. 2.10: the profile removal also refuses while the store of a usable locator `0x10` answers `Temporary`, and lists the name before the file goes; clearing an incomplete creation lists the name of the locator `0x10` it removes (note 7/7 Q2 as corrected by note 9/7 decision b, security-only, replaces the no-write clause of ruling 8/6 Q4); the `0x02` writer gains the callers without a key file; the PS-843 helper becomes one private mint core with two pinned entries; new bullet "[PS-963] The T1 item goes with the profile" (W1 to W5, H2r, H4r, the record stale step, the `create_t1` listing, the temporaries sweep). Section 3 gains the residual of note 7/7 Q1, pending the user's signature |
| 2026-11-06 | PS-959 | Security-lead holder notes SL-HOLD-PS959, -r2 and -r3 1/8 to 8/8 (r3 wins), producer decisions Q0 A, Q1 A and Q2 A. 2.3 rule 5 (d): flow F04 is proven on T1 only by the sdk profile tests of the stage `secret-service`, and `no_session_bus` makes the T2 premise of the other tests loud; the end-to-end F04 image is fixed as holder S1 to S7 (a test-only sidecar with `dbus-daemon` and `gnome-keyring-daemon` as uid 65532, no network or capabilities, the socket on a read-only named volume with `DBUS_SESSION_BUS_ADDRESS` unset, T1 asserted positively, wrong factor, canary, T2 unchanged without it), the distroless CLI image unchanged and no fake keyring; card PS-023 builds it. 2.10: the clean-up runs after a successful unlock, before the open returns, with the result of the open fixed before it (finding F7, numbers stated); new bullet "[PS-959] The profile flow" (one crate-private module, its bans, the tier of a first run on create, recover and link with the explicit password-only choice, the order under one lock borrow, the link re-wrap of the draft root key, the three clean-up placements, the unlock by kind, the classes by call site). Section 3: the residual of a failed T1 set-up (Q2 A text), pending the user's confirmation. No change to a kind, label, construction or vector |
| 2026-11-07 | PS-929 | The user signed the residual of the profile removal (SL-HOLD-PS963-r2 note 7/7 Q1, with the clearing text of note 9/7 Q2) and confirmed the residual of a failed T1 set-up (SL-HOLD-PS959-r3 note 8/8 Q2); section 3 rows marked signed and confirmed, both now in force. |
| 2026-11-08 | PS-1018 (ruling O1, producer) | 2.6 title, the Evidence line of the header and the 2.7 caption of the error classes say what was compiled: the T0 bindings and the Windows and Linux T0 designs are not compiled or run; the Linux T1 adapter and `p256` are, and the T1 row of the error classes is pinned and tested. No rule changes |
| 2026-11-08 | PS-1018 (ruling O2, producer) | 2.6 `p256` pin: `elliptic-curve` 0.14.3, the version of `Cargo.lock` and of the PS-210 row; the 0.14.1 of the first resolution is gone |
| 2026-11-08 | PS-1018 (ruling O3, producer) | Cards that are Done are stated as done: ADR 0002 §2.6 carries the narrowing and the `pigeon.unlock.pwonly.v1` row (2.1, 2.9 rule 2); `p256` is in `crates/crypto` (2.6); the peer-point rows are bound in the crate and only the platform bindings remain (2.11); the wrap format and its offsets are `crates/crypto/src/local_protection/format.rs` (2.9; the producer ruling named the facts as built); the threat model says both (section 3); section 5 keeps only open work (PS-094, PS-095, PS-096, PS-186, PS-840 as future work) |
| 2026-11-08 | PS-1018 (ruling O4, producer) | 2.7 as built: `create` takes a `NewKey`, and `NewKey::Stored` carries the sealed `T1Value`, as the sketch and the code have it |
| 2026-11-08 | PS-1018 (ruling O5, producer) | 2.5 is titled "Open and decided questions": D1, D2 and Q1 open, D3 decided by the user on 2026-10-23. The section number is unchanged |
| 2026-11-08 | PS-1018 (ruling O6, producer) | 2.3 rule 5 (b) counts 14 `zbus` rows for the ways into a bus and names the peer-credential rows of 2.7 (The bus) as the rest of the ban block |
| 2026-11-08 | PS-1018 (ruling O8, producer) | 2.10 gives the locator file name as `<database>.locator-<kind as two hex digits>`, as `key_files/user_file.rs` has it; the pointer to a card for the exact name is gone |
| 2026-11-08 | PS-1018 (ruling S1, security-lead SL-RULE-PS1018) | 2.7 rule 3: at creation `crypto` draws the 32 bytes through the hedged derivation of ADR 0013 row 20 (2.8 row `0x10`), not a bare OS draw (code: `draw_value` into `T1Value`, all-zero refused) |
| 2026-11-08 | PS-1018 (ruling S2, security-lead SL-RULE-PS1018) | 2.7 error classes, T1 store row: `KeyMissing` only in a store that holds the mark of the store tag of the name; a proven absence in a store without it is `Temporary(Unclassified)` (code: `read_answer_on_proven_absence`) |
| 2026-11-08 | PS-1018 (ruling S3, security-lead SL-RULE-PS1018) | 2.10 Lifetime: the exceptions to "nothing is changed automatically" are listed as built: (i) the steps of an explicit re-wrap, (ii) after a successful unlock the removal of locators of other kinds and the tightening of a wider mode, (iii) the clean-up of listed T1 names at the three points of the profile flow, (iv) the undo of the item the same set-up stored and the clearing of an incomplete creation, (v) a profile removal the user asked for; none runs because an unlock failed. 2.3 rule 1 is unchanged: it speaks of failures of an unlock |
| 2026-11-08 | PS-1018 (ruling S4, security-lead SL-RULE-PS1018) | Section 3: the PS-211 row is titled "No unnamed T1 item after a failed set-up"; every item a failed set-up leaves is named by a record, and the confirmed residual of the failed T1 set-up stays as the user confirmed it |
| 2026-11-08 | PS-1018 (ruling O7, security-lead SL-RULE-PS1018) | Fact K7: the TPM public and private blobs are kept in the locator file of 2.10 (not in the database) and the HMAC input is the fixed 32-byte input of 2.4 and 2.8 row `0x04`, the same on every install; K7 is marked as S6 research |
| 2026-11-08 | PS-1018 (closers, producer decision on SL-RULE-PS1018) | Every residual names its closing card and milestone: the Linux adapter residual of 2.3 rule 7 (b) PS-1070 (M5); R4, the profile removal and the failed set-up PS-969 (M1.6); the library wipe of 2.7 rule 1 PS-094, PS-095, PS-096 (M4) and PS-840 (M1.5); the window of 2.7 (The bus) PS-1071 (M1.6); the mark loss that reads `Temporary` for good PS-1072 (M4). The sentences stand after the frozen texts, which are unchanged |
| 2026-11-08 | PS-1018 (rewrite, technical-director) | The body states only the decision in force: amendment marks, card-order narration and S6 drafts are out of the body, kept where a cited heading (2.10, 2.12) or a bullet title that code cites by name carries a card tag. No rule is added, dropped or changed in meaning beyond the rulings above; the signed and confirmed residual texts, the threat-model text, the vectors of 2.11, the UI strings and every row of this log are byte for byte as before |
| 2026-11-09 | PS-983 (security-lead SL-HOLD-PS983) | 2.7 The bus and `available()`: a client whose euid is the kernel overflow uid refuses every peer, and an unreadable or non-canonical `/proc/sys/kernel/overflowuid` refuses the bus; both are `BusFailure::PeerUncheckable`, `Temporary(Unclassified)`, never `Absent` (ruling SL-ASK-PS023 F4). A client of that uid with no socket reachable reads `NoBus`, `Absent`: no bus exists |
| 2026-11-12 | PS-1173 (security-lead SL-HOLD-PS1173) | 2.7 The bus and Create: the first `ReadAlias("default")` or `Service.SearchItems` of an operation is sent again on the first-call race answer of `gnome-keyring` 42.1 (`/`, `UnknownMethod`), at most 2 times, 50 ms apart; a `ReadAlias` repeat goes to the owner its reply pinned, a `SearchItems` race error pins nothing and its repeat goes to `org.freedesktop.secrets`, where the first non-race reply pins; a repeat that finds no owner is `OwnerLeft`; bounds and normal-path call counts unchanged; states residual R-FCR |
| 2026-11-16 | PS-1272 (security-lead SL-FRL-DEC) | 2.7 The bus and Create: residual R-FCR is reopened at Low, not closed: the loaded proof did not reproduce the race; availability only, fails closed; closer in milestone M1.4 |
