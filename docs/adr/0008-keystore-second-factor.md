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
- Spec: `docs/architecture/v1-design.md` §3.15 (the values and rules of 2.1, 2.2, 2.4, 2.6 to 2.10 and of 2.3
  rule 5; this page keeps the reasons, the tier policy, the open decisions, the vectors and the residuals), §2.1
  (`platform`), §3.3, §3.4, §3.5, §8 (S6), §9
- Inputs: spike S6 report (studio-internal), spec §3.3.5, §3.3.6 (the factor port and the unlock labels), spec §3.13.2
  (label style and the registry of `pigeon.` strings), ADR 0004 (`platform` is a leaf), the PS-018 security re-review
- Evidence: Swift probes `spikes/s6/se_probe.swift` and `se_persist_probe.swift` (studio-internal, throwaway),
  captured output `run.out` and `run-persist.out`, run on an Apple M5 host on 2026-10-22. **The Rust bindings of the T0
  adapters were not compiled and the Windows and Linux T0 designs were not run**: sections 2.2 to 2.4 for those
  platforms are research, marked unverified. The Linux T1 adapter and the `p256` peer-point code were compiled and
  run (2.6). The known-answer vectors of 2.11 were computed by two independent
  implementations (RustCrypto `p256` and `@noble/curves`), both checked first against RFC 9380 Appendix J.1.1,
  and the HKDF/HMAC rows by OpenSSL 3.6.3; `crates/crypto/tests/it/factor_vectors.rs` pins the file in CI.

Amended 2026-10-23 by PS-018 (platform returns only the raw output; T2 label; failure classes; T1 exception).
Amended 2026-10-23 by PS-093 (kinds, port, modes, locator file, vectors; security review SL-PS093).
Amended 2026-10-23 by PS-226 (D3: the no-password mode needs user presence).
Amended 2026-10-24 by PS-189 (2.12, same-user malware).
Amended 2026-10-30 by PS-327 (threat-model pointers).
Amended 2026-10-31 by PS-210 and PS-211 (port as built; the T1 value is the hedged derivation of ADR 0013 row 20).
Amended 2026-11-04 by PS-839 (the Linux T1 adapter; signed residual of 2.3 rule 7 (b)).
Amended 2026-11-05 by PS-966 and PS-967 (prepare, record, create; the attempt list; residual R4).
Amended 2026-11-06 by PS-843, PS-973, PS-963 and PS-959 (superseded names, re-wrap onto T1, profile removal, profile flow).
Amended 2026-11-07 by PS-929 (the PS-963 residual signed and the PS-959 residual confirmed).
Amended 2026-11-08 by PS-1018 (as-built corrections and closing cards of the residuals).
Amended 2026-11-09 by PS-983 (overflow uid) and 2026-11-12 by PS-1173 (first-call race), 2026-11-16 by PS-1272 (R-FCR reopened at Low).
Amended 2026-11-16 by PS-1290 (values moved to spec §3.15; this page keeps the reasons).
Amended 2026-11-19 by PS-1273 (R-FCR closed).

## 1. Context

Spec §3.3 replaces the current non-extractable WebCrypto key by a "hardware-backed OS keychain: Secure Enclave on
macOS, TPM on Windows/Linux", combined with the password as `HKDF-SHA256(pw_key ‖ factor)`. Spec §3.3.6 fixes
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
| K7 | **Linux (research, S6; the construction in force is spec §3.15.2 and §3.15.3 row 0x04).** `tss-esapi` 7.7.0: a primary key with a fixed template, a child keyed-hash (HMAC-SHA256) key created inside the TPM, its public and private blobs kept in the locator file of spec §3.15.7, `factor = TPM2_HMAC(key, the fixed 32-byte input of spec §3.15.2)`. Needs system `tpm2-tss` 4.1.3 or later and access to `/dev/tpmrm0`. HMAC template, `swtpm` behaviour and permissions are unverified (PS-096). |
| K8 | Software stores exist for the case without hardware: macOS Keychain, Windows Credential Manager, Linux Secret Service. The kernel keyring is session-bound and is not persistent across reboots. |

## 2. Decision

The values and rules of each part are in spec §3.15; the reasons, the tier policy and the open decisions are here.

### 2.1 The factor contract

Spec §3.15.1 states the contract. The reasons:

- The factor is exactly 32 bytes and the input is a constant **per kind**; the per-install secret is the hardware key
  (or the T1 value). **This ADR narrows the wording** "a fixed per-install input" (Context above), and spec §3.3.6
  carries the same narrowing. The output is still unique per install because the key is.
- A factor is never a signature (K1). **`platform` returns only the raw hardware output**, because `platform`
  never derives, encrypts or signs (ADR 0004 §2 rule 2). **`crypto` turns the raw output into the factor**: it runs
  HKDF with a domain label of the form `pigeon.factor.<kind>.v1`, so the output is uniform and tied to its purpose.
  The raw output is never the factor and never leaves `crypto` and `platform` buffers. These labels sit **below** the
  port and do not touch the ADR 0002 labels.
- The factor **kind** is a byte id recorded in the wrap header and in the AAD (spec §3.3.6, §3.3.7), so a
  downgrade is never silent (2.3, 2.9).
- The state that finds the key is stored next to the database, outside SQLCipher because it is needed to open it. None
  of it is a secret by itself. The peer point and the fixed HMAC and RSA inputs are **not** stored: `crypto`
  recomputes them from their DST or label at every use.

### 2.2 macOS: Secure Enclave factor (proven)

The mechanism of K2 with the label `pigeon.factor.macos-se.v1`; the split between `crypto` and the adapter, the
lifecycle and the key-loss path are in spec §3.15.2. `crypto` computes the peer point with RFC 9380 `hash_to_curve`,
so that no peer private key exists at all (2.8).

### 2.3 Tiers and the fallback without hardware

The factor port reports a kind; three tiers exist. Kind names and byte ids are those of spec §3.15.3.

| Tier | Kind (id) | Source of the 32 bytes | UI |
|---|---|---|---|
| T0 | `macos-se` (0x01), `windows-tpm` (0x02), `windows-tpm-rsa` (0x03), `linux-tpm` (0x04) | the hardware PRF (spec §3.15.2, §3.15.3) | label "Hardware-protected" |
| T1 | `os-keychain` (0x10) | a random 32-byte value in the OS credential store; software, protected by the user's login (exception, rule 7) | notice: "This device has no hardware key store. Your key is protected by your system login only." |
| T2 | `none` (0x20) | no factor; the password only (Argon2id floor, spec §3.3.1), unlock label `pigeon.unlock.pwonly.v1` (rule 6) | persistent banner: "No hardware or system key store. Your data depends on your password alone. Use a long password." |

Rules:
1. **Never downgrade silently, and tell key loss from a temporary failure.** The adapter reports one of two error
   classes. *Key loss* (the blob does not load, the chip was wiped or replaced, the TPM was cleared, the database is
   on another machine): unlock fails with "The device key is unavailable; restore from your seed". *Temporary
   failure* (a locked keyring or Keychain, a busy TPM or resource manager, a missing permission on `/dev/tpmrm0`,
   no D-Bus Secret Service yet): unlock fails with a retryable message ("The key store is not available right now;
   unlock it and try again"), the user is **not** sent to the seed, and nothing in the header or the files changes.
   In both cases there is no fallback to T1 or T2 by itself. A failure that cannot be classified is a temporary
   failure, never key loss: a wrong "restore from seed" is the more harmful error. The candidate
   error codes per platform are in spec §3.15.5 (table "Error classes"); each binding card pins its own with tests.
   **Restore from seed stays reachable, and nothing is wiped automatically.** On a temporary failure the
   unlock screen still offers "Restore from seed" as a secondary action (the retry is the suggested one), so a
   user whose key store never comes back is not stuck. No failure of either class deletes, truncates, rewrites or
   moves anything: not the database, not the wrapped root key, not the locator file of spec §3.15.7, not the keychain
   item, not the TPM or Secure Enclave objects. A restore from the seed creates a **new** profile next to the old
   one; the old files are removed only by an explicit user action after the restore succeeded ("Remove the old
   data from this device"), never by the restore itself and never by a timer or a retry count.
2. **The password-free mode exists only at T0.** T2 always has a password; the spec's "hardware-backed" wording
   agrees (section 4, alternative 7). The writer and the reader enforce it on the pair (mode, kind) before any factor call, HKDF or AEAD (spec §3.15.4).
   The T0 password-free mode also requires user presence at every unlock and is not offered where presence is
   unavailable; mobile has no password-free mode in v1 (2.5 D3, user decision 2026-10-23).
3. **Selection order at first run:** T0 if the platform adapter reports `available()`, else T1 if the OS store
   answers, else T2 with a mandatory password. The choice is stored in the header. The user may move from T1 to
   T0 later: a new factor and a re-wrap, both explicit user actions (spec §3.3.7). Only an
   `Absent` answer of `available()` (spec §3.15.5: no chip, no TPM, no Secret Service) moves the selection to the next tier.
   A `Temporary` answer (busy TPM, `EACCES` on `/dev/tpmrm0`, a locked store) never selects a lower tier by itself:
   first run shows the retryable message of rule 1 and offers the lower tier only as an explicit user choice,
   with that tier's warning.
4. **Linux without D-Bus Secret Service and without a TPM is T2.** The kernel keyring is not a valid T1 (K8).
5. **Tests (T1, T2 and both error classes of rule 1):** the T1 and T2 paths run in CI on Linux against a `gnome-keyring` test daemon. T0 runs on
   macOS and Windows runners with real hardware (a Secure Enclave may not be exposed in virtualized CI; unverified).
   Failure to reach a T0 runner is never turned into a mock: the real-hardware check stays a manual gate item.
   **No mock store and no store crate in any build.** Linux has no store crate: the adapter speaks the Secret
   Service protocol over `zbus` directly, so `keyring_core` and its `mock` store are not in the lockfile. The rules
   (a) to (e) for the T1 adapters (the sealed port and one store per OS, the `zbus` and `deny.toml` bans, the real
   daemon in CI and the end-to-end F04 image, the T1 item staying on this device) are in spec §3.15.8.
6. **The T2 label is `pigeon.unlock.pwonly.v1`.** T2 is **never** `pigeon.unlock.v1`
   with a zero or empty factor. **Reason:** the kind byte
   and the mode are in the AAD (spec §3.15.4), so editing the header alone to claim T2 only makes the GCM check fail; that
   is not the risk. The risk is an **adapter fault that returns 32 zero bytes** (an unwritten buffer, a swallowed
   error, a stub left in a build): if T2 were `pigeon.unlock.v1` over `pw_key ‖ 0³²`, such a fault on a T0 or T1
   install would derive exactly the T2 wrap key, so a wrap written during the fault (creation, password change,
   re-wrap) would be protected by the password alone while its header still says T0 or T1. With its own label,
   T2 shares no key with any factor value, and `crypto` rejects an all-zero raw output before HKDF (spec §3.15.3 rule 2),
   so the fault becomes a visible error instead of a silent downgrade. Test
   `password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor` (2.11).
7. **T1 is an explicit exception to the handbook rule** that no secret rests outside SQLCipher. The random 32-byte
   T1 value lives in the OS credential store (Keychain, Credential Manager, Secret Service), protected by the user's
   login, not in the database. The S6 fail path in spec §8 ("Keychain without hardware, with a warning in the UI")
   allows it, the UI says so (T1 notice), and the value alone is not enough to open the database (the password
   is still required). It is recorded here so that no reviewer reads it as an oversight. **Conditions of the exception:**
   (a) the T1 value exists only in the OS credential store and in `crypto`'s zeroizing buffers (on Linux also in
   the buffers named by the signed residual of (b)): never in an
   environment variable, a file (the locator file of spec §3.15.7 included), a log, an error, a cache for a retry, or a
   mock or file-backed store;
   (b) **threat model** (security-lead). `docs/security/threat-model.md` section 2.3 quotes this sentence verbatim,
   and spec §9 carries the presence text of 2.12. The text: an unencrypted
   Secret Service collection (an empty login password, autologin, a collection stored in clear under
   `~/.local/share/keyrings`) reduces T1 to T2, although the UI says "protected by your system login"; and other
   processes of the same user can read the item, because Secret Service and Credential Manager have no per-app
   access control (the macOS Keychain asks only for items created by another signed app).
   **[PS-839] Signed residual of the Linux adapter** (signed by the user 2026-11-04, on security-lead holder
   SL-HOLD-PS839-r2): "On Linux the 32-byte T1 value crosses the local session bus unencrypted (plain Secret Service session) at set-up and at each unlock. Unwiped copies stay in the D-Bus client buffers of the Pigeon process and in the bus daemon heap until reused, and can reach swap or a hibernation image. A process of the same user or root can read the value on the bus, which it can already do by asking for the item (ADR 0008 2.3 rule 7b). Another user cannot: non-unix addresses are refused and the bus peer uid is checked before the first byte. On a disk stolen without full-disk encryption, such a copy can reduce T1 to T2, password only under Argon2id, never below. The encrypted session is not used: it stops none of these attackers, and its crate form uses a non-cryptographic generator." Closing card: PS-1070 (M5, encrypted Secret Service session and locked buffers for the T1 value), which ends this residual;
   (c) after an explicit re-wrap away from T1 (spec §3.15.4 rule 3), the superseded item is deleted, only once the new wrap
   and its locator are durable (spec §3.15.7, "Changing the kind"); this is the completion of an explicit user action, so
   2.3 rule 1 still holds;
   (d) when the profile is removed (the deletion of this device's profile, the discard of a recovery),
   its T1 item goes with it: once the database and the key file are gone, `remove_profile` lists the item's name on the
   attempt list before its locator file goes and removes the item through the clean-up of that list (spec §3.15.7,
   "[PS-963] The T1 item goes with the profile"). A store that is not ready at the start refuses the removal with
   nothing removed; what stays when the store stops answering in between is the residual of section 3.

### 2.4 Windows and Linux (designs; validation is a card each)

The constructions, the key lifecycle and the non-exportable key templates are in spec §3.15.2. The reasons:

- The Windows RSA fallback is **its own kind** `windows-tpm-rsa`, never a CNG-side KDF (`BCRYPT_KDF_HASH`,
  `BCRYPT_KDF_HMAC`), which would derive outside `crypto` with Microsoft's own encoding.
- The Linux HMAC input is the same on every install: the per-install secret is the TPM-resident key, so a
  per-install input adds nothing and, stored on disk, would be one more file that changes the factor.
- Both platforms keep the same split: the `platform` adapter returns only the raw output; `crypto` runs the HKDF
  (2.1).

### 2.5 Open and decided questions

| # | Decision | Who | State |
|---|---|---|---|
| D1 | macOS Rust route: **A** a Swift shim (about 60 lines of Swift built by `build.rs` with `swiftc -emit-library -static`, exported with `@_cdecl`), or **B** `security-framework` with a signed app, a Developer ID, a provisioning profile and the `keychain-access-groups` entitlement (dev builds cannot run the real path: K4). S6 and the technical-director recommend A (it is the route proven on hardware). | technical-director and the user | **Open.** Card PS-094 already states "the route chosen by the user" |
| D2 | May the host run Rust on macOS, or is there a macOS CI runner, to compile and run the Rust binding? S6 is research only on the Rust side. | the user | **Open** |
| D3 | Does the T0 no-password mode require user presence (Touch ID, Windows Hello, a TPM policy), given that same-user malware can ask the chip for the factor (K3)? | security-lead, with the user if it changes UX | **Decided by the user, 2026-10-23: yes.** The no-password mode requires user presence (Touch ID on macOS, Windows Hello on Windows, a TPM policy) at every unlock, enforced by the access policy of the hardware key (Secure Enclave access control, a Windows Hello key, a TPM policy), never by a prompt inside the app. It is **not offered where presence is unavailable**: there is no no-password mode on Linux (a TPM PIN is a password), on the web (spec §3.3.8) or on mobile, where the password is mandatory in v1. Where it is offered, the password is the primary choice and the screen states the risks before the user picks the mode. How each platform attaches the policy to its key is for the binding cards PS-094 to PS-096; the construction of spec §3.15.3 does not change, but the pairs of spec §3.15.4 do (no `0x04`, `0x03` only with the Windows Hello policy, "presence enforced" reported by the adapter). The residual is in the threat model (2.12) |
| Q1 | Exact wording and placement of the T1 and T2 warnings. | ux-designer | Open, not blocking |

The port of spec §3.15.5 does not depend on D1 or D3: both routes of D1 write into the same Rust buffer, and user presence
**is** an access-control flag on the hardware key, not a change of the construction.

### 2.6 Crates

The crates, their exact pins and what was compiled are in spec §3.15.6. Each is added by the card that validates it,
with an exact pin. All platform crates live in `crates/platform` (spec §2.1, the only crate with platform `cfg`) and
none in `crates/crypto`; the derivation crates live in `crates/crypto` (ADR 0004 §2 rule 2).

### 2.7 The factor port

The Rust shape, the rules, the error classes and the pins of the Linux T1 adapter are in spec §3.15.5. The reasons:

- The port is owned by `crates/platform`: it is an operating-system service and `platform` is the leaf (ADR 0004
  decision 1). Its types carry bytes only, never a derivation.
- **The buffer is Rust's.** No buffer allocated by Swift or C crosses the boundary and there is no foreign `free`.
  Copies inside the foreign library (CryptoKit's `SharedSecret`, `tss-esapi`'s `Digest`, CNG buffers) are dropped by
  the adapter right after the copy; whether they are wiped is the library's (residual risk, the same class as
  ADR 0002 §2.10). Each platform card, PS-094, PS-095 and PS-096 (M4) and PS-840 (M1.5), records what its library
  does with its copy and closes this residual for its platform: the copy is avoided (the library writes into a
  caller buffer that the adapter wipes) or wiped.
- **The adapter never sees a label.** Labels, DSTs, HKDF and `hash_to_curve` are in `crypto` only (ADR 0004 rule 2).
- **T1 values are made by `crypto`**, through the hedged derivation of ADR 0013 row 20, not a bare OS draw; the
  adapter only stores and loads them.
- **The kind comes from the header, not from the adapter**: a missing adapter or another kind is a temporary
  failure (wrong build or wrong platform), never by trying another kind.
- **The secret-carrying types are sealed** (no `Debug`, `Display`, `Serialize` or `Clone`); compile-fail tests
  bound to the real types prove it.
- **The hardware keys are non-exportable.**
- **The T1 adapter on Linux** is pinned in spec §3.15.5: the bounds, the bus address and peer checks, how each
  answer is classified, `create`, `prepare_locator` and the store mark, and the type chain from `PreparedLocator` to
  `create_t1`. The reasons for each pin are stated beside it there.

### 2.8 Kinds, constructions and labels (one construction per kind)

The table of kinds, ids, inputs and labels and rules 1 to 5 are in spec §3.15.3. The reasons:

- **`crypto` validates the raw output before HKDF**: the exact length of its kind and not all zero. An all-zero
  output is a temporary failure with its own reason, `AdapterFault`: an adapter fault is not evidence of key loss
  (2.3 rule 1), and the UI must not tell the user to unlock a key store for it.
- **Determinism at creation:** `crypto` asks the adapter twice before anything is written, so an adapter that is not
  deterministic (PSS padding, a randomized ECDH wrapper) can never write a wrap that does not open again.
- **Inputs are constants of the kind, recomputed, never stored.** A stored point would be one more attacker-writable
  input to the factor; `hash_to_curve` output has no known discrete logarithm, so no peer private key exists
  anywhere; and one constant per kind makes the vectors cross-platform.
- **One construction per kind.** Changing a construction means a new id and a new label (`.v2`), never a new meaning
  for an old one (spec §3.13.2 label rule).

### 2.9 Unlock modes, header and AAD, no silent downgrade

The pairs (mode, kind) and their labels are in spec §3.15.4. The reasons:

- The writer and the reader check the pair with one function before any Argon2 work, adapter call, HKDF or AEAD.
  The adapter reports "presence enforced" for the key it uses (the access policy of 2.5 D3), and the writer refuses
  a no-password wrap when it does not report it.
- `pigeon.unlock.pwonly.v1` is a new label with its own IKM length, so no pair can share a wrap key with another
  (2.3 rule 6).
- **No silent downgrade.** A changed kind or mode in the header fails the GCM check. A missing or failing adapter is
  an error of 2.3 rule 1, never a fallback. The kind changes only by an explicit user action that re-wraps.

### 2.10 [PS-093] The locator file

The file layout, the T1 set-up order, the attempt list, the profile flow, the superseded names, the removal of the T1
item with the profile, the change of kind and the lifetime rules are in spec §3.15.7. The reasons:

- The locator file is next to the database, outside SQLCipher because it is read before the database opens. It is
  never a peer point, an input, a raw output, a factor or a wrap key.
- The name of a new T1 item is written to a durable, per-profile attempt list before the item is created, so an item
  whose creation answered late is found and removed later.
- `pigeon-platform` owns the format of the attempt list, because the `RecordedAttempt` is minted right after the
  durable write of exactly these bytes.
- Nothing deletes, truncates or rewrites a locator file, a T1 item or a hardware key automatically (2.3 rule 1),
  except the listed steps of an explicit action and their completion (spec §3.15.7, "Lifetime"). None of them runs
  because an unlock failed.

### 2.11 Known-answer vectors (normative)

The file `crates/crypto/tests/vectors/factor_kat.txt` is normative; the lines below are its content (the 256-byte
RSA stand-in is shown as `00 01 .. ff`, the file has it in full). The test
`crates/crypto/tests/it/factor_vectors.rs` checks every HKDF, HMAC and SHA-256 row with the crate's own `hkdf`,
`hmac` and `sha2`, refuses unknown, missing and duplicate keys, and checks that every line below is printed here
verbatim. Inputs are **test values, not keys of any device**: device scalar `40 41 .. 5f`, HMAC key `60 61 .. 7f`,
T1 value `80 81 .. 9f`, common raw output `20 21 .. 3f` (the factor bytes of spec §3.3.9), `pw_key`s of spec
§3.3.9 vector A. HKDF everywhere is SHA-256, no salt, L = 32; peer points are SEC1 uncompressed; `raw` is what the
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
(`macos-se.peer_pub`, `windows-tpm.peer_pub`), and the tests named in spec §3.15.3 rules 2 and 3 exist. **Still to bind on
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
- **No unnamed T1 item after a failed set-up.** Three causes could leave a T1 item that no record names; the attempt record of spec §3.15.7 (user decision 2026-11-05, option A of security-lead holder SL-HOLD-PS966) retires them:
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
  calls the set-up:* the locator layout of spec §3.15.7 only, the order of spec §3.15.7, with the locator persisted before the wrap or
  atomically with it, and a crash test per step (c1 record written, `CreateItem` not sent; c2 sent, no reply; c3
  created, crash before the wrap; c4 wrap durable, name still listed; c5 rollback removal failed).
- **Another Secret Service provider.** The bus name `org.freedesktop.secrets` is owned
  by a new provider with its own collections while the item is in the old store. The new store holds no mark of the
  old one (spec §3.15.5), so the read is `Temporary(Unclassified)`, not key loss, and a removal is `AbsentPending`: the record
  is kept and retried, and nothing is wiped. A consequence the user accepted with option A: a real loss that also
  takes the mark (a deleted or rebuilt login keyring) reads `Temporary` for good instead of `KeyLost`, and the restore
  stays the secondary action of 2.3 rule 1. Closing card: PS-1072 (M4, the adapter reports its own reason for a store without the mark, shown on the unlock screen, and the user re-signs this consequence). A new provider inside one operation cannot mix the two stores: every call after the
  first goes to the owner of the first reply (spec §3.15.5, The bus), and `create` refuses a store without the mark of the name.
  The same owner can still answer from a replaced backing database: `raw_output`, `remove` and `create` read the mark of
  the name at both ends of their calls (spec §3.15.5, The bus, the mark window), so a switch to a database whose reply
  differs is `Temporary` with nothing retired and no output. A proven absence counts only beside the witness of the
  name, written right after its item (spec §3.15.5, The witness of a name), so a copy of the same store that lacks the
  item is `Temporary` too (row R-A, closed); what neither tells apart is the rows R-B, R-C and R-D below.
  *Tests* (`crates/platform/src/keystore/secret_service/daemon_tests.rs`):
  `a_new_provider_keeps_the_record_and_reads_temporary_not_key_lost`, `a_provider_swap_inside_a_removal_keeps_the_record`,
  `a_create_whose_store_lacks_the_mark_of_the_name_sends_no_create_item`; for the mark window
  (`crates/platform/src/keystore/secret_service/daemon_tests/mark_window.rs`):
  `a_backing_database_switch_inside_a_read_of_an_absent_item_is_temporary_not_key_lost`,
  `a_backing_database_switch_before_get_secret_is_temporary_and_writes_no_value`,
  `a_backing_database_switch_inside_a_removal_of_an_absent_name_is_not_final`,
  `a_backing_database_switch_before_delete_is_not_deleted_and_keeps_the_record`,
  `a_backing_database_switch_before_create_item_is_temporary_and_keeps_the_record`.
- **[PS-966] Residual R4, signed by the user on 2026-11-05** (security-lead holder SL-HOLD-PS966 note 2), verbatim:
  "After a Secret Service provider swap, a superseded or late-landed T1 item stays in the old store, named by a kept record, and is removed when that store answers again. While the old store is unreachable, an old copy of the wrap plus the password plus the old store files opens the root key: the exposure of T1 before the re-wrap."
  *Test:* `a_new_provider_keeps_the_record_and_reads_temporary_not_key_lost`. Closing card: PS-969 (M1.6): the confirmed remove-anyway of the entries, and the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; the user signs the closing row before the card is Done.
- **[PS-969] Closing row of residual R4 [PS-966].** The frozen row above is not edited. A confirmed
  remove-anyway forgets an attempt entry (`0x01`) of another boot whose old store cannot be reached: its item, if one
  landed, stays in that store with no record. Such an item never protected a durable wrap (spec §3.15.7, Remove
  anyway, the invariant), so its exposure is that of a T1 item to the same user (2.3 rule 7 (b)). A superseded name
  (`0x02`), the name of an old wrap after a re-wrap, is never dropped this way and keeps the R4 promise: it is removed
  when that store answers again, or by hand. *Bound:* only `0x01` entries of another boot that no locator `0x10`
  names, whose store answered `AbsentPending` or `Temporary(ServiceUnavailable)`; at most 8 per confirmed call, one
  user confirmation per call, items only in a store the app cannot reach; at most 80 s of store time per call (spec
  §3.15.7, Remove anyway). *Tests:* `a_remove_anyway_drops_an_attempt_of_another_boot_whose_store_does_not_answer` and
  `a_remove_anyway_keeps_an_attempt_of_this_boot` (`crates/store/tests/it/key_file_remove_anyway.rs`),
  `a_remove_anyway_never_drops_a_superseded_name` (`crates/store/tests/it/key_file_remove_anyway/holder.rs`), and the
  four probes `remove_anyway_confirmation_made_by_hand`, `_is_not_clone_or_copy`, `_has_no_default` and
  `_is_not_debug_or_display` (`crates/sdk/tests/ui/fail/`). *End:* closing cards PS-969 and PS-1339 (M1.5), the row
  closed only when both are Done: the confirmed remove-anyway (PS-969), and its command with the in-app text that
  names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach (PS-1339; its
  texts-only form closes the text half). *Signer:* the security lead under the delegation of the user (user decision
  2026-11-14), in a run other than the owner's.
- **[PS-1071] Row R-A, a copy of the same mark store (LOW, integrity).** The daemon serves a copy of the mark store that
  lacks a later item (a backup restore, a sync, a copy), before or inside an operation. The mark of the name is in both
  databases with the same object paths, so the mark window (spec §3.15.5, The bus) sees equal replies. A read answers
  `KeyLost(KeyMissing)`, false when the newer database lives elsewhere; a removal of a name of another boot answers
  `AbsentFinal` and retires the entry while the item stays in the newer database with no record (the exposure of R4
  with no end: an old wrap copy, the password and that database). *Bound:* at most 8 entries per profile path per
  clean-up (the attempt cap), one 32-byte item each; the exposure of T1 reduced to T2, never below; the live name is
  never retired this way. *Test:* `a_switch_between_two_stores_of_the_same_mark_tag_answers_as_ruled`
  (`crates/platform/src/keystore/secret_service/daemon_tests/mark_window.rs`). *End:* closing card PS-1480 (M1.5): a
  proven absence counts only beside the witness of its name. *Signer:* the security lead under the delegation of the
  user, in a run other than the owner's.
  Closed by PS-1480 on 2026-11-22: a proven absence counts only beside the witness of the name, an empty item written
  after the item and inside the mark window; a copy that lacks the item lacks its witness, so a read answers
  `Temporary(Unclassified)` and a removal `AbsentPending`. *Test:*
  `a_stale_copy_without_the_witness_reads_temporary_not_key_lost`,
  `a_stale_copy_without_the_witness_keeps_the_record_of_a_name_of_another_boot`
  (`crates/platform/src/keystore/secret_service/daemon_tests/witness.rs`). The copy that is no state of the store is
  row R-D.
- **[PS-1071] Row R-B, a switch and a switch back inside one operation (LOW, integrity).** The backing database
  switches from A to B and back to A between the two mark reads of one operation, both reads in A: when the switch
  back lands before the witness search, a read answers `KeyLost(KeyMissing)` and a removal of a name of another boot
  `AbsentFinal`, and `create` can answer success with the item and its witness in B. Re-checked by PS-1480, the row
  stands with its bound unchanged. *Bound:* `gnome-keyring` 42.1 loads a replaced database
  only in a new whole second, so the accidental form needs two replacements inside one operation across a
  whole-second boundary; a writer that forges the times is a process of the same user that can read or delete the
  item itself (2.3 rule 7 (b), 2.12), so it gains nothing; the count bound of R-A. *Test:*
  `a_switch_and_a_switch_back_answers_as_ruled` (same file; the removal row: a name of another boot created with its
  item and witness in A, the switch back before the witness search). *End:* closed as a bounded consequence: no read sequence
  of the Secret Service API 0.2 binds two calls to one database. *Signer:* the security lead under the delegation of
  the user, in a run other than the owner's.
- **[PS-1071] Row R-C, an object path that the new database reuses (LOW, integrity).** One replacement between the
  search of the name and `Delete` or `GetSecret`: the object path then names another item of the new database.
  `Delete` removes that item, of any application; `GetSecret` reads its value into the zeroizing local of the read,
  which is dropped and never written. Pigeon answers `Temporary(Unclassified)` and keeps its record (the closing mark
  read differs). *Bound* (re-checked and restated by PS-1480): one item of another application per replacement; each
  `Delete` follows right after the search that listed its path; a removal sends at most two `Delete` calls (the item,
  then its witness), so a second item needs a second replacement inside one operation, the condition of R-B; each
  replacement lands between two adjacent calls, in a new whole second. *Test:*
  `a_backing_database_switch_before_delete_deletes_the_item_at_that_path_in_the_new_store`,
  `a_backing_database_switch_before_get_secret_is_temporary_and_writes_no_value` (same file) and
  `a_switch_before_the_witness_delete_deletes_at_most_the_item_at_that_path_and_keeps_the_record`
  (`crates/platform/src/keystore/secret_service/daemon_tests/witness.rs`). *End:* closed as a
  bounded consequence: the API has no conditional delete or get. *Signer:* the security lead under the delegation of
  the user, in a run other than the owner's.
- **[PS-963] Residual of the profile removal, signed by the user on 2026-11-07** (security-lead holder SL-HOLD-PS963-r2
  note 7/7 Q1, option A), verbatim: "When a user deletes this device profile on Linux and the key store locks, stops answering or the process dies after the database and key file are gone and before the T1 item is removed, the T1 item stays in the login keyring and its name stays beside the removed profile, on the attempt list of that path or in its locator file. A store that is not ready at the start refuses the deletion with nothing removed, so this needs the store to change state within that window, or no store to be present. The deletion reports that the item was kept; a crash reports nothing. The item goes at the next clean-up at that path: a T1 creation, an activation, or an unlock of a new profile there. If none runs there, or the store never answers again (no Secret Service, the folder moved to another system), the item and its name stay, and the in-app removal of a later profile at that path is refused until the user deletes the files by hand. Who gains: someone holding an old backup of the database and key file, who knows the password and can read the keyring of that user; that backup then opens with T1 reduced to T2, password only under Argon2id, never below. No transaction spans the file system and the key store. Removing the item first would close this, but a failed file removal would leave a database nothing can unlock, with no retry."
  *Tests* (`crates/store/tests/it/key_file_removal/`): R4
  `an_absent_store_still_removes_the_files_and_keeps_the_name_listed` and R5
  `a_store_that_fails_after_it_answered_keeps_the_name_listed` (`removal_order.rs`), R15
  `the_name_is_on_the_disk_at_every_crash_point_of_a_removal` and R16
  `a_name_kept_by_a_removal_is_removed_by_the_next_t1_creation_at_that_path` (`removal_failures.rs`). Closing card: PS-969 (M1.6): the confirmed remove-anyway of the entries, and the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; the user signs the closing row before the card is Done.
- **[PS-969] Closing row of the residual of the profile removal [PS-963].** The frozen row above is
  not edited. The name a removal kept is listed with origin `0x02` (spec §3.15.7, [PS-963]), and a remove-anyway never
  drops a `0x02` name: the store rule asks it and keeps it, and the platform writer refuses it with nothing written.
  So the end of this residual is the manual text: while the store never answers again, the in-app removal of a later
  profile at that path stays refused for that name, and the user deletes the item `Pigeon Swarm device key` and the
  files by hand. A confirmed remove-anyway forgets only the unanswered `0x01` attempts of another boot at that path,
  so only superseded names still block. *Bound:* that of the frozen row, unchanged (one item per removed profile path,
  T1 reduced to T2 for someone with an old backup, the password and the keyring, never below); the remove-anyway adds
  no exposure to it: only `0x01` entries of another boot that no locator `0x10` names, whose store answered
  `AbsentPending` or `Temporary(ServiceUnavailable)`; at most 8 per confirmed call, one user confirmation per call,
  items only in a store the app cannot reach; at most 80 s of store time per call (spec §3.15.7, Remove anyway).
  *Tests:* `a_remove_anyway_never_drops_a_superseded_name` (`crates/store/tests/it/key_file_remove_anyway/holder.rs`),
  `a_profile_removal_goes_through_after_the_drop_and_still_waits_for_a_superseded_name`
  (`crates/store/tests/it/key_file_remove_anyway.rs`), and those of the row after [PS-966] R4. *End:* closing cards
  PS-969 and PS-1339 (M1.5), the row closed only when both are Done: the confirmed remove-anyway (PS-969), and its
  command with the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store
  the app cannot reach (PS-1339; its texts-only form closes the text half). *Signer:* the security lead under the
  delegation of the user (user decision 2026-11-14), in a run other than the owner's.
- **[PS-959] Residual of a failed T1 set-up, confirmed by the user on 2026-11-07** (security-lead holder
  SL-HOLD-PS959-r3 note 8/8 Q2, option A), verbatim: "A T1 set-up that fails after its item may exist (process killed, store stalled, a later write failed) leaves one 32-byte item in the OS credential store, named by an entry of the attempt list of that profile path. A clean-up removes it at the next T1 creation or the next successful unlock at that path; if neither runs there again, the item and its entry stay. Bound: one item per failed set-up, at most 8 entries per path; a full list makes a T1 set-up Temporary and the password-only choice still creates T2. The item protects no durable wrap and is never read; its exposure is that of a T1 item to the same user (ADR 0008 section 2.3 rule 7 (b))."
  *Tests* (`crates/sdk/src/profile/tests/key_protection.rs`): c1
  `a_crash_after_the_record_before_create_item_leaves_a_listed_name_and_no_item`, c2
  `a_create_item_without_a_reply_leaves_an_item_the_next_clean_up_deletes`, c3
  `a_crash_after_create_before_the_wrap_leaves_an_item_the_next_clean_up_deletes`, c4
  `a_durable_wrap_with_its_name_still_listed_is_dropped_without_a_call`, c5
  `a_failed_rollback_removal_is_finished_by_the_next_clean_up`, C3
  `a_full_list_the_clean_up_cannot_empty_is_temporary_and_the_choice_gives_t2`. Closing card: PS-969 (M1.6): the confirmed remove-anyway of the entries, and the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; the user signs the closing row before the card is Done.
- **[PS-969] Closing row of the residual of a failed T1 set-up [PS-959].** The frozen row above is not
  edited. The entry a failed set-up left (`0x01`) is retired by a clean-up when its store answers; when its store
  never answers again, a confirmed remove-anyway in a later boot forgets it, and its item, if any, stays in a store
  the app cannot reach with no record. That item protects no durable wrap and is never read: the live name of a
  creation whose final drop failed is the one a locator `0x10` names, and it is listed as `0x02` before that locator
  goes (spec §3.15.7, Remove anyway, the invariant). Its exposure is that of a T1 item to the same user (2.3 rule 7
  (b)). An attempt of this boot, or of a boot that cannot be told, is never dropped: its `CreateItem` may still land.
  *Bound:* only `0x01` entries of another boot that no locator `0x10` names, whose store answered `AbsentPending` or
  `Temporary(ServiceUnavailable)`; at most 8 per confirmed call, one user confirmation per call, items only in a store
  the app cannot reach; at most 80 s of store time per call (spec §3.15.7, Remove anyway). *Tests:*
  `a_remove_anyway_drops_an_attempt_of_another_boot_whose_store_does_not_answer` and
  `a_remove_anyway_keeps_an_attempt_of_this_boot` (`crates/store/tests/it/key_file_remove_anyway.rs`),
  `a_remove_anyway_never_drops_a_superseded_name` (`crates/store/tests/it/key_file_remove_anyway/holder.rs`), and the
  four probes `remove_anyway_confirmation_made_by_hand`, `_is_not_clone_or_copy`, `_has_no_default` and
  `_is_not_debug_or_display` (`crates/sdk/tests/ui/fail/`). *End:* closing cards PS-969 and PS-1339 (M1.5), the row
  closed only when both are Done: the confirmed remove-anyway (PS-969), and its command with the in-app text that
  names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach (PS-1339; its
  texts-only form closes the text half). *Signer:* the security lead under the delegation of the user (user decision
  2026-11-14), in a run other than the owner's.
- **[PS-1480] Row R-D, a copy that is no state of the store (LOW, integrity).** A provider that keeps one file per
  item, copied by a tool that walks its folder while a create runs, can yield a copy with the witness and without the
  item; served later, a read answers `KeyLost(KeyMissing)` and a removal of another boot `AbsentFinal` while the item
  lives in the newer store. `gnome-keyring` 42.1 keeps a collection in one file replaced whole before each
  `CreateItem` reply (probe SL-HOLD-PS1480), so it cannot yield such a copy. *Bound:* the copy must cross the two
  adjacent `CreateItem` calls of one create; one name per such copy; the count and exposure bound of R-A (8 entries
  per path per clean-up, one 32-byte item each, T1 to T2 never below, the live name never retired). *Test:*
  `a_witness_without_its_item_in_the_store_of_the_mark_is_key_loss_and_final`
  (`crates/platform/src/keystore/secret_service/daemon_tests/witness.rs`). *End:* closed as a bounded consequence: the
  Secret Service API 0.2 has no transaction over two items. *Signer:* the security lead under the delegation of the
  user, in a run other than the owner's.
- **Residual stated in the spec.** The window that the pin to the owner of the first reply does not close, a backing
  database replaced under the same owner, is closed by the mark window of `raw_output`, `remove` and `create` and by
  the witness of the name, except the rows R-B, R-C and R-D above; spec §3.15.5, "T1 on Linux, pinned", The bus,
  states the rule and the rows.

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
    or a derivation outside `crypto` (spec §3.15.2, §3.15.3 rule 4).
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
- Spec §3.3.3, §3.3.5, §3.3.6, §3.3.7, §3.3.9 (header, AAD, unlock labels, vectors); spec §3.13.2 (label style) and §3.13.10 (registry,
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

Spec §3.15 holds the factor contract (3.15.1), the mechanisms per platform (3.15.2), the kinds, constructions and
labels (3.15.3), the unlock modes (3.15.4), the port and the Linux T1 adapter (3.15.5), the crates (3.15.6), the locator
file and the attempt list (3.15.7) and the T1 store rules (3.15.8). The labels are registered in spec §3.13.10 [A7]
and the unlock labels in spec §3.3.6. The S6 row of spec §8 points here.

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
