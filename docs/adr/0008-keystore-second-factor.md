<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0008 — Keystore second factor: hardware PRF per platform and three explicit tiers

- Status: **Accepted** for the factor contract, the per-platform mechanisms and the tier policy
  (decision of 2026-10-23, within ADR 0002 section 2.1.1 and on the result of spike S6), the exact factor port (2.7), the kind byte
  ids and one construction per kind (2.8), the unlock modes and the no-downgrade checks (2.9), the locator file
  (2.10), the known-answer vectors (2.11) and what same-user malware can do with the chip (2.12). The three
  decisions of 2.5 are taken: the macOS adapter is a small Swift part over CryptoKit (D1), it is compiled and run on a
  Mac (D2), and the T0 no-password mode needs user presence (D3). The factor derivations are own constructions and are listed for independent
  review in threat model section 3.
- Related: [ADR 0004 section 13.1](0004-crate-graph.md#131-structure) (`platform`),
  [ADR 0002 section 2.1.1](0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules) (local key
  protection), [ADR 0001 section 2.7.2](0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)
  (invariants on secrets), [ADR 0001 section 2.5.2](0001-seed-and-identity-derivation.md#252-recovery) (recovery),
  [threat model section 3.1](../security/threat-model.md#31-risks-and-points-to-verify). The values and rules of
  the second factor are in section 2 of this page.
- Inputs: ADR 0002 section 2.5.1, ADR 0002 section 2.6.1 (the factor port and the unlock labels), ADR 0001 section 2.4.1
  (label style) and section 2.3.1 (the registry of `pigeon.` strings), ADR 0004 (`platform` is a leaf)
- Evidence: Swift probes of the Secure Enclave mechanism, run on an Apple M5 host on 2026-10-22. **The Rust bindings of the T0
  adapters were not compiled and the Windows and Linux T0 designs were not run**: sections 2.2 to 2.4 for those
  platforms are research, marked unverified. The Linux T1 adapter and the `p256` peer-point code were compiled and
  run (2.6). The known-answer vectors of 2.11 were computed by two independent
  implementations (RustCrypto `p256` and `@noble/curves`), both checked first against RFC 9380 Appendix J.1.1,
  and the HKDF/HMAC rows by OpenSSL 3.6.3; `crates/crypto/tests/it/factor_vectors.rs` pins the file in CI. The vectors
  of the hybrid kind have two implementations of their own (RustCrypto and noble), checked first against the NIST ACVP
  cases of ML-KEM-1024 too; `crates/crypto/tests/it/factor_hybrid_vectors.rs` pins that file.

## 1. Context

ADR 0002 section 2.1.1 replaces the current non-extractable WebCrypto key by a "hardware-backed OS keychain: Secure Enclave on
macOS, TPM on Windows/Linux", combined with the password as `HKDF-SHA256(pw_key ‖ factor)`. ADR 0002 section 2.6.1 fixes
the port: the factor is **exactly 32 bytes**, a PRF output over an input that is constant per kind (the per-install secret is the hardware key or the T1 value, section 2.1), and the unlock labels
are `pigeon.unlock.v1` (password and factor) and `pigeon.unlock.nopw.v1` (factor only, desktop only). The
fail path set for S6 is "Keychain without hardware, with a warning in the UI". What is missing is how each platform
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
| K7 | **Linux (research, S6; the `crypto` side of the construction is built, section 2.8 row `0x04`; the TPM adapter is not built yet, section 2.4).** `tss-esapi` 7.7.0: a primary key with a fixed template, a child keyed-hash (HMAC-SHA256) key created inside the TPM, its public and private blobs kept in the locator file of section 2.10, `factor = TPM2_HMAC(key, the fixed 32-byte input of section 2.8 row 0x04)`. Needs system `tpm2-tss` 4.1.3 or later and access to `/dev/tpmrm0`. HMAC template, `swtpm` behaviour and permissions are unverified (not built yet). |
| K8 | Software stores exist for the case without hardware: macOS Keychain, Windows Credential Manager, Linux Secret Service. The kernel keyring is session-bound and is not persistent across reboots. |

## 2. Decision

Each subsection 2.N states the values and rules of its part first and the reasons after them. The known-answer vectors of the factor are in ADR 0008 §2.11 (the file `crates/crypto/tests/vectors/factor_kat.txt` is normative). The tier rules, the failure classes (key loss and temporary failure) and the text shown for each tier are in ADR 0008 §2.3.

### 2.1 The factor contract

- The factor port returns exactly 32 bytes, a PRF output over a fixed input. The per-install secret is the hardware key (or
  the T1 value), and the input is a constant **per kind**, the same on every install (section 2.8 rule 3); the output is
  still unique per install because the key is. The factor is a Rust-allocated zeroizing buffer when it crosses an FFI boundary;
  the exact port is section 2.7.
- A factor is never a signature (ADR 0008 K1). **`platform` returns only the raw hardware output** (the ECDH shared secret
  or the TPM HMAC) in a Rust-allocated zeroizing buffer, because `platform` never derives, encrypts or signs
  (ADR 0004 §2 rule 2). **`crypto` turns the raw output into the factor**: it runs HKDF with a domain label of
  the form `pigeon.factor.<kind>.v1`, so the output is uniform and tied to its purpose, and it computes every
  other input the hardware needs (the fixed HMAC input, the RFC 9380 peer point of section 2.2). The raw output is
  never the factor and never leaves `crypto` and `platform` buffers. These labels sit **below** the port and do not
  touch the ADR 0002 labels. The constructions are section 2.8.
- The factor **kind** is a byte id recorded in the wrap header and in the AAD (ADR 0002 section 2.6.1, ADR 0002 section 2.7.1), so a
  downgrade is never silent (ADR 0008 §2.3, section 2.9). The ids are in section 2.8.
- The state that finds the key (the two key files and the ciphertext on macOS, the key name on Windows, the TPM blobs on Linux,
  the item name at T1) is stored next to the database, outside SQLCipher because it is needed to open it, in a
  file with mode **0600** (section 2.10). None of it is a secret by itself. The peer point and
  the fixed HMAC and RSA inputs are **not** stored: `crypto` recomputes them from their DST or label at every use.
  The one input that is stored is the ML-KEM ciphertext of a hybrid kind (section 2.8 rule 3).

The reasons: the four items above state their own reasons and are not repeated here.

<a id="22-macos-secure-enclave-factor-proven"></a>

### 2.2 macOS: Secure Enclave factor

The factor of a Mac needs two results of its Secure Enclave: a P-256 key agreement and an ML-KEM-1024 decapsulation
(kind `macos-se-hybrid`, section 2.8 row `0x05`). Spike S6 proved the P-256 mechanism of K2 on hardware;
the tests of the adapter asked a real chip for both results (macOS 27.3.1).

- **Why two.** Whoever copies the disk of a Mac holds the key files of the chip. A quantum computer could compute the
  P-256 result from the public key of the chip key. It cannot compute the ML-KEM secret from the ciphertext. While one of
  the two holds, the factor stays unknown.
- **Making the key.** The chip makes both keys and returns two key files, which only that chip can load, and the ML-KEM
  public key. `crypto` encapsulates to that public key and keeps the ciphertext beside the key files (section 2.10). The
  secret it encapsulated is what the chip must answer, so `crypto` compares the two before anything is written (section
  2.8 rule 2). One key has one encapsulation: a password change keeps it.
- **Using the key.** `crypto` computes the peer point with RFC 9380 `hash_to_curve`, so no peer private key exists, and
  passes the point and the ciphertext. The adapter returns the two raw results, 32 bytes each. `crypto` checks each one
  alone and runs the HKDF over both.
- **What is built.** The `crypto` side, the port and the locator, pinned by the vectors of section 2.11, and the macOS
  adapter (section 2.5 D1): `security_chip_source` in `crates/platform/src/keystore/security_chip.rs`, over the leaf
  `pigeon-macos` (ADR 0004 section 15). A new account, a recovery and the link of a new device make their key
  with it when `hardware_availability` gives the `Present` of that adapter, which means that a probe made and used both
  keys. The unlock and the password change ask it with the stored key (section 2.10). It needs macOS 26 on Apple silicon, the first macOS whose CryptoKit has an ML-KEM-1024 key in the Secure Enclave.
- **The withdrawn kind.** Kind `0x01` used the P-256 result alone. It had no adapter and wrapped no key. Its id and its
  two strings are never used again (section 2.8 rule 4).

### 2.3 Tiers and the fallback without hardware

The factor port reports a kind; three tiers exist. Kind names and byte ids are those of section 2.8.

| Tier | Kind (id) | Source of the 32 bytes | UI |
|---|---|---|---|
| T0 | `windows-tpm` (0x02), `windows-tpm-rsa` (0x03), `linux-tpm` (0x04), `macos-se-hybrid` (0x05) | the hardware PRF (sections 2.2, 2.4 and 2.8) | label "Hardware-protected" |
| T1 | `os-keychain` (0x10) | a random 32-byte value in the OS credential store; software, protected by the user's login (exception, rule 7) | notice: "This device has no hardware key store. Your key is protected by your system login only." |
| T2 | `none` (0x20) | no factor; the password only (Argon2id floor, ADR 0002 section 2.1.2), unlock label `pigeon.unlock.pwonly.v1` (rule 6) | persistent banner: "No hardware or system key store protects this account. Your data depends on your password alone. Use a long password." |

Rules:
1. **Never downgrade silently, and tell key loss from a temporary failure.** The adapter reports one of two error
   classes. *Key loss* (the blob does not load, the chip was wiped or replaced, the TPM was cleared, the database is
   on another machine): unlock fails with "The device key is unavailable; restore from your seed". *Temporary
   failure* (a locked keyring or Keychain, a busy TPM or resource manager, a missing permission on `/dev/tpmrm0`,
   no D-Bus Secret Service yet): unlock fails with a retryable message ("The key store is not available right now;
   unlock it and try again"), the user is **not** sent to the seed, and nothing in the header or the files changes.
   In both cases there is no fallback to T1 or T2 by itself. A failure that cannot be classified is a temporary
   failure, never key loss: a wrong "restore from seed" is the more harmful error. For `macos-se-hybrid` this covers
   a database on another machine: the program cannot tell it from a chip that does not answer. So a Mac without the chip,
   without macOS 26 or without an answer of the chip gives the temporary failure `ServiceUnavailable`, and the seed stays the second
   action of the screen. The candidate
   error codes per platform are in section 2.7 (table "Error classes"); each platform binding pins its own with tests.
   **Restore from seed stays reachable, and nothing is wiped automatically.** On a temporary failure the
   unlock screen still offers "Restore from seed" as a secondary action (the retry is the suggested one; section 3,
   Another Secret Service provider, has the one exception), so a
   user whose key store never comes back is not stuck. No failure of either class deletes, truncates, rewrites or
   moves anything: not the database, not the wrapped root key, not the locator file of section 2.10, not the keychain
   item, not the TPM or Secure Enclave objects. A restore from the seed creates a **new** profile next to the old
   one; the old files are removed only by an explicit user action after the restore succeeded ("Remove the old
   data from this device"), never by the restore itself and never by a timer or a retry count.
   **Next to the old one means in a profile folder of its own.** The desktop client does not restore in a folder that
   holds account data, damaged or not. It says so before it asks for a seed, and the person starts it with a new folder.
   So every file of the old profile stays as it is, also when the restore fails. The client keeps no pointer to another
   profile and never moves or renames one. It does not offer to remove the old data: from the new folder it knows no
   other profile, and in the old folder it cannot know that a restore succeeded.
   The desktop client opens only the profile in the folder that its start names or, when it names none, in the default
   folder of the user (ADR 0004 section 2, `default_dir`). A start without a named folder opens the default folder and
   no other. The client does not look for a profile in another place, so after a restore in another folder such a
   start does not open the restored profile. The screen that sends the person to a new folder says so.
2. **The password-free mode exists only at T0.** T2 always has a password; the "hardware-backed" wording of
   ADR 0002 section 2.1.1 agrees (section 4, alternative 7). The writer and the reader enforce it on the pair (mode, kind) before any factor call, HKDF or AEAD (section 2.9).
   The T0 password-free mode also requires user presence at every unlock and is not offered where presence is
   unavailable; mobile has no password-free mode in v1 (2.5 D3, decided on 2026-10-23).
3. **Selection order at first run:** T0 if the platform adapter reports `available()`, else T1 if the OS store
   answers, else T2 with a mandatory password. The choice is stored in the header. The user may move from T1 to
   T0 later: a new factor and a re-wrap, both explicit user actions (ADR 0002 section 2.7.1). Only an
   `Absent` answer of `available()` (section 2.7: no chip, no TPM, no Secret Service) moves the selection to the next tier.
   A `Temporary` answer (busy TPM, `EACCES` on `/dev/tpmrm0`, a locked store) never selects a lower tier by itself:
   first run shows the retryable message of rule 1 and offers the lower tier only as an explicit user choice,
   with that tier's warning, said as a condition while the account does not exist.
   **A macOS build without an Apple-issued signature has no T1 store.** An *Apple-issued signature* is, in all these
   pages, one of the classes for which macOS records the team of the signer: App Store, Developer ID, Mac development
   and Mac distribution. macOS ties a new Keychain item to a partition that it takes from the signature of the program.
   For these classes it is the team, which an update keeps (read in the published source of macOS; no such build has run
   yet). For any other signature, an ad-hoc one or one with another certificate under an Apple root, it is the hash of
   the one build: on a real Mac another ad-hoc build of the same source was refused the item, with no dialog. A T1
   profile needs the password and the item, so every update of such a build would lock its user out. All programs with
   no signature share one partition, so an item of such a build would pass the partition check of every other unsigned
   program. The macOS adapter therefore checks the signature of the running program before it looks at the Keychain
   (ADR 0004 section 15, item 10): another signature, or no signature, is `Absent`, so the first run sets up T2 with
   its banner; a check that gives no verdict is `Temporary(Unclassified)`, never `Present`; `prepare_locator` refuses in
   the same cases. T2 is weaker against a stolen disk (the login password falls away, Argon2id stays), it says so at
   all times, and it survives an update. This is the state of the signature of the program, not a switch: no
   argument, variable, feature or setting changes the answer. A read and a removal do not ask for the signature, so a build
   still opens and removes the item it stored.
4. **Linux without D-Bus Secret Service and without a TPM is T2.** The kernel keyring is not a valid T1 (K8).
5. **Tests (T1, T2 and both error classes of rule 1):** section 2.13 holds the tests of the T1 and T2 paths, the
   rule that no build carries a mock store or a store crate, and the rules (a) to (e) for the T1 adapters (the sealed
   port and one store per OS, the `zbus` and `deny.toml` bans, the real daemon in CI and the end-to-end F04 image, the
   T1 item staying on this device). The T0 adapter of macOS is built; those of Windows and Linux follow in milestone M4. T0 runs on macOS and
   Windows runners with real hardware (a Secure Enclave may not be exposed in virtualized CI; unverified). Failure to
   reach a T0 runner is never turned into a mock: the real-hardware check stays a manual gate item.
6. **The T2 label is `pigeon.unlock.pwonly.v1`.** T2 is **never** `pigeon.unlock.v1`
   with a zero or empty factor. **Reason:** the kind byte
   and the mode are in the AAD (section 2.9), so editing the header alone to claim T2 only makes the GCM check fail; that
   is not the risk. The risk is an **adapter fault that returns 32 zero bytes** (an unwritten buffer, a swallowed
   error, a stub left in a build): if T2 were `pigeon.unlock.v1` over `pw_key ‖ 0³²`, such a fault on a T0 or T1
   install would derive exactly the T2 wrap key, so a wrap written during the fault (creation, password change,
   re-wrap) would be protected by the password alone while its header still says T0 or T1. With its own label,
   T2 shares no key with any factor value, and `crypto` rejects an all-zero raw output before HKDF (section 2.8 rule 2),
   so the fault becomes a visible error instead of a silent downgrade. Test
   `password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor` (2.11).
7. **T1 is an explicit exception to the rule** that no secret rests outside SQLCipher. The random 32-byte
   T1 value lives in the OS credential store (Keychain, Credential Manager, Secret Service), protected by the user's
   login, not in the database. The fail path set for S6 ("Keychain without hardware, with a warning in the UI",
   section 1) allows it, the UI says so (T1 notice), and the value alone is not enough to open the database (the password
   is still required). **Conditions of the exception:**
   (a) the T1 value exists only in the OS credential store and in `crypto`'s zeroizing buffers (on Linux also in
   the buffers named by the residual of (b)): never in an
   environment variable, a file (the locator file of section 2.10 included), a log, an error, a cache for a retry, or a
   mock or file-backed store;
   (b) **threat model.** `docs/security/threat-model.md` section 2.3 quotes this sentence verbatim,
   and threat model section 3.1 carries the presence text of 2.12. The text: an unencrypted
   Secret Service collection (an empty login password, autologin, a collection stored in clear under
   `~/.local/share/keyrings`) reduces T1 to T2, although the UI says "protected by your system login"; and other
   processes of the same user can read the item, because Secret Service and Credential Manager have no per-app
   access control, and the macOS Keychain item is created readable by any application of the user,
   with only the system's partition check, and only by a build with an Apple-issued signature, because a build
   with another signature could not have its item read by its next build, and an item of a build with no signature would
   pass the partition check of every other unsigned program (rule 3).
   The item rules of the macOS adapter have run on a real Mac; its unlock, lock and upgrade paths have not yet run against a real login Keychain.
   A read that the unlocked Keychain refuses is `Temporary(PermissionDenied)`. The unlock refuses with a case of its own
   (`UnlockRefusal::KeyOfAnotherBuild`), so the user reads that another build stored the key, that the build that made
   the account still opens it and that a restore from the seed does not bring back what is only on this device; the
   text does not say "unlock it", which would never help. The command line says: "The key store refused this build; a
   profile opens with the build that made it, so keep its files as they are". Nothing is deleted or replaced.
   macOS does not protect the item here: on a real Mac a build that was refused the value could still delete the item.
   The protection is that no removal is asked for a profile that did not open, except the deletion of an incomplete
   creation, which a database file or a key file without its staging database refuses. The files of a profile belong
   together: a locator left without its key file counts as the rest of a crashed creation, and its item is deleted
   (section 2.10).
   **Residual of the Linux adapter** (accepted on 2026-11-04): "On Linux the 32-byte T1 value crosses the local session bus unencrypted (plain Secret Service session) at set-up and at each unlock. Unwiped copies stay in the D-Bus client buffers of the Pigeon process and in the bus daemon heap until reused, and can reach swap or a hibernation image. A process of the same user or root can read the value on the bus, which it can already do by asking for the item (ADR 0008 2.3 rule 7b). Another user cannot: non-unix addresses are refused and the bus peer uid is checked before the first byte. On a disk stolen without full-disk encryption, such a copy can reduce T1 to T2, password only under Argon2id, never below. The encrypted session is not used: it stops none of these attackers, and its crate form uses a non-cryptographic generator." Closed in milestone M5 (encrypted Secret Service session and locked buffers for the T1 value), which ends this residual;
   (c) after an explicit re-wrap away from T1 (section 2.9 rule 3), the superseded item is deleted, only once the new wrap
   and its locator are durable (section 2.10, "Changing the kind"); this is the completion of an explicit user action, so
   2.3 rule 1 still holds;
   (d) when the profile is removed (the deletion of this device's profile, the discard of a recovery),
   its T1 item goes with it: once the database and the key file are gone, `remove_profile` lists the item's name on the
   attempt list before its locator file goes and removes the item through the clean-up of that list (section 2.10,
   "The T1 item goes with the profile"). A store that is not ready at the start refuses the removal with
   nothing removed; what stays when the store stops answering in between is the residual of section 3.
   On macOS a program that has no T1 store (rule 3) is not refused at the start: the files go, and an item that a locked
   Keychain does not let go stays on the attempt list and is reported (`T1ItemKept`). Its value opens nothing once the
   key file is gone.

### 2.4 Windows and Linux (designs; each is validated on its own)

Not built yet: no Windows or Linux TPM adapter exists, and `tss-esapi` is not a dependency. The design of the
adapters, of their key lifecycle and of the non-exportable key templates is not published yet; the work is planned
for milestone M4. The `crypto` side of their constructions is built: rows `0x02` to `0x04` of section 2.8, pinned by
the vectors of section 2.11. The reasons for those rows:

- The Windows RSA fallback is **its own kind** `windows-tpm-rsa`, never a CNG-side KDF (`BCRYPT_KDF_HASH`,
  `BCRYPT_KDF_HMAC`), which would derive outside `crypto` with Microsoft's own encoding.
- The Linux HMAC input is the same on every install: the per-install secret is the TPM-resident key, so a
  per-install input adds nothing and, stored on disk, would be one more file that changes the factor.
- Both platforms keep the same split: the `platform` adapter returns only the raw output; `crypto` runs the HKDF
  (2.1).

### 2.5 Open and decided questions

| # | Decision | Needed by | State |
|---|---|---|---|
| D1 | macOS Rust route: **A** a Swift part over CryptoKit, or **B** `security-framework` with a signed app, a Developer ID, a provisioning profile and the `keychain-access-groups` entitlement (dev builds cannot run the real path: K4). | — | **Decided on 2026-12-23: A.** It is the route that S6 proved on hardware, and it ties the key to the Mac and not to a signature. The Swift part belongs to the macOS leaf `crates/macos` (the only crate with macOS foreign calls, ADR 0004 section 15). A build script compiles it with the `swiftc` of Xcode (`/usr/bin/xcrun`) into a static library, only for a macOS arm64 target on a Mac. It only makes the two keys and uses them: the encapsulation, the hash to the curve and the HKDF stay in `crypto`. Built, and used by the set-up of a profile (section 2.2) |
| D2 | Where is the Rust binding of macOS compiled and run? S6 ran Swift only. | — | **Decided on 2026-12-23:** on a Mac with macOS 26 or later, where the tests of the binding run against its real chip. No other system compiles the Swift part, and no test puts a pretended chip in its place: what a Linux run proves is the `crypto` side, over software P-256 and ML-KEM-1024 keys |
| D3 | Does the T0 no-password mode require user presence (Touch ID, Windows Hello, a TPM policy), given that same-user malware can ask the chip for the factor (K3)? | — | **Decided on 2026-10-23: yes.** The no-password mode requires user presence (Touch ID on macOS, Windows Hello on Windows, a TPM policy) at every unlock, enforced by the access policy of the hardware key (Secure Enclave access control, a Windows Hello key, a TPM policy), never by a prompt inside the app. It is **not offered where presence is unavailable**: there is no no-password mode on Linux (a TPM PIN is a password), on the web (not built yet) or on mobile, where the password is mandatory in v1. Where it is offered, the password is the primary choice and the screen states the risks before the user picks the mode. How each platform attaches the policy to its key is for the platform bindings (not built yet); the construction of section 2.8 does not change, but the pairs of section 2.9 do (no `0x04`, `0x03` only with the Windows Hello policy, "presence enforced" reported by the adapter). The residual is in the threat model (2.12) |
| Q1 | Exact wording and placement of the T1 and T2 warnings. | the client screens | Open, not blocking |

The port of section 2.7 does not depend on D1 or D3: the adapter writes into a Rust buffer on any route, and user presence
**is** an access-control flag on the hardware key, not a change of the construction. The macOS keys are made without that
flag, so `macos-se-hybrid` has no no-password mode (section 2.9).

### 2.6 Crates

Versions of the crates.io API on 2026-10-22; each row says whether it was compiled.

| Use | Crate | Note |
|---|---|---|
| T1 store, Linux | `zbus` **=6.9.0**, `default-features = false`, features exactly `default-rt`, `target_os = "linux"` only; `zruntime` 0.2.5 and `zocket` 0.2.1 below it | compiled and run against `dbus-daemon` 1.14.10 and `gnome-keyring` 42.1. Tracing off, plain session (accepted residual, ADR 0008 §2.3 rule 7 (b)). No `dbus-secret-service`, `libdbus` or store crate. The lockfile gains `endi` 1.1.1, `memoffset` 0.9.1, `ordered-stream` 0.2.0, `serde_repr` 0.1.21, `uds_windows` 1.2.1, `windows-link` 0.101.0 and `windows-sys` 0.101.0 (Windows only, no build of ours compiles them), `zbus_macros` 6.9.0, `zbus_utils` 6.2.0, `zcheapstr` 1.3.0 and `zocket`; no build script runs in a unit of ours. 6.9.0 is the first version that ignores a header field with an unknown code instead of ending the connection ([RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724.html)). The exact versions of `zbus` and `zruntime` are rows of the pin table of `Rule::ClippyBans` |
| Peer point (`crypto`) | `p256` **=0.14.0**, `default-features = false`, features `arithmetic`, `group-digest` | compiled and run (ADR 0008 §2.11); see below |

Each is added when it is validated, with an exact pin. The platform binding crates (the T1 store row above, and the
T0 crates when their adapters are built) live in `crates/platform` and its leaves (ADR 0004 section 13.1: `platform`,
`win32`, `macos`, `fsio` and `secret-bus` are the only crates with platform `cfg`; the bus connection of the T1 store is in
`crates/secret-bus`) and none in `crates/crypto`. The derivation crates live in `crates/crypto` (ADR 0004 §2 rule 2):
`hkdf` and `sha2` for the factor, and `p256` (the peer-point row above), a RustCrypto P-256 implementation with
RFC 9380 `hash_to_curve`, for the peer point. The encapsulation of a hybrid kind is the ML-KEM-1024 of libsignal,
through `pigeon-keys` (`crates/keys/src/kem.rs`, `encapsulate`); it adds no crate.

**`p256` pin.** Checked on the crates.io API on 2026-10-23: `p256` 0.14.0 (2026-07-03) is the newest
stable release. The `GroupDigest` implementation for `NistP256` (`HASH_TO_CURVE_ID = "P256_XMD:SHA-256_SSWU_RO_"`,
`ExpandMsg = ExpandMsgXmd<Sha256>`) is behind the feature **`group-digest`**, not `hash2curve` alone
(`src/arithmetic/hash2curve.rs`: `#[cfg(feature = "group-digest")]`); a build with only `hash2curve` has no
`hash_from_bytes` (found by compiling). `group-digest` pulls `hash2curve` 0.14.0 and `sha2` 0.11; resolved together with `elliptic-curve` 0.14.3, `primeorder` 0.14.0, `primefield` 0.14.0, `digest` 0.11.3, `sha2` 0.11.1,
the same `sha2`/`digest` series as the workspace lock, so no second `sha2` appears among our direct
dependencies (ADR 0001 section 2.7.1 rule 9). `crypto` needs no `ecdh` feature (the hardware does the ECDH); the oracle of
ADR 0008 §2.11 enables it only to compute the chain vectors. `crates/crypto/Cargo.toml` and `Cargo.lock` carry `p256` for the factor module of section 2.7 (ADR 0008 §2.11).

### 2.7 The factor port

The port is owned by `crates/platform` (it is an operating-system service and `platform` is the leaf, ADR 0004
decision 1); its types carry bytes only, never a derivation, and `zeroize` is not a cryptographic library for the
`[crypto]` guard of `tools/guards/metadata_check.py`. Normative shape (the implementation may rename items, not change the contract):

```rust
// crates/platform, module `keystore`
#[repr(u8)]
#[non_exhaustive]
pub enum FactorKind { WindowsTpm = 0x02, WindowsTpmRsa = 0x03, LinuxTpm = 0x04, MacosSeHybrid = 0x05,
                      OsKeychain = 0x10, None = 0x20 }          // ids of section 2.8; `None` has no source

pub enum HardwareInput<'a> {                                     // computed by `crypto`, never read from disk
    EcdhPeer(&'a [u8; 65]),     // SEC1 uncompressed P-256 point from hash_to_curve (section 2.8)
    HmacMessage(&'a [u8; 32]),  // the fixed `linux-tpm` input
    RsaDigest(&'a [u8; 32]),    // SHA-256 of the fixed `windows-tpm-rsa` input
    Stored,                     // T1: no input, the stored value is returned
}

pub struct RawOutput { /* Rust-owned, zeroizing, capacity 256, length set by `crypto` from the kind */ }

pub enum FactorSourceError { KeyLost(KeyLossReason), Temporary(TemporaryReason) }   // rule 1 of ADR 0008 §2.3
// TemporaryReason includes AdapterFault (section 2.8 rule 2), so the UI never says "unlock your key store" for it,
// and AnotherStore: the T1 store that answered holds no mark of the name's store (section 3).

pub enum Availability { Present, Absent, Temporary(TemporaryReason) }   // ADR 0008 §2.3 rule 3: only Absent moves down

pub trait FactorSource: Send + Sync {
    fn kind(&self) -> FactorKind;
    fn available(&self) -> Availability;
    fn presence(&self, locator: &KeyLocator) -> Presence;           // section 2.9 rule 1, asked before raw_output
    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError>; // T1 names the item first; T0: Temporary(WrongAdapter)
    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError>; // rule 5; T1 consumes the RecordedAttempt, returns it on Ok
    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError>; // undo (section 2.8 rule 2), ADR 0008 §2.3 rule 7 (c); typed
    fn raw_output(&self, locator: &KeyLocator, input: HardwareInput<'_>, out: &mut RawOutput)
        -> Result<usize, FactorSourceError>;                       // the count written (rule 1)
    // A hybrid kind answers these two; every other adapter keeps the default, Temporary(WrongAdapter).
    fn create_hybrid(&self) -> Result<HybridKey, FactorSourceError>;
    fn hybrid_raw_output(&self, locator: &HybridLocator<'_>, peer: &[u8; 65], out: &mut RawOutput)
        -> Result<HalvesWritten, FactorSourceError>;               // one count per half (rule 1)
}

// crates/platform, module `keystore::hybrid`
pub struct HybridKey { ecdh_key_file: Vec<u8>, kem_key_file: Vec<u8>, kem_public_key: Box<[u8; 1568]> }
pub struct HalvesWritten { ecdh: usize, kem: usize }
pub struct HybridLocator<'a> { /* the ciphertext and the two key files: the one encoding of section 2.10 */ }
```

```rust
// crates/crypto, module `factor` (no Debug, Display, Clone, Serialize; zeroize on drop)
pub struct Factor(/* Secret<[u8; 32]>: the locked-allocation handle of ADR 0001 section 2.7.1 rule 11 */);
pub fn derive_factor(source: &dyn FactorSource, locator: &KeyLocator) -> Result<Factor, FactorError>;
```

**As built.** The port is `crates/platform/src/keystore.rs`; `Presence` is the one of
`pigeon_platform::capability`. `presence` is the "presence enforced" report of section 2.9 rule 1, asked by `crypto` from
the adapter of the wrap's kind before any `raw_output` call, so the gate never takes a presence claim from a
caller; `raw_output` returns the count it wrote; and `create` takes a `NewKey`, whose `Stored` form carries the
sealed `T1Value` (a `LockedBytes<32>` of the locked-allocation port of ADR 0001 section 2.7.1 rule 11, without
`Debug`, `Display`, `Clone`, `Copy`, `Serialize`, `Deserialize`, `Default`, `Eq` or `Hash`, rule 5), never a bare
`Zeroizing<[u8; 32]>`. The factor module is
`crates/crypto/src/factor.rs` (`Factor`, `derive_factor`), which computes the input of the kind and hands it to `crates/crypto-primitives/src/factor.rs` (the kinds table, the call of the source, the length and all-zero checks and the HKDF); the factor modes of the root-key wrap take the adapter
itself (`pigeon_crypto::local_protection::factor_modes`: `FactorAccess`, `create_with_factor`,
`unlock_with_factor`, `change_password_with_factor`), never a factor or a presence value, and run, in this order,
the kind check of rule 4, the presence report, `check_mode`, the input/mode check and only then the factor call.
A hybrid kind has its own two calls, because its key is two keys and its input is a point and a ciphertext
(`crates/platform/src/keystore/hybrid.rs`, `crates/crypto-primitives/src/factor/hybrid.rs`). Its keys are made only by
`create_with_new_hardware_key` and `rewrap_onto_new_hardware_key` of `pigeon_crypto::local_protection::factor_modes::hardware_key`:
`create_with_factor` refuses a hybrid kind, because a caller's locator is not one that `crypto` just made (section 2.8
rule 3).

Rules:
1. **The buffer is Rust's.** `crypto` allocates the `RawOutput` (a `LockedBytes<256>` of the locked-allocation port of
   ADR 0001 section 2.7.1 rule 11), sets its length to the kind's raw length
   (section 2.8) and lends it to the adapter as `&mut`. The adapter writes exactly that many bytes and returns the count;
   `crypto` refuses any other count. An adapter of a hybrid kind returns one count per half and no sum, because a sum of 64
   also fits a half of 31 bytes and one of 33. No buffer allocated by Swift or C crosses the boundary and there is no foreign `free`.
   Copies inside the foreign library (CryptoKit's `SharedSecret` and `SymmetricKey`, `tss-esapi`'s `Digest`, CNG buffers) are dropped by
   the adapter right after the copy; whether they are wiped is the library's (residual risk, the same class as
   ADR 0002 §2.10). Each platform binding records what its library
   does with its copy and closes this residual for its platform: the copy is avoided (the library writes into a
   caller buffer that the adapter wipes) or wiped. For macOS it is wiped, the `SharedSecret` of the P-256 half and the
   `SymmetricKey` of the ML-KEM half alike: Apple states that CryptoKit "automatically
   handles tasks that make your app more secure, like overwriting sensitive data during memory deallocation"
   ([Apple CryptoKit](https://developer.apple.com/documentation/cryptokit)). The sentence is general and names no type;
   for a closed library the word of its maker is the proof that exists. The Swift part keeps each secret in
   one function and copies it straight into the Rust buffer, never through a `Data`, an `Array` or a `String`. The
   copies that the system makes on the way from the chip are not known, and no test can show them: the class of ADR 0002 §2.10.
2. **The adapter never sees a label.** It receives `HardwareInput` bytes and returns raw bytes. Labels, DSTs,
   HKDF and `hash_to_curve` are in `crypto` only (ADR 0004 rule 2).
3. **T1 values are made by `crypto`.** At creation `crypto` draws the 32 bytes through the hedged derivation of ADR
   0013 row 20 (section 2.8 row `0x10`), not a bare OS draw, and passes them to `create`; the adapter only stores and loads
   them. `create` for T0 kinds takes no value (the hardware makes its own key).
4. **The kind comes from the header, not from the adapter.** At unlock `crypto` reads the kind from the wrap
   header (section 2.9) and asks for that kind's adapter; if the adapter for that kind is missing or reports another kind,
   unlock fails as a temporary failure (wrong build or wrong platform), never by trying another kind.
5. **The secret-carrying types are sealed.** `RawOutput`, `Factor` and the type that carries the T1 value
   have no `Debug`, `Display`, `Serialize` or `Clone` (a bare `Zeroizing<T>` is `Clone`, and `Serialize` under
   `zeroize`'s `serde` feature, so neither is used as the public type). Compile-fail tests (`trybuild`) bound to the real types prove it, the ADR 0001 section 2.5.1 pattern.
6. **The hardware keys are non-exportable.** A key file of the Secure Enclave
   is encrypted by the chip and only that chip can load it (built for macOS). The design of the other key
   templates is not published yet; the work is planned for milestone M4 (Windows and Linux TPM).

**Error classes** (the T1 store row is pinned and tested):

| Platform | Key loss | Temporary failure |
|---|---|---|
| T0, every hybrid kind, before the chip is asked | a locator payload that is not in the one encoding of section 2.10, or whose check is wrong (`KeyRejected`). The kind is looked at first, then the form, then the check, and only then the chip is asked | another adapter (`WrongAdapter`) |
| T0, every kind, after the chip answered | none | a wrong count, an all-zero result, two equal halves; at creation also an ML-KEM result that is not the encapsulated secret, or two different factors (`AdapterFault`) |
| T0, the Secure Enclave of a Mac | the chip refuses a key file at its load or its use, then makes, loads and uses two fresh keys well, then refuses the key files again (`KeyRejected`): Apple names no error for a key of another chip, so only this comparison decides | no chip, an Intel Mac or a macOS older than 26 (`ServiceUnavailable`, section 2.3 rule 1); no answer within the 10 s of an operation (`ServiceInterrupted`); a call while another one asks the chip (`Busy`); an input, a key file, a public key or a result of another length, a refused peer point (`AdapterFault`); a malformed locator given to a removal (`AdapterFault`); every other failure, every error of a creation, and a refused key file beside fresh keys that fail too (`Unclassified`) |
| T0, the Windows TPM and the Linux TPM | Not built yet | Not built yet |
| T1 store | the item does not exist in a store that has a default collection, lists at least one collection, every one unlocked, and holds the mark of the store tag of the name and the witness of the name (`KeyMissing`; section 2.7 Prepare and the store mark, The witness of a name) | store locked, no storage access, no D-Bus session or Secret Service, no default collection, no collection listed, platform failure, a proven absence in a store without the mark of the store tag of the name (`AnotherStore`), a proven absence without the witness of the name |

The T1 store row is written for Linux. On macOS the store is the one login keychain, with no collections and no bus: the
item does not exist when the search of its name lists nothing, and the conditions on the mark and the witness are the
same. A read or a removal that an unlocked keychain refuses is a temporary failure there (`PermissionDenied`). See
"T1 on macOS, pinned" below.

**T1 on Linux, pinned.** The adapter opens one connection per port call and asks for no prompt.
- **Bounds:** each bus call waits at most **2 s** and each port operation at most **10 s**, the handshake
  included (five calls of 2 s; a usability value with no security impact). `create` makes eight calls under the same 10 s (Create, below; the
  bounds do not change: 10 s is a deadline, not a call cap). An absence proof over many collections can need more
  calls and stops at the same deadline, as `Temporary(ServiceInterrupted)`. An operation that reaches the deadline
  before its closing mark read (The bus, below) is `Temporary(ServiceInterrupted)`: it retires nothing, writes no
  output and keeps the attempt entry. A call past its bound, a handshake past the deadline and a full backlog
  (`EAGAIN` at connect) are `Temporary(ServiceInterrupted)` too: a peer was reached but the operation did not finish,
  so a store may still hold the item. Only no bus and no Secret Service at the first call are
  `Temporary(ServiceUnavailable)`. The constants are `CALL_BOUND` and
  `OPERATION_DEADLINE` in `crates/secret-bus/src/bus.rs`. A call never blocks the caller past them: it runs on a
  scoped worker, and at the deadline the socket is shut down and the worker joined. A worker thread the OS refuses is
  `Temporary(Unclassified)`, never a panic.
- **The bus:** the address must be `unix:path=` or `unix:abstract=` in every entry, or the whole address is
  refused; an unset address means `$XDG_RUNTIME_DIR/bus`, else `/run/user/<euid>/bus`. The peer uid of the socket must
  equal the euid before the first byte is sent, and a client whose euid is the kernel overflow uid
  (`/proc/sys/kernel/overflowuid`) accepts no peer: an unmapped peer of a foreign user namespace reads as that uid, so
  a uid match proves nothing for it. The file is read once per port call, before any socket, up to 16 bytes, and must be
  one decimal `u32` (digits and at most one trailing newline); a file that cannot be read or does not parse refuses the
  bus the same way (`BusError::PeerUncheckable`). Only the uid is compared and the pid is never read: a
  peer in another pid namespace (Flatpak, bubblewrap, firejail, a container without a shared pid namespace) has pid 0
  in `SO_PEERCRED` and the same uid, and is accepted on the uid alone. The credentials are read through `nix`
  `PeerCredentials`, whose `ucred` holds a plain `pid_t`; `rustix` 1.1.6 `socket_peercred`, which builds a non-zero
  `Pid` from that 0 (undefined behaviour,
  [rustix issue 1698](https://github.com/bytecodealliance/rustix/issues/1698)), is banned in the crate's
  `clippy.toml`. The same `Pid` is built by `rustix` `recvmsg` from an `SCM_CREDENTIALS`
  message, which the kernel sends only to a receiver with `SO_PASSCRED` set: `recvmsg` and the setters of that option
  (`rustix` `set_socket_passcred`, `nix` `setsockopt`; the crate reads socket options with `getsockopt` only) are
  banned too. `zbus` 6.9.0 reads both through `zocket`, where pid 0 is no pid, so its own reads are sound. Its
  public readers of the peer credentials (`Connection::peer_creds`, `ConnectionCredentials::from_socket` and
  `ConnectionCredentials::of_peer`) are banned all the same: the check before the first byte is the only verdict on
  the peer. `tools/dev/secret-service/cross-ns.sh` runs the adapter
  against a bus in another container with its own pid namespace. The first call of an operation goes to
  `org.freedesktop.secrets`; every later call goes to the unique name in the sender header of the first reply (set by
  the bus daemon, no extra call), never to the well-known name again. Without it
  the bus routes each message to the current owner, so a provider that takes the name inside one operation would
  answer part of it: a search in the old store and a `Delete` or a mark search in the new one, which reads as
  `Deleted`, `AbsentFinal` or key loss while the item sits in the old store. An owner that leaves mid-operation
  answers `ServiceUnknown` or `NameHasNoOwner` to the pinned calls; on a pinned call these names mean the owner left
  (`OwnerLeft` in `keystore/secret_service/classify.rs`), which is `Temporary(ServiceInterrupted)` in every operation,
  `available()` included, and the record is kept. `available()` never reads it as `Absent`:
  the service answered a call ago, and a first-run `Absent` would set up T2 for good (ADR 0008 §2.3 rule 3). On the first call of
  an operation the same names still mean no service, `Absent` under `available()`. A first reply without a sender, or
  a first call that failed, sends nothing more (`Temporary(Unclassified)`), except for the first-call race answer of
  `SearchItems` (Create, below): while a repeat is left, that error reply pins nothing and its repeat goes to
  `org.freedesktop.secrets` again as a first call; the first reply that is not a race answer pins its sender. Nothing
  of the race answer is used, and `zbus` 6.9.0 keeps no sender of an `UnknownMethod` reply. A repeat that finds no
  owner is `OwnerLeft`. The pin does not tell one backing database from another: `gnome-keyring` 42.1 loads a
  replaced database file under the same unique name, at its next request once file and folder carry a new whole
  second (measured; a second replacement within the same second is not seen). So `raw_output`, `remove` and
  `create` read the store mark at both ends of their calls (the **mark window**): the exact mark search of the store
  tag of their name (`service=pigeon-swarm-store`, `store=<tag>`, one `SearchItems`, no cap). The opening read is
  the first call of `raw_output` and `remove`, and the mark search right before `CreateItem` in `create`; the
  closing read is the same search after the last call, to the pinned owner, sent only after an answer that returns a
  value, a removal or a key loss (every other answer already retires nothing and writes nothing). Each reply is
  compared in its canonical form, the unlocked and the locked object paths each sorted. A mark only in the locked
  list at either end is `Temporary(StoreLocked)`, checked before the compare; at the opening read it ends the
  operation at its first call, so a present item whose mark is only in a locked collection reads
  `Temporary(StoreLocked)`. Any other difference is `Temporary(Unclassified)`: no `KeyLost`, no `AbsentFinal`, no
  `Deleted`, no value in the output, and the attempt entry is kept. The name was prepared in the store that answers
  when the opening reply lists the mark unlocked. A value that `GetSecret` returned before a closing read that
  disagrees stays in its zeroizing local and is dropped there; the closing verdict comes before the length check and
  the write. `prepare_locator` (its mark check before `CreateItem`, Prepare and the store mark, below) and
  `available()` (no name, retires nothing) have no window. What the compare does not tell apart is in the rows R-A to
  R-D of section 3, each with its bound and pinning test (the daemon tests of
  `keystore/secret_service/daemon_tests/mark_window.rs` and `keystore/secret_service/daemon_tests/witness.rs`): R-A, a
  copy of the same mark store that lacks a later item, is closed by the witness of the name (The witness of a name,
  below); R-B (a switch and a switch back inside one operation), R-C (an object path that the new database reuses)
  and R-D (a copy that is no state of the store) are bounded consequences.
- **`available()`:** no reachable bus or no peer of this uid (no socket, a refused address, `ENOENT`, `ECONNREFUSED`, a
  peer of another uid, `ServiceUnknown`, `NameHasNoOwner` on the first call) is `Absent`; the same names on
  a call to the pinned owner are `Temporary(ServiceInterrupted)` (The bus, above), as are a timed-out call, the
  deadline and a full backlog (Bounds, above). An uncheckable peer (a client that
  runs as the overflow uid, an unreadable overflow uid file) is `Temporary(Unclassified)`, never `Absent`: a bus exists,
  and a first-run `Absent` would set up T2 for good on a transient read failure (ADR 0008 §2.3 rules 1 and 3). No default collection is
  `Temporary(Unclassified)`, a locked default collection `Temporary(StoreLocked)`, anything else `Temporary`. Only an
  unlocked default collection is `Present`.
- **`prepare_locator`, `create`, `remove`, `raw_output`:** the same failures are `Temporary(ServiceUnavailable)`, never `Absent` and never key
  loss; a timed-out call, the deadline, a full backlog (`EAGAIN`) and an owner that left are
  `Temporary(ServiceInterrupted)`, never `Absent` and never key loss either. `IsLocked` and a prompt path other than
  `/` are `Temporary(StoreLocked)`, and `Prompt` is never called. No match proves absence only in a store that has a
  default collection and lists at least one collection, every one unlocked. A proven absence is
  `KeyLost(KeyMissing)` on a read only when the store holds the mark of the name's store tag and the witness of the
  name (The witness of a name, below), `Temporary(AnotherStore)` when the opening mark read found no mark of that tag,
  whatever the witness, and `Temporary(Unclassified)` when the mark is here without the witness; on `remove` it is `AbsentFinal` only
  when the name's boot tag is not the current boot and the store holds the mark of its store tag and the witness of
  the name, and `AbsentPending` otherwise. No match with any collection locked, or a match only in the locked list, is
  `Temporary(StoreLocked)`, also without a default collection. No match with no default collection or with no collection
  listed is `Temporary(Unclassified)`: nothing is removed and no restore is asked for. Two or more matches are
  `Temporary(Unclassified)`, and nothing is read or removed. `UnknownMethod` (the object is gone) is `Temporary` on a read, and `Deleted` on `remove` only when a search of the name sent after it lists no item; an item still listed is `Temporary(Unclassified)` and the record is kept (`gnome-keyring` 42.1 never exports a deleted object path again while it runs, so a database replaced under it can list an item at a path that answers `UnknownMethod`). `NoSession` is
  `Temporary(AdapterFault)`. A malformed locator is `KeyLost(KeyRejected)` on a read and `Temporary(AdapterFault)` on
  `remove`. Anything else is `Temporary(Unclassified)`.
- **Create:** a service-wide search for the name comes first and any hit refuses, then `CreateItem` with
  `replace = false`. `create` takes a `NewKey::Stored` with a `RecordedAttempt` and stores under exactly
  its name: it never makes a name and writes no locator. The attempt is taken by value and handed back
  in `Created::Stored` only on success; on an error it is dropped, because its entry is already durable. An empty or non-canonical name, a T0 `NewKey::Hardware`, and a
  name whose boot tag is not the current boot are `Temporary(AdapterFault)` before any bus call (a name of another
  boot could land after a removal judged its absence final). A name is created at most once: the search refuses a name
  already in the store, and every attempt prepares a new one. A `CreateItem` the store carries out with its reply past
  a bound (or after the worker gave up: a routed call has no time bound inside one boot)
  returns `Temporary(ServiceInterrupted)` and leaves an item under the recorded name, never a second value under a known
  locator; the next clean-up of that name deletes it. Before `CreateItem` the store that answers must hold the mark of
  the name's store tag: no mark of that tag is `Temporary(Unclassified)` and the mark only in
  the locked list is `Temporary(StoreLocked)`, with no `CreateItem` sent and the record kept. That search is the
  opening read of the mark window of `create` (The bus, above): after `CreateItem` the closing read must return the
  same reply, else `create` is `Temporary(Unclassified)` and the attempt entry stays durable. So no item lands in a
  store other than the one of its mark, and a proven absence in the store of the mark stays a proof after a swap
  between `prepare` and `create`. `create` is eight calls (handshake, `ReadAlias`,
  `OpenSession`, `SearchItems` of the name, `SearchItems` of the mark of the name, the `CreateItem` of the item, the
  `CreateItem` of its witness, the closing `SearchItems` of the mark), every one after the first pinned to the owner
  of the first reply; a `CreateItem` that answers past its bound ends the list there, with no closing read. Nothing retries inside an operation
  except the first call, below. `OpenSession` is never the
  first call of a connection: `gnome-keyring` 42.1 makes the record of a caller from an idle callback
  after its first message, and an `OpenSession` that races it aborts the daemon (the call then answers `NoReply`).
  A first `ReadAlias("default")` or `Service.SearchItems` that races the same record does not abort the daemon: it
  answers `/` or `UnknownMethod`. Only that call, and only on that answer, is sent again, at most `RACE_REPEATS` = 2
  times, each after `RACE_PAUSE` = 50 ms (`crates/secret-bus/src/bus/first_call.rs`; residual R-FCR): `ReadAlias` to the owner its `/` reply pinned, `SearchItems` to `org.freedesktop.secrets`. No other
  call is repeated. The repeats run under the same `CALL_BOUND` and `OPERATION_DEADLINE`. Without the race answer each
  operation sends exactly the calls this section lists. After the last repeat the answer is the one without repeats,
  `Temporary(Unclassified)`, never key loss, never `Absent` and never `Deleted`. A store with no default collection
  answers `/` for real and also gets the repeats: 100 ms more, the same answer.
  **Residual R-FCR (Low, availability only): closed on 2026-11-19 (milestone M1.4).** A loaded run on a
  reduced cpuset reproduced the first-call race, and the repeat healed every race it met. If the repeats do not heal a race,
  the operation still fails closed as `Temporary(Unclassified)` and a retry is safe.
  A read sends the opening mark read and the search of the name first, and opens its session only on the present
  path, right before `GetSecret`; the closing mark read comes last. With the handshake, and `c` the number of listed
  collections: six calls for a present item (`SearchItems` of the mark, `SearchItems` of the name, `OpenSession`,
  `GetSecret`, `SearchItems` of the mark); for a proven absence with the mark here seven plus `c` on key loss (the
  two searches, `ReadAlias`, `Get` of `Collections`, one `Get` of `Locked` per collection, `SearchItems` of the
  witness, `SearchItems` of the mark) and six plus `c` without the witness (no closing read); with the mark not here
  five plus `c` (`Temporary(AnotherStore)`; no witness search, no closing read); never a session. A removal sends seven for a present item (the
  two searches, `Delete` of the item, `SearchItems` of the witness, `Delete` of the witness, `SearchItems` of the
  mark), six when the witness search lists none, one more when the `Delete` of the item answers `UnknownMethod` (the
  search of the name again before the witness search); for a proven absence of a name of either boot seven plus `c`
  with the mark here (the calls of an absent read with its witness search and the closing mark read, whatever the
  witness search lists) and six plus `c` with the mark not here. The calls of `prepare_locator` and `available()` are in their
  own bullets (Prepare and the store mark; `available()`).
- **The witness of a name** (ADR 0008 §3, rows R-A and R-D): the mark window cannot tell a store from an older
  copy of the same store, so `create` writes a second item, the witness of the name, right after the `CreateItem` of
  the item returned an item path other than `/` and the prompt `/`, still before the closing mark read: in the
  default collection the `ReadAlias` of `create` named, over the same session, with exactly the attributes
  `service=pigeon-swarm-witness` and `account=<name>`, the label `Pigeon Swarm key witness`, an empty secret and
  `replace = false`. It holds no secret and protects no wrap; its service value is neither the one of a T1 item nor
  the one of a mark, so no name search and no mark search lists it. A witness in a store means that the item landed
  in that store; a witness `CreateItem` that fails is the answer of `create`, the attempt entry is kept, and the next
  clean-up deletes the item. A proven absence counts (`KeyLost(KeyMissing)` on a read, `AbsentFinal` on a removal of
  a name of another boot) only when the opening mark read found the mark of the name and a witness search of the name
  (`service=pigeon-swarm-witness`, `account=<name>`, one `SearchItems`) lists it; that search is sent after the proof
  of absence only when the mark is here, since without the mark the absence cannot count. Every search reply of an
  item or a witness is read by one listing rule: nothing listed is none, one unlocked path is that path, one path only
  in the locked list is `Temporary(StoreLocked)`, anything else `Temporary(Unclassified)`. `remove` of a present item
  deletes the item, then the witness: the witness search right after the `Delete` of the item (after the search of
  the name again on `UnknownMethod`), then one `Delete` of the path it listed; `Deleted` only once both answered the
  prompt `/`, or the witness search listed none. The `Delete` of the witness never reads `UnknownMethod` as gone:
  any error is the answer and the record is kept. A crash between the two `Delete` calls leaves a witness without its
  item, which is true (Pigeon deleted the item). The absence paths delete nothing, so the evidence is never removed
  before the verdict; a witness left after an `AbsentFinal` is an empty orphan item, one per item that another
  program deleted. Every witness search, witness `CreateItem` and witness `Delete` lies inside the mark window. The
  cost, failing closed: an entry whose item never landed (a create that failed or crashed before the `CreateItem` of
  the item answered) has no witness, so its removal stays `AbsentPending` in every boot; it counts in the 8 entries of
  the attempt list (a full list makes a T1 set-up `Temporary` and T2 stays offered) until a confirmed remove-anyway
  drops it. So does an entry whose removal deleted the item and its witness but did not drop its record (a closing
  mark read that differs, the deadline before it, or a crash before the record is dropped): the store holds neither,
  so its removal stays `AbsentPending` in every boot until a confirmed remove-anyway drops it. A real loss that also deletes the witness reads `Temporary(Unclassified)` for good; a loss that takes the mark reads
  `Temporary(AnotherStore)` (section 3, Another Secret Service provider).
- **Prepare and the store mark:** `prepare_locator` makes a new name, of the layout of section 2.10, and stores no T1
  item. It returns the name as a `PreparedLocator` (there is no caller-supplied locator); a boot id that is not canonical is `Temporary(AdapterFault)` before any bus call. Each store holds a mark: one item with exactly the attributes
  `service=pigeon-swarm-store` and `store=<72 lowercase hex digits>`, the label `Pigeon Swarm store mark` and an empty
  secret; it holds no secret and protects no wrap. `prepare` searches the marks service-wide. Marks only in the locked
  list are `Temporary(StoreLocked)`. With unlocked marks it reads the tags of at most `STORE_MARKS_READ` = 3 of them,
  in the order listed, and the name takes the smallest tag it read; the number of marks refuses nothing. With no mark
  it creates one in the default collection. Every unlocked mark proves its store equally, so creations that all found
  an empty store each leave a valid mark. Pigeon never deletes one: another creation may already have recorded a name
  under it. A mark is created only after an empty search, so the number stops growing once one is visible. At most
  five calls: the handshake, the mark search, then the tags of the marks or `OpenSession`, `ReadAlias` and the mark's
  `CreateItem`; the handshake and the mark search leave three of the five call bounds to read tags, and a test in
  `keystore/secret_service/store_mark.rs` pins `STORE_MARKS_READ` to the deadline. The mark tells a provider swap from
  a loss: a name prepared in another store is never key loss and its absence never final here. Reads and removals
  search the exact tag of the name, whatever the number of marks.
- **The type chain:** `prepare_locator` returns a `PreparedLocator`,
  made only by a T1 adapter of `platform` (no public constructor in a product build, no `Clone`, `Copy` or `Default`);
  every T0 adapter and the absent source answer `Temporary(WrongAdapter)` and do no I/O. `KeyFiles::record_attempt(&mut
  lock, prepared)` of `pigeon-store` writes the name into the attempt list of section 2.10 and returns the `RecordedAttempt<'lock>`,
  which owns the exclusive borrow of the profile lock and the name, so the lock can be neither dropped nor used for
  another write while the attempt lives. `create` consumes the attempt and returns it in `Created::Stored`;
  `KeyFiles::create_t1(attempt, key_file)` re-reads the list (a name no longer listed is `AttemptNotListed`, and nothing
  is written), writes the locator `0x10`, then the key file, and only then drops the entry. The staging database of
  the creation is built under the lock the attempt holds (`create_staging_database_for_attempt`), after the T1 wrap and
  before `create_t1`, so the key file is written beside it (section 2.10, The profile flow, *Order*). `KeyFiles::create`
  and `change_kind` refuse a bare T1 locator (`T1LocatorNeedsAnAttempt`). Outside `pigeon-store`, the two list
  writers `pigeon_platform::key_files::record_attempt` and `retire_attempts` and the reborrow
  `RecordedAttempt::lock_mut` are banned by a hand-written block of the member lint files, right after the neighbouring block and byte-equal in all seven (checked by `tools/guards/tests/clippy_bans.rs`).

**T1 on macOS, pinned.** The adapter is `crates/platform/src/keystore/keychain/`, over the calls of the leaf
`pigeon-macos` (ADR 0004 section 15). When it may set up a key is in section 2.3 rule 3, and who can read an item is in
section 2.3 rule 7 (b).
- **The store** is one file, the login keychain of the effective user: `Library/Keychains/login.keychain-db` below the
  home folder that the password entry of the effective uid names, never `$HOME`. Every search, read, creation and
  removal names that keychain, so no other keychain of the user is asked, and a search asks only for items that are not
  synchronizable.
- **Item names.** The adapter keeps three kinds of generic password. Each kind has a service of its own, so a search of
  one kind never lists another. The label is constant, and no attribute holds profile data:

  | Kind | Service | Account | Label | Value |
  | --- | --- | --- | --- | --- |
  | T1 item | `pigeon-swarm` | the name, 144 lowercase hex digits | `Pigeon Swarm device key` | the 32 bytes |
  | store mark | `pigeon-swarm-store` | the store tag, 72 lowercase hex digits | `Pigeon Swarm store mark` | empty |
  | witness of a name | `pigeon-swarm-witness` | the name | `Pigeon Swarm key witness` | empty |

  These are the services and labels of the Linux adapter; the tag of a mark is in the account here and in the attribute
  `store` there. The locator, the name and the store tag have the one encoding of section 2.10. Their boot tag comes from
  `kern.bootsessionuuid`: exactly the canonical UUID in upper case and one NUL, 37 bytes; the NUL and the hyphens are
  dropped and the digits are written in lower case. Any other answer stops `prepare_locator`, `create` and `remove` with
  `Temporary(AdapterFault)` before any keychain call; `raw_output` needs no boot tag. A creation never replaces an item:
  a name that the keychain already holds is `Temporary(Unclassified)`. A mark and a witness get the same access list as
  a T1 item (section 2.3 rule 7 (b)).
- **The store mark.** `prepare_locator` reads the lock state (locked is `Temporary(StoreLocked)`), then asks the keychain
  for at most `STORE_MARKS_READ` = 3 marks. The new name takes the smallest tag of the answer; when the keychain has no
  mark, the adapter creates one with a new tag. A mark whose account is not a store tag is `Temporary(Unclassified)`, and
  no name is made. Pigeon never deletes a mark. The mark window, the witness and what an absence proves are the rules of
  the Linux adapter above (Prepare and the store mark, The witness of a name), from the same functions
  (`crates/platform/src/keystore/t1_verdicts.rs`): `create` needs the mark of the name, `raw_output`, `remove` and
  `create` read it before they read, delete or create the item, and again before an answer that returns or retires
  something. Two things differ. A search has no list of locked items: the adapter expects a locked keychain to refuse
  the search, and answers that refusal with `Temporary(StoreLocked)`; `raw_output` and `remove` read the lock state only
  to classify a refusal. This has not yet run against a locked login Keychain (section 2.3 rule 7 (b)). And the search of
  that one keychain is the proof that an item is absent, because there are no collections to ask.
- **How profiles share the store.** All profiles of a user keep their items in this one keychain, under the same marks.
  A profile knows its own items by name: the one its locator file holds and those on its attempt list (section 2.10). The
  adapter reads, creates and removes a T1 item or a witness only by an exact name, and the one search without a name is
  the search of the marks. So a profile never lists or touches an item of another profile. Two set-ups at the same time
  may each create a mark; both marks are valid, and neither set-up refuses the other.

The reasons: the first paragraph and rules 1 to 6 above state the reason of each rule and are not repeated here.

- **The T1 adapter on Linux** is pinned in section 2.7: the bounds, the bus address and peer checks, how each
  answer is classified, `create`, `prepare_locator` and the store mark, and the type chain from `PreparedLocator` to
  `create_t1`. The reasons for each pin are stated beside it there.

### 2.8 Kinds, constructions and labels (one construction per kind)

| Id | Kind | Tier | `crypto` computes and passes | `platform` returns (raw) | Factor label (`info`) |
|---|---|---|---|---|---|
| `0x00` | — | — | never valid: a zeroed header byte selects nothing | — | — |
| `0x01` | withdrawn (rule 4) | — | refused as an unknown kind | — | — |
| `0x02` | `windows-tpm` | T0 | peer point, DST `pigeon.factor.windows-tpm.peer.v1`, 65 B | the Platform Crypto Provider ECDH x-coordinate, 32 B big-endian (the adapter reverses CNG's little-endian output) | `pigeon.factor.windows-tpm.v1` (28 B) |
| `0x03` | `windows-tpm-rsa` | T0 | `SHA-256("pigeon.factor.windows-tpm-rsa.input.v1")`, 32 B | an RSA-2048 PKCS#1 v1.5 signature (SHA-256 `DigestInfo`), 256 B big-endian | `pigeon.factor.windows-tpm-rsa.v1` (32 B) |
| `0x04` | `linux-tpm` | T0 | message `pigeon.factor.linux-tpm.input.v1` (32 ASCII bytes) | `TPM2_HMAC` (SHA-256) by the TPM-resident key, 32 B | `pigeon.factor.linux-tpm.v1` (26 B) |
| `0x05` | `macos-se-hybrid` | T0 | peer point, DST `pigeon.factor.macos-se-hybrid.peer.v1`, 65 B; and the ML-KEM-1024 ciphertext (1568 B) of the encapsulation `crypto` made with the key | the Secure Enclave ECDH x-coordinate, 32 B big-endian, then the ML-KEM-1024 shared secret of the ciphertext, 32 B | `pigeon.factor.macos-se-hybrid.v1` (32 B), then `0x00` and the ciphertext (rule 1) |
| `0x10` | `os-keychain` | T1 | at creation only: 32 B drawn through the hedged derivation of ADR 0013 §3.2 (row 20: `R` from the OS CSPRNG, `S` = the client hedge key `HK` of the root key, which the set-up makes first, domain `pigeon.random.os-keychain-value.v1`, context = u64 BE process start time ‖ u64 BE counter of the domain), refused when all zero (rule 2), given to the store; "creation" is also the re-wrap of an existing root key onto T1 (section 2.10 "Changing the kind"), which draws a new value each time | the stored 32 B | `pigeon.factor.os-keychain.v1` (28 B) |
| `0x20` | `none` | T2 | — | — (no adapter is called) | no factor; unlock label `pigeon.unlock.pwonly.v1` (section 2.9) |
| other | — | — | refused before any adapter call, HKDF or AEAD | — | — |

Built for every row: the `crypto` column, the raw length that `crypto` requires and the label
(`crates/crypto/src/factor_construction.rs`, `crates/crypto-primitives/src/factor.rs` and, for the hybrid kind,
`crates/crypto-primitives/src/factor/hybrid.rs`, pinned by the vectors of section 2.11). The `platform` adapter of
`0x05` is built (section 2.2). Not built yet: the adapter of each other T0 row (section 2.4), so what the `platform`
column says of such a row is the output its adapter must write.

The tier is the high nibble (`0x0_` T0, `0x1_` T1, `0x2_` T2) for readability only: the reader matches the
whole byte against this table and refuses anything else. The web factor kinds (passkey PRF, non-extractable
WebCrypto key; ADR 0005 section 2.4 G3) are not assigned here: they are added to this table by amendment when the web factor is built (not built yet; planned for milestone M4).

Rules:
1. **`factor = HKDF-SHA256(salt = none, IKM = raw, info = label, L = 32)`.** "No salt" is RFC 5869's string of
   32 zero bytes, which equals the empty salt of ADR 0008 K2 (HMAC pads a short key with zeros). `Hkdf::<Sha256>::new(None, raw)`.
   **A hybrid kind binds its ciphertext:**

   ```text
   factor = HKDF-SHA256(salt = none,
                        IKM  = P-256 x-coordinate (32) ‖ ML-KEM-1024 shared secret (32),
                        info = label ‖ 0x00 ‖ ML-KEM-1024 ciphertext (1568),
                        L    = 32)
   ```

   Every field has one length, so one input has one encoding, and no label holds the byte `0x00`. A changed bit of the
   ciphertext gives another factor even if ML-KEM did not notice it. The public keys are not bound: ML-KEM already derives its
   secret from the hash of its public key (FIPS 203), and the P-256 peer is a constant.
2. **`crypto` validates the raw output before HKDF**: the exact length of its kind (32 or 256) and **not all
   zero** (an OR over the bytes that does not branch on them). An all-zero output is refused with a typed error
   that carries no bytes; it is reported as a temporary failure with its own reason, `AdapterFault` (an adapter
   fault is not evidence of key loss, ADR 0008 §2.3 rule 1, and the UI must not tell the user to unlock a key store for it).
   At creation the same refusal aborts the creation and nothing is written (no wrap, no locator, no T1 item). The
   same check runs on the T1 value at creation and at load. Test, in the factor module:
   `derive_factor_rejects_an_all_zero_raw_output` (a source returning 32 zero bytes gets the error and no HKDF
   runs), with real HKDF on the accepted path (ADR 0008 §2.11). **Determinism at creation:** before any wrap or
   locator is written, `crypto` asks the adapter twice and requires the two factors to be equal (compared in
   constant time); a difference aborts the creation with `AdapterFault` and writes nothing, so an adapter that is
   not deterministic (PSS padding, a randomized ECDH wrapper) can never write a wrap that does not open again. Test: `creation_aborts_when_the_two_factors_differ`.
   **A hybrid kind, each half alone:** each half must be 32 bytes by its own count and not all zero, and the two halves must
   differ. Two equal halves are one result written twice, and then the factor would rest on one half; two honest halves are
   equal with probability 2^-256. **At creation** the ML-KEM half must also be, in constant time and in both answers, the
   secret that `crypto` encapsulated. ML-KEM answers a wrong key or a wrong ciphertext with another secret and no error, so two equal
   answers alone would not prove the right one. Every refusal is `AdapterFault` and does not say which half failed. The
   P-256 half has no such comparison, because nobody holds the private key of its peer point.
3. **Inputs are constants of the kind, recomputed, never stored, but for one: the ciphertext of an ML-KEM half.** The peer point is recomputed from its DST, and
   the HMAC message and the RSA digest from their strings, at every creation and unlock; none is written to the
   locator file, read from disk or accepted from `platform`. A unit test pins each recomputed value to ADR 0008 §2.11
   (`peer_point_is_recomputed_from_the_dst_and_matches_the_vector`). Reasons: a stored point would be one more
   attacker-writable input to the factor; `hash_to_curve` output has no known discrete logarithm, so no peer
   private key exists anywhere; and one constant per kind makes the
   vectors cross-platform.
   **The ciphertext** of an ML-KEM half cannot be a constant: it belongs to the public key of one chip key. So it is
   stored in the locator file, which any program of the same user can write. That does no harm:
   (a) *Replacing it, or a key file, only closes the wrap.* The factor changes, so the wrap does not open. A key file
   written on purpose can also end the app (section 2.10). The same person could delete the file.
   (b) *A chosen ciphertext teaches nothing.* ML-KEM is built to resist chosen ciphertexts, the app gives the
   answer of a wrong password and shows no secret, and any program of the same user can ask the chip directly anyway.
   (c) *No new wrap is ever made under a planted ciphertext.* A creation makes its own ciphertext in memory, compares the
   answer of the chip with its own secret (rule 2) and reads no locator. A password change must first open the old wrap with the factor of
   that same ciphertext.
   (d) *A copied disk is not enough.* It holds the ciphertext and two encrypted key files. The ML-KEM secret needs the
   private key, which only that chip can load, and that holds against a quantum computer too.
   The check of the locator (section 2.10) is stored too, and it is no input of the factor.
4. **One construction per kind.** Two constructions never share an id or a label (the RSA fallback is its own
   kind, not a mode of `windows-tpm`). Changing a construction means a new id and a new label (`.v2`), never a new
   meaning for an old one (ADR 0001 section 2.4.1 label rule). A new kind name with `.v1` counts as a new label. The id
   `0x01` and its two strings are withdrawn: no kind takes that id again, and the strings stay registered so that no other purpose
   takes them.
5. **Registry.** Every string of this table is registered in ADR 0001 section 2.3.1 (amendment [A7]): the labels as
   "HKDF info", the two DSTs as "hash-to-curve DST", the two fixed messages as "hardware input". The label and the DST of
   the withdrawn kind `0x01` keep their rows there, marked as withdrawn.

The reasons: rules 1 to 5 above state the reason of each rule and are not repeated here.

### 2.9 Unlock modes, header and AAD, no silent downgrade

The wrap format (`crates/crypto/src/local_protection/format.rs`; the header window is ADR 0002 section 2.3.1) writes the
**mode** (ADR 0002 section 2.6.1) and the **kind byte** (section 2.8) into the header, covers both with the AAD and fixes their
offsets. Only these pairs exist:

| Mode | Allowed kinds | Unlock label | IKM, salt |
|---|---|---|---|
| password and factor | `0x02`-`0x05`, `0x10` | `pigeon.unlock.v1` (ADR 0002 section 2.6.1) | `pw_key ‖ factor`, 64 B; no salt |
| no password (desktop with user presence only, section 2.5 D3) | `0x02`, and `0x03` only if its key carries the Windows Hello presence policy (T0 only, section 2.3 rule 2; never `0x04` or `0x05`) | `pigeon.unlock.nopw.v1` (ADR 0002 section 2.6.1) | `factor`, 32 B; per-wrap 16-byte salt |
| password only | `0x20` only | `pigeon.unlock.pwonly.v1` (23 B) | `pw_key`, 32 B; no salt (`pw_key` is new for every wrap, its Argon2 salt is, ADR 0002 section 2.7.1) |

Rules:
1. The writer and the reader check the pair with one function (the `check_mode` of ADR 0002 section 2.6.1, extended with
   the kind) **before** any Argon2 work, adapter call, HKDF or AEAD. Refused: an unknown or `0x00` kind; no password with T1 or
   T2; no password with `0x04` (`linux-tpm`: no presence prompt, a TPM PIN is a password); no password with `0x05`
   (`macos-se-hybrid`: its keys are made without a presence policy, and nothing shows that a stored key has one), whatever its
   adapter reports; no password with
   `0x03` (`windows-tpm-rsa`) unless its key carries the Windows Hello presence policy; password only with any kind but
   `0x20`; `0x20` with any mode but password only; and no password on the web. The adapter
   reports "presence enforced" for the key it uses (the access policy of ADR 0008 §2.5 D3), and the writer refuses a no-password
   wrap when it does not report it; this check also runs before any adapter factor call, HKDF or AEAD. No field of a
   locator is ever the source of that report: any program of the user can write the file. Mobile has no
   no-password mode in v1 (platform capability, as on the web).
2. `pigeon.unlock.pwonly.v1` has its own label and IKM length, so no pair can share a wrap key with
   another (vectors `pwonly.*` and the zero-factor test of ADR 0008 §2.11). ADR 0002 section 2.6.1 carries the row for the label registry, and
   ADR 0001 section 2.3.1 [A7] registers the label.
3. **No silent downgrade.** A changed kind or mode in the header fails the GCM check. A missing or failing adapter
   is an error of ADR 0008 §2.3 rule 1, never a fallback. The kind changes only by an explicit user action that re-wraps
   (T1 to T0, T2 to T1 or T0 when the hardware appears; a move down to T1 or T2, for example before moving the
   profile to a machine without the chip, shows the T1 or T2 warning and asks for confirmation).

The no-password row is built in `crypto`: the gate `check_mode` (`crates/crypto/src/local_protection/mode.rs`, section
2.12) and the salted derivation `factor_only` (`crates/crypto-primitives/src/unlock.rs`, called from `crates/crypto/src/kdf/combine.rs`). No adapter reports
`Presence::Enforced` yet (the T1 stores of Linux and macOS report `NotEnforced`), so no wrap of this mode can be
written and the product never selects it until a T0 adapter with a presence policy is built.

**What the client shows.** The level (hardware for `0x02`-`0x05`, system login for `0x10`, password only for `0x20`)
and the mode a client tells the user about an open profile come only from a wrap whose tag verified in this process:
the wrap an unlock opened, or the wrap a creation sealed and opened again (`Protection`,
`crates/crypto/src/local_protection/protection.rs`); never from a re-read of the key file. Before the unlock, the
unlock screen may read the claim of the key file's cleartext header (`ClaimedProtection`): it is unauthenticated,
only labels the screen, never converts into a `Protection` and decides nothing; an edited header changes the claim
and fails the unlock (rule 3). A key file that the strict read refuses (an unknown kind, version or layout) gives the
neutral state `Unknown`: the password field, no tier label, never the unlock without a password.

**What the first-run screen asks.** The SDK answers `Profile::protection_offer_in` with three facts about this device:
the password rule (`PasswordRule::CURRENT`), the tier the selection of section 2.3 rule 3 gives (`TierOffer::Selected`,
or `TierOffer::Retry` when the store cannot answer now, which never makes a lower tier the default), and whether the
unlock without a password is offered, which is `false` in every build while no adapter reports `Presence::Enforced` (no
T0 adapter with a presence policy is built). Once one does, it is `true` only when the password rule is optional, the
adapter reports `Presence::Enforced` for the key and `check_mode` accepts the pair (no password, kind); it is never
`true` on Linux, where the password rule is mandatory and `check_mode` refuses no password with `0x04`, nor for the macOS kind `0x05`. The answer is
advisory: it writes nothing, a creation runs the selection again and never takes the answer as input, and it names no
presence method (the client picks that text by target).

The reasons: rules 1 to 3 above state the reason of each rule (rule 2 with section 2.3 rule 6) and are not repeated
here.

### 2.10 The locator file

- **What it holds:** a format version byte, the kind byte, and the kind's locator: the ciphertext and the two key files
  of a hybrid kind (`macos-se-hybrid`, next bullet), the CNG key name (`windows-tpm`, `windows-tpm-rsa`), the TPM public and
  private blobs of the HMAC key and the id of the fixed primary-key template (`linux-tpm`), the service and account
  names of the credential-store item (`os-keychain`; on Linux the 160 ASCII bytes
  `pigeon-swarm-t1:` followed by 144 lowercase hex digits, the one encoding, unique per attempt and holding no profile
  data: the boot tag (32 digits, the canonical lowercase UUID of `/proc/sys/kernel/random/boot_id` with exactly one
  trailing line feed stripped and the hyphens removed), the store tag (72 digits, the tag of the store mark of section 2.7:
  the boot tag of the boot that made the mark, then its clock, process id and counter), then the clock (16), process id
  (8) and process counter (16) of the attempt; no randomness. The item has the attributes `service=pigeon-swarm` and
  `account=<the 144 digits>` and the label `Pigeon Swarm device key`. Nothing for `none`. **Never** a peer point, an input, a raw
  output, a factor or a wrap key.
- **T1 set-up order**: (1) `prepare_locator`
  names the item; (2) the caller appends that name to the durable attempt list of the profile (the write rules above:
  0600, `O_CREAT | O_EXCL` temporary, `fsync`, rename, directory `fsync`), at most **8** entries per profile (a full list makes a new T1 set-up `Temporary` until a clean-up retires an entry), and that write
  mints the `RecordedAttempt` (no public constructor in a product build, no `Clone`, no `Copy`, consumed by value, it
  owns the recorded locator); (3) `create_with_os_keychain` stores, reads back twice and wraps; (4) the locator file and
  the wrap are written; (5) the name is dropped from the list. The profile lock is held through set-up and clean-up.
  A clean-up removes only names on the list, never the name the live locator `0x10` holds (it skips it and drops it from
  the list), never by service-only search, age, pattern or sweep, and never because an unlock failed; it runs after a
  successful unlock, before the open returns (the result of the
  open is fixed before the run and the run cannot change it; no list is no bus call, a stalled store costs one
  operation bound of 10 s because the first error stops the run, and 8 × 10 s needs two or more entries that are not
  live and a store slow inside every bound), stops at its first error and is never key loss. An entry is retired only on `Deleted` or
  `AbsentFinal`, and kept on `AbsentPending` and on every error. The attempt names are not secret. The list, its encoding and the clean-up are the next bullet; the profile removal refused while an entry is not
  retired is in it and in the profile-removal bullet below.
- **The attempt list file.** `pigeon-platform` owns this one format, because the `RecordedAttempt` is minted right after the durable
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
    `record_superseded_name`, is the Superseded names bullet below; the fourth, `remove_attempts_anyway`, drops only `0x01`
    names for a remove-anyway the user confirmed (the Remove anyway bullet below).
  - *Live rule:* an entry is live when the key file has kind `0x10` and the payload of the locator `0x10` equals its
    name. No key file means no live name. A key file that does not decode, or kind `0x10` with a locator that cannot
    be used, is an unknown state: the clean-up fails and removes nothing. A key file of any other kind holds no live
    name, so a listed name in a stray locator `0x10` is removed.
  - *Clean-up order* (`KeyFiles::clean_up_attempts(&mut lock, source)`): (1) a source of another kind than
    `os-keychain` is refused (`KindMismatch`) before any read; (2) no list is done; (3) a malformed list is refused;
    (4) the live rule; (5) a live entry is dropped with no store call; (6) the other entries in list order: retired on
    `Deleted` or `AbsentFinal`, kept on `AbsentPending`, and the run stops at the first error, which keeps that entry
    and every later one; (7) one `retire_attempts` write at the end, whose failure keeps every entry. The caller of the profile flow always passes `os_keychain_source()`.
  - *Profile removal:* `remove_profile(lock, source)` refuses with `KeyStoreNotReady` while any entry other than the
    live name is left, and while the store of a usable locator `0x10`
    answers `Temporary`; nothing is written or removed on either refusal. Then it drops a live entry, removes the
    files, lists the T1 name and removes its item (the profile-removal bullet below).
  - *Clearing an incomplete creation keeps the list:* `clear_incomplete_creation` refuses nothing for a pending list
    and drops or removes no entry. Its one write lists the name of the locator `0x10` it removes with origin `0x02`
    before that file goes: a name not listed is appended, a name listed with `0x01` (the live name of a creation whose
    final drop failed) is rewritten in place, and a name listed with `0x02` is not written again; a list it cannot
    write (full, malformed) keeps that locator, and activation goes on. The next creation at that path inherits the
    entries, and its clean-up removes their items.
  - *A failed set-up holds its slot until a later boot:* a set-up that failed after its item may exist keeps its entry;
    a clean-up in the same boot gets `AbsentPending` and keeps it, one in a later boot retires it. `create_t1` answers `Ok` when only the final drop fails: the entry stays live and the next
    clean-up drops it with no call.
- **The profile flow.**
  The crate `pigeon-key-protection` (ADR 0004 section 3), whose only dependent is `pigeon-sdk`, is the only product caller of the root-key
  creation, unlock and re-wrap functions (with `ExistingRootKeyT1Wrap::into_attempt`, which the link needs for its
  `create_t1`), of the T1 store (`available`, `prepare_locator`) and of the attempt-list steps (`record_attempt`,
  `create_t1`, `create_staging_database_for_attempt`, `clean_up_attempts`); the sdk calls none of them: `crates/sdk/clippy.toml` keeps an entry on each of those functions, on
  `Unlocked::into_parts` and on the type `RootKey`, all at zero sites. The crate keeps the root key behind
  `RootKeyHandle`, so no sdk module obtains it. It also bans `FactorSource::{create, remove, raw_output}`,
  `change_kind` and `change_kind_to_t1` with no product site at all, so the sdk never removes an item and adds no
  kind change. `change_password` and `change_password_with_factor` have one product site, `pigeon_key_protection::change::change_password`
  (flow F05): the password change dispatches by the kind byte exactly as the
  unlock does, so no other path of the sdk can re-wrap a root key. It re-wraps under the same factor and the same
  locator, so it stores nothing in and removes nothing from the credential store.
  - *The change while the profile is open.* `Handle::change_password` runs the one body of
    `Profile::change_password` on the thread of the handle, over the open profile and under the lock it holds. That lock
    sits in a `Mutex` only to be lent through a shared reference; its guard lives from the read of the key file before
    the proof to the read after a failure, never across an await, no other lock is taken under it, and a poisoned one is
    the refusal `ProfileError::LockPoisoned`. The command waits its turn behind the running one and cuts none. Right
    before the change it asks once whether its caller still waits and no close came; if not, nothing is read or written
    and the answer is `Closed`. After that it runs to its end.
  - *Its three answers.* An error (`HandleError::PasswordUnchanged` with the `ProfileError` of the cause) means that
    nothing was changed: the key file is the one it was and the old password opens it. `PasswordChanged::Changed` means
    that only the new password opens it. `PasswordChanged::NotConfirmed` means that the change ended with an error and
    the key file, read again under the same lock, is not the one it was, or cannot be read (the failure of the last
    directory sync): it opens with exactly one of the two passwords, and a front end says to try the new one first. In
    all three an old copy of the key file still opens with the old password (ADR 0002, R9). `Profile::change_password`
    and `Handle::change_password` give the same three answers. An error speaks of this call only: after `LockPoisoned`
    an earlier change may have written the new file.
  - *Tier of a first run* (ADR 0008 §2.3 rule 3): the creation of a profile, the activation of a recovery and the activation of
    a linked device each ask the selection once; `Temporary` refuses with nothing written but, on T1, the record of the
    attempt. The caller's explicit `FirstRunChoice::PasswordOnlyIfStoreCannotAnswer` creates T2 in the same call only
    after a refusal before any write (a security chip that cannot answer at the selection, at the making of its key or
    at the check of that key; a store that cannot answer at the selection, `prepare_locator` or `create`; a
    full, malformed or already-listed list; a record no longer listed; an unusable stale locator `0x10`), never on a
    chip or a store that answered and never once the write of a T0 or T1 key file began.
  - *Order* (section 2.10, T1 set-up order): the clean-up, `prepare_locator`, `record_attempt`, the T1 wrap, the database key,
    the staging database (built, filled and closed), then `create_t1`, all under one borrow of the profile lock, which
    the attempt holds from its record to its key file. A link re-wraps the draft root key with `rewrap_onto_os_keychain`
    and writes the key file from that wrap and the draft database-key wrap: the draft T2 wrap is never written on T1, and
    the draft holds no item. Every creation (the identity, a recovery, a link) runs under the profile lock: the
    clearing of an incomplete creation (*Clearing order*, below), the database-path refusal, the removal of a stale
    staging database, the keys (T0: the key of the chip, the T0 wrap and the database key; T2: the password-only root key; T1: the steps above up to the database key), the
    staging database `<db>.creating` created (refused beside a key file of any bytes, `AlreadyExists`) and filled with
    the device id, the recovery mark and the seed binding, then closed, then the key file (T0 and T2 `KeyFiles::create`; T1
    `create_t1`), then `promote_staging`, the commit. No path writes a key file before its staging database exists.
    A failure before the key-file write began removes the staging database alone; a failure once it began and before
    the promotion returned runs the one clearing, then the clean-up, when a key file is there (else it removes the
    staging database alone), and returns the error; after a promotion whose
    sync failed the database is at its path, the clearing refuses, and the key file opens it. The password-only choice
    after a `create_t1` refusal (nothing written but the entry) removes the T1 staging database before the T2 one.
  - *Clean-up*: after a successful unlock and the removal of the stray locators (never after a refused open, a creation
    that finished or a confirmation by password), before each T1 record, and after each clearing of an incomplete
    creation, at a creation and an activation alike (also one that failed, never before one: a run before the clearing
    would drop a live name whose locator the clearing then removes; never after a clearing refused before any removal,
    so never before the unlock of an existing profile), and before the removal of a closed profile, which no unlock
    precedes. It never fails the open or the set-up it runs in and logs only a
    class and counts.
  - *Unlock* (section 2.7 rule 4): by the kind byte of the key file, `none` with the password, `os-keychain` with the
    password and the factor over the locator the store read, `macos-se-hybrid` the same with the security chip, any other
    kind `Temporary(WrongAdapter)`.
  - *Classes* (ADR 0008 §2.3 rule 1): `ProfileError::key_store_class` answers `Temporary` or `KeyLost` by call site: the
    refusals of a creation are `KeyStoreSetUp`, `Temporary`; an unusable locator met at an unlock is `KeyLost`.
- **Superseded names.** A locator
  `0x10` that no longer opens the profile still names a T1 item; it never goes before its name is on the attempt list.
  - *The writer* `pigeon_platform::key_files::record_superseded_name(target, name)`: the target must be the attempt
    list (`WrongTarget`) and the name 1 to 4096 bytes (`Malformed`), both before any I/O; it reads and decodes the file
    itself under the lock (malformed or above the cap: `Malformed`, byte-equal); a name listed with `0x02` is `Ok` with
    no write; a name listed with `0x01` is rewritten in place to `0x02`, also in a full list; a new name in a list of 8
    is `Full`, byte-equal; otherwise it is appended with `0x02`. It writes only through the atomic write of this section
    and answers `Ok` only after it returned. **The `0x01` -> `0x02` rewrite is required:** a T1 creation whose final
    drop failed leaves its live name as `0x01`; after a later change away, that name protected a durable wrap, and the
    remove-anyway drops only `0x01` entries, so it could otherwise forget an item that opens an old wrap.
  - *The pin of the name:* the store hands the writer a `SupersededName` (private field, no `Clone`, `Copy`,
    `Default` or `Debug`, no test mint) through the required port method `FileSystem::record_superseded_name`; its one
    minting site is the store helper `list_the_stray_t1_name`, which takes no name and whose signature is pinned by a
    constant (through a private core `list_the_t1_locator_name` with two pinned entries, below). The writer is banned outside `pigeon_store` and `pigeon_platform` by the attempt bans block of every other
    `clippy.toml`, which holds five entries.
  - *Precondition of the helper:* the key file reads and decodes and its header kind is not `0x10` (else an error and
    nothing written: a missing, unreadable, oversized or undecodable key file, or kind `0x10`). This is the entry
    `list_the_stray_t1_name`; the entry `list_the_t1_name_without_a_key_file` takes the opposite
    precondition: the key file is not found (a key file that is there, whatever its bytes, is `AlreadyExists`; a read
    error is `Io`; nothing written). Then locator `0x10`:
    none is nothing to list; above the cap of the kind (4096 bytes), another version, another inner kind or an empty payload is unusable
    (`LocatorUnusable`, nothing written, the file kept byte for byte); one that decodes has exactly its payload listed.
  - *The stray path* (`remove_other_locators`, after the lock check and the token check): under a header kind
    other than `0x10`, the stray's name is listed, and its file is removed only after that write returned; a name that
    cannot be listed keeps the file and returns its data-free error; every other stray kind is still tried, and the
    first failure is returned after the last. No store call: the item goes at the next clean-up, by the one retire rule
    of the list.
- **The T1 item goes with the profile.** A locator `0x10` with no key file beside it still names an item; its name is listed before the file goes.
  A copy of a profile folder names the same item, so removing one of the two can leave the other unable to open. A
  question that comes before the removal of an account that was sent to a node must say so.
  - *One mint core* (W1): `list_the_t1_locator_name(lock, expected)` in `key_files/superseded.rs` is still the one
    site that mints `SupersededName`, with no name parameter, behind two `pub(super)` entries, each pinned by a
    constant of type `fn(&KeyFiles, &mut ProfileLock) -> Result<StrayT1, StoreError>`: `list_the_stray_t1_name`
    (the Superseded names rule, byte for byte) and `list_the_t1_name_without_a_key_file`. The second refuses a key file that is there,
    then reads locator `0x10` as the precondition of the Superseded names rule does (none: nothing to list; unusable: `LocatorUnusable`,
    the file kept byte for byte); every name it reads goes to `record_superseded_name`, so a name listed with `0x01`
    is rewritten in place to `0x02` and one listed with `0x02` is `Ok` with no write (the invariant of the Remove anyway bullet below; the accepted cost: the name of a creation that wrote its locator and never its key file becomes
    `0x02` too).
  - *Settle* (W2): `remove_profile` and `clear_incomplete_creation` list through that entry and remove the locator
    `0x10` only after the listing returned; a name that cannot be listed keeps the file and returns the error. With
    no locator `0x10` the target is still removed, which only sweeps its write temporaries (the writers of locator `0x10` write only the name of a listed attempt and retire it only after the
    rename, so no name is lost).
  - *Record* (W3): `record_attempt`, after the lock check and before the append, lists a stale locator `0x10` with no
    key file (never removes it); an unusable or unlistable one is that error, nothing minted, the list byte for byte.
    Under a key file of another kind it only reads locator `0x10` and refuses an unusable one; a decodable one is not
    listed (no listing without an unlock token, the Superseded names rule). With seven entries and a stale name, the stale name is listed
    and the attempt is then `AttemptListFull`; no name is lost.
  - *Create* (W4, W5): `create_t1` runs the entry again after the list re-read and the key file check, before the
    locator write (idempotent: a name listed with `0x02` is not written again). `KeyFiles::create` takes no source,
    refuses a bare `0x10` and never reads or writes locator `0x10`.
  - *Removal order* (H2r), under the lock: (1) the lock of another database; (2) a source of another kind than
    `os-keychain` (`KindMismatch`); (3) the pending check, read only (`KeyStoreNotReady`, or the list's error); (4) a
    bounded read of locator `0x10`: none or unusable makes no store call, an I/O error is `Io`, one that decodes asks
    `available()` once and `Temporary` is `KeyStoreNotReady`; (5) the live entry dropped (or the list temporaries
    swept); (6) the database and its sidecars; (7) the key file, the commit point; (8) the hardware locators
    `0x02` to `0x05` and the mark of a question to the chip, each tried; (9) settle; (10) when a name was listed, `clean_up_attempts(lock, source)`, at most
    one store removal. It answers the `#[must_use]` `ProfileRemoved`: `Complete`, `T1ItemKept` (the item or its name
    stays), `UnusableT1LocatorKept`, or `LocatorKept` (a locator file stays); an error before step 7 leaves the
    profile openable. The sdk maps each outcome by an explicit arm (`OwnExitError::KeyStoreNotReady`,
    `KeyStoreItemKept`, `UnusableLocatorKept`, `LocatorKept`); the discard of a recovery logs only its constant class.
    Every product site passes the T1 store of this target (`T1Store::of_this_target`).
  - *Removal of a closed profile* (`Profile::remove_in`): for a profile that cannot be opened (a forgotten password, a lost
    device key), with no password asked. It refuses a database path that is itself a link, then takes the profile lock (an
    open profile is `AlreadyOpen`), and ends in the removal order above. What is at the path is read before the lock, so a
    path without a profile gets no lock file, and again under it. A key file, damaged or not, with its database or without
    it, is a profile: a removal that stopped between steps 6 and 7 leaves a key file without a database, which cannot be
    told from a database that was moved away, and the user asked for the removal. The clean-up runs first, since no unlock
    of this profile will run it; an entry it cannot settle refuses the removal as step 3 does. No key file and no database,
    but a locator, the attempt list or a temporary of one of them or of the key file (`KeyFiles::removal_remains`), is a
    removal that stopped after step 7: `clear_incomplete_creation`, then the removal
    order. A database file without a key file is `NoProfile`; a key file beside its staging database is
    `IncompleteCreation`; nothing is removed on either. The caller looks whether the database file is there and tells the
    user before it calls. A copy of the folder names the same item of the credential store: when that item was the second
    factor of the profile, the copy does not open after the removal, even with the right password. *Tests:*
    `crates/sdk/src/profile/tests/closed_removal.rs`.
  - *Removal of a key file that is alone* (`Profile::remove_key_file_alone_in`): for a front end that found a key file with
    no database and no staging database and asked the user about that state. The user may put the database back while they
    answer, and `Profile::remove_in` would then remove a whole profile. This call never removes a database. It refuses a link as
    `Profile::remove_in` does, looks before the lock (`KeyFiles::key_file_is_alone`), so no other state gets a lock file, and
    looks again under it, before the clean-up of the attempt list. `KeyFiles::remove_key_file_alone` looks once more by itself,
    under the same lock and before it writes anything. Every state but a key file that is alone, damaged or not, answers
    `None` with nothing changed: nothing there, a profile, an unusable key file beside a database, a database alone, an
    incomplete creation, a locator or an attempt list alone. Then the removal order above runs, but step 6 names only the
    sidecars, never the database: a database that comes after the look keeps every byte, and its key file goes. *Bound:* a
    sidecar (`-wal`, `-shm`, `-journal`) that somebody puts there by hand after the look goes with the key file; no program of
    ours does that. A call that stopped before the key file went is made again; one that stopped after it answers `None`
    the next time, and `Profile::remove_in` finishes what is left. *Tests:*
    `crates/sdk/src/profile/tests/closed_removal/key_file_alone.rs`, `crates/store/tests/it/key_file_removal/key_file_alone.rs`.
  - *Removal of a never-signed profile* (`UnfinishedProfile::remove_never_signed`): for an open profile whose account was
    never signed and that holds only what a creation writes. The checks, the exact list of records and the reasons are ADR 0014
    section 2.9.1. No password is asked: the profile was opened with it. The checks and the removal order above run under
    the one lock that the open took, so nothing changes in between; closing the profile and calling `Profile::remove_in` is
    not the same, because the lock is free between the two. A refusal changes no file and closes the profile. Two profiles of an
    account that exists pass the checks: an older copy of the folder that was put back, and a profile made again
    from the seed of that account. The seed restores the account; the T1 item goes with the profile, so another copy of the
    folder may not open afterwards, as above. *Tests:* `crates/sdk/src/profile/tests/never_signed_removal.rs`,
    `crates/sdk/src/identity/tests/never_signed_removal.rs`.
  - *What a folder holds* (`Profile::stored_in`): asked before a password, so a front end does not show an unlock over a
    removal that stopped. It answers one of four values. *Nothing*: no key file, or the key file of an incomplete
    creation, which the next creation clears. A database without its key file is *nothing* too: no password opens it,
    `Profile::check_new_in` refuses it with `ProfileError::AlreadyExists`, a creation refuses it too, and neither removes
    anything; the front end says that a database file is in the way and never offers to delete it. What a removal left
    after its key file went is finished by `Profile::remove_in`. *A profile*: a database beside a key file that decodes; a missing or
    damaged locator does not change that, since the unlock gives its reason. *A key file without its database* (and without a staging database),
    answered from the names alone, so a damaged one counts: the user is asked, and `Profile::remove_key_file_alone_in`
    finishes the removal; `Profile::remove_in` stays the call for a whole closed profile and for what a removal left after its
    key file went. *An unusable key file* beside a database: malformed, too large, or of a version this build does not know or
    no longer accepts; damage and another version cannot be told apart, so nothing is offered for deletion. An error
    says that the path, a name or a file could not be read and is none of the four. It takes no lock, creates no lock
    file and changes nothing. *Tests:* `crates/sdk/src/profile/tests/stored_profile.rs`.
  - *Clearing order* (H4r): (1) the lock of another database, before any file operation; (2) the proof of an incomplete
    creation, read only (`KeyFiles::find_incomplete_creation`, at most three port reads): a regular file at the database
    path (a symlink to one counts) is `StorageMissingOrPresent`; a key-file name that holds an entry (absent only on `NotFound`;
    any bytes, malformed or oversized, count, and are never decoded) with no regular file at the staging name
    `<db>.creating` (its journal alone, or a directory there, is none) is `KeyFileWithoutDatabase`; a name that cannot
    be read is `Io`. Each of these removes and writes nothing. An incomplete creation is no database file and either no
    key file or a key file beside its staging database: a creation writes its key file only beside its staging database,
    so a key file without one is the key file of a database the user moved away, its only wrap, and is never cleared.
    (3) The key file (its target sweeps its temporaries); one that cannot go keeps every locator and the staging files.
    (4) The hardware locators and the mark of a question to the chip, each tried, then settle. (5) The staging database and its journal, last, so the proof
    outlives the key file. No source, no store call, no live drop. A staging-file `Io` outranks a T1 listing error
    (`LocatorUnusable`, `AttemptListFull`, `AttemptListMalformed`), which outranks a hardware `Io`. One sdk call
    (`pigeon_key_protection::clean_up::clear_incomplete_creation`) runs it, then the clean-up: at the activation of a linked
    device for every incomplete creation, and at a creation only for a key file beside its staging database
    (`clear_a_leftover_key_file`): before the key file is read by `Profile::open_from` in the modes that may create
    (`OpenOrCreate`, `CreateNew`; never `OpenExisting` or `OpenUnconfirmed`, and before any derivation), and in the
    error arm of a creation. A creation at a path with no key file clears nothing there: its own steps take that path as
    before (the removal of a stale staging database; a stale locator of kind `0x10` is listed by the record or at the
    next unlock), so a creation at a free path runs no clean-up beyond its own. What it leaves there holds no live
    secret and blocks no creation: key-file temporaries of a crash before the link (dead wraps, at most one of
    `KEY_FILE_MAX_LEN` per crash) stay until the next rewrite or removal of the key file, and hardware locator files
    stay until a later locator write of their kind overwrites them or the profile removal removes them. A `StorageMissingOrPresent`
    or `KeyFileWithoutDatabase` refusal runs no clean-up: the open goes on as before (`CreateNew` answers
    `AlreadyExists`, `OpenOrCreate` unlocks), and the activation answers `AlreadyExists`. The three T1 listing errors
    are logged by class and the creation or activation goes on; any other error refuses the creation with nothing
    created and is the activation's `Leftover`. The check before a creation (`Profile::check_new_in`), which
    holds no lock, reads the same proof and removes nothing: a key file beside its staging database answers as a free
    path, and the creation decides again under its lock.
- **Remove anyway.** An entry stays on the
  attempt list until its store proves the item gone, so the in-app removal of a profile whose store can no longer
  answer stays refused. A call the user confirmed lets some entries go, and only these.
  - *The call* `KeyFiles::remove_anyway(lock, source, confirmation)`, each step before the next: (1) the lock of
    another database is `LockOfAnotherDatabase`, with no I/O; (2) a source of another kind than `os-keychain` is
    `KindMismatch`, with nothing read; (3) no list is `Ok` with every count 0 and no store call, and a malformed list
    or one above the cap is `AttemptListMalformed` with nothing asked; (4) the locator `0x10` is read, and no key
    file: an unusable one is `LocatorUnusable` and a read error `Io`, both with nothing asked; the entry equal to its
    payload is never asked and never dropped (wider than the live rule: it also holds a name whose key file went in a
    crash before its listing); (5) every other entry, in list order, is asked `remove` once, with no retry, and the
    call goes past every error. `Deleted` or `AbsentFinal` retires it by the one retire rule, of either origin.
    Otherwise an entry of origin `0x02` is kept, and so is an attempt whose name is of this boot or of a boot that
    cannot be told; an attempt of another boot is dropped only on `AbsentPending` or `Temporary(ServiceUnavailable)`,
    kept and counted apart on `Temporary(AdapterFault)` (no own path: such a profile stays unremovable in-app until
    the user's manual steps), and kept on every other answer (`ServiceInterrupted`, `StoreLocked`, `Busy`,
    `PermissionDenied`, `WrongAdapter`, `AnotherStore`, `Unclassified`, `KeyLost`, any later reason). `available()` is never asked; (6) write A,
    `retire_attempts` of the retired names when there are any: its failure is the error, the list stays byte for
    byte and write B is not made; (7) write B, `FileSystem::remove_attempts_anyway` of the dropped names when there
    are any: its failure is the error, write A stands and those names stay.
  - *What the qualifying answers mean:* no `CreateItem` of another boot can still land. For a name of another boot,
    `AbsentPending` means the answering store lacks the mark of its tag or the witness of the name, so the item, if
    any, is in a store the app cannot reach; `Temporary(ServiceUnavailable)` means no store answers (no bus, no
    Secret Service owner at the first call). `Temporary(ServiceInterrupted)` (a timed-out call or handshake, the
    deadline, a full backlog, a pinned owner that left) does not qualify: a store was reached and may hold the item, so
    the entry is kept as answering and a later confirmed call retries it (section 2.7, Bounds).
  - *Boot of a name:* `pigeon_platform::keystore::boot_of_t1_name` reads the boot tag of the name layout above
    against the boot of this process: `AnotherBoot`, `ThisBoot`, or `Unknown` for a name that is not that one
    encoding, a boot that cannot be read, and every target without a T1 adapter. `Unknown` is never read as
    another boot.
  - *Bound:* at most 8 entries (the list cap), each asked once within the operation bound of 10 s (section 2.7): at most
    80 s of store time plus local file I/O per confirmed call, under the profile lock, and at most 8 entries dropped.
  - *Result:* the `#[must_use]` `RemoveAnywayReport`, counts only (retired, dropped, kept because a store answered,
    kept for an adapter fault, kept as of this boot, kept as of an unknown boot, kept as superseded, kept as named by
    the locator), each entry counted once. A refused write B is `AttemptListMalformed` for a malformed list and `Io`
    otherwise (its own kind; `InvalidInput` for a wrong target, a superseded or an unlisted name, which the read of
    the store under the same lock rules out).
  - *Confirmation:* `RemoveAnywayConfirmation`, zero-sized with a private field, no `Clone`, `Copy`, `Default`,
    `Debug`, `Display` or `Serialize`, one constructor `confirmed_by_the_user` and no test mint, taken by value per
    call. Only `pigeon-sdk` depends on `pigeon-store`; the bans of the constructor and of both store methods outside
    the confirming site of the sdk land with their first caller (the command below).
  - *The fourth writer* `pigeon_platform::key_files::remove_attempts_anyway(target, names)`, in order: (1) the target
    must be the attempt list (`WrongTarget`) and (2) 1 to 8 names of 1 to 4096 bytes, pairwise distinct
    (`Malformed`), both before any I/O; (3) it reads and decodes the file itself under the lock (malformed or above
    the cap: `Malformed`, byte-equal; no file: `NotListed`); (4) a name listed with `0x02` is `Superseded`, judged
    over every name first, and (5) a name not listed is `NotListed`, each with nothing written; (6) the names are
    dropped, the order and origins of the rest kept, through the write it shares with `retire_attempts`, and `Ok`
    comes only after it returned. It is banned outside `pigeon_store` and `pigeon_platform` by the attempt bans block. The
    port method `FileSystem::remove_attempts_anyway` has a default body that drops nothing and answers
    `Io(Unsupported)`; only `PlatformFiles` overrides it, so no double can drop an entry.
  - *Preview:* `KeyFiles::remove_anyway_preview(lock)` runs steps 1, 3 and 4 and counts the entries a call could drop
    (an attempt of another boot that no locator names, by the same rule), with no store call and no write; advisory.
  - *The command:* `pigeon-cli forget-key-store-attempts --profile <path>` is the one caller of the SDK
    entry that mints the confirmation. Standard input must be a terminal, else it refuses before any file is opened;
    no flag, variable or file gives the answer, which is exactly `yes`. The lock is taken for the preview and again
    for the call, never while the question waits; a preview of 0 asks nothing. It reads no password and opens no
    profile. It prints counts only, never a name, and no text says an item was deleted; the kept and manual texts name
    the label `Pigeon Swarm device key` with `service=pigeon-swarm` and the label `Pigeon Swarm key witness` with
    `service=pigeon-swarm-witness`, of one `account` value, and say never to delete the item a `.locator-10` file of a
    kept profile names. Exit 0 after a call that returned its report, kept entries included; 1 for every refusal and
    failure; 2 for wrong arguments.
  - *Invariant:* a `0x01` entry that no locator `0x10` names never protected a durable wrap. Each writer keeps it:
    `record_attempt` writes a fresh `0x01`; `create_t1` writes the name into the locator `0x10` before the key file
    and drops the entry after it; the stray path and a change away list the name with `0x02`, a `0x01` rewritten in
    place; a profile removal drops the live entry, then lists the name with `0x02`; a clearing and the stale steps of
    `record_attempt` and `create_t1` rewrite a listed `0x01` to `0x02` before the locator goes, and the locator stays
    until that write returned; a crash after the key file went is held by step 4 and the next listing. So a
    remove-anyway forgets only names whose items never protected a durable wrap; the residual rows of ADR 0008 §3
    rest on this.
- **Where and how:** next to the database, outside SQLCipher because it is read before
  the database opens. Every write goes through a temporary created with mode **0600** (`O_CREAT | O_EXCL`), written
  and `fsync`ed, then committed by the barrier below (a replace by atomic rename, the key file of a creation by hard
  link), in the per-user data directory; off unix every key-file commit answers `io::ErrorKind::Unsupported` (below); the
  Windows location under the user's profile with an owner-only ACL belongs to milestone MPLAT
  (the row of [ADR 0004 section 13.5](0004-crate-graph.md#135-decision-rows-about-the-crate-graph) on native targets
  other than Linux and macOS lifts Windows in MPLAT). A test pins 0600 at creation (unix). On macOS the owner-only
  check also reads the extended ACL on the same descriptor, which macOS checks before the mode bits: an allow entry
  for any principal makes the file not owner-only, the restriction after an unlock removes every entry, and a key
  file or its temporary is created only in a folder without an allow entry, which it would inherit. An ACL that
  cannot be read is refused like an allow entry, and the text of the refusal says which of the two it is and names the object. No text
  tells the person to remove the ACL: the object can be a shared folder above the chosen one, whose entries protect
  other people. The key file, which must
  never replace one that is there, is created through a hard link of its synced temporary, and the directory is synced once more
  **before** the link: every entry made before it, the staging database of the creation
  among them, is on the disk before the key-file name can exist, so a power loss never keeps a key file whose staging
  database was lost. A failed sync there links nothing and removes the temporary.
- **Durability barrier and the store's openers**: on unix every write (`write_atomically`, `create_new_atomically`) and removal (`remove`) of `pigeon_platform::key_files`, and the move of the staging database into place, is a commit of the one barrier of `pigeon_fsio::barrier` ([ADR 0004 section 13.3](0004-crate-graph.md#133-crate-graph-the-values-and-rules), "The file and clock leaf crate"), in a fixed order: a replace syncs the complete temporary, renames it over the file and syncs the directory; an exclusive create syncs the temporary, syncs the directory, hard-links the temporary to the file (a file that is there is never replaced), removes the temporary and syncs the directory again (a failed sync before the link links nothing and removes the temporary); the move of the staging database syncs it, renames it and syncs the directory; a removal removes the file and syncs the directory (a file already gone syncs nothing). The first failure stops a commit and is its result, and no commit reports success before its directory sync returned. The profile database is opened only by the `SQLCipher` backend of `pigeon-store`, the crate `pigeon-sqlcipher`: its file opener `LimitedConnection::open_read_write` (read-write, never with create) and its in-memory opener `LimitedConnection::open_in_memory`, in its private module `limited`, each set `SQLITE_LIMIT_ATTACHED` to 0 before any SQL text, so no SQL attaches or vacuums into a file; `pigeon-store` has no `SQLite` driver ([ADR 0004 section 14](0004-crate-graph.md#14-the-record-backend-the-verdict-edge-and-the-adapter-crate-adr-0028) item 1). The file bans of [ADR 0004 section 13.3](0004-crate-graph.md#133-crate-graph-the-values-and-rules) ("The clippy ban list", item 5) close the other routes. Off unix every write and removal of `key_files` answers `io::ErrorKind::Unsupported`; the move of the staging database has its own Windows path (the promotion bullet below), and every other target answers `io::ErrorKind::Unsupported` for it. No profile reaches either today: the profile lock refuses every native target but Linux and macOS (both unix) until its lift is built, Windows in milestone MPLAT ([ADR 0004 section 13.5](0004-crate-graph.md#135-decision-rows-about-the-crate-graph), the row on native targets other than Linux and macOS).
- **One file per kind:** the file name is `<database>.locator-<kind as two hex digits>` (for example
  `<database>.locator-02`), so the locators of two kinds can exist side by side.
- **The locator of a hybrid kind** has one encoding, the codec `HybridLocator` of
  `crates/platform/src/keystore/hybrid.rs`, which `crypto` and the adapter share:

  ```text
  ciphertext, ML-KEM-1024               1568 bytes
  length of the P-256 key file          u16 big-endian, 1 to 1024
  P-256 key file
  length of the ML-KEM-1024 key file    u16 big-endian, 1 to 5120
  ML-KEM-1024 key file
  check                                 32 bytes, and no byte after it

  check = SHA-256("pigeon.factor-macos-se-hybrid-locator.v1" ‖ 0x00 ‖ every byte before the check)
  ```

  Any other payload is refused before the chip is asked, as key loss (`KeyRejected`). **The check** is there because a damaged
  file can end the whole app: inside CryptoKit a `try!` ends the program at some P-256 key files, and no caller can catch
  that (on a Mac with macOS 27.3.1, two of eight files with one changed bit did it). With the check a damaged file never reaches the
  chip. The check has no key, so it proves no origin and is no authentication: a program that can write the file can write a
  right check too. `crates/crypto-primitives/src/factor/hybrid.rs` computes it (`locator_check`) and the codec takes it as a
  function, so a `HybridLocator` exists only after the check passed. A removal needs the form alone. It asks no chip, and a
  damaged key is as gone as a sound one.

  **The order inside the chip call** is the second line: the ML-KEM key is loaded and used before the P-256 file is loaded,
  because the chip refused every changed ML-KEM file with an error. On another Mac, after a chip reset or with a new logic
  board the chip is expected to refuse the ML-KEM key, which is used first, and the person restores from the seed. This was
  not measured on a second Mac. If the program ends instead, the mark keeps it from ending twice in a row.

  **The mark** is an empty file, `<db>.chip-asked` (`SiblingFile::ChipAsked`), written and removed only under the profile
  lock. One function of `pigeon-key-protection` (`security_chip::ask_with_a_stored_key`) wraps every question that names a
  stored key: the unlock, the password change and the confirmation by password. (1) A mark that is there is removed, and the
  answer is `Temporary(ServiceInterrupted)` without a question to the chip. A mark that cannot be removed does not
  stop the question, or the profile would be locked for ever. (2) The mark is written; a failure to write it stops nothing.
  (3) The chip is asked, and the mark goes after any answer, good or bad; a failure to remove it changes no answer. A
  mark is never key loss, because a power cut leaves the same one: the screen offers "Try again" and "Restore from seed". The
  making of a new key asks with no stored key file, so it writes no mark. The removal of a profile removes the mark after
  the key file.

  The ciphertext is the one input of a
  factor that a locator holds, and section 2.8 rule 3 says why that does no harm. The peer point and the public keys are not in it. A
  key file is opaque, so only its length is judged; every string of 1568 bytes is one ciphertext. The ML-KEM public
  key is checked at creation and not stored. A chip that returns an empty key file, or one above its limit, ends the
  creation with `AdapterFault` and nothing written. Apple gives no size for an ML-KEM key file; one Mac with macOS 27.3.1 gave 1833 bytes, and 284 for the P-256 file. The limit of 5120 bytes holds a whole ML-KEM-1024 private key
  (3168) and public key (1568) with the overhead of the P-256 key file, which has 284 bytes (K2).
- **Reading it:** the reader opens **the locator whose kind equals the header's kind** and ignores the others. It
  refuses a file larger than the cap of the kind before parsing: **8192 bytes** for the hybrid kind `0x05` (its largest
  payload is 7748 bytes) and **4096 bytes** for every other (the TPM public and private blobs
  of `linux-tpm` are well under 2 KiB). It refuses a kind byte inside
  the file that differs from the name. No locator for the header's kind, a mismatch, an oversized or truncated
  file or an unknown format version is key loss of ADR 0008 §2.3 rule 1 (the factor cannot be produced), and like every
  failure it deletes nothing. A wider mode found at read is not refused (the file is not secret): it is reported
  once, and tightened back to 0600 only after a successful unlock.
- **Changing the kind** (an explicit re-wrap, section 2.9 rule 3), in this order: (1) create the new key and write the
  new kind's locator (atomic, durable); (2) write the new wrap whose header names the new kind (the atomic replace
  of ADR 0002 section 2.5.1, durable); (3) only then remove the old kind's locator, and the old T1 item or hardware key
  (ADR 0008 §2.3 rule 7 (c)). Away from T1, step 3 is: (3a) list the old T1 name with origin `0x02` (the Superseded names writer, the header now of the new kind), (3b) remove the locator `0x10`, (3c) run the clean-up with the
  `os-keychain` source `change_kind` is given (required, asked only when the old kind is `0x10`). Every refusal comes
  before step 1 with nothing written: a source of another kind (`KindMismatch`), a malformed list, a full list that
  does not hold the old name, an old locator with no name. After step 2 the kind change never answers an error: it
  answers `Complete` when nothing of the old kind is left (the old name no longer listed), and `OldFactorKept` when a
  locator or a listed name is left for the next unlock or clean-up. An old T1 name whose removal is not
  `Deleted` or `AbsentFinal` stays on the attempt list for the next clean-up (residual R4 of ADR 0008 §3 after a provider
  swap). A move onto T1 goes only through `change_kind_to_t1` from a `RecordedAttempt` (the bare form
  refuses a locator `0x10`). The wrap it is given must be the T1 wrap of the profile's **existing** root key, so the
  stored database key still opens, not the T1 set-up of a new profile, which makes a new
  root key. That wrap comes only from `pigeon_crypto::local_protection::factor_modes::os_keychain::rewrap_onto_os_keychain`: it refuses a password not built for a new wrap, an adapter of another kind, an attempt with no
  name and a current wrap that is not password only (T2) before any derivation; it opens the current wrap with the
  password (the proving open of a password change, ADR 0002 section 2.7.1: no raise, no upgrade gate), so a typo never becomes
  the password of the T1 wrap; it checks that the root key opens the given wrapped database key; only then does it draw
  the T1 value (ADR 0013 row 20, with the process context), store it under the name of the attempt, read it back twice
  and write the new wrap with the `m` of the current header and its authenticated `pinned` flag (ADR 0002 section 2.5.1: every
  re-wrap carries `pinned` unchanged), removing the stored item on any failure after `create`, as the set-up does. It
  returns the token `ExistingRootKeyT1Wrap` (private fields, no constructor, test mint, `Clone` or `Debug`): the new
  wrap, the current wrap it opened, the wrapped database key it checked and the attempt. `change_kind_to_t1` takes only
  that token, and compares the stored wrapped root key and the stored wrapped database key, byte for byte, with the two
  the token was checked against: any difference (the token of another profile, a key file rewritten after the re-wrap,
  for example by a password change) is `StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile)`, before the stray listing and before any
  write. Before step 1 it checks the lock, the locator cap of the name, an old kind that is not
  `0x10`, that binding, a wrap of kind `0x10` and that the name is still listed, then lists a stale locator `0x10` (of a crash, under
  the old header) with origin `0x02`, and writes nothing if it cannot; after step 2 the old T0 locator is removed and the
  entry of the attempt dropped, neither failure an error. A crash at any point leaves a header whose kind has its
  locator: before step 2 the old wrap and the old locator still open; after it, the new ones do. A locator of another
  kind left by a crash is removed only after a successful unlock under the header's kind, as the completion of that
  explicit action; a locator `0x10` is listed first (Superseded names bullet above). A crash test covers each step.
- **A new hardware key** is made only by two functions of `pigeon_crypto::local_protection::factor_modes::hardware_key`:
  `create_with_new_hardware_key` for a new root key, and `rewrap_onto_new_hardware_key` for the existing root key of a
  password-only profile, which the link of a new device needs. Both refuse a password not built for a new wrap and a source of a kind that is not
  hybrid before a key is made. The second also opens the current wrap with the password, and the wrapped database key with its root key, before
  a key is made, so a typo never becomes the password of the new wrap. Then the order is fixed: the chip makes the key,
  `crypto` encapsulates, the chip is asked twice (section 2.8 rule 2), the wrap is sealed. The caller gets the locator only
  together with the wrap: on any error there is nothing to store. The existing root key does not cross the second function; its token
  `ExistingRootKeyHardwareWrap` (private fields, no constructor, `Clone` or `Debug`) names the wrap it opened and the database key it checked.
  The set-up in `pigeon-key-protection` then builds the staging database, writes the locator and creates the key file last.
  No attempt is listed: the key exists only as its locator, so a crash before the key file leaves nothing in the chip. A
  refusal before the first write falls to T2 only under the explicit password-only choice (section 2.3 rule 3), and an old
  copy of the locator and the key file still opens on the same Mac with the password of its time.
- **Lifetime:** nothing deletes, truncates or rewrites a locator file, a T1 item or a hardware key automatically
  (ADR 0008 §2.3 rule 1), except: (i) the steps of an explicit re-wrap (Changing the kind, above) and their completion after a
  crash; (ii) after a successful unlock under the kind of the header: the removal of the locators of other kinds (a
  locator `0x10` listed first) and the tightening of a wider mode to 0600; (iii) the clean-up of listed T1 names, at
  the points of The profile flow (after a successful unlock, before each T1 record, after each clearing of
  an incomplete creation); (iv) inside a creation or an activation: the undo of the item the same set-up stored
  (section 2.8 rule 2) and the clearing of an incomplete creation, only at a path with no database file and either no key
  file or a key file beside the staging database `<db>.creating` of its creation (*Clearing order*); the key file of a
  database the user moved away, with no staging database beside it, is never cleared; (v) a profile removal the user asked for (ADR 0008 §2.3
  rule 7 (d)); (vi) a remove-anyway the user confirmed: the clean-up of (iii) for every listed name the locator `0x10`
  does not name, then it forgets the qualifying `0x01` attempt names; it deletes no locator, key file or hardware key
  (Remove anyway, above); (vii) the wipe of a linking on the new device: the clearing of the incomplete creation its
  activation left at its path (ADR 0025 R19), by the same *Clearing order*, under the profile lock of the path. None of them
  runs because an unlock failed.
- **The sidecar lock of a profile (`crates/platform/src/profile_lock.rs`).** The reason for a single open is rule A1 of ADR 0025 section 2.8.4. A crash leaves the sidecar file behind, which is harmless because a file without a holder is not locked. The sidecar is never deleted (deleting it would let two openers lock two different files of the same name) and holds no data. Platforms without file locks (the browser) report `LockError::Io`; the web profile has its own storage port. A native target the rule of `crate::target_gate` does not admit (every one but Linux and macOS) gets `LockError::TargetRefused` before the path is looked at, before the sidecar is created and before any lock is tried: no profile is opened or created there. The sidecar itself is made owner-only on unix, and its restriction answers `Unsupported` elsewhere, which the lock propagates. The lock also answers which database it is the lock of (`ProfileLock::is_lock_of`): the store's key-file rewrites take the lock as `&mut ProfileLock` and refuse the lock of another database, so holding some lock is not enough to change the key files of a profile the caller did not open. The lock is also the only source of a key-file target: `pigeon_platform::key_files::KeyFileTarget` is minted from `&mut ProfileLock` and names a file beside the canonical database the lock was taken for, so every mutation of a key file, a locator or the database file itself needs the lock of that very database.
- **The key files (`crates/platform/src/key_files.rs`).** Steps 2 to 4 of the write rules above, the link of an exclusive create and every removal of a key file are the commits of the one barrier, module `barrier` of the leaf crate `pigeon-fsio` (unix): no other code renames, links or syncs a directory, and a barrier failure is always the result. Off unix nothing here can prove or make a file owner-only, nor sync a directory, yet: every owner-only check, owner-only restriction, exclusive create and barrier commit answers `io::ErrorKind::Unsupported`, never `true` and never success (module `off_unix` of each crate), so a key file is never taken as protected where nothing protects it. The profile lock refuses those targets before any of this runs (module `crate::target_gate`). Nothing here interprets the bytes of a key file or a locator (the formats of `pigeon-crypto` and `pigeon-store`); the attempt list is the one exception (module `attempt_list`, this section). The `key_files` module reads with a size cap, writes atomically, removes, and reports or tightens the mode. **Every mutation is bound to the profile lock.** `write_atomically`, `create_new_atomically` and `remove` take a `KeyFileTarget`, minted only from a `&mut` `ProfileLock` (module `target`), and no path: overwriting a live key file with garbage or removing it under another open of the profile is key loss, so no code may do either without holding the lock of that very database. The reads, the mode report and `restrict_to_owner` change no content and keep a path. The forms that take a path are private to `key_files`. A rewrite and a removal also clear the temporaries of their file (module `temporaries`). The rename of the staging database onto the database path takes a `StagingPromotion`, minted from the lock too, and goes through the same barrier (module `promotion`).
- **The lock-bound target (`crates/platform/src/key_files/target.rs`).** Replacing, creating or removing `<db>.rootkey`, a `<db>.locator-<kk>` or the database file itself destroys or strands the keys of a profile when it happens under another process that has the profile open. So the mutators take no path. The suffix is closed because an open one escapes the lock: with the lock of `<dir>/profile`, a suffix `x.rootkey` would name `<dir>/profilex.rootkey`, the live key file of another profile whose lock is held elsewhere. The nine forms of `SiblingFile` and the database name rule of `profile_lock::reserved_names` together keep every name a target can take apart from every file of every other profile (collision table; pinned by the closure test of `reserved_names`). The target is neither `Clone` nor `Copy` nor `Default`, its fields are private, and it holds the exclusive borrow of the lock, so the lock cannot be dropped while a target of it lives, and a rewrite mints its targets one after the other. A test double tells targets apart by `KeyFileTarget::role`. The attempt list `<db>.t1-attempts` (this section) is written only by the four writers of module `attempt_list`: a target of it is refused by `KeyFileTarget::into_path`, the one place a target becomes a path for the raw mutators, and reaches its writers through `KeyFileTarget::into_attempt_list` alone.
- **The database file name rule (`crates/platform/src/profile_lock/reserved_names.rs`).** Every file of a profile is named after its database `<db>`: the lock sidecar `<db>.lock`, the files of `key_files::SiblingFile` (the key file, the locators, the `SQLite` sidecars, the staging database and its journal, the attempt list, the mark of a question to the security chip), and the temporary files of an atomic write, `<file>.tmp` and `<file>.tmp-<n>`. A database whose own name were one of these, say `<other>.rootkey`, would get the lock `<other>.rootkey.lock`, which is not the lock of `<other>`; with it, the removal of that "profile" would remove the live key file of `<other>` while another process holds the lock of `<other>`. Two names a file system treats as one are the same hazard: a database `profile.db.loc<U+212A>` is `profile.db.lock` on a volume that folds the Kelvin sign to `k` (APFS), `profile.db:x` is a stream of `profile.db` on NTFS, `PROFIL~1` can be the 8.3 alias of a long name, and `NUL` or `COM1.db` is a device on Windows. ASCII case is the only fold every target file system shares, so the name is held to an ASCII allowlist and every other comparison ignores ASCII case only. The directory of the profile is not affected. With the closed set of `SiblingFile`, this keeps every name a key-file target or a temporary file can take apart from every file of every other profile in the directory, which the closure test of `reserved_names` checks over every pair of name kinds. The desktop client also keeps `client.lock` in the profile folder: the lock that it holds to the end of its process, so that a second start on the folder is refused before any backend. It is made as the sidecar of the name `client`, is empty and is never deleted, and it does not replace `<db>.lock`, which every program that opens the profile takes. A database named `client` in that folder would share this lock, so it and a running client refuse each other.
- **The temporaries (`crates/platform/src/key_files/temporaries.rs`).** A crash, or a failed unlink after the hard link of a creation, leaves such a file behind, and it holds a sealed wrap. The sweep runs before a removal, and a failure keeps the file. The invariant is that a file that is gone has no temporary left. The other order is a dead end: a crash after the key file went leaves a profile that cannot open, its deletion is out of reach and the wrap stays for good. This one leaves the key file, and the removal can be repeated. It runs before a rewrite, and a failure leaves the file unchanged. A third caller, `data_dir::prepare_held`, runs under the same lock at the start of a program on the profile folder and removes less: only a numbered temporary that is the key file itself, the same inode of the same device, because the judgement of the folder refuses every file with two names and would stop the start before any rewrite or removal. The temporary of a creation can be a second link of the first key file. A password change or a KDF raise renames a new inode over the key file, the link keeps the wrap under the old password or weaker parameters, and the root key does not change (ADR 0002 section 2.1.1, ADR 0002 section 2.7: a password change only re-wraps the root key). **The binding rule.** The listing is compared ignoring ASCII case, because a profile whose database is absent keeps the file name as it was spelled: on a volume that folds case, `WORK.db` finds `Work.db.rootkey.tmp-3`, and an exact match would leave a sealed wrap and report success. Removing the listed name would, on a volume that does not fold, remove the temporary of another profile, `Work.db`. The rebuilt name goes on the first volume and is not found on the second, where the file of the other profile stays.
- **The promotion of the staging database (`crates/platform/src/key_files/promotion.rs`).** A `StagingPromotion` is not a `KeyFileTarget` role: a target names one file, this one names two, so passing a key-file target where a promotion is expected does not compile. Like a target it has private fields, no getter, `AsRef<Path>`, `Deref`, `Display` or `Clone`, a `Debug` that shows no path, and it holds the exclusive borrow of the lock, so the lock outlives it and no second target of that lock exists at once. In the barrier the staging name is looked at as a regular file only and a link is not followed: a directory or a link moved onto the database path would be no database. Without the last step, the directory sync, a power loss after an activation returned could leave the key file and the staging file and no database: the profile would be on disk under the password, but nothing would open it. **Windows.** A directory cannot be opened for a sync there, so the barrier is `pigeon_win32::rename::durable_rename` with `DestinationPolicy::CreateOnly`: a flush of the staging file, `MoveFileExW` with write-through, a flush of the moved file (ADR 0004 section 11 item 4), and a database that is there is never replaced. Never the directory sync of the other platforms, which cannot open a directory there. Elsewhere (no file locks, so no lock and no promotion) the call is `io::ErrorKind::Unsupported`.

The reasons:

- The locator file is next to the database, outside SQLCipher because it is read before the database opens. It never
  holds a peer point, a raw output, a factor or a wrap key, and it holds one input: the ciphertext of a hybrid kind
  (section 2.8 rule 3).
- The name of a new T1 item is written to a durable, per-profile attempt list before the item is created, so an item
  whose creation answered late is found and removed later.
- `pigeon-platform` owns the format of the attempt list, because the `RecordedAttempt` is minted right after the
  durable write of exactly these bytes.
- Nothing deletes, truncates or rewrites a locator file, a T1 item or a hardware key automatically (2.3 rule 1),
  except the listed steps of an explicit action and their completion (section 2.10, "Lifetime"). None of them runs
  because an unlock failed.

#### 2.10.1 Module notes: the key files of `crates/store`

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/store/src/key_files.rs`.**

The key files next to the database (section 2.10).

```text
<db>.rootkey           version 1 ‖ wrapped root key (80 or 94) ‖ wrapped database key (61)
<db>.locator-<kk>      version 1 ‖ kind byte ‖ the kind's locator; at most 8192 bytes for
                       kind 0x05 and 4096 for every other (`locator_max_len`)
                       (<kk> = the kind id in two lower-case hex digits, e.g. `locator-02`)
<db>.t1-attempts       the T1 attempt list (format of `pigeon_platform::key_files`,
                       rules in module `attempts`)
<db>.chip-asked        empty: a question to the security chip has no answer yet
                       (module `chip_mark`)
```

They are outside `SQLCipher` because they are read before it opens; none holds
a secret (the root key and the database key are sealed, a locator only finds a
hardware key). They are written through `pigeon_platform::key_files`:
owner-only (0600), `fsync`, atomic rename, directory `fsync`.

**Module notes: `crates/store/src/key_files/rewrite.rs`.**

Each of the three takes `&mut ProfileLock` of its database and refuses the
lock of another database before any read, write or remove. A lock argument,
not a rule on who may call, because:

- no lock, however the method is named or called (path, `use` rename, UFCS,
  `Self::`, a function value, a macro), is a missing argument and does not
  compile; the lock of another profile is refused at run time with
  `KeyFileError::LockOfAnotherDatabase` and no file operation;
- the exclusive borrow outlives the call, so the lock cannot be dropped while
  a rewrite runs, and one lock cannot serve two rewrites at once in this
  process; no other handle or process can hold a second lock (`flock`), so a
  kind change, a re-wrap and a locator removal never interleave. Otherwise a
  re-wrap that read kind K, a kind change from K, then the re-wrap's write
  would leave a key file of kind K whose locator the kind change removed;
- a lock cannot be forged (`ProfileLock::acquire` is its only constructor), and
  every write and removal goes to a `KeyFileTarget` minted from it, which names
  the files of the lock's database; the platform mutators take nothing else.

#### 2.10.2 Module notes: the factor of `crates/crypto` and `crates/crypto-primitives`, the key files and the keystore of `crates/platform`

Each note holds the longer explanation of the named file; its module doc points here. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/crypto/src/factor.rs` and `crates/crypto-primitives/src/factor.rs`.**

The keystore factor (ADR 0008 sections 2.7 and 2.8): `crypto` computes the
hardware input of the kind (`factor.rs`, `factor_construction.rs`) and hands
it to the primitive layer, which asks the adapter of `pigeon-platform` for the
raw output, checks it and turns it into the 32-byte `Factor` with HKDF. The
kinds table of the primitive layer holds the label, the raw length and the
shape of the input of each kind, and an input of another shape than the
kind's is refused before the adapter is asked (section 2.7 rule 4).

```text
input  = the kind's constant, recomputed at every use (section 2.8 rule 3):
         ECDH and hybrid kinds: hash_to_curve(msg = empty, DST = pigeon.factor.<kind>.peer.v1)
         linux-tpm: "pigeon.factor.linux-tpm.input.v1"
         windows-tpm-rsa: SHA-256("pigeon.factor.windows-tpm-rsa.input.v1")
         os-keychain: nothing (the stored value)
raw    = the adapter's output: exactly the kind's length, not all zero (rule 2)
factor = HKDF-SHA256(salt = none, IKM = raw, info = pigeon.factor.<kind>.v1, L = 32)
         a hybrid kind: info = pigeon.factor.<kind>.v1 ‖ 00 ‖ the ciphertext of its locator
```

A hybrid kind has its own module, `crates/crypto-primitives/src/factor/hybrid.rs`: it reads the locator whole before the
adapter is asked, takes one count per half and checks each half alone (section 2.8 rule 2). At creation it also takes the
encapsulated secret and compares it with the ML-KEM half.

Rules carried from ADR 0008:
- the peer point, the HMAC message and the RSA digest are computed in
  `crates/crypto` at every call, never stored, read from disk or taken from
  `platform` (section 2.8 rule 3): the primitive layer only receives the typed
  input and takes no byte string of a raw output;
- a raw output of another length, or all zero bytes, is refused before HKDF
  as a temporary failure with the reason `AdapterFault` (section 2.8 rule
  2); the zero test is an OR over the bytes that does not branch on them;
- an adapter of another kind than the one asked for is a temporary failure
  (`WrongAdapter`), and no other kind is tried (section 2.7 rule 4);
- at creation the adapter is asked twice and the two factors must be equal
  in constant time, so a non-deterministic adapter cannot write a wrap that
  never opens again (section 2.8 rule 2);
- `Factor` is a locked `Secret` block of the primitive layer without `Debug`,
  `Display`, `Clone`, `Serialize` or a public byte getter (section 2.7 rule
  5); only `unlock` of that crate reads it, through the `CombineUse` that
  `kdf/combine.rs` of `crates/crypto` makes. `crates/crypto/src/factor.rs`
  has no product child module, and its content is held by its reviewed digest
  in `tests/capability_files.txt`; the surface of the primitive layer is held
  by `crates/crypto-primitives/public_items.txt`.

**Module notes: `crates/crypto/src/local_protection/factor_modes.rs`.**

The two factor modes of the root-key wrap (ADR 0002 section 2.6, ADR 0008
section 2.9): `pigeon.unlock.v1` (password and factor, tiers T0 and T1) and
`pigeon.unlock.nopw.v1` (factor only, desktop T0 with user presence).

The caller passes the keystore adapter and the locator of its key
(`FactorAccess`), never a factor or a presence claim: the kind, the
presence report and the factor all come from that one object. Order of
every operation:

1. the adapter's kind must be the wrap's kind (ADR 0008 section 2.7 rule
   4), else a temporary failure, and no other kind is tried;
2. the adapter reports presence for the key (`FactorSource::presence`);
3. `check_mode` decides the (mode, kind) pair with that report, this
   build's platform capability and the caller's rule (section 2.9 rule 1);
4. the inputs must fit the mode (a password exactly when the mode takes
   one);
5. only then is the adapter asked for its raw output and the factor made
   (twice at creation, section 2.8 rule 2), before any Argon2, HKDF or
   AEAD of the wrap.

The engine checks the pair again before it derives, and `write` checks it
once more before it seals (defence in depth).

Tier T1 (`os-keychain`), whose factor input `crypto` draws itself, is set
up through `os_keychain`, over the same gate: for a new root key, or as
the re-wrap of the existing root key of a password-only profile, whose
token `pigeon-store` writes onto T1.

**Module notes: `crates/crypto/src/local_protection/factor_modes/os_keychain.rs`.**

Tier T1, kind `os-keychain` (ADR 0008 section 2.3 rules 3 and 7, section
2.8 row `0x10`; ADR 0013 row 20): the set-up of a
new root key (`create_with_os_keychain`) and the re-wrap of an existing
one onto T1 (`rewrap_onto_os_keychain`).

T1 is the one kind whose factor input is made by `crypto`: a 32-byte value
that the platform store adapter only stores and loads (ADR 0008 section
2.7 rule 3).

Before either call, the caller asks the adapter for the name of the new
item (`FactorSource::prepare_locator`) and writes it to the durable
attempt list of the profile (`pigeon-store` `KeyFiles::record_attempt`),
which mints the `RecordedAttempt` the call takes by value. The attempt holds the profile lock
the list was written under. So every item the store may hold, also one
whose `CreateItem` answered past the bound and landed later, is named by a
record a later clean-up removes. Neither call makes a name or removes a
record: on success the attempt comes back with the wrap, and the caller
writes the locator and the key file from it (`KeyFiles::create_t1`, or
`KeyFiles::change_kind_to_t1` with the `ExistingRootKeyT1Wrap`), which
retires the record; on an error the attempt is dropped and the record
stays for the next clean-up (`pigeon_platform::keystore::retires_the_record`).

The order of `create_with_os_keychain` is fixed:

1. the checks that need nothing made: a password built for a new wrap, an
   adapter of kind `os-keychain` (section 2.7 rule 4) and an attempt that
   names an item. T1 always has a password (section 2.3 rule 2), so the
   password is not optional here;
2. the root key, hedged with the seed (ADR 0013 row 3);
3. then the shared steps below, with the Argon2id floor of ADR 0002 section 2.1.2 and `pinned` clear.

The order of `rewrap_onto_os_keychain` (steps s1 to s11) is in the module
`rewrap`: the checks of step 1 and a
password-only current wrap, the proving open with the password, the check
that the root key opens the given database key, then the shared steps below
with the `m` and `pinned` of the current wrap, and the token.

The shared steps, after the root key (one copy for both entry points):

1. the T1 value, hedged with the `HK` of that root key and the process
   context of its domain (ADR 0013 row 20), in
   the sealed `T1Value`; a clock that cannot be read draws nothing;
2. an all-zero value is refused (ADR 0008 section 2.8 rule 2) before the
   adapter is called;
3. `FactorSource::create` takes the attempt by value and stores the
   value under exactly its name; the value is dropped (and zeroized) right
   after. The attempt comes back only when the item was stored. A `create`
   error removes nothing: an item whose `CreateItem` answered past the
   bound can still land later, and only the record
   finds it;
4. the factor is read back twice through the gate of `factor_modes`
   (kind, presence report from the adapter, mode, then the factor; the two
   must be equal, section 2.8 rule 2) and must equal the factor of the
   value drawn in step 1 (a store that loses or replaces the value is an
   adapter fault, not a wrap that never opens again);
5. the root key is wrapped under the password and that factor;
6. on any failure of steps 4 or 5, the item stored in step 3 is removed
   again (`FactorSource::remove`), so a failed call leaves no T1 item
   (section 2.8 rule 2); a removal that fails, or does not retire the
   record, leaves the item to the next clean-up of the recorded name.

Nothing is returned to store (no wrap, no attempt) on any error. Every
check before the shared step 3 fails before the adapter is asked to store
anything.

**Module notes: `crates/crypto/src/local_protection/factor_modes/existing_root_key.rs`.**

The existing root key of a password-only profile, opened to be wrapped under a factor. The re-wrap onto T1
(`os_keychain/rewrap.rs`, steps s1 to s3) and the re-wrap onto a new hardware key (`hardware_key.rs`) share it: the
current wrap must be password only and of kind `none`, the password must open it, and the wrapped database key must open
under its root key.

**Module notes: `crates/crypto/src/local_protection/factor_modes/os_keychain/rewrap.rs`.**

The T1 re-wrap of an existing root key: what a move of a password-only
profile onto T1, and the link of a new device whose draft holds a T2 wrap,
need. The
T1 set-up of a new profile makes a new root key and cannot serve them: the
stored database key opens only under the existing one.

The order is fixed (steps s1 to s11):

- s1, nothing made, no derivation, no adapter call but `kind`: a password
  built for a new wrap, an adapter of kind `os-keychain`, an attempt that
  names an item (the checks of the set-up), then a current wrap of mode
  password only and kind `none`. A T0, T1 or no-password current wrap is
  refused here, before Argon2;
- s2, the proving open of the current wrap with the password, the open of a
  password change (ADR 0002 section 2.7, always `RamPolicy::Checked`):
  never the raise path of an unlock and never the upgrade gate. A wrong
  password stops here, and the store is asked nothing;
- s3, the given wrapped database key must open under that root key; the
  opened key is dropped at once. A database key of another profile stops
  here, before the store is asked;
- s4 to s10, the shared steps of the parent module: one context of row 20
  per value (ADR 0013), the value, `create`, the
  two read-backs, the new wrap (mode password and factor, kind `0x10`, the
  `m` of the current header and its authenticated `pinned`; fresh hedged
  salt and nonce), and the removal of the stored item on
  any failure after `create`;
- s11, the token: the new wrap, the two wraps checked, the attempt.

**Module notes: `crates/platform/src/capability.rs`.**

What this build of the platform can offer to the key protection of
`pigeon-crypto`, read from the compilation target and never from a caller
(ADR 0008 section 2.9 rule 1, section 2.5 D3).

- `NoPasswordCapability` says whether the no-password unlock mode exists
  on this platform at all. Mobile has no no-password mode in v1 (platform
  capability, as on the web); on the desktop it exists only for a key whose
  adapter reports "presence enforced".
- `Presence` is what a factor adapter reports about the key it uses: it
  says "presence enforced" only when the access policy of the hardware key
  (Secure Enclave access control, a Windows Hello key, a TPM policy) makes
  the chip require user presence at every use, never a prompt inside the app.

- `PasswordRule` is the `password_optional` capability of ADR 0002
  section 2.6, narrowed by ADR 0008 section 2.5 D3: the password is optional
  only on a desktop with hardware that enforces user presence
  (`PresenceHardware`: macOS and Windows), never on Linux, mobile or the
  web.

The target `cfg` lives here because this crate is the only one with platform
`cfg` (ADR 0004); the crypto crate reads `NoPasswordCapability::CURRENT`
and re-exports `PasswordRule` as `pigeon_crypto::local_protection::PasswordRule`.

**Module notes: `crates/platform/src/key_files/attempt_list.rs`.**

The durable list of T1 set-up attempts, `<db>.t1-attempts` (ADR 0008 section
2.10, ADR 0002 section 2.1.1).

A T1 item is created only under a name already on this list, so an item whose
`CreateItem` answered past the bound and landed later is still named by a
record a later clean-up removes. This module owns
the one format of the list and its only four writers:

- `record_attempt` appends the name of a `PreparedLocator` and, only after
  the atomic write returned (temporary file synced, renamed, directory synced),
  mints the `RecordedAttempt` that owns the name and the borrow of the profile
  lock the list was written under. It is the one place the
  struct literal of an attempt exists, so no adapter and no other crate can make
  one;
- `retire_attempts` drops exactly the names it is given and removes the file,
  with its temporaries, when the last entry goes;
- `record_superseded_name` lists the name of a T1 locator that is about to go with origin
  `0x02`, or rewrites its `0x01` entry to `0x02` in place (child module `superseded`);
- `remove_attempts_anyway` drops `0x01` names for a confirmed remove-anyway and refuses
  any `0x02` or unlisted name (child module `remove_anyway`).

All four read and decode the file themselves under the lock and take no list from
the caller, so a stale or empty list in memory can never overwrite a pending
entry. The raw mutators of this crate refuse a target of the list
(`KeyFileTarget::into_path`).

**Why the format is here.** Every other format of a profile belongs to
`pigeon-store` or `pigeon-crypto`; this one is the exception, because the mint
must follow the durable write of exactly these bytes.

**Layout v1** (not hashed, not signed; one encoding, every other form refused):

```text
version 0x01 ‖ count u8 in 1..=8 ‖ count × (origin u8 ‖ length u16 BE in 1..=4096 ‖ name)
```

`origin` is `0x01` for an attempt (`record_attempt`) or `0x02` for a
superseded live name (`record_superseded_name`: the stray T1
locator found after an unlock under another kind, and the old T1 locator of a
kind change away from T1 or of a stale stray before a move onto T1). Count 0 is refused:
an empty list is no file. Two entries with equal names, an unknown origin, a
truncated entry and a byte after the last entry are refused too. Entries keep
their append order, oldest first. The whole file is read with a cap of
`ATTEMPT_LIST_MAX_LEN` bytes before it is parsed, and the count is checked
before any entry is read. A malformed file is never rewritten: every writer
fails and leaves it byte for byte.

**Module notes: `crates/platform/src/key_files/attempt_list/remove_anyway.rs`.**

The fourth writer of the attempt list: it drops attempt names whose items the
credential store cannot be asked to remove, for the remove-anyway of a profile
(ADR 0008 section 2.10; section 2.10, the attempt list).

An entry stays on the list until the store proves its item gone. When the store
cannot prove it, a remove-anyway confirmed by the user may still let some
attempts go, and the caller decides which `0x01` names qualify: this writer
takes no decision about boot or store. It holds what the caller cannot hold
alone: it judges the list on the disk, under the lock, so a superseded name is
never dropped (a `0x02` name may have protected a durable wrap) and a stale view
of the caller drops nothing.

The rules, in order, each before the next:

1. the target must be the attempt list, else `RemoveAnywayError::WrongTarget`
   before any I/O;
2. 1 to `MAX_ATTEMPTS` names, each of 1 to 4096 bytes and no two equal, else
   `RemoveAnywayError::Malformed` before any I/O;
3. the file is read and decoded here, under the lock the target carries; a
   malformed file or one above the cap is `RemoveAnywayError::Malformed` and
   stays byte for byte, and no file is `RemoveAnywayError::NotListed`;
4. a name the list holds with origin `0x02` refuses the whole call with
   `RemoveAnywayError::Superseded`, judged over every name before rule 5;
   nothing is written;
5. a name the list does not hold refuses the whole call with
   `RemoveAnywayError::NotListed`; nothing is written;
6. the named entries are dropped, the order and the origins of the rest kept,
   through the write the parent module shares with `retire_attempts`: the last
   entry takes the file and its temporaries with it, any other list goes through
   the atomic write (temporary file synced, renamed, directory synced). `Ok`
   comes only after that write returned.

A refusal never writes, so a call that names one odd entry drops none of the
others. When a rule is unclear the call refuses and writes nothing.

**Module notes: `crates/platform/src/key_files/attempt_list/superseded.rs`.**

The third writer of the attempt list: the name of a T1 item whose locator is
about to go, listed with origin `0x02` (ADR 0008 section 2.10).

A locator of kind `0x10` that no longer opens the profile (a stray of a crash,
or the old locator of a kind change away from T1) still names an item in the
credential store. Before that file is removed, its name goes on the list, so
the clean-up of `pigeon-store` removes the item and no item is ever left that
nothing names.

The rules, in order, each before the next:

1. the target must be the attempt list, else `RecordAttemptError::WrongTarget`
   before any I/O;
2. the name must hold 1 to 4096 bytes, else `RecordAttemptError::Malformed`
   before any I/O;
3. the file is read and decoded here, under the lock the target carries; a
   malformed file or one above the cap is `RecordAttemptError::Malformed` and
   stays byte for byte;
4. a name already listed with origin `0x02` is `Ok` with no write;
5. a name listed with origin `0x01` is rewritten in place to `0x02`, its
   position kept, also in a full list. The rewrite is required: a T1 creation
   whose final drop failed leaves its live name as `0x01`, and after a later
   change away that name protected a durable wrap, so the remove-anyway,
   which drops only `0x01` entries, must not be able to forget it;
6. a name not listed is appended with `0x02`, unless the list already holds
   `MAX_ATTEMPTS` entries (`RecordAttemptError::Full`, file byte-equal).

The write goes only through the atomic write of this module (temporary file
synced, renamed, directory synced), and `Ok` comes only after it returned. The
caller decides that the name is superseded: in `pigeon-store` the one caller is
`PlatformFiles`, handed a `SupersededName` that only the store helper that reads
the locator of kind `0x10` mints.

**Module notes: `crates/fsio/src/barrier.rs`.**

The one durability barrier of every profile-file write on unix (section 2.10, ADR 0008 section 2.10): a move that a later step or a success report
relies on is on disk before it is reported.

Four commits, each a fixed order of the steps of `BarrierSteps`:

- `replace_through`: sync the complete temporary file, rename it over the
  file, sync the directory; a file sync or a rename that fails removes the
  temporary (best effort: the name is still the commit's own), and once the
  rename returned nothing is removed, since the name may by then be another
  creator's;
- `move_through`: the same three steps with no removal, for a file that is
  no temporary of the commit (the staging database, which a failure before
  the rename leaves where it was);
- `link_through`: sync the temporary file, sync the directory, hard-link
  the temporary to the file (an exclusive create: a file that is there is
  never replaced), remove the temporary (best effort, the link is the commit),
  sync the directory. The first directory sync makes every entry made before
  the create durable before the new name can exist: the staging database of a
  creation is on disk before its key file (section 2.10, "Order"), so a
  power loss never keeps a key file whose staging database was lost;
- `remove_through`: remove the file, sync the directory; a file that is
  already gone is a removal that already happened and syncs nothing.

The first failure stops a commit and is its result: no failure is dropped, and
no commit reports success before its directory sync returned. The directory
sync is what makes a rename, a link or a removal survive a power loss; the file
sync before it makes the bytes the new name points at durable.

`SystemBarrier` is the one implementation of the steps on the real file
system; the trait is the seam through which the unit tests see the order and
fail each step. The trait, `SystemBarrier` and every commit form are private
to `pigeon-fsio`, and the raw rename, hard link and removal of `std::fs` are
banned in `pigeon-platform` by its lint configuration. The public forms
`replace` and `link_new` take the `SyncedTemporary` that one exclusive create
made and spend it; `move_onto` and `remove_durably` take paths; off unix the
module `off_unix` of `pigeon-fsio` answers under the same names.

**Module notes: `crates/fsio/src/off_unix.rs` and `crates/platform/src/key_files/off_unix.rs`.**

The answers of the owner-only checks, the owner-only restrictions and the
durability barrier on every target that is not unix.

Off unix nothing in this crate can prove or make a file owner-only, nor sync
a directory, yet. Each item here therefore answers
`io::ErrorKind::Unsupported` without any call to the file system: never
`true`, never success, so no caller can take an unprotected key file for a
protected one (fail closed), and no commit of the barrier (module `barrier`
on unix) moves, links or removes a file it cannot make durable. A target's
own implementation replaces each item when it lands, one owner per item. The
exclusive create, the restrictions, the lock sidecar and the barrier answer in
`pigeon-fsio`; the owner-only check answers in `pigeon-platform`.

The module is compiled on those targets and natively under `cfg(test)`, so
the answers are tested on the Linux test host.

The `test-support` helpers, `permission_bits_of` in `pigeon-platform` and
`set_mode` in `pigeon-fsio`, are test support only (compiled with that feature on a target that
is not unix, never in a product build, and natively under `cfg(test)` so
their answers are tested too; the module gate `any(test, not(unix))` and
the item gate `any(test, feature = "test-support")` together give that
set): they answer fail-open so the mode tests of other crates read one
answer on every platform, and no product decision reads them.

**Module notes: `crates/platform/src/key_files/user_file.rs`.**

A file the user names that is not a file of a profile: the contact card a
command writes at `--card-out`.

A plain truncating write at a path the user typed can land on a file this
crate keeps next to a profile database: the key file `<db>.rootkey`, a
locator, a `SQLite` sidecar, the staging database, or the database itself. The
user would lose a profile without a message. `write_user_file` refuses
those targets before any file operation: the name is resolved first (a link
is followed, a dangling link is refused), so the check judges the file that
would really be written. The rule for the name is the one list of
`crate::profile_lock`'s `reserved_names` (no second table).

The write itself is the replace of the key files, through the one barrier of
the crate: the bytes go to a fresh temporary file `<file>.tmp-<n>` beside the
resolved file, created exclusively (owner-only, so a name that exists, such as
a file of the user, is skipped and never touched), synced, renamed over the
file, and the directory is synced. A replace whose file sync or rename fails
removes that temporary again (the barrier does, while the name is still its
own); nothing else beside the file is created or removed.

**Module notes: `crates/platform/src/keystore.rs`.**

The keystore factor port (ADR 0008 section 2.7): what a hardware or OS credential-store
adapter offers to `pigeon-crypto`, as bytes only. It lives in this leaf crate because the
keystore is an operating-system service (ADR 0004 decision 1); nothing here derives,
hashes or encrypts (ADR 0004 section 2 rule 2).

Invariants (ADR 0008):
- `RawOutput` is Rust-owned and zeroized on drop, written only through `&mut`, and no
  buffer allocated by foreign code crosses the boundary; it has no `Debug`, `Display`,
  `Clone` or `Serialize` (section 2.7 rules 1 and 5).
- The adapter never sees a label, a DST or a factor (rule 2); errors carry a class and a
  reason, never bytes (section 2.3 rule 1).
- `FactorSource::presence` is asked before any factor call (section 2.9 rule 1), so the
  no-password gate of `crypto` can refuse first;
  `FactorSource::remove` never runs because an unlock failed (section 2.3 rule 1).
- A T1 item is created only under the name of a `RecordedAttempt` (module `attempt`).
- `FactorSource` is sealed: a product crate cannot pass an in-memory or file store where
  the UI says "protected by your system login" (section 2.13 rule (a)); the T1 store comes
  from one function, `os_keychain_source`, which takes only a `&KeyProtectionCharter` (no state) and does no I/O. The
  security chip of a Mac comes from `security_chip_source` in the same way.

**Module notes: `crates/platform/src/keystore/security_chip.rs`.**

- The source exists on every target, so no caller needs a `cfg`; off macOS it is `Absent` and refuses every call as
  `WrongAdapter`.
- `presence` answers `NotEnforced` without a look at the chip or the locator, because any program of the user can edit the
  locator file. `remove` checks the form of the locator and answers `AbsentFinal`: no store holds the key, and its end is
  the deletion of the locator file by the caller.
- An operation (at most two tries and a probe) runs on one worker thread, which owns the locked memory that the Swift
  part writes into. The caller waits 10 s at most, as for the Keychain. The caller's buffer is written only after a
  success; a late answer is dropped and wiped by the worker, and until then a further call is `Busy`.
- `available` makes two fresh keys in memory, loads them from their key files and uses them. A good answer is remembered
  until a call fails; no other answer is remembered.

**Module notes: `crates/platform/src/keystore/attempt.rs`.**

The prepared name of a set-up attempt, what `FactorSource::create` makes, and
what a removal found (ADR 0008 sections 2.7 and 2.10).

A T1 item is created only under a name that the caller has already written to
its durable per-profile attempt list (`pigeon-store` `KeyFiles`).
A `CreateItem` whose reply comes past the bound can still land after the adapter
gave up, so the name has to be on disk before the call, where a later
clean-up finds it. The types carry that order:

1. `FactorSource::prepare_locator` returns a `PreparedLocator`: only a T1
   adapter of this crate makes one (no public constructor in a product build, no
   `Clone`, `Copy` or `Default`), so no caller can record a name of its own;
2. the durable write of that name into the attempt list consumes it and mints
   the one `RecordedAttempt` that owns the name and the borrow of the profile
   lock it was written under (module `key_files::attempt_list`);
3. `FactorSource::create` takes the attempt by value (`NewKey::Stored`),
   never a bare locator, stores under exactly its name, and hands it back only
   on success (`Created::Stored`); on an error it is dropped, because the
   record is already durable. One record reaches one `create`.

`Removal` tells the caller whether a record may be retired; every error keeps
it (`retires_the_record`).

**Module notes: `crates/platform/src/keystore/secret_service.rs`.**

The Secret Service adapter of the T1 tier on Linux (ADR 0008 sections 2.3, 2.7
and 2.10; section 2.7, T1 on Linux, pinned).

It stores the 32-byte value `crypto` made in the default collection and returns
it, over `zbus` with the hand-written calls of `service_calls` and
`item_ops`. Nothing here
derives or encrypts (ADR 0004 section 2 rule 2). The session is `plain`, which
is the accepted residual of ADR 0008 section 2.3 rule 7 (b): the address
must be local (`address`) and the bus peer must be this user (`bus`).

Every check that needs no bus runs first, so a malformed locator, a wrong input
or a missing value opens no socket.

A T1 item is stored only under a name that `prepare_locator` wrote and the
caller recorded durably (section 2.7, Prepare and the store mark): the
name carries the boot it was prepared in (`boot`) and the mark of the store
(`store_mark`), so a later `remove` can tell a final absence from one where a
late `CreateItem` or another store may still hold the item. `raw_output`, `remove`
and `create` read that mark at both ends of their calls (`mark_window`), so a
backing database replaced under the same owner inside one of them is temporary.
`create` writes the witness of the name right after its item (`witness`), and a
proven absence counts only beside it, so an older copy of the same store, which
lacks the item and its witness, is temporary too.

**Module notes: `crates/secret-bus/src/bus.rs`.**

The one way `pigeon-platform` reaches a bus (ADR 0008 section 2.7, "The bus"): one fresh
connection per port call, on a scoped worker under a deadline that also bounds the
handshake, over a non-blocking socket whose peer uid is checked before the first byte.

- The peer check runs before the first byte, so another local user who took over a
  stale bus address gets no byte. It compares the uid alone and never reads the pid:
  a peer in another pid namespace (Flatpak, bubblewrap, a container) reports pid 0,
  which `rustix` `socket_peercred` turns into a non-zero `Pid` (undefined behaviour),
  so `clippy.toml` bans it; the credentials are read through `nix`, whose `ucred` holds
  a plain `pid_t`. The readers of `zbus` are banned too: this check is the only one.
  A client that runs as the kernel overflow uid refuses every peer: an unmapped peer
  reads as that uid, so a uid match would prove nothing. The overflow uid file is read
  once per port call, before any socket, at most 16 bytes; a file that cannot be read
  or is not a decimal `u32` refuses the bus the same way (`BusError::PeerUncheckable`).
- `method_timeout` bounds a call, not the handshake: the caller waits on a channel with
  the deadline, shuts the socket down through a duplicate and joins the worker, which
  is always a fresh thread (`zbus::block_on` never runs inside another runtime's task).
  The shutdown is what ends the worker: a stopped bus would otherwise hold the handshake
  for ever, because the call timeout does not cover it.
  The worker is scoped, so the T1 value is only borrowed and never moves to a detached
  thread that outlives the deadline.
- Every call after the first goes to the unique name that sent the first reply: a
  provider that took the well-known name mid-operation would answer half of it (a search
  in the old store, a `Delete` in the new one). An owner that leaves is
  `BusError::OwnerLeft`: temporary in every operation, `available` included.
- Only the first `ReadAlias("default")` or `Service.SearchItems` is sent again, on the
  first-call race answer of `gnome-keyring` 42.1 (`Bus::call_first`).
- `zbus::Connection` stays private to this file: the connection is built only in the
  private `establish`, from a `CheckedBusStream` that `run_on_bus` spends, so no caller
  holds a socket or a connection. The `clippy.toml` of `pigeon-platform` bans every `zbus`
  `Connection` entry point with no suppression site, and the `clippy.toml` of this crate
  bans every one but the two it calls.

**Module notes: `crates/secret-bus/src/bus/first_call.rs`.**

The repeat of the first call of an operation on the first-call race answer
(ADR 0008 section 2.7, The bus and Create).

`gnome-keyring` 42.1 makes the record of a caller from an idle callback queued by its
first message. A handler that runs before that idle fails: `ReadAlias` answers the
object path `/`, `Service.SearchItems` answers `UnknownMethod`. The daemon lives, so
the call can be sent again once the idle has run.

- Only the two calls of `FirstCall` are repeated, and only on their race answer
  (`is_a_race_answer`); neither carries a value (the alias `default` or the attribute
  map of a search).
- At most `RACE_REPEATS` repeats, each after `RACE_PAUSE`, under the unchanged
  call bound and operation deadline of the bus.
- `zbus` 6.9.0 keeps no sender of an `UnknownMethod` error reply, so the race error of
  `SearchItems` pins nothing; its repeat goes to the well-known name again, and the
  first reply that is not a race answer pins its sender. Nothing of a race answer is
  ever used.

**Module notes: `crates/platform/src/keystore/secret_service/daemon_tests/mark_window.rs`.**

The mark window against a real `gnome-keyring-daemon` whose backing database is
switched under one unique bus name (section 2.7, The bus). The pin of row
R-A is covered by the witness tests of `super::witness`, which use the helpers
of this module.

`gnome-keyring` 42.1 serves a replaced `login.keyring` from its next request on
when the file and its folder carry a modification time in a new whole second;
a second replacement inside the same second is never seen.
`Databases::switch_to` renames a saved file over the live one, gives both a
fresh second and asserts through the control script that the daemon serves the
target. The owner of the bus name never changes, so the owner pin of the bus
cannot see the switch: only the two reads of the store mark can.

A switch inside an operation runs from a pause of the call seam, chained so that
it lands right before the n-th call of a method (`plant_before_the_nth`). A
pause that panics ends the operation as `Unclassified`, the answer most of these
tests expect, so every test also asserts the switches that completed
(`assert_the_switches`) and that no planted pause is left.

**Module notes: `crates/platform/src/keystore/t1_name.rs`.**

The T1 locator, the item name and the store tag (ADR 0008 section 2.10), one codec for the
T1 adapters of Linux and macOS; `secret_service/locator.rs` names it for the Linux adapter.

The locator bytes are the fixed ASCII prefix `LOCATOR_PREFIX` followed by the
name, `NAME_LENGTH` lowercase hex digits: one value has exactly one encoding,
checked before any bus call. The name is the `account` attribute of the item,
next to the constant `service` attribute; it holds no profile data. Its layout:

```text
boot tag (32) ‖ store tag (72) ‖ clock (16) ‖ process id (8) ‖ counter (16)
```

- the boot tag is the boot the name was prepared in (module `boot`): a
  `CreateItem` can land only in the boot it was sent in, so a name of
  another boot that the store proves absent can no longer appear;
- the store tag is the id of a store mark (module `store_mark`): the boot tag of
  the boot that made the mark, then its own clock, process id and counter;
- the clock, the process id and a process counter, in fixed-width lowercase hex,
  keep two names of one boot apart.

Names are unique by construction and need no randomness;
they are not secret. The service-wide search before every create holds the
uniqueness against anything already in the store.

**Module notes: `crates/platform/src/keystore/secret_service/mark_window.rs`.**

The mark window of an operation (section 2.7, The bus; ADR 0008 section 3).

`gnome-keyring` 42.1 reloads a replaced backing database under the same unique
bus name, so the owner pin of `super::bus` cannot tell that the calls of one
operation were answered from two databases. `read`, `remove` and `create` read
the exact mark search of the store tag of their name (`service =
pigeon-swarm-store`, `store = <tag>`) at both ends of the calls that decide what
they answer, on the pinned owner:

- The opening read is the first call of `read` and `remove`, and the read right
  before `CreateItem` in `create`. A mark only in the locked list ends the
  operation there as `Temporary(StoreLocked)`; the name was prepared here when
  the unlocked list is not empty.
- The closing read runs after the last call, and only after an answer that
  returns or retires something (`takes_the_closing_read`): every other answer
  already retires nothing and writes nothing.
- `verdict_of_the_window` compares the two replies, each list sorted, so the
  order of the daemon does not count. A mark only in the locked list at either end
  is `Temporary(StoreLocked)`, checked first; any other difference is
  `Temporary(Unclassified)`, so no key loss, no final absence, no deletion and no
  value comes out of a switch the replies tell apart.

What a mark compare cannot tell apart (a copy of the same store, a switch and a
switch back between the two reads, an object path reused by the new database) is
stated with its bound in ADR 0008 section 3.

**Module notes: `crates/platform/src/keystore/secret_service/store_mark.rs`.**

The store mark (ADR 0008 section 2.10; section 2.7, Prepare and the store
mark).

Another provider can own `org.freedesktop.secrets` with its own collections
while a T1 item sits in the old store (a provider swap): the new store proves the
item absent, and nothing on the bus says that the item is elsewhere. So each store
gets one mark, an item that holds no secret and protects no wrap, and every T1
name carries the tag of the mark of the store it was prepared in. A proven
absence counts only in a store that holds the mark of the name: elsewhere a read
is `Temporary(AnotherStore)`, not key loss, and a removal is pending, not final.

- A mark has exactly the attributes `service = pigeon-swarm-store` and
  `store = <tag>`, the constant label `MARK_LABEL`, and an empty secret.
- Pigeon never deletes a mark. Two or more marks after a race or a late landing
  are all valid, and their number refuses nothing.
- At most `STORE_MARKS_READ` marks are read, in the order listed; a new name
  takes the smallest tag read. A mark only in a locked collection is
  `Temporary(StoreLocked)`.

**Module notes: `crates/platform/src/keystore/secret_service/witness.rs`.**

The witness of a name (section 2.7, The witness of a name; ADR 0008
section 3, row R-A).

The mark window (`super::mark_window`) cannot tell a store from an older copy of
the same store: both hold the same mark. A copy taken before an item landed lacks
the item, and its proven absence would read as key loss or retire the record. So
`create` writes a second item right after the `CreateItem` of the T1 item returned
an item path other than `/` with the prompt `/`, still inside the mark window: the
witness of the name. A copy that lacks the item then lacks its witness too.

- A witness has exactly the attributes `service = pigeon-swarm-witness` and
  `account = <name>`, the constant label `WITNESS_LABEL` and an empty secret,
  in the default collection the item went to, with `replace = false`. It holds
  no secret and protects no wrap. Its service value differs
  from the one of a T1 item and of a store mark, so no name search, mark search
  or search of every mark lists it.
- A proven absence counts (key loss on a read, a final absence on a removal of
  another boot) only when the store holds the mark of the name and the witness of
  the name (`a_proven_absence_counts`). The witness search is sent after a
  proven absence only when the opening mark read found the mark here: without
  the mark the absence cannot count, whatever the witness search answers.
- `remove` of a present item deletes the item, then the witness, so no witness is
  left after `Deleted`. The absence paths delete nothing: the evidence is never
  removed before the verdict.
- Every witness search, witness `CreateItem` and witness `Delete` lies between
  the opening and the closing mark read of its operation.

### 2.11 Known-answer vectors (normative)

The file `crates/crypto/tests/vectors/factor_kat.txt` is normative; the lines below are its content (the 256-byte
RSA stand-in is shown as `00 01 .. ff`, the file has it in full). The test
`crates/crypto/tests/it/factor_vectors.rs` checks every HKDF, HMAC and SHA-256 row with the crate's own `hkdf`,
`hmac` and `sha2`, refuses unknown, missing and duplicate keys, and checks that every line below is printed here
verbatim. Inputs are **test values, not keys of any device**: device scalar `40 41 .. 5f`, HMAC key `60 61 .. 7f`,
T1 value `80 81 .. 9f`, common raw output `20 21 .. 3f` (the factor bytes of ADR 0002 section 2.9.1), `pw_key`s of ADR 0002 section 2.9.1 vector A. HKDF everywhere is SHA-256, no salt, L = 32; peer points are SEC1 uncompressed; `raw` is what the
adapter returns; for the ECDH kinds `raw` is the x-coordinate of `device_scalar · peer_pub`, so a platform test can
check its adapter with a software key of that scalar where the hardware cannot import one.

```
device_scalar = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
device_pub = 0468ec7cf08cd4106e43b14de895426522bd0a45150c027e45c7953434d747e7bae3af39a88ebbee8679bb61e7845c3a89cb9b5a3237c3fdb0b0587dbaf415118d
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
windows-tpm-rsa.raw = 00 01 .. ff (256 B stand-in; a real signature vector needs a key fixture)
windows-tpm-rsa.factor = 562ae9da8d06ecbfbc6325bd9fa9bc7b4375fcabc770654bdaf8f4a31a3a466c
os-keychain.raw = 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
os-keychain.factor = 769f7e42392e0e99b3a6423f19611ea41acabad5c63044b3a2582a62956e0dd4
common.windows-tpm.factor = 646d45c82c97491379a74606158e83a2ab696414eaa7de40509add3d6bc85789
common.windows-tpm-rsa.factor = fbf1d082cf19af26f92601d4cd078e7dea7577b456dd0bba5f6e79fa94926712
common.linux-tpm.factor = f24cf254d0b28294708100319e1808b2fd15e63ed55fefff5a0597461128aba7
common.os-keychain.factor = 82ba0b244c6dadfb77ef54990e86a9ade6fdc2393458ee9c45b4bd19c5a3306b
pwonly.A_256MiB.wrap_key = 7b145503e2d79bb372c9d5a3ee7152d6c86d44ad02983f3700ff80bb653898be
pwonly.A_1MiB.wrap_key = dc47257a7eed99afe038ffeb25c8b27f240afe915a6d8df17a0134bdaea28bfe
chain.A_1MiB.windows-tpm.unlock_v1.wrap_key = 2a5009f331edf4c772af0a90eb14c13e03c27ca774f4ebded0c5f2d4a9819706
```

`chain.*` is ADR 0002's `pigeon.unlock.v1` over `pw_key (vector A, 1 MiB) ‖ windows-tpm.factor`: the whole path
from the hardware output to the wrap key.

**The hybrid kind.** The file `crates/crypto/tests/vectors/factor_hybrid_kat.txt` is normative too, pinned by
`crates/crypto/tests/it/factor_hybrid_vectors.rs`. The lines below are its content; a value above 65 bytes is shown as the
SHA-256 of its bytes. The inputs are test values: the device scalar of above, and the ML-KEM seeds `d` = `a0 .. bf`,
`z` = `c0 .. df` and `m` = `e0 .. ff`. `changed_<n>` is the answer to the ciphertext with the lowest bit of byte `n`
changed. `not.*` are constructions that must not be the factor: the halves in the other order, no ciphertext in the info, no
`0x00` before it. `common.*` is the info over the 64 bytes `20 21 .. 5f`.

```
device_scalar = 404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
macos-se-hybrid.peer_dst = pigeon.factor.macos-se-hybrid.peer.v1
macos-se-hybrid.peer_pub = 04686d5c0fc8d51febd8f4a1e61f12677d16dbb133069ca6b7556c1f9043089045b0539ad9f6d323018051a4e601f3bb2716b4ff40692aa1d3e773cfcbdb7ae65e
macos-se-hybrid.ecdh = 24dcfeb2e3c9c9c54419fb390e704eb4c6dca14bc74c21757e14d0ae4e0a64fd
kem.d = a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
kem.z = c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf
kem.m = e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
kem.public_key = sha256:a14d4be4439e6c3d12a47cb4a2ef88234925631a81a9899d8e9c68eb3bf72b9e
kem.secret_key = sha256:a76dbeb799f26e4df7831085d9ccf5cc9ef887f0f6e5144c9f115781799d0be9
kem.ciphertext = sha256:5e01f1664b5ec76a0aae637ee44cebb9f029648e207460810afa7448be9d9a3f
kem.secret = 75e29760858a1ed11565bbbd4e2246a6765ca515ca253eb2102dbbc32cc0c2b1
macos-se-hybrid.factor = a20223766e4656a3c1fa21a7e662e3d9f6be3eec21d39de7790552b79db04f20
changed_0.kem_secret = 2b7e117b9eaa856c6561fd380d5e0803d40fa53ea0ca2860d0b199857418b85f
changed_0.factor = 0f0ff1fcfb942f805979e543a98e7c461cbf7ee31f0800bbfb46f31f57cbd08a
changed_1567.kem_secret = ff0feccd113e4255571463b8dbc666b2944ab6ad62309a4b9899a4ef8f8347dd
changed_1567.factor = 76170f8f06b4868e6ddd0c75f2f3db6648c3cf4e9859c1b9bbec3b0f7e4be4e9
not.swapped.factor = 7d1d79816e667375ba4cd29cec013eeb444c4b8f967c883c961224e272d10e1b
not.unbound.factor = aaf44a4b44c28f7ac23c491ff8d349f1fb7cf58c7a35061527ef5df341e29e8c
not.unseparated.factor = ba269936f7e434c6296b42b76ca8ddbb7bbb4d6dc3484ca7ea14642d31bff7da
common.macos-se-hybrid.factor = 85dbac953c4a22ef88db2a8c92ba6cf017bd5e58a0f45d626f1023a44bc8c7a2
chain.A_1MiB.macos-se-hybrid.unlock_v1.wrap_key = dc3de104a13a8882f6acce87b8948cbb80af6ea43bd049717c4ef06042e82150
```

**Oracles of the first file** (all agree on every row; reproduce in section 8):
1. RustCrypto `p256` 0.14.0 (`arithmetic`, `ecdh`, `group-digest`) with `hkdf` 0.13.0, `hmac` 0.13.0, `sha2`
   0.11.1, in the dev image (`factor_kat_rust.sh`).
2. `@noble/curves` 2.4.0 and `@noble/hashes` 2.4.0 (no shared code with RustCrypto), in `node:24-slim` pinned by
   digest, non-root (`factor_kat_noble.mjs`).
3. OpenSSL 3.6.3 on the host for the 16 HMAC, SHA-256 and HKDF checks (`factor_kat_openssl.sh`), including ADR
   0002's accepted `pigeon.unlock.v1` vector A (1 MiB) as a control of the call shape; `--self-test` shows a flipped
   digit and a missing key both fail.

Oracles 1 and 2 first reproduce all five RFC 9380 Appendix J.1.1 vectors of `P256_XMD:SHA-256_SSWU_RO_`
(`rfc9380_j11_p256_ro.tsv`, transcribed from the RFC text) and stop if one differs, so the suite, the
`expand_message_xmd` and the SSWU map are checked against the standard before any Pigeon point is printed.

**Oracles of the hybrid file** (both agree on every row): RustCrypto `ml-kem` 0.2.1 and `p256` 0.14.0 with `hkdf` 0.13.0 and `sha2`
0.11.1 (`factor_hybrid_kat_rust.sh`), and `@noble/post-quantum` 0.8.1 with `@noble/curves` 2.5.2 and `@noble/hashes`
2.5.1 (`factor_hybrid_kat_noble.mjs`). Both first reproduce the five vectors of RFC 9380 above and the 50 NIST ACVP cases
of ML-KEM-1024 (key generation and encapsulation). Neither is the library that Pigeon runs ML-KEM with (libsignal).

**Bound in the crate:** the peer-point rows are asserted from the DSTs in `factor_vectors.rs`
(`windows-tpm.peer_pub`) and in `factor_hybrid_vectors.rs` (`macos-se-hybrid.peer_pub`), and the tests named in section 2.8 rules 2 and 3 exist. **Still to bind on
each platform:** every platform binding shows that its adapter plus `crypto` reproduces its
kind's `raw` and `factor` rows (with the software key of `device_scalar` where the hardware key cannot be
imported).

### 2.12 Same-user malware and the chip (threat note)

Decision: the T0 no-password mode requires user presence (2.5 D3, decided on 2026-10-23). The gate is `check_mode` in `crates/crypto/src/local_protection/mode.rs`; it runs on write and on read, before any factor
call, HKDF or AEAD. It allows the mode only when the build's capability is `PresenceEnforcedOnly` (desktop, never
web or mobile), the kind is `0x02` or `0x03` (never `0x04` or `0x05`) and the adapter reports `Presence::Enforced`.
It records what the presence rule does and does not protect.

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
   It needs a new decision and an amendment here.
3. Presence is enforced by the hardware key's policy, never by a prompt in the app (2.5 D3). "Presence enforced" is
   the adapter's report: the platform bindings must test on real hardware that a key without the policy reports
   `NotEnforced`.
4. Presence does not help once the app is unlocked. Malware that reads the memory of the running process, or
   replaces the application binary, is outside this protection (same class as ADR 0002 §2.10).
5. The no-password wrap is protected by the factor alone. A user who picks it accepts that anyone who can pass the
   presence check on that device opens the data. The screen states this before the user picks the mode (2.5 D3).

Threat-model text (it opens the hardware-factor risk bullet of threat model section 3.1): "The hardware second
factor is bound to the device, not to the application. With a password, the factor needs no user presence, so
malware running as the same user can ask the chip for it and is stopped only by the password. In the no-password
mode (desktop, Touch ID or Windows Hello enforced by the hardware key) the chip answers only after the user
approves. An unencrypted Secret Service collection reduces T1 to T2, and any process of the same user can read the
T1 item (ADR 0008 §2.3 rule 7, §2.12)."

### 2.13 T1 stores: build bans and tests

**Tests (T1, T2 and both error classes of ADR 0008 §2.3 rule 1):** the T1 and T2 paths run in CI on Linux against a `gnome-keyring` test daemon. **No mock store and no store crate in any build.** Linux has no store crate: the
   adapter in `crates/platform/src/keystore/secret_service.rs` speaks the Secret Service protocol over `zbus`
   directly, through its bus leaf `crates/secret-bus` (section 2.6), so `keyring_core` and its `mock` store are not in the lockfile. Rules for the T1 adapters:
   (a) the store is chosen by `cfg(target_os)` in one function, `keystore::os_keychain_source`, which takes only the
   charter of the key protection (`&KeyProtectionCharter`, ADR 0004 section 13.3, Graph rule 17) and no state, and the
   port is sealed, so no product crate can plant a store and none is injected at run time; a test double exists only
   through the `test-support` feature, under `[dev-dependencies]`. With the `test-support` feature of `pigeon-sdk` the
   environment of a profile can have an absent store, which answers `Absent` and refuses every other call as temporary:
   `ProfileEnvironment::test_cost()` and `ProfileEnvironment::without_key_store()` give it, and
   `ProfileEnvironment::with_real_key_store()` gives the store of the target back. The three calls are in one module,
   `test_support`, that a product build does not compile, so a product build has one store and no name for another.
   `for_open()`, `system()`, `with_ports()` and the entries without an environment take the store of the target in every
   build: Cargo compiles the feature into the `pigeon-cli` that the integration tests start, and that program must
   behave as the product. A profile keeps the choice of its environment for its whole life, its deletion included; (b) `crates/platform/clippy.toml` bans every way into a bus, 14 `disallowed-methods` rows on `zbus`, and the peer-credential rows of section 2.7 (The bus), with no suppression site: the two calls the adapter needs are made in
   `pigeon-secret-bus`, whose `clippy.toml` repeats every other row, and `tools/dev/secret-service/ban-control.sh` proves each row fires;
   (c) `deny.toml` bans `keyring`, `keyring-core`, the store crates, `secret-service`, `oo7`, `linux-keyutils`,
   `db-keystore`, `dbus`, `libdbus-sys`, `dbus-secret-service` and `zbus-secret-service` outright, and allows `zbus`
   only below `pigeon-platform` and its bus leaf `pigeon-secret-bus` (the leaf only below `pigeon-platform`) and `zruntime` only below `zbus`, with negative controls in
   `tools/guards/tests/deny_t1_store_bans.rs`; a native store takes its row out in the same change;
   (d) the T1 tests in CI use a real Secret Service daemon: the stage `secret-service` runs them against
   `dbus-daemon` and `gnome-keyring-daemon` in the derived test image, fails when one is missing and checks the
   exact number of tests. Flow F04 (unlock with password and factor) is proven on T1 only by the
   profile tests of that stage (`crates/libp2p-client/tests/os_keychain_profile_daemon.rs`, which go through the product
   entries and count one item per profile by its account attribute); a run of F04 that ends on T2 (the dev image
   has no session bus) proves the password path only, and `crates/key-protection/tests/no_session_bus.rs` fails when a
   product-path test of the same nextest stage could reach a real store: the integration tests of `pigeon-sdk`
   (`crates/sdk/tests/`, which link the library without `cfg(test)`, so an environment without `test_cost()`
   or `without_key_store()` takes `os_keychain_source()`) and
   the one product path of the key protection, `forget_key_store_attempts` (the integration tests of
   `pigeon-key-protection` use the store doubles). **The end-to-end F04 image**: (S1) a test-only sidecar container runs `dbus-daemon` and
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
   (e) **the T1 item stays on this device.** Linux Secret Service has no sync of
   its own; a user's desktop sync tool is outside our control and is named in the threat model (ADR 0008 §2.3 rule 7).

## 3. Consequences

Positive:
- A copied database or disk image is useless on another machine at T0 (K3), and the offline attack on the password
  needs the device as well.
- Every weakening is visible: the kind is in the header and the AAD, the UI shows the tier, nothing downgrades by itself.
- An adapter that fails by returning zeros cannot downgrade a wrap; the only files the factor depends
  on are the hardware key and its locator; the vectors let each platform binding prove its adapter on its own.

Negative / accepted:
- Same-user malware on the same machine can ask the chip for the factor: the S6 probe disabled authValue and user
  presence on purpose (no UI in the probe). Since the decision on D3 (2026-10-23), the no-password
  mode requires user presence, so there the factor cannot be asked for silently; with a password at T0 the
  factor has no presence requirement (T1 is a software value, T2 has no factor). The threat model says both (2.5 D3, 2.12).
- Intel Macs without T2 are T1 or T2 (K5).
- macOS needs a Swift toolchain on the build and CI hosts (route A) or a signed distribution (route B).
- Windows and Linux T0 are untested designs until the Windows and Linux TPM bindings are built.
- A wiped or replaced chip, a cleared TPM or a moved database ends in recovery from the seed.
- `crypto` gains the `p256` family (`elliptic-curve`, `primeorder`, `primefield`, `hash2curve`) for one
  constant point per kind. An adapter fault that returns a constant other than zero is not detectable; the
  vectors, the double derivation at creation and the per-platform tests are the defence.
- T1 is only as strong as the user's login collection: an unencrypted Secret Service collection
  makes it T2, and any process of the same user can read the item (2.3 rule 7 (b)).
- **No unnamed T1 item after a failed set-up.** Three causes could leave a T1 item that no record names; the attempt record of section 2.10 retires them:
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
  (`crates/platform/src/keystore/secret_service/daemon_tests.rs`). *Requirements on the T1 adapters (Linux built; macOS built, its item rules run on a real Mac and its unlock, lock and upgrade paths not yet; Windows not built yet)* (also in the port docs of `crates/platform/src/keystore.rs`): `prepare_locator` names, `create` stores under
  exactly the recorded name and never makes one, create-new only, `remove` refuses an empty locator and answers
  `Deleted`, `AbsentFinal` only when the item can no longer appear, or `AbsentPending`. *Requirement on the profile flow that
  calls the set-up:* the locator layout of section 2.10 only, the order of section 2.10, with the locator persisted before the wrap or
  atomically with it, and a crash test per step (c1 record written, `CreateItem` not sent; c2 sent, no reply; c3
  created, crash before the wrap; c4 wrap durable, name still listed; c5 rollback removal failed).
- **Another Secret Service provider.** The bus name `org.freedesktop.secrets` is owned
  by a new provider with its own collections while the item is in the old store. The new store holds no mark of the
  old one (section 2.7), so the read is `Temporary(AnotherStore)`, not key loss, and a removal is `AbsentPending`: the record
  is kept and retried, and nothing is wiped. A consequence accepted on 2026-11-05: a real loss that also
  takes the mark (a deleted or rebuilt login keyring) reads `Temporary` for good instead of `KeyLost`, and the restore
  stays the secondary action of 2.3 rule 1, until the user confirms on the unlock screen that the old key store is gone:
  only that confirm makes the restore the suggested action, the retry stays beside it, and the answer is held in memory
  only and removes nothing. *State:* closed on 2026-12-21 (milestone MMAC). A proven absence in a
  store without the mark of the name has its own reason, `Temporary(AnotherStore)`, set in one place for the Linux and
  the macOS adapter (`t1_verdicts::read_answer_on_proven_absence`), so the unlock refuses with a case of its own
  (`UnlockRefusal::AnotherKeyStore`) and can tell the user that the key store answering is not the one the
  profile was set up with, keep the retry first and offer the restore from the seed; it is never key loss, retires no record and carries no tag, name or byte. A store with the mark and without the
  witness stays `Temporary(Unclassified)` (row R-A), and a switch the two mark reads tell apart stays
  `Temporary(Unclassified)`. The reason is read from the opening mark read: a read with no mark there takes no closing
  read and adds no call, so a switch after that read to a store with the mark and without the item still reads
  `AnotherStore`; both answers are temporary and retire and write nothing (section 2.7, The bus). *Tests:*
  `a_read_of_a_proven_absence_is_key_loss_only_beside_the_witness`
  (`crates/platform/src/keystore/t1_verdicts/tests.rs`);
  `a_new_provider_keeps_the_record_and_reads_temporary_not_key_lost` and
  `a_rebuilt_login_keyring_reads_another_store_and_keeps_the_record`
  (`crates/platform/src/keystore/secret_service/daemon_tests.rs`);
  `a_stale_copy_without_the_witness_reads_temporary_not_key_lost`
  (`crates/platform/src/keystore/secret_service/daemon_tests/witness.rs`);
  `an_absence_in_a_keychain_without_the_mark_of_the_name_is_another_store`
  (`crates/platform/src/keystore/keychain/mac_tests.rs`, run on a Mac with a real login keychain that held no entry of
  Pigeon Swarm, macOS 27.3, 2026-12-23);
  `a_store_without_the_mark_of_the_profile_is_another_key_store`,
  `every_temporary_reason_without_a_class_of_its_own_is_temporary` (the other reasons)
  and `only_a_refusal_for_memory_gives_a_try_anyway_token` (`crates/sdk/src/profile/key_protection/class/tests.rs`);
  `an_unlock_that_another_key_store_answered_is_its_own_refusal_and_changes_no_file`
  (`crates/sdk/src/profile/tests/unlock_refusal.rs`).
  A new provider inside one operation cannot mix the two stores: every call after the
  first goes to the owner of the first reply (section 2.7, The bus), and `create` refuses a store without the mark of the name.
  The same owner can still answer from a replaced backing database: `raw_output`, `remove` and `create` read the mark of
  the name at both ends of their calls (section 2.7, The bus, the mark window), so a switch to a database whose reply
  differs is `Temporary` with nothing retired and no output. A proven absence counts only beside the witness of the
  name, written right after its item (section 2.7, The witness of a name), so a copy of the same store that lacks the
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
- **Residual R4, accepted on 2026-11-05**, verbatim:
  "After a Secret Service provider swap, a superseded or late-landed T1 item stays in the old store, named by a kept record, and is removed when that store answers again. While the old store is unreachable, an old copy of the wrap plus the password plus the old store files opens the root key: the exposure of T1 before the re-wrap."
  *Test:* `a_new_provider_keeps_the_record_and_reads_temporary_not_key_lost`. Closed on 2026-11-22 (milestone M1.5): the confirmed remove-anyway of the entries, and the command `pigeon-cli forget-key-store-attempts` with the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach (section 2.10, Remove anyway). What stays is stated in the closing row below.
- **Closing row of residual R4.** A confirmed
  remove-anyway forgets an attempt entry (`0x01`) of another boot whose old store cannot be reached: its item, if one
  landed, stays in that store with no record. Such an item never protected a durable wrap (section 2.10, Remove
  anyway, the invariant), so its exposure is that of a T1 item to the same user (2.3 rule 7 (b)). A superseded name
  (`0x02`), the name of an old wrap after a re-wrap, is never dropped this way and keeps the R4 promise: it is removed
  when that store answers again, or by hand. *Bound:* only `0x01` entries of another boot that no locator `0x10`
  names, whose store answered `AbsentPending` or `Temporary(ServiceUnavailable)`; at most 8 per confirmed call, one
  user confirmation per call, items only in a store the app cannot reach; at most 80 s of store time per call (section 2.10, Remove anyway). *Tests:* `a_remove_anyway_drops_an_attempt_of_another_boot_whose_store_does_not_answer` and
  `a_remove_anyway_keeps_an_attempt_of_this_boot` (`crates/store/tests/it/key_file_remove_anyway.rs`),
  `a_remove_anyway_never_drops_a_superseded_name` (`crates/store/tests/it/key_file_remove_anyway/holder.rs`), and the
  four probes `remove_anyway_confirmation_made_by_hand`, `_is_not_clone_or_copy`, `_has_no_default` and
  `_is_not_debug_or_display` (`crates/store/tests/key_files_ui/fail/`). *State:* closed on 2026-11-22 (milestone M1.5) by the confirmed remove-anyway and its command, with the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; what stays is the bound above, accepted on 2026-11-22.
- **Row R-A, a copy of the same mark store (LOW, integrity).** The daemon serves a copy of the mark store that
  lacks a later item (a backup restore, a sync, a copy), before or inside an operation. The mark of the name is in both
  databases with the same object paths, so the mark window (section 2.7, The bus) sees equal replies. A read answers
  `KeyLost(KeyMissing)`, false when the newer database lives elsewhere; a removal of a name of another boot answers
  `AbsentFinal` and retires the entry while the item stays in the newer database with no record (the exposure of R4
  with no end: an old wrap copy, the password and that database). *Bound:* at most 8 entries per profile path per
  clean-up (the attempt cap), one 32-byte item each; the exposure of T1 reduced to T2, never below; the live name is
  never retired this way. *Test:* `a_stale_copy_without_the_witness_reads_temporary_not_key_lost` and `a_stale_copy_without_the_witness_keeps_the_record_of_a_name_of_another_boot` (`crates/platform/src/keystore/secret_service/daemon_tests/witness.rs`).
  *State:* closed on 2026-11-22 (milestone M1.5): a proven absence counts only beside the witness of the name, an empty item written
  after the item and inside the mark window; a copy that lacks the item lacks its witness, so a read answers
  `Temporary(Unclassified)` and a removal `AbsentPending`. The copy that is no state of the store is
  row R-D.
- **Row R-B, a switch and a switch back inside one operation (LOW, integrity).** The backing database
  switches from A to B and back to A between the two mark reads of one operation, both reads in A: when the switch
  back lands before the witness search, a read answers `KeyLost(KeyMissing)` and a removal of a name of another boot
  `AbsentFinal`, and `create` can answer success with the item and its witness in B. *Bound:* `gnome-keyring` 42.1 loads a replaced database
  only in a new whole second, so the accidental form needs two replacements inside one operation across a
  whole-second boundary; a writer that forges the times is a process of the same user that can read or delete the
  item itself (2.3 rule 7 (b), 2.12), so it gains nothing; the count bound of R-A. *Test:*
  `a_switch_and_a_switch_back_answers_as_ruled` (same file; the removal row: a name of another boot created with its
  item and witness in A, the switch back before the witness search). *End:* closed as a bounded consequence: no read sequence
  of the Secret Service API 0.2 binds two calls to one database. Accepted on 2026-11-22.
- **Row R-C, an object path that the new database reuses (LOW, integrity).** One replacement between the
  search of the name and `Delete` or `GetSecret`: the object path then names another item of the new database.
  `Delete` removes that item, of any application; `GetSecret` reads its value into the zeroizing local of the read,
  which is dropped and never written. Pigeon answers `Temporary(Unclassified)` and keeps its record (the closing mark
  read differs). *Bound:* one item of another application per replacement; each
  `Delete` follows right after the search that listed its path; a removal sends at most two `Delete` calls (the item,
  then its witness), so a second item needs a second replacement inside one operation, the condition of R-B; each
  replacement lands between two adjacent calls, in a new whole second. *Test:*
  `a_backing_database_switch_before_delete_deletes_the_item_at_that_path_in_the_new_store`,
  `a_backing_database_switch_before_get_secret_is_temporary_and_writes_no_value` (same file) and
  `a_switch_before_the_witness_delete_deletes_at_most_the_item_at_that_path_and_keeps_the_record`
  (`crates/platform/src/keystore/secret_service/daemon_tests/witness.rs`). *End:* closed as a
  bounded consequence: the API has no conditional delete or get. Accepted on 2026-11-22.
- **Residual of the profile removal, accepted on 2026-11-07**, verbatim: "When a user deletes this device profile on Linux and the key store locks, stops answering or the process dies after the database and key file are gone and before the T1 item is removed, the T1 item stays in the login keyring and its name stays beside the removed profile, on the attempt list of that path or in its locator file. A store that is not ready at the start refuses the deletion with nothing removed, so this needs the store to change state within that window, or no store to be present. The deletion reports that the item was kept; a crash reports nothing. The item goes at the next clean-up at that path: a T1 creation, an activation, or an unlock of a new profile there. If none runs there, or the store never answers again (no Secret Service, the folder moved to another system), the item and its name stay, and the in-app removal of a later profile at that path is refused until the user deletes the files by hand. Who gains: someone holding an old backup of the database and key file, who knows the password and can read the keyring of that user; that backup then opens with T1 reduced to T2, password only under Argon2id, never below. No transaction spans the file system and the key store. Removing the item first would close this, but a failed file removal would leave a database nothing can unlock, with no retry."
  *Tests* (`crates/store/tests/it/key_file_removal/`): R4
  `an_absent_store_still_removes_the_files_and_keeps_the_name_listed` and R5
  `a_store_that_fails_after_it_answered_keeps_the_name_listed` (`removal_order.rs`), R15
  `the_name_is_on_the_disk_at_every_crash_point_of_a_removal` and R16
  `a_name_kept_by_a_removal_is_removed_by_the_next_t1_creation_at_that_path` (`removal_failures.rs`). Closed on 2026-11-22 (milestone M1.5): the confirmed remove-anyway of the entries, and the command `pigeon-cli forget-key-store-attempts` with the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach (section 2.10, Remove anyway). What stays is stated in the closing row below.
- **Closing row of the residual of the profile removal.** The name a removal kept is listed with origin `0x02` (section 2.10, The T1 item goes with the profile), and a remove-anyway never
  drops a `0x02` name: the store rule asks it and keeps it, and the platform writer refuses it with nothing written.
  So the end of this residual is the manual text: while the store never answers again, the in-app removal of a later
  profile at that path stays refused for that name, and the user deletes the item `Pigeon Swarm device key` and the
  files by hand. A confirmed remove-anyway forgets only the unanswered `0x01` attempts of another boot at that path,
  so only superseded names still block. *Bound:* that of the row above (one item per removed profile path,
  T1 reduced to T2 for someone with an old backup, the password and the keyring, never below); the remove-anyway adds
  no exposure to it: only `0x01` entries of another boot that no locator `0x10` names, whose store answered
  `AbsentPending` or `Temporary(ServiceUnavailable)`; at most 8 per confirmed call, one user confirmation per call,
  items only in a store the app cannot reach; at most 80 s of store time per call (section 2.10, Remove anyway).
  *Tests:* `a_remove_anyway_never_drops_a_superseded_name` (`crates/store/tests/it/key_file_remove_anyway/holder.rs`),
  `a_profile_removal_goes_through_after_the_drop_and_still_waits_for_a_superseded_name`
  (`crates/store/tests/it/key_file_remove_anyway.rs`), and those of the row after R4. *State:* closed on 2026-11-22 (milestone M1.5) by the confirmed remove-anyway and its command, with the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; what stays is the bound above, accepted on 2026-11-22.
- **Residual of a failed T1 set-up, accepted on 2026-11-07**, verbatim: "A T1 set-up that fails after its item may exist (process killed, store stalled, a later write failed) leaves one 32-byte item in the OS credential store, named by an entry of the attempt list of that profile path. A clean-up removes it at the next T1 creation or the next successful unlock at that path; if neither runs there again, the item and its entry stay. Bound: one item per failed set-up, at most 8 entries per path; a full list makes a T1 set-up Temporary and the password-only choice still creates T2. The item protects no durable wrap and is never read; its exposure is that of a T1 item to the same user (ADR 0008 section 2.3 rule 7 (b))."
  *Tests* (`crates/sdk/src/profile/tests/key_protection/set_up_order.rs`, and C3 in `crates/sdk/src/profile/tests/key_protection/clean_up.rs`): c1
  `a_crash_after_the_record_before_create_item_leaves_a_listed_name_and_no_item`, c2
  `a_create_item_without_a_reply_leaves_an_item_the_next_clean_up_deletes`, c3
  `a_crash_after_create_before_the_wrap_leaves_an_item_the_next_clean_up_deletes`, c4
  `a_durable_wrap_with_its_name_still_listed_is_dropped_without_a_call`, c5
  `a_failed_rollback_removal_is_finished_by_the_next_clean_up`, C3
  `a_full_list_the_clean_up_cannot_empty_is_temporary_and_the_choice_gives_t2`. Closed on 2026-11-22 (milestone M1.5): the confirmed remove-anyway of the entries, and the command `pigeon-cli forget-key-store-attempts` with the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach (section 2.10, Remove anyway). What stays is stated in the closing row below.
- **Closing row of the residual of a failed T1 set-up.** The entry a failed set-up left (`0x01`) is retired by a clean-up when its store answers; when its store
  never answers again, a confirmed remove-anyway in a later boot forgets it, and its item, if any, stays in a store
  the app cannot reach with no record. That item protects no durable wrap and is never read: the live name of a
  creation whose final drop failed is the one a locator `0x10` names, and it is listed as `0x02` before that locator
  goes (section 2.10, Remove anyway, the invariant). Its exposure is that of a T1 item to the same user (2.3 rule 7
  (b)). An attempt of this boot, or of a boot that cannot be told, is never dropped: its `CreateItem` may still land.
  *Bound:* only `0x01` entries of another boot that no locator `0x10` names, whose store answered `AbsentPending` or
  `Temporary(ServiceUnavailable)`; at most 8 per confirmed call, one user confirmation per call, items only in a store
  the app cannot reach; at most 80 s of store time per call (section 2.10, Remove anyway). *Tests:*
  `a_remove_anyway_drops_an_attempt_of_another_boot_whose_store_does_not_answer` and
  `a_remove_anyway_keeps_an_attempt_of_this_boot` (`crates/store/tests/it/key_file_remove_anyway.rs`),
  `a_remove_anyway_never_drops_a_superseded_name` (`crates/store/tests/it/key_file_remove_anyway/holder.rs`), and the
  four probes `remove_anyway_confirmation_made_by_hand`, `_is_not_clone_or_copy`, `_has_no_default` and
  `_is_not_debug_or_display` (`crates/store/tests/key_files_ui/fail/`). *State:* closed on 2026-11-22 (milestone M1.5) by the confirmed remove-anyway and its command, with the in-app text that names the item label `Pigeon Swarm device key` for a manual delete from a store the app cannot reach; what stays is the bound above, accepted on 2026-11-22.
- **Row R-D, a copy that is no state of the store (LOW, integrity).** A provider that keeps one file per
  item, copied by a tool that walks its folder while a create runs, can yield a copy with the witness and without the
  item; served later, a read answers `KeyLost(KeyMissing)` and a removal of another boot `AbsentFinal` while the item
  lives in the newer store. `gnome-keyring` 42.1 keeps a collection in one file replaced whole before each
  `CreateItem` reply (measured), so it cannot yield such a copy. *Bound:* the copy must cross the two
  adjacent `CreateItem` calls of one create; one name per such copy; the count and exposure bound of R-A (8 entries
  per path per clean-up, one 32-byte item each, T1 to T2 never below, the live name never retired). *Test:*
  `a_witness_without_its_item_in_the_store_of_the_mark_is_key_loss_and_final`
  (`crates/platform/src/keystore/secret_service/daemon_tests/witness.rs`). *End:* closed as a bounded consequence: the
  Secret Service API 0.2 has no transaction over two items. Accepted on 2026-11-22.
- **Residual of the pin to the first owner.** The window that the pin to the owner of the first reply does not close, a backing
  database replaced under the same owner, is closed by the mark window of `raw_output`, `remove` and `create` and by
  the witness of the name, except the rows R-B, R-C and R-D above; section 2.7, "T1 on Linux, pinned", The bus,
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
    or a derivation outside `crypto` (section 2.4, section 2.8 rule 4).
12. **A mock credential store behind a feature flag.** `keyring-core` compiles its mock without one; only a
    lint plus a fixed native store per OS keeps it out of release builds (2.3 rule 5).

## 5. Follow-ups

Open work, all not built yet: the Windows TPM binding (endianness, PCP raw-secret support, the RSA signature vector with a key fixture, the profile ACL; milestone M4); the Linux TPM binding (against `swtpm`; the HMAC key template and an import of the 2.11 HMAC key where `swtpm` allows it; milestone M4); the web factor kinds (milestone M4); T1 on the macOS Keychain (the run of its unlock, lock and upgrade paths on a Mac, a later platform release) and the Windows Credential Manager (milestone MPLAT), with the rules of 2.3 rule 5: no mock in release. The closing work of the residuals is named in
their rows (2.3 rule 7 (b), 2.7, section 3).

## 6. References

- ADR 0002 section 2.3.1, ADR 0002 section 2.5.1, ADR 0002 section 2.6.1, ADR 0002 section 2.7.1, ADR 0002 section 2.9.1 (header, AAD, unlock labels, vectors); ADR 0001 section 2.4.1 (label style) and section 2.3.1 (registry,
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

Section 2 of this page holds the factor contract (2.1), the mechanisms per platform (2.2 and 2.4; the adapter of macOS is built, those of Windows and Linux are not), the kinds, constructions and labels (2.8), the unlock modes (2.9), the port and the T1 adapters of Linux and macOS (2.7), the crates (2.6), the locator file and the attempt list (2.10) and the T1 store rules (2.13). The labels are registered in ADR 0001 section 2.3.1 [A7] and the unlock labels in ADR 0002 section 2.6.1.

## 8. Reproduce

**macOS probes of spike S6.** They ran on a macOS host as the invoking user (the Secure Enclave is reachable from a native macOS process,
so no container and no image digest): a script built the two probes with `swiftc -O` (2 s, 2026-10-22) and removed
every keychain item it created. Result: the full probe printed `RESULT: PASS`; the permanent-key probe printed
`-34018` for both variants and a residue check of `-25300`.

**Factor vectors (2.11).** From the repository root, on the host (Docker, OpenSSL 3, network for crates.io
and the npm registry):

```sh
crates/crypto/tests/vectors/reproduce.sh <output dir>     # writes only into <output dir>
# knob: FACTOR_KAT_PREFIX=<prefix> names the one container it starts (default pigeon-factor-kat)
# expected: seven PASS lines, exit 0: "PASS rust: 23 rows ...", "PASS noble: 23 rows ...", "PASS hybrid-rust: 21 rows ...",
#   "PASS hybrid-noble: 21 rows ...", "PASS openssl: ALL 16 OPENSSL ROWS MATCH", and one line each for the username
#   records and the object manifests
crates/crypto/tests/vectors/factor_kat_openssl.sh --self-test <output dir>   # planted-bug controls, writes only there; expected SELF-TEST PASS
./dev cargo nextest run -p pigeon-crypto --locked -E 'binary(it) & test(/^factor_(hybrid_)?vectors::/)'
```

Oracle 1 runs through `./dev` in a throwaway project under the container's `/tmp` with its own target directory
(never a shared target volume); oracle 2 runs in `node:24-slim@sha256:55fb5f5a527ea2c5c4a95f963e48ef90aa38c7b346054fdc8ee9957a2b55d205`
(multi-arch index, resolved 2026-10-23) as the image's non-root `node` user with a read-only root file system and
the vectors directory mounted read-only. Time on the dev VM (Apple silicon, 2026-10-23), crates and image already
local: 7 s for the whole script, 2 s of it for oracle 1. A cold first run adds the download of about 20 crates and
the node image (one-time pull).

## 9. Decision-log rows

**Hardware second factor (spike S6; ADR 0008; 2026-10-23)**

`platform` returns only the raw hardware output and the HKDF and `hash_to_curve` run in `crypto`, ADR 0004 rule 2; three explicit tiers (hardware, OS credential store, none); the tier is in the header and never downgrades silently.

**The macOS factor needs two results of the chip, one of them post-quantum (2026-12-23; sections 2.2, 2.5 D1 and D2, 2.8)**

The factor of a Mac is an HKDF over a P-256 result and an ML-KEM-1024 result of its Secure Enclave, with the ML-KEM ciphertext in the info. The ciphertext is the one input that is stored. The kind is `macos-se-hybrid` (`0x05`). The kind `0x01`, P-256 alone, is withdrawn before any adapter or wrap of it existed. The adapter is a Swift part over CryptoKit, compiled and run on a Mac.

**No-password mode needs user presence (decided 2026-10-23; ADR 0008 §2.3 rule 2, §2.5 D3)**

The no-password mode is not offered where presence is unavailable (Linux: a TPM PIN is a password). The password is mandatory on mobile in v1 and on the web (ADR 0002 section 2.1.1). This narrows the decision of 2026-10-22 (no-password mode only on desktop) to desktops with user presence.

**Linux T1 over `zbus`, plain session (residual accepted on 2026-11-04)**

The Linux T1 adapter of `pigeon-platform` speaks the Secret Service protocol through `zbus` =6.9.0 directly, in a plain session, on a unix-socket bus whose peer uid is checked before the first byte; no `libdbus` and no store crate. Each bus call waits at most **2 s** and each port operation at most **10 s**, and no prompt is ever opened (section 2.7). The accepted residual is verbatim in ADR 0008 §2.3 rule 7 (b) and in the threat model, section 2.3.
