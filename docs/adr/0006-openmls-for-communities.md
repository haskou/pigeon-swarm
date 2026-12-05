<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0006 — OpenMLS for communities: provider, storage, credential binding and conditions

- Status: **Proposed.** OpenMLS as the engine for communities is decided. Its
  provider, its storage route, the ciphersuite, the binding certificate and the conditions of section 2.6 stay
  recommendations until a security review of the binding resolves blockers B1 to B10 (listed in 2.4; the review has not
  been done). The credential binding (2.4) is a custom construction (threat model section 3); the ADR moves to **Accepted**
  only when that review has resolved them. Communities are not built yet; the work is planned for milestone M6. Versions
  are fixed at the start of that work, and that change amends this ADR.
- Spec: the values of this ADR are not built yet and their design is not published yet (this page keeps the reasons, the
  spike facts and the rejected alternatives). Related: ADR 0004 (crate graph), ADR 0011 section 2.2 (signing domains),
  ADR 0028 section 2.1 (records of the store port)
- Inputs: spike S4 report (primary), S2 §5 (libsignal secret types), ADR 0001 section 2.1.1 (`AccountId`, rules for secret
  types), ADR 0005 (web), ADR 0004 (crate graph)
- Evidence: spike code `spikes/s4/` (throwaway, not in the public tree; 4 tests plus 3 ignored scale tests); the
  reproduce command is in the S4 report, section 6.1 (cold time 2 min 37 s, measured 2026-10-22; the `--ignored` scale run
  adds about 3 minutes)

## 1. Context

The design chooses OpenMLS for communities of thousands of members, "with the credential signed by the libsignal
identity". The design requires audited crypto. S4 asks three questions (audit status, storage API, binding the
credential to the libsignal identity) and ends PASS WITH CONDITIONS.

Facts (S4; versions: `openmls` 0.9.2, `openmls_traits` 0.6.0, `openmls_rust_crypto` 0.6.0,
`openmls_basic_credential` 0.6.0, `openmls_sqlite_storage` 0.3.0, SQLCipher 4.6.1, libsignal `v0.105.4`). The facts are named
M1 to M9; they are not the project milestones of the same names:

| # | Fact |
|---|---|
| M1 | An independent audit exists (SRLabs, funded by the Sovereign Tech Agency, report v1.2, 11 March 2026) of the crates `openmls`, `openmls_traits` and `openmls_basic_credential` **up to commit `a3402f2` of 22 October 2025**. It explicitly excludes the crypto and storage providers and any client or delivery service. Result: 8 issues (0 critical, 1 high, 3 medium, 2 low, 2 informational); S1-3 (state and storage can desync) is acknowledged, not fixed; S0-1 (unbounded allocation) is a risk accepted upstream. |
| M2 | Seven advisories in about 13 months, three of them in the 8 weeks after the audit (for example GHSA-gc79-23g3-8g52, unbounded recursion decoding nested extensions, High). Code after the audited commit is unaudited. |
| M3 | `openmls_rust_crypto` and `openmls_sqlite_storage` have no audit. `hpke-rs` lacked an all-zero X25519 shared-secret check (reported February 2026); version 0.7.0 rejects it (read in source). `openmls_libcrux_crypto` is pre-release (versions below 0.1) with no audit and disputed third-party findings. |
| M4 | `StorageProvider` is a 72-method typed key/value trait with no transactions. The upstream SQLite provider runs unchanged on a SQLCipher-keyed `rusqlite::Connection` (file opaque without the key, group survives restart). OpenMLS mutates the in-memory group even if a storage write fails, so a failed write needs a rollback **and** a reload of the group. The bundled SQLCipher build reports `cipher_memory_security` off by default. The upstream crate does not support wasm32. |
| M5 | One identity key is shared by all devices (ADR 0001 section 2.1.1), but RFC 9420 §7.3 requires a unique `signature_key` per member leaf, and libsignal's XEdDSA signatures carry the Edwards sign bit in the top bit of byte 63, which an RFC 8032 Ed25519 verifier rejects when it is 1. So the identity key cannot be the MLS signing key. |
| M6 | OpenMLS does not look into credentials (RFC 9420 §5.3.1 makes the application responsible). A KeyPackage carrying someone else's credential on the wrong key is accepted by `add_members`. |
| M7 | Commit sizes: about 1 to 2 KB at steady state (fit: about 520 B plus 117 B per tree level), but the first commit after a bulk add is linear (83 B per member). Welcome about 480 B per existing leaf. Persisted tree about 1.4 KB per member with the JSON codec. Leaves are devices, not accounts. |
| M8 | MLS needs all members to apply commits in one agreed order per epoch; Pigeon has no central server. S4 did not design this. |
| M9 | Linking libsignal and OpenMLS puts two major versions of several crypto crates in one graph (`curve25519-dalek` 4.1.3 and 5.0.0, `x25519-dalek`, `sha2`, `hkdf`, `hmac`, `digest`, `aes`, `signature`, `rand`, `rand_core`). |

## 2. Decision

The values of each part are not built yet and not published yet; the reasons are here.

### 2.1 Use OpenMLS for communities (milestone M6)

Communities are the work of milestone M6. S4 found it fit, with the conditions of 2.6. The alternatives named by S4 stay as fallbacks if a condition fails:
(a) libsignal pairwise fan-out for communities up to a few hundred members, (b) libsignal sender-key groups,
(c) OpenMLS with the libcrux provider after it has an audit. None of them was tested in S4.

### 2.2 Provider, ciphersuite, versions

Not built yet. The design of the provider, the ciphersuite and the version pins is not published yet; the work is planned
for milestone M6. The provider is the RustCrypto one because the libcrux provider is pre-release and unaudited
(M3). The ciphersuite is the mandatory-to-implement suite of RFC 9420, and it is part of the binding certificate
(2.4), so a member can refuse a credential made for another suite. Versions are exact pins and `cargo-deny` runs
with `advisories` on, because OpenMLS ships security fixes often and code after the audited commit is unaudited
(M2).

### 2.3 Storage

Built in `crates/store`: the crypto-library rule, the source carrier and the Settings bullet (2.3.1). Not built: the MLS
`StorageProvider` and the web route. The design of both is not published yet; the work is planned for milestone M6.

- **Every backend.** MLS state is records of `crates/store`: a Pigeon `StorageProvider` (the trait of
  `openmls_traits` 0.6.0 is synchronous: `src/storage.rs` has no `async`) is a typed module over the `Database`
  handle, as the other typed modules are (ADR 0028 section 2.1). Every MLS row carries a record
  tag and counts in the record-set sum (ADR 0002 section 2.12), and every backend inherits them. One `Database`
  transaction covers "session advanced and epoch advanced". OpenMLS mutates the in-memory group even when a write
  fails (M4), so the unit of work rolls back and reloads the group. The upstream `openmls_sqlite_storage` is not used
  (section 4, item 7).
- **The crypto library of `store` outside `pigeon-crypto`.** `crates/store` links OpenSSL for one reason, SQLCipher
  page encryption, and only there. The rules that keep it to that (no direct use from store code, the key from
  `pigeon-crypto`, a guard over every other crate) are in ADR 0004 section 13.3, "Cryptographic toolkits below other crates".
- **The source carrier of SQLCipher.** No new cryptographic toolkit is linked: the libtomcrypt sources that
  `sqlcipher-src` carries are not compiled by the native build, and a store test pins `cipher_provider`. The
  SQLCipher route for `wasm32` would compile libtomcrypt, so the store has no `wasm32` build in v1. `SQLite` is
  pinned by a test because of RUSTSEC-2026-0459.
- **Settings.** `cipher_memory_security` is set explicitly because the bundled build has it off by default (M4).
  The SQLCipher feature wins by Cargo feature unification today, which is an accident to pin. One store thread owns
  the connection of the SQLCipher backend because `Connection` is `Send` but not `Sync`. `secure_delete` is `ON` and `journal_mode` is `DELETE` (no WAL), set and read
  back on every open (ADR 0002 section 2.11.1; the reasons are in 2.3.1), because old pages weaken forward secrecy against device compromise.
- **Web.** The provider is the same on every backend, so communities on the web wait only for the web backend (ADR 0005 section 2.4, gate G4) and are desktop-only until then.

#### 2.3.1 Module notes: the pragma reasons of `crates/store`

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there.
ADR 0002 section 2.11.1 states the SQLCipher settings and their rules; this table holds the reason of each pragma. These notes are the module docs as of 2026-11-29; where a note and the code or its module doc differ, the code and ADR 0002 section 2.11.1 apply.

**Module notes: `crates/store/src/database/sqlcipher/policy.rs`.**

The `SQLCipher` database and its fixed policy (ADR 0002 section 2.1.1, section
2.3), in the order it is applied.

| Pragma | Value | Why |
|---|---|---|
| `key` | `x'<64 hex>'` | raw-key mode: the database key is already a random 256-bit key wrapped under the root key, so no PBKDF2 over a passphrase; the page HMAC key is still derived from it (`cipher_kdf_algorithm` below, ADR 0013 section 3.5) |
| `cipher_memory_security` | `ON` | `SQLCipher` wipes its own key and page buffers; the bundled build has it off by default (M4, measured). It is a process-wide setting, so it is switched on once per process on a throwaway in-memory connection and checked again on each connection, **before** the key statement, so the key's own buffers are already wiped |
| `cipher_log_level` | `NONE` | no `SQLCipher` log output at all (default `WARN`, measured) |
| `cipher_page_size` | `4096` | the page size the files of this build are written with; pinned with the next five, so a library whose defaults moved refuses the file instead of reading it with other settings (a committed file, `crates/store/tests/it/database/frozen/`, opens in a test) |
| `cipher_hmac_algorithm` | `HMAC_SHA512` | the page HMAC of the files of this build |
| `cipher_kdf_algorithm` | `PBKDF2_HMAC_SHA512` | derives the HMAC key from the raw key; another value fails the file (measured) |
| `kdf_iter` | `256000` | inert under the raw key (measured: a connection with `kdf_iter` 1 opens the file); read back with the rest, so a change of the key mode cannot take another count unseen |
| `cipher_use_hmac` | `ON` | every page carries its HMAC (ADR 0002 section 2.11.1). Reads back as `1` |
| `cipher_plaintext_header_size` | `0` | no plain header: page 1 is encrypted whole |
| `secure_delete` | `ON` | deleted rows are overwritten with zeros, so a deleted secret is not left in a free page |
| `journal_mode` | `DELETE` | rollback journal, removed at commit; no WAL, whose old frames keep superseded pages until a checkpoint (section 2.3) |
| `temp_store` | `MEMORY` | temporary tables and indices never reach a temporary file |
| `synchronous` | `EXTRA` | a committed change survives power loss: `EXTRA` also syncs the directory after the rollback journal is deleted, so a committed revocation, ratchet advance or secret deletion cannot come back as the journal's old pages. Reads back as `3` |
| `fullfsync` | `ON` | on macOS `SQLite` asks for `F_FULLFSYNC`, because plain `fsync` there does not flush the drive's cache. On other platforms the flag is stored and reads back as `1` but changes nothing |

### 2.4 Credential binding to the libsignal identity (custom construction)

Not built yet. The design of the byte layout is not published yet; the work is planned for milestone M6. The design is
frozen as tested in S4; the security review checks the layout.

- **A key per device, a certificate by the identity key.** RFC 9420 §7.3 asks for a unique signature key per leaf,
  and the identity key cannot be the MLS signing key (M5). So each device has its own key, and the identity key
  signs a certificate that binds it. The certificate verifies offline.
- **Every member checks every credential.** OpenMLS does not look into credentials (M6): a KeyPackage with
  someone else's credential on the wrong key would be accepted. The check runs in the places where a credential
  enters a group.
- **Length before parsing.** The credential arrives from the network, so its length is checked first.
- **libsignal verifies the signature, never an Ed25519 library** (M5).
- **A revocation always wins** (ADR 0011 section 2.6), and a new `IK_pub` on a verified account is an identity change.
- The domain string `pigeon.mls-binding.v1` is in the registry of identity signing domains (ADR 0011; no code signs
  with it yet) and must be shown not to collide with any libsignal signing context (a libsignal message starts with
  a key-type byte; ours starts with ASCII `p`, 0x70). Blocker B7 stays open until the security review of the
  binding.

The open values (certificate lifetime, refresh policy, leaf lifetime, handling of commits from a revoked leaf) and
the blockers below are open. They are not solved here: the security review of the binding resolves them and moves this ADR to
Accepted.

| # | Blocker |
|---|---|
| B1 | The identity key must enter only through the canonical `IdentityPublicKey` type (exact length, type byte, canonical encoding), never as raw bytes (ADR 0001 section 2.9.1) |
| B2 | The check "active in the latest valid `DeviceList`" must be an allow-list that fails closed, with a freshness bound on the list. The binding as tested in S4 checks a revocation deny-list instead, which does not catch a device left out of a stale or partial `DeviceList` |
| B3 | Lifetime and clock skew: the encoding of `not_before` and `not_after`, the skew tolerance, and a maximum validity enforced by the verifier, not only by the issuer |
| B4 | Behaviour for expired and revoked leaves already in a group |
| B5 | Behaviour for commits made by an already revoked leaf (drop it, or queue a `Remove`) |
| B6 | A cost cap for verifying a Welcome, which carries one binding certificate per existing leaf (M7) |
| B7 | A domain-collision test for `pigeon.mls-binding.v1` against libsignal signing contexts and against Pigeon's own signed records |
| B8 | A threat note for a compromised device, whose `IK` can mint certificates for new MLS leaves (section 3) |
| B9 | Verification of the device-key signatures must be strict Ed25519 verification (no malleable or non-canonical encodings) |
| B10 | Checks on `GroupInfo` for external commits and resync joins |

### 2.5 Wording of the audit claim

The design says "audited crypto". For MLS that is true only for the protocol core at an older commit (M1). Documents,
the UI and the README use this sentence: "The OpenMLS protocol core had an independent audit (SRLabs, 2026); the providers, the storage and
Pigeon's credential binding are not audited."

### 2.6 Conditions (each one has an owner)

The conditions C1 to C6 are open; each belongs to one piece of the communities work (milestone M6), and an owner is named
when that piece is planned. Each answers a fact: C1 the version drift (M2), C2
the audit that excluded provider and binding (M1), C3 the failed write (M4), C4 the network-fed objects, C5 the
missing commit order (M8), C6 the duplicate crates (M9).

## 3. Consequences

Positive:
- Communities of thousands with log-size commits at steady state; the credential check is offline-verifiable.
- The same store, record tags, record-set sum and transaction scope as libsignal, on every backend.

Negative / accepted:
- Provider, storage and the binding are unaudited as a stack (M1, M3); the claim of section 2.5 must be used
  verbatim.
- Compromise of one device means compromise of `IK`, which can mint certificates for new MLS leaves (a consequence
  of the shared identity of ADR 0001 section 2.1.1, not new; it removes device-level containment for communities).
- Every community member sees every other member's full `IK_pub` and `device_id`, so device counts per account
  leak to the whole community (same class as the accepted risk in threat model section 3.1).
- The first commit after a bulk add or a rebuild after mass removals is linear in the group size (M7); joining
  costs O(N) bytes (about 0.5 to 1 MB at 1 000 to 2 000 leaves, several MB at 10 000).
- The commit-ordering problem (M8) is open; the communities work cannot start coding before C5.
- The `StorageProvider` (72 methods, M4) is own code over `Database`, mechanical, modelled on
  `openmls_memory_storage`. The security review checks its record names (one canonical name per OpenMLS key), its
  value codec (zeroizing buffers) and its reserved prefix in the store work of milestone M6.
- The binding certificate is 152 bytes per leaf, about 36% of the 425-byte KeyPackage measured. It can shrink
  later (drop `ciphersuite`, use a short `IK` reference plus a `DeviceList` lookup).

## 4. Alternatives rejected

1. **Use `IK` as the MLS signing key.** Violates RFC 9420 §7.3 (same key on every device), fails with Ed25519
   verifiers (sign bit), and puts the root key on the hot path of every message.
2. **A custom `OpenMlsCrypto` that signs with XEdDSA.** Not ciphersuite 0x0001; more own crypto code than a certificate.
3. **Put `SK_dev_pub` in the `DeviceList` entry instead of a certificate.** Every verifier would need a fresh
   `DeviceList` online to accept even a first KeyPackage; the certificate verifies offline. Compatible later:
   add the field and make the certificate optional.
4. **An X.509 credential chain.** ASN.1 parsing on a network-fed path for no gain.
5. **The libcrux provider.** Pre-release, unaudited (M3).
6. **Wrapping `openmls_memory_storage` with snapshots for native.** Rewrites the whole state on every change.
7. **The upstream `openmls_sqlite_storage` on the SQLCipher connection.** Its tables sit beside the records table,
   outside the record tags and the record-set sum, and SQLCipher page authentication has no version: older MLS
   pages put back without the key pass the open, so an epoch from before a removal comes back, consumed message
   keys return (replay) and deleted epoch secrets return (forward secrecy). It needs the raw connection that ADR
   0028 section 2.1 keeps inside the SQLCipher backend, ties MLS state to one backend, and has no audit (M3).

## 5. References

- S4 report (not in the public tree): sections 2 (audit), 3 (storage), 4 (binding), 5 (scale), 7 (conditions).
- SRLabs, "OpenMLS Security Assurance Assessment" v1.2, 2026-03-11: https://blog.openmls.tech/SRL-OpenMLS_security_assurance_assessment.pdf
- OpenMLS advisories: https://github.com/openmls/openmls/security/advisories
- RFC 9420 (§5.3.1, §5.3.2, §7.2, §7.3): https://www.rfc-editor.org/rfc/rfc9420.html · RFC 9750: https://www.rfc-editor.org/rfc/rfc9750.html
- ADR 0001 section 2.9.1 (`AccountId`), ADR 0001 section 2.7.1, rule 9 (crates fixed for libsignal); ADR 0004 (graph); ADR 0005 (web).
- Open work, not built yet (milestone M6): versions, provider and duplicate-crate policy; the security review of the binding (B1 to
  B10); commit ordering, resync and size limits for network-fed MLS objects (C4 and C5).
