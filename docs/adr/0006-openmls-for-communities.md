<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0006 — OpenMLS for communities: provider, storage, credential binding and conditions

- Status: **Proposed.** OpenMLS as the engine for communities is decided (spec §1 and the studio handbook). Its
  provider, its storage route, the ciphersuite, the binding certificate and the conditions of section 2 are the
  technical-director's recommendation and stay recommendations until review card PS-187 resolves blockers B1 to B10. The credential binding (2.4) is a custom construction (spec §9), and the
  security review of PS-018 found blockers B1 to B10 in it; the ADR moves to **Accepted** only when review card
  PS-187 has resolved them (the list is in 2.4, "Required before Accepted"). Versions are fixed at the start of
  phase 3 by card PS-083, which amends this ADR.
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S4 report of CE-PS004 · Reviewer: code-reviewer (card PS-018);
  security-lead for 2.4
- Spec: `docs/architecture/v1-design.md` §1 (crypto for communities), §2.1 (`store`), §3.1, §3.2, §7.4 step 3,
  §8 (S4), §9 (custom constructions, audited crypto)
- Inputs: spike S4 report (primary), S2 §5 (libsignal secret types), spec §3.13 (`AccountId`, rules for secret
  types), ADR 0005 (web), ADR 0004 (crate graph)
- Evidence: spike code `spikes/s4/` (studio-internal, throwaway; 4 tests plus 3 ignored scale tests; reproduce
  command and cold time in section 8)

## 1. Context

Spec §1 chooses OpenMLS for communities of thousands of members, "with the credential signed by the libsignal
identity". Spec §0 requires audited crypto. S4 asks three questions (audit status, storage API, binding the
credential to the libsignal identity) and ends PASS WITH CONDITIONS.

Facts (S4; versions: `openmls` 0.9.2, `openmls_traits` 0.6.0, `openmls_rust_crypto` 0.6.0,
`openmls_basic_credential` 0.6.0, `openmls_sqlite_storage` 0.3.0, SQLCipher 4.6.1, libsignal `v0.105.4`):

| # | Fact |
|---|---|
| M1 | An independent audit exists (SRLabs, funded by the Sovereign Tech Agency, report v1.2, 11 March 2026) of the crates `openmls`, `openmls_traits` and `openmls_basic_credential` **up to commit `a3402f2` of 22 October 2025**. It explicitly excludes the crypto and storage providers and any client or delivery service. Result: 8 issues (0 critical, 1 high, 3 medium, 2 low, 2 informational); S1-3 (state and storage can desync) is acknowledged, not fixed; S0-1 (unbounded allocation) is a risk accepted upstream. |
| M2 | Seven advisories in about 13 months, three of them in the 8 weeks after the audit (for example GHSA-gc79-23g3-8g52, unbounded recursion decoding nested extensions, High). Code after the audited commit is unaudited. |
| M3 | `openmls_rust_crypto` and `openmls_sqlite_storage` have no audit. `hpke-rs` lacked an all-zero X25519 shared-secret check (reported February 2026); version 0.7.0 rejects it (read in source). `openmls_libcrux_crypto` is pre-release (versions below 0.1) with no audit and disputed third-party findings. |
| M4 | `StorageProvider` is a 72-method typed key/value trait with no transactions. The upstream SQLite provider runs unchanged on a SQLCipher-keyed `rusqlite::Connection` (file opaque without the key, group survives restart). OpenMLS mutates the in-memory group even if a storage write fails, so a failed write needs a rollback **and** a reload of the group. The bundled SQLCipher build reports `cipher_memory_security` off by default. The upstream crate does not support wasm32. |
| M5 | One identity key is shared by all devices (spec §3.1), but RFC 9420 §7.3 requires a unique `signature_key` per member leaf, and libsignal's XEdDSA signatures carry the Edwards sign bit in the top bit of byte 63, which an RFC 8032 Ed25519 verifier rejects when it is 1. So the identity key cannot be the MLS signing key. |
| M6 | OpenMLS does not look into credentials (RFC 9420 §5.3.1 makes the application responsible). A KeyPackage carrying someone else's credential on the wrong key is accepted by `add_members`. |
| M7 | Commit sizes: about 1 to 2 KB at steady state (fit: about 520 B plus 117 B per tree level), but the first commit after a bulk add is linear (83 B per member). Welcome about 480 B per existing leaf. Persisted tree about 1.4 KB per member with the JSON codec. Leaves are devices, not accounts. |
| M8 | MLS needs all members to apply commits in one agreed order per epoch; Pigeon has no central server. S4 did not design this. |
| M9 | Linking libsignal and OpenMLS puts two major versions of several crypto crates in one graph (`curve25519-dalek` 4.1.3 and 5.0.0, `x25519-dalek`, `sha2`, `hkdf`, `hmac`, `digest`, `aes`, `signature`, `rand`, `rand_core`). |

## 2. Decision

### 2.1 Use OpenMLS for communities (phase 3)

S4 found it fit, with the conditions of 2.6. The alternatives named by S4 stay as fallbacks if a condition fails:
(a) libsignal pairwise fan-out for communities up to a few hundred members, (b) libsignal sender-key groups,
(c) OpenMLS with the libcrux provider after it has an audit. None of them was tested in S4.

### 2.2 Provider, ciphersuite, versions

- Crypto provider: **`openmls_rust_crypto`** (RustCrypto). `openmls_libcrux_crypto` is not used until libcrux
  reaches 0.1 and has an audit.
- Ciphersuite: **`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`** (RFC 9420 code point 0x0001, the
  mandatory-to-implement suite). The group's ciphersuite is part of the binding certificate (2.4).
- Versions: exact pins (`=`) of `openmls` 0.9.x and the matching provider, credential and storage crates, chosen
  on the day phase 3 starts. S4 tested 0.9.2. The spike is re-run against the pinned version first (condition C1).
- `cargo-deny` runs with `advisories` on, and the workspace tracks the OpenMLS advisory list.

### 2.3 Storage

- **Native** (desktop, CLI, SDK, bots): the upstream `openmls_sqlite_storage` on the SQLCipher connection that
  `crates/store` owns. `crates/store` and the provider must use the same `rusqlite` major (0.37 at S4). One
  database, one transaction scope: libsignal state and MLS state in the same file, so one transaction covers
  "session advanced and epoch advanced".
- **The crypto library of `store` outside `pigeon-crypto` (ADR 0004 section 6, card PS-237).** `crates/store` enables
  the `rusqlite` feature `bundled-sqlcipher-vendored-openssl`, which builds OpenSSL (`openssl-src`) and links it
  (`openssl-sys`) under `libsqlite3-sys`. It is allowed for one reason, SQLCipher page encryption, and only there:
  store code never calls OpenSSL directly (no `openssl*` dependency of `store`, enforced by `Rule::Crypto`; the
  workspace lint `unsafe_code = "forbid"` blocks hand-written FFI to libcrypto), the database key comes from
  `pigeon-crypto` as a `PRAGMA key` statement, and `just guards` walks the dependency closure of every other crate
  so that no second path to OpenSSL appears (`tools/guards/crypto-exceptions.txt`; the only other entries are the
  `libp2p` transport toolkits of `node` and `sdk`, ADR 0004 section 6).
- **The source carrier of SQLCipher (PS-1196).** `libsqlite3-sys` takes the SQLCipher and `SQLite` C sources from the
  crate `sqlcipher-src` (420.0.0: SQLCipher 4.20.0 on `SQLite` 3.54.1), and no new cryptographic toolkit is linked:
  `sqlcipher-src` also carries the libtomcrypt sources, but the native build does not compile them (the
  vendored-OpenSSL arm of the `libsqlite3-sys` build script is taken, `PRAGMA cipher_provider` reads `openssl`, and a
  store test pins it). Its licence is `MIT AND BSD-3-Clause AND blessing AND WTFPL`; `deny.toml` carries one exception
  for this crate for `blessing` and `WTFPL`. The `rusqlite` feature of the SQLCipher route for `wasm32` would compile
  libtomcrypt: it is not built in v1 (no `wasm32` build of `pigeon-store`), and building the store for `wasm32` needs an
  amendment of this ADR first. The linked `SQLite` is pinned by a test that reads `sqlite_version()` (3.54.0 or later,
  RUSTSEC-2026-0459).
- `crates/store` sets `PRAGMA cipher_memory_security = ON` explicitly and a CI test asserts a non-empty
  `cipher_version` (the SQLCipher feature wins by Cargo feature unification today, which is an accident to pin).
- **Unit of work** is the only way to call a mutating OpenMLS function: `BEGIN IMMEDIATE`, the operation,
  `COMMIT`; on error `ROLLBACK`, drop the `MlsGroup` and `MlsGroup::load` again (M4).
- One store thread (actor) owns the connection: `Connection` is `Send` but not `Sync`.
- `PRAGMA secure_delete`, WAL policy and the number of past epochs kept are decided by the local-protection card
  (PS-021), because old pages weaken forward secrecy against device compromise (security-lead decision).
- **Web**: the upstream crate does not build for wasm32. Communities on the web need an own `StorageProvider`
  over the `store` trait (about 72 mechanical methods, `openmls_memory_storage` as the model: S4 option B) or a
  snapshot to encrypted IndexedDB (option C, whole state rewritten on each change, fine for small groups only).
  The choice is made with the web `store` adapter (spec §2.2.2 gate G4); until then communities are desktop-only.

### 2.4 Credential binding to the libsignal identity (custom construction)

Frozen as designed and tested in S4; the byte layout is the one the security-lead reviews.

- Each device generates its own MLS signature key `SK_dev` (Ed25519, stored through the storage provider inside
  SQLCipher). It is unique per device, which satisfies RFC 9420 §7.3.
- The identity key `IK` signs a **152-byte binding certificate**, big-endian:

  ```
  version(1)=1 | IK_pub(33) | device_id(4) | ciphersuite(2) | not_before(8) | not_after(8) | SK_dev_pub(32) | XEdDSA_sig(64)
  signed message = "pigeon.mls-binding.v1" || 0x00 || (all bytes before the signature)
  ```
- The MLS credential is a `BasicCredential` whose identity field is that blob. `AccountId` is the one fixed by
  spec §3.13.7.
- **Every member runs the same check on every credential** that enters a group, in this order:
  1. length at most 256 and exactly 152, version 1, before any other parsing;
  2. `SK_dev_pub` in the certificate equals the signature key of the MLS leaf that carries it;
  3. the ciphersuite equals the group's;
  4. `PublicKey::deserialize(IK_pub)` and libsignal's `PublicKey::verify_signature` over the domain-separated
     message (never an Ed25519 library: M5);
  5. `not_before <= now <= not_after`;
  6. `(AccountId, device_id)` is not revoked in the latest valid `DeviceList` (a revocation always wins, spec §3.1).
- **Where the check runs** (RFC 9420 §5.3.1, mapped to the 0.9.2 API): every KeyPackage before `add_members`;
  every member of the tree from a Welcome before `into_group`; every received commit through
  `StagedCommit::credentials_to_verify()` before `merge_staged_commit`; external commits and resync joins.
- A leaf that appears with a new `IK_pub` for an already verified account is an identity change and blocks like
  F09 (spec §3.2).
- The domain string `pigeon.mls-binding.v1` is to be entered in the registry of identity signing domains
  (card PS-090) and must be shown not to collide with any libsignal signing context (a libsignal message starts
  with a key-type byte; ours starts with ASCII `p`, 0x70).

Open values (not decided by the spec, the user or a spike; **not invented here**): the certificate lifetime
(S4 used 90 days in its tests and proposes at most 90 days), the refresh policy, the maximum leaf lifetime that
RFC 9420 §7.2 asks the application to set, and whether members drop or only queue a `Remove` for commits from
an already revoked leaf (RFC 9420 §5.3.2 leans to tolerance). They go to the security-lead review.

**Required before Accepted (blockers B1 to B10 of the PS-018 security review; owner: review card PS-187, which
resolves them in this section and moves the ADR to Accepted).** They are not solved here. The numbering follows the
order of the acceptance criterion of PS-187; the security-lead may renumber when resolving them.

| # | Blocker |
|---|---|
| B1 | Parsing of `IK_pub`: the identity key enters only through the canonical `IdentityPublicKey` type of spec §3.13.7 (exact length, type byte, canonical encoding), never as raw bytes |
| B2 | The check "active in the latest valid `DeviceList`" uses an allow-list and fails closed, with a freshness bound on the list; today step 6 is a revocation deny-list |
| B3 | Lifetime and clock skew: the encoding of `not_before` and `not_after`, the skew tolerance, and a maximum validity enforced by the verifier, not only by the issuer |
| B4 | Behaviour for expired and revoked leaves already in a group |
| B5 | Behaviour for commits made by an already revoked leaf (drop or queue a `Remove`) |
| B6 | A cost cap for verifying a Welcome, which carries one binding certificate per existing leaf (M7) |
| B7 | A domain-collision test for `pigeon.mls-binding.v1` against libsignal signing contexts **and** against Pigeon's own signed records |
| B8 | A threat note for a compromised device, whose `IK` can mint certificates for new MLS leaves (section 3) |
| B9 | Strict Ed25519 verification for `SK_dev` signatures (no malleable or non-canonical encodings) |
| B10 | Checks on `GroupInfo` for external commits and resync joins |

### 2.5 Wording of the audit claim

Spec §0 says "audited crypto". For MLS that is true only for the protocol core at an older commit (M1). Documents,
the UI and the README say: "the OpenMLS protocol core had an independent audit (SRLabs, 2026); the providers,
the storage and Pigeon's credential binding are not audited." Spec §9 carries this sentence.

### 2.6 Conditions (each one has an owner)

| # | Condition | Owner |
|---|---|---|
| C1 | Pin the latest 0.9.x patch at the start of phase 3 and re-run `spikes/s4` against it | PS-083 |
| C2 | Security-lead reviews the binding (2.4) and the provider choice, including whether to commission an external review of provider plus binding (the audit excluded both) | security-lead, before phase 3 coding |
| C3 | Unit of work plus reload is the only way to mutate groups (2.3) | the phase-3 `crates/store` card |
| C4 | Size limits on every network-fed MLS object (KeyPackage, commit, proposal, Welcome, GroupInfo) are checked **before** OpenMLS parses it, with values in the validated config file. The values are not in the spec: they are an open decision for phase 3 (**needs-decision**). Our credential has a hard cap of 256 bytes | phase-3 node and `core` cards |
| C5 | A commit ordering and resync design exists before phase 3 coding (M8): for example a per-community sequencer held by the owner node or by an administrator quorum (spec §4.6), plus an external-commit resync. Spec §4.5 object limits must allow the Welcome and tree sizes of M7, or the tree is stored in a swarm and referenced by hash | phase-3 design card |
| C6 | Duplicate-crate policy: exact `cargo-deny` `skip` entries for the libsignal and OpenMLS pairs of M9, all confined to `crates/crypto` (spec §3.13.5 rule 9 style) | PS-083 |

## 3. Consequences

Positive:
- Communities of thousands with log-size commits at steady state; the credential check is offline-verifiable.
- No new storage code for native; the same SQLCipher file and transaction scope as libsignal.

Negative / accepted:
- Provider, storage and the binding are unaudited as a stack (M1, M3); the claim in 2.5 must be used verbatim.
- Compromise of one device means compromise of `IK`, which can mint certificates for new MLS leaves (a consequence
  of the shared identity of spec §3.1, not new; it removes device-level containment for communities).
- Every community member sees every other member's full `IK_pub` and `device_id`, so device counts per account
  leak to the whole community (same class as the accepted risk in spec §9).
- The first commit after a bulk add or a rebuild after mass removals is linear in the group size (M7); joining
  costs O(N) bytes (about 0.5 to 1 MB at 1 000 to 2 000 leaves, several MB at 10 000).
- The commit-ordering problem (M8) is open; phase 3 cannot start coding before C5.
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

## 5. Follow-ups

Existing: PS-083 (versions, provider, duplicate-crate policy); PS-090 already lists `mls-binding` in its signing-domain registry. Cards created by the producer from this ADR:

| Card | Title | Owner | Points |
|---|---|---|---|
| PS-187 | Security review of the MLS credential binding (B1 to B10, C2); moves this ADR to Accepted | security-lead | 3 |
| PS-193 | Community commit ordering and resync design (C5) and size limits for network-fed MLS objects in the validated config (C4; needs the values) | technical-director, node-engineer | 3 |

## 6. References

- S4 report (studio-internal): sections 2 (audit), 3 (storage), 4 (binding), 5 (scale), 7 (conditions).
- SRLabs, "OpenMLS Security Assurance Assessment" v1.2, 2026-03-11: https://blog.openmls.tech/SRL-OpenMLS_security_assurance_assessment.pdf
- OpenMLS advisories: https://github.com/openmls/openmls/security/advisories
- RFC 9420 (§5.3.1, §5.3.2, §7.2, §7.3): https://www.rfc-editor.org/rfc/rfc9420.html · RFC 9750: https://www.rfc-editor.org/rfc/rfc9750.html
- spec §3.13.7 (`AccountId`), §3.13.5 rule 9 (duplicate crates); ADR 0004 (graph); ADR 0005 (web).

## 7. Compliance with the card

- Criterion 1, item "OpenMLS": sections 2.1 to 2.6.
- Criterion 2: decision-log row, the §9 audit-claim sentence and the S4 row of spec §8 (amendment log below).

## 8. Reproduce

As in S4 section 6.1: the pinned, read-only command (rust image `sha256:48b7f435…50af5b8`, spike mounted read-only,
throwaway volumes with your own prefix, `CARGO_BUILD_JOBS=2`) runs `cargo test --locked -- --nocapture`
(4 passed, 3 ignored). Cold time measured by TD-PS089 on 2026-10-22: 2 min 37 s; the `--ignored` scale run adds about 3 minutes.

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written |
| 2026-10-23 | PS-018 (rework) | Status Proposed as a whole; blockers B1 to B10 listed as required before Accepted (card PS-187); follow-ups mapped to PS-187 and PS-193 |
| 2026-10-29 | PS-745 | Status wording only: the engine (OpenMLS for communities) is decided in the spec and the handbook; provider, ciphersuite, storage and the binding certificate stay recommendations until PS-187 and B1 to B10. No value changes |
