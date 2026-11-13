<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0012 — Crypto agility and the post-quantum roadmap

- Status: **Accepted** (2026-10-29). Two parts are custom constructions or new rules, flagged for security-lead review
  (spec §9): the migration rules (2.1 to 2.4) and the post-quantum community layer of 2.7.3. The values this ADR
  needs are decided in section 5 (Q1 to Q7); none is invented here.
- History: the decision log of section 11.
- Date: 2026-10-23
- Author: TD-PS227 (technical-director) · Reviewer: security-lead (card PS-227)
- Spec: `docs/architecture/v1-design.md` §1 (crypto for 1:1 and for communities), §3.1 (identity), §3.2 (devices),
  §3.5 (recovery: rotating the identity is a new account), §4.4 (history key), §8 (S1, S4), §9 (custom constructions,
  audited-crypto claim)
- Inputs: ADR 0001 (labels, `AccountId`, registry [A4]), ADR 0002 (wrap header, parameter upgrade), ADR 0006 (OpenMLS,
  ciphersuite 0x0001, binding certificate), ADR 0008 (factor kinds), ADR 0011 (signing domains), spike S4 report,
  the libsignal pin `v0.105.4`, and the user decision of 2026-10-23: even if OpenMLS has no officially supported
  post-quantum ciphersuite, the project wants a post-quantum alternative for communities.
- Evidence: primary sources read on 2026-10-23 (section 8); the pinned libsignal and the SPQR crate read in the cargo
  volumes (`pigeon-cargo-git`, `pigeon-cargo-registry`); the crates `openmls` 0.9.2, `openmls_traits` 0.6.0,
  `openmls_rust_crypto` 0.6.0, `openmls_libcrux_crypto` 0.4.0 and the RustCrypto crates `ml-dsa` 0.1.1, `slh-dsa`
  0.2.0-rc.5, `ml-kem` 0.3.3 and `x-wing` 0.1.1, downloaded from crates.io and read; and two throwaway measurement
  programs run inside `./dev` (appendices A and B; their output is in section 3). The programs are not part of the
  product and are never imported by it.

## 1. Context

### 1.1 The question

The v1 formats are being frozen now (identity records, wrap formats, signing domains, the MLS binding). Every one
carries a version, but nothing says how a version 2 replaces a version 1 without breaking an account or a network,
or what the project does about quantum computers. Two different quantum threats need two different answers:

- **Harvest now, decrypt later (confidentiality).** An attacker records ciphertext today and decrypts it when a
  quantum computer exists. The defence is a post-quantum key agreement, in hybrid with a classical one, *before* the
  traffic is recorded. This is the urgent threat for message content.
- **Forgery (authentication).** An attacker with a quantum computer computes a private key from a public key and
  signs as its owner. It needs the computer at the time of the forgery, so it cannot be done to past traffic. The
  defence is a post-quantum or hybrid signature, rolled out before such a computer exists. NIST's transition plan
  (NIST IR 8547, initial public draft, November 2024; the NIST page read on 2026-10-23 lists no final version) says
  in its Table 2 that ECDSA, EdDSA and RSA at 112 bits of strength are deprecated after 2030, and that all of them,
  including those at 128 bits or more (Ed25519 is one), are disallowed after 2035; it expects hybrid solutions to be
  temporary measures (§3.2).

### 1.2 Facts (each one read in a primary source)

| # | Fact | Source |
|---|---|---|
| F1 | The pin `v0.105.4` (commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d`) is the latest libsignal release listed on 2026-10-23 (dated 22 Oct). | GitHub releases page; `Cargo.toml` |
| F2 | PQXDH at the pin uses **Kyber1024 as in NIST PQC round 3**, not the final ML-KEM: `rust/protocol/src/kem/kyber1024.rs` calls `libcrux_ml_kem::kyber1024`, the libcrux module documented "Kyber 1024 (NIST PQC Round 3)", the key type byte is `0x08` and the KDF label is `WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024` (`pqxdh.rs`). The final FIPS 203 ML-KEM-1024 exists in the same crate as key type `0x0A`, behind the libsignal cargo feature `mlkem1024`, which is off. The card text "ML-KEM prekeys" is therefore not exact for v1. | `pigeon-cargo-git` `libsignal-2a193a9867decbc4/b2a5c30`; `libcrux-ml-kem-0.0.10/src/lib.rs` |
| F3 | The pin already has a **post-quantum ratchet**. `rust/protocol/src/triple_ratchet.rs` combines the Double Ratchet with SPQR (`spqr` 1.6.0, tag `v1.6.0` in the libsignal `Cargo.toml`), and `ratchet.rs` starts every session with `version: V1, min_version: V1` and the comment "Require that all clients speak SPQR". SPQR uses an incremental ML-KEM-768 (`spqr` `Cargo.toml`: `libcrux-ml-kem` features `incremental`, `mlkem768`). The spec's "Double Ratchet" (§1, §3.2) is the Triple Ratchet in practice. | `ratchet.rs`; `SparsePostQuantumRatchet` checkout `06959b4`; Signal blog 2025-10-02 |
| F4 | libsignal refuses downgrades by itself at the pin: starting a session reads `bundle.kyber_pre_key_public()?` (no Kyber prekey, no session); an incoming first message with the pre-Kyber version 3 is refused with "X3DH no longer supported" (`session.rs`); SPQR refuses a message below `min_version` (`spqr` `lib.rs`, `Error::MinimumVersion`) and negotiates a version down only while the state is still negotiating. `SessionUsabilityRequirements::{EstablishedWithPqxdh, Spqr}` exist for callers that want to refuse older sessions already stored. **No Pigeon code uses them** (searched `crates/` and `apps/`). | `session.rs`, `protocol.rs`, `state/session.rs`; `spqr/src/lib.rs` |
| F5 | Signal's own text states the limit of PQXDH: "Authentication in PQXDH is not quantum-secure" (§4.1) and it "is not designed to provide protection against active quantum attackers" (§4.8). Prekey signatures are XEdDSA. | https://signal.org/docs/specifications/pqxdh/ |
| F6 | OpenMLS 0.9.2 / `openmls_traits` 0.6.0 contain post-quantum ciphersuites behind the cargo feature **`draft-ietf-mls-pq-ciphersuites`**, forwarded by `openmls`, `openmls_rust_crypto` 0.6.0 and `openmls_libcrux_crypto` 0.4.0 (changelog of 2026-08-25, PRs #2046 and #2118: "behind the `draft-ietf-mls-pq-ciphersuites` feature flag"; draft v5). The feature is off by default. The enum has 10 such suites with **provisional code points** (for example `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` = `0x004F`, `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` = `0x0051`). Three of the draft's suites (TBD3 to TBD5, the `MLKEM768P256` and `MLKEM1024P384` hybrids) are "currently not supported because there are no implementations". | `openmls_traits-0.6.0/src/types.rs`; changelogs |
| F7 | The two providers support **different** suites: `openmls_rust_crypto` (our provider, ADR 0006 §2.2) supports the hybrid ML-KEM-768 + X25519 suites, the pure ML-KEM suites and the ML-DSA suites, but **not** `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (`0x004D`); `openmls_libcrux_crypto` supports only `0x004D` among the post-quantum ones. ADR 0006 M3 says `openmls_libcrux_crypto` is "below 0.1"; it is now 0.4.0 (2026-08-25). | `provider.rs`, `crypto.rs` of the two crates; crates.io |
| F8 | **The post-quantum primitives are already in the S4 dependency graph.** `openmls_rust_crypto` 0.6.0 depends unconditionally on `ml-dsa` 0.1 and enables `hpke-rs` features `hazmat`, `serialization`, `experimental`; `hpke-rs-rust-crypto`'s `experimental` pulls `ml-kem` and `x-wing`. `spikes/s4/Cargo.lock` contains `ml-dsa` 0.1.1, `ml-kem` 0.3.3 and `x-wing` 0.1.1 although the pq feature is off. | `Cargo.toml` of the crates; `spikes/s4/Cargo.lock` |
| F9 | The README of each of `ml-dsa`, `slh-dsa`, `ml-kem` and `x-wing` says "The implementation contained in this crate has never been independently audited!". `ml-dsa` 0.1.1 (FIPS 204 final) was released 2026-06-05; `ml-kem` 0.3.3 (FIPS 203 final) 2026-10-17; `x-wing` 0.1.1 matches "draft RFC version 06" (2026-10-01); `slh-dsa` (FIPS 205) has as its latest version a release candidate (`0.2.0-rc.5`, 2026-04-28). `ml-dsa` signs from a 32-byte seed (`SigningKey::from_seed`) and verifies with a context string (`verify_with_context`). | READMEs and sources in the crates |
| F10 | IETF: `draft-ietf-mls-pq-ciphersuites-06` (R. Mahy, R. L. Barnes, 2026-07-21, expires 2027-01-22), datatracker state "Submitted to IESG for Publication", standards track. It defines 11 suites, still with placeholder values `TBD1` to `TBD11`; no code point is registered. Eight use a traditional signature (Ed25519 or ECDSA) and "provide authenticity against classical attacks only ... only post-quantum confidentiality"; three use ML-DSA-44, -65 and -87. The hybrid KEM is ML-KEM-768 + X25519 (KEM code point `0x647a`, which `hpke-rs` 0.7.0 names `XWingDraft06`). The predecessor `draft-mahy-mls-xwing` expired. | https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.txt |
| F11 | RFC 9420 §8.4 allows injecting an external PSK into the key schedule "if the external group key establishment mechanism provides stronger security against classical or quantum adversaries"; §8 (Figure 22) shows `joiner_secret → KDF.Extract(psk_secret) → welcome_secret, epoch_secret → init_secret` so an epoch secret depends on the PSK and on the previous `init_secret`. §11.2 and §12.1.5 define **ReInit**: a group moves to a new ciphersuite by creating a new group linked by a resumption PSK. OpenMLS 0.9.2 has `propose_pre_shared_key` (non-resumption PSKs). | RFC 9420; `openmls-0.9.2/src/group/mls_group/proposal.rs` |
| F12 | libp2p negotiates the secure-channel protocol first, over an unauthenticated multistream-select, and the muxer and stream protocols afterwards over the encrypted channel. | https://github.com/libp2p/specs/blob/master/connections/README.md |
| F13 | The identity key and the history key (`pigeon.identity.v1`, `pigeon.history.v1`) are derived by HKDF-SHA256 from a seed with 330.9 bits of entropy (ADR 0001 §2.3). Local protection is Argon2id, HKDF-SHA256 and AES-256-GCM (ADR 0002, spec §3.3). | ADR 0001, ADR 0002 |
| F14 | Measured sizes and times of the OpenMLS suites and of the signature and KEM primitives are in section 3. | appendices A and B |

### 1.3 Where v1 is exposed (inventory)

| Surface | Primitive today | Harvest now, decrypt later | Forgery by a future quantum computer |
|---|---|---|---|
| 1:1 messages | PQXDH (X25519 + Kyber1024 round 3) then Triple Ratchet (X25519 + SPQR ML-KEM-768) | **Protected** (F2, F3) | Open: identity key and prekey signatures are XEdDSA (F5) |
| Device linking (seed in a libsignal session, spec §3.2) | The same session | **Protected**: the seed travels inside a PQXDH session | Open (authentication is the safety number) |
| Small groups on libsignal (phase 2) | Pairwise sessions, possibly sender keys | Protected for the distribution of keys inside pairwise sessions (assumption: the design card keeps that); sender-key chains are symmetric | Open |
| Communities (OpenMLS, ciphersuite 0x0001, ADR 0006) | HPKE with DHKEM X25519 in every Welcome and every commit | **Not protected.** A recorded Welcome and recorded commits let a quantum attacker derive every later epoch secret | Open: Ed25519 leaf keys and XEdDSA binding certificates |
| `IdentityDoc`, `DeviceList`, `Profile` (in code) and governance operations (M3, not yet in code) | XEdDSA and ML-DSA-65, both required (2.8, Q7) | n/a (public or signed data) | **Protected** once a contact has pinned the account ML-DSA-65 key; at first sight the pin is trust on first use (2.8, "What it does not give") |
| Handle entries, mailbox proofs | XEdDSA | n/a (public or signed data) | Open (`HandleEntry` stays classical, Q6; device authentication keys stay XEdDSA, 2.8) |
| History and account state in swarms | AES-256-GCM under a key from HKDF-SHA256 (spec §4.4) | **Protected** (symmetric 256 bit: Grover leaves about 128 bits) | n/a |
| Local data (SQLCipher, wraps) | AES-256, Argon2id, HKDF-SHA256 | Protected | n/a |
| Transport (libp2p Noise or TLS, `pnet`) | X25519 | Open for metadata only: content is end-to-end encrypted | Open (active attacker) |

Consequence for the roadmap: the only content-confidentiality gap in v1 is **communities**; everything else is a
signature or metadata question.

## 2. Decision

### 2.1 Rules of crypto agility (AG1 to AG9)

These rules apply to every construction in 2.2 and to every one a later ADR adds. They extend, and do not replace,
the rules of ADR 0001 [A4] and [A5] and ADR 0011 §2.1.

- **AG1. The version is inside the authenticated bytes.** A construction carries its version in bytes that its own
  authenticator covers: the AEAD additional data, the signed message (the domain), the HKDF `info`. A version that
  sits outside them (a cleartext selector, a parser byte) only chooses a parser and is never used for a security
  decision.
- **AG2. A definition never changes.** A change is a new string, byte value or enum member with a new row in the
  registry; a retired value stays registered (ADR 0001 [A4], ADR 0011 §2.1).
- **AG3. Every verifier has a floor.** For each construction the reader has a minimum accepted version, a constant
  or a validated configuration value. Accepting below the floor is a defect. The floor only goes up; raising it is a
  decision-log row and a release note.
- **AG4. Writers write the newest, readers read from the floor to the newest.** The span between the floor and the
  newest version a release can read is the **coexistence window**. A window has three states, recorded in the
  decision log: *introduced* (readers accept v2, writers still write v1), *current* (writers write v2, readers accept
  both) and *closed* (the floor is v2).
- **AG5. Negotiation is never unauthenticated.** A peer's capabilities are read from a signed record (`IdentityDoc`,
  `DeviceList`, a KeyPackage, a community policy), from inside an already authenticated channel, or from the
  protocol that owns the negotiation (libsignal, SPQR). The chosen version is the highest both sides support that is
  not below either floor. If there is none, the operation is refused; there is no fallback to an unversioned or
  weaker form. libp2p's choice of the secure-channel protocol is the one unauthenticated step (F12); every secure
  channel Pigeon enables must therefore be as strong as the others, and a card that enables a weaker one says so.
- **AG6. A format ratchet per subject.** Once a verifier has accepted a valid object of version *n* for a subject (an
  account, a session, a community), it refuses version *m < n* for that subject afterwards. The ratchet is stored with
  the subject's pinned data and cleared only by an explicit user action (re-verification, leaving the community). The
  first object seen for a subject is trusted at whatever version it has, bounded by the floor (a trust-on-first-use
  gap that is written down, not hidden).
- **AG7. Hybrid before replacement.** A new asymmetric family enters as a hybrid: the classical and the post-quantum
  part must both verify (signatures) or both contribute to the key (agreement). A classical-only form is retired by a
  decision-log row, not by the migration of the day, and not before the post-quantum part has had an external review.
- **AG8. Cost is budgeted before a version ships.** A new version states its size and CPU cost against the limits of
  the spec (section 3 shows why: a post-quantum KeyPackage is 6 times larger and a Welcome 5.6 times larger).
- **AG9. Old and new are both tested.** Every version in the registry has a frozen vector, and every floor has a test
  that an input below it is refused (a negative control that fires). A guard (card PQ-1) keeps the registry in 2.2
  and the code in step, in both directions, in the pattern of ADR 0011 §2.5.

### 2.2 Registry of versioned constructions and how each one gets a v2

"Window" is the coexistence window of AG4. Its lengths are decided (section 5, Q1: local formats 24 months, network objects their lifetime plus 30 days, protocol ids 180 days); the rule is
that a window is not closed before every live object of the old version has had the chance to be rewritten.

| # | Construction and its version carrier | How a v2 is introduced | Coexistence and downgrade protection | Forces a new account? |
|---|---|---|---|---|
| V1 | Seed derivations: HKDF `info` `pigeon.identity.v1`, `pigeon.history.v1` (ADR 0001 §2.3) | A new label (`pigeon.history.v2`) from the **same seed**. For the history key: re-encrypt the objects (V13). | Local: no negotiation. Readers hold both keys until the rewrite finishes; the object header names the key version (AG1). | `pigeon.identity.v2`: **yes**, see 2.4. `pigeon.history.v2`: no. |
| V2 | `AccountId` prefix `pigeon.account-id.v1` and the canonical key form (ADR 0001 §2.9) | Not migrated in place. | `AccountId` is the primary key of every record; a second form would be a second account. | **Yes** (2.4). |
| V3 | Local-protection labels `pigeon.unlock*.v1`, `pigeon.factor.*.v1`, factor kind bytes (ADR 0002 §2.6, ADR 0008 §2.8) | New label or new kind byte, new registry row (A7). | Local. The kind and mode are in the wrap's AAD; a tier never downgrades silently (ADR 0008). | No. |
| V4 | Wrap format: `FORMAT_VERSION` 1, mode, kind, flags, and the Argon2 header `alg` = 1 (ADR 0002 §2.3, `crates/crypto/src/local_protection/format.rs`) | A new format version, or a new `alg` id for a new KDF shape (ADR 0002 §2.3 already says "a later `t` is a new `alg` id"). Re-wrap on unlock (ADR 0002 §2.5). | Local. Version, mode, kind and flags are in the AAD. The reader accepts [floor, newest]; the writer writes the newest. Restoring an older complete file is not detectable (ADR 0002 R7, accepted). | No. |
| V5 | Identity-key signing domains `pigeon.<purpose>.vN`, kind byte (ADR 0011 §2.2); also `pigeon.linking-bundle.v1`, signed by the **temporary** identity key of a linking invitation, classical only (spec §3.8.2; the reason, a bundle lives for minutes, is in ADR 0025 §2.3) | A new domain for the new record format (`pigeon.device-list.v2`); records are already dual-signed from v1 (2.8), so a v2 domain is for the next change. | Capability: the record's `format` is its domain version. Format ratchet per account (AG6): after a valid `v2` `IdentityDoc`/`DeviceList` is seen, `v1` of the same account is refused. The monotonic record `version` counter is separate from the format and keeps its meaning. | No. |
| V6 | Device-auth-key domains `pigeon.mailbox-get.v1`, `pigeon.mailbox-register.v1` (both **retired** by ADR 0021 §2.10: still registered, never signed again), `pigeon.device-bundle.v1`, `pigeon.prekey-batch.v1` (the last two: ADR 0014 §2.6 and §2.12, in `crates/proto/src/directory.rs`), `pigeon.session-binding.v1` (ADR 0011 §2.6), `pigeon.intro-read.v1` (ADR 0021 §2.7) and `pigeon.linking-close.v1` (the temporary device key's close proof, spec §3.8.5), and `pigeon.linking-confirm.v1` (the temporary device key's confirm of its intro queue, spec §3.8.5), and `pigeon.intro-confirm.v1` (a device key's confirm of its own intro queue, ADR 0021 §2.7); and the domains of the two mailbox key kinds of ADR 0021 §2.10, `pigeon.mailbox-keys.v1`, `pigeon.mailbox-read.v1` and `pigeon.mailbox-confirm.v1` (mailbox key) and `pigeon.mailbox-put.v1` (mailbox write key) | New domains. | The node and the client both read the protocol id (V10); a node floor refuses `v1` once closed. For the two directory domains the stored floor row of a bundle (`version`) and of a prekey batch (`sequence`) keeps room for the signing-domain version, so the format ratchet of card PQ-3 can refuse `v1` after a `v2` was accepted (ADR 0014 §2.9); the batch is also bound to one node by its peer id. | No. |
| V7 | Hash prefixes of index keys `pigeon.handle-index-key.v1`, `pigeon.handle-name-key.v1` (spec §3.6.4) and of the swarm keys of the identity records and the device bundle `pigeon.identity-doc-key.v1`, `pigeon.device-list-key.v1`, `pigeon.profile-key.v1`, `pigeon.device-bundle-key.v1` (ADR 0014 §2.3 and §2.12), and the mailbox hash prefixes `pigeon.mailbox-id.v1` (the mailbox id, ADR 0021 §2.1) and `pigeon.intro-queue-key.v1` (the intro queue key, ADR 0021 §2.7) | A new prefix makes a **new key**: publish under both during the window, look up the new one first. | Handle entries: lifetime is 90 days (spec §1), so a window of at least one renewal cycle re-publishes every live entry. The four directory keys have no entry lifetime (ADR 0014 §2.10), so that argument does not apply: the window closes only when every live record and bundle has been re-published under the new key, and the card that introduces such a prefix must say how. | No. |
| V8 | Prekey bundle wire: `WIRE_VERSION` 1 and libsignal `KeyType` `0x08` (`crates/crypto/src/bundle_wire.rs`, ADR 0011 §2.3) | A bundle wire v2 with an explicit list of allowed KEM types (`0x0A` ML-KEM-1024 has the same 1569-byte serialized key length as `0x08`, so only the type byte and the canonical check change). Enabling `mlkem1024` first needs `0x0A` in ADR 0011 §2.4 and in `LIBSIGNAL_SIGNING_CONTEXTS`. Even when the feature is unified in for Track B (2.7.3 rule 3), the bundle allow-list stays `0x08` only until card PQ-15. | The Kyber prekey type is inside the identity-signed prekey message (the serialized key starts with its type byte), so it cannot be swapped. The bundle parser refuses every type not on its list. | No. |
| V9 | libsignal session: message version 4, PQXDH, SPQR `V1` (pin `v0.105.4`) | Taken with a pin bump (ADR 0001 §2.8 [A6] checklist). | libsignal's own rules (F4) plus a Pigeon floor: every session in use must satisfy both `EstablishedWithPqxdh` and `Spqr` (card PQ-2). A pin bump re-reads `min_version` and the usability flags. | No (identity key unchanged; sessions are re-established). |
| V10 | Protobuf package and libp2p protocol id (`pigeon.mailbox.v0`, `/pigeon/mailbox/0`, replaced without a window by `pigeon.mailbox.v1`, `/pigeon/mailbox/1`, ADR 0021 §2.12: v1 is a greenfield and `/0` is removed, not run side by side; `pigeon.directory.v0`, `/pigeon/directory/0`, ADR 0014 §2.1). The `/1` wire types are `pigeon_proto::mailbox_v1` (`crates/proto/proto/mailbox_v1.proto`): the registration record, the `Put` write proof, challenge purposes, `ReserveIntro`, `PutIntro`, `ReadIntro` and the timestamp refusal that names the node's time; spec §3.8.4 adds, inside `/1`, `PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking` and the challenge purpose `LINKING_CLOSE`; ADR 0021 §2.12 adds, inside `/1`, `ConfirmMailbox` (request field 12, response field 14) and `ConfirmIntro` (request field 13, response field 15) | A new package version and protocol id for any change of meaning; additive fields inside a version only. Inside `/1` a message is accepted only in its one canonical encoding (it must re-encode to the received bytes, as for `/pigeon/directory/0`), so a reader refuses a field it does not know instead of skipping it: an additive field ships with a reader update. `/0` is retired and removed: no protocol id, package or codec of it remains, and a node answers a dial to it as an unsupported protocol (ADR 0021 §2.12; `crates/node/tests/integration/mailbox_v0_retired.rs`). | The choice is made inside the authenticated, encrypted connection (F12). The client keeps a per-network `min_protocol_version` in the validated configuration (card PQ-4), one entry per protocol, so `/pigeon/directory/0` has its own floor next to the mailbox one (ADR 0014 §2.1, §4 and O2); a node that answers only the old id is refused once the floor is raised. | No. |
| V11 | MLS ciphersuite of a group (RFC 9420 §8.1, ADR 0006 §2.2) | **A group never changes suite in place.** A new community, or ReInit (RFC 9420 §11.2): a new group with the same members, linked by a resumption PSK. | KeyPackages state their suites; `add_members` refuses a KeyPackage of another suite; the community policy record (signed) names the required suite and a floor; a member refuses a Welcome whose suite is below the floor (card PQ-12). | No. |
| V12 | MLS binding certificate: version byte 1, 152 bytes, ciphersuite field (ADR 0006 §2.4) | A certificate v2 (variable length, signature-scheme id, hash of any post-quantum key) for suites that need it (2.7, card PQ-9). | The verifier reads the version first and refuses unknown values; the certificate names its ciphersuite and the group's must equal it; the format ratchet applies per community. | No. |
| V13 | History and account-state objects under `HistoryKey` (format fixed by ADR 0019: format version, cipher id and key version bytes at offsets 0 to 2, all in the AAD and the object-key `info`) | The object header carries the key version and cipher id (AG1); a new key version is re-encrypted in the background. | Local to the account. Readers keep both keys until the rewrite is finished, then the floor rises. | No. |
| V14 | Constructions with no format yet: membership certificate, join request, node-administration actions (ADR 0011 §2.2), governance operations | Follow AG1 to AG9 from their first version: a versioned domain, a floor and a signed capability. | As above. | No. |
| V15 | First-message frame (ADR 0011 §2.6): version byte `FRAME_VERSION` = 1 at offset 0, then the 64-byte CB1 binding, two records with 4-byte lengths and the payload (`crates/core/src/frame.rs`); it sits inside the padded Signal plaintext, so the version is inside the authenticated bytes (AG1) | A frame v2 is a new version byte and, if the binding changes, a new binding domain (ADR 0011 §2.1); the writer writes the newest, the reader accepts from its floor to the newest. | The reader floor and the newest are both 1: any other version is refused (`FrameError::UnknownVersion`). Frozen vector: `frame::tests::the_frozen_vector_is_what_encode_writes` (AG9). Size budget (AG8): 73 bytes of frame overhead plus the records, at most 64 KiB per record, and never below the 16 KiB bucket. | No. |
| V16 | Linking invitation (spec §3.8.3): the code's version prefix `psw1` (in the text, outside any signature, so it only chooses the parser, AG1); the `LinkingBundle` version byte `0x01` inside the bytes the domain `pigeon.linking-bundle.v1` signs; the fingerprint hash prefix `pigeon.linking-fingerprint.v1`; the provisioning payload version byte `0x01` and the step-3 reply version byte `0x01`, both inside the session-encrypted plaintext | A new code prefix (`psw2`) with a new bundle domain and fingerprint prefix for any change of the bundle; a new payload version byte for a change of the provisioning. The writer writes the newest; the reader accepts from its floor to the newest | No window is needed beyond the client update time: an invitation lives 120 s plus the grace (spec §3.8.5), so no old object outlives it. Floor and newest are both 1 today; a code, bundle or payload of any other version is refused before a field is read; a mismatch between two devices is a refusal, never a fallback (AG5). Frozen vectors for the bundle, the fingerprint, the code and the close proof (AG9) | No. |
| V17 | Device part of the libsignal address name: hash prefix `pigeon.device-address.v1`, the name `hex(AccountId) "." hex(SHA-256("pigeon.device-address.v1" \|\| device_auth_public_key (33)))` (ADR 0011 §2.6 decision S2; ADR 0001 [A4], A13; `crates/crypto/src/address.rs`). The name is the key under which each device stores its libsignal sessions; it is never sent and is outside the message MAC (ADR 0011 §2.6) | A new prefix `pigeon.device-address.v2` changes every address name, so no session stored under a v1 name is found under the new one. The card that introduces it either renames the stored session keys in one local migration on each device, or lets those sessions be re-established from the peer's bundle (`SessionNotFound`, the path a reused device id already takes, ADR 0011 §2.6). | Local to each device: no negotiation, and two devices of one account may differ, because nothing on the wire changes. During a rename the reader looks up the v2 name first and the v1 name second, the writer writes v2 only; the window closes by a floor that drops the v1 lookup. Frozen vector: `address::tests::the_device_key_hash_is_the_known_answer_of_the_prefixed_canonical_key` (AG9). | No (sessions are re-established at worst). |
| V18 | Short device fingerprint: hash prefix `pigeon.device-fingerprint.v1`, the first 10 bytes of `SHA-256("pigeon.device-fingerprint.v1" \|\| device_auth_public_key (33))` shown as 16 Crockford base32 symbols (ADR 0001 §2.10; `crates/crypto/src/device_fingerprint.rs`). **Display only**: nothing stores, sends, parses or compares it; the own-device notices and the Devices rows show it (ADR 0027 §2.4) | A new prefix `pigeon.device-fingerprint.v2` (ADR 0001 §2.10 rule 2; for example the `AccountId`-bound input that rule 3 keeps as the v2 option). | Nothing is read back, so there is no reader floor and no object to rewrite. The risk is **version skew**: the user compares the text a notice shows with the text on a device's own row, often on two devices of one account, and two devices on different versions show **different text for the same key**, a false mismatch that teaches the user to ignore mismatches. So, during the window, a v2 client either marks the version inside the text (so that texts of two versions are visibly not comparable) or shows the v1 and the v2 form side by side; the card that introduces v2 chooses and fixes its window under AG4. Frozen vectors: ADR 0001 §2.10 vectors 1 to 3, `device_fingerprint::tests::the_fingerprint_of_each_vector_key_is_the_independent_known_answer` (AG9). | No. |
| V19 | Rendezvous blob of a private network (ADR 0010 §2.3.1, §2.3.4, §2.3.5): the **blob version byte** `0x01`, the first byte of the sealed 4 125-byte IPNS `Value`; it is also inside the AEAD additional data (`0x01 \|\| N(e,s) \|\| u64 BE seq`) and inside the signed message (`pigeon.rendezvous-envelope.v1 \|\| 0x01 \|\| N(e,s) \|\| u64 BE seq \|\| body`), so it is authenticated twice (AG1). It selects the whole format, inner envelope included: no other version exists. The HKDF labels `pigeon.rendezvous.name-key.v1`, `pigeon.rendezvous.seal-key.v1`, `pigeon.rendezvous.nonce-key.v1` and `pigeon.random.rendezvous-nonce.v1` carry their own `.v1` (ADR 0001 [A19], ADR 0013 row 25) | Any new, removed or re-defined envelope field, or a change of the padding or the sealing, is a new blob version byte (`0x02`) and, for a changed key use, new labels with `.v2`; the old labels stay registered (AG2). The writer writes the newest; the reader accepts from its floor to the newest. | **Reader floor and newest are both 1.** A reader refuses any other first byte before any AEAD work (`EnvelopeError::UnknownFormatVersion`, ADR 0010 §2.3.7 step 5) and never guesses; there is **no negotiation** (AG5): the records come from Amino, where anyone can store a value, and only the membership `M(net)` that the signer is checked against comes from the signed log (ADR 0010 §2.3.5); a record of a version a node does not know is a refusal, not a fallback. Raising the floor is a decision-log row (AG3). A window, if one is ever opened, follows section 5, Q1 (user decision 2026-10-23): for a network object, its lifetime plus 30 days, which here is one epoch plus 30 days; it is not closed before that. Size budget (AG8): sealed value exactly 4 125 bytes, IPNS record at most 4 290 bytes, envelope cap 4 094 bytes; the fields of version 1 at their caps use 2 447 bytes. Frozen vector and the negative test `UnknownFormatVersion` (first byte `0x02`): ADR 0010 §2.3.11, implemented by PS-030 (AG9). The post-quantum note of ADR 0010 §2.3.5 applies: the record stays classical | No (a name is derived from the network key and the epoch, not from an account). |
| V20 | Stored received-grant record (`crates/store/src/received_grants/records.rs`, ADR 0021 §2.5): format byte `GRANT_FORMAT` = 2 at offset 0 of the record named `grant.v1.<sender device address>.<network id>`; the mailbox-record format `mailbox_names::FORMAT` stays 1. Format 1 held a received key sealed under the label of an own write key; format 2 holds it sealed under `pigeon.store.received-write-key.v1` (ADR 0001 [A30]). Frozen vector (AG9): `the_frozen_format_2_record_decodes_to_its_fields_and_encodes_to_the_same_bytes`, an inline 135-byte record in that file; floor test: `a_record_from_before_the_received_kind_is_refused_before_any_aead` (`crates/store/tests/it/received_grants.rs`) | A new format byte; the record name keeps its `v1`, which names the name and not the body. | Local: no negotiation. The decoder refuses every other format byte before any AEAD (`StoreError::ReceivedGrantMalformed`), and the store does not overwrite or skip such a record. Pre-release (user decision 2026-11-01): no format 1 record exists, so there is no migration. | No. |
| V21 | Payload envelope (spec §8 seam 1, `crates/proto/src/payload_envelope.rs`): the **envelope version byte** `0x01` at offset 0 of the payload inside the session-authenticated plaintext (the payload of the plain ratchet layout, V22, after unpadding, or of the first-message frame, V15), then entries of a kind byte, a 4-byte BE body length and the body, kinds strictly ascending. Not signed and not hashed, so the session authenticates it (AG1) | A layout 2 is a new version byte (`0x02`); the writer writes the newest version, and a new kind is a new value of the kind byte that was reserved first (`RESERVED_PAYLOAD_KINDS`), never a reused one. | No negotiation: the reader accepts exactly version 1, the newest and the floor (AG3), and refuses every other byte, `0x00` included, as `PayloadEnvelopeError::UnknownVersion` before it reads a kind. Size first: more than `MAX_ENVELOPE_BYTES` (258 032, pinned to `padding::MAX_RATCHET_PAYLOAD_BYTES` by `the_payload_envelope_limit_equals_the_largest_padded_payload`) is refused before the version is read. Floor and downgrade tests (AG3): `payload_envelope::tests::an_unknown_version_is_refused` and `a_version_below_the_floor_is_refused`. Frozen vector (AG9): `payload_envelope::tests::the_frozen_vector_decodes_to_its_entries`. Pre-release (greenfield): no envelope is stored by this format, so there is no version 0 reader and no window. | No. |
| V22 | Padding layout of the session plaintext (ADR 0011 §2.6, `crates/core/src/padding.rs`): the **padding version byte** at offset 0 of every padded Signal plaintext, then the 4-byte BE payload length. Version 1 is the session-starting layout (the first-message frame, V15, at offset 5; also the provisioning plaintext of spec §3.8.7); version 2 is the plain ratchet layout (11 fresh bytes at offsets 5 to 16, ADR 0013 row 31, then the payload at offset 16). The byte is inside the authenticated bytes (AG1) | A layout v3 is a new version byte for one message kind; the writer of each kind writes the newest version of that kind. | No negotiation: each reader accepts exactly one version, the newest of its message kind (`unpad_session_start` version 1, `unpad_ratchet` version 2), and refuses every other with `PaddingError::UnknownVersion` before it reads the length; the floor is the newest per message kind. Floor and downgrade tests (AG3): `padding::tests::the_ratchet_reader_refuses_the_session_start_version` and `the_session_start_reader_refuses_the_ratchet_version`. Frozen vector (AG9): `padding::tests::the_frozen_ratchet_vector_unpads_to_its_payload`. Pre-release (greenfield): no padded plaintext is stored (history stores payloads), so no version 1 plain ratchet reader is kept and there is no window. | No. |

### 2.3 Negotiation, window and downgrade protection by class

- **Data at rest on one device (V1, V3, V4, V13, V17).** There is no negotiation: the reader accepts [floor, newest], the
  writer writes the newest, and a rewrite on unlock or on write moves the data. The window is closed by raising the
  floor in a later release. An older complete copy of a file is not detected (accepted in ADR 0002 R7). For V17 the
  "data" is the session store keyed by the address name; sessions not moved are re-established from bundles.
- **Display only (V18).** Nothing is stored, sent or parsed, so there is no floor and no downgrade to defend; the only
  rule is that the user never compares texts of two versions as if they were one (V18, version skew).
- **Sealed record of a private network (V19).** There is no negotiation (AG5): the reader accepts the blob version from its floor to the newest (both 1 today) and refuses any other first byte before any AEAD work; the version is authenticated by the AEAD and by the signature. The records come from Amino and only `M(net)` comes from the signed log. A record names one epoch, but a coexistence window is one epoch plus 30 days (section 5, Q1). The downgrade defence is the floor (AG3); a forged old-version value needs the network key to seal and a name key to sign.
- **Signed public records and signing domains (V5, V6, V7, V14).** The record names its format by its domain. A
  v2 reader verifies both v1 and v2 during the window. Capability for "I can verify v2" is read from the peer's last
  valid `IdentityDoc` (a field its card adds under AG5). The downgrade defences are the format ratchet per account
  (AG6) and the floor (AG3). Two attacks are named and tested: an attacker replays an old v1 record after a v2 one
  was seen (refused by the ratchet and by the monotonic version), and an attacker strips the second signature of a
  hybrid record (refused because the domain requires both signatures, AG7 and 2.8).
- **Sessions (V8, V9).** libsignal and SPQR do the negotiation; Pigeon adds a floor (F4, card PQ-2) and, for the
  bundle, a canonical parser that accepts only listed KEM types.
- **Wire protocols (V10).** The version is a protocol id negotiated by libp2p inside the secure channel, plus a
  configured floor. A malicious *node* can answer "unsupported" to refuse the new version; the floor makes that a
  refusal and not a silent downgrade.
- **Groups (V11, V12).** The suite is part of the group context that every member confirms (RFC 9420 §8.1); it is chosen at
  creation by the community policy. A change needs a new group (ReInit). The floor is part of the signed policy, so no
  single member can lower it.
- **Coexistence window.** Opening and closing are decision-log rows. A window is never shorter than the longest
  lifetime of an object of the old version (90 days for a `HandleEntry`, spec §1; at most 90 days for a binding
  certificate, ADR 0006 §2.4) plus the time clients need to update, as Q1 sets: network objects their lifetime plus 30 days, protocol ids 180 days, local formats 24 months. The numbers are decided (Q1, section 5).

### 2.4 What forces a new account

The seed is the only root that cannot be migrated: `AccountId = SHA-256("pigeon.account-id.v1" || identity_public_key)`
is the identifier in every record, `DeviceList`, handle suffix, safety number, pinned contact, governance list and
community credential, and spec §3.5 states that rotating the identity is creating an account.

**Forces a new account (a new `AccountId`):**
1. A different identity key type, or a different derivation of it (`pigeon.identity.v2`, a new curve, a PQ key that
   is part of the identity).
2. A different `AccountId` construction (prefix, hash, input encoding), including adding a post-quantum key to the
   hashed input.
3. A different seed format, because the 64 canonical seed bytes feed both the identity key and the history key.

**Does not force a new account:** a wrap format, KDF parameters, a record format or signing domain (V5, V6), an index
key (V7), a protobuf or protocol version (V10), a libsignal pin bump (V9), a new MLS ciphersuite (V11, a new group), a
binding certificate (V12), the history key (V13: new label, same seed, re-encrypt), a device key, and a
post-quantum signing key derived from the seed and carried in `IdentityDoc` under the classical identity (2.8).

**Same seed, new account.** `pigeon.identity.v2` would derive a new `IdentityKeyPair` from the same recovery seed. The
user keeps the words and the recovery story; contacts, communities and the handle must be re-established. v1 has no
such flow and moves no account (spec §1, "Seed exposure: a guidance screen, not a migration"). A **successor statement** (the old identity signs "my successor is X" under its own
domain, so contacts can follow after reconfirming) would make it smoother, but it adds a mechanism that spec §3.5 does
not have; Q3 decided against it for v1, and PQ-17 stays conditional.

**Decision on the identity key now (greenfield, no migration, spec §0): keep it classical and keep `AccountId`
unchanged.** A post-quantum key inside `AccountId` would not make libsignal sessions authenticate any better (F5: the
authentication of PQXDH stays classical whatever Pigeon hashes), it would add about 5.3 KB to every identity record
(section 3), and the only libraries available are unaudited (F9). Post-quantum authentication of Pigeon's own records
is added as a dual signature from v1 with a seed-derived key (2.8) and, if the project decides so later, as a new
account that commits to the post-quantum key (Q3: not in v1).

### 2.5 Stages of the post-quantum roadmap

| Stage | Meaning | State |
|---|---|---|
| Q0 | Content confidentiality post-quantum for 1:1 (PQXDH + SPQR). Everything else classical. | **v1** |
| Q1 | Content confidentiality post-quantum for communities (2.7). | Phase 3, behind a flag; target M6 |
| Q2 | Hybrid signatures, both required, on `IdentityDoc`, `DeviceList`, `Profile` (M1) and governance operations (M3), with the PQ key derived from the seed and `AccountId` unchanged (2.8); the MLS leaf stays Ed25519 (Track A) or XEdDSA-certified. | **v1** (user decision 2026-10-23, Q7) |
| Q3 | Optionally, accounts whose `AccountId` commits to the post-quantum key; PQ signature on the MLS leaf (suite `0x0051` class). | Not planned (Q3: no for v1) |
| Q4 | Classical-only forms retired. | Not planned; AG7, a decision-log row |

### 2.6 One-to-one chats (stage Q0)

- **Status.** PQXDH with a Kyber1024 (round 3) prekey, then the Triple Ratchet with SPQR (F2, F3). Both are mandatory
  at the pin: no Kyber prekey, no session; SPQR `min_version` is V1.
- **Not final ML-KEM.** Round-3 Kyber is not the FIPS 203 object. Decision: keep `0x08` for v1, because it is the
  pinned library's default and audited path and Pigeon does not interoperate with Signal. Move to `0x0A` (feature
  `mlkem1024`) when the libsignal default moves, by a pin bump and bundle wire v2 (V8, card PQ-15). Until then the
  docs say "Kyber1024 as in NIST round 3, key type 0x08", not "ML-KEM" (PQ-0, spec §1).
- **Floor.** Card PQ-2 makes every session use require both `EstablishedWithPqxdh` and `Spqr` and tests it with a stored
  pre-PQXDH session fixture (refused) and a session without SPQR state (refused), with a control that a normal
  session passes.
- **Open and accepted.** Authentication (identity key, prekey signatures, safety number) stays classical (F5). Pinning
  and the safety number (spec §3.2) defend against a classical attacker. They do not defend a session against an
  active attacker with a quantum computer: libsignal sessions authenticate by the classical identity key (F5), and the
  session binding by the classical device authentication key (ADR 0011 §2.6), so that attacker, who derives those
  private keys from the public ones, can open a session as a listed device of the account whatever the peer pinned,
  and the safety number does not show it, because it covers the same classical keys (2.8, "What it does not give").
  For Pigeon's own records, stage Q2 is the defence: the dual signatures stop that attacker from forging the records
  once a contact has pinned the account ML-DSA-65 key (no added device, no replaced key, no changed `Profile`); at
  first sight the pin is trust on first use.

### 2.7 Communities (stage Q1)

#### 2.7.1 Options

| Option | What it is | Verdict |
|---|---|---|
| O1 | Wait for an official, audited, registered post-quantum suite. | Rejected as the only plan: the IETF draft is at the IESG with no registered code point (F10), OpenMLS's feature is a draft (F6), and the user wants an alternative. Kept as the exit: when final values exist, move by ReInit. |
| O2 (**Track A**) | OpenMLS hybrid suite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (provisional `0x004F`) behind the feature `draft-ietf-mls-pq-ciphersuites`, provider `openmls_rust_crypto`. Real PQ TreeKEM. | **Target** under gates G1 to G6 (2.7.2). |
| O3 (**Track B**) | A hybrid post-quantum KEM layer over the Welcome: a PSK injected into the MLS key schedule (RFC 9420 §8.4), delivered with a post-quantum KEM. Keeps ciphersuite 0x0001 and the audited MLS core. A creation-time property of the group, never a toggle. | **Fallback**, specified in 2.7.3 as a custom construction flagged for the security lead. Built only if a Track A gate fails. |
| O4 | libsignal pairwise fan-out for communities of a few hundred (the ADR 0006 §2.1 fallback). | Stays a fallback for small communities; it is already post-quantum (F3). Not a scale answer. |
| O5 | Pure post-quantum suite with ML-DSA leaves (`0x0051`). | Not first: 25 times the KeyPackage, 8 MB Welcome at 1 000 members (section 3), and a new binding certificate per leaf. Revisit at stage Q3. |

#### 2.7.2 Track A: the OpenMLS hybrid suite behind a flag

- **What it gives.** Every HPKE operation of TreeKEM and every Welcome uses the X-Wing-class hybrid KEM, so a
  recorded transcript is protected by ML-KEM-768 as well as X25519. Signatures stay Ed25519, so the binding
  certificate of ADR 0006 §2.4 is unchanged except for its `ciphersuite` field. Authentication is classical, as the
  draft itself says (F10).
- **Measured.** All four suites of appendix A created a group, added members, joined from a Welcome and committed
  end to end with the feature on (`openmls_rust_crypto` 0.6.0). Costs are in section 3.
- **The flag.** The suite is selectable only through `crates/crypto` (the only crate with cryptographic
  dependencies), through a cargo feature named `pq-communities` there, off by default, and a per-community setting.
  `openmls` and its providers are never named outside `crates/crypto` (spec §2.2).
- **Gates (all must hold before the flag is turned on for users):**
  - **G1.** Security-lead review of the provider path: `ml-kem`, `x-wing`, `hpke-rs` experimental code and the
    suite's key schedule are unaudited (F8, F9). F8 also means these crates are in the graph already; the review
    covers whether to keep them there with the feature off.
  - **G2.** The S4 spike is re-run on the pinned versions with the feature (card PQ-8): create, add, join, commit,
    persist in SQLCipher, ReInit from 0x0001 to the PQ suite and back, with the real binding certificate.
  - **G3.** Provisional code points are accepted (decided, Q2) only as Pigeon-internal values, with an allow-list of the
    suites Pigeon enables and a test that maps each code point to its suite name: all members run Pigeon code, so the
    number only has to be stable inside the pinned version. The migration to the final IANA values is a ReInit (V11).
    Evidence that numbers move: HPKE's X-Wing code point already has an "obsolete" value (`hpke-rs-crypto` 0.7.0
    `XWingDraft06Obsolete` = `0x004D`, current `0x647a`). A pin bump that renumbers a suite fails a test (card PQ-8).
  - **G4.** Object limits: the largest mailbox blob is 256 KiB (spec §4.5) and a hybrid Welcome with the ratchet-tree
    extension for 100 members is already 287 527 bytes, and the hybrid bulk-add commit for 100 members is 292 062 bytes,
    also over 256 KiB (section 3; appendix A). The tree is stored in a swarm and referenced by
    hash (ADR 0006 C5), or the limits change (card PQ-14).
  - **G5.** `cargo-deny` and the guards show no cryptographic dependency outside `crates/crypto` and the exact pins
    of ADR 0006 §2.2 (`=`), including `ml-kem`, `x-wing`, `ml-dsa`, `hpke-rs*`.
  - **G6.** Known-answer tests for the suite's HPKE and key schedule from an independent oracle where one exists;
    the two providers share no post-quantum suite today (F7), so there is no second implementation to compare with, and
    G1 must say whether that is acceptable.
- **Removal and update behave as in MLS.** A hybrid TreeKEM gives post-compromise security and removal against a passive quantum attacker.

#### 2.7.3 Track B: a post-quantum PSK layer over the Welcome (custom construction, flagged for security-lead)

**Scope: a creation-time property of the group.** Track B is fixed when a community is created. It is a field of the
signed community policy and a GroupContext extension (type to be fixed by PQ-10) that is also listed in the group's
RequiredCapabilities; a GroupContextExtensions proposal that adds, removes or changes it is refused by every member.
It is never a toggle. A group that ran classically, even for one Welcome, cannot become Track B: a quantum attacker
who recorded that Welcome knows that epoch's secrets, therefore `pqs_e` of every later epoch (below), therefore every
later chain PSK. A classical community moves in only by **ReInit** (RFC 9420 §11.2) into a new Track B group; what it
said before the ReInit stays classical.

**Idea.** Keep ciphersuite 0x0001. In a Track B group, every Welcome carries a PSK that an attacker who has broken every
classical HPKE key still cannot compute. Because the key schedule is `Extract(joiner_secret, psk_secret)` (F11) and
`init_secret` chains every epoch to the one before, then, **if the group is Track B from its epoch 0** (a state held by
one member and never transmitted), one such PSK per Welcome keeps the new epoch and all later ones secret from a passive
quantum attacker. The result is hybrid: it is secret if either the MLS classical path or the PSK is.

**Objects (names to be registered by the implementing card under ADR 0001 [A4]).** `H(x)` is SHA-256 of `x`, where `x` is
always a fixed-length serialization named below. `group_id` is length-prefixed with a `u16` big-endian length wherever it
is hashed or derived from; `be64` is a big-endian 64-bit integer; `0x00` ends a registered `pigeon.` string (ADR 0013
§3.2 uses the same form, and no registered string contains `0x00`).
- `pqs_e`: the *PQ chain secret* of epoch *e*, `MLS-Exporter("pigeon.mls-pq.chain.v1", "", 32)` of epoch *e*. Every member
  of epoch *e* can compute it. It depends on every earlier PSK, so it is post-quantum secret from the first injected PSK
  on, given the creation-time rule above.
- `psk_(e+1)`: `HKDF-Expand(PRK = pqs_e, info = "pigeon.mls-pq.psk.v1" || 0x00 || u16(len(group_id)) || group_id ||
  be64(e+1), L = 32)`, HKDF-SHA-256. `pqs_e` is already a uniform 32-byte key, so there is no Extract step. It is the PSK
  of the commit that moves the group to epoch *e+1*. Existing members compute it locally right after they merge epoch
  *e* and store it before they process the commit; nothing travels to them (card PQ-8 checks that OpenMLS can be given
  the PSK ahead of processing).
- The **PSK id**: an MLS `PreSharedKeyID` with `psktype = external (1)`, `psk_id = "pigeon.mls-pq.psk-id.v1" || 0x00 ||
  u16(len(group_id)) || group_id || be64(e+1)` and `psk_nonce` = 32 fresh bytes from the OS generator (RFC 9420 §8.4 asks
  for `KDF.Nh` bytes; it is not secret). Every receiver compares `psktype` and `psk_id` byte for byte with the value it
  rebuilds, and checks only the length of the nonce.
- A **PQ KEM key per KeyPackage** (the "one-time key"): an ML-KEM-1024 key pair whose public key (1 569 bytes, libsignal's
  serialization: type byte `0x0A` then 1 568) is carried in a **KeyPackage extension** of a private-use type (fixed by
  PQ-10). The extension is inside `KeyPackageTBS`, so the KeyPackage signature, made by the leaf signature key that the
  binding certificate certifies (ADR 0006 §2.4), binds it; the binding certificate does **not** hash it (a certificate
  lives up to 90 days and covers a device key, a KeyPackage is used once). The extension type is listed in the group's
  RequiredCapabilities, so a client that does not support it cannot be added. RequiredCapabilities does not force the
  extension to be *present*; every member therefore checks, on each Add proposal it receives, that the KeyPackage
  carries exactly one well-formed extension, and the adder checks it before `add_members`. The private half is deleted
  once the sidecar is decapsulated, and when the KeyPackage expires unused (forward secrecy as for `init_key`).
- **Last-resort KeyPackages** (RFC 9420 §16.8: an application may allow one to be reused) would reuse their PQ key and so
  lose the forward secrecy of the sidecar. A Track B group refuses to add a KeyPackage that is marked as last resort (PQ-10
  fixes the marker): the Add fails and the joiner is invited again with a fresh
  KeyPackage. The KeyPackage supply (the analogue of PS-163 for MLS) must therefore keep enough one-time KeyPackages
  published.
- The **sidecar**, one per joiner, delivered next to the Welcome: `version(1) || purpose(1) || epoch(8) || h_pub(32) ||
  kem_ciphertext(1 569, libsignal serialization) || sealed_psk(32 + 16)`, 1 659 bytes. `purpose` is `0x01` for a Welcome
  and `0x02` for a removal rekey (rule 5); `h_pub` is `H(joiner_pq_pub)` over the 1 569-byte serialization. The sealing
  key and nonce come from
  `PRK = HKDF-Extract(salt = H(kem_ciphertext), IKM = kem_shared_secret)` and
  `OKM(44) = HKDF-Expand(PRK, info_wrap, 44)` split as key (32) then nonce (12), with
  `info_wrap = "pigeon.mls-pq.wrap.v1" || 0x00 || purpose || u16(len(group_id)) || group_id || be64(epoch) || h_pub`.
  The AEAD is AES-256-GCM with additional data `info_wrap || H(kem_ciphertext)` and plaintext the 32-byte PSK. The
  receiver finds the private key by `h_pub` before any KEM operation (rule 7).
- HPKE (RFC 9180) is not used for the sidecar: its post-quantum modes are an unfinished draft (`draft-ietf-hpke-pq`, F10)
  and `hpke-rs` carries them as `experimental` (F8); libsignal gives the KEM alone. The sidecar is a plain KEM, HKDF and
  AEAD composition with every context field bound, which is what the one-shot use needs.

**Rules:**
1. An Add commit MUST carry the PSK proposal for `psk_(e+1)`; every member refuses an Add commit without it (the check runs
   on `StagedCommit` before merge, in the same place as the credential check of ADR 0006 §2.4), and compares the PSK id
   as above.
2. **Every Welcome of a Track B group carries the chain PQ PSK.** That covers Add Welcomes, the Welcome of a ReInit and
   the Welcomes of a branch (RFC 9420 §11.3). ReInit and branch Welcomes are produced as an Add of members with fresh
   KeyPackages to the new group, so they take the same path; the resumption PSK of the old group is classical and does
   not count. A joiner refuses a Welcome without the PSK id, and without the sidecar it fails closed: the Welcome's group
   info is encrypted under `welcome_secret`, which includes the PSK, so a wrong or missing PSK means the Welcome does not
   decrypt.
3. The KEM is **ML-KEM-1024 through libsignal's `kem` module** (feature `mlkem1024`, key type `0x0A`): no new crate, the
   libcrux ML-KEM code that libsignal already runs for PQXDH and SPQR, and hybrid at the MLS level already (the key
   schedule mixes the PSK with the classical secrets), so no hand-written combiner. Enabling the feature needs `0x0A`
   registered first (ADR 0001 [A5], ADR 0011 §2.4). The bundle allow-list of V8 stays `0x08` only, even though the
   feature makes `0x0A` parseable, until card PQ-15. ADR 0006 M3 records disputed third-party findings about libcrux. This
   is decided (Q4). libsignal returns the shared secret as a plain `Box<[u8]>` (`kem.rs`, `type SharedSecret`), so
   `crates/crypto` wraps it in a zeroizing type at the call and never lets the raw box out.
4. **External commits are not allowed and no GroupInfo is ever published** in a Track B community: an external joiner would
   encrypt to the group's classical external public key and no member can hand it a post-quantum PSK. Resync is by
   re-invitation. This narrows the resync design of ADR 0006 C5 and B10 and card PS-193.
5. **Removal (conditional on card PQ-10b).** Without more, a removed member keeps `init_secret_e` and could use a quantum
   computer on the recorded removal commit to read later epochs. The optional **PQ rekey on removal** has a target key
   that exists in the tree: each member holds a **per-member PQ key** (an ML-KEM-1024 key pair) whose public half is a
   **LeafNode extension** (inside the leaf's signed TBS, listed in the leaf capabilities). The member rotates it on each
   of its own commits and Update proposals (a fresh key in the new leaf) and deletes the old private half when that
   commit is merged; while its own commit is pending it keeps both. The removing commit carries a fresh random PSK,
   sealed separately to the leaf PQ key of every remaining member (sidecar `purpose = 0x02`, the same format, delivered
   next to the commit as one mailbox object per member and read before the commit is processed). A member that cannot
   obtain its sidecar cannot process the commit and is re-invited. The rekey PSK is hedged per ADR 0013 §3.2 (domain
   `pigeon.random.mls-pq-rekey-psk.v1`, a new row for ADR 0013 §3.3 added by PQ-10b). Costs: about 1.6 KB more per leaf
   in the tree, in every KeyPackage, Welcome and update path (section 3.2), and `1 659 x N` bytes per removal. The
   community policy sets `pq_removal` at creation with a cap on the number of remaining members (validated
   configuration; decided by the user, Q5: on by default, cap 1 000 remaining members); above the cap rule 5 is off and the community setting text says so in plain words: **removed members are not excluded
   against a future quantum attacker.** Until tree-by-reference exists (PQ-14), the 256 KiB Welcome limit is reached at
   about 126 members with the leaf PQ keys (section 3.2), well below the cap, so the cap is not the first limit.
6. **Secrets.** `pqs_e`, every PSK, the KEM shared secret and every KEM private key are `zeroize` types with no `Debug`,
   `Display`, `Clone` or `Serialize`. The PSK is deleted from OpenMLS's PSK storage as soon as the commit that used it is
   merged, and `pqs_e` is zeroized as soon as `psk_(e+1)` is derived; a precomputed `psk_(e+1)` that no commit used (another
   commit won the epoch, or the group moved on) is deleted when epoch *e+1* is merged, so a later device compromise does not reveal past
   PSKs (forward secrecy; the SQLCipher `secure_delete` and WAL policy of ADR 0006 §2.3 decides whether the pages are
   overwritten).
7. **Match before decapsulation.** The receiver of a sidecar looks up the private key whose public hash equals `h_pub`; if
   there is none, or the key was already used, the sidecar is refused before any KEM operation. A sidecar has exactly
   one length and is parsed before anything is derived from it.

**Threat model.**

| Adversary | Protected? |
|---|---|
| Records all traffic now, gets a quantum computer later (outsider), in a group that was Track B from creation | **Yes** for every Welcome and everything after, if ML-KEM holds; if ML-KEM were broken but X25519 holds, the MLS classical path still protects (hybrid) |
| Same, in a community that ran classically before a ReInit into Track B | The new group: yes. Everything said in the old group: **no**, it stays classical |
| Same, and a group that was made "Track B" after a classical Welcome | Not allowed (creation-time rule); if it were, **no**: the chain starts from an exposed epoch |
| Same, and a member who was removed (insider turned outsider) | Only with PQ rekey on removal (rule 5, PQ-10b); otherwise **no** |
| Active quantum attacker forging signatures | **No**: authentication is classical (stage Q2) |
| Compromise of a device's state | As MLS: post-compromise security by the next commit, classical only; past PSKs are gone from storage (rule 6) |
| An active attacker who replaces the sidecar, even with a validly encapsulated one carrying a PSK of its own | Join fails (DoS), no leak: the Welcome does not decrypt |
| A member who is malicious | Out of scope (members know the epoch secrets) |

**Tests the implementing card must ship** (all with real cryptography, no fake KEM):
- T1. Known-answer vectors for the sidecar (KEM, HKDF, AES-GCM) and for the PSK and PSK-id derivation, with an independent
  oracle (OpenSSL 3.5 and later has ML-KEM and HKDF).
- T2. End to end: join with the layer works; no sidecar, a sidecar for another group, another epoch, another purpose or
  another joiner, and a flipped bit in each field, all fail (a loop over every byte). Also a **validly encapsulated attacker
  sidecar**: the attacker encapsulates to the joiner's real PQ public key and seals a PSK of its own; the joiner must
  reject it, and the test names what rejects it: the Welcome's AEAD, because `welcome_secret` includes the PSK, and the
  commit confirmation tag, which the joiner verifies before accepting the group.
- T3. **Quantum-oracle test.** A test adversary holding the full transcript and *the private key of every X25519 public key
  that appears in it* (what a quantum computer would compute: tree nodes, init keys, the external key) must fail to derive
  the epoch secret or read an application message in a Track B group; the same adversary must succeed on a plain 0x0001
  group (control: the harness detects exposure); and an adversary that also holds the ML-KEM private key must succeed
  (control: the layer is what protects). **Negative case "Track B enabled late":** a group created classically, whose
  first Welcome the adversary recorded, and in which Track B is then switched on, must be refused by the members
  (GroupContextExtensions proposal refused); and the harness must show that if the switch were allowed the same adversary
  derives the later epochs, which is why the property is creation-time. The ReInit case: a ReInit Welcome without the
  chain PSK is refused; with it the adversary fails.
- T4. (PQ-10b) Removal: without rule 5 the removed member with all classical keys reads the next epoch (documents the
  limit); with rule 5 it cannot. A rekey sealed to a leaf PQ key that was rotated away fails.
- T5. An Add commit without the PSK proposal, or with a different PSK id, is refused by every receiver; an external commit
  is refused; a GroupContextExtensions proposal that touches the Track B extension is refused; a last-resort KeyPackage and
  a KeyPackage without the extension, or with two, are refused.
- T6. Domain separation: each label is registered and distinct; the wrap context binds purpose, group, epoch, `h_pub` and
  the KEM ciphertext hash; a `group_id` that is a prefix of another does not collide (length prefix).
- T7. Size caps: the sidecar has exactly one length and is parsed before any KEM operation; an `h_pub` with no matching key
  is refused without a KEM operation (counted by a test double of the KEM port).
- T8. No `Debug`/`Display`/`Clone`/`Serialize` on the secret types (compile-fail tests, as ADR 0001 §2.5); after a merge the
  PSK is absent from the OpenMLS storage (a query of the test store).
- **ADR 0013 compliance** for PQ-10 and PQ-10b: every random draw (the `psk_nonce`, the rekey PSK, the KEM encapsulation
  randomness, the leaf PQ keys) has a row in ADR 0013 §3.3 with its source and hedging, and the encapsulation randomness
  inside libsignal is listed as the unhedgeable case of ADR 0013 §3.5.

#### 2.7.4 Decision

Track A is the target. Track B is the specified fallback, used if a Track A gate fails or if phase 3 starts without
G1. The choice is made at creation. The two are never active in the same community. Neither is turned on in v1; the docs say so (2.10). The review of
both belongs to card PQ-11, before any code.

### 2.8 Signatures (stage Q2)

**User decision of 2026-10-23 (Q7): dual signatures in v1.** The user chose, against the security lead's recommendation to
make the second signature optional first, that the records below carry **both** a classical (XEdDSA) and an ML-DSA-65
signature from v1, and that verifiers **require both**. The security lead's recommendation is kept in the record as the
rejected alternative (7, item 10).

- **Plan.**
  - Which records: `IdentityDoc`, `DeviceList` and `Profile` (M1, the milestone that signs them; the user decided on
    2026-10-23 that `Profile` is dual-signed too), then the governance operations (M3, when PS-042 designs them).
    `HandleEntry` stays classical, bound to `AccountId` (Q6). The sealed rendezvous (IPNS) record stays as ADR 0010 has it. The MLS binding certificate keeps its v1 layout; its v2 (PQ-9)
    hashes the PQ signature key.
  - The domains `pigeon.identity-doc.v1`, `pigeon.device-list.v1` and `pigeon.profile.v1` (in code,
    `crates/proto/src/identity_records.rs`) and `pigeon.governance-op.v1` (registered, not yet in code: ADR 0011 §2.2,
    `DESIGNED_NOT_YET_IN_CODE`) are defined as dual-signed from their first version: no `v2` is needed. The signed bytes are the same `domain || fields` for both signatures; a record carries two signature
    fields and a verifier accepts it only if both verify. A record with one signature, or with a malformed second one,
    is refused (the strip attack of 2.3).
  - The ML-DSA-65 key is derived from the seed with a new label `pigeon.identity-pq.v1` (ML-DSA keys are generated from
    a 32-byte seed, F9; deterministic, so every device and a recovery derive the same key). Its public key (1 952 bytes) is
    a field of `IdentityDoc`, inside the signed bytes. `AccountId` does not change.
  - Signatures are made with `sign_randomized` and the ASCII domain as the context string (FIPS 204 context, at most 255
    bytes; `ml-dsa` 0.1.1 `signing.rs`); the `Signer::sign` trait method is deterministic with an empty context and is not
    used. The signing key is held in a Pigeon wrapper type (zeroize on drop, no `Debug`, no `Clone`, no `Serialize`) that
    stores the 32-byte seed and expands it per use, not `ml_dsa::SigningKey`, which derives `Clone`, has a `Debug`
    implementation and zeroizes only with the `zeroize` feature. Signing randomness follows ADR 0013 (PQ-13).
  - Contacts that saw the PQ key under a classical signature pin it. **A verifier that has pinned a PQ key for an account
    refuses any different PQ key for that account.** The key is a deterministic function of the seed under the label
    `pigeon.identity-pq.v1`, so a legitimate change does not exist under that label; a different key needs a new label
    (`pigeon.identity-pq.v2`) and a new `IdentityDoc` format (V1, V5), never an in-place replacement.
  - **Proof of an identity conflict** (user decision U1 of 2026-11-07, option A, signed by the user on card PS-027).
    A record of a pinned account that carries another PQ key stays refused by every verifier, before any signature
    work. One separate function, `IdentityConflict::prove` (`crates/crypto/src/identity_records/identity_conflict.rs`),
    reads such an `IdentityDoc` and proves the conflict from the classical signature alone: the canonical form, the
    record's `account_id` and the hash of its identity key both equal to the pinned account, a PQ key other than the
    pinned one, then the `XEdDSA` signature under the pinned identity key over the rebuilt bytes (ADR 0011 §2.6, "Which
    keys verify"). The ML-DSA-65 signature of such a record is not checked, because its key is the one in question:
    this is the user-signed exception to "a verifier accepts it only if both verify". The proof never accepts the
    record, never yields a key to verify with or to pin, and never replaces the pin; it costs at most one `XEdDSA`
    check, and none on a refusal before the signature. No version rule: under the label `pigeon.identity-pq.v1` no
    record of the account, at any version, may carry another PQ key. A quantum forger of `XEdDSA` could raise a false
    conflict, which blocks a conversation (availability) and never adopts a key (threat model §2.12, "False identity
    conflict").
  - **A signer refuses a PQ key not paired with its identity key.** The ML-DSA-65 key carries the serialized identity
    public key (33 bytes) that its own derivation computes from the same seed bytes; `RecordSigner::new` compares it
    with its identity key before the PQ public key is expanded, and `dual_sign` before the domain check, and both refuse
    a pair of two seeds (`UnpairedIdentityKeys`) before any signature, so no product path signs a record with a PQ key
    the account never had. The test-only signers of such a conflicting record
    (`RecordSigner::conflicting_identity_doc_for_tests`, `RecordSigner::conflicting_device_list_for_tests` and the
    crate-private `dual_sign_unpaired`) exist only under `cfg(any(test, feature = "test-support"))`, with three locks:
    the feature comes only from dev-dependencies, so no product manifest enables it (`Rule::CryptoTestSupport`);
    `tools/dev/product-artifact-check.sh` scans the artifacts of the `pigeon-node` and `pigeon-cli` builds and refuses
    one that carries a symbol of theirs (`PAC_MARKERS`); and a closed caller list on the clippy ban list (card PS-916,
    criterion 24, milestone M5; until it lands the first two locks keep the signers out of every product build).
  - Verification must not panic on network input: lengths are checked before any decode, and the verifier is fuzzed with
    malformed keys and signatures (both candidates below have had a verification panic or a wrongly accepted signature
    fixed in 2026).
  - Optional, Q3 (no for v1): accounts whose `AccountId` commits to the PQ key.
  - SLH-DSA (hash-based) is kept as a possible second post-quantum family for rare, large, offline signatures (governance
    operations): 7 856-byte signatures and about 113 ms to sign (section 3.4), and the latest `slh-dsa` is a release
    candidate (F9). Not before a card says why.
- **Decision point D-SIG for the security lead (card PQ-13a): which ML-DSA implementation.** Facts at 2026-10-23
  (sources in section 8; the comparison table is in git 79d8b74): neither candidate has an independent audit; advisories
  fixed before the compared versions: `ml-dsa` RUSTSEC-2025-0144, CVE-2026-24850 and GHSA-h37v-hp6w-2pp8 (all fixed in
  0.1.1); `libcrux-ml-dsa` RUSTSEC-2026-0076, RUSTSEC-2026-0125, RUSTSEC-2026-0126, RUSTSEC-2026-0077 and
  RUSTSEC-2025-0133, and third-party findings by Symbolic Software (2026-02, ADR 0006 M3).

  **Decision D-SIG (security lead, card PS-264, 2026-10-23): RustCrypto `ml-dsa`, pinned `=0.1.1`.** Audit status on
  that day: neither candidate has an independent audit. Open advisories on that day: none for `ml-dsa` 0.1.1 or for
  `libcrux-ml-dsa` 0.0.11 (OSV query of 2026-10-23; the fixed ones are listed above). Both crates were read from
  source (`ml-dsa` 0.1.1 in `pigeon-cargo-registry`; `libcrux-ml-dsa` 0.0.11 fetched into a throwaway volume) and both
  were run (the probe below).

  | Checked item | RustCrypto `ml-dsa` 0.1.1 | `libcrux-ml-dsa` 0.0.11 |
  |---|---|---|
  | Key from a 32-byte seed (FIPS 204 ξ, `KeyGen_internal`, Algorithm 6) | `KeyInit::new(&ξ)`, the same code as `SigningKey::from_seed` (`signing.rs`); deterministic | `ml_dsa_65::generate_key_pair(ξ)`; deterministic; returns the 4 032-byte expanded key |
  | Signing with a context | `ExpandedSigningKey::sign_randomized(message, context, rng)` (Algorithm 2: a context over 255 bytes or an RNG error is an `Err`, not a panic); from a `SigningKey` it is reached through `expanded_key()`, which is `#[doc(hidden)]` in 0.1.1. The `Signer`, `RandomizedSigner` and `Verifier` trait impls use an empty context | `ml_dsa_65::sign(key, message, context, rnd)`; the rejection loop is bounded (814 tries) and returns an error |
  | Signing randomness and ADR 0013 | Both implement the hedged variant: ρ″ = H(K ‖ rnd ‖ μ) with the 32-byte secret K (Algorithm 7 line 7; `raw_sign_mu`). A bad `rnd` falls back to the deterministic variant that FIPS 204 also allows; it does not leak the key. Caller-supplied randomness is therefore no advantage: with `ml-dsa` the caller passes a one-shot RNG holding a 32-byte block it drew itself | same construction |
  | Constant time | `ctutils` and `cmov` selections; Barrett reduction instead of a division (the RUSTSEC-2025-0144 fix); no proof | Field arithmetic, NTT and serialization formally verified (hax, F*); optional `libcrux-secrets` classification for valgrind; its 2026 defects were in the AVX2 path |
  | Zeroization of secrets | With the `zeroize` feature, `Drop` of `SigningKey` wipes the seed and `Drop` of `ExpandedSigningKey` wipes ρ, K, tr, s1, s2, t0 and their NTT forms (`signing.rs`). The SHAKE sponges that absorb ξ, K and `rnd` are wiped only with `shake/zeroize`, which the `ml-dsa` feature does not turn on (shown by `cargo tree -e features`) | None: no `zeroize` dependency and no `Drop`; the signing key is a `Clone` byte array |
  | Traits on secret types | `SigningKey` and `ExpandedSigningKey`: `Clone`, constant-time `PartialEq`, a `Debug` that prints no key bytes; `to_seed` and `KeyExport::to_bytes` return the seed by copy | `MLDSASigningKey`: `Clone`, `as_slice` |
  | `no_std` and wasm32 | `#![no_std]`; ML-DSA-65 key derivation, signing and verification build for `wasm32-unknown-unknown` with the features `alloc`, `rand_core`, `zeroize`, and the wasm32 graph has no `getrandom` | `#![no_std]`; builds for `wasm32-unknown-unknown` |
  | Graph against the root `Cargo.lock` | New crates: `ml-dsa`, `module-lattice`, `shake`, `keccak`, `sponge-cursor` (plus lock-only entries `pkcs8` 0.11.0, `der` 0.8.2, `spki` 0.8.1 of the disabled `pkcs8` feature, never built). Every other dependency resolves to a version already in the lock (`signature` 3.0.0, `rand_core` 0.10.1, `crypto-common` 0.2.2, `hybrid-array` 0.4.15, `ctutils` 0.4.4, `cmov` 0.5.4, `digest` 0.11.3, `cpufeatures` 0.3.1). **No new duplicate and no new `bans.skip`**: `cargo deny check bans licenses sources` passes on a copy of the workspace with the dependency added | Six duplicates of crates libsignal already brings, each needing a `bans.skip` of the older version, because `libcrux-ml-dsa` pins them with `=`: `libcrux-sha3` 0.0.11/0.0.10, `libcrux-intrinsics` 0.0.9/0.0.8, `libcrux-platform` 0.0.4/0.0.3, `libcrux-secrets` 0.0.7/0.0.6, `libcrux-traits` 0.0.9/0.0.8, `libcrux-macros` 0.0.4/0.0.3. Every libsignal bump would move them again |
  | Vectors in upstream | The repository runs the NIST ACVP keyGen, sigGen and sigVer files (`tests/README.md`, ACVP-Server `65370b8`; not shipped in the crate) and ships Wycheproof tests | Tests with ACVP vectors from `libcrux-kats` |
  | Maintenance | RustCrypto organisation; 0.1.1 released 2026-06-05; its three advisories were fixed during the release candidates | Cryspen, repository moved to `celabshq/libcrux`; 0.0.11 released 2026-10-07; two High advisories after 0.0.4 |

  Why `ml-dsa`: (1) it wipes its secret state and `libcrux-ml-dsa` does not, so with libcrux a 4 032-byte expanded
  signing key and the signing intermediates stay in freed memory after every signature, and Pigeon could wipe only its
  own copy; (2) it adds no duplicate crate and no `cargo-deny` skip, where libcrux adds six that move with every
  libsignal bump; (3) the API advantage of libcrux disappears because FIPS 204 hedged signing already mixes the secret K
  into the randomness; (4) it is the implementation `openmls_rust_crypto` 0.6.0 uses, so Track A would not bring a
  second one. That provider asks for `ml-dsa = "0.1.0"` with the default features (`alloc`, `getrandom`, `pkcs8`;
  its `Cargo.toml`), so when it enters the root lock the two uses unify on one `ml-dsa` with `getrandom` on, the
  feature ban of condition 2 fails `just deny`, and the card that brings it relaxes the ban (conditions 1 and 2). The partial formal verification of libcrux is a real advantage, but it covers the arithmetic, not the
  scheme or the memory handling; and the classical signature is also required (a wrongly accepted ML-DSA signature
  does not by itself pass a forged record), while an unwiped signing key is a direct exposure.

  **Proof run (throwaway, 2026-10-23).** Both crates passed every probed case (fixed-seed key equal in `ml-dsa`,
  `libcrux-ml-dsa` and OpenSSL 3.6.3; ML-DSA-65 cases of the ACVP keyGen, sigVer and hedged sigGen files at ACVP-Server
  commit `975de31eb83d87039ec88934fdc47d8c312b892d`; cross-verification under a Pigeon context; malformed contexts,
  hints, signatures and keys refused without a panic; a negative control); the full run is in git 79d8b74.

  **Reproduce.** Three steps can be rerun by anyone from the public repository: the vector hashes,
  the OpenSSL oracle and the graph and `cargo-deny` check, below. The scratch-crate probe that produced the results
  above (its source, the script that cuts the ACVP cases, the `./dev` command, the throwaway volumes and the cleanup)
  is studio-internal and kept for the studio at `internal/spikes/PS264-mldsa-probe/`, which is not part of the public
  repository. **The durable public reproduction is condition 8**: the ACVP and OpenSSL vectors committed in
  `crates/crypto/tests/vectors/ml_dsa_65/` and the tests that run them on every `just ci`.

  ```sh
  # 1. Host: the NIST ACVP files, pinned by commit and checked by SHA-256
  C=975de31eb83d87039ec88934fdc47d8c312b892d
  for f in keyGen sigVer sigGen; do
    curl -sSfL -o "$f.json" \
      "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$C/gen-val/json-files/ML-DSA-$f-FIPS204/internalProjection.json"
  done
  shasum -a 256 keyGen.json sigVer.json sigGen.json
  # e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf  keyGen.json
  # 47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437  sigVer.json
  # 72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22  sigGen.json

  # 2. Host: OpenSSL 3.5 or later as the oracle (fixed seed 00..1f, then a signature under a Pigeon domain as context)
  openssl genpkey -algorithm ML-DSA-65 \
    -pkeyopt hexseed:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f -out k.pem
  openssl pkey -in k.pem -pubout -outform DER | tail -c 1952 | xxd -p | tr -d '\n' > fixed-seed-pk.hex
  openssl pkey -in k.pem -pubout -out pub.pem
  printf 'probe message' > msg
  openssl pkeyutl -sign -rawin -inkey k.pem -in msg -pkeyopt context-string:pigeon.identity-doc.v1 -out sig.bin
  openssl pkeyutl -verify -rawin -pubin -inkey pub.pem -in msg -sigfile sig.bin \
    -pkeyopt context-string:pigeon.identity-doc.v1          # "Signature Verified Successfully"
  openssl pkeyutl -verify -rawin -pubin -inkey pub.pem -in msg -sigfile sig.bin \
    -pkeyopt context-string:pigeon.device-list.v1           # "Signature Verification Failure", exit 1

  # 3. Repository root: the graph and cargo-deny check on a copy of the workspace in the container's /tmp
  #    (nothing is written to the repository; crates are downloaded into the registry volume; check `docker ps` first)
  DEV_VOL_TARGET=pigeon-target-<prefix>-probe ./dev sh -c '
    set -e
    rm -rf /tmp/ws && mkdir /tmp/ws
    tar -C /w --exclude=node_modules --exclude=target -cf - Cargo.toml Cargo.lock deny.toml rust-toolchain.toml crates apps | tar -xf - -C /tmp/ws
    cd /tmp/ws
    dups() { cargo tree -d --locked -e normal,build --target all | grep -E "^[a-z0-9_-]+ v" | sort -u; }
    dups > /tmp/before.txt
    sed -i "0,/^\[dependencies\]/s//[dependencies]\nml-dsa = { version = \"=0.1.1\", default-features = false, features = [\"alloc\", \"rand_core\", \"zeroize\"] }\nshake = { version = \"=0.1.0\", default-features = false, features = [\"zeroize\"] }/" crates/crypto/Cargo.toml
    cargo update -p pigeon-crypto
    dups > /tmp/after.txt
    echo "new duplicates:"; comm -13 /tmp/before.txt /tmp/after.txt
    cargo deny --all-features check bans licenses sources
    printf "\n[[bans.features]]\ncrate = \"ml-dsa\"\ndeny = [\"default\", \"getrandom\", \"pkcs8\"]\n\n[[bans.deny]]\ncrate = \"libcrux-ml-dsa\"\n" >> deny.toml
    cargo deny --all-features check bans
    sed -i "s/features = \[\"alloc\", \"rand_core\", \"zeroize\"\]/features = [\"alloc\", \"rand_core\", \"zeroize\", \"getrandom\"]/" crates/crypto/Cargo.toml
    if cargo deny --all-features check bans; then echo "UNEXPECTED: planted getrandom passed"; exit 1; else echo "planted getrandom refused (expected)"; fi'
  docker volume rm pigeon-target-<prefix>-probe
  ```

  Expected from step 3 (run on 2026-10-23): an empty list after `new duplicates:`, `bans ok, licenses ok, sources ok`,
  then `bans ok` with the two entries of condition 2, then `error[feature-banned]: feature 'getrandom' for crate
  'ml-dsa = 0.1.1' is explicitly denied`, `bans FAILED` and `planted getrandom refused (expected)`, exit 0. Step 2's
  `fixed-seed-pk.hex` is the key the probe compares against.

  **What PS-265 (PQ-13) must do with this choice** (binding; these are the D-SIG conditions):
  1. Dependencies, in `crates/crypto` only: `ml-dsa = { version = "=0.1.1", default-features = false, features =
     ["alloc", "rand_core", "zeroize"] }` and `shake = { version = "=0.1.0", default-features = false, features =
     ["zeroize"] }`, the second only to turn on the wiping of the SHAKE state (feature unification, as `hmac` is used for
     `hkdf`). Never the `getrandom` feature (it adds `crypto_common::Generate::generate` and `try_generate`, an OS draw
     through `getrandom::SysRng` outside ADR 0013 §3.6; both are `#[cfg(feature = "getrandom")]` in `crypto-common`
     0.2.2 `src/generate.rs`) and never `pkcs8`. In our graph `crypto-common`'s
     `getrandom` feature is already on, independently of `ml-dsa`'s features: `libsignal-protocol` → `aes-gcm-siv`
     (default features) → `aead` `getrandom` → `crypto-common` `getrandom` (`cargo tree -e features -i
     crypto-common@0.2.2`). With `ml-dsa`'s `rand_core` (which re-exports `Generate`), `generate` and `try_generate`
     are therefore reachable in `pigeon-crypto` today; condition 6 now lists them. The lock must keep `ctutils` ≥ 0.4.4 (RUSTSEC-2026-0385) and `cmov` ≥ 0.5.4 (GHSA-3rjw-m598-pq24), which
     it already has (0.4.4 and 0.5.4); `keccak` is not in the root lock today and arrives with this dependency at 0.2.2,
     above the 0.1.6 that fixed RUSTSEC-2026-0012. **Track A conflict:** `openmls_rust_crypto` 0.6.0 depends on
     `ml-dsa` 0.1.0 with its default features (`alloc`, `getrandom`, `pkcs8`). When it enters the root lock, Cargo
     unifies features, so `pigeon-crypto`'s `ml-dsa` also gets `getrandom` and `pkcs8`, and
     `crypto_common::Generate::generate` and `try_generate` come into existence there.
  2. `cargo-deny` entries: no `bans.skip` and no advisory ignore are needed. Add a feature ban and a second-implementation
     ban: `[[bans.features]] crate = "ml-dsa", deny = ["default", "getrandom", "pkcs8"]` and `[[bans.deny]] crate =
     "libcrux-ml-dsa"` (an M6 card that needs libcrux revisits it). Measured here on a copy of the workspace: with the
     chosen features `bans ok`; with `getrandom` planted, `error[feature-banned]` and `bans FAILED`. The feature ban
     turns `just deny` red the day `openmls_rust_crypto` enters the root lock (condition 1). The card that brings it
     relaxes the ban in the same change: **PS-267** (spike S9) if the spike puts it in the root lock, otherwise
     **PS-241** (the Pigeon `OpenMlsProvider`). The feature ban acts on `ml-dsa`'s own
     `default`, `getrandom` and `pkcs8` features (the first two would add `ml-dsa`'s direct `getrandom` dependency and
     its `Generate` entry points through `ml-dsa`); it does not, and cannot, keep `crypto-common`'s `getrandom` off,
     which `aead` turns on (condition 1). The rule "no OS draw by `ml-dsa` outside ADR 0013 §3.6" is therefore carried
     by the `clippy.toml` entries of condition 6 from PS-265 on, not only after the PS-267 or PS-241 change. The card that relaxes the ban keeps every entry of condition 6 and
     records its change in this section by amendment.
  3. The wrapper holds only ξ (32 bytes, derived from the seed under `pigeon.identity-pq.v1`) in a zeroizing field. It
     has no `Clone`, `Copy`, `Debug`, `Display`, `Serialize` or bytes getter, with one `trybuild` compile-fail test per
     trait and a zeroize test bound to the field's real type (not a hand-written marker impl). Per use it builds
     `<ml_dsa::SigningKey<MlDsa65> as KeyInit>::new(&ξ)` (not `from_seed`: the randomness guard refuses that name in
     `pigeon-crypto` and accepts no allow comment there), signs, and drops it at the end of the call. Neither
     `ml_dsa::SigningKey` nor `ExpandedSigningKey` appears in a public signature (public-surface test). The `zeroize`
     features of `ml-dsa` and `shake` are proven on by compile-time bounds `T: ZeroizeOnDrop` for
     `ml_dsa::SigningKey<MlDsa65>`, `ml_dsa::ExpandedSigningKey<MlDsa65>` and `shake::Shake256`: those marker impls exist
     only under the same `cfg(feature = "zeroize")` as the wiping `Drop` bodies read above, so the bound shows the feature
     is on, and the wiping itself rests on that reading, which every bump of the pin repeats. The squeezing state, the
     reader `finalize_xof` returns (`shake::Shake256Reader`, `ShakeReader<136>`), cannot be bounded the same way:
     `shake` 0.1.0 gives it a wiping `Drop` under the same `cfg(feature = "zeroize")` but no `ZeroizeOnDrop` impl
     (`src/lib.rs`, read 2026-10-23), so the `Shake256` bound is what proves the feature for both. If a later `shake`
     adds the impl, the test adds `Shake256Reader` to the bounds; the pin-bump line of condition 10 checks it.
  4. Signing: `key.expanded_key().sign_randomized(message, domain_ascii, &mut rng)`, where `rng` is a crate-private
     one-shot type implementing `ml_dsa::signature::rand_core::{TryRng, TryCryptoRng}` that holds one 32-byte block drawn
     through the ADR 0013 §3.6 aborting draw path (an all-zero block is refused like `R`, §3.7) and refuses any other
     request with an error. No direct `rand_core` 0.10 dependency is needed: the traits are re-exported. The
     `#[doc(hidden)]` `expanded_key()` is accepted under the `=` pin; a bump re-checks it, and the ACVP and frozen
     vectors catch a change of behaviour.
  5. Verification: exact lengths before any decode (`EncodedVerifyingKey::<MlDsa65>::try_from`, 1 952 bytes;
     `Signature::<MlDsa65>::try_from`, 3 309 bytes, which refuses non-canonical hints and an out-of-range z), then
     `verify_with_context(message, domain_ascii, &signature)`. Every 1 952-byte string decodes to exactly one key (t1 is
     packed 10 bits per coefficient, all values valid), so a pinned key is compared byte for byte.
  6. `clippy.toml` of `crates/crypto` disallows the paths below, each with a negative control in `examples/` and no
     `allow-invalid`. Every path was checked on 2026-10-23 against the pinned sources (`ml-dsa` 0.1.1, `signature`
     3.0.0, `crypto-common` 0.2.2) with its `cfg` gate, and exists under the chosen features (`alloc`, `rand_core`,
     `zeroize`; `ml-dsa` turns on `signature/digest` itself). Trait methods use the public path of the defining crate
     (its modules `signer`, `verifier` and `generate` are private and re-exported at the crate root), not the `ml_dsa::`
     re-export; inherent methods use the `ml_dsa::` root re-export of the type, because `ml-dsa`'s `signing` and
     `verifying` modules are private. Clippy's own report of an unreachable path, which `tests/clippy_disallowed.rs`
     turns into a failure, is the final check of each one.
     - `ml-dsa` inherent methods (no `cfg` gate unless named): `ml_dsa::SigningKey::from_seed`, `as_seed`, `to_seed`;
       `ml_dsa::ExpandedSigningKey::from_seed`, `sign_internal`, `sign_deterministic`, `sign_mu_deterministic`,
       `sign_mu_randomized` (`rand_core`), `from_expanded` and `to_expanded` (both `#[deprecated]`, still public);
       `ml_dsa::VerifyingKey::verify_internal`, `verify_mu`, `compute_mu`. (`expanded_key`, `sign_randomized`,
       `verify_with_context`, `encode` and `decode` are the allowed API.)
     - `signature` traits that `ml-dsa` implements or that cover it by a blanket impl (all with an empty context or a
       caller-chosen μ): `signature::Signer::sign`, `try_sign`; `signature::MultipartSigner::multipart_sign`,
       `try_multipart_sign`; `signature::DigestSigner::sign_digest`, `try_sign_digest` (`digest`);
       `signature::RandomizedSigner::sign_with_rng`, `try_sign_with_rng` (`rand_core`);
       `signature::RandomizedMultipartSigner::multipart_sign_with_rng`, `try_multipart_sign_with_rng` (`rand_core`);
       `signature::RandomizedDigestSigner::sign_digest_with_rng`, `try_sign_digest_with_rng` (`digest` and
       `rand_core`); `signature::RandomizedSignerMut::sign_with_rng`, `try_sign_with_rng` (`rand_core`, blanket over
       `RandomizedSigner`); `signature::AsyncSigner::sign_async` (blanket over `Signer`, no gate);
       `signature::AsyncRandomizedSigner::sign_with_rng_async`, `try_sign_with_rng_async` (`rand_core`, blanket);
       `signature::Verifier::verify`; `signature::MultipartVerifier::multipart_verify`;
       `signature::DigestVerifier::verify_digest` (`digest`); `signature::AsyncVerifier::verify_async` and
       `signature::AsyncMultipartVerifier::multipart_verify_async` (blankets, no gate).
     - `crypto-common`: `crypto_common::KeyExport::to_bytes` (returns the seed by copy; no gate);
       `crypto_common::Generate::try_generate_from_rng` and `crypto_common::Generate::generate_from_rng` (`rand_core`;
       a draw from a caller RNG, not through condition 4).
     - The two `from_seed` controls live in a test target,
       `crates/crypto/tests/forbidden_ml_dsa_seed_calls.rs`, compiled out without the `lint-negative-controls`
       feature, because the PS-236 randomness guard refuses the name `from_seed` in every non-test file of
       `pigeon-crypto` (example roots included) and accepts no allow comment; the guard gets no exemption. Also added:
       `crypto_common::KeyInit::generate_key` (deprecated, but `allow(deprecated)` would silence its only warning).
     - `crypto_common::Generate::generate` and `crypto_common::Generate::try_generate`
       (`getrandom` of `crypto-common`, already on through `aead`, condition 1): listed by PS-265 with their negative
       control; the source rule of `tests/it/source_rules.rs` refuses the trait name `Generate` and `try_generate`, and,
       parsing every file with `syn` (nested modules and blocks, groups and `::` roots included), **every glob import
       under `ml_dsa`, `crypto_common` and `signature`** and any rename of those three crates (`use … as`, `extern crate
       … as`; raw identifiers `r#…` included). Known escape classes of that source rule: `use` items produced by
       macros and module aliases or re-exports of a guarded crate's modules (`use ml_dsa::common; use
       common::*;`); for those the `clippy.toml` entries of this condition carry the rule, since they forbid
       the methods themselves whatever the import.
     - Not listed, because they do not exist under the chosen features: the `pkcs8` encoding traits (`pkcs8`,
       banned in condition 2).
  7. ADR 0013 compliance (criterion 8 of PQ-13): a new row in ADR 0013 §3.3, "ML-DSA signing randomness `rnd`, 32
     bytes, drawn by `pigeon-crypto` through the aborting path and handed to `sign_randomized`; OS; hedged by FIPS 204
     itself (ρ″ = H(K ‖ rnd ‖ μ)), as row 15 is by libsignal". The card needs ADR 0013 in its paths.
  8. Vectors and oracles: every ML-DSA-65 case of the three ACVP files above (keyGen 25, sigVer 15 of the external pure
     group, the hedged external pure sigGen group through the one-shot RNG), committed with their source commit and
     SHA-256; the `pigeon.identity-pq.v1` known-answer vector and one frozen signature per domain checked against
     OpenSSL 3.5 or later (`openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:…`, `openssl pkeyutl -verify -rawin
     -pkeyopt context-string:…`). The hedged sigGen group is checked by verifying its
     15 ACVP signatures with the pinned verifier (each verifies, a changed byte does not), not by re-signing: the
     group gives only the expanded secret key, and building a signer from it needs `ExpandedSigningKey::from_expanded`,
     which condition 6 forbids in every target. The signer is checked byte for byte on its real path
     (`sign_randomized` with the one-shot block) against OpenSSL 3.6.3 signatures made with a fixed `hextest-entropy`,
     one per record domain (`crates/crypto/tests/vectors/ml_dsa_65/openssl_frozen.txt`). `libcrux-ml-dsa` stays an oracle for one-off probes only: as a dev-dependency it would
     bring the six duplicates into the lock.
  9. Residual risk, accepted (low): `ml-dsa` 0.1.1 does not wipe some stack intermediates (`rnd` inside
     `sign_randomized`, ρ″ and the mask y inside `raw_sign_mu`, and the copies a move of the expanded key leaves before
     it is boxed). Reading them needs the process memory, where ξ itself lives while the profile is unlocked. Follow-up:
     report upstream and re-read at each bump.
  10. Pin bumps: the ADR 0001 §2.8 checklist has a line for `ml-dsa` and `shake`. On every bump: re-read the zeroizing
      `Drop` bodies and their `cfg` (condition 3), whether `ShakeReader` gained a `ZeroizeOnDrop` impl, the
      `#[doc(hidden)]` status of `expanded_key()` (condition 4), the names on the shared clippy ban list
      `tools/guards/clippy-bans.toml` (condition 6; the `ml_dsa`, `signature` and `crypto_common` entries and the five
      `argon2` and `password_hash` method entries of ADR 0002 section 2.4 are marked `pinned`), and the advisories; then
      rerun the ACVP and OpenSSL vectors. The exact-version pin table `REVIEWED_PINS` in
      `tools/guards/src/lockfile/pins.rs` has a row for `ml-dsa`, `signature`, `crypto-common`, `argon2` and
      `password-hash` (and, ahead of their entry sets, for `digest`, `sha2`, `hkdf`, `hmac`, `rand`, `rand_core`,
      `getrandom`, `tokio`, `web-sys` and `libsignal-protocol`): `Rule::ClippyBans` (`just guards`) fails on any other
      locked version, so a bump cannot land until the reader has read the new methods against the entries and changed
      the row (PS-748). The `cargo-deny` entries of condition 2 keep their committed negative control
      (`tools/guards/tests/deny_ml_dsa_bans.rs`). Adding `shake*`, `keccak` and `module-lattice` to the guard's crypto
      library patterns is a separate card, PS-282 (technical-director). What PS-265 needed in its paths and criteria is
      in git 79d8b74.
- **Per-leaf credentials stay small.** The v2 binding certificate carries only a 32-byte hash of the PQ key, never a
  3 309-byte signature per leaf: a Welcome carries one certificate per existing leaf (ADR 0006 B6), so a per-leaf
  ML-DSA-65 signature would add 3.3 MB to a 1 000-member Welcome.
- **What it does not give.** Libsignal sessions still authenticate by the classical identity key (F5), and the session
  binding by the classical device authentication key (ADR 0011 §2.6): an active attacker with a quantum computer who
  derives those private keys from the public ones can open a session as a listed device of the account whatever the
  peer pinned, and the safety number does not show it, because it covers the same classical keys. The dual signatures
  stop that attacker from forging the records once a contact has pinned the account ML-DSA-65 key (no added device, no
  replaced key, no changed `Profile`); at first sight the pin is trust on first use. PQ-18 would put the ML-DSA-65 key
  into a comparable string; it does not make sessions post-quantum authenticated.
- **Size check against the spec.** `IdentityDoc` carries +1 952 (key) +
  3 309 (signature), about 5.3 KB more than a classical record; `DeviceList`, `Profile` (+3 309 B on every update) and a
  governance operation +3 309 each. The spec fixes no size for `IdentityDoc`, `DeviceList`, `Profile` or a governance
  operation (the avatar size of `Profile` is a value PS-020 must set, and it counts against the same 64 KiB cap). The limit that applies is the 64 KiB
  control-plane message cap (§4.3): an `IdentityDoc` of about 5.5 KB, a `DeviceList` of about 3.4 KB and the 3.3 KB signature part of a `Profile` plus a few
  tens of bytes per device are well inside it. The other limits named in the spec do not apply to these records:
  `HandleEntry` (256 bytes) stays classical, the IPNS record (10 240 bytes) is unchanged, the mailbox buckets carry
  messages, and the MLS credential cap (256 bytes, ADR 0006 C4) concerns leaves. **No spec limit is exceeded.** Any record cap
  stays at or above these sizes; today it is that 64 KiB cap (`MAX_RECORD_BYTES`,
  `crates/proto/src/identity_records/limits.rs`).
- **Device authentication keys** (mailbox proofs, V6) stay XEdDSA: forging one gives access to ciphertext and deletion
  of a mailbox, not content. Revisit with transport.

### 2.9 History key and the symmetric parts

`HistoryKey` is 256 bits from HKDF-SHA256 over a 330.9-bit seed, used with a 256-bit AEAD (F13): Grover leaves about
128 bits, which is the target of the spec. **No algorithm change is needed.** The real quantum exposure of the
history is the way the seed reaches a new device, and that path is a PQXDH + SPQR session (stage Q0). What the roadmap
adds is agility: the object header names the key version and cipher (V13, ADR 0019), so a
`pigeon.history.v2` or another cipher can be introduced by re-encryption with the same seed and without a new account.
The wrap keys, SQLCipher keys and Argon2id parameters are symmetric or hash based and need no change.

### 2.10 What the project says

The README, the UI and the docs say, until stage Q1 ships: "The content of one-to-one messages is protected against
recorded traffic being decrypted by a future quantum computer (PQXDH with Kyber1024 and a post-quantum ratchet). The
content of community messages is not, yet. Authentication (who is who) is classical, and the transport protecting
metadata uses X25519; compare safety numbers." This sits next to the audited-crypto sentence
of ADR 0006 §2.5 (card PQ-7). It does not say "ML-KEM" for the 1:1 prekeys (F2).

## 3. Costs (measured or cited)

All measured numbers come from the programs of appendices A and B: release builds in the `./dev` container (Docker VM
on Apple silicon, 3.9 GiB), one run each, a 152-byte credential in every leaf (the size of the ADR 0006 certificate),
in-memory storage, `use_ratchet_tree_extension(true)`. Times are single runs and vary (ML-DSA signing uses rejection
sampling); use them as orders of magnitude. Method for the steady state is the one of spike S4.

### 3.1 MLS ciphersuites (OpenMLS 0.9.2, `openmls_rust_crypto` 0.6.0, feature on)

Sizes in bytes.

| Suite (provisional code point) | KeyPackage | Steady self-update commit N=16 / 64 / 128 | Ratchet tree N=128 | Welcome N=100 | Welcome N=1 000 | First self-update after a bulk add of 1 000 |
|---|---|---|---|---|---|---|
| 0x0001 X25519 / AES-128-GCM / Ed25519 (baseline) | 445 | 1 007 / 1 241 / 1 358 | 54 815 | 50 645 | 497 251 | 82 897 |
| 0x004F ML-KEM-768 + X25519 / AES-128-GCM / Ed25519 | 2 815 (6.3x) | 11 288 / 16 070 / 18 465 (13.6x at 128) | 356 990 (6.5x) | 287 527 | 2 784 286 (5.6x) | 1 184 940 (14.3x) |
| 0x0052 hybrid / ChaCha20 / ML-DSA-44 | 8 808 | not measured | not measured | 662 180 | 6 475 487 | 1 207 965 |
| 0x0051 ML-KEM-768 / AES-256-GCM / ML-DSA-65 | 11 162 (25x) | 19 513 / 24 201 / 26 547 (19.5x) | 1 014 142 (18.5x) | 810 842 | 7 942 553 (16x) | 1 178 031 |

Per tree level the hybrid commit grows about 2.4 KB (classical: about 120 bytes, S4). Labelled extrapolation, not
measured: a hybrid steady commit of about 28 KB at 2 000 members and 33 KB at 10 000; a hybrid ratchet tree of about
2.8 KB per leaf (28 MB at 10 000 leaves).

CPU, N=128 (creator): classical self-update 1.6 ms, hybrid 2.9 ms, 0x0051 14.3 ms; a member processing it: 1.3 ms,
3.5 ms, 16.1 ms; building a KeyPackage: 72 us, 154 us, 845 us; bulk add of 1 000: 228 ms, 771 ms, 4 653 ms; joining
from a 1 000-member Welcome: 32 ms, 49 ms, 181 ms. The wire is the cost; the CPU is the same order of magnitude.
Cryspen's April 2024 numbers for the older X-Wing suite (`0x004D`) agree in shape: key package 2 669 B
against 299 B, Welcome 5 457 B against 716 B, about 2x the computation.

Object limits (spec §4.5, largest blob 256 KiB = 262 144 bytes): a classical Welcome with the tree reaches the limit
at about 517 members (506 bytes per leaf); a hybrid one at about 91 (2 875 bytes per leaf).

### 3.2 Track B (2.7.3)

Bytes of the KEM, sidecar and extension rows follow from the sizes of section 3.4 (ML-KEM-1024) and the layouts of 2.7.3;
the rows marked "estimate" add the extension to the measured 0x0001 sizes of 3.1 and were not run.

| Item | Bytes | CPU |
|---|---|---|
| PQ key in a KeyPackage extension (ML-KEM-1024 encapsulation key, libsignal serialization) | 1 569 plus about 6 of extension header | key generation 19 us |
| Sidecar per joiner or per rekey (version, purpose, epoch, `h_pub`, ciphertext 1 569, sealed PSK 48) | 1 659 | encapsulate 20 us, decapsulate 21 us |
| KeyPackage of a Track B member without rule 5 (estimate) | about 2 020 (445 + 1 575) | |
| PSK proposal and PSK ids in the commit and the Welcome | about 100 per proposal (id about 60, nonce 32) | negligible |
| **Only with rule 5 (PQ-10b):** per-member PQ key as a LeafNode extension, in every leaf of the tree, Welcome tree, KeyPackage and update path (estimate) | about 1 575 per leaf: Welcome tree per leaf about 2 080 (506 + 1 575), so the 256 KiB blob is reached at about 126 members instead of 517; KeyPackage about 3 600; a steady commit about 3 000 instead of 1 400 | one more key generation (19 us) per own commit |
| **Only with rule 5:** rekey sidecars for N remaining members | 1 659 x N (1.7 MB at 1 000, 8.3 MB at 5 000), one mailbox object (under the 4 KiB bucket) per member | 20 us x N (0.1 s at 5 000) |
| Everything else | unchanged from 0x0001 | unchanged |

### 3.3 One-to-one (cited and read from source)

| Item | Size | Source |
|---|---|---|
| Kyber prekey in a published bundle: id 4 + key 1 569 + signature 64 | 1 637 | `bundle_wire.rs` layout |
| Kyber ciphertext in the session-starting message | 1 569 | libsignal `kem.rs` docs (1568 + 1) |
| SPQR ML-KEM-768 encapsulation key / ciphertext, sent in 37 / 34 chunks | 1 184 / 1 088 (about 32 bytes per chunk, derived) | Signal SPQR blog; the blog gives no per-message figure |

### 3.4 Signatures and KEMs (appendix B)

| Algorithm | Public key | Signature or ciphertext | Sign / encapsulate | Verify / decapsulate |
|---|---|---|---|---|
| Ed25519 (XEdDSA is of the same order) | 32 | 64 | 9 us | 18 us |
| ML-DSA-44 | 1 312 | 2 420 | 92 us | 15 us |
| ML-DSA-65 | 1 952 | 3 309 | 53 us | 22 us |
| ML-DSA-87 | 2 592 | 4 627 | 177 us | 31 us |
| SLH-DSA-SHA2-128s | 32 | 7 856 | 112 976 us | 114 us |
| SLH-DSA-SHA2-128f | 32 | 17 088 | 5 393 us | 314 us |
| ML-KEM-768 (libcrux-ml-kem 0.0.10) | 1 184 | 1 088 | 13 us | 14 us |
| ML-KEM-1024 (libcrux-ml-kem 0.0.10) | 1 568 | 1 568 | 20 us | 21 us |

The key, signature and ciphertext sizes are the lengths of the crates' own encodings and equal the tables of FIPS 203,
204 and 205. Added bytes of the v1 dual signature (decided Q7) next to XEdDSA: `IdentityDoc` +5 261 (key 1 952 + signature 3 309);
`DeviceList`, `Profile` (per update) and governance operations +3 309 each; the size check against the spec is in 2.8; a per-leaf MLS credential would be +3 309 per
leaf (rejected in 2.8).

## 4. Roadmap items (cards)

The cards exist on the board; each one's single criterion reads "Implements ADR 0012 §4 card PQ-n exactly as written
there", so **4.2 is the specification of each card**: its numbered, testable criteria. Milestones are those of
`planning/tasks.yaml`; M6 is "Phase 3 preparation (MLS communities)" and also holds the post-v1 post-quantum work.
Every card also keeps the Definition of Done of the handbook (tests, `just ci`, no fake crypto, SPDX headers).

### 4.1 Table

| Id | Board | Title | Owner | Reviewer | Milestone | Points | Depends on and notes |
|---|---|---|---|---|---|---|---|
| PQ-0 | PS-258 | Spec text alignment: Triple Ratchet and Kyber round 3 wording | technical-director | security-lead | M1 | 1 | none. Stays at M1 (user decision 2026-10-29) |
| PQ-1 | PS-259 | Guard: registry of versioned constructions vs code constants | technical-director | security-lead | M5 | 3 | PS-090. M5 (M1 scope review of 2026-10-24) |
| PQ-2 | PS-260 | Session floor: `EstablishedWithPqxdh` and `Spqr` on every session use | crypto-engineer | security-lead | M1 | 2 | none |
| PQ-3 | PS-261 | Format ratchet and floor for signed records | crypto-engineer | security-lead | M1 | 2 | PS-020 |
| PQ-4 | PS-262 | Version floors in config and protocol-id rules | network-engineer | code-reviewer | M2 | 2 | PS-016 |
| PQ-5 | PS-263 | Wrap-format versioning tests | crypto-engineer | security-lead | M1 | 1 | PS-021 |
| PQ-6 | PS-074 (criterion) | History object header with key version and cipher id | crypto-engineer | security-lead | M1 | 0 | a criterion on PS-074, not a card |
| PQ-7 | PS-266 | Claims wording on post-quantum status | ux-designer | security-lead | M4 | 1 | PS-258 |
| PQ-8 | PS-267 | Spike S9: PQ community suites on the pinned OpenMLS | crypto-engineer | security-lead | M6 | 5 | PS-083, PS-187 |
| PQ-9 | PS-268 | MLS binding certificate v2 | technical-director | security-lead | M6 | 2 | PS-187 |
| PQ-10 | PS-270 | Track B without rule 5 | crypto-engineer | security-lead | M6 | 8 | only if PS-267 or PS-269 fails a gate; PS-269 |
| PQ-10b | PS-271 | Track B rule 5: leaf PQ key and rekey on removal | crypto-engineer | security-lead | M6 | 5 | PS-270 |
| PQ-11 | PS-269 | Security review of the PQ community path | security-lead | technical-director | M6 | 3 | PS-267 |
| PQ-12 | PS-272 | Community ciphersuite policy, floor and ReInit flow | sdk-engineer | security-lead | M6 | 5 | PS-267, PS-193 |
| PQ-13 | PS-265 | Hybrid identity signatures, crypto part | crypto-engineer | security-lead | **M1** | 5 | PS-264, PS-090 |
| PQ-13a | PS-264 | Decision point D-SIG: choose the ML-DSA implementation | security-lead | technical-director | **M1** | 1 | none; blocks PS-265 |
| PQ-14 | PS-273 | Spec values for PQ-sized objects and tree-by-reference | technical-director | security-lead | M6 | 1 | PS-086, PS-193; needs the producer or the user |
| PQ-15 | PS-274 | Libsignal `mlkem1024` (`0x0A`) and bundle wire v2 | crypto-engineer | security-lead | M6 | 2 | conditional on libsignal changing its default |
| PQ-16 | PS-275 | Crypto-agility review | technical-director | security-lead | M5 | 1 | repeat at every gate |
| PQ-17 | PS-276 | Identity successor statement (conditional; Q3 is no for v1) | sdk-engineer | security-lead | M6 | 5 | PS-230 |
| PQ-18 | PS-277 | Verification string covering the PQ identity key | sdk-engineer | security-lead | M4 | 3 | PS-265 |

Amendments to existing cards still open: PS-042 (dual-signed governance operations, M3), PS-083 (record
`openmls_libcrux_crypto` 0.4.0 and the pq feature in the pin), PS-187 (the certificate v2 of PQ-9), PS-193 (no external
commits in a Track B community; object limits with PQ sizes). Those to PS-020, PS-021 and PS-074 (PQ-6) are done.

### 4.2 Criteria per card

**PQ-0 (PS-258) Spec text alignment.**
1. Spec §1 (crypto for 1:1) and §3.2 say "Triple Ratchet (Double Ratchet plus SPQR)", and the prekey is described as
   "Kyber1024 as in NIST round 3, key type 0x08", not "ML-KEM".
2. The §8 S1 row notes that the pin includes SPQR.
3. A search of the spec for "Double Ratchet" and "ML-KEM" lists every hit in the submit note, each changed or left on
   purpose with a reason.
4. `just flows` passes.

**PQ-1 (PS-259) Registry guard.**
1. ADR 0012 §2.2 gets machine-readable markers; the guard parses the table and fails loudly on missing markers,
   duplicate rows, unknown columns or an empty table.
2. The guard compares the registry with the code in both directions: a version carrier in code with no row (wrap
   `FORMAT_VERSION`, bundle `WIRE_VERSION`, KDF `alg`, the signing-domain lists, protocol ids, the MLS binding version)
   fails, and a row whose constant is not found in code fails.
3. Every registered construction has a floor constant; a missing floor, or a floor above the newest version, fails.
4. Planted-bad fixtures, each firing: unregistered version byte, row with no code, missing floor, floor above newest,
   malformed table. A clean corpus passes. Each escape found in review becomes a permanent fixture.
5. The guard runs in `just guards` and so in `just ci`.

**PQ-2 (PS-260) Session floor.**
1. Every place in `crates/crypto` that uses a stored session checks `SessionUsabilityRequirements` with both
   `EstablishedWithPqxdh` and `Spqr`.
2. Test: a stored pre-PQXDH session fixture is refused.
3. Test: a session without SPQR state is refused.
4. Control test: a normal session is accepted.
5. Test names state the behaviour; the ADR 0001 §2.8 pin-bump checklist gains the line "re-read `min_version` and the
   usability flags".

**PQ-3 (PS-261) Format ratchet and floor for signed records.**
1. The verifier stores the highest accepted format per account with the account's pinned data.
2. Test: a record of format 1 after a valid record of format 2 for the same account is refused (synthetic format 2
   fixture).
3. Test: the first object seen for an account is accepted at any format from the floor up (the documented
   trust-on-first-use gap).
4. Test: a record below the floor is refused with a typed error, for each record type.
5. The ratchet is cleared only through an explicit call (user action); a test shows nothing else clears it.

**PQ-4 (PS-262) Version floors and protocol-id rules.**
1. A validated configuration key `min_protocol_version` per protocol, per network; start-up refuses a zero, a value
   above the newest, and unknown keys (tests).
2. Test with a real protocol and a test node: the client refuses a node that answers only a version below the floor,
   and says why.
3. Test: a node serves `/0` and `/1` of a protocol at once and each client gets the highest both support.
4. The rule "negotiation only inside the authenticated channel" is stated in `docs/` and checked by a test that the
   negotiation code does not run before the secure channel is up.

**PQ-5 (PS-263) Wrap-format versioning tests.**
1. A frozen v1 wrap (bytes in the test) unlocks with the known password and factor.
2. Test: a wrap whose format version is below the floor is refused before any key derivation.
3. Test: a wrap with an unknown format version is refused before any key derivation.
4. Negative control: a planted change of the floor to 0 makes test 2 fail.

**PQ-6 (criterion on PS-074) History object header.**
1. The header carries a key version and a cipher id inside the authenticated additional data.
2. Test: an unknown key version or cipher id is refused before decryption; a flipped bit in either fails the AEAD.
3. A known-answer vector for the header is in the ADR that PS-074 writes.

**PQ-7 (PS-266) Claims wording.**
1. README, the security documentation under `docs/` and the About screen copy carry the sentence of 2.10 in substance:
   message content of 1:1 is protected against recorded traffic being decrypted later; community message content is
   not yet; authentication is classical and transport metadata uses X25519; compare safety numbers.
2. The UI string is in the translation layer (no concatenation).
3. A check (test or `grep` in the card's evidence) shows the 1:1 prekey is never called "ML-KEM".
4. security-lead reviews the wording.

**PQ-8 (PS-267) Spike S9.**
1. A result document in `internal/spikes/` with PASS, FAIL or PASS WITH CONDITIONS, versions used, URLs, the exact
   reproduce command (through `./dev`, with a name-prefix knob for volumes), and the cold-build time.
2. On the pinned versions with the feature on: create, add, join, commit, persist in SQLCipher and survive a restart for
   the hybrid suite, with the real binding certificate.
3. ReInit from 0x0001 to the PQ suite and back works end to end.
4. A test holds the allow-list of enabled suites and a code-point-to-name map; a renumbering by a pin bump fails it.
5. It shows whether OpenMLS accepts a PSK stored ahead of processing a commit, enforces a GroupContext extension that
   is in RequiredCapabilities, and refuses a GroupContextExtensions proposal that removes it.
6. The sizes of ADR 0012 §3.1 are re-run at the pinned versions and compared.
7. Each gate G1 to G6 of 2.7.2 gets a status in the document.

**PQ-9 (PS-268) MLS binding certificate v2.**
1. ADR 0006 §2.4 is amended with a byte-exact v2 layout: version byte, signature-scheme id, hash of the PQ
   **signature** key, length, with the parse order and the size cap before any parsing.
2. The Welcome verification cost (ADR 0006 B6) with the v2 size is stated with numbers.
3. Test vectors for v1 and v2 (a v1 certificate still verifies in a v1 group; a v2 is refused in a v1 group).

**PQ-10 (PS-270) Track B without rule 5.** Specification: 2.7.3 rules 1 to 4, 6 and 7, tests T1 to T3 and T5 to T8.
1. Track B is a creation-time property: a policy field and a GroupContext extension in RequiredCapabilities; tests that
   a GroupContextExtensions proposal adding, removing or changing it is refused.
2. The KeyPackage extension (inside `KeyPackageTBS`), the presence check on every Add, and the refusal of a last-resort
   or duplicate-extension KeyPackage (T5).
3. The PSK, PSK id and sidecar derivations are byte-exact as in 2.7.3, with known-answer vectors and an independent
   oracle (T1).
4. T2 (including the validly encapsulated attacker sidecar and what rejects it), T3 (quantum oracle with its controls,
   the "enabled late" case and the ReInit case), T6, T7 and T8.
5. Every Welcome (Add, ReInit, branch) carries the chain PSK; external commits are refused; no GroupInfo is published.
6. libsignal's `SharedSecret` is wrapped in a zeroizing type at the call; secret types have no `Debug`, `Display`,
   `Clone` or `Serialize` (compile-fail tests); the PSK is absent from OpenMLS storage after the merge.
7. The new `pigeon.` strings are registered in ADR 0001 [A4] and the registry tests pass; `mlkem1024` is enabled only
   after `0x0A` is registered (ADR 0011 §2.4) and the V8 allow-list still refuses it.
8. **ADR 0013 compliance:** every random draw (`psk_nonce`, KEM encapsulation randomness, KEM key generation) has a row
   in ADR 0013 §3.3, and the encapsulation randomness inside libsignal is listed as the unhedgeable case of §3.5.

**PQ-10b (PS-271) Track B rule 5.** Specification: 2.7.3 rule 5 and test T4.
1. Each member holds a per-member ML-KEM-1024 key as a LeafNode extension inside the leaf's signed TBS and listed in the
   leaf capabilities; it is rotated on every own commit and Update and the old private half is deleted at merge
   (both kept while the member's own commit is pending); tests for rotation and deletion.
2. **(a)** Receivers check that every new or updated leaf carries exactly one well-formed PQ key, different from the
   previous one; tests for zero, two, malformed and unchanged keys.
3. **(b)** The byte-exact PSK id and the sidecar epoch semantics for `purpose = 0x02` are specified in the ADR by
   amendment and tested: a sidecar for another epoch, another group or sealed to a rotated-away key fails.
4. The removing commit carries a fresh PSK sealed to every remaining member; a member without its sidecar cannot
   process the commit and is re-invited (test).
5. T4: without rule 5 a removed member with all classical keys reads the next epoch; with it, it cannot.
6. The policy field `pq_removal` and its cap (validated configuration, default on, cap 1 000 remaining members); above the
   cap the setting text says removed members are not excluded against a future quantum attacker (test of the text and
   of the cap).
7. **ADR 0013 compliance:** the rekey PSK is hedged per ADR 0013 §3.2 under `pigeon.random.mls-pq-rekey-psk.v1`, a new
   row in §3.3.

**PQ-11 (PS-269) Security review of the PQ community path.**
1. A written review of the Track A provider path (G1): `ml-kem`, `x-wing`, `hpke-rs` experimental code and the suite's
   key schedule, with the decision whether the crates stay in the graph with the feature off.
2. A written review of the Track B construction (2.7.3) with every finding either fixed in the ADR or filed as a card.
3. The outcome (Track A go, Track B go, both, neither) is recorded in ADR 0012 by amendment.
4. The card ends with `./kw approve` or `./kw changes` on the cards it reviews.

**PQ-12 (PS-272) Community ciphersuite policy, floor and ReInit flow.**
1. The signed community policy record names the ciphersuite and a floor.
2. Tests: `add_members` refuses a KeyPackage of another suite; a member refuses a Welcome whose suite is below the floor.
3. Test: no single member can lower the floor.
4. An end-to-end test of ReInit from 0x0001 to the PQ suite with the same members and the resumption PSK.
5. A downgrade test: a Welcome for a classical group presented to a community whose floor is the PQ suite is refused.

**PQ-13a (PS-264) Decision point D-SIG.**
1. The security lead chooses the ML-DSA implementation (RustCrypto `ml-dsa` or `libcrux-ml-dsa`) and records the choice in
   ADR 0012 §2.8 by amendment, with the exact `=` pin, the audit status on that day and the advisories.
2. The amendment lists the duplicate-crate consequences (`cargo-deny` skips) and the independent oracles for the vectors.
3. No code in `crates/` changes under this card.

**PQ-13 (PS-265) Hybrid identity signatures, crypto part.** Specification: 2.8.
1. The label `pigeon.identity-pq.v1` is registered in ADR 0001 [A4]; the ML-DSA-65 key is derived from the seed with a
   known-answer vector checked against an independent oracle.
2. A Pigeon wrapper type holds the signing key: compile-fail tests show no `Clone`, `Debug`, `Display` or `Serialize`; a
   test shows the seed is zeroized on drop.
3. A dual-sign API signs `domain || fields` with XEdDSA and with `sign_randomized` using the domain as the context
   string; a dual-verify API requires both. Each of these is refused by a test: missing second signature, malformed
   second signature, wrong context, signatures swapped, wrong pinned key.
4. A pinned PQ key is never replaced: a different key for a pinned account is refused (test).
5. Verification never panics on network input: lengths are checked before decoding and a fuzz or property test feeds
   malformed keys and signatures.
6. The chosen implementation passes the NIST ACVP vectors; it is pinned with `=` and the `cargo-deny` entries exist.
7. `public_items.txt` and the public-surface tests are updated.
8. **ADR 0013 compliance:** the signing randomness has a row in ADR 0013 §3.3.

**PQ-14 (PS-273) Spec values for PQ-sized objects.**
1. A table of every spec size limit that a PQ object meets (`HandleEntry` 256 B, IPNS 10 240 B, mailbox buckets, MLS
   object limits, the 64 KiB control-plane cap) against the sizes of ADR 0012 §3, with the proposed value for each.
2. The tree-by-reference design for Welcomes is decided or escalated.
3. Values the spec lacks go to the producer as needs-decision; none is invented.
4. Decided values enter the spec by a decision-log row.

**PQ-15 (PS-274) Libsignal `mlkem1024` and bundle wire v2.** Conditional on libsignal changing its default.
1. `0x0A` is registered in ADR 0011 §2.4 and in `LIBSIGNAL_SIGNING_CONTEXTS`, with the collision tests passing.
2. Bundle wire v2 has an explicit allow-list of KEM types; a v1 bundle with `0x0A` is refused and a v2 bundle with an
   unlisted type is refused (tests).
3. The ADR 0001 §2.8 pin-bump checklist has the entry.
4. A frozen vector of a v1 bundle still parses.

**PQ-16 (PS-275) Crypto-agility review.**
1. Each fact F1 to F14 of ADR 0012 is re-checked in its primary source and its status (unchanged, changed, obsolete)
   is recorded in an amendment row.
2. Anything that changes a decision (a new IETF revision, an OpenMLS or libsignal release, an audit, a new advisory)
   is listed with a proposed card.
3. The review is repeated at each milestone gate.

**PQ-17 (PS-276) Identity successor statement.** Conditional: only if the user reverses Q3.
1. A registered signing domain for the statement, signed by the old identity, with the successor's `AccountId` inside the
   signed bytes.
2. A verifier test: a contact follows only after the user reconfirms the safety number; a statement for another
   account, a replay and a forged one are refused.
3. A UX flow reviewed by security-lead, reusing PS-230.

**PQ-18 (PS-277) Verification string covering the PQ identity key.** In v1, milestone M4, gate PS-057 (moved from M6 and no longer optional, 2026-11-08, SL-RULE-SLOTS Q1: it ends the trust-on-first-use residual of threat model 2.12).
1. A user-comparable check value that includes a hash of the pinned ML-DSA key, with a test vector.
2. Test: two accounts with the same classical key but different PQ keys produce different strings.
3. Test: a PQ key change for a pinned account is shown as an identity change. Shown from M1.3 on:
   `IdentityConflict::prove` (2.8, "Proof of an identity conflict", card PS-971) proves the change and the contact
   verification of card PS-027 marks the contact changed; PQ-18 keeps this test for its comparable string.

## 5. Open values and questions (not invented here)

Q2 and Q4 are security parameters **decided** by the security lead (review SL-R-PS227). Q1, Q3, Q5, Q6 and Q7 are
**decided by the user on 2026-10-23**. The spec §1 decision-log row carries them.

| # | Question | Status | Value |
|---|---|---|---|
| Q1 | Length of each coexistence window | **decided** (user, 2026-10-23) | Local formats (wrap, history) stay readable for 24 months; network objects for their lifetime plus 30 days; protocol ids for 180 days |
| Q2 | Accept the provisional OpenMLS code points as Pigeon-internal values (G3) | **decided** (security-lead) | Yes: only through an allow-list of the suites Pigeon enables and a test mapping each code point to its suite name; Pigeon-internal only; exit by ReInit when final values exist |
| Q3 | Add a successor statement to ease a new account (spec §3.5 says a rotation is a new account) | **decided** (user, 2026-10-23) | No successor statement in v1; PQ-17 stays conditional |
| Q4 | KEM for Track B | **decided** (security-lead) | ML-KEM-1024 through libsignal's `mlkem1024`, with the V8 bundle allow-list kept at `0x08` until PQ-15 |
| Q5 | Default of PQ rekey on removal (rule 5, O(N) bytes) | **decided** (user, 2026-10-23) | On by default, capped at 1 000 remaining members. Above the cap the community setting text says removed members are not excluded against a future quantum attacker. Until tree-by-reference exists (PQ-14) the 256 KiB Welcome limit is reached at about 126 members |
| Q6 | Which records get a PQ signature first and how the 256-byte `HandleEntry` and the 10 240-byte IPNS record cope | **decided** (user, 2026-10-23) | `IdentityDoc`, `DeviceList` and `Profile` first (M1; `Profile` added by the user on 2026-10-23), then governance operations (M3); `HandleEntry` stays classical; the IPNS record stays as it is |
| Q7 | When the PQ signature becomes required | **decided** (user, 2026-10-23), **against the security lead's recommendation** | Dual signatures in v1: the records of Q6 carry a classical and an ML-DSA-65 signature from v1 and verifiers require both (2.8). PQ-13 and what it depends on move to M1. The security lead's recommendation (optional first, required by a decision-log row at the earliest of NIST IR 8547 final or an audited ML-DSA plus a credible timeline, and by 2033-01-01 at the latest) is kept in 7, item 10 |

## 6. Consequences

Positive:
- Every v1 format has a written way to a v2 and a test that the way cannot be walked backwards (AG1 to AG9).
- The one irreversible object, the identity key, is named, and the decision is explicit: the identity key and
  `AccountId` stay classical, an ML-DSA-65 key derived from the seed is attested in `IdentityDoc` and signs the records
  of Q6 from v1 (Q7, 2.8), and a new account that commits to a post-quantum key exists only by choice (Q3: not in v1).
- 1:1 and the device-linking path are already post-quantum for confidentiality, and the project can say so with
  evidence.
- Communities have a target (Track A) and a specified fallback (Track B) that do not wait for the IETF.

Negative or accepted:
- Communities are not post-quantum in v1. The docs say so (2.10).
- Track A costs 6x the KeyPackage, 14x the steady commit and 5.6x the Welcome, and moves the practical size limits
  down (section 3, G4). Track B costs a custom construction, a narrower resync (no external commits, no published GroupInfo), and it is chosen at community creation: an existing classical community moves in only by ReInit.
- Both rest on unaudited crates (F8, F9); F8 means that is already true of the S4 dependency graph with the feature off.
- Authentication of libsignal sessions stays classical (F5): an active attacker with a quantum computer can impersonate
  an account in a session whatever the peer pinned (2.8, "What it does not give"). The records of Q6 are dual-signed
  from v1, so once a contact has pinned the account ML-DSA-65 key that attacker cannot forge them; at first sight the
  pin is trust on first use.
- Round-3 Kyber is not FIPS 203 until libsignal moves (F2).
- Dual signatures in v1 (Q7): unaudited ML-DSA code is on the v1 trust path (2.8, D-SIG), `IdentityDoc` grows by about 5.3 KB and `DeviceList` by 3.3 KB, and a defect that makes the verifier panic or reject is a denial of service, so the verifier is fuzzed.

## 7. Alternatives rejected

1. **Wait for the IETF and OpenMLS only.** No date, no registered values (F10); the user asked for an alternative.
2. **A post-quantum identity key inside `AccountId` now.** Libsignal authentication would stay classical (F5); +5.3 KB
   per identity record; unaudited libraries; and nothing is lost by this, because the PQ key is derived from the seed and carried in `IdentityDoc` under the classical identity (2.8), with no new account.
3. **Replace instead of hybridize.** A lattice-only or hash-only step with no classical part removes the safety net
   while the libraries have no audit (AG7).
4. **A per-leaf post-quantum signature in the MLS credential.** +3.3 MB on a 1 000-member Welcome (2.8).
5. **SLH-DSA as the main signature.** 7.8 KB or 17 KB per signature and 113 ms to sign (3.4), and the latest `slh-dsa` is a release candidate.
6. **Our own hybrid combiner or our own post-quantum TreeKEM.** Hand-rolled cryptography (handbook rules).
7. **A post-quantum KEM ciphertext to every member on every commit (Track B with a PSK per commit).** O(N) per
   commit destroys the logarithmic cost of MLS. Joins alone are O(1); removals are optional O(N) (2.7.3 rule 5).
8. **Negotiation by an unauthenticated field or a version outside the authenticated bytes.** AG1 and AG5.
9. **Post-quantum transport (Noise, QUIC) in this roadmap.** Content is end-to-end encrypted; the transport protects
   metadata only. A watch item for PQ-16, not a card. **Amended 2026-11-08 (security-lead ruling SL-RULE-SLOTS Q1-B, user
   delegated: safest pick) for the key exchange only:** metadata recorded now can be read later, so PS-1086 (slice M2.3,
   Gate PS-038) puts the hybrid X25519MLKEM768 group on the libp2p TLS handshake for QUIC and TCP, and a classical-only
   peer is refused between nodes and clients; the card's holder step settles whether TCP keeps Noise (with the reason
   stated) or moves to libp2p TLS. What stays rejected here is a post-quantum authenticated transport: the transport's
   authentication stays classical and the "Open (active attacker)" column of 1.3 stands, a watch item of PQ-16.
10. **Dual signatures optional first, required later by a decision-log row** (the security lead's recommendation, Q7). The
    user chose to require both signatures in v1. Consequence: the unaudited ML-DSA code is on the v1 trust path and the
    records are larger (2.8); the decision point D-SIG (PQ-13a) and the panic-safe verifier are the mitigations.

## 8. References

- Spec `docs/architecture/v1-design.md` §1, §3.1, §3.2, §3.5, §4.4, §8, §9. ADRs 0001 [A4]-[A7], §2.3, §2.8, §2.9;
  0002 §2.3, §2.5, §2.6; 0006 §2.2, §2.4, C4, C5; 0008 §2.8; 0010; 0011 §2.1-§2.4. Spike S4 report (studio-internal).
- libsignal releases: https://github.com/signalapp/libsignal/releases · pinned source:
  https://github.com/signalapp/libsignal/tree/b2a5c30f3245c1bcad04b27b1e752a38321c793d
  (`rust/protocol/src/{ratchet,triple_ratchet,session,protocol,pqxdh}.rs`, `kem.rs`, `kem/kyber1024.rs`,
  `kem/mlkem1024.rs`, `state/session.rs`) · SPQR: https://github.com/signalapp/SparsePostQuantumRatchet (tag `v1.6.0`)
- Signal: PQXDH specification https://signal.org/docs/specifications/pqxdh/ (§4.1, §4.8) · PQXDH post
  https://signal.org/blog/pqxdh/ · SPQR and the Triple Ratchet https://signal.org/blog/spqr/ (2025-10-02)
- OpenMLS crates read from crates.io: `openmls` 0.9.2 https://crates.io/crates/openmls ·
  `openmls_traits` 0.6.0 (`src/types.rs`) · `openmls_rust_crypto` 0.6.0 (`src/provider.rs`, `CHANGELOG.md`) ·
  `openmls_libcrux_crypto` 0.4.0 (`src/crypto.rs`, `CHANGELOG.md`); sources at https://docs.rs/crate/openmls_traits/0.6.0/source/
  and the same pattern for the others · Cryspen, "Post-Quantum OpenMLS" (2024-04-11) https://cryspen.com/post/pq-openmls/
- IETF: `draft-ietf-mls-pq-ciphersuites` https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/ ·
  revision 06 text https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.txt ·
  `draft-mahy-mls-xwing` (expired) https://datatracker.ietf.org/doc/draft-mahy-mls-xwing/ ·
  RFC 9420 https://www.rfc-editor.org/rfc/rfc9420.html (§8, §8.4, §11.2, §12.1.5) ·
  RFC 9750 https://www.rfc-editor.org/rfc/rfc9750.html
- NIST: FIPS 203 https://csrc.nist.gov/pubs/fips/203/final · FIPS 204 https://csrc.nist.gov/pubs/fips/204/final
  (final 2024-08-13) · FIPS 205 https://csrc.nist.gov/pubs/fips/205/final · IR 8547 (initial public draft, read in the PDF
  https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf; page https://csrc.nist.gov/pubs/ir/8547/ipd)
- RustCrypto: https://crates.io/crates/ml-dsa · https://crates.io/crates/slh-dsa · https://crates.io/crates/ml-kem ·
  https://crates.io/crates/x-wing · libcrux https://github.com/cryspen/libcrux
- libp2p connections: https://github.com/libp2p/specs/blob/master/connections/README.md
- ML-DSA implementations: `libcrux-ml-dsa` 0.0.11 https://crates.io/crates/libcrux-ml-dsa (README: verification claim) ·
  RUSTSEC-2026-0076 https://rustsec.org/advisories/RUSTSEC-2026-0076 · RUSTSEC-2026-0125
  https://rustsec.org/advisories/RUSTSEC-2026-0125 · RUSTSEC-2026-0126 https://osv.dev/vulnerability/RUSTSEC-2026-0126 ·
  RustCrypto `ml-dsa`: RUSTSEC-2025-0144 https://osv.dev/vulnerability/RUSTSEC-2025-0144 · CVE-2026-24850
  https://advisories.gitlab.com/cargo/ml-dsa/CVE-2026-24850/ · Symbolic Software series on Cryspen
  https://symbolic.software/blog/2026-02-05-cryspen (third-party findings, not an audit)
- Decision D-SIG (PS-264, read and run on 2026-10-23): crate sources `ml-dsa` 0.1.1 (`src/signing.rs`,
  `src/verifying.rs`, `src/hint.rs`, `src/crypto.rs`, `tests/README.md`, `CHANGELOG.md`), `shake` 0.1.0 (`src/lib.rs`),
  `libcrux-ml-dsa` 0.0.11 (`src/types.rs`, `src/ml_dsa_65.rs`, `src/constants.rs`, `Cargo.toml`, `README.md`,
  `CHANGELOG.md`) · advisories: OSV queries https://api.osv.dev/v1/query for `ml-dsa`, `libcrux-ml-dsa`, `keccak`,
  `ctutils`, `cmov`; GHSA-h37v-hp6w-2pp8 https://github.com/advisories/GHSA-h37v-hp6w-2pp8 · RUSTSEC-2026-0077
  https://rustsec.org/advisories/RUSTSEC-2026-0077 · RUSTSEC-2025-0133 https://rustsec.org/advisories/RUSTSEC-2025-0133 ·
  RUSTSEC-2026-0012 https://rustsec.org/advisories/RUSTSEC-2026-0012 · RUSTSEC-2026-0385
  https://rustsec.org/advisories/RUSTSEC-2026-0385 · GHSA-3rjw-m598-pq24 https://github.com/advisories/GHSA-3rjw-m598-pq24
  · NIST ACVP vectors https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files
  (`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigVer-FIPS204`, `ML-DSA-sigGen-FIPS204`) · RustCrypto repository
  https://github.com/RustCrypto/signatures/tree/master/ml-dsa · libcrux repository https://github.com/celabshq/libcrux ·
  OpenSSL 3.6.3 on the host as the independent oracle (FIPS 204 Algorithms 2, 6 and 7 for the hedged signing argument)

## 9. Compliance with the card

Card PS-227's criteria map to 2.1 to 2.4 (rules, 2.2 (the registry), classes, new account), 2.6 to 2.9 and 3.4
(roadmap) and section 4 with the spec §1 decision-log row; the full mapping is in git 79d8b74.

## 10. Reproduce

Both programs are throwaway: they are not in the repository and never imported by a product crate. Save the script
of appendix A (or B) as `<prefix>-probe.sh` outside the repository and run, from the repository root:

```sh
DEV_VOL_TARGET=pigeon-target-<prefix>-probe ./dev sh -c "$(cat <prefix>-probe.sh)" > <prefix>-probe.out 2>&1; echo exit=$?
docker volume rm pigeon-target-<prefix>-probe
```

The script builds a scratch crate in the container's `/tmp` (nothing is written to the repository or to a shared
volume except crates downloaded into the shared registry volume), with `CARGO_TARGET_DIR=/tmp/...` and
`CARGO_BUILD_JOBS=2`. Build times measured on 2026-10-23 with an empty target volume: about 30 s (A) and 46 s (B); a
run takes well under a minute. Expected: lines starting `PROBE|` (A) and `PRIM|`, `STEADY|` (B). Wait while two heavy
builds are already running (`docker ps`). The OpenMLS, provider and RustCrypto crates are pinned with `=`; the other
transitive crates float because the scratch crate has no lockfile, which can change times but not the sizes, which
depend only on the pinned crates.

## 11. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-227 | ADR written; status Proposed |
| 2026-10-23 | PS-227 (recorded edit before QA) | User decisions of 2026-10-23 in section 5 (Q1, Q3, Q5, Q6, Q7); dual signatures in v1 (2.8, 2.5, 3.4, 7 item 10); decision point D-SIG with the facts on both ML-DSA implementations; PQ-13 to M1 with PQ-13a; PQ-10b criteria (a) and (b); unused precomputed PSK deleted at merge; size check of the v1 records against the spec |
| 2026-10-23 | PS-227 (rework, SL-R-PS227) | Track B: creation-time property, ReInit and branch Welcomes, KeyPackage-extension binding, last-resort rule, leaf PQ key and PQ-10b for rule 5, canonical encodings, sidecar matching, secret handling, tests T2/T3/T5/T8; 2.8 pinned PQ key, randomized signing, wrapper type; wording fixes; cards PQ-1, PQ-5, PQ-10, PQ-10b, PQ-13, PQ-18; section 5 statuses |
| 2026-10-23 | PS-264 (PQ-13a, security lead) | Decision D-SIG in 2.8: RustCrypto `ml-dsa =0.1.1` (with `shake =0.1.0` for its `zeroize` feature); audit status and advisories on that day (three advisories added to the facts table); graph measured against the root lock (no duplicate, no `bans.skip`; libcrux would add six); the `cargo-deny` feature and crate bans; the proof run on NIST ACVP vectors with OpenSSL 3.6.3 and `libcrux-ml-dsa` as independent oracles; the binding conditions for PS-265; references in section 8 |
| 2026-10-23 | PS-264 (rework, TD-R-PS264) | 2.8 D-SIG: the Track A feature conflict (`openmls_rust_crypto` 0.6.0 wants `ml-dsa` with default features; PS-267 or PS-241 relaxes the feature ban and the `clippy.toml` disallow then carries the rule) in reason (4) and conditions 1-2; `keccak` arrives with the dependency; the `ShakeReader` bound question in condition 3; a Reproduce block (vector URLs and SHA-256, OpenSSL commands, scratch manifest, `./dev` invocation; the durable reproduction is PS-265 condition 8); condition 10, what PS-265 needs |
| 2026-10-23 | PS-264 (rework r2, TD-R-PS264) | 2.8 D-SIG condition 6: only paths that exist under the chosen features, checked with their `cfg` gates in `ml-dsa` 0.1.1, `signature` 3.0.0 and `crypto-common` 0.2.2, trait methods by the defining crate's path (`crypto_common::Generate::try_generate_from_rng`, `signature::…`), blanket-impl traits added; `generate` and `try_generate` (`getrandom` only) move to the PS-267/PS-241 change that relaxes the feature ban (conditions 1 and 2) |
| 2026-10-23 | PS-264 (rework r3, QA) | 2.8 D-SIG "Reproduce": the publicly rerunnable steps before PS-265 (vector hashes, OpenSSL oracle, the graph and `cargo-deny` check as one `./dev` command, run again on 2026-10-23); the scratch-crate probe is kept studio-internal at `internal/spikes/PS264-mldsa-probe/` (source, case cutter, `./dev` command, cleanup; run from a clean copy); the durable public reproduction is PS-265 condition 8 |
| 2026-10-23 | PS-265 (review SL-R-PS242) | 2.8 D-SIG conditions 1, 2 and 6 corrected: `crypto-common`'s `getrandom` is already unified on in `pigeon-crypto` through `libsignal-protocol` → `aes-gcm-siv` → `aead`, so `Generate::generate` and `try_generate` are reachable now; PS-265 lists them in `clippy.toml` with a negative control and in the source rule; the `ml-dsa` feature ban covers only `ml-dsa`'s own features, and the `clippy.toml` entries carry the rule from PS-265 on |
| 2026-10-23 | PS-265 (security-lead decisions, SL-R-PS265) | 2.8 D-SIG: condition 8, the hedged sigGen group is verified rather than re-signed (condition 6 forbids `from_expanded`) and the signer is checked byte for byte against OpenSSL `hextest-entropy` on its real path; condition 6, the `from_seed` controls live in a feature-gated test target with no guard exemption, and `crypto_common::KeyInit::generate_key` is listed; condition 2, the stale sentence that the feature ban carries the rule until PS-267 or PS-241 is removed |
| 2026-10-24 | PS-492 (TD-PS492) | 2.2 rows V6, V7 and V10: the strings and protocol id of ADR 0021 §2.10 and §2.12 (ADR 0001 [A21]); the two mailbox domains of the device auth key are marked retired |
| 2026-10-24 | PS-495 (NE-PS495) | 2.2 row V10: the `/pigeon/mailbox/1` wire types exist in `pigeon_proto::mailbox_v1`; canonical-encoding rule inside a version; `/0` and `/1` coexist only during the move |
| 2026-10-25 | PS-592 (CE-PS592) | 2.2 rows V5, V6 and V10: the two signing domains and the `/pigeon/mailbox/1` messages of spec §3.8.4 (device linking); new row V16 for the linking invitation's versions (the step-3 reply's version byte added after the security-lead review SL-R3). No rule of this ADR changes |
| 2026-10-29 | PS-745 (technical-director) | Status line updated 2026-10-29 (PS-745): the condition "moves to Accepted only when the security lead approves card PS-227" is met by PS-227 Done. No rule of this ADR changes |
| 2026-10-30 | PS-327 (technical-director) | 4.1 table: PQ-0 (PS-258) stays at M1 (user decision 2026-10-29); PQ-1 (PS-259) is assigned to M5, as the M1 scope review of 2026-10-24 moved it and as the cards on the board say. No rule or criterion changes |
| 2026-10-31 | PS-811 (CE-PS811-r2; review SL-PS811) | 2.2 new row V17 for `pigeon.device-address.v1` (ADR 0011 §2.6, registered since ADR 0001 A13 but missing from this registry) and new row V18 for `pigeon.device-fingerprint.v1` (ADR 0001 §2.10, display only, version-skew rule); 2.3 class bullets name both. No rule of this ADR changes |
| 2026-10-31 | PS-827 (spec §3.8.5, ADR 0001 [A29]) | 2.2 row V6: the device-auth-key domain `pigeon.linking-confirm.v1`, the temporary device key's confirm of its intro queue |
| 2026-11-01 | PS-864 (ADR 0021 §2.5, ADR 0001 [A30], user decision 2026-11-01) | 2.2 new row V20: the stored received-grant record is format 2, refused at decode before any AEAD when it is any other; pre-release, no migration |
| 2026-11-01 | PS-480 (technical-director) | 2.2 new row V19 for the rendezvous blob version of ADR 0010 (§2.3.1, §2.3.4, §2.3.5): version byte in the AAD and the signed message, floor and newest 1, no negotiation, size budget. **O7 of ADR 0010 §2.4 confirmed by the technical director:** the values of ADR 0010 §2.3.1 (16 x 64 for `capabilities`, 8 x 128 for `client_addresses`, the ASCII alphabet, the separate field instead of a flag, no fallback to `addresses`, the blob version byte as the only version, the product shape, the refused address classes) are accepted as the security-lead decided them; checked against AG1 to AG9 and the budget (the fields of version 1 at their caps are 2 447 bytes against the 4 094-byte envelope cap, and the version byte is authenticated twice). ADR 0010 §2.3.1 and §2.4 (O7) now cite this row |
| 2026-11-07 | PS-1021 (technical-director TD-PS1021) | Body rewritten as the decision in force; no rule added, dropped or changed in meaning; section numbers, numbered items, 2.7.3, 4.2, user decisions, residuals and code blocks unchanged; contradictions K1 to K10 listed on the card with both texts and ruled by SL-RULE-PS1021 (rows below) |
| 2026-11-07 | PS-1021 (technical-director TD-PS1021, summary) | Header: the Accepted condition (row PS-745) removed, History line added; history in git 79d8b74 |
| 2026-11-07 | PS-1021 (technical-director TD-PS1021, summary) | Provenance card ids dropped: 2.2 V6 PS-827, V10 PS-495, V15 PS-482, V16 PS-594; 2.8 D-SIG the two "added by PS-264" tags, "not two" and the five "[PS-265, ...]" tags of conditions 1, 2, 6 and 8; history in git 79d8b74 |
| 2026-11-07 | PS-1021 (technical-director TD-PS1021, summary) | 2.8 D-SIG: "The choice is recorded here, by amendment, before any code" and the technical director's reading before the decision removed (superseded by Decision D-SIG); history in git 79d8b74 |
| 2026-11-07 | PS-1021 (technical-director TD-PS1021, summary) | Pointers to done cards replaced or cut: 2.8 size check (PS-020; the cap rule kept, today `MAX_RECORD_BYTES`), 2.9 (PS-074, now ADR 0019), 4.1 notes of PQ-0, PQ-1, PQ-13 and the card-amendment paragraph, 5 intro (PS-227), 6 (PS-020 points); history in git 79d8b74 |
| 2026-11-07 | PS-1021 (technical-director TD-PS1021, summary; producer scope decision) | 2.8 D-SIG: the facts table before the decision cut to one line with the audit status and the advisories (the decision says "listed above"); the proof-run narrative cut to one line; condition 10 keeps the pin-bump and `REVIEWED_PINS` rule, its PS-265 paths list (quoted by the PS-265 criteria in `planning/tasks.yaml`) cut to one line; section 9 cut to one line, K6 applied there (the spec row of K6 is card PS-1032). Each points to git 79d8b74; the D-SIG Reproduce block kept |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K1) | 2.2 V10: `/0` retired and removed, no side-by-side window |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K2) | V5, V6, V10, 2.8 Plan: status follows the code; only `pigeon.governance-op.v1` not yet in code |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K3) | 1.3 and section 6 follow Q7: Q6 records dual-signed from v1, protected once the ML-DSA-65 key is pinned; 2.10 unchanged |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K4) | 2.4: no same-seed flow and no account move in v1; Q3 decided |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K5) | 2.8 condition 6: dropped card ids PS-296, PS-297 removed; PS-757 rewrites the condition |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K6) | Section 9: the registry without a count; spec decision-log row likewise |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K7) | 2.6 quotes the PQ-0 wording |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K8) | Header: section 5 values decided |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K9) | 2.8 D-SIG Reproduce: PS-265 landed; condition 8 vectors path |
| 2026-11-07 | PS-1021 (security-lead ruling SL-RULE-PS1021, K10) | 2.8 What it does not give: libsignal sessions are impersonable by an active quantum attacker whatever is pinned; residual stated more strictly |
| 2026-11-07 | PS-1058 (security-lead SL-PS1058, follows SL-RULE-PS1021 K10) | 2.6 Open and accepted: pinning and the safety number defend against a classical attacker; they do not defend a session against an active quantum attacker, who can open a session as a listed device whatever the peer pinned; records are defended once the ML-DSA-65 key is pinned; stated as 2.8 What it does not give states it. No rule added, dropped or changed |
| 2026-11-08 | PS-1092 (technical-director TD-PS1092; security-lead SL-RULE-SLOTS Q1, user delegated 2026-11-08: safest, security-lead pick) | Section 7, item 9: the hybrid key exchange on the transport is adopted by PS-1086 (slice M2.3, Gate PS-038); a post-quantum authenticated transport stays rejected, a watch item of PQ-16 (PS-275, which gains a per-gate check of libsignal for PQ-authenticated sessions). Section 4.1 and 4.2: PQ-18 (PS-277) moves from M6 to M4 and is no longer optional, under Gate PS-057. No other rule or value changes; 1.3 keeps its text until PS-1086 lands |
| 2026-11-09 | PS-1060 (CE-G4; holder SL-HOLD-PS971 F1, A2, SL-HOLD-PS1060) | 2.8 Plan: a signer refuses a PQ key not paired with its identity key (`RecordSigner::new`, `dual_sign`, `UnpairedIdentityKeys`, checked before the domain and any signature); the test-only conflicting signers exist under `test-support` only, behind the feature lock and the product-artifact lock; the closed caller list of the clippy ban list follows in PS-1061 |
| 2026-11-11 | PS-951 (holder SL-HOLD-PS951, addendum 1 A3) | 2.2 row V22 added: the padding layout of the session plaintext is a version carrier, version 1 session-starting and version 2 plain ratchet with fresh bytes in the first block; each reader accepts exactly one version, no negotiation, no window before the first release (greenfield). V21 is reserved for the payload envelope of PS-1014 |
| 2026-11-11 | PS-1014 (holder SL-PRE-PS1014, recheck SL-HOLD-M13-3) | 2.2 row V21 added: the payload envelope is a version carrier, version 1 with entries of a kind byte, a 4-byte length and a body, in ascending kind order; the reader accepts exactly one version, no negotiation, no window before the first release (greenfield). The V22 log row reserved V21 for it |
| 2026-11-11 | PS-1004 (CE-PS1004; holder SL-HOLD-PS1004, ADR 0001 [A32]) | 2.2 rows V6 and V10: the device-auth-key domain `pigeon.intro-confirm.v1` and the mailbox-key domain `pigeon.mailbox-confirm.v1` (ADR 0021 §2.7, §2.8, §2.10); `ConfirmMailbox` and `ConfirmIntro` additive inside `/pigeon/mailbox/1` (ADR 0021 §2.12) |
| 2026-11-11 | PS-971 (crypto-engineer CE-PS971; holder SL-HOLD-PS971 and addendum 1, pre-code note SL-PRE-PS971; user decision U1 of 2026-11-07, option A) | 2.8 Plan: new bullet "Proof of an identity conflict": `IdentityConflict::prove` proves a conflict from the classical signature alone (canonical form, account and identity-key hash equal to the pin, another PQ key, `XEdDSA` under the pinned identity key), never checks the ML-DSA-65 signature, never accepts the record or pins a key, costs at most one `XEdDSA` check, no version rule; a quantum forger of `XEdDSA` raises a false conflict, availability only (threat model §2.12). 4.2 PQ-18 criterion 3: shown as an identity change from M1.3 on by the proof and PS-027. No other rule changes |
| 2026-11-11 | PS-971 (crypto-engineer CE-PS971; SL-CLASS-TRM13 of 2026-11-09, user delegated 2026-11-08: safest, security-lead pick) | 2.8 Plan: the closed caller list of the test-only conflicting signers is criterion 24 of card PS-916 (milestone M5), replacing "PS-1061, M1.3"; the first two locks keep the signers out of every product build until it lands. No other rule changes |

## Appendix A. Probe 1: sizes and times of four OpenMLS suites

```sh
set -eu
P=/tmp/td-ps227-probe
rm -rf "$P"; mkdir -p "$P/src"
cat > "$P/Cargo.toml" <<'TOML'
[package]
name = "td-ps227-probe"
version = "0.0.0"
edition = "2021"
publish = false

[workspace]

[dependencies]
openmls = { version = "=0.9.2", features = ["draft-ietf-mls-pq-ciphersuites"] }
openmls_traits = { version = "=0.6.0", features = ["draft-ietf-mls-pq-ciphersuites"] }
openmls_rust_crypto = { version = "=0.6.0", features = ["draft-ietf-mls-pq-ciphersuites"] }
openmls_basic_credential = { version = "=0.6.0", features = ["draft-ietf-mls-pq-ciphersuites"] }

[profile.release]
opt-level = 3
TOML
cat > "$P/src/main.rs" <<'RS'
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use std::time::Instant;

fn cred_and_signer(cs: Ciphersuite, p: &OpenMlsRustCrypto) -> (CredentialWithKey, SignatureKeyPair) {
    let s = SignatureKeyPair::new(cs.signature_algorithm()).unwrap();
    s.store(p.storage()).unwrap();
    // 152 bytes: the size of the ADR 0006 binding certificate (content irrelevant to sizes).
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(vec![0x42; 152]).into(),
        signature_key: s.to_public_vec().into(),
    };
    (cwk, s)
}

fn welcome_body(m: MlsMessageIn) -> Welcome {
    match m.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("expected a Welcome"),
    }
}

fn run(cs: Ciphersuite, n: usize) {
    let creator = OpenMlsRustCrypto::default();
    let (ccred, csigner) = cred_and_signer(cs, &creator);
    let cfg = MlsGroupCreateConfig::builder().ciphersuite(cs).use_ratchet_tree_extension(true).build();
    let t = Instant::now();
    let mut g = MlsGroup::new(&creator, &csigner, &cfg, ccred).unwrap();
    let create_us = t.elapsed().as_micros();
    let shared = OpenMlsRustCrypto::default();
    let mut kps = Vec::with_capacity(n);
    let mut first = None;
    let mut kp_len = 0;
    let mut sig_pub = 0;
    let t = Instant::now();
    for i in 0..n {
        let (cwk, s) = cred_and_signer(cs, &shared);
        if i == 0 { sig_pub = s.to_public_vec().len(); }
        let kp = KeyPackage::builder().build(cs, &shared, &s, cwk).unwrap();
        if i == 0 {
            kp_len = kp.key_package().tls_serialize_detached().unwrap().len();
            first = Some((s, kp.key_package().clone()));
        }
        kps.push(kp.key_package().clone());
    }
    let kp_us = t.elapsed().as_micros() / n as u128;
    let t = Instant::now();
    let (commit, welcome, _) = g.add_members(&creator, &csigner, &kps).unwrap();
    g.merge_pending_commit(&creator).unwrap();
    let add_ms = t.elapsed().as_millis();
    let commit_len = commit.tls_serialize_detached().unwrap().len();
    let welcome_len = welcome.tls_serialize_detached().unwrap().len();
    let tree_len = g.export_ratchet_tree().tls_serialize_detached().unwrap().len();
    // Joiner: the first member processes the Welcome (its private key material is in `shared`).
    let t = Instant::now();
    let w: MlsMessageIn = welcome.into();
    let staged = StagedWelcome::new_from_welcome(&shared, cfg.join_config(), welcome_body(w), None);
    let join_ms = match staged {
        Ok(s) => { let _g = s.into_group(&shared); t.elapsed().as_millis() as i128 }
        Err(e) => { eprintln!("join failed: {e:?}"); -1 }
    };
    let _ = first;
    let t = Instant::now();
    let upd = g.self_update(&creator, &csigner, LeafNodeParameters::default()).unwrap().into_commit();
    g.merge_pending_commit(&creator).unwrap();
    let upd_us = t.elapsed().as_micros();
    let upd_len = upd.tls_serialize_detached().unwrap().len();
    println!("PROBE|{cs:?}|0x{:04x}|N={n}|sigpub={sig_pub}|keypackage={kp_len}|kp_build_us={kp_us}|create_us={create_us}|add_commit={commit_len}|welcome={welcome_len}|tree={tree_len}|add_ms={add_ms}|join_ms={join_ms}|selfupdate_commit={upd_len}|selfupdate_us={upd_us}", u16::from(cs));
}

fn main() {
    let suites = [
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    ];
    for cs in suites {
        for n in [1usize, 100, 1000] {
            run(cs, n);
        }
    }
}
RS
cd "$P"
export CARGO_TARGET_DIR=/tmp/td-ps227-target CARGO_BUILD_JOBS=2
cargo run --release 2>&1
```

## Appendix B. Probe 2: steady-state commits and primitive timings

```sh
set -eu
P=/tmp/td-ps227-probe2
rm -rf "$P"; mkdir -p "$P/src"
cat > "$P/Cargo.toml" <<'TOML'
[package]
name = "td-ps227-probe2"
version = "0.0.0"
edition = "2021"
publish = false

[workspace]

[dependencies]
openmls = { version = "=0.9.2", features = ["draft-ietf-mls-pq-ciphersuites"] }
openmls_traits = { version = "=0.6.0", features = ["draft-ietf-mls-pq-ciphersuites"] }
openmls_rust_crypto = { version = "=0.6.0", features = ["draft-ietf-mls-pq-ciphersuites"] }
openmls_basic_credential = { version = "=0.6.0", features = ["draft-ietf-mls-pq-ciphersuites"] }
ml-dsa = "=0.1.1"
slh-dsa = "=0.2.0-rc.5"
ed25519-dalek = { version = "2", features = ["rand_core"] }
libcrux-ml-kem = { version = "=0.0.10", default-features = false, features = ["mlkem768", "mlkem1024"] }
rand = "0.9"
rand010 = { package = "rand", version = "0.10" }

[profile.release]
opt-level = 3
TOML
cat > "$P/src/main.rs" <<'RS'
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use std::time::Instant;

fn cwk(cs: Ciphersuite, p: &OpenMlsRustCrypto) -> (CredentialWithKey, SignatureKeyPair) {
    let s = SignatureKeyPair::new(cs.signature_algorithm()).unwrap();
    s.store(p.storage()).unwrap();
    let c = CredentialWithKey {
        credential: BasicCredential::new(vec![0x42; 152]).into(),
        signature_key: s.to_public_vec().into(),
    };
    (c, s)
}

fn welcome_body(m: MlsMessageIn) -> Welcome {
    match m.extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        _ => panic!("expected a Welcome"),
    }
}

fn apply(g: &mut MlsGroup, p: &OpenMlsRustCrypto, m: &MlsMessageOut) {
    let m: MlsMessageIn = m.clone().into();
    let pm = g.process_message(p, m.try_into_protocol_message().unwrap()).unwrap();
    if let ProcessedMessageContent::StagedCommitMessage(sc) = pm.into_content() {
        g.merge_staged_commit(p, *sc).unwrap();
    }
}

/// Real members join one by one; each commits once after joining (same method as spike S4).
fn steady(cs: Ciphersuite, n: usize) {
    let cfg = MlsGroupCreateConfig::builder().ciphersuite(cs).use_ratchet_tree_extension(true).build();
    let mut ms: Vec<(OpenMlsRustCrypto, SignatureKeyPair, MlsGroup)> = Vec::new();
    for i in 0..n {
        let p = OpenMlsRustCrypto::default();
        let (c, s) = cwk(cs, &p);
        if i == 0 {
            let g = MlsGroup::new(&p, &s, &cfg, c).unwrap();
            ms.push((p, s, g));
            continue;
        }
        let kp = KeyPackage::builder().build(cs, &p, &s, c).unwrap();
        let (commit, welcome, _) = {
            let (p0, s0, g0) = &mut ms[0];
            let r = g0.add_members(&*p0, &*s0, std::slice::from_ref(kp.key_package())).unwrap();
            g0.merge_pending_commit(&*p0).unwrap();
            r
        };
        for (pj, _, gj) in ms.iter_mut().skip(1) {
            apply(gj, pj, &commit);
        }
        let w: MlsMessageIn = welcome.into();
        let mut g = StagedWelcome::new_from_welcome(&p, cfg.join_config(), welcome_body(w), None).unwrap().into_group(&p).unwrap();
        let upd = g.self_update(&p, &s, LeafNodeParameters::default()).unwrap().into_commit();
        g.merge_pending_commit(&p).unwrap();
        for (pj, _, gj) in ms.iter_mut() {
            apply(gj, pj, &upd);
        }
        ms.push((p, s, g));
    }
    let (p0, s0, g0) = &mut ms[0];
    let t = Instant::now();
    let c0 = g0.self_update(&*p0, &*s0, LeafNodeParameters::default()).unwrap().into_commit();
    let create_us = t.elapsed().as_micros();
    let sz = c0.tls_serialize_detached().unwrap().len();
    g0.merge_pending_commit(&*p0).unwrap();
    let tree = g0.export_ratchet_tree().tls_serialize_detached().unwrap().len();
    // Receive cost: another member processes the commit.
    let (p1, _, g1) = &mut ms[1];
    let t = Instant::now();
    apply(g1, p1, &c0);
    let recv_us = t.elapsed().as_micros();
    println!("STEADY|{cs:?}|0x{:04x}|N={n}|self_update_commit={sz}|create_us={create_us}|process_us={recv_us}|ratchet_tree={tree}", u16::from(cs));
}

fn time<F: FnMut()>(iters: u32, mut f: F) -> u128 {
    let t = Instant::now();
    for _ in 0..iters { f(); }
    t.elapsed().as_nanos() / u128::from(iters)
}

fn prim() {
    use ml_dsa::{Signer, Verifier};
    macro_rules! mldsa {
        ($name:expr, $P:ty) => {{
            let seed: ml_dsa::Seed = Default::default();
            let k = ml_dsa::SigningKey::<$P>::from_seed(&seed);
            let msg = [7u8; 64];
            let sig = k.sign(&msg);
            let vk = ml_dsa::Keypair::verifying_key(&k);
            let pk = vk.encode();
            let sg = sig.encode();
            let keygen = time(50, || { let _ = ml_dsa::SigningKey::<$P>::from_seed(&seed); });
            let sign = time(200, || { let _ = k.sign(&msg); });
            let verify = time(200, || { assert!(vk.verify(&msg, &sig).is_ok()); });
            println!("PRIM|{}|pk={}|sig={}|keygen_us={}|sign_us={}|verify_us={}", $name, pk.len(), sg.len(), keygen/1000, sign/1000, verify/1000);
        }};
    }
    mldsa!("ML-DSA-44", ml_dsa::MlDsa44);
    mldsa!("ML-DSA-65", ml_dsa::MlDsa65);
    mldsa!("ML-DSA-87", ml_dsa::MlDsa87);

    {
        use ed25519_dalek::{Signer as _, Verifier as _};
        let mut rng = rand::rng();
        let mut sk_bytes = [0u8; 32];
        rand::Rng::fill(&mut rng, &mut sk_bytes);
        let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
        let vk = sk.verifying_key();
        let msg = [7u8; 64];
        let sig = sk.sign(&msg);
        let sign = time(2000, || { let _ = sk.sign(&msg); });
        let verify = time(2000, || { assert!(vk.verify(&msg, &sig).is_ok()); });
        println!("PRIM|Ed25519|pk=32|sig=64|sign_us={}|verify_us={}", sign/1000, verify/1000);
    }

    {
        use slh_dsa::signature::{Keypair, Signer, Verifier};
        macro_rules! slh {
            ($name:expr, $P:ty, $iters:expr) => {{
                let mut rng = rand010::rng();
                let sk = slh_dsa::SigningKey::<$P>::new(&mut rng);
                let vk = sk.verifying_key();
                let msg = [7u8; 64];
                let sig = sk.try_sign(&msg).unwrap();
                let sign = time($iters, || { let _ = sk.try_sign(&msg).unwrap(); });
                let verify = time(50, || { assert!(vk.verify(&msg, &sig).is_ok()); });
                println!("PRIM|{}|pk={}|sig={}|sign_us={}|verify_us={}", $name, vk.to_bytes().len(), sig.to_bytes().len(), sign/1000, verify/1000);
            }};
        }
        slh!("SLH-DSA-SHA2-128s", slh_dsa::Sha2_128s, 3);
        slh!("SLH-DSA-SHA2-128f", slh_dsa::Sha2_128f, 10);
    }

    {
        let mut rng = rand::rng();
        macro_rules! kem {
            ($name:expr, $m:ident) => {{
                let rnd: [u8; 64] = rand::Rng::random(&mut rng);
                let kp = libcrux_ml_kem::$m::generate_key_pair(rnd);
                let e: [u8; 32] = rand::Rng::random(&mut rng);
                let (ct, _ss) = libcrux_ml_kem::$m::encapsulate(kp.public_key(), e);
                let keygen = time(500, || { let _ = libcrux_ml_kem::$m::generate_key_pair(rnd); });
                let enc = time(500, || { let _ = libcrux_ml_kem::$m::encapsulate(kp.public_key(), e); });
                let dec = time(500, || { let _ = libcrux_ml_kem::$m::decapsulate(kp.private_key(), &ct); });
                println!("PRIM|{}|ek={}|ct={}|keygen_us={}|encaps_us={}|decaps_us={}", $name, kp.public_key().as_slice().len(), ct.as_slice().len(), keygen/1000, enc/1000, dec/1000);
            }};
        }
        kem!("ML-KEM-768 (libcrux-ml-kem 0.0.10)", mlkem768);
        kem!("ML-KEM-1024 (libcrux-ml-kem 0.0.10)", mlkem1024);
    }
}

fn main() {
    prim();
    for cs in [
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    ] {
        for n in [16usize, 64, 128] {
            steady(cs, n);
        }
    }
}
RS
cd "$P"
export CARGO_TARGET_DIR=/tmp/td-ps227-target CARGO_BUILD_JOBS=2
cargo run --release 2>&1
```
