<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0012 — Crypto agility and the post-quantum roadmap

- Status: **Accepted** (2026-10-29). The migration rules (2.1 to 2.4) and the post-quantum community layer of 2.7.3 are custom constructions, flagged for security-lead review (spec §9). The values this ADR needs are decided in section 5; none is invented here. This text describes the code after the `AccountId` v2 cards (PS-1177 to PS-1179) and the ML-KEM-1024 prekey (PS-274); card PS-1180 (2026-11-15) revised 2.4 to 2.6, 2.8, 2.10, section 4, Q1, Q3, Q4 and section 7, and added 2.11, 2.12, Q8 and Q9.
- Date: 2026-10-23
- Author: TD-PS227 (technical-director) · Reviewer: security-lead
- Where the values are: spec `docs/architecture/v1-design.md` §3.12 (the rules AG1 to AG9, the registry V1 to V22, windows, what forces a new account, the stages, the dual signatures, the ML-DSA implementation, the community layer). Other spec sections: §1, §3.1, §3.2, §3.5, §3.6.4, §3.9, §3.10, §3.13.7, §4.4, §9. Every value of this ADR lives in the spec; this ADR gives the reasons and links the values.
- Inputs: spec §3.13 (labels, `AccountId`, registry), spec §3.3.3 (wrap header), ADR 0006 (OpenMLS, ciphersuite `0x0001`, binding certificate), ADR 0008 (factor kinds), ADR 0011 (signing domains), the spike S4 report, the libsignal pin, and the user decision of 2026-10-23: even if OpenMLS has no officially supported post-quantum ciphersuite, the project wants a post-quantum alternative for communities.
- Evidence: primary sources read on 2026-10-23 (section 9); the pinned libsignal and the SPQR crate; the crates `openmls` 0.9.2, `openmls_traits` 0.6.0, `openmls_rust_crypto` 0.6.0, `openmls_libcrux_crypto` 0.4.0, `ml-dsa` 0.1.1, `slh-dsa` 0.2.0-rc.5, `ml-kem` 0.3.3 and `x-wing` 0.1.1, downloaded and read; two throwaway measurement programs run inside `./dev` (output in section 3). The programs were never part of the product; their source is in git `498983b` (appendices A and B of the text before PS-1199).

## 1. Context

### 1.1 The question

The v1 formats are being frozen now (identity records, wrap formats, signing domains, the MLS binding). Every one carries a version, but nothing says how a version 2 replaces a version 1 without breaking an account or a network, or what the project does about quantum computers. Two different quantum threats need two different answers:

- **Harvest now, decrypt later (confidentiality).** An attacker records ciphertext today and decrypts it when a quantum computer exists. The defence is a post-quantum key agreement, in hybrid with a classical one, *before* the traffic is recorded. This is the urgent threat for message content.
- **Forgery (authentication).** An attacker with a quantum computer computes a private key from a public key and signs as its owner. It needs the computer at the time of the forgery, so it cannot be done to past traffic. The defence is a post-quantum or hybrid signature, rolled out before such a computer exists. NIST's transition plan (NIST IR 8547, initial public draft, November 2024; no final version listed on 2026-10-23) says in its Table 2 that ECDSA, EdDSA and RSA at 112 bits of strength are deprecated after 2030, and that all of them, including those at 128 bits or more (Ed25519 is one), are disallowed after 2035; it expects hybrid solutions to be temporary (§3.2).

### 1.2 Facts (each one read in a primary source)

| # | Fact | Source |
|---|---|---|
| F1 | The libsignal pin `v0.105.4` (commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d`) is the latest release listed on 2026-10-23. | GitHub releases; `Cargo.toml` |
| F2 | PQXDH at the pin supports two KEMs. By default it uses **Kyber1024 as in NIST PQC round 3** (`rust/protocol/src/kem/kyber1024.rs` calls `libcrux_ml_kem::kyber1024`, key type `0x08`, always built). The final FIPS 203 **ML-KEM-1024** is in the same crate (`kem/mlkem1024.rs` calls `libcrux_ml_kem::mlkem1024`, key type `0x0A`) behind the libsignal feature `mlkem1024`, which adds no crate because libsignal already builds libcrux with it. Pigeon turns the feature on and uses `0x0A` only (card PS-274, spec §1 and §3.12.2 V8). The KDF label is `WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024` for both. libcrux states post-conditions for ML-KEM and none for the Kyber variant (SL-EVAL-PARAMS 2026-11-12, section 3). | `pqxdh.rs`; `kem.rs`; `libcrux-ml-kem-0.0.10/src/lib.rs`, `variant.rs` |
| F3 | The pin already has a **post-quantum ratchet**: `triple_ratchet.rs` combines the Double Ratchet with SPQR (`spqr` 1.6.0, tag `v1.6.0` in the libsignal `Cargo.toml`; incremental ML-KEM-768: `libcrux-ml-kem` features `incremental`, `mlkem768`), and `ratchet.rs` starts every session with `version: V1, min_version: V1` ("Require that all clients speak SPQR"). The spec's "Double Ratchet" is the Triple Ratchet in practice. | `ratchet.rs`; SPQR checkout `06959b4`; Signal blog 2025-10-02 |
| F4 | libsignal refuses downgrades by itself at the pin: no Kyber prekey in the bundle, no session; an incoming first message with the pre-Kyber version 3 is refused ("X3DH no longer supported"); SPQR refuses a message below `min_version` and negotiates a version down only while the state is still negotiating. `SessionUsabilityRequirements::{EstablishedWithPqxdh, Spqr}` let a caller refuse older sessions already stored. | `session.rs`, `protocol.rs`, `state/session.rs`; `spqr/src/lib.rs` |
| F5 | Signal's own text states the limit of PQXDH: "Authentication in PQXDH is not quantum-secure" (§4.1), and it "is not designed to provide protection against active quantum attackers" (§4.8). Prekey signatures are XEdDSA. | https://signal.org/docs/specifications/pqxdh/ |
| F6 | OpenMLS 0.9.2 contains post-quantum ciphersuites behind the cargo feature **`draft-ietf-mls-pq-ciphersuites`**, forwarded by `openmls`, `openmls_rust_crypto` 0.6.0 and `openmls_libcrux_crypto` 0.4.0 (changelog of 2026-08-25, PRs #2046 and #2118; draft v5; off by default), 10 suites with **provisional code points** (for example `0x004F` hybrid ML-KEM-768 + X25519 with Ed25519, `0x0051` ML-KEM-768 with ML-DSA-65). Three of the draft's suites (TBD3 to TBD5, the `MLKEM768P256` and `MLKEM1024P384` hybrids) are "currently not supported because there are no implementations". | `openmls_traits-0.6.0/src/types.rs`; changelogs |
| F7 | The two providers support **different** suites: `openmls_rust_crypto` (our provider, spec §3.14.1) supports the hybrid ML-KEM-768 + X25519, the pure ML-KEM and the ML-DSA suites but **not** `0x004D` (X-Wing); `openmls_libcrux_crypto` supports only `0x004D` among the post-quantum ones. ADR 0006 M3 calls `openmls_libcrux_crypto` "below 0.1"; it is 0.4.0 (2026-08-25). | `provider.rs`, `crypto.rs` of the two crates |
| F8 | **The post-quantum primitives are already in the S4 dependency graph.** `openmls_rust_crypto` 0.6.0 depends unconditionally on `ml-dsa` and enables `hpke-rs` features `hazmat`, `serialization` and `experimental` (`hpke-rs-rust-crypto`'s `experimental` pulls `ml-kem` and `x-wing`); `spikes/s4/Cargo.lock` holds them although the pq feature is off. | `Cargo.toml` of the crates |
| F9 | The README of each of `ml-dsa`, `slh-dsa`, `ml-kem` and `x-wing` says "The implementation contained in this crate has never been independently audited!". `ml-dsa` 0.1.1 (FIPS 204 final) was released 2026-06-05; `ml-kem` 0.3.3 (FIPS 203 final) 2026-10-17; `x-wing` 0.1.1 matches "draft RFC version 06" (2026-10-01); `slh-dsa` (FIPS 205) has as its latest version a release candidate, `0.2.0-rc.5` (2026-04-28). `ml-dsa` signs from a 32-byte seed and verifies with a context string. | READMEs and sources |
| F10 | IETF `draft-ietf-mls-pq-ciphersuites-06` (2026-07-21, "Submitted to IESG for Publication") (R. Mahy, R. L. Barnes; expires 2027-01-22) defines 11 suites with placeholder values `TBD1` to `TBD11`; no code point is registered. The hybrid KEM is ML-KEM-768 + X25519 (KEM code point `0x647a`, which `hpke-rs` 0.7.0 names `XWingDraft06`). Eight use a traditional signature and "provide authenticity against classical attacks only"; three use ML-DSA. The predecessor `draft-mahy-mls-xwing` expired. | the draft text |
| F11 | RFC 9420 §8.4 allows injecting an external PSK into the key schedule "if the external group key establishment mechanism provides stronger security against classical or quantum adversaries"; an epoch secret depends on the PSK and on the previous `init_secret`. §11.2 defines **ReInit**: a group moves to a new ciphersuite by a new group linked by a resumption PSK. | RFC 9420 §8, §8.4, §11.2 |
| F12 | libp2p negotiates the secure-channel protocol first, over an unauthenticated multistream-select, and the muxer and stream protocols afterwards over the encrypted channel. | libp2p connections spec |
| F13 | The identity key and the history key are derived by HKDF-SHA256 from a seed with 330.9 bits of entropy (spec §3.13.2). Local protection is Argon2id, HKDF-SHA256 and AES-256-GCM (ADR 0002, spec §3.3). | spec §3.13, ADR 0002 |
| F14 | Measured sizes and times of the OpenMLS suites and of the signature and KEM primitives: section 3. | section 3 |

### 1.3 Where v1 is exposed (inventory)

| Surface | Primitive today | Harvest now, decrypt later | Forgery by a future quantum computer |
|---|---|---|---|
| 1:1 messages | PQXDH (X25519 + ML-KEM-1024) then Triple Ratchet (X25519 + SPQR ML-KEM-768) | **Protected** (F2, F3) | Open: identity key and prekey signatures are XEdDSA (F5) |
| Device linking (seed in a libsignal session, spec §3.2) | The same session | **Protected**: the seed travels inside a PQXDH session | Open (authentication is the safety number) |
| Small groups on libsignal (phase 2) | Pairwise sessions, possibly sender keys | Protected for the distribution of keys inside pairwise sessions (assumption: the design card keeps that); sender-key chains are symmetric | Open |
| Communities (OpenMLS, ciphersuite `0x0001`, ADR 0006) | HPKE with DHKEM X25519 in every Welcome and every commit | **Not protected.** A recorded Welcome and recorded commits let a quantum attacker derive every later epoch secret | Open: Ed25519 leaf keys and XEdDSA binding certificates |
| `IdentityDoc`, `DeviceList`, `Profile` (in code) and governance operations (M3, not yet in code) | XEdDSA and ML-DSA-87, both required (2.8, Q7); the `AccountId` commits to the ML-DSA-87 key (2.4) | n/a (public or signed data) | **Protected**, at first sight too, on every path anchored by an `AccountId`: a record with another PQ key is another account and is refused before any signature (2.4). An `AccountId` that came by a route the attacker controls is an account the attacker chose, as always |
| Handle entries, mailbox proofs | XEdDSA; a `HandleEntry` carries `pq_key_hash` (spec §3.6.4) | n/a (public or signed data) | Open: a quantum attacker signs entries and withdrawals as the victim (a denial of service on a handle, `HandleEntry` stays classical, Q6) but cannot point a handle at a key set of its own without an 80-bit `AccountId` match (spec §3.6.2); device authentication keys stay XEdDSA, 2.8. The mailbox proofs (the mailbox key `MK` and the write key `WK`, spec §4.5.1) and the intro read and confirm by the device authentication key (spec §4.5.8) are open too: a quantum attacker fills, locks or empties a mailbox or an intro queue and reads no content; the residual, its bound and its closer (PQ-16, Gate M5) are [threat model §2.12, "Mailbox and intro-queue proofs"](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals) |
| History and account state in swarms | AES-256-GCM under a key from HKDF-SHA256 (spec §4.4) | **Protected** (symmetric 256 bit: Grover leaves about 128 bits) | n/a |
| Local data (SQLCipher, wraps) | AES-256, Argon2id, HKDF-SHA256 | Protected | n/a |
| Transport (libp2p Noise or TLS, `pnet`) | X25519 | Open for metadata only: content is end-to-end encrypted | Open (active attacker) |

Consequence for the roadmap: the only content-confidentiality gap in v1 is **communities**; everything else is a signature or metadata question.

## 2. Decision

### 2.1 Rules of crypto agility (AG1 to AG9)

Spec §3.12.1 holds the nine rules. They apply to every versioned construction and extend spec §3.13.10 and [A5] and spec §3.9.1. The reasoning behind them:

- A version an attacker can change is no version, so it sits inside bytes the construction's own authenticator covers (AG1), and a definition never changes (AG2).
- Every verifier has a floor that only goes up (AG3); writers write the newest and readers read from the floor, so a window has a defined start and end (AG4).
- Negotiation happens only over authenticated data (AG5). The one unauthenticated step, libp2p's choice of the secure channel (F12), is named: every channel Pigeon enables must be as strong as the others.
- A format ratchet per subject (AG6) stops an attacker from replaying an old version after a new one was seen. Its price, that the first object seen for a subject is trusted at whatever version it has, is written down (R1).
- A new asymmetric family enters as a hybrid, both parts required, and a classical-only form is retired by a decision-log row after the post-quantum part has had an external review (AG7), because the post-quantum libraries are unaudited (F9).
- Cost is budgeted before a version ships (AG8), because a post-quantum KeyPackage is 6 times larger and a Welcome 5.6 times larger (section 3). Every version has a frozen vector and every floor a negative test (AG9).

### 2.2 Registry of versioned constructions

Spec §3.12.2 holds the registry, one row per construction (V1 to V22): its version carrier, how a v2 is introduced, its floor and downgrade protection, and whether it forces a new account. A registry exists because a version that is not written down is a version nobody refuses: each row names the carrier, and the guard of card PQ-1 (planned) keeps the rows and the code in step in both directions.

### 2.3 Negotiation, window and downgrade protection by class

Spec §3.12.3 holds the rules per class (data at rest, display only, sealed network records, signed public records, sessions, wire protocols, groups) and the window lengths (Q1). Two attacks on signed records are named and tested: replay of an old v1 record after a v2 one was seen (refused by the ratchet and by the monotonic version), and stripping the second signature of a hybrid record (refused because the domain requires both, AG7). A malicious node that answers "unsupported" to refuse a new protocol version causes a refusal, never a silent downgrade, because the floor is configured on the client.

### 2.4 What forces a new account

The seed is the only root that cannot be migrated: `AccountId` is the identifier in every record, `DeviceList`, handle suffix, safety number, pinned contact, governance list and community credential, and spec §3.5 states that rotating the identity is creating an account. Spec §3.12.4 lists what forces a new account and what does not.

**Decision on the identity key (user, 2026-11-12, reversing Q3 of 2026-10-23; evaluation SL-EVAL-AIDV2, pick (a), the nested form; holders SL-HOLD-PS1177 and SL-HOLD-PS1177-r2): the `AccountId` commits to the ML-DSA-87 identity key.** The construction is spec §3.13.7 (`pq_key_hash`, the v2 `AccountId`, the key kind byte `0x87`); the refusal order and the conflict proof are spec §3.12.6. The reasons:

- **The first-sight attack was real.** The v1 `AccountId` covered the classical identity key only. An attacker who had derived the classical key of a victim (a quantum computer, or a leak) could sign a dual-signed `IdentityDoc` for the victim's `AccountId` with an ML-DSA key of its own, and the contact pinned the attacker's key. That worked at every first sight anchored by an `AccountId`: the full handle (its 80-bit suffix is part of the `AccountId`), a QR code, a link, an invitation, a contact card, the first store of a record on a node and a swarm after churn, and every new joiner of an M3 governance list that names `AccountId`s. It did not work after a pin, nor on linking and recovery, where both keys come from the seed. Now such a record carries a key set that hashes to another account, so it is refused at the `AccountId` step, before any signature.
- **Two of the three reasons against it went stale.** This section once kept the identity classical because a post-quantum key inside the identifier would add about 5.3 KB to every identity record and because the only libraries are unaudited (F9). The user's choice of dual signatures (Q7, 2.8) already puts the ML-DSA-87 key and signature into `IdentityDoc` (sizes: spec §3.12.6) and the unaudited ML-DSA code onto the trust path; the commitment adds no byte to a record and only hashes public bytes that were already validated. The third reason stays true and is not a reason against: libsignal sessions authenticate by the classical identity key whatever Pigeon hashes (F5).
- **Greenfield makes it the cheapest moment.** No account is stored before the first public release, so every fixture and vector is regenerated and no migration exists. After the release, committing to a post-quantum key is a new account for every user, the "redo later" that the project rule against shortcuts forbids (2.12).

What it gives: the identity root is post-quantum; the account number and the 60-digit safety number cover the post-quantum key at no cost to the user (spec §3.2, §3.13.9); node first pins and swarm churn are closed; a later post-quantum session design needs no new account, because its anchor is `AccountId` → ML-DSA-87 key → a dual-signed `IdentityDoc` that lists the session key (AG6).

What it does not give: libsignal sessions and device authentication keys stay classical, so an active attacker with a quantum computer still impersonates a listed device (2.6, R3); the MLS binding certificate of M3 stays signed by the classical identity key, the same class of residual (threat model §2.12); `HandleEntry` stays classical, so that attacker can still sign handle entries and withdrawals as the victim (spec §3.6.2).

Consequences, each fixed in the spec section named:

- One classical key can now belong to many `AccountId`s. No code trusts that "the key hashes to the address": every place that needs the keys of an account looks up the verified identity key set of that `AccountId` and refuses an account it holds none for. Landing the construction without this change in the same tree would have been an impersonation by a classical attacker, worse than v1 (SL-HOLD-PS1177 F1), so the construction, the session layer and the stores land in one group (spec §3.1).
- The temporary identity of device linking is classical only and lives for minutes (ADR 0025); it keeps the v1 formula in its own type that is never convertible into an `AccountId` (spec §3.13.7).
- A `HandleEntry` carries `pq_key_hash`, so a node verifies it without the key; its size cap is the exact maximum of its encoding (spec §3.6.4).
- A record whose keys do not hash to its account costs no signature verification: the refusal order is fixed (spec §3.12.6).
- Stored test profiles, seed wraps, pinned contacts and fixtures are regenerated; there is no v1 path and no migration (2.12).

**No successor statement in v1** (user decision 2026-10-23, unchanged by the reversal of Q3). A statement in which the old identity signs "my successor is X" would let contacts follow after reconfirming, but it adds a mechanism that spec §3.5 does not have, and v1 moves no account; PQ-17 stays conditional.

### 2.5 Stages of the post-quantum roadmap

Spec §3.12.5 holds the table. Q0 (1:1 confidentiality, PQXDH + SPQR) and Q2 (dual signatures on the records) are v1. Q1 (communities) is phase 3, behind a flag, target M6. Q3 is split by the decision of 2.4: an `AccountId` that commits to the post-quantum key is in v1 with Q2; a PQ signature on the MLS leaf and post-quantum authentication of sessions are not planned (PQ-16 watches upstream for both at each gate, R3). Q4 (classical-only forms retired) is not planned.

### 2.6 One-to-one chats (stage Q0)

- **Status.** PQXDH with an ML-KEM-1024 prekey (FIPS 203, key type `0x0A`), then the Triple Ratchet with SPQR (F2, F3). Both are mandatory at the pin: no Kyber prekey, no session; SPQR `min_version` is V1.
- **ML-KEM-1024 in place of round-3 Kyber (card PS-274, PQ-15).** Decision (security lead, SL-EVAL-PARAMS 2026-11-12, under the user's delegation): the prekey is ML-KEM-1024, `0x0A`, replacing the round-3 Kyber1024 `0x08` in place, with no second accepted type and no bundle wire version bump (spec §3.12.2 V8). Reasons:
  - The category is the same (both are category 5) and so are the sizes and times, so nothing is lost.
  - FIPS 203 ML-KEM is the standard object, and NIST publishes ACVP vectors for it and none for round-3 Kyber. In the pinned libcrux, the formally verified variant is ML-KEM: it states "We only have post-conditions for ML-KEM, not Kyber", so the "audited path" argument for keeping `0x08` was weaker than it read.
  - The two variants differ in key generation (it domain-separates the seed by k), in encapsulation (it does not pre-hash its randomness) and in the shared secret (it does not hash the ciphertext; ML-KEM still binds the ciphertext through re-encryption and the implicit-rejection hash). In PQXDH with honest, identity-signed prekeys none of the three is a loss or a gain.
  - ML-KEM is already on the trust path through SPQR, and a switch after the public release would be a forced, windowed rework (2.12).
  - Risk, small: Signal itself ships `0x08`, so the `0x0A` glue (about 50 lines) is less used in production. Pigeon does not interoperate with Signal, so no wire concern follows.
  - The comment of the libsignal feature ("may still change incompatibly") is stale. A frozen ACVP known-answer test through libsignal's `kem` API fails at the pin bump of ADR 0001 [A6] if an upstream change is incompatible.
- **V8, the prekey bundle wire.** `0x0A` has the same 1 569-byte serialized key length as `0x08`, so the move changed the type byte and the canonical check only. The Kyber prekey type is inside the identity-signed prekey message, so it cannot be swapped; the bundle parser accepts exactly one KEM type, `0x0A`. libsignal always parses `0x08`, so every point where a KEM key or ciphertext enters has a refusal test for it. Track B (2.7.3 rule 3) uses the same key type and does not widen what the parser accepts.
- **Floor.** Every session record Pigeon keeps or imports must have been established with PQXDH and carry the SPQR state (spec §3.12.5, card PQ-2). The flags mean something only while libsignal itself rejects downgrades (F4), so a pin bump re-reads both.
- **Open and accepted.** Authentication (identity key, prekey signatures, safety number) stays classical for sessions (F5). Pinning and the safety number (spec §3.2) defend against a classical attacker. They do not defend a session against an active attacker with a quantum computer: libsignal sessions authenticate by the classical identity key (F5), and the session binding by the classical device authentication key (spec §3.11.4), so that attacker, who derives those private keys from the public ones, can open a session as a listed device of the account whatever the peer pinned, and the safety number does not show it, because it covers the same classical keys (R3). For Pigeon's own records, stage Q2 and the `AccountId` commitment are the defence: the dual signatures stop that attacker from forging the records (no added device, no replaced key, no changed `Profile`), at first sight as well as after a pin, because a foreign PQ key is another account (2.4).

### 2.7 Communities (stage Q1)

#### 2.7.1 Options

| Option | What it is | Verdict |
|---|---|---|
| O1 | Wait for an official, audited, registered post-quantum suite. | Rejected as the only plan: the IETF draft is at the IESG with no registered code point (F10), OpenMLS's feature is a draft (F6), and the user wants an alternative. Kept as the exit: when final values exist, move by ReInit. |
| O2 (**Track A**) | OpenMLS hybrid suite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (provisional `0x004F`) behind the feature `draft-ietf-mls-pq-ciphersuites`, provider `openmls_rust_crypto`. Real PQ TreeKEM. | **Target** under gates G1 to G6. |
| O3 (**Track B**) | A hybrid post-quantum KEM layer over the Welcome: a PSK injected into the MLS key schedule (RFC 9420 §8.4), delivered with a post-quantum KEM. Keeps ciphersuite `0x0001` and the audited MLS core. A creation-time property of the group, never a toggle. | **Fallback**, a custom construction flagged for the security lead. Built only if a Track A gate fails. |
| O4 | libsignal pairwise fan-out for communities of a few hundred (the ADR 0006 §2.1 fallback). | Stays a fallback for small communities; it is already post-quantum (F3). Not a scale answer. |
| O5 | Pure post-quantum suite with ML-DSA leaves (`0x0051`). | Not first: 25 times the KeyPackage, 8 MB Welcome at 1 000 members (section 3), and a new binding certificate per leaf. Revisit at stage Q3. |

#### 2.7.2 Track A: the OpenMLS hybrid suite behind a flag

Spec §3.12.8 holds the flag and the gates G1 to G6. Why the gates:

- **What it gives.** Every HPKE operation of TreeKEM and every Welcome uses the X-Wing-class hybrid KEM, so a recorded transcript is protected by ML-KEM-768 as well as X25519. Signatures stay Ed25519, so the binding certificate changes only in its `ciphersuite` field. Authentication is classical, as the draft itself says (F10).
- **Measured.** All four suites of section 3.1 created a group, added members, joined from a Welcome and committed end to end with the feature on (`openmls_rust_crypto` 0.6.0).
- **G1** because the primitives are unaudited (F8, F9) and already in the graph.
- **G3** because provisional code points move: HPKE's X-Wing code point already has an "obsolete" value (`hpke-rs-crypto` 0.7.0 `XWingDraft06Obsolete` = `0x004D`, current `0x647a`). All members run Pigeon code, so a number only has to be stable inside the pinned version.
- **G4** because the hybrid Welcome and the hybrid bulk-add commit for 100 members are over the 256 KiB blob limit (section 3.1).
- **G6** because the two providers share no post-quantum suite (F7), so there is no second implementation to compare with.

#### 2.7.3 Track B: a post-quantum PSK layer over the Welcome (custom construction, flagged for security-lead)

Spec §3.12.8 holds the construction: the objects and derivations, the sidecar layout and rules 1 to 8. Why it is built this way:

- **A creation-time property, never a toggle.** A group that ran classically, even for one Welcome, cannot become Track B: a quantum attacker who recorded that Welcome knows that epoch's secrets, therefore `pqs_e` of every later epoch, therefore every later chain PSK. A classical community moves in only by ReInit; what it said before stays classical.
- **A PSK, not new HPKE keys.** Because the key schedule is `Extract(joiner_secret, psk_secret)` and `init_secret` chains every epoch to the one before, one post-quantum PSK per Welcome keeps the new epoch and all later ones secret from a passive quantum attacker, while ciphersuite `0x0001` and the audited MLS core stay. The result is hybrid: secret if either the classical path or the PSK is.
- **A plain KEM, HKDF and AEAD sidecar.** HPKE's post-quantum modes are an unfinished draft and `hpke-rs` carries them as `experimental` (F8, F10); libsignal gives the KEM alone. The one-shot use needs only a composition with every context field bound.
- **ML-KEM-1024 through libsignal** (Q4): no new crate, the libcrux ML-KEM code libsignal already runs for PQXDH and SPQR, and hybrid at the MLS level already, so no hand-written combiner. ADR 0006 M3 records disputed third-party findings about libcrux.
- **The KeyPackage extension binds the PQ key** through `KeyPackageTBS` and not through the binding certificate, because a certificate lives up to 90 days and covers a device key while a KeyPackage is used once.
- **No last-resort KeyPackages**, because reuse of the PQ key would lose the forward secrecy of the sidecar.
- **No external commits and no published GroupInfo**, because an external joiner would encrypt to the group's classical external public key and no member can hand it a post-quantum PSK. Resync is by re-invitation.
- **Match before decapsulation**, so an unknown `h_pub` costs no KEM operation.
- **Removal needs the optional rule 5**: without it a removed member keeps `init_secret_e` and could use a quantum computer on the recorded removal commit to read later epochs. Its cost is O(N) bytes per removal, which is why the community policy caps it (Q5).

**Abuse cases of Track B** (an adversary table, kept in full):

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

**Tests the implementing cards must ship** (all with real cryptography, no fake KEM; PQ-10 for rules 1 to 4, 6 and 7 and T1 to T3 and T5 to T8, PQ-10b for rule 5 and T4):

- T1. Known-answer vectors for the sidecar (KEM, HKDF, AES-GCM) and for the PSK and PSK-id derivation, with an independent oracle (OpenSSL 3.5 and later has ML-KEM and HKDF).
- T2. End to end: join with the layer works; no sidecar, a sidecar for another group, another epoch, another purpose or another joiner, and a flipped bit in each field, all fail (a loop over every byte). Also a **validly encapsulated attacker sidecar**: the attacker encapsulates to the joiner's real PQ public key and seals a PSK of its own; the joiner must reject it, and the test names what rejects it: the Welcome's AEAD, because `welcome_secret` includes the PSK, and the commit confirmation tag, which the joiner verifies before accepting the group.
- T3. **Quantum-oracle test.** A test adversary holding the full transcript and *the private key of every X25519 public key that appears in it* (what a quantum computer would compute: tree nodes, init keys, the external key) must fail to derive the epoch secret or read an application message in a Track B group; the same adversary must succeed on a plain `0x0001` group (control: the harness detects exposure); and an adversary that also holds the ML-KEM private key must succeed (control: the layer is what protects). **Negative case "Track B enabled late":** a group created classically, whose first Welcome the adversary recorded, and in which Track B is then switched on, must be refused by the members (GroupContextExtensions proposal refused); and the harness must show that if the switch were allowed the same adversary derives the later epochs, which is why the property is creation-time. The ReInit case: a ReInit Welcome without the chain PSK is refused; with it the adversary fails.
- T4. (PQ-10b) Removal: without rule 5 the removed member with all classical keys reads the next epoch (documents the limit); with rule 5 it cannot. A rekey sealed to a leaf PQ key that was rotated away fails.
- T5. An Add commit without the PSK proposal, or with a different PSK id, is refused by every receiver; an external commit is refused; a GroupContextExtensions proposal that touches the Track B extension is refused; a last-resort KeyPackage and a KeyPackage without the extension, or with two, are refused.
- T6. Domain separation: each label is registered and distinct; the wrap context binds purpose, group, epoch, `h_pub` and the KEM ciphertext hash; a `group_id` that is a prefix of another does not collide (length prefix).
- T7. Size caps: the sidecar has exactly one length and is parsed before any KEM operation; an `h_pub` with no matching key is refused without a KEM operation (counted by a test double of the KEM port).
- T8. No `Debug`/`Display`/`Clone`/`Serialize` on the secret types (compile-fail tests, as spec §3.13.3); after a merge the PSK is absent from the OpenMLS storage (a query of the test store).

#### 2.7.4 Decision

Track A is the target. Track B is the specified fallback, used if a Track A gate fails or if phase 3 starts without G1. The choice is made at creation. The two are never active in the same community. Neither is turned on in v1; the docs say so (2.10). The review of both belongs to card PQ-11, before any code.

### 2.8 Signatures (stage Q2)

**User decision of 2026-10-23 (Q7): dual signatures in v1.** The user chose, against the security lead's recommendation to make the second signature optional first, that the records carry **both** a classical (`XEdDSA`) and an ML-DSA-87 signature from v1 (ML-DSA-65 before the change of 2.11), and that verifiers **require both** (alternative 10 in section 7). Spec §3.12.6 holds the plan and the values: which records, the domains, the key derivation, the sizes, signing with the domain as context, the pin, the identity-conflict exception and the signer pairing.

Why it is shaped this way:

- **The key comes from the seed under its own label**, so every device and a recovery derive the same key; the `AccountId` commits to it (2.4), so a different key is another account, never an in-place replacement. A verifier that pinned a PQ key refuses any other for that account, and under the commitment it would already have refused it at the `AccountId` step.
- **Randomized signing with the domain as context.** The deterministic trait method has an empty context and is not used. The signing key lives in a Pigeon wrapper that stores the 32-byte seed and expands it per use, not in `ml_dsa::SigningKey`, which derives `Clone`, has a `Debug` implementation and zeroizes only with the `zeroize` feature.
- **Proof of an identity conflict** (user decision U1 of 2026-11-07, option A, signed by the user on card PS-027). A record of a pinned account that carries another PQ key stays refused by every verifier, before any signature work: under the commitment its keys do not hash to the pinned `AccountId` (2.4). One separate, classical-only function reads such an `IdentityDoc` when it names the pinned `AccountId` and carries the pinned classical key, and proves the conflict from the classical signature alone (the steps are spec §3.12.6 and §3.10.2); it never checks the ML-DSA-87 signature, because its key is the one in question, and never accepts the record. This is the user-signed exception to "both must verify". **Meaning under v2 (SL-HOLD-PS1177 N3):** the pinned classical key signed a conflicting PQ key, so that classical key is broken (a leak or a quantum attacker) and every session it authenticated is suspect (F5). Blocking the conversation therefore stays the fail-closed answer and nothing is re-pinned; an alert-only mode would keep open a conversation that a key known to be broken authenticates, and it would change a user-signed decision. A quantum forger of `XEdDSA` could raise a false conflict, which blocks a conversation (availability) and never adopts a key (threat model §2.12, "False identity conflict").
- **A signer refuses a PQ key not paired with its identity key**, so no product path signs a record with a PQ key the account never had; the test-only signers of a conflicting record sit behind three locks (R9).
- **Verification must not panic on network input**: both candidate implementations had a verification panic or a wrongly accepted signature fixed in 2026, so lengths are checked before any decode and the verifier is fuzzed.
- **Per-leaf credentials stay small.** A per-leaf ML-DSA-87 signature in the MLS credential would add about 4.6 MB to a 1 000-member Welcome (spec §3.14.3, B6; 1 000 times the signature of spec §3.12.6), so the v2 binding certificate carries only a 32-byte hash of the PQ key, which is the `pq_key_hash` of spec §3.13.7.
- **Device authentication keys stay `XEdDSA`** (mailbox proofs, V6): forging one gives access to ciphertext and deletion of a mailbox, not content. Revisit with transport. Since ADR 0021 a mailbox is registered, read and confirmed with its own mailbox key `MK` and written with its write key `WK`, both `XEdDSA` too, and the device authentication key signs the intro read and confirm (spec §4.5.1); the hybrid transport of slice M2.3 changes none of these signatures, and their residual and its closer (PQ-16, Gate M5) are [threat model §2.12, "Mailbox and intro-queue proofs"](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals).
- **SLH-DSA** (hash-based) stays a possible second family for rare, large, offline signatures (governance operations): 7 856-byte signatures and about 113 ms to sign (3.4), and the latest `slh-dsa` is a release candidate (F9). Not before a card says why.
- **What it does not give.** Libsignal sessions still authenticate by the classical identity key (F5), and the session binding by the classical device authentication key (spec §3.11.4): an active attacker with a quantum computer who derives those private keys from the public ones can open a session as a listed device of the account whatever the peer pinned, and the safety number does not show it, because the classical keys it covers are unchanged. The dual signatures and the `AccountId` commitment stop that attacker from forging the records, at first sight and after a pin (2.4). The safety number covers the PQ key through the `AccountId` (spec §3.2); it does not make sessions post-quantum authenticated. PQ-18 keeps only the part of its scope that this does not cover.
- **Size check against the spec.** The sizes are spec §3.12.6. Against the specification's limits: the largest exact `IdentityDoc` (64 network ids) is 23 874 bytes and the largest `DeviceList` about 45.6 KiB, both inside the 65 520-byte record cap of spec §3.10.3; `MAX_IDENTITY_DOC_ENCODED` is derived from the field limits, so it follows the lengths (SL-EVAL-PARAMS §4). The tight limit is the 16 KiB mailbox bucket of the first message: the payload room left after the records falls from 4 328 to 1 052 bytes, and the frame alone passes the bucket at about 28 devices instead of 108 to 113, so a session-starting message with more than about 1 KB of payload, or a large device list, moves to the 64 KiB bucket (4 times the bytes of that one message and nothing else); the spec section that holds the frame budget (§3.11.1) states the figures. The other limits of the spec do not apply to these records. **No spec limit is exceeded.**

**Decision D-SIG (security lead, card PS-264, 2026-10-23): RustCrypto `ml-dsa`, pinned `=0.1.1`.** Audit status that day: neither candidate has an independent audit. Open advisories that day: none for `ml-dsa` 0.1.1 or `libcrux-ml-dsa` 0.0.11 (OSV query of 2026-10-23). Fixed before the compared versions: for `ml-dsa` RUSTSEC-2025-0144, CVE-2026-24850 and GHSA-h37v-hp6w-2pp8 (all in 0.1.1); for `libcrux-ml-dsa` RUSTSEC-2026-0076, RUSTSEC-2026-0125, RUSTSEC-2026-0126, RUSTSEC-2026-0077 and RUSTSEC-2025-0133, and third-party findings by Symbolic Software (2026-02, ADR 0006 M3). The probes ran on the parameter set of that day, ML-DSA-65 (the set moved to ML-DSA-87, 2.11, with the same crate, the same API and no new dependency; the vectors were cut again for 87, spec §3.12.7 condition 8). Both crates were read from source and run on the same probes: both passed every probed case (fixed-seed key equal in `ml-dsa`, `libcrux-ml-dsa` and OpenSSL 3.6.3; ML-DSA-65 cases of the NIST ACVP keyGen, sigVer and hedged sigGen files; cross-verification under a Pigeon context; malformed contexts, hints, signatures and keys refused without a panic; a negative control).

| Checked item | RustCrypto `ml-dsa` 0.1.1 | `libcrux-ml-dsa` 0.0.11 |
|---|---|---|
| Key from a 32-byte seed (FIPS 204 ξ) | `KeyInit::new(&ξ)`, deterministic | `generate_key_pair(ξ)`, deterministic; returns the expanded key (4 032 bytes at the ML-DSA-65 probe) |
| Signing with a context | `ExpandedSigningKey::sign_randomized(message, context, rng)` (a context over 255 bytes or an RNG error is an `Err`); from a `SigningKey` it is reached through `expanded_key()`, which is `#[doc(hidden)]` in 0.1.1; the trait impls use an empty context | `sign(key, message, context, rnd)`; the rejection loop is bounded (814 tries) and returns an error |
| Signing randomness and ADR 0013 | Both implement the hedged variant: ρ″ = H(K ‖ rnd ‖ μ) with the 32-byte secret K; a bad `rnd` falls back to the deterministic variant FIPS 204 also allows and does not leak the key. Caller-supplied randomness is no advantage: the caller passes a one-shot RNG holding a block it drew itself | same construction |
| Constant time | `ctutils` and `cmov` selections; Barrett reduction instead of a division (the RUSTSEC-2025-0144 fix); no proof | Field arithmetic, NTT and serialization formally verified (hax, F*); its 2026 defects were in the AVX2 path |
| Zeroization | With the `zeroize` feature, `Drop` of `SigningKey` and `ExpandedSigningKey` wipes the seed and all secret state; the SHAKE sponges are wiped only with `shake/zeroize`, which the `ml-dsa` feature does not turn on | None: no `zeroize` dependency, no `Drop`; the signing key is a `Clone` byte array |
| Traits on secret types | `Clone`, constant-time `PartialEq`, a `Debug` that prints no key bytes; `to_seed` and `KeyExport::to_bytes` return the seed by copy | `Clone`, `as_slice` |
| `no_std` and wasm32 | `no_std`; key derivation, signing and verification build for `wasm32-unknown-unknown`; no `getrandom` in the wasm32 graph | `no_std`; builds for wasm32 |
| Graph against the root lock | New crates `ml-dsa`, `module-lattice`, `shake`, `keccak`, `sponge-cursor`; every other dependency is already in the lock. **No new duplicate, no new `bans.skip`**: `cargo deny check bans licenses sources` passes on a copy of the workspace | Six duplicates of crates libsignal already brings, each needing a `bans.skip`, because `libcrux-ml-dsa` pins them with `=`; every libsignal bump would move them |
| Vectors in upstream | Runs the NIST ACVP keyGen, sigGen and sigVer files and ships Wycheproof tests | ACVP vectors from `libcrux-kats` |
| Maintenance | RustCrypto organisation; 0.1.1 released 2026-06-05; its three advisories were fixed during the release candidates | Cryspen, repository moved to `celabshq/libcrux`; 0.0.11 released 2026-10-07; two High advisories after 0.0.4 |

Why `ml-dsa`: (1) it wipes its secret state and `libcrux-ml-dsa` does not, so with libcrux an expanded signing key (4 032 bytes at the ML-DSA-65 probe, larger for ML-DSA-87) and the signing intermediates stay in freed memory after every signature, and Pigeon could wipe only its own copy; (2) it adds no duplicate crate and no `cargo-deny` skip, where libcrux adds six that move with every libsignal bump; (3) the API advantage of libcrux disappears because FIPS 204 hedged signing already mixes the secret K into the randomness; (4) it is the implementation `openmls_rust_crypto` 0.6.0 uses, so Track A brings no second one. That provider asks for `ml-dsa = "0.1.0"` with the default features, so when it enters the root lock the two uses unify on one `ml-dsa` with `getrandom` on, the feature ban of spec §3.12.7 condition 2 fails `just deny`, and the card that brings it relaxes the ban. The partial formal verification of libcrux is a real advantage, but it covers the arithmetic, not the scheme or the memory handling; and the classical signature is also required (a wrongly accepted ML-DSA signature does not by itself pass a forged record), while an unwiped signing key is a direct exposure. The binding conditions of the decision are spec §3.12.7. The durable public reproduction of the vectors is the committed set under `crates/crypto/tests/vectors/ml_dsa_87/` and the tests that run it on every `just ci`; the throwaway probe is in git `498983b` and in `internal/spikes/PS264-mldsa-probe/`.

### 2.9 History key and the symmetric parts

`HistoryKey` is 256 bits from HKDF-SHA256 over a 330.9-bit seed, used with a 256-bit AEAD (F13): Grover leaves about 128 bits, which is the target of the spec. **No algorithm change is needed** (HKDF-SHA-256 stays, 2.11). The real quantum exposure of the history is the way the seed reaches a new device, and that path is a PQXDH + SPQR session (stage Q0). What the roadmap adds is agility: the object header names the key version and cipher (V13, ADR 0019), so a `pigeon.history.v2` or another cipher can be introduced by re-encryption with the same seed and without a new account. The wrap keys, SQLCipher keys and Argon2id parameters are symmetric or hash based and need no change.

### 2.10 What the project says

The README, the UI and the docs say, until stage Q1 ships: "The content of one-to-one messages is protected against recorded traffic being decrypted by a future quantum computer (PQXDH with ML-KEM-1024 and a post-quantum ratchet). The content of community messages is not, yet. Identity records are signed with a post-quantum signature, and the account identifier commits to that key, so the key cannot be swapped for another one under the same identifier. Authentication of the conversations themselves is classical, and the transport protecting metadata uses X25519; compare safety numbers." This sits next to the audited-crypto sentence of spec §3.14.4 (card PQ-7). It names the 1:1 prekey as ML-KEM-1024, the FIPS 203 object (F2), and it does not claim that sessions are post-quantum authenticated (2.6).

### 2.11 Parameter choices

Decided by the security lead on 2026-11-12 (evaluation SL-EVAL-PARAMS; user: "que security lead decida"; Q8). Four proposals were weighed, each against the property an attacker must break. The values they lead to are in the spec sections named.

**HKDF and HMAC stay SHA-256.**

- Every output of our HKDF and HMAC uses is 32 bytes or less: AES-256 keys, X25519 scalars, the ML-DSA seed ξ (fixed at 32 bytes by FIPS 204), PRKs, nonce hedges and the history object keys. The strength of a derived key is the minimum of the input entropy, the PRF strength and the output length, and the output length is 256 bits. Classically that is 2^256 key search and, under Grover, about 2^128, the AES-256 key search, which is **category 5**, the highest NIST category. SHA-512 lifts none of these bounds, so the gain is 0.
- HMAC as a MAC: a 256-bit key makes a category-5 PRF under Grover and a 256-bit tag gives 2^128 forgery work under Grover, the same category. Length extension is not a concern, because HMAC and HKDF are immune and no bare-hash MAC exists in the code.
- libsignal (the ratchet KDFs, PQXDH, sealed sender, the message MAC) and SPQR use SHA-256, and changing them means a fork. Our own layer would move to SHA-512 for a gain of 0, at 5 to 8 points and a second identity break, because `derive.rs` feeds the identity key (spec §3.13.2).
- Permanent, not "redo later": a later move is justified only by a break of SHA-256 as a PRF, and that would hit libsignal first.

**Identifiers and digests stay SHA-256.**

| Property | Identifiers | Why SHA-256 is enough |
|---|---|---|
| Second preimage (the attacker hits a victim's value) | `AccountId` (with `pq_key_hash`), the swarm keys (spec §4.9.3), the mailbox id, the intro queue key, the device address, `pq_key_hash` | 2^256 classical and about 2^128 under Grover: category 5 order. Against every account at once (N up to about 2^33): classically 2^223, and a Grover search at the NIST depth limit of 2^64 still costs about 2^192 |
| Display truncation (the truncation is the bound) | The handle suffix (80 bits), the device fingerprint, the linking fingerprint, the safety number (libsignal SHA-512) | The bound is the length of the display; SHA-384 would not change it |
| Collision (one party chooses both inputs) | Governance entry ids (ADR 0011 §2.7, ADR 0024), the prekey batch `body_digest`, `SHA-256(blob)` in `pigeon.mailbox-put.v1`, the profile image `sha256` | Category 2 (2^128 classical; quantum gives no practical gain once hardware cost is counted). Every case is self-equivocation by a signer, except the governance entry ids |

The governance entry id (M3, not in code) is the one case where a third party, the witness, relies on collision resistance: a malicious administrator who finds a collision of two operations gets witness votes for one that also cover the other. It costs 2^128 SHA-256 work on structured inputs and needs an administrator, who is already inside the trust boundary of governance. It is accepted as a justified value. **Condition on the M3 design:** when the card that implements ADR 0024 entry ids re-reads this paragraph, and its design ever lets a non-admin choose an entry's bytes, it uses SHA-384 there. That is a condition on the design, not a residual. A full-strength change of every identifier needs 48-byte values in every record, envelope header, address name and vector (8 to 10 points) and squeezes the `HandleEntry` cap further (spec §3.6.4); `libp2p-kad` (not a dependency today) hashes its keys with SHA-256 as well.

**ML-KEM-1024 is adopted** for the 1:1 prekey (2.6, card PS-274).

**ML-DSA-87 is adopted** for the identity signature (card PS-1177), replacing ML-DSA-65 in place. ADR 0012 gave no reason for 65 over 87: section 3.4 only measured all three sets.

- NIST category 3 becomes **category 5**. Core-SVP estimates (the Dilithium round-3 specification, cited and not re-read here): ML-DSA-65 about 2^182 classical and 2^165 quantum; ML-DSA-87 about 2^252 and 2^229.
- This is the deciding item for the threat model. ML-DSA is the only post-quantum authenticator in v1: XEdDSA falls to a quantum attacker, and the dual signature (both required, Q7) is as strong as ML-DSA against that attacker. The key is the non-rotatable identity root, a deterministic function of the seed for the life of the account, and under the commitment of 2.4 it is the root the `AccountId` names. A key made in 2027 must resist forgery for decades, so a margin against lattice cryptanalysis counts more here than anywhere else; an ephemeral KEM is protected by its short life, this key is not.
- With 65 the root would be the weakest post-quantum link: PQXDH is category 5 and the identifiers are category 5 order for second preimage. ML-DSA-87 aligns them, and it is the CNSA 2.0 set.
- ML-DSA is not in libsignal, so the change lives only in our code: the same `ml-dsa` `=0.1.1` with `MlDsa87`, no new dependency (spec §3.12.7). FIPS 204 key generation already domain-separates by (k, l), so one ξ never gives related keys across parameter sets and the choice of label has no cryptographic effect; for consistency with the v2 `AccountId` of the same break the label is `pigeon.identity-pq.v2` (spec §3.13.2).
- Cost: sizes in spec §3.12.6; sign 53 to 177 µs and verify 22 to 31 µs (section 3.4), so a bogus record costs a node at most one XEdDSA verification plus one ML-DSA-87 verification (about +22 % per record), still bounded by the record-verification gate (spec §1, card PS-397). A session-starting message with a large device list moves to the 64 KiB bucket sooner (2.8).
- It had to land inside the `AccountId` break: moving to 87 afterwards would redefine `pq_key_hash` and with it every `AccountId`, a second identity break.

### 2.12 Pre-release amendment to AG2, AG4, Q1 and V8: no legacy

User rule of 2026-11-12: before the public release a definition is replaced in place, with no coexistence window (Q9). Rules 2.1 to 2.3 and the decided values contradicted it: AG2 says "a definition never changes; a retired value stays registered", AG4 and Q1 give windows of 24 months, the lifetime plus 30 days and 180 days, and the row V8 said "allow-list stays `0x08` until PQ-15". The security-lead evaluation SL-EVAL-PARAMS (section 6) flagged this, because every reviewer of the `AccountId` v2, ML-DSA-87 and ML-KEM-1024 changes could have cited AG2 and AG4 against the work.

Resolution, in spec §3.12.1 (the values live there): until the first public release a changed definition gets a new label or value, the old form is removed from the code (no old path, no migration, no dual accept, no shim), every vector and fixture is regenerated, and only the retired string stays registered, for domain separation, so it is never reused with another meaning. AG2, AG4 and the windows of Q1 apply as written from the first public release on. V8 never had an allow-list of both KEM types: card PS-274 replaced `0x08` by `0x0A` in place, and items 2 and 4 of PQ-15 (a bundle wire version 2 with a KEM allow-list, a frozen v1 bundle that still parses) are void (SL-HOLD-PS274, 2026-11-13).

## 3. Costs (measured or cited)

All measured numbers come from two throwaway programs (git `498983b`): release builds in the `./dev` container (Docker VM on Apple silicon, 3.9 GiB), one run each, a 152-byte credential in every leaf (the size of the certificate of spec §3.14.3), in-memory storage, `use_ratchet_tree_extension(true)`. Times are single runs and vary (ML-DSA signing uses rejection sampling); use them as orders of magnitude. The method for the steady state is the one of spike S4.

### 3.1 MLS ciphersuites (OpenMLS 0.9.2, `openmls_rust_crypto` 0.6.0, feature on)

Sizes in bytes.

| Suite (provisional code point) | KeyPackage | Steady self-update commit N=16 / 64 / 128 | Ratchet tree N=128 | Welcome N=100 | Welcome N=1 000 | First self-update after a bulk add of 1 000 |
|---|---|---|---|---|---|---|
| `0x0001` X25519 / AES-128-GCM / Ed25519 (baseline) | 445 | 1 007 / 1 241 / 1 358 | 54 815 | 50 645 | 497 251 | 82 897 |
| `0x004F` ML-KEM-768 + X25519 / AES-128-GCM / Ed25519 | 2 815 (6.3x) | 11 288 / 16 070 / 18 465 (13.6x at 128) | 356 990 (6.5x) | 287 527 | 2 784 286 (5.6x) | 1 184 940 (14.3x) |
| `0x0052` hybrid / ChaCha20 / ML-DSA-44 | 8 808 | not measured | not measured | 662 180 | 6 475 487 | 1 207 965 |
| `0x0051` ML-KEM-768 / AES-256-GCM / ML-DSA-65 | 11 162 (25x) | 19 513 / 24 201 / 26 547 (19.5x) | 1 014 142 (18.5x) | 810 842 | 7 942 553 (16x) | 1 178 031 |

Per tree level the hybrid commit grows about 2.4 KB (classical: about 120 bytes, S4). Labelled extrapolation, not measured: a hybrid steady commit of about 28 KB at 2 000 members and 33 KB at 10 000; a hybrid ratchet tree of about 2.8 KB per leaf (28 MB at 10 000 leaves).

CPU, N=128 (creator): classical self-update 1.6 ms, hybrid 2.9 ms, `0x0051` 14.3 ms; a member processing it: 1.3 ms, 3.5 ms, 16.1 ms; building a KeyPackage: 72 us, 154 us, 845 us; bulk add of 1 000: 228 ms, 771 ms, 4 653 ms; joining from a 1 000-member Welcome: 32 ms, 49 ms, 181 ms. The wire is the cost; the CPU is the same order of magnitude. Cryspen's April 2024 numbers for the older X-Wing suite (`0x004D`) agree in shape: key package 2 669 B against 299 B, Welcome 5 457 B against 716 B, about 2x the computation.

Object limits (spec §4.5, largest blob 256 KiB = 262 144 bytes): a classical Welcome with the tree reaches the limit at about 517 members (506 bytes per leaf); a hybrid one at about 91 (2 875 bytes per leaf). The hybrid bulk-add commit for 100 members is 292 062 bytes, also over the limit.

### 3.2 Track B (2.7.3)

The bytes of the KEM, sidecar and extension rows follow from section 3.4 (ML-KEM-1024) and the layouts of spec §3.12.8; the rows marked "estimate" add the extension to the measured `0x0001` sizes of 3.1 and were not run.

| Item | Bytes | CPU |
|---|---|---|
| PQ key in a KeyPackage extension (ML-KEM-1024 encapsulation key, libsignal serialization) | 1 569 plus about 6 of extension header | key generation 19 us |
| Sidecar per joiner or per rekey (version, purpose, epoch, `h_pub`, ciphertext 1 569, sealed PSK 48) | 1 659 | encapsulate 20 us, decapsulate 21 us |
| KeyPackage of a Track B member without rule 5 (estimate) | about 2 020 (445 + 1 575) | |
| PSK proposal and PSK ids in the commit and the Welcome | about 100 per proposal (id about 60, nonce 32) | negligible |
| **Only with rule 5 (PQ-10b):** per-member PQ key as a LeafNode extension, in every leaf of the tree, Welcome tree, KeyPackage and update path (estimate) | about 1 575 per leaf: Welcome tree per leaf about 2 080 (506 + 1 575), so the 256 KiB blob is reached at about 126 members instead of 517; KeyPackage about 3 600; a steady commit about 3 000 instead of 1 400 | one more key generation (19 us) per own commit |
| **Only with rule 5:** rekey sidecars for N remaining members | 1 659 x N (1.7 MB at 1 000, 8.3 MB at 5 000), one mailbox object (under the 4 KiB bucket) per member | 20 us x N (0.1 s at 5 000) |
| Everything else | unchanged from `0x0001` | unchanged |

### 3.3 One-to-one (cited and read from source)

| Item | Size | Source |
|---|---|---|
| Kyber prekey in a published bundle: id 4 + key 1 569 + signature 64 | 1 637 | `bundle_wire.rs` layout |
| Kyber ciphertext in the session-starting message | 1 569 | libsignal `kem.rs` docs (1568 + 1) |
| SPQR ML-KEM-768 encapsulation key / ciphertext, sent in 37 / 34 chunks | 1 184 / 1 088 (about 32 bytes per chunk, derived) | Signal SPQR blog; the blog gives no per-message figure |

### 3.4 Signatures and KEMs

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

The key, signature and ciphertext sizes are the lengths of the crates' own encodings and equal the tables of FIPS 203, 204 and 205. ML-DSA-87 is the set Pigeon uses (2.11). Added bytes of the v1 dual signature (Q7) next to `XEdDSA`: `IdentityDoc` +7 219 (key 2 592 + signature 4 627); `DeviceList`, `Profile` (per update) and governance operations +4 627 each; a per-leaf MLS credential would be +4 627 per leaf (rejected in 2.8). The ML-DSA-65 row is the measurement of the first choice.

## 4. Open work

The labels `PQ-n` are used throughout the spec and the code. Each maps to a card on the board; the criteria and the status of a card are on the board and in `planning/tasks.yaml`, not here.

| Id | Board | Title |
|---|---|---|
| PQ-0 | PS-258 | Spec text alignment: Triple Ratchet and prekey wording (the prekey wording is ML-KEM-1024 since PS-274, 2.6) |
| PQ-1 | PS-259 | Guard: registry of versioned constructions against code constants |
| PQ-2 | PS-260 | Session floor: `EstablishedWithPqxdh` and `Spqr` on every session use |
| PQ-3 | PS-261 | Format ratchet and floor for signed records |
| PQ-4 | PS-262 | Version floors in config and protocol-id rules |
| PQ-5 | PS-263 | Wrap-format versioning tests |
| PQ-6 | PS-074 (a criterion, not a card) | History object header with key version and cipher id (ADR 0019) |
| PQ-7 | PS-266 | Claims wording on post-quantum status |
| PQ-8 | PS-267 | Spike S9: PQ community suites on the pinned OpenMLS |
| PQ-9 | PS-268 | MLS binding certificate v2 |
| PQ-10 | PS-270 | Track B without rule 5 (only if PQ-8 or PQ-11 fails a gate) |
| PQ-10b | PS-271 | Track B rule 5: leaf PQ key and rekey on removal |
| PQ-11 | PS-269 | Security review of the PQ community path |
| PQ-12 | PS-272 | Community ciphersuite policy, floor and ReInit flow |
| PQ-13 | PS-265 | Hybrid identity signatures, crypto part |
| PQ-13a | PS-264 | Decision point D-SIG: choose the ML-DSA implementation |
| PQ-14 | PS-273 | Spec values for PQ-sized objects and tree-by-reference |
| PQ-15 | PS-274 | libsignal ML-KEM-1024 (`0x0A`) replaces Kyber1024 (`0x08`) in place: the feature `mlkem1024` on, no second accepted type, no bundle wire version bump (2.6, 2.12; Done) |
| PQ-16 | PS-275 | Crypto-agility review, repeated at each gate (re-checks F1 to F14) |
| PQ-17 | PS-276 | Identity successor statement (conditional; no successor statement in v1, 2.4) |
| PQ-18 | PS-277 | Verification string covering the PQ identity key; the `AccountId` commitment (2.4) and the safety number already cover the key, so the card keeps only the part of its scope that they do not |

The `AccountId` v2 group: PS-1177 (construction and ML-DSA-87), PS-1178 (session layer), PS-1179 (records, stores and vectors), PS-1180 (this text and the spec).

Cards that amend others: PS-042 (dual-signed governance operations), PS-083 (record `openmls_libcrux_crypto` 0.4.0 and the pq feature in the pin), PS-187 (the certificate v2 of PQ-9), PS-193 (no external commits in a Track B community; object limits with PQ sizes).

## 5. Decided values (Q1 to Q9)

Q2 and Q4 are security parameters decided by the security lead (review SL-R-PS227). Q1, Q3, Q5, Q6 and Q7 are decided by the user on 2026-10-23. Q3 was reversed in part and Q8 and Q9 were added in November 2026, as their rows say. The spec §1 decision-log rows carry them; the values are in spec §3.12.

| # | Question | Decided by | Value (where) |
|---|---|---|---|
| Q1 | Length of each coexistence window | user | Local formats 24 months; network objects their lifetime plus 30 days; protocol ids 180 days, from the first public release on; before it there is no window (Q9; spec §3.12.3) |
| Q2 | Accept the provisional OpenMLS code points as Pigeon-internal values (G3) | security lead | Yes: only through an allow-list of the suites Pigeon enables and a test mapping each code point to its suite name; Pigeon-internal only; exit by ReInit when final values exist (spec §3.12.8 G3) |
| Q3 | Add a successor statement to ease a new account, and keep the `AccountId` classical | user | **Successor statement:** none in v1; PQ-17 stays conditional (2026-10-23; spec §3.12.4). **`AccountId`:** reversed on 2026-11-12, it commits to the ML-DSA-87 identity key (2.4; spec §1, §3.12.4, §3.13.7) |
| Q4 | KEM for Track B | security lead | ML-KEM-1024 through libsignal's `mlkem1024` (spec §3.12.8 rule 3). Since SL-HOLD-PS274 (2026-11-13) `0x0A` is the only accepted KEM type of the bundle (2.6; spec §3.12.2 V8) |
| Q5 | Default of PQ rekey on removal (rule 5, O(N) bytes) | user | On by default, capped at 1 000 remaining members; above the cap the setting text says removed members are not excluded against a future quantum attacker (spec §3.12.8 rule 5) |
| Q6 | Which records get a PQ signature first, and how the 256-byte `HandleEntry` and the 10 240-byte IPNS record cope | user | `IdentityDoc`, `DeviceList` and `Profile` first (M1), then governance operations (M3); `HandleEntry` stays classical; the IPNS record stays as it is (spec §3.12.6) |
| Q7 | When the PQ signature becomes required | user, **against the security lead's recommendation** | Dual signatures in v1: both required (spec §3.12.6). The security lead's recommendation (optional first, required by a decision-log row at the earliest of NIST IR 8547 final or an audited ML-DSA plus a credible timeline, and by 2033-01-01 at the latest) is alternative 10 in section 7 |
| Q8 | Parameter choices: the post-quantum signature set, the hash of the KDFs and of the identifiers, the prekey KEM | security lead, under the user's delegation of 2026-11-12 ("que security lead decida") | ML-DSA-87 (category 5) replaces ML-DSA-65; HKDF, HMAC and the identifiers stay SHA-256; ML-KEM-1024 `0x0A` replaces Kyber1024 (2.6, 2.11; spec §1, §3.12.6, §3.12.7) |
| Q9 | Before the public release a definition is replaced in place, with no coexistence window | user, rule of 2026-11-12 | AG2, AG4 and Q1 apply from the first public release on (2.12; spec §3.12.1) |

## 6. Consequences

Positive:
- Every v1 format has a written way to a v2 and a test that the way cannot be walked backwards (AG1 to AG9).
- The one irreversible object, the identity key, is named, and the decision is explicit: the `AccountId` commits to the identity key set, the classical key and an ML-DSA-87 key derived from the seed, which is attested in `IdentityDoc` and signs the records of Q6 from v1 (Q7, 2.4, 2.8). No account has to move for a later post-quantum session design.
- 1:1 and the device-linking path are already post-quantum for confidentiality, and the project can say so with evidence.
- Communities have a target (Track A) and a specified fallback (Track B) that do not wait for the IETF.

Negative or accepted:
- Communities are not post-quantum in v1. The docs say so (2.10).
- Track A costs 6x the KeyPackage, 14x the steady commit and 5.6x the Welcome, and moves the practical size limits down (section 3, G4). Track B costs a custom construction and a narrower resync (no external commits, no published GroupInfo), and it is chosen at community creation: an existing classical community moves in only by ReInit.
- Both rest on unaudited crates (F8, F9); F8 means that is already true of the S4 dependency graph with the feature off.
- Authentication of libsignal sessions stays classical (F5): an active attacker with a quantum computer can impersonate an account in a session whatever the peer pinned (R3). The records of Q6 are dual-signed from v1 and the `AccountId` commits to the ML-DSA-87 key, so that attacker cannot forge them, at first sight or after a pin.
- One classical key now belongs to many `AccountId`s, so every check that trusted "the key hashes to the address" is a lookup of verified keys (2.4); the construction, the session layer and the stores land in one group.
- Dual signatures in v1 (Q7): unaudited ML-DSA code is on the v1 trust path (2.8, D-SIG), `IdentityDoc` and `DeviceList` grow by the sizes of spec §3.12.6 (ML-DSA-87, 2.11), and a defect that makes the verifier panic or reject is a denial of service, so the verifier is fuzzed.

## 7. Alternatives rejected

1. **Wait for the IETF and OpenMLS only.** No date, no registered values (F10); the user asked for an alternative.
2. **Keeping the `AccountId` classical and carrying the PQ key under it** (the decision of 2026-10-23, reversed on 2026-11-12). Its three reasons: libsignal authentication stays classical whatever is hashed (F5; true, and not a reason against); +5.3 KB per identity record and unaudited libraries (both paid already by the dual signatures of Q7). What it left open was the first-sight attack of 2.4 on every `AccountId`-anchored path, and a forced new account for every user if the root ever had to become post-quantum after the release (2.4, 2.12). Replaced by the commitment of 2.4.
3. **Replace instead of hybridize.** A lattice-only or hash-only step with no classical part removes the safety net while the libraries have no audit (AG7).
4. **A per-leaf post-quantum signature in the MLS credential.** About +4.6 MB on a 1 000-member Welcome (2.8).
5. **SLH-DSA as the main signature.** 7.8 KB or 17 KB per signature and 113 ms to sign (3.4), and the latest `slh-dsa` is a release candidate.
6. **Our own hybrid combiner or our own post-quantum TreeKEM.** Hand-rolled cryptography (handbook rules).
7. **A post-quantum KEM ciphertext to every member on every commit (Track B with a PSK per commit).** O(N) per commit destroys the logarithmic cost of MLS. Joins alone are O(1); removals are optional O(N) (2.7.3 rule 5).
8. **Negotiation by an unauthenticated field or a version outside the authenticated bytes.** AG1 and AG5.
9. **Post-quantum transport (Noise, QUIC) in this roadmap.** Content is end-to-end encrypted; the transport protects metadata only. A watch item for PQ-16, not a card. **Amended 2026-11-08 by PS-1092 (security-lead ruling SL-RULE-SLOTS Q1-B, user delegated: safest pick) for the key exchange only:** metadata recorded now can be read later, so PS-1086 (slice M2.3, Gate PS-038) puts the hybrid X25519MLKEM768 group on the libp2p TLS handshake for QUIC and TCP, and a classical-only peer is refused between nodes and clients; the card's holder step settles whether TCP keeps Noise (with the reason stated) or moves to libp2p TLS. What stays rejected here is a post-quantum authenticated transport: the transport's authentication stays classical and the "Open (active attacker)" column of 1.3 stands, a watch item of PQ-16. The 1.3 transport row keeps its text until PS-1086 lands.
10. **Dual signatures optional first, required later by a decision-log row** (the security lead's recommendation, Q7). The user chose to require both signatures in v1. Consequence: the unaudited ML-DSA code is on the v1 trust path and the records are larger (2.8); the decision point D-SIG (PQ-13a) and the panic-safe verifier are the mitigations.

## 8. Residuals and abuse cases

Residuals accepted or open, each with what closes it. The abuse cases of Track B are the table in 2.7.3.

| # | Residual | Closer |
|---|---|---|
| R1 | **Trust on first use.** The first object seen for a subject is trusted at whatever version it has, bounded by the floor (AG6): the gap is written down, not hidden. | Accepted; the format ratchet of PQ-3 (M5) closes replay after the first object. **Bound:** a session below the floor never enters the store or is used, and a first object whose post-quantum key the `AccountId` does not commit to is refused, so first use trusts only a version at or above the floor and a key pair the account id names. **Pins:** `a_record_below_the_floor_never_enters_the_session_store` and `an_archived_state_below_the_floor_is_never_used` (`crates/crypto/src/session/floor/tests.rs`); `a_doc_with_the_real_classical_key_and_a_foreign_pq_key_is_refused_without_a_pin` (`crates/crypto/src/identity_records/tests.rs`); `a_first_sight_proves_nothing` (`crates/sdk/src/contacts/conflict/tests.rs`). **Closed by** card PS-261 (PQ-3, M5), before Gate M5 (PS-065). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R2 | Restoring an older complete wrap file is not detectable (ADR 0002 R7). | Accepted in ADR 0002. **Pins:** those of ADR 0002 R7, among them `a_restored_profile_copy_shares_no_cipher_block_beyond_the_header_and_the_peer_refuses_the_repeat` (`rolled_back_profile.rs`). **Closed by** card PS-1157 (M3: a restored profile copy is detected and its ratchets reset), before Gate M3 (PS-046), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R3 | **Session authentication is classical.** An active attacker with a quantum computer can open a session as a listed device whatever the peer pinned, and the safety number does not show it (2.6, 2.8). The first sight of a foreign PQ key under an `AccountId` is closed by the commitment (2.4); the MLS binding certificate of M3 stays classical, the same class. | Sessions stay classical; PQ-16 watches libsignal for post-quantum authentication at each gate (M5), and PQ-9 gives the certificate a post-quantum root to chain to. Threat model §2.12. **Bound in M1:** the attacker needs a quantum computer that breaks the classical keys and an active position on the path; what it gets is the session it opens, in which it acts as a listed device towards the peer; it reads no message of a session it did not open, since content keys are PQXDH and SPQR. **Pins:** `a_full_mlkem1024_session_runs_pqxdh_and_first_messages` (`crates/crypto/tests/it/session.rs`), `a_session_the_pinned_libsignal_started_meets_the_floor_on_both_sides` (`crates/crypto/src/session/floor/tests.rs`), `a_doc_with_the_real_classical_key_and_a_foreign_pq_key_is_refused_without_a_pin` (`crates/crypto/src/identity_records/tests.rs`, the commitment of 2.4). **Closed by** card PS-1501 (M2.6: the CB1 session binding carries the identity ML-DSA-87 second signature), before Gate M2 (PS-038), and card PS-275 (PQ-16, M5), before Gate M5 (PS-065); both gates depend on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R4 | A quantum forger of `XEdDSA` could raise a false identity conflict, which blocks a conversation (availability) and never adopts a key. | Accepted (threat model §2.12, "False identity conflict"). **Pins:** `a_record_signed_by_the_pinned_identity_key_with_another_pq_key_proves_a_conflict`, `a_forged_classical_signature_gives_no_proof`, `a_classical_signature_with_scalar_plus_l_gives_no_proof` and `a_record_with_another_identity_key_is_refused_before_any_signature` (`crates/crypto/src/identity_records/identity_conflict/tests.rs`). **Closed by** card PS-275 (PQ-16, M5: the review at each gate re-checks the classical proof), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R5 | Transport authentication is classical and metadata exchanged by X25519 is open to harvest. | The key exchange: PS-1086 (M2.3). Authentication: watch item of PQ-16 (M5). **Bound:** content stays end-to-end encrypted under PQXDH and SPQR; the harvest yields addresses, protocol ids and the timing of the transport. **Pins:** `a_full_mlkem1024_session_runs_pqxdh_and_first_messages` (`crates/crypto/tests/it/session.rs`). **Closed by** card PS-1086 (M2.3, the key exchange), before Gate M2 (PS-038), and card PS-275 (PQ-16, M5, authentication), before Gate M5 (PS-065); both gates depend on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R6 | Communities are not post-quantum in v1. | Stage Q1: PQ-8 to PQ-12 (M6). The docs say so (2.10). |
| R7 | Unaudited ML-DSA code is on the v1 trust path, and a verifier defect is a denial of service. | Accepted by the user (Q7); lengths checked before decode, verifier fuzzed (spec §3.12.6); advisories re-read at every pin bump (spec §3.12.7 condition 10). **Pins:** `keys_of_the_wrong_length_are_refused`, `signatures_of_the_wrong_length_or_all_one_value_are_refused`, `every_acvp_sigver_case_of_the_external_pure_group_is_judged_as_expected` and `the_signing_path_matches_openssl_for_every_record_domain` (`crates/crypto/src/identity_pq/tests.rs`); the verifier is a target of `fuzz/fuzz_targets/identity_records.rs`. **Closed by** card PS-275 (PQ-16, M5: the review at each gate re-reads the advisories of the pin), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R8 | `ml-dsa` 0.1.1 does not wipe some stack intermediates (`rnd` inside `sign_randomized`, ρ″ and the mask y inside `raw_sign_mu`, and the copies a move of the expanded key leaves before it is boxed), and `shake` 0.1.0's reader has no `ZeroizeOnDrop` marker. Reading them needs the process memory, where ξ itself lives while the profile is unlocked. Risk: low. | Accepted (security lead, D-SIG). Report upstream and re-read at each bump. **Pins:** `the_pq_key_secret_field_zeroizes_on_drop` and `the_wrapper_and_the_zeroize_features_of_ml_dsa_and_shake_are_on` (`crates/crypto/src/identity_pq/tests.rs`, what our side wipes). **Closed by** card PS-283 (M5: the residue is reported upstream), before Gate M5 (PS-065). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R9 | The test-only conflicting signers exist under `test-support`. | Two locks hold today (dev-dependency feature, product-artifact scan); the closed caller list on the clippy ban list is criterion 24 of PS-916 (M5). **Pins:** `crypto_test_support_outside_dev_dependencies_fails` (`tools/guards/tests/fixtures.rs`), `crypto_test_support_is_reported_for_normal_and_build_but_not_dev` (`tools/guards/src/tests.rs`). **Closed by** card PS-916 (M5, criterion 24), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R10 | **Known escape classes of the source rule on `ml_dsa`, `crypto_common` and `signature` imports:** `use` items produced by macros, and module aliases or re-exports of a guarded crate's modules (`use ml_dsa::common; use common::*;`). | The `clippy.toml` entries (spec §3.12.7 condition 6) carry the rule for these, since they forbid the methods themselves whatever the import. **Bound:** the escape needs a deliberate repository write (the attacker class of ADR 0004 section 10), and the method bans of `clippy.toml` refuse the forbidden methods whatever the import. **Pins:** `the_forbidden_ml_dsa_calls_are_refused_by_clippy` and `the_forbidden_ml_dsa_seed_constructors_are_refused_by_clippy` (`crates/crypto/tests/clippy_disallowed.rs`). **Closed by** card PS-275 (PQ-16, M5: the review at each gate re-reads the rule against the pinned crates), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R11 | `#[doc(hidden)]` `expanded_key()` is the signing path. | Accepted under the `=` pin; a bump re-checks it and the vectors catch a change of behaviour (spec §3.12.7 condition 4). **Pins:** `every_acvp_siggen_hedged_signature_verifies_and_a_changed_one_does_not` and `the_signing_path_matches_openssl_for_every_record_domain` (`crates/crypto/src/identity_pq/tests.rs`). **Closed by** card PS-275 (PQ-16, M5), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R12 | Track B without rule 5, or above the `pq_removal` cap: a removed member is not excluded against a future quantum attacker. | Accepted and said in plain words in the community setting text (Q5). No community code ships before M6, so no test can pin it yet; the pin is due with the closer. **Closed by** card PS-271 (PQ-10b, M6: Track B rule 5), before Gate M6 (PS-088). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R13 | Provisional OpenMLS code points are Pigeon-internal and may be renumbered by a pin bump. | The allow-list and the renumbering test (G3, PQ-8); exit by ReInit when final values exist. |
| R14 | The `0x0A` glue of libsignal (about 50 lines) is less used in production than `0x08`, and its feature comment still says "may still change incompatibly" (2.6). | The frozen ACVP known-answer test through libsignal's `kem` API (PS-274) fails at a pin bump if upstream changes it incompatibly. **Pins:** `every_acvp_keygen_case_gives_the_expected_mlkem1024_keys`, `every_acvp_encapsulation_case_gives_the_expected_ciphertext_and_secret` and `every_acvp_decapsulation_case_gives_the_expected_secret_with_implicit_rejection` (`crates/crypto/src/keys/canary_tests.rs`). **Closed by** card PS-275 (PQ-16, M5: the review at each gate and pin bump), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |
| R15 | A hybrid Welcome with the ratchet tree is over the 256 KiB blob limit from about 91 members; with Track B rule 5 from about 126. | PQ-14 (tree by reference, M6). |
| R16 | The two OpenMLS providers share no post-quantum suite, so G6 has no second implementation to compare with. | G1 says whether that is acceptable (PQ-11, M6). |
| R17 | **Mailbox and intro-queue proofs are classical.** `MK`, `WK` and the intro read and confirm by the device authentication key are `XEdDSA` (spec §4.5.1): an attacker with a quantum computer fills a mailbox up to its byte cap, locks a node out of the owner's registrations, deletes unread blobs and empties an intro queue; it reads no content (1.3, 2.8). | Open; PQ-16 (M5) decides post-quantum mailbox and intro proofs (threat model §2.12, "Mailbox and intro-queue proofs"). **Bound:** the attacker reads no content and forges no message; it can fill a mailbox up to its byte cap (ADR 0021 2.14), delete unread blobs and empty an intro queue (availability), which the missing acknowledgements of the senders show. **Pins:** `a_flipped_bit_in_any_signature_byte_is_refused` (`crates/crypto/src/mailbox_write_proof/tests.rs`, `crates/crypto/src/intro_read_proof/tests.rs`), `a_full_mailbox_tells_its_writer_and_nobody_else_and_deletes_nothing` (`crates/node/tests/integration/mailbox_v1_put.rs`). **Closed by** card PS-1502 (M2.6: the intro queue read and confirm carry the identity ML-DSA-87 second signature), before Gate M2 (PS-038), and card PS-275 (PQ-16, M5, the mailbox proofs), before Gate M5 (PS-065); both gates depend on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12. |

## 9. References

- Spec `docs/architecture/v1-design.md` §3.12, §1, §3.1, §3.2, §3.5, §3.9, §3.10, §4.4, §9. ADRs 0001 [A4]-[A7], §2.3, §2.8, §2.9; 0002 §2.3, §2.5, §2.6; 0006 (values in spec §3.14.1, §3.14.3, §3.14.5); 0008 (values in spec §3.15.3); 0010; 0011 §2.1-§2.4. Spike S4 report (studio-internal).
- libsignal releases: https://github.com/signalapp/libsignal/releases · pinned source: https://github.com/signalapp/libsignal/tree/b2a5c30f3245c1bcad04b27b1e752a38321c793d (`rust/protocol/src/{ratchet,triple_ratchet,session,protocol,pqxdh}.rs`, `kem.rs`, `kem/kyber1024.rs`, `kem/mlkem1024.rs`, `state/session.rs`) · SPQR: https://github.com/signalapp/SparsePostQuantumRatchet (tag `v1.6.0`)
- Signal: PQXDH specification https://signal.org/docs/specifications/pqxdh/ (§4.1, §4.8) · PQXDH post https://signal.org/blog/pqxdh/ · SPQR and the Triple Ratchet https://signal.org/blog/spqr/ (2025-10-02)
- OpenMLS crates read from crates.io: `openmls` 0.9.2 · `openmls_traits` 0.6.0 (`src/types.rs`) · `openmls_rust_crypto` 0.6.0 (`src/provider.rs`, `CHANGELOG.md`) · `openmls_libcrux_crypto` 0.4.0 (`src/crypto.rs`, `CHANGELOG.md`); Cryspen, "Post-Quantum OpenMLS" (2024-04-11) https://cryspen.com/post/pq-openmls/
- IETF: `draft-ietf-mls-pq-ciphersuites` https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/ · revision 06 text https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.txt · `draft-mahy-mls-xwing` (expired) · RFC 9420 https://www.rfc-editor.org/rfc/rfc9420.html (§8, §8.4, §11.2, §12.1.5) · RFC 9750 https://www.rfc-editor.org/rfc/rfc9750.html
- NIST: FIPS 203 https://csrc.nist.gov/pubs/fips/203/final · FIPS 204 https://csrc.nist.gov/pubs/fips/204/final · FIPS 205 https://csrc.nist.gov/pubs/fips/205/final · IR 8547 (initial public draft) https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf
- RustCrypto: https://crates.io/crates/ml-dsa · https://crates.io/crates/slh-dsa · https://crates.io/crates/ml-kem · https://crates.io/crates/x-wing · libcrux https://github.com/cryspen/libcrux · libp2p connections https://github.com/libp2p/specs/blob/master/connections/README.md
- Decision D-SIG (read and run on 2026-10-23): crate sources `ml-dsa` 0.1.1 (`src/signing.rs`, `src/verifying.rs`, `src/hint.rs`, `src/crypto.rs`, `tests/README.md`, `CHANGELOG.md`), `shake` 0.1.0 (`src/lib.rs`), `libcrux-ml-dsa` 0.0.11 (`src/types.rs`, `src/ml_dsa_65.rs`, `src/constants.rs`, `Cargo.toml`, `README.md`, `CHANGELOG.md`) · advisories: OSV https://api.osv.dev/v1/query for `ml-dsa`, `libcrux-ml-dsa`, `keccak`, `ctutils`, `cmov`; RUSTSEC-2026-0076, RUSTSEC-2026-0125, RUSTSEC-2026-0126, RUSTSEC-2026-0077, RUSTSEC-2025-0133, RUSTSEC-2025-0144, RUSTSEC-2026-0012, RUSTSEC-2026-0385 at https://rustsec.org/advisories/ · CVE-2026-24850 · GHSA-h37v-hp6w-2pp8 · GHSA-3rjw-m598-pq24 · Symbolic Software series on Cryspen https://symbolic.software/blog/2026-02-05-cryspen (third-party findings, not an audit) · NIST ACVP vectors https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files · OpenSSL 3.6.3 as the independent oracle of the probe (the committed ML-DSA-87 vectors are made with OpenSSL 4.1.0, spec §3.12.7 condition 8).

Amended 2026-11-21 by PS-1457: 1.3 row "Handle entries, mailbox proofs" and the 2.8 bullet "Device authentication keys stay `XEdDSA`" name the mailbox keys of ADR 0021 and point at the new residual R17 (threat model §2.12, "Mailbox and intro-queue proofs"); no decision or value changed (M1.4 security review, finding F1).
Amended 2026-11-15 by PS-1180: the `AccountId` commits to the ML-DSA-87 identity key and Q3 is reversed for it (2.4, 2.5, 2.8, section 5, section 7; spec §1, §3.12.4, §3.13.7); ML-DSA-87 replaces ML-DSA-65 and ML-KEM-1024 `0x0A` replaces Kyber1024 `0x08` (1.2 F2, 1.3, 2.6, 2.8, 2.10, section 4 PQ-0 and PQ-15; V8 and Q4 void note removed); new 2.11 parameter rationale (HKDF and HMAC and identifiers stay SHA-256) and 2.12 pre-release no-legacy amendment to AG2, AG4, Q1 and V8; PQ-15, PQ-17, PQ-18, R3 and R14 re-stated; Q8 and Q9 added. User decisions of 2026-11-12; evaluations SL-EVAL-AIDV2 and SL-EVAL-PARAMS; holders SL-HOLD-PS1177 and SL-HOLD-PS1177-r2.
Amended 2026-11-13 by PS-1199: rewritten in the standard form; the values moved to spec §3.12.
Amended 2026-11-08 by PS-1092: section 7 item 9 (hybrid key exchange on the transport) and PQ-18 into v1.
Amended 2026-11-09 by PS-1060: the signer refuses a PQ key not paired with its identity key (spec §3.12.6).
Amended 2026-11-11 by PS-971: proof of an identity conflict (2.8; spec §3.10.2 and §3.12.6).
Amended 2026-11-01 by PS-480: registry row V19, the rendezvous blob version (spec §4.3.3.1 confirmed by the technical director).
