<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0012 — Crypto agility and the post-quantum roadmap

- Status: **Accepted** (2026-10-29). The migration rules (2.1 to 2.4) and the post-quantum community layer of 2.7.3 are custom constructions, flagged for security-lead review (spec §9). The values this ADR needs are decided in section 5; none is invented here. This text describes the code of 2026-11-13. Card PS-1180 revises 2.4 to 2.6, 2.8, V2, V8, Q3, Q4, PQ-15 and section 7 once the `AccountId` v2 cards (PS-1177 to PS-1179) and the ML-KEM-1024 prekey (PS-274) have landed.
- Date: 2026-10-23
- Author: TD-PS227 (technical-director) · Reviewer: security-lead
- Where the values are: spec `docs/architecture/v1-design.md` §3.12 (the rules AG1 to AG9, the registry V1 to V22, windows, what forces a new account, the stages, the dual signatures, the ML-DSA implementation, the community layer). Other spec sections: §1, §3.1, §3.2, §3.5, §3.9, §3.10, §4.4, §9.
- Inputs: ADR 0001 (labels, `AccountId`, registry [A4]), ADR 0002 (wrap header), ADR 0006 (OpenMLS, ciphersuite `0x0001`, binding certificate), ADR 0008 (factor kinds), ADR 0011 (signing domains), the spike S4 report, the libsignal pin, and the user decision of 2026-10-23: even if OpenMLS has no officially supported post-quantum ciphersuite, the project wants a post-quantum alternative for communities.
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
| F2 | PQXDH at the pin uses **Kyber1024 as in NIST PQC round 3**, not the final ML-KEM: `rust/protocol/src/kem/kyber1024.rs` calls `libcrux_ml_kem::kyber1024`, the key type byte is `0x08`, the KDF label is `WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024`. The final FIPS 203 ML-KEM-1024 exists in the same crate as key type `0x0A`, behind the libsignal feature `mlkem1024`, which is off. | `pqxdh.rs`; `libcrux-ml-kem-0.0.10/src/lib.rs` |
| F3 | The pin already has a **post-quantum ratchet**: `triple_ratchet.rs` combines the Double Ratchet with SPQR (`spqr` 1.6.0, tag `v1.6.0` in the libsignal `Cargo.toml`; incremental ML-KEM-768: `libcrux-ml-kem` features `incremental`, `mlkem768`), and `ratchet.rs` starts every session with `version: V1, min_version: V1` ("Require that all clients speak SPQR"). The spec's "Double Ratchet" is the Triple Ratchet in practice. | `ratchet.rs`; SPQR checkout `06959b4`; Signal blog 2025-10-02 |
| F4 | libsignal refuses downgrades by itself at the pin: no Kyber prekey in the bundle, no session; an incoming first message with the pre-Kyber version 3 is refused ("X3DH no longer supported"); SPQR refuses a message below `min_version` and negotiates a version down only while the state is still negotiating. `SessionUsabilityRequirements::{EstablishedWithPqxdh, Spqr}` let a caller refuse older sessions already stored. | `session.rs`, `protocol.rs`, `state/session.rs`; `spqr/src/lib.rs` |
| F5 | Signal's own text states the limit of PQXDH: "Authentication in PQXDH is not quantum-secure" (§4.1), and it "is not designed to provide protection against active quantum attackers" (§4.8). Prekey signatures are XEdDSA. | https://signal.org/docs/specifications/pqxdh/ |
| F6 | OpenMLS 0.9.2 contains post-quantum ciphersuites behind the cargo feature **`draft-ietf-mls-pq-ciphersuites`**, forwarded by `openmls`, `openmls_rust_crypto` 0.6.0 and `openmls_libcrux_crypto` 0.4.0 (changelog of 2026-08-25, PRs #2046 and #2118; draft v5; off by default), 10 suites with **provisional code points** (for example `0x004F` hybrid ML-KEM-768 + X25519 with Ed25519, `0x0051` ML-KEM-768 with ML-DSA-65). Three of the draft's suites (TBD3 to TBD5, the `MLKEM768P256` and `MLKEM1024P384` hybrids) are "currently not supported because there are no implementations". | `openmls_traits-0.6.0/src/types.rs`; changelogs |
| F7 | The two providers support **different** suites: `openmls_rust_crypto` (our provider, ADR 0006 §2.2) supports the hybrid ML-KEM-768 + X25519, the pure ML-KEM and the ML-DSA suites but **not** `0x004D` (X-Wing); `openmls_libcrux_crypto` supports only `0x004D` among the post-quantum ones. ADR 0006 M3 calls `openmls_libcrux_crypto` "below 0.1"; it is 0.4.0 (2026-08-25). | `provider.rs`, `crypto.rs` of the two crates |
| F8 | **The post-quantum primitives are already in the S4 dependency graph.** `openmls_rust_crypto` 0.6.0 depends unconditionally on `ml-dsa` and enables `hpke-rs` features `hazmat`, `serialization` and `experimental` (`hpke-rs-rust-crypto`'s `experimental` pulls `ml-kem` and `x-wing`); `spikes/s4/Cargo.lock` holds them although the pq feature is off. | `Cargo.toml` of the crates |
| F9 | The README of each of `ml-dsa`, `slh-dsa`, `ml-kem` and `x-wing` says "The implementation contained in this crate has never been independently audited!". `ml-dsa` 0.1.1 (FIPS 204 final) was released 2026-06-05; `ml-kem` 0.3.3 (FIPS 203 final) 2026-10-17; `x-wing` 0.1.1 matches "draft RFC version 06" (2026-10-01); `slh-dsa` (FIPS 205) has as its latest version a release candidate, `0.2.0-rc.5` (2026-04-28). `ml-dsa` signs from a 32-byte seed and verifies with a context string. | READMEs and sources |
| F10 | IETF `draft-ietf-mls-pq-ciphersuites-06` (2026-07-21, "Submitted to IESG for Publication") (R. Mahy, R. L. Barnes; expires 2027-01-22) defines 11 suites with placeholder values `TBD1` to `TBD11`; no code point is registered. The hybrid KEM is ML-KEM-768 + X25519 (KEM code point `0x647a`, which `hpke-rs` 0.7.0 names `XWingDraft06`). Eight use a traditional signature and "provide authenticity against classical attacks only"; three use ML-DSA. The predecessor `draft-mahy-mls-xwing` expired. | the draft text |
| F11 | RFC 9420 §8.4 allows injecting an external PSK into the key schedule "if the external group key establishment mechanism provides stronger security against classical or quantum adversaries"; an epoch secret depends on the PSK and on the previous `init_secret`. §11.2 defines **ReInit**: a group moves to a new ciphersuite by a new group linked by a resumption PSK. | RFC 9420 §8, §8.4, §11.2 |
| F12 | libp2p negotiates the secure-channel protocol first, over an unauthenticated multistream-select, and the muxer and stream protocols afterwards over the encrypted channel. | libp2p connections spec |
| F13 | The identity key and the history key are derived by HKDF-SHA256 from a seed with 330.9 bits of entropy (ADR 0001 §2.3). Local protection is Argon2id, HKDF-SHA256 and AES-256-GCM (ADR 0002, spec §3.3). | ADR 0001, ADR 0002 |
| F14 | Measured sizes and times of the OpenMLS suites and of the signature and KEM primitives: section 3. | section 3 |

### 1.3 Where v1 is exposed (inventory)

| Surface | Primitive today | Harvest now, decrypt later | Forgery by a future quantum computer |
|---|---|---|---|
| 1:1 messages | PQXDH (X25519 + Kyber1024 round 3) then Triple Ratchet (X25519 + SPQR ML-KEM-768) | **Protected** (F2, F3) | Open: identity key and prekey signatures are XEdDSA (F5) |
| Device linking (seed in a libsignal session, spec §3.2) | The same session | **Protected**: the seed travels inside a PQXDH session | Open (authentication is the safety number) |
| Small groups on libsignal (phase 2) | Pairwise sessions, possibly sender keys | Protected for the distribution of keys inside pairwise sessions (assumption: the design card keeps that); sender-key chains are symmetric | Open |
| Communities (OpenMLS, ciphersuite `0x0001`, ADR 0006) | HPKE with DHKEM X25519 in every Welcome and every commit | **Not protected.** A recorded Welcome and recorded commits let a quantum attacker derive every later epoch secret | Open: Ed25519 leaf keys and XEdDSA binding certificates |
| `IdentityDoc`, `DeviceList`, `Profile` (in code) and governance operations (M3, not yet in code) | XEdDSA and ML-DSA-65, both required (2.8, Q7) | n/a (public or signed data) | **Protected** once a contact has pinned the account ML-DSA-65 key; at first sight the pin is trust on first use (2.8, "What it does not give") |
| Handle entries, mailbox proofs | XEdDSA | n/a (public or signed data) | Open (`HandleEntry` stays classical, Q6; device authentication keys stay XEdDSA, 2.8) |
| History and account state in swarms | AES-256-GCM under a key from HKDF-SHA256 (spec §4.4) | **Protected** (symmetric 256 bit: Grover leaves about 128 bits) | n/a |
| Local data (SQLCipher, wraps) | AES-256, Argon2id, HKDF-SHA256 | Protected | n/a |
| Transport (libp2p Noise or TLS, `pnet`) | X25519 | Open for metadata only: content is end-to-end encrypted | Open (active attacker) |

Consequence for the roadmap: the only content-confidentiality gap in v1 is **communities**; everything else is a signature or metadata question.

## 2. Decision

### 2.1 Rules of crypto agility (AG1 to AG9)

Spec §3.12.1 holds the nine rules. They apply to every versioned construction and extend ADR 0001 [A4] and [A5] and spec §3.9.1. The reasoning behind them:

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

**Decision on the identity key now (greenfield, no migration, spec §0): keep it classical and keep `AccountId` unchanged.** A post-quantum key inside `AccountId` would not make libsignal sessions authenticate any better (F5: the authentication of PQXDH stays classical whatever Pigeon hashes), it would add about 5.3 KB to every identity record (section 3), and the only libraries available are unaudited (F9). Post-quantum authentication of Pigeon's own records is a dual signature from v1 with a seed-derived key (2.8) and, if the project decides so later, a new account that commits to the post-quantum key (Q3: not in v1).

**No successor statement in v1** (Q3). A statement in which the old identity signs "my successor is X" would let contacts follow after reconfirming, but it adds a mechanism that spec §3.5 does not have, and v1 moves no account; PQ-17 stays conditional.

### 2.5 Stages of the post-quantum roadmap

Spec §3.12.5 holds the table. Q0 (1:1 confidentiality, PQXDH + SPQR) and Q2 (dual signatures on the records) are v1. Q1 (communities) is phase 3, behind a flag, target M6. Q3 (an `AccountId` that commits to the post-quantum key, a PQ signature on the MLS leaf) and Q4 (classical-only forms retired) are not planned.

### 2.6 One-to-one chats (stage Q0)

- **Status.** PQXDH with a Kyber1024 (round 3) prekey, then the Triple Ratchet with SPQR (F2, F3). Both are mandatory at the pin: no Kyber prekey, no session; SPQR `min_version` is V1.
- **Not final ML-KEM.** Round-3 Kyber is not the FIPS 203 object. Decision: keep `0x08` for v1, because it is the pinned library's default and audited path and Pigeon does not interoperate with Signal. Move to `0x0A` (feature `mlkem1024`) when the libsignal default moves, by a pin bump and a bundle wire change (V8, card PQ-15). Until then the docs say "Kyber1024 as in NIST round 3, key type 0x08", not "ML-KEM" (PQ-0, spec §1).
- **V8, the prekey bundle wire.** `0x0A` has the same 1 569-byte serialized key length as `0x08`, so a move changes the type byte and the canonical check only. The Kyber prekey type is inside the identity-signed prekey message, so it cannot be swapped; the bundle parser accepts exactly one KEM type. Enabling `mlkem1024` for Track B (2.7.3 rule 3) does not widen what it accepts.
- **Floor.** Every session record Pigeon keeps or imports must have been established with PQXDH and carry the SPQR state (spec §3.12.5, card PQ-2). The flags mean something only while libsignal itself rejects downgrades (F4), so a pin bump re-reads both.
- **Open and accepted.** Authentication (identity key, prekey signatures, safety number) stays classical (F5). Pinning and the safety number (spec §3.2) defend against a classical attacker. They do not defend a session against an active attacker with a quantum computer: libsignal sessions authenticate by the classical identity key (F5), and the session binding by the classical device authentication key (spec §3.11.4), so that attacker, who derives those private keys from the public ones, can open a session as a listed device of the account whatever the peer pinned, and the safety number does not show it, because it covers the same classical keys (R3). For Pigeon's own records, stage Q2 is the defence: the dual signatures stop that attacker from forging the records once a contact has pinned the account ML-DSA-65 key (no added device, no replaced key, no changed `Profile`); at first sight the pin is trust on first use.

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
- T8. No `Debug`/`Display`/`Clone`/`Serialize` on the secret types (compile-fail tests, as ADR 0001 §2.5); after a merge the PSK is absent from the OpenMLS storage (a query of the test store).

#### 2.7.4 Decision

Track A is the target. Track B is the specified fallback, used if a Track A gate fails or if phase 3 starts without G1. The choice is made at creation. The two are never active in the same community. Neither is turned on in v1; the docs say so (2.10). The review of both belongs to card PQ-11, before any code.

### 2.8 Signatures (stage Q2)

**User decision of 2026-10-23 (Q7): dual signatures in v1.** The user chose, against the security lead's recommendation to make the second signature optional first, that the records carry **both** a classical (`XEdDSA`) and an ML-DSA-65 signature from v1, and that verifiers **require both** (alternative 10 in section 7). Spec §3.12.6 holds the plan and the values: which records, the domains, the key derivation, the sizes, signing with the domain as context, the pin, the identity-conflict exception and the signer pairing.

Why it is shaped this way:

- **The key comes from the seed under its own label**, so every device and a recovery derive the same key, `AccountId` does not change, and a different key needs a new label and a new `IdentityDoc` format, never an in-place replacement. A verifier that pinned a PQ key refuses any other for that account.
- **Randomized signing with the domain as context.** The deterministic trait method has an empty context and is not used. The signing key lives in a Pigeon wrapper that stores the 32-byte seed and expands it per use, not in `ml_dsa::SigningKey`, which derives `Clone`, has a `Debug` implementation and zeroizes only with the `zeroize` feature.
- **Proof of an identity conflict** (user decision U1 of 2026-11-07, option A, signed by the user on card PS-027). A record of a pinned account that carries another PQ key stays refused by every verifier, before any signature work. One separate function reads such an `IdentityDoc` and proves the conflict from the classical signature alone; it never checks the ML-DSA-65 signature, because its key is the one in question, and never accepts the record. This is the user-signed exception to "both must verify". A quantum forger of `XEdDSA` could raise a false conflict, which blocks a conversation (availability) and never adopts a key (threat model §2.12, "False identity conflict").
- **A signer refuses a PQ key not paired with its identity key**, so no product path signs a record with a PQ key the account never had; the test-only signers of a conflicting record sit behind three locks (R9).
- **Verification must not panic on network input**: both candidate implementations had a verification panic or a wrongly accepted signature fixed in 2026, so lengths are checked before any decode and the verifier is fuzzed.
- **Per-leaf credentials stay small.** A per-leaf ML-DSA-65 signature in the MLS credential would add 3.3 MB to a 1 000-member Welcome (ADR 0006 B6), so the v2 binding certificate carries only a 32-byte hash of the PQ key.
- **Device authentication keys stay `XEdDSA`** (mailbox proofs, V6): forging one gives access to ciphertext and deletion of a mailbox, not content. Revisit with transport.
- **SLH-DSA** (hash-based) stays a possible second family for rare, large, offline signatures (governance operations): 7 856-byte signatures and about 113 ms to sign (3.4), and the latest `slh-dsa` is a release candidate (F9). Not before a card says why.
- **What it does not give.** Libsignal sessions still authenticate by the classical identity key (F5), and the session binding by the classical device authentication key (spec §3.11.4): an active attacker with a quantum computer who derives those private keys from the public ones can open a session as a listed device of the account whatever the peer pinned, and the safety number does not show it, because it covers the same classical keys. The dual signatures stop that attacker from forging the records once a contact has pinned the account ML-DSA-65 key; at first sight the pin is trust on first use. PQ-18 would put the ML-DSA-65 key into a comparable string; it does not make sessions post-quantum authenticated.
- **Size check against the spec.** `IdentityDoc` grows by about 5.3 KB (key 1 952 plus signature 3 309); `DeviceList`, `Profile` (on every update) and a governance operation by 3 309 each. The spec fixes no size for `IdentityDoc`, `DeviceList`, `Profile` or a governance operation (the avatar size of `Profile` counts against the same cap). An `IdentityDoc` of about 5.5 KB, a `DeviceList` of about 3.4 KB and the 3.3 KB signature part of a `Profile` are well inside the 64 KiB record cap (spec §3.10.3); the other limits of the spec do not apply to these records. **No spec limit is exceeded.**

**Decision D-SIG (security lead, card PS-264, 2026-10-23): RustCrypto `ml-dsa`, pinned `=0.1.1`.** Audit status that day: neither candidate has an independent audit. Open advisories that day: none for `ml-dsa` 0.1.1 or `libcrux-ml-dsa` 0.0.11 (OSV query of 2026-10-23). Fixed before the compared versions: for `ml-dsa` RUSTSEC-2025-0144, CVE-2026-24850 and GHSA-h37v-hp6w-2pp8 (all in 0.1.1); for `libcrux-ml-dsa` RUSTSEC-2026-0076, RUSTSEC-2026-0125, RUSTSEC-2026-0126, RUSTSEC-2026-0077 and RUSTSEC-2025-0133, and third-party findings by Symbolic Software (2026-02, ADR 0006 M3). Both crates were read from source and run on the same probes: both passed every probed case (fixed-seed key equal in `ml-dsa`, `libcrux-ml-dsa` and OpenSSL 3.6.3; ML-DSA-65 cases of the NIST ACVP keyGen, sigVer and hedged sigGen files; cross-verification under a Pigeon context; malformed contexts, hints, signatures and keys refused without a panic; a negative control).

| Checked item | RustCrypto `ml-dsa` 0.1.1 | `libcrux-ml-dsa` 0.0.11 |
|---|---|---|
| Key from a 32-byte seed (FIPS 204 ξ) | `KeyInit::new(&ξ)`, deterministic | `generate_key_pair(ξ)`, deterministic; returns the 4 032-byte expanded key |
| Signing with a context | `ExpandedSigningKey::sign_randomized(message, context, rng)` (a context over 255 bytes or an RNG error is an `Err`); from a `SigningKey` it is reached through `expanded_key()`, which is `#[doc(hidden)]` in 0.1.1; the trait impls use an empty context | `sign(key, message, context, rnd)`; the rejection loop is bounded (814 tries) and returns an error |
| Signing randomness and ADR 0013 | Both implement the hedged variant: ρ″ = H(K ‖ rnd ‖ μ) with the 32-byte secret K; a bad `rnd` falls back to the deterministic variant FIPS 204 also allows and does not leak the key. Caller-supplied randomness is no advantage: the caller passes a one-shot RNG holding a block it drew itself | same construction |
| Constant time | `ctutils` and `cmov` selections; Barrett reduction instead of a division (the RUSTSEC-2025-0144 fix); no proof | Field arithmetic, NTT and serialization formally verified (hax, F*); its 2026 defects were in the AVX2 path |
| Zeroization | With the `zeroize` feature, `Drop` of `SigningKey` and `ExpandedSigningKey` wipes the seed and all secret state; the SHAKE sponges are wiped only with `shake/zeroize`, which the `ml-dsa` feature does not turn on | None: no `zeroize` dependency, no `Drop`; the signing key is a `Clone` byte array |
| Traits on secret types | `Clone`, constant-time `PartialEq`, a `Debug` that prints no key bytes; `to_seed` and `KeyExport::to_bytes` return the seed by copy | `Clone`, `as_slice` |
| `no_std` and wasm32 | `no_std`; key derivation, signing and verification build for `wasm32-unknown-unknown`; no `getrandom` in the wasm32 graph | `no_std`; builds for wasm32 |
| Graph against the root lock | New crates `ml-dsa`, `module-lattice`, `shake`, `keccak`, `sponge-cursor`; every other dependency is already in the lock. **No new duplicate, no new `bans.skip`**: `cargo deny check bans licenses sources` passes on a copy of the workspace | Six duplicates of crates libsignal already brings, each needing a `bans.skip`, because `libcrux-ml-dsa` pins them with `=`; every libsignal bump would move them |
| Vectors in upstream | Runs the NIST ACVP keyGen, sigGen and sigVer files and ships Wycheproof tests | ACVP vectors from `libcrux-kats` |
| Maintenance | RustCrypto organisation; 0.1.1 released 2026-06-05; its three advisories were fixed during the release candidates | Cryspen, repository moved to `celabshq/libcrux`; 0.0.11 released 2026-10-07; two High advisories after 0.0.4 |

Why `ml-dsa`: (1) it wipes its secret state and `libcrux-ml-dsa` does not, so with libcrux a 4 032-byte expanded signing key and the signing intermediates stay in freed memory after every signature, and Pigeon could wipe only its own copy; (2) it adds no duplicate crate and no `cargo-deny` skip, where libcrux adds six that move with every libsignal bump; (3) the API advantage of libcrux disappears because FIPS 204 hedged signing already mixes the secret K into the randomness; (4) it is the implementation `openmls_rust_crypto` 0.6.0 uses, so Track A brings no second one. That provider asks for `ml-dsa = "0.1.0"` with the default features, so when it enters the root lock the two uses unify on one `ml-dsa` with `getrandom` on, the feature ban of spec §3.12.7 condition 2 fails `just deny`, and the card that brings it relaxes the ban. The partial formal verification of libcrux is a real advantage, but it covers the arithmetic, not the scheme or the memory handling; and the classical signature is also required (a wrongly accepted ML-DSA signature does not by itself pass a forged record), while an unwiped signing key is a direct exposure. The binding conditions of the decision are spec §3.12.7. The durable public reproduction of the vectors is the committed set under `crates/crypto/tests/vectors/ml_dsa_65/` and the tests that run it on every `just ci`; the throwaway probe is in git `498983b` and in `internal/spikes/PS264-mldsa-probe/`.

### 2.9 History key and the symmetric parts

`HistoryKey` is 256 bits from HKDF-SHA256 over a 330.9-bit seed, used with a 256-bit AEAD (F13): Grover leaves about 128 bits, which is the target of the spec. **No algorithm change is needed.** The real quantum exposure of the history is the way the seed reaches a new device, and that path is a PQXDH + SPQR session (stage Q0). What the roadmap adds is agility: the object header names the key version and cipher (V13, ADR 0019), so a `pigeon.history.v2` or another cipher can be introduced by re-encryption with the same seed and without a new account. The wrap keys, SQLCipher keys and Argon2id parameters are symmetric or hash based and need no change.

### 2.10 What the project says

The README, the UI and the docs say, until stage Q1 ships: "The content of one-to-one messages is protected against recorded traffic being decrypted by a future quantum computer (PQXDH with Kyber1024 and a post-quantum ratchet). The content of community messages is not, yet. Authentication (who is who) is classical, and the transport protecting metadata uses X25519; compare safety numbers." This sits next to the audited-crypto sentence of ADR 0006 §2.5 (card PQ-7). It does not say "ML-KEM" for the 1:1 prekeys (F2).

## 3. Costs (measured or cited)

All measured numbers come from two throwaway programs (git `498983b`): release builds in the `./dev` container (Docker VM on Apple silicon, 3.9 GiB), one run each, a 152-byte credential in every leaf (the size of the ADR 0006 certificate), in-memory storage, `use_ratchet_tree_extension(true)`. Times are single runs and vary (ML-DSA signing uses rejection sampling); use them as orders of magnitude. The method for the steady state is the one of spike S4.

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

The key, signature and ciphertext sizes are the lengths of the crates' own encodings and equal the tables of FIPS 203, 204 and 205. Added bytes of the v1 dual signature (Q7) next to `XEdDSA`: `IdentityDoc` +5 261 (key 1 952 + signature 3 309); `DeviceList`, `Profile` (per update) and governance operations +3 309 each; a per-leaf MLS credential would be +3 309 per leaf (rejected in 2.8).

## 4. Open work

The labels `PQ-n` are used throughout the spec and the code. Each maps to a card on the board; the criteria and the status of a card are on the board and in `planning/tasks.yaml`, not here.

| Id | Board | Title |
|---|---|---|
| PQ-0 | PS-258 | Spec text alignment: Triple Ratchet and Kyber round 3 wording |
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
| PQ-15 | PS-274 | libsignal `0x0A` and the bundle wire |
| PQ-16 | PS-275 | Crypto-agility review, repeated at each gate (re-checks F1 to F14) |
| PQ-17 | PS-276 | Identity successor statement (conditional; Q3 is no for v1) |
| PQ-18 | PS-277 | Verification string covering the PQ identity key; it ends the trust-on-first-use residual R3 for users who compare |

Cards that amend others: PS-042 (dual-signed governance operations), PS-083 (record `openmls_libcrux_crypto` 0.4.0 and the pq feature in the pin), PS-187 (the certificate v2 of PQ-9), PS-193 (no external commits in a Track B community; object limits with PQ sizes).

## 5. Decided values (Q1 to Q7)

Q2 and Q4 are security parameters decided by the security lead (review SL-R-PS227). Q1, Q3, Q5, Q6 and Q7 are decided by the user on 2026-10-23. The spec §1 decision-log row carries them; the values are in spec §3.12.

| # | Question | Decided by | Value (where) |
|---|---|---|---|
| Q1 | Length of each coexistence window | user | Local formats 24 months; network objects their lifetime plus 30 days; protocol ids 180 days (spec §3.12.3) |
| Q2 | Accept the provisional OpenMLS code points as Pigeon-internal values (G3) | security lead | Yes: only through an allow-list of the suites Pigeon enables and a test mapping each code point to its suite name; Pigeon-internal only; exit by ReInit when final values exist (spec §3.12.8 G3) |
| Q3 | Add a successor statement to ease a new account | user | No successor statement in v1; PQ-17 stays conditional (spec §3.12.4) |
| Q4 | KEM for Track B | security lead | ML-KEM-1024 through libsignal's `mlkem1024` (spec §3.12.8 rule 3). The part "V8 bundle allow-list kept at `0x08` until PQ-15" is void since SL-HOLD-PS274 (2026-11-13: no second accepted type); PS-1180 rewrites Q4 |
| Q5 | Default of PQ rekey on removal (rule 5, O(N) bytes) | user | On by default, capped at 1 000 remaining members; above the cap the setting text says removed members are not excluded against a future quantum attacker (spec §3.12.8 rule 5) |
| Q6 | Which records get a PQ signature first, and how the 256-byte `HandleEntry` and the 10 240-byte IPNS record cope | user | `IdentityDoc`, `DeviceList` and `Profile` first (M1), then governance operations (M3); `HandleEntry` stays classical; the IPNS record stays as it is (spec §3.12.6) |
| Q7 | When the PQ signature becomes required | user, **against the security lead's recommendation** | Dual signatures in v1: both required (spec §3.12.6). The security lead's recommendation (optional first, required by a decision-log row at the earliest of NIST IR 8547 final or an audited ML-DSA plus a credible timeline, and by 2033-01-01 at the latest) is alternative 10 in section 7 |

## 6. Consequences

Positive:
- Every v1 format has a written way to a v2 and a test that the way cannot be walked backwards (AG1 to AG9).
- The one irreversible object, the identity key, is named, and the decision is explicit: the identity key and `AccountId` stay classical, an ML-DSA-65 key derived from the seed is attested in `IdentityDoc` and signs the records of Q6 from v1 (Q7, 2.8), and a new account that commits to a post-quantum key exists only by choice (Q3: not in v1).
- 1:1 and the device-linking path are already post-quantum for confidentiality, and the project can say so with evidence.
- Communities have a target (Track A) and a specified fallback (Track B) that do not wait for the IETF.

Negative or accepted:
- Communities are not post-quantum in v1. The docs say so (2.10).
- Track A costs 6x the KeyPackage, 14x the steady commit and 5.6x the Welcome, and moves the practical size limits down (section 3, G4). Track B costs a custom construction and a narrower resync (no external commits, no published GroupInfo), and it is chosen at community creation: an existing classical community moves in only by ReInit.
- Both rest on unaudited crates (F8, F9); F8 means that is already true of the S4 dependency graph with the feature off.
- Authentication of libsignal sessions stays classical (F5): an active attacker with a quantum computer can impersonate an account in a session whatever the peer pinned (R3). The records of Q6 are dual-signed from v1, so once a contact has pinned the account ML-DSA-65 key that attacker cannot forge them; at first sight the pin is trust on first use.
- Round-3 Kyber is not FIPS 203 until libsignal moves (F2).
- Dual signatures in v1 (Q7): unaudited ML-DSA code is on the v1 trust path (2.8, D-SIG), `IdentityDoc` grows by about 5.3 KB and `DeviceList` by 3.3 KB, and a defect that makes the verifier panic or reject is a denial of service, so the verifier is fuzzed.

## 7. Alternatives rejected

1. **Wait for the IETF and OpenMLS only.** No date, no registered values (F10); the user asked for an alternative.
2. **A post-quantum identity key inside `AccountId` now.** Libsignal authentication would stay classical (F5); +5.3 KB per identity record; unaudited libraries; and nothing is lost by this, because the PQ key is derived from the seed and carried in `IdentityDoc` under the classical identity (2.8), with no new account.
3. **Replace instead of hybridize.** A lattice-only or hash-only step with no classical part removes the safety net while the libraries have no audit (AG7).
4. **A per-leaf post-quantum signature in the MLS credential.** +3.3 MB on a 1 000-member Welcome (2.8).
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
| R1 | **Trust on first use.** The first object seen for a subject is trusted at whatever version it has, bounded by the floor (AG6): the gap is written down, not hidden. | Accepted; the format ratchet of PQ-3 (M5) closes replay after the first object. |
| R2 | Restoring an older complete wrap file is not detectable (ADR 0002 R7). | Accepted in ADR 0002. |
| R3 | **Session authentication is classical.** An active attacker with a quantum computer can open a session as a listed device whatever the peer pinned, and the safety number does not show it (2.6, 2.8). At first sight the PQ pin is trust on first use. | PQ-18 (PS-277, M4) puts the pinned PQ key into a comparable string and ends the first-sight gap for users who compare; threat model §2.12. Sessions stay classical; PQ-16 watches libsignal for post-quantum authentication at each gate. |
| R4 | A quantum forger of `XEdDSA` could raise a false identity conflict, which blocks a conversation (availability) and never adopts a key. | Accepted (threat model §2.12, "False identity conflict"). |
| R5 | Transport authentication is classical and metadata exchanged by X25519 is open to harvest. | The key exchange: PS-1086 (M2.3). Authentication: watch item of PQ-16 (M5). |
| R6 | Communities are not post-quantum in v1. | Stage Q1: PQ-8 to PQ-12 (M6). The docs say so (2.10). |
| R7 | Unaudited ML-DSA code is on the v1 trust path, and a verifier defect is a denial of service. | Accepted by the user (Q7); lengths checked before decode, verifier fuzzed (spec §3.12.6); advisories re-read at every pin bump (spec §3.12.7 condition 10). |
| R8 | `ml-dsa` 0.1.1 does not wipe some stack intermediates (`rnd` inside `sign_randomized`, ρ″ and the mask y inside `raw_sign_mu`, and the copies a move of the expanded key leaves before it is boxed), and `shake` 0.1.0's reader has no `ZeroizeOnDrop` marker. Reading them needs the process memory, where ξ itself lives while the profile is unlocked. Risk: low. | Accepted (security lead, D-SIG). Report upstream and re-read at each bump. |
| R9 | The test-only conflicting signers exist under `test-support`. | Two locks hold today (dev-dependency feature, product-artifact scan); the closed caller list on the clippy ban list is criterion 24 of PS-916 (M5). |
| R10 | **Known escape classes of the source rule on `ml_dsa`, `crypto_common` and `signature` imports:** `use` items produced by macros, and module aliases or re-exports of a guarded crate's modules (`use ml_dsa::common; use common::*;`). | The `clippy.toml` entries (spec §3.12.7 condition 6) carry the rule for these, since they forbid the methods themselves whatever the import. |
| R11 | `#[doc(hidden)]` `expanded_key()` is the signing path. | Accepted under the `=` pin; a bump re-checks it and the vectors catch a change of behaviour (spec §3.12.7 condition 4). |
| R12 | Track B without rule 5, or above the `pq_removal` cap: a removed member is not excluded against a future quantum attacker. | Accepted and said in plain words in the community setting text (Q5). |
| R13 | Provisional OpenMLS code points are Pigeon-internal and may be renumbered by a pin bump. | The allow-list and the renumbering test (G3, PQ-8); exit by ReInit when final values exist. |
| R14 | Round-3 Kyber is not the FIPS 203 object (F2). | PQ-15 (PS-274, M1.3), then PS-1180. |
| R15 | A hybrid Welcome with the ratchet tree is over the 256 KiB blob limit from about 91 members; with Track B rule 5 from about 126. | PQ-14 (tree by reference, M6). |
| R16 | The two OpenMLS providers share no post-quantum suite, so G6 has no second implementation to compare with. | G1 says whether that is acceptable (PQ-11, M6). |

## 9. References

- Spec `docs/architecture/v1-design.md` §3.12, §1, §3.1, §3.2, §3.5, §3.9, §3.10, §4.4, §9. ADRs 0001 [A4]-[A7], §2.3, §2.8, §2.9; 0002 §2.3, §2.5, §2.6; 0006 §2.2, §2.4, C4, C5; 0008 §2.8; 0010; 0011 §2.1-§2.4. Spike S4 report (studio-internal).
- libsignal releases: https://github.com/signalapp/libsignal/releases · pinned source: https://github.com/signalapp/libsignal/tree/b2a5c30f3245c1bcad04b27b1e752a38321c793d (`rust/protocol/src/{ratchet,triple_ratchet,session,protocol,pqxdh}.rs`, `kem.rs`, `kem/kyber1024.rs`, `kem/mlkem1024.rs`, `state/session.rs`) · SPQR: https://github.com/signalapp/SparsePostQuantumRatchet (tag `v1.6.0`)
- Signal: PQXDH specification https://signal.org/docs/specifications/pqxdh/ (§4.1, §4.8) · PQXDH post https://signal.org/blog/pqxdh/ · SPQR and the Triple Ratchet https://signal.org/blog/spqr/ (2025-10-02)
- OpenMLS crates read from crates.io: `openmls` 0.9.2 · `openmls_traits` 0.6.0 (`src/types.rs`) · `openmls_rust_crypto` 0.6.0 (`src/provider.rs`, `CHANGELOG.md`) · `openmls_libcrux_crypto` 0.4.0 (`src/crypto.rs`, `CHANGELOG.md`); Cryspen, "Post-Quantum OpenMLS" (2024-04-11) https://cryspen.com/post/pq-openmls/
- IETF: `draft-ietf-mls-pq-ciphersuites` https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/ · revision 06 text https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-06.txt · `draft-mahy-mls-xwing` (expired) · RFC 9420 https://www.rfc-editor.org/rfc/rfc9420.html (§8, §8.4, §11.2, §12.1.5) · RFC 9750 https://www.rfc-editor.org/rfc/rfc9750.html
- NIST: FIPS 203 https://csrc.nist.gov/pubs/fips/203/final · FIPS 204 https://csrc.nist.gov/pubs/fips/204/final · FIPS 205 https://csrc.nist.gov/pubs/fips/205/final · IR 8547 (initial public draft) https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf
- RustCrypto: https://crates.io/crates/ml-dsa · https://crates.io/crates/slh-dsa · https://crates.io/crates/ml-kem · https://crates.io/crates/x-wing · libcrux https://github.com/cryspen/libcrux · libp2p connections https://github.com/libp2p/specs/blob/master/connections/README.md
- Decision D-SIG (read and run on 2026-10-23): crate sources `ml-dsa` 0.1.1 (`src/signing.rs`, `src/verifying.rs`, `src/hint.rs`, `src/crypto.rs`, `tests/README.md`, `CHANGELOG.md`), `shake` 0.1.0 (`src/lib.rs`), `libcrux-ml-dsa` 0.0.11 (`src/types.rs`, `src/ml_dsa_65.rs`, `src/constants.rs`, `Cargo.toml`, `README.md`, `CHANGELOG.md`) · advisories: OSV https://api.osv.dev/v1/query for `ml-dsa`, `libcrux-ml-dsa`, `keccak`, `ctutils`, `cmov`; RUSTSEC-2026-0076, RUSTSEC-2026-0125, RUSTSEC-2026-0126, RUSTSEC-2026-0077, RUSTSEC-2025-0133, RUSTSEC-2025-0144, RUSTSEC-2026-0012, RUSTSEC-2026-0385 at https://rustsec.org/advisories/ · CVE-2026-24850 · GHSA-h37v-hp6w-2pp8 · GHSA-3rjw-m598-pq24 · Symbolic Software series on Cryspen https://symbolic.software/blog/2026-02-05-cryspen (third-party findings, not an audit) · NIST ACVP vectors https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files · OpenSSL 3.6.3 as the independent oracle.

Amended 2026-11-13 by PS-1199: rewritten in the standard form; the values moved to spec §3.12.
Amended 2026-11-08 by PS-1092: section 7 item 9 (hybrid key exchange on the transport) and PQ-18 into v1.
Amended 2026-11-09 by PS-1060: the signer refuses a PQ key not paired with its identity key (spec §3.12.6).
Amended 2026-11-11 by PS-971: proof of an identity conflict (2.8; spec §3.10.2 and §3.12.6).
Amended 2026-11-01 by PS-480: registry row V19, the rendezvous blob version (ADR 0010 §2.3.1 confirmed by the technical director).
