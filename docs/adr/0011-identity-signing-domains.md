<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0011 — Signing domains of the account identity key, and why they cannot collide

- Status: **Accepted**. By part:
  - 2.1 to 2.6: Accepted. The domain strings of `IdentityDoc`, `DeviceList`, `Profile` and the governance-log
    operation are decisions of this ADR, taken because neither the design nor any other ADR fixed them;
    `pigeon.mls-binding.v1` comes from the design of the MLS binding certificate, which is not published yet (communities,
    milestone M6). The CB1 block of 2.6 (the bound reply session): **Accepted**
    (a security review inside the project and a spike; no external review yet).
  - 2.7, the governance log's spine, epochs and fork choice with finality: **Accepted as a design**. The
    **external review** that the governance design (not published yet) asks for the governance log is **still pending**, and the
    witnessed finality of ADR 0024 (Proposed) extends 2.7. Its finding G1 is resolved by design (option B;
    ADR 0024).
  - Custom constructions: CB1 (2.6, reviewed inside the project; external review pending), the governance log (2.7, external review pending) and
    the tombstone compaction of the `DeviceList` (2.6.1, a signed checkpoint floor; designed inside the project,
    reviewed with its code).
- Spec: the governance log is not built yet (its design is not published yet; the work is planned for milestone M3).
  `HandleEntry` is built: its signed bytes are in the table of 2.2 and its rules in [ADR 0030](0030-usernames.md). The
  values and rules of the mailbox quotas are in ADR 0021 section 2.0. The values and rules of the signing domains are in
  2.2, those of the identity records (device list merge, device address) and of the first message (padding version 2,
  decrypt-then-bind, the bound reply session CB1) in 2.6.4 to 2.6.6. This ADR holds the context, the decisions with
  their reasons, the rejected alternatives, the consequences and the residuals.
- Inputs: ADR 0001 section 2.3.1 (the registry of `pigeon.` strings) and [A5] (rules for identity-key domains), ADR 0001 section 2.8.1 (libsignal pin), the design of the MLS binding certificate (not published yet) and its blocker B7
- Versions: libsignal **v0.105.4**, commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (crates `libsignal-protocol`
  and `libsignal-core` 0.1.0 at that commit, `Cargo.lock`); `prost` **0.14.4**

## 1. Context

The account identity key (a libsignal `IdentityKeyPair`, ADR 0001 section 2.4.1) signs two families of messages with
XEdDSA (`PrivateKey::calculate_signature`):

1. **libsignal's own messages**: the serialized signed prekey and Kyber prekey of every device (ADR 0025 section 10).
2. **Pigeon records**: `HandleEntry` ([ADR 0030](0030-usernames.md)), the identity records `IdentityDoc`, `DeviceList` and `Profile`
   (section 2.6), the MLS binding certificate of a device (not built yet), and, signed by administrators' and owners'
   identities, the governance operations of a private network and the node administration actions (not built yet).

If a message valid in one context could be read as a message valid in another, a signature made for one purpose
would be accepted for the other. ADR 0001 section 2.3.1 [A5] already keeps Pigeon domains prefix-free and away from the libsignal
key type bytes `0x05`, `0x07`, `0x08` and `0x0A`. This ADR names the domain of every record the identity key signs, and proves the
non-collision against **every** libsignal signing context and against Pigeon's own records, including the protobuf
encoding that Pigeon uses on the wire (B7: the first byte `p`, `0x70`, is also a valid protobuf key).

The same key and the same records raise four more questions that this ADR also decides: how a device id and a
device key relate when ids are reused (2.6), where the sender's records travel in a first message and what the
receiver may trust before it has verified them (2.6), how a session becomes two-way without trusting the identity
key that every device shares (2.6, CB1), and how a private network's governance log stays valid when an
administrator key is sealed, equivocates or is stolen (2.7).

## 2. Decision

### 2.1 One domain per record; the registry stays where it is

Every record the identity key signs has its own domain `pigeon.<purpose>.v<N>`, the signed message is
`domain || fields`, and the identity key signs nothing else for Pigeon: no bare protobuf, no bare hash, no unprefixed
bytes. The single registry of strings is the table of ADR 0001 section 2.3.1 with `IDENTITY_KEY_SIGNING_DOMAINS` in
`crates/proto/src/signing_domains/registry.rs`; this ADR maps records to domains (2.2). Why:

- One domain per record format keeps each format free: the separation does not sit in a field that every format must
  place identically forever (rejected alternative, section 4).
- A record with several kinds keeps **one** domain and a kind byte right after it. The byte has a closed list per
  domain and alone decides how the rest is decoded: a second type tag could disagree with the first, and a reused
  value would let an old message be read as a new kind.
- The verifier rebuilds `domain || fields` from the decoded values and compares. Protobuf has several encodings of
  one value, so a signature over bytes the verifier did not rebuild would give one record several valid encodings.
- The fields bind their context (`account_id` and `version`; `network_id` and the previous spine entry id), so a
  signature cannot be moved to another account, version or log. An administrator seal carries no position by design:
  its meaning does not depend on one.

### 2.2 Records and their domains

The "Defined in" cells of the table cite the homes of the records (a record
that is not built says so there). The test `the_spec_table_lists_exactly_the_identity_key_domains`
(`crates/proto/src/signing_domains/spec_identity_domains.rs`) reads the table between its two markers in this file
and keeps it equal to `IDENTITY_KEY_SIGNING_DOMAINS`, in both directions, so the two cannot drift. The reasons of
each rule are in 2.1 and 2.3 to 2.5.

The account identity key (a libsignal `IdentityKeyPair`, [ADR 0001 section 2.1.1](0001-seed-and-identity-derivation.md#211-what-is-frozen-and-the-identity-the-seed-and-the-accountid)) signs two families of messages with `XEdDSA` (`PrivateKey::calculate_signature`): **libsignal's own messages** (the serialized signed prekey and Kyber prekey of every device, [ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps)) and **Pigeon records** (the records of the table below, and the governance operations of administrators and owners, which are not built yet). A signature made for one purpose must never be valid for another. This section holds the domain of every record, the rules that keep them apart and the non-collision check; the reasons are in 2.1 and 2.3.

#### The rules

- Every record the identity key signs has **its own** domain `pigeon.<purpose>.v<N>`, and the signed message is `domain || fields` (ASCII domain, no NUL, no length prefix; [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4), [A5]). All [A4] and [A5] rules apply: prefix-free, distinct from every other `pigeon.` string, defined in `pigeon-proto` next to the function that builds the message, never `.v10`, a retired domain stays registered.
- **The identity key signs nothing else** for Pigeon: no bare protobuf, no bare hash, no unprefixed bytes. Its only other messages are the libsignal ones of [check (b)](#why-no-domain-collides-the-check-in-full), which libsignal builds itself.
- The single registry of strings is the table of ADR 0001 section 2.3.1 with `IDENTITY_KEY_SIGNING_DOMAINS` in `crates/proto/src/signing_domains/registry.rs`. The table below maps records to domains.
- A record with several kinds keeps **one** domain and carries a kind byte right after it, as `HandleEntry` does (the table below; [ADR 0030 section 1](0030-usernames.md#1-what-a-username-is-as-built)). A different record format gets a different domain. Verifier rules for the kind byte:
  1. it is **exactly one byte**, right after the domain;
  2. each domain has its **own closed list** of kind values (for `HandleEntry`: `0x03` entry and `0x04` withdrawal under the full-handle key, `0x05` entry and `0x06` withdrawal under the name key; `0x01` and `0x02` are retired); a value not in that list is rejected before anything after it is decoded;
  3. the kind byte **alone** decides how the following bytes are decoded: the record carries no second type tag, or, if its encoding has one, that tag must equal the kind byte and the verifier checks it;
  4. a kind value is **never reused**: a retired kind stays in the list as retired, as a retired domain stays registered.
- **Canonical form** (the rule of `HandleEntry`, [ADR 0030 section 2.1](0030-usernames.md#21-the-refusal-order), applied to every identity-signed record): there is one encoding of the signed bytes. The verifier decodes the record, **rebuilds** `domain || fields` from the decoded values, and rejects the record if the received signed bytes differ from the rebuilt ones; it never verifies a signature over bytes it did not rebuild.
- **Versions and floors.** Every domain, and every other versioned carrier, follows the agility rules of [ADR 0012 section 10.1](0012-crypto-agility-and-pq-roadmap.md#101-rules-ag1-to-ag9) (the version inside the authenticated bytes, a floor per verifier, a format ratchet per account) and has a row in the registry of [ADR 0012 section 10.2](0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions).
- **The fields bind their context.** The canonical bytes carry the values that fix where and when a signature is valid, so a signature cannot be moved to another account, version or log: `account_id` and `version` for the identity records (`IdentityDoc`, `DeviceList`, `Profile`), `network_id` and the id of the previous spine entry for governance operations (the signed messages of the governance design, not published yet). An administrator seal carries no position by design (its meaning does not depend on one). A `HandleEntry` also carries, in its kind byte, the index it is for, so a copy of it is not valid under the other key of the same name.

#### The table of records and domains

<!-- identity-signing-domains:start -->
| Record | Domain | Signed message | Defined in |
|---|---|---|---|
| `HandleEntry` | `pigeon.handle-entry.v1` | `domain \|\| u8 kind \|\| u8 len(name) \|\| name \|\| account_id (32) \|\| identity_public_key (33) \|\| identity_pq_public_key (2592) \|\| u8 len(network_id) \|\| network_id \|\| u64 version (BE) \|\| u64 published_at (BE)`, kind `0x03` entry or `0x04` withdrawal under the full-handle key, `0x05` entry or `0x06` withdrawal under the name key (`0x01` and `0x02`, which named no index, are retired and refused) | `crates/proto/src/handle_entry.rs`, ADR 0030 section 1 |
| `IdentityDoc` | `pigeon.identity-doc.v2` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| identity_public_key (33) \|\| identity_pq_public_key (2592) \|\| u8 count \|\| count x (u8 len \|\| network_id) \|\| extras`, network ids strictly ascending | ADR 0011 §2.6.1 |
| `DeviceList` | `pigeon.device-list.v2` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| u64 floor (BE) \|\| u32 compacted_count (BE) \|\| u16 count (BE) \|\| count x (auth_public_key (33) \|\| u8 device_id \|\| u8 state \|\| u64 added_at (BE)) \|\| extras`, state `0x01` listed or `0x02` revoked, keys strictly ascending | ADR 0011 §2.6.1, ADR 0025 |
| `Profile` | `pigeon.profile.v2` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| u16 len (BE) \|\| display_name \|\| u16 len (BE) \|\| bio \|\| thumbnail(avatar) \|\| thumbnail(banner) \|\| reference(avatar original) \|\| reference(banner original) \|\| extras`; thumbnail `0x00` or `u8 format \|\| u16 width \|\| u16 height \|\| u32 len (BE) \|\| image`; reference `0x00` or `u8 format \|\| sha256 (32) \|\| u32 byte_length (BE) \|\| u16 width \|\| u16 height`; format `0x03` WebP only (`0x01` and `0x02` reserved and refused) | ADR 0011 §2.6.1 |
| `IdentityDoc`, retired first layout | `pigeon.identity-doc.v1` | retired: never signed, no decoder ([ADR 0012 section 10.1](0012-crypto-agility-and-pq-roadmap.md#101-rules-ag1-to-ag9), pre-release amendment) | ADR 0011 §2.6.1 |
| `DeviceList`, retired first layout | `pigeon.device-list.v1` | retired: never signed, no decoder | ADR 0011 §2.6.1 |
| `Profile`, retired first layout | `pigeon.profile.v1` | retired: never signed, no decoder | ADR 0011 §2.6.1 |
| Governance-log operation | `pigeon.governance-op.v1` | `domain \|\| u8 kind \|\| u8 len(network_id) \|\| network_id \|\|` the fields of a spine entry or of an admission | not built yet |
| MLS binding certificate | `pigeon.mls-binding.v1` | `domain \|\| 0x00 \|\| the 88 certificate bytes before the signature` | not built yet |
| `LinkingBundle` | `pigeon.linking-bundle.v1` | the bytes of [ADR 0025 section 9.2](0025-device-linking-bundle.md#92-the-bundle-and-what-is-signed), signed by the temporary identity only, `XEdDSA` without ML-DSA | ADR 0025 §9.2 |
| `AccountSeal` | `pigeon.account-seal.v1` | the bytes of [ADR 0022 section 2.1](0022-account-seal.md#21-the-record) | not built yet |
<!-- identity-signing-domains:end -->

`extras`, the same tail for the three records (["Fields and caps"](#fields-and-caps)): `u8 capability_count || count x u32 capability (BE)`, capabilities strictly ascending, then `u8 extension_count || count x (u32 type (BE) || u8 critical || u16 len (BE) || value)`, types strictly ascending, critical `0x00` or `0x01`. The record's `format` field is not in the layout: it is the version of the domain it selects.

`IdentityDoc`, `DeviceList` and `Profile` carry a `format`, `capabilities` and `extensions` (["Fields and caps"](#fields-and-caps); [ADR 0012 section 10.1](0012-crypto-agility-and-pq-roadmap.md#101-rules-ag1-to-ag9)) and are signed under `pigeon.identity-doc.v2`, `pigeon.device-list.v2` and `pigeon.profile.v2`. The `.v1` strings stay registered as retired, in that table and in [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) (AG2): nothing signs them and no decoder reads them.

`DeviceList` is signed by any device of the account (all share the identity key, [ADR 0001 section 2.1.1](0001-seed-and-identity-derivation.md#211-what-is-frozen-and-the-identity-the-seed-and-the-accountid)); governance operations are signed by the identity keys of the network's administrators (governance design, not published yet). The `AccountSeal` domain is registered as designed (`IDENTITY_KEY_SIGNING_DOMAINS` and `DESIGNED_NOT_YET_IN_CODE`; [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) row "not yet in code"); the seal build defines it in `pigeon-proto` ([ADR 0022 section 2.1](0022-account-seal.md#21-the-record); not built yet, planned for milestone M2.9).

The domains of the **device authentication key** are not in this table. The eleven domains of `DEVICE_AUTH_SIGNING_DOMAINS` (the mailbox get and register proofs, the device bundle, the prekey batch, the session binding `pigeon.session-binding.v1` of the [CB1 rules](#the-bound-reply-session-cb1), the intro-queue read, confirm and notify, the linking close and confirm, and the account proof of a connection `pigeon.network-access.v1` of [ADR 0039 section 2.1](0039-account-proof-on-a-private-connection.md#21-the-proof)) are registered in the [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) table, and the registry tests keep them prefix-free against the domains here.

**The temporary identity of device linking** ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps) step 1, [ADR 0025 section 9.2](0025-device-linking-bundle.md#92-the-bundle-and-what-is-signed)) is a libsignal identity key, though not the account's. It signs its two libsignal prekeys, which check (b) of [section 2.2](#why-no-domain-collides-the-check-in-full) covers unchanged, and one Pigeon record, so its domain belongs to the identity-key list and its first-byte rule. The account identity key never signs `pigeon.linking-bundle.v1`, and the temporary identity signs nothing else (a separate `TemporaryIdentity` type, [ADR 0025 section 9.1](0025-device-linking-bundle.md#91-the-values-of-one-linking)).

**To be registered by their design** (also signed by identities, but their format is not designed yet; each design adds its domain here and in the [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) table under the [rules for later changes](#the-rules-for-later-changes-in-full)): the membership certificate ("signed according to the governance policy"), the join request (joining step 1, if it is signed) and the node administration actions ("signed by the owner's identity"). The network and governance designs these words come from are not published yet.

#### Why no domain collides: the check in full

Two signing contexts under the same key collide exactly when their fixed prefixes are **prefix-related** (one starts with the other, or they are equal): then some message is valid in both. Prefixes that differ at a byte before either one ends can never produce the same message, whatever follows.

**(a) Pigeon against Pigeon.** The registered domains are prefix-free ([ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4), [A5]). So for two different domains `A` and `B`, `A || x` never equals `B || y`, for any framing that follows the domain, including the `0x00` separator of the MLS binding (its design is not published yet).

**(b) Pigeon against libsignal.** "Every libsignal signing context" means the libsignal crates in `Cargo.lock`, all at one commit: `libsignal-protocol`, `libsignal-core`, `signal-crypto` and `libsignal-debug`. Only the first two sign anything. Every `calculate_signature` call in `rust/core` and `rust/protocol` was read in source (libsignal at the commit pinned by [ADR 0001 section 2.8.1](0001-seed-and-identity-derivation.md#281-the-libsignal-pin-and-what-a-bump-re-reads)), by the fixed prefix of the message it signs:

| libsignal message | Key | Fixed prefix |
|---|---|---|
| Signed prekey: serialized public key | identity | `0x05` (`KeyType::Djb`, `rust/core/src/curve.rs`) |
| Kyber prekey: serialized KEM public key, cargo feature `mlkem1024` (on; the one Pigeon generates, [ADR 0012 section 10.5](0012-crypto-agility-and-pq-roadmap.md#105-stages-and-one-to-one-chats-stage-q0)) | identity | `0x0A` (`KeyType::MLKEM1024`, `rust/protocol/src/kem.rs`) |
| Kyber prekey, round 3 (always built; Pigeon refuses it) | identity | `0x08` (`KeyType::Kyber1024`) |
| Kyber prekey with cargo feature `kyber768` (off) | identity | `0x07` (`KeyType::Kyber768`) |
| Alternate identity signature (`IdentityKeyPair::sign_alternate_identity`, `identity_key.rs`) | identity | `0xFF` x 32 `\|\| "Signal_PNI_Signature"` |
| `SenderKeyMessage` (`protocol.rs`) | sender key, not identity | version byte `0x33` |
| Sealed sender server and sender certificates (`sealed_sender.rs`) | server keys, not identity | protobuf bytes (covered by (c)) |

For the two prekeys, libsignal defines the message (the serialized key) but Pigeon makes the call: the real signer is `generate_prekeys_with_registration_id` in `crates/crypto/src/prekeys.rs`, which signs `signed_pair.public_key.serialize()` and `kyber_pair.public_key.serialize()` with the identity key. The libsignal calls in `session_management.rs` are `cfg(test)`; `KyberPreKeyRecord::generate` (`state/kyber_prekey.rs`) signs the same message and Pigeon does not call it. Every Pigeon domain starts with `p` (`0x70`), none of these prefixes. The test checks all of them, not only the first byte: `no_signing_domain_is_prefix_related_to_a_libsignal_signing_context` (`crates/proto/src/signing_domains/cross_protocol.rs`), over both registered lists. The messages signed by other keys are in the list too, so the claim covers every libsignal signing context and stays true if a key is ever shared.

**(c) Pigeon against protobuf.** `0x70` is a valid protobuf key (field 14, wire type 0), so the first byte alone does not separate a Pigeon record from a protobuf message. The third byte does: `pi` is field 14 with the varint `0x69`, and the next key byte `g` (`0x67`) has wire type 7, which protobuf does not define and every decoder rejects (`prost` 0.14.4: `WireType::try_from`, `InvalidWireType`). So **no byte string that starts with `pig` is a protobuf encoding of any message type**, whatever follows; every `pigeon.` domain starts with `pig`. In the other direction, a protobuf message is never a Pigeon signed message, because the identity key signs only `domain || fields` ([section 2.2](#the-rules)). Protobuf has several encodings of one value (field order, default fields, varint padding), so the signed bytes are `domain || canonical bytes`, never the bare protobuf message, and the canonical-form rule of [section 2.2](#the-rules) applies in full: the verifier rebuilds the signed bytes from the decoded record and rejects any record whose received bytes differ (as for `HandleEntry`, [ADR 0030 section 2.1](0030-usernames.md#21-the-refusal-order)).

#### The rules for later changes in full

- A new record signed by the identity key: a new domain, a row in the table of [section 2.2](#the-table-of-records-and-domains), a row in the [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) table, one line in `IDENTITY_KEY_SIGNING_DOMAINS`.
- **A new protocol that the identity key signs** (an MLS credential scheme, libsignal's alternate identity, a libsignal feature such as `kyber768` or `mlkem1024`, any new `calculate_signature` caller after a libsignal bump): add its fixed prefix to `LIBSIGNAL_SIGNING_CONTEXTS` (or a new list for a non-libsignal protocol) and to the table of check (b) of [section 2.2](#why-no-domain-collides-the-check-in-full) before the code ships. A libsignal bump re-reads every `calculate_signature` caller in the libsignal crates of `Cargo.lock` (checklist of [ADR 0001 section 2.8.1](0001-seed-and-identity-derivation.md#281-the-libsignal-pin-and-what-a-bump-re-reads), [A6]).

### 2.3 Why no domain collides

Two signing contexts under the same key collide exactly when their fixed prefixes are prefix-related: then some
message is valid in both. Prefixes that differ at a byte before either one ends can never produce the same message,
whatever follows. The decision rests on three checks, each with a test over both registered lists:

- **Pigeon against Pigeon:** the registry is prefix-free, so `A || x` never equals `B || y`, for any framing, including
  the `0x00` separator of the MLS binding.
- **Pigeon against libsignal:** every `calculate_signature` caller in the libsignal crates of `Cargo.lock` was read in
  source and its fixed prefix listed (check (b) of [section 2.2](#why-no-domain-collides-the-check-in-full)); Pigeon makes the call for the two prekeys, so their real
  signer is checked too. Every Pigeon domain starts with `p` (`0x70`), none of those prefixes. The test checks the full
  prefixes, not only the first byte, and includes the messages signed by other keys, so the claim stays true if a key
  is ever shared.
- **Pigeon against protobuf (B7):** `0x70` alone is a valid protobuf key, but `pi` is field 14 with a varint and the
  next key byte `g` has wire type 7, which every decoder rejects. So no byte string that starts with `pig` is a
  protobuf message, and every `pigeon.` domain starts with `pig`. In the other direction a protobuf message is never a
  Pigeon signed message, because the identity key signs only `domain || fields`.

### 2.4 Rules for later changes, and 2.5 tests

A new record or a new protocol that the identity key signs gets a new domain by addendum, and its prefix goes into the
libsignal context list and the table of check (b) of [section 2.2](#why-no-domain-collides-the-check-in-full) before the code ships; a libsignal bump re-reads every
`calculate_signature` caller (ADR 0001 section 2.8.1). The tests are in the
submodules of `crates/proto/src/signing_domains.rs` (each with planted-bug controls): prefix-freeness within and across the two key lists, the label form, the
first-byte rule, the registry scan, the table check of 2.2, the libsignal contexts and the protobuf tests.

### 2.6 The identity records and the first message

The values and rules are in 2.6.4 to 2.6.6; dual signatures from ADR 0012 section 10.6. The three numbered lists that other documents cite by point
(merge list, record check list, decrypt-then-bind list) are in 2.6.4 and 2.6.5 (the numbered list of "`DeviceList`:
keys, ids and the merge", the receiver order of "Signed bytes, wire form and the receiver order", the numbered list
of "Decrypt-then-bind"); the *bundle list* is the numbered list of "The device bundle record is not signed by the
identity key" below (points 1 to 3). A label names an existing list and changes no rule.

#### 2.6.1 Identity records

- **Both signatures cover the same bytes**, the domain being the FIPS 204 context of the post-quantum one. The state
  byte of a device and the format byte of an image are closed lists in the sense of 2.1 and are per-entry fields, so no
  record carries a kind byte.
- **One encoding of the classical signature.** At libsignal `b2a5c30`, `verify_signature`
  (`rust/core/src/curve/curve25519.rs`) refuses only `s >= 2^253` and then reduces `s` modulo `L`, so `R || s` and
  `R || s + L` both verify. Every Pigeon `XEdDSA` verifier refuses `s >= L` first
  (`crates/keys/src/curve.rs`, `signature_scalar_is_canonical`).
- **The identity conflict is a proof, never a record.** A refused `IdentityDoc` that names the pinned account, carries
  the pinned classical key and carries another PQ key is read only by `IdentityConflict::prove`, with the keys the
  reader pinned. The verifier itself refuses such a record at the `AccountId` step, before any signature, because its
  keys do not hash to the pinned account (ADR 0012 §2.4, ADR 0012 section 10.6). Step 6, the version rule, is skipped on
  purpose: under `pigeon.identity-pq.v2` no record of the account, at any version, may carry another PQ key. A pin
  mismatch is required, so a record with the pinned PQ key goes to the verifier; the ML-DSA-87 signature is required at
  its exact length and never checked; the result is never a verified record or a key to pin (ADR 0012 section 10.6;
  ["Which keys verify"](#which-keys-verify-the-identity-conflict-the-version-rule)).
  What it proves is that the pinned classical key signed a conflicting PQ key, that is, that this key is broken.
- **`IdentityDoc` carries no pointer**: the `DeviceList` and the per-device bundles are found
  from the `AccountId` and the device id under the swarm keys. **`Profile`** has inline
  thumbnails of the exact slot size and descriptors (SHA-256, length, format, declared size) of the originals stored
  elsewhere; the hash is a content address, not a signed message, so it has no domain. Image values: the picture table of [2.6.4](#the-records-the-version-rule-the-merge-and-the-revoked-key); ADR 0017
  section 2.4 holds the checks of a received picture.
- **A new field travels as an extension.** Strict re-encode refuses any
  field a reader does not know, so the
  three records carry, in one shape, a `format`, a set of capability ids and a list of extensions, each with a type,
  a critical flag and opaque bytes (["Fields and caps"](#fields-and-caps)). Why each rule:
  1. **One carrier of the format.** The format is the version of the domain and is not repeated in the layout: a second
     copy could disagree with the first. It is authenticated through the domain it selects (AG1), so a changed format
     fails both signatures; refusing on it before the signatures is allowed, accepting on it is not.
  2. **Unknown critical refuses, unknown non-critical is kept under the signature.** A writer marks an extension critical
     when a reader that ignores it would misread the record, so such a reader must refuse. A non-critical extension is
     kept as opaque bytes inside the rebuilt layout, so re-encode stays exact and both signatures still cover it: a
     relay or an older reader can never strip or change it unseen. The refusal is in the canonical step, before key
     checks and signatures, on every path: a stale or `CONFLICT` list with an unknown critical extension teaches nothing
     (fail closed), because a list the reader cannot read is not a list it may learn revocations from.
  3. **Capabilities are advertisements.** An unknown id is kept and ignored, never required; a peer's capabilities count
     only when read from a verified record (AG5).
  4. **Canonical form and size first.** Strictly ascending ids and types (no duplicate, no 0), the counts taken from the
     bytes before protobuf collects them, and a cap on the total value bytes, so a record has one encoding and the work
     stays linear in the 65 520 bytes before any signature.
  5. **Writer carry-forward.** Without it, an older device that bumps the version would erase what a newer device of the
     same account published. The base of a `DeviceList` is chosen deterministically (highest version, then the larger
     rebuilt message), so two devices that merge the same inputs sign the same extras. The rule binds every later
     definition: a non-critical extension must stay correct when re-signed unchanged by a device that does not know it.
  6. **No extensions on a `DeviceEntry`.** The join per key must stay a semilattice (2.6.1, devices keyed by key), and
     opaque bytes have no meaningful join; a per-device fact goes in the device bundle or a new domain version.
  7. **Retired layouts.** `.v2` is signed; `.v1` stays registered as retired and has no decoder.
- **Devices keyed by key, ids reused.** A tombstone per device id would
  limit an account to 127 device ids for its whole life, so the tombstone is on the **device authentication key**: a
  revoked key is never valid again under any id, and a device id is reused once its holder is revoked. The merge is a
  join per key (the smaller device id, revoked in either): minimum and logical or are semilattices, so the merge is
  commutative, associative and idempotent and a revoked key stays revoked in every merge. The pinned state of a
  contact's reloaded list joins the same way, so a pin is lifted only by a newer list that lists the key live at or
  below the pinned id.
- **Contacts join and never replace.** An owner device may publish a higher version that did not see a revocation yet
  (a list that was never merged); replacing the held list with it would bring the revoked key back.
- **At the cap a revocation still works.** It sets the flag of an existing entry and adds none, so the list stays at
  the cap. A contact whose join would pass the cap keeps its list and applies the tombstones of the received one (a
  revocation it has room for is never lost); it adds no listed key, because an addition it cannot hold is not
  trusted. Across a restart the contact stores the allowed and the pinned pairs beside its newest list, so a restart
  admits no more than the joined list did, frees no room and never undoes a revocation; a joined-active device the
  newest list omits stays unusable until a newer list relists it (availability only, fail closed).
- **Tombstone compaction: a signed checkpoint floor** (the rules are point 7 of the [merge list](#devicelist-keys-ids-and-the-merge)). Without pruning, the 1 024-entry cap would be a lifetime cap: a
  long-lived account, or a web client whose storage is cleared and links again, would run out of entries. Why each rule:
  1. **The checkpoint is a floor inside the `DeviceList`, not a record of its own.** A carried revoked set is exactly
     what grows. A separate checkpoint record would add a kind, a domain, a swarm key and a fetch path, and every reader
     that missed it would lose revocations; a floor under both signatures of the list it belongs to cannot be stripped,
     moved to another list or fetched apart.
  2. **`added_at` makes an omission meaningful.** A list with floor F revokes every key first listed below F that it
     does not list. Without the version of the first listing, an omission could mean "revoked and compacted" or "never
     seen", so a verifier could not tell a compaction from a list that drops a tombstone. A writer copies `added_at` and
     never changes it, so honest lists agree on it per key and the join (the smaller `added_at`, the larger floor, the
     revocations either side implies) stays a semilattice.
  3. **Canonical form first.** `1 <= added_at <= version`, `floor <= version`, a floor of 0 exactly with a count of 0,
     and no tombstone below the floor: each state has one encoding, checked before any key check or signature, so the
     cost stays linear in the record bytes. The two value rules of the floor (a floor covers an `added_at` below it,
     row D22 of ADR 0025 Appendix A; a floor of 0 exactly with a count of 0) are written once, `floor_covers` and `checkpoint_is_paired` in
     `crates/proto/src/identity_records/checkpoint_rule.rs`; the wire check, the device-list state of `crypto` and the
     contact store call them.
  4. **The floor is the base version, not the new one.** The compacting signer sets the floor to `max(kept, held,
     fetched)`, so a key that a concurrent fork added at that version or above keeps its entry; only a key that a fork
     the signer never saw added below the floor arrives revoked (fail closed: that device links again, like a standby
     device).
  5. **A rollback across the checkpoint is refused, never adopted.** A verifier that holds the floor treats an old list
     as stale (it only teaches), refuses at a node and does not adopt at an owner a newer list that lowers the floor,
     drops a tombstone above its own floor or shows a `compacted_count` below the held one, and a
     contact joins it, so the held tombstones and floor stay. A pre-checkpoint holder is updated by the checkpoint
     itself: the omitted keys below the floor become revoked. The never-lower rule of a held floor and count is one
     function, `never_lowers` in `crates/crypto/src/identity_records/device_list/checkpoint.rs`, which the
     node's rollback rule, the read-back of a stored join state, the reload of a contact's list and the contact
     store's replacement call; an owner's adoption (row D17) checks the floor alone, and a lower count fails its
     superset check.
  6. **`compacted_count` is for the own device.** It lets a device that was away during a compaction see that keys it
     never observed were added and removed (ADR 0027 §2.10, the aggregate notice), so the bound of ADR 0027 R1 still
     holds; concurrent compactions on forks make it a lower bound, which needs the seed (ADR 0027 R1, R2).
  7. **A compacted key listed again with a new `added_at` is a new key.** Only a seed holder can sign it, and a revoked
     device that holds the seed can already authorize a new key of its own ("What a device id proves", reason 2;
     ADR 0014 section 2.4, "What authorization does not give"); the own-device notice raises `DeviceAdded`. No residual is added.
- **Contacts learn the tombstones of a list below the one they hold** (the client side of ADR 0014 section 2.4). The version
  rule refuses a list at or below the held version before any signature, so a contact that holds v6 from an owner
  device that never saw v4 would lose the revocation of key K in a late v4: `verify` answers `NotNewer`, and K stays
  the active holder of its id until a merged v7 reaches it, which may be never. So every list the verifier receives,
  on any path, that is not newer goes to the node's stale step (the same code): no signature work when nothing is new,
  at most one dual verification for a new tombstone, and only tombstones are taken: no listed key, no addition, no id
  and no version. A reviving list is still joined, not refused, because joining also gives the contact the new
  devices; the cap fallback applies the same rule, so a later newer list cannot make a key active that a verified list
  revoked (reachable only near the 1 024 entries of a list, with a fork). Both arrival orders give the same revoked
  set; the active set can differ only by the additions of the lower list (a delay for a new device, never a revival);
  the merged v7 (ADR 0014 F6) closes it.
- **A key that becomes revoked loses its sessions and messages in the same transaction** that stores the list: libsignal
  would accept a `PreKeySignalMessage` that names the revoked address, because it checks only the identity key that
  every device shares. This refusal binds an honest or locked revoked device only; a revoked device whose identity key
  is in an attacker's hands can name another device's address on a later message of a session it holds, which is the
  limit of ADR 0014 section 2.4 "What authorization does not give". Messages accepted before the commit stay, because a
  `DeviceList` carries no revocation time. The safety number does not change, so sending is not blocked. The user is
  told by one system notice for each kind (devices removed, devices added) and contact, with a count; it stays until the
  user acknowledges it, and being shown is no acknowledgement. A stored notice of a removal is written in the same
  transaction as the revoked key, one per key newly in the contact's revoked set (or held live and revoked by a floor)
  and none for a contact seen for the first time; the added devices are one count, written in the transaction that
  stores the list (["When an addition is counted"](#when-an-addition-is-counted)). So a client that was closed, or a bot
  that never lists a notice, still shows it (the pattern of ADR 0027 §2.5). A notice names a device only while the
  contact record holds its key as revoked; the notices of keys the record no longer holds (a floor dropped them, [merge
  list](#devicelist-keys-ids-and-the-merge) point 7.7) are counted in one aggregate notice per contact, so a contact
  keeps at most 1 024 + 2 notices, the count of the added devices included, and a full store of notices never refuses a
  revocation or a list ([merge list](#devicelist-keys-ids-and-the-merge) point 6.6).
- Residual (LOW, as on the node): a node or relay that holds a genuine stale list whose tombstone the client has not
  learned can corrupt its ML-DSA signature and make the client spend one ML-DSA-87 verification per answer, bounded by
  the fetches the client itself makes. A client cannot refuse a key for a revocation it was never given; the merged
  list (ADR 0014 F6) and the reconciliation of ADR 0014 O7 bound how long that lasts.

**Reusing an id is made safe by the address** (decision S2). At the pinned libsignal, `message_encrypt` (`rust/protocol/src/session_management.rs`) finds the session by
`ProtocolAddress`, which is only (name, device id) (`rust/core/src/address.rs`), and the only check before it encrypts
is `is_trusted_identity` on the remote **identity** key; the remote registration id is not checked on send. Every
device of an account shares the identity key, so with an address that names only the account and the id, a contact that
still holds a session with the revoked holder of an id would keep encrypting to it, with no error.
`process_prekey_bundle` (`rust/protocol/src/session.rs`) replaces a session only when the caller fetches a bundle, and
`SessionRecord::archive_current_state` (`rust/protocol/src/state/session.rs`) only when asked. Hashing the device key into the address name makes a new
holder of the id a different address, so no session opened with the revoked holder can be found for it, with no state
that a client could forget to update.

Rejected: S1 (bind each session to the device key and archive it when the list changes), which works only if every
client remembers to check before every send; and no reuse, which brings back the 127-id lifetime limit.

**What a device id proves.** A first message is authenticated by the account identity key and names a device id. CB1
refuses a first message sealed by the revoked earlier holder of a reused id (the [CB1 rules](#the-bound-reply-session-cb1)); the reasons below describe
what a device id proves outside first messages (receipts, read state):

1. **The authentication is by account, and it is the same in both cases.** Every device of an account shares the
   identity key (ADR 0001 section 2.1.1), and no message is signed by a device key except the CB1 binding of a session-starting
   message ([merge list](#devicelist-keys-ids-and-the-merge) point 6.5), so the device id in the envelope is a claim that selects a session slot, never
   proof of which device wrote.
2. **Binding the device key would stop only the case that is already out of scope.** A device that holds the identity
   key can write any device key into an envelope, and a revoked device that holds the seed can re-authorize itself (ADR 0014 section 2.4, "What authorization does not give"); a locked device sends nothing. What remains is the honest
   revoked device that has not yet learned its revocation: its message is the account's own and is shown as the
   contact's. The seed holder of this reason is out of scope.
3. **The id was reused, so the old holder is not refused by the rule of [merge list](#devicelist-keys-ids-and-the-merge) point 6.5.** The address, not the id,
   names the holder (S2). A modified revoked device that holds the identity key can claim **any** active id of the
   account, not only a reused one; this widens the exposure of the reply path (so the provenance rule matters for every
   id), but it is not a new attacker: it is the seed holder of reason 2.
4. **What a client attributes.** The safety number, the conversation, the author line, delivery receipts and read state
   are per account. The desktop client has the safety number and the conversation; it shows an acknowledged message as
   sent, and the place up to which a chat was read stays on the device. The author line is not built yet. No screen of v1
   shows the sending device of a message, and the device id on a receipt is the same unauthenticated claim. A client must
   therefore never use the device id of a received message as an authorization: those rest on the account or on signed
   records.

**The device bundle record is not signed by the identity key** (the *bundle list*). The bundle a device
publishes in the swarms gets no Pigeon identity signature and no domain:

1. the two keys that matter for PQXDH are already signed by the identity key, by libsignal's own messages (check (b)
   of [section 2.2](#why-no-domain-collides-the-check-in-full): the serialized signed prekey and Kyber prekey), and libsignal checks them when it starts a session. Those are
   classical signatures only, as ADR 0012 §2.8 ("What it does not give") already accepts for libsignal sessions;
2. the device itself is authenticated by the dual-signed `DeviceList`: a client uses a bundle only for a device id
   that is active in a verified `DeviceList`, and only if the bundle's identity key equals the verified `IdentityDoc`'s;
   the session is opened with that `RemoteDevice`, so a reused id gets a new session (S2);
3. what stays unsigned is what Signal's server also serves unsigned: the one-time prekeys and the registration id. A
   swarm node that withholds a one-time prekey lowers the initial message to the no-one-time-prekey case of PQXDH; one
   that swaps it for its own makes the first message undeliverable (ADR 0014 section 2.6); it learns no key in either case.
   Signing every bundle publication with the identity would put a 4.7 KB dual signature (4 627 bytes of ML-DSA-87 and 64 of `XEdDSA`) on every one-time-prekey
   refill and bring the identity key into a hot path for this.

#### 2.6.2 The sender's records in the first message

It is decided that the first message carries the sender's signed `IdentityDoc` and `DeviceList`, so
the receiver verifies them with no node lookup, and that the first message uses the 16 KiB bucket, or the smallest
larger bucket that holds it. This block decides where the records travel and what follows from it.

*What nodes already see (the baseline).* The envelope header is in clear (`crates/core/src/envelope.rs`: a version
byte, the sender's 33-byte identity key, a 32-byte claim of the sender's `pq_key_hash`, the sender's device id; the claim stays a claim until the records are verified, ADR 0012 §2.4, ADR 0001 section 2.9.1). So the node that stores a blob, and every replica
the `Put` reaches, already learns the sender's `AccountId` and device id for every blob, together with the mailbox id,
the time and the padded size: "who sends to whom" is not protected from these nodes until the adapted sealed sender is built (designed in milestone M2.4, built in milestone M2.8, before Gate M2; the web client in M4; [threat model section 2.1](../security/threat-model.md#21-network-and-node-attackers)). A mailbox is registered and read with its own
mailbox key, a random key pair that is not the device authentication key and is in no record (ADR 0021 section 2.0, ADR 0021 section 2.1.1), so the node that holds the registration learns neither the recipient device nor its
account from a key. Registrations are local to the node today (`crates/node/src/registration.rs`,
`RegistrationService`); ADR 0021 section 2.0 ("any node of the swarm can verify the signature") means replicas will hold the
mailbox record too.

*Options.* A: the records in clear in the envelope, the blob padded outside the encryption to 16 KiB. B: the records
inside the padded Signal plaintext, with a typed decrypt-then-bind step. C: a separate encryption layer for the
records, rejected (a custom construction that gives nothing B does not).

*Decision: B.* Reasons:

1. B changes nothing that any node or observer learns (table below). A gives every node that stores or replicates the
   blob the sender's records without a fetch, also where it holds no copy: the ML-DSA key, the `network_ids` and every
   device authentication key the account ever listed, revoked ones included.
2. **Stable-key linkage does not separate the options.** The mailbox key is a separate random key (ADR 0021 section 2.1.1, ADR 0001 section 2.1.1), so
   neither A nor B maps mailbox keys to accounts.
3. The adapted sealed sender, a planned part of v1 (not built yet: designed in milestone M2.4, built in milestone M2.8,
   before Gate M2), hides
   the sender from the node. Records in clear would name the sender, so A would have to be undone then; B already puts
   them where sealed sender needs them.
4. A changes the privacy statements of threat model section 2; B keeps them.
5. Padding stays inside the encryption (ADR 0021 section 2.0, `crates/core/src/padding.rs`), so the size of the records is hidden
   by the bucket, except past the overflow (["The records in the first message"](#the-records-in-the-first-message-frame-sizes-bucket)).

| Actor | What it learns under B (records inside the plaintext) |
|---|---|
| Recipient device | The records with the blob; it decrypts, verifies, then binds ([decrypt-then-bind](#decrypt-then-bind)) |
| Recipient mailbox node (where the blob is put and read) | The sender's `AccountId` and device id (clear header), the mailbox id, the mailbox key and its write key (random, naming neither the recipient device nor its account: ADR 0021), the sender's IP at `Put`, the recipient's IP at `Get`, sizes and times. A record-carrying message is at least the 16 KiB bucket, so its size marks it |
| Replica nodes | As the mailbox node, without the clients' IPs (the `Put` comes from a node) and without the mailbox record until registrations replicate |
| Node serving a record or bundle fetch | The sender's fetch of the recipient's bundle (this IP opens a session with that device). A reply goes out on the bound session (CB1 below): no bundle fetch and no one-time prekey for it; instead one fetch of the sender's `DeviceList` before the first reply on each record in state `0x01` (once per new device address bound by CB1) (this IP is interested in that account) |
| Swarm readers (anyone who reads a network's records) | The records, in each network where the account publishes them; mailbox blobs are not public reads |
| Wire observers (client to node and node to node, encrypted transport) | IPs, timing, padded sizes. A short record-carrying message is larger than a short later one; under CB1 only the session-starting messages carry the records (until the first reply), so their size marks the start of a session (CB1, per-actor table) |

*One connection per node (ADR 0018 §3.1 item 2, accepted).* Whatever the client `PeerId`, everything on one
connection is linked. If the sender fetches the recipient's bundle and puts the first message on one connection to the
same node, that node learns which mailbox belongs to which device without the mailbox key; the recipient's `Get`
(signed by its random mailbox key) and its reply fetches are linked the same way if they share a connection. B does
not change this. ADR 0021 section 2.13.1 amends ADR 0018 §3.1 item 2: a client never sends its own-mailbox requests (class U)
and account-named requests (class N: directory fetches, the first-message `Put`, intro requests) on one connection,
and by default sends them to different nodes (ADR 0018 §6). A mailbox key does not link a device's reads to an
account across IP changes (ADR 0021 §3.1); what still links them is IP and timing.

*Plain ratchet padding (padding version 2).* The pinned libsignal encrypts the body with AES-256-CBC under a key and an IV that both come from the message key, so
a profile put back to an older copy encrypts again under a used key and IV (ADR 0002 §2.10, R7). Eleven fresh bytes at
the start of every plain ratchet message fill the rest of the first 16-byte AES block, so two such messages differ
from their first cipher block on and, by CBC chaining, in every later block. The reader never checks those bytes,
which is allowed only because nothing hashes, signs, identifies or deduplicates a padded plaintext: any later hash,
signature, identifier or deduplication takes the unpadded payload ([padding version 2](#plain-ratchet-padding-padding-version-2)).

*Decrypt-then-bind.* `bind` needs the sender's `RemoteDevice`, and under B the `DeviceList`
that yields it is inside the ciphertext. The steps are split by crate (ADR 0004: `crypto` ← `core` ← `sdk`, so
`crypto` cannot depend on `core`, and the padding and the frame live in `core`): `crypto` owns the unbound
first-message type and `bind`, `core` the unpad and the frame parse, `sdk` the record verification by the contact
rules and the one transaction. A refused message stores one thing, what the stale step learned, because a first
message may be the only carrier of a revocation (a list below the held one, or a fork of it, may never be served
again) and a client refuses a key from the commit of the first verified list that revokes it, whatever its version
([merge list](#devicelist-keys-ids-and-the-merge) points 6.1 and 6.8).

*Decisions on the first-message questions.*

- **Q2, overflow: decided, option (a).** A first-message frame that passes the 16 KiB bucket goes in the smallest
  bucket that holds it, never below 16 KiB (["The records in the first message"](#the-records-in-the-first-message-frame-sizes-bucket)). Not taken: (b) the records first and the payload in the next messages of the same session;
  (c) refuse to send.
- **Q3, reply session: decided, CB1 ships in v1** (2.6.3, "What it gives").
- **Deniability of contact:** the `XEdDSA` signature binding of CB1 is accepted, with the
  loss of deniability of contact it brings (2.6.3, "What it does not give" and the MAC alternative).
- **Q4, mailbox key linkage: decided:** a separate mailbox key (ADR 0021); CB1 names no
  mailbox key.

*The provenance rule (why a state's origin matters).* The session that a stale first message would create sits in the
slot of the new holder, but it was started by the stale device, so a client that sent on it would reach the stale
device, not the new holder. A check of the session's key label cannot tell the two apart. The rule is about how a
session state was made (section 2.6.3). At the pinned libsignal a received first message makes a new session state and
promotes it over the current one of the same record (`process_prekey`, `SessionRecord::promote_state`), and a message
that decrypts under an archived state promotes that state (`promote_old_session`); under CB1 a state enters a stored
record only from a verified bundle or a verified binding, so every promotion lands on a state that may send, and the
reply must go out on the very state the initiator holds, which separate send and receive records would make
impossible.

#### 2.6.3 The bound reply session CB1

Status: **Accepted (a security review inside the project, independent of the author, and a spike; no external review yet).
Custom construction (CW1): no CRITICAL, HIGH or MEDIUM review finding is open, and its LOW findings are applied.** Primitives: libsignal `XEdDSA` through `DeviceAuthKey::sign` and `DeviceAuthPublicKey::verify`. No new
primitive, no new key, no new randomness: the signature randomness is row 15 of ADR 0013 (hedged by libsignal), so ADR
0013 does not change.

*Goal and adversary.* The provenance rule stops a client from replying on a session that a stale device started, but
leaves every session one-way. CB1 lets the receiver of a first message (the **responder**) reply on the session the
sender (the **initiator**) started, because the initiator proves, inside the encryption, that the holder of the
claimed device's authentication key started that very session state. CB1 stops any party that holds the account
identity key but not the claimed device's authentication key: the revoked earlier holder of a reused id, a sibling
device that claims another id, a modified revoked device (reason 3 of "What a device id proves", 2.6.1). **Every linked device holds the
account seed (ADR 0025 section 10)**, so a modified revoked or sibling device can also sign a new `DeviceList` with a key of its
own; that seed holder is out of scope (ADR 0014 section 2.4). What CB1 gives against such a device is that
impersonating another device now needs a visible, signed `DeviceList` change instead of nothing; it does not stop a
device that holds the seed.

*What it gives (why CB1 ships in v1).* The provenance rule alone makes every session one-way: no DH ratchet or SPQR
step ever runs, so post-compromise security is lost (the design promises the Triple Ratchet with SPQR), every message is
a `PreKeySignalMessage` carrying the records in the 16 KiB bucket or larger, and each reply fetches a bundle and
spends a one-time prekey. CB1 lets the responder reply only on a session state that the holder of the claimed device's
key started; the DH ratchet and SPQR run, so 1:1 gets its post-compromise security back; the records and the
Kyber material stop after the first reply; one bundle fetch and one one-time prekey fewer per pair and direction; and
a stale first message is refused instead of attributed. Every sender is device-bound and gets CB1: no session
exists without a device key.

*What it does not give (residuals).* The classical device proof of the binding is replaced by a hybrid one, decided in [ADR 0032](0032-device-auth-pq-signature.md) (milestone M2.6a), not built.

- Protection against a seed holder (ADR 0014 section 2.4, "What authorization does not give").
- **Deniability of contact.** The binding is a signature, so the responder can show a third party that the initiator's
  device started a session with it. Signal's PQXDH avoids such signatures so that a transcript does not prove who
  talked to whom. Pigeon makes no deniability promise. Storing nodes learn who sends to whom until the adapted
  sealed sender is built (milestone M2.8); nothing in v1 hides it from a global observer or from the responder (threat
  model section 2), and the binding proves no message content. **Accepted on 2026-10-24**; threat model section 2 lists deniability of contact
  under "Not protected in v1". To limit the proof to the responder's own device, the responder **discards the binding
  signature right after verifying it**: it is never stored, forwarded, synced to its other devices, logged or exported
  (the initiator does not store it either, I1). A deniable binding was considered and not taken (alternatives below).
- Post-quantum authentication: the device authentication key has no post-quantum signature (ADR 0012 §2.8, "What it
  does not give") until the second signature by a per-device ML-DSA-87 key of ADR 0012 R3 is built (planned for
  milestone M2). An adversary able to forge it could also break PQXDH's own classical authentication, so CB1 is not
  the weaker link.
- Freshness beyond R3: a responder that knows the account only from the first message learns a revocation the
  initiator never saw only through R3 or a later list. A bound state that enters a `0x02` record gets no new fetch
  (R2). A device whose key was revoked and that the responder does not yet know is revoked can start a new state and
  receive the responder's next send, grants included, until the first verified list that revokes the key reaches the
  responder ([merge list](#devicelist-keys-ids-and-the-merge) point 6.8). This adds nothing to what the responder's current state in that record already exposes, except
  for an honest stale device that lost its record, or a seed holder (out of scope). Attacker cost: holding the device
  authentication key and one PQXDH initiation. LOW; pinned by test
  `a_revoked_key_cannot_bind_a_new_state_into_its_send_ready_record`. Accepted on 2026-11-01.
- Freshness of a `0x02` record after a restore, and of the list a send asks a node for. The claim of R3 that a `0x02` record needs no new
  fetch holds for a profile that was not put back. A restored profile puts back the rows that a revocation had deleted
  and an older contact list, so a send could seal for a key the current list revokes. **The first send per device
  address after each profile open therefore runs the R3 fetch whatever the byte says** (CB1 rule R4 in 2.6.5,
  `crates/sdk/src/profile/sessions/device_send/first_send.rs`): it seals only on what the answer teaches, and no answer seals nothing and keeps the message. The
  set of fetched addresses (`ListsFetched`, `crates/core/src/send/fetched_lists.rs`) is in memory only, so a restart fetches again, and the product path (`Messenger`) asks for the list on every
  send. What stays is a node that withholds a newer list or serves an older one that teaches nothing: the send goes on from
  the held list. That exposure, with its bound in numbers (at most 127 copies per send, one list fetch per send or per
  device and open, unbounded in time against a withholding node), its attacker cost and its closer (the second-source list fetch work, before Gate M2; planned, not built yet), is residual R9 of ADR 0014; the recovery from a stale node is R10. Pins:
  `a_restored_profile_fetches_the_list_before_its_first_send_and_seals_nothing_for_a_revoked_key`,
  `a_first_send_after_open_without_an_answer_seals_nothing_and_keeps_the_row`, `two_opens_make_two_list_fetches`,
  `a_stale_node_lets_a_send_reach_a_revoked_key_until_it_serves_the_revoking_list`.

*Replay and delivery order.*

- **A replayed first message is refused at its open.** While the responder's record
  holds the state the message started, libsignal promotes that state on the copy and refuses the used message key
  (`DuplicatedMessage`, R1); the port below is not asked. Once that state is gone (a record keeps the current state and
  40 archived ones, pinned libsignal v0.105.4 `ARCHIVED_STATES_MAX_LENGTH`, so 41 newer states of the same remote device
  push it out; or the row was deleted or lost), the message would start a new state from the signed and Kyber prekeys,
  which stay held for the life of the prekey pair whether or not a one-time prekey was used. libsignal then calls
  `mark_kyber_pre_key_used` with the prekey pair and the base key, and the Kyber store that every open hands it (also
  the second open of the bind) asks the responder's persisted set of seen base keys (`SeenBaseKeys`): a key accepted
  before with the same pair is refused (`DuplicateMessage`), before any record is verified or stored, and a lookup
  that fails fails the open, never "not seen". The responder stores the base key of every new state it accepts in the
  transaction of step 6, with the session, the contact and the prekey record; a key stored by another handle since the
  open rolls that transaction back, and the open of the retry refuses the message. The key is read from what libsignal
  marked on the copy, never from the wire, in its one canonical 33-byte encoding (ADR 0001 §2.9), so a re-encoded
  replay cannot look new. A message 2 sent before the first reply continues the state of message 1: it starts no
  state, the set is not asked, and it opens. Cost: the refusal comes after the PQXDH decapsulation and the decrypt on
  copies, the cost of any first message that fails its MAC today; storage is one row of about 110 bytes per accepted
  first message that starts a state, listed under its sender account in one list per account and bounded per account: at most 64
  live entries for a message request and 254 (two fresh states for each of the 127 device ids) for an accepted correspondent or the own
  account, a fresh state of an account at its cap is refused for good and no kept row is evicted, so a replay stays refused until the
  wipe of a retired prekey pair prunes its rows (the rows are keyed by the pair; ADR 0014 section 2.6.2). A repeated
  first message from a known device replaces its session row and keeps its contact, so these rows are its only
  growth; a first message from a new account already stores a contact of kilobytes, so the set adds no new growth
  class. The linking provisioning of a temporary identity keeps its own set in memory for its one provisioning (ADR
  0025). A profile restored from an older copy rolls the set back together with its sessions and contacts, like every
  other record of the copy, so a first message accepted after the copy was made can open once more on the restored
  profile: that is the restored-profile residual of ADR 0002 §2.10, R7, closed by the restored-profile detection work, before Gate M3 (a planned change, not built yet). Pins:
  `a_replayed_first_message_is_refused_after_reopening_the_profile`,
  `a_replayed_first_message_is_refused_after_its_state_left_the_archived_states`,
  `a_replayed_first_message_is_refused_after_its_session_row_was_deleted`,
  `a_replayed_first_message_is_refused_after_the_sending_key_was_revoked`,
  `a_base_key_seen_between_open_and_commit_rolls_back_the_commit`,
  `an_honest_second_first_message_before_the_reply_still_opens`.
- **Delivery-order rollback.** A node that delays a session-starting message moves the responder's current state back
  to the older one (R1). It costs availability only, never a binding, and is how Signal behaves. LOW, accepted.

*Who learns what under CB1.* One-way sessions (the provenance rule alone) are rejected (Q3); the table has the rows that
differ from the actor table of 2.6.2 (the mailbox and replica nodes, the nodes serving fetches, the swarm readers and
wire observers are there: session starts are at least 16 KiB and later messages use their own bucket).

| Actor | Under CB1 |
|---|---|
| Initiator device | Signs one binding per session-starting message; after the first reply its session is two-way and later messages are `SignalMessage`s without records |
| Responder device | Verifies the binding; after one `DeviceList` fetch (R3) replies on the same session: no bundle, no one-time prekey, no records |
| Revoked earlier holder of a reused id, or any device that holds the identity key but not the claimed device key | Its first message is refused (V4) |
| Seed holder | As without CB1: it can add a key of its own to a signed `DeviceList` and bind with it (ADR 0014 section 2.4) |
| A third party to whom the responder shows its data | The binding is a **transferable proof** that the initiator's device started a session with the responder's device (both accounts, both devices, the base key); it proves nothing about any message content. Without it no signature links the two (PQXDH authenticates with Diffie-Hellman) |

*Per-message cost.*

| Event | Cost under CB1 |
|---|---|
| Initiator seals a session-starting message | PQXDH initiation once per session and the records in the frame, plus one `XEdDSA` signature (device key) and 64 bytes in the frame (a bucket changes only for a frame that ends within 64 bytes of a bucket edge) |
| Responder opens a session-starting message | PQXDH decapsulation and the record checks, plus the 190-byte rebuild, the canonical-form check of the base key (V2, about the cost of one more verification) and one `XEdDSA` verification (about 48 us on a first open of about 195 us in the spike, release profile, one shared machine); plus a second PQXDH decapsulation only when the attached list changed the holder (step 5) |
| Responder's first reply | One `DeviceList` fetch (no signature when its bytes are already held, at most one dual verification otherwise); the reply is a `SignalMessage` in its own bucket |
| Every later message, both directions | A `SignalMessage`; the DH ratchet and SPQR steps run; no CB1 work |
| Storage | One record per device address and one provenance byte |

The spike measures the signing, verification and second-open times; no rule here depends on their exact values.

*Alternatives rejected.*

- **One-way sessions after v1** (Q3, option (a)): rejected.
- **The device key in the clear envelope** (the "wire-level binding"): any holder of the identity key can
  write any key there; it stops only an honest stale device, and it names the device to every node. CB1 puts a
  signature by the device key inside the encryption instead.
- **A signature by the identity key:** every device shares it, so it proves nothing about the device.
- **A deniable MAC binding** (a key derived from `X25519` of the two device keys, over the same fields): it keeps
  deniability, but it is a new key-derivation construction, uses the device key for both signing and key agreement,
  and gives key-compromise impersonation to whoever holds the responder's device key. A swap is a new domain and a new frame version; nothing else in CB1
  changes.
- **A bundle fetch as the only binding** (the provenance rule): every session stays one-way.
- **A signature over a hash of the transcript or of the whole `PreKeySignalMessage`:** the base key alone names the
  session state (fresh for each state, its private key held only by the initiator), and the message bytes do not
  exist before the binding is sealed inside them.

*Review checklist for CB1 (the checklist of every custom construction).*

- **DoS cost before rejection.** CB1 adds at most one rebuild and one `XEdDSA` verification per session-starting
  message, after the decryption and record checks already paid, and a second PQXDH decapsulation only when the
  attached list changed the holder; the attacker still pays a PQXDH initiation per blob. R3 costs one fetch per record in
  state `0x01` (per new device address), and only when the user sends. LOW, accepted.
- **Bypass paths.** Every `PreKeySignalMessage` goes through `bind` (step 2); a `SignalMessage` cannot create a state.
  The call-signal path (ADR 0015 §2.4) never creates a session. **The linking provisioning is not an exemption** (ADR
  0025): it is a session-starting message of this section with the first-message frame and a CB1 binding, sent to a
  verified linking target that `pigeon-crypto` builds only from a `VerifiedLinkingBundle`; no other target without a
  `DeviceList` exists or may be added, and the new device runs R3 only before its confirmed reply (["Bypass paths and session persistence"](#bypass-paths-and-session-persistence),
  ADR 0025 section 9.7). There is no account-only exemption: no account-only constructor exists, the guard of the
  session's libsignal store is unconditional, and the guard behaviour tests judge the result.
- **Revocation and expiry timing.** No expiry: the key a binding names is judged by the held list at every bind and
  every send; [merge list](#devicelist-keys-ids-and-the-merge) point 6.8 and R3 bound the window. A send judges a `0x02` record by a list fetched in this
  profile open (the first send per device address after each open, CB1 rule R4 in 2.6.5); a restored profile therefore
  learns a revocation at its first send, on the profile path, and on every send, on the product path. On the receive
  side a message names its sender only when a list fetched in this open confirmed the device, so a restored profile
  shows a message of a revoked key with no sender, never as the contact's, unless a node withheld the revoking list
  (R7 row of ADR 0002 §2.10; ADR 0014 R9).
- **Bootstrap and stale-state recovery.** A responder that has never seen the account binds from the attached records
  and confirms by R3 before it replies; a restart keeps the byte (R2); a crash before the commit leaves nothing; a
  replay changes nothing (see Replay and delivery order).
- **Secrets reaching env, disk or logs.** No new secret. The device authentication key stays in `pigeon-crypto`; the
  unbound first message and the record copy stay in memory (`Zeroizing`; secret types without `Debug`, `Display` or
  `Serialize`, zeroized on drop, with a test bound to their field types) and are dropped on refusal; the exported
  record is a secret type written only to SQLCipher. The binding signature is not secret but is never logged or stored
  (a proof of contact); it has its own `SessionBinding` type with a redacting `Debug` (no bytes), no `Serialize` and no
  `Display`, with a test bound to the field type of every frame and error struct. `DeviceAuthSignature` derives `Debug`
  and prints its 64 bytes, so it must not be a field of those structs.
- **Canonical form of every signed input.** Fixed-length fields only; the bytes are rebuilt from authenticated values,
  never parsed; the keys are canonical (V2 and the verified records); `s >= L` is refused (V1).


*Review checklist (the checklist of every custom construction), for B and decrypt-then-bind.*

- **DoS cost before rejection.** A `Put` into a contact mailbox carries a signature by the write key that every node
  checks before it stores the blob (ADR 0021 section 2.5.1; `crates/node/src/mailbox_v1/write.rs`, `WriteService::put`, step 6,
  at the same cost for an unknown mailbox), and a stranger's first message reaches the receiver only through the intro queue,
  one blob per single-use ticket, under the ticket and rate limits and the separate intro budget of ADR 0021 section 2.0 (ADR 0021 section 2.7.1). A mailbox id alone lets nobody store anything. Per admitted blob the receiver pays: the envelope decode; a
  libsignal parse; a PQXDH decapsulation (ML-KEM-1024 and X25519) only if the message names prekeys it holds; the unpad;
  a frame and record decode bounded by the plaintext; then at most two `XEdDSA` and two ML-DSA-87 verifications, the
  classical one first, each only after the `AccountId` of its record was recomputed from the record's keys and matched (ADR 0012 section 10.6, refusal order). The attacker pays a PQXDH initiation with any identity key and the public bundle. Bounded by the
  write-key holders (contacts), the intro tickets and their limits, the intro budget and the quota (ADR 0021 section 2.0, ADR 0021). A held contact's identical records cost no signature. A would verify
  first and then decrypt, for the same total. LOW, accepted.
- **Bypass paths.** Two paths deliver a first message to a device: the `Put` into a contact mailbox (write proof, ADR 0021 section 2.5.2) and the intro queue read by `ReadIntro` (ADR 0021 section 2.7.1); both end in the same decrypt-then-bind step, as
  does the linking provisioning to a temporary identity (["Bypass paths and session persistence"](#bypass-paths-and-session-persistence)). The call-signal path (ADR 0015 §2.4) accepts a
  signal only under an existing session, so it never creates a session or carries records; that must stay so. Bridges
  never copy mailboxes (not built yet). On the outbound side a sender can attach only records its account signed: the
  receiver checks that the `IdentityDoc` key is the one libsignal authenticated.
- **Revocation timing.** The attached `DeviceList` is as fresh as the sender's view, so a receiver without the contact
  cannot refuse a key revoked in a list it has never seen. Under CB1 (v1) the first reply on a bound session waits for
  the `DeviceList` fetch of rule R3, and a reply that starts a new session goes through a bundle fetch, for which a node
  serves no bundle of a key revoked in its join. Messages shown before the revocation was learned stay ([merge list](#devicelist-keys-ids-and-the-merge) point 6.5).
- **Bootstrap and stale state.** A receiver that holds the contact applies the attached records by the normal rules, so a
  replayed old first message can only teach revocations; a first message never lowers the held version.
- **Secrets.** The records are public. The plaintext and the unbound session stay in memory (`Zeroizing`) and are
  dropped on refusal; nothing of the frame is logged (`Receiver::poll` logs the error kind only).
- **Canonical form.** Every record by the [record check list](#signed-bytes-wire-form-and-the-receiver-order); the frame by exact lengths with no trailing bytes; the
  CB1 message by fixed-length fields, rebuilt from authenticated values and never parsed (CB1 rule V3).

*Tests.* The refusals of CB1 and of decrypt-then-bind each have a planted-bug control that skips the check and is then
accepted; the tests are in `crates/crypto` (session, device auth), `crates/core/tests/it/device_bound.rs` and
`crates/sdk`. The frozen vector of the binding bytes and signature is `docs/adr/vectors/0011-session-binding-v1.json`
(generator and independent oracle: not in the repository).

#### 2.6.4 Identity records: values and rules

This block holds the values and rules of the identity records of section 2.6. The domains and the context binding are in 2.2; the reasons are in 2.6.1 to
2.6.3.

##### The records, the version rule, the merge and the revoked key

- **Identity records** (public, signed by the identity, with a monotonic version):
  - `IdentityDoc`: the two identity public keys (classical and ML-DSA-87), networks. **It carries no pointer** to the device list or to the prekeys: the `DeviceList` and the device bundles are located from the `AccountId` (and the device id) under the swarm keys of [ADR 0014 section 2.3](0014-identity-record-transport.md#23-swarm-keys). The fields are in ["Fields and caps"](#fields-and-caps).
  - `DeviceList`: active and revoked devices.
  - `Profile`: display name, a bio and the images (an avatar and a banner). The username is not in the `Profile`: it is published per network in a `HandleEntry` ([ADR 0030](0030-usernames.md#1-what-a-username-is-as-built)). **Images (layout in ["Fields and caps"](#fields-and-caps)):** each picture is optional and independent and has two parts, a **thumbnail** inline in the signed `Profile` and an **original** stored apart and referenced by its hash, exact byte length, format and dimensions under both signatures.

    | Picture | Thumbnail (inline) | Original (stored apart) |
    |---|---|---|
    | Avatar | exactly 192 x 192 px, at most 12 KiB (12 288 bytes) | at most 1024 x 1024 px and 1 MiB |
    | Banner | exactly 768 x 256 px, at most 24 KiB (24 576 bytes) | at most 1800 x 600 px and 2 MiB |

    Thumbnails are WebP, lossy VP8 only, in the simple form (a RIFF container with one `VP8` chunk; VP8L, VP8X and the chunks ALPH, ANIM, ICCP, EXIF and XMP are refused); there is no JPEG fallback. An original reference names WebP only: the record format refuses the reserved values `0x01` (PNG) and `0x02` (JPEG) in every image slot, so a received `Profile` never points a reader at a PNG or JPEG decoder (ADR 0017 IC1). A Pigeon sender encodes originals as simple lossy WebP, and a reader decodes a received original only in that form; it drops any other picture and keeps the record (ADR 0017 sections 2.4 and 2.7). Fetching and showing originals, and the sender's encoder, are not built yet. Pictures arrive from the network inside a signed record, so they are untrusted input: the record size cap and both signatures are checked before any image header is parsed, and decoding happens in Rust, never in libwebp or the webview. A sender re-encodes every picture (ADR 0017 section 2.5; not built yet), so a camera file is never forwarded and location and camera data are dropped. The whole signed `Profile` stays under the 64 KiB control-plane message cap ([ADR 0009 section 2.7](0009-data-plane.md#27-the-control-plane-message-cap-and-the-mailbox-blob-exception-built)) together with both signatures ([ADR 0012 section 10.6](0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)). Originals are public content-addressed objects, so the UI never promises that a removed or replaced picture is deleted. **There is no presence indicator in v1:** no online dot on any avatar.

  A record with a version equal to or lower than the known one, or with an invalid signature, is rejected. **One exception, for the `DeviceList` only:** a verified `DeviceList` that is rejected for its version still teaches its revocations. A node adds the keys it revokes to its view of the account, and a contact adds them to the revoked keys it holds; the list itself is not used as the current one, and the version, the device ids and the additions it carries are not taken ([ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write), which also covers a higher list refused as `CONFLICT`; the [merge list](#devicelist-keys-ids-and-the-merge) point 6).
- **Merging concurrent `DeviceList`s:** additions are unioned, revocations too, and **a revocation always wins**. The result is signed as version+1. The join is per device key, with device ids reused once their holder is revoked (the [merge list](#devicelist-keys-ids-and-the-merge)).
- **A revoked key is refused from the moment the revocation reaches the node.** In detail ([ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)): from the commit of the first signed `DeviceList` that revokes a key to reach a node, whatever its version and in whatever order the lists arrive, that node accepts no bundle or prekey batch from the key and no list of any version makes it active again. A node cannot refuse a key for a revocation it has not received, so until then a key that a newer list still lists is an active writer there ([ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)). A revoked key never becomes active again: a device that holds the seed and wants to act again must sign a `DeviceList` that lists a **new** key ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps), "Revoking a device"; the [merge list](#devicelist-keys-ids-and-the-merge) point 1).
- **A revocation is a tombstone or a floor.** A list may stop carrying the tombstones of the keys first listed below its signed **floor** (tombstone compaction, the [merge list](#devicelist-keys-ids-and-the-merge) point 7): such a list revokes every key first listed below its floor that it does not list. Every rule above and below that speaks of a list that revokes a key, "of any version" included, counts such an implied revocation like a tombstone, so "never active again" holds under a floor too. A key that a floor dropped is forgotten by every holder; listing it again is a new listing (the [merge list](#devicelist-keys-ids-and-the-merge) point 7.8).

##### Identity records: signed bytes, wire form, device list rules, device address

["The records, the version rule, the merge and the revoked key"](#the-records-the-version-rule-the-merge-and-the-revoked-key) says what the identity records are. This section holds how they are signed, checked and merged, and how a device is addressed in libsignal. The domains and the context binding are in [section 2.2](#22-records-and-their-domains). Dual signatures are in [ADR 0012 section 10.6](0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2). Code: `crates/proto/src/identity_records/` (wire form, structure, signed bytes) and `crates/crypto/src/identity_records/` (keys, account, version, signatures, merge). The reasons are in 2.6.1 to 2.6.3 of this ADR.

**Cited lists.** Three numbered lists of this section are cited by point or step, so a citation names its list by a label: the *merge list* is the numbered list of ["`DeviceList`: keys, ids and the merge"](#devicelist-keys-ids-and-the-merge) (points 1 to 7; the sub-points of point 6 are cited as 6.1 to 6.8, those of point 7 as 7.1 to 7.8); the *record check list* is the receiver order (1) to (7) of ["Signed bytes, wire form and the receiver order"](#signed-bytes-wire-form-and-the-receiver-order) (cited as steps); the *decrypt-then-bind list* is the numbered list of ["Decrypt-then-bind"](#decrypt-then-bind) (steps 1 to 6). A label names an existing list and changes no rule.

##### Signed bytes, wire form and the receiver order

**Signed bytes.** The layouts of [section 2.2](#the-table-of-records-and-domains): the domain, then `account_id` and `version` (the context binding of [section 2.2](#the-rules)), then the record's fields, then the **extras** tail that the three records share: the capabilities and the extensions of ["Fields and caps"](#fields-and-caps) (`u8` count and the `u32` ids; `u8` count and, per extension, `u32` type, `u8` critical flag, `u16` length and the value). The `format` field is not in the layout: it selects the domain, so it is authenticated through it (["Fields and caps"](#fields-and-caps)). Integers are big-endian; every variable part has a length prefix and every list a count, so the message parses without its total length. Lists are strictly ascending (sorted, no duplicates), so a list has one order. Both signatures cover the same bytes: `XEdDSA` by the identity key over `domain || layout`, and ML-DSA-87 by the PQ identity key over the same bytes with the domain as FIPS 204 context. The device state byte, the avatar format byte and the critical flag of an extension are closed lists in the sense of the kind-byte rules of [section 2.2](#the-rules) (an unknown value is refused before anything after it is read; a retired value is never reused); they are per-entry fields, not record kinds, so no record carries a kind byte.

**Wire form and canonical rebuild.** The records travel as protobuf (`crates/proto/proto/identity.proto`); the signatures never cover the protobuf bytes. A receiver: (1) refuses more than `MAX_RECORD_BYTES` (65 520, ["Fields and caps"](#fields-and-caps)) before decoding, and more entries of a repeated field (network ids, device entries, capabilities, extensions) than its cap, counted from the bytes before protobuf collects them; (2) decodes and refuses unless the values re-encode to exactly the received bytes (no unknown field, no field out of order, no explicit default, no padded varint, no repeated singular field; so the capabilities are packed and a critical flag is written only when it is set, as `1`): one value, one encoding; then refuses every `format` other than 2 (0, the retired 1 and every higher value) before any other check; (3) checks every exact length and cap, the strictly ascending order of the capabilities and of the extension types (no duplicate, no 0) and the total length of the extension values, and refuses a record that carries an extension marked critical whose type is not known for its record kind (`UnknownCriticalExtension`; today every type, the registry of [ADR 0012 section 10.2](0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions) V23 is empty); (4) validates every key in canonical form ([ADR 0001 section 2.9.1](0001-seed-and-identity-derivation.md#291-accountid-a1-and-canonical-identity-keys-a2)) before hashing or verifying anything; (5) checks the account; (6) applies the version rule; (7) rebuilds `domain || layout` from the decoded values and verifies both signatures over the rebuilt bytes, never over received bytes. Steps (1) to (3) are the one decoder of every path that reads an identity record (the node's accept, stale step and `CONFLICT` teaching; a contact's verify, stale step and cap fallback; the own observation; the first-message frame; the linking and recovery read-back; every store reload), so a stale or `CONFLICT` `DeviceList` that carries an unknown critical extension teaches nothing. **One encoding of the classical signature**: at libsignal `b2a5c30`, `verify_signature` (`rust/core/src/curve/curve25519.rs`) refuses only `s >= 2^253` and then reduces `s` modulo `L`, so `R || s` and `R || s + L` both verify. Every Pigeon `XEdDSA` verifier (identity records and device authentication proofs) refuses `s >= L` first (`crates/keys/src/curve.rs`, `signature_scalar_is_canonical`; tests with the `s + L` variant of the frozen `IdentityDoc` vector).

##### Which keys verify, the identity conflict, the version rule

**Which keys verify.** An `IdentityDoc` is verified with its own two keys: its two keys must hash to the account being checked and to the record's `account_id` (`AccountId` v2, [ADR 0001 section 2.9.1](0001-seed-and-identity-derivation.md#291-accountid-a1-and-canonical-identity-keys-a2): the SHA-256 over the identity key and the hash of the ML-DSA-87 key), and the PQ key is inside the bytes the classical signature covers. A `DeviceList` or `Profile` is verified with the keys of a verified `IdentityDoc` or of the account's own seed (type `AccountKeys`, which only those two make), never with a key from an unsigned field. A PQ key other than the one the verifier pinned for the account is refused ([ADR 0012 section 10.6](0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)).

**Proof of an identity conflict** ([ADR 0012 section 10.6](0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)). A refused `IdentityDoc` of a pinned account that carries another PQ key is read only by `IdentityConflict::prove` (`crates/crypto/src/identity_records/identity_conflict.rs`), never by a verifier, and only with the keys the reader pinned (`AccountKeys`): steps 1 to 5 of the record check list, with the account check of step 5 done by compare and no hash (the record's `account_id` is the pinned account, and its identity key is the pinned key, byte for byte; its keys do not hash to its `account_id`, because its PQ key is foreign, so a recompute would refuse every conflict), then the classical half of step 7, the `XEdDSA` signature with a canonical scalar under the pinned identity key over the rebuilt `domain || layout`. A pin mismatch is required: a record with the pinned PQ key is no conflict and goes to the verifier. Step 6, the version rule, is skipped on purpose: under `pigeon.identity-pq.v2` no record of the account, at any version, may carry another PQ key. The ML-DSA-87 signature is required at its exact length and never checked. The result is a proof, never a verified record or a key to pin.

**Version rule** ([2.6.4, "The records"](#the-records-the-version-rule-the-merge-and-the-revoked-key): a record whose version is equal to or lower than the known one is refused, whatever its signatures). `u64::MAX` has no successor. The one exception, for `DeviceList` only ([2.6.4, "The records"](#the-records-the-version-rule-the-merge-and-the-revoked-key)): a list refused for its version still teaches its revocations (point 6 of the [merge list](#devicelist-keys-ids-and-the-merge) for contacts, [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write) for nodes). It stays refused as a record: the held version, ids and additions do not change.

##### Fields and caps

**Fields.**

- `IdentityDoc`: `account_id`, `version`, `identity_public_key`, `identity_pq_public_key`, `network_ids` (each 1 to 255 bytes, `NetworkId` in `crates/proto/src/identity_records/fields.rs`). No pointer field: the `DeviceList` and the per-device bundles are found from the `AccountId` (and the device id) under the swarm keys of [ADR 0014 section 2.3](0014-identity-record-transport.md#23-swarm-keys).
- `DeviceList`: `account_id`, `version`, the checkpoint `floor` (`u64`) and `compacted_count` (`u32`), and one entry per device authentication key the list still carries ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps)): the key, the device id (`1..=127`, libsignal) it was added under, listed or revoked, and `added_at` (`u64`), the version of the first list that listed the key, which a writer copies and never changes. A list carries every key ever listed except the tombstones its floor dropped (the [merge list](#devicelist-keys-ids-and-the-merge) point 7). Wire: `uint64 floor = 9`, `uint32 compacted_count = 10`, `DeviceEntry.uint64 added_at = 4`; signed layout (2.2): `u64 floor || u32 compacted_count` right after `version`, and `u64 added_at` after the state byte of each entry.
- `Profile`: `account_id`, `version`, `display_name` (UTF-8, untrusted), `bio` (UTF-8, untrusted, empty means absent), an inline **thumbnail** of the avatar and of the banner, and a **descriptor** of each original stored elsewhere. Every image is optional and independent. A thumbnail is WebP (the simple lossy form, RIFF with one `VP8` chunk) and declares its size, which must be exactly the slot's (avatar 192x192, banner 768x256). A descriptor holds the SHA-256 of the stored bytes, their exact length, the format (WebP only) and the declared size; no image byte is inline, and no code fetches or decodes an original yet. `pigeon-proto` checks only the declared fields (format, sizes, lengths, caps); decoding the images and checking that they match what they declare is the client's (the client's job on received images). A reader shows an original only if its bytes have that length and that SHA-256 (`pigeon_crypto::identity_records::profile::original_matches`); the publisher builds the descriptor with `image_reference`. The hash is plain SHA-256 of the bytes (a content address, not a signed message, so no domain).
- **Every record** (`IdentityDoc`, `DeviceList`, `Profile`; one shape and one implementation for the three) also carries `format`, `capabilities` and `extensions`:
  - `format`: the version of the record's signing domain, 2 (`pigeon.identity-doc.v2`, `pigeon.device-list.v2`, `pigeon.profile.v2`; [ADR 0012 section 10.2](0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions) V5). It is not repeated in the layout (one carrier): it selects the domain, so a changed format fails both signatures (AG1). Only format 2 is read (the [record check list](#signed-bytes-wire-form-and-the-receiver-order) step 2); the format never makes a record accepted before both signatures verified.
  - `capabilities`: capability ids, each at least 1, strictly ascending. An advertisement, never a requirement: a reader reads it only from a verified record (AG5), and keeps and ignores an id it does not know.
  - `extensions`: each an `Extension` of a `type` (at least 1), a `critical` flag and a `value` (opaque bytes, possibly empty), strictly ascending by type. An unknown type marked critical refuses the record (the [record check list](#signed-bytes-wire-form-and-the-receiver-order) step 3). An unknown non-critical extension is kept as opaque bytes: the record re-encodes to the received bytes and the rebuilt layout carries it, so it stays under both signatures.
  - The known ids and types are the registry of [ADR 0012 section 10.2](0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions) V23, empty today, so every id and every type is unknown.
  - **Writer carry-forward.** A writer copies every unknown capability and every unknown non-critical extension of the record it replaces, byte-exact, so an older device that publishes a new version never erases what a newer device of the same account published. The base is the held own record for `IdentityDoc` and `Profile`; for `DeviceList` it is the input of highest version among the kept, held and fetched lists, and on a tie the input whose rebuilt signed message is larger in byte order, so the result is deterministic. Every later extension definition is bound by it: a non-critical extension must stay correct when a device that does not know it re-signs it unchanged.
  - `DeviceEntry` carries no capabilities and no extensions (a design rule): the join per key (the [merge list](#devicelist-keys-ids-and-the-merge) point 3) must stay a semilattice, and opaque bytes have no join. A per-device fact goes in the device bundle (["The device bundle is not signed by the identity key"](#the-device-bundle-is-not-signed-by-the-identity-key)) or in a new domain version.

**Caps.** A record is at most 65 520 encoded bytes (`MAX_RECORD_BYTES`: the [ADR 0009 section 2.7](0009-data-plane.md#27-the-control-plane-message-cap-and-the-mailbox-blob-exception-built) cap less the 16-byte directory framing, so a record that decodes always fits the `record` field of a directory message), at most 64 networks per `IdentityDoc`, display name at most 128 bytes, bio at most 190 Unicode scalar values and 760 bytes (`MAX_BIO_CHARS`, `MAX_BIO_BYTES`; the byte cap is four times the character cap and is checked first, then the characters are counted with `str::chars`, never graphemes, because grapheme rules change with the Unicode version and two readers must agree on one signed record), at most 1 024 `DeviceList` entries per list (per list, not over the account's lifetime, since tombstone compaction, the [merge list](#devicelist-keys-ids-and-the-merge) point 7); per record, at most 32 capability ids (`MAX_CAPABILITIES`), at most 8 extensions (`MAX_EXTENSIONS`) and at most 4 096 bytes of extension values in all (`MAX_EXTENSION_BYTES`; an empty value counts 0). The image values (exact thumbnail sizes, byte and pixel limits of thumbnails and originals) are the picture table above, named constants in `crates/proto/src/identity_records/limits.rs`. A compile-time check proves that a record with every field at its cap fits in `MAX_RECORD_BYTES` (65 520) (a `DeviceList` entry is exactly bounded at 52 encoded bytes: its tag and one-byte length 2, the key 35, the device id 2, the revoked flag 2 and `added_at` at most 11) and that every count and length fits its layout prefix (the `u8` capability count, the `u8` extension count, the `u16` length of an extension value), so a final value that breaks the cap fails the build. **Size budget of the extras** (the bound of that check): `format` 12 encoded bytes, the capabilities 172 (32 ids of at most 5 varint bytes, with framing), the extensions 4 480 (the 4 096 value bytes and 48 bytes of framing per extension): 4 664 per record. The bio adds its 760 bytes and 12 bytes of framing to the `Profile`. The bounds are then `IdentityDoc` 29 172, `Profile` 47 539 and `DeviceList` at 1 024 entries 62 707 bytes (the 1 024 entries of 52 bytes, `floor` and `compacted_count` with generous framing, 24), all below 65 520.

**Text rule.** The display name refuses every control character (U+0000 to U+001F and U+007F to U+009F); the bio refuses the same set except the line feed U+000A. A program that prints a contact's text then cannot be made to rewrite a terminal with an escape sequence. Bidirectional controls stay allowed, since right-to-left scripts use them; a front end isolates the text it shows (FSI and PDI). There is no normalisation rule: the bytes are signed as they are. The rule and the caps run in the `pigeon-proto` decoder and in the encoder, before any signature, so a node that runs the decoder enforces them too, and a record that breaks them is refused with no signature run. A bio that is empty is absent: an explicit empty field, a repeated field and a field out of order fail the strict re-encode like any other default.

**Writer and reader of a `Profile`.** The writer (`pigeon_core::profile_record::sign_own_profile`, called by `Messenger::publish_own_profile`) runs every check that needs no signature first: each thumbnail goes through the received-picture check of ADR 0017 section 2.4 (which refuses a container with an `EXIF`, `ICCP` or `XMP` chunk, so no camera metadata is signed), then the record rules (caps, text rule, critical extensions). The version is the held own version plus one, the unknown capabilities and non-critical extensions of the held profile are carried forward, and the signed bytes are kept in the profile file before the first request leaves, so a resend sends the very bytes (both signatures are randomized, and a second signature over one version is a fork to every holder of the first). When a node answers `STALE` (another device of the account published a version at or above this one) the writer reads the profile the node holds, verifies it with the own keys, holds it as the accepted profile and returns a typed error; it never overwrites a profile it did not see, and the caller applies the edit again on top of the adopted one. `UNKNOWN_ACCOUNT` is one typed error and no retry. The reader (`pigeon_core::profile_record::read_contact_profile`, called by `Messenger::fetch_contact_profile`) is the one path from served bytes to a profile a front end shows: the bytes identical to the held ones change nothing and run no signature; otherwise the record cap, the strict decode, the format, the caps and the text rule run, then the account of the record must equal the account of the contact, then the version must be above the held one, and only then both signatures are checked over the rebuilt bytes, `XEdDSA` first. The keys are the ones the stored contact record pins, never a key from the profile or from a served document. Only a verified newer profile replaces the held one, in one compare-and-swap; a refused record changes nothing. The pictures are checked after the signatures, and a picture that fails is dropped with the record kept. A held profile is shown only after it was verified with the pinned keys: the read of one profile and the list of message requests verify it at every read, and the contact list verifies it once for the same stored bytes in an open account and again when one byte of the profile or of the contact record changed (ADR 0028 section 2.9). Not built: the original pictures themselves (the references stay in the record; the bytes need the M2 storage) and the second-source fetch of the profile of a first-time reader, which the multi-node fetch work closes, before Gate M2, as it closes residual R9 of ADR 0014 (a node that withholds a newer record can show an older one only until a newer one is fetched, because the held version never goes back).

##### `DeviceList`: keys, ids and the merge

**Devices keyed by key, ids reused.** A tombstone per device id would limit an account to 127 device ids for its whole life, so:

1. The tombstone is on the **device authentication key**. A revoked key is never valid again, under any id: `add` refuses a key that the held list holds in any state (active, standby or revoked), the own-list planner refuses the first listing of a key the own observed set holds in any state (a linking's A9 or a recovery's listing: `DeviceKeyKnown`, nothing signed), and verification refuses a list with the same key twice. A tombstone a floor dropped is still a revocation (point 7.2); the key it named is forgotten, and an addition that names it again is a new listing (point 7.8).
2. A device id is **reused** once its holder is revoked: `add` refuses only an id that an active key holds.
3. The merge is a join **per key**: the entries of one key in two lists join to (the smaller device id, revoked in either). Minimum and logical or are semilattices, so their product is one: the merge is commutative, associative and idempotent, and a revoked key stays revoked in every merge. **Pinned keys:** a contact's reloaded list (point 5) can hold a key in a third state, pinned, never on the wire. The join of one key keeps the smallest id of all sides, revoked ones included; it is revoked if either side is; otherwise it is listed if a listed side carries that smallest id, and pinned if not (listed at x joined with pinned at x is listed at x, in both orders). It is the image of (smallest listed id, smallest pinned id, smallest revoked id), so it is still commutative, associative and idempotent (proptest `the_entry_join_with_pins_is_a_semilattice`). So a pin is **lifted** only by a newer list the join takes that lists the key live under an id at or below the pinned one, and the key is then listed under that id: exactly the state the joined list held before the reload. Another pin never lifts it. **Under floors** the join also takes the larger floor, the smaller `added_at` of each key and the revocations a floor implies, and drops the tombstones below its floor (point 7.3).
4. **Which key holds an id** is computed when the set is read, never stored: among the keys that carry the id and are not revoked, the largest (byte order) is **active**; the others are **standby** (two devices linked concurrently under one id). A standby key is valid for nothing; the device sees it, revokes its own key and links again. Because the view is a function of the merged set, it does not depend on the order of merges, and a revoked key is never active. A pinned key (point 3; only in a contact's reloaded list) takes part in the choice of its id and never holds it: if the largest live key of an id is pinned, no key holds that id (fail closed), and a pinned key reads as standby. A pin counts as an entry for every cap and room check. **Contacts join and never replace**: a verifier that holds a list for the account passes it to `VerifiedDeviceList::verify(bytes, keys, Some(&known))`; the received version must be higher, and the result is `known ⊔ received` with the received version. An owner device may publish a higher version that did not see a revocation yet (a list that was never merged); replacing the held list with it would bring the revoked key back. Test `a_contact_joins_a_newer_unmerged_list_and_never_gets_a_revoked_key_back` (v4 with V3 revoked, then an unmerged v6 that lists V3), with the replacing result as its control. **An owner device adopts and never joins.** Its held own list is the `DeviceList` of its own records ([ADR 0025 section 9.10](0025-device-linking-bundle.md#910-the-new-device-after-the-reply)). Besides the keeps of gated operations ([ADR 0027 section 10](0027-own-device-list-change-notice.md#10-values-and-stored-forms-of-the-notice)), that list is replaced only by a list a node served on a learning fetch (the re-check of the own list, [ADR 0027 section 8](0027-own-device-list-change-notice.md#8-open-points) O1, the fetch of an own-device send and the one receive-side fetch of an own-account message), never by a list attached to a message nor inside an own-list publication, linking or recovery. It is replaced only when, in this order: the profile holds confirmed own records and no offered key ([ADR 0025 section 9.9](0025-device-linking-bundle.md#99-step-3-the-reply-and-step-4)); its own key is not revoked in the observed set; the served version is above the held one; the held list joined with the served one is the served one (point 3); the served list lists the own key as the active holder of its listing id; and both signatures verify. The replacement is a compare-and-swap in the transaction of the observation of that list (ADR 0027 §2.2 step 4); the `IdentityDoc` is not replaced. Any other served list teaches only through the observation step, which may refuse a key and never admits one. A message from a sibling the held list does not name is refused, fail closed; such a refusal triggers at most one learning fetch per profile open, after which the message is opened once more.
5. Entry margin: the entry cap (1 024 entries per list, each 43 bytes in the signed layout) instead of 127 ids; at most 127 devices are active at once. Tombstone compaction (point 7) makes it a cap per list: a writer that needs room drops the tombstones below a new floor. **At the cap** (enforced: `DeviceSet::add` and `DeviceSet::merge` return `RecordError::DeviceListFull`): a key is added only through compaction (point 7.4), which refuses with `DeviceListFull` when no tombstone can be dropped, and an owner merge whose union passes the cap is refused, but a **revocation still works and can be published**: it sets the flag of an existing entry and adds none, so the list stays at the cap and is signed as v+1 as usual. A contact whose join would pass the cap keeps its list and applies the tombstones of the received one by point 6.3 (a revocation it has room for is never lost; a key past the room stays unknown, and no later list can make it active, because at the cap every join with a new key takes this fallback again, and this holds across a restart, see point 5); it adds no listed key (an addition it cannot hold is not trusted). **Across a restart** the joined list is rebuilt, not re-derived: a contact stores, beside its newest signed list and its revoked set, the **allowed pairs** (the active keys of the joined list that the newest list lists under the same id) and the **pinned pairs** (every other live key of the joined list, under the id the joined list holds it), as the reload guard of the contact record (store format 6), made by `VerifiedDeviceList::reload_state` from the joined list and the newest list (no caller names a set), exactly when a rebuild from the newest list and the revoked set alone fails or differs from the rebuild with those pairs (a standby key alone makes them differ, although the plain rebuild then admits no more than the joined list; the rebuild with the pairs also takes the stored floor, count and `added_at` values of point 7.7, so a floor or an `added_at` the newest list does not carry makes them differ too). The load rebuilds the list from them (the allowed pairs listed, the pinned pairs pinned by point 3, the revoked keys applied), so a restart admits no more than the joined list did, frees no room (a pin counts for the cap) and never undoes a revocation. A joined-active device the newest list omits (or lists under another id) stays pinned, unusable, until a newer list the join takes relists it at or below its id (availability only, fail closed).
6. **Contacts learn the tombstones of a list below the one they hold** (the client side of [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)). Point 4 joins only a **newer** list, and the version rule refuses the others before any signature. So a verifier loses a revocation that reaches it late: it holds v6 from an owner device that never saw v4, then v4, which revokes key K, arrives; `verify` answers `NotNewer`, and K stays the active holder of its id for that verifier (it keeps encrypting to K and accepting K's messages) until a merged v7 reaches it, which may be never. The rule applies to every verifier that holds a list: a contact, and an owner device for its own account. An owner device reads the holder of a device id of its own account by the same rules: a key that a full list revoked by its floor is no holder (point 7.2), whichever own list still lists it.
   1. **Which lists.** Every `DeviceList` the verifier receives, on any path: a fetch from any node, each answer of a fetch that asks several nodes, a relay, a bridge. A version above the held one goes to `verify` (point 4); a version equal to or below it (lower, equal and identical, or an equal-version fork) goes to the stale step. A fetch that asks several nodes passes **every** answer on, the lower ones included; keeping only the highest answer would drop the revocation (the client form of ADR 0014 O7).
   2. **The stale step** is the node's rule of [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write) and the same code (`new_tombstones`, `with_tombstones`): canonical decode, key forms and the account, with no signature; the format ratchet of [ADR 0014 section 2.9](0014-identity-record-transport.md#29-replay-and-rollback-version-floors) (AG6), applied by the client to the signing-domain version it holds for the account (the client floor is the one that counts for a reader): a list in a refused format teaches nothing; then the **new tombstones**: keys the list revokes that the held list has as not revoked, and keys it revokes that the held list lacks, while the held list has room under the 1 024-entry cap, in ascending key order. If there is none, nothing is learned and **no signature is verified**: a replay, an identical copy of the held version or an already learned list costs a decode and map lookups. Otherwise both signatures under the keys of ["Which keys verify"](#which-keys-verify-the-identity-conflict-the-version-rule) (`XEdDSA` first, ML-DSA-87 only if it passed); a failure teaches nothing. The result is the held list with only those tombstones applied: a held key is marked revoked and keeps its id, an unknown key is added as revoked under the list's id. No listed key, no addition, no id and no version of the stale list is taken. Under floors the new tombstones also hold the revocations the stale list's floor implies, and the result takes the larger floor and count (point 7.6). A pinned key of the held list (point 3) is read as listed, both for the check that finds nothing new and for the result: a stale tombstone of a pinned key is new (it revokes a live key), a pin counts for the room, and the stale step never lifts a pin (every pinned key it does not revoke stays pinned; one view, `PinnedView` in `crates/crypto/src/identity_records/device_list/reload.rs`, serves every such site).
   3. **A list that revives a key** (the `CONFLICT` list of [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)). A contact does not refuse it: point 4 joins, so a newer v6 that lists K (revoked in the held v4) and revokes J leaves K and J revoked, with v6's additions and version. The client keeps a `VerifiedDeviceList`, not the node's `DeviceListJoin`: `DeviceListJoin::accept` refuses such a list and keeps its floor, which a node needs (it serves the stored bytes, and its answer makes the publisher merge) and a contact does not (joining also gives it v6's new devices). **Exception at the cap:** the cap fallback of point 5 (`with_revocations_of`, `crates/crypto/src/identity_records/device_list/merge.rs`, called by `join_known`) applies the received list's tombstones by the rule of the stale step (2), so a revocation the contact has room for is never dropped, also one for a key the held list lacks. A fallback that marked revoked only the keys the held list has would drop that tombstone even with room for it, and a later newer list that lists that key, with a union under the cap, would then make it active for the contact although a verified list revoked it (reachable only near the 1 024 entries of a list, with a fork). The pins of the held list count for the cap decision and the room, and go through the same view as in the stale step (2): a tombstone of a pinned key revokes it, and the fallback never lifts a pin, even when the received list lists the key under its id. The fallback learns the revocations a floor implies as the stale step does (point 7.6).
   4. **Both orders** (v4 revokes K and lists J; v6 lists K, revokes J and never saw v4). v4 then v6: the join is v6 with K and J revoked. v6 then v4: the held list stays v6, K is learned from v4, K and J are revoked. The revoked set is the same in both orders, also when one of the lists carries a floor that implies a revocation (point 7.6; test `the_stale_step_learns_the_revocations_a_floor_implies`). The active set can differ only by the additions of the lower list, which the stale step does not take (a delay for a new device, never a revival); the merged v7 (ADR 0014 F6) closes it.
   5. **Sessions and messages of a key that becomes revoked.** In the same SQLCipher transaction that stores the updated list, the client deletes every libsignal session record under that key's address (`device_address(account, key)`, ["The device address"](#the-device-address)) and every write grant that key gave, in every network (`revoked_keys::delete_rows_in` of `pigeon-store`, for the sessions, the grants and the copies below, [ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules)), and drops the outgoing copies queued for that device (they are not sent to another device). The cost of that deletion follows the rows the account holds, never the length of the list: the names of the account are listed once for each family, a key that holds no row costs no store call of its own, a key that holds one costs the deletion in the families that hold it and in no other, and the finished records of the outbox are pruned once for all keys. A list of 1 023 revoked keys from an account with no row costs the same six store calls as a list with one. What a key that holds a row adds, and how many can, is in [ADR 0028 section 2.10](0028-where-rules-and-ports-live.md#210-the-local-chat-history), "Outside the measured figure". From that commit nothing is encrypted to the key (a send goes only to the `active_device` holders, and ["The device address"](#the-device-address) makes a new holder of the id a new address), and a message from it is refused: a message is accepted only from a device whose key is the active holder of its id in the held list (an address the held list does not name is accepted only from a session-starting message, judged by the records it carries with no node lookup, the [decrypt-then-bind list](#decrypt-then-bind) and the decision row "Sender records in the first message" of [2.6.6](#266-decision-rows-of-the-identity-records-and-the-first-message); any other message from it is refused; a message names its sender only once a `DeviceList` a node served in this open of the profile confirmed the device, [CB1 rule R4](#the-bound-reply-session-cb1)). The check uses the sender's address before decryption when the address is known, otherwise right after, and a session that the message created is deleted with it. So a `PreKeySignalMessage` that names the revoked address is refused too, although libsignal would accept it (it checks only the identity key, which every device shares). This refusal binds an honest or locked revoked device only: messages are not signed by the device key (except the CB1 binding of a session-starting message, the [CB1 rules](#the-bound-reply-session-cb1), which refuses a first message under another device's id) and every device shares the identity key, so a revoked device whose identity key is in an attacker's hands can name another device's address on a later message of a session it holds; that limit is [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write) "What authorization does not give". A refused message is not shown or acknowledged. Messages accepted before the commit stay as they are: a `DeviceList` carries no revocation time, so they cannot be judged after the fact. A row that a damaged or restored file holds under a revoked key is deleted by a sweep that runs once in each open of the profile. The own account is swept at the open. A contact is swept before the first use of a session, a queued copy or a received grant of that account; every contact is swept before the first receive and before the received grants are listed for a new device; and the rest are swept one account at a time while the profile has nothing else to do (`crates/sdk/src/profile/directory/contact_sweep.rs`). The unlock does not wait for the contacts, because the number of accepted contacts has no cap. A sweep that fails is the error of the send or the receive that asked for it, which then does nothing, and the next one tries again. So no stored row of a contact is used before the sweep of its account. The refusals of this point do not depend on the sweep: they read the held list.
   6. **What the user sees.** The safety number does not change (the identity key is the same), so sending is not blocked and no verification warning appears. In the conversations with that contact, the user sees one system notice for each kind and contact, with a count; it stays until the user acknowledges it, and being shown is no acknowledgement. The notice of the kind "removed" says how many devices were removed and that their messages are no longer accepted; it is the same whether the revocation came in a newer list or was learned from a stale one. The notice of the kind "added" says how many devices were added, and not who added them: a new phone and a thief who holds the seed look the same. **The notices a contact keeps:** a notice that names a device (its id and key) exists only for a key that the stored contact record holds as revoked, a tombstone of its revoked set. In every transaction that writes the record (a newer list, the stale step, the cap fallback, a commit on the unchanged contact), after the new notices are raised, every pending notice of a key that the new record no longer holds (a tombstone a floor dropped, row D22 of ADR 0025 Appendix A, or a live key a floor revoked, which leaves no tombstone, point 7.2, raised in that commit) leaves and is counted in **one aggregate notice** of that contact: a count n of removed devices (at least 1, saturating at the `u32` maximum), with no device id and no key; a contact has at most one. The notice does not name the device to the user, so the count loses nothing shown. Bound, by construction: at most 1 024 notices that name a device (`MAX_REVOKED_KEYS`, the cap of the revoked set) plus the aggregate and the count of the added devices, 1 026 per contact; `ContactDeviceNoticesFull` stays as a check that no write reaches, so the notices never refuse a revocation or a list. **The added devices** are one count of that contact (at least 1, saturating at the `u32` maximum) with the time of the last addition, and no device id and no key. The count has a place of its own, so an addition never pushes out a removal, and it goes down only when the user acknowledges it: a device that is added and then removed gives one line of each kind, both true. The user is shown at most two lines per contact: the removed devices, with the number of the named notices and of their aggregate together, and the added devices. A line is taken back by value, once, and by one rule for both kinds: the acknowledgement removes the notices it counted and subtracts the count it was shown, a count is deleted at 0, and the line of the other kind stays, so a change that came between the read and the acknowledgement stays pending. A shown count above the stored one is **stale** (an earlier acknowledgement took it) and removes nothing from that count, so a count taken back a second time takes no newer change while fewer than that count have come since. Limit: a program that lists one contact twice and takes both lines back can end as many unseen changes as the second line counts without a name; so a program keeps one list of a contact and lists again after each acknowledgement. **When an addition is counted:** in the transaction that stores a verified list, for each key that is live in the new joined list (active or standby) and that the held joined list, the one read for the compare-and-swap, holds in no state (every case: ["When an addition is counted"](#when-an-addition-is-counted)). The wording belongs to the UX design. The refusal of a revoked key (points 5 and 8) applies to sessions and messages **labelled with that key**; it does not apply to a stale first message under an id that a new device now holds, which is labelled with the new holder's key; such a message fails the CB1 binding and is refused (["What a device id proves"](#what-a-device-id-proves)).
   7. **Cost.** No signature work when nothing is new. A list with a new tombstone costs at most one dual verification, once; after it is learned, every replay is nothing new. A forged tombstone costs one `XEdDSA` verification, as a forged newer list does. Residual (LOW, as on the node): a node or relay that holds a genuine stale list whose tombstone the client has not learned can corrupt its ML-DSA signature and make the client spend one ML-DSA-87 verification per answer, bounded by the fetches the client itself makes.
   8. **Timing.** A client refuses a key from the commit of the **first verified list that revokes it to reach that client, whatever its version** (the client form of "refused throughout", [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)). No client can refuse a key for a revocation it was never given; the merged list (ADR 0014 F6) and the reconciliation of ADR 0014 O7 bound how long that lasts.

   **Code.** A stale step on `VerifiedDeviceList` next to `verify` (outcomes: nothing new, learned with the held list at its version, not stale), sharing `new_tombstones` and `with_tombstones` with `DeviceListJoin::learn_from_stale` so nodes and clients run one code; and the cap fallback of `verify` through the same rule (point 6.3).
7. **Tombstone compaction: a signed checkpoint floor** (the reasons are in 2.6.1, "Tombstone compaction"). Without it the entry cap of point 5 is a lifetime cap: tombstones are never pruned, so a long-lived account, or a web client whose storage is cleared and links again, runs out of entries. A list may stop carrying the tombstones of the keys first listed below its **floor**; its floor still revokes them. The checkpoint is part of the `DeviceList`, not a record of its own: a separate record would add a kind, a domain, a swarm key and a fetch path that a reader could miss.
   1. **Fields and canonical form** (["Fields and caps"](#fields-and-caps)): `floor`, `compacted_count` and, per entry, `added_at`, all under both signatures. A writer copies `added_at` from the list it read the entry from and never changes it; a new key gets the version of the list that adds it. Refused at step 3 of the record check list, before any key check, hash or signature, so the work is linear in the record bytes: an entry with `added_at` 0 or above the list's version; a `floor` above the version; a `floor` of 0 with a `compacted_count` that is not 0, and the reverse; a revoked entry whose `added_at` is below the floor (the floor already revokes it: carrying it would be a second encoding of one state). **A held state is read back with these rules except the two version bounds:** the bounds "`added_at` at most the version" and "`floor` at most the version" bind a signed list, whose version and checkpoint come from one writer; a holder's join keeps the version of the highest list it took whole (a node: the highest accepted list; a contact: its held list), while its floor, its tombstones and their `added_at` may come from a verified list above that version (a list refused as `CONFLICT` at a node, [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write); the cap fallback at a contact, point 6.3; the larger floor of point 7.6). So the node's stored join ([ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)) and the contact store (point 7.7) refuse on read an `added_at` of 0, a `floor` of 0 with a `compacted_count` that is not 0 and the reverse, and a revoked entry whose `added_at` is below the floor, and accept a `floor`, or the `added_at` of a revocation learned from such a list, above the stored version (the node's served view stays bounded by the version, [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)). No bound replaces them: every such value was signed by the account in a list that verified, and the stored version is not raised by a lesson; a value that only a write to the holder's own storage can set is the case of [threat model section 2.8](../security/threat-model.md#28-someone-who-can-write-to-the-nodes-own-disk).
   2. **Meaning.** A list L with floor F revokes every key k with `added_at(k)` below F that L does not list. The revoked set of L is its tombstones and these implied revocations. Every rule that reads "a verified `DeviceList` revoked K" ([2.6.4, "The records"](#the-records-the-version-rule-the-merge-and-the-revoked-key); rows D15, D19, D21 and W1 of [ADR 0025 Appendix A](0025-device-linking-bundle.md#appendix-a-device-and-grant-states); the observation step of ADR 0027; the delete of G11; the node's purge of the bundle, the pool and the intro queue) counts an implied revocation like a tombstone. The `added_at` of K comes from a list that lists K (the held list, or the other side of a join), so a verifier decides an implied revocation against a list it holds. One function decides it, `DeviceSet::revokes` (`crates/crypto/src/identity_records/device_list.rs`); no path reads the floor by itself. **The offered-key failure rule** (ADR 0025 section 9.9, "The A9 failure rule") asks it too: a key that a failed linking recorded counts as revoked by a list that no longer holds it when `DeviceSet::revokes` says so with the `added_at` the kept list gives the key. The same rule decides whether the target of a revocation is revoked by the served list already, whether a served list shows a revocation that a lost answer left unconfirmed, whether the key of a recovery is revoked, and whether a served list revokes this device's own key for the adoption of a list. So a full list that dropped such a key never stops the own device from signing, and a key that no list holds, or that the floor does not cover, is never treated as revoked. **The own holder** (point 6) asks it too: the holder of a device id of the own account, the grants sent to a sibling and the rows of the own devices treat a key as revoked when the kept list or the observed set revokes it, by a tombstone or by its floor, with the `added_at` of the list that names the key (the kept list or a list that a node serves); a key listed at or above the floor is not revoked by it. So a key that a floor revoked is no holder while the kept list still lists it (adoption is blocked) and when a node serves an old list that lists it. **A list this device signed that dropped a key below its floor** names the key no more, so the `added_at` of the key is read from every list of the call, from the kept list and, for the own key of this device, from the observed set. An unconfirmed recovery has no observed set, and a restart forgets the lists of the call, so for the own key one more bound stands in: this device keeps no list without its own key but one that revokes it, so a kept list with a floor `F` that holds no entry of the own key dropped it below `F`, and the key was first listed at `F - 1` at the latest; a list revokes the own key by that bound only when its floor is `F` or above. A kept list with no floor and no entry of the own key is not a list this device signed: it is local corruption and revokes nothing.
   3. **The join under floors** (point 3: a contact's join, the node's `DeviceListJoin`, the owner's join of the kept, held and fetched lists, the cap fallback): the floor of the join is the larger floor; a key is revoked when either side revokes it, by a tombstone or by its floor (a side Li lacks it and its `added_at` is below `floor(Li)`); the `added_at` of a key is the smaller of the sides; the join drops every tombstone whose `added_at` is below its floor (a node's join keeps a tombstone of its served list until the served floor covers it, [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)), so the result is canonical and the equality "the held list joined with the served one is the served one" (point 4, row D17) compares one form; `compacted_count` of the join is the larger count, with nothing added: a lower bound of the tombstones the account dropped (a join that drops tombstones one side carries, and two compactions on two forks, add nothing), so the join stays a semilattice and an honest merge is never refused for its count (adding the join's own drops would count a drop twice when the newer side had already counted it, and the next honest list would be refused). Over lists that agree on the `added_at` of each key (every honest list, since a writer never changes it) the join is still commutative, associative and idempotent (proptest `the_join_with_floors_is_a_semilattice`), and the revoked set does not depend on the order.
   4. **When a writer compacts.** Only for an addition that would pass the cap (linking A9, a recovery listing K′; no new value is introduced): the gated signer sets the floor to `max(kept, held, fetched)`, the version of the base of its join ([ADR 0025 section 9.9](0025-device-linking-bundle.md#99-step-3-the-reply-and-step-4)), and not to the new version, so a key that a concurrent fork added at the base or above survives; it drops every tombstone whose `added_at` is below that floor and adds their number to `compacted_count`. If nothing can be dropped (every entry is live, or every tombstone is at or above the floor) or `compacted_count` would pass `u32::MAX`, the addition is refused with `DeviceListFull`, as at the cap before. A revocation at the cap adds no entry and never compacts. One function compacts, `DeviceSet::add_compacting` (`crates/crypto/src/identity_records/device_list.rs`), and every gated signer reaches it through `sign_own_list`; a floor is never lowered.
   5. **Rollback across the checkpoint.** A verifier that holds floor F:
      - a list at or below the held version goes to the stale step (point 6): it only teaches, and a key it lists live is never taken, so an old list that lists a compacted key revives nothing (test `a_rollback_to_a_list_before_the_checkpoint_revives_nothing`);
      - a newer list whose floor is below F, or that omits a held tombstone whose `added_at` is at or above its own floor (it drops a tombstone without a checkpoint), or whose `compacted_count` is below the held count: a node refuses it as `CONFLICT` and learns its tombstones by the rule of [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write), keeping its floor. **At a node these three checks compare with the served list** (the highest accepted list: its floor, its `compacted_count` and its tombstones), never with what the join learned from a stale list or a list refused as `CONFLICT` (a higher floor and count, a tombstone the served list does not carry): the publisher fetches the served list and cannot learn those, so a check against them would refuse every list of a device that never saw the teaching list for as long as the device that signed it stays away. The revival check (next bullet, and [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)) still reads the whole join, so no learned revocation is undone, and the join keeps the larger floor and count. Tests `a_device_that_never_saw_a_conflict_list_is_accepted_after_its_lesson`, `a_device_that_never_saw_a_stale_list_is_accepted_after_its_lesson`, `the_rollback_checks_compare_with_the_served_list_after_a_lesson`; an owner device does not adopt it (row D17: the served floor is at or above the held floor, and the join under floors is the served list); a contact joins it (point 7.3), so the held tombstone and the held floor stay and the key stays revoked;
      - a newer list that lists a compacted key again under its original `added_at` (below F) is revoked by the held floor: it arrives revoked at a contact, and is a revival, so `CONFLICT`, at a node.
      A verifier that holds only a list from before the checkpoint is updated by the checkpoint itself: every held key the newer list omits with an `added_at` below its floor becomes revoked (rows D15, D19 and D21 by omission).
   6. **The stale step and the cap fallback** (points 6.2 and 6.3; node and client, the same code) learn implied revocations too: the new tombstones of a stale list are its tombstones, as before, and the held live keys whose `added_at` is below the stale list's floor and that it omits. Signatures are verified only when one of them is new, so the cost of point 6.7 is unchanged. The result takes the larger floor and the larger `compacted_count` and drops the tombstones below its floor; no listed key, id, addition or version of the stale list is taken.
   7. **Retention.** Every holder keeps its state under its floor, in the commit that raises it (row D22 of ADR 0025 Appendix A): the node's join (stored layout `0x02`, [ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write)) and the floor rows of every dropped key ([ADR 0014 section 2.10](0014-identity-record-transport.md#210-what-a-node-stores-and-for-how-long); a bundle of a dropped key is refused, because the key is not listed); the contact store (its revoked set and its pairs carry `added_at`, and the record the floor and the count, in store format 6) and the contact's notices of the keys the floor drops, which are counted in its aggregate notice (point 6.6); the own observed set and the fixed anchor T (ADR 0027 §2.10). A dropped key is `absent`: it is never active again except as a new listing.
   8. **What it does not change.** A seed holder can list a compacted key again with a new `added_at` at or above the floor. That is a new listing, accepted as a new key, as a revoked device that holds the seed can already authorize a new key of its own ([ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write), "What authorization does not give"); the own-device notice raises `DeviceAdded` (ADR 0027 §2.10). Disagreeing `added_at` values for one key, and concurrent compactions on two forks (then `compacted_count` is a lower bound), need the seed as well and are covered by ADR 0027 R1 and R2; no residual is added. **Availability, fail closed** (not a residual, like the standby state): a key added on a fork that the compacting device never saw, with an `added_at` below the floor, arrives revoked (test `a_key_added_below_the_floor_on_an_unseen_fork_arrives_revoked`); that device links again.

##### When an addition is counted

An addition is a device key that is live (active or standby) in the joined list that is stored and that the held joined
list holds in no state. The first list of an account is the baseline: there is nothing to compare it with.

| Case | What the user is told |
| --- | --- |
| The first list of an account; the list of a contact that was deleted and added again; the list of a message request that returns | nothing |
| The same list again, an older list, a fork | nothing added: the stale step (point 6) takes no addition |
| A key this device knows: pinned and then listed, on standby and then active, omitted and then listed | nothing |
| An addition that the entry cap refused | nothing, until a list is held that takes it |
| A key that arrives revoked and was never known | the line of the removed devices only |
| A revoked key that is listed again | nothing: it stays revoked |
| A key that a floor dropped, listed as a new one | one addition: it is a new key (point 7.8) |
| Several new keys in one list | their number, in one write |
| Devices added and removed in turn | both counts grow; the record stays under its bound |

A contact that was deleted and added again starts from a new baseline because the tombstone of a contact keeps its
revoked keys only: to keep the live keys would keep data that the user deleted.

The verified mark speaks of the identity keys, and those are the keys that signed the new list, so an added device
neither removes the mark nor blocks a send; the mark never said that only the contact holds them.

##### The device address

The libsignal address name of a device is

```text
hex(AccountId) "." hex(SHA-256("pigeon.device-address.v1" || device_auth_public_key (33)))
```

(`crates/crypto/src/address.rs`, `device_address`; the hash prefix is registered in [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4), A13). A new device under a reused id is a different address, so no session opened with the revoked holder can be found for it: the sender finds no session, libsignal refuses to encrypt (`SessionNotFound`), and a new session is started from the new device's bundle. The names are not libsignal service ids, so libsignal leaves addresses out of the message MAC (`SignalMessage::serialize_addresses`, `rust/protocol/src/protocol.rs`); the address only selects the session, and nothing on the wire changes.

The peer of a device-bound session is a `RemoteDevice`, which only `VerifiedDeviceList::active_device` makes (the active holder of an id in a verified list): `Session::initiate_to_device_with_registration_id` and `UnboundFirstMessage::bind`; every session refuses a `PreKeySignalMessage` in `Session::decrypt` (`BindingRequired`), so a first message goes through `PendingFirstMessage::bind`. There is no constructor that names a peer by account and device id only: every session is made through `RemoteDevice`, so an id that is reused is always a different address.

##### What a device id proves

A first message is authenticated by the account identity key and names a device id: the `Envelope` carries the sender identity and the device id, never the device key. The receiver is given the `RemoteDevice` of the **current** holder of the claimed id (`Inbox::begin_first_message`, then `PendingFirstMessage::bind`, in `crates/core/src/inbox/first_message.rs`); the device key only labels the receiver's session slot and is not on the wire. Every session-starting message carries a binding signed by the sending device's authentication key, verified under the key of the current holder of the claimed id (the [CB1 rules](#the-bound-reply-session-cb1)). A first message sealed by the revoked earlier holder of a reused id is therefore **refused**, not attributed.

No message is signed by a device key except that binding, so the device id in a received message is a claim that selects a session slot, never proof of which device wrote. **A client never uses the device id of a received message as an authorization** (a permission, a membership, a handle claim): those rest on the account or on signed records. The safety number, the conversation, the author line, delivery receipts and read state are per account.

##### The device bundle is not signed by the identity key

The bundle a device publishes in the swarms ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps): `device_id`, `registration_id`, signed prekey, Kyber prekey, one-time prekeys) gets no Pigeon identity signature and no domain. A client uses a bundle only for a device id that is active in a verified `DeviceList`, and only if the bundle's identity key equals the verified `IdentityDoc`'s (both checks belong to the change that fetches bundles); the session is opened with that `RemoteDevice`, so a reused id gets a new session (["The device address"](#the-device-address)). The identity key keeps signing only the messages of [section 2.2](#the-table-of-records-and-domains) and the libsignal prekeys of check (b) of [section 2.2](#why-no-domain-collides-the-check-in-full). The reasons are the bundle list of [2.6.1](#261-identity-records) (points 1 to 3).

#### 2.6.5 The first message and the bound reply session: values and rules

The records of the first message are those of 2.6.4; the reasons, the options that were weighed and the residuals are in
2.6.2 and 2.6.3.

How a session starts and how it becomes two-way. A message that starts a session carries the sender's signed `IdentityDoc` and `DeviceList`, so the receiver verifies them with no node lookup. A device-bound session starts only with a binding signed by the sending device's authentication key (construction CB1, ["The bound reply session CB1"](#the-bound-reply-session-cb1); CB1 ships in v1). The reasons, the options that were weighed and the residuals are in 2.6.2 and 2.6.3 of this ADR. Two named exceptions: the linking provisioning is a session start with its own rules ([ADR 0025 section 9.7](0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload), [ADR 0025 section 9.9](0025-device-linking-bundle.md#99-step-3-the-reply-and-step-4)), and a seal-only first message carries no binding ([ADR 0022 section 2.6](0022-account-seal.md#26-client-side-rules)).

##### The records in the first message: frame, sizes, bucket

The records travel **inside the padded Signal plaintext**, never in clear in the envelope, and a typed decrypt-then-bind step (the [decrypt-then-bind list](#decrypt-then-bind)) separates the unverified plaintext from the verified session. The envelope header stays in clear (`crates/core/src/envelope.rs`, version 2: a version byte, the sender's 33-byte identity key, the sender's 32-byte `pq_key_hash` claim, the sender's device id; 67 bytes before the ciphertext). The claim is the `pq_key_hash` of the sender's PQ key, except in the one reply of a temporary linking identity, which has no PQ key and writes 32 zero bytes; the linking handler refuses any other claim there, after the decrypt ([ADR 0025 section 9.9](0025-device-linking-bundle.md#99-step-3-the-reply-and-step-4), A2). Padding stays inside the encryption ([ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), `crates/core/src/padding.rs`).

**Version rule of the envelope header.** The first byte of the envelope names its layout, and a reader accepts exactly one layout (`ENVELOPE_VERSION` in `crates/core/src/envelope.rs`; any other byte is `EnvelopeError::UnknownVersion`). The adapted sealed sender (designed in milestone M2.4, built in milestone M2.8) replaces the clear sender fields with a sealed form under a new value of that byte, in place: it leaves no reader of layout 2 behind. No node changes with it, because no node reads the header: a node stores, replicates, counts against a quota and checks the write proof of the whole blob as opaque bytes (the proof signs the `SHA-256` of the blob, [ADR 0021 section 2.5](0021-mailbox-write-permission.md#25-the-write-permission-of-a-mailbox)), and its only size rules are the cap `MAX_BLOB_BYTES` (256 KiB) and, in the intro queue, the floor `MIN_INTRO_BLOB_BYTES` (one byte above the smallest bucket). The readers and builders of the clear header are in `pigeon-core` (`Inbox::peek_sender`, `Inbox::starts_session`, `Inbox::open_established`, `Inbox::begin_first_message`, `outbound.rs`) and in `pigeon-sdk` (the receive path `open_once` and the linking envelopes of [ADR 0025 section 9.7](0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload)); in the sealed layout they read the sender fields after unsealing, so step 1 of decrypt-then-bind below runs on the unsealed fields. **Size budget:** a blob of the largest bucket holds the header, the largest padded plaintext (`MAX_PLAINTEXT_BYTES`, 258 048 bytes) and the libsignal overhead, which `crates/crypto/tests/it/session.rs` bounds at 2 048 bytes for a session-starting message and for a ratchet message. The header of any layout is therefore at most `MAX_BLOB_BYTES` (262 144) minus 258 048 minus 2 048, which is 2 048 bytes; layout 2 uses 67 and leaves 1 981. A sealed header larger than 67 bytes takes the same number of bytes from the headroom of every smaller bucket, and the sealed sender design states which message classes change bucket.

**The first-message frame.** Inside the padded plaintext (the session-starting layout of `padding.rs`, padding version 1: the version byte, the 4-byte length, the frame from offset 5, unchanged), the payload of a record-carrying message is a frame: a version byte, the **64-byte CB1 binding signature** (fixed length, no length prefix, right after the version byte), the `IdentityDoc` bytes and the `DeviceList` bytes in their wire form (the [record check list](#signed-bytes-wire-form-and-the-receiver-order)), each after a 4-byte big-endian length, then the message payload. The receiver checks each length against the record cap (`MAX_RECORD_BYTES`, 65 520) and the plaintext before decoding anything, refuses trailing bytes, and runs each record through the full [record check list](#signed-bytes-wire-form-and-the-receiver-order) (re-encode equality, caps, canonical keys, account, version rule or stale step, both signatures), so a frame has one encoding. A frame without the binding field is not a frame of this version and is refused. **Overflow:** a frame that does not fit the 16 KiB bucket goes in the smallest bucket of the ladder (4, 16, 64, 256 KiB; the row "Mailbox padding buckets" of [ADR 0021 section 10](0021-mailbox-write-permission.md#10-decision-rows-of-the-mailbox-limits)) that holds it, never below 16 KiB; that is what `padding::pad_session_start` does with the frame as its payload, so no new value is added. A frame larger than the largest plaintext of the 256 KiB bucket is refused like any oversized message (typed error, nothing sent): the payload of a session-starting message is smaller than the largest payload by the size of the records. The records go in **every message a session seals while it is session-starting** (libsignal sends a `PreKeySignalMessage` until the session decrypts a reply), because any of them may be the first to arrive. A receiver that already holds the contact treats them as any received records (a newer list is joined, a lower one goes to the stale step of the [merge list](#devicelist-keys-ids-and-the-merge) point 6; identical bytes cost no signature).

**Size** (computed from the protobuf encoding of `crates/proto/proto/identity.proto` and the lengths of `crates/proto/src/identity_records/limits.rs`, for a version below 128). One number is used everywhere ([ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) too):

- `IdentityDoc`: 7 366 + n bytes for one network id of n bytes (34 account id, 2 version, 35 identity key, 2 595 ML-DSA-87 key, 66 classical signature, 4 630 ML-DSA-87 signature, 2 format, 2 + n network id; no capability and no extension): **7 374 bytes** for an 8-byte id; 258 bytes per network id of 255 bytes, so the exact encoded maximum is 7 364 + 64 x 258 = **23 876 bytes, about 23.3 KiB** at 64 of them, and 28 247 bytes, about 27.6 KiB, with 32 capabilities and 8 extensions at their caps (at most 163 and 4 208 encoded bytes). The compile-time bound `MAX_IDENTITY_DOC_ENCODED` (29 172 bytes, `crates/proto/src/identity_records/limits.rs`) is looser on purpose (it allows generous protobuf framing per field); it is a bound, not a measurement.
- `DeviceList`: 4 734 bytes plus 41 per listed entry (43 per revoked one; each entry's `added_at` below 128 takes 2 bytes), with no capability, no extension and no checkpoint (a floor and a count below 128 add 4 bytes): **4 816 bytes** with two listed devices; about 47.6 KiB at 1 024 entries, about 51.9 KiB with the capabilities and extensions at their caps.
- **Records with one 8-byte network id and two devices: 12 190 bytes, about 11.9 KiB; about 12.0 KiB with the frame.** The frame adds 73 bytes (version byte, 64-byte binding, two 4-byte lengths), so the frame without its payload is 12 263 bytes.
- The 16 KiB bucket has 13 307 bytes of payload room (13 312 bytes of padded plaintext, `PADDED_PLAINTEXT_BYTES[1]`, minus the 5-byte padding header): **1 044 bytes, about 1.0 KiB, are left for the message payload.** The frame alone passes the bucket at about 27 (all revoked) to 28 (all listed) device entries with one short network id, or at 5 network ids of 255 bytes with two devices; at the caps (about 71.0 KiB, 79.5 KiB with the capabilities and extensions of both records at their caps) it passes the 64 KiB bucket too and goes in the 256 KiB one ([ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)).
- **Never below 16 KiB** holds by construction: the records alone (more than 11 KiB: the ML-DSA-87 key and the two ML-DSA-87 signatures take 11 855 encoded bytes) are larger than the 1 024 bytes of padded plaintext of the 4 KiB bucket (`padding.rs`, `PADDED_PLAINTEXT_BYTES[0]`), so `padding::pad_session_start` would never pick it even without its 16 KiB floor.

##### Plain ratchet padding, padding version 2

Every message that is not session-starting (a plain `SignalMessage`: every message of the responder, every message of the initiator once it decrypted a reply, the linking reply of ADR 0025 §2.8.4, every message and every grant-only control message of [ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules) on a two-way session) is padded in the **plain ratchet layout**, padding version 2. The pinned libsignal encrypts the body with AES-256-CBC under a key and an IV that both come from the message key, so a profile put back to an older copy encrypts again under a used key and IV (ADR 0002 §2.10, R7); the fresh bytes fill the rest of the first 16-byte AES block, so two such messages differ from their first cipher block on and, by CBC chaining, in every later block:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | padding version `0x02` |
| 1 | 4 | payload length `n`, `u32` BE (the same place as in version 1, one length rule) |
| 5 | 11 | fresh bytes (ADR 0013 row 31; `pigeon_crypto::random::padding_fresh::padding_fresh_bytes`) |
| 16 | `n` | the payload (the message payload: the payload envelope, V21 of [ADR 0012 section 10.2](0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions)) |
| 16 + `n` | to the size | zero bytes |

The padded sizes are those of version 1 (1 024, 13 312, 62 464 and 258 048 bytes), so the stored blob length still depends only on the bucket and the message type ([ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), [threat model section 2](../security/threat-model.md#2-attacker-classes)); the payload room of each size shrinks by 11 bytes, to 1 008, 13 296, 62 448 and 258 032 bytes (`padding::MAX_RATCHET_PAYLOAD_BYTES`). The one writer of the header is `padding::ratchet_header`, with `padding::ratchet_padded_size` for the size; a plaintext built inside a `SecretPayload` (the linking reply, a message that carries a write grant) writes that header, never one by hand. **Write grants ([ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules), way 1):** a grant is a record of the payload, so it sits at offset 16 or later and never in the first block; every grant byte comes after the fresh block, so two restored sends of one text and one grant share no grant block either, and a grant-only message (at most 335 payload bytes) still fits the 1 024-byte size of the 4 KiB bucket. **Reader rule (canonical):** `padding::unpad_ratchet` checks, in this order, that the size is one of the padded sizes (before any byte is read), that byte 0 is `0x02` (version 1 is refused, `PaddingError::UnknownVersion`, and so is any other value), that the length fits after offset 16, that every byte after the payload is zero, and that the size is the smallest that holds 16 + `n` bytes; it never reads or checks bytes 5 to 16, so any value, all zero included, is accepted. `padding::unpad_session_start` accepts version 1 only. One payload therefore has one encoding up to the fresh bytes. That freedom is allowed only because nothing hashes, signs, identifies or deduplicates a padded plaintext (the libsignal MAC covers the ciphertext, the `Put` digest of [ADR 0021 section 2.5.2](0021-mailbox-write-permission.md#252-what-the-node-checks-on-every-put-replica-treatment-values-and-rules) covers the stored blob, which is meant to differ, and the history id of ADR 0013 row 22 binds the history plaintext, not this one): **any later hash, signature, identifier or deduplication takes the unpadded payload, never the padded plaintext.** The version byte is a version carrier ([ADR 0012 section 10.2](0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions), V22).

##### Decrypt-then-bind

*Decrypt-then-bind.* `bind` needs the sender's `RemoteDevice`, and under B the `DeviceList` that yields it is inside the ciphertext. The steps, split by crate (ADR 0004: `crypto` ← `core` ← `sdk`, so `crypto` cannot depend on `core`, and the padding and the frame live in `core`):

- **`pigeon-crypto`** owns only the **unbound first-message type** and **`bind`** (steps 3 and 5), plus the record verifiers it already has (`VerifiedDeviceList`, the `IdentityDoc` verifier, `active_device`). It never unpads and never parses the frame. **Plaintext release rule**: before `bind` the unbound type only **lends** the padded plaintext, `untrusted_plaintext() -> &[u8]`, so core can unpad and parse the frame and the sdk can verify the records and read the binding (the `DeviceList` that yields the `RemoteDevice` is inside it); nothing read through the loan is shown, stored or acted on except that verification. The **owned** plaintext (`Zeroizing<Vec<u8>>`) is released only by `bind`, which consumes the unbound type; a dropped unbound type wipes it. **The open writes only copies:** the open runs on copies of every libsignal store it writes, the session record (step 3), the identity store (`message_decrypt_prekey` calls `save_identity` after decrypting) and the prekey stores (borrowed), so it changes no stored session or identity record, and only the commit of a bound message (step 6) stores the copies. A refused message stores none of them; its own transaction (step 6) stores only the contact with what the stale step learned and deletes the session rows of the keys that contact newly revokes.
- **`pigeon-core`** owns the **unpad** (`padding.rs`, `unpad_session_start`, padding version 1) and the **frame parse** (`frame.rs`, next to `padding.rs` and `envelope.rs`), and the inbox flow that calls crypto's unbound open, unpads, parses and calls `bind` (steps 1, 2 and the parse of step 4).
- **`pigeon-sdk`** owns the **record verification by the contact rules** (`contacts::accept`, the code behind `Profile::accept_contact`, which calls crypto's verifiers) and the **one transaction** of step 6. Core receives the verified `RemoteDevice` from the sdk through a port (a callback or a two-phase open) and passes it to `bind`; it never verifies a record itself.

1. The claimed account is the account the envelope names: `claimed_account` of its identity key and its `pq_key_hash` claim ([ADR 0001 section 2.9.1](0001-seed-and-identity-derivation.md#291-accountid-a1-and-canonical-identity-keys-a2)), never a hash of the identity key alone; the device id is the envelope's. A message with the own classical identity key and a `pq_key_hash` claim other than the own one names another account; it is refused at step 1, before any decrypt, with a typed refusal, and leaves no contact row, session, notice or spent one-time prekey.
2. A `SignalMessage` (not session-starting) decrypts under the stored record of the active holder of the claimed id. **Every `PreKeySignalMessage` goes through steps 3 to 6**, also from a held contact whose id has an active holder: it may start a new state in a held record, and only a verified binding may put one there.
3. Crypto opens the message into an **unbound first message**: a type that holds the plaintext and the new or continued session state, can only be bound or dropped, is never stored and never encrypts. It is opened on a **copy** of the stored record of the provisional holder (the active holder of the claimed id in the list held before this message), or on an empty record when there is none, so a repeated session-starting message finds its own state. The held prekeys are borrowed (nothing is spent).
4. Unpad, parse the frame (binding signature, records, payload) and verify the records by the contact rules of `Profile::accept_contact`. This step writes nothing: it returns the contact the records make and whether the stale step (the [merge list](#devicelist-keys-ids-and-the-merge), point 6.2) learned a revocation, and step 6 stores what it learned, also when the message is refused. The `IdentityDoc` is verified for the claimed account of step 1 (its two keys hash to it, so its identity key is the envelope's), and that identity key must also be the one of the `PreKeySignalMessage` libsignal authenticated. Then `active_device(id)` on the result (the held list joined with, or taught by, the attached one).
5. `bind(remote, binding)` refuses unless the account and id are the provisional ones and the CB1 binding verifies under `remote`'s key (V1 to V4 of the [CB1 rules](#the-bound-reply-session-cb1)). If `remote` is not the provisional holder (the attached list changed the holder), crypto opens the same message again on a copy of `remote`'s stored record (or an empty one): libsignal `b2a5c30` has no public way to move a state from one record into another (`promote_state` is `pub(crate)`), and the prekeys are still only borrowed. The result is the record for `device_address(account, key)`, with the provenance byte of CB1 rule R2.
6. One SQLCipher transaction stores the contact, the spent one-time prekey and the record, replacing the stored one; only then is the plaintext handed out (store, then hand out). A failure in 3 to 5 drops the plaintext and the copy, spends no prekey and stores no session record; a refused message is not shown or acknowledged. A refused message stores one thing, **what the stale step learned**: a first message may be the only carrier of a revocation (a list below the held one, or a fork of it, may never be served again), and a client refuses a key from the commit of the first verified list that revokes it, whatever its version (the [merge list](#devicelist-keys-ids-and-the-merge), points 6.1 and 6.8). So when the stale step of step 4 learned a revocation, the contact step 4 made is stored, when step 4 or 5 refuses the message (a fork that taught, a refused `IdentityDoc` next to a list that taught, no active holder, a failed CB1 binding), or the commit of a bound message refuses it (its one-time prekey already spent, a store error, a swap lost to another task), in a transaction of its own: a compare-and-swap against the contact record read at the start, no prekey spent, no session written, and the session rows of the keys that list newly revoked deleted in the same transaction (the [merge list](#devicelist-keys-ids-and-the-merge), point 6.5). That contact is the held list with only the learned tombstones (point 6.2: no listed key, no id and no version of the stale list); a newer attached `IdentityDoc` that verified is stored with it, and only with it. Nothing else of a refused message is stored: not a newer list it would have joined, and nothing at all when the stale step taught nothing (an identical or lower list, a fork that revokes nothing new, a `DeviceList` that fails verification), or when step 3 or the unpad and parse of step 4 fails. The store runs for every refusal of the commit, also when the commit lost a swap to another task (another blob may have spent the same one-time prekey, so the retry of the round would fail at step 3 before anything is learned again). A store that loses its own swap reads the contact again and accepts the attached records again against it, at most as many times as the open is attempted (`SWAP_ROUNDS`, 3, the one round limit of every compare-and-swap loop of the profile): a revocation another task stored in the meantime makes that acceptance teach nothing, which ends it. Only a store whose swap is lost on every one of those attempts stores nothing (a writer that changes the contact between every read and write); the open then returns the error of the commit and the revocation is not kept.

This is the "otherwise right after" case of point 6.5: the decryption runs before the device is known, and the session it made is dropped with the message when the device is not an active holder.

##### The bound reply session CB1

CB1 is a custom construction, Accepted after a security review inside the project and a spike; no external review yet. Primitives: libsignal `XEdDSA` through `DeviceAuthKey::sign` and `DeviceAuthPublicKey::verify` (`crates/crypto/src/device_auth.rs`). No new primitive, no new key, no new randomness: the signature randomness is row 15 of ADR 0013 (hedged by libsignal). The **initiator** is the sender of the first message, the **responder** its receiver. The initiator proves, inside the encryption, that the holder of the claimed device's authentication key started that very session state, so the responder can reply on it and the session becomes two-way.

**The provenance rule.** A session state is used to **send** to a device only if (a) this client started it from that device's verified `RemoteDevice` bundle (`Session::initiate_to_device_with_registration_id`), or (b) an inbound first message created it **and** that message's CB1 binding verified under that device's key, and the record is **send-ready** (R1 to R4 below: after (b), a `DeviceList` fetched from a node was processed first). A check of a session's key label cannot tell a state started by a stale device from one started by the current holder (the label is supplied by the caller and always equals the active holder), so the rule is about how a session state was made, not what it is labelled.
- An inbound session state without a valid binding is **never stored**: the unbound first message is dropped (decrypt-then-bind, step 5). So no stored state is receive-only.
- The provenance byte (CB1 rule R2) is stored with the session, in the same SQLCipher record, so it survives a restart; a record without a valid byte is refused on import and never sends (`crates/crypto/src/session/record.rs`, `crates/store/src/sessions.rs`; see ["Bypass paths and session persistence"](#bypass-paths-and-session-persistence)). There is no account-only path: every session is made for a `RemoteDevice` and has a device key and a provenance byte, so every session record is exportable.
- **One libsignal record per device address.** At the pinned libsignal (`b2a5c30`), a received first message makes a new session state and promotes it over the current one of the same record (`process_prekey`, `rust/protocol/src/session.rs`, `SessionRecord::promote_state`), and a message that decrypts under an archived state promotes that state (`promote_old_session`, `rust/protocol/src/session_management.rs`). Under the provenance rule alone that could turn an inbound-created state into the one the next send uses. Under CB1 a state enters a stored record only from a verified bundle or a verified binding, so every promotion lands on a state that may send; and the reply must go out on the very state the initiator holds, which separate send and receive records would make impossible. A first message is opened on a **copy** of the record, and the copy replaces the stored record only in the commit transaction of step 6, so a refused or replayed message never puts its copy in place of the stored record; the only changes a refusal makes are those of step 6: the contact with the revocations the stale step learned, and the deletion of the session rows of the keys they newly revoke (merge list, point 6.5).

*S1. The binding statement.* "The device that holds the authentication key `initiator_device_key`, as device `initiator_device_id` of account `initiator_account_id`, started the session state whose PQXDH base key is `base_key` with the device `responder_device_id` of account `responder_account_id`, which holds `responder_device_key`."

*S2. The signed bytes* (190 bytes; every field has a fixed length; this order; no separators):

| Offset | Field | Bytes | Value |
|---|---|---|---|
| 0 | domain | 25 | `pigeon.session-binding.v1` (ASCII, no NUL, no length; [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4), [A20]) |
| 25 | `initiator_account_id` | 32 | `AccountId` of the initiator ([ADR 0001 section 2.9.1](0001-seed-and-identity-derivation.md#291-accountid-a1-and-canonical-identity-keys-a2)) |
| 57 | `initiator_device_id` | 1 | `1..=127` |
| 58 | `initiator_device_key` | 33 | device authentication public key of the initiator, `0x05 \|\| 32` |
| 91 | `responder_account_id` | 32 | `AccountId` of the responder |
| 123 | `responder_device_id` | 1 | `1..=127` |
| 124 | `responder_device_key` | 33 | device authentication public key of the responder, `0x05 \|\| 32` |
| 157 | `base_key` | 33 | PQXDH base public key of this session state, libsignal serialization `0x05 \|\| 32` |

No kind byte: CB1 has one format, and a new format is a new domain ([section 2.2](#the-rules)). The signed bytes never travel; only the 64-byte signature does (["The records in the first message"](#the-records-in-the-first-message-frame-sizes-bucket)), and the responder rebuilds the bytes from values it already holds (V3), so nothing is parsed and there is one encoding by construction. The signature is inside the encryption: no node and no observer sees it.

*S3. The signature.* `XEdDSA` by the initiator's device authentication key, `R || s` (64 bytes) as libsignal's `calculate_signature` writes it (the sign bit of the Edwards key in the top bit). It is randomized: two signatures over the same bytes differ, and both verify.

**Initiator rules.**

- **I1.** Only a session state this device started from a verified `RemoteDevice` (`Session::initiate_to_device_with_registration_id`) is bound, and only while it is **session-starting**. The public predicate at `b2a5c30`: `SessionRecord::get_kyber_ciphertext()` returns `Some` for the current state. It is set when `process_prekey_bundle` starts the state (`pending_kyber_pre_key`; PQXDH is mandatory, X3DH is refused) and cleared by `clear_unacknowledged_pre_key_message` when the state decrypts a reply (`state/session.rs`), which is exactly when `message_encrypt` stops sealing a `PreKeySignalMessage`. A current state started by the peer is never session-starting here, so it carries no frame. Every session-starting message carries a binding; the signature is computed again for each one, so no signature is stored. The predicate does not see age: a start older than 30 days still reads session-starting. I2 and I4 therefore refuse a stale start before any signature is made, so the predicate costs no wasted signature.
- **I2.** Before sealing: `base_key` is `SessionRecord::alice_base_key()` of the record's current state (public at `b2a5c30`); the initiator fields are this device's own `AccountId`, device id and device key, and that key must be the active holder of that id in the account's own held `DeviceList` (a standby or revoked device sends nothing); the responder fields come from the `RemoteDevice`. **Stale start:** the age check is the public `SessionRecord::has_usable_sender_chain(now, SessionUsabilityRequirements::NotStale)`, which compares the pending start time with libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE` (30 days; the constant itself is private to libsignal, `consts.rs`, and is not re-exported). It is true up to start plus 30 days and false from one second later, in step with `message_encrypt`, which refuses such a state with `SessionNotFound`. A stale start makes the record unusable for sending (R4) and the send starts a new state from a fresh bundle. `pigeon-crypto` holds no copy of the 30 days; a boundary test with an injected `now` (usable at start plus 30 days, stale one second later) pins libsignal's limit, so a libsignal update that moves it is visible.
- **I3.** **Seal on a copy, commit after the check.** The message is sealed on a copy of the record. The output must be a `PreKeySignalMessage` whose `base_key()` serializes to the signed `base_key`; only then does the copy replace the stored record (same transaction as the outgoing queue entry). Otherwise the copy and the output are discarded, nothing is sent, a typed error is returned, and the stored chain never advanced. So a binding never travels with a state it does not name, and a refused seal costs no message key.
- **I4.** **Two steps, because core builds the frame** (the binding sits inside the padded plaintext). Step one, `session_binding(...)`, returns the 64-byte binding for the current session-starting state of the record (or "not session-starting"); step two encrypts the padded plaintext on a copy of the same record and refuses unless the sealed base key equals the signed one (I3). The record must not change between the two steps: crypto holds it borrowed for both (a guard object returned by step one and consumed by step two, or one call that takes a closure building the plaintext from the binding); a record changed in between fails I3. **Step one takes the injected `now` and refuses a stale start (I2) with a typed `StaleStart` before it signs anything**; the `SessionNotFound` that `message_encrypt` gives in step two stays as the second line. The device authentication key never leaves `pigeon-crypto`. The signature is never logged: it is a transferable proof of contact ([2.6.3](#263-the-bound-reply-session-cb1), "What it does not give").

**Verifier rules** (step 5 of decrypt-then-bind).

- **V1.** The frame's binding field is exactly 64 bytes at its fixed place (core, step 4). Crypto refuses `s >= L` before any curve work (`signature_scalar_is_canonical`, the [record check list](#signed-bytes-wire-form-and-the-receiver-order)).
- **V2.** `base_key` is the base key of the `PreKeySignalMessage` that libsignal decrypted into this unbound first message (`PreKeySignalMessage::base_key`, public at `b2a5c30`), never a value from the frame. It is checked in canonical form (`CurvePublicKey::from_libsignal_key`, the canonical parser of [ADR 0001 section 2.9.1](0001-seed-and-identity-derivation.md#291-accountid-a1-and-canonical-identity-keys-a2) [A2]) before it is used. A base key libsignal generates is the product of a clamped scalar and the base point, so it is always canonical and an honest initiator is never refused.
- **V3.** The responder rebuilds the 190 bytes: the initiator account is the claimed account of step 1 (the envelope's identity key and its `pq_key_hash` claim; it is the account of the verified `IdentityDoc`, whose identity key is the `PreKeySignalMessage`'s, step 4); the initiator device id is the envelope's; the initiator device key is the key of the `RemoteDevice` given to `bind` (the active holder of that id in the verified, joined list); the responder fields are its own `AccountId`, device id and device key; `base_key` comes from V2. A binding made for another responder, another responder device or another session state therefore fails the signature check; no separate field comparison is needed.
- **V4.** `DeviceAuthPublicKey::verify` of the rebuilt bytes under the `RemoteDevice` key. Any failure in V1 to V4 drops the plaintext and the record copy, spends no prekey and stores no session record, and the message is neither shown nor acknowledged; only what the stale step of step 4 learned is stored, as step 6 says. After a success the signature is discarded at once: never stored, forwarded or logged ([2.6.3](#263-the-bound-reply-session-cb1), deniability of contact).
- **V5.** The binding is checked on **every** `PreKeySignalMessage`, also one that continues a state already in the record: one rule and one code path, for one verification.

**Record rules.**

- **R1.** **One libsignal record per device address**, `device_address(account, key)` (["The device address"](#the-device-address)), holding every state of that device: the ones started here and the ones bound by CB1 (the provenance rule above). A state enters a stored record only through `initiate_to_device_with_registration_id`, `Session::start_new_state` (a new state from a verified bundle in the record a session already holds, R2 and R4) or a successful `bind`, and a stored record changes only in a commit transaction. The **current state can move back**: when a delayed session-starting message of an archived state commits after V5, libsignal makes that state current again, the responder's next send follows it, and the initiator opens it through its archived state; when both sides send at once, the pair settles after one more round. This is sound, since every state was bound at its own first message, and is the delivery-order behaviour of Signal itself (replay, below).
- **R2.** **The provenance byte**, stored with the record in its opaque export. Layout: provenance (1) || device id (1) || device address name (129) || libsignal record; the address field must equal the row's address, and the libsignal record must re-encode to the same bytes. Closed list, in the sense of the kind-byte rules of [section 2.2](#the-rules): `0x01` **bound, not confirmed** (made by `bind`; may not send yet); `0x02` **send-ready** (started here from a verified bundle, or bound and then confirmed by R3). Import refuses a missing byte or any other value, and a refused import counts as no record (the next send starts from a bundle). The byte only moves from `0x01` to `0x02`: when R3 confirms, or when this client starts a state in that record from a verified bundle. A bound state that enters a `0x02` record leaves it `0x02` (same key, same address, already confirmed). Nothing moves it back: the record of a revoked key is deleted (point 6.5), not downgraded. **Simultaneous initiation:** when both devices start a session at once, each side's record is already `0x02` (each started its own state from a verified bundle at the address named by the peer's device key hash) and the peer-started state it then binds enters a `0x02` record and stays `0x02`, so the first send on that peer-started state needs no R3 fetch. The side whose next message goes out first picks the state; the peer opens it through its archived state, and with both sending at once the pair settles after one more round; no new rule is needed.
- **R3.** **When an inbound-created session may send (confirmation).** Before the first send on a `0x01` record, and before it keeps a write grant received on one ([ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules)), the client fetches the initiator account's `DeviceList` from **the nodes a bundle fetch for that device would ask** (the same node set as the provenance rule, so one stale node cannot confirm alone) and passes every answer through the join or the stale step (point 6.1). When the fetch completes (every node asked has answered with a list, answered not found, or timed out), the client reads the active holder of the record's id in the list the join and the stale step leave, and decides in this order. **Another holder:** if that holder is not the record's key (revoked, standby, or the id reused), whichever answer taught it, nothing is sent to that key (the record of a revoked key is deleted by point 6.5; a standby key gets no send, because a send goes only to `active_device`) and the queued copy for that device is dropped, never sent to another device. **Confirmation:** otherwise, if at least one answer was a list that verified and is now the held list (a higher version, joined, or the same bytes as the held list) and no answer was an equal-version fork of it, the byte becomes `0x02` in the same transaction as the list update and the queued message goes out. **No confirmation:** in every other case (no answer, not found, a list that does not verify, a fork, a list older than the held one) the byte stays `0x01` and the message stays queued like any send while offline; what the answers taught is stored. Only a served list confirms: reading the holder from the held list after answers that taught nothing would let the list attached to the first message confirm itself (ADR 0021 section 2.0). No timeout moves the byte: while every node asked lacks the list or is behind the held one, the responder cannot reply. Why: the attached list is only as fresh as the initiator's own view, so a revoked device that never learned its revocation presents itself as active to a responder that has never seen the account; the fetch closes that gap exactly as the bundle fetch of the provenance rule did (a node serves no bundle for a revoked key). A node that hides the list costs availability only, and a node that serves the stale list the initiator holds still confirms: the fetch protects against honest staleness, not against a lying node (that is the timing limit of point 8). **Where the decision lives.** `pigeon-crypto` decides the confirmation on every answer of one fetch: `SendReadyConfirmation::decide_answers` takes the `FetchedAnswers` (every answer of the nodes asked, in the order asked, all fetched for one account), the list the verifier held before the fetch with its bytes, the stored state that list was made from, the account's verified keys and the record's device. It checks that the accounts of the set, the held list, the state, the keys and the device are one and that the stored state is the one the held list was made from, before any signature. It then reads each distinct answer once through the same join and stale step as every served list (`VerifiedDeviceList::learn_from_stale` and `verify`; one signature check at most per answer, none before the answer decodes), oldest version first, and applies the stored revocations. An answer that does not decode or verify teaches nothing and is skipped, and only when every answer failed does the decision fail, with the error of the answer asked first. It answers `AnotherHolder` when the record's key is not the active holder of its id in the held list joined with every newer answer and every tombstone any answer taught (a tombstone in an older or equal-version list included); `NotConfirmed` when two verified lists of one version at or above the held list's differ (two lists of an older version say nothing about the current holder and are not compared; the held bytes included; an answer of the held version whose signatures do not verify is junk, not a fork), when the rotation ended early (`AskedNodes::StoppedEarly`), when no answer came, or when no verified answer is at the newest version reached; and `Confirmed` otherwise. The session send asks one node: `SendReadyConfirmation::decide` takes its `FetchedDeviceList` and is the same rule on a set of one. `Confirmed` carries the `SendReadyConfirmation`, which has no public constructor, names the newest version the decision reached (`SendReadyConfirmation::version`, a number; no list or bytes leave with it, and the linking wait takes it as its floor, ADR 0025 section 9.10) and which `Session::confirm_send_ready` takes by value, so no crate promotes a bound session without this decision. A `FetchedDeviceList` and a `FetchedAnswers` are made only by `pigeon-directory` (`fetch_for_r3`, `fetch_every_answer`) through `pigeon-directory-charter` (ADR 0004 section 3, Graph rules 15 and 16); the SDK keeps the contact rules (what a fetch teaches is stored in every case) and the transport. **The linking reply** is the same rule with no store: the new device asks every node of its rotation once and `BoundProvisioning::decide_reply` decides on all the answers against the `DeviceList` the provisioning carried (ADR 0025 section 9.7); `BoundProvisioning::seal_confirmed_reply` takes the confirmation by value, and the one reply sealed without R3, the refused reply, takes a fixed padded body and no list.
- **R4.** **The send rule.** **Every** send to a device uses the current state of its address's record only if the byte is `0x02`; on `0x01` it runs R3 first, except the one send of the refused reply of device linking (kind `0x02`), which goes out without R3 (["Bypass paths and session persistence"](#bypass-paths-and-session-persistence), [ADR 0025 section 9.7](0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload)). "Every send" includes grant-only and other control messages ([ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules): a write grant goes only on a bound and send-ready session), not only chat messages: a grant-only message sent before R3 would hand the write key to an honest stale device that a new responder bound from a stale attached list. **The first send per device address after each profile open** (the row "First send after a profile open" of [ADR 0021 section 10](0021-mailbox-write-permission.md#10-decision-rows-of-the-mailbox-limits)) runs the R3 fetch **whatever the byte says**, `0x02` as well as `0x01`, before any state is used, because a restored profile puts back session rows that a revocation had deleted and an older contact list, so a stored byte cannot prove the device is still active (ADR 0002 §2.10, R7). The answer goes through the contact rules like any served list (a newer list is joined, an older or forked one teaches its revocations, and the rows of every key it newly revokes go in the same transaction, the [merge list](#devicelist-keys-ids-and-the-merge) point 6.5), and the send then goes on from the stored contact; a `0x01` record confirms from that same answer, so a send asks once. The set of device addresses already fetched is in memory only (never in the database, so a restart, a restore and a second open all fetch again), and an address is added only after an answer that verified. **No answer seals nothing**: a node that does not answer, a `NotFound` and a list that does not verify return their typed error, add nothing and leave the row as it was; a text of a stored contact that could not be sealed because the node gave no answer is kept as pending and sealed later ([ADR 0021 section 2.6.2](0021-mailbox-write-permission.md#262-durable-outbox-sender-side), "Pending", which says for whom); a copy already sealed and queued stays queued when a resend gets no answer; only `DeviceNotActive` drops it. A device with no stored session fetches the records when it resolves (R4, below), and a send through the `Messenger` fetches the list on every send, so both are the fetch of this rule. What stays open is a node that withholds a newer list: the send goes on from the held list ([ADR 0014 section 2.9](0014-identity-record-transport.md#29-replay-and-rollback-version-floors), row 1; closing is planned, not built yet). **The receive side of this rule** (the row "Receive side of the first send after a profile open" of [ADR 0021 section 10](0021-mailbox-write-permission.md#10-decision-rows-of-the-mailbox-limits)): a received message names its sender only when a list a node served in this open recorded the device address of the session it opened on; when none did, the list of an accepted contact is fetched on receive and the message waits for it at the node, and only then it is handed out with its text and no sender (`InboxOutcome::UnconfirmedMessage`), which a client shows with no sender name ([ADR 0002 section 2.10](0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks), "Receive side"). The set is the same in-memory set, only a list that a node served adds to it, and the list a first message carries confirms nothing (it is the sender's own claim). A restored profile therefore shows no message of a removed device as the contact's at a node that serves the revoking list; a node that withholds that list is the same residual ([ADR 0014 section 2.9](0014-identity-record-transport.md#29-replay-and-rollback-version-floors), row 1; ADR 0002 §2.10, R7). "Current state" is read at send time, after any move back (R1). A record that is missing, empty or refused on import, or whose current state `message_encrypt` refuses as a stale unacknowledged start (I2, `SessionNotFound` after 30 days), means: start a new session from the device's verified bundle (byte `0x02`). The re-seal of a text does the same when the current state is the one that the unanswered copy was sealed on ([ADR 0021 section 2.6.2](0021-mailbox-write-permission.md#262-durable-outbox-sender-side), Re-seal). **Replay and delivery order.** A replayed first message (the same bytes) changes no stored record: its base key matches a state of the record, libsignal promotes that state on the copy and refuses the used message key (`DuplicatedMessage`), and the copy is dropped (R1). A second ciphertext of one text (a re-seal, or the original arriving after it) is a different message to libsignal and opens; it is shown once, by its message id ([ADR 0021 section 2.6.2](0021-mailbox-write-permission.md#262-durable-outbox-sender-side), "Seen message ids (receiver)"). The cases where a replay opens again (after the record is lost, or without a one-time prekey) and the delivery-order rollback are residuals, stated in [2.6.3](#263-the-bound-reply-session-cb1), "Replay and delivery order". A binding moved to another session state fails V3 (another `base_key`); moved to another responder or responder device, V3 (other responder fields); made by another key of the same account (the revoked holder of a reused id, a sibling device that claims the id), V4 (it is verified only under the claimed id's active holder). A binding has no expiry: it names one session state, which only its initiator can extend, and the key it names is judged by the held list at every bind and every send.

**Revocation and newer lists.**

- The initiator's key is revoked in the list the responder holds, or in the attached list (join or stale step, step 4): the id has another active holder or none, so V4 fails or `active_device` refuses. The message is refused: no prekey is spent and no session is stored. Only a revocation the stale step learned from the attached list (a list at or below the held version) is stored, as step 6 says (the [merge list](#devicelist-keys-ids-and-the-merge), point 6.8); a newer attached list that revokes the key is not kept, and when the held list already revokes the key and the attached list teaches nothing new, nothing is stored.
- A newer `DeviceList` in the frame is joined before `active_device` (step 4): a newly linked device is accepted at once under a reused id, and its revoked predecessor is refused.
- A key revoked after bind: point 6.5 deletes its record (whatever the byte) and its queued copies in the transaction that learns the revocation, and refuses its messages; a record found under a key held revoked is deleted before the first use of a session of that account in an open (point 6.5).
- A key that becomes standby gets no send (R4 goes through `active_device`) and its messages are refused (point 6.5 accepts only the active holder); its record stays until the key is revoked.
- Timing: point 8 (refused from the first verified list that revokes the key to reach the client), plus R3 for the first reply.

**Failure modes.**

| Condition | Result |
|---|---|
| Frame without a binding field, wrong length, unknown frame version | Refused at step 4; nothing stored |
| `s >= L`; base key not canonical | Refused (V1, V2) |
| No active holder of the claimed id after the attached records | Refused |
| Binding does not verify (other key, other session state, other responder) | Refused (V4) |
| The attached list changed the holder and the second open fails | Refused; nothing spent |
| Initiator: the sealed output is not a `PreKeySignalMessage`, or names another base key | Nothing sent; typed error (I3) |
| Initiator: its own device is standby or revoked in its own list | Nothing sent; typed error (I2) |
| R3: no node answers | The message stays queued |
| R3: the key is no longer the active holder | Nothing sent to it; the queued copy for that device is dropped |
| Import: provenance byte missing or unknown | Import refused; treated as no record |
| Crash between bind and commit | Nothing stored; the blob is not acknowledged and is opened again on the next poll (prekeys borrowed) |

**Dependency on the mailbox write permission ([ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)).** CB1 signs with, and names, device authentication keys only, never a mailbox key, so a separate mailbox key does not change it. Every device-key signing domain that [ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules) registers must be prefix-free against `pigeon.session-binding.v1` (the registry tests enforce it). A write grant rides on a bound and send-ready session (provenance `0x02`, R2 and R4; [ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules)).

**Frozen vector.** The bytes and signature of S2 and S3 are frozen in `docs/adr/vectors/0011-session-binding-v1.json`, made by a generator and checked by an independent oracle (it rebuilds the 190 bytes and verifies the `XEdDSA` signature without libsignal); neither is in the repository.

##### Bypass paths and session persistence

Every `PreKeySignalMessage` goes through `bind` (step 2); a `SignalMessage` cannot create a state. The call-signal path (ADR 0015 §2.4) never creates a session. Two paths deliver a first message to a device, and both end in the same decrypt-then-bind step: the `Put` into a contact mailbox (write proof, [ADR 0021 section 2.5.2](0021-mailbox-write-permission.md#252-what-the-node-checks-on-every-put-replica-treatment-values-and-rules)) and the intro queue read by `ReadIntro` ([ADR 0021 section 2.7.1](0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules)). On the outbound side a sender attaches only records its account signed: the receiver checks that the `IdentityDoc` key is the one libsignal authenticated. Bridges never copy mailboxes (bridges are not built yet).

**The linking provisioning is not an exemption.** It is a session-starting message of this section, with the first-message frame and a CB1 binding, from an existing device to the temporary identity of the new device. Its target, the states of both sides, the memory-only records and the 256 KiB padding (a named exception to the bucket rule of ["The records in the first message"](#the-records-in-the-first-message-frame-sizes-bucket)) are [ADR 0025 section 9.7](0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload) and [ADR 0025 section 9.9](0025-device-linking-bundle.md#99-step-3-the-reply-and-step-4). The existing device is the initiator (I1 to I4 with the verified linking target, state `0x02`); the new device is the responder (decrypt-then-bind with the temporary values, state `0x01`), and R3 runs only before its confirmed reply (kind `0x01`; on every answer of the rotation: [ADR 0025 section 2.8.9](0025-device-linking-bundle.md#289-module-notes-the-new-device-machine-of-cratesnew-device), item 3): the refused reply (kind `0x02`) is the one send without the R3 fetch ([ADR 0025 section 9.7](0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload)). V5 ("every `PreKeySignalMessage` binds") covers every message that reaches a session, the provisioning included. The verified linking target is the only target without a `DeviceList`; no other such constructor exists or may be added, and no generic own-account bypass of `bind` exists or may be added.

There are no account-only constructors, so no session lacks a device key and a provenance byte. Outbound, a binding is made only for a state this device started (I1) and checked against the sealed output (I3).

  **There is no exemption.** The session store (`GuardedSessions`, `crates/crypto/src/session/addressing.rs`) has one form only: it has no variant that opts out of the guard, no function that sets one and no `Clone` or `Copy`, so no constructor and no other module of the crate can make a session that skips it. A dependent crate cannot name the type (compile-fail case `session_addressing_is_not_nameable`). The guard behaviour tests (`session/guard_tests.rs`) judge the result: a device-bound session refuses an unbound start and an unbound `PreKeySignalMessage`.

**Session persistence.** The device-bound path stores one record per device address with its provenance byte (R1 and R2), and a send reuses its session (`Profile::seal_for_device`, `crates/sdk/src/profile/sessions/device_send.rs`); without stored sessions a send would start a new PQXDH session for every message and spend a one-time prekey each time (the per-requester limit on one-time prekeys is in [ADR 0014 section 2.7](0014-identity-record-transport.md#27-one-time-prekey-rate-limit)). There is no account-only path: `Messenger::send` and the inbox use the stored sessions of the device.

#### 2.6.6 Decision rows of the identity records and the first message

This table holds the decisions about the identity records, the records in the first message and the revocations that
an older `DeviceList` still teaches. The values and rules they cite are in 2.6.4 and 2.6.5.

| Topic | Decision |
|---|---|
| `IdentityDoc` carries no pointer (["Fields and caps"](#fields-and-caps)) | The `DeviceList` and the device bundles are located from the `AccountId` (and the device id), not from a field of the `IdentityDoc` ([2.6.4, "The records"](#the-records-the-version-rule-the-merge-and-the-revoked-key)) |
| Sender records in the first message ([2.6.5](#265-the-first-message-and-the-bound-reply-session-values-and-rules)) | A first message carries the sender's signed `IdentityDoc` and `DeviceList`, so the receiver verifies them with no node lookup (what the receiver shows as the sender is the receive side of [CB1 rule R4](#the-bound-reply-session-cb1), decision row "Receive side of the first send after a profile open"), and it uses the 16 KiB bucket. **Placement:** inside the end-to-end encrypted, padded plaintext, never in clear in the envelope, so no node and no observer learns more than before ([threat model section 2](../security/threat-model.md#2-attacker-classes)); the receiver decrypts, verifies the records, then binds the session to the sender's device ([decrypt-then-bind](#decrypt-then-bind)). The records travel in every message a session sends while it is session-starting. **Overflow:** a first-message frame that passes 16 KiB goes in the smallest padding bucket that holds it (the 4, 16, 64, 256 KiB ladder above), never below 16 KiB. **Reply session:** the bound reply session CB1 ships in v1, so 1:1 sessions are two-way once bound and keep the Triple Ratchet's post-compromise security and SPQR steps: the sender's device signs, with its device authentication key under `pigeon.session-binding.v1`, a binding of its device and the receiver's device to the session's PQXDH base key, carried inside the encrypted frame; the receiver verifies it under the current holder of the claimed device id and refuses the message without it; it replies on that session after one `DeviceList` fetch from a node, unless its record for that device key is already send-ready ([CB1 rule R2](#the-bound-reply-session-cb1)). **Deniability:** the signature binding is accepted, with the loss of deniability of contact listed in [threat model section 2](../security/threat-model.md#2-attacker-classes); the receiver discards the signature after verifying it; a deniable MAC binding would cost a new domain and frame version. CB1 is a custom construction, Accepted (a security review inside the project and a spike; no external review yet; the [CB1 rules](#the-bound-reply-session-cb1)). |
| An older `DeviceList` still teaches its revocations ([ADR 0014 section 2.4](0014-identity-record-transport.md#24-who-may-write), [merge list](#devicelist-keys-ids-and-the-merge) point 6) | A verified `DeviceList` rejected for its version is not used as the current list, but its revocations are learned, by nodes and by contacts ([2.6.4, "The records"](#the-records-the-version-rule-the-merge-and-the-revoked-key)). A revoked key is refused from the moment the revocation reaches the node ([2.6.4, "The records"](#the-records-the-version-rule-the-merge-and-the-revoked-key), [ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), [threat model section 2.15](../security/threat-model.md#215-tests-of-the-claims-canaries-and-attacks-that-must-fail)) |

#### 2.6.7 Module notes: the stored forms and rules of the identity records, sessions and first messages (`crates/store`, `crates/core`)

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/core/src/held_record.rs`.**

The version floor of a served `IdentityDoc` against the one a caller holds
(`verify_identity_doc`; ADR 0014 section 2.9), and the verdict of a waiting
device on the answers of one rotation (`judge`; ADR 0025 section 9.10).

**Who may call it.** `verify_identity_doc` is the one function for the
`IdentityDoc` rules, used by the contact rules and by the resolution of a
peer (without a held record). A `DeviceList` has no single-list floor
here: the version floor, the equal-bytes rule and the fork of a received
list are those of the join and the stale step (merge list, point 6.1), and
the linking wait reads every answer of a rotation at once.

- older: refused (`RecordError::NotNewer`);
- equal version and byte-identical: accepted; it is verified again in full
  (account, both signatures, the PQ pin);
- equal version, other bytes: refused. When both signatures verify it is
  two records signed for one version, `FloorError::Equivocation`; when
  they do not, the signature error, because an unsigned record proves
  nothing about the account.

`judge` takes the `FetchedAnswers` of one rotation and calls
`pigeon_crypto::identity_records::device_list::listing::decide_listing`,
which reads the answers as rule R3 does (section 2.6.5): a revocation wins,
a list links the device only when it is the newest answer, no two verified
lists at or above the held version differ and the rotation was complete; the
order of its checks is the module documentation of `listing.rs`. Answers that
cannot be made into one set are `Verdict::NoNews`.

The record kind of an equivocation is not named here (`core` knows no
directory kinds): the caller that maps `FloorError` to its own error
knows which function it called.

**Module notes: `crates/core/src/inbox.rs`.**

The receiving side: open the blobs that arrive in the mailbox with the
prekeys the device published.

One inbox serves one device. The first message from a sender completes the
key agreement with the held private prekeys. The inbox only borrows them: a
first message that does not open (garbled, replayed, forged, badly padded)
leaves the set whole, and so does one that opens. A one-time prekey starts
one session, so after a fresh accept the caller removes the spent one
(`Inbox::remove_spent_one_time_prekey`) and reseals the set it reads back
with `Inbox::held_prekeys`.

Limit: the inbox keeps no record of spent
one-time prekeys. Until the caller removes the spent one, a second sender
whose first message names the same one-time id also opens. The inbox does
not enforce single use; the caller's remove-then-reseal step does.

**The inbox keeps no device-bound session in memory**: the sessions table
behind a `SessionRecordStore` is the only copy, so a restart loses nothing
and no second copy can disagree with the record or its provenance byte (section 2.6, R1, R2).

**Module notes: `crates/core/src/outbound.rs`.**

The sending side: start a session with a verified device, then turn payloads
into padded mailbox blobs.

Every conversation is device-bound: it is started from a verified `RemoteDevice` and bundle (`OutboundConversation::start_to_device`) or resumed from a stored record (`OutboundConversation::resume`, which continues a session imported from its stored record; `OutboundConversation::commit` writes it back). `OutboundConversation::seal_from_device` seals while the session is still session-starting and carries the CB1 binding and the sender's signed records inside the padded plaintext (`crate::frame`); the plain `OutboundConversation::seal` seals a text envelope on a session that already answered. The rules these calls enforce (send-ready check, no account-only conversation) are section 2.6.3 and 2.6.5.

**Module notes: `crates/core/src/own_list.rs`.**

The one signer of the account's own `DeviceList` (ADR 0025 section 2.8.4,
A9; ADR 0014 sections 2.4 and 2.9; ADR 0027 section 2.3).

Every own list this crate signs goes through `sign_own_list`, which spends a
`ListingUnit` (ADR 0028 section 2.2 rule 2) and signs through
`RecordSigner::own_device_list`, and the set it signs over is a `VerifiedJoin`: a join that only `VerifiedOwnList`s
can build. A `VerifiedOwnList` is made from bytes that verified under the
account's keys with no held list joined in, so the set of a `DeviceSet`
that someone revoked or extended by hand, the output of
`VerifiedDeviceList::with_trusted_revocations` and a list learned from a
`STALE` answer cannot reach the signer (they are not bytes this module
verified). The join has no way to add or revoke, no `Default`, no `From` and
no mutable access: the signer is the only place that applies a change, and
the change is the closed `OwnListChange`.

The floor is part of the join: the highest version among its lists. No
caller passes a floor, so a caller cannot sign below a list it holds. The
lists themselves are part of it too: the signer carries the unknown
capabilities and extensions of the base among them into the new list (ADR 0011, writer carry-forward), so no caller can drop them.

Pure construction, like `crate::registration`: nothing is sent and nothing
is stored. The caller keeps the bytes it publishes before they leave and
does not call the signer again for one version (a second signature over one
version is a fork to every holder of the first, ADR 0014 section 2.9).

**Module notes: `crates/store/src/contact_device_notices.rs`.**

**Persisted, like the own-device notices** (ADR 0027 section 2.5): a client
that is closed, a command line or a bot that never waits for a wake
still finds the notice, and a revocation the profile has learned is never
learned again, so a lost notice would never be raised again.
`raise_in` writes the notices in the caller's `Transaction`, the one that
stores the list, so the list and its notices are stored together
or not at all. A notice names a device only while the contact record holds
its key as revoked; every other pending removal is counted in the one aggregate
of the contact. The added devices are one count more, with no key and no id, in a
place of its own. So a contact holds at most `MAX_REVOKED_KEYS` + 2 entries, an
addition never pushes out a removal, and a store of notices never refuses a list.
`acknowledge_removed` and `acknowledge_added` are the other writes: they only remove.

**One line for each kind, taken back once.** `device_changes` reads the record of one
contact and returns at most one `RemovedDevices` and one `AddedDevices`: the keys and the
count it read, private, and to the caller only their number and the last time (none when
one of the times is 0, a clock that could not be read). Neither is `Clone`, and each
acknowledgement takes its own by value and leaves the other kind as it is. One rule holds
for both: the named notices of the line go, and the stored count loses the count of the
line, unless that count is above the stored one: then it is stale and the stored count
stays as it is.

One record per contact, `contact.device_notices.v1.<account id, 64 hex
digits>` (the account digits of the record of the contact, see
`contacts`), big endian, public data:

```text
format (1) = 0x03 | count (2) 1..=MAX_REVOKED_KEYS + 2 | count × entry:
  0x01 | device id (1) | device key (33) | raised_at (8)   removed, ascending by key
  0x02 | removed count (4), 1 or more | raised_at (8)       at most one, after the devices
  0x03 | added count (4), 1 or more | raised_at (8)         at most one, last
```

The largest record is 44 061 bytes: 1 024 devices, both counts and the 3 bytes in front.

`raised_at` is local Unix seconds, display only. A record that is not
exactly what `raise_in` writes is local corruption,
`ContactError::ContactDeviceNoticesMalformed`, never skipped and never
rewritten. The prefix `contact.device_notices.v1.` is closed to the generic writers and
deleters of the database (ADR 0028 section 2.1): only `contact_device_notices` writes and
removes the record.

**The open reads the layout only** (`check_notices_layout`): every rule of the
record but the canonical form of its keys, and that a contact row stands
under the same account digits. A record of another layout, or of no contact,
refuses the open. No key is checked, because a stranger can fill the records
of 64 message requests with 1 024 keys each. `device_changes` returns no key, so
it checks the layout alone too, and no call lists the contacts together. The
writers that read the record back, `raise_in` and the two acknowledgements, check each key.
So a record whose only fault is a key that is not canonical opens and is listed,
and every writer refuses it: a later revocation or addition in that
contact's list fails with its whole transaction, with a typed error and with
nothing stored, until the record goes with the contact.

**Module notes: `crates/store/src/contacts.rs`.**

The contacts of a profile: for each account, the key it is pinned to and the
signed `IdentityDoc` and `DeviceList` bytes the profile last accepted (section 2.6, ADR 0014 section 2.9).

The store keeps the bytes and the two versions; it verifies no signature.
The caller derives each version from the **verified** bytes (never from the
wire or from a field the bytes do not cover) and re-verifies the bytes it
reads back, so an edited record is caught where the keys are known.

One record per account, `contact.v1.<account id, 64 hex digits>`, so the
two records, the pin, the revoked keys, the reload guard, the checkpoint and the username the
contact was added by are written together or not at all. One format; every other format byte is
refused. The prefix `contact.v1.` is closed to the generic writers and deleters of
`Database` and `Transaction`, like the tombstone prefix below: only `contacts` writes a contact
row, through the crate-private raw-record writer that skips the namespace refusal; a test plants a
row only through the `test-support` planters of `pigeon-store`, which no product build has
(`Rule::TestSupport`). Layout, all integers big endian:

```text
format (1)                        = 6
identity_doc_version (8)
device_list_version (8)
floor (8)                         0 exactly when compacted_count is 0
compacted_count (4)
username_len (1)                  0 (no username) or 3..=MAX_HANDLE_NAME_BYTES, checked before the bytes are read
pinned ML-DSA-87 identity key (2592)
identity_doc_len (4)              1..=MAX_SIGNED_RECORD_BYTES
device_list_len (4)               1..=MAX_SIGNED_RECORD_BYTES
revoked count (2)                 0..=MAX_REVOKED_KEYS
identity_doc bytes, device_list bytes
username bytes                    username_len bytes: one canonical name (ADR 0030 section 1), never normalised
per revoked key:                  device id (1), key (33), added_at (8), ascending by key
guard (1)                         0: no reload guard, 1: the two sets follow
allowed count (1)                 guard only: 0..=MAX_ALLOWED_PAIRS
per allowed pair:                 device id (1), key (33), added_at (8), ascending by key, ids distinct
pinned count (2)                  guard only: 0..=MAX_PINNED_PAIRS
per pinned pair:                  device id (1), key (33), added_at (8), ascending by key, ids may repeat
```

**The username** is the name the account showed in the lookup that added the contact by username
(`add_contact_from_entry`); a contact added by card has none. It is a label and never an identity:
the contact stays pinned to its account and keys, nothing looks the name up again or trusts it, and a
later rename or withdrawal of the handle does not touch the record. The bare name is not unique:
several accounts can carry the same username, so a front end tells the contacts apart by the suffix
of their account id (spec 3.6.6 item 1), and the name says nothing about trust.
`ContactRecord::with_username` takes a `HandleName`, so the store writes only a canonical name of
at most `MAX_HANDLE_NAME_BYTES`; the load path reads it with `HandleName::from_canonical`, and any other bytes make the record
`ContactMalformed`. A later accept keeps the held username; an add by username of a held contact
replaces it; an add by card leaves it; a refused add stores none; deleting the contact removes it.
The replacement rule (`is_followed_by`) has no rule for it.

**Revoked keys** are the `(device id, device key)` entries the profile
learned were revoked, from the newest `DeviceList` or from older or forked ones
(section 2.6, merge list, points 4, 6 and 6.1). The newest list may
omit them and the joined list exists only in memory, so the set is kept beside
it and **only grows**: a replacement must hold every key the stored contact
had, whatever the list version (`replace`), and a set over
`MAX_REVOKED_KEYS` is refused whole, never trimmed. **Who makes the stored sets.** The revoked set, the reload guard and the
checkpoint of a record are one `StoredReloadState` of `pigeon-crypto` (the revoked set alone is a
`StoredRevocations`), and the two rebuilds of a list from them (`VerifiedDeviceList::with_trusted_revocations`,
`restricted_to_allowed_pairs`) take these types and refuse the state of another account. A value of either type comes from
three places only: `VerifiedDeviceList::reload_state` (the write side, from a list that verified, so the caller names no
set), `from_store`, the constructor for the rows of the store, and `StoredReloadState::empty`, the state of a contact that holds
nothing yet; the last two take a `&StoreCharter` of the leaf crate
`pigeon-store-charter`, whose only dependents are `pigeon-crypto` and `pigeon-store` (ADR 0004 section 3). The canonical
checks (canonical keys, ascending order, one entry per key in the three sets, one allowed pair per id, the caps, a checkpoint
that holds exactly the held keys) are in `from_store`, so no value of either type is not canonical, and the store maps every
refusal to `ContactMalformed`. Signatures are the caller's.

**A record is read in two steps.** The first reads the layout into a `RawReloadState` of `pigeon-crypto`: the lengths and
counts, the type byte of each key and every rule above but the canonical form of a device key, by the one body that
`from_store` uses too; more than 1 024 entries in all are refused before any key is looked at. The second checks each distinct
key once and gives the `StoredReloadState` (`RawReloadState::checked`). A canonical check is a curve operation (32
microseconds) and a contact holds up to 1 024 keys that its owner chose, so a read that returns no device key stops after the
first step: the account of a row, its username, its identity document, a row of the conversation list. A key never leaves the
first step: the raw state has no reader of a key, no bytes out and no `Debug`, and answers only the revoked keys whose hash a
session name holds, each checked before it is returned (`revoked_in`, the filter hash of the address notes in 2.6.8). `load`
and every other read that returns a key take both steps. So a record whose only fault is a device key that is not canonical,
which only a writer with the database key can make, still names its account and shows its conversation, and every use of its
devices, a send first, is refused with `ContactMalformed`.

A revoked key leaves only when the floor of the
replacement revokes it (its `added_at` is below that floor, row D22 of ADR 0025 Appendix A).

**The reload guard** (section 2.6, merge list, points 3 to
5) holds the allowed and pinned pairs from which the caller rebuilds, after a
restart, the list it joined in memory, so a restart never admits more than the
joined list did. The three sets hold pairwise different canonical keys, at
most 1024 entries in all, checked when the state is made (`from_store`), and every
count is checked at decode before it is used. The replacement rule is in
`reload_pairs`; a replacement never forgets a held pin
that its floor does not revoke.

**The checkpoint** (ADR 0011 points 7.1 and 7.7) is the floor and
the compacted count of the joined list and the `added_at` of every key the
record holds, so a restart loses no floor; its replacement rule is in
`checkpoint`. Every held key carries an `added_at`: a state without one cannot be made, because no later floor could drop that key.
The read-back rules (ADR 0011 point 7.1, held state), one body for the write side and the
reader of the rows (`StoredReloadState::from_store`): an
`added_at` of 0, a floor of 0 with a count that is not 0 and the reverse, a
held key without an `added_at`, an `added_at` for a key the record does not
hold, and a revoked key whose `added_at` is below the floor (the floor
revokes it, so the record would hold one state twice) are refused; a floor
or an `added_at` above the stored `DeviceList` version is kept (the floor
may come from a verified list above it).

**Replacing is a compare-and-swap** (`replace`): the new contact is written
only if the stored value is still exactly the `expected` one the caller read,
in one `UPDATE ... WHERE value = <expected>`, so of two writers only one wins
and an older read cannot overwrite a newer record
(`ContactError::ContactChanged`). The store also refuses on its own versions
that go down, other bytes at an equal version and a changed pin, so a buggy
caller cannot roll a contact back either.

**Listing** (`stored_account_ids`) derives each account from the two keys of
the stored `IdentityDoc`, whose ML-DSA-87 key must be the pin, and checks no
signature and no device key (the rule is in `listing`). `held_account_of_claim`
reads the one row a contact card's claim names, the same way, and
`identity_of_claim_in` gives its pin and its `IdentityDoc` too; that read alone
refuses a contact beside a tombstone.

The stored value is canonical, so one set and one record have one encoding:
`load` refuses anything the `ContactRecord` encoder would not write, and
the compare-and-swap compares the re-encoded `expected` with the stored bytes.

**The tombstone** (`contacts/tombstone.rs`). Deleting a contact replaces its record by a
tombstone, `contact.tombstone.v1.<account id, 64 hex digits>`, in the transaction that deletes
the record. The name does not start with `contact.v1.`, so no listing or lookup of contacts sees it,
and the prefix `contact.tombstone.v1.` is closed to the generic writers and deleters of
`Database` and `Transaction`: only `contacts` writes it. An account holds the contact record or the
tombstone, never both; a profile that holds both is damaged. Only the delete of a contact
writes a tombstone, so no network input can create one. The two other writers are
the removal of a message request whose first message had removed a tombstone, which writes it back, and
the user's delete of a request whose damaged head no longer says so (below). Big endian:

```text
format (1)                        = 0x01
identity_doc_version (8)          the floor of the IdentityDoc
device_list_version (8)           the floor of the DeviceList
floor (8)                         the checkpoint floor; 0 exactly when compacted_count is 0
compacted_count (4)
revoked count (2)                 0..=MAX_REVOKED_KEYS
per revoked key:                  device id (1), key (33), added_at (8), ascending by key
```

A tombstone is exactly 31 + 42 x n bytes for n revoked keys; the cap is 31 + 42 x 1024 =
43 039 bytes and a longer value is refused before any field is read. The signed `IdentityDoc` and
`DeviceList` bytes, the pin and the reload guard are not kept: the account id is the hash of
the identity keys, so it pins them, the revoked keys and the floors keep every revocation, and the
reload guard only rebuilds held bytes, which are gone. The reader is strict: length first, then the
format byte, canonical keys, strictly ascending order and the rules of the checkpoint (no `added_at`
of 0, a floor and a count that are both 0 or both not, no revoked key added below the floor, nothing
after the last key), all by the same rules of the checkpoint (`StoredReloadState::from_store`). A value that fails is
`ContactError::ContactTombstoneMalformed`, never read as "no tombstone" and never rewritten. An
account with only a tombstone is no contact (`ContactError::ContactUnknown`).

**The re-add of a deleted account** is the first write of `contact.v1.<account id>` while a
tombstone is held, whatever the caller (the user adding the contact again, the served records of a
fetch, the records a first message attaches): `contacts::replace_in` and `contacts::replace` check it
in the transaction that writes the record, by the one function `Tombstone::admits`. The `IdentityDoc`
and the `DeviceList` must have a version at or above the tombstone's (equal is allowed), the floor and
the compacted count must not be lower, and every revoked key of the tombstone must be in the revoked
set of the record unless the floor of the record revokes it (the keys of `ContactRecord::is_followed_by`
and its one body `checkpoint::is_followed_by_keeping`, without the pin, which the account id
gives, and without equal bytes). A record that fails is `ContactError::ContactNotNewer` and nothing
is written. The store never merges keys into the record: the caller builds it from the tombstone's
revoked keys (`StoredContact` applied with the revoked set of the tombstone, section 2.6 merge list
point 5), so a revoked key is never active again, and a record that holds such a key live without
the revocation is refused here. A successful write removes the tombstone in the same transaction;
a contact held beside a tombstone makes `contacts::load`, the first write and `delete_in` give
`ContactError::ContactTombstoneMalformed`, and nothing is repaired. A re-add brings back no history,
trust, correspondent, grant or fan-out state: the delete removed them. The checks run on a stranger's
first message as on a user add, so a deleted account costs a stranger no more than any other.

**The delete of a contact** (`contact_removal.rs`, `delete_contact_in`) takes the caller's
`Transaction`, so a failure in any step rolls back every other. The contact record is read first
(an account that is no contact changes nothing); then, per account, it replaces the record by the
tombstone and removes: every session row of every device address (`session.v1.<account>.`), the
device notices (`contact.device_notices.v1.`), the cached public profile (`contact.profile.v1.`), the
correspondent and trust records, the mark that the contact wrote (`heard-from.v1.`), the local name,
the kept nodes (`kept-nodes.v1.`), the received write grants (`grant.v1.<account>.`), the fan-out
record, every queued copy and every copy awaiting its acknowledgement (ended as
`Dropped(ContactGone)`, ADR 0021 section 2.6.2) and the local chat history. Each family is removed
by the module that owns its names, and a row of a family that is not canonical is removed too: a
delete repairs, it does not read. What stays is replay protection that expires by itself: seen base
keys, used prekey ids and seen message ids.

**The eviction of a message request** (`message_requests/evict.rs`) uses the same body
(`remove_account_in`) as the delete, for an account that never became a correspondent. The
head of a request (`message-request.v1.a.<account>`: format `0x01`, the unix seconds it was first
seen, a byte of flags: bit 0 when the contact write of the request removed a tombstone, bit 1 when a text of the
request was not kept, and no other bit), the texts of the request (`message-request.v1.t.<account>.<index>`, ADR 0028
section 2.10) and the list of base keys of the account (`seen-base-key.list.v1.<account>`, ADR 0014 section
2.6.2) are removed by both; the texts and the list go by name, without being read. The setting that refuses strangers
(`message-request.v1.refuse-strangers`, ADR 0021 section 2.7.1) shares the reserved prefix and names no account, so no
removal touches it and it never counts as a request. The
differences: the eviction takes a token that `pigeon_core::message_requests::admit` decided (the
victim, the exact bytes of its head and the count of requests, applied as a compare-and-swap on all
three, ADR 0028 section 2.6); it refuses an account that has a correspondent record (a record that
does not read back counts as one) and a victim whose head, list, contact or history counter does not
read back, removing nothing; it removes the seen-base-key rows the list names, which a delete keeps;
and it writes a tombstone only where the head flag says the contact write of that request removed
one (`contacts::replace_in` returns it), so an account that was never deleted gets no tombstone and
a deleted one gets back exactly the one its return replaced. The delete and the eviction remove the head, the texts and the list; the add of a
correspondent removes the head, refuses (`RequestTextsLeft`) while a text of the request is left, and keeps the list, which belongs to the account and outlives the acceptance; only the delete and the
eviction remove the account. An account holds the correspondent record or the head, never both.

**The delete of a message request** (`message_requests/remove.rs`, `delete_in` and `delete_named_in`) is the eviction
without the token: the user names one request, or many that the list named, and the same function removes each
(`remove_checked_in`, then `remove_account_in`), so there is one removal body for the delete of a contact, the eviction and
the delete of a request. It refuses an account that has a correspondent record (a record that does not read back counts as
one), so no call of it ever deletes an accepted contact, and it refuses an account without a head (`NotARequest`). It removes
everything the eviction removes, including the seen-base-key rows the list names, and it writes a tombstone only where the
head flag says the contact write of that request removed one. A head that does not read back no longer says so. The user can
still delete that request, and the delete is then the one of a contact (`delete_contact_in`): it writes the tombstone, so the
floors of an account that may have been deleted before are never lost, and it keeps the seen-base-key rows, which go with their
prekey pair. A list of base keys that does not read back does not stop the user either: the head still decides the tombstone, and
the rows the list named (at most 64) stay until their prekey pair is wiped, so a replay is still refused. An eviction never takes
a request with a damaged head or list, and no network input can damage a head, so no stranger makes a profile
write that tombstone. A request whose contact does not read back is refused (`RequestUnreadable`): the contact holds the floors
that a tombstone needs. Where the removal writes the tombstone, the whole contact record is read before the first write, its
device keys and the absence of a tombstone beside it included; where it writes none, nothing reads those keys, so a request
whose only fault is a device key that is not canonical is removed. `delete_named_in` runs the one-request body for each stored head that a name fits (the account and the time first seen, or that the head does not read back, ADR 0028 section 2.9) in one
transaction: a request that nobody named stays whole, a named one that the delete of one refuses as unreadable is skipped and counted in the answer (`unreadable`), an
accepted account is never deleted, a named request that is gone is counted (`gone`), and any other failure rolls back the whole call, as a close of the handle does, which is asked for before each stored head. A malformed history counter is such a failure, a
fault of the whole profile and not of one request: every removal reads the counter of every conversation to rebuild the total
(ADR 0028 section 2.10), so while one is malformed the delete of any other request, and the delete of many when it has another
request to remove, fails with `HistoryMalformed` and removes nothing. The request that owns the counter is refused as unreadable. Every removal of an account (the delete of a contact, the eviction and
the delete of a request) ends, in the same transaction, with the settling of the acknowledgements owed to that account
(`seen_messages::settle_account_in`, one scan and a swap of each owed entry without a second look-up, so an id held in both forms
is repaired to its shown form and never fails the removal; at an eviction inside a receive this is at most the owed entries of one
account, 4 096): the entries of its seen message ids that were owed become shown, so no deleted text is
acknowledged when the user adds the person again, and the entries of every other account stay as they were. The seen message
ids, the eviction watermark and the floor stay, as for the delete of a contact, so a text already shown builds no request
again when it arrives again (ADR 0021 section 2.7). A delete is a local change: it makes no network request and is not
synchronised to the linked devices of the account, each of which keeps its own requests.

**Module notes: `crates/store/src/contacts/reload_pairs.rs`.**

The reload guard of a contact record: the pairs a verifier stores beside the
newest signed `DeviceList` so it can rebuild the list it joined in memory
after a restart without admitting more than that list did (section
2.6, merge list, points 3 to 5).

**Allowed pairs** are the `(device id, device key)` pairs that were active
in the joined list and that the newest bytes list under that same id: they
stay listed after the reload. At most `MAX_ALLOWED_PAIRS`, one per device
id, strictly ascending by key. **Pinned pairs** are every other live entry
of the joined list under the id the joined list held it: after the reload
they are pins, which count for every cap and room check, take part in the
choice of their id and never hold it (a pin is lifted only by a newer list
that lists the key live at or below the pinned id). At most
`MAX_PINNED_PAIRS`, strictly ascending by key, and the ids **may repeat**
(two pins under one id are two keys the joined list held under it). The
revoked keys, the allowed pairs and the pinned pairs of one record hold
pairwise different keys, and together at most
`MAX_DEVICE_ENTRIES` entries (the cap of a list, so the reload fits by
construction). One state has one encoding: `from_store` checks the shape and
`reload_state` stores a guard exactly when a plain rebuild fails or differs from
the rebuild with the guard.

**Direction of an edit** (the store is the writer API of the profile, and
whoever writes the database file directly holds the profile key, the class
of accepted risk R7 of `docs/security/threat-model.md`; the charter does not defend against that writer, it only means that no code of
the program builds a stored set by hand, so R7 is unchanged). Adding a pin, or
moving an allowed pair to the pinned pairs, admits less. Deleting an allowed
pair or a pin, lowering the id of a pin, adding or swapping an allowed pair,
lowering a count and stripping the guard (a guarded record rewritten with no
guard) admit more and need that key. Through the writer API the store
refuses a replacement that raises the id of a held pin at any version, and
one that deletes a held pin at the same version or when it holds a guard
itself, by `reload_pairs::guard_is_followed_by`; a replacement with no guard at a
higher version is proven by the caller (the rebuilt list admits no more
than the joined list), because the store cannot count entries.

Neither set holds a secret: every entry is a public device key and an id.

**Module notes: `crates/store/src/correspondents/trust.rs`.**

The trust record of a contact: whether the user verified its safety number,
whether its identity was marked as changed, and the changed identity the user
last acknowledged (ADR 0025 section 10, "Verification", and section 3.6.6 item
3; flow F09).

The record lives beside the correspondent record of `super` and is not a new
format byte of it: a mark must be written for a held contact that is not a
correspondent (a stranger whose first message stored it), no receive path
may write the correspondent record, and `super::contains` answers only whether the account is accepted and stays the record that the authorization reader of grants and of the linking carrier reads. It is also never the contact record (`contacts`): replacing a
contact keeps its trust state.

**Record name and layout.**

```text
trust.v1.<account id, 64 lower-case hex digits>
  format (1) = 1                                                     1 byte
  trust (1)        0 unverified, 1 verified                          1 byte
  conflict tag (1) 0 none, 1 changed                                 1 byte
  conflict key     present only with tag 1, an ML-DSA-87 key         2592 bytes
  acknowledged tag (1) 0 none, 1 a key was acknowledged              1 byte
  acknowledged key present only with tag 1                           2592 bytes
```

One account has one name, computed from the typed `AccountId` and never
parsed back. An absent record is the default state: unverified, no conflict,
no acknowledged key. The record holds public keys only.

**Canonical form.**

One state has one encoding. A tag is exactly 0 or 1, a key is present if and
only if its tag is 1, the length is exact and no byte follows. A value that
decodes is the encoding of the state it decodes to. Three states are refused
as malformed because no writer produces them: the default state (that is an
absent record), an acknowledged key without the verified bit (the user
acknowledges a changed identity by reconfirming it, which verifies), and a
conflict equal to the acknowledged key (an acknowledged key is not marked
again). A stored value that is not canonical is `ContactError::TrustMalformed`:
it is never read as "absent" and never written over, so damage fails closed
and stays visible, as for `ContactError::CorrespondentMalformed`.

**Writes.**

A write applies a `TrustVerdict` that `pigeon_core::contacts::trust::decide`
made and the store never builds one. The verdict carries the bytes it was
decided from and names the record by its subject, so one verdict can write only
the record of the contact it was decided for. A new record is written by
`put_if_absent` (the read found none) and a changed one by `replace_if` against
the bytes the verdict carries, one statement each: of two writers that read the
same state, exactly one wins and the other gets `ContactError::TrustChanged`
and decides again. A verdict is consumed by the write, and a verdict that
changes nothing (`Transition::Unchanged`) writes nothing. The prefix `trust.v1.`
is closed to the generic writers and deleters of the database (ADR 0028 section
2.1), so no call that was meant for another record changes or removes the record
that decides whether a text may be sent to the contact.

**Module notes: `crates/store/src/local_names.rs`.**

This note is about the local name of a contact. The module also holds the local name of
an own device, in a record of its own under the same prefix: ADR 0028 section 2.9,
"Local names".

The local name of a contact: a label the user gives a held contact, which only this
profile keeps. Record `local-name.v1.<account id in lower-case hex>`: the format byte
`1`, then the name behind a one-byte length, and nothing after it. A name is 1 to 128
bytes of UTF-8 (the display-name cap of a `Profile`, section 2.6.4) with no control
character (the text rule of section 2.6.4); `LocalName::new` is the one place that rule
is applied, before any write and again on every read, so a name has one encoding. An
empty name is refused: "no name" is the absent row and is cleared by its own call. A
stored row that is not exactly that is `ContactError::LocalNameMalformed`: never read
as "no name", and a set or a clear of the account replaces it, so the user can repair
the label.

The account must hold a contact record when a name is set or cleared
(`ContactError::ContactUnknown` otherwise, nothing written); an accepted correspondent
is not required. `contact_removal::remove_account_in` removes the row with every other
family of the account, in the same transaction, for the delete of a contact and for the
removal of a message request; an account added again after its delete has no name.

The name is in no signed record, no published `Profile`, no message and no
provisioning set of a linked device: it is a row of the profile file and nothing else,
so no other device of the user and no contact learns it. It names a contact of the
user, so the types have no `Debug`, `Display` or `Serialize` and an error carries no
text of a name. It holds no key and no secret. The prefix `local-name.v1.` is closed to
the generic writers and deleters of the database (ADR 0028 section 2.1).

**Module notes: `crates/store/src/heard_from.rs`.**

`heard-from.v1.<account id>`, the byte 1: a text of this contact was stored in the chat on this
device since the contact was added. No record: no text was stored. Written with the received row, in its transaction, by the one
write path of the history, so a text of a message request counts once the acceptance moved it into
the chat; a message that is refused, a duplicate, a control message and a text whose sender is not
confirmed store no row and leave no mark. Kept when the history is deleted or pruned; removed with
the account by `contact_removal::remove_account_in`. Any other value is
`ContactError::HeardFromMalformed`; the writer does not read a stored value, so a damaged mark stops
no receive. No authorization rule reads it. It says who wrote to the user, so it is not logged.

**Module notes: `crates/store/src/kept_nodes.rs`.**

The nodes kept with a contact that was added by its card (ADR 0021 section 2.16.1, item 4).
Record `kept-nodes.v1.<account id in lower-case hex>`: the format byte `1`, the count (one
byte, 1 to 3), then for each node the length of its address (one byte, 1 to 255) and the
address as a binary multiaddr, and nothing after the last one: at most 770 bytes. The store
checks this layout at the write and at each read. The SDK checks, at the write and at each
read, that every address is canonical and ends in `/p2p/<peer id>` and that no peer id appears
twice, with the constructor of a contact card, so one list of nodes has one encoding. A row that
fails either check is `ContactError::KeptNodesMalformed`: never read as "no kept nodes".

`set_in` writes the row of an account that holds a contact record
(`ContactError::ContactUnknown` otherwise, nothing written) and says whether a row was
stored, was the same or was replaced; it compares the stored bytes and does not read them, so it
also repairs a damaged row. Only the add of a contact by card calls it, and only the add by username and
`contact_removal::remove_account_in` delete the row. The prefix is closed to the generic writers
and deleters of the database (ADR 0028 section 2.1). The addresses name nodes that a contact of
the user uses, so the type has no `Debug`, `Display` or `Serialize`, and an error carries
no address. The row holds no key and no secret.

**Module notes: `crates/store/src/sessions.rs`.**

The sessions table: one row per device address (section 2.6, rules
R1 and R2).

A row is named `session.v1.<address>`, where the address is the
`SessionRecordAddress` of the device (account, device key hash and device
id), and its value is the opaque export of `pigeon-crypto`
(`pigeon_crypto::session::record::ExportedSessionRecord`): the provenance
byte, the address the record belongs to and the libsignal record, **in one
value**. The byte has no row or column of its own, so a write that changes
the record changes the byte in the same statement, and no code path can
update one without the other (R2).

The store keeps bytes and checks none of them: `Session::import_stored`
refuses a value with a missing or unknown byte, another device's address, a
cut or non-canonical record, and such a row counts as no record. The row name
is derived from the address and nothing else; a record copied into the row of
another device is refused by the address field it carries.

A stored row becomes an `ExportedSessionRecord` only as the answer to a read
that `pigeon-crypto` started. `SessionRecordStore::read_record` takes a
`StoredRowReader`, which `pigeon-crypto` makes once per read (a linear token:
no `Clone`, `Copy`, `Default` or public constructor, consumed by `record`, and
its lifetime ends with the read), and the store turns the bytes it found into
the record with it. No other crate can make a record from bytes, except as the
answer of an implementor of `SessionRecordStore` to a read this crate started
(the import checks those bytes), and none can make a reader or import a
record it holds: `Session::import_stored` reads the row and imports it in one
call (`Ok(None)` for a missing row and for a row the import refuses;
`StoreFailed` when the row cannot be read), and `Session::commit_record` makes
its own reader for its compare. A test double of the store gets a reader from
`StoredRowReader::for_a_store_double`, which exists only under the
`test-support` feature of `pigeon-crypto`.

Two views, because the commit of a session is a compare-and-swap that must
read and write in one transaction (`Session::commit_record`):

- `SessionTable` reads through a `Database`; it is the lookup the open of
  a first message uses (`StoredSessions`), and it **refuses every write**, so
  an open can never store a session;
- `SessionRows` reads and writes through the `Transaction` of the caller,
  so the commit shares the transaction with the contact and the prekey record
  (step 6 of the decrypt-then-bind order).

`read_record` answers `Ok(None)` only for a missing row; any failure to read
is an error and never an empty answer (a stored record that is only
unreadable must not make the next send start a new session). Nothing here
logs, formats or returns a row: `SessionStoreFailure` says only that the
store failed.

#### 2.6.8 Module notes: the identity records, sessions, signed statements and wire forms of `crates/crypto` and `crates/proto`

Each note holds the detail of the named file's module doc beyond its purpose, invariants and anchor; the module doc points here. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

The notes of the mailbox, intro and payload files (`intro_confirm_proof.rs`, `intro_read_proof.rs`, `mailbox_confirm_proof.rs`, `mailbox_proof.rs`, `mailbox_registration.rs`, `mailbox_write_proof.rs` and `write_grant.rs` of `crates/crypto`; `mailbox_v1.rs`, `mailbox_v1/confirm_statement.rs` and `payload_envelope.rs` of `crates/proto`) are in [ADR 0021 section 2.5.3](0021-mailbox-write-permission.md#253-module-notes-own-mailboxes-received-grants-correspondents-grant-fan-out-the-payload-the-proofs-and-the-wire-forms).

**Module notes: `crates/crypto/src/address.rs`.**

The libsignal address of a peer device (crate-private).

libsignal names a remote party with a string and a device number, and finds
a session by that pair alone; before it encrypts it checks only the remote
identity key, which every device of an account shares
(`message_encrypt`, `rust/protocol/src/session_management.rs` at
`b2a5c30`). Two forms:

- `device_address` (decision S2, ADR 0011 section 2.6): the name is
  `hex(AccountId) "." hex(SHA-256("pigeon.device-address.v1" ||
  device_auth_public_key))`. A device id reused by a new device key is a new
  address, so a session opened with the revoked holder of the id can never
  be found for the new one: id reuse is safe by construction.
- `protocol_address`: the name is `hex(AccountId)` only. No session
  constructor of the product names a remote device this way (ADR 0011
  section 2.6, "Bypass paths"); it names the local side of a
  session and the provisional sender of a first message before its device
  is known. It must not be used where device ids are reused.

The linking temporary identity has its own id type, and each form has a
separately named entry for it (`temporary_device_address`,
`temporary_protocol_address`); both entries share one body per form over
the 32 id bytes, so a temporary id never converts into an `AccountId`.

**The filter hash.** The sweep of the rows of revoked keys (section 2.6 point 6.5) compares the stored keys of a contact
with the key hashes of its session names, and those of the own observed set with the key hashes of the own session names and
of the received grants of the own account. It hashes a stored key before its canonical form is checked
(`is_hash_of_unchecked_key_in`). That is the one place where bytes that are not checked are hashed under this prefix. The hash
answers one yes or no and is never stored, returned, shown or signed. A session name is written from a canonical key only, so
bytes that are not canonical match no name, and a key that matches is checked before anything is deleted for it.

An address names an account; it never decides trust. Under `AccountId` v2
one classical key belongs to many accounts, so the identity store
(`pigeon_keys::store`) trusts a key at an address only when it is the key that
verified state put there.

The names are not libsignal service ids, so libsignal leaves the addresses
out of the message MAC (`SignalMessage::serialize_addresses`,
`rust/protocol/src/protocol.rs`): an address only selects the session.

**Module notes: `crates/crypto/src/identity_records.rs`.**

Signing and verifying the identity records of section 2.6:
`IdentityDoc`, `DeviceList` and `Profile`, dual-signed from v1 (ADR 0012
section 2.8). `pigeon-proto` owns their wire form, their structural rules
and the canonical bytes the identity signs (`pigeon_proto::identity_records`);
this module adds everything that needs cryptography.

A verifier, for every record, in this order (the cheap checks first, and
nothing is hashed or verified before the canonical-form check):

1. size cap, protobuf, canonical encoding and structure (`pigeon-proto`);
2. every key in canonical form (`IdentityPublicKey::from_serialized`,
   `DeviceAuthPublicKey::from_serialized`; ADR 0001 section 2.9);
3. the account: `account_id` is the account being checked, and for an
   `IdentityDoc` it is `AccountId::of` the record's own two identity keys
   (the classical key and the hash of the PQ key, ADR 0001 section 2.9.1);
4. the version: higher than the one the verifier knows, or refused (section 2.6, `check_newer`);
5. the pin: a PQ key other than the one the verifier pinned is refused (ADR
   0012 section 2.8);
6. both signatures over `domain || layout`, rebuilt from the decoded values
   (ADR 0011 section 2.1), with the keys of an `AccountKeys`: from a
   verified `IdentityDoc` or from the account's own seed, never from an
   unsigned field (ADR 0012 section 2.8). `XEdDSA` is checked first and
   ML-DSA-87 only if it passed (ADR 0014 section 2.5).

The entries named `*_gated` are a node's: the same body with a
`Slot`, asked between steps 5 and 6
(`crate::signature_gate`).

`device_list::DeviceSet` is the content of a `DeviceList` with the merge of section 2.6: additions and revocations are unioned and a revocation always wins.
`device_join::DeviceListJoin` is a node's view of an account's devices:
the same join, kept as state, refusing a list that revives a revoked key
(ADR 0014 section 2.4). `linking_bundle` is the temporary bundle of device
linking (ADR 0025): the secret `TemporaryIdentity`, the signed
`LinkingBundle`, the `VerifiedLinkingBundle` witness and the verified
linking target.

A signer refuses an identity key and a PQ key of two seeds
(`RecordSigner::new`). The only signers of such a pair are the test-only
ones of `conflicting_signer`, compiled for tests and the `test-support`
feature only (ADR 0012 section 2.8).

A record of a pinned account that carries another PQ key is refused by
every verifier above (step 5). `identity_conflict::IdentityConflict::prove`
is the one reader of such an `IdentityDoc`: from its classical signature
alone it proves the conflict, and it never yields a verified record or a key
to pin (ADR 0012 section 2.8).

**Module notes: `crates/crypto/src/identity_records/device_list.rs`.**

`DeviceList`: the account's devices, and the merge of concurrent lists
(section 2.6: additions are unioned, revocations too, and a revocation always
wins; the result is signed as version + 1).

**Keyed by device key, not by device id** (ADR 0011 section 2.6). A list holds one entry per
device authentication key it carries: the id the key was added under, whether it is revoked,
and `added_at`, the version of the first list that listed it. A revocation is a tombstone on
the key, so a revoked key is never valid again under any id, while its id can be given to a new
device. Beside the entries a list carries a signed checkpoint (`checkpoint`, ADR 0011 point
7): its floor revokes every key first listed below it that the list does not carry. The merge
is a join under both checkpoints (point 7.3), per key:

```text
(id a, revoked r, added_at t) ⊔ (id b, revoked s, added_at u) = (min(a, b), r or s, min(t, u))
x ⊔ absent = x, revoked when the absent side's floor is above added_at(x)
```

under the larger floor and the larger `compacted_count`, after which every tombstone below
the floor is dropped, so the result is canonical. Over lists that agree on each key's
`added_at` the merge is commutative, associative and idempotent, and a revoked key stays
revoked in every merge (proptests in `tests/it/identity_records_merge.rs`). A contact's reload
can also hold **pinned** keys (`reload`, `Entry::join`).

**Which key holds an id** is a pure function of the set, computed when it
is read: among the keys that are not revoked and carry that id, the
largest (byte order) is **active** unless pinned (then no key is); the
others are **standby** (two devices linked concurrently under one id; the
loser sees `Standby`, revokes its own key and links again under a free id).
The view is computed from the merged set, so it never depends on the order
of merges.

**Contacts join, never replace**:
`VerifiedDeviceList::verify` takes the list the verifier already holds and
returns the join, so an owner's newer but unmerged list cannot bring a
revoked key back. **The cap** (`MAX_DEVICE_ENTRIES`) is a cap per list:
at the cap a key is added only by compaction
(`DeviceSet::add_compacting`, point 7.4: the tombstones below the new
floor are dropped and counted), and a revocation still works: it changes
an entry, it adds none.
**A list at or below the held version** still teaches its tombstones
(`VerifiedDeviceList::learn_from_stale`, ADR 0011 section 2.6, merge list, point 6).

**Why reusing an id is safe**: see the private `entry` module (decision S2, ADR 0011 section 2.6).

**Module notes: `crates/crypto/src/identity_records/device_list/entry.rs`.**

The stored form of one device key: its entry, and the conversion to and
from the `DeviceList` record's entries (for one key, and for a whole set).

**Why reusing an id is safe** (decision S2, ADR 0011 section 2.6, the
module documentation of `device_list` points here): libsignal finds a
session by (name, device id) and, on send, checks only the remote identity
key, which every device of an account shares (`message_encrypt`,
`rust/protocol/src/session_management.rs` at `b2a5c30`). A device-bound
session is opened with a `RemoteDevice`, whose libsignal address name
includes a hash of the device key, so a session opened with the revoked
holder of an id is never found for the new holder.

**Pinned entries** (ADR 0011 section 2.6, merge list, points 3 and 4) exist
only in a contact's reloaded list (`reload`): a live key the reload could
not keep as listed. No pin leaves this crate on the wire: the record entry
of a pin is a tombstone (`Entry::to_record`), and the signer refuses a set
that holds one.

**Module notes: `crates/crypto/src/identity_records/device_list/reload.rs`.**

The reload of a contact's list after a restart: which pairs a verifier
keeps as listed and which it pins (`VerifiedDeviceList::reload_pairs`),
the checkpoint it stores beside them (`StoredReloadState`, with `StoredRevocations`: the one place the stored sets are made, `reload_state` for a list that verified and `from_store` for the rows of the store, which takes the `StoreCharter`), the check that
a rebuilt list admits no more than the list it replaces
(`VerifiedDeviceList::admits_no_more_than`), and the one view through
which the tombstone rule reads a set that may hold pins.

**Why pins** (ADR 0011 section 2.6, merge list, points 3 to 5). A verifier
stores the newest list it accepted and rebuilds its joined list from it
(`VerifiedDeviceList::restricted_to_allowed_pairs`). The joined list can
hold live keys the newest list does not give the same way: a standby key, a
key the newest list omits, a key it lists under another id. Dropping them
would let the next list add them again by the rules of a fresh join, so a
key the joined list kept from its id would become active after a restart. A
dropped live entry is therefore kept as a **pin**: it counts for every cap
and room check, it takes part in the choice of its id and never holds it (a
pinned winner leaves the id with no active key, status `Standby`), and it
is lifted only by a newer list the join takes that lists the key live under
an id at or below the pinned one; that is exactly the state the joined list
holds. The stale step, the trusted revocations, the reload and the cap
fallback never lift a pin; a revocation of a pinned key applies on every
path.

**What a pin cannot do.** Adding a pin never makes a key active in that
reload: a pin only blocks its id or is outranked. A pin the joined list
never held, under an id below the one a later list gives, moves that key
out of the later id and can let another key that list lists there win;
deleting a pin can do the same. Both are the class of an allowed-pair swap
(a writer of the profile, the profile key), so the store refuses a
replacement that drops a pinned key through its writer API.

No pin is signed, hashed or written to the wire: the record entry of a pin
is a tombstone and the signer refuses a set that holds one.

**Why a stored checkpoint** (ADR 0011 points 7.1 and 7.7, row D22 of ADR 0025 Appendix A). The
joined list can hold a floor above the newest list's (learned from a stale
list or a fork) and an `added_at` for keys the newest list does not carry
(a stored tombstone, a pin) or carries higher (the join keeps the smaller).
Rebuilt from the newest list alone, the floor would be lost and a key the
floor revokes could come back; so the verifier stores the floor, the count
and the `added_at` of every key it stores, and the rebuild takes them.

**Module notes: `crates/keys/src/ready.rs`.**

Runs a libsignal future that must be ready on its first poll (crate-private
in the key adapter `pigeon-keys`).

libsignal's session functions are `async`, but every store of the key adapter
is in memory and answers immediately, so the future completes without ever
yielding. Polling once with a no-op waker keeps the public API synchronous
and needs no executor, which also works on `wasm32-unknown-unknown`. A
future that does yield would be a bug in a store, reported as an error
instead of hanging.

**Constraint on every store behind `run_ready`.**

The stores must be synchronous: no async I/O (database, file, network or
channel) may sit behind them. `run_ready` polls once and drops the future
when it is `Pending`, so a store that awaits real I/O makes the call fail
with `KeysError::Internal` (which `pigeon-crypto` maps to
`CryptoError::Internal`) and, because libsignal's functions write to
several stores as they go, the abandoned operation can leave the stores
partly updated (for example a ratchet advanced but the identity not saved).
A persistent store must therefore either keep an in-memory image that
it flushes after the call, or replace this module with a real executor and
make the session API async; it must not put awaiting I/O behind this
function.

**Module notes: `crates/crypto/src/secret_payload.rs`.**

The plaintext buffer that may hold a secret on its way into a session (ADR
0021 section 2.2, "Secret exits").

A write grant carries the private write key. It may leave the device only
inside a payload that a libsignal session then encrypts. `SecretPayload`
is that payload: a zeroizing buffer of fixed capacity that a grant (and the
envelope around it) is written into, with **no** way to read the bytes back
and exactly two exits, both of which encrypt, and only on a send-ready
session: `SecretPayload::encrypt` on a session and
`SecretPayload::seal_first_message` on a pending session binding. There is
no `Debug`, `Display`, `Clone`, `Serialize`, `Deref`,
`AsRef` or bytes getter (compile-fail tests in
`tests/ui/fail/secret_payload_*.rs`).

The capacity is fixed when the buffer is made and never exceeded, so the
buffer never reallocates and leaves no unwiped copy of a secret behind.

**Module notes: `crates/crypto/src/session.rs`.**

A one-to-one libsignal session: PQXDH key agreement and the Double Ratchet
(ADR 0025 section 10, spike S1).

The initiator builds a session from the verified bundle of one device
(`Session::initiate_to_device_with_registration_id`); the responder builds
one from the private halves of the bundle it published by opening the first
message it receives (`UnboundFirstMessage::open`,
`crates/crypto/src/session/first_message.rs`), which completes the handshake. Messages are framed with a one-byte type tag (see `framing`)
and travel as opaque bytes.

While it is used a session's state is in memory, in stores implemented
privately over libsignal's store traits. `record` is its stored form and
`provenance` says whether it may send a secret (ADR 0011 section 2.6, R1 to
R3). No libsignal type appears in this module's public signatures.

**The guard (ADR 0011 section 2.6, I1 and V5).** Every session is bound to
the key of its remote device. `Session::encrypt` refuses a session-starting
state and `Session::decrypt` a `PreKeySignalMessage` with
`session_binding` and opened with `UnboundFirstMessage` and `bind`. There is
no constructor that names a remote device by account and device id only, so
there is no exemption to forget.
The linking provisioning is bound too, through `linking` (ADR 0025
section 2.8.1).

**Module notes: `crates/crypto/src/session/send_ready.rs` and `crates/crypto/src/identity_records/fetched.rs`.**

`FetchedDeviceList` holds the bytes of the list a node served for one account and `FetchedAnswers` holds every answer of
one rotation with how it ended (`AskedNodes`); each is made only by `from_node`, which takes the `DirectoryCharter`, and
`FetchedAnswers` has no way to remove, read or iterate an answer. `SendReadyConfirmation::decide_answers` is the one
decision of rule R3 (section 2.6.5, R3) and `decide` is the rule on a set of one: the checks run in the order of the
module documentation, the account and stored-state checks first and no signature before them, then each distinct answer
through `VerifiedDeviceList::learn_from_stale` and `verify` (`identity_records/device_list/answers.rs`), then the stored
revocations. `Session::confirm_send_ready` spends the confirmation; `promote_to_send_ready` is the crate-private
promotion of the refused linking reply, which `BoundProvisioning::seal_refused_reply` allows only for the fixed padded
body.

**Module notes: `crates/crypto/src/session/binding.rs`.**

The CB1 session binding (ADR 0011 section 2.6): a signature by
the initiating device's authentication key over the 190 bytes that name the
session state it started, so the responder can reply on that very state.

Two sides, both here:

- **Initiator** (rules I1 to I4): `Session::session_binding` is step one
  and `PendingBinding::seal` step two. The pending value holds the session
  mutably between the two, so the record cannot change in between, and the
  seal checks that the sealed message names the signed base key before the
  stored record moves.
- **Responder** (rules V1 to V5): `UnboundFirstMessage::bind` in
  `first_message` calls the crate-private `verify_for_responder`.

The statement is the domain and the fields of
`pigeon_proto::session_binding::session_binding_signed_fields`, rebuilt from
authenticated values by the verifier and never parsed. The
signature is `XEdDSA` through `DeviceAuthKey::sign` and
`DeviceAuthPublicKey::verify`; nothing new is signed, derived or drawn
(ADR 0013 does not change). The signature is a transferable proof that the
initiator's device started a session with the responder's device
("Deniability of contact" in the ADR): it is never logged, stored or
forwarded, which is why it has its own type.

**Module notes: `crates/crypto/src/session/first_message.rs`.**

Decrypt-then-bind for a first message (ADR 0011 section 2.6, decrypt-then-bind list, steps 3
and 5): the typed `UnboundFirstMessage` and its only exit,
`UnboundFirstMessage::bind`.

The sender's records travel inside
the encrypted first message, so the device that yields the sender's
`RemoteDevice` is known only after the message is decrypted. The
decryption therefore comes first and must have no effect:

- It runs on **copies**: the session record the caller holds for the
  provisional sender, a fresh identity store (libsignal saves the sender's
  identity while it decrypts) and fresh prekey stores built from the
  borrowed `PrivatePrekeys`. The sessions the caller holds are
  only read, so they are unchanged whatever becomes of the message, and no
  one-time prekey is spent: the caller removes
  `BoundFirstMessage::spent_one_time_prekey_id` in its commit transaction.
- The Kyber store of every open asks the receiver's `SeenBaseKeys` port
  (`session::seen_base_key`): a base key the caller already committed is
  refused, and the caller commits `BoundFirstMessage::fresh_state`.
- Before `bind` the plaintext is only **lent**
  (`UnboundFirstMessage::untrusted_plaintext`) so that core can unpad it
  and the sdk can verify the records and read the binding; nothing read
  through the loan is shown, stored or acted on except that verification.
  The owned `Zeroizing` plaintext leaves only through `bind`, which consumes
  the unbound value; a dropped one wipes it.
- The unbound value never encrypts and is never stored.

**Module notes: `crates/crypto/src/session/record.rs`.**

The stored form of a session (ADR 0011 section 2.6, R1 and R2; session
persistence): one opaque record per device address, its provenance byte, and
the commit that never loses an update.

**Layout of a record.**

```text
provenance (1) || device id (1) || device address name (129) || libsignal record
```

The provenance byte is the closed list of R2. The device id and the name are
the libsignal address (decision S2), held in the record because a label that
only the caller supplies cannot tell two devices apart (provenance rule of
the ADR): a record of the revoked holder of an id is refused under the new
holder. The rest is what libsignal's `SessionRecord::serialize` wrote, and
it must parse and serialize back to the same bytes, so one record has one
encoding.

The record comes from the local `SQLCipher` database, not from the network,
so there is no size limit to check; every field has an exact length or is
re-encoded.

**What counts as no record.**

Import refuses (`SessionRecordError::Refused`) a record that is empty, has a
byte off the closed list, is too short for the address, names another address,
does not parse, is not canonical, has no current state, is below the session
floor (`floor`), or holds a local identity key that is not this account's or a
remote identity key that is not the peer's verified key (byte equality with the
keys of verified state, never a hash of a key against an address: under
`AccountId` v2 one classical key belongs to many accounts). All of these count
as no record (R2). A store that cannot be read is a
different thing and is never turned into an empty answer (`SessionStoreFailure`).

**Module notes: `crates/crypto/src/session/seen_base_key.rs`.**

The seen-base-key rule of a first message (ADR 0011 section 2.6, "Replay and
delivery order"): a first message that starts a new state is refused when
its base key was already accepted with the same signed and Kyber prekey.

libsignal asks for this check itself: when a first message starts a new
state, `message_decrypt` calls `KyberPreKeyStore::mark_kyber_pre_key_used`
with the prekey pair and the base key, and its store contract says a
last-resort Kyber prekey must refuse a base key it has seen before. Every
Pigeon device has one Kyber prekey for the life of its prekey pair (and the
retired pair keeps its own, ADR 0014 section 2.6.1), so every first message
goes through that check. libsignal's own in-memory store
remembers only what one value of it saw; a fresh copy per open, and every
restart, forgets it, so a replay whose state left the 40 archived states of
the record (or whose record was lost) would open again.

The check here is `SeenCheck`, run by `CheckedKyberPreKeys`, the Kyber
store every open of a first message hands to libsignal (also the second
open of `bind`; the store itself is the key adapter's, since libsignal's
trait names its `PublicKey`). It asks
the caller's `SeenBaseKeys` port, which reads what the caller committed,
and records the key libsignal marked on the copy. The caller stores that key
(`super::first_message::BoundFirstMessage::fresh_state`) in the same
transaction that stores the session. A message that continues a state the
record already holds starts nothing, so libsignal marks nothing and the port
is not asked (no false refusal of message 2 before the first reply).

**Module notes: `crates/proto/src/identity_records.rs`.**

The public identity records of section 2.6: `IdentityDoc`, `DeviceList`
and `Profile`, their signing domains (ADR 0011 §2.2), the canonical
bytes the identity signs, and their protobuf form.

What this module guarantees, before any other code sees a record:

- **Size first.** `Signed::decode` refuses more than `MAX_RECORD_BYTES`
  before protobuf touches the input.
- **Counts before protobuf.** The entries of `network_ids`, `devices`,
  `capabilities` and `extensions` are counted from the bytes against their
  caps before protobuf collects them all.
- **One value, one encoding, one format.** A record is accepted only if it
  re-encodes to exactly the received bytes (ADR 0011 §2.2 (c)), then only
  with `format` `RECORD_FORMAT` (ADR 0011, record check list, step (2)).
- **Structure.** Every field has its exact length or its limit, lists are in
  strictly ascending order (no duplicates), the closed lists (device state,
  image format) refuse unknown values, and an unknown extension marked
  critical refuses the record (ADR 0011).
- **Signed bytes rebuilt, never received.** The signed message is
  `IdentityRecordFields::signed_message`, rebuilt from the decoded values:
  `domain || layout` (the layouts are in `layout.rs` and ADR 0011 §2.2), so
  the signatures never cover the protobuf bytes (ADR 0011 §2.1).

What it does not check (no cryptography here, ADR 0004): that the keys are
canonical curve points, that `account_id` is the hash of the identity key,
the versions and the signatures. `pigeon-crypto` does all of that on top of
this module (`pigeon_crypto::identity_records`).

**Module notes: `crates/proto/src/identity_records/layout.rs`.**

The canonical bytes the identity signs for each record (ADR 0011 §2.1 and
§2.2). Every message starts with the record's domain (ASCII,
no NUL, no length prefix), then `account_id` and `version`, which bind the
signature to one account and one version; integers are big-endian; every
variable-length part has a length prefix, and every list a count, so each
message parses without the total length.

```text
IdentityDoc  "pigeon.identity-doc.v2" || account_id (32) || u64 version
             || identity_public_key (33) || identity_pq_public_key (2 592)
             || u8 count || count x (u8 len || network_id)       ascending
             || extras
DeviceList   "pigeon.device-list.v2"  || account_id (32) || u64 version
             || u64 floor || u32 compacted_count
             || u16 count || count x (auth_public_key (33) || u8 device_id
                                      || u8 state || u64 added_at)
                                                            ascending key
             || extras
             state: 0x01 listed, 0x02 revoked (closed list, never reused)
Profile      "pigeon.profile.v2"      || account_id (32) || u64 version
             || u16 len || display_name (UTF-8)
             || u16 len || bio (UTF-8)
             || thumbnail(avatar) || thumbnail(banner)
             || reference(avatar original) || reference(banner original)
             || extras
  thumbnail  0x00 (none) | u8 format || u16 width || u16 height
                           || u32 len || image bytes
  reference  0x00 (none) | u8 format || sha256 (32) || u32 byte_length
                           || u16 width || u16 height
  format     0x03 WebP (closed list; 0x00 = none; 0x01, 0x02 reserved)
  extras     u8 count || count x u32 capability               ascending
             || u8 count || count x (u32 type || u8 critical (0x00 | 0x01)
                                     || u16 len || value)  ascending type
```

The record's `format` is not in the layout: it is the version of the
domain (ADR 0011).

The functions take validated values (`IdentityRecordFields::signed_message`
validates before it calls them), so every count and length fits its prefix.

**Module notes: `crates/proto/src/lib.rs`.**

Versioned network types (protobuf via `prost`), shared by node and client.

Every type that arrives from the network is size-checked here, before any
other code sees it (ADR 0021 section 2.0 and the rule that everything from the
network is validated against size limits before it is processed).

Module graph, without cycles: `limits` ← `error` ← `mailbox_id` ←
`challenge`. `limits` and `error` are crate-private; their items are public
through re-exports in `mailbox_id` and `challenge`. `mailbox_id` holds
the shared `mailbox_id::MailboxId`, its length and the
`mailbox_id::ProtoError` of a wrong length.

`identity_records` holds the identity records of section 2.6 (`IdentityDoc`,
`DeviceList`, `Profile`): their signing domains, the canonical bytes the
identity signs and their protobuf form. It depends only on `signing_domain`
and on `one_body`.

`directory` holds the messages of `/pigeon/directory/0` that a device
signs with its authentication key (ADR 0014: the static device bundle and
the one-time prekey batch), their signing domains and caps, and the wire
layer of the whole protocol: the typed requests and responses, the size cap
of each kind of message and the canonical-form rule (`pigeon-net` carries
them over `libp2p`). It depends on `identity_records` and `handle_entry` for the
shared lengths and types, on `limits` for the length rule of a node peer id,
on `challenge` for the nonce of a `ProveAccess`, on `signing_domain` and on
`one_body`. The statement that a `ProveAccess` signs is in `network_access`.

`mailbox_v1` holds the wire types of `/pigeon/mailbox/1` (ADR 0021 §2.12),
the only mailbox protocol: the registration record, the write proof,
challenges with a purpose and the intro requests. It depends only on the
shared modules.

`one_body` holds the check, run before protobuf reads anything, that a
`oneof` envelope is one canonical body field. It is shared by the
`/pigeon/mailbox/1` request decoder and the `/pigeon/directory/0` decoders
of `directory` and depends on nothing in the crate.

`session_binding` holds the CB1 session binding statement (ADR 0011 §2.6): the
signing domain and the 165 bytes of fields the initiating device signs after it.
It depends on `identity_records` for the lengths and on `signing_domain`.

`network_access` holds the statement of the account proof of a connection (ADR
0039 §2.1): the signing domain and the fields the device signs after it. It
depends on `challenge` for the nonce, on `identity_records` for the lengths and
the network id, and on `signing_domain`.

`member_file` holds the layout of the file that brings an account into a private
network (ADR 0038 §2.2): one function makes the bytes of the two signed records and
one reads them. It depends on `identity_records` for the size of a record.

`signing_domain` holds `SigningDomain<K>`, a signing domain typed with the kind of
the key that signs it (`DeviceAuth`, `Identity`, `MailboxKey` or `MailboxWriteKey`).
`challenge`, `directory`, `handle_entry`, `identity_records`, `mailbox_v1`,
`network_access` and `session_binding` define their domains with it, and only this
crate can. It depends on nothing else in the crate.

`payload_envelope` holds the versioned payload envelope (ADR 0012 row
V21): the version byte, the kind of each entry, the size limit
and the one canonical layout, checked before any body is read. It depends on
nothing else in the crate.

`intro` holds the one bound of the intro queue that a node and a client both
read: the longest wait of an unread intro blob (ADR 0021 §2.7.1, "Expiry"). The
node range-checks its expiry setting against it and the receive side of a client
derives the lifetime of a seen message id from it (ADR 0021 §2.6.2). It depends
on nothing else in the crate.

`signing_domains` (tests only) is the registry of the domain prefixes signed
with every signing key (the device auth key, the identity key, the node key,
the mailbox key and the mailbox write key) and checks that no two are
prefix-related (ADR 0001 §2.3, addendum A4).

**Module notes: `crates/proto/src/session_binding.rs`.**

The CB1 session binding statement (ADR 0011 §2.6, rules S1 and S2): the 165
bytes of fields that the initiating device signs with its authentication key, and
the signing domain that the signer and the verifier put in front of them (190
bytes in all).

The initiator signs, the responder rebuilds the same bytes from values it
already holds and verifies; the bytes never travel and are never parsed, so
a statement has one encoding by construction. Every field has a fixed
length, in this order, with no separators:

| Offset | Field | Bytes |
|---|---|---|
| 0 | domain `SESSION_BINDING_DOMAIN` | 25 |
| 25 | `initiator_account_id` | 32 |
| 57 | `initiator_device_id` (`1..=127`) | 1 |
| 58 | `initiator_device_key` | 33 |
| 91 | `responder_account_id` | 32 |
| 123 | `responder_device_id` (`1..=127`) | 1 |
| 124 | `responder_device_key` | 33 |
| 157 | `base_key`, the PQXDH base public key of the session state | 33 |

No cryptography here (ADR 0004): that the keys are canonical points, who
the active holder of a device id is and the signature itself are
`pigeon-crypto`'s (`pigeon_crypto::session`). The frozen vectors are
`docs/adr/vectors/0011-session-binding-v1.json`.

**Module notes: `crates/proto/src/signing_domains.rs`.**

The registry of domain-separation prefixes signed with the device auth key
or with the account identity key (ADR 0001 section 2.3.1, rules A4 and A5), and the
tests that keep it complete.

A signed message is `domain || fields`, and the domain carries no length.
If one domain were a prefix of another, the bytes signed for the longer one
would also start with the shorter one, and the domain would no longer name
one purpose. The tests here fail when two registered domains are
prefix-related or equal, across both keys. An identity-key domain must also
not start with a libsignal key type byte, because the identity key also
signs serialized prekeys (ADR 0001 section 2.3.1 [A5]).

`DEVICE_AUTH_SIGNING_DOMAINS`, `IDENTITY_KEY_SIGNING_DOMAINS`,
`NODE_KEY_SIGNING_DOMAINS`, `MAILBOX_KEY_SIGNING_DOMAINS` and
`MAILBOX_WRITE_KEY_SIGNING_DOMAINS` are the single places a domain is
registered. A new domain cannot bypass them:
`every_pigeon_literal_in_the_workspace_is_registered` scans every `.rs` file
under `crates/` and `apps/` for string literals that start with `pigeon.`
and fails on any that is in no list, and `the_spec_registry_matches_the_code`
fails when the registry table (ADR 0001 §2.3.1) and the lists differ. The three files that
write strings out to list or to plant them (`REGISTRY_FILES` of `scan`) are left
out of the scan, so their fixtures cannot register anything.

A string that is designed (in a design record) but not yet written in
the code is listed in `DESIGNED_NOT_YET_IN_CODE` as well as in its kind's
list. The stale check skips it, and `no_designed_string_is_in_the_code_yet`
fails as soon as the code defines it, so the change that implements it must
take it off that list and change the registry row's "Defined in" cell.

**Which check holds what.** The type `SigningDomain<K>` (`signing_domain`) holds the
signing calls: a signer or a verifier of the device auth key, the identity key, the
mailbox key or the mailbox write key takes only a domain of its own key kind, and
only this crate makes one. The literal scan holds that every `pigeon.` string of the
workspace is registered. It is the only holder of the strings that have no type:
HKDF infos, hash prefixes, hash-to-curve DSTs, hardware inputs, AEAD associated
data, the node-key domain and the designed strings. The table tests hold the lists
equal to ADR 0001 §2.3.1.

Known escapes of the scan: a literal built with `concat!` or from separate tokens,
and a domain written as a byte array.

The module is compiled for tests only: nothing at run time reads the list.

Submodules: `registry` holds the lists and their rules, each list of a key kind
typed with it (the node key has no type yet); `scan` walks the workspace for
`pigeon.` literals and for uses of the retired proof domains; `adr_table` parses the
registry table of ADR 0001 §2.3.1 and compares it with the lists; `cross_protocol`
proves that no registered domain collides with a libsignal signing context or
decodes as protobuf, and `spec_identity_domains` keeps the record table of ADR 0011
§2.2 equal to the identity-key list.

**Module notes: `crates/sdk/src/profile/sessions/first_message.rs` (accepting a message with the prekeys and the contacts the profile holds).**

A `ProfileInbox` hands the held `PrivatePrekeys` to `pigeon-core`'s `Inbox::with_prekeys` and opens blobs with it; every
"step" in the module and its children is a step of the decrypt-then-bind list of 2.6. A message that is not
session-starting is opened on the stored record a bound first message made (read, decrypted on, and written back with the
advanced ratchet in one transaction before the plaintext is returned). Every `PreKeySignalMessage`, also one from a held
contact, is opened on copies, unpadded, and its attached records are verified by the contact rules (`contacts::accept_from`)
with no lookup on a node; a message that does not bind spends nothing and stores nothing but the revocations its attached
list taught (`commit.rs`, `keep_what_was_learned`), and the same holds for a bound message whose commit is refused. An
attached `IdentityDoc` that proves an identity change of a held contact marks it before the refusal returns (ADR 0025 section 10).

Order of a first message that binds. Steps 3 to 5 open and bind the blob and write nothing, so garbage cannot burn a
prekey. Step 6: take the spent one-time prekey from the bound message, never from the wire (the id in a message-2 wrapper
is not authenticated); read the prekey record again with its exact sealed bytes and remove the id from that copy (`false`
means another handle spent it: no plaintext); then in one database transaction replace the contact (compare-and-swap of
the record read at the start), replace the prekey record (compare-and-swap of the sealed bytes read just before), write
the session record with its provenance byte (compare-and-swap against the record the message was opened on,
`Session::commit_record`; CB1 rules R1 and R2, section 2.6.5) and store the base key of the state the message started, listed under its sender account
(`seen_base_keys::insert_listed_in` with the room that `pigeon_core::base_key_list::base_key_room` decided; refused when
the row is already stored or when the account lists as many live base keys as its cap). A lost swap in any of them rolls back the others: the contact
is not stored when the prekey was not spent, the prekey is not spent when the session was not stored, no session is stored
for a contact that was not, and none without its base key. Then the prekey leaves the inbox's held set and only then is the
plaintext handed out. A crash before this transaction leaves the prekey held and nothing delivered: the blob was never
acknowledged, so it opens again. Spending first would let a garbled first message burn a real prekey, and a crash after it
would lose the message and the prekey together.

The held set is read again for every session-starting blob, so a prekey another handle refilled, spent or wiped is seen as
the store has it; the cached inbox serves the blobs that start no session. A failure once the prekey record is involved
discards the whole inbox, because its held set may no longer agree with the store; the next open builds one from the
record as it is. A lost compare-and-swap does that and retries the same blob up to `SWAP_ROUNDS` times; the other errors
are returned. The inbox holds no session (the sessions table is the only copy), so dropping it loses none (ADR 0011, "Session persistence").

Who sent it: a message names its sender only through the confirmation of this open (`pigeon_core::send::fetched_lists`,
the receive side): the device it opened on must be in the set of addresses whose list a node served since the profile
opened, else the text is returned with no sender. A sibling device of the own account follows the same rule (fail closed):
the check of the own list adds no address, so its messages stay unconfirmed until a send of this open fetched a list that
names it. A blob that names the own account takes the branch of `own_account.rs` (a sibling device: no contact row, the
holder from the own lists), and one that carries the own identity key under another claim is refused before anything is
read (`ReceiveError::OwnKeyForeignClaim`). Replays are refused at the open, before anything is verified or stored (2.6,
"Replay and delivery order"): by libsignal while the sender's row holds the state, else by the seen-base-key table.

**Module notes: `crates/sdk/src/profile/sessions/first_message/own_account.rs` (a message that names the own account).**

The route is step 1 of the decrypt-then-bind list: `pigeon_core::inbox::route::route` runs once per blob, right after the
envelope is peeked and before anything is read, decrypted or built. The own account takes this branch, the own key under
another claim is refused with `ReceiveError::OwnKeyForeignClaim` (no notice: the claim is unsigned), anything else is a
contact's message. The own branch never reads a contact row and never stores one. The holder of the claimed device id is
read from the own lists (`Profile::own_holder`: the kept list, minus the keys the observed set holds as revoked), so a
sibling that is revoked, on standby or unknown is refused with `OwnHolderNotKept` (the receiver then fetches the own list
once per profile open, opens the blob again and takes the second result as final; ADR 0011 point 4) or, for a
device whose own key is revoked, `NoActiveHolder`, and nothing is stored. A first message carries the sender's own
`DeviceList`; it goes through the observation step (`Profile::observe_received_own_list`, ADR 0027 section 2.2) and what
that learns is stored whether the message is accepted or not, but it teaches the holder nothing: the kept list changes
only by a keep or by the adoption of a list a node served on a learning fetch, never by a list attached to a message (ADR
0027 section 2.1). The attached `IdentityDoc` is neither verified nor stored: the keys of the own account come from the
seed. The commit asks for the holder again inside its transaction, so a revocation committed between the bind and the
commit refuses the message and stores no session. A message of a sibling carries one own-device grant batch (ADR 0025 section 9.11); once accepted, the grant gate reads it (`Profile::hold_own_grant`), the open hands out what passes as a held
grant and the receiver keeps it. The record the message came on, `0x01` or `0x02`, is never promoted by it, and the
message outcome never depends on the grant.

### 2.7 Governance log: spine, epochs and fork choice with finality

Status: **Accepted as a design**. Custom construction: the governance design (not published yet) marks the governance
log for external review, and that **external review is still pending**. The governance build (milestone M3) covers it. Finding **G1**, below,
is resolved by design (option B: finality witnessed by member nodes), which the same
build covers. The design is ADR 0024 (Proposed; witness quorum decided as `floor(2n / 3) + 1`, ADR 0024 Q-W1),
which amends this section; the list of what it changes is not published yet.

**Why a single chain fails.** One hash chain that holds every governance entry, the entries below majority (a
threshold-1 admission and the *administrator sealed* entry) included, with entries at older positions held as
candidate siblings, a sibling counted without the sealed administrator's approval, and ties broken by the lower entry
hash (the rule that ADR 0022 §2.8, Governance paragraph, withdrew), lets an eligible appender undo the last operation that needed the
sealed administrator's vote:


- **Exploit A.** One administrator `A`. `A` expels the thief's node `N`; the owner then seals `A` without handover.
  With no administrator left, `N` is a valid appender: it wraps the public seal at the position before its own
  expulsion. Counted without `A`, the expulsion has no approval left and loses; between the two seal branches the
  lower entry hash wins, and that hash covers randomized signatures, so `N` grinds it by re-signing its own wrapper or
  by minting more seals with `A`'s seed. `N` stays a member of a network that can never expel it again.
- **Exploit B.** Administrators `A`, `B`, `C`. `A` and `C` expel `N`; `A` is sealed later. Malicious `B` wraps `A`'s
  seal beside the expulsion; counted without `A`, the expulsion has one approval of three and loses. One
  administrator undoes a majority decision.

There are two causes. An entry below majority could take a position in the chain and so compete with a quorum-signed
operation. And the tie-break was computed over bytes that a signer can vary for free: `XEdDSA` signatures carry 64
random bytes and ML-DSA-87 signs in hedged mode, so every re-signature and every new seal is a new byte string.

**Principle** (not built yet). An entry below majority never takes a position in the chain. The operations that need a
majority form the spine; admissions and seals are side entries of an epoch, folded into the spine only by the next
majority-signed entry, which lists them. The rules (terms, signed messages, validity V1 to V7, fork choice with R1 to
R4 and O1 to O5, finality, seals S1 to S5, admissions, bounds) belong to the governance design, which is not published
yet; the governance log is planned for milestone M3. The labels keep their
meaning wherever other documents cite them.

**Why S4 refuses only for a pending seal, and why S5 stays.** An honest administrator's client refuses to approve a
checkpoint that omits a seal of an administrator of that checkpoint's epoch state (the state after its parent, where
V5 makes the seal valid). A seal held for the witnesses is no reason to refuse a checkpoint whose parent is the
client's head: no checkpoint there can list it, and its account has no vote there, so omitting it gives the sealed key
nothing. No security property changes: S5 gives the sealed key a vote only in an entry whose state has its account as
an administrator (V2), which is exactly where V5 makes the seal listable, so every checkpoint in which an omitted seal
would leave the sealed key a vote is still refused. Above a removal of the account its approvals count in no entry, an
honest approval there adds nothing to an omitting quorum, and if that branch loses the provisional head everything
above it loses too; an operation that adds the account again makes a kept seal of it pending again (not built yet), so
S4 refuses again from there. Without the narrowing an honest administrator's client could approve nothing above an
unfinalised replacement of the sealed account: a liveness failure. S5 itself stays because a seal that a node merely
holds must not count against spine entries: a spine entry's validity would depend on what each node happens to hold,
which is exactly how Exploits A and B undo quorum-signed operations.

**Custom-construction checklist**

| Item | Result |
|---|---|
| DoS cost before rejection | The verification order of the governance design ("Verification order"; not published yet): cheap checks first, duplicates and lower-round approvals dropped, one dual verification per approver and entry. Seals: S1. Only members and the network's clients reach the governance protocol (not built yet), and every connection is under the request rate of ADR 0021 section 2.0, so a sender of invalid approvals pays one dual verification per request at that rate |
| Bypass paths | Governance entries travel only on the network's own gated control plane; bridges never carry them to another network (`network_id` is in every signed message); relays carry signalling only (not built yet). A seal that reaches a node by another path (directory protocol, bridge, the owner channel of ADR 0022 §2.7) enters the governance side set only through S1, under the log's pinned keys. **Governance intake of seals stored by other paths** (ADR 0022 §2.7 path 6 step 2; not built yet): a member node offers to its own S1 intake every seal it stores by another path (its directory store, path 1; a bridge copy, path 5; its ownership store, path 2) whose account is one whose seal a node keeps (not built yet, "Seal keeping"), when it stores it and again when the log adds that account as an administrator; the intake is the same S1 check, cheapest first, adds one lookup per stored seal and no authority, and a seal whose signatures failed S1 is not offered again. Outbound side: a node's or an administrator client's own entries go through the same validator before they are stored or sent, with no local fast path; the CLI and SDK administration calls use the same core function |
| Revocation and expiry timing | An expulsion acts when its spine entry is accepted and no side entry can undo it; the gate closes the expelled node's connections at once (rule 8 of the membership-gate design, not published yet), then the key rotation of the governance design (not published yet) follows. A voided provisional admission closes that node's connections at the re-check. A seal acts on the open epoch's admissions on receipt (S2) and on spine approvals from its checkpoint (S3). Nothing depends on time: entries carry none and no rule reads a clock |
| Bootstrap and stale-state recovery | A new member receives the canonical spine, the listed side entries of every closed epoch, the open epoch's side entries, the kept competitors and the height vote records (not built yet, joining step 3) and validates from genesis. A node that is behind refuses side entries with unknown anchors and catches up by range sync first; a node that held a losing sibling switches when it learns the greater one and recomputes its provisional state. A node that missed a key rotation follows the key-rotation rules of the governance design (not published yet) unchanged. After a restart the node recomputes the canonical spine from what it persisted (spine, listed side sets, open side set, kept competitors, height vote records); an administrator's client keeps its votes per height and round in its account state |
| Secrets in env, disk or logs | Governance entries hold public data only: operations, public keys, account ids, signatures, seals. The `pnet` key never enters an entry; it travels E2EE (not built yet). Logs name entry ids and heights, never key material |
| Canonical form of hashed and signed inputs | Every signed message is rebuilt from decoded values and compared (ADR 0011); `network_id` is length-prefixed; checkpoint items are strictly ascending; entry ids cover the rebuilt message only; the seal has one encoding (ADR 0022 §2.1); approvals are one per approver (per round for spine entries, the round signed after the message), and a re-signature is the same approval |

**Alternatives rejected**

- **One chain with sibling rules for entries below majority** (ADR 0022 §2.8, Governance paragraph): Exploits A and B.
- **Applying a seal from each node's own knowledge to spine entries**: nodes that hold the seal and nodes that do not
  would disagree on which spine entries are valid, and the network would split (ADR 0022 §2.8); a later seal would
  invalidate earlier quorum-signed operations (S5).
- **Discounting an equivocator's approvals in validity** ("a key in two conflicting siblings counts in neither"): a
  malicious administrator would undo its own past votes, and every operation that needed them, by equivocating
  afterwards; ADR 0023 section 7 rejects the same rule for the shared-key case. Only the O2 weight is zero.
- **Withdrawing a vote by a signed withdrawal**: a withdrawal by one administrator would invalidate an entry that
  already met its threshold, an entry below majority displacing a quorum-signed one. A move (R3) leaves the earlier
  approval valid instead.
- **A timeout that releases votes**: the design gives no value and the log has no trusted time; the move is
  clock-free.
- **Any tie-break over entry hashes that include signatures, or over seal bytes**: both are free to vary for a signer.
- **A wrapper signed by an appender, with member nodes as appenders when no administrator remains**: it adds nothing
  (a seal is self-authenticating and absorbing) and it made the expelled node of Exploit A an eligible author.

#### Finding G1 (HIGH, resolved by design, option B): finality against a compromised administrator key needs witnesses outside the administrator set

The finality property holds against every entry below majority. It does not hold against conflicting spine entries
signed with a stolen key that was decisive, and no rule computed from administrator signatures alone can make it hold.

- **Exploit G1-a, history rewrite.** Every private network starts with one administrator (not built yet), whose key alone
  met every threshold at the first heights; the same holds at any height where one key, or one set of keys, met the
  threshold without anyone else. Whoever later obtains that seed (the scenario of ADR 0022) signs a sibling of a spine
  entry at such a height and continues that branch with the same key; on its own branch it can add administrators and
  admit nodes of its own. Every authority on the honest branch after that height also derives from that key's votes,
  so the two branches have the same shape, and a log-only rule that prefers the honest one prefers the thief's one when
  the roles are swapped. Under the order O1 to O5 (not built yet) the thief makes its branch taller (O1); under any other log-only order
  it wins through the remaining tie-breaks. Result on every node: the honest history after that height is replaced,
  honest nodes are expelled, and the key is rotated to the thief's members.
- **Exploit G1-b, the seal does not bind a decisive key.** In a one-administrator network sealed without handover, the
  seed holder signs spine entries whose checkpoint omits the seal (S5), for example to add an administrator of its own
  who then admits `N` again, and it can rewrite history as in G1-a. So the goal of Exploit A (`N` stays a member) stays
  reachable for the seed holder, though no longer through the seal. The same holds for a sealed key that meets a
  majority with colluding administrators.
- **Why the log cannot decide.** The log "`Q` approved by `A`, then `A`'s seal" (honest: `A` acted, then its owner
  sealed it) and the log "`A`'s seal, with `Q'` signed by `A`'s key beside it" (the thief racing the seal) carry the
  same signatures in the same structure, and there is no trusted time. A rule that keeps `Q` keeps `Q'`; a rule that
  drops `Q'` drops `Q`, which is Exploits A and B.
- **The governance design's claim** that "requiring a majority prevents two conflicting operations from being accepted at the same
  time" (governance design, not published yet) holds only while every two majorities share an administrator who never approves twice at one height.
  With three administrators of whom one equivocates, the majorities `{A, B}` and `{B, C}` both exist at one height.

**Options** considered:

- **B, decided: finality witnessed by member nodes.** Member nodes with witness status vote with their per-network
  node keys, which no seed derives (node-key domains in ADR 0001 section 2.3.1), so finality rests on key material separate from
  the administrator seeds. The rules are not built yet (reasons: ADR 0024): a spine entry is final under the witnessed finality of ADR 0024 (quorum
  `floor(2n / 3) + 1`, Q-W1; more than half is unsafe against one thief-hosted witness, D1); no sibling of a final
  entry is ever canonical; the voters of each height are fixed by the last final entry (not built yet), so a branch's
  own admissions cannot vote; witnesses that hold a seal refuse to vote, with no seal attestation (not built yet). G1-a
  and G1-b are closed while the dishonest witnesses of each counted set stay within the margin of the quorum
  (assumption A-W), so the zero-administrator freeze binds the seed holder too. Cost: a second custom construction,
  with its own design, spike and independent review.
- **A, rejected: accept G1 as a residual for v1.** A stolen creator seed takes over and rewrites the network at any
  later time, and the seal does not bind the seed holder of a sole administrator.
- **C, rejected: local finality** (first seen wins). The choice depends on arrival order: an equivocation splits the
  network into groups with different member sets.

**Decision: option B**, designed before the governance log is built. **Design: ADR 0024** (Proposed): it adds the attestations, the finality certificates and the
seal witnessing on top of this section, and narrows S5 through the witnesses: the sealed key's approvals count for
nothing in every entry that is not yet justified when the seal reaches the witnesses (not built yet). Test 1 f below
is a refusal test. ADR 0024 found that a witness quorum of "more than half" is
not safe against one thief-hosted witness when the number of witnesses is odd (ADR 0024 D1), so the quorum is
more than two thirds (Q-W1); "never attest two siblings at one height", read literally, freezes finality after any
split (D2), so witnesses vote in epochs under the rules of Casper FFG.

**Design pointer.** The sentence of the governance design (not published yet) "requiring a majority prevents two
conflicting operations from being accepted at the same time" is true only under the condition stated above (every two
majorities share an administrator who never approves twice at one height).

#### Answer to the replacement requirements (CF1 to CF4)

The rules of the governance design (not published yet) answer each requirement: no validity rule on shared keys (equivocation evidence only gives zero weight
in O2); the order O1 to O5 stays; a replacement that met its threshold stands against every admission and every seal
as side entries ("Finality": side entries take no height), and it is final only under the witnessed finality of ADR 0024; a seal of the
replaced administrator that reaches the witnesses before the replacement is justified beats a replacement that needs
that administrator's approval and omits its seal, because an honest witness that keeps the seal does not vote for such
an entry above its source or for anything above such an entry (rule H4 c of the governance design, not published yet) and lets an unsigned intent for it
lapse (rule H10 a of the governance design; ADR 0024 section 2.2 gives its reasons), even when the provisional head already follows the replacement (ADR 0024
test W6 c); a replacement whose threshold is met without that administrator's approval is not such an entry; so in a
one-administrator network a seal of `A` that reaches the witnesses before the replacement is justified freezes the
network, even when the user's replacement met its threshold first (not built yet, first and third rows); O2, O4 and O5
are not a defence against a compromised key, and nor is O1, and the witnessed finality of ADR 0024 decides every conflicting quorum-signed pair;
the closing-state vote rule is R4 and test 18 (pending the decision on ADR 0023 Q3(c)); the S4 exemption is S4,
last sentences (pending the decision on ADR 0023 Q3(b)).

**Aligned in the governance design.** Rule AR2 of the governance design (not published yet), CF3 (the conflict cases and the corrected claim) and TS3 (the move test)
state moves (R3). With moves, one compromised key can produce a conflicting quorum
pair for any number of administrators. Example with two administrators: `B` moves from `Q1` to `Q2`; the thief completes
`Q1` with `B`'s earlier approval and its copy of `A`; O2 is 1 to 1, O4 is equal, and O5 is chosen by the thief. The
even-n property holds only without moves (test 19 here says "no move").

#### Requirements on the witnessed finality (ADR 0024)

ADR 0024 (the design of G1 option B) answers each item in its section 7; where the governance design (not published yet) refines an item (item 6:
D2, a witness never votes for two siblings once it knows one is justified), that design applies.

1. **Spine provisional state.** V7's spine part is provisional before finality and after an equivocation, a move or a
   stolen key: state what the membership gate does when the canonical head moves to another branch (re-check against
   the new members), and what happens to a key rotation applied on a branch that loses (which `pnet` key a node uses,
   when it may discard the other, and that no key is handed to a node that is a member only on the losing branch).
2. **O1 below finality.** A witnessed head wins against a taller branch that is not witnessed: O1 to O5 decide only
   above the last final entry.
3. **Witness-set inflation.** Nodes admitted with a stolen key before the theft is noticed (threshold-1 admissions)
   must not let the thief reach a witness majority: fix the voters of each height by the final state below it, and
   say whether admissions count as voters only once a final entry lists them.
4. **n = 1, replacement against replacement** (ADR 0023 residual R1): the first replacement witnessed final wins in
   both arrival orders; without witnesses the seed holder wins (this section).
5. **Few member nodes.** Define the witness quorum with one or two member nodes, and when the thief owns some of them;
   the thief's own nodes alone must never make a head final.
6. **Progress rule against finality.** A move (R3) matters only above the last final entry; member nodes attest the
   first valid sibling they see at a height, never two siblings at one height, and never choose by O4 or O5; a
   witnessed head wins against a later sibling completed by a moved or stale vote, in both arrival orders.
7. **Same key, two operations.** A witnessed head wins against a conflicting operation signed by the same key, in
   both arrival orders (not built yet).
8. **Seals.** How a witnessed seal narrows S5 (the sealed key's approvals count for nothing in entries that are not
   yet final), and the S4 exemption's caveat (the exemption is pending the decision on ADR 0023 Q3(b)): a seal
   witnessed first beats a replacement that is not yet final.
9. **Pruning.** When the height vote records, the kept competitors and the incomplete messages below the last final
   entry may be dropped, what sync ships instead, and from when changes to the height vote record at a height are
   refused before any signature verification (the record's cost bound is 2 approvals per round x 65 536 rounds per
   administrator per height, relayed network-wide).

#### Required tests for the governance build

Each scenario runs on several simulated nodes, with the entries delivered in both orders (in every drawn permutation
for the property tests), and asserts the same canonical head, the same provisional state and the same membership-gate
set on every node.

1. **Exploit A** (one administrator): spine `... -> P -> X`, where `X` expels `N`, approved by `A` alone; `A`'s owner
   seals `A`; the seed holder mints 1 000 distinct valid seals of `A`.
   - a. Any of the seals, before or after `X` arrives: `X` stays canonical, `N` is not a member, the provisional
     administrator set is empty, one seal of `A` is held and at most one seal verification succeeds. **This holds as
     written only without witnesses** (no witness information, as tests 14, 16 and 17). With witnesses, a seal that
     reaches the witnesses before `X` is justified kills `X` (`X` needs `A` and omits the seal, rule H4 c of the governance design, not published
     yet, and ADR 0024 §2.6) and `N` is back in the gate set; after `X` is justified the seal changes nothing and `X` becomes final (ADR
     0022 §2.8, Exploit A; R19). ADR 0024 test W6 e asserts both.
   - b. A seal entry with a previous hash or a wrapper: refused by the decoder (no such kind).
   - c. An admission of a **fresh** PeerId `N2` (not a member after `P`), anchored at `P`, approved by `A` before the
     seal, delivered after `X`: refused because its anchor is not the canonical head (zero signature verifications); at
     a node that received it before `X`, void when `X` arrives (`X` lists nothing). Only the anchor makes it invalid.
   - d. An admission of `N2` anchored at `X` and approved with `A`'s key: void (S2), seal first and admission first.
   - e. Re-signing every approval and re-minting every seal with fresh randomness changes no entry id, no head and no
     state.
   - f. G1: a sibling of `X` signed with `A`'s key and extended by it is refused once `X` is final
     (witnessed final under ADR 0024: votes from a quorum of `floor(2n / 3) + 1` of the counted witness set in two
     consecutive epochs); the exact finality test is ADR 0024 test W1.
2. **Exploit B** (`A`, `B`, `C`; `A` and `C` expel `N` at `X`; `A` sealed afterwards):
   - a. `B` hands the seal to every node, before and after `X`: `X` stays canonical, `N` stays expelled, the
     provisional administrator set is `{B, C}`. **This holds as written only without witnesses**, as 1 a. With
     witnesses, a seal that reaches the witnesses before `X` is justified leaves `X` one approval of three, so `X`
     gets no honest vote and dies and `N` stays a member; after `X` is justified, `X` becomes final (ADR 0022 §2.8,
     Exploit B, "Not refused"; R19). ADR 0024 test W6 e asserts both.
   - b. `B`'s spine sibling of `X` at `P`, with a checkpoint listing `A`'s seal and any operation, approved by `B`:
     invalid (one approval of two).
   - c. `B` alone re-admits `N`, with the same PeerId or with a new PeerId of `N`'s owner account: void (a majority of
     the eligible administrators is needed).
   - d. `B`'s admission of a fresh PeerId anchored at `P`, delivered after `X`: refused or void, as in 1 c.
   - e. A later spine entry approved by `B` and `C` whose checkpoint lists `A`'s seal: valid (a majority of two).
3. **Versions**: an administrator that approved `Q1` at height `h` approves a superset-checkpoint version of `Q1` in a
   higher round until a version is complete, and refuses one afterwards; with an injected equivocation (`Q1` and `Q2`
   both complete at `h`, `Q2` listing a seal `E` that `Q1` omits) every node picks the same entry by the order, in
   both orders of arrival, and if `Q1` wins `E` stays pending and the next checkpoint lists it; the same with a
   threshold-1 admission in place of `E`: not listed, it is void, and its approver's client re-signs it under the new
   anchor.
4. **Seal against a spine entry that needs the sealed vote**: `Q` approved by `A` and `B` of `{A, B, C}`; with a
   checkpoint that omits `A`'s seal, `Q` is valid and the seal stays pending; with a checkpoint that lists it, `A`'s
   approval does not count and `Q` is invalid; both orders of arrival; every node converges; an honest client holding
   the pending seal refuses to approve the omitting version.
5. **Voiding inside an epoch**: `A`'s admission and `A`'s seal in one epoch: void in both orders; listed together in a
   checkpoint, they make that spine entry invalid.
6. **Two administrators** (`A` sealed, `B` honest): `B` alone folds the seal in with a checkpoint operation; before
   that, a spine entry needs both; the seed holder alone can neither sign a valid spine entry nor admit a node.
7. **Zero administrators**: no admission is valid; no spine entry that lists the last seal is valid; the gate keeps
   the members.
8. **Admissions**: two PeerIds in one epoch both stand; two different complete admissions of one PeerId are both void
   and a third is dropped; an unapproved admission, one below its threshold and one approved only by a sealed key, of
   the PeerId of an honest complete admission, in both orders: the honest one stands; one admission whose approvals
   arrive from two nodes reaches a threshold of 2; an admission not listed at the close of its epoch is void.
9. **Convergence (property test)**: random sets of spine entries, equivocations, moves, versions, admissions, seals
   and duplicated or re-signed approvals, delivered in random permutations to several nodes: identical canonical spine
   and provisional state.
10. **Bounds and cost**: the per-height sibling bound; at most two pending spine messages per administrator; spine
   messages and admissions with no eligible approval dropped before storage; the per-administrator share of incomplete
   admissions; the side caps; entries with unknown anchors or parents refused with zero signature verifications
   (counting verifier); a duplicate seal costs no verification.
11. **Canonical form**: non-canonical encodings, unsorted or duplicated checkpoint items, a `network_id` with a
   missing or wrong length byte, an approval whose round bytes are missing or extra: refused; ids computed over
   rebuilt bytes only and independent of the round.
12. **No quorum**: a spine operation of every kind without its threshold is refused; the seal is the only governance
   input that needs no approval.
13. **One vote per round** (R1, R4): the administrator client refuses a second message in a round, also from a second
   device of the same account once the first approval is visible at the gateway, and votes again only in a higher
   round under R2 or R3.
14. **Split vote, no clock** (R3): `{A, B, C}` with account ids pinned so that `A` < `B` (O4 then prefers `Q2 = {A, C}`
    over `Q1 = {B, C}`, so a metric that counts every approval, or exclusive approvers, picks `Q2` and fails), `B`
    votes `Q1`, `C` votes `Q2`, `A` abstains (offline, or malicious and
    silent): nothing completes and no timer fires; `C`'s user moves to `Q1`, `Q1` completes with `B` and `C`; then `A`
    completes `Q2` with `C`'s earlier approval: `Q1` stays canonical on every node, both orders of arrival (O2). The same
    with five administrators split 2-2-1. A client refuses to move once it knows a complete entry at that height,
    except one that the relief of R3 covers (ADR 0024 test W27).
15. **S4 does not spend a vote**: `A` sealed in `{A, B, C}`; `B`'s client proposes and approves a checkpoint by
   itself; `C`'s user proposes an expulsion that lists `A`'s seal; `B`'s user approves the expulsion, `B`'s vote moves
   automatically, the expulsion completes with `B` and `C`, the checkpoint never completes, both orders of arrival.
16. **O2 is stable under the bound** (three siblings): administrators `A` < `B` < `C` < `D` < `E` (account ids
    pinned); complete siblings `Y = {A, B, C}`, `X = {C, D, E}`, `Z = {B, C, D}` at one height, with rounds `A`: `Y` 0;
    `B`: `Z` 0, `Y` 1; `C`: `Y` 0, `X` 1, `Z` 2; `D`: `Z` 0, `X` 1; `E`: `X` 0. Latest votes: `Y` {A, B}, `X` {D, E},
    `Z` {C}; O2 ties `Y` and `X` at 2 and O4 picks `Y`; `X` is the kept competitor and `Z` is dropped. A node that holds
    all three, a node that dropped `Z`, a node restarted from its store and a node bootstrapped by sync all pick `Y`. (A
    node that computed O2 over its kept siblings only would see `C`'s latest vote as `X` and pick `X`.)
17. **Ties decided at O5, re-signed**: one administrator, the user's replacement and the seed holder's conflicting
    replacement, both approved by `A` alone **in the same round** at one height with no descendants (so O2 gives both
    zero and O4 is equal, and O5 decides): every node picks the same one, in both
    orders, after every approval is re-signed with fresh randomness (the residual of G1 is asserted: the choice is the
    O5 byte order, which the seed holder can choose).
18. **Closing state** (not built yet; pending the decision on ADR 0023 Q3(a) and (c)): two administrators, `A`
   (the user in the closing state, and a seed holder) and `B`; the seed holder approves a dummy proposal as `A` at
   every new height: the closing-state device still votes, and the replacement approved by the user's `A` and `B` is
   valid, in both orders of arrival. The same with three administrators and `C` offline.
19. **The other tests of the governance design (not published yet; TS2 to TS4) for this build**: one administrator, two conflicting replacements, both orders:
    without witnesses the seed holder's branch wins once it extends it (with the user's replacement witnessed first it
    stands: a test of ADR 0024); two administrators with the user's copy of `A` (pending the decision on ADR 0023
    Q3(a)): a lone seed-holder operation is ignored, with
    a seal before and after; three administrators, `B` approves `X`, `C` approves `Y`, `A` completes both: one stands, the
    other is proposed again and accepted at the next height, both orders, every node at the same head; a late sibling
    after the first was extended: the extended branch stays; property: with one compromised key, an even number of
    administrators and no move, no conflicting quorum-signed pair exists; an honest administrator that equivocates
    alone has no effect on entries it did not sign twice.

### 2.8 Module notes: `crates/sdk`

Reasoning that the module docs of `crates/sdk` anchor here; what the sections above already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**`crates/sdk/src/contacts.rs` (the accept path).**

`accept_from` sends the `DeviceList` first to `VerifiedDeviceList::learn_from_stale`. A version above the held one is
verified and joined as `verify` does. A version equal to or below it teaches its revocations after both signatures, or
teaches nothing and costs no signature at all (the same bytes again, a lower list, another list for the held version).
The `IdentityDoc` is compared with the held bytes before any signature and verified by `peer::verify_identity_doc`
otherwise. An `IdentityDoc` older than the held one is no refusal for a send and for a message: the node of a private
network holds the document that its owner brought in, and a sender can be behind. Both its signatures and the pinned key
are checked, then the held document stands in for it and nothing is written. As the answer to a question for the contact
itself (`Source::Served`) it stays refused, and so does another document for the held version everywhere. A refused one
does not stop the list of its answer, which is checked under the keys of the held document.
Another list signed for the held version is an equivocation only when it taught a revocation (both signatures
checked), so a forged fork frames nobody. What was learned is stored first and the refusal is returned after.

After each acceptance the stored revoked set is the full revoked set of the joined list, so it is a superset of the
set before less the keys its floor revokes (row D22 of ADR 0025 Appendix A); the store refuses a replacement that drops a
key its floor does not revoke, and a set over its cap (`MAX_REVOKED_KEYS`, equal to the
tombstone cap of this ADR) is refused whole. Loading verifies the newest list and then applies the stored set as
tombstones. The listed devices come from the newest bytes, less every key a pinned pair holds back.

**`crates/sdk/src/contacts/record/revoked.rs` (direction of an edit).**

An edit of the stored record needs the profile key (the class of R7 in ADR 0002 section 2.10). Adding a pin, or moving
an allowed pair to the pinned pairs, admits less. Deleting an allowed pair or a pin, lowering the id of a pin, adding
or swapping an allowed pair, lowering a count and stripping the guard (rewriting a guarded record with no guard) admit more. Through its
writer API the store refuses a replacement that raises the id of a held pin at any version, and one that deletes a
held pin at the same version or when it holds a guard itself; a replacement with no guard at a higher version is
proven by the SDK (the rebuilt list admits no more than the joined list, `ensure_rebuilds`), because the store cannot
count entries. The set sits in the `SQLCipher` database: adding keys only revokes (the contact fails closed), deleting
keys needs the profile key, and copying an older valid profile file back also un-revokes the keys learned since (the
accepted risk R7). The store decodes the set strictly: each key canonical, at most `MAX_REVOKED_KEYS` entries, one
entry per key, nothing trailing. The contact is still rebuilt from the newest signed bytes and verified on every load;
only the tombstones are applied without a signature.

**`crates/sdk/src/contacts/conflict.rs` (the mark of an identity change).**

`decide` is pure: the caller reads the trust record before the acceptance and writes the mark after it. It runs on
every refusal of a received `IdentityDoc` for a held contact, whatever the refusal was (a pin that changed, a version
that is not newer, an equivocation), and `IdentityConflict::prove` has no version rule. The steps, cheapest first: a
contact already marked asks for no proof; the received bytes are decoded in canonical form, and a record that does not
decode, or whose post-quantum key is the pinned key or the key the user last acknowledged, asks for no proof either;
then `IdentityConflict::prove` against the pinned keys, where only its `Ok` makes an `IdentityChange`, never an error
and never the second step alone. Cost: at most one `XEdDSA` check, no check of a post-quantum signature and no hash
per acceptance of a contact that is not yet marked. A fold of several answers proves at most once. The mark never
clears the Verified bit, so the send block of a verified contact holds until the user reconfirms.

**`crates/sdk/src/revocation.rs` (who can sign a list that carries a revocation).**

A front end (`pigeon-client`, `pigeon-cli`, `pigeon-sdk-node`) cannot sign one at all. The crate graph lets these crates
depend on `pigeon-sdk` and `pigeon-platform` only (ADR 0004), `IdentityPrivateKey::sign` and `IdentityPqKey::sign` are
`pub(crate)` in `pigeon-crypto`, and the SDK re-exports neither `RecordSigner` nor `ProvisioningPlaintext`.
`Account::identity` is public and gives a front end the key objects, but nothing it can reach signs with them. Inside
`pigeon-sdk`, `RecordSigner::device_list` is `pub(crate)` in `pigeon-crypto`, so no other crate can call it, and the
first list of an account is signed by `RecordSigner::first_device_list`, which takes the `CreationWitness` that
`PendingSeed::confirm` returns (ADR 0001 section 2.5, ADR 0028 section 2.5). Every other list is
signed by `RecordSigner::own_device_list`, which takes a `ListingUnit` by value and refuses a unit of another account
(`RecordError::WrongAccount`) before it signs; `RecordSigner::device_list_with_intent`, which also mints the intended
change that exempts the list from the own-device notice (ADR 0027 section 2.3), is `pub(crate)` in `pigeon-crypto`.
Only `pigeon-crypto` makes a `ListingGrant`: from a fresh password unlock that opens the sealed seed of the profile
(`confirm_password`, which hands the grant to the spent authorization of a revocation or a linking) or from the seed
typed in full (a recovery). A grant is bound to the classical identity key of the seed it read and gives at most
`MAX_LISTING_ATTEMPTS` units, so one act of the person signs at most that many lists of its own account, and the
SDK holds no grant it did not get from one of the two acts. A grant is typed by its act (`ListingGrant<PasswordAct>`,
`ListingGrant<TypedSeedAct>`), and `sign_own_list` of `pigeon-core` takes a `GrantedChange` that pairs a password unit
only with a change of a password act (a rejoin, the listing of a linked device, a listing again, a revocation the user
chose, the removal of this device) and a typed-seed unit only with a change of a recovery (a rejoin, the listing of the
recovering device, a listing again, the revocation of the own key). `crate::own_list::publish_own_device_list` takes the
grant of the gate through its closed operation set: the spent authorization of a revocation, the offered key of a
linking, the typed-seed proof of a recovery; a planned change of the other act is refused before a unit is taken. A
holder of a grant can sign for its own account up to that bound with any change of its act that the operation set lets
it name; the compiler ties a change to its act, and the closed operation set and its tests tie it to its operation. The
bytes of a signed own list leave `pigeon-crypto` only as the `KeptDeviceList` that its keep returns: an
`IntendedDeviceList` has no byte accessor, so the keep stores the bytes of the kept form it just made, and the engine can
publish nothing but that form. The compiler holds it (compile-fail case `kept_list_unkept_bytes_are_private`, with the pass
twin `listing_grant_twins::a_kept_list_is_copied_to_store` in `crates/crypto/tests/ui/pass`). No clippy entry bans the signer any more, and no
lint-suppression site is left in it.
The words a front end shows for a revocation say that a message sent before a contact learns the list is accepted (the
notices of `pigeon-cli`).

## 3. Consequences

- A signature by the identity key names one purpose: one Pigeon record kind, or one libsignal message kind.
- Records can travel as protobuf (ADR 0004 section 13.1) without weakening the separation, as long as the signed bytes carry
  the domain first.
- The code that builds the identity records and the governance log builds its signed messages on these domains, and
  defines the domains in `pigeon-proto`, taking them off `DESIGNED_NOT_YET_IN_CODE`.
- A contact joins device lists and never replaces them, and learns the tombstones of every list it receives, so a
  revocation that reaches it late is never lost; the cost is one decode and map lookups per replayed list, and at most
  one dual verification per new tombstone.
- A device id can be reused, because the libsignal address names the device key; a sender whose session is bound to a
  revoked holder finds no session and starts a new one from the new device's bundle.
- Every session start carries the sender's records and one CB1 binding (one `XEdDSA` signature and 64 bytes), so a
  first message is at least the 16 KiB bucket and is the only message whose size marks a session start. The responder
  pays one `DeviceList` fetch per bound record before its first reply, and a node that hides the list costs
  availability only. The price is the loss of deniability of contact (accepted on 2026-10-24, 2.6.3).
- The governance log (2.7) has no entry below majority on its chain: admissions and seals are side entries of an
  epoch, folded in by the next majority-signed entry, so they can never displace a quorum-signed operation; the fork
  choice uses no signature bytes. Finality against a stolen administrator key is the witnessed finality of ADR 0024.

## 4. Alternatives rejected

- **One domain for every identity record, with a type byte.** It would work (the type byte is then part of the
  separation), but it puts the separation in a field that every record format must place identically forever. One
  domain per record format keeps each format free and is what [A4] and [A5] already do. A kind byte stays the tool
  for the variants of **one** format (2.1).
- **Separation only by the first byte.** The first-byte rule of [A5] is necessary, not sufficient: it says nothing
  about libsignal's alternate identity prefix in full or about protobuf, where `p` is a valid key (B7).
- **Signing a hash of the record instead of its bytes.** The hash would still need a domain, and the verifier
  would lose the canonical-bytes check of [section 2.2](#the-rules).
- The options weighed for the identity records, the first message and CB1 are in 2.6 (S1 and no id reuse; options A and
  C for the records; one-way sessions, the wire-level binding, a signature by the identity key, a deniable MAC binding,
  a signature over a transcript hash); those of the governance log are in 2.7 ("Alternatives rejected" and finding G1).

## 5. Open points

- The governance build and the MLS binding build define their domains in `pigeon-proto` next to their message builders,
  take each off `DESIGNED_NOT_YET_IN_CODE` and write its real "Defined in" cell in the registry table of ADR 0001 section 2.3.1.
- Membership certificate, join request, node administration actions: registered by their designs (2.2).
- Finding G1 of 2.7 (HIGH): finality against a stolen administrator key that was decisive at some height needs
  witnesses outside the administrator set. Resolved by design in ADR 0024 (option B, finality witnessed by member
  nodes; Proposed; a spike and an independent review before Accepted).

## 6. References

- libsignal at the pinned commit: https://github.com/signalapp/libsignal/tree/b2a5c30f3245c1bcad04b27b1e752a38321c793d
  (`rust/core/src/curve.rs`, `rust/protocol/src/kem.rs`, `rust/protocol/src/identity_key.rs`,
  `rust/protocol/src/protocol.rs`, `rust/protocol/src/sealed_sender.rs`,
  `rust/protocol/src/state/kyber_prekey.rs`, `rust/protocol/src/session_management.rs`)
- Protobuf encoding, wire types: https://protobuf.dev/programming-guides/encoding/#structure
- `prost` 0.14.4, `src/encoding/wire_type.rs`: https://docs.rs/crate/prost/0.14.4/source/src/encoding/wire_type.rs
- XEdDSA: https://signal.org/docs/specifications/xeddsa/

## 7. Reproduce

Run the `signing_domains` tests of `pigeon-proto` (`cargo nextest run -p pigeon-proto --locked` with the filter
`test(/signing_domains/)`) from the repository root, through the project's `dev` wrapper. Expected: every test passes.
