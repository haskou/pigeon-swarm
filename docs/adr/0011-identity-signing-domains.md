<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0011 — Signing domains of the account identity key, and why they cannot collide

- Status: **Accepted** (2026-10-23). By part:
  - 2.1 to 2.6: Accepted. The domain strings of `IdentityDoc`, `DeviceList`, `Profile` and the governance-log
    operation are decisions of the producer (2026-10-23), taken because neither the spec nor any ADR fixed them;
    `pigeon.mls-binding.v1` comes from spec §3.14.3. The CB1 block of 2.6 (the bound reply session): **Accepted**
    (2026-10-24; independent security review and a spike).
  - 2.7, the governance log's spine, epochs and fork choice with finality: **Accepted as a design** (2026-10-29). The
    **external review** that spec §4.6 asks for the governance log is **still pending**, and the witnessed finality
    of spec §4.6.9 to §4.6.17 (ADR 0024, Proposed) extends 2.7. Its finding G1 is resolved by design (option B,
    producer decision 2026-10-25; ADR 0024).
  - Custom constructions: CB1 (2.6, independently reviewed) and the governance log (2.7, external review pending).
- Date: 2026-10-23
- Spec: [`v1-design.md`](../architecture/v1-design.md) holds every value and rule below: §3.9 (signing domains),
  §3.10 (identity records, device list merge, device address), §3.11 (first message, padding version 2,
  decrypt-then-bind, the bound reply session CB1), §4.6.1 to §4.6.9 (governance log). Also §3.1, §3.6.4
  (`HandleEntry`) and §4.5. This ADR holds the context, the decisions with their reasons, the rejected alternatives,
  the consequences and the residuals.
- Inputs: spec §3.13.10 (the registry of `pigeon.` strings) and [A5] (rules for identity-key domains), spec
  §3.13.6 (libsignal pin), spec §3.14.3 (MLS binding certificate) and its blocker B7
- Versions: libsignal **v0.105.4**, commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (crates `libsignal-protocol`
  and `libsignal-core` 0.1.0 at that commit, `Cargo.lock`); `prost` **0.14.4**
- Amended 2026-11-13 by PS-1191
- Amended 2026-11-13 by PS-274
- Amended 2026-11-14 by PS-947 (2.6.3, "Freshness beyond R3" and the checklist item "Revocation and expiry timing": the first send per device address after each profile open; the residual rows of a stale node)
- Amended 2026-11-14 by PS-947, rework of the receive side (user decision 2026-11-14, bound pick SL-PICK-PS947 option (b)): the checklist item "Revocation and expiry timing" states that a received message names its sender only when a list fetched in this open confirmed the device
- Amended 2026-11-14 by PS-457 (security-lead holder SL-HOLD-PS457): 2.6, "Replay and delivery order": a persisted set of seen base keys refuses a replayed first message after its state left the record, after the row was deleted or lost and after a restart (the two LOW residuals of a replay without a one-time prekey are closed)

## 1. Context

The account identity key (a libsignal `IdentityKeyPair`, spec §3.13.2) signs two families of messages with
XEdDSA (`PrivateKey::calculate_signature`):

1. **libsignal's own messages**: the serialized signed prekey and Kyber prekey of every device (spec §3.2).
2. **Pigeon records**: `HandleEntry` (spec §3.6.4), the identity records `IdentityDoc`, `DeviceList` and `Profile`
   (spec §3.1), the MLS binding certificate of a device (spec §3.14.3), and, signed by administrators' and owners'
   identities, the governance operations of a private network and the node administration actions (spec §4.6).

If a message valid in one context could be read as a message valid in another, a signature made for one purpose
would be accepted for the other. Spec §3.13.10 [A5] already keeps Pigeon domains prefix-free and away from the libsignal
key type bytes `0x05`, `0x07`, `0x08` and `0x0A`. This ADR names the domain of every record the identity key signs, and proves the
non-collision against **every** libsignal signing context and against Pigeon's own records, including the protobuf
encoding that Pigeon uses on the wire (spec §3.14.3, B7: the first byte `p`, `0x70`, is also a valid protobuf key).

The same key and the same records raise four more questions that this ADR also decides: how a device id and a
device key relate when ids are reused (2.6), where the sender's records travel in a first message and what the
receiver may trust before it has verified them (2.6), how a session becomes two-way without trusting the identity
key that every device shares (2.6, CB1), and how a private network's governance log stays valid when an
administrator key is sealed, equivocates or is stolen (2.7).

## 2. Decision

### 2.1 One domain per record; the registry stays where it is (spec §3.9.1)

Every record the identity key signs has its own domain `pigeon.<purpose>.v<N>`, the signed message is
`domain || fields`, and the identity key signs nothing else for Pigeon: no bare protobuf, no bare hash, no unprefixed
bytes. The single registry of strings is the table of ADR 0001 section 2.3.1 with `IDENTITY_KEY_SIGNING_DOMAINS` in
`crates/proto/src/signing_domains.rs`; this ADR maps records to domains (2.2). Why:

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

### 2.2 Records and their domains (spec §3.9)

This section holds the values and rules of the former spec §3.9, moved whole: the text and every table row are
byte-equal to the spec, except the "Defined in" cells of the table, which now cite the homes of the records (a record
that is not built says so there). The test `the_spec_table_lists_exactly_the_identity_key_domains`
(`crates/proto/src/signing_domains/spec_identity_domains.rs`) reads the table between its two markers in this file
and keeps it equal to `IDENTITY_KEY_SIGNING_DOMAINS`, in both directions, so the two cannot drift. The reasons of
each rule are in 2.1 and 2.3 to 2.5.

The account identity key (a libsignal `IdentityKeyPair`, §3.1) signs two families of messages with `XEdDSA` (`PrivateKey::calculate_signature`): **libsignal's own messages** (the serialized signed prekey and Kyber prekey of every device, §3.2) and **Pigeon records** (the records of §3.9.2, and the governance operations of administrators and owners, §4.6). A signature made for one purpose must never be valid for another. This section holds the domain of every record, the rules that keep them apart and the non-collision check; the reasons are in [ADR 0011](../adr/0011-identity-signing-domains.md).

#### The rules (spec §3.9.1)

- Every record the identity key signs has **its own** domain `pigeon.<purpose>.v<N>`, and the signed message is `domain || fields` (ASCII domain, no NUL, no length prefix; §3.13.10, [A5]). All [A4] and [A5] rules apply: prefix-free, distinct from every other `pigeon.` string, defined in `pigeon-proto` next to the function that builds the message, never `.v10`, a retired domain stays registered.
- **The identity key signs nothing else** for Pigeon: no bare protobuf, no bare hash, no unprefixed bytes. Its only other messages are the libsignal ones of §3.9.3, which libsignal builds itself.
- The single registry of strings is the §3.13.10 table with `IDENTITY_KEY_SIGNING_DOMAINS` in `crates/proto/src/signing_domains.rs`. The table of §3.9.2 maps records to domains.
- A record with several kinds keeps **one** domain and carries a kind byte right after it, as `HandleEntry` does (§3.6.4). A different record format gets a different domain. Verifier rules for the kind byte:
  1. it is **exactly one byte**, right after the domain;
  2. each domain has its **own closed list** of kind values (for `HandleEntry`: `0x01` entry, `0x02` withdrawal); a value not in that list is rejected before anything after it is decoded;
  3. the kind byte **alone** decides how the following bytes are decoded: the record carries no second type tag, or, if its encoding has one, that tag must equal the kind byte and the verifier checks it;
  4. a kind value is **never reused**: a retired kind stays in the list as retired, as a retired domain stays registered.
- **Canonical form** (the rule of §3.6.4 for `HandleEntry`, applied to every identity-signed record): there is one encoding of the signed bytes. The verifier decodes the record, **rebuilds** `domain || fields` from the decoded values, and rejects the record if the received signed bytes differ from the rebuilt ones; it never verifies a signature over bytes it did not rebuild.
- **Versions and floors.** Every domain, and every other versioned carrier, follows the agility rules of §3.12.1 (the version inside the authenticated bytes, a floor per verifier, a format ratchet per account) and has a row in the registry of §3.12.2.
- **The fields bind their context.** The canonical bytes carry the values that fix where and when a signature is valid, so a signature cannot be moved to another account, version or log: `account_id` and `version` for the identity records (`IdentityDoc`, `DeviceList`, `Profile`), `network_id` and the id of the previous spine entry for governance operations (§4.6.2). An administrator seal carries no position by design (its meaning does not depend on one).

#### The table of records and domains (spec §3.9.2)

<!-- identity-signing-domains:start -->
| Record | Domain | Signed message | Defined in |
|---|---|---|---|
| `HandleEntry` | `pigeon.handle-entry.v1` | the bytes of §3.6.4 | not built (internal/design/username.md §3.6.4) |
| `IdentityDoc` | `pigeon.identity-doc.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| identity_public_key (33) \|\| identity_pq_public_key (2592) \|\| u8 count \|\| count x (u8 len \|\| network_id)`, network ids strictly ascending | ADR 0011 §2.6.1 |
| `DeviceList` | `pigeon.device-list.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| u16 count (BE) \|\| count x (auth_public_key (33) \|\| u8 device_id \|\| u8 state)`, state `0x01` listed or `0x02` revoked, keys strictly ascending | ADR 0011 §2.6.1, ADR 0025 |
| `Profile` | `pigeon.profile.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| u16 len (BE) \|\| display_name \|\| thumbnail(avatar) \|\| thumbnail(banner) \|\| reference(avatar original) \|\| reference(banner original)`; thumbnail `0x00` or `u8 format \|\| u16 width \|\| u16 height \|\| u32 len (BE) \|\| image`; reference `0x00` or `u8 format \|\| sha256 (32) \|\| u32 byte_length (BE) \|\| u16 width \|\| u16 height`; format `0x01` PNG, `0x02` JPEG, `0x03` WebP | ADR 0011 §2.6.1 |
| Governance-log operation | `pigeon.governance-op.v1` | `domain \|\| u8 kind \|\| u8 len(network_id) \|\| network_id \|\|` the fields of a spine entry or of an admission | not built (internal/design/governance.md §4.6.2) |
| MLS binding certificate | `pigeon.mls-binding.v1` | `domain \|\| 0x00 \|\| the 88 certificate bytes before the signature` | not built (internal/design/communities.md §3.14.3) |
| `LinkingBundle` | `pigeon.linking-bundle.v1` | the bytes of §3.8.2, signed by the temporary identity only, `XEdDSA` without ML-DSA | ADR 0025 §9.2 |
| `AccountSeal` | `pigeon.account-seal.v1` | the bytes of §3.7.1 | not built (internal/design/account-seal.md §3.7.1) |
<!-- identity-signing-domains:end -->

`DeviceList` is signed by any device of the account (all share the identity key, §3.1); governance operations are signed by the identity keys of the network's administrators (§4.6). The `AccountSeal` domain is registered as designed (`IDENTITY_KEY_SIGNING_DOMAINS` and `DESIGNED_NOT_YET_IN_CODE`; §3.13.10 row "not yet in code"); PS-529 defines it in `pigeon-proto` (§3.7.1).

The domains of the **device authentication key** are not in this table: the device bundle, the prekey batch, the intro-queue read, `pigeon.linking-close.v1` (§3.8.5) and the session binding `pigeon.session-binding.v1` (§3.11.4) are registered in the §3.13.10 table and in `DEVICE_AUTH_SIGNING_DOMAINS`, and the registry tests keep them prefix-free against the domains here.

**The temporary identity of device linking** (§3.2 step 1, §3.8.2) is a libsignal identity key, though not the account's. It signs its two libsignal prekeys, which §3.9.3 (b) covers unchanged, and one Pigeon record, so its domain belongs to the identity-key list and its first-byte rule. The account identity key never signs `pigeon.linking-bundle.v1`, and the temporary identity signs nothing else (a separate `TemporaryIdentity` type, §3.8.1).

**To be registered by their design card** (also signed by identities, but their format is not designed yet; each design card adds its domain here and in the §3.13.10 table under §3.9.4): the membership certificate (§4.2, "signed according to the governance policy"), the join request (§4.6, joining step 1, if it is signed) and the node administration actions (§4.6, "signed by the owner's identity").

#### Why no domain collides: the check in full (spec §3.9.3)

Two signing contexts under the same key collide exactly when their fixed prefixes are **prefix-related** (one starts with the other, or they are equal): then some message is valid in both. Prefixes that differ at a byte before either one ends can never produce the same message, whatever follows.

**(a) Pigeon against Pigeon.** The registered domains are prefix-free (§3.13.10, [A5]). So for two different domains `A` and `B`, `A || x` never equals `B || y`, for any framing that follows the domain, including the `0x00` separator of the MLS binding (§3.14.3).

**(b) Pigeon against libsignal.** "Every libsignal signing context" means the libsignal crates in `Cargo.lock`, all at one commit: `libsignal-protocol`, `libsignal-core`, `signal-crypto` and `libsignal-debug`. Only the first two sign anything. Every `calculate_signature` call in `rust/core` and `rust/protocol` was read in source (libsignal at the commit pinned by §3.13.6), by the fixed prefix of the message it signs:

| libsignal message | Key | Fixed prefix |
|---|---|---|
| Signed prekey: serialized public key | identity | `0x05` (`KeyType::Djb`, `rust/core/src/curve.rs`) |
| Kyber prekey: serialized KEM public key, cargo feature `mlkem1024` (on; the one Pigeon generates, §1) | identity | `0x0A` (`KeyType::MLKEM1024`, `rust/protocol/src/kem.rs`) |
| Kyber prekey, round 3 (always built; Pigeon refuses it) | identity | `0x08` (`KeyType::Kyber1024`) |
| Kyber prekey with cargo feature `kyber768` (off) | identity | `0x07` (`KeyType::Kyber768`) |
| Alternate identity signature (`IdentityKeyPair::sign_alternate_identity`, `identity_key.rs`) | identity | `0xFF` x 32 `\|\| "Signal_PNI_Signature"` |
| `SenderKeyMessage` (`protocol.rs`) | sender key, not identity | version byte `0x33` |
| Sealed sender server and sender certificates (`sealed_sender.rs`) | server keys, not identity | protobuf bytes (covered by (c)) |

For the two prekeys, libsignal defines the message (the serialized key) but Pigeon makes the call: the real signer is `generate_prekeys_with_registration_id` in `crates/crypto/src/prekeys.rs`, which signs `signed_pair.public_key.serialize()` and `kyber_pair.public_key.serialize()` with the identity key. The libsignal calls in `session_management.rs` are `cfg(test)`; `KyberPreKeyRecord::generate` (`state/kyber_prekey.rs`) signs the same message and Pigeon does not call it. Every Pigeon domain starts with `p` (`0x70`), none of these prefixes. The test checks all of them, not only the first byte: `no_signing_domain_is_prefix_related_to_a_libsignal_signing_context` (`crates/proto/src/signing_domains/cross_protocol.rs`), over both registered lists. The messages signed by other keys are in the list too, so the claim covers every libsignal signing context and stays true if a key is ever shared.

**(c) Pigeon against protobuf.** `0x70` is a valid protobuf key (field 14, wire type 0), so the first byte alone does not separate a Pigeon record from a protobuf message. The third byte does: `pi` is field 14 with the varint `0x69`, and the next key byte `g` (`0x67`) has wire type 7, which protobuf does not define and every decoder rejects (`prost` 0.14.4: `WireType::try_from`, `InvalidWireType`). So **no byte string that starts with `pig` is a protobuf encoding of any message type**, whatever follows; every `pigeon.` domain starts with `pig`. In the other direction, a protobuf message is never a Pigeon signed message, because the identity key signs only `domain || fields` (§3.9.1). Protobuf has several encodings of one value (field order, default fields, varint padding), so the signed bytes are `domain || canonical bytes`, never the bare protobuf message, and the canonical-form rule of §3.9.1 applies in full: the verifier rebuilds the signed bytes from the decoded record and rejects any record whose received bytes differ (§3.6.4).

#### The rules for later changes in full (spec §3.9.4)

- A new record signed by the identity key: a new domain, a row in the table of §3.9.2, a row in the §3.13.10 table, one line in `IDENTITY_KEY_SIGNING_DOMAINS`.
- **A new protocol that the identity key signs** (an MLS credential scheme, libsignal's alternate identity, a libsignal feature such as `kyber768` or `mlkem1024`, any new `calculate_signature` caller after a libsignal bump): add its fixed prefix to `LIBSIGNAL_SIGNING_CONTEXTS` (or a new list for a non-libsignal protocol) and to the table of §3.9.3 (b) before the code ships. A libsignal bump re-reads every `calculate_signature` caller in the libsignal crates of `Cargo.lock` (checklist of §3.13.6, [A6]).

### 2.3 Why no domain collides (spec §3.9.3)

Two signing contexts under the same key collide exactly when their fixed prefixes are prefix-related: then some
message is valid in both. Prefixes that differ at a byte before either one ends can never produce the same message,
whatever follows. The decision rests on three checks, each with a test over both registered lists:

- **Pigeon against Pigeon:** the registry is prefix-free, so `A || x` never equals `B || y`, for any framing, including
  the `0x00` separator of the MLS binding.
- **Pigeon against libsignal:** every `calculate_signature` caller in the libsignal crates of `Cargo.lock` was read in
  source and its fixed prefix listed (spec §3.9.3 (b)); Pigeon makes the call for the two prekeys, so their real
  signer is checked too. Every Pigeon domain starts with `p` (`0x70`), none of those prefixes. The test checks the full
  prefixes, not only the first byte, and includes the messages signed by other keys, so the claim stays true if a key
  is ever shared.
- **Pigeon against protobuf (B7):** `0x70` alone is a valid protobuf key, but `pi` is field 14 with a varint and the
  next key byte `g` has wire type 7, which every decoder rejects. So no byte string that starts with `pig` is a
  protobuf message, and every `pigeon.` domain starts with `pig`. In the other direction a protobuf message is never a
  Pigeon signed message, because the identity key signs only `domain || fields`.

### 2.4 Rules for later changes, and 2.5 tests (spec §3.9.4)

A new record or a new protocol that the identity key signs gets a new domain by addendum, and its prefix goes into the
libsignal context list and the table of spec §3.9.3 (b) before the code ships; a libsignal bump re-reads every
`calculate_signature` caller (spec §3.13.6). The tests are in `crates/proto/src/signing_domains.rs` and its
submodules (each with planted-bug controls): prefix-freeness within and across the two key lists, the label form, the
first-byte rule, the registry scan, the table check of 2.2, the libsignal contexts and the protobuf tests.

### 2.6 The identity records and the first message (spec §3.10 and §3.11)

Spec §3.1; dual signatures from spec §3.12.6. The three numbered lists that other documents cite by point (merge
list, record check list, decrypt-then-bind list) are in the spec; the *bundle list* is the numbered list of "The device
bundle record is not signed by the identity key" below (points 1 to 3). A label names an existing list and changes no
rule.

#### 2.6.1 Identity records (spec §3.10.1 to §3.10.4)

- **Both signatures cover the same bytes**, the domain being the FIPS 204 context of the post-quantum one. The state
  byte of a device and the format byte of an image are closed lists in the sense of 2.1 and are per-entry fields, so no
  record carries a kind byte.
- **One encoding of the classical signature.** At libsignal `b2a5c30`, `verify_signature`
  (`rust/core/src/curve/curve25519.rs`) refuses only `s >= 2^253` and then reduces `s` modulo `L`, so `R || s` and
  `R || s + L` both verify. Every Pigeon `XEdDSA` verifier refuses `s >= L` first
  (`crates/crypto/src/keys/curve.rs`, `signature_scalar_is_canonical`).
- **The identity conflict is a proof, never a record.** A refused `IdentityDoc` that names the pinned account, carries
  the pinned classical key and carries another PQ key is read only by `IdentityConflict::prove`, with the keys the
  reader pinned. The verifier itself refuses such a record at the `AccountId` step, before any signature, because its
  keys do not hash to the pinned account (ADR 0012 §2.4, spec §3.12.6). Step 6, the version rule, is skipped on
  purpose: under `pigeon.identity-pq.v2` no record of the account, at any version, may carry another PQ key. A pin
  mismatch is required, so a record with the pinned PQ key goes to the verifier; the ML-DSA-87 signature is required at
  its exact length and never checked; the result is never a verified record or a key to pin (spec §3.12.6, §3.10.2).
  What it proves is that the pinned classical key signed a conflicting PQ key, that is, that this key is broken.
- **`IdentityDoc` carries no pointer** (user decision 2026-10-23): the `DeviceList` and the per-device bundles are found
  from the `AccountId` and the device id under the swarm keys. **`Profile`** (user decision 2026-10-23) has inline
  thumbnails of the exact slot size and descriptors (SHA-256, length, format, declared size) of the originals stored
  elsewhere; the hash is a content address, not a signed message, so it has no domain. Image values: spec §3.1.
- **Devices keyed by key, ids reused** (user decision 2026-10-23: "find more margin"). A tombstone per device id would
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
- **Contacts learn the tombstones of a list below the one they hold** (the client side of spec §4.9.4). The version
  rule refuses a list at or below the held version before any signature, so a contact that holds v6 from an owner
  device that never saw v4 would lose the revocation of key K in a late v4: `verify` answers `NotNewer`, and K stays
  the active holder of its id until a merged v7 reaches it, which may be never. So every list the verifier receives,
  on any path, that is not newer goes to the node's stale step (the same code): no signature work when nothing is new,
  at most one dual verification for a new tombstone, and only tombstones are taken: no listed key, no addition, no id
  and no version. A reviving list is still joined, not refused, because joining also gives the contact the new
  devices; the cap fallback applies the same rule, so a later newer list cannot make a key active that a verified list
  revoked (reachable only near the 1 024 lifetime entries, with a fork). Both arrival orders give the same revoked
  set; the active set can differ only by the additions of the lower list (a delay for a new device, never a revival);
  the merged v7 (ADR 0014 F6) closes it.
- **A key that becomes revoked loses its sessions and messages in the same transaction** that stores the list: libsignal
  would accept a `PreKeySignalMessage` that names the revoked address, because it checks only the identity key that
  every device shares. This refusal binds an honest or locked revoked device only; a revoked device whose identity key
  is in an attacker's hands can name another device's address on a later message of a session it holds, which is the
  limit of spec §4.9.4 "What authorization does not give". Messages accepted before the commit stay, because a
  `DeviceList` carries no revocation time. The safety number does not change, so sending is not blocked; one system
  notice per removed device says it. The notice is stored in the same transaction as the revoked key, one per key newly
  in the contact's revoked set and none for a contact seen for the first time, and it stays until the user acknowledges
  it, so a client that was closed, or a bot that never reads events, still shows it (the pattern of ADR 0027 §2.5).
- Residual (LOW, as on the node): a node or relay that holds a genuine stale list whose tombstone the client has not
  learned can corrupt its ML-DSA signature and make the client spend one ML-DSA-87 verification per answer, bounded by
  the fetches the client itself makes. A client cannot refuse a key for a revocation it was never given; the merged
  list (ADR 0014 F6) and the reconciliation of ADR 0014 O7 bound how long that lasts.

**Reusing an id is made safe by the address** (decision S2, producer 2026-10-23, confirmed by security-lead; spec
§3.10.5). At the pinned libsignal, `message_encrypt` (`rust/protocol/src/session_management.rs`) finds the session by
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
refuses a first message sealed by the revoked earlier holder of a reused id (spec §3.10.6); the reasons below describe
what a device id proves outside first messages (receipts, read state):

1. **The authentication is by account, and it is the same in both cases.** Every device of an account shares the
   identity key (spec §3.1), and no message is signed by a device key except the CB1 binding of a session-starting
   message (spec §3.10.4 point 6.5), so the device id in the envelope is a claim that selects a session slot, never
   proof of which device wrote.
2. **Binding the device key would stop only the case that is already out of scope.** A device that holds the identity
   key can write any device key into an envelope, and a revoked device that holds the seed can re-authorize itself (spec section 4.9.4, "What authorization does not give"); a locked device sends nothing. What remains is the honest
   revoked device that has not yet learned its revocation: its message is the account's own and is shown as the
   contact's. The seed holder of this reason is out of scope.
3. **The id was reused, so the old holder is not refused by the rule of spec §3.10.4 point 6.5.** The address, not the id,
   names the holder (S2). A modified revoked device that holds the identity key can claim **any** active id of the
   account, not only a reused one; this widens the exposure of the reply path (so the provenance rule matters for every
   id), but it is not a new attacker: it is the seed holder of reason 2.
4. **What a client attributes.** The safety number, the conversation, the author line, delivery receipts and read state
   are per account (spec §3.6); no screen of v1 shows the sending device of a message, and the device id on a receipt is
   the same unauthenticated claim. A client must therefore never use the device id of a received message as an
   authorization: those rest on the account or on signed records.

**The device bundle record is not signed by the identity key** (the *bundle list*; spec §3.10.7). The bundle a device
publishes in the swarms gets no Pigeon identity signature and no domain:

1. the two keys that matter for PQXDH are already signed by the identity key, by libsignal's own messages (spec §3.9.3
   (b): the serialized signed prekey and Kyber prekey), and libsignal checks them when it starts a session. Those are
   classical signatures only, as ADR 0012 §2.8 ("What it does not give") already accepts for libsignal sessions;
2. the device itself is authenticated by the dual-signed `DeviceList`: a client uses a bundle only for a device id
   that is active in a verified `DeviceList`, and only if the bundle's identity key equals the verified `IdentityDoc`'s;
   the session is opened with that `RemoteDevice`, so a reused id gets a new session (S2);
3. what stays unsigned is what Signal's server also serves unsigned: the one-time prekeys and the registration id. A
   swarm node that withholds a one-time prekey lowers the initial message to the no-one-time-prekey case of PQXDH; one
   that swaps it for its own makes the first message undeliverable (spec §4.9.6); it learns no key in either case.
   Signing every bundle publication with the identity would put a 3.3 KB dual signature on every one-time-prekey
   refill and bring the identity key into a hot path for this.

#### 2.6.2 The sender's records in the first message (spec §3.11.1 to §3.11.3)

The user decided on 2026-10-24 that the first message carries the sender's signed `IdentityDoc` and `DeviceList`, so
the receiver verifies them with no node lookup, and that the first message uses the 16 KiB bucket, or the smallest
larger bucket that holds it. This block decides where the records travel and what follows from it.

*What nodes already see (the baseline).* The envelope header is in clear (`crates/core/src/envelope.rs`: a version
byte, the sender's 33-byte identity key, a 32-byte claim of the sender's `pq_key_hash`, the sender's device id; the claim stays a claim until the records are verified, ADR 0012 §2.4, spec §3.13.7). So the node that stores a blob, and every replica
the `Put` reaches, already learns the sender's `AccountId` and device id for every blob, together with the mailbox id,
the time and the padded size: "who sends to whom" is not protected until the adapted sealed sender of milestone M4
(card PS-1081; spec §1, decision-log row of 2026-11-08, and §4.8). A mailbox is registered and read with its own
mailbox key, a random key pair that is not the device authentication key and is in no record (spec §4.5, §4.5.1; user decision 2026-10-24), so the node that holds the registration learns neither the recipient device nor its
account from a key. Registrations are local to the node today (`crates/node/src/registration.rs`,
`RegistrationService`); spec §4.5 ("any node of the swarm can verify the signature") means replicas will hold the
mailbox record too.

*Options.* A: the records in clear in the envelope, the blob padded outside the encryption to 16 KiB. B: the records
inside the padded Signal plaintext, with a typed decrypt-then-bind step. C: a separate encryption layer for the
records, rejected (a custom construction that gives nothing B does not).

*Decision: B.* Reasons:

1. B changes nothing that any node or observer learns (table below). A gives every node that stores or replicates the
   blob the sender's records without a fetch, also where it holds no copy: the ML-DSA key, the `network_ids` and every
   device authentication key the account ever listed, revoked ones included.
2. **Stable-key linkage: withdrawn as a reason.** The mailbox key is a separate random key (spec §4.5.1, §3.1), so
   neither A nor B maps mailbox keys to accounts.
3. The adapted sealed sender, a v1 card of milestone M4 (card PS-1081; spec §1, decision-log row of 2026-11-08), hides
   the sender from the node. Records in clear would name the sender, so A would have to be undone then; B already puts
   them where sealed sender needs them.
4. A changes the privacy statements of spec §4.8, so it would need the user; B keeps them.
5. Padding stays inside the encryption (spec §4.5, `crates/core/src/padding.rs`), so the size of the records is hidden
   by the bucket, except past the overflow (spec §3.11.1).

| Actor | What it learns under B (records inside the plaintext) |
|---|---|
| Recipient device | The records with the blob; it decrypts, verifies, then binds (spec §3.11.3) |
| Recipient mailbox node (where the blob is put and read) | The sender's `AccountId` and device id (clear header), the mailbox id, the mailbox key and its write key (random, naming neither the recipient device nor its account: ADR 0021), the sender's IP at `Put`, the recipient's IP at `Get`, sizes and times. A record-carrying message is at least the 16 KiB bucket, so its size marks it |
| Replica nodes | As the mailbox node, without the clients' IPs (the `Put` comes from a node) and without the mailbox record until registrations replicate |
| Node serving a record or bundle fetch | The sender's fetch of the recipient's bundle (this IP opens a session with that device). A reply goes out on the bound session (CB1 below): no bundle fetch and no one-time prekey for it; instead one fetch of the sender's `DeviceList` before the first reply on each record in state `0x01` (once per new device address bound by CB1) (this IP is interested in that account) |
| Swarm readers (anyone who reads a network's records) | The records, in each network where the account publishes them; mailbox blobs are not public reads |
| Wire observers (client to node and node to node, encrypted transport) | IPs, timing, padded sizes. A short record-carrying message is larger than a short later one; under CB1 only the session-starting messages carry the records (until the first reply), so their size marks the start of a session (CB1, per-actor table) |

*One connection per node (ADR 0018 §3.1 item 2, proposed).* Whatever the client `PeerId`, everything on one
connection is linked. If the sender fetches the recipient's bundle and puts the first message on one connection to the
same node, that node learns which mailbox belongs to which device without the mailbox key; the recipient's `Get`
(signed by its random mailbox key) and its reply fetches are linked the same way if they share a connection. B does
not change this. spec §4.5.12 amends ADR 0018 §3.1 item 2: a client never sends its own-mailbox requests (class U)
and account-named requests (class N: directory fetches, the first-message `Put`, intro requests) on one connection,
and by default sends them to different nodes (ADR 0018 §6). A mailbox key does not link a device's reads to an
account across IP changes (ADR 0021 §3.1); what still links them is IP and timing.

*Plain ratchet padding (padding version 2).* The pinned libsignal encrypts the body with AES-256-CBC under a key and an IV that both come from the message key, so
a profile put back to an older copy encrypts again under a used key and IV (ADR 0002 §2.10, R7). Eleven fresh bytes at
the start of every plain ratchet message fill the rest of the first 16-byte AES block, so two such messages differ
from their first cipher block on and, by CBC chaining, in every later block. The reader never checks those bytes,
which is allowed only because nothing hashes, signs, identifies or deduplicates a padded plaintext: any later hash,
signature, identifier or deduplication takes the unpadded payload (spec §3.11.2).

*Decrypt-then-bind.* `Session::accept_from_device` needs the sender's `RemoteDevice`, and under B the `DeviceList`
that yields it is inside the ciphertext. The steps are split by crate (ADR 0004: `crypto` ← `core` ← `sdk`, so
`crypto` cannot depend on `core`, and the padding and the frame live in `core`): `crypto` owns the unbound
first-message type and `bind`, `core` the unpad and the frame parse, `sdk` the record verification by the contact
rules and the one transaction. A refused message stores one thing, what the stale step learned, because a first
message may be the only carrier of a revocation (a list below the held one, or a fork of it, may never be served
again) and a client refuses a key from the commit of the first verified list that revokes it, whatever its version
(spec §3.10.4 points 6.1 and 6.8).

*Decisions of the user on the first-message questions (2026-10-24).*

- **Q2, overflow: decided, option (a).** A first-message frame that passes the 16 KiB bucket goes in the smallest
  bucket that holds it, never below 16 KiB (spec §3.11.1). Not taken: (b) the records first and the payload in the next messages of the same session;
  (c) refuse to send.
- **Q3, reply session: decided, CB1 ships in v1** (2.6.3, "What it gives").
- **Deniability of contact (user decision 2026-10-24):** the `XEdDSA` signature binding of CB1 is accepted, with the
  loss of deniability of contact it brings (2.6.3, "What it does not give" and the MAC alternative).
- **Q4, mailbox key linkage: decided by the user on 2026-10-24:** a separate mailbox key (ADR 0021); CB1 names no
  mailbox key.

*The provenance rule (why a state's origin matters).* The session that a stale first message would create sits in the
slot of the new holder, but it was started by the stale device, so a client that sent on it would reach the stale
device, not the new holder. A check of the session's key label cannot tell the two apart. The rule is about how a
session state was made (spec §3.11.4). At the pinned libsignal a received first message makes a new session state and
promotes it over the current one of the same record (`process_prekey`, `SessionRecord::promote_state`), and a message
that decrypts under an archived state promotes that state (`promote_old_session`); under CB1 a state enters a stored
record only from a verified bundle or a verified binding, so every promotion lands on a state that may send, and the
reply must go out on the very state the initiator holds, which separate send and receive records would make
impossible.

#### 2.6.3 The bound reply session CB1 (spec §3.11.4)

Status: **Accepted (2026-10-24; independent security review and a spike). Custom construction (CW1): the
review was by a reviewer who is not its author; no CRITICAL, HIGH or MEDIUM finding is open, and its LOW findings are
applied.** Primitives: libsignal `XEdDSA` through `DeviceAuthKey::sign` and `DeviceAuthPublicKey::verify`. No new
primitive, no new key, no new randomness: the signature randomness is row 15 of ADR 0013 (hedged by libsignal), so ADR
0013 does not change.

*Goal and adversary.* The provenance rule stops a client from replying on a session that a stale device started, but
leaves every session one-way. CB1 lets the receiver of a first message (the **responder**) reply on the session the
sender (the **initiator**) started, because the initiator proves, inside the encryption, that the holder of the
claimed device's authentication key started that very session state. CB1 stops any party that holds the account
identity key but not the claimed device's authentication key: the revoked earlier holder of a reused id, a sibling
device that claims another id, a modified revoked device (reason 3 of "What a device id proves", 2.6.1). **Every linked device holds the
account seed (spec §3.2)**, so a modified revoked or sibling device can also sign a new `DeviceList` with a key of its
own; that seed holder is out of scope (spec §4.9.4). What CB1 gives against such a device is that
impersonating another device now needs a visible, signed `DeviceList` change instead of nothing; it does not stop a
device that holds the seed.

*What it gives (why CB1 ships in v1).* The provenance rule alone makes every session one-way: no DH ratchet or SPQR
step ever runs, so post-compromise security is lost (spec §1 promises the Triple Ratchet with SPQR), every message is
a `PreKeySignalMessage` carrying the records in the 16 KiB bucket or larger, and each reply fetches a bundle and
spends a one-time prekey. CB1 lets the responder reply only on a session state that the holder of the claimed device's
key started; the DH ratchet and SPQR run, so 1:1 gets its post-compromise security back (spec §1); the records and the
Kyber material stop after the first reply; one bundle fetch and one one-time prekey fewer per pair and direction; and
a stale first message is refused instead of attributed. Every sender is device-bound and gets CB1: the account-only skeleton path was removed by PS-438, so no session
exists without a device key.

*What it does not give (residuals).*

- Protection against a seed holder (spec §4.9.4, "What authorization does not give").
- **Deniability of contact.** The binding is a signature, so the responder can show a third party that the initiator's
  device started a session with it. Signal's PQXDH avoids such signatures so that a transcript does not prove who
  talked to whom. The spec makes no deniability promise, "who sends to whom" is not protected in v1 (spec §4.8), and
  the binding proves no message content. **Accepted by the user on 2026-10-24**; spec §4.8 lists deniability of contact
  under "Not protected in v1". To limit the proof to the responder's own device, the responder **discards the binding
  signature right after verifying it**: it is never stored, forwarded, synced to its other devices, logged or exported
  (the initiator does not store it either, I1). A deniable binding was considered and not taken (alternatives below); the
  independent review weighed it again.
- Post-quantum authentication: the device authentication key has no post-quantum signature (ADR 0012 §2.8, "What it
  does not give"). An adversary able to forge it could also break PQXDH's own classical authentication, so CB1 is not
  the weaker link.
- Freshness beyond R3: a responder that knows the account only from the first message learns a revocation the
  initiator never saw only through R3 or a later list. A bound state that enters a `0x02` record gets no new fetch
  (R2). A device whose key was revoked and that the responder does not yet know is revoked can start a new state and
  receive the responder's next send, grants included, until the first verified list that revokes the key reaches the
  responder (spec §3.10.4 point 6.8). This adds nothing to what the responder's current state in that record already exposes, except
  for an honest stale device that lost its record, or a seed holder (out of scope). Attacker cost: holding the device
  authentication key and one PQXDH initiation. LOW; pinned by test
  `a_revoked_key_cannot_bind_a_new_state_into_its_send_ready_record`. User sign-off 2026-11-01.
- Freshness of a `0x02` record after a restore, and of the list a send asks a node for (amended 2026-11-14, card PS-947;
  user rule of 2026-11-03 on review SL-PS928, finding S1, option A). The claim of R3 that a `0x02` record needs no new
  fetch holds for a profile that was not put back. A restored profile puts back the rows that a revocation had deleted
  and an older contact list, so a send could seal for a key the current list revokes. **The first send per device
  address after each profile open therefore runs the R3 fetch whatever the byte says** (spec §3.11.4, R4,
  `first_send.rs`): it seals only on what the answer teaches, and no answer seals nothing and keeps the message. The
  set of fetched addresses (`devices/lists_fetched.rs`) is in memory only, so a restart fetches again, and the product path (`Messenger`) asks for the list on every
  send. What stays is a node that withholds a newer list or serves an older one that teaches nothing: the send goes on from
  the held list. That exposure, with its bound in numbers (at most 127 copies per send, one list fetch per send or per
  device and open, unbounded in time against a withholding node), its attacker cost and its closer (PS-925, milestone
  M2, before Gate M2), is residual R9 of ADR 0014; the recovery from a stale node is R10. Pins:
  `a_restored_profile_fetches_the_list_before_its_first_send_and_seals_nothing_for_a_revoked_key`,
  `a_first_send_after_open_without_an_answer_seals_nothing_and_keeps_the_row`, `two_opens_make_two_list_fetches`,
  `a_stale_node_lets_a_send_reach_a_revoked_key_until_it_serves_the_revoking_list`.

*Replay and delivery order.*

- **A replayed first message is refused at its open** (the rule; amended 2026-11-14). While the responder's record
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
  first message that starts a state, with no cap, bounded by the number of accepted first messages until PS-451 (M4)
  prunes the rows of the retired prekey pair at rotation (the rows are keyed by the pair; spec §4.9.6). A repeated
  first message from a known device replaces its session row and keeps its contact, so these rows are its only
  growth; a first message from a new account already stores a contact of kilobytes, so the set adds no new growth
  class. The linking provisioning of a temporary identity keeps its own set in memory for its one provisioning (ADR
  0025). A profile restored from an older copy rolls the set back together with its sessions and contacts, like every
  other record of the copy, so a first message accepted after the copy was made can open once more on the restored
  profile: that is the restored-profile residual of ADR 0002 §2.10, R7, closed by PS-1157 (M3). Pins:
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
| Seed holder | As without CB1: it can add a key of its own to a signed `DeviceList` and bind with it (spec §4.9.4) |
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

- **One-way sessions after v1** (Q3, option (a)): rejected by the user.
- **The device key in the clear envelope** (the "wire-level binding"): any holder of the identity key can
  write any key there; it stops only an honest stale device, and it names the device to every node. CB1 puts a
  signature by the device key inside the encryption instead.
- **A signature by the identity key:** every device shares it, so it proves nothing about the device.
- **A deniable MAC binding** (a key derived from `X25519` of the two device keys, over the same fields): it keeps
  deniability, but it is a new key-derivation construction, uses the device key for both signing and key agreement,
  and gives key-compromise impersonation to whoever holds the responder's device key. The user accepted the signature
  (2026-10-24); the independent review weighed this alternative; a swap is a new domain and a new frame version, nothing else in CB1
  changes.
- **A bundle fetch as the only binding** (the provenance rule): every session stays one-way.
- **A signature over a hash of the transcript or of the whole `PreKeySignalMessage`:** the base key alone names the
  session state (fresh for each state, its private key held only by the initiator), and the message bytes do not
  exist before the binding is sealed inside them.

*Review checklist for CB1 (security-lead rules).*

- **DoS cost before rejection.** CB1 adds at most one rebuild and one `XEdDSA` verification per session-starting
  message, after the decryption and record checks already paid, and a second PQXDH decapsulation only when the
  attached list changed the holder; the attacker still pays a PQXDH initiation per blob. R3 costs one fetch per record in
  state `0x01` (per new device address), and only when the user sends. LOW, accepted.
- **Bypass paths.** Every `PreKeySignalMessage` goes through `bind` (step 2); a `SignalMessage` cannot create a state.
  The call-signal path (ADR 0015 §2.4) never creates a session. **The linking provisioning is not an exemption** (ADR
  0025): it is a session-starting message of this section with the first-message frame and a CB1 binding, sent to a
  verified linking target that `pigeon-crypto` builds only from a `VerifiedLinkingBundle`; no other target without a
  `DeviceList` exists or may be added, and the new device runs R3 only before its confirmed reply (spec §3.11.5,
  §3.8.7). There is no account-only exemption any more (PS-438): the two account-only constructors are gone, the guard of the
  session's libsignal store is unconditional, and the guard behaviour tests judge the result.
- **Revocation and expiry timing.** No expiry: the key a binding names is judged by the held list at every bind and
  every send; spec §3.10.4 point 6.8 and R3 bound the window. A send judges a `0x02` record by a list fetched in this
  profile open (the first send per device address after each open, spec §3.11.4 R4); a restored profile therefore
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


*Review checklist (security-lead rules), for B and decrypt-then-bind.*

- **DoS cost before rejection.** A `Put` into a contact mailbox carries a signature by the write key that every node
  checks before it stores the blob (spec §4.5.5; `crates/node/src/mailbox_v1/write.rs`, `WriteService::put`, step 6,
  at the same cost for an unknown mailbox), and a stranger's first message reaches the receiver only through the intro queue,
  one blob per single-use ticket, under the ticket and rate limits and the separate intro budget of spec §4.5 (spec §4.5.8). A mailbox id alone lets nobody store anything. Per admitted blob the receiver pays: the envelope decode; a
  libsignal parse; a PQXDH decapsulation (ML-KEM-1024 and X25519) only if the message names prekeys it holds; the unpad;
  a frame and record decode bounded by the plaintext; then at most two `XEdDSA` and two ML-DSA-87 verifications, the
  classical one first, each only after the `AccountId` of its record was recomputed from the record's keys and matched (spec §3.12.6, refusal order). The attacker pays a PQXDH initiation with any identity key and the public bundle. Bounded by the
  write-key holders (contacts), the intro tickets and their limits, the intro budget and the quota (spec §4.5, ADR 0021). A held contact's identical records cost no signature. A would verify
  first and then decrypt, for the same total. LOW, accepted.
- **Bypass paths.** Two paths deliver a first message to a device: the `Put` into a contact mailbox (write proof, spec §4.5.6) and the intro queue read by `ReadIntro` (spec §4.5.8); both end in the same decrypt-then-bind step, as
  does the linking provisioning to a temporary identity (spec §3.11.5). The call-signal path (ADR 0015 §2.4) accepts a
  signal only under an existing session, so it never creates a session or carries records; that must stay so. Bridges
  never copy mailboxes (spec §4.7). On the outbound side a sender can attach only records its account signed: the
  receiver checks that the `IdentityDoc` key is the one libsignal authenticated.
- **Revocation timing.** The attached `DeviceList` is as fresh as the sender's view, so a receiver without the contact
  cannot refuse a key revoked in a list it has never seen. Under CB1 (v1) the first reply on a bound session waits for
  the `DeviceList` fetch of rule R3, and a reply that starts a new session goes through a bundle fetch, for which a node
  serves no bundle of a key revoked in its join. Messages shown before the revocation was learned stay (spec §3.10.4 point 6.5).
- **Bootstrap and stale state.** A receiver that holds the contact applies the attached records by the normal rules, so a
  replayed old first message can only teach revocations; a first message never lowers the held version.
- **Secrets.** The records are public. The plaintext and the unbound session stay in memory (`Zeroizing`) and are
  dropped on refusal; nothing of the frame is logged (`Receiver::poll` logs the error kind only).
- **Canonical form.** Every record by the receiver order (spec §3.10.1); the frame by exact lengths with no trailing bytes; the
  CB1 message by fixed-length fields, rebuilt from authenticated values and never parsed (CB1 rule V3).

*Tests.* The refusals of CB1 and of decrypt-then-bind each have a planted-bug control that skips the check and is then
accepted; the tests are in `crates/crypto` (session, device auth), `crates/core/tests/it/device_bound.rs` and
`crates/sdk`. The frozen vector of the binding bytes and signature is `docs/adr/vectors/0011-session-binding-v1.json`
(generator and independent oracle under `internal/adr-vectors/0011/`).

### 2.7 Governance log: spine, epochs and fork choice with finality (spec §4.6.1 to §4.6.9)

Status: **Accepted as a design** (2026-10-29). Custom construction: spec §4.6 marks the governance log for external
review, and that **external review is still pending**. The governance card (PS-042) builds it. Finding **G1**, below,
is resolved by design (option B: finality witnessed by member nodes, producer decision 2026-10-25), which the same
card also builds. The design is ADR 0024 (Proposed; witness quorum decided as `floor(2n / 3) + 1`, ADR 0024 Q-W1),
which amends this section; the list of what it changes is spec §4.6.9.

**Why a single chain fails.** One hash chain that holds every governance entry, the entries below majority (a
threshold-1 admission and the *administrator sealed* entry) included, with entries at older positions held as
candidate siblings, a sibling counted without the sealed administrator's approval, and ties broken by the lower entry
hash (the rule that ADR 0022 §2.8 item 3 withdrew), lets an eligible appender undo the last operation that needed the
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

**Principle** (spec §4.6.1). An entry below majority never takes a position in the chain. The operations that need a
majority form the spine; admissions and seals are side entries of an epoch, folded into the spine only by the next
majority-signed entry, which lists them. The rules (terms, signed messages, validity V1 to V7, fork choice with R1 to
R4 and O1 to O5, finality, seals S1 to S5, admissions, bounds) are in spec §4.6.1 to §4.6.8. The labels keep their
meaning wherever other documents cite them.

**Why S4 refuses only for a pending seal, and why S5 stays.** An honest administrator's client refuses to approve a
checkpoint that omits a seal of an administrator of that checkpoint's epoch state (the state after its parent, where
V5 makes the seal valid). A seal held for the witnesses is no reason to refuse a checkpoint whose parent is the
client's head: no checkpoint there can list it, and its account has no vote there, so omitting it gives the sealed key
nothing. No security property changes: S5 gives the sealed key a vote only in an entry whose state has its account as
an administrator (V2), which is exactly where V5 makes the seal listable, so every checkpoint in which an omitted seal
would leave the sealed key a vote is still refused. Above a removal of the account its approvals count in no entry, an
honest approval there adds nothing to an omitting quorum, and if that branch loses the provisional head everything
above it loses too; an operation that adds the account again makes a kept seal of it pending again (spec §4.6.14), so
S4 refuses again from there. Without the narrowing an honest administrator's client could approve nothing above an
unfinalised replacement of the sealed account: a liveness failure. S5 itself stays because a seal that a node merely
holds must not count against spine entries: a spine entry's validity would depend on what each node happens to hold,
which is exactly how Exploits A and B undo quorum-signed operations.

**Custom-construction checklist**

| Item | Result |
|---|---|
| DoS cost before rejection | The verification order of spec §4.6.8 ("Verification order"): cheap checks first, duplicates and lower-round approvals dropped, one dual verification per approver and entry. Seals: S1. Only members and the network's clients reach the governance protocol (spec §4.2.3), and every connection is under the request rate of spec §4.5, so a sender of invalid approvals pays one dual verification per request at that rate |
| Bypass paths | Governance entries travel only on the network's own gated control plane; bridges never carry them to another network (`network_id` is in every signed message); relays carry signalling only (spec §4.3). A seal that reaches a node by another path (directory protocol, bridge, the owner channel of ADR 0022 §2.7) enters the governance side set only through S1, under the log's pinned keys. **Governance intake of seals stored by other paths** (ADR 0022 §2.7 path 6 step 2; card S6, built by PS-042): a member node offers to its own S1 intake every seal it stores by another path (its directory store, path 1; a bridge copy, path 5; its ownership store, path 2) whose account is one whose seal a node keeps (spec §4.6.14, "Seal keeping"), when it stores it and again when the log adds that account as an administrator; the intake is the same S1 check, cheapest first, adds one lookup per stored seal and no authority, and a seal whose signatures failed S1 is not offered again. Outbound side: a node's or an administrator client's own entries go through the same validator before they are stored or sent, with no local fast path; the CLI and SDK administration calls use the same core function |
| Revocation and expiry timing | An expulsion acts when its spine entry is accepted and no side entry can undo it; the gate closes the expelled node's connections at once (spec §4.2.3 rule 8), then the key rotation of spec §4.6 follows. A voided provisional admission closes that node's connections at the re-check. A seal acts on the open epoch's admissions on receipt (S2) and on spine approvals from its checkpoint (S3). Nothing depends on time: entries carry none and no rule reads a clock |
| Bootstrap and stale-state recovery | A new member receives the canonical spine, the listed side entries of every closed epoch, the open epoch's side entries, the kept competitors and the height vote records (spec §4.6, joining step 3) and validates from genesis. A node that is behind refuses side entries with unknown anchors and catches up by range sync first; a node that held a losing sibling switches when it learns the greater one and recomputes its provisional state. A node that missed a key rotation follows spec §4.2.5 unchanged. After a restart the node recomputes the canonical spine from what it persisted (spine, listed side sets, open side set, kept competitors, height vote records); an administrator's client keeps its votes per height and round in its account state |
| Secrets in env, disk or logs | Governance entries hold public data only: operations, public keys, account ids, signatures, seals. The `pnet` key never enters an entry; it travels E2EE (spec §4.6). Logs name entry ids and heights, never key material |
| Canonical form of hashed and signed inputs | Every signed message is rebuilt from decoded values and compared (spec §3.9.1); `network_id` is length-prefixed; checkpoint items are strictly ascending; entry ids cover the rebuilt message only; the seal has one encoding (ADR 0022 §2.1); approvals are one per approver (per round for spine entries, the round signed after the message), and a re-signature is the same approval |

**Alternatives rejected**

- **One chain with sibling rules for entries below majority** (ADR 0022 §2.8 item 3): Exploits A and B.
- **Applying a seal from each node's own knowledge to spine entries**: nodes that hold the seal and nodes that do not
  would disagree on which spine entries are valid, and the network would split (ADR 0022 §2.8); a later seal would
  invalidate earlier quorum-signed operations (S5).
- **Discounting an equivocator's approvals in validity** ("a key in two conflicting siblings counts in neither"): a
  malicious administrator would undo its own past votes, and every operation that needed them, by equivocating
  afterwards; ADR 0023 section 7 rejects the same rule for the shared-key case. Only the O2 weight is zero.
- **Withdrawing a vote by a signed withdrawal**: a withdrawal by one administrator would invalidate an entry that
  already met its threshold, an entry below majority displacing a quorum-signed one. A move (R3) leaves the earlier
  approval valid instead.
- **A timeout that releases votes**: the spec gives no value and the log has no trusted time; the move is
  clock-free.
- **Any tie-break over entry hashes that include signatures, or over seal bytes**: both are free to vary for a signer.
- **A wrapper signed by an appender, with member nodes as appenders when no administrator remains**: it adds nothing
  (a seal is self-authenticating and absorbing) and it made the expelled node of Exploit A an eligible author.

#### Finding G1 (HIGH, resolved by design PS-552, option B): finality against a compromised administrator key needs witnesses outside the administrator set

The finality property holds against every entry below majority. It does not hold against conflicting spine entries
signed with a stolen key that was decisive, and no rule computed from administrator signatures alone can make it hold.

- **Exploit G1-a, history rewrite.** Every private network starts with one administrator (spec §4.6), whose key alone
  met every threshold at the first heights; the same holds at any height where one key, or one set of keys, met the
  threshold without anyone else. Whoever later obtains that seed (the scenario of ADR 0022) signs a sibling of a spine
  entry at such a height and continues that branch with the same key; on its own branch it can add administrators and
  admit nodes of its own. Every authority on the honest branch after that height also derives from that key's votes,
  so the two branches have the same shape, and a log-only rule that prefers the honest one prefers the thief's one when
  the roles are swapped. Under the order O1 to O5 (spec §4.6.4) the thief makes its branch taller (O1); under any other log-only order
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
- **The spec's claim** that "requiring a majority prevents two conflicting operations from being accepted at the same
  time" (§4.6) holds only while every two majorities share an administrator who never approves twice at one height.
  With three administrators of whom one equivocates, the majorities `{A, B}` and `{B, C}` both exist at one height.

**Options** considered (producer decision 2026-10-25: **option B**):

- **B, decided: finality witnessed by member nodes.** Member nodes with witness status vote with their per-network
  node keys, which no seed derives (node-key domains in spec §3.13.10), so finality rests on key material separate from
  the administrator seeds. The rules are spec §4.6.9 to §4.6.17 (reasons: ADR 0024): a spine entry is final under spec §4.6.12 (quorum
  `floor(2n / 3) + 1`, Q-W1; more than half is unsafe against one thief-hosted witness, D1); no sibling of a final
  entry is ever canonical; the voters of each height are fixed by the last final entry (spec §4.6.10 WS5), so a branch's
  own admissions cannot vote; witnesses that hold a seal refuse to vote, with no seal attestation (spec §4.6.14). G1-a
  and G1-b are closed while the dishonest witnesses of each counted set stay within the margin of the quorum
  (assumption A-W), so the zero-administrator freeze binds the seed holder too. Cost: a second custom construction,
  with its own design card, spike and independent review.
- **A, rejected: accept G1 as a residual for v1.** A stolen creator seed takes over and rewrites the network at any
  later time, and the seal does not bind the seed holder of a sole administrator.
- **C, rejected: local finality** (first seen wins). The choice depends on arrival order: an equivocation splits the
  network into groups with different member sets.

**Decision (producer, 2026-10-25): option B**, designed before PS-042 is built (security first; no shortcut that a
later version must redo). **Design: ADR 0024** (Proposed): it adds the attestations, the finality certificates and the
seal witnessing on top of this section, and narrows S5 through the witnesses: the sealed key's approvals count for
nothing in every entry that is not yet justified when the seal reaches the witnesses (spec §4.6.14). Test 1 f below
is a refusal test. ADR 0024 found that a witness quorum of "more than half" is
not safe against one thief-hosted witness when the number of witnesses is odd (ADR 0024 D1), so the quorum was asked
(Q-W1) and decided as more than two thirds, and that "never attest two siblings at one height", read literally, freezes finality after any
split (D2), so witnesses vote in epochs under the rules of Casper FFG.

**Spec pointer.** The sentence of spec §4.6 "requiring a majority prevents two conflicting operations from being
accepted at the same time" is true only under the condition stated above (every two majorities share an administrator
who never approves twice at one height); spec §4.6 now says so and points to spec §4.6.9.

#### Answer to the replacement requirements (spec §4.6.18, CF1 to CF4)

The rules of spec §4.6.1 to §4.6.8 answer each requirement: no validity rule on shared keys (equivocation evidence only gives zero weight
in O2); the order O1 to O5 stays; a replacement that met its threshold stands against every admission and every seal
as side entries ("Finality": side entries take no height), and it is final only under spec §4.6.12; a seal of the
replaced administrator that reaches the witnesses before the replacement is justified beats a replacement that needs
that administrator's approval and omits its seal, because an honest witness that keeps the seal does not vote for such
an entry above its source or for anything above such an entry (spec §4.6.13 H4 c) and lets an unsigned intent for it
lapse (spec §4.6.13 H10 a; spec §4.6.14), even when the provisional head already follows the replacement (ADR 0024
test W6 c); a replacement whose threshold is met without that administrator's approval is not such an entry; so in a
one-administrator network a seal of `A` that reaches the witnesses before the replacement is justified freezes the
network, even when the user's replacement met its threshold first (spec §4.6.18 CF2, first and third rows); O2, O4 and O5
are not a defence against a compromised key, and nor is O1, and PS-552 decides every conflicting quorum-signed pair;
the closing-state vote rule is R4 and test 18 (Pending the user's decision on ADR 0023 Q3(c)); the S4 exemption is S4,
last sentences (Pending the user's decision on ADR 0023 Q3(b)).

**Aligned in the spec.** Spec §4.6.18 AR2, CF3 (the conflict cases and the corrected claim) and TS3 (the move test)
state moves (R3). With moves, one compromised key can produce a conflicting quorum
pair for any number of administrators. Example with two administrators: `B` moves from `Q1` to `Q2`; the thief completes
`Q1` with `B`'s earlier approval and its copy of `A`; O2 is 1 to 1, O4 is equal, and O5 is chosen by the thief. The
even-n property holds only without moves (test 19 here says "no move").

#### Requirements on PS-552

ADR 0024 (the design of G1 option B) answers each item in its section 7; where spec §4.6.13 refines an item (item 6:
D2, a witness never votes for two siblings once it knows one is justified), the spec applies.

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
   both arrival orders (spec §4.6.18 CF4).
8. **Seals.** How a witnessed seal narrows S5 (the sealed key's approvals count for nothing in entries that are not
   yet final), and the S4 exemption's caveat (the exemption is pending the user's decision on ADR 0023 Q3(b)): a seal
   witnessed first beats a replacement that is not yet final.
9. **Pruning.** When the height vote records, the kept competitors and the incomplete messages below the last final
   entry may be dropped, what sync ships instead, and from when changes to the height vote record at a height are
   refused before any signature verification (the record's cost bound is 2 approvals per round x 65 536 rounds per
   administrator per height, relayed network-wide).

#### Consequences for ADR 0022 §2.8

Applied in ADR 0022 §2.8; ADR 0022 applies.

1. Item 1: a seal affects governance only through the log, as a side entry (S1), not as a new operation kind.
2. Item 2: the wrapper (`"pigeon.governance-op.v1" || kind || network_id || previous_entry_hash || seal`), the
   appender, the member-node appender and its node-key domain are withdrawn. A seal carries no position.
3. Item 3: withdrawn: append only at the tip, the re-append, the four rules ("never displaces by itself", "the sealed
   administrator cannot outrun it", "sibling seals" with the lower entry hash, "no older position") and the paragraph
   "What these rules do not claim". Replaced by a pointer to this section (S1 to S5, the order, the finality property),
   with Exploits A and B stated together with their refusal.
4. Item 4: the sealed administrator counts as removed from the spine entry whose checkpoint lists its seal (S3); before
   that, its approvals of admissions count for nothing in every epoch whose seal set holds the seal (S2), and its
   approvals of spine entries count only where the checkpoint omits the seal (S5, G1).
5. Items 5 and 6: the zero-administrator state is the one of this section; the exception to "an operation without
   quorum is rejected" and to "more than half to change administrators" is the seal side entry only (a checkpoint is an
   ordinary majority operation).
6. The one-administrator row "seal without handover", R4 and the share analysis: the freeze binds everyone except a seed
   holder of the sole administrator, who keeps the power to sign spine entries and to rewrite history at heights where
   its key alone met the threshold, until the finality witnessed by member nodes of PS-552 (G1 option B, decided) voids
   its approvals in entries that are not yet justified when the seal reaches the witnesses (spec §4.6.14); hand over
   first remains the protection.
7. R13, R16 and the timing note for R13 (S12b): replaced by S2, S3 and S5. The fork `T -> Q1` against `T -> E -> Q2`
   cannot arise as such: `E` takes no height. Two complete siblings at one height need an equivocation, a move (R3) or
   a stolen key; the order decides until PS-552 finality.
8. Section 2.10 (governance cell) and the section 3 row "Member node of a private network": member nodes relay seals
   and never author governance entries.
9. Section 6, cards S6, S6a and S6b, and PS-042 criteria 5 and 6 (planning, by the producer): rewritten on this section;
   PS-528 F12 applies to every governance message (all carry the length byte), F13 is required by this section.
10. PS-550 criterion 2 ("appends the administrator-sealed entry"): there is no appender; the delivery path hands the
    seal to nodes and administrators' clients, which fold it in under S4.

#### Required tests for the governance card

Each scenario runs on several simulated nodes, with the entries delivered in both orders (in every drawn permutation
for the property tests), and asserts the same canonical head, the same provisional state and the same membership-gate
set on every node.

1. **Exploit A** (one administrator): spine `... -> P -> X`, where `X` expels `N`, approved by `A` alone; `A`'s owner
   seals `A`; the seed holder mints 1 000 distinct valid seals of `A`.
   - a. Any of the seals, before or after `X` arrives: `X` stays canonical, `N` is not a member, the provisional
     administrator set is empty, one seal of `A` is held and at most one seal verification succeeds. **This holds as
     written only without witnesses** (no witness information, as tests 14, 16 and 17). With witnesses, a seal that
     reaches the witnesses before `X` is justified kills `X` (`X` needs `A` and omits the seal, spec §4.6.13 H4 c and
     ADR 0024 §2.6) and `N` is back in the gate set; after `X` is justified the seal changes nothing and `X` becomes final (ADR
     0022 §2.8, Exploit A; R19). ADR 0024 test W6 e asserts both; no exemption is added to make this test pass with
     witnesses.
   - b. A seal entry with a previous hash or a wrapper: refused by the decoder (no such kind).
   - c. An admission of a **fresh** PeerId `N2` (not a member after `P`), anchored at `P`, approved by `A` before the
     seal, delivered after `X`: refused because its anchor is not the canonical head (zero signature verifications); at
     a node that received it before `X`, void when `X` arrives (`X` lists nothing). Only the anchor makes it invalid.
   - d. An admission of `N2` anchored at `X` and approved with `A`'s key: void (S2), seal first and admission first.
   - e. Re-signing every approval and re-minting every seal with fresh randomness changes no entry id, no head and no
     state.
   - f. G1 (option B, PS-552): a sibling of `X` signed with `A`'s key and extended by it is refused once `X` is final
     (witnessed final under spec §4.6.12: votes from a quorum of `floor(2n / 3) + 1` of the counted witness set in two
     consecutive epochs); the exact finality test is ADR 0024 test W1.
2. **Exploit B** (`A`, `B`, `C`; `A` and `C` expel `N` at `X`; `A` sealed afterwards):
   - a. `B` hands the seal to every node, before and after `X`: `X` stays canonical, `N` stays expelled, the
     provisional administrator set is `{B, C}`. **This holds as written only without witnesses**, as 1 a. With
     witnesses, a seal that reaches the witnesses before `X` is justified leaves `X` one approval of three, so `X`
     gets no honest vote and dies and `N` stays a member; after `X` is justified, `X` becomes final (ADR 0022 §2.8,
     Exploit B, "Not refused"; R19). ADR 0024 test W6 e asserts both; no exemption is added.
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
18. **Closing state** (spec §4.6.18 CF4 and TS4; pending the user's decision on ADR 0023 Q3(a) and (c)): two administrators, `A`
   (the user in the closing state, and a seed holder) and `B`; the seed holder approves a dummy proposal as `A` at
   every new height: the closing-state device still votes, and the replacement approved by the user's `A` and `B` is
   valid, in both orders of arrival. The same with three administrators and `C` offline.
19. **The other tests of spec §4.6.18 (TS2 to TS4) for this card**: one administrator, two conflicting replacements, both orders:
    without witnesses the seed holder's branch wins once it extends it (with the user's replacement witnessed first it
    stands: a PS-552 test); two administrators with the user's copy of `A` (pending the user's decision on ADR 0023
    Q3(a)): a lone seed-holder operation is ignored, with
    a seal before and after; three administrators, `B` approves `X`, `C` approves `Y`, `A` completes both: one stands, the
    other is proposed again and accepted at the next height, both orders, every node at the same head; a late sibling
    after the first was extended: the extended branch stays; property: with one compromised key, an even number of
    administrators and no move, no conflicting quorum-signed pair exists; an honest administrator that equivocates
    alone has no effect on entries it did not sign twice.

## 3. Consequences

- A signature by the identity key names one purpose: one Pigeon record kind, or one libsignal message kind.
- Records can travel as protobuf (spec §2.1) without weakening the separation, as long as the signed bytes carry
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
  availability only. The price is the loss of deniability of contact (accepted by the user, 2.6.3).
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
  would lose the canonical-bytes check of spec §3.6.4.
- The options weighed for the identity records, the first message and CB1 are in 2.6 (S1 and no id reuse; options A and
  C for the records; one-way sessions, the wire-level binding, a signature by the identity key, a deniable MAC binding,
  a signature over a transcript hash); those of the governance log are in 2.7 ("Alternatives rejected" and finding G1).

## 5. Open points

- The governance card and the MLS binding card define their domains in `pigeon-proto` next to their message builders,
  take each off `DESIGNED_NOT_YET_IN_CODE` and write its real "Defined in" cell in the registry table of ADR 0001 section 2.3.1.
- Membership certificate, join request, node administration actions: registered by their design cards (2.2).
- Finding G1 of 2.7 (HIGH): finality against a stolen administrator key that was decisive at some height needs
  witnesses outside the administrator set. Resolved by design in ADR 0024 (option B, finality witnessed by member
  nodes, producer decision 2026-10-25; Proposed; a spike and an independent review before Accepted).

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
