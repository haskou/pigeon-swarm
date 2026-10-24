<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0011 — Signing domains of the account identity key, and why they cannot collide

- Status: **Accepted** (2026-10-23, card PS-090 approved by the security lead and verified). The domain strings of `IdentityDoc`, `DeviceList`, `Profile` and the
  governance-log operation are decisions of the producer on PS-090 (2026-10-23), taken because neither the spec nor
  any ADR fixed them; `pigeon.mls-binding.v1` comes from ADR 0006 §2.4. The ADR moves to Accepted when
  security-lead approves the card.
- Date: 2026-10-23
- Author: CE-PS090 (crypto-engineer) · Reviewer: security-lead (card PS-090)
- Spec: `docs/architecture/v1-design.md` §3.1 (identity records), §3.6.4 (`HandleEntry`), §4.2 and §4.6
  (membership certificates, governance log, node administration), §9 (custom constructions)
- Inputs: ADR 0001 §2.3 [A4] (the registry of `pigeon.` strings) and [A5] (rules for identity-key domains), ADR 0001
  §2.8 (libsignal pin), ADR 0006 §2.4 (MLS binding certificate) and its blocker B7
- Versions: libsignal **v0.105.4**, commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (crates `libsignal-protocol`
  and `libsignal-core` 0.1.0 at that commit, `Cargo.lock`); `prost` **0.14.4**

## 1. Context

The account identity key (a libsignal `IdentityKeyPair`, ADR 0001 §2.3) signs two families of messages with
XEdDSA (`PrivateKey::calculate_signature`):

1. **libsignal's own messages**: the serialized signed prekey and Kyber prekey of every device (spec §3.2).
2. **Pigeon records**: `HandleEntry` (spec §3.6.4), the identity records `IdentityDoc`, `DeviceList` and `Profile`
   (spec §3.1), the MLS binding certificate of a device (ADR 0006 §2.4), and, signed by administrators' and owners'
   identities, the governance operations of a private network and the node administration actions (spec §4.6).

If a message valid in one context could be read as a message valid in another, a signature made for one purpose
would be accepted for the other. ADR 0001 [A5] already keeps Pigeon domains prefix-free and away from the libsignal
key type bytes `0x05` and `0x08`. This ADR names the domain of every record the identity key signs, and proves the
non-collision against **every** libsignal signing context and against Pigeon's own records, including the protobuf
encoding that Pigeon uses on the wire (ADR 0006, B7: the first byte `p`, `0x70`, is also a valid protobuf key).

## 2. Decision

### 2.1 One domain per record; the registry stays where it is

- Every record the identity key signs has **its own** domain `pigeon.<purpose>.v<N>`, and the signed message is
  `domain || fields` (ASCII domain, no NUL, no length prefix; ADR 0001 [A4], [A5]). All [A4] and [A5] rules apply:
  prefix-free, distinct from every other `pigeon.` string, defined in `pigeon-proto` next to the function that
  builds the message, never `.v10`, a retired domain stays registered.
- **The identity key signs nothing else** for Pigeon: no bare protobuf, no bare hash, no unprefixed bytes. Its only
  other messages are the libsignal ones of 2.3, which libsignal builds itself.
- The single registry of strings stays the ADR 0001 §2.3 [A4] table with `IDENTITY_KEY_SIGNING_DOMAINS` in
  `crates/proto/src/signing_domains.rs`. This ADR maps records to domains (2.2); a test keeps the table below equal
  to that list, so the two cannot drift.
- A record with several kinds (for example entry and withdrawal) keeps **one** domain and carries a kind byte right
  after it, as `HandleEntry` does (spec §3.6.4). A different record format gets a different domain. Verifier rules
  for the kind byte:
  1. it is **exactly one byte**, right after the domain;
  2. each domain has its **own closed list** of kind values (for `HandleEntry`: `0x01` entry, `0x02` withdrawal);
     a value not in that list is rejected before anything after it is decoded;
  3. the kind byte **alone** decides how the following bytes are decoded: the record carries no second type tag,
     or, if its encoding has one, that tag must equal the kind byte and the verifier checks it;
  4. a kind value is **never reused**: a retired kind stays in the list as retired, as a retired domain stays
     registered.
- **Canonical form** (the rule of spec §3.6.4 for `HandleEntry`, applied to every identity-signed record): there is
  one encoding of the signed bytes. The verifier decodes the record, **rebuilds** `domain || fields` from the decoded
  values, and rejects the record if the received signed bytes differ from the rebuilt ones; it never verifies a
  signature over bytes it did not rebuild.
- **The fields bind their context.** The canonical bytes carry the values that fix where and when a signature is
  valid, so a signature cannot be moved to another account, version or log: `account_id` and `version` for the
  identity records (`IdentityDoc`, `DeviceList`, `Profile`), `network_id` and the hash of the previous log entry for
  governance operations. The exact field lists are fixed by the design cards, PS-020 (identity records) and PS-042
  (governance log).

### 2.2 Records and their domains

Registered (in the ADR 0001 [A4] table and in `IDENTITY_KEY_SIGNING_DOMAINS`). `IdentityDoc`, `DeviceList` and
`Profile` are in code since PS-020 (`crates/proto/src/identity_records.rs`); the others are still in
`DESIGNED_NOT_YET_IN_CODE`:

<!-- identity-signing-domains:start -->
| Record | Domain | Signed message | Fixed by |
|---|---|---|---|
| `HandleEntry` | `pigeon.handle-entry.v1` | `domain \|\| u8 kind \|\| u8 len(name) \|\| name \|\| account_id (32) \|\| identity_public_key (33) \|\| u8 len(network_id) \|\| network_id \|\| u64 version (BE) \|\| u64 published_at (BE)` | spec §3.6.4; ADR 0001 [A5] |
| `IdentityDoc` | `pigeon.identity-doc.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| identity_public_key (33) \|\| identity_pq_public_key (1952) \|\| u8 count \|\| count x (u8 len \|\| network_id)`, network ids strictly ascending (2.6) | spec §3.1; producer decision on PS-090; layout PS-020 |
| `DeviceList` | `pigeon.device-list.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| u16 count \|\| count x (auth_public_key (33) \|\| u8 device_id \|\| u8 state)`, state `0x01` listed or `0x02` revoked, keys strictly ascending (2.6) | spec §3.1, §3.2; producer decision on PS-090; layout PS-020 |
| `Profile` | `pigeon.profile.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| u16 len (BE) \|\| display_name \|\| thumbnail(avatar) \|\| thumbnail(banner) \|\| reference(avatar original) \|\| reference(banner original)`; thumbnail `0x00` or `u8 format \|\| u16 width \|\| u16 height \|\| u32 len (BE) \|\| image`; reference `0x00` or `u8 format \|\| sha256 (32) \|\| u32 byte_length (BE) \|\| u16 width \|\| u16 height`; format `0x01` PNG, `0x02` JPEG, `0x03` WebP (2.6) | spec §3.1; producer decision on PS-090; layout PS-020 |
| Governance-log operation | `pigeon.governance-op.v1` | `domain \|\| u8 operation kind \|\| canonical operation bytes` (one domain for every operation: change administrators, admit or expel a node, rotate the key, change the policy; kinds and encoding fixed by PS-042) | spec §4.6; producer decision on PS-090 |
| MLS binding certificate | `pigeon.mls-binding.v1` | `domain \|\| 0x00 \|\| the 88 certificate bytes before the signature` | ADR 0006 §2.4 |
<!-- identity-signing-domains:end -->

`DeviceList` is signed by any device of the account (all share the identity key, spec §3.1); governance operations
are signed by the identity keys of the network's administrators (spec §4.6).

**To be registered by their design card** (also signed by identities, but their format is not designed yet; each
design card adds its domain here and in the ADR 0001 [A4] table under the rules of 2.4):

- the membership certificate (spec §4.2, "signed according to the governance policy");
- the join request (spec §4.6, joining step 1, if it is signed);
- the node administration actions (spec §4.6, "signed by the owner's identity").

### 2.3 Why no domain collides

Two signing contexts under the same key collide exactly when their fixed prefixes are **prefix-related** (one starts
with the other, or they are equal): then some message is valid in both. Prefixes that differ at a byte before either
one ends can never produce the same message, whatever follows.

**(a) Pigeon against Pigeon.** The registered domains are prefix-free (ADR 0001 [A4], [A5]; tests
`no_two_identity_key_domains_are_prefix_related` and
`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain`). So for two different domains `A` and `B`,
`A || x` never equals `B || y`. This holds for any framing that follows the domain, including the `0x00` separator
of the MLS binding (ADR 0006 §2.4).

**(b) Pigeon against libsignal.** Scope of "every libsignal signing context": the libsignal crates in
`Cargo.lock`, all at `b2a5c30`: `libsignal-protocol`, `libsignal-core`, `signal-crypto` and `libsignal-debug`.
Only the first two sign anything (`signal-crypto` and `libsignal-debug` have no signing code, read in source). Every
`calculate_signature` call in `rust/core` and `rust/protocol` (read in source, cargo volume `pigeon-cargo-git`), by
the fixed prefix of the message it signs:

| libsignal message | Key | Fixed prefix |
|---|---|---|
| Signed prekey: serialized public key | identity | `0x05` (`KeyType::Djb`, `rust/core/src/curve.rs`) |
| Kyber prekey: serialized KEM public key | identity | `0x08` (`KeyType::Kyber1024`, `rust/protocol/src/kem.rs`) |
| Kyber prekey with cargo feature `kyber768` / `mlkem1024` (both off) | identity | `0x07` / `0x0A` |
| Alternate identity signature (`IdentityKeyPair::sign_alternate_identity`, `identity_key.rs`) | identity | `0xFF` × 32 `\|\| "Signal_PNI_Signature"` |
| `SenderKeyMessage` (`protocol.rs`) | sender key, not identity | version byte `0x33` |
| Sealed sender server and sender certificates (`sealed_sender.rs`) | server keys, not identity | protobuf bytes (covered by (c)) |

For the two prekeys, libsignal defines the message (the serialized key) but Pigeon makes the call: the real signer is
`generate_prekeys_with_registration_id` in `crates/crypto/src/prekeys.rs`, which signs `signed_pair.public_key.serialize()` and
`kyber_pair.public_key.serialize()` with the identity key. The libsignal calls in `session_management.rs` are
`cfg(test)`; `KyberPreKeyRecord::generate` (`state/kyber_prekey.rs`) signs the same message and Pigeon does not call
it. Every Pigeon domain starts with `p` (`0x70`), none of these prefixes. The test checks all of them, not only the
first byte: `no_signing_domain_is_prefix_related_to_a_libsignal_signing_context`
(`crates/proto/src/signing_domains/cross_protocol.rs`), over both registered lists. The messages signed by other
keys are in the list too, so the claim covers every libsignal signing context and stays true if a key is ever
shared.

**(c) Pigeon against protobuf (B7).** `0x70` is a valid protobuf key (field 14, wire type 0), so the first byte
alone does not separate a Pigeon record from a protobuf message. The third byte does: `pi` is field 14 with the
varint `0x69`, and the next key byte `g` (`0x67`) has wire type 7, which protobuf does not define and every decoder
rejects (`prost` 0.14.4: `WireType::try_from`, `InvalidWireType`). So **no byte string that starts with `pig` is a
protobuf encoding of any message type**, whatever follows; every `pigeon.` domain starts with `pig`. In the other
direction, a protobuf message is never a Pigeon signed message, because the identity key signs only
`domain || fields` (2.1). Tests: `no_signed_record_decodes_as_protobuf_whatever_its_fields`,
`no_signed_record_decodes_as_a_generated_pigeon_message`, with the control
`the_first_byte_p_alone_is_a_valid_protobuf_tag` (`pi` decodes, `pig` does not). Consequence for the cards that
encode records in protobuf (PS-020): the signed bytes are `domain || canonical bytes`, never the bare protobuf
message, and the canonical form is fixed by that card (handbook rule on canonical encodings). Protobuf has several
encodings of one value (field order, default fields, varint padding), so the canonical-form rule of 2.1 applies in
full: the verifier rebuilds the signed bytes from the decoded record and rejects any record whose received bytes
differ (spec §3.6.4).

### 2.4 Rules for later changes

- A new record signed by the identity key: a new domain, by addendum here (2.2) and a row in the ADR 0001 [A4]
  table, one line in `IDENTITY_KEY_SIGNING_DOMAINS`.
- **A new protocol that the identity key signs** (an MLS credential scheme, libsignal's alternate identity, a
  libsignal feature such as `kyber768` or `mlkem1024`, any new `calculate_signature` caller after a libsignal bump):
  add its fixed prefix to `LIBSIGNAL_SIGNING_CONTEXTS` (or a new list for a non-libsignal protocol) and to the table
  of 2.3 (b) before the code ships. A libsignal bump re-reads every `calculate_signature` caller in the libsignal
  crates of `Cargo.lock` (checklist of ADR 0001 §2.8, [A6]).

### 2.5 Tests

All in `crates/proto/src/signing_domains.rs` and its submodules (compiled for tests only, each with planted-bug
controls):

- [A4], [A5]: prefix-freeness within and across the two key lists, the label form, the first-byte rule, the
  registry scan and the ADR 0001 table check.
- 2.3 (b): `no_signing_domain_is_prefix_related_to_a_libsignal_signing_context`; controls
  `a_domain_that_starts_with_a_libsignal_prefix_is_reported`,
  `a_domain_that_is_a_prefix_of_the_alternate_identity_context_is_reported`,
  `a_domain_that_shares_only_later_bytes_is_not_reported`, `the_alternate_identity_prefix_is_the_libsignal_one`.
- 2.3 (c): the protobuf tests above.
- 2.2: `the_adr_0011_table_lists_exactly_the_identity_key_domains` (`signing_domains/adr_0011.rs`), with parser
  controls for malformed tables.

### 2.6 The identity records (PS-020)

Fixed by card PS-020 (spec §3.1; dual signatures from ADR 0012 §2.8). Code: `crates/proto/src/identity_records/`
(wire form, structure, signed bytes) and `crates/crypto/src/identity_records/` (keys, account, version, signatures,
merge).

**Signed bytes.** The layouts of 2.2: the domain, then `account_id` and `version` (the context binding of 2.1), then
the record's fields. Integers are big-endian; every variable part has a length prefix and every list a count, so the
message parses without its total length. Lists are strictly ascending (sorted, no duplicates), so a list has one
order. Both signatures cover the same bytes: `XEdDSA` by the identity key over `domain || layout`, and ML-DSA-65 by the
PQ identity key over the same bytes with the domain as FIPS 204 context. The device state byte and the avatar format
byte are closed lists in the sense of the kind-byte rules of 2.1 (an unknown value is refused before anything after it
is read; a retired value is never reused); they are per-entry fields, not record kinds, so no record carries a kind
byte.

**Wire form and canonical rebuild.** The records travel as protobuf (`crates/proto/proto/identity.proto`); the
signatures never cover the protobuf bytes. A receiver: (1) refuses more than 64 KiB before decoding; (2) decodes and
refuses unless the values re-encode to exactly the received bytes (no unknown field, no field out of order, no
explicit default, no padded varint, no repeated singular field): one value, one encoding; (3) checks every exact
length and cap; (4) validates every key in canonical form (ADR 0001 §2.9) before hashing or verifying anything; (5)
checks the account; (6) applies the version rule; (7) rebuilds `domain || layout` from the decoded values and verifies
both signatures over the rebuilt bytes, never over received bytes. **One encoding of the classical signature**
(security-lead finding on PS-020): at libsignal `b2a5c30`, `verify_signature` (`rust/core/src/curve/curve25519.rs`)
refuses only `s >= 2^253` and then reduces `s` modulo `L`, so `R || s` and `R || s + L` both verify. Every Pigeon
`XEdDSA` verifier (identity records and device authentication proofs) refuses `s >= L` first
(`crates/crypto/src/curve_key.rs`, `signature_scalar_is_canonical`; tests with the `s + L` variant of the frozen
`IdentityDoc` vector).

**Which keys verify.** An `IdentityDoc` is verified with its own two keys: its identity key must hash to the account
being checked (`AccountId`, ADR 0001 §2.9) and to the record's `account_id`, and the PQ key is inside the bytes the
classical signature covers. A `DeviceList` or `Profile` is verified with the keys of a verified `IdentityDoc` or of the
account's own seed (type `AccountKeys`, which only those two make), never with a key from an unsigned field. A PQ key
other than the one the verifier pinned for the account is refused (ADR 0012 §2.8).

**Version rule** (spec §3.1). A record whose version is equal to or lower than the one the verifier knows for that
account and record kind is refused, whatever its signatures; `u64::MAX` has no successor. One exception, for
`DeviceList` only: a list refused for its version still teaches its revocations (point 6 below for contacts, ADR 0014
§2.4 for nodes). It stays refused as a record: the held version, ids and additions do not change.

**Fields.**

- `IdentityDoc`: `account_id`, `version`, `identity_public_key`, `identity_pq_public_key`, `network_ids` (each 1 to 255
  bytes, the length rule of spec §3.6.4). No pointer field (user decision 2026-10-23 on PS-020, Q2): the `DeviceList`
  and the per-device bundles are found from the `AccountId` (and the device id) under the keys the swarm card defines.
  The matching spec §3.1 text is amended by card PS-226.
- `DeviceList`: `account_id`, `version`, one entry per device authentication key ever listed (spec §3.2): the key, the
  device id (`1..=127`, libsignal) it was added under, and listed or revoked (decision Q3 below).
- `Profile` (user decision 2026-10-23 on PS-020, Q1; layout PS-299): `account_id`, `version`, `display_name` (UTF-8,
  untrusted), an inline **thumbnail** of the avatar and of the banner, and a **descriptor** of each original stored
  elsewhere. Every image is optional and independent. A thumbnail is WebP (the simple lossy form, RIFF with one `VP8`
  chunk) and declares its size, which must be exactly the slot's (avatar 192x192, banner 768x256). A descriptor holds the
  SHA-256 of the stored bytes, their exact length, the format (PNG, JPEG or WebP) and the declared size; no image byte
  is inline. `pigeon-proto` checks only the declared fields (format, sizes, lengths, caps); decoding the images and
  checking that they match what they declare is the client's (PS-300). A reader shows an original only if its bytes
  have that length and that SHA-256 (`pigeon_crypto::identity_records::profile::original_matches`); the publisher builds
  the descriptor with `image_reference`. The hash is plain SHA-256 of the bytes, as the decision says (a content
  address, not a signed message, so no domain).

**Caps.** Decided: a record at most 65 536 encoded bytes (the §4.3 cap), at most 64 networks per `IdentityDoc`, display
name at most 128 bytes (producer decision on PS-020, Q1, "your recommendation is fine"), at most 1 024 `DeviceList`
entries over the account's lifetime (producer decision on PS-020, Q3). **Image values** (PS-299, user approval 2026-10-23; named
constants in `crates/proto/src/identity_records/limits.rs`; the spec record of them is card PS-226):

| Constant | Value |
|---|---|
| `AVATAR_THUMBNAIL_WIDTH`, `AVATAR_THUMBNAIL_HEIGHT` | 192, 192 (exact) |
| `BANNER_THUMBNAIL_WIDTH`, `BANNER_THUMBNAIL_HEIGHT` | 768, 256 (exact) |
| `MAX_AVATAR_THUMBNAIL_BYTES` | 12 KiB |
| `MAX_BANNER_THUMBNAIL_BYTES` | 24 KiB |
| `MAX_AVATAR_ORIGINAL_BYTES` | 1 MiB |
| `MAX_BANNER_ORIGINAL_BYTES` | 2 MiB |
| `MAX_AVATAR_ORIGINAL_WIDTH`, `MAX_AVATAR_ORIGINAL_HEIGHT` | 1024, 1024 |
| `MAX_BANNER_ORIGINAL_WIDTH`, `MAX_BANNER_ORIGINAL_HEIGHT` | 1800, 600 |

A compile-time check proves that a record with every field at its cap fits in 64 KiB (a `DeviceList` entry is exactly
bounded at 41 encoded bytes), so a final value that breaks the cap fails the build.

**Devices keyed by key, ids reused (decision Q3, user: "find more margin").** The first design (a tombstone per device
id) limited an account to 127 device ids for its whole life. Now:

1. The tombstone is on the **device authentication key**. A revoked key is never valid again, under any id: `add`
   refuses a key that is already listed (active, standby or revoked), and verification refuses a list with the same
   key twice.
2. A device id is **reused** once its holder is revoked: `add` refuses only an id that an active key holds.
3. The merge is a join **per key**: the entries of one key in two lists join to (the smaller device id, revoked in
   either). Minimum and logical or are semilattices, so their product is one: the merge is commutative, associative and
   idempotent, and a revoked key stays revoked in every merge.
4. **Which key holds an id** is computed when the set is read, never stored: among the keys that carry the id and are
   not revoked, the largest (byte order) is **active**; the others are **standby** (two devices linked concurrently
   under one id). A standby key is valid for nothing; the device sees it, revokes its own key and links again. Because
   the view is a function of the merged set, it does not depend on the order of merges, and a revoked key is never
   active. **Contacts join and never replace** (security-lead finding on PS-020): a verifier that holds a list for the
   account passes it to `VerifiedDeviceList::verify(bytes, keys, Some(&known))`; the received version must be higher,
   and the result is `known ⊔ received` with the received version. An owner device may publish a higher version that
   did not see a revocation yet (a list that was never merged); replacing the held list with it would bring the revoked
   key back. Test `a_contact_joins_a_newer_unmerged_list_and_never_gets_a_revoked_key_back` (v4 with V3 revoked, then
   an unmerged v6 that lists V3), with the replacing result as its control.
5. Lifetime margin: the entry cap (1 024 entries, producer decision; each 35 bytes in the signed layout) instead of 127 ids;
   at most 127 devices are active at once. **At the cap** (enforced: `DeviceSet::add` and `DeviceSet::merge` return
   `RecordError::DeviceListFull`): no key can be added and an owner merge whose union passes the cap is refused, but a
   **revocation still works and can be published**: it sets the flag of an existing entry and adds none, so the list
   stays at the cap and is signed as v+1 as usual. A contact whose join would pass the cap keeps its list, applies
   every revocation of the received one and adds nothing (an addition it cannot hold is not trusted; a revocation is
   never lost). Tests `at_the_cap_adding_and_an_oversized_merge_are_refused_and_revoking_still_works`,
   `a_contact_at_the_cap_still_applies_every_revocation`.
6. **Contacts learn the tombstones of a list below the one they hold** (amendment PS-323; the client side of ADR 0014
   §2.4, amendments PS-318 and PS-343). Point 4 joins only a **newer** list, and the version rule refuses the others
   before any signature. So a verifier loses a revocation that reaches it late: it holds v6 from an owner device that
   never saw v4, then v4, which revokes key K, arrives; `verify` answers `NotNewer`, and K stays the active holder of
   its id for that verifier (it keeps encrypting to K and accepting K's messages) until a merged v7 reaches it, which
   may be never. The rule applies to every verifier that holds a list: a contact, and an owner device for its own
   account.
   1. **Which lists.** Every `DeviceList` the verifier receives, on any path: a fetch from any node, each answer of a
      fetch that asks several nodes, a relay, a bridge. A version above the held one goes to `verify` (point 4); a
      version equal to or below it (lower, equal and identical, or an equal-version fork) goes to the stale step. A
      fetch that asks several nodes passes **every** answer on, the lower ones included; keeping only the highest
      answer would drop the revocation (the client form of ADR 0014 O7).
   2. **The stale step** is the node's rule of ADR 0014 §2.4 and the same code (`new_tombstones`, `with_tombstones`):
      canonical decode, key forms and the account, with no signature; the format ratchet of ADR 0014 §2.9 (AG6,
      PS-261), applied by the client to the signing-domain version it holds for the account (the client floor is the one
      that counts for a reader): a list in a refused format teaches nothing; then the **new tombstones**: keys the list
      revokes that the held list has as not revoked, and keys it revokes that the held list lacks, while the held list
      has room under the 1 024-entry cap, in ascending key order. If there is none, nothing is learned and **no
      signature is verified**: a replay, an identical copy of the held version or an already learned list costs a
      decode and map lookups. Otherwise both signatures under the keys of "Which keys verify" above (`XEdDSA` first,
      ML-DSA-65 only if it passed); a failure teaches nothing. The result is the held list with only those tombstones
      applied: a held key is marked revoked and keeps its id, an unknown key is added as revoked under the list's id.
      No listed key, no addition, no id and no version of the stale list is taken.
   3. **A list that revives a key** (the `CONFLICT` list of ADR 0014 §2.4, amendment PS-343). A contact does not
      refuse it: point 4 joins, so a newer v6 that lists K (revoked in the held v4) and revokes J leaves K and J
      revoked, with v6's additions and version. The client keeps a `VerifiedDeviceList`, not the node's
      `DeviceListJoin`: `DeviceListJoin::accept` refuses such a list and keeps its floor, which a node needs (it
      serves the stored bytes, and its answer makes the publisher merge) and a contact does not (joining also gives it
      v6's new devices). **Exception, finding LOW:** the cap fallback of point 5 (`DeviceSet::with_revocations_of`)
      marks revoked only the keys the held list has, and drops a tombstone for a key it lacks even when it has room for
      it. A later newer list that lists that key, with a union under the cap, would then make it active for the
      contact although a verified list revoked it (reachable only near the 1 024 lifetime entries, with a fork). The
      fallback applies the received list's tombstones by the rule of the stale step (2), so a revocation the contact
      has room for is never dropped.
   4. **Both orders** (v4 revokes K and lists J; v6 lists K, revokes J and never saw v4). v4 then v6: the join is v6
      with K and J revoked. v6 then v4: the held list stays v6, K is learned from v4, K and J are revoked. The revoked
      set is the same in both orders. The active set can differ only by the additions of the lower list, which the
      stale step does not take (a delay for a new device, never a revival); the merged v7 (ADR 0014 F6) closes it.
   5. **Sessions and messages of a key that becomes revoked.** In the same SQLCipher transaction that stores the
      updated list, the client deletes every libsignal session record under that key's address
      (`device_address(account, key)`, decision S2 below) and drops the outgoing copies queued for that device (they are
      not sent to another device). From that commit nothing is encrypted to the key (a send goes only to the
      `active_device` holders, and S2 makes a new holder of the id a new address), and a message from it is refused: a
      message is accepted only from a device whose key is the active holder of its id in the held list (an unknown
      address makes the client fetch the account's `DeviceList` first). The check uses the sender's address before
      decryption when the address is known, otherwise right after, and a session that the message created is deleted
      with it. So a `PreKeySignalMessage` that names the revoked address is refused too, although libsignal would
      accept it (it checks only the identity key, which every device shares). This refusal binds an honest or locked
      revoked device only: messages are not signed by the device key and every device shares the identity key, so a
      revoked device whose identity key is in an attacker's hands can name another device's address; that limit is ADR
      0014 §2.4 "What authorization does not give". A refused message is not shown or acknowledged. Messages accepted before the commit stay as they are: a `DeviceList` carries no revocation time, so
      they cannot be judged after the fact. At start-up the client deletes the sessions of every key its stored lists
      hold revoked, so a crash between learning and deleting leaves no usable session.
   6. **What the user sees.** The safety number does not change (the identity key is the same), so sending is not
      blocked and no verification warning appears. In the conversations with that contact, one system notice says that
      one of their devices was removed and that its messages are no longer accepted. The notice is the same whether
      the revocation came in a newer list or was learned from a stale one. The wording belongs to the UX card. The
      refusal of a revoked key (points 5 and 8) applies to sessions and messages **labelled with that key**; it does not
      apply to a stale first message under an id that a new device now holds, which is labelled with the new holder's key
      (decision PS-441 below).
   7. **Cost.** No signature work when nothing is new. A list with a new tombstone costs at most one dual
      verification, once; after it is learned, every replay is nothing new. A forged tombstone costs one `XEdDSA`
      verification, as a forged newer list does. Residual (LOW, as on the node): a node or relay that holds a genuine
      stale list whose tombstone the client has not learned can corrupt its ML-DSA signature and make the client spend
      one ML-DSA-65 verification per answer, bounded by the fetches the client itself makes.
   8. **Timing.** A client refuses a key from the commit of the **first verified list that revokes it to reach that
      client, whatever its version** (the client form of "refused throughout", ADR 0014 §2.4). No client can refuse a
      key for a revocation it was never given; the merged list (ADR 0014 F6) and the reconciliation of ADR 0014 O7
      bound how long that lasts.

   **Code.** A stale step on `VerifiedDeviceList` next to `verify` (outcomes: nothing new, learned with the held list
   at its version, not stale), sharing `new_tombstones` and `with_tombstones` with `DeviceListJoin::learn_from_stale`
   so nodes and clients run one code; and the cap fallback of `verify` through the same rule (3). Follow-up card for
   crypto-engineer. Tests (crypto, `crates/crypto/tests/contact_stale_lists.rs` through the public API, and the
   proptest in `crates/crypto/tests/identity_records_merge.rs`):
   `a_contact_that_holds_v6_learns_the_revocation_of_a_verified_v4`,
   `a_contact_that_holds_v4_joins_v6_with_both_revocations`,
   `both_arrival_orders_give_a_contact_the_same_revoked_keys`,
   `a_stale_list_with_no_new_tombstone_teaches_a_contact_nothing_and_verifies_no_signature` (both signatures
   corrupted; an identical copy of the held version),
   `a_stale_list_with_a_new_tombstone_and_a_bad_signature_teaches_a_contact_nothing` (`XEdDSA` corrupted, ML-DSA
   corrupted, another account's keys), `a_stale_list_gives_a_contact_no_addition_no_id_and_no_version`,
   `an_equal_version_fork_that_revokes_a_key_is_learned_by_a_contact`,
   `an_unknown_key_a_stale_list_revokes_never_becomes_active_for_a_contact`,
   `a_contact_whose_join_would_pass_the_cap_keeps_an_unknown_key_tombstone_it_has_room_for`, the proptest
   `no_key_a_received_list_revokes_is_active_for_a_contact_in_any_arrival_order` (with the node's `DeviceListJoin`
   over the same lists as a differential: the same revoked set below the cap), and the planted-bug control
   `planted_bug_a_contact_that_drops_lists_below_its_version_keeps_the_revoked_key_active` (`verify` alone, the
   behaviour before this amendment, fails the first test). Tests (core, the card that holds contacts' lists and
   sessions, F07): `learning_a_revocation_deletes_the_sessions_of_the_revoked_device`,
   `a_message_from_a_revoked_device_is_refused_and_not_shown`,
   `a_prekey_message_that_names_a_revoked_device_opens_no_session`,
   `a_device_list_below_the_held_version_from_another_node_revokes_the_device`,
   `every_answer_of_a_fetch_from_several_nodes_reaches_the_stale_step`,
   `sessions_of_revoked_keys_are_deleted_at_start_up`,
   `a_learned_revocation_shows_one_notice_and_keeps_the_safety_number`.

Proptests (`crates/crypto/tests/identity_records_merge.rs`): `no_merge_revives_a_revoked_device`,
`every_addition_that_no_input_revoked_survives`, `the_merge_is_commutative_associative_and_idempotent`,
`a_device_id_is_reused_after_its_holder_is_revoked`, `a_revoked_key_cannot_come_back_under_a_new_id`, with the
planted-bug control `a_last_writer_wins_merge_would_revive_a_device_and_this_merge_does_not`.

**Reusing an id is made safe by the address (decision S2, producer 2026-10-23, confirmed by security-lead).**
Why it is needed: at the pinned libsignal (`b2a5c30`), `message_encrypt` (`rust/protocol/src/session_management.rs`,
lines 43 to 150) finds the session by `ProtocolAddress`, which is only (name, device id) (`rust/core/src/address.rs`,
`struct ProtocolAddress`), and the only check before it encrypts is `is_trusted_identity` on the remote **identity**
key; the remote registration id is not checked on send. Every device of an account shares the identity key (spec
§3.1), so with an address that names only the account and the id, a contact that still holds a session with the
revoked holder of an id would keep encrypting to it, with no error. `process_prekey_bundle`
(`rust/protocol/src/session.rs`) replaces a session only when the caller fetches a bundle, and
`SessionRecord::archive_current_state` (`rust/protocol/src/state/session.rs`) only when asked.

The decision: the libsignal address name of a device is

```text
hex(AccountId) "." hex(SHA-256("pigeon.device-address.v1" || device_auth_public_key (33)))
```

(`crates/crypto/src/address.rs`, `device_address`; the hash prefix is registered in ADR 0001 [A4], A13). A new device
under a reused id is a different address, so no session opened with the revoked holder can be found for it: the sender
finds no session, libsignal refuses to encrypt (`SessionNotFound`), and a new session is started from the new device's
bundle. This needs no state that a client could forget to update. The names are not libsignal service ids, so libsignal
leaves addresses out of the message MAC (`SignalMessage::serialize_addresses`, `rust/protocol/src/protocol.rs`); the
address only selects the session, and nothing on the wire changes.

The peer of a device-bound session is a `RemoteDevice`, which only `VerifiedDeviceList::active_device` makes (the
active holder of an id in a verified list): `Session::initiate_to_device_with_registration_id` and `Session::accept_from_device`. The
earlier constructors `Session::initiate_with_registration_id` and `Session::accept` keep the account-only name for callers without a device
list (`pigeon-core`'s skeleton flow); they must not be used where ids are reused, and moving `pigeon-core` over is a
follow-up card outside PS-020's paths. Tests (`crates/crypto/src/session/tests.rs`):
`a_session_with_the_revoked_holder_of_an_id_is_never_used_for_the_new_holder`, with the negative control
`with_account_only_addresses_the_new_holder_would_get_the_old_session`; address KAT and malformed-name tests in
`crates/crypto/src/address.rs`.

Rejected: S1 (bind each session to the device key and archive it when the list changes), which works only if every
client remembers to check before every send; and no reuse, which brings back the 127-id lifetime limit.

**A first message is attributed to the current holder of its device id (decision, PS-441, technical director; for review by
security-lead).** The question: after a revocation, a first message that the account identity key authenticates and that
names a device id (the `Envelope` carries the sender identity and the device id, never the device key) may come from the
revoked holder of an id that a new device now holds. What the code does (`Inbox::open_from_device` in
`crates/core/src/inbox.rs`, `Session::accept_from_device` in `crates/crypto/src/session/`): the receiver is given the
`RemoteDevice` of the **current** holder of the claimed id; the device key only labels the receiver's session slot and is
not on the wire, so a first blob sealed by the old holder opens, returns `Ok` (not `SenderMismatch`) and is attributed to
the new holder. Test `a_first_blob_under_the_old_device_key_is_attributed_to_the_current_holder_of_the_device_id`
(`crates/core/tests/device_bound.rs`, PS-440) pins it.

**Decision: acceptable in v1; no envelope change, no fix card.** Reasons:

1. **The authentication is by account, and it is the same in both cases.** Every device of an account shares the identity
   key (spec section 3.1), and no message is signed by a device key (point 5 of the device-list rules above). The blob is
   cryptographically from the account whichever device sent it; the device id in the envelope is a claim that selects a
   session slot, never proof of which device wrote.
2. **Binding the device key would stop only the case that is already out of scope.** A device that holds the identity key
   can write any device key into an envelope, so the binding stops no attacker. A revoked device that holds the seed can
   also re-authorize itself (ADR 0014 section 2.4, "What authorization does not give": revocation protects against
   lost devices that stay locked, not against a thief who has the seed). A locked device sends nothing. What remains is the honest revoked
   device that has not yet learned its revocation (for example, revoked from another device while it was offline): its
   message is the account's own and is shown as the contact's.
3. **The id was reused, so the old holder is not refused by the rule of point 5.** With an id that nobody holds,
   `accept_from_device` has no `RemoteDevice` to be given and the first message is refused. Only after the id is reused
   does a stale device pass, and then it is indistinguishable from the new holder by design (that is what S2 trades for
   reusable ids: the address, not the id, names the holder). A modified revoked device that holds the identity key can
   claim **any** active id of the account, not only a reused one; this widens the exposure of the reply path below (so
   the provenance rule matters for every id), but it is not a new attacker: it is the seed holder of reason 2.
4. **What a client attributes.** The safety number, the conversation, the author line and read state are per account
   (point 6, spec section 3.6); no screen of v1 shows the sending device of a message. The sending device id is used
   only for the session slot and the refusal of point 5. Delivery receipts and read state are per account and are not
   proof of which device sent them: the device id on a receipt is the same unauthenticated claim. A client must therefore
   never use the device id of a received message as an authorization (a permission, a membership, a handle claim): those
   rest on the account or on signed records.

**Consequence the later cards must keep (the reply path; provenance rule, security-lead finding on PS-441).** The session
that a stale first message creates sits in the slot of the new holder, but it was started by the stale device. A client
that sent on it would reach the stale device, not the new holder. A check of the session's key label cannot tell the two
apart: the label is supplied by the caller and always equals the active holder. So the rule is about where the session
came from, not what it is labelled:

- A session is used to **send** to a device only if this client started it, from that device's verified `RemoteDevice`
  bundle (`Session::initiate_to_device_with_registration_id`).
- A session created by an inbound first message (`Session::accept_from_device`) may decrypt and never sends. The first
  send to that device after an inbound first message starts a new session from the bundle.
- The provenance (started here from a verified bundle, or created by an inbound message) is stored with the session,
  in the same SQLCipher record, so it survives a restart; a session without the flag counts as inbound-created.

The rule is a requirement on the sending and fan-out cards (F07; PS-438 carries it in its criteria), not on the envelope.
If the review prefers a wire-level binding instead, the fix is: the sender puts its 33-byte device key in the envelope and
the receiver refuses a mismatch with the active holder (the test above then flips to `SenderMismatch`); it would stop
only the honest stale device of reason 2, and a device that holds the identity key could still write any key, so it is
not taken now.

**The device bundle record is not signed by the identity key** (PS-020 criterion 5). The bundle a device publishes in
the swarms (spec §3.2: `device_id`, `registration_id`, signed prekey, Kyber prekey, one-time prekeys) gets no Pigeon
identity signature and no domain:

1. the two keys that matter for PQXDH are already signed by the identity key, by libsignal's own messages (2.3 b: the
   serialized signed prekey and Kyber prekey), and libsignal checks them when it starts a session. Those are
   classical signatures only, as ADR 0012 §2.8 ("What it does not give") already accepts for libsignal sessions;
2. the device itself is authenticated by the dual-signed `DeviceList`: a client uses a bundle only for a device id
   that is active in a verified `DeviceList`, and only if the bundle's identity key equals the verified `IdentityDoc`'s
   (both checks belong to the card that fetches bundles); the session is opened with that `RemoteDevice`, so a
   reused id gets a new session (S2 above);
3. what stays unsigned is what Signal's server also serves unsigned: the one-time prekeys and the registration id. A
   swarm node that swaps a one-time prekey or withholds it lowers the initial message to the no-one-time-prekey case
   of PQXDH; it learns no key. Signing every bundle publication with the identity would put a 3.3 KB dual signature on
   every one-time-prekey refill and bring the identity key into a hot path for this.

So no domain is registered for it, and the identity key keeps signing only the messages of 2.2 and 2.3 (b).

## 3. Consequences

- A signature by the identity key names one purpose: one Pigeon record kind, or one libsignal message kind.
- Records can travel as protobuf (spec §2.1) without weakening the separation, as long as the signed bytes carry
  the domain first.
- PS-020 (identity records) and PS-042 (governance log) build their signed messages on these domains; PS-160 and
  the implementing cards define the domains in `pigeon-proto` and take them off `DESIGNED_NOT_YET_IN_CODE`.

## 4. Alternatives rejected

- **One domain for every identity record, with a type byte.** It would work (the type byte is then part of the
  separation), but it puts the separation in a field that every record format must place identically forever. One
  domain per record format keeps each format free and is what [A4] and [A5] already do. A kind byte stays the tool
  for the variants of **one** format (2.1).
- **Separation only by the first byte.** The first-byte rule of [A5] is necessary, not sufficient: it says nothing
  about libsignal's alternate identity prefix in full or about protobuf, where `p` is a valid key (B7).
- **Signing a hash of the record instead of its bytes.** The hash would still need a domain, and the verifier
  would lose the canonical-bytes check of spec §3.6.4.

## 5. Open points

- PS-042 and the MLS binding card: define their domains in `pigeon-proto` next to their message builders, take each
  off `DESIGNED_NOT_YET_IN_CODE` and write its real "Defined in" cell in the ADR 0001 [A4] table (PS-020 did it for
  `IdentityDoc`, `DeviceList` and `Profile`).
- Membership certificate, join request, node administration actions: registered by their design cards (2.2).

## 6. References

- libsignal at the pinned commit: https://github.com/signalapp/libsignal/tree/b2a5c30f3245c1bcad04b27b1e752a38321c793d
  (`rust/core/src/curve.rs`, `rust/protocol/src/kem.rs`, `rust/protocol/src/identity_key.rs`,
  `rust/protocol/src/protocol.rs`, `rust/protocol/src/sealed_sender.rs`,
  `rust/protocol/src/state/kyber_prekey.rs`, `rust/protocol/src/session_management.rs`)
- Protobuf encoding, wire types: https://protobuf.dev/programming-guides/encoding/#structure
- `prost` 0.14.4, `src/encoding/wire_type.rs`: https://docs.rs/crate/prost/0.14.4/source/src/encoding/wire_type.rs
- XEdDSA: https://signal.org/docs/specifications/xeddsa/

## 7. Compliance with the card

- PS-090 criterion 1: one domain per record (`IdentityDoc`, `DeviceList`, `Profile`, governance, MLS binding, and
  `HandleEntry`) in 2.2 and in the ADR 0001 [A4] table ([A6]); the non-collision proof in 2.3 with the tests of 2.5.

## 8. Reproduce

`./dev cargo nextest run -p pigeon-proto --locked -E 'test(/signing_domains/)'` from the repository root (warm
target: about 1 minute; cold build of `pigeon-proto` and `prost`: about 2 minutes). Expected: every test passes.

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-090 | ADR written; status Proposed, blocked on the open domain strings |
| 2026-10-23 | PS-090 | Producer decisions: domains of `IdentityDoc`, `DeviceList`, `Profile`, governance-log operation; membership certificate, join request and node administration wait for their design cards; `pigeon.mls-binding.v1` registered (2.2, ADR 0001 [A6]) |
| 2026-10-23 | PS-090 (rework, SL-PS090) | Kind-byte verifier rules, canonical-form rule and context binding (2.1, 2.3 c); scope of the libsignal contexts and the real prekey signer (2.3 b) |
| 2026-10-23 | PS-020 | The three identity records in code: layouts in 2.2, wire form, verifier order, version rule, fields, caps, `DeviceList` merge and the device bundle decision in 2.6 (caps, pointers and the device-id lifetime pending producer decisions Q1 to Q3) |
| 2026-10-23 | PS-020 (decisions Q1 to Q4) | No pointer in `IdentityDoc` (Q2); `Profile` with thumbnails and references to the originals (Q1, layout of PS-299: WebP thumbnails of exact declared size, original descriptors with hash, length, format and size), caps decided or provisional (pending PS-299 / user / spec); `DeviceList` keyed by device key with id reuse (Q3) and the libsignal finding that blocks reuse until the session rule S1 or S2 is decided |
| 2026-10-23 | PS-020 (decision A, producer) | S2: a device's libsignal address name includes a hash of its device key (`pigeon.device-address.v1`), so device-id reuse is safe by construction; `RemoteDevice` and the device-bound session constructors; the open block is closed |
| 2026-10-23 | PS-020 (decision B, user) | Final image values: banner thumbnail 768x256 and 24 KiB (changed from 600x200 and 20 KiB), the others as proposed; no value pending |
| 2026-10-23 | PS-020 (rework SL-R-PS020) | Contacts join device lists and never replace them (2.6 point 4); `MAX_DEVICE_ENTRIES` enforced, with revocations still publishable at the cap (point 5); non-canonical `XEdDSA` scalars `s >= L` refused; S2 confirmed by security-lead |
| 2026-10-24 | PS-323 (decision, security-lead) | **Contacts learn the tombstones of a stale `DeviceList`** (2.6 point 6; the client side of ADR 0014 §2.4, amendments PS-318 and PS-343). `verify` refused a list at or below the held version before any signature, so a contact that held v6 lost the revocation of a verified v4 and kept K active. Every received list at or below the held version now goes through the node's stale step (same code, no signature when nothing is new, tombstones only); a reviving list is still joined, not refused; the cap fallback keeps unknown-key tombstones it has room for (finding LOW); sessions of a newly revoked key are deleted and its messages refused; the version rule of 2.6 names the exception. Code and tests: crypto-engineer follow-up card; core tests in the F07 card |
| 2026-10-24 | PS-441 (decision, technical director; reworked after security-lead) | **Responder attribution by device id** (2.6, S2): a first message authenticated by the account identity key and addressed by device id is attributed to the current holder of that id, also when sealed by a revoked earlier holder. Acceptable in v1: authentication is by account, all devices share the identity key, binding the device key would stop only the honest stale device, and no v1 screen attributes a message or a receipt to a device. The refusal of a revoked key covers sessions labelled with that key, not this case (point 6). Requirement for the sending and fan-out cards: a **provenance rule**, not a key check: a session sends to a device only if this client started it from that device's verified bundle; an inbound-created session may decrypt and never sends; the provenance is persisted with the session. No fix card. |
