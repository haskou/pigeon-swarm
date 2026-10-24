<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0011 — Signing domains of the account identity key, and why they cannot collide

- Status: **Accepted** (2026-10-23, card PS-090 approved by the security lead and verified). The domain strings of `IdentityDoc`, `DeviceList`, `Profile` and the
  governance-log operation are decisions of the producer on PS-090 (2026-10-23), taken because neither the spec nor
  any ADR fixed them; `pigeon.mls-binding.v1` comes from ADR 0006 §2.4. The ADR moves to Accepted when
  security-lead approves the card. The CB1 block of 2.6 (card PS-488) is **Accepted** (2026-10-24; independent security
  review PS-490, spike PS-489; text changes of both applied by card PS-507).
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

The domains of the **device authentication key** are not in this table: the device bundle, the prekey batch, the
intro-queue read and the CB1 binding `pigeon.session-binding.v1` (2.6, PS-488) are registered in the ADR 0001 [A4]
table and in `DEVICE_AUTH_SIGNING_DOMAINS`, and the tests of 2.5 keep them prefix-free against the domains here.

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
      revoked device only: messages are not signed by the device key (except the CB1 binding of a session-starting
      message, which since PS-488 refuses a first message under another device's id) and every device shares the
      identity key, so a revoked device whose identity key is in an attacker's hands can name another device's address
      on a later message of a session it holds; that limit is ADR 0014 §2.4 "What authorization does not give". A refused message is not shown or acknowledged. Messages accepted before the commit stay as they are: a `DeviceList` carries no revocation time, so
      they cannot be judged after the fact. At start-up the client deletes the sessions of every key its stored lists
      hold revoked, so a crash between learning and deleting leaves no usable session.
   6. **What the user sees.** The safety number does not change (the identity key is the same), so sending is not
      blocked and no verification warning appears. In the conversations with that contact, one system notice says that
      one of their devices was removed and that its messages are no longer accepted. The notice is the same whether
      the revocation came in a newer list or was learned from a stale one. The wording belongs to the UX card. The
      refusal of a revoked key (points 5 and 8) applies to sessions and messages **labelled with that key**; it does not
      apply to a stale first message under an id that a new device now holds, which is labelled with the new holder's key
      (decision PS-441 below, superseded for first messages by CB1: such a message now fails the binding and is
      refused).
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
security-lead; superseded for first messages by CB1, PS-488, see the next paragraph).** The question: after a revocation, a first message that the account identity key authenticates and that
names a device id (the `Envelope` carries the sender identity and the device id, never the device key) may come from the
revoked holder of an id that a new device now holds. What the code does (`Inbox::open_from_device` in
`crates/core/src/inbox.rs`, `Session::accept_from_device` in `crates/crypto/src/session/`): the receiver is given the
`RemoteDevice` of the **current** holder of the claimed id; the device key only labels the receiver's session slot and is
not on the wire, so a first blob sealed by the old holder opens, returns `Ok` (not `SenderMismatch`) and is attributed to
the new holder. Test `a_first_blob_under_the_old_device_key_is_attributed_to_the_current_holder_of_the_device_id`
(`crates/core/tests/device_bound.rs`, PS-440) pins it.

**Superseded for first messages by CB1 (PS-488; CB1 ships in v1 by user decision of 2026-10-24).** Every
session-starting message now carries a binding signed by the sending device's authentication key, and the receiver
verifies it under the key of the current holder of the claimed id ("The bound reply session CB1" below). A first
message sealed by the revoked earlier holder of a reused id is therefore **refused**, not attributed: the PS-440 test
flips to a refusal in the card that wires the binding (PS-482). The reasons below still describe what a device id
proves outside first messages (receipts, read state), and the seed holder of reason 2 is still out of scope.

**Decision (PS-441, superseded for first messages by CB1): acceptable in v1; no envelope change, no fix card.** Reasons:

1. **The authentication is by account, and it is the same in both cases.** Every device of an account shares the identity
   key (spec section 3.1), and no message is signed by a device key (point 5 of the device-list rules above; since
   PS-488 the one exception is the CB1 binding in a session-starting message, which is why the stale first message is
   now refused). The blob is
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

**Consequence the later cards must keep (the reply path; provenance rule, security-lead finding on PS-441; restated
for CB1 by PS-488).** The session that a stale first message would create sits in the slot of the new holder, but it
was started by the stale device. A client that sent on it would reach the stale device, not the new holder. A check of
the session's key label cannot tell the two apart: the label is supplied by the caller and always equals the active
holder. So the rule is about how a session state was made, not what it is labelled:

- A session state is used to **send** to a device only if (a) this client started it from that device's verified
  `RemoteDevice` bundle (`Session::initiate_to_device_with_registration_id`), or (b) an inbound first message created it
  **and** that message's CB1 binding verified under that device's key, and the record is **send-ready** (CB1 rules R1
  to R4 below: after (b), a `DeviceList` fetched from a node was processed first).
- An inbound session state without a valid binding is **never stored**: the unbound first message is dropped
  (decrypt-then-bind, step 5). So no stored state is receive-only.
- The provenance byte (CB1 rule R2) is stored with the session, in the same SQLCipher record, so it survives a restart;
  a record without a valid byte is refused on import and never sends. **Where this lives (PS-477):** no session is
  stored yet, so this clause belongs to the session-store cards (PS-483, PS-484), not to PS-438; until they are Done the
  rule holds in memory, which is safe because nothing survives a restart and the first send after one starts from a
  bundle (see "Session persistence" below).
- **One libsignal record per device address** (PS-488; this replaces the separate send and receive records of PS-477).
  At the pinned libsignal (`b2a5c30`), a received first message makes a new session state and promotes it over the
  current one of the same record (`process_prekey`, `rust/protocol/src/session.rs`, `SessionRecord::promote_state`),
  and a message that decrypts under an archived state promotes that state (`promote_old_session`,
  `rust/protocol/src/session_management.rs`). Under the provenance rule alone that could turn an inbound-created state
  into the one the next send uses, which is why PS-477 split the records. Under CB1 a state enters a stored record only
  from a verified bundle or a verified binding, so every promotion lands on a state that may send; and the reply must
  go out on the very state the initiator holds, which a split would make impossible. A first message is opened on a
  **copy** of the record, and the copy replaces the stored record only in the commit transaction of step 6, so a
  refused or replayed message changes no stored state.

The rule is a requirement on the session, sending and fan-out cards (PS-481 to PS-484, F07). The wire-level
alternative (the sender's 33-byte device key in the clear envelope, refused on a mismatch with the active holder) was
not taken: any holder of the identity key can write any key there. CB1 puts a signature by the device key inside the
encryption instead.

**The sender's records in the first message (decision, PS-477, security lead; that they travel is a user decision of
2026-10-24).** The user decided that the first message carries the sender's signed `IdentityDoc` and `DeviceList`, so
the receiver verifies them with no node lookup, and that the first message uses the 16 KiB bucket (spec §4.5), or the
smallest larger bucket that holds it (user decision of 2026-10-24, Q2 below). This block decides where the records
travel and what follows from it.

*What nodes already see (the baseline).* The envelope header is in clear (`crates/core/src/envelope.rs`: a version
byte, the sender's 33-byte identity key, the sender's device id). So the node that stores a blob, and every replica the
`Put` reaches, already learns the sender's `AccountId` and device id for every blob, together with the mailbox id, the
time and the padded size: "who sends to whom" is not protected in v1 (spec §4.8; the adapted sealed sender is Phase 2,
spec §8). A mailbox is registered and read with its own mailbox key, a random key pair that is not the device
authentication key and is in no record (spec §4.5; ADR 0021 §2.1, user decision 2026-10-24), so the node that holds
the registration learns neither the recipient device nor its account from a key. (The code of PS-392,
`crates/sdk/src/messenger.rs`, still uses the device authentication key until the ADR 0021 cards land; the design
before that decision made a node that held the registration and the `DeviceList` know the recipient device and
account.) Registrations are local to the node today (`crates/node/src/service.rs`, "A registration is never
replicated"); spec §4.5 ("any node of the swarm can verify the signature") means replicas will hold the mailbox record
too.

*Options.* A: the records in clear in the envelope, the blob padded outside the encryption to 16 KiB. B: the records
inside the padded Signal plaintext, with a typed decrypt-then-bind step. C: a separate encryption layer for the records,
rejected (a custom construction that gives nothing B does not).

*Decision: B.* Reasons:

1. B changes nothing that any node or observer learns (table below). A gives every node that stores or replicates the
   blob the sender's records without a fetch, also where it holds no copy: the ML-DSA key, the `network_ids` and every
   device authentication key the account ever listed, revoked ones included.
2. **Stable-key linkage: withdrawn as a reason.** When this decision was made the device authentication key was the
   mailbox key, and A would have handed the recipient's mailbox node a map from the sender's own mailbox keys to the
   sender's account. Since the mailbox key is a separate random key (ADR 0021 §2.1, §3.1) no such map exists under A
   or B. The decision rests on reasons 1 and 3 to 5.
3. The adapted sealed sender of Phase 2 hides the sender from the node. Records in clear would name the sender, so A
   would have to be undone then; B already puts them where sealed sender needs them.
4. A changes the privacy statements of spec §4.8, so it would need the user; B keeps them.
5. Padding stays inside the encryption (spec §4.5, `crates/core/src/padding.rs`), so the size of the records is hidden
   by the bucket, except past the overflow below.

*Who learns what, before and after.* "Before" is the design before the user's decision: the receiver fetched the
sender's `IdentityDoc` and `DeviceList` from a node.

| Actor | Before (the receiver fetches the records) | A, rejected (records in clear) | B, decided (records inside the plaintext) |
|---|---|---|---|
| Recipient device | The records, from a fetch; it must reach a node that holds them, in a network it shares with the sender | The records with the blob; it verifies them before it decrypts | The records with the blob; it decrypts, verifies, then binds (below). Same knowledge as A |
| Recipient mailbox node (where the blob is put and read) | The sender's `AccountId` and device id (clear header), the mailbox id, the mailbox key and its write key (random, naming neither the recipient device nor its account: ADR 0021), the sender's IP at `Put`, the recipient's IP at `Get`, sizes and times | Before, plus in every first message the sender's whole `IdentityDoc` and `DeviceList`, also when it holds no copy (sender not published in this network, k-copies mode): the ML-DSA key, `network_ids`, every device key and every revocation. It learns no key that labels the sender's own mailbox reads (the mailbox key is random, ADR 0021) | Same as before. A record-carrying message is at least the 16 KiB bucket, so its size marks it |
| Replica nodes | As the mailbox node, without the clients' IPs (the `Put` comes from a node) and without the mailbox record until registrations replicate | As the mailbox node under A: in a fully replicated network every node holds the records of every sender that wrote to any mailbox | Same as before |
| Node serving a record or bundle fetch | The sender's fetch of the recipient's bundle (this IP opens a session with that device); the recipient's fetch of the sender's records at receive time (this IP receives from that account) | The receive-time fetch is gone | The receive-time fetch is gone. A reply goes out on the bound session (CB1 below): no bundle fetch and no one-time prekey for it; instead one fetch of the sender's `DeviceList` before the first reply on each record in state `0x01` (once per new device address bound by CB1) (this IP is interested in that account) |
| Swarm readers (anyone who reads a network's records) | The records, in each network where the account publishes them | Unchanged: the records were public; mailbox blobs are not public reads | Unchanged |
| Wire observers (client to node and node to node, encrypted transport) | IPs, timing, padded sizes | As B | IPs, timing, padded sizes. A short record-carrying message is larger than a short later one; under CB1 only the session-starting messages carry the records (until the first reply), so their size marks the start of a session (CB1, per-actor table) |

*One connection per node (ADR 0018 §3.1 item 2, proposed).* Whatever the client `PeerId`, everything on one
connection is linked. If the sender fetches the recipient's bundle and puts the first message on one connection to the
same node, that node learns which mailbox belongs to which device without the mailbox key; the recipient's `Get`
(signed by its random mailbox key) and its reply fetches are linked the same way if they share a connection. B does
not change this. ADR 0021 §2.13 amends ADR 0018 §3.1 item 2: a client never sends its own-mailbox requests (class U)
and account-named requests (class N: directory fetches, the first-message `Put`, intro requests) on one connection,
and by default sends them to different nodes (ADR 0018 §6). A mailbox key no longer links a device's reads to an
account across IP changes (ADR 0021 §3.1); what still links them is IP and timing.

*The first-message frame.* Inside the padded plaintext (the layout of `padding.rs`, unchanged), the payload of a
record-carrying message is a frame: a version byte, the **64-byte CB1 binding signature** (fixed length, no length
prefix, right after the version byte; PS-488), the `IdentityDoc` bytes and the `DeviceList` bytes in their wire
form (above, "Wire form and canonical rebuild"), each after a 4-byte big-endian length, then the message payload. The
receiver checks each length against the record cap (64 KiB) and the plaintext before decoding anything, refuses trailing
bytes, and runs each record through the full receiver order above (re-encode equality, caps, canonical keys, account,
version rule or stale step, both signatures), so a frame has one encoding. A frame without the binding field is not a
frame of this version and is refused. The exact version value and the frozen vector of the frame belong to the
implementing card (PS-482; ADR 0012 AG rules). **Overflow (user decision of 2026-10-24, Q2):** a frame that does not
fit the 16 KiB bucket goes in the smallest bucket of the ladder (4, 16, 64, 256 KiB; spec decision log, "Mailbox
padding buckets") that holds it, never below 16 KiB; that is what `padding::pad` does with the frame as its payload, so
no new value is added. A frame larger than the largest plaintext of the 256 KiB bucket is refused like any oversized
message (typed error, nothing sent): the payload of a session-starting message is smaller than the largest payload by
the size of the records. The records go in **every message a session seals while
it is session-starting** (libsignal sends a `PreKeySignalMessage` until the session decrypts a reply), because any of
them may be the first to arrive. A receiver that already holds the contact treats them as any received records (a
newer list is joined, a lower one goes to the stale step of point 6; identical bytes cost no signature).

*Decrypt-then-bind.* `Session::accept_from_device` needs the sender's `RemoteDevice`, and under B the `DeviceList`
that yields it is inside the ciphertext. The steps, split by crate (ADR 0004: `crypto` ← `core` ← `sdk`, so `crypto`
cannot depend on `core`, and the padding and the frame live in `core`):

- **`pigeon-crypto`** owns only the **unbound first-message type** and **`bind`** (steps 3 and 5), plus the record
  verifiers it already has (`VerifiedDeviceList`, the `IdentityDoc` verifier, `active_device`). It never unpads and
  never parses the frame. **Plaintext release rule** (CE-PS481 finding, PS-488): before `bind` the unbound type only
  **lends** the padded plaintext, `untrusted_plaintext() -> &[u8]`, so core can unpad and parse the frame and the sdk
  can verify the records and read the binding (the `DeviceList` that yields the `RemoteDevice` is inside it); nothing
  read through the loan is shown, stored or acted on except that verification. The **owned** plaintext
  (`Zeroizing<Vec<u8>>`) is released only by `bind`, which consumes the unbound type; a dropped unbound type wipes it.
  **No store changes before bind:** the open runs on copies of every libsignal store it writes, the session record
  (step 3), the identity store (`message_decrypt_prekey` calls `save_identity` after decrypting) and the prekey stores
  (borrowed, PS-163), so the stored session and identity records are unchanged until the commit of step 6.
  Follow-up card for crypto-engineer (PS-481).
- **`pigeon-core`** owns the **unpad** (`padding.rs`, unchanged) and the **frame parse** (a new module next to
  `padding.rs` and `envelope.rs`), and the inbox flow that calls crypto's unbound open, unpads, parses and calls `bind`
  (steps 1, 2 and the parse of step 4).
- **`pigeon-sdk`** owns the **record verification by the contact rules** (`contacts::accept`, the code behind
  `Profile::accept_contact`, which calls crypto's verifiers) and the **one transaction** of step 6. Core receives the
  verified `RemoteDevice` from the sdk through a port (a callback or a two-phase open) and passes it to `bind`; it
  never verifies a record itself.

1. The claimed account is the hash of the envelope's identity key; the device id is the envelope's.
2. A `SignalMessage` (not session-starting) decrypts under the stored record of the active holder of the claimed id,
   as today. **Every `PreKeySignalMessage` goes through steps 3 to 6** (PS-488), also from a held contact whose id has
   an active holder: it may start a new state in a held record, and only a verified binding may put one there.
3. Crypto opens the message into an **unbound first message**: a type that holds the plaintext and the new or
   continued session state, can only be bound or dropped, is never stored and never encrypts. It is opened on a
   **copy** of the stored record of the provisional holder (the active holder of the claimed id in the list held
   before this message), or on an empty record when there is none, so a repeated session-starting message finds its
   own state. The held prekeys are borrowed as now (PS-163): nothing is spent.
4. Unpad, parse the frame (binding signature, records, payload) and verify the records by the contact rules of
   `Profile::accept_contact`, storing nothing. The `IdentityDoc` key must be the identity key of the envelope and of
   the `PreKeySignalMessage` libsignal authenticated. Then `active_device(id)` on the result (the held list joined with,
   or taught by, the attached one).
5. `bind(remote, binding)` refuses unless the account and id are the provisional ones and the CB1 binding verifies
   under `remote`'s key (CB1 rule V1 to V4 below). If `remote` is not the provisional holder (the attached list changed
   the holder), crypto opens the same message again on a copy of `remote`'s stored record (or an empty one): libsignal
   `b2a5c30` has no public way to move a state from one record into another (`promote_state` is `pub(crate)`), and the
   prekeys are still only borrowed. The result is the record for `device_address(account, key)`, with the provenance
   byte of CB1 rule R2.
6. One SQLCipher transaction stores the contact, the spent one-time prekey and (once sessions are stored) the record,
   replacing the stored one; only then is the plaintext handed out (the PS-433 order). A failure in 3 to 5 drops the
   plaintext and the copy, spends nothing and stores nothing; a refused message is not shown or acknowledged.

This is the "otherwise right after" case of point 5: the decryption runs before the device is known, and the session it
made is dropped with the message when the device is not an active holder.

*Decisions of the user on the PS-477 questions (2026-10-24).*

- **Q2, overflow: decided, option (a).** A first-message frame that passes the 16 KiB bucket goes in the smallest
  bucket that holds it, never below 16 KiB (frame paragraph above). The interim rule (refuse any frame that does not
  fit 16 KiB) is withdrawn. Not taken: (b) the records first and the payload in the next messages of the same session;
  (c) refuse to send.
- **Q3, reply session: decided, CB1 ships in v1.** Sessions become two-way once bound. "One-way sessions in v1, CB1
  later" was not taken. The design is "The bound reply session CB1" below.
- **Deniability of contact (user decision 2026-10-24): the `XEdDSA` signature binding of CB1 is accepted**, with the
  loss of deniability of contact it brings ("What it does not give" below). The deniable MAC alternative is weighed by
  the independent review (PS-490); a swap would cost a new domain and a new frame version, nothing else.
- **Q4, mailbox key linkage: decided by the user on 2026-10-24**: a mailbox key separate from the device
  authentication key, with a cryptographic write permission (ADR 0021, card PS-486). This block now follows that
  decision (card PS-507). CB1 does not depend on it: it signs with device authentication keys and names only device
  authentication keys, never a mailbox key.

*Size* (computed from the protobuf encoding of `crates/proto/proto/identity.proto` and the lengths of
`crates/proto/src/identity_records/limits.rs`, for a version below 128; PS-482 measures it in a test). One number is
used everywhere (spec §4.5 too):

- `IdentityDoc`: 5 406 + n bytes for one network id of n bytes (34 account id, 2 version, 35 identity key, 1 955
  ML-DSA-65 key, 66 classical signature, 3 312 ML-DSA-65 signature, 2 + n network id): **5 414 bytes** for an 8-byte
  id; 258 bytes per network id of 255 bytes, about 21.4 KiB at 64 of them.
- `DeviceList`: 3 414 bytes plus 39 per listed entry (41 per revoked one): **3 492 bytes** with two listed devices;
  about 44.3 KiB at 1 024 entries.
- **Records with one 8-byte network id and two devices: 8 906 bytes, about 8.7 KiB.** The frame adds 73 bytes (version
  byte, 64-byte binding, two 4-byte lengths), so the frame without its payload is 8 979 bytes.
- The 16 KiB bucket has 13 307 bytes of payload room (13 312 bytes of padded plaintext, `PADDED_PLAINTEXT_BYTES[1]`,
  minus the 5-byte padding header): **4 328 bytes, about 4.2 KiB, are left for the message payload.** The frame alone
  passes the bucket at about 108 (all revoked) to 113 (all listed) device entries with one short network id, or at 17
  network ids of 255 bytes with two devices; at the caps (about 65.7 KiB) it passes the 64 KiB bucket too.
- **Never below 16 KiB** holds by construction: the records alone (more than 8 KiB: the ML-DSA-65 key and the two ML-DSA-65 signatures take 8 579 encoded bytes) are larger than the 1 024
  bytes of padded plaintext of the 4 KiB bucket (`padding.rs`, `PADDED_PLAINTEXT_BYTES[0]`), so `padding::pad` never
  picks it and needs no change. Test (PS-482): `a_session_starting_frame_never_pads_below_the_16_kib_bucket`.

The overflow rule is Q2, decided above: a larger frame goes in the smallest bucket that holds it, at the caps the
256 KiB bucket (spec §4.5).

*Reply session (ruling PS-477; replaced by the user decision of 2026-10-24, Q3).* The provenance rule alone makes every
session one-way. Consequences:

- No DH ratchet step and no SPQR step ever happen, because both need a message in the other direction on the same
  session. Forward secrecy per message stays (the chain key moves on); **post-compromise security is lost**: whoever
  reads one session state reads every later message of that session. Spec §1 promises 1:1 on the Triple Ratchet with
  SPQR; one-way sessions do not deliver its ratchet half.
- Every message is a `PreKeySignalMessage`, so the base key, the identity key and the 1568-byte Kyber1024 ciphertext
  repeat on every message (about 1.7 KiB), and so do the records: every 1:1 message is stored in the 16 KiB bucket or
  larger instead of 4 KiB.
- The reply fetches the bundle of each sender device (ADR 0014 §2.11) and spends one of its one-time prekeys.

These consequences are why the user decided that CB1 ships in v1 (Q3). Device-bound senders get CB1 with PS-481 to
PS-484; the account-only skeleton path has no device key, so it keeps the in-memory provenance rule of PS-438 until
the removal slice.

**The bound reply session CB1 (PS-488).** Status: **Accepted (2026-10-24; independent security review PS-490, spike
PS-489). Custom construction (CW1): the review was by a reviewer who is not its author; no CRITICAL, HIGH or MEDIUM
finding is open, and its LOW findings are applied below (card PS-507).** Primitives:
libsignal `b2a5c30` `XEdDSA` through `DeviceAuthKey::sign` and `DeviceAuthPublicKey::verify`
(`crates/crypto/src/device_auth.rs`). No new primitive, no new key, no new randomness: the signature randomness is
row 15 of ADR 0013 (hedged by libsignal), so ADR 0013 does not change.

*Goal and adversary.* The provenance rule stops a client from replying on a session that a stale device started, but
leaves every session one-way. CB1 lets the receiver of a first message (the **responder**) reply on the session the
sender (the **initiator**) started, because the initiator proves, inside the encryption, that the holder of the
claimed device's authentication key started that very session state. CB1 stops any party that holds the account
identity key but not the claimed device's authentication key: the revoked earlier holder of a reused id, a sibling
device that claims another id, a modified revoked device (reason 3 of PS-441 above). **Every linked device holds the
account seed (spec §3.2)**, so a modified revoked or sibling device can also sign a new `DeviceList` with a key of its
own; that seed holder is out of scope, as before (ADR 0014 §2.4). What CB1 gives against such a device is that
impersonating another device now needs a visible, signed `DeviceList` change instead of nothing; it does not stop a
device that holds the seed.

*S1. The binding statement.* "The device that holds the authentication key `initiator_device_key`, as device
`initiator_device_id` of account `initiator_account_id`, started the session state whose PQXDH base key is `base_key`
with the device `responder_device_id` of account `responder_account_id`, which holds `responder_device_key`."

*S2. The signed bytes* (190 bytes; every field has a fixed length; this order; no separators):

| Offset | Field | Bytes | Value |
|---|---|---|---|
| 0 | domain | 25 | `pigeon.session-binding.v1` (ASCII, no NUL, no length; ADR 0001 [A4], [A20]) |
| 25 | `initiator_account_id` | 32 | `AccountId` of the initiator (ADR 0001 §2.9) |
| 57 | `initiator_device_id` | 1 | `1..=127` |
| 58 | `initiator_device_key` | 33 | device authentication public key of the initiator, `0x05 \|\| 32` |
| 91 | `responder_account_id` | 32 | `AccountId` of the responder |
| 123 | `responder_device_id` | 1 | `1..=127` |
| 124 | `responder_device_key` | 33 | device authentication public key of the responder, `0x05 \|\| 32` |
| 157 | `base_key` | 33 | PQXDH base public key of this session state, libsignal serialization `0x05 \|\| 32` |

No kind byte: CB1 has one format, and a new format is a new domain (2.1). The signed bytes never travel; only the
64-byte signature does (the frame, above), and the responder rebuilds the bytes from values it already holds (V3), so
nothing is parsed and there is one encoding by construction. The signature is inside the encryption: no node and no
observer sees it.

*S3. The signature.* `XEdDSA` by the initiator's device authentication key, `R || s` (64 bytes) as libsignal's
`calculate_signature` writes it (the sign bit of the Edwards key in the top bit). It is randomized: two signatures over
the same bytes differ, and both verify.

*Initiator rules.*

- I1. Only a session state this device started from a verified `RemoteDevice`
  (`Session::initiate_to_device_with_registration_id`) is bound, and only while it is **session-starting**. The public
  predicate at `b2a5c30`: `SessionRecord::get_kyber_ciphertext()` returns `Some` for the current state. It is set when
  `process_prekey_bundle` starts the state (`pending_kyber_pre_key`; PQXDH is mandatory, X3DH is refused) and cleared
  by `clear_unacknowledged_pre_key_message` when the state decrypts a reply (`state/session.rs`), which is exactly when
  `message_encrypt` stops sealing a `PreKeySignalMessage`. PS-489 confirms the predicate on the facade. A current
  state started by the peer is never session-starting here, so it carries no frame. Every session-starting message
  carries a binding; the signature is computed again for each one, so no signature is stored. The predicate does not
  see age: a start older than 30 days still reads session-starting (PS-489 E7.3b). I2 and I4 therefore refuse a stale
  start before any signature is made, so the predicate costs no wasted signature.
- I2. Before sealing: `base_key` is `SessionRecord::alice_base_key()` of the record's current state (public at
  `b2a5c30`); the initiator fields are this device's own `AccountId`, device id and device key, and that key must be the
  active holder of that id in the account's own held `DeviceList` (a standby or revoked device sends nothing); the
  responder fields come from the `RemoteDevice`. **Stale start:** the age check is the public
  `SessionRecord::has_usable_sender_chain(now, SessionUsabilityRequirements::NotStale)`, which compares the pending
  start time with libsignal's `MAX_UNACKNOWLEDGED_SESSION_AGE` (30 days; the constant itself is private to libsignal,
  `consts.rs`, and is not re-exported). It is true up to start plus 30 days and false from one second later, in step
  with `message_encrypt`, which refuses such a state with `SessionNotFound` (PS-489 E7.3). A stale start makes the
  record unusable for sending (R4) and the send starts a new state from a fresh bundle. `pigeon-crypto` holds no copy
  of the 30 days; a boundary test with an injected `now` (usable at start plus 30 days, stale one second later) pins
  libsignal's limit, so a libsignal update that moves it is visible.
- I3. **Seal on a copy, commit after the check.** The message is sealed on a copy of the record. The output must be a
  `PreKeySignalMessage` whose `base_key()` serializes to the signed `base_key`; only then does the copy replace the
  stored record (same transaction as the outgoing queue entry). Otherwise the copy and the output are discarded,
  nothing is sent, a typed error is returned, and the stored chain never advanced. So a binding never travels with a
  state it does not name, and a refused seal costs no message key.
- I4. **Two steps, because core builds the frame** (the binding sits inside the padded plaintext). Step one,
  `session_binding(...)`, returns the 64-byte binding for the current session-starting state of the record (or "not
  session-starting"); step two encrypts the padded plaintext on a copy of the same record and refuses unless the
  sealed base key equals the signed one (I3). The record must not change between the two steps: crypto holds it
  borrowed for both (a guard object returned by step one and consumed by step two, or one call that takes a closure
  building the plaintext from the binding); a record changed in between fails I3. **Step one takes the injected `now` and refuses a stale start (I2) with a
  typed `StaleStart` before it signs anything**; the `SessionNotFound` that `message_encrypt` gives in step two stays as
  the second line. The device authentication key never leaves `pigeon-crypto`. The signature is never logged: it is a transferable proof of contact ("What it does not give"
  below).

*Verifier rules (step 5 of decrypt-then-bind).*

- V1. The frame's binding field is exactly 64 bytes at its fixed place (core, step 4). Crypto refuses `s >= L` before
  any curve work (`signature_scalar_is_canonical`, "One encoding of the classical signature" above).
- V2. `base_key` is the base key of the `PreKeySignalMessage` that libsignal decrypted into this unbound first message
  (`PreKeySignalMessage::base_key`, public at `b2a5c30`), never a value from the frame. It is checked in canonical form
  (`curve_key::from_libsignal`, ADR 0001 §2.9 [A2]) before it is used. A base key libsignal generates is the product of
  a clamped scalar and the base point, so it is always canonical and an honest initiator is never refused.
- V3. The responder rebuilds the 190 bytes: the initiator account is the hash of the envelope's identity key (equal to
  the `IdentityDoc`'s and to the `PreKeySignalMessage`'s, step 4); the initiator device id is the envelope's; the
  initiator device key is the key of the `RemoteDevice` given to `bind` (the active holder of that id in the verified,
  joined list); the responder fields are its own `AccountId`, device id and device key; `base_key` comes from V2. A
  binding made for another responder, another responder device or another session state therefore fails the
  signature check; no separate field comparison is needed.
- V4. `DeviceAuthPublicKey::verify` of the rebuilt bytes under the `RemoteDevice` key. Any failure in V1 to V4 drops
  the plaintext and the record copy (step 6): nothing is stored, shown or acknowledged. After a success the signature
  is discarded at once: never stored, forwarded or logged ("Deniability of contact" below).
- V5. The binding is checked on **every** `PreKeySignalMessage`, also one that continues a state already in the
  record: one rule and one code path, for one verification.

*Record rules (PS-483, PS-484).*

- R1. **One libsignal record per device address**, `device_address(account, key)` (decision S2), holding every state of
  that device: the ones started here and the ones bound by CB1 (provenance rule above). A state enters a stored record
  only through `initiate_to_device_with_registration_id` or a successful `bind`, and a stored record changes only in a
  commit transaction. The **current state can move back**: when a delayed session-starting message of an archived
  state commits after V5, libsignal makes that state current again, the responder's next send follows it, and the
  initiator opens it through its archived state (PS-489 E4.4, E4.5). This is sound, since every state was bound at its
  own first message, and is the delivery-order behaviour of Signal itself (replay, below).
- R2. **The provenance byte**, stored with the record in its opaque export. Closed list, in the sense of the kind-byte
  rules of 2.1: `0x01` **bound, not confirmed** (made by `bind`; may not send yet); `0x02` **send-ready** (started here
  from a verified bundle, or bound and then confirmed by R3). Import refuses a missing byte or any other value, and a
  refused import counts as no record (the next send starts from a bundle). The byte only moves from `0x01` to `0x02`:
  when R3 confirms, or when this client starts a state in that record from a verified bundle. A bound state that
  enters a `0x02` record leaves it `0x02` (same key, same address, already confirmed). Nothing moves it back: the record
  of a revoked key is deleted (point 5), not downgraded. **Simultaneous initiation:** when both devices start a
  session at once, each side's record is already `0x02` (each started its own state from a verified bundle at the
  address named by the peer's device key hash) and the peer-started state it then binds enters a `0x02` record and
  stays `0x02`, so the first send on that peer-started state needs no R3 fetch. The side whose next message goes out
  first picks the state; the peer opens it through its archived state, and with both sending at once the pair settles
  after one more round (PS-489 E8.3 to E8.5); no new rule is needed.
- R3. **When an inbound-created session may send (confirmation).** Before the first send on a `0x01` record, the client
  fetches the initiator account's `DeviceList` from **the nodes a bundle fetch for that device would ask** (the same
  node set as the provenance rule, so one stale node cannot confirm alone) and passes every answer through the join or the stale step
  (point 6.1). When the fetch completes (every node asked has answered with a list, answered not found, or timed out,
  and at least one answered), the client reads the active holder of the record's id. If it is still the record's key,
  the byte becomes `0x02` in the same transaction as the list update and the queued message goes out. Otherwise
  nothing is sent to that key (the record of a revoked key is deleted by point 5; a standby key gets no send, because a
  send goes only to `active_device`) and the queued copy for that device is dropped, never sent to another device. If
  no node answers, the message stays queued like any send while offline. Why: the attached list is only as fresh as the
  initiator's own view, so a revoked device that never learned its revocation presents itself as active to a responder
  that has never seen the account; the fetch closes that gap exactly as the bundle fetch of the provenance rule did (a
  node serves no bundle for a revoked key). A not-found answer counts as an answer: a node that would hide the list
  could as well serve a stale one, so the fetch protects against honest staleness, not against a lying node (that is
  the timing limit of point 8).
- R4. **The send rule.** **Every** send to a device uses the current state of its address's record only if the byte
  is `0x02`; on `0x01` it runs R3 first. "Every send" includes grant-only and other control messages (ADR 0021 §2.5:
  a write grant goes only on a bound and send-ready session), not only chat messages: a grant-only message sent before
  R3 would hand the write key to an honest stale device that a new responder bound from a stale attached list. "Current
  state" is read at send time, after any move back (R1). A record that is missing, empty or refused on import, or whose current state
  `message_encrypt` refuses as a stale unacknowledged start (I2, `SessionNotFound` after 30 days), means: start a new
  session from the device's verified bundle (byte `0x02`).

*Replay.*

- A replayed first message (the same bytes) has a base key that matches a state of the record: libsignal promotes that
  state on the copy and refuses the used message key (`DuplicatedMessage`); the copy is dropped and nothing changes
  (R1). If the responder no longer holds that state and the message used no one-time prekey, it opens again while its
  signed and Kyber prekeys are held (because borrowed prekeys give each open a fresh Kyber store, so libsignal's
  reused-base-key refusal never outlives one open; a Kyber store that persisted across opens would make libsignal
  refuse the replay itself, which is safe and only different; PS-489 E5.2, E5.4; with a spent one-time prekey the
  replay cannot open, E5.3), and its binding verifies because it is genuine: the state is the initiator's real
  one, the attacker cannot derive its keys without the initiator's base private key, and a reply reaches only the
  genuine device. This is PQXDH's replay without a one-time prekey, unchanged by CB1 and bounded by the prekey rotation
  of ADR 0014. LOW, accepted.
- **Replay after the record is lost.** That replay opens again and rebinds the old state as the current one, so the
  responder's next send follows a state the initiator may have left; the two sides desynchronize until the next
  exchange on a newer state (R4 sends on the current state). The plaintext is shown again, as before CB1 (core has no
  message id). LOW, accepted. An optional persisted set of seen base keys would close it; it is not carded.
- **Delivery-order rollback.** A node that delays a session-starting message moves the responder's current state back
  to the older one (R1). It costs availability only, never a binding, and is how Signal behaves. LOW, accepted.
- A binding moved to another session state fails V3 (another `base_key`); moved to another responder or responder
  device, V3 (other responder fields); made by another key of the same account (the revoked holder of a reused id, a
  sibling device that claims the id), V4 (it is verified only under the claimed id's active holder).
- A binding has no expiry: it names one session state, which only its initiator can extend, and the key it names is
  judged by the held list at every bind and every send (revocation below).

*Revocation and newer lists.*

- The initiator's key is revoked in the list the responder holds, or in the attached list (join or stale step, step
  4): the id has another active holder or none, so V4 fails or `active_device` refuses. The message is refused and
  nothing is stored.
- A newer `DeviceList` in the frame is joined before `active_device` (step 4): a newly linked device is accepted at
  once under a reused id, and its revoked predecessor is refused.
- A key revoked after bind: point 5 deletes its record (whatever the byte) and its queued copies in the transaction
  that learns the revocation, and refuses its messages; at start-up the records of keys held revoked are deleted.
- A key that becomes standby gets no send (R4 goes through `active_device`) and its messages are refused (point 5
  accepts only the active holder); its record stays until the key is revoked.
- Timing: point 8 (refused from the first verified list that revokes the key to reach the client), plus R3 for the
  first reply.

*Failure modes.*

| Condition | Result |
|---|---|
| Frame without a binding field, wrong length, unknown frame version | Refused at step 4; nothing stored |
| `s >= L`; base key not canonical | Refused (V1, V2) |
| No active holder of the claimed id after the attached records | Refused, as before CB1 |
| Binding does not verify (other key, other session state, other responder) | Refused (V4) |
| The attached list changed the holder and the second open fails | Refused; nothing spent |
| Initiator: the sealed output is not a `PreKeySignalMessage`, or names another base key | Nothing sent; typed error (I3) |
| Initiator: its own device is standby or revoked in its own list | Nothing sent; typed error (I2) |
| R3: no node answers | The message stays queued |
| R3: the key is no longer the active holder | Nothing sent to it; the queued copy for that device is dropped |
| Import: provenance byte missing or unknown | Import refused; treated as no record |
| Crash between bind and commit | Nothing stored; the blob is not acknowledged and is opened again on the next poll (prekeys borrowed) |

*Who learns what, before and after CB1.* "Before" is v1 under the provenance rule alone (PS-477); "after" is CB1.

| Actor | Before (one-way sessions) | After (CB1) |
|---|---|---|
| Initiator device | Seals a `PreKeySignalMessage` with the records for every message, forever; never receives on its session | Signs one binding per session-starting message; after the first reply its session is two-way and later messages are `SignalMessage`s without records |
| Responder device | Receive-only session; each reply fetches a bundle, spends a one-time prekey, starts its own PQXDH session and carries its own records | Verifies the binding; after one `DeviceList` fetch (R3) replies on the same session: no bundle, no one-time prekey, no records |
| Revoked earlier holder of a reused id, or any device that holds the identity key but not the claimed device key | Its first message opens and is attributed to the current holder (PS-441); its session never sends | Its first message is refused (V4) |
| Seed holder | Can add a key of its own to a signed `DeviceList` | Unchanged: it can add a key and bind with it (ADR 0014 §2.4) |
| Recipient mailbox node, replica nodes | Every 1:1 blob is at least 16 KiB | Session-starting blobs are at least 16 KiB and later ones use their own bucket (4 KiB for a short message): the node learns which blobs start a session, which the clear sender header and the timing already suggest. The binding is inside the encryption |
| Node serving fetches | A bundle fetch per reply direction and device (this IP opens a session with that device) | One `DeviceList` fetch per record in state `0x01` (once per new device address bound by CB1) (this IP is interested in that account); no bundle fetch for the reply |
| Swarm readers | Unchanged | Unchanged |
| Wire observers | Every 1:1 message is at least 16 KiB | As the mailbox node: session starts are larger than later messages |
| A third party to whom the responder shows its data | No signature links the initiator to the responder (PQXDH authenticates with Diffie-Hellman, so the responder could have made the messages itself) | The binding is a **transferable proof** that the initiator's device started a session with the responder's device (both accounts, both devices, the base key); it proves nothing about any message content |

*Per-message cost.*

| Event | Before (provenance rule) | After (CB1) |
|---|---|---|
| Initiator seals a session-starting message | PQXDH initiation once per session; the records in the frame | The same, plus one `XEdDSA` signature (device key) and 64 bytes in the frame (a bucket changes only for a frame that ends within 64 bytes of a bucket edge) |
| Responder opens a session-starting message | PQXDH decapsulation; the record checks | The same, plus the 190-byte rebuild, the canonical-form check of the base key (V2, about the cost of one more verification) and one `XEdDSA` verification (about 48 us on a first open of about 195 us in the spike, release profile, one shared machine); plus a second PQXDH decapsulation only when the attached list changed the holder (step 5) |
| Responder's first reply | A bundle fetch, one one-time prekey of the initiator device, a PQXDH initiation and its own records: at least 16 KiB | One `DeviceList` fetch (no signature when its bytes are already held, at most one dual verification otherwise); the reply is a `SignalMessage` in its own bucket |
| Every later message, both directions | A `PreKeySignalMessage` with the records: at least 16 KiB, with about 1.7 KiB of base key, identity key and Kyber ciphertext each time | A `SignalMessage`; the DH ratchet and SPQR steps run; no CB1 work |
| Storage | Separate send and receive records | One record per device address and one provenance byte |

The spike measures the signing, verification and second-open times; no rule here depends on their exact values.

*What it gives.* The responder replies only on a session state that the holder of the claimed device's key started;
the DH ratchet and SPQR run, so 1:1 gets its post-compromise security back (spec §1); the records and the Kyber
material stop after the first reply; one bundle fetch and one one-time prekey fewer per pair and direction; and the
stale first message of PS-441 is refused instead of attributed.

*What it does not give.*

- Protection against a seed holder (ADR 0014 §2.4, "What authorization does not give"), as before.
- **Deniability of contact.** The binding is a signature, so the responder can show a third party that the initiator's
  device started a session with it. Signal's PQXDH avoids such signatures so that a transcript does not prove who
  talked to whom. The spec makes no deniability promise, "who sends to whom" is not protected in v1 (spec §4.8), and
  the binding proves no message content. **Accepted by the user on 2026-10-24**; spec §4.8 lists deniability of contact
  under "Not protected in v1". To limit the proof to the responder's own device, the responder **discards the binding
  signature right after verifying it**: it is never stored, forwarded, synced to its other devices, logged or exported
  (the initiator does not store it either, I1). A deniable binding was considered and not taken (alternatives below);
  PS-490 weighs it again.
- Post-quantum authentication: the device authentication key has no post-quantum signature (ADR 0012 §2.8, "What it
  does not give"). An adversary able to forge it could also break PQXDH's own classical authentication, so CB1 is not
  the weaker link.
- Freshness beyond R3: a responder that knows the account only from the first message learns a revocation the
  initiator never saw only through R3 or a later list.

*Alternatives rejected.*

- **One-way sessions after v1** (Q3, option (a)): rejected by the user.
- **The device key in the clear envelope** (the "wire-level binding" of PS-441): any holder of the identity key can
  write any key there; it stops only an honest stale device, and it names the device to every node.
- **A signature by the identity key:** every device shares it, so it proves nothing about the device.
- **A deniable MAC binding** (a key derived from `X25519` of the two device keys, over the same fields): it keeps
  deniability, but it is a new key-derivation construction, uses the device key for both signing and key agreement,
  and gives key-compromise impersonation to whoever holds the responder's device key. The user accepted the signature
  (2026-10-24); PS-490 weighs this alternative; a swap is a new domain and a new frame version, nothing else in CB1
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
  The call-signal path (ADR 0015 §2.4) never creates a session. **The linking provisioning is the one exemption:** it
  is a libsignal `PreKeySignalMessage` to the new device's temporary identity (spec §3.2, ADR 0021 §2.7) and carries no
  CB1 frame. It is decrypted only by the linking flow, never enters a session record, and never sends; so V5 ("every
  `PreKeySignalMessage` binds") covers every message that reaches a session, and no generic own-account bypass of
  `bind` exists or may be added. The account-only constructors (`Session::accept`,
  `Session::initiate_with_registration_id`) have no device key and no provenance byte, so they are never exported;
  until the removal slice, the in-memory provenance rule of PS-438 keeps an account-only inbound session from sending.
  Outbound: a binding is made only for a state this device started (I1) and checked against the sealed output (I3).
- **Revocation and expiry timing.** No expiry: the key a binding names is judged by the held list at every bind and
  every send; point 8 and R3 bound the window.
- **Bootstrap and stale-state recovery.** A responder that has never seen the account binds from the attached records
  and confirms by R3 before it replies; a restart keeps the byte (R2); a crash before the commit leaves nothing; a
  replay changes nothing (replay above).
- **Secrets reaching env, disk or logs.** No new secret. The device authentication key stays in `pigeon-crypto`; the
  unbound first message and the record copy stay in memory (`Zeroizing`; secret types without `Debug`, `Display` or
  `Serialize`, zeroized on drop, with a test bound to their field types) and are dropped on refusal; the exported
  record is a secret type written only to SQLCipher. The binding signature is not secret but is never logged or stored
  (a proof of contact); it has its own `SessionBinding` type with a redacting `Debug` (no bytes), no `Serialize` and no
  `Display`, with a test bound to the field type of every frame and error struct. `DeviceAuthSignature` derives `Debug`
  and prints its 64 bytes, so it must not be a field of those structs.
- **Canonical form of every signed input.** Fixed-length fields only; the bytes are rebuilt from authenticated values,
  never parsed; the keys are canonical (V2 and the verified records); `s >= L` is refused (V1).

*Tests the implementing cards must have* (real libsignal, no fake crypto; every refusal with a planted-bug control that
skips the check and is then accepted): `a_bound_first_message_lets_the_responder_reply_on_the_same_session` (the
initiator decrypts the reply and its next message is a `SignalMessage`),
`a_binding_by_another_device_key_of_the_account_is_refused`,
`a_first_message_from_the_revoked_holder_of_a_reused_id_is_refused` (the PS-440 test, flipped),
`a_binding_for_another_base_key_is_refused`, `a_binding_for_another_responder_device_is_refused`,
`a_binding_with_the_group_order_added_is_refused`,
`a_session_starting_frame_never_pads_below_the_16_kib_bucket`,
`a_prekey_message_without_a_valid_binding_leaves_the_stored_record_unchanged`,
`a_replayed_first_message_changes_no_stored_record`,
`a_stale_session_start_is_refused_before_any_signature` (boundary test with an injected `now`),
`a_grant_only_message_waits_for_a_send_ready_record` (R4, with ADR 0021 §2.5),
`a_list_that_changes_the_holder_reopens_on_the_new_holders_record`,
`simultaneous_initiation_converges_on_one_two_way_session`,
`the_initiator_never_sends_a_binding_for_another_base_key`,
`import_refuses_a_record_without_a_valid_provenance_byte`, `a_bound_record_does_not_send_before_confirmation`,
`the_first_reply_fetches_the_device_list_once_and_no_bundle`, `no_reply_goes_to_a_device_the_fetched_list_revokes`,
`bound_sessions_survive_a_restart_and_stay_two_way`, and
`the_session_binding_bytes_and_signature_match_the_frozen_vector`.

*Spike and vectors (follow-up card, before any code).* On the crypto facade at `b2a5c30`: the base key read before the
first `encrypt` equals the sealed `PreKeySignalMessage`'s; a second open of one message on another record copy with
borrowed prekeys; promotion on a copy leaves the stored record untouched; two-way traffic after bind; timings. Card
PS-489 also confirms: the session-starting predicate `SessionRecord::get_kyber_ciphertext()` returning `Some` exactly
until a reply decrypts (I1); the stale unacknowledged start (`message_encrypt` gives `SessionNotFound` past
`MAX_UNACKNOWLEDGED_SESSION_AGE`, 30 days, and R4 then starts from a bundle; tested with an injected `now`, and
`has_usable_sender_chain(now, NotStale)` is true at start plus 30 days and false one second later, so step one refuses
before signing); and
simultaneous initiation (both sides start, each binds the other's state, both converge on one two-way session).
Frozen
vectors with a generator and an independent oracle under `internal/adr-vectors/0011/` (the oracle rebuilds the 190
bytes and verifies the `XEdDSA` signature without libsignal: Montgomery key to Edwards form with the signature's sign
bit, then an Ed25519 check), frozen by PS-489 in `docs/adr/vectors/0011-session-binding-v1.json`.

*Dependency on ADR 0021 (PS-486).* CB1 signs with, and names, device authentication keys only, never a mailbox key, so
a separate mailbox key does not change it. Every device-key signing domain ADR 0021 adds must be prefix-free against
`pigeon.session-binding.v1` (the registry tests enforce it). If ADR 0021 hands the mailbox write permission "inside an
E2EE session" (spec §4.5), it can ride on the first reply of a bound session; it must not assume one-way sessions.

*Session persistence (decision, PS-477; record layout PS-488).* No session is stored
(`crates/crypto/src/session.rs`: "All state is in memory"). `Messenger::send` starts a new PQXDH session for every message and spends a one-time prekey each time (10 an
hour per requester, spec §4.5), and a receiver that restarts loses its inbound sessions, so a later message of the same
session does not open (it names the one-time prekey that was already spent). The persistence clause of the provenance
rule moves to the session-store cards (above); PS-438 keeps the rule in memory. The store cards (PS-483, PS-484)
persist one record per device address with its provenance byte (CB1 rules R1 and R2), delete the records of a revoked
key in the transaction that learns the revocation (point 5), and make a send reuse its session.

*Review checklist (security-lead rules), for B and decrypt-then-bind.*

- **DoS cost before rejection.** The code does not check a write permission yet (`crates/node/src/service.rs`, `put`),
  but the design does (ADR 0021): a `Put` into a contact mailbox carries a signature by the write key that every node
  checks before it stores the blob, and a stranger's first message reaches the receiver only through the intro queue,
  one blob per single-use ticket, under the ticket and rate limits and the separate intro budget of spec §4.5 (ADR 0021
  §2.7). A mailbox id alone lets nobody store anything. Per admitted blob the receiver pays: the envelope decode; a
  libsignal parse; a PQXDH decapsulation (Kyber1024 and X25519) only if the message names prekeys it holds; the unpad;
  a frame and record decode bounded by the plaintext; then at most two `XEdDSA` and two ML-DSA-65 verifications, the
  classical one first. The attacker pays a PQXDH initiation with any identity key and the public bundle. Bounded by the
  write-key holders (contacts), the intro tickets and their limits, the intro budget and the quota (spec §4.5, ADR 0021). A held contact's identical records cost no signature. A would verify
  first and then decrypt, for the same total. LOW, accepted.
- **Bypass paths.** Two paths deliver a first message to a device: the `Put` into a contact mailbox (write proof, ADR
  0021 §2.5) and the intro queue read by `ReadIntro` (ADR 0021 §2.7); both end in the same decrypt-then-bind step. The
  linking provisioning to a temporary identity is a third message path outside it, covered by the exemption of CB1
  (bypass bullet above): only the linking flow decrypts it. The call-signal path (ADR 0015
  §2.4) accepts a signal only under an existing session, so it never creates a session or carries records; that must
  stay so. Bridges never copy mailboxes (spec §4.7). On the outbound side a sender can attach only records its account
  signed: the receiver checks that the `IdentityDoc` key is the one libsignal authenticated.
- **Revocation timing.** The attached `DeviceList` is as fresh as the sender's view, so a receiver without the contact
  cannot refuse a key revoked in a list it has never seen. Under CB1 (v1) the first reply on a bound session waits for
  the `DeviceList` fetch of rule R3, and a reply that starts a new session goes through a bundle fetch, for which a node
  serves no bundle of a key revoked in its join. Messages shown before the revocation was learned stay (point 5).
- **Bootstrap and stale state.** A receiver that holds the contact applies the attached records by the normal rules, so a
  replayed old first message can only teach revocations; a first message never lowers the held version.
- **Secrets.** The records are public. The plaintext and the unbound session stay in memory (`Zeroizing`) and are
  dropped on refusal; nothing of the frame is logged (`Receiver::poll` logs the error kind only).
- **Canonical form.** Every record by the receiver order above; the frame by exact lengths with no trailing bytes; the
  CB1 message by fixed-length fields, rebuilt from authenticated values and never parsed (CB1 rule V3).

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
| 2026-10-24 | PS-477 (decision, security lead; the records travel by user decision 2026-10-24) | **The sender's records in the first message** (2.6): inside the padded Signal plaintext (option B), never in clear in the envelope (option A rejected: every storing and replicating node would get the sender's records and, since the device key is the mailbox key, a key-to-account map for the sender's own reads; it would block sealed sender); per-actor before/after table; one-connection-per-node linkage (ADR 0018 §3.1) stated; the first-message frame; the typed decrypt-then-bind step; record sizes against the 16 KiB bucket, overflow rule left to the user (Q2); reply-session ruling: the provenance rule stays for v1, one-way sessions after v1 are a user decision (Q3), bound reply session CB1 proposed as a custom construction; send and receive sessions in separate records (libsignal promotes a received first message over the current state); the persistence clause moves to a session-store card; review checklist. Review fixes (technical director): questions Q2, Q3 and Q4 written out as needs decision for the user with options and recommendations; crate ownership of decrypt-then-bind (`pigeon-crypto`: the unbound type and `bind`; `pigeon-core`: unpad and frame parse; `pigeon-sdk`: contact rules and the transaction) |
| 2026-10-24 | PS-488 (decision, security lead SL-PS488; user decisions of 2026-10-24 on PS-477 Q2 and Q3) | **Overflow and the bound reply session CB1** (2.6). Q2 decided: a first-message frame that passes 16 KiB goes in the smallest bucket that holds it, never below 16 KiB (the interim refusal is withdrawn). Q3 decided: CB1 ships in v1, sessions are two-way once bound. Q4 recorded as decided by the user (ADR 0021, PS-486). **CB1 specified (status Proposed: custom construction, independent security review and spike before code):** binding statement; signed bytes `pigeon.session-binding.v1` (device auth key domain, ADR 0001 [A20]) `\|\|` initiator account, device id, device key `\|\|` responder account, device id, device key `\|\|` PQXDH base key, 190 bytes, fixed lengths, rebuilt by the verifier and never parsed; the 64-byte signature in the frame right after its version byte; initiator rules I1 to I4, verifier rules V1 to V5 (binding checked on every `PreKeySignalMessage`; `s >= L` and non-canonical base keys refused); record rules R1 to R4: **one libsignal record per device address** (replaces the separate send and receive records of PS-477), a provenance byte `0x01` bound-not-confirmed / `0x02` send-ready, one `DeviceList` fetch from a node before the first reply on a bound record; decrypt-then-bind steps 2, 3 and 5 changed (every `PreKeySignalMessage` opens on a copy of the record; a second open when the attached list changes the holder); replay, revocation, failure modes, per-actor before/after table, per-message cost, deniability-of-contact trade-off, alternatives, review checklist, required tests, spike and vectors. The PS-441 attribution of a stale first message is superseded: such a message is refused. No new randomness (ADR 0013 row 15) |
| 2026-10-24 | PS-488 (review fixes TD-PS488-R, SL-PS488-r2; user decision 2026-10-24 on deniability) | CB1 I1 names the session-starting predicate `SessionRecord::get_kyber_ciphertext()` (PS-489 confirms); I2 and R4: a stale unacknowledged start (30 days, `SessionNotFound`) makes the record unusable and the send starts from a bundle; I3: seal on a copy, commit after the base-key check; I4: the two-step shape (binding, then encrypt, record unchanged between); stale PS-441 references marked superseded for first messages; one computed size set (records 8 906 bytes, about 8.7 KiB; 4 328 bytes of payload room) and the never-below-16-KiB reason with its test; R3 fetch counted per `0x01` record; plaintext release rule (borrowed `untrusted_plaintext` before bind, owned only from `bind`) and no store change before bind; PS-489 notes. **Deniability of contact: the user accepted the signature binding**; the responder discards the signature after verifying it; PS-490 weighs the MAC alternative (a swap is a new domain and frame version) |
| 2026-10-24 | PS-507 (technical director; reviews PS-490 and spike PS-489) | **ADR 0021 applied and CB1 Accepted** (2.6). Every line that said the device authentication key is the mailbox key now follows ADR 0021 (baseline, reason 2 withdrawn, per-actor rows, one-connection paragraph, Q4, DoS and bypass bullets: two first-message paths, the linking provisioning exemption). CB1 status Accepted (independent review PS-490, spike PS-489). PS-489 findings: stale start refused before signing through the public `has_usable_sender_chain(now, NotStale)` (no mirrored constant; boundary test with an injected `now`), I1 predicate cannot see age, the replay sentence names the per-open Kyber store, V2 cost, simultaneous initiation under R2, the current state can move back (R1, R4). PS-490 findings: Goal seed sentence (F1), R4 covers grant-only and control messages (F2), provisioning exemption (F3), stale DoS and bypass bullets (F4), replay after record loss and delivery-order rollback LOW accepted (F5, F6), I2 and I4 (F7), `SessionBinding` type (F8), R3 node set (F10). Code requirements stay with PS-481, PS-482, PS-484 and PS-491 |
