<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0011 — Signing domains of the account identity key, and why they cannot collide

- Status: **Accepted** (2026-10-23). By part:
  - 2.1 to 2.6: Accepted. The domain strings of `IdentityDoc`, `DeviceList`, `Profile` and the governance-log
    operation are decisions of the producer (2026-10-23), taken because neither the spec nor any ADR fixed them;
    `pigeon.mls-binding.v1` comes from ADR 0006 §2.4.
  - The CB1 block of 2.6 (the bound reply session): **Accepted** (2026-10-24; independent security review PS-490,
    spike PS-489).
  - 2.7, the governance log's spine, epochs and fork choice with finality: **Accepted as a design** (2026-10-29). The
    **external review** that spec §4.6 asks for the governance log is **still pending**, and ADR 0024 (Proposed)
    amends 2.7; where they differ ADR 0024 applies. Its finding G1 is resolved by design (option B, producer decision
    2026-10-25; ADR 0024).
- History: the decision log of section 9.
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
  governance operations. The exact field lists are fixed in 2.6 (identity records) and by PS-042 (governance log).
  For the governance log, 2.7 makes "the previous log entry" precise: a spine entry binds the id of
  the previous spine entry and lists the side entries it folds in, an admission binds the spine entry of its epoch,
  and an administrator seal carries no position by design (its meaning does not depend on one).

### 2.2 Records and their domains

Registered (in the ADR 0001 [A4] table and in `IDENTITY_KEY_SIGNING_DOMAINS`). `IdentityDoc`, `DeviceList` and
`Profile` are in code (`crates/proto/src/identity_records.rs`), and so is `LinkingBundle`
(`crates/proto/src/mailbox_v1/domains.rs`); the others are still in `DESIGNED_NOT_YET_IN_CODE`:

<!-- identity-signing-domains:start -->
| Record | Domain | Signed message | Fixed by |
|---|---|---|---|
| `HandleEntry` | `pigeon.handle-entry.v1` | `domain \|\| u8 kind \|\| u8 len(name) \|\| name \|\| account_id (32) \|\| identity_public_key (33) \|\| u8 len(network_id) \|\| network_id \|\| u64 version (BE) \|\| u64 published_at (BE)` | spec §3.6.4; ADR 0001 [A5] |
| `IdentityDoc` | `pigeon.identity-doc.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| identity_public_key (33) \|\| identity_pq_public_key (1952) \|\| u8 count \|\| count x (u8 len \|\| network_id)`, network ids strictly ascending (2.6) | spec §3.1; producer decision on PS-090; layout PS-020 |
| `DeviceList` | `pigeon.device-list.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| u16 count \|\| count x (auth_public_key (33) \|\| u8 device_id \|\| u8 state)`, state `0x01` listed or `0x02` revoked, keys strictly ascending (2.6) | spec §3.1, §3.2; producer decision on PS-090; layout PS-020 |
| `Profile` | `pigeon.profile.v1` | `domain \|\| account_id (32) \|\| u64 version (BE) \|\| u16 len (BE) \|\| display_name \|\| thumbnail(avatar) \|\| thumbnail(banner) \|\| reference(avatar original) \|\| reference(banner original)`; thumbnail `0x00` or `u8 format \|\| u16 width \|\| u16 height \|\| u32 len (BE) \|\| image`; reference `0x00` or `u8 format \|\| sha256 (32) \|\| u32 byte_length (BE) \|\| u16 width \|\| u16 height`; format `0x01` PNG, `0x02` JPEG, `0x03` WebP (2.6) | spec §3.1; producer decision on PS-090; layout PS-020 |
| Governance-log operation | `pigeon.governance-op.v1` | `domain \|\| u8 operation kind \|\| canonical operation bytes` (one domain for every operation: change administrators, admit or expel a node, rotate the key, change the policy; kinds and encoding fixed by PS-042); layout in 2.7: `network_id` with a length byte, previous spine entry id, checkpoint list, and in spine approvals a `u16` round after the message | spec §4.6; producer decision on PS-090 |
| MLS binding certificate | `pigeon.mls-binding.v1` | `domain \|\| 0x00 \|\| the 88 certificate bytes before the signature` | ADR 0006 §2.4 |
| `LinkingBundle` | `pigeon.linking-bundle.v1` | `domain \|\| account_id (32) \|\| u8 version \|\| identity_public_key (33) \|\| device_auth_public_key (33) \|\| u32 registration_id (BE) \|\| u32 signed_prekey_id (BE) \|\| signed_prekey (33) \|\| signed_prekey_signature (64) \|\| u32 kyber_prekey_id (BE) \|\| kyber_prekey (1569) \|\| kyber_prekey_signature (64) \|\| u64 created_at_ms (BE)`, 1 873 bytes; `account_id` derived from the key, never received; signed by the temporary identity only, `XEdDSA` without ML-DSA | spec §3.2; ADR 0021 §2.7; ADR 0025 §2.3 |
<!-- identity-signing-domains:end -->

`DeviceList` is signed by any device of the account (all share the identity key, spec §3.1); governance operations
are signed by the identity keys of the network's administrators (spec §4.6).

The domains of the **device authentication key** are not in this table: the device bundle, the prekey batch, the
intro-queue read and the CB1 binding `pigeon.session-binding.v1` (2.6) are registered in the ADR 0001 [A4]
table and in `DEVICE_AUTH_SIGNING_DOMAINS`, and the tests of 2.5 keep them prefix-free against the domains here.
`pigeon.linking-close.v1` (ADR 0025 §2.6.5), signed by the temporary device key of a linking invitation, is
registered there too.

**Linking bundle (ADR 0025).** The temporary identity of device linking (spec §3.2 step 1) is a libsignal identity key,
though not the account's: it signs its two libsignal prekeys, which 2.3 (b) covers unchanged, and one Pigeon record, so its
domain belongs to the identity-key list and its first-byte rule. Its row is in the table above and its domain is a line in
`IDENTITY_KEY_SIGNING_DOMAINS` (the test `the_adr_0011_table_lists_exactly_the_identity_key_domains` compares the
two). The account identity key never signs this
domain, and the temporary identity signs nothing else (ADR 0025 §2.1, a separate `TemporaryIdentity` type).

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

Spec §3.1; dual signatures from ADR 0012 §2.8. Code: `crates/proto/src/identity_records/`
(wire form, structure, signed bytes) and `crates/crypto/src/identity_records/` (keys, account, version, signatures,
merge).

**Citing the numbered lists of this section.** Four numbered lists of this section are cited by point or step from
other documents and from code, so a citation names its list by a label, as in "ADR 0011 §2.6, merge list, point 4":
the *merge list* is the numbered list after "Devices keyed by key, ids reused" (points 1 to 6; the sub-points of
point 6 are cited as 6.1 to 6.8); the *bundle list* is the numbered list after "The device bundle record is not
signed by the identity key" (points 1 to 3); the *record check list* is the receiver order (1) to (7) of "Wire form
and canonical rebuild" (cited as steps); the *decrypt-then-bind list* is the numbered list after "Decrypt-then-bind"
(steps 1 to 6). A label names an existing list and changes no rule.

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
both signatures over the rebuilt bytes, never over received bytes. **One encoding of the classical signature**:
at libsignal `b2a5c30`, `verify_signature` (`rust/core/src/curve/curve25519.rs`)
refuses only `s >= 2^253` and then reduces `s` modulo `L`, so `R || s` and `R || s + L` both verify. Every Pigeon
`XEdDSA` verifier (identity records and device authentication proofs) refuses `s >= L` first
(`crates/crypto/src/keys/curve.rs`, `signature_scalar_is_canonical`; tests with the `s + L` variant of the frozen
`IdentityDoc` vector).

**Which keys verify.** An `IdentityDoc` is verified with its own two keys: its identity key must hash to the account
being checked (`AccountId`, ADR 0001 §2.9) and to the record's `account_id`, and the PQ key is inside the bytes the
classical signature covers. A `DeviceList` or `Profile` is verified with the keys of a verified `IdentityDoc` or of the
account's own seed (type `AccountKeys`, which only those two make), never with a key from an unsigned field. A PQ key
other than the one the verifier pinned for the account is refused (ADR 0012 §2.8).

**Proof of an identity conflict** (ADR 0012 §2.8, "Proof of an identity conflict"). A refused `IdentityDoc` of a
pinned account that carries another PQ key is read only by `IdentityConflict::prove`
(`crates/crypto/src/identity_records/identity_conflict.rs`), never by a verifier, and only with the keys the reader
pinned (`AccountKeys`): steps 1 to 5 of the record check list, with the account check of step 5 done twice (the
record's `account_id` is the pinned account, and its identity key hashes to it), then the classical half of step 7,
the `XEdDSA` signature with a canonical scalar under the pinned identity key over the rebuilt `domain || layout`. A
pin mismatch is required: a record with the pinned PQ key is no conflict and goes to the verifier. Step 6, the version
rule, is skipped on purpose: under `pigeon.identity-pq.v1` no record of the account, at any version, may carry another
PQ key. The ML-DSA-65 signature is required at its exact length and never checked. The result is a proof, never a
verified record or a key to pin.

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
  checking that they match what they declare is the client's (PS-373, received images). A reader shows an original only if its bytes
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

**Devices keyed by key, ids reused (decision Q3, user: "find more margin").** A tombstone per device id would limit an
account to 127 device ids for its whole life, so:

1. The tombstone is on the **device authentication key**. A revoked key is never valid again, under any id: `add`
   refuses a key that is already listed (active, standby or revoked), and verification refuses a list with the same
   key twice.
2. A device id is **reused** once its holder is revoked: `add` refuses only an id that an active key holds.
3. The merge is a join **per key**: the entries of one key in two lists join to (the smaller device id, revoked in
   either). Minimum and logical or are semilattices, so their product is one: the merge is commutative, associative and
   idempotent, and a revoked key stays revoked in every merge. **Pinned keys** (PS-1124): a contact's reloaded list
   (point 5) can hold a key in a third state, pinned, never on the wire. The join of one key keeps the smallest id of
   all sides, revoked ones included; it is revoked if either side is; otherwise it is listed if a listed side carries
   that smallest id, and pinned if not (listed at x joined with pinned at x is listed at x, in both orders). It is the
   image of (smallest listed id, smallest pinned id, smallest revoked id), so it is still commutative, associative and
   idempotent (proptest `the_entry_join_with_pins_is_a_semilattice`). So a pin is **lifted** only by a newer list the
   join takes that lists the key live under an id at or below the pinned one, and the key is then listed under that
   id: exactly the state the joined list held before the reload. Another pin never lifts it.
4. **Which key holds an id** is computed when the set is read, never stored: among the keys that carry the id and are
   not revoked, the largest (byte order) is **active**; the others are **standby** (two devices linked concurrently
   under one id). A standby key is valid for nothing; the device sees it, revokes its own key and links again. Because
   the view is a function of the merged set, it does not depend on the order of merges, and a revoked key is never
   active. A pinned key (point 3; only in a contact's reloaded list) takes part in the choice of its id and never holds
   it: if the largest live key of an id is pinned, no key holds that id (fail closed), and a pinned key reads as
   standby. A pin counts as an entry for every cap and room check. **Contacts join and never replace**: a verifier that holds a list for the
   account passes it to `VerifiedDeviceList::verify(bytes, keys, Some(&known))`; the received version must be higher,
   and the result is `known ⊔ received` with the received version. An owner device may publish a higher version that
   did not see a revocation yet (a list that was never merged); replacing the held list with it would bring the revoked
   key back. Test `a_contact_joins_a_newer_unmerged_list_and_never_gets_a_revoked_key_back` (v4 with V3 revoked, then
   an unmerged v6 that lists V3), with the replacing result as its control.
5. Lifetime margin: the entry cap (1 024 entries, producer decision; each 35 bytes in the signed layout) instead of 127 ids;
   at most 127 devices are active at once. **At the cap** (enforced: `DeviceSet::add` and `DeviceSet::merge` return
   `RecordError::DeviceListFull`): no key can be added and an owner merge whose union passes the cap is refused, but a
   **revocation still works and can be published**: it sets the flag of an existing entry and adds none, so the list
   stays at the cap and is signed as v+1 as usual. A contact whose join would pass the cap keeps its list and
   applies the tombstones of the received one by point 6.3 (a revocation it has room for is never lost; a key past the
   room stays unknown, and no later list can make it active, because at the cap every join with a new key takes this
   fallback again, and this holds across a restart, below); it adds no listed key (an addition it cannot hold is not
   trusted). **Across a restart** the joined list is rebuilt, not re-derived: a contact stores, beside its newest
   signed list and its revoked set, the **allowed pairs** (the active keys of the joined list that the newest list lists
   under the same id) and the **pinned pairs** (every other live key of the joined list, under the id the joined list
   holds it), as store format 4, exactly when a rebuild from the newest list and the revoked set alone fails or
   differs from the rebuild with those pairs (a standby key alone makes them differ, although the plain rebuild then
   admits no more than the joined list). The load rebuilds the list from them (the allowed pairs listed, the pinned
   pairs pinned by point 3, the revoked keys applied), so a restart admits no more than the joined list did, frees no
   room (a pin counts for the cap) and never undoes a revocation. A joined-active device the newest list omits (or
   lists under another id) stays pinned, unusable, until a newer list the join takes relists it at or below its id
   (availability only, fail closed). Tests `at_the_cap_adding_and_an_oversized_merge_are_refused_and_revoking_still_works`,
   `a_contact_at_the_cap_still_applies_every_revocation`, and, for the restart, the cases of
   `a_device_refused_at_the_cap_stays_refused_after_a_reread_and_a_restart` and the others of
   `crates/sdk/src/profile/stored_contacts/tests/revoked_keys/cap.rs`.
6. **Contacts learn the tombstones of a list below the one they hold** (the client side of ADR 0014 §2.4). Point 4 joins only a **newer** list, and the version rule refuses the others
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
      No listed key, no addition, no id and no version of the stale list is taken. A pinned key of the held list
      (point 3) is read as listed, both for the check that finds nothing new and for the result: a stale tombstone of a
      pinned key is new (it revokes a live key), a pin counts for the room, and the stale step never lifts a pin (every
      pinned key it does not revoke stays pinned; one view, `PinnedView` in
      `crates/crypto/src/identity_records/device_list/reload.rs`, serves every such site).
   3. **A list that revives a key** (the `CONFLICT` list of ADR 0014 §2.4). A contact does not
      refuse it: point 4 joins, so a newer v6 that lists K (revoked in the held v4) and revokes J leaves K and J
      revoked, with v6's additions and version. The client keeps a `VerifiedDeviceList`, not the node's
      `DeviceListJoin`: `DeviceListJoin::accept` refuses such a list and keeps its floor, which a node needs (it
      serves the stored bytes, and its answer makes the publisher merge) and a contact does not (joining also gives it
      v6's new devices). **Exception at the cap:** the cap fallback of point 5 (`with_revocations_of`,
      `crates/crypto/src/identity_records/device_list/merge.rs`, called by `join_known`)
      applies the received list's tombstones by the rule of the stale step (2), so a revocation the contact has room
      for is never dropped, also one for a key the held list lacks. A fallback that marked revoked only the keys the
      held list has would drop that tombstone even with room for it, and a later newer list that lists that key, with
      a union under the cap, would then make it active for the contact although a verified list revoked it (reachable
      only near the 1 024 lifetime entries, with a fork). The pins of the held list count for the cap decision and the
      room, and go through the same view as in the stale step (2): a tombstone of a pinned key revokes it, and the
      fallback never lifts a pin, even when the received list lists the key under its id.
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
      message, which refuses a first message under another device's id) and every device shares the
      identity key, so a revoked device whose identity key is in an attacker's hands can name another device's address
      on a later message of a session it holds; that limit is ADR 0014 §2.4 "What authorization does not give". A refused message is not shown or acknowledged. Messages accepted before the commit stay as they are: a `DeviceList` carries no revocation time, so
      they cannot be judged after the fact. At start-up the client deletes the sessions of every key its stored lists
      hold revoked, so a crash between learning and deleting leaves no usable session.
   6. **What the user sees.** The safety number does not change (the identity key is the same), so sending is not
      blocked and no verification warning appears. In the conversations with that contact, one system notice says that
      one of their devices was removed and that its messages are no longer accepted. The notice is the same whether
      the revocation came in a newer list or was learned from a stale one. The wording belongs to the UX card. The
      refusal of a revoked key (points 5 and 8) applies to sessions and messages **labelled with that key**; it does not
      apply to a stale first message under an id that a new device now holds, which is labelled with the new holder's key;
      such a message fails the CB1 binding and is refused ("What a device id proves" below).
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
   so nodes and clients run one code; and the cap fallback of `verify` through the same rule (3). Tests (crypto, `crates/crypto/tests/it/contact_stale_lists.rs` through the public API, and the
   proptest in `crates/crypto/tests/it/identity_records_merge.rs`):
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
   `planted_bug_a_contact_that_drops_lists_below_its_version_keeps_the_revoked_key_active` (`verify` alone,
   without the stale step, fails the first test). Tests (core, the card that holds contacts' lists and
   sessions, F07): `learning_a_revocation_deletes_the_sessions_of_the_revoked_device`,
   `a_message_from_a_revoked_device_is_refused_and_not_shown`,
   `a_prekey_message_that_names_a_revoked_device_opens_no_session`,
   `a_device_list_below_the_held_version_from_another_node_revokes_the_device`,
   `every_answer_of_a_fetch_from_several_nodes_reaches_the_stale_step`,
   `sessions_of_revoked_keys_are_deleted_at_start_up`,
   `a_learned_revocation_shows_one_notice_and_keeps_the_safety_number`.

Proptests (`crates/crypto/tests/it/identity_records_merge.rs`): `no_merge_revives_a_revoked_device`,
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
account-only constructors `Session::initiate_with_registration_id` and `Session::accept` keep the account-only name for callers without a device
list (`pigeon-core`'s skeleton flow); they must not be used where ids are reused, and moving `pigeon-core` over is a
follow-up card. Tests (`crates/crypto/src/session/tests.rs`):
`a_session_with_the_revoked_holder_of_an_id_is_never_used_for_the_new_holder`, with the negative control
`with_account_only_addresses_the_new_holder_would_get_the_old_session`; address KAT and malformed-name tests in
`crates/crypto/src/address.rs`.

Rejected: S1 (bind each session to the device key and archive it when the list changes), which works only if every
client remembers to check before every send; and no reuse, which brings back the 127-id lifetime limit.

**What a device id proves (decision PS-441; for first messages, CB1 applies).** A first message is authenticated by the
account identity key and names a device id: the `Envelope` carries the sender identity and the device id, never the
device key. The receiver is given the `RemoteDevice` of the **current** holder of the claimed id (`Inbox::open_from_device`
in `crates/core/src/inbox.rs`, `Session::accept_from_device` in `crates/crypto/src/session/`); the device key only labels
the receiver's session slot and is not on the wire. Every session-starting message carries a binding signed by the
sending device's authentication key (CB1 ships in v1 by user decision of 2026-10-24), and the receiver verifies it under
the key of the current holder of the claimed id ("The bound reply session CB1" below). A first message sealed by the
revoked earlier holder of a reused id is therefore **refused**, not attributed (test
`a_first_message_from_the_revoked_holder_of_a_reused_id_is_refused`, `crates/core/tests/it/device_bound.rs`). No envelope
change and no fix card. The reasons below describe what a device id proves outside first messages (receipts, read
state), and the seed holder of reason 2 is out of scope:

1. **The authentication is by account, and it is the same in both cases.** Every device of an account shares the identity
   key (spec section 3.1), and no message is signed by a device key except the CB1 binding of a session-starting message
   (point 6.5 of the device-list rules above), so the device id in the envelope is a claim that selects a session slot,
   never proof of which device wrote.
2. **Binding the device key would stop only the case that is already out of scope.** A device that holds the identity key
   can write any device key into an envelope, and a revoked device that holds the seed can re-authorize itself (ADR 0014
   section 2.4, "What authorization does not give"); a locked device sends nothing. What remains is the honest revoked
   device that has not yet learned its revocation: its message is the account's own and is shown as the contact's.
3. **The id was reused, so the old holder is not refused by the rule of point 6.5.** The address, not the id, names the
   holder (S2). A modified revoked device that holds the identity key can claim **any** active id of the account, not
   only a reused one; this widens the exposure of the reply path below (so the provenance rule matters for every id),
   but it is not a new attacker: it is the seed holder of reason 2.
4. **What a client attributes.** The safety number, the conversation, the author line, delivery receipts and read state
   are per account (point 6, spec section 3.6); no screen of v1 shows the sending device of a message, the sending device
   id is used only for the session slot and the refusal of point 6.5, and the device id on a receipt is the same
   unauthenticated claim. A client must therefore never use the device id of a received message as an authorization (a
   permission, a membership, a handle claim): those rest on the account or on signed records.

**Consequence the later cards must keep (the reply path; provenance rule).** The session that a stale first message would create sits in the slot of the new holder, but it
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
  a record without a valid byte is refused on import and never sends (`crates/crypto/src/session/record.rs`,
  `crates/store/src/sessions.rs`; see "Session persistence" below). The account-only path (envelope v1) has no device
  key and no provenance byte, so its sessions are never exported and stay in memory until PS-438 removes it; there the
  in-memory provenance rule keeps an account-only inbound session from sending.
- **One libsignal record per device address.** At the pinned libsignal (`b2a5c30`), a received first message makes a new session state and promotes it over the
  current one of the same record (`process_prekey`, `rust/protocol/src/session.rs`, `SessionRecord::promote_state`),
  and a message that decrypts under an archived state promotes that state (`promote_old_session`,
  `rust/protocol/src/session_management.rs`). Under the provenance rule alone that could turn an inbound-created state
  into the one the next send uses. Under CB1 a state enters a stored record only from a verified bundle or a verified
  binding, so every promotion lands on a state that may send; and the reply must go out on the very state the
  initiator holds, which separate send and receive records would make impossible. A first message is opened on a
  **copy** of the record, and the copy replaces the stored record only in the commit transaction of step 6, so a
  refused or replayed message never puts its copy in place of the stored record; the only changes a refusal makes are
  those of step 6: the contact with the revocations the stale step learned, and the deletion of the session rows of the
  keys they newly revoke (merge list, point 6.5).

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
time and the padded size: "who sends to whom" is not protected until the adapted sealed sender of milestone M4 (card PS-1081; spec §1,
decision-log row of 2026-11-08, and §4.8). A mailbox is registered and read with its own mailbox key, a random key pair that is not the device
authentication key and is in no record (spec §4.5; ADR 0021 §2.1, user decision 2026-10-24), so the node that holds
the registration learns neither the recipient device nor its account from a key. The code follows it: the registration is signed with the
mailbox key (`crates/sdk/src/registration.rs`, `MailboxRegistration::sign`) and the mailbox is read with it
(`crates/sdk/src/messenger.rs`, `Receiver::poll`). Registrations are local to the node today
(`crates/node/src/registration.rs`, `RegistrationService`: "A registration is never replicated by this service"); spec §4.5 ("any node of the swarm can verify the signature") means replicas will hold the mailbox record
too.

*Options.* A: the records in clear in the envelope, the blob padded outside the encryption to 16 KiB. B: the records
inside the padded Signal plaintext, with a typed decrypt-then-bind step. C: a separate encryption layer for the records,
rejected (a custom construction that gives nothing B does not).

*Decision: B.* Reasons:

1. B changes nothing that any node or observer learns (table below). A gives every node that stores or replicates the
   blob the sender's records without a fetch, also where it holds no copy: the ML-DSA key, the `network_ids` and every
   device authentication key the account ever listed, revoked ones included.
2. **Stable-key linkage: withdrawn as a reason.** The mailbox key is a separate random key (ADR 0021 §2.1, §3.1), so
   neither A nor B maps mailbox keys to accounts.
3. The adapted sealed sender, a v1 card of milestone M4 (card PS-1081; spec §1, decision-log row of 2026-11-08), hides
   the sender from the node. Records in clear would name the sender, so A would have to be undone then; B already puts
   them where sealed sender needs them.
4. A changes the privacy statements of spec §4.8, so it would need the user; B keeps them.
5. Padding stays inside the encryption (spec §4.5, `crates/core/src/padding.rs`), so the size of the records is hidden
   by the bucket, except past the overflow below.

*Who learns what under B.* Option A is rejected because every node that stores or replicates a blob would learn the
sender's records; under B the receive-time fetch of the records is gone.

| Actor | What it learns under B (records inside the plaintext) |
|---|---|
| Recipient device | The records with the blob; it decrypts, verifies, then binds (below) |
| Recipient mailbox node (where the blob is put and read) | The sender's `AccountId` and device id (clear header), the mailbox id, the mailbox key and its write key (random, naming neither the recipient device nor its account: ADR 0021), the sender's IP at `Put`, the recipient's IP at `Get`, sizes and times. A record-carrying message is at least the 16 KiB bucket, so its size marks it |
| Replica nodes | As the mailbox node, without the clients' IPs (the `Put` comes from a node) and without the mailbox record until registrations replicate |
| Node serving a record or bundle fetch | The sender's fetch of the recipient's bundle (this IP opens a session with that device). A reply goes out on the bound session (CB1 below): no bundle fetch and no one-time prekey for it; instead one fetch of the sender's `DeviceList` before the first reply on each record in state `0x01` (once per new device address bound by CB1) (this IP is interested in that account) |
| Swarm readers (anyone who reads a network's records) | The records, in each network where the account publishes them; mailbox blobs are not public reads |
| Wire observers (client to node and node to node, encrypted transport) | IPs, timing, padded sizes. A short record-carrying message is larger than a short later one; under CB1 only the session-starting messages carry the records (until the first reply), so their size marks the start of a session (CB1, per-actor table) |

*One connection per node (ADR 0018 §3.1 item 2, proposed).* Whatever the client `PeerId`, everything on one
connection is linked. If the sender fetches the recipient's bundle and puts the first message on one connection to the
same node, that node learns which mailbox belongs to which device without the mailbox key; the recipient's `Get`
(signed by its random mailbox key) and its reply fetches are linked the same way if they share a connection. B does
not change this. ADR 0021 §2.13 amends ADR 0018 §3.1 item 2: a client never sends its own-mailbox requests (class U)
and account-named requests (class N: directory fetches, the first-message `Put`, intro requests) on one connection,
and by default sends them to different nodes (ADR 0018 §6). A mailbox key no longer links a device's reads to an
account across IP changes (ADR 0021 §3.1); what still links them is IP and timing.

*The first-message frame.* Inside the padded plaintext (the session-starting layout of `padding.rs`, padding version 1:
the version byte, the 4-byte length, the frame from offset 5, unchanged), the payload of a
record-carrying message is a frame: a version byte, the **64-byte CB1 binding signature** (fixed length, no length
prefix, right after the version byte), the `IdentityDoc` bytes and the `DeviceList` bytes in their wire
form (above, "Wire form and canonical rebuild"), each after a 4-byte big-endian length, then the message payload. The
receiver checks each length against the record cap (64 KiB) and the plaintext before decoding anything, refuses trailing
bytes, and runs each record through the full receiver order above (re-encode equality, caps, canonical keys, account,
version rule or stale step, both signatures), so a frame has one encoding. A frame without the binding field is not a
frame of this version and is refused. The exact version value and the frozen vector of the frame belong to the
implementing card (PS-482; ADR 0012 AG rules). **Overflow (user decision of 2026-10-24, Q2):** a frame that does not
fit the 16 KiB bucket goes in the smallest bucket of the ladder (4, 16, 64, 256 KiB; spec decision log, "Mailbox
padding buckets") that holds it, never below 16 KiB; that is what `padding::pad_session_start` does with the frame as its payload, so
no new value is added. A frame larger than the largest plaintext of the 256 KiB bucket is refused like any oversized
message (typed error, nothing sent): the payload of a session-starting message is smaller than the largest payload by
the size of the records. The records go in **every message a session seals while
it is session-starting** (libsignal sends a `PreKeySignalMessage` until the session decrypts a reply), because any of
them may be the first to arrive. A receiver that already holds the contact treats them as any received records (a
newer list is joined, a lower one goes to the stale step of point 6; identical bytes cost no signature).

*Plain ratchet padding (padding version 2).* Every message that is not session-starting (a plain `SignalMessage`: every
message of the responder, every message of the initiator once it decrypted a reply, the linking reply of ADR 0025
§2.8.4, every message and every grant-only control message of ADR 0021 §2.5 on a two-way session, and, until the
account-only mode is removed, every message of an account-only conversation) is padded in the **plain ratchet layout**,
padding version 2. The pinned libsignal encrypts the body with AES-256-CBC under a key and an IV that both come from the
message key, so a profile put back to an older copy encrypts again under a used key and IV (ADR 0002 §2.10, R7); the
fresh bytes fill the rest of the first 16-byte AES block, so two such messages differ from their first cipher block on
and, by CBC chaining, in every later block:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | padding version `0x02` |
| 1 | 4 | payload length `n`, `u32` BE (the same place as in version 1, one length rule) |
| 5 | 11 | fresh bytes (ADR 0013 row 31; `pigeon_crypto::random::padding_fresh::padding_fresh_bytes`) |
| 16 | `n` | the payload (the message payload; once the payload envelope lands, the envelope, for which ADR 0012 §2.2 reserves V21) |
| 16 + `n` | to the size | zero bytes |

The padded sizes are those of version 1 (1 024, 13 312, 62 464 and 258 048 bytes), so the stored blob length still
depends only on the bucket and the message type (spec §4.5, §4.8); the payload room of each size shrinks by 11 bytes, to
1 008, 13 296, 62 448 and 258 032 bytes (`padding::MAX_RATCHET_PAYLOAD_BYTES`). The one writer of the header is
`padding::ratchet_header`, with `padding::ratchet_padded_size` for the size; a plaintext built inside a `SecretPayload`
(the linking reply, a message that carries a write grant) writes that header, never one by hand. **Write grants
(ADR 0021 §2.5, way 1):** a grant is a record of the payload, so it sits at offset 16 or later and never in the first
block; every grant byte comes after the fresh block, so two restored sends of one text and one grant share no grant
block either, and a grant-only message (at most 335 payload bytes) still fits the 1 024-byte size of the 4 KiB bucket.
**Reader rule (canonical):** `padding::unpad_ratchet` checks, in this order, that the size is one of the padded sizes
(before any byte is read), that byte 0 is `0x02` (version 1 is refused, `PaddingError::UnknownVersion`, and so is any
other value), that the length fits after offset 16, that every byte after the payload is zero, and that the size is the
smallest that holds 16 + `n` bytes; it never reads or checks bytes 5 to 16, so any value, all zero included, is
accepted. `padding::unpad_session_start` accepts version 1 only. One payload therefore has one encoding up to the fresh
bytes. That freedom is allowed only because nothing hashes, signs, identifies or deduplicates a padded plaintext (the
libsignal MAC covers the ciphertext, the `Put` digest of ADR 0021 covers the stored blob, which is meant to differ, and
the history id of ADR 0013 row 22 binds the history plaintext, not this one): **any later hash, signature, identifier
or deduplication takes the unpadded payload, never the padded plaintext.** The version byte is a version carrier
(ADR 0012 §2.2, V22).

*Decrypt-then-bind.* `Session::accept_from_device` needs the sender's `RemoteDevice`, and under B the `DeviceList`
that yields it is inside the ciphertext. The steps, split by crate (ADR 0004: `crypto` ← `core` ← `sdk`, so `crypto`
cannot depend on `core`, and the padding and the frame live in `core`):

- **`pigeon-crypto`** owns only the **unbound first-message type** and **`bind`** (steps 3 and 5), plus the record
  verifiers it already has (`VerifiedDeviceList`, the `IdentityDoc` verifier, `active_device`). It never unpads and
  never parses the frame. **Plaintext release rule**: before `bind` the unbound type only
  **lends** the padded plaintext, `untrusted_plaintext() -> &[u8]`, so core can unpad and parse the frame and the sdk
  can verify the records and read the binding (the `DeviceList` that yields the `RemoteDevice` is inside it); nothing
  read through the loan is shown, stored or acted on except that verification. The **owned** plaintext
  (`Zeroizing<Vec<u8>>`) is released only by `bind`, which consumes the unbound type; a dropped unbound type wipes it.
  **The open writes only copies:** the open runs on copies of every libsignal store it writes, the session record
  (step 3), the identity store (`message_decrypt_prekey` calls `save_identity` after decrypting) and the prekey stores
  (borrowed, PS-163), so it changes no stored session or identity record, and only the commit of a bound message
  (step 6) stores the copies. A refused message stores none of them; its own transaction (step 6) stores only the
  contact with what the stale step learned and deletes the session rows of the keys that contact newly revokes.
- **`pigeon-core`** owns the **unpad** (`padding.rs`, `unpad_session_start`, padding version 1) and the **frame parse** (a new module next to
  `padding.rs` and `envelope.rs`), and the inbox flow that calls crypto's unbound open, unpads, parses and calls `bind`
  (steps 1, 2 and the parse of step 4).
- **`pigeon-sdk`** owns the **record verification by the contact rules** (`contacts::accept`, the code behind
  `Profile::accept_contact`, which calls crypto's verifiers) and the **one transaction** of step 6. Core receives the
  verified `RemoteDevice` from the sdk through a port (a callback or a two-phase open) and passes it to `bind`; it
  never verifies a record itself.

1. The claimed account is the hash of the envelope's identity key; the device id is the envelope's.
2. A `SignalMessage` (not session-starting) decrypts under the stored record of the active holder of the claimed id,
   as today. **Every `PreKeySignalMessage` goes through steps 3 to 6**, also from a held contact whose id has
   an active holder: it may start a new state in a held record, and only a verified binding may put one there.
3. Crypto opens the message into an **unbound first message**: a type that holds the plaintext and the new or
   continued session state, can only be bound or dropped, is never stored and never encrypts. It is opened on a
   **copy** of the stored record of the provisional holder (the active holder of the claimed id in the list held
   before this message), or on an empty record when there is none, so a repeated session-starting message finds its
   own state. The held prekeys are borrowed as now (PS-163): nothing is spent.
4. Unpad, parse the frame (binding signature, records, payload) and verify the records by the contact rules of
   `Profile::accept_contact`. This step writes nothing: it returns the contact the records make and whether the stale
   step (merge list, point 6.2) learned a revocation, and step 6 stores what it learned, also when the message is
   refused. The `IdentityDoc` key must be the identity key of the envelope and of the `PreKeySignalMessage` libsignal
   authenticated. Then `active_device(id)` on the result (the held list joined with, or taught by, the attached one).
5. `bind(remote, binding)` refuses unless the account and id are the provisional ones and the CB1 binding verifies
   under `remote`'s key (CB1 rule V1 to V4 below). If `remote` is not the provisional holder (the attached list changed
   the holder), crypto opens the same message again on a copy of `remote`'s stored record (or an empty one): libsignal
   `b2a5c30` has no public way to move a state from one record into another (`promote_state` is `pub(crate)`), and the
   prekeys are still only borrowed. The result is the record for `device_address(account, key)`, with the provenance
   byte of CB1 rule R2.
6. One SQLCipher transaction stores the contact, the spent one-time prekey and (once sessions are stored) the record,
   replacing the stored one; only then is the plaintext handed out (the PS-433 order). A failure in 3 to 5 drops the
   plaintext and the copy, spends no prekey and stores no session record; a refused message is not shown or
   acknowledged. A refused message stores one thing, **what the stale step learned**: a first message may be the only
   carrier of a revocation (a list below the held one, or a fork of it, may never be served again), and a client
   refuses a key from the commit of the first verified list that revokes it, whatever its version (merge list, points
   6.1 and 6.8). So when the stale step of step 4 learned a revocation, the contact step 4 made is stored, when step 4
   or 5 refuses the message (a fork that taught, a refused `IdentityDoc` next to a list that taught, no active
   holder, a failed CB1 binding), or the commit of a bound message refuses it (its one-time prekey already spent, a
   store error, a swap lost to another handle), in a transaction of its own: a compare-and-swap against the contact
   record read at the start, no prekey spent, no session written, and the session rows of the keys that list newly
   revoked deleted in the same transaction (merge list, point 6.5). That contact is the held list with only the
   learned tombstones (point 6.2: no listed key, no id and no version of the stale list); a newer attached
   `IdentityDoc` that verified is stored with it, and only with it. Nothing else of a refused message is stored: not
   a newer list it would have joined, and nothing at all when the stale step taught nothing (an identical or lower
   list, a fork that revokes nothing new, a `DeviceList` that fails verification), or when step 3 or the unpad and
   parse of step 4 fails. The store runs for every refusal of the commit, also when the commit lost a swap to another
   handle (another blob may have spent the same one-time prekey, so the retry of the round would fail at step 3
   before anything is learned again). A store that loses its own swap reads the contact again and accepts the
   attached records again against it, at most as many times as the open is attempted (`OPEN_ATTEMPTS`, 3): a
   revocation another handle stored in the meantime makes that acceptance teach nothing, which ends it. Only a store
   whose swap is lost on every one of those attempts stores nothing (a writer that changes the contact between every
   read and write); the open then returns the error of the commit and the revocation is not kept.

This is the "otherwise right after" case of point 6.5: the decryption runs before the device is known, and the session it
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
  id; 258 bytes per network id of 255 bytes, so the exact encoded maximum is 5 404 + 64 x 258 = **21 916 bytes, about 21.4 KiB** at 64 of them. The compile-time bound `MAX_IDENTITY_DOC_ENCODED` (22 550 bytes, `crates/proto/src/identity_records/limits.rs`) is looser on purpose (it allows generous protobuf framing per field); it is a bound, not a measurement.
- `DeviceList`: 3 414 bytes plus 39 per listed entry (41 per revoked one): **3 492 bytes** with two listed devices;
  about 44.3 KiB at 1 024 entries.
- **Records with one 8-byte network id and two devices: 8 906 bytes, about 8.7 KiB; about 8.8 KiB with the frame.** The frame adds 73 bytes (version
  byte, 64-byte binding, two 4-byte lengths), so the frame without its payload is 8 979 bytes.
- The 16 KiB bucket has 13 307 bytes of payload room (13 312 bytes of padded plaintext, `PADDED_PLAINTEXT_BYTES[1]`,
  minus the 5-byte padding header): **4 328 bytes, about 4.2 KiB, are left for the message payload.** The frame alone
  passes the bucket at about 108 (all revoked) to 113 (all listed) device entries with one short network id, or at 17
  network ids of 255 bytes with two devices; at the caps (about 65.7 KiB) it passes the 64 KiB bucket too.
- **Never below 16 KiB** holds by construction: the records alone (more than 8 KiB: the ML-DSA-65 key and the two ML-DSA-65 signatures take 8 579 encoded bytes) are larger than the 1 024
  bytes of padded plaintext of the 4 KiB bucket (`padding.rs`, `PADDED_PLAINTEXT_BYTES[0]`), so `padding::pad_session_start`
  would never pick it even without its 16 KiB floor. Test (PS-482): `a_session_starting_frame_never_pads_below_the_16_kib_bucket`.

The overflow rule is Q2, decided above: a larger frame goes in the smallest bucket that holds it, at the caps the
256 KiB bucket (spec §4.5).

*Reply session (why CB1 ships in v1, Q3).* The provenance rule alone makes every session one-way: no DH ratchet or
SPQR step ever runs, so post-compromise security is lost (spec §1 promises the Triple Ratchet with SPQR), every message
is a `PreKeySignalMessage` carrying the records in the 16 KiB bucket or larger, and each reply fetches a bundle and
spends a one-time prekey. Device-bound senders get CB1 with PS-481 to PS-484; the account-only skeleton path has no
device key, so it keeps the in-memory provenance rule of PS-438 until the removal slice.

**The bound reply session CB1 (PS-488).** Status: **Accepted (2026-10-24; independent security review PS-490, spike
PS-489). Custom construction (CW1): the review was by a reviewer who is not its author; no CRITICAL, HIGH or MEDIUM
finding is open, and its LOW findings are applied below.** Primitives:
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
  (`CurvePublicKey::from_libsignal_key`, the canonical parser of ADR 0001 §2.9 [A2] and PS-785) before it is used. A base key libsignal generates is the product of
  a clamped scalar and the base point, so it is always canonical and an honest initiator is never refused.
- V3. The responder rebuilds the 190 bytes: the initiator account is the hash of the envelope's identity key (equal to
  the `IdentityDoc`'s and to the `PreKeySignalMessage`'s, step 4); the initiator device id is the envelope's; the
  initiator device key is the key of the `RemoteDevice` given to `bind` (the active holder of that id in the verified,
  joined list); the responder fields are its own `AccountId`, device id and device key; `base_key` comes from V2. A
  binding made for another responder, another responder device or another session state therefore fails the
  signature check; no separate field comparison is needed.
- V4. `DeviceAuthPublicKey::verify` of the rebuilt bytes under the `RemoteDevice` key. Any failure in V1 to V4 drops
  the plaintext and the record copy, spends no prekey and stores no session record, and the message is neither shown
  nor acknowledged; only what the stale step of step 4 learned is stored, as step 6 says. After a success the signature
  is discarded at once: never stored, forwarded or logged ("Deniability of contact" below).
- V5. The binding is checked on **every** `PreKeySignalMessage`, also one that continues a state already in the
  record: one rule and one code path, for one verification.

*Record rules (PS-483, PS-484).*

- R1. **One libsignal record per device address**, `device_address(account, key)` (decision S2), holding every state of
  that device: the ones started here and the ones bound by CB1 (provenance rule above). A state enters a stored record
  only through `initiate_to_device_with_registration_id`, `Session::start_new_state` (a new state from a verified
  bundle in the record a session already holds, R2 and R4) or a successful `bind`, and a stored
  record changes only in a commit transaction. The **current state can move back**: when a delayed session-starting message of an archived
  state commits after V5, libsignal makes that state current again, the responder's next send follows it, and the
  initiator opens it through its archived state (PS-489 E4.4, E4.5). This is sound, since every state was bound at its
  own first message, and is the delivery-order behaviour of Signal itself (replay, below).
- R2. **The provenance byte**, stored with the record in its opaque export. Layout: provenance (1) || device id (1) ||
  device address name (129) || libsignal record; the address field must equal the row's address, and the libsignal
  record must re-encode to the same bytes. Closed list, in the sense of the kind-byte
  rules of 2.1: `0x01` **bound, not confirmed** (made by `bind`; may not send yet); `0x02` **send-ready** (started here
  from a verified bundle, or bound and then confirmed by R3). Import refuses a missing byte or any other value, and a
  refused import counts as no record (the next send starts from a bundle). The byte only moves from `0x01` to `0x02`:
  when R3 confirms, or when this client starts a state in that record from a verified bundle. A bound state that
  enters a `0x02` record leaves it `0x02` (same key, same address, already confirmed). Nothing moves it back: the record
  of a revoked key is deleted (point 6.5), not downgraded. **Simultaneous initiation:** when both devices start a
  session at once, each side's record is already `0x02` (each started its own state from a verified bundle at the
  address named by the peer's device key hash) and the peer-started state it then binds enters a `0x02` record and
  stays `0x02`, so the first send on that peer-started state needs no R3 fetch. The side whose next message goes out
  first picks the state; the peer opens it through its archived state, and with both sending at once the pair settles
  after one more round (PS-489 E8.3 to E8.5); no new rule is needed.
- R3. **When an inbound-created session may send (confirmation).** Before the first send on a `0x01` record, the client
  fetches the initiator account's `DeviceList` from **the nodes a bundle fetch for that device would ask** (the same
  node set as the provenance rule, so one stale node cannot confirm alone) and passes every answer through the join or the stale step
  (point 6.1). When the fetch completes (every node asked has answered with a list, answered not found, or timed out),
  the client reads the active holder of the record's id in the list the join and the stale step leave, and decides in this
  order. **Another holder:** if that holder is not the record's key (revoked, standby, or the id reused), whichever answer
  taught it, nothing is sent to that key (the record of a revoked key is deleted by point 6.5; a standby key gets no send,
  because a send goes only to `active_device`) and the queued copy for that device is dropped, never sent to another
  device. **Confirmation:** otherwise, if at least one answer was a list that verified and is now the held list (a higher
  version, joined, or the same bytes as the held list) and no answer was an equal-version fork of it, the byte becomes
  `0x02` in the same transaction as the list update and the queued message goes out. **No confirmation:** in every other
  case (no answer, not found, a list that does not verify, a fork, a list older than the held one) the byte stays `0x01`
  and the message stays queued like any send while offline; what the answers taught is stored. Only a served list
  confirms: reading the holder from the held list after answers that taught nothing would let the list attached to the
  first message confirm itself (SL-RULE483 F2; spec section 4.5). No timeout moves the byte: while every node asked lacks
  the list or is behind the held one, the responder cannot reply. Why: the attached list is only as fresh as the
  initiator's own view, so a revoked device that never learned its revocation presents itself as active to a responder
  that has never seen the account; the fetch closes that gap exactly as the bundle fetch of the provenance rule did (a
  node serves no bundle for a revoked key). A node that hides the list costs availability only, and a node that serves the stale list the initiator holds
  still confirms: the fetch protects against honest staleness, not against a lying node (that is the timing limit of
  point 8).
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
  4): the id has another active holder or none, so V4 fails or `active_device` refuses. The message is refused: no prekey is spent and no session is stored. Only a
  revocation the stale step learned from the attached list (a list at or below the held version) is stored, as step 6
  says (merge list, point 6.8); a newer attached list that revokes the key is not kept, and when the held list already
  revokes the key and the attached list teaches nothing new, nothing is stored.
- A newer `DeviceList` in the frame is joined before `active_device` (step 4): a newly linked device is accepted at
  once under a reused id, and its revoked predecessor is refused.
- A key revoked after bind: point 6.5 deletes its record (whatever the byte) and its queued copies in the transaction
  that learns the revocation, and refuses its messages; at start-up the records of keys held revoked are deleted.
- A key that becomes standby gets no send (R4 goes through `active_device`) and its messages are refused (point 6.5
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

*Who learns what under CB1.* One-way sessions (the provenance rule alone) are rejected (Q3); the table states what CB1
gives each actor.

| Actor | Under CB1 |
|---|---|
| Initiator device | Signs one binding per session-starting message; after the first reply its session is two-way and later messages are `SignalMessage`s without records |
| Responder device | Verifies the binding; after one `DeviceList` fetch (R3) replies on the same session: no bundle, no one-time prekey, no records |
| Revoked earlier holder of a reused id, or any device that holds the identity key but not the claimed device key | Its first message is refused (V4) |
| Seed holder | As without CB1: it can add a key of its own to a signed `DeviceList` and bind with it (ADR 0014 §2.4) |
| Recipient mailbox node, replica nodes | Session-starting blobs are at least 16 KiB and later ones use their own bucket (4 KiB for a short message): the node learns which blobs start a session, which the clear sender header and the timing already suggest. The binding is inside the encryption |
| Node serving fetches | One `DeviceList` fetch per record in state `0x01` (once per new device address bound by CB1) (this IP is interested in that account); no bundle fetch for the reply |
| Swarm readers | Nothing new |
| Wire observers | As the mailbox node: session starts are larger than later messages |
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
  initiator never saw only through R3 or a later list. A bound state that enters a `0x02` record gets no new fetch
  (R2). A device whose key was revoked and that the responder does not yet know is revoked can start a new state and
  receive the responder's next send, grants included, until the first verified list that revokes the key reaches the
  responder (point 8). This adds nothing to what the responder's current state in that record already exposes, except
  for an honest stale device that lost its record, or a seed holder (out of scope). Attacker cost: holding the device
  authentication key and one PQXDH initiation. LOW; pinned by test
  `a_revoked_key_cannot_bind_a_new_state_into_its_send_ready_record`. User sign-off 2026-11-01.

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
  The call-signal path (ADR 0015 §2.4) never creates a session. **The linking provisioning is not an exemption
  (ADR 0025).** It is a session-starting
  message of this section, with the first-message frame and a CB1 binding, from an existing device to the new device's
  temporary identity (spec §3.2, ADR 0021 §2.7, ADR 0025 §2.8). Its rules:
  - **The verified linking target.** I1 binds only a state started from a verified remote device. The temporary
    identity has no `DeviceList`, so its target is a **verified linking target** that `pigeon-crypto` builds only from
    a `VerifiedLinkingBundle` (ADR 0025 §2.6.2): the temporary `AccountId` derived from the bundle's identity key,
    device id 1, the temporary device key, the registration id and the two prekeys, after the existing device matched
    the code's fingerprint and `AccountId` and the user passed the check code and the gate (ADR 0025 §2.7). It is the
    only target without a `DeviceList`; no other such constructor exists or may be added, and no generic own-account
    bypass of `bind` exists or may be added.
  - **Existing device (initiator).** I1 to I4 apply with the verified linking target in place of the `RemoteDevice`.
    The state is send-ready (`0x02`: started here from a verified bundle). The device sends exactly one message on it,
    the provisioning, and accepts exactly one `SignalMessage` from it, the step-3 reply (ADR 0025 §2.8.4); while the
    linking is pending, it never accepts a `PreKeySignalMessage` for that address on the pending-linking temporary
    record or in the normal inbox. After the pending state ended, that address is an ordinary unknown sender under the
    rules of this section (ADR 0025 §2.8.4 A1). The record is held **in memory only**, in the pending-linking
    state of ADR 0025 §2.8.4, never in the session store and never exported, and it is deleted when the linking ends
    (reply applied, refusal, cancel, timeout or restart).
  - **New device (responder).** Decrypt-then-bind (steps 2 to 6, V1 to V5) with the temporary identity, the temporary
    device key and the temporary prekeys as the receiver; the bound state is `0x01`. Before its one send (the step-3
    reply) R3 runs: the device fetches the initiator account's `DeviceList` (the account is known from the provisioned
    seed) from the nodes a bundle fetch for that device would ask, and sends only if the initiator's key is still the
    active holder of its id; then the byte becomes `0x02`. The record lives in memory only and is wiped with the other
    temporary values (ADR 0025 §2.1). After the reply it never sends again.
  - **Padding.** The provisioning frame is padded to exactly the 256 KiB bucket (ADR 0025 LV8), a **named exception to
    the Q2 rule** of this section (a frame goes in the smallest bucket that holds it, never below 16 KiB),
    **confirmed by the user on 2026-10-25** (ADR 0025 LV8); Q2 still governs every other first message.

  So V5 ("every `PreKeySignalMessage` binds") covers every message that reaches a session, the provisioning included. The account-only constructors (`Session::accept`,
  `Session::initiate_with_registration_id`) have no device key and no provenance byte, so they are never exported;
  until the removal slice, the in-memory provenance rule of PS-438 keeps an account-only inbound session from sending.
  Outbound: a binding is made only for a state this device started (I1) and checked against the sealed output (I3).
  **The exemption is private to its two constructors.** The addressing form (device-bound, or account-only) is a
  private field of `GuardedSessions`, the session's libsignal store, in `crates/crypto/src/session/addressing.rs`. That file
  also holds the only function that sets the account-only form (`opted_out_of_the_guard`) and the two constructors that call it,
  `accept_account_only` and `initiate_account_only`, to which `Session::accept` and `Session::initiate_with_registration_id`
  forward. The form is a variant of a private enum; `GuardedSessions` has no `Clone` or `Copy`. No other module of the crate can
  build, read or change the form. Because the form sits inside the store, code of the session module that holds two sessions
  can move a whole store with its form (`std::mem::swap` of the `sessions` fields), never the form alone. The form belongs to
  the store, not to a record: `store_session` can copy a record into another store, which keeps its own form (behaviour test
  `swapping_the_session_stores_moves_the_exemption_with_its_store`). A dependent
  crate cannot name the type (compile-fail case `session_addressing_is_not_nameable`). A third opt-out is an edit of
  `addressing.rs`, and the guard behaviour tests (`session/guard_tests.rs`) judge the result: a device-bound session refuses an
  unbound start and an unbound `PreKeySignalMessage`.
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

*Spike and vectors (PS-489).* On the crypto facade at `b2a5c30` the spike confirms: the base key read before the
first `encrypt` equals the sealed `PreKeySignalMessage`'s; a second open of one message on another record copy with
borrowed prekeys; promotion on a copy leaves the stored record untouched; two-way traffic after bind; timings; the
session-starting predicate `SessionRecord::get_kyber_ciphertext()` returns `Some` exactly until a reply decrypts (I1);
the stale unacknowledged start (`message_encrypt` gives `SessionNotFound` past `MAX_UNACKNOWLEDGED_SESSION_AGE`, 30
days, and R4 then starts from a bundle; tested with an injected `now`, and `has_usable_sender_chain(now, NotStale)` is
true at start plus 30 days and false one second later, so step one refuses before signing); and simultaneous
initiation (both sides start, each binds the other's state, both converge on one two-way session). Frozen vectors with
a generator and an independent oracle under `internal/adr-vectors/0011/` (the oracle rebuilds the 190 bytes and
verifies the `XEdDSA` signature without libsignal: Montgomery key to Edwards form with the signature's sign bit, then
an Ed25519 check), frozen by PS-489 in `docs/adr/vectors/0011-session-binding-v1.json`.

*Dependency on ADR 0021 (PS-486).* CB1 signs with, and names, device authentication keys only, never a mailbox key, so
a separate mailbox key does not change it. Every device-key signing domain ADR 0021 adds must be prefix-free against
`pigeon.session-binding.v1` (the registry tests enforce it). A write grant rides on a bound and send-ready session (provenance
`0x02`, R2 and R4; ADR 0021 §2.5).

*Session persistence (decision, PS-477; record layout PS-488).* Without stored sessions a send starts a new PQXDH
session for every message and spends a one-time prekey each time (10 an hour per requester, spec §4.5), and a receiver
that restarts loses its inbound sessions, so a later message of the same session does not open (it names the one-time
prekey that was already spent). So the device-bound path stores one record per device address with its provenance byte
(CB1 rules R1 and R2), and a send reuses its session (`Profile::seal_for_device`, `crates/sdk/src/profile/device_send.rs`);
the account-only path (`Messenger::send`, `Inbox::open`) still starts a session per message and keeps its sessions in
memory until PS-438 removes it. Deleting the records of a revoked key in the transaction that learns the revocation
(point 6.5) is PS-348 (`planning/tasks.yaml`).

*Review checklist (security-lead rules), for B and decrypt-then-bind.*

- **DoS cost before rejection.** A `Put` into a contact mailbox carries a signature by the write key that every node
  checks before it stores the blob (ADR 0021 §2.5; `crates/node/src/mailbox_v1/write.rs`, `WriteService::put`, step 6,
  at the same cost for an unknown mailbox), and a stranger's first message reaches the receiver only through the intro queue,
  one blob per single-use ticket, under the ticket and rate limits and the separate intro budget of spec §4.5 (ADR 0021
  §2.7). A mailbox id alone lets nobody store anything. Per admitted blob the receiver pays: the envelope decode; a
  libsignal parse; a PQXDH decapsulation (Kyber1024 and X25519) only if the message names prekeys it holds; the unpad;
  a frame and record decode bounded by the plaintext; then at most two `XEdDSA` and two ML-DSA-65 verifications, the
  classical one first. The attacker pays a PQXDH initiation with any identity key and the public bundle. Bounded by the
  write-key holders (contacts), the intro tickets and their limits, the intro budget and the quota (spec §4.5, ADR 0021). A held contact's identical records cost no signature. A would verify
  first and then decrypt, for the same total. LOW, accepted.
- **Bypass paths.** Two paths deliver a first message to a device: the `Put` into a contact mailbox (write proof, ADR
  0021 §2.5) and the intro queue read by `ReadIntro` (ADR 0021 §2.7); both end in the same decrypt-then-bind step. The
  linking provisioning to a temporary identity reaches the same decrypt-then-bind step on the new device, sent to a
  verified linking target (bypass bullet above, ADR 0025); only the linking flow holds that target. The call-signal path (ADR 0015
  §2.4) accepts a signal only under an existing session, so it never creates a session or carries records; that must
  stay so. Bridges never copy mailboxes (spec §4.7). On the outbound side a sender can attach only records its account
  signed: the receiver checks that the `IdentityDoc` key is the one libsignal authenticated.
- **Revocation timing.** The attached `DeviceList` is as fresh as the sender's view, so a receiver without the contact
  cannot refuse a key revoked in a list it has never seen. Under CB1 (v1) the first reply on a bound session waits for
  the `DeviceList` fetch of rule R3, and a reply that starts a new session goes through a bundle fetch, for which a node
  serves no bundle of a key revoked in its join. Messages shown before the revocation was learned stay (point 6.5).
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
   swarm node that withholds a one-time prekey lowers the initial message to the no-one-time-prekey case of PQXDH; one
   that swaps it for its own makes the first message undeliverable (ADR 0014 §2.6); it learns no key in either case.
   Signing every bundle publication with the identity would put a 3.3 KB dual signature on every one-time-prekey refill
   and bring the identity key into a hot path for this.

So no domain is registered for it, and the identity key keeps signing only the messages of 2.2 and 2.3 (b).

### 2.7 Governance log: spine, epochs and fork choice with finality (PS-542)

Status: **Accepted as a design** (2026-10-29). Custom construction: spec §4.6 marks the governance log for external
review, and that **external review is still pending**. PS-042 builds it. Finding **G1**, at the end of this section, is
resolved by design (option B: finality witnessed by member nodes, producer decision 2026-10-25), which PS-042 also
builds. The design is ADR 0024, which amends this section
(`docs/adr/0024-witnessed-governance-finality.md`, Proposed; witness quorum decided as `floor(2n / 3) + 1`, ADR 0024 Q-W1).

**Amended by ADR 0024.** Where this section and ADR 0024 differ, ADR 0024 applies. In particular (ADR
0024 §2.17): "canonical head" means the provisional head of ADR 0024 §2.7, and the order O1 to O5 below decides only
where no witness's head lies; "final" means final under ADR 0024 §2.5 (votes of member nodes with witness status); the
membership gate takes additions at finality and removals at once, join bundles are delivered at finality and a new
`pnet` key is used from finality (V7 as amended by ADR 0024 §2.10); S5 stays a validity rule and is narrowed through
the witnesses (ADR 0024 §2.9); checkpoint item kind `0x03` (admission with witness status), the spine operation *grant
witness status* and the V2 checks "at least one witness" and "at most `MAX_WITNESSES` witnesses" in the state after
each entry are added (ADR 0024 §2.3, ADR 0024 §2.16); the height vote records, kept
competitors and incomplete messages below the last final entry are pruned (ADR 0024 §2.15); test 1 f is ADR 0024 test
W1, and tests 14, 16 and 17 hold when no witness has voted at that height; tests 1 a and 2 a hold as written only
without witness information (their witness outcome is ADR 0024 test W6 e). **Which seals a node keeps, and when it
drops one** (V3, S1, the seal bound and the side-entry bound below), is stated once, in ADR 0024 §2.9, "Seal keeping".
S4's refusal is decided by the checkpoint's epoch state: a seal held for the witnesses is no reason to
refuse a checkpoint whose parent is the client's head (ADR 0024 §2.9, test W6 f). A complete entry left
out for a seal does not block a move under R3 (ADR 0024 §2.11, test W27). The requirements on PS-552
are answered in ADR 0024 section 11.

**Why the earlier rules fail.** ADR 0022 §2.8 item 3 put every governance entry on one hash chain, including the
entries below majority (a threshold-1 admission and the *administrator sealed* entry); it held entries at older
positions as candidate siblings, counted a sibling without the sealed administrator's approval, and broke ties by the
lower entry hash. The independent review PS-528 (finding F1) showed that an eligible appender then undoes the last
operation that needed the sealed administrator's vote:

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
random bytes and ML-DSA-65 signs in hedged mode, so every re-signature and every new seal is a new byte string.

**Principle.** An entry below majority never takes a position in the chain. The operations that need a majority form
the chain, called the **spine**. Admissions and seals are **side entries**: each belongs to the interval between two
spine entries (an **epoch**) and is folded into the spine only by the next majority-signed entry, which lists it. So
no side entry, arriving in any order at any node, can change the position or the validity of a spine entry, and
nothing in the fork choice is computed over a signature.

#### Terms

- **State after a spine entry**: the administrator set (with the two pinned public keys of each administrator), the
  policy and the members (spec §4.6).
- **Spine entry**: an operation of a majority kind: change administrators, expel a node, rotate the key, change the
  policy, and **checkpoint**, a new kind whose only effect is its checkpoint list (below). Its **height** is its
  parent's plus one. The genesis entry (network creation; contents fixed by PS-042) has height 0.
- **Epoch of a spine entry `P`**: the interval after `P` and before any child of `P`. `P` is the **anchor** of the
  admissions made in it.
- **Side entry**: an **admission** (every admission, whatever its threshold) or an **administrator seal**: the
  `AccountSeal` record of ADR 0022 §2.1 itself, 3 412 canonical bytes, with no wrapper, no position and no appender.
- **Entry id**: `SHA-256(signed message)`, over the signed message rebuilt by the verifier (2.1), never over a
  signature. The signed message starts with the domain, so the id is separated from every other Pigeon hash input.
- **Canonical head**: the last entry of the canonical spine (fork choice, below). **Open epoch**: the epoch of the
  canonical head.

#### Signed messages

Every governance message is signed by administrators' identity keys under `pigeon.governance-op.v1`, dual (`XEdDSA`
and ML-DSA-65 with the domain as context, ADR 0012 §2.8), and follows the kind-byte rules of 2.1:

```text
spine entry = "pigeon.governance-op.v1" || u8 kind || u8 len(network_id) || network_id
              || previous spine entry id (32)
              || u16 count (BE) || count x (u8 item kind || item key (32))      -- the checkpoint
              || canonical operation bytes

admission   = "pigeon.governance-op.v1" || u8 kind (admit) || u8 len(network_id) || network_id
              || anchor: id of the spine entry of its epoch (32)
              || canonical admission bytes
```

- The **checkpoint** lists the side entries of the parent's epoch that this spine entry folds in. Item kind `0x01` is
  an admission, keyed by its entry id; item kind `0x02` is a seal, keyed by the sealed `account_id`. Items are strictly
  ascending by (kind, key), with no duplicates; the verifier rebuilds the list and compares (2.1).
- `network_id` carries a one-byte length (PS-528 F12), so one value has one encoding.
- An **approval of an admission** is (approver `account_id`, `XEdDSA` signature, ML-DSA-65 signature) over the signed
  message. An **approval of a spine entry** is (approver `account_id`, `u16 round`, `XEdDSA` signature, ML-DSA-65
  signature) over `signed message || u16 round (BE)`: the round orders one approver's own votes at one height (fork
  choice, R1 to R4) and is not part of the entry id. The verifier rebuilds these bytes too: the signed message has
  exactly one length (2.1), so the two trailing bytes are unambiguous.
- The approvals of an entry are a set keyed by approver: copies of one message received from different peers merge,
  approvals of one spine message given in different rounds combine (validity counts distinct approvers), a second
  approval by the same approver with other signature bytes is redundant, and neither the id nor the position of an
  entry depends on which copies a node received.
- Approvals verify only under the two public keys that the log pinned when it added that administrator (PS-528 F13),
  and a seal verifies under the same pinned keys (ADR 0022 §2.1, "Which keys verify").
- PS-042 fixes the kind values, the operation and admission bytes (an admission names the node's canonical
  per-network PeerId, ADR 0003 §3.3 rule 6, and its owner account) and the genesis entry (previous id of 32 zero bytes,
  empty checkpoint). No new signing domain is needed.

#### Validity

- **V1. State after a spine entry `E` with parent `P`**: start from the state after `P`; apply `E`'s checkpoint
  (listed seals remove their administrators, then listed admissions add their nodes); then apply `E`'s operation.
- **V2. A spine entry is valid** if and only if: its parent is a valid spine entry; every checkpoint item is a side
  entry valid in `P`'s epoch, with the checkpoint's seals as that epoch's seal set (V4, V5, S2); no two listed
  admissions name the same PeerId; its operation is valid in the state of V1 before the operation; and its approvals,
  from distinct administrators of that state (an administrator whose seal the checkpoint lists does not count), meet
  the threshold of its kind under the policy after `P`, counted over the administrators that remain after the
  checkpoint. A spine entry is never judged again because of anything other than its ancestors and its own checkpoint.
- **V3. The open epoch's seal set** is the set of valid seals a node keeps whose account is an administrator after the
  canonical head (the **pending** seals). Which seals a node keeps, and when it drops one, is ADR 0024 §2.9 ("Seal
  keeping"), which also says what a kept seal that is not pending is for.
- **V4. An admission is valid in the epoch of `P`** if and only if it is **complete** and **not in conflict**.
  *Complete*: its anchor is `P`'s id; its PeerId is canonical and not a member after `P`; and its approvals from
  **eligible** administrators (administrators after `P` whose seal is not in the epoch's seal set) meet the admission
  threshold of the policy after `P`. Re-admitting a PeerId that the log expelled, or a node whose owner account owned
  an expelled node, needs approvals from more than half of the **eligible** administrators, whatever the admission
  threshold (with administrators `{A, B, C}` and the seals of `A` and `C` in the epoch, `B` alone). *In conflict*:
  another complete admission of that epoch, with a different entry id, names the same PeerId; both are then void,
  whichever arrived first. Completeness is decided first and without the conflict rule, so an admission that is not
  complete (unapproved, below its threshold, approved by a sealed key) never voids another one: a gated peer cannot
  cancel an honest join by sending a forged or unapproved admission of the same PeerId.
- **V5. A seal is valid in an epoch** if and only if it is canonical (ADR 0022 §2.1) and verifies under the pinned keys
  of an administrator of that epoch's state. A seal carries no anchor: a seal that is not listed when an epoch closes
  is pending in the next one, and it never expires.
- **V6. Side entries of a closed epoch that its closing spine entry did not list are void.** They are never candidates
  again. An admission must be approved again under the new anchor; a seal stays pending (V5).
- **V7. Provisional state** (what the membership gate of ADR 0003 §3.3 and the screens use): the state after the
  canonical head, then the open epoch's valid seals, then its valid admissions. Its side part is provisional: a side
  entry can still be voided (V4, V6, S2) until a final spine entry lists it, and the gate re-check (ADR 0003 §3.3
  rule 8) closes the connections of a node whose admission is voided. Its spine part is provisional too until the head
  is final under PS-552: after an equivocation, a move (R3) or a stolen key, the order below can change the canonical
  head, and with it the members and the key rotations applied. What the gate and the key rotations do on a branch that
  loses is answered by ADR 0024 (§2.10; requirement 1 of its section 11).

#### Fork choice

- **Side entries never compete with spine entries.** An admission belongs to the epoch of its anchor and a seal to
  whichever epoch is open; neither occupies a height. The only choice is between spine entries with the same parent.
- **Votes, rounds and progress** (client rules for PS-042 and for every administration surface: UI, CLI, SDK; no
  timer, no clock):
  - **R1. One vote per round.** An administrator approves spine messages only at its canonical head, at most one
    message per (height, round), with rounds strictly increasing per height in its own record (R4); the round is a
    `u16`, and a client never signs past 65 535 at one height. Its **latest vote** at a height is its approval with the
    highest round.
  - **R2. Versions.** A new version of the same operation, whose checkpoint is a superset of every version the
    administrator approved before at that height, is approved in a higher round, automatically, while the
    administrator knows no complete version of it. It never applies across the relief of R3 (ADR 0024 §2.11).
  - **R3. Moving a vote (the progress rule).** An administrator may approve a different message at a height where it
    already voted, in a higher round, only while it knows no entry at that height that met its threshold. Moving to a
    different operation needs its user's approval (consent is per operation); the client shows the split as soon as it
    holds approvals for two different operations at its head height and none of them is complete, so that the
    administrators can join one. A move is automatic only in three cases: a new version (R2), leaving an automatic
    checkpoint approval (S4) for the operation its user approves, and leaving a complete entry left out for a seal
    for S4's checkpoint that lists that seal (the relief below, ADR 0024 §2.11). The earlier approval is never withdrawn and stays
    valid: a move gives progress, and the order below decides if both messages complete. Example: of `{A, B, C}`, `B`
    votes `Q1`, `C` votes `Q2`, `A` abstains or is offline; `C`'s user joins `Q1` in a higher round and `Q1` completes
    with `B`; if `A` later completes `Q2` with `C`'s earlier approval, `Q1` stays canonical because `C`'s latest vote is
    `Q1` (O2). **Relief** (ADR 0024 §2.11): a complete entry left out for a seal that the client holds,
    which is not the provisional head and whose justification the client does not know, does not count for this
    rule, for R4 or as an open proposal for S4; ADR 0024 §2.11 states the conditions, where the freed vote may move
    and why it is safe. Otherwise a seal that beats an entry an honest administrator approved freezes governance.
  - **R4. The vote record and the check before voting.** The client records its votes per network, height and round in
    its account state, so that its devices share it, and before voting it asks its gateway node for approvals by its
    account at that height, after syncing its account state. An approval that is in the record (another device of the
    same account voted) is counted, and the client votes in a higher round, or not at all if one of them is for a
    complete entry. **An approval by the account's own key that none of its devices recorded is a key-exposure
    signal**: the client warns the user with the seed-exposure guidance (ADR 0022) and does **not** adopt it as a vote;
    it keeps voting from its own record. Adopting it would let a thief that signs at round 65 535 at every height
    silence the account for good. **An account in the closing state** (exposed, ADR 0022 §2.9; ADR 0023 §2.7;
    **pending the user's decision on ADR 0023 Q3(c)**) counts only the votes in its own local record and ignores every
    gateway-visible approval by its key that it did not make, choosing its round as one more than the highest round in
    its local record. Otherwise a seed holder that approves a dummy proposal as that account at every new height would
    stop the closing state from ever voting for its own replacement. The cost, a vote at a height where the seed holder
    also voted, is an equivocation by a key that the log already cannot tell apart, and it needs no extra honest vote.
  - **Consequence.** Two valid spine entries with the same parent and different operations exist only if some approver
    approved both: an equivocation (same round), a move (R3), or one key used by two holders (a seed holder and the
    user). Two complete versions of one operation (R2) need none of these.
- **Height vote record** (persisted, relayed, synced). For every height (PS-552 fixes the pruning below the last
  final entry), a node keeps, per approver, its highest round and the
  approvals it made in that round, at most two (a second message in the same round is equivocation evidence), with
  the messages they approve. It is bounded by two approvals per administrator per height. A node relays every approval
  that changes this record, and sync ships the record, so every node computes O2 over the same approvals however many
  siblings it keeps (bounds, below) and after a restart.
- **Order between valid spine entries with the same parent.** A total order, computed from the log alone; the canonical
  child is the greatest:
  - **O1.** The greater height of the spine subtree below it. Honest administrators extend one branch only, so a
    branch they extended wins.
  - **O2.** More approvers whose **latest vote** at that height, in the height vote record, is this entry. An approver
    with two different messages in its highest round counts for none of them. O2 is an ordering input only: it never
    makes an entry invalid and never reaches back over O1.
  - **O3.** For two versions of the same operation, the larger checkpoint.
  - **O4.** The lexicographically smaller list of approver `account_id` values, sorted ascending.
  - **O5.** The smaller signed message, compared as bytes.

  Nothing in the order is computed over a signature, so re-signing changes nothing, and nothing in it is a free choice
  of a single honest party. **O2, O4 and O5 are not a defence against a compromised key**, and nor is O1: a thief that
  shares a key signs its own approval in a higher round, so that key's latest vote is the thief's (O2); an account id is
  chosen when the account is created (an account can grind its id before it is ever added as an administrator); in a
  one-administrator network the user and the seed holder share the key `A`, the seed holder chooses the O5 bytes (for
  example the keys of the administrator its operation adds) and out-extends the user's branch (O1); in an odd network
  of three or more it chooses which of two honest proposals completes, by completing only that one, or both in
  different rounds. These cases are finding G1: PS-552 decides every conflicting quorum-signed pair (ADR 0023 §2.7).
- **The lower-entry-hash rule of ADR 0022 §2.8 is dropped**, and nothing replaces it for side entries: they form a
  set, so they need no order.
- **Equivocation evidence.** A node that holds approvals by one administrator for two different messages in one round
  at one height keeps both (height vote record) and shows them to the administrators, who can remove that
  administrator by majority. The evidence never changes validity: discounting an equivocator's approvals in validity
  would let a malicious administrator undo every operation it ever approved, simply by equivocating later. Its only
  effect is the zero weight in O2.

#### Finality

**Property.** A spine entry that met its threshold stands against every side entry as a matter of validity (S5): no
admission and no seal, at any node and in any order of arrival, can invalidate it, and none takes its height; a spine
entry is never judged again because of a seal that it does not list. The reasons, in order: a spine entry's validity
depends only on its ancestors and on its own checkpoint, which its approvers signed (V2); a side entry takes no height,
so it is never a sibling of a spine entry; a side entry of a closed epoch that was not listed is void (V6), so nothing
can be added at an older position; and a seal acts only on the epochs still open (S2) and through later checkpoints
(S3).

**Head and finality are outside this property** (ADR 0024 §2.9). An entry is final only under ADR 0024 §2.5. A seal of
an administrator that reaches the witnesses before an entry is justified beats that entry when it needs that
administrator's approval and omits its seal, because an honest witness that keeps the seal does not vote for such an
entry above its source or for anything above such an entry (ADR 0024 §2.6 H4 c) and lets an unsigned intent for it
lapse (ADR 0024 §2.6 H10 a): such an entry loses the provisional head and does not become final, even when it met its
threshold first. An entry justified or final before the seal reaches the witnesses beats the later seal (ADR 0024
§2.9).

**Between spine entries** the order decides, identically on every node. Two complete siblings with **different
operations** need an approver in the intersection of their approver sets that approved both: an equivocation, a move
(R3) or a shared stolen key. Two complete **versions of one operation** (R2) need none of these, and O3 prefers the
larger checkpoint. While no approver equivocates or moves and no key is stolen, no conflicting spine entry exists.
Every quorum-signed operation stands against every side entry as a matter of validity (S5) only. It is final only
under ADR 0024 §2.5: a seal of an administrator that reaches the witnesses before an entry is justified beats that
entry when it needs that administrator's approval and omits its seal (ADR 0024 §2.9). A move is the price of
progress after a split vote; a conflict it
causes is decided by the order (O2 favours latest votes) until PS-552 finality, which takes over every conflicting
quorum-signed pair. Against a stolen key, finality cannot be reached from administrator signatures alone: finding G1.

#### Administrator seals in governance

- **S1. A seal is a side entry.** Anyone may hand a node a seal (relaying a public record adds no authority, ADR 0022
  §2.3); there is no wrapper, no appender signature and no member-node signing key. The node checks the size (exactly
  3 412 bytes), decodes and re-encodes, and looks up the account: if it is not an account whose seal a node keeps
  (ADR 0024 §2.9, "Seal keeping"), or a seal of it is already kept, the seal is dropped **before any signature work**.
  Only then are both signatures verified, under the pinned keys. A node keeps at most one seal per account; another
  seal of the same account, with other random signature bytes, is dropped unverified.
- **S2. In any epoch whose seal set holds `A`, `A`'s approvals of that epoch's admissions count for nothing.** An
  admission that falls below its threshold without `A` is void. An epoch has no internal order, so this holds whether
  the admission or the seal arrived first: the key's holder declared it retired (or stole it), and the log cannot tell
  which approvals were signed before. Failing closed costs at most a re-approval by another administrator. This is what
  stops a seed holder from admitting nodes of its own after the seal: there is no tip to race, because the seal applies
  to the whole open epoch.
- **S3. From the spine entry whose checkpoint lists the seal, `A` is not an administrator** (V1). Its approvals count
  for nothing in that entry and in every later one.
- **S4. Folding a seal into the spine, without spending a vote.** A proposer lists every valid pending seal it holds;
  a client that learns a seal while its proposal is open publishes a new version with the seal listed (R2). An
  administrator's client refuses to approve a checkpoint that omits a seal it holds of an administrator of that
  checkpoint's epoch state (the state after its parent, where V5 makes the seal valid). The epoch-state test decides.
  "Pending" in this rule means such a seal, and it equals pending as ADR 0024 §2.9 defines it (the one definition)
  only because R1 puts the parent of every checkpoint the client approves at its head. So a seal held for the
  witnesses (ADR 0024 §2.9) is no reason to refuse a checkpoint whose parent is the client's head: no checkpoint
  there can list it (V5), and its account has no vote there (V2), so omitting it gives the sealed key nothing; a
  checkpoint on an older parent where that account is an administrator is still refused (ADR 0024 test W6 f). When
  it holds a pending seal
  and **no proposal is open at its head**, it proposes a checkpoint operation itself and approves checkpoint proposals
  without user action (a checkpoint adds no authority: every listed entry carries its own). Such an automatic approval
  never blocks its user: when the user approves another operation at that height, the client moves its vote to it
  automatically (R3), and that operation lists the seal. A client also learns a seal by the seal query of ADR 0022
  §2.7 path 6 ("Second use of the seal query", its cost and DoS bound) when a complete entry it approved may be left
  out for a seal (the relief of R3, ADR 0024 §2.11); a complete entry relieved there is not an open proposal for this
  rule, and the checkpoint that this rule proposes or approves and that lists the seal is the only place the freed
  vote goes without user action. The threshold is counted after the checkpoint, so in a network
  of `A` (sealed) and `B`, `B` alone folds the seal in (more than half of one). **One exemption** (ADR 0023 §2.7, for
  PS-550; **pending the user's decision on ADR 0023 Q3(b)**): the closing state's own replacement of its own account may omit that account's seal, because retiring the
  account is what the seal says; otherwise a seed holder that seals first stops the handover while it keeps S5 for
  itself. The exemption helps only if the replacement is justified by the witnesses (ADR 0024 §2.9) before the seal reaches them.
- **S5. Until the seal is listed, `A`'s approval still counts in a spine entry whose checkpoint omits it.** If a seal
  that a node merely holds counted against spine entries, a spine entry's validity would depend on what each node
  happens to hold, which is exactly how Exploits A and B undo quorum-signed operations. So a holder of the sealed key
  keeps its vote in spine entries approved by administrators who omit the seal. Honest administrators refuse that
  (S4), so it matters only when the sealed key alone, or together with colluding administrators, meets the threshold:
  finding G1.

#### Admissions: threshold-1 and every other admission

- **Every admission is a side entry**, also when the admission threshold is a majority: an admission conflicts with
  nothing on the spine, so it needs no height.
- **Two admissions of different nodes in one epoch both stand.** Admissions commute: the provisional state takes every
  valid one, whatever the order of arrival.
- **Two different admissions of the same PeerId in one epoch are both void** (V4). No winner is picked, so nobody can
  choose which one stands; the administrators see the conflict and approve one admission in the next epoch. The same
  admission (same entry id) approved by several administrators on different nodes is one entry whose approvals merge,
  so a threshold-2 admission reaches its threshold from approvals that travelled separately.
- **An admission never displaces or delays a spine entry.** An expulsion of `N` is a spine entry: if its checkpoint
  lists `N`'s admission, `N` is admitted and then expelled; if not, `N`'s admission is void when the epoch closes (V6).
  An admission anchored before the expulsion that arrives later is refused, because its anchor is not the canonical
  head. Re-admitting an expelled PeerId, or a node of the same owner, needs a majority (V4), so a single administrator
  cannot reverse a majority expulsion through the admission threshold.
- **An admission is final when a final spine entry lists it** (final under PS-552). Until then it is provisional
  (V7): S2 voids it if a seal of one of its needed approvers arrives in the same epoch; V6 voids it if the epoch closes
  without it; and a race between versions of the closing operation can still make canonical a version that does not
  list it (O2 comes before O3), which voids it in the same way. A proposer
  lists every valid pending admission it holds. An approver's client re-signs an admission that was not listed, under
  the new anchor and without user action, when the admission is still valid there and the closing operation does not
  name that PeerId (the consent was to admit that node). PS-042 may also let administrators' clients propose a
  checkpoint after admissions, to make them final early.
- **What the threshold-1 policy still allows, by design** (spec §4.6): one administrator admits a new node, with a new
  PeerId and a new owner account. That is the power the policy grants, not a reversal; it is attributable in the log
  and removable by majority.

#### Zero administrators

When the open epoch's seal set holds every administrator (one administrator sealed without handover, or the last
remaining ones), the provisional administrator set is empty. No admission can be valid, because no approver is
eligible, and no spine entry that lists those seals can meet a threshold, because more than half of zero
administrators is unreachable. The seals stay pending for ever and governance is frozen for everyone who does not hold
a sealed key. Members keep working: the gate keeps the current members (spec §4.6; ADR 0022 Q6). A holder of a sealed
key that alone met the threshold can still sign spine entries whose checkpoint omits its own seal (S5): finding G1.

#### Bounds: what a node holds as candidates

- **Spine.** Per height, the canonical entry and at most one competing entry (the greatest other sibling by the order),
  each with its approvals, plus the height vote record (at most two approvals per administrator per height; the
  2 x 65 536 figure in the checklist's DoS row is the relayed verification cost, not storage). Siblings exist only
  after an equivocation, a move or as versions of one operation; any other complete sibling is verified, compared,
  entered in the height vote record and dropped. **Incomplete spine messages** (below their threshold) are held only
  at the head height and only as the messages that some administrator approved in its highest round (at most two per
  administrator); a message with no approval by an administrator of the state after its checkpoint is dropped before it
  is stored. One administrator therefore keeps at most two pending proposals alive at a time, however many it mints. A competing branch is kept while its subtree is at most one entry shorter than the
  canonical one; a dropped branch that grows later, or a dropped sibling that becomes greater through the height vote
  record (whose approvals keep its entry id), is fetched again by range sync from the fork point. A spine entry
  whose parent the node does not hold, or holds neither on the canonical spine nor as a kept competitor, is refused
  without signature work; it comes back through sync after its parent.
- **Side entries.** Only those of the open epoch: admissions anchored at the canonical head, and the seals kept under
  ADR 0024 §2.9 ("Seal keeping"). Anything anchored elsewhere is refused before signature work (the anchor is compared first). When the
  canonical head changes, the side entries of the old head's epoch are dropped; if that head becomes canonical again,
  they are fetched by sync.
- **Seals.** At most one per account whose seal a node keeps (ADR 0024 §2.9, "Seal keeping"); a seal held for the
  witnesses there takes no checkpoint room.
- **Admissions.** Per epoch, complete and incomplete together, at most `MAX_CHECKPOINT_ITEMS` minus the number of
  administrators (room is kept for one seal per administrator); each with at most one approval per eligible
  administrator; at most two complete ones per PeerId (the second proves the conflict, a third is dropped). An
  admission with no eligible approval is dropped before it is stored, and the incomplete admissions that carry one
  eligible administrator's approval are capped at that administrator's share, `floor((MAX_CHECKPOINT_ITEMS -
  administrators) / administrators)`, so one administrator cannot fill the epoch with proposals that never complete. `MAX_CHECKPOINT_ITEMS` is the longest list for which the signed
  message of the largest spine operation fits one control-plane message of 64 KiB (spec §4.3), with approvals sent
  separately: `floor((65 536 - framing - 314 - largest operation bytes) / 33)`, where 314 bytes are the domain, the
  kind, the longest `network_id` with its length byte, the previous id and the count. PS-042 fixes it as a named
  constant with a compile-time check. A full epoch refuses further admissions until a spine entry closes it; an
  administrator who fills epochs to block admissions is visible in the log and removable by majority.

#### Custom-construction checklist

| Item | Result |
|---|---|
| DoS cost before rejection | Cheap checks first for every entry: the 64 KiB cap before decoding (spec §4.3), canonical rebuild, `network_id`, then the anchor or parent against what the node holds (refused without signature work), PeerId and approver lookups, duplicate approvals dropped by (entry id, approver), and for spine approvals by (height, approver, round): an approval in a round below the approver's highest round at that height is not verified unless it completes an entry, so the height vote record costs at most 2 approvals per round x 65 536 rounds per administrator per height, relayed network-wide (ADR 0024 §2.15 fixes from when record changes at a height are refused before verification); only then the dual verification, at most once per approver and entry. Seals: S1. Only members and the network's clients reach the governance protocol (ADR 0003 §3.3), and every connection is under the request rate of spec §4.5, so a sender of invalid approvals pays one dual verification per request at that rate |
| Bypass paths | Governance entries travel only on the network's own gated control plane; bridges never carry them to another network (`network_id` is in every signed message); relays carry signalling only (spec §4.3). A seal that reaches a node by another path (directory protocol, bridge, the owner channel of ADR 0022 §2.7) enters the governance side set only through S1, under the log's pinned keys. **Governance intake of seals stored by other paths** (ADR 0022 §2.7 path 6 step 2; card S6, built by PS-042): a member node offers to its own S1 intake every seal it stores by another path (its directory store, path 1; a bridge copy, path 5; its ownership store, path 2) whose account is one whose seal a node keeps (ADR 0024 §2.9, "Seal keeping"), when it stores it and again when the log adds that account as an administrator; the intake is the same S1 check, cheapest first, adds one lookup per stored seal and no authority, and a seal whose signatures failed S1 is not offered again. Outbound side: a node's or an administrator client's own entries go through the same validator before they are stored or sent, with no local fast path; the CLI and SDK administration calls use the same core function |
| Revocation and expiry timing | An expulsion acts when its spine entry is accepted and no side entry can undo it; the gate closes the expelled node's connections at once (ADR 0003 §3.3 rule 8), then the key rotation of spec §4.6 follows. A voided provisional admission closes that node's connections at the re-check. A seal acts on the open epoch's admissions on receipt (S2) and on spine approvals from its checkpoint (S3). Nothing depends on time: entries carry none and no rule reads a clock |
| Bootstrap and stale-state recovery | A new member receives the canonical spine, the listed side entries of every closed epoch, the open epoch's side entries, the kept competitors and the height vote records (spec §4.6, joining step 3) and validates from genesis. A node that is behind refuses side entries with unknown anchors and catches up by range sync first; a node that held a losing sibling switches when it learns the greater one and recomputes its provisional state. A node that missed a key rotation follows ADR 0003 §3.4 unchanged. After a restart the node recomputes the canonical spine from what it persisted (spine, listed side sets, open side set, kept competitors, height vote records); an administrator's client keeps its votes per height and round in its account state |
| Secrets in env, disk or logs | Governance entries hold public data only: operations, public keys, account ids, signatures, seals. The `pnet` key never enters an entry; it travels E2EE (spec §4.6). Logs name entry ids and heights, never key material |
| Canonical form of hashed and signed inputs | Every signed message is rebuilt from decoded values and compared (2.1); `network_id` is length-prefixed; checkpoint items are strictly ascending; entry ids cover the rebuilt message only; the seal has one encoding (ADR 0022 §2.1); approvals are one per approver (per round for spine entries, the round signed after the message), and a re-signature is the same approval |

#### Alternatives rejected

- **One chain with sibling rules for entries below majority** (ADR 0022 §2.8 item 3): Exploits A and B.
- **Applying a seal from each node's own knowledge to spine entries**: nodes that hold the seal and nodes that do not
  would disagree on which spine entries are valid, and the network would split (ADR 0022 §2.8); a later seal would
  invalidate earlier quorum-signed operations (S5).
- **Discounting an equivocator's approvals in validity** ("a key in two conflicting siblings counts in neither"): a
  malicious administrator would undo its own past votes, and every operation that needed them, by equivocating
  afterwards; ADR 0023 §2.7 (rework r2) dropped the same rule for the shared-key case. Only the O2 weight is zero.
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
  the roles are swapped. Under the order above the thief makes its branch taller (O1); under any other log-only order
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
  node keys, which no seed derives (node-key domains in ADR 0001 [A4]), so finality rests on key material separate from
  the administrator seeds. The rules are ADR 0024's: a spine entry is final under ADR 0024 §2.5 (quorum
  `floor(2n / 3) + 1`, Q-W1; more than half is unsafe against one thief-hosted witness, D1); no sibling of a final
  entry is ever canonical; the voters of each height are fixed by the last final entry (ADR 0024 WS5), so a branch's
  own admissions cannot vote; witnesses that hold a seal refuse to vote, with no seal attestation (ADR 0024 §2.9). G1-a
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
nothing in every entry that is not yet justified when the seal reaches the witnesses (ADR 0024 §2.9). Test 1 f below
is a refusal test. ADR 0024 found that a witness quorum of "more than half" is
not safe against one thief-hosted witness when the number of witnesses is odd (ADR 0024 D1), so the quorum was asked
(Q-W1) and decided as more than two thirds, and that "never attest two siblings at one height", read literally, freezes finality after any
split (D2), so witnesses vote in epochs under the rules of Casper FFG.

**Spec pointer.** The sentence of spec §4.6 "requiring a majority prevents two conflicting operations from being
accepted at the same time" is true only under the condition stated above (every two majorities share an administrator
who never approves twice at one height). Its correction, naming this section and PS-552, is the spec edit of card
PS-545; this ADR does not change the spec.

#### Answer to ADR 0023 §2.7 (requirements F4 on this card)

The rules above answer each requirement: no validity rule on shared keys (equivocation evidence only gives zero weight
in O2); the order O1 to O5 stays; a replacement that met its threshold stands against every admission and every seal
as side entries ("Finality": side entries take no height), and it is final only under ADR 0024 §2.5; a seal of the
replaced administrator that reaches the witnesses before the replacement is justified beats a replacement that needs
that administrator's approval and omits its seal, because an honest witness that keeps the seal does not vote for such
an entry above its source or for anything above such an entry (ADR 0024 §2.6 H4 c) and lets an unsigned intent for it
lapse (ADR 0024 §2.6 H10 a; ADR 0024 §2.9), even when the provisional head already follows the replacement (ADR 0024
test W6 c); a replacement whose threshold is met without that administrator's approval is not such an entry; so in a
one-administrator network a seal of `A` that reaches the witnesses before the replacement is justified freezes the
network, even when the user's replacement met its threshold first (ADR 0023 §2.7, first and third rows); O2, O4 and O5
are not a defence against a compromised key, and nor is O1, and PS-552 decides every conflicting quorum-signed pair;
the closing-state vote rule is R4 and test 18 (Pending the user's decision on ADR 0023 Q3(c)); the S4 exemption is S4,
last sentences (Pending the user's decision on ADR 0023 Q3(b)).

**Aligned in ADR 0023.** ADR 0023 §2.5 item 2, §2.7 ("What §2.7 leaves open", "Corrected claim") and its move test
state moves (R3). With moves, one compromised key can produce a conflicting quorum
pair for any number of administrators. Example with two administrators: `B` moves from `Q1` to `Q2`; the thief completes
`Q1` with `B`'s earlier approval and its copy of `A`; O2 is 1 to 1, O4 is equal, and O5 is chosen by the thief. The
even-n property holds only without moves (test 19 here says "no move").

#### Requirements on PS-552

ADR 0024 (the design of G1 option B) answers each item in its section 11; where ADR 0024 refines an item (item 6:
D2, a witness never votes for two siblings once it knows one is justified), ADR 0024 applies.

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
   both arrival orders (ADR 0023 §2.7).
8. **Seals.** How a witnessed seal narrows S5 (the sealed key's approvals count for nothing in entries that are not
   yet final), and the S4 exemption's caveat (the exemption is pending the user's decision on ADR 0023 Q3(b)): a seal
   witnessed first beats a replacement that is not yet final.
9. **Pruning.** When the height vote records, the kept competitors and the incomplete messages below the last final
   entry may be dropped, what sync ships instead, and from when changes to the height vote record at a height are
   refused before any signature verification (the record's cost bound is 2 approvals per round x 65 536 rounds per
   administrator per height, relayed network-wide).

#### Consequences for ADR 0022 §2.8 (applied by PS-550)

Applied in ADR 0022 §2.8 by PS-550; ADR 0022 applies.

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
   its approvals in entries that are not yet justified when the seal reaches the witnesses (ADR 0024 §2.9); hand over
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

#### Required tests for PS-042

Each scenario runs on several simulated nodes, with the entries delivered in both orders (in every drawn permutation
for the property tests), and asserts the same canonical head, the same provisional state and the same membership-gate
set on every node.

1. **Exploit A** (one administrator): spine `... -> P -> X`, where `X` expels `N`, approved by `A` alone; `A`'s owner
   seals `A`; the seed holder mints 1 000 distinct valid seals of `A`.
   - a. Any of the seals, before or after `X` arrives: `X` stays canonical, `N` is not a member, the provisional
     administrator set is empty, one seal of `A` is held and at most one seal verification succeeds. **This holds as
     written only without witnesses** (no witness information, as tests 14, 16 and 17). With witnesses, a seal that
     reaches the witnesses before `X` is justified kills `X` (`X` needs `A` and omits the seal, ADR 0024 §2.6 H4 c and
     §2.9) and `N` is back in the gate set; after `X` is justified the seal changes nothing and `X` becomes final (ADR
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
     (witnessed final under ADR 0024 §2.5: votes from a quorum of `floor(2n / 3) + 1` of the counted witness set in two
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
3. **Versions** (PS-042 criterion 6 recast): an administrator that approved `Q1` at height `h` approves a
   superset-checkpoint version of `Q1` in a higher round until a version is complete, and refuses one afterwards. With
   an injected equivocation (`Q1` and `Q2` both complete at `h`, `Q2` listing a seal `E` that `Q1` omits), every node
   picks the same entry by the order, in both orders of arrival; if `Q1` wins, `E` stays pending and the next
   checkpoint lists it. The same test with a threshold-1 admission in place of `E`: not listed, it is void, and its
   approver's client re-signs it under the new anchor.
4. **Seal against a spine entry that needs the sealed vote** (ADR 0022 card S6b): `Q` approved by `A` and `B` of
   `{A, B, C}`; with a checkpoint that omits `A`'s seal, `Q` is valid and the seal stays pending; with a checkpoint that
   lists it, `A`'s approval does not count and `Q` is invalid; both orders of arrival; every node converges. An honest
   client holding the pending seal refuses to approve the omitting version.
5. **Voiding inside an epoch**: `A`'s admission and `A`'s seal in one epoch: void in both orders; listed together in a
   checkpoint, they make that spine entry invalid.
6. **Two administrators** (`A` sealed, `B` honest): `B` alone folds the seal in with a checkpoint operation; before
   that, a spine entry needs both; the seed holder alone can neither sign a valid spine entry nor admit a node.
7. **Zero administrators**: no admission is valid; no spine entry that lists the last seal is valid; the gate keeps the
   members.
8. **Admissions**: two PeerIds in one epoch both stand; two different complete admissions of one PeerId are both void
   and a third is dropped; **an unapproved admission, one below its threshold and one approved only by a sealed key, of
   the PeerId of an honest complete admission, in both orders: the honest one stands**; one admission whose approvals
   arrive from two nodes reaches a threshold of 2; an admission not listed at the close of its epoch is void.
9. **Convergence (property test)**: random sets of spine entries, equivocations, moves, versions, admissions, seals and
   duplicated or re-signed approvals, delivered in random permutations to several nodes: identical canonical spine and
   provisional state.
10. **Bounds and cost**: the per-height sibling bound; at most two pending spine messages per administrator, however
    many it mints; spine messages and admissions with no eligible approval dropped before storage; the per-administrator
    share of incomplete admissions; the side caps (`MAX_CHECKPOINT_ITEMS`, one seal per administrator, two complete
    admissions per PeerId); entries with unknown anchors or parents refused with zero signature verifications (counting
    verifier); a duplicate seal costs no verification.
11. **Canonical form**: non-canonical encodings, unsorted or duplicated checkpoint items, a `network_id` with a missing
    or wrong length byte, an approval whose round bytes are missing or extra: refused; ids computed over rebuilt bytes
    only and independent of the round.
12. **No quorum** (PS-042 criterion 1): a spine operation of every kind without its threshold is refused; the seal is
    the only governance input that needs no approval.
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
15. **S4 does not spend a vote**: `A` sealed in `{A, B, C}`; `B`'s client proposes and approves a checkpoint by itself;
    `C`'s user proposes an expulsion that lists `A`'s seal; `B`'s user approves the expulsion, `B`'s vote moves
    automatically, the expulsion completes with `B` and `C` (a majority of two), the checkpoint never completes, both
    orders of arrival.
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
18. **Closing state** (ADR 0023 §2.7; pending the user's decision on ADR 0023 Q3(a) and (c)): two administrators, `A` (the user in the closing state, and a seed holder) and
    `B`; the seed holder approves a dummy proposal as `A` at every new height: the closing-state device still votes,
    and the replacement approved by the user's `A` and `B` is valid, in both orders of arrival. The same with three
    administrators and `C` offline.
19. **The other tests of ADR 0023 §2.7 for this card**: one administrator, two conflicting replacements, both orders:
    without witnesses the seed holder's branch wins once it extends it (with the user's replacement witnessed first it
    stands: a PS-552 test); two administrators with the user's copy of `A` (pending the user's decision on ADR 0023
    Q3(a)): a lone seed-holder operation is ignored, with
    a seal before and after; three administrators, `B` approves `X`, `C` approves `Y`, `A` completes both: one stands, the
    other is proposed again and accepted at the next height, both orders, every node at the same head; a late sibling
    after the first was extended: the extended branch stays; property: with one compromised key, an even number of
    administrators and no move, no conflicting quorum-signed pair exists; an honest administrator that equivocates
    alone has no effect on entries it did not sign twice.

Mutation controls: restore the lower-entry-hash rule (tests 17 and 1 e fail); let a held seal discount approvals in
spine entries (test 2 a fails); remove S2 (test 1 d fails); accept side entries anchored at an older spine entry (test
1 c fails); drop the majority rule for re-admission (test 2 c fails); count every approval instead of latest votes in
O2 (test 14 fails); let incomplete admissions take part in the conflict rule (test 8 fails); let the closing state
honour gateway-visible approvals (test 18 fails; pending the user's decision on ADR 0023 Q3(c)); compute O2 over the kept siblings instead of the height vote record
(test 16 fails).

## 3. Consequences

- A signature by the identity key names one purpose: one Pigeon record kind, or one libsignal message kind.
- Records can travel as protobuf (spec §2.1) without weakening the separation, as long as the signed bytes carry
  the domain first.
- PS-020 (identity records) and PS-042 (governance log) build their signed messages on these domains; PS-160 and
  the implementing cards define the domains in `pigeon-proto` and take them off `DESIGNED_NOT_YET_IN_CODE`.
- The governance log (2.7) has no entry below majority on its chain: admissions and seals are side entries of an
  epoch, folded in by the next majority-signed entry, so they can never displace a quorum-signed operation; the fork
  choice uses no signature bytes.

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
- Finding G1 of 2.7 (HIGH): finality against a stolen administrator key that was decisive at some height needs
  witnesses outside the administrator set. Resolved by design card PS-552 (option B, finality witnessed by member
  nodes, producer decision 2026-10-25), before PS-042 is built; the spec §4.6 correction is card PS-545. The design is
  ADR 0024 (Proposed; witness quorum decided, Q-W1; a spike and an independent review before
  Accepted).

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
| 2026-10-25 | PS-542 (design, security lead SL-PS542; status Proposed) | **Governance log: spine, epochs and fork choice with finality** (2.7; replaces the fork rules of ADR 0022 §2.8 item 3, PS-528 F1). Majority operations form the spine (previous spine id and a checkpoint list in the signed message, `network_id` length-prefixed, F12; keys pinned at administrator add, F13); every admission and every administrator seal is a side entry of an epoch, folded in by the next spine entry, void if left out (a seal stays pending); no side entry takes a height, so none can displace a quorum-signed operation; one vote per height; order between spine siblings with no signature bytes (the lower-entry-hash tie-break dropped); seal rules S1 to S5 (raw seal, no wrapper or appender; voiding of the sealed key's admission approvals in the epoch; removal from the listing checkpoint; client folding; the sealed vote still counts where a checkpoint omits it); admissions commute, conflicting ones are both void, re-admission of an expelled node needs a majority; zero administrators; candidate bounds; checklist; required tests for PS-042 (Exploit A, Exploit B, convergence) and mutation controls; consequences for ADR 0022 §2.8. **Finding G1 (HIGH, open, decision needed):** finality against a stolen key that was decisive at some height (every network's creator) cannot come from administrator signatures alone; options A (accept), B (finality witnessed by member nodes, recommended), C (local finality) |
| 2026-10-25 | PS-542 (producer decision on G1) | G1 resolved by **option B**: finality witnessed by member-node keys, designed by card PS-552 before PS-042 is built; status line, 2.7 opening, G1 heading and decision, ADR 0022 consequence 6, test 1 f and section 5 updated; the spec §4.6 sentence on conflicting operations is pointed to its correction by card PS-545 |
| 2026-10-25 | PS-542 (rework after technical-director review TD-PS542R: 1 HIGH, 5 MEDIUM, 3 LOW, 1 INFO; producer rulings) | 2.7: clock-free progress rule (R1 one vote per round, R2 versions, R3 moving a vote while nothing at the height is complete, R4 vote record, closing state counts only its own local votes, pending the user's decision on ADR 0023 Q3(c)); spine approvals sign a round after the message; S4 folds seals into open proposals and never spends a vote; O2 counts latest votes from a persisted, relayed height vote record; O4 and O5 stated as no defence against a compromised key; V4 conflict only between complete admissions, re-admission majority of the eligible administrators; bounds for pending spine messages and incomplete admissions; V7 spine part provisional before finality; admission final when a final entry lists it; finality text qualified for versions and moves; answer to ADR 0023 §2.7 F4; requirements on PS-552; tests 1 c and 2 d on a fresh PeerId, tests 14 to 19 and four new mutation controls; ADR 0022 consequences 7 and 10 |
| 2026-10-25 | PS-542 (fix-before-QA list of the technical director's approval, r2) | 2.7: items waiting on the user marked pending (R4 closing state, ADR 0023 Q3(c); S4 exemption, Q3(b); test 18, Q3(a) and (c)); O2 added to the not-a-defence sentence; an own-key approval in no device record is a key-exposure warning, never an adopted vote (R4); tests 14, 16 and 17 pinned (account ids, the concrete triple and the dropped sibling, equal rounds); a sibling that becomes greater through the vote record is fetched again; the vote record's verification bound in the DoS row and in PS-552 requirement 9; 2.2 governance row points to 2.7; ADR 0023 misalignment on moves recorded for PS-525 |
| 2026-10-25 | PS-552 (design, security lead SL-PS552; status Proposed) | **Finality witnessed by member nodes: ADR 0024.** 2.7 opening, G1 decision paragraph, requirements on PS-552 and section 5 point to ADR 0024; an "Amended by ADR 0024" block lists what it changes here (provisional head and O1 to O5 only where no witness voted, final under ADR 0024 §2.5, V7 gate and keys, S5 narrowed through the witnesses, kind `0x03`, the grant operation, at least one witness, pruning, tests 1 f, 14, 16, 17). Findings D1 (a quorum of more than half is unsafe against one thief-hosted witness) and D2 (the literal never-two rule freezes finality after a split); the witness quorum, asked as Q-W1, is decided as `floor(2n / 3) + 1` (producer, 2026-10-25) |
| 2026-10-25 | PS-592 (ADR 0025, crypto-engineer CE-PS592; rework after security-lead review SL-R3) | 2.2: the linking bundle's identity-key domain `pigeon.linking-bundle.v1` recorded as a designed row below the tested table (PS-594 moves it into the table with its line in `IDENTITY_KEY_SIGNING_DOMAINS`); the device-auth domain `pigeon.linking-close.v1` named. **2.6 rule change:** the CB1 bypass bullet no longer exempts the linking provisioning; it is a session-starting message with frame and CB1, sent to a verified linking target built only from a `VerifiedLinkingBundle`, held in memory only on both sides, `0x02` on the existing device (one send, one accepted `SignalMessage` reply), `0x01` then R3 on the new device (one send, the step-3 reply); its padding to exactly 256 KiB is a named exception to the Q2 rule, confirmed by the user on 2026-10-25 (ADR 0025 LV8). The decrypt-then-bind bypass sentence follows |
| 2026-10-25 | PS-594 (crypto-engineer CE-PS594; crypto and wire slice of ADR 0025) | 2.2: the `LinkingBundle` row `pigeon.linking-bundle.v1` moved from the designed paragraph into the marked table, in the same change as its line in `IDENTITY_KEY_SIGNING_DOMAINS` and the constant `LINKING_BUNDLE_DOMAIN`; `pigeon.linking-close.v1` is registered (device-auth list). No rule changes |
| 2026-10-29 | PS-745 (technical-director) | Status line updated 2026-10-29 (PS-745): the 2.7 status "Proposed ... awaiting review" is replaced: 2.7 is Accepted as a design because card PS-542 is Done (technical-director review and QA verification, 2026-10-24); the external review of the governance log (spec §4.6) is still pending and ADR 0024 (Proposed) amends 2.7. The header status line says the same. No rule of this ADR changes |
| 2026-10-29 | PS-758 (crypto-engineer CE-PS758; guard replacement plan row C16) | 2.6 I1 and V5: the account-only exemption is held by visibility instead of a source test; see "The exemption is private to its two constructors" in the V5 bullet. No rule changes |
| 2026-10-30 | PS-327 (technical-director) | 2.6, profile images: the client-side check that a received image matches what its descriptor declares points to PS-373 (received images: cache, decode concurrency cap, `DisplayPng` and core wiring), not to PS-300, which was dropped. No rule changes |
| 2026-11-01 | PS-480 (technical-director; documentation, no decision changed) | 2.6 size list: the `IdentityDoc` bullet keeps the exact encoded maximum, 21 916 bytes (5 404 + 64 x 258), about 21.4 KiB, and cites the compile-time bound `MAX_IDENTITY_DOC_ENCODED` = 22 550 bytes of `limits.rs` as a bound, never as a measurement (the 22.0 KiB figure of the PS-477 review history is that bound); the two-device bullet adds about 8.8 KiB with the frame (8 979 bytes) next to the 8.7 KiB of the records alone |
| 2026-11-01 | PS-570 (security lead SL-PS570) | 2.7: which seals a node keeps and when it drops one is stated once in ADR 0024 §2.9 ("Seal keeping"); V3, S1, the side-entry and seal bounds and the "Amended by ADR 0024" block point to it (before: S1 and V3 dropped a seal whose account was not an administrator after the canonical head, which with witnesses is the provisional head, so an unjustified replacement of the sealed administrator could shed the seal); tests 1 a and 2 a state that they hold as written only without witnesses, with the witness outcome in ADR 0024 test W6 e; the checklist's bypass row names the governance intake of seals that a member node stores by other paths (ADR 0022 §2.7 path 6 step 2; card S6, PS-042) |
| 2026-11-01 | PS-854 (security lead SL-PS854; SL-PS853 follow-up, confirmed by TD-PS853R) | 2.7 S4: the refusal is conditioned on a pending seal, a seal of an administrator of the checkpoint's epoch state (V5; ADR 0024 §2.9), a seal held for the witnesses is no reason to refuse a checkpoint whose parent is the client's head (under R1 the only ones it approves), while a checkpoint on an older parent where that account is an administrator is still refused (the epoch-state test decides; fix-before-Done of TD-PS854R) (before: "omits a valid seal it holds" also covered a held seal that no checkpoint on that branch can list, so an honest administrator's client could approve nothing above an unfinalised replacement of the sealed account: a liveness failure); test 4 says "pending seal"; the "Amended by ADR 0024" block points to ADR 0024 test W6 f. **No security property changes:** S5 gives the sealed key a vote only in an entry whose state has its account as an administrator (V2), which is exactly where V5 makes the seal listable, so every checkpoint in which an omitted seal would leave the sealed key a vote is still refused; above a removal of the account its approvals count in no entry, an honest approval there adds nothing to an omitting quorum, and if that branch loses the provisional head everything above it loses too; an operation that adds the account again makes a kept seal of it pending again (ADR 0024 §2.9, "Pending and held for the witnesses"; a dropped one comes back by sync or the offer of ADR 0022 §2.7 path 6 step 2), so S4 refuses again from there |
| 2026-11-01 | PS-856 (security lead SL-PS856; finding of SL-PS854, HIGH liveness) | 2.7 R3: relief pointing to ADR 0024 §2.11: a complete entry left out for a seal the client holds, not the provisional head, with no justification known to the client, does not count for R3, R4 or S4's open proposal; leaving it for S4's checkpoint is a third automatic move; R2 never applies across it; test 14 and the "Amended by ADR 0024" block point to ADR 0024 test W27 (before: R3 forbade any move once an entry at that height met its threshold, so a seal that beat an entry an honest administrator approved froze governance) |
| 2026-11-01 | PS-860 (security lead SL-PS860; TD-PS856R INFO 4) | 2.7 S4: pointer to the relief of R3 (ADR 0024 §2.11): a client also learns a seal by the seal query of ADR 0022 §2.7 path 6, whose "Second use of the seal query" states the cost and DoS bound of that use; a relieved complete entry is not an open proposal for S4, and S4's checkpoint listing the seal is the only automatic destination of the freed vote (as R3 already says). No rule changes |
| 2026-11-02 | PS-491 (security lead SL-PS491; ruling on the source conflict between R3 and spec section 4.5 / SL-RULE483 F2) | 2.6 R3: the confirmation reads the holder from the list the join and the stale step leave and confirms only on a served list that became the held list (a higher version, joined, or the same bytes) with no equal-version fork; not found, no answer, an unverified list, a fork and a list older than the held one never confirm and leave the byte `0x01` with the message queued; another holder drops the queued copy whichever answer taught it. The sentence "a not-found answer counts as an answer" is replaced: a node that hides the list costs availability only. Fail-closed, so no residual row: no worse than before PS-491 (a `0x01` record never sent). |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020) | PS-1020: body rewritten as the decision in force; no change of meaning; history in this log. Header status by part; card-id provenance tags dropped from the body (the card trail is in the rows above); the three PS-441 paragraphs merged into "What a device id proves" (CB1 refuses a stale first message; the test named is the flipped one); the plaintext release rule of 2.6 came from finding CE-PS481 on PS-488; section numbers, point, step and rule numbers, lead-ins, the marked table of 2.2, user decisions and residuals unchanged |
| 2026-11-07 | PS-1020 (security lead SL-PS1020, ruling) | C1: 2.6 provenance bullet, expired interim clause dropped (sessions stored by PS-483, PS-484); the account-only path keeps sessions in memory until PS-438; Session persistence names both paths; revocation deletion is point 6.5 (PS-348). C3: 2.7 "Not aligned in ADR 0023" becomes "Aligned in ADR 0023"; example and even-n claim kept. C4: 2.6 baseline and DoS checklist cite current code (mailbox key, `RegistrationService`, `WriteService::put`); `crates/node/src/service.rs` no longer exists. 6.3: cap fallback confirmed against `with_revocations_of`; lead-in and function path corrected. C5: point 5 aligned with 6.3 (PS-323 decision). No rule changed in meaning |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.6 baseline: the note on the PS-392 code (device authentication key until the ADR 0021 cards land) replaced by the C4 text of SL-RULE-PS1020; history in git 79d8b74 |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.6: removed the "Before" and "A, rejected" columns of the PS-477 who-learns-what table (one line keeps why A is rejected); history in git 79d8b74 |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.6: removed the "Before (one-way sessions)" column of the CB1 who-learns-what table and the "Before (provenance rule)" column of the per-message cost table; history in git 79d8b74 |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.6: Reply session consequences cut to the reason in one paragraph; history in git 79d8b74 |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.6: the four reasons of "What a device id proves" cut to their in-force content (first-message attribution, superseded by CB1, removed from reasons 3 and 4); history in git 79d8b74 |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.6: dependency on ADR 0021 states the decided grant rule (provenance `0x02`, R2 and R4; ADR 0021 §2.5) instead of the open condition; history in git 79d8b74 |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.7: G1 options table replaced by option B as decided (rules in ADR 0024) and one line per rejected option (A, C); history in git 79d8b74 |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.7: removed the table of "Answer to ADR 0023 §2.7" (answered by the rules above), heading and a summary kept; history in git 79d8b74 |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.7: Requirements on PS-552 keeps its nine numbered items (cited by number in ADR 0024 and planning); the lead-in names ADR 0024 section 11 and the D2 refinement of item 6; no rule changed |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.7: "Consequences for ADR 0022 §2.8" keeps its ten numbered items (ADR 0024 cites consequences 2 and 6); the lead-in says they are applied in ADR 0022 §2.8 by PS-550 and ADR 0022 applies; no rule changed |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020, summary) | 2.7: option B of G1 restated in the terms of ADR 0024 (witness status, final under §2.5, voters fixed by the last final entry, WS5; node-key domains in ADR 0001 [A4]); no rule changed |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020) | 2.6: nine references to "point 5" outside point 6 that mean the session and message rule of point 6.5 now say "point 6.5" (reasons 1, 3 and 4 of "What a device id proves", decrypt-then-bind, R2, R3, two revocation bullets, the B checklist), as SL-RULE-PS1020 did in Session persistence; R3 by security-lead ruling on PS-1020 (a cross-reference; the PS-491 row unchanged); the cap references to point 5 and "points 5 and 8" inside point 6 are unchanged; no rule changed |
| 2026-11-07 | PS-1020 (technical-director TD-PS1020) | 2.7: V7 and the DoS row of the checklist point to ADR 0024 (§2.10, §2.15) for the answers to requirements 1 and 9; no rule changed |
| 2026-11-07 | PS-1039 (technical-director TD-PS1039; finding L1 of SL-RULE-PS1026) | 2.7 "Answer to ADR 0023 §2.7": a replacement that met its threshold stands against every admission and every seal as side entries and is final only under ADR 0024 §2.5 (before: "final against every seal and admission"); it states the outcome of ADR 0024 §2.9 (a seal of the replaced administrator that reaches the witnesses before the replacement is justified beats a replacement that needs that administrator's approval and omits its seal, through H4 c and H10 a, so a seal of `A` that reaches the witnesses first freezes a one-administrator network, as ADR 0023 §2.7 rows 1 and 3 say) and the order as Fork choice lists it, "O2, O4 and O5 are not a defence against a compromised key, and nor is O1" (before: "O1, O4 and O5"). No rule changed: the Answer now matches the rules it points to |
| 2026-11-07 | PS-1044 (technical-director TD-PS1044; TD-PS1039 follow-up) | 2.7 "Finality", Property: states its scope, validity (S5): a spine entry that met its threshold stands against every side entry, no admission and no seal can invalidate it, none takes its height, and it is never judged again because of a seal that it does not list (before: "is final against every side entry: no admission and no seal ... can remove it from the canonical spine or invalidate it"); a new paragraph "Head and finality are outside this property" points to ADR 0024 §2.9 (§2.5, §2.6 H4 c and H10 a): a seal that reaches the witnesses before an entry is justified beats that entry when it needs that administrator's approval and omits its seal (it loses the provisional head and does not become final, even when it met its threshold first), and an entry justified or final first beats the later seal. No rule changed: the Property now matches the rules it points to, as the Answer to ADR 0023 §2.7 does |
| 2026-11-07 | PS-1034 (technical-director TD-PS1034; C7 of SL-RULE-PS1023) | 2.6 bundle point 3: a swarm node that withholds a one-time prekey lowers the initial message to the no-one-time-prekey case of PQXDH; one that swaps it for its own makes the first message undeliverable (ADR 0014 §2.6 and SL-RULE-PS1023 C7: under an id the receiver does not hold, libsignal refuses it with `InvalidPreKeyId`; under an id it holds, the DH differs and decryption fails); it learns no key in either case (before: swap and withhold both lowered the initial message to the no-one-time-prekey case). Text of SL-RULE-PS1023 C7; no wire, stored or signed value changes: the point now matches ADR 0014 §2.6 |
| 2026-11-07 | PS-1046 (technical-director TD-PS1046; TD-PS1044 follow-up, SL-PS1044-REV INFO-3, TD-PS1042-REV item 8) | 2.7 "Finality", Between spine entries: "no conflicting spine entry exists" (without an equivocation, a move or a stolen key) is its own sentence; every quorum-signed operation stands against every side entry as a matter of validity (S5) only; it is final only under ADR 0024 §2.5, and a seal of an administrator that reaches the witnesses before an entry is justified beats that entry when it needs that administrator's approval and omits its seal (ADR 0024 §2.9) (before: "every quorum-signed operation is final outright"). G1 decision and consequence 6: the sealed key's approvals count for nothing in entries that are not yet justified when the seal reaches the witnesses (ADR 0024 §2.9) (before: "not yet final"). Requirements on PS-552 item 8 keeps "not yet final" byte for byte: it is the requirement as asked, which ADR 0024 §2.9 quotes and sharpens to justified (ADR 0024 section 11, row 8). Amended by ADR 0024 block: the V2 checks "at least one witness" and "at most `MAX_WITNESSES` witnesses" in the state after each entry (ADR 0024 §2.3, ADR 0024 §2.16; before: only the first). No rule, value or wire text changed |
| 2026-11-07 | PS-1053 (technical-director TD-PS1053; TD-PS1034 follow-up, SL-PS1034-REV INFO) | 2.6: a paragraph at the start names the four numbered lists that other documents and code cite by point or step (merge list, bundle list, record check list, decrypt-then-bind list), and every citation of a numbered point of this section names its list; bundle point 3 writes "ADR 0014 §2.6" with its section sign. No rule, value or wire text changes |
| 2026-11-08 | PS-1069 (technical-director TD-PS1069; SL-PS921 review item 5, security-lead pick (a), user delegated 2026-11-07) | 2.6 decrypt-then-bind steps 4 and 6 state what a refused message stores: nothing, except the revocations the stale step learned from the attached list (and a newer attached `IdentityDoc` that verified, only with them), in a transaction of its own that spends no prekey, stores no session and deletes the session rows of the keys it newly revoked (merge list, points 6.1, 6.2, 6.5 and 6.8; PS-921, `keep_what_was_learned`); before: "storing nothing" (step 4) and "stores nothing" (step 6). Same rule applied to four sentences that restated it: CB1 rule V4 (before: "nothing is stored, shown or acknowledged"); the revocation bullet of "Revocation and newer lists" (before: "The message is refused and nothing is stored."); the provenance bullet (before: "a refused or replayed message changes no stored state"); and the label "No store changes before bind", now "The open writes only copies" (before: "the stored session and identity records are unchanged until the commit of step 6"; the label is cited nowhere else). No other rule changes meaning |
| 2026-11-08 | PS-1099 (technical-director TD-PS1099; SL-PS1092-REV FU1) | 2.6 "What nodes already see" and Decision B reason 3: the adapted sealed sender is a v1 card of milestone M4 (card PS-1081; spec §1, decision-log row of 2026-11-08), not Phase 2; "who sends to whom is not protected" holds until then. The dated rows below it stay as history. Placement only; no value, rule or wire change |
| 2026-11-09 | PS-1082 (sdk-engineer SE-PS1082; SL-RULE-PS1069 F1 and F2, security-lead holder SL-HOLD-PS1082, review SL-PS1082-REV F1 and F2, user rule 2026-11-08: no residual without an end) | 2.6 decrypt-then-bind step 6 widened to the refused commit: the contact the stale step made is also stored (same transaction rules, same `keep_what_was_learned`) when the commit of a bound message refuses it for any reason (its one-time prekey already spent, a store error, a swap lost to another handle); a store that loses its own swap reads the contact again and accepts the attached records again, at most `OPEN_ATTEMPTS` times, and only a store lost on every attempt stores nothing and returns the error of the commit. Before: "when step 4 or 5 refuses the message (a fork that taught, a refused `IdentityDoc` next to a list that taught, no active holder, a failed CB1 binding), in a transaction of its own" and, in the list of what is stored nothing for, "or when the commit of a bound message fails (its one-time prekey already spent, a store error, a swap lost on every attempt)". No other rule changes meaning |
| 2026-11-11 | PS-951 (crypto-engineer CE-PS951; holder SL-HOLD-PS951, addendum 1) | 2.6: new paragraph "Plain ratchet padding (padding version 2)": every plain ratchet message has 11 fresh bytes at offsets 5 to 16 of its padded plaintext (ADR 0013 row 31), the payload at offset 16, the canonical reader rule, the rule that no hash, signature, identifier or deduplication covers the padded plaintext, and where a write grant of ADR 0021 §2.5 sits (offset 16 or later, never in the first block); the first-message frame keeps the session-starting layout, padding version 1, unchanged; `padding::pad` is now `pad_ratchet` (plain) and `pad_session_start` (frame), `unpad` is `unpad_ratchet`; Size bullets unchanged (5-byte header of version 1) |
| 2026-11-11 | PS-1124 (crypto-engineer CE-PS1124; holder SL-HOLD-PS1124 as amended by SL-HOLD-PS1124-CHK, escape SL-G4-REV-474 item 1) | 2.6 merge list: point 3 adds the pinned state of a contact's reloaded list and its join (smallest id over all sides, revoked wins, listed iff a listed side carries that id; still a semilattice) and the lift rule (only a newer joined list that lists the key live at or below the pinned id); point 4: a pinned key takes part in the choice of its id and never holds it, reads as standby, and counts for every cap and room check; points 6.2 and 6.3: the stale step and the cap fallback read a pin as listed through one view (a tombstone of a pinned key is new) and never lift a pin. Point 5 (the reload across a restart, format 4) is PS-474's. |
| 2026-11-11 | PS-971 (crypto-engineer CE-PS971; holder SL-HOLD-PS971 and addendum 1, pre-code note SL-PRE-PS971; user decision U1 of 2026-11-07, option A) | 2.6, after "Which keys verify": new paragraph "Proof of an identity conflict": a refused `IdentityDoc` of a pinned account with another PQ key is read only by `IdentityConflict::prove`, with the pinned keys: record check list steps 1 to 5 (the account checked as the `account_id` field and as the hash of the identity key) and the classical half of step 7, no step 6, a pin mismatch required, the ML-DSA-65 signature never checked; a proof, never a verified record or a key to pin (ADR 0012 §2.8) |
| 2026-11-12 | PS-474 (sdk-engineer SE-PS474-r6; holder SL-HOLD-PS474-r5, pre-code note SL-PRE-PS474) | 2.6 merge list, point 5: the statement that no later list can make a key past the room active now holds across a restart; a contact stores the allowed pairs and the pinned pairs of its joined list beside the newest signed list and the revoked set (store format 4), written exactly when a plain rebuild fails or differs from the rebuild with the pairs, and a load rebuilds the list from them, so a restart admits no more than the joined list did, frees no room and never undoes a revocation; a joined-active device the newest list omits stays pinned until a newer list relists it at or below its id (availability only, fail closed). No value, wire or signature change |
