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

Registered (in the ADR 0001 [A4] table and in `IDENTITY_KEY_SIGNING_DOMAINS`; none is in the code yet, so all are
also in `DESIGNED_NOT_YET_IN_CODE`):

<!-- identity-signing-domains:start -->
| Record | Domain | Signed message | Fixed by |
|---|---|---|---|
| `HandleEntry` | `pigeon.handle-entry.v1` | `domain \|\| u8 kind \|\| u8 len(name) \|\| name \|\| account_id (32) \|\| identity_public_key (33) \|\| u8 len(network_id) \|\| network_id \|\| u64 version (BE) \|\| u64 published_at (BE)` | spec §3.6.4; ADR 0001 [A5] |
| `IdentityDoc` | `pigeon.identity-doc.v1` | `domain \|\| canonical record bytes` (encoding fixed by PS-020) | spec §3.1; producer decision on PS-090 |
| `DeviceList` | `pigeon.device-list.v1` | `domain \|\| canonical record bytes` (encoding fixed by PS-020) | spec §3.1, §3.2; producer decision on PS-090 |
| `Profile` | `pigeon.profile.v1` | `domain \|\| canonical record bytes` (encoding fixed by PS-020) | spec §3.1; producer decision on PS-090 |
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
`generate_prekeys` in `crates/crypto/src/prekeys.rs`, which signs `signed_pair.public_key.serialize()` and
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

- PS-160 (and PS-042, the MLS binding card): define the domains in `pigeon-proto` next to their message builders,
  take each off `DESIGNED_NOT_YET_IN_CODE` and write its real "Defined in" cell in the ADR 0001 [A4] table.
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
