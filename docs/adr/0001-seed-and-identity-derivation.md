<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0001 — Seed format and identity derivation

- Status: **Accepted** (card PS-066 Done). The body states the decision in force; every amendment, with its tag, card and history, is in section 9 ("Decision log")
- Date: 2026-10-22 (last amended 2026-11-07, section 9)
- Author: CE-PS066 (crypto-engineer); the author of each amendment is named in section 9 · Reviewer: security-lead
- Spec: `docs/architecture/v1-design.md` §3.1, §3.2, §3.4, §3.5, §4.4
- Inputs: spike S2 report, libsignal APIs (§2, §3, §5; studio-internal), security review of S2
- Evidence: spike code `spikes/s2-kat/` (studio-internal, throwaway; 8 tests, all green; reproduce command in section 8)

## 1. Context

Spec §3.1 says the identity is an `IdentityKeyPair` "derived from the recovery seed" with
`HKDF-SHA256(seed, info="pigeon.identity.v1")` and that the seed uses libsignal's
`AccountEntropyPool` format. It leaves open: what exactly the HKDF input bytes are, the salt, the
label of the history key (§4.4: "account state and history, encrypted with a key derived from
the seed"), how typed recovery input is normalized, and how to handle the libsignal types that
hold secrets. Whatever is chosen here is **frozen the day the first account exists**: changing the
IKM, salt, a label, or the normalization rule changes every identity (or makes a typed seed derive
a different account), which for a system with no backup of the identity (§3.5) means account loss.

Facts established by S2 and re-verified against libsignal commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d`
(tag `v0.105.4`):

- `AccountEntropyPool` is 64 bytes, alphabet `0123456789abcdefghijklmnopqrstuvwxyz` (36 symbols,
  330.9 bits), field private, no accessor (`rust/account-keys/src/lib.rs` l.29-37). It is neither
  `Clone` nor `Copy`, has no `Drop`/`Zeroize`, and **both `Display` (l.140) and `Debug` (l.148) print
  the secret**. Its parse error echoes the offending character (`InvalidCharacter(char)`, l.155-158,
  l.169, l.188-191).
- libsignal derives from the pool only with `Hkdf::<Sha256>::new(None, &pool_ascii_bytes)` and its
  own infos `20240801_SIGNAL_SVR_MASTER_KEY` (l.45-48) and `20240801_SIGNAL_BACKUP_KEY`
  (`backup.rs`). It never derives an identity from it.
- `PrivateKey::deserialize(&[u8])` takes exactly 32 bytes and clamps them (`rust/core/src/curve.rs`
  l.242-251). `PrivateKey` is `#[derive(Clone, Copy, Eq, PartialEq)]` (l.236) over a derived-`PartialEq`
  `[u8; 32]` (l.231-234), so `==` is not constant-time. `PrivateKey::serialize()` returns an
  unwiped `Vec<u8>` (l.253). `IdentityKeyPair` is `#[derive(Copy, Clone)]` (`rust/protocol/src/identity_key.rs`
  l.110-115), built from a private key with `TryFrom<PrivateKey>` (l.194). None of them zeroizes.
- Pigeon's own secret-type rules (spec §3.4.3; handbook): no `Serialize`, `Debug`, `Display`;
  zeroize on drop.

## 2. Decision

### 2.1 Seed: canonical form

The **canonical seed** is exactly **64 ASCII bytes, each in `[0-9a-z]`**: the same format as
libsignal's `AccountEntropyPool` (so a Signal-style pool string is a valid Pigeon seed and vice
versa). It is the only thing that is stored, transferred (device linking, §3.2) and hashed. Display
grouping for humans (for example 16 groups of 4 separated by spaces) is a UI choice; the
normalization in 2.2 accepts any such grouping, and the canonical form never contains separators.

### 2.2 Normalization of typed or pasted recovery input

Implemented once, in `crates/crypto`, as the only parser of human-entered seeds. The input is read
left to right, one Unicode scalar value at a time:

| Input character | Action |
|---|---|
| `0`-`9`, `a`-`z` | kept |
| `A`-`Z` | ASCII-lowercased, kept |
| separators: U+0020 space, U+0009 tab, U+000A LF, U+000D CR, U+00A0 no-break space, U+002D `-`, U+2010 to U+2015 (the Unicode hyphens and dashes) | skipped, do not count |
| anything else (including `_ . , /`, zero-width characters, fullwidth letters, U+212A Kelvin sign, U+0130, accents, NUL) | **rejected**: `InvalidCharacter { index }` |

After the last character exactly 64 characters must have been kept: fewer gives `TooShort`, a 65th
kept character gives `TooLong`. There is no truncation, padding, trimming of "extra" characters, or
checksum-based correction.

Explicit non-rules (each one would alias different seeds or hide an error):

1. **No confusable folding.** `0`/`o` and `1`/`l` are all in the alphabet, so they are different
   seeds. Folding `o` to `0` would make a valid seed unreachable. (A typo does not produce an error
   either, see Consequences.)
2. **ASCII case mapping only**, never Unicode `to_lowercase` (U+212A would become `k`, U+0130 expands
   to two characters).
3. **No NFKC/NFKD.** It would need a Unicode-normalization dependency and silently accept fullwidth
   forms. Rejecting loudly costs the user one retype; accepting wrongly is not recoverable to debug.
4. **The error never contains the offending character** (libsignal's does, l.169). `index` is the
   0-based character index in the original input and reveals nothing about the seed.

**Compatibility rule for the separator set.** The set of skipped separators in the table above
is part of the frozen format, because a user may have written their seed down with any of them.
- **Widening is backward compatible and allowed**, by an addendum to this ADR: adding a separator
  that was `InvalidCharacter` before only turns a former error into an accepted input; every input
  accepted before still yields the same canonical seed. A new separator must never be a character of
  `[0-9A-Za-z]` and never change what is kept.
- **Narrowing is never allowed**: removing a separator would make a seed that someone wrote down
  with it unreadable, which for a system with no identity backup (§3.5) is account loss. Moving a
  skipped character to "rejected", or the reverse for a kept character, is a breaking change.
- **Pinned by tests** in `crates/crypto`: they hold the list below as a literal and assert (a) every
  listed scalar is skipped and is not counted (`separator_set_is_pinned`; this assertion is only
  ever extended, never edited to remove an entry), and (b) over **all** Unicode scalar values
  U+0000 to U+10FFFF, the set of scalars the normalizer skips is exactly this list, so widening has
  to edit the literal and the ADR in the same change. The pinned list has 12 scalars: U+0020, U+0009,
  U+000A, U+000D, U+00A0, U+002D, U+2010, U+2011, U+2012, U+2013, U+2014, U+2015.
- **The test covers the whole classification, not only the skipped set.** Pinning only the
  separators would let a change that moves a scalar between *kept* and *rejected* (for example
  accepting a fullwidth letter, or rejecting a digit) pass unnoticed. The test
  `normalizer_classification_is_pinned` (with `separator_set_is_pinned` as its separator
  assertion (a)) holds, as literals in the test file:
  - KEPT (36): `0-9`, `a-z`; KEPT-LOWERCASED (26): `A-Z`, each mapped to its ASCII lowercase
    letter (the 26 pairs are listed, not computed with `to_ascii_lowercase`, so a wrong mapping
    cannot cancel itself); SKIPPED (12): the list above; REJECTED: every other scalar value.
  - Over **all** Unicode scalar values (U+0000 to U+10FFFF without the surrogate range; 1,112,064
    values) the test probes the **real parser** through its public entry point, with
    `probe(c) = parse_typed(first 63 characters of vector 1 + c)`, and requires: KEPT gives
    `Ok` with the 64th character equal to `c`; KEPT-LOWERCASED gives `Ok` with the 64th character
    equal to the listed lowercase letter; SKIPPED gives `TooShort`; REJECTED gives
    `InvalidCharacter { index: 63 }`. Every scalar falls into exactly one class (the classes
    are disjoint and their union is checked, so a scalar in no class or in two classes fails).
  - The class sizes are asserted as numbers as well (36 / 26 / 12 / 1,111,990 rejected = 1,112,064 - 74),
    so editing a literal without noticing its size still fails the count.
  - Allowed edits, always together with an ADR addendum: REJECTED to SKIPPED (widening). Never
    allowed: any move out of KEPT, KEPT-LOWERCASED or SKIPPED, and any move of a scalar into KEPT
    or KEPT-LOWERCASED (a new separator must not change what is kept, above).
  - The test runs in the normal `cargo test` of `crates/crypto` (about 1.1 million short parses, no
    heap secret beyond the test seed) and is not `#[ignore]`d.

Properties (tested): normalize(canonical) = canonical; idempotent; every accepted input yields
exactly one canonical string; the set of canonical strings accepted equals the set libsignal's
`AccountEntropyPool::from_str` accepts (test `normalizer_and_libsignal_agree_on_canonical_strings`:
all 256 values of one slot plus lengths 0, 1, 63, 65, 128).

Seeds that arrive by device provisioning (a libsignal message from another Pigeon device, §3.2) are
parsed **strictly**: exactly 64 canonical bytes, no normalization.

### 2.3 Derivation

Exact, frozen definition (all lengths in bytes):

```
IKM   = the 64 canonical ASCII bytes of the seed (not decoded to a number, not hashed first)
salt  = none            (hkdf crate: Hkdf::<Sha256>::new(None, ikm); RFC 5869 §2.2 => HashLen = 32 zero bytes)
info  = label           (ASCII, no NUL terminator, no length prefix, no counter)
L     = 32
OKM   = HKDF-Expand(HKDF-Extract(salt, IKM), info, 32)          RFC 5869, SHA-256
```

| Label (`info`) | Bytes | Output | Use |
|---|---|---|---|
| `pigeon.identity.v1` | 18 | `OKM` is passed to `PrivateKey::deserialize` (clamps) then `IdentityKeyPair::try_from(PrivateKey)` | Account identity (spec §3.1). Public key serialization is 33 bytes, prefix `0x05` |
| `pigeon.history.v1` | 17 | `OKM` = `HistoryKey`, a 256-bit symmetric **root** | Encryption of account state and history stored in the swarms (spec §4.4) |

Rules for labels:

- Labels are `pigeon.<purpose>.v<N>`. The registry is this table; a new derivation adds a row (by an
  ADR addendum) and uses a new label. A label's definition never changes. A different identity
  derivation would be `pigeon.identity.v2`, which is a new account (spec §3.5: rotating the identity
  is creating an account), never a silent migration.
- Never reuse libsignal's labels (`20240801_SIGNAL_*`): distinct `info` strings give independent
  outputs from the same IKM (RFC 5869 §3.2), which is also what keeps Pigeon's keys independent of
  anything Signal derives from the same pool.
- `HistoryKey` is a root. The cipher, the object format and any sub-keys are fixed by the later
  history-format ADR (derive sub-keys from `HistoryKey` with HKDF-Expand and new infos). Until then
  it must not be used directly as an AEAD key for more than one purpose. Identity key and history
  key are independent of each other, but both follow from the seed, so any device holding the seed
  holds both (by design, spec §3.2 step 2).

#### [A4] Registry of every `pigeon.` string, including the signing domains of the device auth key

The HKDF labels above are one kind of `pigeon.` string. The other kinds are the prefix of the `AccountId`
hash (2.9) and the domain-separation prefixes of the messages signed with the **device auth key**
(`crates/crypto/src/device_auth.rs`, `XEdDSA`, spec §3.2), and the kinds listed below. This table lists all of
them side by side; it is the registry for every kind, and `crates/proto/src/signing_domains.rs` checks it against
the code. It also lists:

- the signing domains of the **account identity key**: the records signed by the identity key (`HandleEntry`,
  spec §3.6.4; `IdentityDoc`, `DeviceList`, `Profile`, the governance-log operation, the MLS binding certificate;
  ADR 0011 maps each record to its domain), and the hash prefixes of the username index keys (spec §3.6.4);
- the local-protection strings (ADR 0002 §2.6, ADR 0008 §2.8 and §2.9): the unlock and factor HKDF infos, the
  RFC 9380 `hash_to_curve` DSTs of the factor peer points (kind "hash-to-curve DST") and the fixed messages a TPM
  key MACs or signs (kind "hardware input");
- the purpose strings at the start of the associated data of an AEAD under the root key (kind "AEAD associated
  data"; records below);
- the strings of the sealed rendezvous record of a private network (ADR 0010 §2.3): three HKDF infos under the
  network key, the hedged nonce domain, and the envelope domain signed with a node's per-network libp2p key (kind
  "signing domain (node network key)", rules below);
- the strings of the mailbox write permission (spec §4.5.10): two hash prefixes, two HKDF infos, one signing
  domain of the device auth key and, in two kinds, the domains signed with the mailbox key and with the mailbox
  write key (rules below); two older domains are marked retired.

A row whose "Defined in" cell starts with "not yet in code" is fixed by the design but not yet written in
the code (rules below). HKDF infos, hash-to-curve DSTs, hardware inputs and AEAD associated data may have more
than one dot-separated segment before the version, `pigeon.<segment>(.<segment>)*.v<N>` (ADR 0002 §2.6 already
writes `pigeon.<purpose>[.<mode>].v<N>`); a signing domain of any key and a hash prefix keep the one-purpose form
`pigeon.<purpose>.v<N>` (both are prefixes of variable data), and signing domains keep their prefix rules below.
Tests: `every_registered_string_follows_the_label_form` (per kind), planted-bug controls
`a_signing_domain_or_hash_prefix_may_not_use_the_segmented_form` and `malformed_segmented_labels_are_refused`.

<!-- pigeon-string-registry:start -->
| String | Bytes | Kind | Input it separates | Defined in | Use |
|---|---|---|---|---|---|
| `pigeon.identity.v1` | 18 | HKDF info | HKDF of the seed | `crates/crypto/src/derive.rs`, `IDENTITY_LABEL` | Account identity key (2.3) |
| `pigeon.identity-pq.v1` | 21 | HKDF info | HKDF of the seed | `crates/crypto/src/derive.rs`, `IDENTITY_PQ_LABEL` | **[A12]** Seed ξ of the ML-DSA-65 identity key of the dual signatures (spec §3.12.6, PS-265) |
| `pigeon.history.v1` | 17 | HKDF info | HKDF of the seed | `crates/crypto/src/history/keys.rs`, `ROOT_LABEL_KEY_VERSION_1` (PS-387; `derive.rs` `HISTORY_LABEL` keeps the vector test) | `HistoryKey` (2.3) |
| `pigeon.history.object-key.v1` | 28 | HKDF info | HKDF-Expand of `HistoryKey` (PRK), `info = label \|\| 0x00 \|\| header (35)` | `crates/crypto/src/history/keys.rs`, `OBJECT_KEY_LABEL` (PS-387) | **[A16]** Per-object key of an encrypted history object (ADR 0019 §2.3) |
| `pigeon.account-id.v1` | 20 | hash prefix | SHA-256 of the identity public key | `crates/crypto/src/account.rs`, `ACCOUNT_ID_PREFIX` | `AccountId` (2.9) |
| `pigeon.device-address.v1` | 24 | hash prefix | SHA-256 of a device authentication public key (33 bytes, canonical) | `crates/crypto/src/address.rs`, `DEVICE_ADDRESS_PREFIX` | **[A13]** Device part of a libsignal address name, `hex(AccountId) "." hex(SHA-256("pigeon.device-address.v1" \|\| device_auth_public_key))`, so a reused device id is a new address (spec §3.10.5) |
| `pigeon.device-fingerprint.v1` | 28 | hash prefix | SHA-256 of a device authentication public key (33 bytes, canonical) | `crates/crypto/src/device_fingerprint.rs`, `DEVICE_FINGERPRINT_PREFIX` | **[A28]** Short device fingerprint, display only: the first 10 bytes of `SHA-256("pigeon.device-fingerprint.v1" \|\| device_auth_public_key (33))`, written as 16 Crockford base32 symbols in four groups of four (2.10; ADR 0027 §2.4) |
| `pigeon.mailbox-get.v1` | 21 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/challenge.rs`, `GET_PROOF_DOMAIN` | `Get` proof: `"pigeon.mailbox-get.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| mailbox_id (32) \|\| nonce (32)` (spec §4.5, card PS-082) **[A21] Retired** (spec §4.5.10): stays registered, because old signatures exist, and is never signed again: the node card PS-498 removed `/pigeon/mailbox/0` and the sdk card PS-501 moved to the mailbox key, so no code path signs it (the constant stays only to keep the string registered) |
| `pigeon.mailbox-register.v1` | 26 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/challenge.rs`, `REGISTER_PROOF_DOMAIN` | `Register` proof of possession: `"pigeon.mailbox-register.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| mailbox_id (32) \|\| public_key (33) \|\| nonce (32)` (spec §4.5, card PS-123) **[A21] Retired** (spec §4.5.10): stays registered, because old signatures exist, and is never signed again: the node card PS-498 removed `/pigeon/mailbox/0` and the sdk card PS-501 moved to the mailbox key, so no code path signs it (the constant stays only to keep the string registered) |
| `pigeon.device-bundle.v1` | 23 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/directory.rs`, `DEVICE_BUNDLE_DOMAIN` | **[A14]** Static part of a device bundle: `"pigeon.device-bundle.v1" \|\| account_id (32) \|\| u8 device_id \|\| u64 version (BE) \|\| u32 registration_id (BE) \|\| identity_public_key (33) \|\| device_auth_public_key (33) \|\| u32 signed_prekey_id (BE) \|\| signed_prekey (33) \|\| signed_prekey_signature (64) \|\| u32 kyber_prekey_id (BE) \|\| kyber_prekey (1569) \|\| kyber_prekey_signature (64)` (ADR 0014 §2.6) |
| `pigeon.prekey-batch.v1` | 22 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/directory.rs`, `PREKEY_BATCH_DOMAIN` | **[A14]** Batch of one-time prekeys, bound to one node: `"pigeon.prekey-batch.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| account_id (32) \|\| u8 device_id \|\| u64 sequence (BE) \|\| u8 count \|\| count x (u32 id (BE) \|\| public_key (33))` (ADR 0014 §2.6) |
| `pigeon.session-binding.v1` | 25 | signing domain (device auth key) | `XEdDSA` signature by the device auth key of the initiator of a session | `crates/proto/src/session_binding.rs`, `SESSION_BINDING_DOMAIN` | **[A20] [A22]** CB1 session binding: `"pigeon.session-binding.v1" \|\| initiator account_id (32) \|\| u8 initiator device_id \|\| initiator device_auth_public_key (33) \|\| responder account_id (32) \|\| u8 responder device_id \|\| responder device_auth_public_key (33) \|\| base_key (33)`, 190 bytes; the verifier rebuilds it and never parses it (spec §3.11.4) |
| `pigeon.mailbox-id.v1` | 20 | hash prefix | SHA-256 of a mailbox public key (33 bytes, canonical) | `crates/crypto/src/mailbox_key.rs`, `MAILBOX_ID_PREFIX` | **[A21]** Mailbox id, 32 bytes: `SHA-256("pigeon.mailbox-id.v1" \|\| MK_public (33))`, computed only from a validated canonical key (spec §4.5.1) |
| `pigeon.intro-queue-key.v1` | 25 | hash prefix | SHA-256 of an `AccountId` and a device id | `crates/crypto/src/intro_queue_key.rs`, `INTRO_QUEUE_KEY_PREFIX` (carrier type `IntroQueueKey` in `crates/proto/src/mailbox_v1/identifiers.rs`) | **[A21]** Intro queue key and challenge subject: `SHA-256("pigeon.intro-queue-key.v1" \|\| account_id (32) \|\| u8 device_id)`; also the temporary identity of linking (spec §4.5.8) |
| `pigeon.mailbox-keys.v1` | 22 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_KEYS_DOMAIN` | **[A21]** Registration record: binds a mailbox id to its read key and its current write key, signed by `MK` (spec §4.5.3) |
| `pigeon.mailbox-read.v1` | 22 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_READ_DOMAIN` | **[A21]** Read proof of `Get` over a read challenge (spec §4.5.4) |
| `pigeon.mailbox-confirm.v1` | 25 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK`, not node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_CONFIRM_DOMAIN` | **[A32]** Confirm of processed mailbox blobs: `"pigeon.mailbox-confirm.v1" \|\| mailbox_id (32) \|\| u64 BE confirm_ts_ms \|\| u8 n \|\| n digests (32 each, strictly ascending, 1 <= n <= 64)`; self-certifying, no nonce (spec §4.5.9; bytes built by `mailbox_confirm_signed_bytes`) |
| `pigeon.mailbox-put.v1` | 21 | signing domain (mailbox write key) | `XEdDSA` signature by the mailbox write key `WK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_PUT_DOMAIN` | **[A21]** Write proof of `Put` (spec §4.5.5) |
| `pigeon.intro-read.v1` | 20 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/mailbox_v1/domains.rs`, `INTRO_READ_DOMAIN` | **[A21]** Intro-queue read proof (spec §4.5.8), by the active device key or, for linking, the temporary bundle's device key |
| `pigeon.linking-bundle.v1` | 24 | signing domain (identity key) | `XEdDSA` signature by a temporary identity key of device linking | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_BUNDLE_DOMAIN` | Linking bundle: `"pigeon.linking-bundle.v1" \|\| account_id (32) \|\| bundle[0..1817]` (spec §3.8.2) |
| `pigeon.linking-fingerprint.v1` | 29 | hash prefix | SHA-256 of a 1 881-byte linking bundle | `crates/crypto/src/identity_records/linking_bundle/fingerprint.rs`, `LINKING_FINGERPRINT_PREFIX` | Fingerprint of the linking code: `SHA-256("pigeon.linking-fingerprint.v1" \|\| bundle (1881))` (spec §3.8.3) |
| `pigeon.linking-close.v1` | 23 | signing domain (device auth key) | `XEdDSA` signature by a temporary device key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_CLOSE_DOMAIN` | Close proof: `"pigeon.linking-close.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| account_id (32) \|\| nonce (32)` (spec §3.8.5) |
| `pigeon.linking-confirm.v1` | 25 | signing domain (device auth key) | `XEdDSA` signature by a temporary device key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_CONFIRM_DOMAIN` | **[A29]** Confirm of the temporary intro queue: `"pigeon.linking-confirm.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| queue_key (32) \|\| nonce (32) \|\| u8 n \|\| n names (32 each, strictly ascending, 1 <= n <= 64)` (spec §3.8.5, "ConfirmLinkingIntro"; bytes built by `linking_confirm_signed_bytes`) |
| `pigeon.intro-confirm.v1` | 23 | signing domain (device auth key) | `XEdDSA` signature by the device auth key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `INTRO_CONFIRM_DOMAIN` | **[A32]** Confirm of processed blobs of a device's intro queue: `"pigeon.intro-confirm.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| queue_key (32) \|\| nonce (32) \|\| u8 n \|\| n names (32 each, strictly ascending, 1 <= n <= 64)`, the linking confirm layout under its own domain (spec §4.5.8; bytes built by `intro_confirm_signed_bytes`) |
| `pigeon.handle-entry.v1` | 22 | signing domain (identity key) | `XEdDSA` signature by the account identity key | not yet in code (PS-157, `pigeon-proto`) | `HandleEntry`: `"pigeon.handle-entry.v1" \|\| u8 kind \|\| u8 len(name) \|\| name \|\| account_id (32) \|\| identity_public_key (33) \|\| u8 len(network_id) \|\| network_id \|\| u64 version (BE) \|\| u64 published_at (BE)` (spec §3.6.4) |
| `pigeon.handle-index-key.v1` | 26 | hash prefix | SHA-256 of a full handle | not yet in code (PS-157) | Full-handle index key: `SHA-256("pigeon.handle-index-key.v1" \|\| u8 len(name) \|\| name \|\| first 10 bytes of account_id)` (spec §3.6.4) |
| `pigeon.handle-name-key.v1` | 25 | hash prefix | SHA-256 of a bare name | not yet in code (PS-157) | Name-only index key: `SHA-256("pigeon.handle-name-key.v1" \|\| u8 len(name) \|\| name)` (spec §3.6.4) |
| `pigeon.identity-doc-key.v1` | 26 | hash prefix | SHA-256 of an `AccountId` | not yet in code (PS-309, `pigeon-proto`) | **[A14]** Swarm key of the `IdentityDoc`: `SHA-256("pigeon.identity-doc-key.v1" \|\| account_id (32))` (ADR 0014 §2.3) |
| `pigeon.device-list-key.v1` | 25 | hash prefix | SHA-256 of an `AccountId` | not yet in code (PS-309, `pigeon-proto`) | **[A14]** Swarm key of the `DeviceList`: `SHA-256("pigeon.device-list-key.v1" \|\| account_id (32))` (ADR 0014 §2.3) |
| `pigeon.profile-key.v1` | 21 | hash prefix | SHA-256 of an `AccountId` | not yet in code (PS-309, `pigeon-proto`) | **[A14]** Swarm key of the `Profile`: `SHA-256("pigeon.profile-key.v1" \|\| account_id (32))` (ADR 0014 §2.3) |
| `pigeon.device-bundle-key.v1` | 27 | hash prefix | SHA-256 of an `AccountId` and a device id | not yet in code (PS-309, `pigeon-proto`) | **[A14]** Swarm key of a device bundle and its one-time prekey pool: `SHA-256("pigeon.device-bundle-key.v1" \|\| account_id (32) \|\| u8 device_id)` (ADR 0014 §2.3) |
| `pigeon.identity-doc.v1` | 22 | signing domain (identity key) | `XEdDSA` and ML-DSA-65 signatures by the account identity (spec §3.12.6) | `crates/proto/src/identity_records.rs`, `IDENTITY_DOC_DOMAIN` | **[A13]** `IdentityDoc`: `"pigeon.identity-doc.v1" \|\| account_id (32) \|\| u64 version (BE) \|\| identity_public_key (33) \|\| identity_pq_public_key (1952) \|\| u8 count \|\| count x (u8 len(network_id) \|\| network_id)` (spec §3.1; layout PS-020; spec §3.9.2) |
| `pigeon.device-list.v1` | 21 | signing domain (identity key) | `XEdDSA` and ML-DSA-65 signatures by the account identity (spec §3.12.6) | `crates/proto/src/identity_records.rs`, `DEVICE_LIST_DOMAIN` | **[A13]** `DeviceList`: `"pigeon.device-list.v1" \|\| account_id (32) \|\| u64 version (BE) \|\| u16 count \|\| count x (auth_public_key (33) \|\| u8 device_id \|\| u8 state)` (spec §3.1, §3.2; layout PS-020; spec §3.9.2) |
| `pigeon.profile.v1` | 17 | signing domain (identity key) | `XEdDSA` and ML-DSA-65 signatures by the account identity (spec §3.12.6) | `crates/proto/src/identity_records.rs`, `PROFILE_DOMAIN` | **[A13]** `Profile`: `"pigeon.profile.v1" \|\| account_id (32) \|\| u64 version (BE) \|\| u16 len(display_name) \|\| display_name \|\| thumbnail(avatar) \|\| thumbnail(banner) \|\| reference(avatar original) \|\| reference(banner original)`, each image with its declared size (spec §3.1; layout PS-020, PS-299; spec §3.9.2) |
| `pigeon.governance-op.v1` | 23 | signing domain (identity key) | `XEdDSA` signature by an administrator's identity key | not yet in code (PS-042, `pigeon-proto`) | Governance-log operation: `"pigeon.governance-op.v1" \|\| u8 operation kind \|\| canonical operation bytes` (spec §4.6; spec §3.9.2) |
| `pigeon.mls-binding.v1` | 21 | signing domain (identity key) | `XEdDSA` signature by the account identity key | not yet in code (the MLS binding card, phase 3, `pigeon-proto`) | MLS binding certificate: `"pigeon.mls-binding.v1" \|\| 0x00 \|\| the 88 certificate bytes before the signature` (ADR 0006 §2.4; spec §3.9.2) |
| `pigeon.account-seal.v1` | 22 | signing domain (identity key) | `XEdDSA` and ML-DSA-65 signatures by the account identity, the domain also the FIPS 204 context (spec §3.7.1) | not yet in code (PS-529, `pigeon-proto`) | `AccountSeal`: `"pigeon.account-seal.v1" \|\| account_id (32)` (spec §3.7.1, §3.9.2) |
| `pigeon.unlock.v1` | 16 | HKDF info | HKDF of `pw_key ‖ factor` | `crates/crypto/src/kdf/combine.rs`, `LABEL_UNLOCK` | Wrap key of the root key, password and factor (ADR 0002 §2.6) |
| `pigeon.unlock.nopw.v1` | 21 | HKDF info | HKDF of the factor, per-wrap salt | `crates/crypto/src/kdf/combine.rs`, `LABEL_UNLOCK_NO_PASSWORD` | Wrap key without password, T0 and desktop only (ADR 0002 §2.6, ADR 0008 §2.9) |
| `pigeon.unlock.pwonly.v1` | 23 | HKDF info | HKDF of `pw_key` | `crates/crypto/src/kdf/combine.rs`, `LABEL_UNLOCK_PASSWORD_ONLY` | Wrap key of the T2 tier, password only (ADR 0008 §2.9) |
| `pigeon.store.sqlcipher.v1` | 25 | AEAD associated data | AES-256-GCM of the database key under the root key | `crates/crypto/src/local_protection/seal.rs`, `DATABASE_KEY_AAD` | **[A9]** First part of the AAD of the wrapped `SQLCipher` key (spec §3.3 "it wraps the key of the SQLCipher database"; PS-021) |
| `pigeon.store.device-auth-key.v1` | 31 | AEAD associated data | AES-256-GCM of the device auth key under the root key | `crates/crypto/src/local_protection/seal.rs`, `DEVICE_KEY_AAD` | **[A17]** First part of the AAD of the wrapped device auth key: `label \|\| u8 format version \|\| u32 registration_id (BE)`, so the stored key and the public `registration_id` stay one pair (spec §3.2, §3.3; PS-117) |
| `pigeon.store.private-prekeys.v1` | 31 | AEAD associated data | AES-256-GCM of the private prekeys (signed, Kyber and one-time) under the root key | `crates/crypto/src/local_protection/seal/prekeys.rs`, `PRIVATE_PREKEYS_AAD` | **[A18]** First part of the AAD of the sealed private prekeys: `label \|\| u8 format version \|\| u32 registration_id (BE) \|\| u8 device_id`, so the stored keys and the public pair (`registration_id`, `device_id`) stay one unit (spec §3.2, §3.3; PS-420) |
| `pigeon.store.mailbox-key.v1` | 27 | AEAD associated data | AES-256-GCM of the mailbox key `MK` under the root key | `crates/crypto/src/local_protection/seal/scalar.rs`, `ScalarKind::label` | **[A23]** First part of the AAD of the sealed mailbox key: `label \|\| u8 format version \|\| mailbox_id (32) \|\| MK_public (33)`, so the stored key, its mailbox id and its public half stay one unit (spec §4.5.2; PS-510) |
| `pigeon.store.mailbox-write-key.v1` | 33 | AEAD associated data | AES-256-GCM of the mailbox write key `WK` under the root key | `crates/crypto/src/local_protection/seal/scalar.rs`, `ScalarKind::label` | **[A23]** First part of the AAD of the sealed write key: `label \|\| u8 format version \|\| mailbox_id (32) \|\| WK_public (33)`, so the key, the mailbox and the registration version (the public half) stay one unit (spec §4.5.2; PS-510) |
| `pigeon.store.received-write-key.v1` | 34 | AEAD associated data | AES-256-GCM of a write key read from a grant under the root key | `crates/crypto/src/local_protection/seal/scalar.rs`, `ScalarKind::label` | **[A30]** First part of the AAD of a sealed received write key: `label \|\| u8 format version \|\| mailbox_id (32) \|\| public half (33)`, the layout of [A23] under its own kind, so a received key never opens as an own write key (spec §4.5.5; PS-864) |
| `pigeon.store.seed.v1` | 20 | AEAD associated data | AES-256-GCM of the recovery seed under the root key | `crates/crypto/src/local_protection/seal/seed.rs`, `SEED_AAD` | **[A27]** First part of the AAD of the sealed seed: `label \|\| u8 format version \|\| account_id (32)`, so a sealed seed opens only for the account the profile is bound to; after the tag the seed must derive that account id (spec §3.4 invariant 2; PS-826) |
| `pigeon.factor.macos-se.v1` | 25 | HKDF info | HKDF of the raw Secure Enclave ECDH output | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `macos-se` (ADR 0008 §2.8) |
| `pigeon.factor.windows-tpm.v1` | 28 | HKDF info | HKDF of the raw TPM ECDH output | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `windows-tpm` (ADR 0008 §2.8) |
| `pigeon.factor.windows-tpm-rsa.v1` | 32 | HKDF info | HKDF of the raw TPM RSA signature | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `windows-tpm-rsa` (ADR 0008 §2.8) |
| `pigeon.factor.linux-tpm.v1` | 26 | HKDF info | HKDF of the raw `TPM2_HMAC` output | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `linux-tpm` (ADR 0008 §2.8) |
| `pigeon.factor.os-keychain.v1` | 28 | HKDF info | HKDF of the stored T1 value | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `os-keychain` (ADR 0008 §2.8) |
| `pigeon.factor.macos-se.peer.v1` | 30 | hash-to-curve DST | RFC 9380 `hash_to_curve`, `P256_XMD:SHA-256_SSWU_RO_`, empty message | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Peer point of the `macos-se` ECDH (ADR 0008 §2.8) |
| `pigeon.factor.windows-tpm.peer.v1` | 33 | hash-to-curve DST | RFC 9380 `hash_to_curve`, `P256_XMD:SHA-256_SSWU_RO_`, empty message | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Peer point of the `windows-tpm` ECDH (ADR 0008 §2.8) |
| `pigeon.factor.linux-tpm.input.v1` | 32 | hardware input | `TPM2_HMAC` by the TPM-resident key | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Fixed HMAC message of kind `linux-tpm` (ADR 0008 §2.8) |
| `pigeon.factor.windows-tpm-rsa.input.v1` | 38 | hardware input | RSA PKCS#1 v1.5 signature of its SHA-256 by the TPM key | `crates/crypto/src/factor_construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/it/factor_vectors.rs`) | Fixed signed message of kind `windows-tpm-rsa` (ADR 0008 §2.8) |
| `pigeon.random.root-key.v1` | 25 | HKDF info | Hedged derivation (ADR 0013 §3.2): HKDF, salt = OS bytes, IKM = seed | `crates/crypto/src/random.rs`, `ROOT_KEY_DOMAIN` | **[A10]** Root key when a seed is in memory (ADR 0013 §3.3 row 3); **[A26]** context = u64 BE process start time (ms) ‖ u64 BE process counter of this domain, as `pigeon.random.mailbox-key.v1` |
| `pigeon.random.hedge-key.v1` | 26 | HKDF info | HKDF of the root key, no salt | `crates/crypto/src/random.rs`, `HEDGE_KEY_DOMAIN` | **[A10]** Client hedge key `HK` (ADR 0013 §3.2, row 4) |
| `pigeon.random.wrap-salt.v1` | 26 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto/src/random.rs`, `WRAP_SALT_DOMAIN` | **[A10]** Argon2 salt or no-password HKDF salt of a root-key wrap (ADR 0013 row 5) |
| `pigeon.random.wrap-nonce.v1` | 27 | HKDF info | Hedged derivation, IKM = `HK` ‖ root key | `crates/crypto/src/random.rs`, `WRAP_NONCE_DOMAIN` | **[A10]** AES-GCM nonce of a root-key wrap (ADR 0013 row 6) |
| `pigeon.random.database-key.v1` | 29 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto/src/random.rs`, `DATABASE_KEY_DOMAIN` | **[A10]** `SQLCipher` database key (ADR 0013 row 7) |
| `pigeon.random.database-key-nonce.v1` | 35 | HKDF info | Hedged derivation, IKM = `HK` ‖ database key | `crates/crypto/src/random.rs`, `DATABASE_KEY_NONCE_DOMAIN` | **[A10]** AES-GCM nonce of the wrapped database key (ADR 0013 row 8) |
| `pigeon.random.device-auth-key.v1` | 32 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto/src/random.rs`, `DEVICE_AUTH_KEY_DOMAIN` | **[A10]** Device auth key (ADR 0013 row 9); **[A26]** context = u64 BE process start time (ms) ‖ u64 BE process counter of this domain, as `pigeon.random.mailbox-key.v1` (replaces the empty context of **[A25]**) |
| `pigeon.random.mailbox-id.v1` | 27 | HKDF info | Hedged derivation, IKM = `HK` | not yet in code (PS-239, ADR 0013; withdrawn by [A21], never defined) | **[A10]** Mailbox id (ADR 0013 row 10). **[A21] Withdrawn** (spec §4.5.10): the id is no longer drawn, it is derived from `MK_public`; the string stays registered so no other card takes it |
| `pigeon.random.mailbox-key.v1` | 28 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` | `crates/crypto/src/mailbox_key.rs`, `MAILBOX_KEY_RANDOM_DOMAIN` | **[A21]** Hedged mailbox key `MK` (ADR 0013 row 26; spec §4.5.10); context = u64 BE process start time (ms) ‖ u64 BE per-domain process counter |
| `pigeon.random.mailbox-write-key.v1` | 34 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` | `crates/crypto/src/mailbox_write_key.rs`, `MAILBOX_WRITE_KEY_RANDOM_DOMAIN` | **[A21]** Hedged write key `WK` (ADR 0013 row 27; spec §4.5.10); context as row 26, with the counter of its own domain |
| `pigeon.random.mailbox-key-nonce.v1` | 34 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` ‖ the 32-byte scalar of `MK` | `crates/crypto/src/random.rs`, `MAILBOX_KEY_NONCE_DOMAIN` | **[A23]** AES-GCM nonce of the sealed mailbox key `MK` (ADR 0013 row 28); context = u16 BE len(AAD) ‖ AAD (`pigeon.store.mailbox-key.v1` ‖ version ‖ mailbox id ‖ `MK_public`, 93 bytes) |
| `pigeon.random.mailbox-write-key-nonce.v1` | 40 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` ‖ the 32-byte scalar of `WK` | `crates/crypto/src/random.rs`, `MAILBOX_WRITE_KEY_NONCE_DOMAIN` | **[A23]** AES-GCM nonce of the sealed write key `WK` (ADR 0013 row 28); context as above with the write-key label and `WK_public` (99 bytes) |
| `pigeon.random.node-hedge-key.v1` | 31 | HKDF info | HKDF of the node's persistent secret, no salt | not yet in code (PS-240, ADR 0013, after PS-103) | **[A10]** Node hedge key `NHK` (ADR 0013 row 11) |
| `pigeon.random.os-keychain-value.v1` | 34 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto/src/random.rs`, `OS_KEYCHAIN_VALUE_DOMAIN` | **[A10]** T1 `os-keychain` factor value (ADR 0013 row 20; ADR 0008 §2.8 row `0x10`) |
| `pigeon.random.challenge-nonce.v1` | 32 | HKDF info | Hedged derivation, IKM = `NHK` | not yet in code (PS-240, ADR 0013, after PS-103) | **[A10]** Read and register challenge nonce (ADR 0013 row 12) |
| `pigeon.random.history-object-id.v1` | 34 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` \|\| u32 BE len(plaintext) \|\| plaintext | `crates/crypto/src/history/object_id.rs`, `OBJECT_ID_DOMAIN` (PS-387) | **[A16]** Object id of an encrypted history object (ADR 0019 §2.4; ADR 0013 row 22) |
| `pigeon.random.device-auth-key-nonce.v1` | 38 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` \|\| device auth key (32) | `crates/crypto/src/random.rs`, `DEVICE_AUTH_KEY_NONCE_DOMAIN` | **[A17]** AES-GCM nonce of the wrapped device auth key (ADR 0013 row 23); context = `u16 BE len(AAD) \|\| AAD` |
| `pigeon.random.private-prekeys-nonce.v1` | 38 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` \|\| u32 BE len(plaintext) \|\| plaintext of the private prekeys (at most 11 856 bytes) | `crates/crypto/src/random.rs`, `PRIVATE_PREKEYS_NONCE_DOMAIN` | **[A18]** AES-GCM nonce of the sealed private prekeys (ADR 0013 row 24); context = `u16 BE len(AAD) \|\| AAD`; **[A25]** the `u32` BE length prefix of the variable-length plaintext (ADR 0013 §3.2) |
| `pigeon.random.received-write-key-nonce.v1` | 41 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` ‖ the 32-byte scalar of the received key | `crates/crypto/src/random.rs`, `RECEIVED_WRITE_KEY_NONCE_DOMAIN` | **[A30]** AES-GCM nonce of a sealed received write key (ADR 0013 row 30); context `u16 BE len(AAD) ‖ AAD` with the received label and the public half (100 bytes) |
| `pigeon.random.seed-nonce.v1` | 27 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` \|\| the 64 seed bytes | `crates/crypto/src/random.rs`, `SEED_NONCE_DOMAIN` | **[A27]** AES-GCM nonce of the sealed seed (ADR 0013 row 29); context = `u16 BE len(AAD) \|\| AAD` |
| `pigeon.rendezvous.name-key.v1` | 29 | HKDF info | HKDF-Expand of the rendezvous PRK (`HKDF-Extract(salt = none, IKM = pnet key (32))`), `info = label \|\| 0x00 \|\| u64 BE epoch \|\| u16 BE slot` | not yet in code (PS-030, ADR 0010) | **[A19]** Ed25519 seed of the IPNS name key of one slot in one epoch of a private network (ADR 0010 §2.3.3) |
| `pigeon.rendezvous.seal-key.v1` | 29 | HKDF info | HKDF-Expand of the rendezvous PRK, `info = label \|\| 0x00 \|\| u64 BE epoch` | not yet in code (PS-030, ADR 0010) | **[A19]** AES-256-GCM key of the sealed rendezvous records of one epoch (ADR 0010 §2.3.4) |
| `pigeon.rendezvous.nonce-key.v1` | 30 | HKDF info | HKDF-Expand of the rendezvous PRK, `info = label \|\| 0x00 \|\| u64 BE epoch` | not yet in code (PS-030, ADR 0010) | **[A19]** Hedge secret `S` of the seal nonces of one epoch (ADR 0010 §2.3.4; ADR 0013 row 25) |
| `pigeon.random.rendezvous-nonce.v1` | 33 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = nonce key (32) \|\| padded plaintext (4 096) | not yet in code (PS-030, ADR 0013) | **[A19]** AES-GCM nonce of a sealed rendezvous record (ADR 0013 row 25); context = `u16 BE len(AAD) \|\| AAD` (41 bytes) |
| `pigeon.rendezvous-envelope.v1` | 29 | signing domain (node network key) | Ed25519 signature by a node's per-network libp2p identity key | not yet in code (PS-030, `pigeon-proto`) | **[A19]** Envelope of the sealed rendezvous record: `"pigeon.rendezvous-envelope.v1" \|\| u8 blob version \|\| name public key (32) \|\| u64 BE seq \|\| body` (ADR 0010 §2.3.5) |
<!-- pigeon-string-registry:end -->

Rules for every kind:

- No registered string contains `0x00` (the form check refuses it). A hedged derivation writes
  `info = domain ‖ 0x00 ‖ context` (ADR 0013 §3.2), so the separator ends the domain unambiguously and
  prefix-relatedness between these infos is harmless, as for every HKDF info.
- A hash-to-curve DST, a hardware input and an AEAD associated data string are never a prefix of a signed
  message, so the prefix rules of signing domains do not apply to them; distinctness from every other
  registered string does.
- The swarm-key hash prefixes of ADR 0014 §2.3 end in `-key`, so none is a prefix of a signing domain
  (`pigeon.profile-key.v1` against `pigeon.profile.v1`).
- The lists are checked across every key: `all_signing_domains` feeds the prefix-free and cross-protocol checks
  (`no_two_signing_domains_are_prefix_related`, `no_signing_domain_is_prefix_related_to_a_libsignal_signing_context`);
  strings of the other kinds are in `OTHER_PIGEON_STRINGS`. Pins of single domains:
  `the_device_auth_list_registers_the_session_binding_domain`, `the_device_auth_list_registers_the_intro_read_domain`,
  `the_mailbox_key_lists_register_their_domains`.
- Not registered here: the membership certificate, the join request and the node administration actions
  (their design cards register them, spec §3.9.2); the public-network string `pigeon.rendezvous.public.v1`
  (ADR 0010 §2.2, spec §4.3.1), which is hashed whole into the well-known provider key and does not fit the
  one-purpose form of a hash prefix: PS-030 registers it when it writes it, with a kind for a whole hashed
  string or a renamed string (ADR 0010 §5); and the spike labels `pigeon.rendezvous.v1/name/` + slot and
  `pigeon.rendezvous.v1.enc` (spike only).

Rules for signing domains of the device auth key:

- **No signing domain is a prefix of another** (and no two are equal). A signed message is
  `domain || fields` and the domain carries no length, so if one domain were a prefix of another, every
  message signed for the longer one would also start with the shorter one, and the domain would no
  longer say which purpose a signature was made for. With a prefix-free set, the first bytes of a signed
  message name exactly one purpose. Consequence for versions: `.v1` is a prefix of `.v10`, so a purpose
  goes from `.v9` to a new purpose name, never to `.v10`.
- Every message the device auth key signs starts with a registered signing domain; the key signs
  nothing else (no bare nonce, no unprefixed bytes).
- A signing domain has the form `pigeon.<purpose>.v<N>` (printable ASCII, no NUL, no length prefix) and
  is distinct from every HKDF info and hash prefix in the table, so no string has two kinds.
- Signing domains are defined in `pigeon-proto`, next to the function that builds the signed message,
  because node and client both build it from there. A retired domain stays in the table and in the list:
  old signatures still exist.
- Adding a signing domain is one row here, by addendum, and
  one line in `DEVICE_AUTH_SIGNING_DOMAINS` (`crates/proto/src/signing_domains.rs`). The tests in that file
  fail when two registered domains are prefix-related or equal, when a domain does not follow the form,
  when any string literal starting with `pigeon.` in a `.rs` file under `crates/` or `apps/` is not in the
  lists, and when this table and the lists differ (string, byte count or kind, in both directions).
  Prefix-relatedness between HKDF infos, or between an info and a domain, is harmless (they are
  inputs of different functions) and is not checked; distinctness is. Known escapes of the literal scan,
  left as follow-up fixtures: a string built with `concat!` or from separate tokens, and a domain written as
  a byte array.

**Rules for signing domains of the account identity key** (spec §3.6.4):

- The identity key signs records (the identity-key rows of the table) as `domain || fields`, with the same rules as the
  device auth key: every message it signs for Pigeon starts with a registered identity-key domain; no
  identity-key domain is a prefix of another or equal to one; the form is `pigeon.<purpose>.v<N>`; a
  purpose never goes to `.v10`; a retired domain stays registered; the domain is defined in
  `pigeon-proto` next to the function that builds the signed message. The list is
  `IDENTITY_KEY_SIGNING_DOMAINS` in `crates/proto/src/signing_domains.rs`.
- **First byte.** The identity key also signs libsignal prekeys: the signed message is the serialized
  public key, whose first byte is its type, `0x05` (`KeyType::Djb`, `rust/core/src/curve.rs`) or `0x0A`
  (`KeyType::MLKEM1024`, `rust/protocol/src/kem.rs`, cargo feature `mlkem1024`, the Kyber prekey Pigeon
  generates since ADR 0012 section 4 card PQ-15) at libsignal `b2a5c30`. libsignal also reads and can
  sign `0x08` (`KeyType::Kyber1024`, round 3, always built) and `0x07` (`Kyber768`, cargo feature
  `kyber768`, off). The first byte of an identity-key domain is never one of these four, so no signed
  record can be read as a signed prekey and no prekey signature as a record: `LIBSIGNAL_KEY_TYPE_BYTES`
  is the deny set `[0x05, 0x07, 0x08, 0x0A]`, separate from the accept set of the Kyber prekey
  (`0x0A` only), and a byte stays in it while libsignal can parse a key that starts with it. Every
  `pigeon.` domain starts with `p` (`0x70`). Test:
  `no_identity_key_domain_starts_with_a_libsignal_key_type_byte`, with the planted-bug controls
  `a_domain_that_starts_with_a_key_type_byte_is_reported`,
  `a_domain_starting_with_the_mlkem1024_type_byte_is_refused` and
  `a_domain_starting_with_the_kyber1024_type_byte_is_refused`. A card that enables another libsignal
  KEM feature must add its byte to the rule.
- **Same key or not.** The identity key and the device auth key are different keys (the device key is a
  per-device pair, separate from the account identity, `crates/crypto/src/device_auth.rs`), so a
  signature by one never verifies under the other and the two lists could in principle share prefixes.
  They are still checked prefix-free **against each other**
  (`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain`): it costs nothing, and it keeps
  holding if a future design ever lets one key sign both kinds of message.
- **Designed but not yet in code.** A string that the design fixes before any code defines it is
  registered here and in its kind's list as usual, and is also listed in `DESIGNED_NOT_YET_IN_CODE`
  (`crates/proto/src/signing_domains.rs`), with "not yet in code (card)" in the "Defined in" cell. The
  check that every registered string is still found in the code skips those strings; in exchange,
  `no_designed_string_is_in_the_code_yet` fails as soon as the code defines one, and
  `the_adr_marks_exactly_the_designed_strings_as_not_yet_in_code` fails when the list and the "Defined in"
  cells disagree. So the implementing card (named in the "Defined in" cell) must take the string off
  that list, name its constant in the right list, and write the real "Defined in" cell. Registering a
  string before it is coded keeps any other card from taking a prefix-related or equal name meanwhile.
- See also ADR 0011 (`docs/adr/0011-identity-signing-domains.md`): which record each identity-key domain signs, and the proof that no signing domain collides with a libsignal signing context or a protobuf message.

**Rules for signing domains of the node network key** (ADR 0010 §2.3.5): a node's per-network libp2p
identity key (Ed25519, ADR 0003 §3.1) signs the envelope of the sealed rendezvous record as `domain || fields`,
with the rules of the two keys above (form `pigeon.<purpose>.v<N>`, prefix-free against every other signing domain
of every key, never `.v10`, retired domains stay, defined in `pigeon-proto`). The list is `NODE_KEY_SIGNING_DOMAINS`
in `crates/proto/src/signing_domains.rs`. The same key also signs libp2p's own messages: the Noise static-key payload
(`noise-libp2p-static-key:`), the TLS certificate extension (`libp2p-tls-handshake:`) and signed envelopes, whose
signed bytes start with the varint length of their domain and the domain (`libp2p-peer-record`,
`libp2p-routing-state`, `libp2p-relay-rsvp`). A node-key domain is never prefix-related to any of those prefixes
(`no_node_key_domain_is_prefix_related_to_a_libp2p_signing_context`, planted-bug control
`a_domain_prefix_related_to_a_libp2p_context_is_reported`); every `pigeon.` domain starts with `p` (`0x70`), which
would be the length byte of a 112-byte envelope domain, and libp2p defines none.

**Rules for signing domains of the mailbox key and of the mailbox write key** (spec §4.5.1 and §4.5.10): a mailbox
key `MK` and a write key `WK` are libsignal key pairs (`XEdDSA`), never the device auth key, the identity key or any key
derived from them or from the seed. Each has its own list in `crates/proto/src/signing_domains.rs`, with the rules of the
device auth key: `MAILBOX_KEY_SIGNING_DOMAINS` (`pigeon.mailbox-keys.v1`, `pigeon.mailbox-read.v1`,
`pigeon.mailbox-confirm.v1` [A32]) and
`MAILBOX_WRITE_KEY_SIGNING_DOMAINS` (`pigeon.mailbox-put.v1`). Each key signs only the domains of its own list; every
domain is prefix-free against every domain of every other list (`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain`
covers all lists), never `.v10`, defined in `pigeon-proto` once coded, and starts with `p` (`0x70`), never a libsignal key
type byte. The intro-read proof stays in `DEVICE_AUTH_SIGNING_DOMAINS`. **Retired domains.** The registry has no separate
marker: a retired string stays in its table row and its list (rule above) and its "Use" cell says **Retired**, with the
cards after which it is never signed again. `pigeon.mailbox-get.v1` and `pigeon.mailbox-register.v1` are retired
(spec §4.5.10); they stay in `crates/proto/src/challenge.rs` (`GET_PROOF_DOMAIN`, `REGISTER_PROOF_DOMAIN`) and in the device auth
key list although nothing signs them any more (cards PS-498 and PS-501 removed the last use), and the scan keeps
requiring them there. `pigeon.random.mailbox-id.v1` is withdrawn: it was never
defined in code and stays in `DESIGNED_NOT_YET_IN_CODE` so that no other card takes the name.

**Records sealed under the root key** (kind "AEAD associated data"; AAD and nonce of each in its rows). Each is
sealed with AES-256-GCM under the root key, with a hedged 12-byte nonce of its own domain (ADR 0013 §3.2). Known
answers: rows of `crates/crypto/tests/vectors/hedge_kat.txt`, computed by `hedge_kat_openssl.sh` (OpenSSL) and
checked with Python `hmac` (ADR 0013 rule 3.8.2).

- **Private prekeys** (`crates/crypto/src/local_protection/prekey_wrap.rs`): record
  `version || nonce (12) || ciphertext || tag (16)`, plaintext `4956 + 69 × count` bytes, `count` at most 100 (the
  per-device cap of ADR 0014 §2.8).
- **Mailbox key `MK` and write key `WK`** (`crates/crypto/src/local_protection/mailbox_key_wrap.rs`; spec §4.5.2:
  "inside SQLCipher"): record `u8 version || nonce (12) || ciphertext of the 32-byte scalar || tag (16)` (61 bytes).
  The kind is the label, so a sealed `MK` is not a `WK`; the id and the public half are in the AAD, so a record
  moved to another mailbox, or a `WK` to another registration version, does not open. After the tag, `open` derives
  the public half and requires it to equal the one given. One nonce domain per kind: a generator that repeats `R`
  must not repeat a nonce under the root key (ADR 0013 §3.2 D3). Frozen vector
  `crates/crypto/tests/vectors/mailbox_key_wrap.txt` (oracle `mailbox_key_wrap_oracle.mjs`, Node `node:crypto`).
- **Received write key** (`crates/crypto/src/local_protection/mailbox_key_wrap/received.rs`): a write key read from
  a grant is its own type, `ReceivedWriteKey`, never a `MailboxWriteKey` (spec §4.5.5; user decision
  2026-11-01, option A of SL-HOLD863), sealed under its own kind with the record layout of `MK` and `WK`. A sealed
  received key does not open as an own key, nor the reverse, under one root key, mailbox id and public half. The
  scalar is chosen by the granter: that does not weaken the nonce, because `HK` and `R` stay secret and a repeated
  `R` with the same scalar and AAD gives the same nonce only over the same plaintext.
- **Seed**: "The sealed seed" in 2.5.

**Hedged device auth key** (ADR 0013 rows 3 and 9). `DeviceAuthKey` is built only by
`DeviceAuthKey::generate_hedged(&RootKey, &dyn Clock)` (`S = HK`, no `X`) and `open_sealed`. The process context
of its row and of the root-key row comes from one helper (`crates/crypto/src/random/process_context.rs`), with one
counter per domain; `create_password_only_with_seed(…, &dyn Clock, …)` takes the clock port that reads the start
time once. OS-only keys are never a `DeviceAuthKey` (ADR 0013 row 9 as amended by PS-750): for keys made with no
profile unlocked, `TemporaryDeviceAuthKey::generate` makes the temporary linking key of spec §3.8.1 and
`DeviceAuthPublicKey::stand_in` a stand-in public key. Residual risk: a virtual machine resumed twice repeats the
context too (ADR 0013 R4).

Why these choices:

- **IKM = the ASCII string.** It mirrors libsignal's own calls (l.45-48), needs no base-36 big-integer
  code (no hand-written arithmetic to get wrong), and every device can reproduce it from the typed
  string. The 512 input bits carry 330.9 bits of entropy; the 256-bit outputs are below that.
- **No salt.** The IKM is uniform random with more entropy than the output (RFC 5869 §3.1: a salt is
  optional when the IKM is already strong). A random salt would have to be stored and would break
  "recover from the seed alone". A constant salt adds nothing: domain separation is the job of `info`.
- **32-byte output** because `PrivateKey::deserialize` requires exactly 32 bytes. Every 32-byte
  value is a valid key after clamping, so there is no rejection loop.
- **Persist the seed, not the clamped scalar.** `PrivateKey::serialize()` returns the clamped
  scalar, not the HKDF output (vectors below differ in the first and last byte).

### 2.4 Known-answer vectors

These are normative. They were computed **outside libsignal and outside the `hkdf` crate** (Python 3:
RFC 5869 HKDF over `hmac`/`hashlib`, sanity-checked with RFC 5869 appendix A.3; X25519 base-point
multiplication by the RFC 7748 §5 Montgomery ladder on the clamped scalar, sanity-checked with the
RFC 7748 §5.2 vector) and then confirmed equal to the output of libsignal `b2a5c30` + `hkdf` 0.13.0 +
`sha2` 0.11.1 (`spikes/s2-kat`, test `known_answer_vectors_match_independent_python`). The seeds are
test strings, **not accounts**; never use them outside tests.

Vector 1 (primary):

```
seed          abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01
identity OKM  084e5a2ff4f86ff49cf72bc32c97b81e8ee5c96ced8221a0357a26751ca689f4   (HKDF, info pigeon.identity.v1)
clamped key   084e5a2ff4f86ff49cf72bc32c97b81e8ee5c96ced8221a0357a26751ca68974   (PrivateKey::deserialize(OKM).serialize())
public key    051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662 (33 bytes: 0x05 + X25519)
history OKM   aa22ce32687fc7846426caa362686885b3d85254d696a7e674522069b2b1c637   (HKDF, info pigeon.history.v1)
```

Vector 2:

```
seed          zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98
identity OKM  a5d3e33ee83b66cd7e06cf1022b965b9ec68f9af2cf9562c9ee3fed898683e7d
clamped key   a0d3e33ee83b66cd7e06cf1022b965b9ec68f9af2cf9562c9ee3fed898683e7d
public key    05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d
history OKM   7814086c1b4c9e39cc9d98aad8205699d1e7c28a43588587e26427f1e97bd507
```

Vector 3 (all `0`, edge: clamping changes first and last byte):

```
seed          0000000000000000000000000000000000000000000000000000000000000000
identity OKM  021bb6fe55c7675463a8a577b1c3d0755fbb6033aa4a35ae5fc0e21a6cf0f1c1
clamped key   001bb6fe55c7675463a8a577b1c3d0755fbb6033aa4a35ae5fc0e21a6cf0f141
public key    0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a
history OKM   c60c4a996f3667ffb6efc7e62c5da8c4c7dfdea8dc57895fb8a4adb26dae4780
```

`crates/crypto` must contain these three vectors as a unit test (no mocks: real libsignal and real
`hkdf`), and the test must pass unchanged on every libsignal bump.

Normalization vectors (reference implementation and tests in `spikes/s2-kat/src/lib.rs`, tests
`normalization_accepts_case_and_separators` and `normalization_rejects_everything_else_loudly`):

| Typed input (V1 = vector 1 seed) | Result |
|---|---|
| V1 split in 16 groups of 4 joined with space, `-`, `" - "`, U+00A0, U+2010 to U+2015, tab, LF or CRLF | V1 |
| V1 in upper case; or grouped, upper case, with leading spaces and trailing LF | V1 |
| V1 with one `0` replaced by `o` | a different seed (not V1) |
| V1 minus last character; empty string | `TooShort` |
| V1 + one more character; separators do not count toward the length | `TooLong` / `TooShort` |
| any of `_ . , /`, U+200B, U+FEFF, U+FF21, U+FF41, U+212A, U+0130, `é`, NUL inserted at index 5 | `InvalidCharacter { index: 5 }` |

### 2.5 Public API of `crates/crypto` takes only a validated `Seed`

- `Seed` is the only type through which seed bytes enter or leave. Public constructors:
  `Seed::parse_typed(&str)` (2.2) and `Seed::from_provisioning(&[u8])` (strict); a new seed is made
  only by the creation flow below. `Seed::generate(rng, creation::Token)` is **`pub(crate)`** (never `pub`)
  and takes the creation flow's capability token by value, so its one caller is `creation::begin`:
  `Token` has a private field and no derive (not `Clone`, `Copy` or `Default`) and is made in
  `creation.rs` only, which has no child module outside `cfg(test)` (holders: "The seed creation capability"
  below). There is **no** public
  function that accepts the seed or an IKM as `&[u8]`/`[u8; N]`, and none that returns derived raw
  bytes. The HKDF helper is crate-private and takes `&[u8; 64]` plus a label constant.
- **Exactly which items are `pub` for the seed** (this list is also the seed part of the
  inventory of rule 1):

  | Item | Visibility | Note |
  |---|---|---|
  | `creation::begin() -> Result<PendingSeed, CryptoError>` | `pub` | starts the creation flow; the only caller of `Seed::generate`; takes **no** rng (the OS CSPRNG is used inside, through ADR 0013's aborting draw path `AbortingRng` over `OsRng`, so no caller can pass a weak or seeded generator, and a failure aborts the process instead of panicking); `Err(Internal)` only if libsignal's output is not a canonical seed (the fallback trigger of 2.6) |
  | `PendingSeed` (the type) | `pub` | no `pub` constructor, no `pub` field, no `Default`/`From`/`Clone`; only `begin` creates one |
  | `PendingSeed::expose_for_display` | `pub` | see below; the only non-encrypting exit |
  | `PendingSeed::confirm` | `pub` | consumes `self`, returns `Result<Seed, ConfirmError>` (`NotDisplayed`, `Mismatch`; below) |
  | `PendingSeed::confirmation_group(&self) -> usize` | `pub` | the 0-based index of the display group the user must retype; not secret (it says where to look, not what is there) |
  | `creation::GROUP_COUNT` (16), `creation::GROUP_LEN` (4) | `pub` | the display grouping the confirmation asks from (spec §1 "Seed confirmation") |
  | `error::AlreadyDisplayed`, `error::ConfirmError` | `pub` | errors of the two calls above; no field, no character |
  | `Seed::parse_typed`, `Seed::from_provisioning`, `Seed::identity`, `Seed::history_key`, the encrypting persist/provision functions | `pub` | as above |
  | `local_protection::seed_wrap::SealedSeed::seal(&Seed, &RootKey)`, `SealedSeed::open(&self, &RootKey, &[u8; 32]) -> Result<Seed, _>` (the 32 bytes are the stored account binding of the profile) | `pub` | the persist exit ("The sealed seed" below): the seed leaves only sealed under the root key, for the `SQLCipher` store; `open` returns a `Seed` again, never bytes. The bytes reach the AEAD through `Seed::seal_for_store(SeedSealing)` (`pub(crate)`), read inside `seed/block.rs`; `SeedSealing` has a private field and only `seed_wrap` builds one, in the style of `creation::Token` |
  | `Seed::generate`, raw buffer access (`Seed::canonical_bytes(creation::Token)`, which only `creation` can call, and `Seed::hedge_root_key_into`, which reads the block inside `seed/block.rs`, the seed-hedged root key of ADR 0013 row 3, and the in-place writer `Secret::fill_in_place`), the HKDF helper, the `PendingSeed` constructor | `pub(crate)` / `pub(in crate::creation)` | never `pub` |

  A client that **receives** a `PendingSeed` (from the SDK, which got it from `begin`) may call
  `expose_for_display` on it, once, and may call `confirm`; it **cannot construct** one and cannot
  reach `Seed::generate` (compile-fail tests below). `crates/core` and `crates/sdk` only **forward**
  the client's closure: the SDK entry point takes the client's `FnOnce(&str) -> R` and passes it
  unchanged to `expose_for_display`. They never call a closure of their own on it, and never read,
  copy, store or log the `&str`; between `begin` and `confirm` they move the `PendingSeed` as an
  opaque value.
- Derivations are methods: `Seed::identity() -> IdentityPrivateKey` and `Seed::history_key() -> HistoryKey`,
  both Pigeon-owned zeroizing types (spec §3.4.3).
- **Every exit of the secret is an encrypting function, with exactly one exception.** Spec §3.4.3
  says a secret type "only leaves through an explicit function that encrypts it" and names this
  section's single exception. Persisting (into
  SQLCipher through the encrypting store) and provisioning (the payload of a libsignal message,
  §3.2 step 2) are such functions: they take the destination (store key, session) and return or
  write ciphertext; raw access is a `pub(crate)` helper used only by them and never `pub`. There is
  no bytes getter, no `AsRef<[u8]>`, no `Deref`, no `to_string`.
- **The single non-encrypting exception is the one-time display of the seed (spec §3.5, "the seed is
  shown only once when the account is created").** It is one function, named `expose_for_display`, with
  this contract:
  - Signature shape: `fn expose_for_display<R>(&mut self, show: impl FnOnce(&str) -> R) -> Result<R, AlreadyDisplayed>`
    (`&mut self` and a `Result`, because the at-most-once rule below needs state). The
    closure **borrows** a `&str` that points into the zeroizing buffer (the 64 canonical bytes are
    ASCII, so the view is `core::str::from_utf8` over the buffer, no allocation, no `String`). The
    reference cannot escape the call, and there is no owned `String`/`Vec` variant.
  - **Only on a value of the creation flow, enforced by construction.** `Seed` itself has no method of
    this name. The function belongs to the typestate `PendingSeed`, a type that only the
    creation module can build (`creation::begin()`, which is the only caller of `generate`); after the
    user confirms part of the seed (spec §3.5, checked inside `crates/crypto`) `PendingSeed` turns
    into a `Seed`, which has no display function. Everything the function needs from `Seed` is
    `pub(in crate::creation)` or `pub(crate)`, never `pub`.
    `expose_for_display` itself is `pub` (table above): a client may call it on a `PendingSeed` it
    received, but nothing outside the creation module can construct a `PendingSeed`. `trybuild`
    compile-fail tests prove that `Seed` has no such method and that a `PendingSeed` cannot be built
    outside the creation module (compile-fail tests (b) and (c) below); the creation flow reaches the client only
    through `PendingSeed`.
  - **No generic expose.** There is no `expose` for clipboard, logs, export, QR or any other use; a
    request for one is a new ADR addendum. The compiler holds it, not a grep: the
    `PendingSeed` fields are private (`pending_seed_fields_are_private`, E0616), `expose_for_display` is
    the one public exit and `public_items.txt` pins every public item (`tests/it/public_inventory.rs`), and
    the raw bytes of the seed are readable only inside `seed/block.rs` (a leaf module whose functions
    are a closed list, `the_seed_block_module_has_the_pinned_functions`) and, through
    `Seed::canonical_bytes(creation::Token)`, by the creation flow. The crate-private in-place
    writer of the secret block is `Secret::fill_in_place`.
  - It runs at most once per `PendingSeed`: a second call returns `Err(AlreadyDisplayed)` without
    calling the closure (the display is one-time by construction, not only by UI convention).
  - **Confirmation (spec §3.5, "the user is asked to confirm part of it").** `PendingSeed::confirm(self, answer)`
    takes `self` **by value** and works only after a successful display (before it: `Err(NotDisplayed)`).
    The answer is normalized with the rules of 2.2 and compared with the seed characters at the
    asked positions using **`subtle::ConstantTimeEq`** (never `==`, `slice::eq` or `starts_with`
    on secret bytes; rule 4). A match returns `Ok(Seed)` (the buffer becomes the `Seed`'s, not
    copied); a mismatch zeroizes and frees the buffer. **A failed confirmation restarts the creation with a new seed**: `confirm`
    consumed the `PendingSeed`, so the old seed is gone and the caller runs `creation::begin` again;
    there is no retry against the same seed (the confirmation cannot be used as an oracle for the
    characters, and the one-time display is not reopened). The user retypes **one of the 16 display
    groups of 4 characters** (characters `4i` to `4i+3`, `i` in `0..16`), drawn uniformly by `begin`
    from the OS CSPRNG and shown by `confirmation_group()` (user decision 2026-10-23, spec §1 "Seed
    confirmation" and §3.5); a malformed answer (wrong number of kept characters, a rejected
    character) is a `Mismatch` like a wrong one. The error carries no character of the answer or of the seed (2.2 point 4).
  - Honest limit: a borrow does not stop the closure from copying the text. The closure belongs to
    the client and is a review point (it may draw the text and must not store it in a long-lived
    signal, clipboard or log); the text that the UI framework renders is outside this crate's
    control, like the typed input in section 3.
  - **Compile-fail tests (`trybuild`) for this section**, besides those listed above: (a)
    `Seed::generate` cannot be called from a dependent crate; (b) `PendingSeed` cannot be built with a
    struct literal, `Default`, `From` or `Clone`; (c) `expose_for_display` cannot be called on a
    `Seed`; (d) the `&str` of the closure cannot be returned from it (`R` cannot borrow it); (e)
    `PendingSeed::confirm` cannot be called twice (the value is moved).
- `Seed`, `IdentityPrivateKey`, `HistoryKey`: no `Debug`, `Display`, `Serialize`, `Clone`, `Copy`,
  `PartialEq`; compile-fail tests (`trybuild`, spec §3.4.3) for each.

**The sealed seed** (spec §3.4 invariant 2; `crates/crypto/src/local_protection/seed_wrap.rs`; AAD and nonce in
the 2.3 rows). The seed is sealed under the root key and kept inside `SQLCipher`, so a profile reopens with the
password (and the keychain factor) alone. Record = `u8 version || nonce (12) || ciphertext of the 64 seed bytes ||
tag (16)` (93 bytes). The root key is per profile, so a record of another profile fails the tag. After the tag the
plaintext must be one canonical seed (exactly 64 bytes of `[0-9a-z]`, `Seed::from_provisioning`) whose identity
derives the same `account_id`, else `LocalProtectionError::Malformed` (a record that opens but holds a seed of
another account is local corruption, like a non-canonical plaintext). The bytes reach the AEAD and nothing else:
`SeedBlock::seal_for_store(SeedSealing)` is in the closed lists of `crates/crypto/tests/source_scan/capability.rs`;
`SeedSealing` has a private field, so only `seed_wrap` builds one; `src/seed.rs`, `src/seed/block.rs` and the sink,
`src/local_protection/seed_wrap.rs`, are in the digest manifest `crates/crypto/tests/capability_files.txt` (a body
edit there that copies the bytes fails the digest). The record is always written with the account binding in one
`SQLCipher` transaction (`pigeon_store::account_binding::bind_with_sealed_seed`, through
`crates/sdk/src/profile/stored_seed.rs` `bind_with_seed`): a new profile and the profile of a recovery in their
staged database (`device_id::create_database_as`); a profile made before PS-826 by its first open with the seed (it
is refused by the password-only open, `ProfileError::SeedNotStored`, until then). The activation of a linked device
(spec §3.8.10, activation) calls the same helper in its staged database, so a crash between the rename (step 4) and
the open (step 5) leaves a profile that opens with the password alone; step 5 opens with `Profile::open`.

**The seed creation capability** (guard replacement plan rows C3, C4, C5). The compiler holds the creation flow,
not source tests:

| After | Held by |
|---|---|
| `Seed::generate(rng, creation::Token)` | `Token` has a private field and no derive; `creation.rs` makes it and has no non-test child module (a private field is visible to child modules); probes `!Clone`, `!Copy`, `!Default`; the test `the_creation_module_mints_the_token_only_where_pinned` parses the whole of `creation.rs` with `syn` against a closed list of definitions and mentions, refusing every other `mod`, item macro, `include!` and macro call, so a wrapper, a trailing module or a macro that hands one out fails (planted cases in `every_planted_way_to_hand_out_the_token_is_found`); compile-fail cases `seed_generate_is_not_public` (E0624), `creation_token_is_not_nameable` and `creation_token_cannot_be_built_outside_the_crate` (E0603) |
| The block lives in `seed/block.rs`, a leaf module (its field is invisible to `seed::typed` and `seed::generation`, which can only write a new block through `SeedBlock::filled`); `Seed::canonical_bytes(creation::Token)` | `the_seed_block_module_has_the_pinned_functions` (closed list of functions and of the places that read or write the block) and `every_planted_way_to_read_the_seed_block_is_found`; `seed_canonical_bytes_is_not_public` (E0624) |
| `PendingSeed` fields and constructor are private; `expose_for_display` is the one public exit | `public_items.txt` lists every public item (`tests/it/public_inventory.rs`); `pending_seed_fields_are_private` (E0616) and `pending_seed_struct_literal` (E0451) |

### 2.6 Wrap or re-implement `AccountEntropyPool`: **wrap for generation, parse locally**

This is option (a) of the security review ("wrap") with the part of (b) that is strictly a gain:

| Concern | Decision |
|---|---|
| **Generation** | Use libsignal's `AccountEntropyPool::generate(&mut rng)` with the OS CSPRNG through the crate's one aborting draw path `crate::random::AbortingRng` of ADR 0013 §3.6 over `rand::rngs::OsRng` (rand 0.9), health-checked at the first draw (§3.7); the seed itself is not hedged, no secret exists yet, ADR 0013 §3.4. Generation is the only place a subtle bug (modulo bias, short alphabet) could silently weaken every account; upstream does it with `rand`'s unbiased `slice::Choose` (l.39-43) and is shared with Signal. The 64 bytes are copied immediately into our own zeroizing buffer with a `core::fmt::Write` sink writing `Display` output (no heap `String`; test `generate_into_zeroizing_buffer_without_heap_string`), then the pool is dropped. `generate` may leave **one or more** un-wiped stack copies of the 64 bytes (the pool is returned by value, `AccountEntropyPool` is neither `Zeroize` nor wipes on drop, and the compiler may keep temporaries or duplicate moves); this cannot be fixed from outside. Mitigation: `generate`, the `Display` sink and the drop of the pool live in **one small private function** (`#[inline(never)]`, no logging, no other secret, no `.await`, nothing else in its body) so that the frame holding the copies is as short-lived as possible and is overwritten by the next calls; process hardening (`mlock`, no core dumps, spec §3.4.4) is the backstop. |
| **Parsing typed or received seeds** | Local code (2.2). Not libsignal's `from_str`: (i) it would put a second, un-wipeable copy of the typed secret on the stack for no gain, as the check is length 64 plus class `[0-9a-z]`; (ii) its error echoes the secret character; (iii) the normalization needs its own pass anyway. Equivalence with upstream is enforced by a test, not by calling it. |
| **Storage / type** | `Seed` is our type: heap storage `Box<Zeroizing<[u8; 64]>>` (zeros allocated first, secret written in place, so moving a `Seed` moves a pointer and leaves no stack copies; the heap allocation itself comes from the locked-allocation port (rule 11), and once PS-080 is Done the `Box<Zeroizing<..>>` is replaced by the port's own handle type, not by a `Box` (rule 11); `Zeroizing<Box<[u8; 64]>>` does **not** compile because `Box<[u8; N]>` is not `Zeroize`, shown in the spike), no `Debug`/`Display`/`Clone`. `AccountEntropyPool` never appears in a public signature, field or error. |
| **Derivations of libsignal** (SVR key, `BackupKey`) | Not used by Pigeon. Not wrapped. |
| **Canary tests** | In `crates/crypto` (dev use of libsignal is allowed there): the equivalence test above; the vectors of 2.4; and test `libsignal_hazards_are_still_true` (Debug/Display leak, `PrivateKey`/`IdentityKeyPair` are `Copy`) so that an upstream change fails loudly and this ADR is revisited. |

The test `generate_into_zeroizing_buffer_without_heap_string` checks that the pool's text lands in the caller's
zeroizing heap block through the `fmt::Write` sink (same address, 64 alphabet bytes); the generation function names
no heap type (a counting global allocator would need `unsafe`, which the workspace forbids). Seed generation and the
confirmation group draw through `crate::random::AbortingRng` (over `OsRng`, poison flag, fixed line with `write_all`,
`std::process::abort()`); a source test (`tests/it/source_rules.rs`) refuses `OsRng` outside `src/random.rs` and every
library call that picks its own generator.

**Fallback to (b)** (generation implemented locally too, `AccountEntropyPool` removed from product
code and kept only in tests as a format oracle) is triggered by any of: upstream changes alphabet,
length or the `generate` signature in a way that changes the format; the equivalence test fails; the
security-lead judges the un-wiped stack copies inside `generate` (one or more, see above) unacceptable. The local
generator would use rejection sampling over OS random bytes (accept a byte only if `< 252`, symbol =
alphabet[byte % 36]; 252 = 7 x 36), and counts as an own construction to be marked for security-lead
review (handbook, security rules). We do not take (b) now because it adds an own random-sampling
construction to review in exchange for removing transient stack copies of a value that is also
transiently present in our own buffer.

### 2.7 Rules for `crates/crypto` on libsignal secret types

1. **Raw bytes never cross the API.** See 2.5. The libsignal types `PrivateKey`, `IdentityKeyPair`,
   `KeyPair`, `AccountEntropyPool` do not appear in any `pub` signature, field, trait return or error
   of `crates/crypto`. The one forced exception is the libsignal `IdentityKeyStore` implementation,
   whose trait returns `IdentityKeyPair` by value; it lives in a private module, builds the pair from
   the seed on each call and is listed in the review. The rest is enforced by a compile-time public-surface check that
   needs no extra tool:
   - `crates/crypto` has `#![deny(clippy::pub_use, unreachable_pub)]` (clippy is already `-D warnings`
     with pedantic on): no `pub use` re-export, so no libsignal type becomes nameable as
     `pigeon_crypto::...`.
   - A test file `crates/crypto/tests/it/public_surface.rs` binds every public function, method and
     constructor to its **explicit** signature (for example
     `let _: fn(&Seed) -> IdentityPrivateKey = Seed::identity;`). A signature change, in particular
     one that mentions a libsignal type, is a compile error in that file and therefore a reviewed
     edit. New public items must be added to the file in the same change. This file alone
     does not fail when someone adds an item and forgets to bind it; the inventory test below does.
   - **Inventory test that fails by itself on any new public item or trait impl.** The file
     `crates/crypto/public_items.txt` is checked in and is the complete list of the public surface of
     `crates/crypto`, one normalized line per item. The test `crates/crypto/tests/it/public_inventory.rs`
     parses every `.rs` file under `crates/crypto/src` with `syn` (dev-dependency only, `full`
     feature; rule 9), builds the same list from the source and requires it to be **equal** to the
     file, in both directions, so that:
     - a new `pub` item (fn, method, struct, enum and its variants, trait, type alias, const,
       static, `mod`, field, `macro_export` macro) that is not in the list **fails**; a list entry with
       no item in the source **fails** (stale entry); a duplicate line **fails**;
     - every **trait impl** counts, because `impl Debug for Seed` is public surface without a `pub`
       token: each `impl Trait for Type` is listed as a line of its own, and each `#[derive(..)]`
       list on a type is listed per derived trait (so a `#[derive(Clone)]` added to `Seed`, or a
       manual `impl Serialize for HistoryKey`, fails until the list is edited);
     - because the compile-time lints already make `pub` mean "reachable" (`unreachable_pub` is
       denied, `pub(crate)` and `pub(in ..)` are not listed), the `pub` tokens are the surface; the
       test additionally **fails on any `macro_rules!` definition and on any macro
       invocation in item position** other than a derive (the parser cannot see what it would add),
       and on any file it cannot parse;
     - **silent-pass tests of the inventory itself** (handbook rule on guards), run against small
       fixture crates in `tests/inventory_fixtures/`: an empty source directory, an unparseable file, an
       empty or unparseable list, a list line with an unknown format, a duplicate list line, a new
       `pub fn`, a new `pub` field, a new `impl Debug for Seed`, a new `#[derive(Clone)]`, a
       removed item, and a `macro_rules!` that defines a `pub fn`: each must make the inventory
       **fail**; the unchanged fixture must pass.
     Every edit of `public_items.txt` is a review point for security-lead (it is the list of the
     places where a secret or a libsignal type could leave the crate). The same test checks that no
     line of the list mentions `libsignal`, `PrivateKey`, `IdentityKeyPair`, `KeyPair` or
     `AccountEntropyPool` in a type position. It runs in `./dev just ci` as an ordinary
     `cargo test` of the crate (stable toolchain, no rustdoc JSON).
   - A `trybuild` compile-fail test shows that `libsignal_protocol::PrivateKey`,
     `IdentityKeyPair`, `KeyPair` and `AccountEntropyPool` cannot be obtained from the public API
     (no public item converts to or from them, and they do not resolve through `pigeon_crypto`).
   - `cargo-public-api` was considered and **not chosen now**: it builds on rustdoc JSON, which needs
     a nightly toolchain, and the dev image is stable-only (Rust 1.99.1, `docs/dev.md`). If the
     technical-director wants the extra check, it needs its own devops card (tool plus nightly in the
     derived image); this ADR does not depend on it. If that card is ever done, its
     `public-api` diff replaces the `syn` inventory as the authoritative list (the checked-in list
     becomes its output) and keeps the same rules: it fails on any difference, and the
     silent-pass fixtures above are ported to it. Until then the `syn` inventory is mandatory.
2. **Wrap immediately.** Every buffer holding secret bytes is `Zeroizing<..>` from the line it is
   created: HKDF output is a `Zeroizing<[u8; 32]>` that `expand` writes into (as the spike does);
   never an intermediate `Vec` or `String`.
3. **Re-derive, do not store.** The only persisted root is the `Seed` (inside SQLCipher). The
   identity private key is derived from it on demand (`seed.identity()`), used inside one function
   scope for signing, key agreement or public-key derivation, and only the result leaves. No
   `IdentityKeyPair`/`PrivateKey` in a struct field, `static`, cache, channel, closure kept alive, or
   held across an `.await` in our code. Cost is one HKDF plus one scalar base multiplication per use
   (to be measured by the implementing card); if a hot path proves it needs a cache, cache the
   32-byte `IdentityPrivateKey` (`Zeroizing`), never libsignal types.
4. **Never compare secrets with `==`.** `PrivateKey: PartialEq` is derived over a byte array (not
   constant time; `curve.rs` l.236). Our secret types do not implement `PartialEq`. To compare keys
   compare **public** keys (`PublicKey: PartialEq` on public data is fine). If equality of secret
   bytes is ever required, use `subtle::ConstantTimeEq` (subtle 2.6) and record why. It is
   required once: the seed confirmation of 2.5 compares the user's answer with seed characters
   with `ConstantTimeEq`.
5. **Do not call `serialize()` on private material in product code.** `PrivateKey::serialize()`
   (`Vec<u8>`) and `IdentityKeyPair::serialize()` (`Box<[u8]>`) return unwiped heap bytes and, for
   `PrivateKey`, the clamped scalar rather than the seed-derived bytes. Tests may call them. If a
   libsignal trait ever forces it, wrap the result in `Zeroizing` on the same line.
   The same holds for decryption: the `Vec<u8>` plaintext returned by libsignal
   `message_decrypt` is wrapped as `Zeroizing::new(message_decrypt(..)?)` on the same line, in every
   call in `crates/crypto`, and in particular for the provisioning message that carries the seed
   (§3.2 step 2); `Seed::from_provisioning` reads it through that guard and the guard is dropped at
   the end of the function. **Payload format requirement (for the linking card, spec §3.2 step 2).**
   The provisioning payload must let `Seed::from_provisioning` read the seed **directly from the
   `Zeroizing` plaintext**: the seed sits at a fixed, known place of the plaintext (for example a
   version byte followed by the 64 seed bytes, strict total length) and is copied once, by
   `from_provisioning`, into the locked `Seed` buffer. The seed must **not** travel in a protobuf
   `string` or `bytes` field that a decoder (`prost`) turns into an owned `String`/`Vec`, because
   that copy is outside any guard and is never wiped. If the payload also carries other fields
   (nonce), they may be parsed around the seed bytes, but no intermediate owned value ever holds the
   seed; a test checks that a payload with the seed anywhere else, with a wrong length or with
   trailing bytes is rejected. Residual risk, not fixable from our side: libsignal-internal copies of the
   plaintext and of the key material around it (decryption working buffers, buffer growth inside the
   `Vec` before it is returned, message and chain keys, session state in the record) are outside the
   wrapper and are not audited here. They are listed under residual risks (section 3).
6. **`Copy` means every use may leave a copy.** `PrivateKey` and `IdentityKeyPair` are `Copy`, have no
   `Drop`, and `PrivateKey::deserialize` itself builds the key through a local array. Wiping of those
   copies is impossible from outside; the mitigation is minimal scope (rule 3), small functions,
   and process-level controls (no core dumps, `mlock`, spec §3.4.4). `mlock` of our own heap
   buffers is rule 11.
7. **Errors and logs carry no secret material and no character of the input** (2.2 point 4). No
   `tracing` field, panic message or `expect` string contains a seed, key or derived value.
8. **Test seeds are labelled.** Only the vectors in 2.4 (and generated seeds that exist for one test)
   appear in tests; real seeds never appear in the repository.
9. **Crates fixed by this ADR** for this purpose (spec/handbook: RustCrypto crates only when an ADR
   fixes them): `hkdf` 0.13.0, `sha2` 0.11 (0.11.1 resolved), `zeroize` 1.8.2 or newer within 1.x
   (1.9.1 resolved), `subtle` 2.6 (required: seed confirmation, 2.5 and rule 4), `rand` 0.9 (the version libsignal's
   `generate` signature uses). They are the versions already in libsignal's tree (`Cargo.toml` l.146,
   207, 213, 239). The graph does not hold one copy of each crate: the spike graph
   (`spikes/s2-kat/Cargo.lock`, `cargo tree -d --locked --offline`, run 2026-10-22) showed `rand`,
   `rand_core`, `getrandom`, `digest`, `syn`, `thiserror` and others in two or more versions, pulled in by
   libsignal crates, by crates below them and by build-dependency chains, not by libsignal alone. Which crate
   pulls which duplicate is read from `cargo tree -d -i <crate>@<version>` on the real workspace lockfile,
   not from this ADR.
   The rule:
   - Each of Pigeon's own crates (`crates/*`) depends directly on **one** version of each
     crate fixed above and of `hmac`, never on a second version. `rand` is split by crate:
     `pigeon-crypto` uses `rand` 0.9 (the version libsignal's `generate` and `CryptoRng` signatures
     take, under the workspace key `rand09`) and its `Cargo.toml` never names `rand` 0.10; other
     crates may use the workspace `rand` 0.10, which libp2p already requires, so the 0.9/0.10
     duplicate exists whatever our crates do. Outside `pigeon-crypto`, a random value with a
     security role (challenge nonces, unguessable tokens or identifiers) comes from the OS CSPRNG
     (`rand::rngs::SysRng`, error handled, no panic), never from `ThreadRng`, `rand::rng()` or
     `rand::random()`: `ThreadRng` panics when an OS reseed fails and is not reseeded after fork.
     `hkdf`, `hmac`, `zeroize` and `subtle` resolve to a single version in the lockfile; `sha2`
     resolves to a single version among our crates' direct dependencies (0.11.1), and the second
     copy (0.10.9, through `snow` under libp2p-noise) is a skipped transitive duplicate. The
     dev-dependencies this ADR introduces, `syn` (2.x, `full`) and `trybuild`, use a version already
     in the lockfile where one exists; if they add a new duplicate it is decided like any other
     (next point).
   - `cargo-deny` runs with `bans.multiple-versions = "deny"` and an explicit `[[bans.skip]]` entry
     (crate and exact version `name@=x.y.z`, with a comment naming the crates that pull it in, taken
     from `cargo tree -d -i`) for every version of a duplicated crate **except the newest**, so a
     third version of an already-duplicated crate also fails. The skips are derived from
     `cargo tree -d` of the real workspace lockfile and nothing else.
   - A skip is exact, not a range. Any new duplicate, a new version of a skipped crate, or a skipped
     version that moves fails CI until a reviewer decides on it; every libsignal, libp2p or OpenMLS
     bump re-reads the skip list (section 2.8).
10. **State wiping is best effort.** `hkdf` 0.13.0 has no `zeroize` support (no `Drop`, no feature);
    `hmac` 0.13 and `sha2` 0.11 have an optional `zeroize` feature (`digest/zeroize`). Enable it on
    both as direct dependencies of `crates/crypto` (feature unification covers `hkdf`'s inner
    `hmac`) and have the implementing card verify, with a test or a source read, what remains in the
    HKDF state after use. Not verified in this ADR.

11. **`mlock` of the heap buffers of the secret types (spec §3.4.4).** The heap buffers of
    `Seed`, `IdentityPrivateKey` and `HistoryKey` are allocated through a **locked-allocation port in
    `crates/platform`** (card PS-080), the only place with platform `cfg` (handbook): a heap allocation
    that is `mlock`ed (`VirtualLock` on Windows) on creation and, on drop, zeroed first, then
    `munlock`ed, then freed. `crates/crypto` uses the port and contains no `unsafe` or platform call of
    its own; how the port is injected or depended on is for PS-080 and the technical-director to
    decide. Where locking does not exist (web/wasm) or fails (`RLIMIT_MEMLOCK`), the allocation still
    works unlocked, the port reports it once without any secret in the message, and the secret stays
    zeroizing: "`mlock` where it exists". Until PS-080 is Done, the types use plain
    `Box<Zeroizing<..>>` (section 2.6). The port does not reach stack copies, libsignal's `Copy` types
    or libsignal-internal buffers: those stay residual risks (section 3).

    **Requirements on the port (PS-080):**
    - **The port returns its own handle type, not a `Box`.** A locked buffer cannot be a `Box<T>` on
      stable Rust: `Box<T, A>` with a custom allocator needs the unstable `allocator_api`, and a `Box`
      built from a raw locked pointer (`Box::from_raw`) would be freed by the global allocator when
      dropped, with no zeroing and no `munlock`. The handle (name and exact shape are PS-080's)
      owns the allocation; it is not `Clone`, has no `Debug`/`Display`/`Serialize`, hands out the bytes
      only as borrows to crate-private code (`pub(crate)` in `crates/crypto`; no `AsRef`/`Deref` visible
      outside the crate), and its `Drop` does, in this order: zero the bytes (with `zeroize`), `munlock`,
      free. `Seed`, `IdentityPrivateKey` and `HistoryKey` hold this handle instead of
      `Box<Zeroizing<..>>` once PS-080 is Done; the 2.5 rules (no `Clone`, no `Debug`, ...) do not change.
    - **`mlock` works per page, so freeing one buffer must not unlock other secrets.** `mlock` and
      `munlock` act on whole pages and are not reference counted (a single `munlock` unlocks the page
      for every buffer that shares it; `VirtualLock`/`VirtualUnlock` behave the same way). If two
      secrets can share a page, dropping one would silently leave the other unlocked. The port must
      therefore either give every locked buffer its own page-aligned, page-sized allocation (simplest;
      the cost is one page of `RLIMIT_MEMLOCK` per secret, which PS-080 sizes against the default limit) or
      keep a per-page count and `munlock` a page only when its count reaches zero. With the first option
      the unused bytes of the page stay zero.
    - **Tests for PS-080 (real syscalls, no mocks):** (a) two live buffers, drop one, the other's
      pages are still locked (on Linux readable from `VmLck` in `/proc/self/status` or `Locked:` in
      `/proc/self/smaps`); (b) the bytes are zero at the moment `munlock` is called (the port's unit test observes the
      drop sequence through a hook placed around the release step); (c) when
      `mlock` fails (`RLIMIT_MEMLOCK` lowered with `setrlimit` in a child process) the allocation still
      works, is reported once without any secret in the message, and is still zeroed on drop; (d) the
      handle type fails to compile as `Clone`/`Debug` (`trybuild`).

### 2.8 Pin

The product workspace `Cargo.toml` pins libsignal **by commit**, not by tag (a tag can be moved; the
spike's `tag` line resolves through `Cargo.lock`, but a `rev` makes the pin visible in review):

```toml
# libsignal v0.105.4 (annotated tag d1a47923..., commit below), pinned per ADR 0001
libsignal-protocol     = { git = "https://github.com/signalapp/libsignal", rev = "b2a5c30f3245c1bcad04b27b1e752a38321c793d", features = ["mlkem1024"] }
libsignal-account-keys = { git = "https://github.com/signalapp/libsignal", rev = "b2a5c30f3245c1bcad04b27b1e752a38321c793d" }
```

`spikes/s2-kat/Cargo.lock` confirms that this form resolves `libsignal-protocol`, `-account-keys`,
`-core` and `-debug` to that commit. Bumping libsignal requires: the vectors of 2.4 pass unchanged;
the equivalence and hazard tests are re-read; a diff review by security-lead of
`rust/account-keys/src/lib.rs`, `rust/core/src/curve.rs`, `rust/protocol/src/identity_key.rs`; every
`calculate_signature` caller in the libsignal crates of `Cargo.lock` is re-read, and any new signed message prefix
is added to `LIBSIGNAL_SIGNING_CONTEXTS` and to spec §3.9.3 (b). The session floor of spec §3.12.5 (card PQ-2) is
re-read the same way: `min_version` of the PQXDH and SPQR parameters in `rust/protocol/src/ratchet.rs` and the
`SessionUsabilityRequirements` flags (`EstablishedWithPqxdh`, `Spqr`) with `has_usable_sender_chain` in
`rust/protocol/src/state/session.rs` (the SPQR flag means something only while libsignal rejects downgrades, which
`min_version` V1 does at this pin), and `tests/it/session_floor.rs` and `src/session/floor/tests.rs` pass unchanged.
[A33] The Kyber prekey is ML-KEM-1024 of FIPS 203 (libsignal cargo feature `mlkem1024`, key type `0x0A`; ADR 0012
§4 card PQ-15; at the pin `libcrux-ml-kem` 0.0.10, drawn through `rand` 0.9.5). A bump re-reads
`rust/protocol/src/kem.rs` (the `KeyType` bytes, `Key::deserialize`, the type check of `Key::decapsulate`) and
`rust/protocol/src/kem/mlkem1024.rs` (the draws of `d || z` and `m`), whether the feature still exists or became the
default, and the advisories of `libcrux-ml-kem`; then the frozen ACVP vectors of
`crates/crypto/tests/vectors/ml_kem_1024/` (key generation, encapsulation, decapsulation with implicit rejection,
both key checks; `src/keys/canary_tests.rs`) and the canary `libsignal_refuses_a_cross_type_decapsulation` (the shadow
of the secret-key type check) must pass unchanged.

`ml-dsa` (=0.1.1) and `shake` (=0.1.0) are pinned in the workspace `Cargo.toml` (spec §3.12.7). Bumping
either requires: re-reading the zeroizing `Drop` bodies of `SigningKey`, `ExpandedSigningKey` and the SHAKE sponge and
their `cfg(feature = "zeroize")` (condition 3), and whether `shake`'s `ShakeReader` gained a `ZeroizeOnDrop` impl (then
it joins the bounds of `identity_pq` tests); the `#[doc(hidden)]` status of `SigningKey::expanded_key()` (condition 4);
every path on the ML-DSA list of `crates/crypto/clippy.toml` (condition 6; `tests/clippy_disallowed.rs` reports a
vanished one); the advisories (RustSec, GHSA, OSV); then the committed ACVP and OpenSSL vectors of
`crates/crypto/tests/vectors/ml_dsa_65/` must pass unchanged.

### 2.9 [A1] `AccountId` ([A2]: computed only from a canonical key)

Spec §3.1 references this section for the `AccountId`. Frozen here (proposed by spike S4;
it is the same for the temporary identity of the linking QR, spec §3.2 step 1):

```
AccountId = SHA-256( "pigeon.account-id.v1" || identity_public_key )     32 bytes
```

- `"pigeon.account-id.v1"` is 20 ASCII bytes, no NUL, no length prefix: a domain-separation prefix of
  the hash input (it is **not** an HKDF `info`; it follows the label naming of 2.3 and the registry rule
  that a new definition is a new label).
- `identity_public_key` is the 33-byte serialization of the identity public key (libsignal
  `PublicKey::serialize()`: `0x05` + 32-byte X25519), i.e. the "public key" field of the vectors in 2.4.
  It is the serialization of a **validated `IdentityPublicKey`** only (next block), never
  arbitrary bytes.
  The type byte is part of the input, so the input has a fixed length of 53 bytes and no ambiguity.
- The output is the **full 32 bytes**, no truncation. The `AccountId` is public, not a secret. Its
  textual encoding (hex, base32, fingerprint grouping for the recovery confirmation screen) is **not**
  frozen here: it is a UI/SDK decision that must be injective and fixed by that card; the bytes are
  the identifier. This stays open for the `AccountId`. The short fingerprint of a **device key**
  is fixed in 2.10: 80 bits, Crockford base32, 16 characters in groups of four, the format of the full handle
  suffix of spec §3.6.4, which is the existing 80-bit precedent (a truncation, so not an injective
  encoding of the `AccountId`). All 16 characters are always shown; the shortest-prefix display rule of the
  handle suffix (spec §3.6.6 item 1) never applies to it (2.10 rule 4).
- Crate: `sha2` 0.11, already fixed by rule 9; no new primitive. The only construction is a
  prefixed hash and is marked for security-lead review (handbook).
- A different derivation is `pigeon.account-id.v2` and a different `AccountId` for the same
  identity; changing it later means every account is addressed differently, so it is frozen like the
  rest of this ADR.

**Canonical form: `AccountId` is computed only from a validated `IdentityPublicKey`.**
(Handbook rule: a hash, identifier or signature computed over serialized external bytes first validates
canonical form.)

*The problem, checked against the sources.* libsignal `PublicKey::deserialize`
(`rust/core/src/curve.rs` l.84-104 at `b2a5c30`) accepts any 32 bytes after the type byte `0x05`, and
**also accepts trailing bytes after them** (it only logs a warning, l.92-99). The same curve point has
several encodings that libsignal treats as equal: `verify_signature`
(`rust/core/src/curve/curve25519.rs` l.125-127) turns the key into an Edwards point with
`MontgomeryPoint(..).to_edwards(..)`, and curve25519-dalek 5.0.0 decodes the field element with
`FieldElement::from_bytes`, which masks bit 255 and does not require a canonical representative
(`backend/serial/u64/field.rs` l.326-336: "it will happily decode 2^255 - 18 to 1"); X25519 ignores
bit 255 as well (RFC 7748 §5). So for a key with u-coordinate `u`: (1) the same key with bit 255 set,
and (2) for `u < 19`, the encoding of `u + p` (`p = 2^255 - 19`), verify the same XEdDSA signatures and give the
same DH result, but hash to a **different `AccountId`**. That is aliasing: one identity, several
`AccountId`s, and a signed record replayed under an alias. Within `rust/`, libsignal calls `is_canonical()`
(`curve.rs` l.188) in one place only: PQXDH, on the peer's ephemeral key (`pqxdh.rs` l.328).

*Decision.*
1. `AccountId` is computed **only** from an `IdentityPublicKey`, a Pigeon type in `crates/crypto`
   (private field, no `pub` constructor except the one below, no `From<&[u8]>`, no `Default`). The
   hash function takes `&IdentityPublicKey`; no function in the crate computes an `AccountId` from
   `&[u8]` or from a libsignal `PublicKey`.
2. `IdentityPublicKey::from_serialized(&[u8]) -> Result<Self, IdentityKeyError>` is the **only**
   constructor, and accepts the input only if **all** of these hold, checked in this order:
   - the length is **exactly 33** (so trailing bytes, which libsignal tolerates, and short input are
     rejected before libsignal sees them);
   - the first byte is **`0x05`** (checked by us, so a key type added to libsignal later is not
     accepted without an ADR change);
   - libsignal `PublicKey::deserialize` succeeds on the 33 bytes;
   - **`PublicKey::is_canonical()` is true** (`curve.rs` l.188): it requires `scalar_is_in_range()` (bit 255
     clear and `u < p`, l.176-186) **and** `is_torsion_free()` (the point is on the curve, not on the
     twist, and in the prime-order subgroup, l.165-174). The second condition also rejects the
     small-order points (`u = 0`, `u = 1`, ...) and the twist, which no honest key is;
   - re-serialization gives back exactly the input bytes (defence in depth: one value, one encoding).
   The error carries no key bytes (`IdentityKeyError::{BadLength, BadType, NotACurvePoint, NotCanonical}`).
3. The keys derived from the seed (`Seed::identity()` public half) go through the **same**
   constructor; there is no `new_unchecked`. The cost (one extra scalar multiplication for the
   torsion check) is paid where the public key is derived and is measured by the implementing card
   (rule 3).
4. **Every entry point that receives an identity public key from outside validates it with
   `from_serialized` before anything else is done with it** (before hashing, before verifying a
   signature, before storing, before using it as a map key or comparing it): `IdentityDoc` (the
   "public key" field, spec §3.1), `DeviceList` (the account identity it is bound to, and the
   device authentication keys it carries, spec §3.2, with the same check on the same libsignal type),
   every signed record that names an identity key, and the **temporary identity of the linking QR**
   (spec §3.2 step 1: its `AccountId` is computed under this rule too). Signature verification takes
   an `IdentityPublicKey`, not bytes. A record that carries a non-canonical key is **rejected as a
   whole**, with no partial effect and no `AccountId` derived. Wire types (`proto`) hold the bytes with
   a size limit; the conversion to the domain type in `core`, and in `node` where a node checks a
   record (spec §3.1 bridge nodes), calls `from_serialized`. Inside `crates/crypto`, the private
   `IdentityKeyStore` implementation (2.7 rule 1), when libsignal hands it a remote identity key,
   converts it with a `pub(crate)` function that serializes and validates the same way before
   saving or comparing; the implementing card lists which libsignal paths expose a remote identity key.
5. Non-canonical encodings are **rejected, not normalized** (see alternative 14): clearing bit 255 or
   reducing `u` would make two byte strings mean one key at the edge, and would sign or store bytes
   that differ from the bytes that were hashed.
6. **V1-V3 are unchanged.** The three public keys of 2.4 are honest keys (an X25519 base-point
   multiplication), so they are in the prime-order subgroup and canonical. Checked outside libsignal
   (`python3 -I`, standard library): in each of the three keys bit 255 is clear (last byte `0x62`, `0x6d`, `0x0a`),
   `u < p`, and the RFC 7748 §5 ladder with scalar `L = 2^252 + 27742317777372353535851937790883648493`
   (the subgroup order) returns the point at infinity (z = 0). The `AccountId` vectors below do not
   change, and neither do the vectors of 2.4.

*Test data (normative for the tests of `crates/crypto`; computed with `python3 -I` + `hashlib`).* The
aliases of vector 1 and of the base point `u = 9`:

```
accepted      V1 key             051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662
rejected      V1, bit 255 set    051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d95476e2
   (its hash, if it were computed:   1a341f2f8320ab84d163d915fc8125b354b85608488f57d37280381c4ca32a43, not the V1 AccountId)
accepted      u = 9 (base point) 050900000000000000000000000000000000000000000000000000000000000000
rejected      u = 9, bit 255 set 050900000000000000000000000000000000000000000000000000000000000080
rejected      u = 9 + p          05f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
   (hash of the alias if computed:    aa2864aab6c1c74cf76440c9db43f6ac95d842d47c9fa538dae61ab1b27a9b52, not c680b6bb...1052 of u = 9)
```

(`u = 9` is accepted by `from_serialized` because the check is about the encoding and the subgroup,
not about who holds the private key; no honest seed derives it, so it is not used as an account.)

*Tests (`crates/crypto`, real libsignal, no mocks).*
- `identity_public_key_accepts_vectors`: the keys of V1, V2, V3 are accepted and
  `from_serialized(k).serialize() == k`; their `AccountId`s equal the vectors of this section.
- `identity_public_key_rejects_bad_length_and_type`: lengths 0, 1, 32, 34 (V1 plus one trailing byte,
  which libsignal alone accepts), 65; first byte `0x00`, `0x01`, `0x04`, `0x06`, `0xff`.
- `identity_public_key_rejects_non_canonical`: for V1, V2, V3: **bit 255 flipped** (set) is rejected;
  for every `u` in `0..19`: the encoding of `u + p` is rejected, both with bit 255 clear and set;
  all-`0xff` and `p - 1` (twist) and `u = p` and `u = p + 1` are rejected; `u = 0` and `u = 1`
  (small order) are rejected; the four vectors above behave as marked.
- `identity_public_key_one_value_one_encoding`: `proptest` over random 32-byte `u` (random bit 255
  included, plus a bias towards `u` near `p` and `u < 19`): if `from_serialized` accepts, then bit 255
  is clear, `u < p`, and re-serialization equals the input; and for every accepted key, the same key
  with bit 255 set is rejected (so two accepted byte strings are never the same point through these
  aliases).
- Entry points, one test each (in the card that owns the record): `IdentityDoc`, `DeviceList` (account
  identity and device keys), a signed record naming an identity key, and the linking-QR temporary
  identity each **reject** the aliased V1 key above and derive no `AccountId`; the owning cards
  take this list from here.
- `libsignal_accepts_noncanonical_keys_still_true` (canary, next to `libsignal_hazards_are_still_true`):
  libsignal `PublicKey::deserialize` accepts the V1 alias and `verify_signature` accepts a signature
  made by V1's key under both encodings. If upstream ever rejects them, this test fails and the ADR
  is revisited (the validation stays; the canary only records the hazard).
- `trybuild` compile-fail: `AccountId` cannot be computed from `&[u8]` or `libsignal_protocol::PublicKey`;
  `IdentityPublicKey` cannot be built with a struct literal, `Default` or `From<&[u8]>`;
  `public_surface.rs` and `public_items.txt` (rule 1) list `IdentityPublicKey::from_serialized` and the
  `AccountId` function with these exact signatures.

Known-answer vectors (normative). Computed with `python3 -I` using only `hashlib` (SHA-256 of the
prefix and the 33 public-key bytes of vectors 1 to 3 in 2.4, which were themselves computed outside
libsignal), and cross-checked for vector 1 with `shasum -a 256` over `printf` and `xxd -r -p`:

```
vector 1  public key  051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662
          AccountId   a0343cf19f1838335aa15e6f1830ff97c30c56bdfa0f86024c1c05508b497c0c
vector 2  public key  05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d
          AccountId   2a205669e8c0929cba1e79f0fa0ab27910d521d73c6c50c8df589b33653ebf86
vector 3  public key  0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a
          AccountId   7a79b4f23743efd95f91553fb2936635cc12b61911e5e62f6ff1d31b05b8827c
```

Reproduce:

```bash
python3 -I - <<'EOF'
import hashlib
for pk in ("051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662",
           "05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d",
           "0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a"):
    b = bytes.fromhex(pk)
    assert len(b) == 33
    print(hashlib.sha256(b"pigeon.account-id.v1" + b).hexdigest())
EOF
```

`crates/crypto` must test, with real libsignal, `hkdf` and `sha2` and no mocks, the whole chain for
the three seeds of 2.4: seed, then identity public key (2.3), then `AccountId` equal to the vectors
above; this test passes unchanged on every libsignal bump, like the vectors of 2.4. The
implementing card for `crates/crypto` also gets a test that the `AccountId` of two different public
keys differ and that the function takes a validated `IdentityPublicKey`, never the private
key and never raw bytes.

**The typed key funnel** (guard replacement plan row D8). Section 2.9's rule "a hash, identifier or signature is computed only from a canonical key" is now held by the types, not by a call convention. The decision (producer, 2026-10-29, on SL-PS747 advice): clippy reports a trait-level `TryFrom` / `TryInto` hit without the target type, so a pinned row cannot tell a key parse from any other conversion; the door is closed with types instead.

- **One newtype per key kind**, in `crates/crypto/src/keys/` (the key adapter), with private fields. `CurvePublicKey` is 33 bytes, type byte `0x05`, accepted only when libsignal reads it, reports it canonical and serializes it to the same bytes (no trailing byte, which libsignal's `PublicKey::deserialize` would accept). `KemPublicKey` is 1 569 bytes, type byte `0x0A` (ML-KEM-1024; the round-3 `0x08` that libsignal also reads is refused), accepted only when libsignal reads it, it serializes to the same bytes and every one of the 1 024 packed 12-bit coefficients is below 3 329 (FIPS 203 section 7.2, the modulus check of `ByteDecode_12`; a decode check, not a primitive). `CurvePrivateKey` and `KemSecretKey` hold zeroizing heap storage and have no `Debug`, `Display`, `Clone` or `Serialize`. The only constructors of a public-key newtype are its canonical parser and the conversion of a key libsignal hands over, which runs the same parser on that key's serialization. The XEdDSA `s < L` rule of spec §3.10.1 lives in the same file.
- **The role newtypes** (`IdentityPublicKey`, `DeviceAuthPublicKey`, `MailboxPublicKey`, `MailboxWritePublicKey`, the secret role keys) keep `from_serialized` and `serialize` and wrap these types, so no call site outside `pigeon-crypto` changed and a role value cannot be built from raw bytes (`tests/ui/fail/*_literal.rs`; probes in `crates/crypto/src/key_probes.rs`: no `From<[u8; N]>`, `Default`, `Deref`, `AsRef`).
- **libsignal's key types appear only in `keys/`**: `clippy.toml` bans `PublicKey`, `PrivateKey`, `KeyPair`, `IdentityKey`, `IdentityKeyPair`, `kem::Key` and `kem::KeyPair` (`disallowed-types`) and every public function of `libsignal-core` and `libsignal-protocol` that takes or returns one (`disallowed-methods`, generated from rustdoc JSON by `tools/guards/key-bans/generate.py`, pinned by the `libsignal-core` row of the reviewed pin table). `src/keys/mod.rs` is the only file that may suppress those two lints, and only through its one `cfg_attr(not(pigeon_keys_audit), allow(...))` (`GATED_SUPPRESSION_EXCEPTIONS`, `AUDIT_CFG`). An edit of any file in `keys/` fails `crates/crypto/tests/it/keys_digest.rs` until a reviewer updates the digest; the digest test also refuses a symbolic link below `keys/` and a path that is not valid UTF-8. What the bytes alone cannot show is held by the two passes below (PS-796, user decision 2026-10-30, options O1 and O3 of SL-PS785-rescope).
- **Holders of the adapter rules (PS-796 amendment, replaces the Rust-source rules of `tests/keys_inputs/` and `tests/keys_clippy_rows.rs`, which are retired)**:
  - **The key-type lint driver** (`tools/guards/keylint`, the rustc driver of the pinned nightly, run by `just guards`) is the holder of "no code in `keys/` that the digest does not hash". Every macro expansion (bang, attribute and derive, each link of a chain) whose call site is in `src/keys` must resolve to a macro of a trusted origin (the adapter defines no macro: `macro_rules!` and `macro` items and tokens are refused in every file, `cfg` branch and macro argument of `src/keys`, because a macro of the adapter can split a `cfg` identifier from its group and rejoin them at the call; the key-newtype probes live in `crates/crypto/src/key_probes.rs`): `std`, `core` and `alloc` from the sysroot, and the registry crates listed in `tools/guards/keylint/trusted-macro-crates.toml` (`proptest`, `async-trait`) from the locked registry source (`Cargo.lock` package and version, source path below `$CARGO_HOME/registry/src`). Origin is decided by where the macro is defined, never by its name. `include!`, `include_str!` and `include_bytes!` in `src/keys` are errors; an item owned by the `keys` module whose definition file lies outside `src/keys` (a `path` attribute) is an error; a `cfg`, `cfg_attr` or `cfg!` predicate in `src/keys` outside the closed set `test`, `feature = "test-support"` and `pigeon_keys_audit` is an error, and `pigeon_keys_audit` is accepted only in the one `cfg_attr` of `src/keys/mod.rs`. The cfg rule is positive: every `cfg` and `cfg_attr` identifier in any token stream of `src/keys` (attribute arguments, macro arguments, `macro_rules!` matchers and bodies) must be directly followed by a parenthesis group, and an attribute in a `macro_rules!` body must not start with `$`, so a predicate forwarded through a macro is an error. The parsed invocations must match the expansion call sites (the union over both feature runs), so a macro the parser sees but the compiler never expanded, or the reverse, fails. Findings go through the driver diagnostic context and the driver fails closed.
  - **The audit clippy pass** (`pigeon-keylint audit-pass`, a second clippy run of `just guards` with `--cfg pigeon_keys_audit`) is the holder of "the adapter obeys every non-key row of `clippy.toml`". With the cfg set the suppression in `keys/mod.rs` disappears, and the pass uses a generated `clippy.toml` that is the committed one minus the rows tagged `(PS-785)` (the key bans, whose paths must start with `libsignal_`: a tag on any other row is refused); the generated file is read back and checked row by row before it is used. The pass runs four times, the default features and `--features test-support`, each in the dev and in the release profile, so the branches `not(feature = "test-support")` (the product) and `not(debug_assertions)` are compiled by it. The same release profile is run by the key-type lint over the whole workspace and by a release run of the clippy rows (`release-clippy` stage), so no code that only a release build compiles escapes the type lint, the clippy rows or the audit pass. The cfg is declared in the root `Cargo.toml` (`unexpected_cfgs`), `tools/dev/clippy-conf-dir-selftest.sh` names the helper that sets `CLIPPY_CONF_DIR` for this pass as its one exception, and the suppression rule in `tools/guards/src/rules.rs` accepts only the `cfg_attr` form of `src/keys/mod.rs`.
- **Held by the key-type lint driver, not by the function rows**: a key obtained from a call that names no banned type is not caught by clippy's `disallowed-methods` rows. The spike G1 cases M21b-d (inferred `TryFrom`/`TryInto` targets), T26, T04c (the `kem` alias, which clippy never reports) and T08 (struct literal) are held by the driver `tools/guards/keylint` (plan row A6), which `just guards` runs over every unit of every workspace member: it reads the type-check results, so the types a line does not spell are seen, and it refuses a libsignal key type anywhere outside the module `keys` of `pigeon-crypto`. Its planted fixtures (`tools/guards/keylint/fixtures`) cover each of the four cases.

### 2.10 [A28] Short device fingerprint (card PS-811; construction for security-lead review)

Every own-device notice of ADR 0027 §2.4 names the key it is about by its device id and a short fingerprint,
and every row of the Devices list shows the fingerprint of its key, the "This device" row of each device
included. The user tells which physical device a notice names by reading the fingerprint on that device's
own row. Frozen here:

```
DeviceFingerprint = first 10 bytes of SHA-256( "pigeon.device-fingerprint.v1" || device_auth_public_key )
text              = Crockford base32 of those 80 bits: 16 symbols, written XXXX-XXXX-XXXX-XXXX
```

1. **Input: the canonical key only.** `device_auth_public_key` is the 33-byte serialization (`0x05` and the
   32-byte X25519 `u`) of a **validated `DeviceAuthPublicKey`**: the key passed the checks of 2.9 point 2
   (exactly 33 bytes, type byte `0x05`, libsignal decode, `is_canonical()`, re-serialization to the same bytes),
   which 2.9 point 4 applies to the device keys of a `DeviceList`. The only function is
   `DeviceFingerprint::of(&DeviceAuthPublicKey)` in `crates/crypto/src/device_fingerprint.rs`. No function
   takes bytes or a libsignal key, so a second encoding of a point (bit 255 set, `u + p` for `u < 19`, trailing
   bytes) is refused by `DeviceAuthPublicKey::from_serialized` before it can reach the hasher, and one device
   key has exactly one fingerprint. The hash input has a fixed length of 61 bytes.
2. **Label.** `pigeon.device-fingerprint.v1`: 28 ASCII bytes, no NUL, no length prefix, kind "hash prefix",
   registered in 2.3 [A4]. It has its own label instead of reusing the hash of `pigeon.device-address.v1`
   (the full 32-byte device part of a libsignal address, spec §3.10.5): one purpose per string, so either can
   get a new version without the other. A different derivation is `pigeon.device-fingerprint.v2`.
3. **Length: 80 bits.** At least 16 Crockford characters is the value of card PS-811 (SL-PS806 open point 5),
   the same strength as the handle suffix (spec §3.6.4) and the linking check code (spec §3.2). The threat is a
   rogue device key, added by someone who holds the seed, whose fingerprint equals the one an honest device of
   the account shows on its own row. That is a second preimage on 80 bits against a fixed target: about
   2^80 tries. One try is cheap: the attacker walks keys incrementally (private key `k + 1`, public point
   `P + G`), so a try costs about one point addition and one SHA-256 over 61 bytes, not a scalar
   multiplication; the canonical check is the verifier's cost, not the attacker's, because a generated key is
   canonical. Against every listed device of one account at once it is about 2^80 / 127 ≈ 2^73 (at most 127    ids, spec §3.10.3).
   **Across accounts.** The input holds no `AccountId`, so one grind serves every account whose seed the attacker
   holds: with N listed devices in all those accounts together, a hit costs about 2^80 / N, but it lands on a
   random device of a random account, not a chosen one. The bound for a chosen victim device stays about 2^80.
   This is the bound spec §3.6.7 accepts for the handle suffix (2^80 / N published accounts, random victim).
   **Binding the `AccountId` was considered and not taken.** An input `label || AccountId || key` would make each
   grind serve one account only. It is not taken for v1: a hit is usable only in an account whose seed the attacker
   already holds (only the identity key from the seed signs a `DeviceList`); the gain is a factor N that lands on a
   random device, so it cannot aim at a chosen user; the notice and the Devices row also show the device id; and
   the handle suffix makes the same choice (spec §3.6.7). It stays the option for `pigeon.device-fingerprint.v2`
   (rule 2) if a later review wants the per-account bound.
   A birthday collision (about 2^40) needs both keys chosen by the attacker; two attacker keys that share a
   fingerprint make no honest device look like the attacker's. The 8-symbol (40-bit) placeholder of the
   PS-806 design is refused: a 2^40 second preimage is within reach of one machine.
4. **Text.** The 10 bytes are read as one big-endian 80-bit string, 5 bits per symbol, with the alphabet
   `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (Crockford: no `I`, `L`, `O`, `U`): exactly 16 upper-case symbols, no
   padding, no check symbol, written in four groups of four separated by `-` (19 characters), the grouping of
   the full handle suffix (spec §3.6.4).
   **Always all 16 symbols, on every surface** (Devices rows, own-device notices, CLI, SDK events): never a
   prefix, never shortened, and never the shortest-unique-prefix display rule of the handle suffix (spec §3.6.6
   item 1). That rule is safe for the suffix only because the prefix is a display aid next to a pinned
   `AccountId`; here the text is what the user compares, and a 4-symbol prefix is a 20-bit target that a
   grind matches in about 2^20 tries (spec §3.6.7), so every bound of rule 3 holds only for the full 16
   symbols.
   The text is **display only**: no code parses, stores, sends or compares it (a notice record stores the key
   itself, ADR 0027 §2.4, and code compares keys). The type holds this: `DeviceFingerprint` has no
   `PartialEq`, `Eq` or `Hash` and no public byte accessor, only `Display` (and `Debug`), so no caller can match,
   deduplicate or index devices by 80 bits instead of by the 33-byte key. It is public data and carries
   nothing secret.
5. **Crate.** `sha2` 0.11 (rule 9); no new dependency and no new primitive. The base32 mapping is an encoding,
   not a primitive; it is written in `device_fingerprint.rs` because `pigeon-crypto` cannot depend on the
   linking-code encoder of `pigeon-sdk` (ADR 0004).
6. **Review.** The only construction is a prefixed hash truncated to 80 bits; it is marked for security-lead
   review (handbook "custom constructions").

Known-answer vectors (normative). The three public keys of 2.4 taken as device keys (every canonical key is a
valid device key). Hash computed with `openssl dgst -sha256` (OpenSSL 4.1.0) over `printf
'pigeon.device-fingerprint.v1'` followed by the 33 key bytes from `xxd -r -p`, and with `python3 -I` `hashlib`;
text computed with Python `base64.b32encode` of the 10 bytes, its RFC 4648 alphabet mapped to Crockford's:

```
vector 1  public key   051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662
          SHA-256      44e5c7ecb8f8b237764120697ad4eb4d132c1ce56909a7a8af65651e964e70b8
          fingerprint  44e5c7ecb8f8b2377641   8KJW-FV5R-Z2S3-EXJ1
vector 2  public key   05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d
          SHA-256      bdd4b0996d7b49ff62ab715e98108bd01861f98e47929d1216bc032bbc375cb8
          fingerprint  bdd4b0996d7b49ff62ab   QQAB-16BD-FD4Z-YRNB
vector 3  public key   0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a
          SHA-256      01cb77033ffa9bd14de8c250a3dd96327b5a20ee6c202b5f8386cc8c704dc6b5
          fingerprint  01cb77033ffa9bd14de8   075Q-E0SZ-ZADX-2KF8
```

Reproduce:

```bash
python3 -I - <<'EOF'
import base64, hashlib
crockford = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHJKMNPQRSTVWXYZ")
for pk in ("051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662",
           "05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d",
           "0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a"):
    key = bytes.fromhex(pk)
    assert len(key) == 33
    fingerprint = hashlib.sha256(b"pigeon.device-fingerprint.v1" + key).digest()[:10]
    text = base64.b32encode(fingerprint).decode().translate(crockford)
    print(fingerprint.hex(), "-".join(text[i:i + 4] for i in range(0, 16, 4)))
EOF
```

`crates/crypto` tests, with real `sha2` and libsignal key checks and no mocks: the three vectors (bytes and
text), the encoding of fixed byte strings that walk the whole alphabet, that every one of the 80 bits changes
the text, and that a non-canonical, wrongly typed or wrongly sized key encoding is refused by
`DeviceAuthPublicKey::from_serialized` with no byte hashed (`work_count`, feature `test-support`).

### 2.11 [A31] Account safety number (card PS-970; values for security-lead review)

Two users confirm that they hold each other's identity keys by comparing a number of 60 digits (spec flow F09).
The number is libsignal's `Fingerprint` over the two accounts, shown as 12 groups of 5 digits. Frozen here:

```
SafetyNumber::between(local, remote)
  = libsignal Fingerprint::new(version 2, iterations 5200,
                               local_id = AccountId(local), local_key = IdentityKey(local),
                               remote_id = AccountId(remote), remote_key = IdentityKey(remote))
    .display_string()                      60 ASCII digits
text = the 60 digits in 12 groups of 5, separated by one space
```

1. **Input: two canonical keys only.** The only constructor is `SafetyNumber::between(&IdentityPublicKey,
   &IdentityPublicKey)` in `crates/crypto/src/safety_number.rs`. Both keys are validated by 2.9 point 2 (33 bytes,
   type byte `0x05`, libsignal decode, canonical, re-serialization equals the input). The two identifiers are
   `AccountId::of` of each key (2.9), computed inside the function and never passed in, so a key and the identifier
   hashed with it cannot disagree. No function takes bytes, a libsignal key or an `AccountId`. libsignal hashes
   `0x0000 || key (33) || id || key (33)` with no length prefix; it is unambiguous only because the key is 33 bytes and the
   identifier is the 32 raw `AccountId` bytes, both from validated fixed-size types.
2. **Adapter.** `Fingerprint::new` and the libsignal `IdentityKey` it takes are key-adapter work (2.7 rule 1, PS-785):
   the call is in `crates/crypto/src/keys/fingerprint.rs`, and `SafetyNumber` holds no libsignal type. The result is
   checked to be exactly 60 ASCII digits before a `SafetyNumber` exists, otherwise `CryptoError::Internal`.
3. **Values, and where they come from.** The pinned libsignal is v0.105.4, commit `b2a5c30f` (2.8), read from the checkout
   in the development volume (`rust/protocol/src/fingerprint.rs`):
   - **No caller default exists in the tree.** `Fingerprint::new(version, iterations, ...)` (l.194-201) takes both values;
     the only non-test call, `Fingerprint_New` in `rust/bridge/shared/src/protocol.rs` (l.306-323), passes both
     through, and the Java constructor of `NumericFingerprintGenerator`
     (`java/shared/java/org/signal/libsignal/protocol/fingerprint/NumericFingerprintGenerator.java`, l.28-30) takes
     `iterations` from its caller. Its Javadoc (same file, l.21-26) lists 1024 (about 109.7 bits), 1400 (over 110 bits) and 5200 (over 112 bits). The values
     are therefore taken from the display known-answer tests of the tree.
   - **Iterations: 5200.** `fingerprint_test_v1` (l.262) and `fingerprint_test_v2` (l.314) use 5200 for the display
     known answer `DISPLAYABLE_FINGERPRINT_V1` (l.228-229); the equality tests use 1024 (l.374 and after). 5200 is the
     test value, it is the highest work factor the Javadoc lists, and libsignal accepts 2 to 1,000,000 (l.166). Chosen by
     security-lead (SL-HOLD-PS970, security only). The number is a pure function, so a different count is a different
     number: a client that changes it no longer matches the others.
   - **Version: 2, with no effect on the digits.** The first SHA-512 round hashes a fixed `0x0000` prefix (l.170,
     l.177), not the version. The version reaches only the scannable form (l.83-89), which this crate does not build, and
     `fingerprint_test_v2` asserts that version 2 gives the same display string as version 1 (l.343-345). It is passed
     only because `Fingerprint::new` requires a value (2 is the value of `fingerprint_test_v2`, l.313). The card
     that adds a QR form must read the version from source again and decide it there.
   - **Rounds and encoding (read, and reproduced by the oracle).** First round `SHA-512(0x0000 || key || id || key)`, then
     `iterations - 1` rounds `SHA-512(previous || key)` (l.170-190); the first 30 bytes of the digest are read as 6 chunks of
     5 bytes, each taken mod 100000 and written as 5 digits (l.42-64); the half with the smaller digit string is written
     first (l.32-39), so both sides show the same number.
4. **Same from both sides, and one number per pair.** The number does not depend on which account is local. A
   different key on either side gives a different number; one pair of accounts has one number, because both keys have one
   encoding (point 1).
5. **Text and typed comparison.** The text is 12 groups of 5 digits separated by one space (71 characters). It is public
   data derived from two public keys, so `SafetyNumber` may be printed (`Debug`, `Display`); it has no `PartialEq`, `Eq`
   or `Hash`, like `DeviceFingerprint` (2.10 rule 4): code compares keys. A person's comparison is
   `SafetyNumber::matches_typed(&str) -> bool`: after removing the space character U+0020 and no other, the input is exactly
   60 ASCII digits equal to the number. A tab, a no-break space, a letter, a digit of another script, a missing or an extra
   digit all fail, and a `bool` carries none of the input. No QR or scannable form exists in this card.
6. **Cost and use.** One number is 2 x 5200 SHA-512 rounds plus two `AccountId` hashes, about 1,008,912 bytes hashed
   (counted exactly by `work_count`, `crates/crypto/tests/work_count.rs`). It is computed only on a user action (add a
   contact, show the number, verify it), never per received message or record; the cards that call it (PS-164, PS-027) bind that.
   It follows the identity key, which never changes for an account (spec §3.12.4, §3.12.6): a new key is a new account and a
   new number. Nothing is stored.
7. **Randomness.** None: libsignal's `Fingerprint` is a pure function (ADR 0013 section 3.5).
8. **Crate.** The libsignal pin of 2.8; `sha2` is not used by this module (libsignal hashes inside `Fingerprint`); no new
   dependency and no new primitive. The construction is libsignal's, with values taken from its tests; it is marked for
   security-lead review (handbook "custom constructions").

Known-answer vectors (normative): `crates/crypto/tests/vectors/safety_number_v1.txt`, four pairs of canonical keys,
one of them the key pair of libsignal's `fingerprint_test_v1` (l.223-226). They are computed by
`crates/crypto/tests/vectors/safety_number_oracle.py`, which uses only the Python standard library (`hashlib`), and which
first reproduces libsignal's `DISPLAYABLE_FINGERPRINT_V1` with the libsignal test keys, the stable identifiers
`+14152222222` and `+14153333333` and 5200 iterations (so the oracle matches libsignal, not our code):

```bash
python3 -I crates/crypto/tests/vectors/safety_number_oracle.py crates/crypto/tests/vectors/safety_number_v1.txt
```

`crates/crypto` tests, with real libsignal and real SHA-512 and no mocks: the vectors from both sides, any change of
either key changes the number, the 12-group form, the typed comparison with its bypass cases, a refused key encoding
that hashes nothing (`work_count`, feature `test-support`) and the exact hashed byte count of one number.

## 3. Consequences

Positive:

- Derivation, labels and normalization are fixed and testable with vectors that do not depend on the
  code under test. A libsignal upgrade that silently changed anything would fail a test, not accounts.
- The seed never exists as a libsignal `AccountEntropyPool` outside one `generate` call, so the
  type's `Debug`/`Display` leak and lack of `Zeroize` cannot reach product code or logs.
- No new cryptographic primitive and no own random sampling in the default path.
- A seed written by another Signal-format tool can be typed in (same alphabet and length).

Negative / residual risks:

- **A typo that stays inside the alphabet is not an error**: any 64 characters of `[0-9a-z]` are a
  valid seed, there is no checksum (the format is libsignal's), and a wrong seed derives a *different,
  valid, empty account*. Mitigation is outside this ADR and should be a card: the recovery screen
  shows the derived account fingerprint / `AccountId` and only continues if the user confirms it or an
  `IdentityDoc` for it is found in the swarms (spec §3.5 already asks to confirm part of the seed at
  creation).
- Stack and register copies of the 32 clamped bytes inside libsignal (`deserialize`, `Copy` pairs) and
  **one or more** 64-byte copies of the pool inside `generate` cannot be wiped. Process hardening
  (§3.4.4) is the backstop. `mlock` (rule 11) covers only our own heap buffers.
- libsignal-internal copies of decrypted plaintext (including the provisioning message that
  carries the seed) and of key material around `message_decrypt` are outside our control (rule 5).
- libsignal prekey records at `b2a5c30` are not wiped. Our side is: the one-time, signed and
  Kyber private keys are kept in `OneTimePrekeySecret` and `SignedPrekeySecret` (each a
  `Secret<[u8; 32]>` heap block) and `KyberPrekeySecret` (a `Secret<[u8; 3169]>` block: the key-type byte
  and the 3168-byte ML-KEM-1024 secret key, as `kem::Key::serialize` writes it), all wiped on drop, from
  `generate_one_time_prekeys` / `generate_static_prekeys_with_registration_id` / `generate_prekeys_with_registration_id` until `Session::accept`,
  and are not written anywhere (the public key, id, creation time and signature kept beside them are not
  secret). Type-binding tests in `prekeys/secrets.rs` fail to compile if a holder goes back to a libsignal record.
  What is residual: (a) `KeyPair` and `PrivateKey` are `Copy`, `kem::KeyPair` holds its secret key in a
  plain `Box<[u8]>`, and the key bytes pass through stack and heap copies while a pair is generated
  (the `KeyPair` values in `generate` are dropped unwiped at its end) and again when a record is rebuilt;
  (b) at accept, `Session::accept` builds one `PreKeyRecord` per one-time key, one `SignedPreKeyRecord`
  and one `KyberPreKeyRecord` (all `Clone` and `Debug`, each holding the private key in a plain
  `Vec<u8>` of its `...RecordStructure`); the local record is dropped unwiped after `InMemPreKeyStore::
  save_pre_key` (and the signed and Kyber equivalents) clones it, and the clone sits in `InMemPreKeyStore`
  / `InMemSignedPreKeyStore` / `InMemKyberPreKeyStore` (`HashMap`s), whose `get_*` methods clone it and
  whose `remove_pre_key` drops it unwiped, so an accepted session holds unwiped signed and Kyber keys, and
  unwiped one-time keys until they are removed, for its lifetime; (c) whenever libsignal decapsulates, it
  calls `KyberPreKeyRecord::key_pair()`, which runs `kem::KeyPair::from_public_and_private` and so makes
  another plain `Box<[u8]>` copy of the secret key (`SecretKey::try_from`). Process
  hardening (§3.4.4) is the backstop.
- The one-time display (2.5) hands a `&str` to client code; a closure that copies or logs it,
  and the text kept by the UI framework while it is on screen, are outside this crate's control and
  are a code-review point of the client card.
- A failed seed confirmation at creation discards the seed and starts again with a new one
  (2.5): the user rewrites the new seed. Chosen so that the confirmation cannot be used as an oracle
  and the one-time display stays one-time; the UX card words the screen accordingly.
- A peer whose software sends a non-canonical identity key is rejected, not corrected
  (2.9). No honest key is affected; the cost is one extra scalar multiplication per received key.
- `mlock` is per page (rule 11): the port spends up to one page of `RLIMIT_MEMLOCK` per
  secret, or needs a per-page count. PS-080 sizes this.
- The UI layer holds the typed text before it reaches `parse_typed` (for example a Dioxus input
  signal); that string is outside this crate's control. The client card must clear it after submit
  (follow-up).
- Rejecting non-ASCII input (fullwidth digits from some IMEs) costs a retype. Chosen deliberately.
- `Seed::identity()` re-derives each time (small CPU cost) instead of caching a key pair.
- Changing the IKM, salt, labels or normalization later is a breaking change for all accounts.
  There is deliberately no migration path other than "new account".

## 4. Alternatives rejected

1. **Use `AccountEntropyPool` as the stored `Seed` (pure wrap, all paths via libsignal).** Its `Debug` and `Display`
   print the secret, it has no `Zeroize` or byte accessor and its parse error echoes the character; kept for
   generation only.
2. **Re-implement everything, including generation (option b), now.** An own sampling construction to remove one
   transient stack copy; kept as the fallback of 2.6.
3. **Upstream a redacted `Debug` and `Zeroize` to libsignal (option c).** Slow and outside our control; not a v1
   dependency.
4. **Decode the 64 characters to a ~331-bit integer/bytes and use that as IKM.** Own base-36 big-number code,
   diverges from libsignal's calls, no security gain.
5. **Salt = constant string or random stored value.** A constant adds nothing over `info`; a stored salt breaks
   recovery from the seed alone.
6. **Hash the seed with SHA-256 first, or a slow KDF (PBKDF2, scrypt, Argon2) on the seed.** The seed is
   high-entropy; slow KDFs are for passwords (spec §3.3); extra layers add places for devices to disagree.
7. **Derive the identity with `info` including account data (AccountId, device).** Circular or breaks recovery.
8. **Fold confusables / NFKC / strip any non-alphanumeric character / lenient lengths.** Aliases seeds, widens
   accepted input or hides typos (2.2).
9. **Pin libsignal by tag only.** A tag can move; the commit is what we reviewed.
10. **Store the serialized `IdentityKeyPair` next to the seed.** Two roots, an unwiped serialization (rule 5), no
    benefit.
11. **Several `expose_` functions or an owned `String` return for the display.** Each is an unencrypted exit the spec
    forbids; an owned `String` is an unwiped heap copy (2.5).
12. **`AccountId` as the raw public key, a truncated hash, or an unprefixed hash.** Not a hash, a collision question,
    or a hash readable in another context (2.9).
13. **`cargo-public-api` as the guard of rule 1 now.** Needs nightly rustdoc JSON that the stable-only image lacks
    (2.7 rule 1).
14. **Normalize a non-canonical identity key (clear bit 255, reduce `u` modulo `p`) and hash the result.** Signed,
    stored and hashed bytes would differ; honest keys are canonical, so rejecting costs nothing (2.9).
15. **Keep `AccountId(&[u8])` and rely on each caller to validate.** Five entry points would each have to remember;
    the type makes the check impossible to skip (2.9).
16. **Let `Seed::generate` be `pub`, or confirm with `==` and retry on the same seed.** A second generator outside
    the creation flow, or a confirmation that works as a character oracle (2.5).

## 5. Open points for the next cards

- UX/SDK: recovery confirmation screen showing the derived account fingerprint (typo mitigation).
- Client: zeroize or clear the seed text input after use; display grouping of the seed.
- Implementing card for `crates/crypto`: check hkdf/hmac/sha2 wiping (rule 10), measure `Seed::identity()`.
- PS-080: locked-allocation port in `crates/platform` (rule 11): handle type instead of `Box`, per-page
  `mlock` accounting, the tests of rule 11.
- Card that writes `deny.toml`: `[[bans.skip]]` entries from `cargo tree -d` of the real lockfile only (rule 9).
- History-format ADR: cipher, object format and sub-key labels under `HistoryKey` (ADR 0019, Proposed).
- Optional devops card: `cargo-public-api` plus nightly in a derived dev image (2.7 rule 1);
  if done, it replaces the `syn` inventory as the authoritative list.
- `crates/crypto` implementing card: `IdentityPublicKey` and the tests of 2.9; the inventory
  test and `public_items.txt` (rule 1); `normalizer_classification_is_pinned` (2.2); the seed
  confirmation with `ConstantTimeEq` (2.5).
- Cards that define `IdentityDoc`, `DeviceList`, signed records and the linking QR: call
  `IdentityPublicKey::from_serialized` at decode time and add the entry-point test of 2.9.
- Linking card (spec §3.2 step 2): the provisioning payload format must let
  `Seed::from_provisioning` read the seed straight from the `Zeroizing` plaintext, not through a
  protobuf `String`/`Vec` (rule 5).
- `AccountId` textual encoding / fingerprint grouping (UX and SDK card; bytes are frozen in 2.9). The
  injective textual encoding of the `AccountId` itself stays with its UX/SDK card. For device keys the
  point is closed: the short fingerprint of a device key is fixed in 2.10 (format, label, canonical input,
  known answers), with the 16-character Crockford format of the full handle suffix of spec §3.6.4, always
  shown whole (2.10 rule 4; never the shortest-prefix rule of spec §3.6.6). Showing the device
  fingerprint on each Devices row and in each own-device notice is the work of the ADR 0027 cards C2 (SDK events)
  and C5 (notice screen).

## 6. References

- S2 spike report (studio-internal): libsignal APIs §2 (AccountEntropyPool), §3 (IdentityKeyPair from 32 bytes), §5 (hazards).
- Spec: `docs/architecture/v1-design.md` §3.1, §3.2, §3.4, §3.5, §4.4.
- RFC 5869 HKDF (§2.2 salt default, §3.1 salt, §3.2 `info`, appendix A.3): https://www.rfc-editor.org/rfc/rfc5869
- RFC 7748 X25519 (§5 ladder, §5.2 test vector): https://www.rfc-editor.org/rfc/rfc7748
- libsignal commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (tag v0.105.4), https://github.com/signalapp/libsignal/tree/b2a5c30f3245c1bcad04b27b1e752a38321c793d :
  - `rust/account-keys/src/lib.rs` l.29-37 (struct, `LENGTH`, `ALPHABET`), l.39-43 (`generate`), l.45-48 (`derive_svr_key`, `Hkdf::new(None, ..)`), l.140-152 (`Display`, `Debug` print the secret), l.155-172 (`InvalidAccountEntropyPool`, echoes the char), l.174-196 (`from_str`)
  - `rust/account-keys/src/backup.rs` (`BackupKey::derive_from_account_entropy_pool`, info `20240801_SIGNAL_BACKUP_KEY`)
  - `rust/core/src/curve.rs` l.231-239 (`PrivateKeyData`, `PrivateKey` derives `Clone, Copy, Eq, PartialEq`), l.242-251 (`deserialize`, clamp), l.253 (`serialize`)
  - `rust/protocol/src/identity_key.rs` l.110-115 (`IdentityKeyPair`: `Copy, Clone`), l.194 (`TryFrom<PrivateKey>`)
  - `Cargo.toml` l.146 `hkdf`, l.207 `sha2`, l.213 `subtle`, l.239 `zeroize`
  - `rust/core/src/curve.rs` l.84-104 (`PublicKey::deserialize`, tolerates trailing bytes), l.165-174
    (`is_torsion_free`), l.176-186 (`scalar_is_in_range`), l.188 (`is_canonical`);
    `rust/core/src/curve/curve25519.rs` l.119-127 (`verify_signature`, `to_edwards`);
    `rust/protocol/src/pqxdh.rs` l.328 (the only `is_canonical` call)
- curve25519-dalek 5.0.0 (cargo registry): `montgomery.rs` `to_edwards`, `backend/serial/u64/field.rs`
  l.326-336 (`FieldElement51::from_bytes` masks the high bit, does not require a canonical value).
- RFC 7748 §5 (X25519 masks the most significant bit of `u`).
- hkdf 0.13.0, hmac 0.13.0, sha2 0.11.1 sources (cargo registry): features and `Drop` as stated in rule 10.
- Evidence code: `spikes/s2-kat/src/lib.rs`, `spikes/s2-kat/kat.py`, `spikes/s2-kat/Cargo.toml`, `spikes/s2-kat/Cargo.lock`.

## 7. Compliance with the card

Merged into 9 (the rows of PS-066 and PS-079).

## 8. Reproduce

From the project root (no Rust on the host; rustc/cargo 1.99.1 in `rust:1-bookworm`; `protobuf-compiler`
installed inside the container):

```bash
docker run --rm -v "$PWD":/w -w /w/spikes/s2-kat \
  -v pigeon-cargo-registry:/usr/local/cargo/registry -v pigeon-cargo-git:/usr/local/cargo/git \
  -v pigeon-ps066-target:/target -e CARGO_TARGET_DIR=/target -e CARGO_BUILD_JOBS=2 \
  rust:1-bookworm bash -c 'export PATH=/usr/local/cargo/bin:$PATH
    apt-get update -qq && apt-get install -y -qq protobuf-compiler
    cargo test --locked'          # 8 passed
```

The independent computation of the vectors is `spikes/s2-kat/kat.py` (Python 3, standard library only;
`python3 -I spikes/s2-kat/kat.py`): HKDF from `hmac`/`hashlib` per RFC 5869 (asserted against RFC 5869
A.3), X25519 per RFC 7748 §5 (asserted against the RFC 7748 §5.2 vector).

## 9. Decision log

Each row is one decision on this ADR, oldest first. The tag (A1 to A32) is the name other documents and the code
cite ("ADR 0001 [A23]"); the parenthesis at the end of a row names where the rule lives in the body. The full
amendment records (finding tables, verification notes, superseded wording) are in git, commit 79d8b74; the texts a
user decided or that were quoted verbatim are kept below the table.

| Date | Card | Change |
|---|---|---|
| 2026-10-22 | PS-066 (CE-PS066) | ADR written from spike S2; status Proposed. Card criterion 1 (IKM, salt, labels, known-answer vector): 2.3 and 2.4; criterion 2 (wrap or re-implement, with reasoning): 2.6 and 4. The three 64-character vectors of 2.4 replace S2's 32 x `0x2a` vector, which did not exercise the 64-character seed path |
| 2026-10-22 | PS-079 (A1, CE-PS079; findings SL-PS066) | Status Accepted. Display exception `expose_for_display` (2.5, 4.11); `mlock` port (2.7 rule 11); "one or more" stack copies of `generate` (2.6, 3); separator compatibility rule (2.2); `Zeroizing` plaintext of `message_decrypt` (2.7 rule 5, 3); rule 9 rewritten; compile-time public-surface check (2.7 rule 1, 4.13); `AccountId` frozen (2.9). Card PS-079 criterion 1 in 2.5, criterion 2 in 2.2, 2.6, 2.7 and 2.9. Unverified then: the skip list, the libsignal-internal copies around `message_decrypt`, the nightly need of `cargo-public-api`; the three `AccountId` vectors computed with `python3 -I` and `shasum` |
| 2026-10-22 | PS-079 rework (A2, CE-PS079-r2; findings SL-PS079) | `AccountId` only from a validated `IdentityPublicKey` (2.9, 4.14, 4.15; finding SL-PS079-1, MEDIUM); port handle type and per-page `mlock` (2.7 rule 11, 2.6); seed API: `pub` table, `pub(crate)` `generate`, confirmation with `ConstantTimeEq`, restart with a new seed, `&mut self` and `Result` on `expose_for_display` (the A1 text had `&self -> R`) (2.5, 2.7 rules 4 and 9, 4.16); inventory test (2.7 rule 1); whole-classification test `normalizer_classification_is_pinned` (2.2); duplicate-crate snapshot (2.7 rule 9); provisioning payload format (2.7 rule 5). Verified by reading `curve.rs` l.84-104, 165-188, `curve25519.rs` l.119-127, dalek `field.rs` l.326-336, `pqxdh.rs` l.328 (`pigeon-cargo-git`, `pigeon-cargo-registry`); canonical V1-V3 and `[L]P` computed with `python3 -I`. Spec-fix requests 1 and 2 (text below) applied by PS-089; request 3 closed by A8 |
| 2026-10-22 | PS-089 (editorial, TD-PS089) | Spec moved to English; spec §3.4.3 names the display exception and spec §3.1 references 2.9 (spec-fix requests 1 and 2 of A2, and the section 5 open point, closed); 2.5 wording aligned with A2 |
| 2026-10-22 | PS-112 (A3, TD-PS112; decision SL-PS112) | Rule 9: `rand` 0.9 only in `pigeon-crypto`, security-role randomness outside it from `SysRng`, `sha2` single version among direct dependencies, skips for every non-newest version (2.7 rule 9) |
| 2026-10-22 | PS-131 (A4, SL-PS131) | Registry of every `pigeon.` string and rules for device-auth-key signing domains, checked by `crates/proto/src/signing_domains.rs` (2.3 [A4]). Search of 2026-10-22 (`grep -rn 'pigeon\.'`, every `DeviceAuthKey::sign` call): the key signed only the `Get` proof, verified in `crates/node` `challenge_auth.rs` |
| 2026-10-22 | PS-156 (A5, CE-PS156) | Identity-key signing domains and username hash prefixes; identity-key rules, first-byte rule, `DESIGNED_NOT_YET_IN_CODE` (2.3 [A4], identity-key rules) |
| 2026-10-23 | PS-018 (editorial, TD-PS018) | Spike S2 decided here and in ADR 0002; the spec carries the frozen values; `pigeon.mls-binding.v1`, `pigeon.rendezvous*` and `pigeon.factor.*` left to their cards |
| 2026-10-23 | PS-090 (A6, CE-PS090; producer decisions) | Five identity-key record domains, in `IDENTITY_KEY_SIGNING_DOMAINS` and `DESIGNED_NOT_YET_IN_CODE`; ADR 0011 maps them; `calculate_signature` re-read on a libsignal bump (2.3 [A4], 2.8) |
| 2026-10-23 | PS-093 (A7, CE-PS093) | Local-protection strings; kinds "hash-to-curve DST" and "hardware input"; segmented label form for infos, DSTs and hardware inputs (security review SL-PS093, L2); twelve rows in `OTHER_PIGEON_STRINGS` (2.3 [A4], rules for every kind) |
| 2026-10-23 | PS-114 (A8, CE-PS114; user decision D1, producer decisions) | Seed confirmation: one of 16 display groups of 4, drawn by `begin` (user decision 2026-10-23, spec §1 and §3.5, closes spec-fix request 3 of A2); `begin()` takes no rng; `confirmation_group`, `GROUP_COUNT`, `GROUP_LEN`, error types; `Secret::expose_mut` renamed `Secret::fill_in_place`; test of the generation sink without a counting allocator, `crates/crypto/src/seed/generation.rs` (2.5, 2.6). User text below |
| 2026-10-23 | PS-021 (A9, CE-PS021; producer decision D2) | Kind "AEAD associated data", `pigeon.store.sqlcipher.v1`; unlock infos in code (2.3 [A4]) |
| 2026-10-23 | PS-234 (A10, SL-PS234) | Eleven hedged-randomness infos `pigeon.random.<purpose>.v1` of ADR 0013 (`root-key`, `hedge-key`, `wrap-salt`, `wrap-nonce`, `database-key`, `database-key-nonce`, `device-auth-key`, `mailbox-id`, `node-hedge-key`, `os-keychain-value`, `challenge-nonce`); `0x00` separator rule (2.3 [A4], rules for every kind) |
| 2026-10-23 | PS-235 (A11, CE-PS235) | Seed generation and the confirmation draw through `AbortingRng`; `Seed::hedge_root_key_into`; `pigeon.random.{root-key,hedge-key,wrap-salt,wrap-nonce,database-key,database-key-nonce}.v1` in code (2.5 table, 2.6, 2.3 [A4]) |
| 2026-10-23 | PS-265 (A12, CE-PS265) | `pigeon.identity-pq.v1`; KAT checked against OpenSSL 3.6 (`openssl kdf HKDF`, `openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:`) in `crates/crypto/tests/vectors/ml_dsa_65/openssl_frozen.txt`; `ml-dsa` and `shake` pin-bump checklist (2.3 [A4], 2.8) |
| 2026-10-23 | PS-020 (A13, CE-PS020) | `pigeon.device-address.v1` (KAT checked with `shasum -a 256` and `openssl dgst -sha256`); three identity-record domains in code with their layouts (2.3 [A4]) |
| 2026-10-24 | PS-308 (A14, TD-PS308) | Four swarm-key hash prefixes ending in `-key` and two device-auth domains of ADR 0014 (2.3 [A4], rules for every kind) |
| 2026-10-24 | PS-332 (A15, CE-PS332), PS-366 (CE-PS366) | Residual risk of libsignal prekey records and the wiped prekey holders (3; type-binding tests in `prekeys/secrets.rs`) |
| 2026-10-24 | PS-382 (A16, CE-PS382) | `pigeon.history.object-key.v1`, `pigeon.random.history-object-id.v1` of ADR 0019; path of the type-binding tests corrected to `prekeys/secrets.rs` (2.3 [A4], 3) |
| 2026-10-24 | PS-117 (A17, CE-PS117-r2) | Sealed device auth key and its nonce (2.3 [A4], records sealed under the root key) |
| 2026-10-24 | PS-420 (A18, CE-PS420) | Sealed private prekeys and their nonce (2.3 [A4], records sealed under the root key) |
| 2026-10-24 | PS-188 (A19, SL-PS188) | Sealed rendezvous record strings; kind "signing domain (node network key)" and its rules; strings not registered (2.3 [A4]) |
| 2026-10-24 | PS-488 (A20, SL-PS488) | `pigeon.session-binding.v1` for CB1 (user decision 2026-10-24, PS-477 Q3), pinned by `the_device_auth_list_registers_the_session_binding_domain`; no new randomness (ADR 0013 row 15) (2.3 [A4]) |
| 2026-10-24 | PS-492 (A21, TD-PS492) | Mailbox write permission strings; mailbox-key and write-key kinds and rules; two domains retired, `pigeon.random.mailbox-id.v1` withdrawn (ADR 0013 row 10 withdrawn); pinned by `the_mailbox_key_lists_register_their_domains` and `the_device_auth_list_registers_the_intro_read_domain` (2.3 [A4]) |
| 2026-10-24 | PS-481 (A22, CE-PS481-r2) | `pigeon.session-binding.v1` in code, `crates/proto/src/session_binding.rs`, builder `session_binding_signed_bytes` (2.3 [A4]) |
| 2026-10-25 | PS-510 (A23, CE-PS510; security-lead review) | Sealed `MK` and `WK` and their hedged nonces; the first version drew the nonce from the OS only, the security-lead review required the hedge (2.3 [A4], records sealed under the root key) |
| 2026-10-25 | PS-594 (A24, CE-PS594; reviewed on PS-592) | Three linking strings of spec §3.8.12, all in code, prefix-free (no other string starts with `pigeon.l`), first-byte rule of the identity key for the bundle domain (2.3 [A4]) |
| 2026-10-29 | PS-238 (A25, CE-PS238) | Device auth key and two nonces hedged, then with an empty context (replaced by A26); three strings in code; known answers in `crates/crypto/tests/vectors/hedge_kat.txt` by `hedge_kat_openssl.sh` (2.3 [A4], hedged device auth key) |
| 2026-10-29 | PS-746 (A26, CE-PS746; SL-AUDL5, audit finding AUD-CRY L5) | Process context for ADR 0013 rows 3 and 9, one counter per domain, clock port; KAT rows recomputed with start time 1792800000123 ms, counter 5 (OpenSSL 4.1.0, Python `hmac`) (2.3 [A4], hedged device auth key) |
| 2026-10-29 | PS-758 (CE-PS758) | The seed creation capability: source tests replaced by the compiler (guard replacement plan rows C3, C4, C5). Moved from this section into 2.5 by PS-1015 |
| 2026-10-30 | PS-826 (A27, CE-PS826; security-lead review) | The sealed seed and its nonce (SL-PS817 GAP: no profile stored the seed), `SealedSeed` in the 2.5 table (2.3 [A4], 2.5 "The sealed seed") |
| 2026-10-30 | PS-785, PS-796 (producer decision 2026-10-29 on SL-PS747 advice; user decision 2026-10-30, options O1 and O3 of SL-PS785-rescope) | The typed key funnel and the holders of the adapter rules (guard replacement plan row D8). Text moved verbatim from this section into 2.9 by PS-1015 |
| 2026-10-31 | PS-811 (A28, CE-PS811, CE-PS811-r2; SL-PS811) | Short device fingerprint: 2.10, one registry row, the 2.9 encoding bullet, the section 5 open point closed for device keys; review fixes SL-PS811 (always 16 symbols, cost of one try, cross-account bound, no comparison); tests `crates/crypto/src/device_fingerprint/tests.rs` |
| 2026-10-31 | PS-827 (A29, NE-PS827) | `pigeon.linking-confirm.v1` (spec §3.8.5): prefix-free against `pigeon.linking-close.v1` (shared `pigeon.linking-c`, differs at byte 16) and `pigeon.intro-read.v1`; one encoding held by `IntroBlobNames`, `crates/proto/src/mailbox_v1/confirm_statement.rs` (2.3 [A4]) |
| 2026-11-01 | PS-864 (A30, CE-PS864; user decision 2026-11-01, option A of SL-HOLD863) | Sealed received write key and its nonce (2.3 [A4], records sealed under the root key); prefix-free at byte 13 (`pigeon.store.`) and byte 16 (`pigeon.random.`); known answers: row `received-write-key-nonce` of `hedge_kat.txt`, rows `received-nonce` and `received-record` of `mailbox_key_wrap.txt`, tests `crates/crypto/src/local_protection/mailbox_key_wrap/tests.rs`; A25 resolution corrected (SL-PS750 F2) |
| 2026-11-07 | PS-1015 (TD-PS1015; user decision 2026-11-07, producer amendment) | Rewrite: the body states only the decision in force, without amendment marks or card trail. Rules that lived only in this section moved into the body: 2.3 "Rules for every kind", "Records sealed under the root key", "Hedged device auth key", the known escapes of the literal scan; 2.5 "The sealed seed" and the creation capability; 2.6 the generation test and the source test; 2.9 the typed key funnel. No rule, value, vector, registry row or cited heading changed in meaning; the two wording rulings are the rows below |
| 2026-11-07 | PS-1015 (ruling SL-PS1015-REV) | 2.3 [A4] label form: the sentence that read "Strings of these kinds and HKDF infos may have more than one dot-separated segment" and "a signing domain of either key" (after A19 and A21 it also read on the node-key and mailbox-key domains) now names its kinds: HKDF infos, hash-to-curve DSTs, hardware inputs and AEAD associated data may be segmented; a signing domain of any key and a hash prefix keep the one-purpose form, as `follows_the_form_of_its_kind` in `crates/proto/src/signing_domains.rs` applies |
| 2026-11-07 | PS-1015 (ruling SL-PS1015-REV) | 2.7 rule 3 kept as written and true in force: root there means a root of the seed derivations of 2.3 (the seed, and `HistoryKey`); the seed is persisted only as the sealed record of 2.5; no key derived from it (`IdentityPrivateKey`, the xi of `IdentityPqKey`, `HistoryKey`) is persisted, and the in-memory `IdentityPrivateKey` of a `Session` is the cache rule 3 allows. Out of its scope: the root key of ADR 0002 (wrapped) and the keys sealed under it (2.3, Records sealed under the root key), which the seed alone does not determine |
| 2026-11-07 | PS-1015 | Removed the amendment records of this section (finding tables, verification notes, superseded wording); summarized in the rows above; history in git 79d8b74 |
| 2026-11-07 | PS-1015 | Removed the "Before" column of the creation capability table (2.5); history in git 79d8b74 |
| 2026-11-07 | PS-1015 | Section 4: one line per rejected option (name and why); detail in git 79d8b74 |
| 2026-11-07 | PS-1015 | 2.7 rule 9: the per-crate duplicate snapshot of the spike graph shortened to one sentence (it was "a snapshot, not a contract"); history in git 79d8b74 |
| 2026-11-07 | PS-1015 | Section 5: removed the open points answered elsewhere: the spec §3.4.3 and §3.1 fixes (applied by PS-089); history in git 79d8b74 |
| 2026-11-07 | PS-1015 | Section 7 (compliance with the card) merged into the PS-066 and PS-079 rows |
| 2026-11-08 | PS-970 (A31, CE-PS970; SL-HOLD-PS970) | Account safety number: 2.11 (libsignal `Fingerprint`, version 2 pass-through and 5200 iterations read from the pinned tree with file and line, no caller default exists in it; numeric form only), no registry row (no `pigeon.` string is added); known answers `crates/crypto/tests/vectors/safety_number_v1.txt` with a hashlib-only oracle; ADR 0013 section 3.5 states that `Fingerprint` draws no randomness |
| 2026-11-09 | PS-260 (ADR 0012 PQ-2; SL-HOLD-PS260) | 2.8: the pin-bump checklist gains the session floor: re-read `min_version` and the usability flags. The floor itself is `crates/crypto/src/session/floor.rs` (import and store gate; spec §3.12.5, card PQ-2) |
| 2026-11-11 | PS-1004 (A32, CE-PS1004; SL-HOLD-PS1004) | Two signing domains in 2.3 [A4]: `pigeon.mailbox-confirm.v1` (mailbox key, joins `MAILBOX_KEY_SIGNING_DOMAINS`) and `pigeon.intro-confirm.v1` (device auth key, joins `DEVICE_AUTH_SIGNING_DOMAINS`), spec §4.5.8, §4.5.9 and §4.5.10; prefix-free: the mailbox confirm differs from `pigeon.mailbox-keys.v1` and `pigeon.mailbox-read.v1` at byte 15, the intro confirm from `pigeon.intro-read.v1` at byte 13 and from `pigeon.linking-confirm.v1` at byte 7 (from 0); one encoding held by `MailboxBlobDigests` and `IntroBlobNames`, `crates/proto/src/mailbox_v1/confirm_statement.rs` (2.3 [A4]) |
| 2026-11-13 | PS-274 (A33; ADR 0012 §4 PQ-15, SL-HOLD-PS274) | The Kyber prekey is ML-KEM-1024 (`0x0A`, libsignal feature `mlkem1024`) in place of the round-3 `Kyber1024` (`0x08`), no second accepted type and no wire version bump; [A5] "First byte": the deny set is `[0x05, 0x07, 0x08, 0x0A]`, separate from the accept set; 2.8 gains the [A33] entry, which extends the §2.8 [A6] pin-bump checklist (ACVP vectors, cross-type canary); 2.9 `KemPublicKey` type byte `0x0A` |
| 2026-11-13 | PS-1198 (A34, CE-PS1198; SL-REV-PS274 ruling of 2026-11-13) | One identity-key signing domain in 2.3 [A4], registered as designed: `pigeon.account-seal.v1` (22 bytes; spec §3.7.1, §3.9.2), in `IDENTITY_KEY_SIGNING_DOMAINS` and `DESIGNED_NOT_YET_IN_CODE`, not yet in code; PS-529 defines it in `pigeon-proto` and takes it off the designed list. Prefix-free against every registered string (it differs from `pigeon.account-id.v1` at byte 15, from 0) |

Texts kept verbatim from the amendment records:

- A2, spec-fix request 1 (applied by PS-089): **"Single
   exception: the seed is shown once at account creation (§3.5) via `expose_for_display` (ADR 0001 §2.5)."**
- A8: User decision 2026-10-23: the user retypes one of the 16 display groups of 4 characters, chosen at random by `crates/crypto` with the OS CSPRNG; the answer is normalized with the 2.2 rules and compared with `subtle::ConstantTimeEq`; a failure restarts with a new seed. Recorded in spec §1 ("Seed confirmation") and §3.5
- A20: The bound reply session CB1 ships in v1 (user decision 2026-10-24, PS-477 Q3): the initiator of a session signs, with its device auth key, a statement that binds its device to the session's PQXDH base key and to the responder's device
- A30: User decision 2026-11-01, option A of SL-HOLD863: a write
key read from a grant is its own type, `ReceivedWriteKey`, never a `MailboxWriteKey` (spec §4.5.5). It is sealed
under its own kind.
