<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0001 — Seed format and identity derivation

- Status: **Accepted** (card PS-066 Done; amended in place by card PS-079, see section 9 "Amendments"; amended text is marked `[A1]` (first pass) and `[A2]` (rework after security-lead review SL-PS079); and by card PS-112 (decision SL-PS112, applied by PS-136), marked `[A3]` (rule 9 only); and by card PS-131 (SL-PS131), marked `[A4]` (registry of `pigeon.` strings and signing domains, 2.3 only); and by card PS-156, marked `[A5]` (identity-key signing domains and username hash prefixes in the same registry, 2.3 only); and by card PS-090, marked `[A6]` (the identity-key domains of ADR 0011 in the same registry, 2.3 only); and by card PS-093, marked `[A7]` (the local-protection strings of ADR 0002 and ADR 0008 in the same registry, 2.3 only); and by card PS-021, marked `[A9]` (the database-key AAD string and the kind "AEAD associated data", 2.3 only); and by card PS-234, marked `[A10]` (the hedged-randomness HKDF infos of ADR 0013 in the same registry, 2.3 only); and by card PS-308, marked `[A14]` (the swarm-key hash prefixes and the bundle and prekey-batch signing domains of ADR 0014 in the same registry, 2.3 only); and by card PS-811, marked `[A28]` (the short device fingerprint: section 2.10, one registry row in 2.3, the 2.9 encoding bullet and one open point of section 5); and by card PS-827, marked `[A29]` (the confirm domain of the temporary intro queue, one registry row in 2.3 only); and by card PS-864, marked `[A30]` (the seal of a received write key, two registry rows in 2.3 only))
- Date: 2026-10-22 (amended 2026-10-22)
- Author: CE-PS066, amended by CE-PS079 and CE-PS079-r2 (crypto-engineer) · Reviewer: security-lead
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

**[A1] Compatibility rule for the separator set.** The set of skipped separators in the table above
is part of the frozen format, because a user may have written their seed down with any of them.
- **Widening is backward compatible and allowed**, by an addendum to this ADR: adding a separator
  that was `InvalidCharacter` before only turns a former error into an accepted input; every input
  accepted before still yields the same canonical seed. A new separator must never be a character of
  `[0-9A-Za-z]` and never change what is kept.
- **Narrowing is never allowed**: removing a separator would make a seed that someone wrote down
  with it unreadable, which for a system with no identity backup (§3.5) is account loss. Moving a
  skipped character to "rejected", or the reverse for a kept character, is a breaking change.
- **Pinned by a test** in `crates/crypto` (`separator_set_is_pinned`): it holds the list below as a
  literal and asserts (a) every listed scalar is skipped and is not counted (this assertion is only
  ever extended, never edited to remove an entry), and (b) over **all** Unicode scalar values
  U+0000 to U+10FFFF, the set of scalars the normalizer skips is exactly this list, so widening has
  to edit the literal and the ADR in the same change. The pinned list has 12 scalars: U+0020, U+0009,
  U+000A, U+000D, U+00A0, U+002D, U+2010, U+2011, U+2012, U+2013, U+2014, U+2015.
- **[A2] The test covers the whole classification, not only the skipped set.** Pinning only the
  separators would let a change that moves a scalar between *kept* and *rejected* (for example
  accepting a fullwidth letter, or rejecting a digit) pass unnoticed. The test is
  renamed `normalizer_classification_is_pinned` (`separator_set_is_pinned` stays as the name of its
  separator assertion (a)) and holds, as literals in the test file:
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
(`crates/crypto/src/device_auth.rs`, `XEdDSA`, spec §3.2). This table lists all of them side by side; it
is the registry for every kind, and `crates/proto/src/signing_domains.rs` checks it against the code.
**[A5]** It also lists the signing domains of the **account identity key** (records signed by the identity
key, first `HandleEntry`, spec §3.6.4) and the hash prefixes of the username index keys (spec §3.6.4).
A row whose "Defined in" cell starts with "not yet in code" is fixed by the design but not yet written in
the code (rules below). **[A6]** It also lists the domains of the other records the identity key signs
(`IdentityDoc`, `DeviceList`, `Profile`, the governance-log operation, the MLS binding certificate); ADR 0011 maps
each record to its domain. **[A7]** It also lists the local-protection strings (ADR 0002 §2.6, ADR 0008
§2.8 and §2.9): the unlock and factor HKDF infos, the RFC 9380 `hash_to_curve` DSTs of the factor peer points
(kind "hash-to-curve DST") and the fixed messages a TPM key MACs or signs (kind "hardware input"). **[A19]** It also
lists the strings of the sealed rendezvous record of a private network (ADR 0010 §2.3): three HKDF infos under the
network key, the hedged nonce domain, and the envelope domain signed with a node's per-network libp2p key (kind
"signing domain (node network key)", rules below). **[A21]** It also lists the strings of the mailbox write permission
(ADR 0021 §2.10): two hash prefixes, two HKDF infos, one signing domain of the device auth key and, in two new kinds, the
domains signed with the mailbox key and with the mailbox write key (rules below); two older domains are marked retired. Strings of
these kinds and HKDF infos may have more than one dot-separated segment before the version,
`pigeon.<segment>(.<segment>)*.v<N>` (ADR 0002 §2.6 already writes `pigeon.<purpose>[.<mode>].v<N>`); a signing
domain of either key and a hash prefix keep the one-purpose form `pigeon.<purpose>.v<N>` (both are prefixes of
variable data), and signing domains keep their prefix rules below.

<!-- pigeon-string-registry:start -->
| String | Bytes | Kind | Input it separates | Defined in | Use |
|---|---|---|---|---|---|
| `pigeon.identity.v1` | 18 | HKDF info | HKDF of the seed | `crates/crypto/src/derive.rs`, `IDENTITY_LABEL` | Account identity key (2.3) |
| `pigeon.identity-pq.v1` | 21 | HKDF info | HKDF of the seed | `crates/crypto/src/derive.rs`, `IDENTITY_PQ_LABEL` | **[A12]** Seed ξ of the ML-DSA-65 identity key of the dual signatures (ADR 0012 §2.8, PS-265) |
| `pigeon.history.v1` | 17 | HKDF info | HKDF of the seed | `crates/crypto/src/history/keys.rs`, `ROOT_LABEL_KEY_VERSION_1` (PS-387; `derive.rs` `HISTORY_LABEL` keeps the vector test) | `HistoryKey` (2.3) |
| `pigeon.history.object-key.v1` | 28 | HKDF info | HKDF-Expand of `HistoryKey` (PRK), `info = label \|\| 0x00 \|\| header (35)` | `crates/crypto/src/history/keys.rs`, `OBJECT_KEY_LABEL` (PS-387) | **[A16]** Per-object key of an encrypted history object (ADR 0019 §2.3) |
| `pigeon.account-id.v1` | 20 | hash prefix | SHA-256 of the identity public key | `crates/crypto/src/account.rs`, `ACCOUNT_ID_PREFIX` | `AccountId` (2.9) |
| `pigeon.device-address.v1` | 24 | hash prefix | SHA-256 of a device authentication public key (33 bytes, canonical) | `crates/crypto/src/address.rs`, `DEVICE_ADDRESS_PREFIX` | **[A13]** Device part of a libsignal address name, `hex(AccountId) "." hex(SHA-256("pigeon.device-address.v1" \|\| device_auth_public_key))`, so a reused device id is a new address (ADR 0011 §2.6, decision S2) |
| `pigeon.device-fingerprint.v1` | 28 | hash prefix | SHA-256 of a device authentication public key (33 bytes, canonical) | `crates/crypto/src/device_fingerprint.rs`, `DEVICE_FINGERPRINT_PREFIX` | **[A28]** Short device fingerprint, display only: the first 10 bytes of `SHA-256("pigeon.device-fingerprint.v1" \|\| device_auth_public_key (33))`, written as 16 Crockford base32 symbols in four groups of four (2.10; ADR 0027 §2.4) |
| `pigeon.mailbox-get.v1` | 21 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/challenge.rs`, `GET_PROOF_DOMAIN` | `Get` proof: `"pigeon.mailbox-get.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| mailbox_id (32) \|\| nonce (32)` (spec §4.5, card PS-082) **[A21] Retired** (ADR 0021 §2.10): stays registered, because old signatures exist, and is never signed again: the node card PS-498 removed `/pigeon/mailbox/0` and the sdk card PS-501 moved to the mailbox key, so no code path signs it (the constant stays only to keep the string registered) |
| `pigeon.mailbox-register.v1` | 26 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/challenge.rs`, `REGISTER_PROOF_DOMAIN` | `Register` proof of possession: `"pigeon.mailbox-register.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| mailbox_id (32) \|\| public_key (33) \|\| nonce (32)` (spec §4.5, card PS-123) **[A21] Retired** (ADR 0021 §2.10): stays registered, because old signatures exist, and is never signed again: the node card PS-498 removed `/pigeon/mailbox/0` and the sdk card PS-501 moved to the mailbox key, so no code path signs it (the constant stays only to keep the string registered) |
| `pigeon.device-bundle.v1` | 23 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/directory.rs`, `DEVICE_BUNDLE_DOMAIN` | **[A14]** Static part of a device bundle: `"pigeon.device-bundle.v1" \|\| account_id (32) \|\| u8 device_id \|\| u64 version (BE) \|\| u32 registration_id (BE) \|\| identity_public_key (33) \|\| device_auth_public_key (33) \|\| u32 signed_prekey_id (BE) \|\| signed_prekey (33) \|\| signed_prekey_signature (64) \|\| u32 kyber_prekey_id (BE) \|\| kyber_prekey (1569) \|\| kyber_prekey_signature (64)` (ADR 0014 §2.6) |
| `pigeon.prekey-batch.v1` | 22 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/directory.rs`, `PREKEY_BATCH_DOMAIN` | **[A14]** Batch of one-time prekeys, bound to one node: `"pigeon.prekey-batch.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| account_id (32) \|\| u8 device_id \|\| u64 sequence (BE) \|\| u8 count \|\| count x (u32 id (BE) \|\| public_key (33))` (ADR 0014 §2.6) |
| `pigeon.session-binding.v1` | 25 | signing domain (device auth key) | `XEdDSA` signature by the device auth key of the initiator of a session | `crates/proto/src/session_binding.rs`, `SESSION_BINDING_DOMAIN` | **[A20] [A22]** CB1 session binding: `"pigeon.session-binding.v1" \|\| initiator account_id (32) \|\| u8 initiator device_id \|\| initiator device_auth_public_key (33) \|\| responder account_id (32) \|\| u8 responder device_id \|\| responder device_auth_public_key (33) \|\| base_key (33)`, 190 bytes; the verifier rebuilds it and never parses it (ADR 0011 §2.6, CB1) |
| `pigeon.mailbox-id.v1` | 20 | hash prefix | SHA-256 of a mailbox public key (33 bytes, canonical) | `crates/crypto/src/mailbox_key.rs`, `MAILBOX_ID_PREFIX` | **[A21]** Mailbox id, 32 bytes: `SHA-256("pigeon.mailbox-id.v1" \|\| MK_public (33))`, computed only from a validated canonical key (ADR 0021 §2.1) |
| `pigeon.intro-queue-key.v1` | 25 | hash prefix | SHA-256 of an `AccountId` and a device id | `crates/crypto/src/intro_queue_key.rs`, `INTRO_QUEUE_KEY_PREFIX` (carrier type `IntroQueueKey` in `crates/proto/src/mailbox_v1/identifiers.rs`) | **[A21]** Intro queue key and challenge subject: `SHA-256("pigeon.intro-queue-key.v1" \|\| account_id (32) \|\| u8 device_id)`; also the temporary identity of linking (ADR 0021 §2.7) |
| `pigeon.mailbox-keys.v1` | 22 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_KEYS_DOMAIN` | **[A21]** Registration record: binds a mailbox id to its read key and its current write key, signed by `MK` (ADR 0021 §2.3) |
| `pigeon.mailbox-read.v1` | 22 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_READ_DOMAIN` | **[A21]** Read proof of `Get` over a read challenge (ADR 0021 §2.4) |
| `pigeon.mailbox-put.v1` | 21 | signing domain (mailbox write key) | `XEdDSA` signature by the mailbox write key `WK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_PUT_DOMAIN` | **[A21]** Write proof of `Put` (ADR 0021 §2.5) |
| `pigeon.intro-read.v1` | 20 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/mailbox_v1/domains.rs`, `INTRO_READ_DOMAIN` | **[A21]** Intro-queue read proof (ADR 0021 §2.7), by the active device key or, for linking, the temporary bundle's device key |
| `pigeon.linking-bundle.v1` | 24 | signing domain (identity key) | `XEdDSA` signature by a temporary identity key of device linking | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_BUNDLE_DOMAIN` | Linking bundle: `"pigeon.linking-bundle.v1" \|\| account_id (32) \|\| bundle[0..1817]` (ADR 0025 §2.3) |
| `pigeon.linking-fingerprint.v1` | 29 | hash prefix | SHA-256 of a 1 881-byte linking bundle | `crates/crypto/src/identity_records/linking_bundle/fingerprint.rs`, `LINKING_FINGERPRINT_PREFIX` | Fingerprint of the linking code: `SHA-256("pigeon.linking-fingerprint.v1" \|\| bundle (1881))` (ADR 0025 §2.4) |
| `pigeon.linking-close.v1` | 23 | signing domain (device auth key) | `XEdDSA` signature by a temporary device key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_CLOSE_DOMAIN` | Close proof: `"pigeon.linking-close.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| account_id (32) \|\| nonce (32)` (ADR 0025 §2.6.5) |
| `pigeon.linking-confirm.v1` | 25 | signing domain (device auth key) | `XEdDSA` signature by a temporary device key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_CONFIRM_DOMAIN` | **[A29]** Confirm of the temporary intro queue: `"pigeon.linking-confirm.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| queue_key (32) \|\| nonce (32) \|\| u8 n \|\| n names (32 each, strictly ascending, 1 <= n <= 64)` (ADR 0025 §2.8.3; bytes built by `linking_confirm_signed_bytes`) |
| `pigeon.handle-entry.v1` | 22 | signing domain (identity key) | `XEdDSA` signature by the account identity key | not yet in code (PS-157, `pigeon-proto`) | `HandleEntry`: `"pigeon.handle-entry.v1" \|\| u8 kind \|\| u8 len(name) \|\| name \|\| account_id (32) \|\| identity_public_key (33) \|\| u8 len(network_id) \|\| network_id \|\| u64 version (BE) \|\| u64 published_at (BE)` (spec §3.6.4) |
| `pigeon.handle-index-key.v1` | 26 | hash prefix | SHA-256 of a full handle | not yet in code (PS-157) | Full-handle index key: `SHA-256("pigeon.handle-index-key.v1" \|\| u8 len(name) \|\| name \|\| first 10 bytes of account_id)` (spec §3.6.4) |
| `pigeon.handle-name-key.v1` | 25 | hash prefix | SHA-256 of a bare name | not yet in code (PS-157) | Name-only index key: `SHA-256("pigeon.handle-name-key.v1" \|\| u8 len(name) \|\| name)` (spec §3.6.4) |
| `pigeon.identity-doc-key.v1` | 26 | hash prefix | SHA-256 of an `AccountId` | not yet in code (PS-309, `pigeon-proto`) | **[A14]** Swarm key of the `IdentityDoc`: `SHA-256("pigeon.identity-doc-key.v1" \|\| account_id (32))` (ADR 0014 §2.3) |
| `pigeon.device-list-key.v1` | 25 | hash prefix | SHA-256 of an `AccountId` | not yet in code (PS-309, `pigeon-proto`) | **[A14]** Swarm key of the `DeviceList`: `SHA-256("pigeon.device-list-key.v1" \|\| account_id (32))` (ADR 0014 §2.3) |
| `pigeon.profile-key.v1` | 21 | hash prefix | SHA-256 of an `AccountId` | not yet in code (PS-309, `pigeon-proto`) | **[A14]** Swarm key of the `Profile`: `SHA-256("pigeon.profile-key.v1" \|\| account_id (32))` (ADR 0014 §2.3) |
| `pigeon.device-bundle-key.v1` | 27 | hash prefix | SHA-256 of an `AccountId` and a device id | not yet in code (PS-309, `pigeon-proto`) | **[A14]** Swarm key of a device bundle and its one-time prekey pool: `SHA-256("pigeon.device-bundle-key.v1" \|\| account_id (32) \|\| u8 device_id)` (ADR 0014 §2.3) |
| `pigeon.identity-doc.v1` | 22 | signing domain (identity key) | `XEdDSA` and ML-DSA-65 signatures by the account identity (ADR 0012 §2.8) | `crates/proto/src/identity_records.rs`, `IDENTITY_DOC_DOMAIN` | **[A13]** `IdentityDoc`: `"pigeon.identity-doc.v1" \|\| account_id (32) \|\| u64 version (BE) \|\| identity_public_key (33) \|\| identity_pq_public_key (1952) \|\| u8 count \|\| count x (u8 len(network_id) \|\| network_id)` (spec §3.1; layout PS-020; ADR 0011 §2.2) |
| `pigeon.device-list.v1` | 21 | signing domain (identity key) | `XEdDSA` and ML-DSA-65 signatures by the account identity (ADR 0012 §2.8) | `crates/proto/src/identity_records.rs`, `DEVICE_LIST_DOMAIN` | **[A13]** `DeviceList`: `"pigeon.device-list.v1" \|\| account_id (32) \|\| u64 version (BE) \|\| u16 count \|\| count x (auth_public_key (33) \|\| u8 device_id \|\| u8 state)` (spec §3.1, §3.2; layout PS-020; ADR 0011 §2.2) |
| `pigeon.profile.v1` | 17 | signing domain (identity key) | `XEdDSA` and ML-DSA-65 signatures by the account identity (ADR 0012 §2.8) | `crates/proto/src/identity_records.rs`, `PROFILE_DOMAIN` | **[A13]** `Profile`: `"pigeon.profile.v1" \|\| account_id (32) \|\| u64 version (BE) \|\| u16 len(display_name) \|\| display_name \|\| thumbnail(avatar) \|\| thumbnail(banner) \|\| reference(avatar original) \|\| reference(banner original)`, each image with its declared size (spec §3.1; layout PS-020, PS-299; ADR 0011 §2.2) |
| `pigeon.governance-op.v1` | 23 | signing domain (identity key) | `XEdDSA` signature by an administrator's identity key | not yet in code (PS-042, `pigeon-proto`) | Governance-log operation: `"pigeon.governance-op.v1" \|\| u8 operation kind \|\| canonical operation bytes` (spec §4.6; ADR 0011 §2.2) |
| `pigeon.mls-binding.v1` | 21 | signing domain (identity key) | `XEdDSA` signature by the account identity key | not yet in code (the MLS binding card, phase 3, `pigeon-proto`) | MLS binding certificate: `"pigeon.mls-binding.v1" \|\| 0x00 \|\| the 88 certificate bytes before the signature` (ADR 0006 §2.4; ADR 0011 §2.2) |
| `pigeon.unlock.v1` | 16 | HKDF info | HKDF of `pw_key ‖ factor` | `crates/crypto/src/kdf/combine.rs`, `LABEL_UNLOCK` | Wrap key of the root key, password and factor (ADR 0002 §2.6) |
| `pigeon.unlock.nopw.v1` | 21 | HKDF info | HKDF of the factor, per-wrap salt | `crates/crypto/src/kdf/combine.rs`, `LABEL_UNLOCK_NO_PASSWORD` | Wrap key without password, T0 and desktop only (ADR 0002 §2.6, ADR 0008 §2.9) |
| `pigeon.unlock.pwonly.v1` | 23 | HKDF info | HKDF of `pw_key` | `crates/crypto/src/kdf/combine.rs`, `LABEL_UNLOCK_PASSWORD_ONLY` | Wrap key of the T2 tier, password only (ADR 0008 §2.9) |
| `pigeon.store.sqlcipher.v1` | 25 | AEAD associated data | AES-256-GCM of the database key under the root key | `crates/crypto/src/local_protection/database_key.rs`, `DATABASE_KEY_AAD` | **[A9]** First part of the AAD of the wrapped `SQLCipher` key (spec §3.3 "it wraps the key of the SQLCipher database"; PS-021) |
| `pigeon.store.device-auth-key.v1` | 31 | AEAD associated data | AES-256-GCM of the device auth key under the root key | `crates/crypto/src/local_protection/device_key_wrap.rs`, `DEVICE_KEY_AAD` | **[A17]** First part of the AAD of the wrapped device auth key: `label \|\| u8 format version \|\| u32 registration_id (BE)`, so the stored key and the public `registration_id` stay one pair (spec §3.2, §3.3; PS-117) |
| `pigeon.store.private-prekeys.v1` | 31 | AEAD associated data | AES-256-GCM of the private prekeys (signed, Kyber and one-time) under the root key | `crates/crypto/src/local_protection/prekey_wrap.rs`, `PRIVATE_PREKEYS_AAD` | **[A18]** First part of the AAD of the sealed private prekeys: `label \|\| u8 format version \|\| u32 registration_id (BE) \|\| u8 device_id`, so the stored keys and the public pair (`registration_id`, `device_id`) stay one unit (spec §3.2, §3.3; PS-420) |
| `pigeon.store.mailbox-key.v1` | 27 | AEAD associated data | AES-256-GCM of the mailbox key `MK` under the root key | `crates/crypto/src/local_protection/mailbox_key_wrap.rs`, `MAILBOX_KEY_AAD` | **[A23]** First part of the AAD of the sealed mailbox key: `label \|\| u8 format version \|\| mailbox_id (32) \|\| MK_public (33)`, so the stored key, its mailbox id and its public half stay one unit (ADR 0021 §2.2; PS-510) |
| `pigeon.store.mailbox-write-key.v1` | 33 | AEAD associated data | AES-256-GCM of the mailbox write key `WK` under the root key | `crates/crypto/src/local_protection/mailbox_key_wrap.rs`, `MAILBOX_WRITE_KEY_AAD` | **[A23]** First part of the AAD of the sealed write key: `label \|\| u8 format version \|\| mailbox_id (32) \|\| WK_public (33)`, so the key, the mailbox and the registration version (the public half) stay one unit (ADR 0021 §2.2; PS-510) |
| `pigeon.store.received-write-key.v1` | 34 | AEAD associated data | AES-256-GCM of a write key read from a grant under the root key | `crates/crypto/src/local_protection/mailbox_key_wrap/received.rs`, `RECEIVED_WRITE_KEY_AAD` | **[A30]** First part of the AAD of a sealed received write key: `label \|\| u8 format version \|\| mailbox_id (32) \|\| public half (33)`, the layout of [A23] under its own kind, so a received key never opens as an own write key (ADR 0021 §2.5; PS-864) |
| `pigeon.store.seed.v1` | 20 | AEAD associated data | AES-256-GCM of the recovery seed under the root key | `crates/crypto/src/local_protection/seed_wrap.rs`, `SEED_AAD` | **[A27]** First part of the AAD of the sealed seed: `label \|\| u8 format version \|\| account_id (32)`, so a sealed seed opens only for the account the profile is bound to; after the tag the seed must derive that account id (spec §3.4 invariant 2; PS-826) |
| `pigeon.factor.macos-se.v1` | 25 | HKDF info | HKDF of the raw Secure Enclave ECDH output | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Factor of kind `macos-se` (ADR 0008 §2.8) |
| `pigeon.factor.windows-tpm.v1` | 28 | HKDF info | HKDF of the raw TPM ECDH output | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Factor of kind `windows-tpm` (ADR 0008 §2.8) |
| `pigeon.factor.windows-tpm-rsa.v1` | 32 | HKDF info | HKDF of the raw TPM RSA signature | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Factor of kind `windows-tpm-rsa` (ADR 0008 §2.8) |
| `pigeon.factor.linux-tpm.v1` | 26 | HKDF info | HKDF of the raw `TPM2_HMAC` output | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Factor of kind `linux-tpm` (ADR 0008 §2.8) |
| `pigeon.factor.os-keychain.v1` | 28 | HKDF info | HKDF of the stored T1 value | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Factor of kind `os-keychain` (ADR 0008 §2.8) |
| `pigeon.factor.macos-se.peer.v1` | 30 | hash-to-curve DST | RFC 9380 `hash_to_curve`, `P256_XMD:SHA-256_SSWU_RO_`, empty message | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Peer point of the `macos-se` ECDH (ADR 0008 §2.8) |
| `pigeon.factor.windows-tpm.peer.v1` | 33 | hash-to-curve DST | RFC 9380 `hash_to_curve`, `P256_XMD:SHA-256_SSWU_RO_`, empty message | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Peer point of the `windows-tpm` ECDH (ADR 0008 §2.8) |
| `pigeon.factor.linux-tpm.input.v1` | 32 | hardware input | `TPM2_HMAC` by the TPM-resident key | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Fixed HMAC message of kind `linux-tpm` (ADR 0008 §2.8) |
| `pigeon.factor.windows-tpm-rsa.input.v1` | 38 | hardware input | RSA PKCS#1 v1.5 signature of its SHA-256 by the TPM key | `crates/crypto/src/factor/construction.rs` (**[PS-210]**; vectors `crates/crypto/tests/factor_vectors.rs`) | Fixed signed message of kind `windows-tpm-rsa` (ADR 0008 §2.8) |
| `pigeon.random.root-key.v1` | 25 | HKDF info | Hedged derivation (ADR 0013 §3.2): HKDF, salt = OS bytes, IKM = seed | `crates/crypto/src/random.rs`, `ROOT_KEY_DOMAIN` | **[A10]** Root key when a seed is in memory (ADR 0013 §3.3 row 3); **[A26]** context = u64 BE process start time (ms) ‖ u64 BE process counter of this domain, as `pigeon.random.mailbox-key.v1` |
| `pigeon.random.hedge-key.v1` | 26 | HKDF info | HKDF of the root key, no salt | `crates/crypto/src/random.rs`, `HEDGE_KEY_DOMAIN` | **[A10]** Client hedge key `HK` (ADR 0013 §3.2, row 4) |
| `pigeon.random.wrap-salt.v1` | 26 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto/src/random.rs`, `WRAP_SALT_DOMAIN` | **[A10]** Argon2 salt or no-password HKDF salt of a root-key wrap (ADR 0013 row 5) |
| `pigeon.random.wrap-nonce.v1` | 27 | HKDF info | Hedged derivation, IKM = `HK` ‖ root key | `crates/crypto/src/random.rs`, `WRAP_NONCE_DOMAIN` | **[A10]** AES-GCM nonce of a root-key wrap (ADR 0013 row 6) |
| `pigeon.random.database-key.v1` | 29 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto/src/random.rs`, `DATABASE_KEY_DOMAIN` | **[A10]** `SQLCipher` database key (ADR 0013 row 7) |
| `pigeon.random.database-key-nonce.v1` | 35 | HKDF info | Hedged derivation, IKM = `HK` ‖ database key | `crates/crypto/src/random.rs`, `DATABASE_KEY_NONCE_DOMAIN` | **[A10]** AES-GCM nonce of the wrapped database key (ADR 0013 row 8) |
| `pigeon.random.device-auth-key.v1` | 32 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto/src/random.rs`, `DEVICE_AUTH_KEY_DOMAIN` | **[A10]** Device auth key (ADR 0013 row 9); **[A26]** context = u64 BE process start time (ms) ‖ u64 BE process counter of this domain, as `pigeon.random.mailbox-key.v1` (replaces the empty context of **[A25]**) |
| `pigeon.random.mailbox-id.v1` | 27 | HKDF info | Hedged derivation, IKM = `HK` | not yet in code (PS-239, ADR 0013; withdrawn by [A21], never defined) | **[A10]** Mailbox id (ADR 0013 row 10). **[A21] Withdrawn** (ADR 0021 §2.9): the id is no longer drawn, it is derived from `MK_public`; the string stays registered so no other card takes it |
| `pigeon.random.mailbox-key.v1` | 28 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` | `crates/crypto/src/mailbox_key.rs`, `MAILBOX_KEY_RANDOM_DOMAIN` | **[A21]** Hedged mailbox key `MK` (ADR 0013 row 26; ADR 0021 §2.9); context = u64 BE process start time (ms) ‖ u64 BE per-domain process counter |
| `pigeon.random.mailbox-write-key.v1` | 34 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` | `crates/crypto/src/mailbox_write_key.rs`, `MAILBOX_WRITE_KEY_RANDOM_DOMAIN` | **[A21]** Hedged write key `WK` (ADR 0013 row 27; ADR 0021 §2.9); context as row 26, with the counter of its own domain |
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
- Adding a signing domain (card PS-123 will add the registration one) is one row here, by addendum, and
  one line in `DEVICE_AUTH_SIGNING_DOMAINS` (`crates/proto/src/signing_domains.rs`). The tests in that file
  fail when two registered domains are prefix-related or equal, when a domain does not follow the form,
  when any string literal starting with `pigeon.` in a `.rs` file under `crates/` or `apps/` is not in the
  lists, and when this table and the lists differ (string, byte count or kind, in both directions).
  Prefix-relatedness between HKDF infos, or between an info and a domain, is harmless (they are
  inputs of different functions) and is not checked; distinctness is.

**[A5] Rules for signing domains of the account identity key** (spec §3.6.4):

- The identity key signs records (today `HandleEntry`) as `domain || fields`, with the same rules as the
  device auth key: every message it signs for Pigeon starts with a registered identity-key domain; no
  identity-key domain is a prefix of another or equal to one; the form is `pigeon.<purpose>.v<N>`; a
  purpose never goes to `.v10`; a retired domain stays registered; the domain is defined in
  `pigeon-proto` next to the function that builds the signed message. The list is
  `IDENTITY_KEY_SIGNING_DOMAINS` in `crates/proto/src/signing_domains.rs`.
- **First byte.** The identity key also signs libsignal prekeys: the signed message is the serialized
  public key, whose first byte is its type, `0x05` (`KeyType::Djb`, `rust/core/src/curve.rs`) or `0x08`
  (`KeyType::Kyber1024`, `rust/protocol/src/kem.rs`) at libsignal `b2a5c30`. The first byte of an
  identity-key domain is never `0x05` or `0x08`, so no signed record can be read as a signed prekey and
  no prekey signature as a record. Every `pigeon.` domain starts with `p` (`0x70`). Test:
  `no_identity_key_domain_starts_with_a_libsignal_key_type_byte`, with the planted-bug control
  `a_domain_that_starts_with_a_key_type_byte_is_reported`. libsignal also has the types `0x07`
  (`Kyber768`) and `0x0A` (`MLKEM1024`) behind its non-default cargo features `kyber768` and `mlkem1024`;
  the spec excludes only `0x05` and `0x08`, and the `p` first byte avoids all four. A card that enables
  either feature must add its byte to the rule.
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
  cells disagree. So the implementing card (PS-157 for the three [A5] strings) must take the string off
  that list, name its constant in the right list, and write the real "Defined in" cell. Registering a
  string before it is coded keeps any other card from taking a prefix-related or equal name meanwhile.
- **[A6]** See also ADR 0011 (`docs/adr/0011-identity-signing-domains.md`): which record each identity-key domain signs, and the proof that no signing domain collides with a libsignal signing context or a protobuf message.

**[A19] Rules for signing domains of the node network key** (ADR 0010 §2.3.5): a node's per-network libp2p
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

**[A21] Rules for signing domains of the mailbox key and of the mailbox write key** (ADR 0021 §2.1, §2.10): a mailbox
key `MK` and a write key `WK` are libsignal key pairs (`XEdDSA`), never the device auth key, the identity key or any key
derived from them or from the seed. Each has its own list in `crates/proto/src/signing_domains.rs`, with the rules of the
device auth key: `MAILBOX_KEY_SIGNING_DOMAINS` (`pigeon.mailbox-keys.v1`, `pigeon.mailbox-read.v1`) and
`MAILBOX_WRITE_KEY_SIGNING_DOMAINS` (`pigeon.mailbox-put.v1`). Each key signs only the domains of its own list; every
domain is prefix-free against every domain of every other list (`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain`
covers all lists), never `.v10`, defined in `pigeon-proto` once coded, and starts with `p` (`0x70`), never a libsignal key
type byte. The intro-read proof stays in `DEVICE_AUTH_SIGNING_DOMAINS`. **Retired domains.** The registry has no separate
marker: a retired string stays in its table row and its list (rule above) and its "Use" cell says **Retired**, with the
cards after which it is never signed again. `pigeon.mailbox-get.v1` and `pigeon.mailbox-register.v1` are retired by
[A21]; they stay in `crates/proto/src/challenge.rs` (`GET_PROOF_DOMAIN`, `REGISTER_PROOF_DOMAIN`) and in the device auth
key list although nothing signs them any more (PS-498 and PS-501, done, removed the last use), and the scan keeps
requiring them there. `pigeon.random.mailbox-id.v1` is withdrawn: it was never
defined in code and stays in `DESIGNED_NOT_YET_IN_CODE` so that no other card takes the name.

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
`hkdf`), and the test must pass unchanged on every libsignal bump. This replaces S2's 32 x `0x2a`
vector, which did not exercise the 64-character seed path.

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
  only by the creation flow below. **[A2]** `Seed::generate(rng, creation::Token)` is **`pub(crate)`** (never `pub`)
  and takes the creation flow's capability token by value, so its one caller is `creation::begin`:
  `Token` has a private field and no derive (not `Clone`, `Copy` or `Default`) and is made in
  `creation.rs` only, which has no child module outside `cfg(test)` (PS-758; it replaces the source
  test that looked for `generate(` calls). There is **no** public
  function that accepts the seed or an IKM as `&[u8]`/`[u8; N]`, and none that returns derived raw
  bytes. The HKDF helper is crate-private and takes `&[u8; 64]` plus a label constant.
- **[A2] Exactly which items are `pub` for the seed** (this list is also the seed part of the
  inventory of rule 1):

  | Item | Visibility | Note |
  |---|---|---|
  | **[A8]** `creation::begin() -> Result<PendingSeed, CryptoError>` | `pub` | starts the creation flow; the only caller of `Seed::generate`; takes **no** rng (the OS CSPRNG, `OsRng.unwrap_err()`, is used inside, so no caller can pass a weak or seeded generator; **[A11]** that generator is now ADR 0013's aborting draw path `AbortingRng`: a failure aborts the process instead of panicking); `Err(Internal)` only if libsignal's output is not a canonical seed (the fallback trigger of 2.6) |
  | `PendingSeed` (the type) | `pub` | no `pub` constructor, no `pub` field, no `Default`/`From`/`Clone`; only `begin` creates one |
  | `PendingSeed::expose_for_display` | `pub` | see below; the only non-encrypting exit |
  | `PendingSeed::confirm` | `pub` | consumes `self`, returns **[A8]** `Result<Seed, ConfirmError>` (`NotDisplayed`, `Mismatch`; below) |
  | **[A8]** `PendingSeed::confirmation_group(&self) -> usize` | `pub` | the 0-based index of the display group the user must retype; not secret (it says where to look, not what is there) |
  | **[A8]** `creation::GROUP_COUNT` (16), `creation::GROUP_LEN` (4) | `pub` | the display grouping the confirmation asks from (spec §1 "Seed confirmation") |
  | **[A8]** `error::AlreadyDisplayed`, `error::ConfirmError` | `pub` | errors of the two calls above; no field, no character |
  | `Seed::parse_typed`, `Seed::from_provisioning`, `Seed::identity`, `Seed::history_key`, the encrypting persist/provision functions | `pub` | as above |
  | **[A27]** `local_protection::seed_wrap::SealedSeed::seal(&Seed, &RootKey)`, `SealedSeed::open(&self, &RootKey, &[u8; 32]) -> Result<Seed, _>` (the 32 bytes are the stored account binding of the profile) | `pub` | the persist exit (PS-826): the seed leaves only sealed under the root key, for the `SQLCipher` store; `open` returns a `Seed` again, never bytes. The bytes reach the AEAD through `Seed::seal_for_store(SeedSealing)` (`pub(crate)`), read inside `seed/block.rs`; `SeedSealing` has a private field and only `seed_wrap` builds one, in the style of `creation::Token` |
  | `Seed::generate`, raw buffer access (**[A8]** `Seed::canonical_bytes(creation::Token)`, which only `creation` can call (PS-758), **[A11]** and `Seed::hedge_root_key_into`, which reads the block inside `seed/block.rs`, the seed-hedged root key of ADR 0013 row 3, and the in-place writer `Secret::fill_in_place`), the HKDF helper, the `PendingSeed` constructor | `pub(crate)` / `pub(in crate::creation)` | never `pub` |

  A client that **receives** a `PendingSeed` (from the SDK, which got it from `begin`) may call
  `expose_for_display` on it, once, and may call `confirm`; it **cannot construct** one and cannot
  reach `Seed::generate` (compile-fail tests below). `crates/core` and `crates/sdk` only **forward**
  the client's closure: the SDK entry point takes the client's `FnOnce(&str) -> R` and passes it
  unchanged to `expose_for_display`. They never call a closure of their own on it, and never read,
  copy, store or log the `&str`; between `begin` and `confirm` they move the `PendingSeed` as an
  opaque value.
- Derivations are methods: `Seed::identity() -> IdentityPrivateKey` and `Seed::history_key() -> HistoryKey`,
  both Pigeon-owned zeroizing types (spec §3.4.3).
- **[A1] Every exit of the secret is an encrypting function, with exactly one exception.** Spec §3.4.3
  says a secret type "only leaves through an explicit function that encrypts it" (since PS-089 it also
  names this section's single exception). Persisting (into
  SQLCipher through the encrypting store) and provisioning (the payload of a libsignal message,
  §3.2 step 2) are such functions: they take the destination (store key, session) and return or
  write ciphertext; raw access is a `pub(crate)` helper used only by them and never `pub`. There is
  no bytes getter, no `AsRef<[u8]>`, no `Deref`, no `to_string`.
- **[A1] The single non-encrypting exception is the one-time display of the seed (spec §3.5, "the seed is
  shown only once when the account is created").** It is one function, named `expose_for_display`, with
  this contract:
  - Signature shape: `fn expose_for_display<R>(&mut self, show: impl FnOnce(&str) -> R) -> Result<R, AlreadyDisplayed>`
    (**[A2]** `&mut self` and a `Result`, because the at-most-once rule below needs state; the
    A1 text showed `&self -> R`). The
    closure **borrows** a `&str` that points into the zeroizing buffer (the 64 canonical bytes are
    ASCII, so the view is `core::str::from_utf8` over the buffer, no allocation, no `String`). The
    reference cannot escape the call, and there is no owned `String`/`Vec` variant.
  - **Only on a value of the creation flow, enforced by construction.** `Seed` itself has no method of
    this name. The function belongs to the typestate `PendingSeed`, a type that only the
    creation module can build (~~`creation::begin(rng)`~~ **[A8]** `creation::begin()`, which is the only caller of `generate`); after the
    user confirms part of the seed (spec §3.5, checked inside `crates/crypto`) `PendingSeed` turns
    into a `Seed`, which has no display function. Everything the function needs from `Seed` is
    `pub(in crate::creation)` or `pub(crate)`, never `pub`. **[PS-089, rewording of the A1 text]**
    `expose_for_display` itself is `pub` (table above): a client may call it on a `PendingSeed` it
    received, but nothing outside the creation module can construct a `PendingSeed`. `trybuild`
    compile-fail tests prove that `Seed` has no such method and that a `PendingSeed` cannot be built
    outside the creation module (A2 tests (b) and (c) below); the creation flow reaches the client only
    through `PendingSeed`.
  - **No generic expose.** There is no `expose` for clipboard, logs, export, QR or any other use; a
    request for one is a new ADR addendum. Since PS-758 the compiler holds it, not a grep: the
    `PendingSeed` fields are private (`pending_seed_fields_are_private`, E0616), `expose_for_display` is
    the one public exit and `public_items.txt` pins every public item (`tests/public_inventory.rs`), and
    the raw bytes of the seed are readable only inside `seed/block.rs` (a leaf module whose functions
    are a closed list, `the_seed_block_module_has_the_pinned_functions`) and, through
    `Seed::canonical_bytes(creation::Token)`, by the creation flow. (**[A8]** the crate-private in-place
    writer of the secret block, formerly `Secret::expose_mut`, is `Secret::fill_in_place`.)
  - It runs at most once per `PendingSeed`: a second call returns `Err(AlreadyDisplayed)` without
    calling the closure (the display is one-time by construction, not only by UI convention).
  - **[A2] Confirmation (spec §3.5, "the user is asked to confirm part of it").** `PendingSeed::confirm(self, answer)`
    takes `self` **by value** and works only after a successful display (before it: `Err(NotDisplayed)`).
    The answer is normalized with the rules of 2.2 and compared with the seed characters at the
    asked positions using **`subtle::ConstantTimeEq`** (never `==`, `slice::eq` or `starts_with`
    on secret bytes; rule 4). A match returns `Ok(Seed)` (the buffer becomes the `Seed`'s, not
    copied); a mismatch zeroizes and frees the buffer. **A failed confirmation restarts the creation with a new seed**: `confirm`
    consumed the `PendingSeed`, so the old seed is gone and the caller runs `creation::begin` again;
    there is no retry against the same seed (the confirmation cannot be used as an oracle for the
    characters, and the one-time display is not reopened). **[A8]** The user retypes **one of the 16 display
    groups of 4 characters** (characters `4i` to `4i+3`, `i` in `0..16`), drawn uniformly by `begin`
    from the OS CSPRNG and shown by `confirmation_group()` (user decision 2026-10-23, spec §1 "Seed
    confirmation" and §3.5); a malformed answer (wrong number of kept characters, a rejected
    character) is a `Mismatch` like a wrong one. The error carries no character of the answer or of the seed (2.2 point 4).
  - Honest limit: a borrow does not stop the closure from copying the text. The closure belongs to
    the client and is a review point (it may draw the text and must not store it in a long-lived
    signal, clipboard or log); the text that the UI framework renders is outside this crate's
    control, like the typed input in section 3.
  - **[A2] Compile-fail tests (`trybuild`) for this section**, besides those listed above: (a)
    `Seed::generate` cannot be called from a dependent crate; (b) `PendingSeed` cannot be built with a
    struct literal, `Default`, `From` or `Clone`; (c) `expose_for_display` cannot be called on a
    `Seed`; (d) the `&str` of the closure cannot be returned from it (`R` cannot borrow it); (e)
    `PendingSeed::confirm` cannot be called twice (the value is moved).
- `Seed`, `IdentityPrivateKey`, `HistoryKey`: no `Debug`, `Display`, `Serialize`, `Clone`, `Copy`,
  `PartialEq`; compile-fail tests (`trybuild`, spec §3.4.3) for each.

### 2.6 Wrap or re-implement `AccountEntropyPool`: **wrap for generation, parse locally**

This is option (a) of the security review ("wrap") with the part of (b) that is strictly a gain:

| Concern | Decision |
|---|---|
| **Generation** | Use libsignal's `AccountEntropyPool::generate(&mut rng)` with the OS CSPRNG (`rand::rngs::OsRng.unwrap_err()` under rand 0.9; **[A11]** now the crate's one aborting draw path `crate::random::AbortingRng` of ADR 0013 §3.6 over the same `OsRng`, health-checked at the first draw (§3.7); the seed itself is not hedged, no secret exists yet, ADR 0013 §3.4). Generation is the only place a subtle bug (modulo bias, short alphabet) could silently weaken every account; upstream does it with `rand`'s unbiased `slice::Choose` (l.39-43) and is shared with Signal. The 64 bytes are copied immediately into our own zeroizing buffer with a `core::fmt::Write` sink writing `Display` output (no heap `String`; test `generate_into_zeroizing_buffer_without_heap_string`), then the pool is dropped. **[A1]** `generate` may leave **one or more** un-wiped stack copies of the 64 bytes (the pool is returned by value, `AccountEntropyPool` is neither `Zeroize` nor wipes on drop, and the compiler may keep temporaries or duplicate moves); this cannot be fixed from outside. Mitigation: `generate`, the `Display` sink and the drop of the pool live in **one small private function** (`#[inline(never)]`, no logging, no other secret, no `.await`, nothing else in its body) so that the frame holding the copies is as short-lived as possible and is overwritten by the next calls; process hardening (`mlock`, no core dumps, spec §3.4.4) is the backstop. |
| **Parsing typed or received seeds** | Local code (2.2). Not libsignal's `from_str`: (i) it would put a second, un-wipeable copy of the typed secret on the stack for no gain, as the check is length 64 plus class `[0-9a-z]`; (ii) its error echoes the secret character; (iii) the normalization needs its own pass anyway. Equivalence with upstream is enforced by a test, not by calling it. |
| **Storage / type** | `Seed` is our type: heap storage `Box<Zeroizing<[u8; 64]>>` (zeros allocated first, secret written in place, so moving a `Seed` moves a pointer and leaves no stack copies; **[A1]** the heap allocation itself comes from the locked-allocation port (rule 11), **[A2]** and once PS-080 is Done the `Box<Zeroizing<..>>` is replaced by the port's own handle type, not by a `Box` (rule 11); `Zeroizing<Box<[u8; 64]>>` does **not** compile because `Box<[u8; N]>` is not `Zeroize`, shown in the spike), no `Debug`/`Display`/`Clone`. `AccountEntropyPool` never appears in a public signature, field or error. |
| **Derivations of libsignal** (SVR key, `BackupKey`) | Not used by Pigeon. Not wrapped. |
| **Canary tests** | In `crates/crypto` (dev use of libsignal is allowed there): the equivalence test above; the vectors of 2.4; and test `libsignal_hazards_are_still_true` (Debug/Display leak, `PrivateKey`/`IdentityKeyPair` are `Copy`) so that an upstream change fails loudly and this ADR is revisited. |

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
   the seed on each call and is listed in the review. **[A1]** The rest is enforced by a compile-time public-surface check that
   needs no extra tool:
   - `crates/crypto` has `#![deny(clippy::pub_use, unreachable_pub)]` (clippy is already `-D warnings`
     with pedantic on): no `pub use` re-export, so no libsignal type becomes nameable as
     `pigeon_crypto::...`.
   - A test file `crates/crypto/tests/public_surface.rs` binds every public function, method and
     constructor to its **explicit** signature (for example
     `let _: fn(&Seed) -> IdentityPrivateKey = Seed::identity;`). A signature change, in particular
     one that mentions a libsignal type, is a compile error in that file and therefore a reviewed
     edit. New public items must be added to the file in the same change. **[A2]** This file alone
     does not fail when someone adds an item and forgets to bind it; the inventory test below does,
     and the reviewer's `grep` is no longer the control.
   - **[A2] Inventory test that fails by itself on any new public item or trait impl.** The file
     `crates/crypto/public_items.txt` is checked in and is the complete list of the public surface of
     `crates/crypto`, one normalized line per item. The test `crates/crypto/tests/public_inventory.rs`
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
     derived image); this ADR does not depend on it. **[A2]** If that card is ever done, its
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
   bytes is ever required, use `subtle::ConstantTimeEq` (subtle 2.6) and record why. **[A2]** This is
   now required once: the seed confirmation of 2.5 compares the user's answer with seed characters
   with `ConstantTimeEq`.
5. **Do not call `serialize()` on private material in product code.** `PrivateKey::serialize()`
   (`Vec<u8>`) and `IdentityKeyPair::serialize()` (`Box<[u8]>`) return unwiped heap bytes and, for
   `PrivateKey`, the clamped scalar rather than the seed-derived bytes. Tests may call them. If a
   libsignal trait ever forces it, wrap the result in `Zeroizing` on the same line.
   **[A1]** The same holds for decryption: the `Vec<u8>` plaintext returned by libsignal
   `message_decrypt` is wrapped as `Zeroizing::new(message_decrypt(..)?)` on the same line, in every
   call in `crates/crypto`, and in particular for the provisioning message that carries the seed
   (§3.2 step 2); `Seed::from_provisioning` reads it through that guard and the guard is dropped at
   the end of the function. **[A2] Payload format requirement (for the linking card, spec §3.2 step 2).**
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
   (1.9.1 resolved), `subtle` 2.6 (**[A2]** required: seed confirmation, 2.5 and rule 4), `rand` 0.9 (the version libsignal's
   `generate` signature uses). They are the versions already in libsignal's tree (`Cargo.toml` l.146,
   207, 213, 239). **[A1]** The earlier wording "the graph has one copy of each, `cargo-deny` bans
   duplicates" was false for the whole graph. **[A2]** The A1 correction also over-claimed ("all
   pulled in by libsignal's own tree"); the accurate statement is this. Observed, not derived:
   `spikes/s2-kat/Cargo.lock` and `cargo tree -d --locked --offline` in `spikes/s2-kat` (run
   2026-10-22 for this amendment) show these crates in two or more versions:
   - `rand` 0.9.5 and 0.10.3; `rand_core` 0.6.4, 0.9.5 and 0.10.1; `getrandom` 0.2.17, 0.3.4 and
     0.4.3; `digest` 0.10.7 and 0.11.3 with `crypto-common` 0.1.7 and 0.2.2 and `block-buffer`
     0.10.4 and 0.12.1; `cpufeatures` 0.2.17 and 0.3.1; `syn` 2.0.119 and 3.0.9; `thiserror` and
     `thiserror-impl` 1.0.69 and 2.0.21;
   - also: `hashbrown`, `itertools` (three versions), `linux-raw-sys`, `r-efi`, `rustix`, `shlex`,
     `windows-sys`.
   The parents are **not all libsignal**: the tree shows libsignal crates, but also crates below
   them (`argon2`, `aes-gcm-siv`, `hpke-rs`, `signal-crypto`, `spqr`) and build-dependency chains
   (`prost-build`, `protobuf-codegen`, `protobuf-parse`, `tempfile`, `rustix`). Which crate pulls
   which duplicate is read from `cargo tree -d -i <crate>@<version>` on the real workspace lockfile,
   not from this paragraph, and the list above is a snapshot of the spike graph, not a contract.
   The rule is now:
   - **[A3]** Each of Pigeon's own crates (`crates/*`) depends directly on **one** version of each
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
     copy (0.10.9, through `snow` under libp2p-noise) is a skipped transitive duplicate. **[A2]** The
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

11. **[A1] `mlock` of the heap buffers of the secret types (spec §3.4.4).** The heap buffers of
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

    **[A2] Requirements on the port (PS-080), from review SL-PS079:**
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
libsignal-protocol     = { git = "https://github.com/signalapp/libsignal", rev = "b2a5c30f3245c1bcad04b27b1e752a38321c793d" }
libsignal-account-keys = { git = "https://github.com/signalapp/libsignal", rev = "b2a5c30f3245c1bcad04b27b1e752a38321c793d" }
```

`spikes/s2-kat/Cargo.lock` confirms that this form resolves `libsignal-protocol`, `-account-keys`,
`-core` and `-debug` to that commit. Bumping libsignal requires: the vectors of 2.4 pass unchanged;
the equivalence and hazard tests are re-read; a diff review by security-lead of
`rust/account-keys/src/lib.rs`, `rust/core/src/curve.rs`, `rust/protocol/src/identity_key.rs`; **[A6]** every
`calculate_signature` caller in the libsignal crates of `Cargo.lock` is re-read, and any new signed message prefix
is added to `LIBSIGNAL_SIGNING_CONTEXTS` and to ADR 0011 §2.3 (b).

**[A12]** `ml-dsa` (=0.1.1) and `shake` (=0.1.0), pinned in the workspace `Cargo.toml` (ADR 0012 §2.8, PS-265). Bumping
either requires: re-reading the zeroizing `Drop` bodies of `SigningKey`, `ExpandedSigningKey` and the SHAKE sponge and
their `cfg(feature = "zeroize")` (condition 3), and whether `shake`'s `ShakeReader` gained a `ZeroizeOnDrop` impl (then
it joins the bounds of `identity_pq` tests); the `#[doc(hidden)]` status of `SigningKey::expanded_key()` (condition 4);
every path on the ML-DSA list of `crates/crypto/clippy.toml` (condition 6; `tests/clippy_disallowed.rs` reports a
vanished one); the advisories (RustSec, GHSA, OSV); then the committed ACVP and OpenSSL vectors of
`crates/crypto/tests/vectors/ml_dsa_65/` must pass unchanged.

### 2.9 [A1] `AccountId` ([A2]: computed only from a canonical key)

Spec §3.1 said only "hash of the identity public key" (it now references this section, PS-089). Frozen here (proposed by spike S4;
it is the same for the temporary identity of the linking QR, spec §3.2 step 1):

```
AccountId = SHA-256( "pigeon.account-id.v1" || identity_public_key )     32 bytes
```

- `"pigeon.account-id.v1"` is 20 ASCII bytes, no NUL, no length prefix: a domain-separation prefix of
  the hash input (it is **not** an HKDF `info`; it follows the label naming of 2.3 and the registry rule
  that a new definition is a new label).
- `identity_public_key` is the 33-byte serialization of the identity public key (libsignal
  `PublicKey::serialize()`: `0x05` + 32-byte X25519), i.e. the "public key" field of the vectors in 2.4.
  **[A2]** It is the serialization of a **validated `IdentityPublicKey`** only (next block), never
  arbitrary bytes.
  The type byte is part of the input, so the input has a fixed length of 53 bytes and no ambiguity.
- The output is the **full 32 bytes**, no truncation. The `AccountId` is public, not a secret. Its
  textual encoding (hex, base32, fingerprint grouping for the recovery confirmation screen) is **not**
  frozen here: it is a UI/SDK decision that must be injective and fixed by that card; the bytes are
  the identifier. **[A28]** This stays open for the `AccountId`. The short fingerprint of a **device key**
  is fixed in 2.10: 80 bits, Crockford base32, 16 characters in groups of four, the format of the full handle
  suffix of spec §3.6.4, which is the existing 80-bit precedent (a truncation, so not an injective
  encoding of the `AccountId`). All 16 characters are always shown; the shortest-prefix display rule of the
  handle suffix (spec §3.6.6 item 1) never applies to it (2.10 rule 4).
- Crate: `sha2` 0.11, already fixed by rule 9; no new primitive. The only construction is a
  prefixed hash and is marked for security-lead review (handbook).
- A different derivation is `pigeon.account-id.v2` and a different `AccountId` for the same
  identity; changing it later means every account is addressed differently, so it is frozen like the
  rest of this ADR.

**[A2] Canonical form: `AccountId` is computed only from a validated `IdentityPublicKey`.**
(Finding SL-PS079-1, MEDIUM; handbook rule: a hash, identifier or signature computed over serialized
external bytes first validates canonical form.)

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
keys differ and that the function takes a validated `IdentityPublicKey` ([A2]), never the private
key and never raw bytes.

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
   (the full 32-byte device part of a libsignal address, ADR 0011 §2.6): one purpose per string, so either can
   get a new version without the other. A different derivation is `pigeon.device-fingerprint.v2`.
3. **Length: 80 bits.** At least 16 Crockford characters is the value of card PS-811 (SL-PS806 open point 5),
   the same strength as the handle suffix (spec §3.6.4) and the linking check code (spec §3.2). The threat is a
   rogue device key, added by someone who holds the seed, whose fingerprint equals the one an honest device of
   the account shows on its own row. That is a second preimage on 80 bits against a fixed target: about
   2^80 tries. One try is cheap: the attacker walks keys incrementally (private key `k + 1`, public point
   `P + G`), so a try costs about one point addition and one SHA-256 over 61 bytes, not a scalar
   multiplication; the canonical check is the verifier's cost, not the attacker's, because a generated key is
   canonical. Against every listed device of one account at once it is about 2^80 / 127 ≈ 2^73 (at most 127
   ids, ADR 0011 §2.6).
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
  (§3.4.4) is the backstop. **[A1]** `mlock` (rule 11) covers only our own heap buffers.
- **[A1]** libsignal-internal copies of decrypted plaintext (including the provisioning message that
  carries the seed) and of key material around `message_decrypt` are outside our control (rule 5).
- **[A15]** libsignal prekey records at `b2a5c30` are not wiped. Our side is: the one-time, signed and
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
- **[A1]** The one-time display (2.5) hands a `&str` to client code; a closure that copies or logs it,
  and the text kept by the UI framework while it is on screen, are outside this crate's control and
  are a code-review point of the client card.
- **[A2]** A failed seed confirmation at creation discards the seed and starts again with a new one
  (2.5): the user rewrites the new seed. Chosen so that the confirmation cannot be used as an oracle
  and the one-time display stays one-time; the UX card words the screen accordingly.
- **[A2]** A peer whose software sends a non-canonical identity key is rejected, not corrected
  (2.9). No honest key is affected; the cost is one extra scalar multiplication per received key.
- **[A2]** `mlock` is per page (rule 11): the port spends up to one page of `RLIMIT_MEMLOCK` per
  secret, or needs a per-page count. PS-080 sizes this.
- The UI layer holds the typed text before it reaches `parse_typed` (for example a Dioxus input
  signal); that string is outside this crate's control. The client card must clear it after submit
  (follow-up).
- Rejecting non-ASCII input (fullwidth digits from some IMEs) costs a retype. Chosen deliberately.
- `Seed::identity()` re-derives each time (small CPU cost) instead of caching a key pair.
- Changing the IKM, salt, labels or normalization later is a breaking change for all accounts.
  There is deliberately no migration path other than "new account".

## 4. Alternatives rejected

1. **Use `AccountEntropyPool` as the stored `Seed` (pure wrap, all paths via libsignal).** Its `Debug`
   and `Display` print the secret, it has no `Zeroize` and no byte accessor (the only way out is
   `to_string()` into an unwiped `String`), and its parse error echoes the character. Rejected for
   storage and parsing; kept for generation.
2. **Re-implement everything, including generation (option b), now.** Adds an own sampling
   construction for the sole benefit of removing one transient stack copy; kept as the documented
   fallback with explicit triggers (2.6).
3. **Upstream a redacted `Debug` and `Zeroize` to libsignal (option c).** Slow, outside our control,
   cannot be a dependency of v1. Worth filing separately; not a decision.
4. **Decode the 64 characters to a ~331-bit integer/bytes and use that as IKM.** Needs own base-36
   big-number code, diverges from libsignal's calls, no security gain.
5. **Salt = constant string (for example `"pigeon"`) or salt = random stored value.** Constant adds
   nothing over `info`; stored breaks recovery from the seed alone.
6. **Hash the seed with SHA-256 first, or use a different KDF (PBKDF2, scrypt, Argon2) on the seed.** The seed is
   high-entropy; slow KDFs are for passwords (spec §3.3). Extra layers only create more places to
   disagree between devices.
7. **Derive the identity with `info` including account data (AccountId, device).** The identity is
   shared by all devices and is the root of `AccountId`; any extra input is circular or breaks
   recovery.
8. **Fold confusable characters / apply NFKC / strip any non-alphanumeric character / accept
   lenient lengths in normalization.** Each either aliases two valid seeds (account loss), widens
   accepted input unpredictably, or hides typos. See 2.2.
9. **Pin libsignal by tag only.** A tag can move; the commit is the identity of what we reviewed.
10. **Store the serialized `IdentityKeyPair` next to the seed.** Two roots to keep consistent, an
    unwiped serialization (rule 5) and no benefit: every device has the seed (§3.2).

11. **[A1] Several `expose_` functions (clipboard, export, logs) or an owned `String` return for the
    display.** Each extra exit is an unencrypted path out of the type that the spec forbids; an owned
    `String` is an unwiped heap copy. Rejected: one borrowed `&str` closure, creation flow only (2.5).
12. **[A1] `AccountId` as the raw public key, a truncated hash, or `SHA-256(public key)` without a
    prefix.** Raw key: not a hash and exposes the format type byte as identity. Truncation: adds a
    collision question for no gain. No prefix: the same hash could be read in another context. Rejected
    for the full, prefixed hash (2.9).
13. **[A1] `cargo-public-api` as the guard of rule 1 now.** Needs nightly rustdoc JSON that the
    stable-only image lacks; the compile-time surface check does the job today (2.7 rule 1).
14. **[A2] Normalize a non-canonical identity key (clear bit 255, reduce `u` modulo `p`) and hash the
    result, instead of rejecting it.** It would give the aliases one `AccountId`, but every other
    place that signs, stores or compares the received bytes would still see different bytes, and a
    record would be accepted whose signed bytes differ from the hashed bytes. Honest keys are always
    canonical, so rejecting costs nothing. Rejected (2.9).
15. **[A2] Keep `AccountId(&[u8])` and rely on each caller to validate.** Five entry points (`IdentityDoc`,
    `DeviceList`, signed records, linking QR, store) would each need to remember the check; the
    type makes the check impossible to skip. Rejected (2.9).
16. **[A2] Let `Seed::generate` be `pub` and trust the client not to call it, or confirm the seed
    with `==` and let the user retry on the same seed.** Both leave a path that the type system
    does not close (a second seed generator outside the creation flow; a confirmation that works
    as a character oracle). Rejected (2.5).

## 5. Open points for the next cards

- UX/SDK: recovery confirmation screen showing the derived account fingerprint (typo mitigation).
- Client: zeroize or clear the seed text input after use; display grouping of the seed.
- History-format ADR: cipher, object format and sub-key labels under `HistoryKey`.
- Implementing card for `crates/crypto`: check hkdf/hmac/sha2 wiping (rule 10), measure `Seed::identity()`.
- **[A1]** PS-080: locked-allocation port in `crates/platform` (rule 11).
- **[A1]** Card that writes `deny.toml`: `[[bans.skip]]` entries from `cargo tree -d` (rule 9).
- **[A1]** Spec §3.4.3 should name the display exception in one line (see the amendment log); the
  spec is not part of this card's paths. Spec §3.1 can reference 2.9 for `AccountId`. [Both applied by PS-089.]
- **[A1]** Optional devops card: `cargo-public-api` plus nightly in a derived dev image (2.7 rule 1);
  **[A2]** if done, it replaces the `syn` inventory as the authoritative list.
- **[A2]** `crates/crypto` implementing card: `IdentityPublicKey` and the tests of 2.9; the inventory
  test and `public_items.txt` (rule 1); `normalizer_classification_is_pinned` (2.2); the seed
  confirmation with `ConstantTimeEq` (2.5).
- **[A2]** Cards that define `IdentityDoc`, `DeviceList`, signed records and the linking QR: call
  `IdentityPublicKey::from_serialized` at decode time and add the entry-point test of 2.9.
- **[A2]** PS-080: handle type instead of `Box`, per-page `mlock` accounting, the tests of rule 11.
- **[A2]** Linking card (spec §3.2 step 2): the provisioning payload format must let
  `Seed::from_provisioning` read the seed straight from the `Zeroizing` plaintext, not through a
  protobuf `String`/`Vec` (rule 5).
- **[A2]** `deny.toml` card: skips from `cargo tree -d` of the real lockfile only (rule 9).
- **[A1]** `AccountId` textual encoding / fingerprint grouping (UX and SDK card; bytes are frozen in 2.9).
  **[A28] Closed for device keys** (PS-811): the short fingerprint of a device key is fixed in 2.10 (format,
  label, canonical input, known answers), with the 16-character Crockford format of the full handle suffix of
  spec §3.6.4, always shown whole (2.10 rule 4; never the shortest-prefix rule of spec §3.6.6). The injective textual encoding of the `AccountId` itself stays with its UX/SDK card. Showing the device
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
  - **[A2]** `rust/core/src/curve.rs` l.84-104 (`PublicKey::deserialize`, tolerates trailing bytes), l.165-174
    (`is_torsion_free`), l.176-186 (`scalar_is_in_range`), l.188 (`is_canonical`);
    `rust/core/src/curve/curve25519.rs` l.119-127 (`verify_signature`, `to_edwards`);
    `rust/protocol/src/pqxdh.rs` l.328 (the only `is_canonical` call)
- **[A2]** curve25519-dalek 5.0.0 (cargo registry): `montgomery.rs` `to_edwards`, `backend/serial/u64/field.rs`
  l.326-336 (`FieldElement51::from_bytes` masks the high bit, does not require a canonical value).
- **[A2]** RFC 7748 §5 (X25519 masks the most significant bit of `u`).
- hkdf 0.13.0, hmac 0.13.0, sha2 0.11.1 sources (cargo registry): features and `Drop` as stated in rule 10.
- Evidence code: `spikes/s2-kat/src/lib.rs`, `spikes/s2-kat/kat.py`, `spikes/s2-kat/Cargo.toml`, `spikes/s2-kat/Cargo.lock`.

## 7. Compliance with the card

- Criterion 1 (IKM, salt, labels, known-answer vector): sections 2.3 and 2.4.
- Criterion 2 (wrap or re-implement, with reasoning): sections 2.6 and 4.
- **[A1]** Card PS-079: criterion 1 in section 2.5; criterion 2 in sections 2.2, 2.6, 2.7 and 2.9 as listed
  in section 9. **[A2]** Rework after SL-PS079: see the A2 table in section 9.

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

## 9. Amendments

### 2026-10-22 — A1 (card PS-079, CE-PS079; findings SL-PS066 of security-lead)

Status changed from Proposed to Accepted (PS-066 Done). The decisions of sections 2.3 and 2.4 (IKM,
salt, labels, vectors) are **not** changed. Changes are marked `[A1]` in the text.

| Finding | Severity | Resolution | Where |
|---|---|---|---|
| 1. Spec §3.4.3 says secrets leave only through an encrypting function, but `expose_` also covered the display | MEDIUM | All exits encrypt except one: `expose_for_display`, closure borrowing `&str`, only on `PendingSeed` from the creation flow (module visibility, `trybuild`), no generic expose | 2.5, 4.11 |
| 2. `mlock` (spec §3.4.4) for the heap buffers | LOW | `Seed`, `IdentityPrivateKey`, `HistoryKey` allocated through a locked-allocation port in `crates/platform` (PS-080); unlocked fallback reported | 2.7 rule 11, 2.6, 2.7 rule 6 |
| 3. Wording: `generate` leaves one stack copy | LOW | "one or more" stack copies; `generate` and the sink in one small `#[inline(never)]` private function | 2.6, 3 |
| 4. Normalization compatibility | LOW | Widening the separator set is allowed by addendum, narrowing is never allowed; pinned by test `separator_set_is_pinned` over all Unicode scalars | 2.2 |
| 5. Plaintext `Vec` of `message_decrypt` | LOW | `Zeroizing::new(message_decrypt(..)?)` on the same line; libsignal-internal copies listed as residual risk | 2.7 rule 5, 3 |
| 6. "One copy of each crate" is false (`rand` 0.9.5/0.10.3, `rand_core` x3, `digest` x2) | LOW | Rule rewritten: one version in our own crates; `cargo-deny` with exact `[[bans.skip]]` entries per libsignal duplicate | 2.7 rule 9 |
| 7. Rule 1 names no public-API tool | LOW | Compile-time surface check (`clippy::pub_use`, `unreachable_pub`, signature-pinning test, `trybuild`); `cargo-public-api` not chosen now (nightly), possible later by its own card | 2.7 rule 1, 4.13 |

Additional change: `AccountId = SHA-256("pigeon.account-id.v1" || identity_public_key_33_bytes)`
frozen with three known-answer vectors (section 2.9), previously left open by spec §3.1
("hash of the identity public key") and proposed by spike S4.

Unverified in this amendment: the `cargo-deny` skip list (taken from the spike lockfile, to be
regenerated from the real workspace), the exact libsignal-internal copies around `message_decrypt`
(not audited), and the claim that `cargo-public-api` needs a nightly toolchain (to be confirmed by
the devops card if it is ever proposed). No Rust was built for this amendment; the three
`AccountId` vectors were computed with `python3 -I` and `shasum`, not with the Rust code.

**Open spec consistency point for the producer:** spec §3.4.3 read "they only leave through an explicit
function that encrypts them" and did not mention the display at creation that §3.5 requires. This ADR
resolves it as a single named exception; the spec text should say so in one line. [Resolved by PS-089:
spec §3.4.3 now names the exception.]

### 2026-10-22 — A2 (card PS-079 rework, CE-PS079-r2; findings SL-PS079 of security-lead)

Changes are marked `[A2]` in the text. The decisions of sections 2.3 and 2.4 (IKM, salt, labels, vectors)
and the `AccountId` definition and vectors of 2.9 are **not** changed; the three keys of 2.4 are
canonical, so the new check accepts them (2.9 point 6).

| Finding | Severity | Resolution | Where |
|---|---|---|---|
| 1. `AccountId` input is not checked for canonical form: libsignal `PublicKey::deserialize` accepts any 32 bytes (and trailing bytes); bit 255 and `u + p` (`u < 19`) alias the same key | MEDIUM, blocking | `AccountId` only from a validated `IdentityPublicKey` (exactly 33 bytes, type `0x05`, `PublicKey::is_canonical()`, re-serialization equal); rejected at every entry point (`IdentityDoc`, `DeviceList`, signed records, linking QR temporary identity, identity store); test data and tests with the bit-255 and `u + p` cases; V1-V3 confirmed unchanged | 2.9, 4.14, 4.15, 5 |
| 2. A locked buffer cannot be a `Box` on stable (`allocator_api`); `Box` drop would free without `munlock`; `mlock` is per page | LOW | PS-080 port returns its own handle type; drop order zero, `munlock`, free; freeing one buffer must not unlock other secrets on the same page (page per secret or per-page count); tests listed | 2.7 rule 11, 2.6 |
| 3. Wording of 2.5 | LOW | `Seed::generate` is `pub(crate)` (only `creation::begin` calls it); table of exactly which items are `pub`; a client may call `expose_for_display` on a received `PendingSeed` but cannot construct one; `core` and `sdk` only forward the closure; confirmation with `subtle::ConstantTimeEq`; a failed confirmation restarts with a new seed; `&mut self` and `Result` on `expose_for_display` | 2.5, 2.7 rules 4 and 9, 4.16 |
| 4. Public-surface check must fail by itself on new `pub` items and trait impls | LOW | Inventory test `public_inventory.rs` against checked-in `public_items.txt` (`syn`, both directions, trait impls and derives counted, any `macro_rules!` or item-position macro rejected, silent-pass fixtures); `cargo-public-api` replaces it only if its devops card is done | 2.7 rule 1 |
| 5. Separator test only pins the skipped set | INFO | `normalizer_classification_is_pinned`: whole classification kept / kept-lowercased / skipped / rejected over all 1,112,064 scalars through the real parser, with class sizes asserted | 2.2 |
| 6. "All duplicates come from libsignal" is not shown | INFO | Observed list (`getrandom` 0.2.17/0.3.4/0.4.3, `cpufeatures` 0.2.17/0.3.1, `syn` 2.0.119/3.0.9, `thiserror` 1.0.69/2.0.21, and the earlier ones) given as a snapshot with parents that are not all libsignal; `cargo tree -d` of the real lockfile decides the skips | 2.7 rule 9 |
| 7. Provisioning payload must allow reading the seed straight from the `Zeroizing` plaintext | INFO | Requirement on the payload format (fixed place, no protobuf `String`/`Vec`), test; open point for the linking card | 2.7 rule 5, 5 |

Verified for this amendment by reading sources (`pigeon-cargo-git` at `b2a5c30`, `pigeon-cargo-registry`):
`curve.rs` l.84-104, 165-188; `curve25519.rs` l.119-127; dalek 5.0.0 `field.rs` l.326-336; `pqxdh.rs` l.328.
Computed with `python3 -I` (standard library): that V1-V3 keys are canonical (bit 255, `u < p`,
`[L]P` = infinity by the RFC 7748 ladder), the alias bytes and the hashes in 2.9, and the class counts of 2.2
(1,112,064 scalars = 36 + 26 + 12 + 1,111,990). `cargo tree -d --locked --offline` was run in
`spikes/s2-kat` for rule 9.

Unverified in this amendment: that libsignal `b2a5c30` rejects the listed small-order and twist
encodings through `is_canonical()` (read from the code, not run; the tests of 2.9 prove it), that
`syn` with `full` resolves to an existing version in the real workspace lockfile, the page-granular
behaviour of `mlock`/`VirtualLock` on every platform (stated from the OS documentation, to be shown by the
PS-080 tests), and the `cargo-deny` skip list for the real workspace. No Rust was built for this
amendment.

**Spec-fix requests for the producer (the spec is not in this card's paths):**
1. [Applied by PS-089] Spec §3.4.3, add after "They only leave through an explicit function that encrypts them.": **"Single
   exception: the seed is shown once at account creation (§3.5) via `expose_for_display` (ADR 0001 §2.5)."**
   (Applied in English when PS-089 translated the spec.)
2. [Applied by PS-089] Spec §3.1, `AccountId`: reference ADR 0001 §2.9 (`SHA-256("pigeon.account-id.v1" || key)`, computed
   only from a canonical `IdentityPublicKey`); the same canonical check applies to the temporary
   identity of §3.2 step 1.
3. [Still open after PS-089] Spec §3.5: the number and choice of seed positions that the user must confirm is not given;
   ADR 0001 §2.5 does not invent it (a wrong confirmation restarts with a new seed).

### 2026-10-22 — editorial (card PS-089, TD-PS089)

No decision, label, vector or rule changes. The spec moved to `docs/architecture/v1-design.md` (English) and
the spike reports to the studio-internal folder; quotes of the Spanish spec are now quotes of the English text. Spec
§3.4.3 now names the single display exception and spec §3.1 references 2.9 (spec-fix requests 1 and 2 above).
In 2.5 the A1 sentence that said `expose_for_display` "cannot be named from outside the creation module" was
reworded to match A2 (the function is `pub`; a `PendingSeed` cannot be constructed outside that module). In
2.9 a sentence that started in lower case ("within `rust/`") was fixed.

### 2026-10-22 — A3 (card PS-112, TD-PS112; decision SL-PS112 of security-lead)

Changes are marked `[A3]` in the text (rule 9 of section 2.7 only).

| Finding | Severity | Resolution | Where |
|---|---|---|---|
| 1. Rule 9 says no `Cargo.toml` of ours names `rand` 0.10 and that `sha2` has one version, but node uses `rand` 0.10 (challenge nonces), libp2p requires it anyway, and `snow` pulls `sha2` 0.10.9 | LOW | `rand` 0.9 only in `pigeon-crypto`; other crates may use workspace `rand` 0.10; security-role randomness outside crypto from `SysRng`, never `ThreadRng`; `sha2` single version among our direct dependencies; skips cover every non-newest version (`deny.toml`, PS-112) | 2.7 rule 9 |

### 2026-10-22 — A4 (card PS-131, SL-PS131 of security-lead)

Changes are marked `[A4]` in the text (a new subsection of 2.3 only). No existing label, prefix, signed
message or vector changes.

| Point | Resolution | Where |
|---|---|---|
| PS-082 added the first message signed with the device auth key (`pigeon.mailbox-get.v1`), but the ADR had no registry of signing domains and no rule keeping them apart | One table of every `pigeon.` string (HKDF infos, the `AccountId` hash prefix, the signing domains of the device auth key) with its kind; rule: no signing domain is a prefix of another or equal to one; every message the key signs starts with a registered domain; domains live in `pigeon-proto`; a purpose never goes to `.v10` | 2.3 [A4] |
| The rule needs a test that fails by itself | `crates/proto/src/signing_domains.rs`: `DEVICE_AUTH_SIGNING_DOMAINS` is the single list; tests check prefix-freeness and distinctness, the label form, that every `pigeon.` string literal in `crates/` and `apps/` is registered, that every registered string is still found in the code, and that the table above matches the lists; planted-bug controls for each check | 2.3 [A4] |

Found by search on 2026-10-22 (`grep -rn 'pigeon\.'` over `crates/` and `apps/`, and every call of
`DeviceAuthKey::sign`): the device auth key signs only the `Get` proof today (`crates/node` verifies it in
`challenge_auth.rs`; the other `sign` calls are tests over fixed test messages). Known escapes of the literal
scan, left as follow-up fixtures: a string built with `concat!` or from separate tokens, and a domain
written as a byte array.

### 2026-10-22 — A5 (card PS-156, CE-PS156)

Changes are marked `[A5]` in the text (2.3 [A4] subsection only). No existing label, prefix, signed
message or vector changes.

| Point | Resolution | Where |
|---|---|---|
| PS-155 fixed the username design (spec §3.6.4): `HandleEntry` is signed by the identity key under `pigeon.handle-entry.v1`, and its index keys are SHA-256 with the prefixes `pigeon.handle-index-key.v1` and `pigeon.handle-name-key.v1`; the registry listed only device-auth-key domains. (The card title's `pigeon.handle-index.v1` is superseded by these three strings.) | Three rows in the registry, kinds "signing domain (identity key)" and "hash prefix"; rules for identity-key domains: the [A4] rules plus a first byte that is never `0x05` or `0x08` | 2.3 [A4], [A5] |
| Can the identity key and the device auth key sign the same message? | No, they are different keys; the two domain lists are still kept prefix-free against each other | 2.3 [A5] |
| No code uses the three strings yet, so the "still found in the code" check would fail | `DESIGNED_NOT_YET_IN_CODE` list, exempted from that check; a test fails as soon as the code defines one, and another keeps the list and the ADR "Defined in" cells in step | 2.3 [A5] |
| The rules need tests that fail by themselves | `crates/proto/src/signing_domains.rs`: `IDENTITY_KEY_SIGNING_DOMAINS`; tests for prefix-freeness within the list and across both lists, the first-byte rule, the designed list; planted-bug controls for the first-byte rule and a cross-key prefix | 2.3 [A5] |

Verified by reading libsignal `b2a5c30` in `pigeon-cargo-git`: `rust/core/src/curve.rs` (`KeyType::Djb` is
`0x05`) and `rust/protocol/src/kem.rs` (`KeyType::Kyber1024` is `0x08`; `0x07` and `0x0A` only behind
non-default features).

### 2026-10-23 — editorial (card PS-018, TD-PS018)

No decision, label, vector or rule changes. Card PS-018 maps every spike decision to an ADR: **spike S2 (libsignal
APIs, seed and identity) is decided here and in ADR 0002 (Argon2)**, and the spec now says so. The spec carries
the values this ADR froze: §3.1 states the input keying material of the identity derivation (the 64 ASCII bytes of
the seed, no salt, section 2.3), the §8 S2 row records the result, and the §1 decision log has a row for the
seed and password-KDF values. Two labels proposed by other spikes are still to be entered in the registry of
2.3 by their own cards, not by this note: `pigeon.mls-binding.v1` (ADR 0006 §2.4, card PS-090) and the
`pigeon.rendezvous*` and `pigeon.factor.*` labels (ADR 0010 §2.3 and ADR 0008 §2.1, cards PS-188 and PS-093).

### 2026-10-23 — A6 (card PS-090, CE-PS090; decisions of the producer on PS-090)

Changes are marked `[A6]` in the text (2.3 [A4] subsection only). No existing label, prefix, signed message or
vector changes.

| Point | Resolution | Where |
|---|---|---|
| The identity key signs more records than `HandleEntry` (spec §3.1, §4.6; ADR 0006 §2.4), and none had a domain | Five rows, kind "signing domain (identity key)": `pigeon.identity-doc.v1`, `pigeon.device-list.v1`, `pigeon.profile.v1`, `pigeon.governance-op.v1` (one domain for every governance-log operation, then a u8 operation kind), `pigeon.mls-binding.v1`; all in `IDENTITY_KEY_SIGNING_DOMAINS` and `DESIGNED_NOT_YET_IN_CODE`. The record-to-domain map, the collision proof against libsignal and protobuf and its tests are in ADR 0011 | 2.3 [A4], [A6]; ADR 0011 |
| Membership certificate, join request, node administration actions | Not registered here; their design cards register them (ADR 0011 §2.2) | ADR 0011 §2.2 |
| A libsignal bump could add a signed message that collides with a domain (review SL-PS090) | The bump checklist re-reads every `calculate_signature` caller | 2.8 [A6] |

### 2026-10-23 — A7 (card PS-093, CE-PS093)

Changes are marked `[A7]` in the text (2.3 [A4] subsection only). No existing label, prefix, signed message or
vector changes.

| Point | Resolution | Where |
|---|---|---|
| The keystore factor vectors of ADR 0008 §2.11 put the local-protection labels in the code (`crates/crypto/tests/factor_vectors.rs`), and the registry scan refused them | Twelve rows: the unlock infos `pigeon.unlock.v1`, `pigeon.unlock.nopw.v1` (not yet in code, PS-021) and `pigeon.unlock.pwonly.v1`; five factor infos `pigeon.factor.<kind>.v1`; two `hash_to_curve` DSTs; two fixed hardware inputs. All in `OTHER_PIGEON_STRINGS` | 2.3 [A4], [A7] |
| A DST and a message that a TPM key MACs or signs are neither HKDF infos, hash prefixes nor signing domains | Two new kinds, "hash-to-curve DST" and "hardware input". Neither is a prefix of a signed message, so the prefix rules do not apply; distinctness from every other registered string does | 2.3 [A7] |
| The registry test required `pigeon.<purpose>.v<N>` for every string, but ADR 0002 §2.6 (Accepted) writes `pigeon.<purpose>[.<mode>].v<N>` and card PS-093 fixes dotted labels | The one-purpose form stays for signing domains (where `.v1`/`.v10` prefix-freeness matters) and for hash prefixes (prefixes of hashed variable data; security review SL-PS093, L2); HKDF infos, DSTs and hardware inputs may have several segments. Tests: `every_registered_string_follows_the_label_form` (per kind), planted-bug controls `a_signing_domain_or_hash_prefix_may_not_use_the_segmented_form` and `malformed_segmented_labels_are_refused` | 2.3 [A7]; `crates/proto/src/signing_domains.rs` |

### 2026-10-23 — A8 (card PS-114, CE-PS114; user decision D1 and producer decisions on PS-114)

Changes are marked `[A8]` in the text (section 2.5 only). No label, vector, format or normalization rule
changes. The new public items are a review point for security-lead with the card.

| Point | Resolution | Where |
|---|---|---|
| Spec-fix request 3 of A2 (still open after PS-089): spec §3.5 gave no number or choice of confirmed seed positions | **Closed.** User decision 2026-10-23: the user retypes one of the 16 display groups of 4 characters, chosen at random by `crates/crypto` with the OS CSPRNG; the answer is normalized with the 2.2 rules and compared with `subtle::ConstantTimeEq`; a failure restarts with a new seed. Recorded in spec §1 ("Seed confirmation") and §3.5 | 2.5 confirmation; spec §1, §3.5 |
| The client must know which group to ask for, and the A2 table listed no such item | `PendingSeed::confirmation_group(&self) -> usize`, `creation::GROUP_COUNT` = 16 and `creation::GROUP_LEN` = 4 are `pub` (not secret); `AlreadyDisplayed` and `ConfirmError` (`NotDisplayed`, `Mismatch`) are the error types | 2.5 table |
| `creation::begin(rng)` would let a caller pass any generator, and a public rng type | `begin()` takes no rng and uses `OsRng.unwrap_err()` inside (as ADR 2.6 names); it returns `Result` so an upstream format change fails loudly (`Internal`) instead of making a non-canonical seed | 2.5 table |
| "`fn expose_` appears exactly once" was false as written: the crate-private `Secret::expose_mut` (PS-017) also matched | Renamed `Secret::fill_in_place`; since PS-758 the three source tests that pinned `fn expose_`, the callers of `Seed::generate` and the users of the raw access are replaced by the compiler: the `PendingSeed` fields are private, `expose_for_display` is the one public exit and `public_items.txt` pins every public item, and `Seed::generate` and the raw access take `creation::Token` | 2.5 |
| Test `generate_into_zeroizing_buffer_without_heap_string` (2.6) cannot use a counting global allocator: that needs `unsafe`, which the workspace forbids | The test checks that the pool's text lands in the caller's zeroizing heap block through the `fmt::Write` sink (same address, 64 alphabet bytes); the generation function names no heap type | 2.6 (unchanged text); `crates/crypto/src/seed/generation.rs` |

### 2026-10-23 — A9 (card PS-021, CE-PS021; producer decision D2 on PS-021)

Changes are marked `[A9]` in the text (2.3 [A4] subsection only). No existing label, prefix, signed message or
vector changes.

| Point | Resolution | Where |
|---|---|---|
| Spec §3.3: the root key "wraps the key of the SQLCipher database"; the wrap needs a purpose string in its AAD | One row `pigeon.store.sqlcipher.v1`, new kind "AEAD associated data" (a purpose string at the start of an AEAD's associated data; segmented form allowed like HKDF infos, it is never a prefix of signed data) | 2.3 [A4], [A9]; `crates/proto/src/signing_domains.rs` |
| The unlock infos were "vector tests only" or "not yet in code" | Now defined in `crates/crypto/src/kdf/combine.rs`; `pigeon.unlock.nopw.v1` leaves `DESIGNED_NOT_YET_IN_CODE` | 2.3 [A4] |

### 2026-10-23 — A10 (card PS-234, SL-PS234 of security-lead)

Changes are marked `[A10]` in the text (2.3 [A4] subsection only). No existing label, prefix, signed message or
vector changes, and rule 9 [A3] is unchanged; ADR 0013 refines it (draw path, hedging, failure, health check).

| Point | Resolution | Where |
|---|---|---|
| ADR 0013 §3.2 hedges every Pigeon-derived salt, nonce and key with HKDF over OS bytes and a device secret; each value needs its own `info` | Eleven rows of kind "HKDF info", `pigeon.random.<purpose>.v1`: `root-key`, `hedge-key`, `wrap-salt`, `wrap-nonce`, `database-key`, `database-key-nonce`, `device-auth-key`, `mailbox-id`, `node-hedge-key`, `os-keychain-value`, `challenge-nonce`. All are designed, not yet in code: they are in `OTHER_PIGEON_STRINGS` and `DESIGNED_NOT_YET_IN_CODE`; PS-235, PS-211 and the ADR 0013 follow-up cards PS-238 to PS-240 take them off the second list when they define them | 2.3 [A4], [A10]; `crates/proto/src/signing_domains.rs`; ADR 0013 §3.3 |
| The hedged derivation writes `info = domain ‖ 0x00 ‖ context` | No registered string contains `0x00` (the form check of [A7] already refuses it), so the separator ends the domain unambiguously; prefix-relatedness between these infos is therefore harmless, as for every HKDF info | 2.3 [A4]; ADR 0013 §3.2 |

### 2026-10-23 — A11 (card PS-235, CE-PS235; ADR 0013 section 7)

Changes are marked `[A11]` in the text (2.5 table, 2.6 "Generation"; and the "Defined in" cells of 2.3 [A4]). No
label, vector, format or normalization rule changes.

| Point | Resolution | Where |
|---|---|---|
| ADR 0013 §3.6: every draw of `pigeon-crypto` goes through one aborting path; `OsRng.unwrap_err()` panics, which `panic = "unwind"` can catch | Seed generation and the confirmation group draw through `crate::random::AbortingRng` (over `OsRng`, poison flag, fixed line with `write_all`, `std::process::abort()`); a source test refuses `OsRng` outside `src/random.rs` and every library call that picks its own generator | 2.5 [A8] row `creation::begin`, 2.6; `crates/crypto/src/random.rs`, `tests/source_rules.rs` |
| ADR 0013 row 3: the root key is hedged with the seed when one is in memory | `Seed::hedge_root_key_into` in `seed.rs` (the raw-access rule keeps its two files) | 2.5 [A8] row "raw buffer access" |
| The six domains `pigeon.random.{root-key,hedge-key,wrap-salt,wrap-nonce,database-key,database-key-nonce}.v1` are now in code | "Defined in" = `crates/crypto/src/random.rs` with the constant's name; off `DESIGNED_NOT_YET_IN_CODE` | 2.3 [A4] |

### 2026-10-23 — A12 (card PS-265, CE-PS265; ADR 0012 §2.8 condition 10)

Changes are marked `[A12]` in the text (2.3 [A4] one row, 2.8 one paragraph). No existing label, vector or format
changes.

| Point | Resolution | Where |
|---|---|---|
| The ML-DSA-65 identity key is derived from the seed (ADR 0012 §2.8) | HKDF info `pigeon.identity-pq.v1` (21 bytes), same shape as `pigeon.identity.v1`; KAT checked against OpenSSL 3.6 (`openssl kdf HKDF`, `openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:`) in `crates/crypto/tests/vectors/ml_dsa_65/openssl_frozen.txt` | 2.3 [A4] |
| `ml-dsa` and `shake` are pinned with `=` and must be re-read on a bump | Pin-bump checklist line | 2.8 |


### 2026-10-23 — A13 (card PS-020, CE-PS020)

Changes are marked `[A13]` in the text (2.3 [A4], four rows). No existing label, vector or format changes; the
three record domains were registered by A6 and keep their bytes, and `pigeon.device-address.v1` is new.

| Point | Resolution | Where |
|---|---|---|
| `pigeon.device-address.v1` (24 bytes, hash prefix) is new: the device part of a libsignal address name, so a device id reused by a new key is a new address (ADR 0011 §2.6, decision S2) | New row; defined in `crates/crypto/src/address.rs`, `DEVICE_ADDRESS_PREFIX`; KAT in its tests, checked with `shasum -a 256` and `openssl dgst -sha256` | 2.3 [A4] |
| `pigeon.identity-doc.v1`, `pigeon.device-list.v1` and `pigeon.profile.v1` are now in code, dual-signed from v1 (ADR 0012 §2.8) | "Defined in" = `crates/proto/src/identity_records.rs` with the constant's name; off `DESIGNED_NOT_YET_IN_CODE`; the "Use" cell gives the exact layout (ADR 0011 §2.2 [PS-020]) | 2.3 [A4] |


### 2026-10-24 — A14 (card PS-308, TD-PS308)

Changes are marked `[A14]` in the text (2.3 [A4], six rows). No existing label, vector or format changes. All six strings
are designed, not yet in code (`DESIGNED_NOT_YET_IN_CODE`); PS-309 defines them in `pigeon-proto`.

| Point | Resolution | Where |
|---|---|---|
| ADR 0014 §2.3 locates the identity records and the device bundle in the swarm from the `AccountId` (and the device id), and spec §3.6.4's pattern (one hash prefix per key purpose) applies | Four rows of kind "hash prefix": `pigeon.identity-doc-key.v1`, `pigeon.device-list-key.v1`, `pigeon.profile-key.v1`, `pigeon.device-bundle-key.v1`, each `SHA-256(prefix \|\| fixed-length input)`. They end in `-key`, so none is a prefix of a signing domain (`pigeon.profile-key.v1` against `pigeon.profile.v1`) | 2.3 [A4], [A14]; ADR 0014 §2.3 |
| The static part of a device bundle and the batches of one-time prekeys are written by a device and must be bound to the active device key (ADR 0014 §2.4, §2.6); ADR 0011 §2.6 keeps the identity from signing them | Two rows of kind "signing domain (device auth key)": `pigeon.device-bundle.v1` and `pigeon.prekey-batch.v1`, both in `DEVICE_AUTH_SIGNING_DOMAINS`, prefix-free against the other domains of both lists. **No identity-key domain is added** | 2.3 [A4], [A14]; ADR 0014 §2.6, §2.12 |
| PS-310 writes the two device-auth signing domains of ADR 0014 §2.6 in code | "Defined in" = `crates/proto/src/directory.rs` with the constant's name (`DEVICE_BUNDLE_DOMAIN`, `PREKEY_BATCH_DOMAIN`); both off `DESIGNED_NOT_YET_IN_CODE`. The four swarm-key prefixes stay designed for PS-309 | 2.3 [A4], [A14]; ADR 0014 §2.6, §8 |


### 2026-10-24 — A15 (card PS-332, CE-PS332)

Changes are marked `[A15]` in the text (section 3, one bullet). Residual-risk note only: no label, vector or format
changes. Card PS-366 (CE-PS366) extended the same bullet to the signed and Kyber prekeys.

| Point | Resolution | Where |
|---|---|---|
| libsignal's prekey records (`PreKeyRecord`, `SignedPreKeyRecord`, `KyberPreKeyRecord`) and its `Copy` key types are not wiped, and `Session::accept` copies them into the in-memory stores | One-time, signed and Kyber private keys are held in `OneTimePrekeySecret`, `SignedPrekeySecret` and `KyberPrekeySecret` (wiped) until accept (PS-366 added the last two); the libsignal-side copies are listed as residual risks with their type names; process hardening is the backstop | 3 [A15] |

### 2026-10-24 — A16 (card PS-382, CE-PS382)

Changes are marked `[A16]` in the text (2.3 [A4], two rows). No existing label, vector or format changes. Both strings
are designed but not yet in code: F1 (the history format implementation) takes them off `DESIGNED_NOT_YET_IN_CODE`.

| Point | Resolution | Where |
|---|---|---|
| ADR 0019 §2.3 derives one key per history object from `HistoryKey` | One row of kind "HKDF info": `pigeon.history.object-key.v1` (28 bytes), `HKDF-Expand` of `HistoryKey` with `info = label \|\| 0x00 \|\| header (35)` | 2.3 [A4]; ADR 0019 §2.3 |
| ADR 0019 §2.4 hedges the object id per ADR 0013 §3.2 | One row of kind "HKDF info": `pigeon.random.history-object-id.v1` (34 bytes), IKM = `HK` \|\| u32 BE len(plaintext) \|\| plaintext; inventory row 22 of ADR 0013 | 2.3 [A4]; ADR 0019 §2.4; ADR 0013 row 22 |
| The [A15] bullet named `prekeys.rs` for the type-binding tests, which moved when the secret holders were split out | Path corrected to `prekeys/secrets.rs` (wording only) | Section 3 [A15] |

### 2026-10-24 — A17 (card PS-117, CE-PS117-r2)

Changes are marked `[A17]` in the text (2.3 [A4], two rows). No existing label, vector or format changes. The first string is
in the code (`device_key_wrap.rs`); the second is designed but not yet in code: PS-238 takes it off `DESIGNED_NOT_YET_IN_CODE`.

| Point | Resolution | Where |
|---|---|---|
| PS-117 seals the device auth key under the root key with a purpose string in the AAD | One row of kind "AEAD associated data": `pigeon.store.device-auth-key.v1` (31 bytes), AAD = label \|\| u8 format version \|\| u32 BE `registration_id`, in the style of [A9] | 2.3 [A4]; `crates/crypto/src/local_protection/device_key_wrap.rs` |
| The wrap nonce of that key is OS-only today and is hedged by PS-238 | One row of kind "HKDF info": `pigeon.random.device-auth-key-nonce.v1` (38 bytes), IKM = `HK` \|\| device auth key; inventory row 23 of ADR 0013 | 2.3 [A4]; ADR 0013 row 23 |

### 2026-10-24 — A18 (card PS-420, CE-PS420)

Changes are marked `[A18]` in the text (2.3 [A4], two rows). No existing label, vector or format changes. The first string is
in the code (`prekey_wrap.rs`); the second is designed but not yet in code: PS-238 takes it off `DESIGNED_NOT_YET_IN_CODE`.

| Point | Resolution | Where |
|---|---|---|
| PS-420 seals the private prekeys of a device (signed, Kyber and up to 100 one-time) under the root key, so the store can keep them across restarts | One row of kind "AEAD associated data": `pigeon.store.private-prekeys.v1` (31 bytes), AAD = label \|\| u8 format version \|\| u32 BE `registration_id` \|\| u8 `device_id`, in the style of [A9] and [A17]. The record is `version \|\| nonce (12) \|\| ciphertext \|\| tag (16)` with a plaintext of `4956 + 69 × count` bytes, `count` at most 100 (the per-device cap of ADR 0014 §2.8) | 2.3 [A4]; `crates/crypto/src/local_protection/prekey_wrap.rs` |
| The seal nonce is OS-only today and is hedged by PS-238 | One row of kind "HKDF info": `pigeon.random.private-prekeys-nonce.v1` (38 bytes), IKM = `HK` \|\| plaintext; inventory row 24 of ADR 0013 | 2.3 [A4]; ADR 0013 row 24 |

### 2026-10-24 — A19 (card PS-188, SL-PS188 of security-lead)

Changes are marked `[A19]` in the text (2.3 [A4]: the intro sentence, five rows, one rules paragraph). No existing label,
vector or format changes. All five strings are designed, not yet in code (`DESIGNED_NOT_YET_IN_CODE`); PS-030 defines
them. A new kind, "signing domain (node network key)", with its list `NODE_KEY_SIGNING_DOMAINS`, joins the prefix-free
check across every key.

| Point | Resolution | Where |
|---|---|---|
| ADR 0010 §2.3 named the spike labels `pigeon.rendezvous.v1/name/` + slot and `pigeon.rendezvous.v1.enc`; neither fits the label form (a `/` in the purpose, the version not last), and R5, R6 and R3 of ADR 0010 change the inputs (fixed-width slot, defined salt, epoch) | Three rows of kind "HKDF info" under one PRK of the network key: `pigeon.rendezvous.name-key.v1` (29 bytes, `info = label \|\| 0x00 \|\| u64 BE epoch \|\| u16 BE slot`), `pigeon.rendezvous.seal-key.v1` (29) and `pigeon.rendezvous.nonce-key.v1` (30), each `info = label \|\| 0x00 \|\| u64 BE epoch`. The spike labels are not registered (spike only; the bare `pigeon.rendezvous.v1` already had no role) | 2.3 [A4], [A19]; ADR 0010 §2.3.3, §2.3.4 |
| ADR 0010 R1 hedges the seal nonce per ADR 0013 §3.2 | One row of kind "HKDF info": `pigeon.random.rendezvous-nonce.v1` (33 bytes), IKM = nonce key \|\| padded plaintext; inventory row 25 of ADR 0013 | 2.3 [A4]; ADR 0013 row 25 |
| The envelope inside the sealed value is signed by the node's per-network libp2p key (PS-356 review, item 6), which also signs libp2p handshakes | One row of the new kind "signing domain (node network key)": `pigeon.rendezvous-envelope.v1` (29 bytes); rules paragraph [A19] and the tests that keep it apart from the libp2p contexts | 2.3 [A4], [A19]; ADR 0010 §2.3.5 |
| The public-network string `pigeon.rendezvous.public.v1` (ADR 0010 §2.2, spec §4.3.1) is hashed whole into the well-known provider key; it is not in code yet and does not fit the one-purpose form of a hash prefix | Not registered here: PS-030 registers it when it writes it, with a kind for a whole hashed string or a renamed string, and amends the spec sentence if renamed (follow-up in ADR 0010 §5) | ADR 0010 §5 |

### 2026-10-24 — A20 (card PS-488, SL-PS488 of security-lead)

Changes are marked `[A20]` in the text (2.3 [A4], one row). No existing label, vector or format changes. The string is
designed, not yet in code (`DESIGNED_NOT_YET_IN_CODE`); the implementing card of CB1 defines it in `pigeon-proto` next to
the function that builds the signed message.

| Point | Resolution | Where |
|---|---|---|
| The bound reply session CB1 ships in v1 (user decision 2026-10-24, PS-477 Q3): the initiator of a session signs, with its device auth key, a statement that binds its device to the session's PQXDH base key and to the responder's device | One row of kind "signing domain (device auth key)": `pigeon.session-binding.v1` (25 bytes), message `domain \|\| initiator account_id (32) \|\| u8 device_id \|\| device_auth_public_key (33) \|\| responder account_id (32) \|\| u8 device_id \|\| device_auth_public_key (33) \|\| base_key (33)`, all fixed lengths; in `DEVICE_AUTH_SIGNING_DOMAINS`, prefix-free against every domain of every key (`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain`, `no_two_signing_domains_are_prefix_related`, `no_signing_domain_is_prefix_related_to_a_libsignal_signing_context`); pinned by `the_device_auth_list_registers_the_session_binding_domain`. No new randomness: the signature randomness is ADR 0013 row 15 | 2.3 [A4]; ADR 0011 §2.6 (CB1) |

### 2026-10-24 — A21 (card PS-492, TD-PS492 of technical-director)

Changes are marked `[A21]` in the text (2.3 [A4]: the intro sentence, eight rows, two retired marks, one rules paragraph).
No existing label, vector or format changes. The eight new rows are designed, not yet in code
(`DESIGNED_NOT_YET_IN_CODE`); the implementing cards named in the "Defined in" cells define them. Source of every string: ADR 0021 §2.9 and §2.10.

| Point | Resolution | Where |
|---|---|---|
| The mailbox key `MK` and the write key `WK` are two new key kinds (ADR 0021 §2.1) | Two new kinds, "signing domain (mailbox key)" and "signing domain (mailbox write key)", with the lists `MAILBOX_KEY_SIGNING_DOMAINS` and `MAILBOX_WRITE_KEY_SIGNING_DOMAINS`; both join the prefix-free check across every key and the cross-protocol checks (`all_signing_domains`) | 2.3 [A4], [A21]; ADR 0021 §2.10 |
| Four signing domains: `pigeon.mailbox-keys.v1` (22) and `pigeon.mailbox-read.v1` (22) by `MK`, `pigeon.mailbox-put.v1` (21) by `WK`, `pigeon.intro-read.v1` (20) by the device auth key | Four rows; the last in `DEVICE_AUTH_SIGNING_DOMAINS`; pinned by `the_mailbox_key_lists_register_their_domains` and `the_device_auth_list_registers_the_intro_read_domain` | 2.3 [A4]; ADR 0021 §2.3 to §2.5, §2.7 |
| Two hash prefixes: `pigeon.mailbox-id.v1` (20), `pigeon.intro-queue-key.v1` (25) | Two rows of kind "hash prefix", one-purpose form | 2.3 [A4]; ADR 0021 §2.1, §2.7 |
| Hedged randomness for `MK` and `WK` (ADR 0021 §2.9) | Two rows of kind "HKDF info": `pigeon.random.mailbox-key.v1` (28), `pigeon.random.mailbox-write-key.v1` (34); inventory rows 26 and 27 of ADR 0013 | 2.3 [A4]; ADR 0013 rows 26, 27 |
| The device authentication key stops signing mailbox proofs (ADR 0021 §2.1) | `pigeon.mailbox-get.v1` and `pigeon.mailbox-register.v1` are retired: they stay registered and in code, and the last use was removed by PS-498 and PS-501 (done). The registry marks a retired string in the "Use" cell (no new kind, no new list) | 2.3 [A4], [A21] |
| The mailbox id is derived, not drawn (ADR 0021 §2.9) | `pigeon.random.mailbox-id.v1` (27) is withdrawn: it stays registered and designed-not-in-code so no other card takes it; ADR 0013 row 10 is withdrawn | 2.3 [A4]; ADR 0013 row 10 |

### 2026-10-24 — A22 (card PS-481, CE-PS481-r2 of crypto-engineer)

Changes are marked `[A22]` in the text (2.3 [A4], one "Defined in" cell). No label, vector or format changes.

| Point | Resolution | Where |
|---|---|---|
| The CB1 implementing card defines `pigeon.session-binding.v1` in `pigeon-proto` next to the function that builds the signed message | "Defined in" = `crates/proto/src/session_binding.rs` with the constant's name (`SESSION_BINDING_DOMAIN`, the builder `session_binding_signed_bytes`); off `DESIGNED_NOT_YET_IN_CODE`; pinned by `the_device_auth_list_registers_the_session_binding_domain` | 2.3 [A4], [A20], [A22] |

### 2026-10-25 — A23 (card PS-510, CE-PS510)

Changes are marked `[A23]` in the text (2.3 [A4], four rows: two AAD labels and two nonce infos). No existing label, vector or format changes. All four strings are in
the code (`mailbox_key_wrap.rs`). Flagged for security-lead review (a new instance of the sealed-record pattern of [A17] and
[A18], with a new AAD content).

| Point | Resolution | Where |
|---|---|---|
| PS-510 seals the mailbox key `MK` and the write key `WK` under the root key so the store can keep them across restarts (ADR 0021 §2.2: "inside SQLCipher") | Two rows of kind "AEAD associated data": `pigeon.store.mailbox-key.v1` (27) and `pigeon.store.mailbox-write-key.v1` (33). Record = `u8 version \|\| nonce (12) \|\| ciphertext of the 32-byte scalar \|\| tag (16)` (61 bytes), AAD = label \|\| `u8` format version \|\| mailbox id (32) \|\| public half (33), in the style of [A9], [A17] and [A18]. The kind is the label, so a sealed `MK` is not a `WK`; the id and the public half are in the AAD, so a record moved to another mailbox, or a `WK` to another registration version, does not open. After the tag, `open` derives the public half and requires it to equal the one given. The nonce is hedged (ADR 0013 §3.2 D3, row 28) like the one of the wrapped database key: two more rows of kind "HKDF info", `pigeon.random.mailbox-key-nonce.v1` (34) and `pigeon.random.mailbox-write-key-nonce.v1` (40), IKM = `HK` ‖ scalar, context = `u16` BE len(AAD) ‖ AAD (security-lead review of PS-510) | 2.3 [A4]; `crates/crypto/src/local_protection/mailbox_key_wrap.rs`; frozen vector `crates/crypto/tests/vectors/mailbox_key_wrap.txt` (oracle `mailbox_key_wrap_oracle.mjs`, Node `node:crypto`) |
| The seal nonce | 12 bytes, hedged with `HK`, the scalar and the AAD, as the nonce of the wrapped database key ([A10], ADR 0013 row 8), one domain per kind. The first version of this amendment drew it from the OS only; the security-lead review of PS-510 required the hedge (ADR 0013 §3.2 D3: a generator that repeats `R` must not repeat a nonce under the root key). Inventory row 28 of ADR 0013 | ADR 0013 row 28; `random.rs` `MAILBOX_KEY_NONCE_DOMAIN`, `MAILBOX_WRITE_KEY_NONCE_DOMAIN` |

### 2026-10-25 — A24 (card PS-594, CE-PS594)

Three rows in 2.3 [A4], from ADR 0025 section 2.12 and the exact text of its section 8: `pigeon.linking-bundle.v1` (24, signing
domain of the identity key, `LINKING_BUNDLE_DOMAIN`), `pigeon.linking-fingerprint.v1` (29, hash prefix,
`LINKING_FINGERPRINT_PREFIX` in `pigeon-crypto`) and `pigeon.linking-close.v1` (23, signing domain of the device auth key,
`LINKING_CLOSE_DOMAIN`). The two domains are lines in `IDENTITY_KEY_SIGNING_DOMAINS` and `DEVICE_AUTH_SIGNING_DOMAINS` of
`crates/proto/src/signing_domains.rs`; the prefix is in the hash-prefix list. All three are in the code, so none is in
`DESIGNED_NOT_YET_IN_CODE`. They are prefix-free against every registered string (no other string starts with
`pigeon.l`). The temporary identity key is a libsignal identity key, so the first-byte rule of [A5] applies to the bundle
domain (`p`, never `0x05` or `0x08`). No existing label, vector or format changes. Custom construction (ADR 0025), reviewed by
the security lead on PS-592.

### 2026-10-29 — A25 (card PS-238, CE-PS238; ADR 0013 section 7 F1)

Changes are marked `[A25]` in the text (the "Defined in" cells and two "Use" cells of 2.3 [A4]). No label, vector or format
changes: the three strings were registered by [A10], [A17] and [A18] and are now in the code, so they left
`DESIGNED_NOT_YET_IN_CODE`. Flagged for security-lead review (the input wording of the third row).

| Point | Resolution | Where |
|---|---|---|
| ADR 0013 row 9: the device auth key of an unlocked profile is hedged with `HK` | `DeviceAuthKey::generate_hedged(&RootKey)`, `S = HK`, no `X`, empty context (a profile makes its key once); OS-only keys are never a `DeviceAuthKey` (ADR 0013 row 9 as amended by PS-750): for keys made with no profile unlocked, `TemporaryDeviceAuthKey::generate` makes the temporary linking key of ADR 0025 §2.1 and `DeviceAuthPublicKey::stand_in` a stand-in public key; `DeviceAuthKey` is built only by `generate_hedged` and `open_sealed` ([A30] correction). "Defined in" = `random.rs`, `DEVICE_AUTH_KEY_DOMAIN` | 2.3 [A4]; `crates/crypto/src/device_auth.rs`, `crates/store/src/device_state.rs` |
| ADR 0013 row 23: the wrap nonce of the device auth key is hedged | `IKM = HK \|\| device auth key`, context `u16 BE len(AAD) \|\| AAD`. "Defined in" = `random.rs`, `DEVICE_AUTH_KEY_NONCE_DOMAIN` | 2.3 [A4]; `local_protection/device_key_wrap.rs` |
| ADR 0013 row 24: the seal nonce of the private prekeys is hedged; the plaintext has a variable length | `IKM = HK \|\| u32 BE len(plaintext) \|\| plaintext` (the variable-plaintext rule of ADR 0013 §3.2, as for `pigeon.random.history-object-id.v1`), context `u16 BE len(AAD) \|\| AAD`. "Defined in" = `random.rs`, `PRIVATE_PREKEYS_NONCE_DOMAIN` | 2.3 [A4]; `local_protection/prekey_wrap.rs` |
| Known answers | Three rows of `crates/crypto/tests/vectors/hedge_kat.txt` (`device-auth-key`, `device-auth-key-nonce`, `private-prekeys-nonce`), computed by `hedge_kat_openssl.sh` (OpenSSL) and checked with Python `hmac` | ADR 0013 rule 3.8.2 |

### 2026-10-29 — A26 (card PS-746, CE-PS746; ADR 0013 rows 3 and 9, audit finding AUD-CRY L5)

Changes are marked `[A26]` in the text (the "Use" cells of the two rows `pigeon.random.root-key.v1` and
`pigeon.random.device-auth-key.v1` in 2.3 [A4]). No label, length, vector format or domain string changes: both strings stay
`.v1`; only the `context` of the hedged derivation changes, from empty to the process context of rows 26 and 27.
Flagged for security-lead review (a custom construction, reviewer SL-AUDL5 decided the design).

| Point | Resolution | Where |
|---|---|---|
| The same seed gives the same root key, `HK` and device key on every profile of one account when `R` repeats; the device list refuses a key it ever listed | `context = u64 BE process start time (ms) ‖ u64 BE per-domain process counter` for ADR 0013 rows 3 and 9, the context of rows 26 and 27, through one helper (`crates/crypto/src/random/process_context.rs`). `DeviceAuthKey::generate_hedged(&RootKey, &dyn Clock)` and `create_password_only_with_seed(…, &dyn Clock, …)` take the clock port that reads the start time once | 2.3 [A4]; `crates/crypto/src/device_auth.rs`, `crates/crypto/src/local_protection.rs`, `crates/crypto/src/seed.rs` |
| Known answers | The rows `root-key` and `device-auth-key` of `crates/crypto/tests/vectors/hedge_kat.txt` are recomputed with the context (start time 1792800000123 ms, counter 5) by `hedge_kat_openssl.sh` (OpenSSL 4.1.0) and checked with Python `hmac` | ADR 0013 rule 3.8.2 |
| Counter of rows 26 and 27 | The mailbox-key and write-key counter was one shared counter; it is now one counter per domain (PS-746), so a key of one domain no longer consumes a value of another. Domain strings and the 16-byte context layout are unchanged | ADR 0013 rows 26 and 27; `crates/crypto/src/random/process_context.rs` |
| Residual risk | A virtual machine resumed twice repeats the context too (ADR 0013 R4); unchanged | ADR 0013 section 6 |

### PS-758: the seed creation capability (guard replacement plan rows C3, C4, C5)

| Before | After | Held by |
|---|---|---|
| Source test: `generate(` is called from no function but `creation::begin` | `Seed::generate(rng, creation::Token)` | `Token` has a private field and no derive; `creation.rs` makes it and has no non-test child module (a private field is visible to child modules); probes `!Clone`, `!Copy`, `!Default`; the test `the_creation_module_mints_the_token_only_where_pinned` parses the whole of `creation.rs` with `syn` against a closed list of definitions and mentions, refusing every other `mod`, item macro, `include!` and macro call, so a wrapper, a trailing module or a macro that hands one out fails (planted cases in `every_planted_way_to_hand_out_the_token_is_found`); compile-fail cases `seed_generate_is_not_public` (E0624), `creation_token_is_not_nameable` and `creation_token_cannot_be_built_outside_the_crate` (E0603) |
| Source test: raw seed access is used only by `creation.rs` and `seed.rs` | The block lives in `seed/block.rs`, a leaf module (its field is invisible to `seed::typed` and `seed::generation`, which can only write a new block through `SeedBlock::filled`); `Seed::canonical_bytes(creation::Token)` | `the_seed_block_module_has_the_pinned_functions` (closed list of functions and of the places that read or write the block) and `every_planted_way_to_read_the_seed_block_is_found`; `seed_canonical_bytes_is_not_public` (E0624) |
| Source test: `fn expose_` appears once, in `creation.rs` | `PendingSeed` fields and constructor are private; `expose_for_display` is the one public exit | `public_items.txt` lists every public item (`tests/public_inventory.rs`); `pending_seed_fields_are_private` (E0616) and `pending_seed_struct_literal` (E0451) |

### 2026-10-30 — A27 (card PS-826, CE-PS826; security-lead reviews the construction)

Changes are marked `[A27]` in the text (2.3 [A4], two rows; 2.5, one row of the seed table). No existing label, vector or
format changes. Both strings are in the code. Flagged for security-lead review: a new exit of the seed (a custom
construction in the style of [A17] and [A18]).

| Point | Resolution | Where |
|---|---|---|
| No profile stored the seed, so every open took it, and a linked or restarted device could not reopen its profile or build its `Account` (SL-PS817 GAP) | The seed is sealed under the root key and kept inside `SQLCipher` (spec §3.4 invariant 2), so a profile reopens with the password (and the keychain factor) alone. Record = `u8 version \|\| nonce (12) \|\| ciphertext of the 64 seed bytes \|\| tag (16)` (93 bytes) | 2.5 [A27]; `crates/crypto/src/local_protection/seed_wrap.rs` |
| The record must not be moved between profiles or accounts | One row of kind "AEAD associated data": `pigeon.store.seed.v1` (20 bytes), AAD = label \|\| u8 format version \|\| `account_id` (32), the stored account binding of the profile. The root key is per profile, so a record of another profile fails the tag. After the tag the plaintext must be one canonical seed (exactly 64 bytes of `[0-9a-z]`, `Seed::from_provisioning`) whose identity derives the same `account_id`, else `LocalProtectionError::Malformed` (a record that opens but holds a seed of another account is local corruption, like a non-canonical plaintext) | 2.3 [A4]; `seed_wrap.rs` |
| The seal nonce | Hedged from the first version: one row of kind "HKDF info", `pigeon.random.seed-nonce.v1` (27 bytes), IKM = `HK` \|\| the 64 seed bytes (fixed length, no prefix), context `u16 BE len(AAD) \|\| AAD`; inventory row 29 of ADR 0013 | 2.3 [A4]; ADR 0013 row 29 |
| The bytes must reach the AEAD and nothing else | A new function of the seed block, `SeedBlock::seal_for_store(SeedSealing)`, in the closed lists of `crates/crypto/tests/source_scan/capability.rs`; `SeedSealing` has a private field, so only `seed_wrap` builds one; the digests of `src/seed.rs` and `src/seed/block.rs` in `crates/crypto/tests/capability_files.txt` change with this review, and the sink itself, `src/local_protection/seed_wrap.rs`, joins that manifest (a body edit there that copies the bytes fails the digest) | 2.5 [A27]; PS-758 table above |
| Known answer | Row `seed-nonce` of `crates/crypto/tests/vectors/hedge_kat.txt`, computed by `hedge_kat_openssl.sh` (OpenSSL 4.1.0) and checked with Python `hmac` | ADR 0013 rule 3.8.2 |
| Where the record is written (spec §3.4 invariant 2; ADR 0025 §2.8.5) | Always with the account binding in one `SQLCipher` transaction (`pigeon_store::account_binding::bind_with_sealed_seed`, through `crates/sdk/src/profile/stored_seed.rs` `bind_with_seed`): a new profile and the profile of a recovery in their staged database (`device_id::create_database_as`); a profile made before PS-826 by its first open with the seed (it is refused by the password-only open, `ProfileError::SeedNotStored`, until then). The activation of a linked device (ADR 0025 §2.8.5, step 2) calls the same helper in its staged database, so a crash between the rename (step 4) and the open (step 5) leaves a profile that opens with the password alone; step 5 opens with `Profile::open` | `crates/sdk/src/profile/stored_seed.rs`; `crates/sdk/src/new_device_draft/stage.rs`, `activate.rs` |

### PS-785: the typed key funnel (guard replacement plan row D8)

Section 2.9's rule "a hash, identifier or signature is computed only from a canonical key" is now held by the types, not by a call convention. The decision (producer, 2026-10-29, on SL-PS747 advice): clippy reports a trait-level `TryFrom` / `TryInto` hit without the target type, so a pinned row cannot tell a key parse from any other conversion; the door is closed with types instead.

- **One newtype per key kind**, in `crates/crypto/src/keys/` (the key adapter), with private fields. `CurvePublicKey` is 33 bytes, type byte `0x05`, accepted only when libsignal reads it, reports it canonical and serializes it to the same bytes (no trailing byte, which libsignal's `PublicKey::deserialize` would accept). `KemPublicKey` is 1 569 bytes, type byte `0x08`, accepted only when libsignal reads it, it serializes to the same bytes and every one of the 1 024 packed 12-bit coefficients is below 3 329 (FIPS 203 section 7.2, the modulus check of `ByteDecode_12`; a decode check, not a primitive). `CurvePrivateKey` and `KemSecretKey` hold zeroizing heap storage and have no `Debug`, `Display`, `Clone` or `Serialize`. The only constructors of a public-key newtype are its canonical parser and the conversion of a key libsignal hands over, which runs the same parser on that key's serialization. The XEdDSA `s < L` rule of ADR 0011 lives in the same file.
- **The role newtypes** (`IdentityPublicKey`, `DeviceAuthPublicKey`, `MailboxPublicKey`, `MailboxWritePublicKey`, the secret role keys) keep `from_serialized` and `serialize` and wrap these types, so no call site outside `pigeon-crypto` changed and a role value cannot be built from raw bytes (`tests/ui/fail/*_literal.rs`; probes in `crates/crypto/src/key_probes.rs`: no `From<[u8; N]>`, `Default`, `Deref`, `AsRef`).
- **libsignal's key types appear only in `keys/`**: `clippy.toml` bans `PublicKey`, `PrivateKey`, `KeyPair`, `IdentityKey`, `IdentityKeyPair`, `kem::Key` and `kem::KeyPair` (`disallowed-types`) and every public function of `libsignal-core` and `libsignal-protocol` that takes or returns one (`disallowed-methods`, generated from rustdoc JSON by `tools/guards/key-bans/generate.py`, pinned by the `libsignal-core` row of the reviewed pin table). `src/keys/mod.rs` is the only file that may suppress those two lints, and only through its one `cfg_attr(not(pigeon_keys_audit), allow(...))` (`GATED_SUPPRESSION_EXCEPTIONS`, `AUDIT_CFG`). An edit of any file in `keys/` fails `crates/crypto/tests/keys_digest.rs` until a reviewer updates the digest; the digest test also refuses a symbolic link below `keys/` and a path that is not valid UTF-8. What the bytes alone cannot show is held by the two passes below (PS-796, user decision 2026-10-30, options O1 and O3 of SL-PS785-rescope).
- **Holders of the adapter rules (PS-796 amendment, replaces the Rust-source rules of `tests/keys_inputs/` and `tests/keys_clippy_rows.rs`, which are retired)**:
  - **The key-type lint driver** (`tools/guards/keylint`, the rustc driver of the pinned nightly, run by `just guards`) is the holder of "no code in `keys/` that the digest does not hash". Every macro expansion (bang, attribute and derive, each link of a chain) whose call site is in `src/keys` must resolve to a macro of a trusted origin (the adapter defines no macro: `macro_rules!` and `macro` items and tokens are refused in every file, `cfg` branch and macro argument of `src/keys`, because a macro of the adapter can split a `cfg` identifier from its group and rejoin them at the call; the key-newtype probes live in `crates/crypto/src/key_probes.rs`): `std`, `core` and `alloc` from the sysroot, and the registry crates listed in `tools/guards/keylint/trusted-macro-crates.toml` (`proptest`, `async-trait`) from the locked registry source (`Cargo.lock` package and version, source path below `$CARGO_HOME/registry/src`). Origin is decided by where the macro is defined, never by its name. `include!`, `include_str!` and `include_bytes!` in `src/keys` are errors; an item owned by the `keys` module whose definition file lies outside `src/keys` (a `path` attribute) is an error; a `cfg`, `cfg_attr` or `cfg!` predicate in `src/keys` outside the closed set `test`, `feature = "test-support"` and `pigeon_keys_audit` is an error, and `pigeon_keys_audit` is accepted only in the one `cfg_attr` of `src/keys/mod.rs`. The cfg rule is positive: every `cfg` and `cfg_attr` identifier in any token stream of `src/keys` (attribute arguments, macro arguments, `macro_rules!` matchers and bodies) must be directly followed by a parenthesis group, and an attribute in a `macro_rules!` body must not start with `$`, so a predicate forwarded through a macro is an error. The parsed invocations must match the expansion call sites (the union over both feature runs), so a macro the parser sees but the compiler never expanded, or the reverse, fails. Findings go through the driver diagnostic context and the driver fails closed.
  - **The audit clippy pass** (`pigeon-keylint audit-pass`, a second clippy run of `just guards` with `--cfg pigeon_keys_audit`) is the holder of "the adapter obeys every non-key row of `clippy.toml`". With the cfg set the suppression in `keys/mod.rs` disappears, and the pass uses a generated `clippy.toml` that is the committed one minus the rows tagged `(PS-785)` (the key bans, whose paths must start with `libsignal_`: a tag on any other row is refused); the generated file is read back and checked row by row before it is used. The pass runs four times, the default features and `--features test-support`, each in the dev and in the release profile, so the branches `not(feature = "test-support")` (the product) and `not(debug_assertions)` are compiled by it. The same release profile is run by the key-type lint over the whole workspace and by a release run of the clippy rows (`release-clippy` stage), so no code that only a release build compiles escapes the type lint, the clippy rows or the audit pass. The cfg is declared in the root `Cargo.toml` (`unexpected_cfgs`), `tools/dev/clippy-conf-dir-selftest.sh` names the helper that sets `CLIPPY_CONF_DIR` for this pass as its one exception, and the suppression rule in `tools/guards/src/rules.rs` accepts only the `cfg_attr` form of `src/keys/mod.rs`.
- **Held by the key-type lint driver, not by the function rows**: a key obtained from a call that names no banned type is not caught by clippy's `disallowed-methods` rows. The spike G1 cases M21b-d (inferred `TryFrom`/`TryInto` targets), T26, T04c (the `kem` alias, which clippy never reports) and T08 (struct literal) are held by the driver `tools/guards/keylint` (plan row A6), which `just guards` runs over every unit of every workspace member: it reads the type-check results, so the types a line does not spell are seen, and it refuses a libsignal key type anywhere outside the module `keys` of `pigeon-crypto`. Its planted fixtures (`tools/guards/keylint/fixtures`) cover each of the four cases.

### 2026-10-31 — A28 (card PS-811, CE-PS811; security-lead reviews the construction)

Changes are marked `[A28]` in the text (new section 2.10; 2.3 [A4], one row; 2.9, the textual-encoding bullet;
section 5, the `[A1]` open point on the textual encoding, now closed for device keys). No existing label, vector or format
changes. The string is in the code. Flagged for security-lead review: a prefixed hash truncated to 80 bits
(handbook "custom constructions").

| Point | Resolution | Where |
|---|---|---|
| The own-device notices (ADR 0027 §2.4) name a key by "a short fingerprint" with no format; the PS-806 design used an 8-symbol (40-bit) placeholder (SL-PS806 open point 5) | First 10 bytes (80 bits) of `SHA-256("pigeon.device-fingerprint.v1" \|\| device_auth_public_key (33))`, 16 Crockford base32 symbols in four groups of four; the 40-bit placeholder is refused | 2.10 |
| One device key must have one fingerprint | The only function takes a validated `DeviceAuthPublicKey` (2.9 points 2 and 4); a second encoding is refused before it is hashed | 2.10 rule 1; `crates/crypto/src/device_fingerprint.rs` |
| Domain separation | One row of kind "hash prefix", `pigeon.device-fingerprint.v1` (28 bytes), also in the test registry `crates/proto/src/signing_domains.rs` | 2.3 [A4] |
| The `[A1]` open point "`AccountId` textual encoding / fingerprint grouping" | Closed for device keys by 2.10, with the format of the handle suffix of spec §3.6.4 as precedent; the injective text of the `AccountId` stays with its UX/SDK card | 2.9; section 5 |
| Known answers | Vectors 1 to 3 of 2.4 as device keys, computed with OpenSSL 4.1.0 and Python `hashlib` and `base64` | 2.10; `crates/crypto/src/device_fingerprint/tests.rs` |
| Review fixes SL-PS811 (2026-10-31, CE-PS811-r2): a prefix display could inherit the 2^20 grind of the shortest-prefix rule of spec §3.6.6; the cost of one try was overstated; the cross-account bound and the `AccountId` binding were not discussed; the type allowed comparison | Rule 4: always all 16 symbols, never a prefix or the shortest-prefix rule; display only held by the type (no `PartialEq`, `Eq`, `Hash`, no public byte accessor). Rule 3: one try = one point addition + one SHA-256; 2^80 / N for a random victim across N devices of every account whose seed the attacker holds, chosen victim unchanged; `AccountId` binding considered, not taken, kept as the v2 option. 2.9 bullet and section 5 say "full suffix, always whole". No label, input, length or vector changes | 2.10 rules 3, 4; 2.9; section 5; `crates/crypto/src/device_fingerprint.rs` |

### 2026-10-31 — A29 (card PS-827, NE-PS827; security-lead reviews the construction)

Changes are marked `[A29]` in the text (2.3 [A4], one row). No existing label, vector or format changes. The string is
in the code (`crates/proto/src/mailbox_v1/domains.rs`), so it is not in `DESIGNED_NOT_YET_IN_CODE`.

| Point | Resolution | Where |
|---|---|---|
| ADR 0025 §2.8.3 needs a confirm of the temporary intro queue, signed by the temporary device key, so a capped `ReadIntro` can page; the domain and the encoding were left to PS-827 | One row of kind "signing domain (device auth key)", `pigeon.linking-confirm.v1` (25 bytes), a line of `DEVICE_AUTH_SIGNING_DOMAINS` in `crates/proto/src/signing_domains.rs` | 2.3 [A4] |
| Prefix rules | Prefix-free against every registered string: it shares `pigeon.linking-c` with `pigeon.linking-close.v1` and differs at byte 16 (`o` against `l`); it differs from `pigeon.intro-read.v1` at byte 7. The registry tests prove it | `crates/proto/src/signing_domains.rs` |
| One value, one encoding | Node-bound layout of the other temporary-key proofs, then the queue key, the nonce, a one-byte count and the names, each 32 bytes in strictly ascending order (the type `IntroBlobNames` refuses any other list), so a set of names has one encoding | ADR 0025 §2.8.3; `crates/proto/src/mailbox_v1/confirm_statement.rs` |

### 2026-11-01 — A30 (card PS-864, CE-PS864; security-lead reviews the construction)

Changes are marked `[A30]` in the text (2.3 [A4], two rows). No existing label, vector or format changes. Both strings
are in the code, so neither is in `DESIGNED_NOT_YET_IN_CODE`. User decision 2026-11-01, option A of SL-HOLD863: a write
key read from a grant is its own type, `ReceivedWriteKey`, never a `MailboxWriteKey` (ADR 0021 section 2.5). It is sealed
under its own kind.

| Point | Resolution | Where |
|---|---|---|
| A write key read from a grant holds any 32 bytes its granter chose; sealed under the label of `WK` the record would open as an own write key, a route from network bytes to a sealable `MailboxWriteKey` (CE-PS741 Q2) | One row of kind "AEAD associated data", `pigeon.store.received-write-key.v1` (34 bytes), the layout of [A23]: record `u8 version \|\| nonce (12) \|\| ciphertext of the 32-byte scalar \|\| tag (16)` (61 bytes), AAD `label \|\| version \|\| mailbox id (32) \|\| public half (33)` (100 bytes). A sealed received key does not open as an own key, nor the reverse, under one root key, mailbox id and public half | 2.3 [A4]; `crates/crypto/src/local_protection/mailbox_key_wrap/received.rs` |
| The seal nonce | Hedged from the first version, as [A23]: one row of kind "HKDF info", `pigeon.random.received-write-key-nonce.v1` (41 bytes), `S = HK`, `X = the 32-byte scalar`, context `u16 BE len(AAD) \|\| AAD`. Inventory row 30 of ADR 0013. The scalar is chosen by the granter: that does not weaken the nonce, because `HK` and `R` stay secret and a repeated `R` with the same scalar and AAD gives the same nonce only over the same plaintext | 2.3 [A4]; `crates/crypto/src/random.rs`; ADR 0013 row 30 |
| Prefix rules | Prefix-free against every registered string: `pigeon.store.received-write-key.v1` differs from every other `pigeon.store.` string at byte 13; `pigeon.random.received-write-key-nonce.v1` differs from every other `pigeon.random.` string at byte 16 at the latest (`rec` against `ren` of `pigeon.random.rendezvous-nonce.v1`, `ro` of `pigeon.random.root-key.v1`). The registry tests prove it | `crates/proto/src/signing_domains.rs` |
| Known answers | Row `received-write-key-nonce` of `crates/crypto/tests/vectors/hedge_kat.txt`, computed by `hedge_kat_openssl.sh` with OpenSSL (ADR 0013 section 3.8.2); rows `received-nonce` and `received-record` of `crates/crypto/tests/vectors/mailbox_key_wrap.txt`, computed by `mailbox_key_wrap_oracle.mjs` | `crates/crypto/src/local_protection/mailbox_key_wrap/tests.rs` |
| SL-PS750 F2: the resolution of [A25] said `DeviceAuthKey::generate` stays OS only | Corrected in place to ADR 0013 row 9 as amended by PS-750: `DeviceAuthKey` is built only by `generate_hedged` and `open_sealed`; the OS-only keys are `TemporaryDeviceAuthKey::generate` and `DeviceAuthPublicKey::stand_in` | section 9, the row of ADR 0013 row 9 |
