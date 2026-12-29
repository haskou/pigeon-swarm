<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0001 — Seed format and identity derivation

- Status: **Accepted**
- Scope: the values and rules of the seed, the identity key and the `AccountId` are in this ADR: seed format and typed input (2.1.2), derivations and known answers (2.4.1), the seed API (2.5.1), recovery (2.5.2), the rules on secret types (2.7.1), the invariants on secrets (2.7.2), the pin (2.8.1), `AccountId` (2.9.1), the device fingerprint (2.10.1), the safety number (2.11.1) and the registry of `pigeon.` strings (2.3.1). Devices and their linking are in [ADR 0025](0025-device-linking-bundle.md). Invariants 6 and 7 on secrets (screen capture and the secret fields of the UI) are rules 36 and 16 of the [desktop client](../security/desktop-client.md), built there for the screens that exist; on Linux no mechanism keeps a window out of a capture. No other client with a window is built.
- Related: ADR 0002 and ADR 0008 (local protection strings), ADR 0004 (crate graph), ADR 0011 (identity signing domains), ADR 0012 (Kyber prekey), ADR 0013 (randomness), ADR 0014 (identity record keys), ADR 0019 (history key sub-keys); threat model `docs/security/threat-model.md`.
- Custom constructions: **yes**, for security review: the prefixed hash of the `AccountId` (2.9), the truncated device fingerprint (2.10) and the choice of the safety number parameters (2.11). No new primitive: libsignal, `hkdf` and `sha2` only.
- Evidence: spike S2 (code not in the public tree: `kat.py` computes the vectors outside libsignal; its tests compare them with libsignal and `hkdf`).

## 1. Context

The design fixed that the identity is an `IdentityKeyPair` derived from the recovery seed, in libsignal's `AccountEntropyPool` format. It left open what the HKDF input bytes are, the salt, the label of the history key, how typed recovery input is normalized, and how to handle the libsignal types that hold secrets. Whatever is chosen is **frozen the day the first account exists**: changing the input keying material, the salt, a label or the normalization rule changes every identity (or makes a typed seed derive another account), and an account has no backup of its identity (section 2.5.2), so it is account loss.

Facts established by S2 and re-read at libsignal commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (tag `v0.105.4`):

- `AccountEntropyPool` is 64 bytes, alphabet `0123456789abcdefghijklmnopqrstuvwxyz` (36 symbols, 330.9 bits), field private, no accessor (`rust/account-keys/src/lib.rs` l.29-37). It is neither `Clone` nor `Copy`, has no `Drop` or `Zeroize`, and **both `Display` (l.140) and `Debug` (l.148) print the secret**. Its parse error echoes the offending character (`InvalidCharacter(char)`, l.155-158, l.169, l.188-191).
- libsignal derives from the pool only with `Hkdf::<Sha256>::new(None, &pool_ascii_bytes)` and its own infos `20240801_SIGNAL_SVR_MASTER_KEY` (l.45-48) and `20240801_SIGNAL_BACKUP_KEY` (`backup.rs`). It never derives an identity from it.
- `PrivateKey::deserialize(&[u8])` takes exactly 32 bytes and clamps them (`rust/core/src/curve.rs` l.242-251). `PrivateKey` is `#[derive(Clone, Copy, Eq, PartialEq)]` (l.236) over a derived-`PartialEq` `[u8; 32]` (l.231-234), so `==` is not constant-time. `PrivateKey::serialize()` returns an unwiped `Vec<u8>` (l.253). `IdentityKeyPair` is `#[derive(Copy, Clone)]` (`rust/protocol/src/identity_key.rs` l.110-115), built from a private key with `TryFrom<PrivateKey>` (l.194). None of them zeroizes.
- Pigeon's own secret-type rules (section 2.7.2 item 3): no `Serialize`, `Debug` or `Display`; zeroize on drop.

## 2. Decision

Each section 2.1 to 2.11 says why its group of rules has its form, and the rules with every value are in the sub-sections 2.x.y below it; 2.2 has none (its values are in 2.1.2), the derivation and labels of 2.3 are in 2.4.1 (2.3.1 holds the registry only), 2.12 and 2.13 hold the reasoning of two `crates/platform` modules for the invariants of 2.7.2, 2.14 holds the dated decision rows, and 2.15 holds the self-test at start. The numbers 2.1 to 2.15 and the rule numbers of 2.7 are cited elsewhere and stay stable.

### 2.1 The seed is 64 ASCII bytes of `[0-9a-z]`

It is the format of libsignal's `AccountEntropyPool`, so a Signal-style string is a valid Pigeon seed and the reverse, and no new format has to be reviewed. It is the only form that is stored, transferred or hashed; display grouping is a UI choice and the canonical form never has separators.

#### 2.1.1 What is frozen, and the identity, the seed and the `AccountId`

Everything here is **frozen the day the first account exists**: a change of the input keying material, the salt, a label or the normalization rule changes every identity, or makes a typed seed derive another account, and an account has no backup of its identity (section 2.5.2), so it is account loss. Custom constructions, marked for security review: the `AccountId` prefixed hash (section 2.9.1), the device fingerprint (section 2.10.1) and the safety number parameters (section 2.11.1). The three custom constructions use libsignal, `hkdf` and `sha2` only; the other primitives that the strings of section 2.3.1 separate are fixed by their own sections.

- The identity is a libsignal `IdentityKeyPair`, **derived from the recovery seed**. All the devices of the account share it, as in Signal.
- The seed uses libsignal's `AccountEntropyPool` format (64 characters, ≥256 bits). Derivation: `HKDF-SHA256(seed, info="pigeon.identity.v1")` → 32 bytes → libsignal `PrivateKey`; the input keying material is the 64 ASCII bytes of the seed and there is no salt (section 2.4.1).
- The post-quantum identity key is an ML-DSA-87 key (FIPS 204) derived from the same seed: ξ = `HKDF-SHA256(seed, info="pigeon.identity-pq.v2")` → 32 bytes, the seed of FIPS 204 key generation (section 2.4.1, [ADR 0012 section 10.6](0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)). Its public key is 2 592 bytes. The two identity keys, the classical one and the ML-DSA-87 one, are the **identity key set** of the account.
- `AccountId` = hash of the identity key set: it commits to both keys. There is no phone number and no email. The account does not belong to any node.
  - The hash is fixed by section 2.9.1: `AccountId = SHA-256("pigeon.account-id.v2" || identity_public_key || 0x87 || pq_key_hash)` (a fixed 86-byte input, 32 bytes out, never truncated) with `pq_key_hash = SHA-256("pigeon.identity-pq-key-hash.v1" || 0x87 || ml_dsa_87_public_key)` (a fixed 2 623-byte input, 32 bytes out); `0x87` is the kind byte of the ML-DSA-87 key. Both keys are validated canonical first: the classical one is exactly 33 bytes, type byte `0x05`, canonical encoding; the ML-DSA-87 one is exactly 2 592 bytes, the one length and encoding of the FIPS 204 public key (so one key has one encoding). A non-canonical key is rejected, never normalized. No function computes an `AccountId` from the classical key alone.
  - **One classical key can belong to many `AccountId`s** (another ML-DSA-87 key is another account). So no check trusts that "the key hashes to the address": every place that needs the keys of an account looks up the verified identity key set of that `AccountId` (`AccountKeys`, [ADR 0011 section 2.6.4, "Which keys verify, the identity conflict, the version rule"](0011-identity-signing-domains.md#which-keys-verify-the-identity-conflict-the-version-rule)) and refuses an account it holds none for. The own `AccountId` comes only from the key pair derived from the own seed.
  - The temporary identity of the linking QR ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps) step 1) is classical only and is not an `AccountId`: it has its own identifier type with the v1 formula `SHA-256("pigeon.account-id.v1" || identity_public_key)`, which cannot be converted into an `AccountId` and cannot be passed where one is expected (section 2.9.1).

#### 2.1.2 The seed: canonical form and typed input

**Canonical form.** The canonical seed is exactly **64 ASCII bytes, each in `[0-9a-z]`**: the format of libsignal's `AccountEntropyPool` (alphabet `0123456789abcdefghijklmnopqrstuvwxyz`, 36 symbols, 330.9 bits), so a Signal-style pool string is a valid Pigeon seed and the reverse. It is the only form that is stored, transferred (device linking, [ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps)) and hashed. What a human sees is the 80-character checked text of section 2.5.1 (16 groups of 4 characters, each followed by its check letter); how it is laid out on screen is a UI choice. The canonical form never contains separators or check letters.

**Typed or pasted input.** One parser in `crates/crypto` reads human-entered seeds; it reads the input left to right, one Unicode scalar value at a time:

| Input character | Action |
|---|---|
| `0`-`9`, `a`-`z` | kept |
| `A`-`Z` | ASCII-lowercased, kept |
| separators: U+0020 space, U+0009 tab, U+000A LF, U+000D CR, U+00A0 no-break space, U+002D `-`, U+2010 to U+2015 (the Unicode hyphens and dashes) | skipped, do not count |
| anything else (including `_ . , /`, zero-width characters, fullwidth letters, U+212A Kelvin sign, U+0130, accents, NUL) | **rejected**: `InvalidCharacter { index }` |

The reader streams into an 80-byte zeroizing buffer and stops at the 81st kept character with `TooLong`; it never truncates. Then the **exact number of kept characters** decides, with one arm per row:

| Kept characters | Result |
|---|---|
| 0 to 63 | `TooShort` |
| 64 | the canonical seed (no check letters) |
| 65 to 79 | `SeedError::BetweenForms`: a variant with no field, so no count and no character |
| 80 | every group's check letter is verified (below); then the canonical seed, the 64 data characters |
| more than 80 | `TooLong` |

There is no truncation, padding, trimming of "extra" characters, or checksum-based correction: a wrong letter is refused, never corrected, and a count between the two forms is never read as the first 64 characters. The first error wins, left to right: a rejected character after the 64th is `InvalidCharacter`, as it is before it. `index` is the 0-based character index in the original input and reveals nothing about the seed.

**Check letters (section 2.14, "Seed check letters").** The 64-character form stays valid. It is the canonical seed (the HKDF input, the provisioning form and a libsignal pool string, section 2.4.1), the letters are a public function of its 64 characters, so requiring them would add no security and could only lock out a user who did not write them down. The two typed forms are not one value with two meanings: each seed has exactly one 64-character form and one valid 80-character form, told apart by the exact count, and both give the same canonical bytes.

- **Layout of the 80-character form.** Kept character `5g + i` (`i` in 0 to 3) is data character `i` of group `g` (`g` in 0 to 15), and kept character `5g + 4` is the check letter of group `g`. Separators are skipped anywhere, as above. The canonical seed is the 64 data characters in order; the letters are not part of it.
- **The letter.** The alphabet is `0123456789abcdefghijklmnopqrstuvwxyz`, values 0 to 35 (the order of the ISO 7064 alphabet `0-9` then `A-Z`). The check letter of group `g` with data `c1 c2 c3 c4` is the ISO/IEC 7064 MOD 37,36 (hybrid system) check character of the 5-symbol string `alphabet[g] c1 c2 c3 c4`. Over symbol values `v1 .. vn`: `p = 36`; for each `v`: `s = (p + v) mod 36`, and `s = 36` if `s = 0`, then `p = (2 s) mod 37`; the check value is `(37 - p) mod 36`. The group index is the first symbol, so a group written in another slot fails its own check. The letters are an error-detecting code, not a cryptographic function.
- **Published vector.** The IFPI GRid Standard v2.1 example `A1-2425G-ABC1234002-M` has ISO 7064 MOD 37,36 check `M` over `A12425GABC1234002` (the same vector is in the python-stdnum doctest of `mod_37_36`); in the alphabet above the string is `a12425gabc1234002` and the letter is `m`. Any ISO 7064 implementation is an oracle for the formula; `crates/crypto` tests it with this vector, and `crates/crypto/tests/vectors/seed_check_letters_oracle.py` recomputes the vectors below with the recurrence alone.
- **Failure.** Exactly 80 kept characters with a failing letter give `CheckMismatch { groups }`. `groups` is a `pigeon_crypto::seed::SeedGroups` (a `Copy` set over a `u16` bitmask, defined in `seed`, not in `error`). `SeedGroups::indexes()` counts the groups from 0, as everywhere in this section, while its `Display` counts from 1, as a person reads the groups (group index 0 prints as `1`). Every group is checked, with no early exit. The error carries numbers only: never a character of the input and never the expected letter.
- **Order.** The letters are checked inside `Seed::parse_typed`, before any `Seed` exists, so before any HKDF and before any network call. The cost is one pass over at most 80 kept characters and 16 groups of 5 integer steps. Every human path (recovery in the SDK and the CLI, the bindings, the client, the paper-copy check of section 2.5.2) goes through this one parser.
- **What the letters catch.** Every single substituted character in a group or in its letter is refused (tested exhaustively on the vectors below); a group in another slot is refused; a swap of two adjacent characters of a group passes about 1 time in 600, and two substituted characters in one group about 1 time in 35. A random wrong 80-character text passes all 16 letters with probability 36^-16 (2^-82.7). What the letters miss, recovery still catches by the `IdentityDoc` of the derived account (section 2.5.2).
- **The letters are seed material.** Each is a function of the seed, so the 16 together leak at most 82.7 of its 330.9 bits. They leave `crates/crypto` only inside the one-time display text (section 2.5.1), and are never stored, logged, traced, put in an error, hashed or signed. A partial copy that lacks a group normally lacks its letter too, because the letter is written next to its group. The canonical form of every hashed or signed input is unchanged.

**What the parser must not do** (each would alias different seeds or hide an error):

1. **No confusable folding.** `0`/`o` and `1`/`l` are all in the alphabet, so they are different seeds.
2. **ASCII case mapping only**, never Unicode `to_lowercase` (U+212A would become `k`, U+0130 expands to two characters).
3. **No NFKC or NFKD.** A fullwidth form is rejected, not accepted.
4. **The error never contains the offending character.**

**Compatibility rule for the separator set.** The set of skipped separators is part of the frozen format, because a user may have written the seed down with any of them.

- **Widening is allowed.** A separator that was `InvalidCharacter` becomes skipped: every input accepted before still yields the same canonical seed. A new separator is never a character of `[0-9A-Za-z]` and never changes what is kept. A widening edits this table and the literal of the pinning test in the same change, and it passes a security review.
- **Narrowing is never allowed.** Removing a separator would make a seed that someone wrote down with it unreadable. Moving a skipped character to "rejected", or the reverse for a kept character, is a breaking change.
- **The pinned list has 12 scalars:** U+0020, U+0009, U+000A, U+000D, U+00A0, U+002D, U+2010, U+2011, U+2012, U+2013, U+2014, U+2015. `separator_set_is_pinned` holds the list as a literal and asserts that every listed scalar is skipped and not counted; this assertion is only ever extended.
- **The test covers the whole classification.** `normalizer_classification_is_pinned` holds as literals KEPT (36: `0-9`, `a-z`), KEPT-LOWERCASED (26: `A-Z`, each pair listed, not computed with `to_ascii_lowercase`, so a wrong mapping cannot cancel itself), SKIPPED (12: the list above) and REJECTED (every other scalar). It probes the real parser over all 1 112 064 Unicode scalar values (U+0000 to U+10FFFF without the surrogate range) with `probe(c) = parse_typed(first 63 characters of vector 1 + c)`: KEPT gives `Ok` with the 64th character equal to `c`; KEPT-LOWERCASED gives `Ok` with the listed lowercase letter; SKIPPED gives `TooShort`; REJECTED gives `InvalidCharacter { index: 63 }`. The classes are disjoint and their union is checked; the sizes are asserted as numbers (36 / 26 / 12 / 1 111 990 rejected = 1 112 064 - 74).
- **Edits that are allowed, with a change of this section:** REJECTED to SKIPPED only. Never allowed: any move out of KEPT, KEPT-LOWERCASED or SKIPPED, and any move of a scalar into KEPT or KEPT-LOWERCASED.
- The test runs in the normal `cargo test` of `crates/crypto` (about 1.1 million short parses, no heap secret beyond the test seed) and is not `#[ignore]`d.

**Properties (tested).** `normalize(canonical) = canonical`; idempotent; every accepted input yields exactly one canonical string; the set of canonical strings accepted equals the set that libsignal's `AccountEntropyPool::from_str` accepts (`normalizer_and_libsignal_agree_on_canonical_strings`: all 256 values of one slot plus lengths 0, 1, 63, 65, 128); this agreement covers the 64-character form only, because libsignal has no 80-character form. The 64-character and the 80-character form of every vector below give the same canonical seed, the same identity keys and the same `AccountId`.

**Seeds from device provisioning** (a libsignal message from another Pigeon device, [ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps), [ADR 0025 section 9.7](0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload)) are parsed **strictly**: exactly 64 canonical bytes, no normalization and no check letters.

**Normalization vectors** (the unit tests of `crates/crypto/src/seed.rs` and `crates/crypto/tests/it/seed_typed_input.rs` check them; V1 is the seed of vector 1 in section 2.4.1):

| Typed input | Result |
|---|---|
| V1 split in 16 groups of 4 joined with space, `-`, `" - "`, U+00A0, U+2010 to U+2015, tab, LF or CRLF | V1 |
| V1 in upper case; or grouped, upper case, with leading spaces and trailing LF | V1 |
| V1 with one `0` replaced by `o` | a different seed (not V1) |
| V1 minus last character; empty string | `TooShort` |
| V1 + one more kept character (65 kept) | `SeedError::BetweenForms` |
| V1 + one more separator | V1 |
| any text of 81 kept characters | `TooLong` (reading stops at the 81st kept character) |
| V1, a space, `a`, `_` | `InvalidCharacter { index: 66 }` (reading goes on past the 64th kept character) |
| the 80-character form of V1 below | V1 |
| the same with one letter, or one data character, changed | `CheckMismatch` naming exactly that group |
| any of `_ . , /`, U+200B, U+FEFF, U+FF21, U+FF41, U+212A, U+0130, `é`, NUL inserted at index 5 | `InvalidCharacter { index: 5 }` |

**Check letter vectors (normative).** V1, V2 and V3 are the seeds of vectors 1 to 3 in section 2.4.1. Each 64-character seed and its 80-character form (4 data characters then the letter, per group) must parse to the same canonical seed. The values were computed with the recurrence above in Python (stdlib only) outside the Rust code, and the recurrence agrees with the python-stdnum recurrence on 20 000 random strings.

```
V1  abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01
    abcdpefghwijkl1mnopqqrstmuvwxzyz01v2345n6789labcdhefgh5ijklsmnopgqrstcuvwxayz012
V2  zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98
    zyxwavutsarqpoonmlk3jihglfedc4ba98i7654w32109zyxwnvuts2rqpognmlkujihgdfedcvba98a
V3  0000000000000000000000000000000000000000000000000000000000000000
    0000w000050000a0000f0000k0000p0000u0000z00003000080000d0000i0000n0000s0000x00001
```

In V1 the data `abcd` of group 0 gets the letter `p` and the same data in group 9 gets `h`: the letter depends on the slot. The files are `crates/crypto/tests/vectors/seed_check_letters.txt` and its oracle; their values are the three blocks above, and a change of either is a change of this section.

### 2.2 Typed or pasted input is normalized by one parser

One parser in `crates/crypto` reads human-entered seeds, so the rule exists in one place. The table of what is kept, skipped and rejected is closed: everything not listed is rejected loudly.

- **No confusable folding.** `0`/`o` and `1`/`l` are all in the alphabet, so folding `o` to `0` would make a valid seed unreachable. (A typo that stays inside the alphabet is not an error either; see section 3.)
- **ASCII case mapping only.** Unicode `to_lowercase` maps U+212A to `k` and expands U+0130 to two characters.
- **No NFKC or NFKD.** It would need a Unicode-normalization dependency and silently accept fullwidth forms. Rejecting loudly costs the user one retype; accepting wrongly is not recoverable to debug.
- **The error never contains the offending character** (libsignal's does). `index` is a position in the input and reveals nothing about the seed.
- **The separator set is frozen like the rest.** A user may have written the seed down with any listed separator. Widening is backward compatible (a former error becomes an accepted input and every input accepted before still yields the same seed); narrowing would make a written-down seed unreadable, which is account loss. The pinning tests hold the whole classification over every Unicode scalar value, not only the separators: pinning only the separators would let a change that moves a scalar between kept and rejected (for example accepting a fullwidth letter, or rejecting a digit) pass unnoticed.
- **Provisioning is strict.** A seed that arrives from another Pigeon device is exactly 64 canonical bytes, with no normalization: nothing a human typed is in that path.
- **One check letter per display group, outside the 64 characters.** A typo inside the alphabet is otherwise a valid seed of another, empty account (section 3). The letter catches it on the typed text alone, before any derivation and before any network call, and names the group to look at; the hint compares the text with itself, never with a stored seed. ISO/IEC 7064 MOD 37,36 is a published standard over the same 36 symbols, so any implementation of it is an oracle and no construction of our own has to be reviewed; it refuses every single substitution. The group index is fed before the 4 characters, so a group written in another slot fails too. The letters stay outside the canonical form, so the HKDF input, the `AccountId` and the libsignal format do not change, and a letter is never hashed or signed.
- **Both typed forms are accepted, told apart by the exact count.** The letters are a function of the 64 characters and add no secret, so making them mandatory would add no security and could only lock out a user who did not write them down, which cannot be undone. Each seed has one 64-character form and one valid 80-character form, and both give the same bytes. A count between the two is refused, never truncated, because reading a longer input as a shorter seed would give two spellings of one value, or a wrong seed in silence. A wrong letter is refused, never corrected: correcting would turn the check into a guess.

### 2.3 Derivation, labels and the registry of strings

- **IKM = the ASCII string.** It mirrors libsignal's own calls, needs no base-36 big-integer code (no hand-written arithmetic to get wrong), and every device reproduces it from the typed string. The 512 input bits carry 330.9 bits of entropy; the 256-bit outputs are below that.
- **No salt.** The IKM is uniform random with more entropy than the output (RFC 5869 §3.1: a salt is optional when the IKM is already strong). A random salt would have to be stored and would break "recover from the seed alone". A constant salt adds nothing: domain separation is the job of `info`.
- **32-byte output**, because `PrivateKey::deserialize` requires exactly 32 bytes and every 32-byte value is a valid key after clamping, so there is no rejection loop.
- **The seed is persisted, not the clamped scalar**, because `PrivateKey::serialize()` returns the clamped scalar, which is not the HKDF output.
- **Labels never repeat libsignal's.** Distinct `info` strings give independent outputs from the same IKM (RFC 5869 §3.2), which also keeps Pigeon's keys independent of anything Signal derives from the same pool.
- **`HistoryKey` is a root.** Using it directly as an AEAD key for more than one purpose would tie two uses to one key, so sub-keys come from it with HKDF-Expand and new infos. Identity key and history key are independent, but both follow from the seed: a device that holds the seed holds both, by design.

**Why one registry of every `pigeon.` string** (section 2.3.1). A signed message is `domain || fields` and the domain carries no length. If one domain were a prefix of another, every message signed for the longer one would also start with the shorter, and the domain would no longer say which purpose a signature was made for. The registry makes the set prefix-free, keeps every string distinct across kinds, and is checked against the code, so a new purpose cannot take a name that collides with an existing one. A purpose goes from `.v9` to a new name, never to `.v10`, because `.v1` is a prefix of `.v10`.

- **Identity-key domains start with a byte that is no libsignal key type.** The identity key also signs libsignal prekeys, whose signed message is a serialized public key starting with its type byte. Keeping the first byte of every identity-key domain out of that set means no signed record is read as a key and no key signature as a record. The set is a deny set and stays as long as libsignal can parse a key that starts with the byte, whatever Pigeon generates.
- **The identity key and the device auth key are checked prefix-free against each other**, although a signature by one never verifies under the other: it costs nothing and keeps holding if a future design lets one key sign both kinds of message.
- **The node network key** also signs libp2p's own messages, so its domains are checked against every libp2p signing prefix.
- **Strings fixed before they are coded are registered at once**, and a test fails the day the code defines one without taking it off the designed list. Registering early keeps any other work from taking a prefix-related or equal name meanwhile. A retired string stays registered: old signatures exist, and the name must never be reused for another purpose.
- **Records sealed under the root key** use AES-256-GCM with a hedged nonce of their own domain. The kind is the label, and the AAD binds the identifiers (account, mailbox, registration version, public half), so a record moved to another owner, or opened as another kind, fails the tag. The nonce is hedged so that a generator that repeats a value does not repeat a nonce under the root key; a virtual machine resumed twice still repeats the process context (ADR 0013 R4).
- **OS-only keys are never a `DeviceAuthKey`.** A key made with no profile unlocked is a temporary linking key or a stand-in public key (ADR 0013 row 9).

#### 2.3.1 The registry of every `pigeon.` string (tag [A4])

The rows below are the one registry table (it sits between its two markers; there is no other copy). `crates/proto/src/signing_domains/adr_table.rs` reads it from this file.

The registry lists, side by side, every `pigeon.` string of every kind. The HKDF labels of section 2.4.1 are one kind; the others are the prefix of the `AccountId` hash (section 2.9.1) and the domain-separation prefixes of the messages signed with the **device auth key** (`crates/crypto/src/device_auth.rs`, `XEdDSA`, [ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps)). It also lists:

- the signing domains of the **account identity key**: the records signed by the identity key (`HandleEntry`, [ADR 0030 section 1](0030-usernames.md#1-what-a-username-is-as-built); `IdentityDoc`, `DeviceList`, `Profile`, the governance-log operation, the MLS binding certificate; ADR 0011 maps each record to its domain, and [ADR 0011 section 2.2](0011-identity-signing-domains.md#22-records-and-their-domains) lists them), and the hash prefixes of the username index keys ([ADR 0030 section 1](0030-usernames.md#1-what-a-username-is-as-built));
- the local-protection strings ([ADR 0002 section 2.6.1](0002-password-kdf.md#261-combining-password-and-factor-hkdf-labels), [ADR 0008 section 2.8](0008-keystore-second-factor.md#28-kinds-constructions-and-labels-one-construction-per-kind) and [ADR 0008 section 2.9](0008-keystore-second-factor.md#29-unlock-modes-header-and-aad-no-silent-downgrade)): the unlock and factor HKDF infos, the RFC 9380 `hash_to_curve` DSTs of the factor peer points (kind "hash-to-curve DST") and the fixed messages that a TPM key MACs or signs (kind "hardware input");
- the purpose strings at the start of the associated data of an AEAD under the root key (kind "AEAD associated data"; records below);
- the strings of the sealed rendezvous record of a private network (ADR 0010 §2.3): three HKDF infos under the network key, the hedged nonce domain, and the envelope domain signed with a node's per-network libp2p key (kind "signing domain (node network key)", rules below);
- the strings of the mailbox write permission ([ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules)): two hash prefixes, two HKDF infos, one signing domain of the device auth key and, in two kinds, the domains signed with the mailbox key and with the mailbox write key (rules below); two domains are marked retired.

A row whose "Defined in" cell starts with "not yet in code" is fixed by the design but not yet written in the code (rules below). HKDF infos, hash-to-curve DSTs, hardware inputs and AEAD associated data may have more than one dot-separated segment before the version, `pigeon.<segment>(.<segment>)*.v<N>` ([ADR 0002 section 2.6.1](0002-password-kdf.md#261-combining-password-and-factor-hkdf-labels) writes `pigeon.<purpose>[.<mode>].v<N>`); a signing domain of any key and a hash prefix keep the one-purpose form `pigeon.<purpose>.v<N>` (both are prefixes of variable data), and signing domains keep their prefix rules below. Tests: `every_registered_string_follows_the_label_form` (per kind, through `follows_the_form_of_its_kind`), with the planted-bug controls `a_signing_domain_or_hash_prefix_may_not_use_the_segmented_form` and `malformed_segmented_labels_are_refused`.

`crates/proto/src/signing_domains/adr_table.rs` checks this table against the code (`the_spec_registry_matches_the_code`, `the_spec_marks_exactly_the_designed_strings_as_not_yet_in_code`): it reads the rows between the two marker comments, which appear once in this ADR. Its parse contract: header and `|---|` lines first, then rows whose first cell is a backticked `pigeon.` string, whose second cell is the byte count, whose third is a kind of the code, and whose "Defined in" cell starts with `not yet in code` for exactly the designed strings.

The "Use" column says what a string is for and cites the section that owns its layout; it does not repeat the layout. Five rows keep a layout because no other section owns it: the two retired mailbox proofs and the AAD of the wrapped device auth key, the sealed private prekeys and the sealed seed (see "Records sealed under the root key" below).

<!-- pigeon-string-registry:start -->
| String | Bytes | Kind | Input it separates | Defined in | Use |
|---|---|---|---|---|---|
| `pigeon.identity.v1` | 18 | HKDF info | HKDF of the seed | `crates/crypto-primitives/src/seed.rs`, `IDENTITY_LABEL` | Account identity key (section 2.4.1) |
| `pigeon.identity-pq.v2` | 21 | HKDF info | HKDF of the seed | `crates/crypto-primitives/src/seed.rs`, `IDENTITY_PQ_LABEL` | **[A12]** Seed ξ of the ML-DSA-87 identity key of the dual signatures (ADR 0012 section 10.6, section 2.4.1) |
| `pigeon.identity-pq.v1` | 21 | HKDF info | HKDF of the seed | not yet in code (withdrawn, never derived again) | **[A12] Withdrawn**: seed ξ of the ML-DSA-65 identity key, which `pigeon.identity-pq.v2` replaces (section 2.4.1); the string stays registered so no other purpose takes it |
| `pigeon.history.v1` | 17 | HKDF info | HKDF of the seed | `crates/crypto-primitives/src/seed.rs`, `HISTORY_V1_LABEL` (mapped for key version 1 by `root_derive` in `crates/crypto/src/history/keys.rs`) | `HistoryKey` (section 2.4.1) |
| `pigeon.history.object-key.v1` | 28 | HKDF info | HKDF-Expand of `HistoryKey` (PRK), `info = label \|\| 0x00 \|\| header (35)` | `crates/crypto-primitives/src/seed.rs`, `OBJECT_KEY_LABEL` | **[A16]** Per-object key of an encrypted history object (ADR 0019 §2.3) |
| `pigeon.account-id.v2` | 20 | hash prefix | SHA-256 of the identity public key (33), the kind byte `0x87` and `pq_key_hash` (32) | `crates/crypto/src/account.rs`, `ACCOUNT_ID_PREFIX` | `AccountId` (section 2.9.1) |
| `pigeon.identity-pq-key-hash.v1` | 30 | hash prefix | SHA-256 of the kind byte `0x87` and the ML-DSA-87 identity public key (2 592) | `crates/crypto/src/account.rs`, `PQ_KEY_HASH_PREFIX` | `pq_key_hash`, the half of the `AccountId` input that commits to the PQ identity key (section 2.9.1) |
| `pigeon.account-id.v1` | 20 | hash prefix | SHA-256 of the identity public key of a linking temporary identity | `crates/crypto/src/identity_records/linking_bundle/temporary_id.rs`, `TEMPORARY_ID_PREFIX` | Linking temporary id (section 2.9.1, ADR 0025); never an `AccountId` |
| `pigeon.device-address.v1` | 24 | hash prefix | SHA-256 of a device authentication public key (33 bytes, canonical) | `crates/crypto/src/address.rs`, `DEVICE_ADDRESS_PREFIX` | **[A13]** Device part of a libsignal address name, so a reused device id is a new address (ADR 0011 section 2.6.4 ("The device address")) |
| `pigeon.device-fingerprint.v1` | 28 | hash prefix | SHA-256 of a device authentication public key (33 bytes, canonical) | `crates/crypto/src/device_fingerprint.rs`, `DEVICE_FINGERPRINT_PREFIX` | **[A28]** Short device fingerprint, display only (section 2.10.1; ADR 0027 §2.4) |
| `pigeon.admission-token.v1` | 25 | hash prefix | SHA-256 of an admission token (32 random bytes) | `crates/crypto/src/admission_token.rs`, `ADMISSION_TOKEN_PREFIX` | Stored form of a single-use admission token of a node (ADR 0021 section 2.3.1); the token itself is never stored |
| `pigeon.mailbox-get.v1` | 21 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/challenge.rs`, `GET_PROOF_DOMAIN` | `Get` proof: `"pigeon.mailbox-get.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| mailbox_id (32) \|\| nonce (32)` **[A21] Retired** (ADR 0021 section 2.9.1): stays registered, because old signatures exist, and is never signed again: no code path signs it (the constant stays only to keep the string registered) |
| `pigeon.mailbox-register.v1` | 26 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/challenge.rs`, `REGISTER_PROOF_DOMAIN` | `Register` proof of possession: `"pigeon.mailbox-register.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| mailbox_id (32) \|\| public_key (33) \|\| nonce (32)` **[A21] Retired** (ADR 0021 section 2.9.1): stays registered, because old signatures exist, and is never signed again: no code path signs it (the constant stays only to keep the string registered) |
| `pigeon.device-bundle.v1` | 23 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/directory.rs`, `DEVICE_BUNDLE_DOMAIN` | **[A14]** Static part of a device bundle (ADR 0014 section 2.6) |
| `pigeon.prekey-batch.v1` | 22 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/directory.rs`, `PREKEY_BATCH_DOMAIN` | **[A14]** Batch of one-time prekeys, bound to one node (ADR 0014 section 2.6) |
| `pigeon.session-binding.v1` | 25 | signing domain (device auth key) | `XEdDSA` signature by the device auth key of the initiator of a session | `crates/proto/src/session_binding.rs`, `SESSION_BINDING_DOMAIN` | **[A20] [A22]** CB1 session binding; the verifier rebuilds it and never parses it (ADR 0011 section 2.6.5 ("The bound reply session CB1")) |
| `pigeon.mailbox-id.v1` | 20 | hash prefix | SHA-256 of a mailbox public key (33 bytes, canonical) | `crates/crypto/src/mailbox_key.rs`, `MAILBOX_ID_PREFIX` | **[A21]** Mailbox id, computed only from a validated canonical key (ADR 0021 section 2.1.1) |
| `pigeon.intro-queue-key.v1` | 25 | hash prefix | SHA-256 of an `AccountId` and a device id | `crates/crypto/src/intro_queue_key.rs`, `INTRO_QUEUE_KEY_PREFIX` (carrier type `IntroQueueKey` in `crates/proto/src/mailbox_v1/identifiers.rs`) | **[A21]** Intro queue key and challenge subject; also the temporary identity of linking (ADR 0021 section 2.7.1) |
| `pigeon.node-peerid-pow.v1` | 25 | hash prefix | SHA-256 of a version byte, a node public key (32 bytes, canonical) and a nonce (8 bytes) | `crates/crypto/src/node_pow.rs`, `LABEL` | Proof of work in the `PeerId` of a node of the public network: the first `d` bits of the digest are zero (ADR 0034 sections 2.1 and 2.3); a hash label, not a signing domain |
| `pigeon.object-manifest.v1` | 25 | hash prefix | BLAKE3-256 of an object manifest (42 bytes) | `crates/crypto/src/object_blocks.rs`, `OBJECT_MANIFEST_PREFIX` | Object root of the data plane (ADR 0009 section 2.1); a hash prefix, not a signing domain |
| `pigeon.mailbox-keys.v1` | 22 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_KEYS_DOMAIN` | **[A21]** Registration record: binds a mailbox id to its read key and its current write key, signed by `MK` (ADR 0021 section 2.3.1) |
| `pigeon.mailbox-read.v1` | 22 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_READ_DOMAIN` | **[A21]** Read proof of `Get` over a read challenge (ADR 0021 section 2.4.1) |
| `pigeon.mailbox-confirm.v1` | 25 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK`, not node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_CONFIRM_DOMAIN` | **[A32]** Confirm of processed mailbox blobs; self-certifying, no nonce (ADR 0021 section 2.8.1; fields built by `mailbox_confirm_signed_fields`) |
| `pigeon.mailbox-notify.v1` | 24 | signing domain (mailbox key) | `XEdDSA` signature by the mailbox key `MK`, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_NOTIFY_DOMAIN` | Subscribe proof of `/pigeon/mailbox-notify/1` over the nonce of one notify stream: `"pigeon.mailbox-notify.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| mailbox_id (32) \|\| nonce (32)` ([ADR 0036 rule 3](0036-mailbox-new-message-notice.md#22-the-rules)) |
| `pigeon.mailbox-put.v1` | 21 | signing domain (mailbox write key) | `XEdDSA` signature by the mailbox write key `WK` | `crates/proto/src/mailbox_v1/domains.rs`, `MAILBOX_PUT_DOMAIN` | **[A21]** Write proof of `Put` (ADR 0021 section 2.5.1) |
| `pigeon.intro-read.v1` | 20 | signing domain (device auth key) | `XEdDSA` signature by the device auth key | `crates/proto/src/mailbox_v1/domains.rs`, `INTRO_READ_DOMAIN` | **[A21]** Intro-queue read proof (ADR 0021 section 2.7.1), by the active device key or, for linking, the temporary bundle's device key |
| `pigeon.linking-bundle.v1` | 24 | signing domain (identity key) | `XEdDSA` signature by a temporary identity key of device linking | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_BUNDLE_DOMAIN` | Linking bundle (ADR 0025 section 9.2) |
| `pigeon.linking-fingerprint.v1` | 29 | hash prefix | SHA-256 of a 1 881-byte linking bundle | `crates/crypto/src/identity_records/linking_bundle/fingerprint.rs`, `LINKING_FINGERPRINT_PREFIX` | Fingerprint of the linking code (ADR 0025 section 9.3) |
| `pigeon.linking-close.v1` | 23 | signing domain (device auth key) | `XEdDSA` signature by a temporary device key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_CLOSE_DOMAIN` | Close proof (ADR 0025 section 9.5) |
| `pigeon.linking-confirm.v1` | 25 | signing domain (device auth key) | `XEdDSA` signature by a temporary device key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `LINKING_CONFIRM_DOMAIN` | **[A29]** Confirm of the temporary intro queue (ADR 0025 section 9.5, "ConfirmLinkingIntro"; fields built by `node_bound_confirm_fields`) |
| `pigeon.intro-confirm.v1` | 23 | signing domain (device auth key) | `XEdDSA` signature by the device auth key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `INTRO_CONFIRM_DOMAIN` | **[A32]** Confirm of processed blobs of a device's intro queue, the linking confirm layout under its own domain (ADR 0021 section 2.7.1; fields built by `node_bound_confirm_fields`) |
| `pigeon.intro-notify.v1` | 22 | signing domain (device auth key) | `XEdDSA` signature by the device auth key, node-bound | `crates/proto/src/mailbox_v1/domains.rs`, `INTRO_NOTIFY_DOMAIN` | Subscribe proof of `/pigeon/intro-notify/1` over the nonce of one notify stream: `"pigeon.intro-notify.v1" \|\| u8 len(node_peer_id) \|\| node_peer_id \|\| account_id (32) \|\| u8 device_id \|\| nonce (32)` ([ADR 0036 rule 3](0036-mailbox-new-message-notice.md#22-the-rules)) |
| `pigeon.network-access.v1` | 24 | signing domain (device auth key) | `XEdDSA` signature by the device auth key, bound to the node and to the connection | `crates/proto/src/network_access.rs`, `NETWORK_ACCESS_DOMAIN` | Proof of an account on a connection to a private network ([ADR 0039 section 2.1](0039-account-proof-on-a-private-connection.md#21-the-proof); fields built by `network_access_signed_fields`) |
| `pigeon.handle-entry.v1` | 22 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by the account identity keys (the domain is also the FIPS 204 context) | `crates/proto/src/handle_entry.rs`, `HANDLE_ENTRY_DOMAIN` | `HandleEntry` (ADR 0030 section 1; built, ADR 0030) |
| `pigeon.handle-index-key.v1` | 26 | hash prefix | SHA-256 of a full handle | `crates/proto/src/handle_entry.rs`, `HANDLE_INDEX_KEY_PREFIX` | Full-handle index key (ADR 0030 section 1; built, ADR 0030) |
| `pigeon.handle-name-key.v1` | 25 | hash prefix | SHA-256 of a bare name | `crates/proto/src/handle_entry.rs`, `HANDLE_NAME_KEY_PREFIX` | Name-only index key (ADR 0030 section 1; built, ADR 0030) |
| `pigeon.identity-doc-key.v1` | 26 | hash prefix | SHA-256 of an `AccountId` | not yet in code (`pigeon-proto`) | **[A14]** Swarm key of the `IdentityDoc` (ADR 0014 section 2.3) |
| `pigeon.device-list-key.v1` | 25 | hash prefix | SHA-256 of an `AccountId` | not yet in code (`pigeon-proto`) | **[A14]** Swarm key of the `DeviceList` (ADR 0014 section 2.3) |
| `pigeon.profile-key.v1` | 21 | hash prefix | SHA-256 of an `AccountId` | not yet in code (`pigeon-proto`) | **[A14]** Swarm key of the `Profile` (ADR 0014 section 2.3) |
| `pigeon.device-bundle-key.v1` | 27 | hash prefix | SHA-256 of an `AccountId` and a device id | not yet in code (`pigeon-proto`) | **[A14]** Swarm key of a device bundle and its one-time prekey pool (ADR 0014 section 2.3) |
| `pigeon.identity-doc.v1` | 22 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by the account identity (ADR 0012 section 10.6) | `crates/proto/src/identity_records.rs`, `RETIRED_IDENTITY_DOC_DOMAIN` | **[A13]** `IdentityDoc`, first layout; **[A34] Retired** (ADR 0012 section 10.1, pre-release amendment; ADR 0012 section 10.2 V5): stays registered and is never signed or read again; replaced by `pigeon.identity-doc.v2` |
| `pigeon.identity-doc.v2` | 22 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by the account identity (ADR 0012 section 10.6) | `crates/proto/src/identity_records.rs`, `IDENTITY_DOC_DOMAIN` | **[A34]** `IdentityDoc` with `format`, capabilities and extensions (ADR 0011 section 2.6.4; ADR 0011 section 2.2; ADR 0011 section 2.6.4 ("Fields and caps")) |
| `pigeon.device-list.v1` | 21 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by the account identity (ADR 0012 section 10.6) | `crates/proto/src/identity_records.rs`, `RETIRED_DEVICE_LIST_DOMAIN` | **[A13]** `DeviceList`, first layout; **[A34] Retired** (ADR 0012 section 10.1, pre-release amendment; ADR 0012 section 10.2 V5): stays registered and is never signed or read again; replaced by `pigeon.device-list.v2` |
| `pigeon.device-list.v2` | 21 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by the account identity (ADR 0012 section 10.6) | `crates/proto/src/identity_records.rs`, `DEVICE_LIST_DOMAIN` | **[A34]** `DeviceList` with `format`, capabilities and extensions (ADR 0011 section 2.6.4, ADR 0025 section 10; ADR 0011 section 2.2; ADR 0011 section 2.6.4 ("Fields and caps")) |
| `pigeon.profile.v1` | 17 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by the account identity (ADR 0012 section 10.6) | `crates/proto/src/identity_records.rs`, `RETIRED_PROFILE_DOMAIN` | **[A13]** `Profile`, first layout; **[A34] Retired** (ADR 0012 section 10.1, pre-release amendment; ADR 0012 section 10.2 V5): stays registered and is never signed or read again; replaced by `pigeon.profile.v2` |
| `pigeon.profile.v2` | 17 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by the account identity (ADR 0012 section 10.6) | `crates/proto/src/identity_records.rs`, `PROFILE_DOMAIN` | **[A34]** `Profile` with `format`, capabilities and extensions (ADR 0011 section 2.6.4; ADR 0011 section 2.2; ADR 0011 section 2.6.4 ("Fields and caps")) |
| `pigeon.governance-op.v1` | 23 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by administrators' identity keys, the domain also the FIPS 204 context (ADR 0012 section 10.6; the governance design, not published yet) | not yet in code (`pigeon-proto`) | Governance-log operation (the governance design, not published yet; ADR 0011 section 2.2) |
| `pigeon.mls-binding.v1` | 21 | signing domain (identity key) | `XEdDSA` signature by the account identity key | not yet in code (the communities work, milestone M6, `pigeon-proto`) | MLS binding certificate (the MLS binding design, not published yet; ADR 0011 section 2.2) |
| `pigeon.account-seal.v1` | 22 | signing domain (identity key) | `XEdDSA` and ML-DSA-87 signatures by the account identity, the domain also the FIPS 204 context (ADR 0022 section 2.1) | not yet in code (`pigeon-proto`) | `AccountSeal` (ADR 0022 section 2.1, ADR 0011 section 2.2) |
| `pigeon.unlock.v1` | 16 | HKDF info | HKDF of `pw_key ‖ factor` | `crates/crypto-primitives/src/unlock.rs`, `LABEL_UNLOCK` | Wrap key of the root key, password and factor (ADR 0002 section 2.6.1) |
| `pigeon.unlock.nopw.v1` | 21 | HKDF info | HKDF of the factor, per-wrap salt | `crates/crypto-primitives/src/unlock.rs`, `LABEL_UNLOCK_NO_PASSWORD` | Wrap key without password, T0 and desktop only (ADR 0002 section 2.6.1, ADR 0008 section 2.9) |
| `pigeon.unlock.pwonly.v1` | 23 | HKDF info | HKDF of `pw_key` | `crates/crypto-primitives/src/unlock.rs`, `LABEL_UNLOCK_PASSWORD_ONLY` | Wrap key of the T2 tier, password only (ADR 0008 section 2.9) |
| `pigeon.store.sqlcipher.v1` | 25 | AEAD associated data | AES-256-GCM of the database key under the root key | `crates/crypto/src/local_protection/seal.rs`, `DATABASE_KEY_AAD` | **[A9]** First part of the AAD of the wrapped `SQLCipher` key (ADR 0002 section 2.1.1 "it wraps the key of the SQLCipher database") |
| `pigeon.store.device-auth-key.v1` | 31 | AEAD associated data | AES-256-GCM of the device auth key under the root key | `crates/crypto/src/local_protection/seal.rs`, `DEVICE_KEY_AAD` | **[A17]** First part of the AAD of the wrapped device auth key: `label \|\| u8 format version \|\| u32 registration_id (BE)`, so the stored key and the public `registration_id` stay one pair (ADR 0025 section 10, ADR 0002 section 2.1.1) |
| `pigeon.store.private-prekeys.v1` | 31 | AEAD associated data | AES-256-GCM of the private prekeys (signed, Kyber and one-time) under the root key | `crates/crypto/src/local_protection/seal/prekeys.rs`, `PRIVATE_PREKEYS_AAD` | **[A18]** First part of the AAD of the sealed private prekeys: `label \|\| u8 format version \|\| u32 registration_id (BE) \|\| u8 device_id`, so the stored keys and the public pair (`registration_id`, `device_id`) stay one unit (ADR 0025 section 10, ADR 0002 section 2.1.1) |
| `pigeon.store.mailbox-key.v1` | 27 | AEAD associated data | AES-256-GCM of the mailbox key `MK` under the root key | `crates/crypto/src/local_protection/seal/scalar.rs`, `ScalarKind::label` | **[A23]** First part of the AAD of the sealed mailbox key, so the stored key, its mailbox id and its public half stay one unit (ADR 0021 section 2.2.1) |
| `pigeon.store.mailbox-write-key.v1` | 33 | AEAD associated data | AES-256-GCM of the mailbox write key `WK` under the root key | `crates/crypto/src/local_protection/seal/scalar.rs`, `ScalarKind::label` | **[A23]** First part of the AAD of the sealed write key, so the key, the mailbox and the registration version (the public half) stay one unit (ADR 0021 section 2.2.1) |
| `pigeon.store.received-write-key.v1` | 34 | AEAD associated data | AES-256-GCM of a write key read from a grant under the root key | `crates/crypto/src/local_protection/seal/scalar.rs`, `ScalarKind::label` | **[A30]** First part of the AAD of a sealed received write key, under its own kind, so a received key never opens as an own write key (ADR 0021 section 2.5.1; the layout of the write key, ADR 0021 section 2.2.1) |
| `pigeon.store.seed.v1` | 20 | AEAD associated data | AES-256-GCM of the recovery seed under the root key | `crates/crypto/src/local_protection/seal/seed.rs`, `SEED_AAD` | **[A27]** First part of the AAD of the sealed seed: `label \|\| u8 format version \|\| account_id (32)`, so a sealed seed opens only for the account the profile is bound to; after the tag the seed must derive that account id (section 2.7.2 invariant 2) |
| `pigeon.node.sealed-key.v1` | 25 | AEAD associated data | AES-256-GCM of a node secret, a node identity seed or a `pnet` key under the operator key | `crates/crypto/src/node_keys/file.rs`, `AAD_LABEL` | First part of the AAD of a sealed node key file, so a file opens only in the slot of its kind and network (layout: ADR 0031 section 5.2) |
| `pigeon.store.record-tag.v1` | 26 | HKDF info | HKDF-Expand of the database key PRK (HKDF-Extract, no salt) | `crates/crypto-primitives/src/local_protection.rs`, `RECORD_TAG_INFO` | Record-tag key `Kt` of the HMAC-SHA256 tag over name, sequence and value of one store row (ADR 0002 §2.12) |
| `pigeon.store.record-set.v1` | 26 | HKDF info | HKDF-Expand of the database key PRK (HKDF-Extract, no salt) | `crates/crypto-primitives/src/local_protection.rs`, `RECORD_SET_INFO` | Record-set key `Ks` of the keyed additive sum of every record tag, checked at each open (ADR 0002 §2.12) |
| `pigeon.factor.macos-se.v1` | 25 | HKDF info | HKDF of the raw Secure Enclave ECDH output | not yet in code (withdrawn, never derived again) | **Withdrawn** (ADR 0008 section 2.8 rule 4): factor of the kind `0x01`, a P-256 key alone; the string stays registered so no other purpose takes it |
| `pigeon.factor.macos-se-hybrid.v1` | 32 | HKDF info | HKDF of the raw P-256 and ML-KEM-1024 results of the Secure Enclave; `info = label \|\| 0x00 \|\| ciphertext (1568)` | `crates/crypto-primitives/src/factor/hybrid.rs` (vectors `crates/crypto/tests/it/factor_hybrid_vectors.rs`) | Factor of kind `macos-se-hybrid` (ADR 0008 section 2.8) |
| `pigeon.factor-macos-se-hybrid-locator.v1` | 40 | hash prefix | SHA-256 of `0x00` and the body of the locator payload of `macos-se-hybrid` (every byte before the check) | `crates/crypto-primitives/src/factor/hybrid.rs`, `LOCATOR_CHECK_PREFIX` | Check at the end of that payload: it finds damage and proves no origin (ADR 0008 section 2.10) |
| `pigeon.factor.windows-tpm.v1` | 28 | HKDF info | HKDF of the raw TPM ECDH output | `crates/crypto/src/factor_construction.rs` (vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `windows-tpm` (ADR 0008 section 2.8) |
| `pigeon.factor.windows-tpm-rsa.v1` | 32 | HKDF info | HKDF of the raw TPM RSA signature | `crates/crypto/src/factor_construction.rs` (vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `windows-tpm-rsa` (ADR 0008 section 2.8) |
| `pigeon.factor.linux-tpm.v1` | 26 | HKDF info | HKDF of the raw `TPM2_HMAC` output | `crates/crypto/src/factor_construction.rs` (vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `linux-tpm` (ADR 0008 section 2.8) |
| `pigeon.factor.os-keychain.v1` | 28 | HKDF info | HKDF of the stored T1 value | `crates/crypto/src/factor_construction.rs` (vectors `crates/crypto/tests/it/factor_vectors.rs`) | Factor of kind `os-keychain` (ADR 0008 section 2.8) |
| `pigeon.factor.macos-se.peer.v1` | 30 | hash-to-curve DST | RFC 9380 `hash_to_curve`, `P256_XMD:SHA-256_SSWU_RO_`, empty message | not yet in code (withdrawn, never computed again) | **Withdrawn** (ADR 0008 section 2.8 rule 4): peer point of the kind `0x01`; the string stays registered so no other purpose takes it |
| `pigeon.factor.macos-se-hybrid.peer.v1` | 37 | hash-to-curve DST | RFC 9380 `hash_to_curve`, `P256_XMD:SHA-256_SSWU_RO_`, empty message | `crates/crypto/src/factor_construction.rs` (vectors `crates/crypto/tests/it/factor_hybrid_vectors.rs`) | Peer point of the ECDH half of `macos-se-hybrid` (ADR 0008 section 2.8) |
| `pigeon.factor.windows-tpm.peer.v1` | 33 | hash-to-curve DST | RFC 9380 `hash_to_curve`, `P256_XMD:SHA-256_SSWU_RO_`, empty message | `crates/crypto/src/factor_construction.rs` (vectors `crates/crypto/tests/it/factor_vectors.rs`) | Peer point of the `windows-tpm` ECDH (ADR 0008 section 2.8) |
| `pigeon.factor.linux-tpm.input.v1` | 32 | hardware input | `TPM2_HMAC` by the TPM-resident key | `crates/crypto/src/factor_construction.rs` (vectors `crates/crypto/tests/it/factor_vectors.rs`) | Fixed HMAC message of kind `linux-tpm` (ADR 0008 section 2.8) |
| `pigeon.factor.windows-tpm-rsa.input.v1` | 38 | hardware input | RSA PKCS#1 v1.5 signature of its SHA-256 by the TPM key | `crates/crypto/src/factor_construction.rs` (vectors `crates/crypto/tests/it/factor_vectors.rs`) | Fixed signed message of kind `windows-tpm-rsa` (ADR 0008 section 2.8) |
| `pigeon.random.root-key.v1` | 25 | HKDF info | Hedged derivation (ADR 0013 §3.2): HKDF, salt = OS bytes, IKM = seed | `crates/crypto-primitives/src/local_protection.rs`, `RootKey::generate_hedged` | **[A10]** Root key when a seed is in memory (ADR 0013 §3.3 row 3); **[A26]** the process context of that row |
| `pigeon.random.hedge-key.v1` | 26 | HKDF info | HKDF of the root key, no salt | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeKey::derive` | **[A10]** Client hedge key `HK` (ADR 0013 §3.2, row 4) |
| `pigeon.random.wrap-salt.v1` | 26 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::WrapSalt` | **[A10]** Argon2 salt or no-password HKDF salt of a root-key wrap (ADR 0013 row 5) |
| `pigeon.random.wrap-nonce.v1` | 27 | HKDF info | Hedged derivation, IKM = `HK` ‖ root key | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::WrapNonce` | **[A10]** AES-GCM nonce of a root-key wrap (ADR 0013 row 6) |
| `pigeon.random.database-key.v1` | 29 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::DatabaseKey` | **[A10]** `SQLCipher` database key (ADR 0013 row 7) |
| `pigeon.random.database-key-nonce.v1` | 35 | HKDF info | Hedged derivation, IKM = `HK` ‖ database key | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::DatabaseKeyNonce` | **[A10]** AES-GCM nonce of the wrapped database key (ADR 0013 row 8) |
| `pigeon.random.device-auth-key.v1` | 32 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::DeviceAuthKey` | **[A10]** Device auth key (ADR 0013 row 9); **[A26]** the process context of that row |
| `pigeon.random.mailbox-id.v1` | 27 | HKDF info | Hedged derivation, IKM = `HK` | not yet in code (ADR 0013; withdrawn by [A21], never defined) | **[A10]** Mailbox id (ADR 0013 row 10). **[A21] Withdrawn** (ADR 0021 section 2.9.1): the id is not drawn: it is derived from `MK_public`; the string stays registered so no other purpose takes it |
| `pigeon.random.mailbox-key.v1` | 28 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::MailboxKey` | **[A21]** Hedged mailbox key `MK` (ADR 0013 row 26; ADR 0021 section 2.9.1) |
| `pigeon.random.mailbox-write-key.v1` | 34 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::MailboxWriteKey` | **[A21]** Hedged write key `WK` (ADR 0013 row 27; ADR 0021 section 2.9.1) |
| `pigeon.random.mailbox-key-nonce.v1` | 34 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` ‖ the 32-byte scalar of `MK` | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::MailboxKeyNonce` | **[A23]** AES-GCM nonce of the sealed mailbox key `MK` (ADR 0013 row 28) |
| `pigeon.random.mailbox-write-key-nonce.v1` | 40 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` ‖ the 32-byte scalar of `WK` | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::MailboxWriteKeyNonce` | **[A23]** AES-GCM nonce of the sealed write key `WK` (ADR 0013 row 28) |
| `pigeon.random.node-hedge-key.v1` | 31 | HKDF info | HKDF of the node secret of one network, no salt | `crates/crypto-primitives/src/node_keys.rs`, `NodeHedgeKey::derive` | **[A10]** Node hedge key `NHK`, one per network (ADR 0013 row 11) |
| `pigeon.random.operator-hedge-key.v1` | 35 | HKDF info | HKDF of the operator key, no salt | `crates/crypto-primitives/src/node_keys.rs`, `OPERATOR_HEDGE_KEY_LABEL` | Operator hedge key `OHK`, the hedge secret of a node secret and of the nonce of a sealed node key file (ADR 0031 section 6.2; ADR 0013 row 37) |
| `pigeon.random.node-file-nonce.v1` | 32 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `OHK` \|\| the 32-byte plaintext | `crates/crypto-primitives/src/node_keys.rs`, `NODE_FILE_NONCE_LABEL` | AES-GCM nonce of a sealed node key file (ADR 0031 section 5.2; ADR 0013 row 38) |
| `pigeon.random.node-secret.v1` | 28 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `OHK` | `crates/crypto-primitives/src/node_keys.rs`, `NODE_SECRET_LABEL` | Node secret of one network (ADR 0031 section 6.2; ADR 0013 row 39) |
| `pigeon.random.node-identity-key.v1` | 34 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `NHK` | `crates/crypto-primitives/src/node_keys.rs`, `NODE_IDENTITY_KEY_LABEL` | Ed25519 seed of a node's identity key on one network (ADR 0031 section 6.2; ADR 0013 row 40) |
| `pigeon.random.os-keychain-value.v1` | 34 | HKDF info | Hedged derivation, IKM = `HK` | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::OsKeychainValue` | **[A10]** T1 `os-keychain` factor value (ADR 0013 row 20; ADR 0008 section 2.8 row `0x10`) |
| `pigeon.random.challenge-nonce.v1` | 32 | HKDF info | Hedged derivation, IKM = `NHK` | `crates/crypto-primitives/src/node_keys.rs`, `NodeHedgeKey::challenge_nonce` | **[A10]** Read and register challenge nonce (ADR 0013 row 12) |
| `pigeon.random.admission-token.v1` | 32 | HKDF info | Hedged derivation, IKM = `NHK` | `crates/crypto-primitives/src/node_keys.rs`, `NodeHedgeKey::admission_token_into` | Admission token of a node (ADR 0013 row 45) |
| `pigeon.random.history-object-id.v1` | 34 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` \|\| u32 BE len(plaintext) \|\| plaintext | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::HistoryObjectId` | **[A16]** Object id of an encrypted history object (ADR 0019 §2.4; ADR 0013 row 22) |
| `pigeon.random.device-auth-key-nonce.v1` | 38 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` \|\| device auth key (32) | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::DeviceAuthKeyNonce` | **[A17]** AES-GCM nonce of the wrapped device auth key (ADR 0013 row 23) |
| `pigeon.random.private-prekeys-nonce.v1` | 38 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` \|\| u32 BE len(plaintext) \|\| plaintext of the private prekeys (at most 16 820 bytes) | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::PrivatePrekeysNonce` | **[A18]** AES-GCM nonce of the sealed private prekeys (ADR 0013 row 24); **[A25]** the plaintext is variable-length, so its `X` carries a length prefix (ADR 0013 row 24, §3.2) |
| `pigeon.random.received-write-key-nonce.v1` | 41 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` ‖ the 32-byte scalar of the received key | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::ReceivedWriteKeyNonce` | **[A30]** AES-GCM nonce of a sealed received write key (ADR 0013 row 30) |
| `pigeon.random.seed-nonce.v1` | 27 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK` \|\| the 64 seed bytes | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::SeedNonce` | **[A27]** AES-GCM nonce of the sealed seed (ADR 0013 row 29) |
| `pigeon.random.rotation-delay.v1` | 31 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK`, one 8-byte output per try of a uniform draw by rejection sampling | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::RotationDelay` | **[A10]** Delay before a write-key rotation (ADR 0021 section 2.6.1; ADR 0013 row 32) |
| `pigeon.random.recheck-interval.v1` | 33 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK`, one 8-byte output per try of a uniform draw by rejection sampling | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::RecheckInterval` | **[A10]** Interval to the next re-check of the own device list (ADR 0027 O1; ADR 0013 row 33) |
| `pigeon.random.recheck-node.v1` | 29 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK`, one 8-byte output per try of a uniform draw by rejection sampling | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::RecheckNode` | **[A10]** Node a re-check of the own device list asks (ADR 0027 O1; ADR 0013 row 34) |
| `pigeon.random.outbox-retry-jitter.v1` | 36 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = `HK`, one 8-byte output per try of a uniform draw by rejection sampling | `crates/crypto-primitives/src/random/hedge.rs`, `HedgeDomain::OutboxRetryJitter` | Jitter of the wait before a queued copy is sent again (ADR 0021 §2.6.2; ADR 0013 row 36) |
| `pigeon.rendezvous.name-key.v1` | 29 | HKDF info | HKDF-Expand of the rendezvous PRK (`HKDF-Extract(salt = none, IKM = pnet key (32))`), `info = label \|\| 0x00 \|\| u64 BE epoch \|\| u16 BE slot` | not yet in code (ADR 0010) | **[A19]** Ed25519 seed of the IPNS name key of one slot in one epoch of a private network (ADR 0010 section 2.3) |
| `pigeon.rendezvous.seal-key.v1` | 29 | HKDF info | HKDF-Expand of the rendezvous PRK, `info = label \|\| 0x00 \|\| u64 BE epoch` | not yet in code (ADR 0010) | **[A19]** AES-256-GCM key of the sealed rendezvous records of one epoch (ADR 0010 section 2.3) |
| `pigeon.rendezvous.nonce-key.v1` | 30 | HKDF info | HKDF-Expand of the rendezvous PRK, `info = label \|\| 0x00 \|\| u64 BE epoch` | not yet in code (ADR 0010) | **[A19]** Hedge secret `S` of the seal nonces of one epoch (ADR 0010 section 2.3; ADR 0013 row 25) |
| `pigeon.random.rendezvous-nonce.v1` | 33 | HKDF info | Hedged derivation (ADR 0013 §3.2), IKM = nonce key (32) \|\| padded plaintext (8 192) | not yet in code (ADR 0013) | **[A19]** AES-GCM nonce of a sealed rendezvous record (ADR 0013 row 25) |
| `pigeon.rendezvous-envelope.v1` | 29 | signing domain (node network key) | Ed25519 signature by a node's per-network libp2p identity key | not yet in code (`pigeon-proto`) | **[A19]** Envelope of the sealed rendezvous record (ADR 0010 section 2.3) |
<!-- pigeon-string-registry:end -->

**Rules for every kind.**

- No registered string contains `0x00` (the form check refuses it). A hedged derivation writes `info = domain ‖ 0x00 ‖ context` ([ADR 0013 section 3.2](0013-randomness.md#32-the-hedged-derivation-decision-d3)), so the separator ends the domain unambiguously and prefix-relatedness between these infos is harmless, as for every HKDF info.
- A hash-to-curve DST, a hardware input and an AEAD associated data string are never a prefix of a signed message, so the prefix rules of signing domains do not apply to them; distinctness from every other registered string does.
- The swarm-key hash prefixes of [ADR 0014 section 2.3](0014-identity-record-transport.md#23-swarm-keys) end in `-key`, so none is a prefix of a signing domain (`pigeon.profile-key.v1` against `pigeon.profile.v2` and the retired `pigeon.profile.v1`).
- The lists are checked across every key: `all_signing_domains` feeds the prefix-free and cross-protocol checks (`no_two_signing_domains_are_prefix_related`, `no_signing_domain_is_prefix_related_to_a_libsignal_signing_context`); strings of the other kinds are in `OTHER_PIGEON_STRINGS`. Single domains are held by `the_spec_registry_matches_the_code` and `every_registered_string_is_distinct` (the whole registry against the table, one string per key list), by the known-answer statements `a_known_statement_has_its_pinned_bytes`, `a_known_mailbox_confirm_has_its_pinned_bytes` and `a_known_intro_confirm_has_its_pinned_bytes` (the literal domain starts each), by the frozen vector `the_session_binding_bytes_and_signature_match_the_frozen_vector` in `pigeon-crypto`, and for the protocol id by `the_protocol_is_the_v1_name_and_never_the_v0_one` in `pigeon-net`.
- **Closest pairs** (first byte, counted from 0, at which the new string differs from its nearest registered neighbour; the checks above hold them): `pigeon.identity-doc.v2`, `pigeon.device-list.v2` and `pigeon.profile.v2` from their retired `.v1` at their last byte (21, 20 and 16; [A34]); `pigeon.linking-confirm.v1` from `pigeon.linking-close.v1` (shared `pigeon.linking-c`) at byte 16 and from `pigeon.intro-read.v1` at byte 7; `pigeon.store.received-write-key.v1` from the other `pigeon.store.` strings at byte 13 and `pigeon.random.received-write-key-nonce.v1` from the other `pigeon.random.` strings at byte 16 (nearest neighbour `pigeon.random.rendezvous-nonce.v1`, shared `pigeon.random.re`); `pigeon.random.rotation-delay.v1` from `pigeon.random.root-key.v1` at byte 16 (shared `pigeon.random.ro`); `pigeon.random.recheck-interval.v1` from `pigeon.random.recheck-node.v1` at byte 22 (shared `pigeon.random.recheck-`); `pigeon.mailbox-confirm.v1` from `pigeon.mailbox-keys.v1` and `pigeon.mailbox-read.v1` at byte 15; `pigeon.intro-confirm.v1` from `pigeon.intro-read.v1` at byte 13 and from `pigeon.linking-confirm.v1` at byte 7; `pigeon.mailbox-notify.v1` from every other `pigeon.mailbox-` string at byte 15 and `pigeon.intro-notify.v1` from `pigeon.intro-read.v1` and `pigeon.intro-confirm.v1` at byte 13 (ADR 0036 rule 3; `the_notify_domains_differ_from_their_family_at_the_byte_adr_0036_names`); `pigeon.network-access.v1` from `pigeon.node-peerid-pow.v1` and `pigeon.node.sealed-key.v1` at byte 8 (shared `pigeon.n`); `pigeon.account-seal.v1` from `pigeon.account-id.v1` at byte 15. No string other than the four linking strings starts with `pigeon.l`.
- **One builder per signed message.** The verifier rebuilds a signed message and never parses it. For the device auth key, the mailbox key and the mailbox write key the builder gives the fields without the domain, and the signer and the verifier put the domain in front. The device auth key has two signers, `DeviceAuthKey` and the `TemporaryDeviceAuthKey` of a linking invitation, and one verifier, `DeviceAuthPublicKey::verify`. For the identity key, the builders of the handle entry and of the linking bundle give the fields in the same way; those of the identity document, the device list and the profile (`signed_message`) return `domain || fields`, and `pigeon-crypto` strips the domain before it signs or verifies under the typed domain. The fields of the session binding are built by `session_binding_signed_fields` (`crates/proto/src/session_binding.rs`), those of the linking confirm and the intro confirm by `node_bound_confirm_fields`, and those of the account proof of a connection by `network_access_signed_fields` (`crates/proto/src/network_access.rs`); the two confirm statements (`pigeon.mailbox-confirm.v1`, `pigeon.intro-confirm.v1`) have one encoding each, held by `MailboxBlobDigests` and `IntroBlobNames` in `crates/proto/src/mailbox_v1/confirm_statement.rs`.
- Not registered here: the membership certificate, the join request and the node administration actions (their design registers them, [ADR 0011 section 2.2](0011-identity-signing-domains.md#22-records-and-their-domains)); the public-network string `pigeon.rendezvous.public.v1` ([ADR 0010 section 2.2](0010-rendezvous-on-amino.md#22-public-network-provider-records-under-a-well-known-key)), which is hashed whole into the well-known provider key and does not fit the one-purpose form of a hash prefix: the work that writes it registers it, with a kind for a whole hashed string or a renamed string (ADR 0010 §5).

**Rules for signing domains of the device auth key.**

- **No signing domain is a prefix of another** (and no two are equal). A signed message is `domain || fields` and the domain carries no length, so if one domain were a prefix of another, every message signed for the longer one would also start with the shorter one, and the domain would no longer say which purpose a signature was made for. With a prefix-free set, the first bytes of a signed message name exactly one purpose. Consequence for versions: `.v1` is a prefix of `.v10`, so a purpose goes from `.v9` to a new purpose name, never to `.v10`.
- Every message the device auth key signs starts with a registered signing domain; the key signs nothing else (no bare nonce, no unprefixed bytes).
- **The type of a domain names its key.** A domain of the device auth key, the identity key, the mailbox key or the mailbox write key is a `SigningDomain<K>` (`crates/proto/src/signing_domain.rs`), where `K` is `DeviceAuth`, `Identity`, `MailboxKey` or `MailboxWriteKey`. Only `pigeon-proto` can make one, and making a malformed one (not 1 to 255 bytes of graphic ASCII) is a compile error. `DeviceAuthKey::sign` and `DeviceAuthPublicKey::verify` take a `SigningDomain<DeviceAuth>` and the fields; `dual_sign` and `dual_verify` take a `SigningDomain<Identity>` and the fields; the signers and verifiers of the mailbox key and of the write key, private to `pigeon-crypto`, take a `SigningDomain<MailboxKey>` or a `SigningDomain<MailboxWriteKey>` and the fields. So a byte string, or a domain of another key kind, does not compile there (compile-fail tests `signing_domain_constructor_is_private`, `device_auth_sign_*_domain`, `device_auth_verify_byte_string_domain`, `dual_sign_device_auth_domain`, `dual_verify_device_auth_domain`, `mailbox_key_sign_*_domain` and `mailbox_write_key_sign_*_domain` of `pigeon-crypto`).
- **What the type holds and what the literal scan holds.** The type holds the signing domains, by key kind, at every signing and verifying call of the four key kinds above. The scan of the string literals (`crates/proto/src/signing_domains/scan.rs`) holds that every `pigeon.` string is registered, and it is the only holder of the strings that have no type: HKDF infos, hash prefixes, hash-to-curve DSTs, hardware inputs, AEAD associated data, the domain of the node network key and the designed strings that no code defines yet. The type replaces no check of the scan or of the table. Below the typed signers, the scalar shared by the mailbox key types (`mailbox_scalar.rs`, crate-private) also takes a typed domain, of any key kind, and the fields; a signer of a whole message exists there only in the unit tests of the crate.
- A signing domain has the form `pigeon.<purpose>.v<N>` (printable ASCII, no NUL, no length prefix) and is distinct from every HKDF info and hash prefix in the table, so no string has two kinds.
- Signing domains are defined in `pigeon-proto`, next to the function that builds the signed message, because node and client both build it from there. A retired domain stays in the table and in the list: old signatures still exist.
- Adding a signing domain is one row in the table above and one line in `DEVICE_AUTH_SIGNING_DOMAINS` (`crates/proto/src/signing_domains/registry.rs`), in the same change. The tests of `signing_domains` fail when two registered domains are prefix-related or equal, when a domain does not follow the form, when any string literal starting with `pigeon.` in a `.rs` file under `crates/` or `apps/` is not in the lists, and when this table and the lists differ (string, byte count or kind, in both directions). Prefix-relatedness between HKDF infos, or between an info and a domain, is harmless (they are inputs of different functions) and is not checked; distinctness is. Known escapes of the literal scan, left as follow-up fixtures: a string built with `concat!` or from separate tokens, and a domain written as a byte array.

**Rules for signing domains of the account identity key** ([ADR 0030 section 1](0030-usernames.md#1-what-a-username-is-as-built), [ADR 0011 section 2.2](0011-identity-signing-domains.md#22-records-and-their-domains)).

- The identity key signs records (the identity-key rows of the table) as `domain || fields`, with the same rules as the device auth key: every message it signs for Pigeon starts with a registered identity-key domain; no identity-key domain is a prefix of another or equal to one; the form is `pigeon.<purpose>.v<N>`; a purpose never goes to `.v10`; a retired domain stays registered; the domain is defined in `pigeon-proto` next to the function that builds the signed message. The list is `IDENTITY_KEY_SIGNING_DOMAINS` in `crates/proto/src/signing_domains/registry.rs`.
- **First byte [A5].** The identity key also signs libsignal prekeys: the signed message is the serialized public key, whose first byte is its type, `0x05` (`KeyType::Djb`, `rust/core/src/curve.rs`) or `0x0A` (`KeyType::MLKEM1024`, `rust/protocol/src/kem.rs`, cargo feature `mlkem1024`, the Kyber prekey Pigeon generates, ADR 0012 §4) at libsignal `b2a5c30`. libsignal also reads and can sign `0x08` (`KeyType::Kyber1024`, round 3, always built) and `0x07` (`Kyber768`, cargo feature `kyber768`, off). The first byte of an identity-key domain is never one of these four, so no signed record can be read as a signed prekey and no prekey signature as a record: `LIBSIGNAL_KEY_TYPE_BYTES` is the deny set `[0x05, 0x07, 0x08, 0x0A]`, separate from the accept set of the Kyber prekey (`0x0A` only), and a byte stays in it while libsignal can parse a key that starts with it. Every `pigeon.` domain starts with `p` (`0x70`). Test: `no_identity_key_domain_starts_with_a_libsignal_key_type_byte`, with the planted-bug controls `a_domain_that_starts_with_a_key_type_byte_is_reported`, `a_domain_starting_with_the_mlkem1024_type_byte_is_refused` and `a_domain_starting_with_the_kyber1024_type_byte_is_refused`. A change that enables another libsignal KEM feature adds its byte to the rule.
- **Same key or not.** The identity key and the device auth key are different keys (the device key is a per-device pair, separate from the account identity, `crates/crypto/src/device_auth.rs`), so a signature by one never verifies under the other and the two lists could in principle share prefixes. They are still checked prefix-free **against each other** (`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain`): it costs nothing, and it keeps holding if a future design lets one key sign both kinds of message.
- **Designed but not yet in code.** A string that the design fixes before any code defines it is registered here and in its kind's list as usual, and is also listed in `DESIGNED_NOT_YET_IN_CODE` (`crates/proto/src/signing_domains/registry.rs`), with a "Defined in" cell that reads "not yet in code" followed by the crate or ADR that will define it. The check that every registered string is still found in the code skips those strings; in exchange, `no_designed_string_is_in_the_code_yet` fails as soon as the code defines one, and `the_spec_marks_exactly_the_designed_strings_as_not_yet_in_code` fails when the list and the "Defined in" cells disagree. So the work that implements the string takes it off that list, names its constant in the right list, and writes the real "Defined in" cell. Registering a string before it is coded keeps any other work from taking a prefix-related or equal name meanwhile. `pigeon.random.mailbox-id.v1` is withdrawn ([ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules)): it was never defined in code and stays in `DESIGNED_NOT_YET_IN_CODE` so that no other purpose takes the name. `pigeon.identity-pq.v1`, `pigeon.factor.macos-se.v1` and `pigeon.factor.macos-se.peer.v1` stay there for the same reason: they are withdrawn and no code defines them any more.
- See also ADR 0011 (`docs/adr/0011-identity-signing-domains.md`): which record each identity-key domain signs, and the proof that no signing domain collides with a libsignal signing context or a protobuf message ([ADR 0011 section 2.2, "Why no domain collides: the check in full"](0011-identity-signing-domains.md#why-no-domain-collides-the-check-in-full)).

**Rules for signing domains of the node network key** ([ADR 0010 section 2.3](0010-rendezvous-on-amino.md#23-private-networks-a-sealed-ipns-record-accepted-construction)). A node's per-network libp2p identity key (Ed25519; the per-network transport design is not published yet) signs the envelope of the sealed rendezvous record as `domain || fields`, with the rules of the two keys above (form `pigeon.<purpose>.v<N>`, prefix-free against every other signing domain of every key, never `.v10`, retired domains stay, defined in `pigeon-proto`). The list is `NODE_KEY_SIGNING_DOMAINS` in `crates/proto/src/signing_domains/registry.rs`. The same key also signs libp2p's own messages: the TLS certificate extension (`libp2p-tls-handshake:`) and signed envelopes, whose signed bytes start with the varint length of their domain and the domain (`libp2p-peer-record`, `libp2p-routing-state`, `libp2p-relay-rsvp`). The Noise static-key payload (`noise-libp2p-static-key:`) is on the list too: Pigeon runs no Noise, and the libp2p specification gives the same key that context. A node-key domain is never prefix-related to any of those prefixes (`no_node_key_domain_is_prefix_related_to_a_libp2p_signing_context`, planted-bug control `a_domain_prefix_related_to_a_libp2p_context_is_reported`); every `pigeon.` domain starts with `p` (`0x70`), which would be the length byte of a 112-byte envelope domain, and libp2p defines none.

**Rules for signing domains of the mailbox key and of the mailbox write key** ([ADR 0021 section 2.1.1](0021-mailbox-write-permission.md#211-keys-and-identifiers-values-and-rules) and [ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules)). A mailbox key `MK` and a write key `WK` are libsignal key pairs (`XEdDSA`), never the device auth key, the identity key or any key derived from them or from the seed. Each has its own list in `crates/proto/src/signing_domains/registry.rs`, with the rules of the device auth key: `MAILBOX_KEY_SIGNING_DOMAINS` (`pigeon.mailbox-keys.v1`, `pigeon.mailbox-read.v1`, `pigeon.mailbox-confirm.v1` [A32], `pigeon.mailbox-notify.v1`) and `MAILBOX_WRITE_KEY_SIGNING_DOMAINS` (`pigeon.mailbox-put.v1`). Each key signs only the domains of its own list; every domain is prefix-free against every domain of every other list (`no_identity_key_domain_is_prefix_related_to_a_device_auth_domain` covers all lists), never `.v10`, defined in `pigeon-proto` once coded, and starts with `p` (`0x70`), never a libsignal key type byte. The intro-read proof and the intro subscribe proof (`pigeon.intro-notify.v1`) stay in `DEVICE_AUTH_SIGNING_DOMAINS`. **Retired domains.** The registry has no separate marker: a retired string stays in its table row and its list (rule above) and its "Use" cell says **Retired**. `pigeon.mailbox-get.v1` and `pigeon.mailbox-register.v1` are retired ([ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules)); they stay in `crates/proto/src/challenge.rs` (`GET_PROOF_DOMAIN`, `REGISTER_PROOF_DOMAIN`) and in the device auth key list although nothing signs them any more, and the scan keeps requiring them there.

**Records sealed under the root key** (kind "AEAD associated data"; the AAD of each in its row or in the section the row cites, the nonce context in ADR 0013). Each is sealed with AES-256-GCM under the root key, with a hedged 12-byte nonce of its own domain ([ADR 0013 section 3.2](0013-randomness.md#32-the-hedged-derivation-decision-d3)). Known answers: rows of `crates/crypto/tests/vectors/hedge_kat.txt`, computed by `hedge_kat_openssl.sh` (OpenSSL) and checked with Python `hmac` (ADR 0013 rule 3.8.2). The rows of the root-key and device-auth-key domains carry the process context (start time 1792800000123 ms ‖ counter 5, each u64 BE).

- **Private prekeys** (`crates/crypto/src/local_protection/prekey_wrap.rs`): record `version || nonce (12) || ciphertext || tag (16)`, plaintext `4957 + 69 × count` bytes, plus 4963 while a retired signed and Kyber prekey pair is held (ADR 0014 section 2.6.1), `count` at most 100 (the per-device cap of [ADR 0014 section 2.8](0014-identity-record-transport.md#28-size-caps)).
- **Mailbox key `MK` and write key `WK`** (`crates/crypto/src/local_protection/mailbox_key_wrap.rs`; [ADR 0021 section 2.2.1](0021-mailbox-write-permission.md#221-who-holds-sees-or-can-decrypt-each-value-secret-types-and-sealed-storage-values-and-rules): "inside SQLCipher"): record `u8 version || nonce (12) || ciphertext of the 32-byte scalar || tag (16)` (61 bytes). The kind is the label, so a sealed `MK` is not a `WK`; the id and the public half are in the AAD, so a record moved to another mailbox, or a `WK` to another registration version, does not open. After the tag, `open` derives the public half and requires it to equal the one given. One nonce domain per kind: a generator that repeats `R` must not repeat a nonce under the root key ([ADR 0013 section 3.2](0013-randomness.md#32-the-hedged-derivation-decision-d3) (D3)). Frozen vector `crates/crypto/tests/vectors/mailbox_key_wrap.txt` (oracle `mailbox_key_wrap_oracle.mjs`, Node `node:crypto`).
- **Received write key** (`crates/crypto/src/local_protection/mailbox_key_wrap/received.rs`): a write key read from a grant is its own type, `ReceivedWriteKey`, never a `MailboxWriteKey` ([ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules)), sealed under its own kind with the record layout of `MK` and `WK`. A sealed received key does not open as an own key, nor the reverse, under one root key, mailbox id and public half. The scalar is chosen by the granter: that does not weaken the nonce, because `HK` and `R` stay secret and a repeated `R` with the same scalar and AAD gives the same nonce only over the same plaintext. Known answers: rows `received-nonce` and `received-record` of `mailbox_key_wrap.txt`.
- **Seed:** section 2.5.1, "The sealed seed".

**Hedged device auth key** (ADR 0013 rows 3 and 9). `DeviceAuthKey` is built only by `DeviceAuthKey::generate_hedged(&RootKey, &dyn Clock)` (`S = HK`, no `X`) and `open_sealed`. The process context of its row and of the root-key row comes from one helper (`crates/crypto/src/random/process_context.rs`), with one counter per domain; `create_password_only_with_seed(…, &dyn Clock, …)` takes the clock port that reads the start time once. OS-only keys are never a `DeviceAuthKey` (ADR 0013 row 9): for keys made with no profile unlocked, `TemporaryDeviceAuthKey::generate` makes the temporary linking key of [ADR 0025 section 9.1](0025-device-linking-bundle.md#91-the-values-of-one-linking) and `DeviceAuthPublicKey::stand_in` a stand-in public key. Residual risk: a virtual machine resumed twice repeats the context too (ADR 0013 R4).

### 2.4 Known-answer vectors are computed outside the code they check

They were computed outside libsignal and outside the `hkdf` crate, with sanity checks against RFC 5869 and RFC 7748, and then confirmed equal to libsignal's output. Three seeds are used, because the all-zero seed shows the clamping changes the first and last byte and the other two exercise the full 64-character path. A libsignal upgrade that silently changed anything fails a test, not accounts.

#### 2.4.1 Derivation and known answers

All lengths are in bytes:

```
IKM   = the 64 canonical ASCII bytes of the seed (not decoded to a number, not hashed first)
salt  = none            (hkdf crate: Hkdf::<Sha256>::new(None, ikm); RFC 5869 §2.2 => HashLen = 32 zero bytes)
info  = label           (ASCII, no NUL terminator, no length prefix, no counter)
L     = 32
OKM   = HKDF-Expand(HKDF-Extract(salt, IKM), info, 32)          RFC 5869, SHA-256
```

| Label (`info`) | Bytes | Output | Use |
|---|---|---|---|
| `pigeon.identity.v1` | 18 | `OKM` is passed to `PrivateKey::deserialize` (clamps) then `IdentityKeyPair::try_from(PrivateKey)` | Account identity (section 2.1.1). Public key serialization is 33 bytes, prefix `0x05` |
| `pigeon.history.v1` | 17 | `OKM` = `HistoryKey`, a 256-bit symmetric **root** | Encryption of account state and history stored in the swarms (swarm storage is not built yet, and its design is not published yet) |

The other seed derivation, `pigeon.identity-pq.v2` (21 bytes), gives ξ = `OKM`, the 32-byte FIPS 204 key-generation seed of the ML-DSA-87 identity key; it is in the registry (section 2.3.1, [A12]). `pigeon.identity-pq.v1`, the label of the ML-DSA-65 key, is withdrawn: it stays registered and is never derived again.

**Rules for labels.**

- Labels are `pigeon.<purpose>.v<N>`. The registry (section 2.3.1) lists every one; a new derivation adds a row and uses a new label. A label's definition never changes. A different identity derivation would be `pigeon.identity.v2`, which is a new account (section 2.5.2: rotating the identity is creating an account), never a silent migration.
- libsignal's labels (`20240801_SIGNAL_*`) are never reused: distinct `info` strings give independent outputs from the same IKM (RFC 5869 §3.2), which also keeps Pigeon's keys independent of anything Signal derives from the same pool.
- `HistoryKey` is a root. The cipher, the object format and the sub-keys are fixed by ADR 0019 §2.3 (sub-keys come from `HistoryKey` with HKDF-Expand and new infos). It is never used directly as an AEAD key for more than one purpose. Identity key and history key are independent of each other, but both follow from the seed, so any device that holds the seed holds both (by design, [ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps) step 2).
- The HKDF output is a `Zeroizing<[u8; 32]>` that `expand` writes into (section 2.7.1, rule 2). `PrivateKey::deserialize` takes exactly 32 bytes and every 32-byte value is a valid key after clamping, so there is no rejection loop. The seed, not the clamped scalar, is what is persisted: `PrivateKey::serialize()` returns the clamped scalar, which differs from the HKDF output in the first and last byte.

**Known-answer vectors (normative).** Computed **outside libsignal and outside the `hkdf` crate** (Python 3: RFC 5869 HKDF over `hmac` and `hashlib`, sanity-checked with RFC 5869 appendix A.3; X25519 base-point multiplication by the RFC 7748 §5 Montgomery ladder on the clamped scalar, sanity-checked with the RFC 7748 §5.2 vector; `kat.py` of the spike), then confirmed equal to the output of libsignal `b2a5c30` + `hkdf` 0.13.0 + `sha2` 0.11.1 (spike S2, test `known_answer_vectors_match_independent_python`; the spike code is not in the public tree). The seeds are test strings, **not accounts**; never use them outside tests.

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

Vector 3 (all `0`, edge: clamping changes the first and the last byte):

```
seed          0000000000000000000000000000000000000000000000000000000000000000
identity OKM  021bb6fe55c7675463a8a577b1c3d0755fbb6033aa4a35ae5fc0e21a6cf0f1c1
clamped key   001bb6fe55c7675463a8a577b1c3d0755fbb6033aa4a35ae5fc0e21a6cf0f141
public key    0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a
history OKM   c60c4a996f3667ffb6efc7e62c5da8c4c7dfdea8dc57895fb8a4adb26dae4780
```

`crates/crypto` holds these three vectors as a unit test (real libsignal and real `hkdf`, no mocks), and the test passes unchanged on every libsignal bump. The `AccountId` of each vector is in section 2.9.1 and the device fingerprint in section 2.10.1.

### 2.5 Only a validated `Seed` carries seed bytes

- **One type, no raw access.** `Seed` is the only type through which seed bytes enter or leave, and no public function accepts or returns raw seed or derived bytes: a second place that handles the bytes would be a second place to leak them. `Seed::generate` is crate-private and takes a capability token that only the creation module can make.
- **Every exit of a secret is an encrypting function, with exactly one exception**: the one-time display of the seed at account creation (section 2.5.2). The exception is a single function on a typestate, `PendingSeed`, that only the creation flow can build and that turns into a `Seed`, which has no display function. The closure **borrows** a `&str` into a zeroizing buffer, because an owned `String` would be an unwiped heap copy. The text shown is the seed with its check letters (2.2): the letters are derived from the seed and are seed material, so they leave through this exit only and are wiped with the buffer when the call returns. The confirmation accepts the asked group with or without its letter, because a user who copies the group as displayed must not fail and be sent to a new seed. It runs at most once, so the one-time display is one-time by construction and not only by UI convention. There is no generic expose for clipboard, logs, export or QR: a request for one is a change of the section. The compiler holds this, not a grep.
- **A failed confirmation restarts the creation with a new seed.** `confirm` consumes the `PendingSeed`, so there is no retry against the same seed: the confirmation cannot be used as an oracle for the characters, and the one-time display is not reopened. The group to retype is drawn from the OS CSPRNG by `begin`, and `begin` takes no rng, so no caller passes a weak or seeded generator and a failure aborts the process instead of panicking. The comparison is constant-time.
- **Honest limit.** A borrow does not stop the closure from copying the text. The closure belongs to the client and is a review point; the text that the UI framework renders is outside this crate's control, like the typed input.
- **The sealed seed** lets a profile reopen with the password (and the keychain factor) alone. The record is sealed under the per-profile root key with an AAD that names the account, so a seed opens only for the account the profile is bound to, and after the tag the seed must derive that account id. The bytes reach the AEAD and nothing else, and the account binding is written in the same transaction as the record, so a crash leaves a profile that opens with the password alone.
- **The compiler holds the creation flow**, not source tests: the token has a private field and no derive, the block of seed bytes lives in a leaf module, and the public inventory pins every public item.

#### 2.5.1 The seed in `crates/crypto`: API, display, confirmation, sealed seed

**Only a validated `Seed` carries seed bytes.** `Seed` is the only type through which seed bytes enter or leave. Public constructors: `Seed::parse_typed(&str)` (section 2.1.2) and `Seed::from_provisioning(&[u8])` (strict); a new seed is made only by the creation flow. `Seed::generate(rng, creation::Token)` is **`pub(crate)`**, never `pub`, and takes the creation flow's capability token by value, so its one caller is `creation::begin`. `Token` has a private field and no derive (not `Clone`, `Copy` or `Default`) and is made in `creation.rs` only, which has no child module outside `cfg(test)`. No public function accepts the seed or an IKM as `&[u8]` or `[u8; N]`, and none returns derived raw bytes. The HKDF helper is crate-private and takes `&[u8; 64]` plus a label constant. No account lends its seed: `Account::seed` is `pub(crate)` in `pigeon-core`, so the one way to write the seed of an account into a provisioning is `Account::provision_seed_into`, which writes the account's own seed into the provisioning plaintext of `pigeon-crypto` through `Seed::provision_into`, and the one way to read the sealed seed of a profile is `Vault::stored_account`, which opens it into a new account for each use. `Seed::provision_into` is a `disallowed-methods` entry of `sdk` with no call site. The seed of a received provisioning leaves `pigeon-crypto` only through `BoundProvisioning::take_seed` (ADR 0025 section 2.8.3, N5): it reads the seed strictly from its slot outside the frame, checks that it is the sender's and wipes the slot, so no crate parses seed bytes out of frame bytes. The compiler holds these (visibility and compile-fail cases of `crates/sdk/tests/linking_state_ui.rs`), and no call site of the seed can silence a ban: the root manifest forbids `clippy::disallowed_methods` and `clippy::disallowed_types`.

**What is `pub` for the seed** (the complete list of public items of the crate is `crates/crypto/public_items.txt`, section 2.7.1 rule 1):

| Item | Visibility | Note |
|---|---|---|
| `creation::begin() -> Result<PendingSeed, CryptoError>` | `pub` | starts the creation flow; the only caller of `Seed::generate`; takes **no** rng: the OS CSPRNG is used inside, through ADR 0013's aborting draw path `AbortingRng` over `OsRng`, so no caller can pass a weak or seeded generator and a failure aborts the process instead of panicking; `Err(Internal)` only if libsignal's output is not a canonical seed (the fallback trigger of section 2.6.1) |
| `PendingSeed` (the type) | `pub` | no `pub` constructor, no `pub` field, no `Default`, `From` or `Clone`; only `begin` creates one |
| `PendingSeed::expose_for_display` | `pub` | the only non-encrypting exit (below) |
| `PendingSeed::confirm` | `pub` | consumes `self`, returns `Result<(Seed, CreationWitness), ConfirmError>` (`NotDisplayed`, `Mismatch`, `Internal`): the seed and the witness of its creation |
| `creation::CreationWitness` | `pub` type | the proof that this account was just created: it holds the classical identity public key of the confirmed seed in a private field, has no constructor, derive, `Default`, `Clone` or `Serialize`, and only `PendingSeed::confirm` makes one; `RecordSigner::first_device_list` takes it by value (ADR 0028 section 2.5). The `test-support` build adds `CreationWitness::for_tests(&IdentityPublicKey)` |
| `PendingSeed::confirmation_group(&self) -> usize` | `pub` | the 0-based index of the display group the user must retype; not secret (it says where to look, not what is there) |
| `creation::GROUP_COUNT` (16), `creation::GROUP_LEN` (4) | `pub` | the display grouping that the confirmation asks from (section 2.14, "Seed confirmation"); `GROUP_LEN` counts the data characters, the check letter is a 5th shown after them (section 2.1.2) |
| `error::AlreadyDisplayed`, `error::ConfirmError` | `pub` | no field, no character |
| `seed::SeedGroups` (`indexes(self)`, `Display`) | `pub` | the set of failing groups inside `SeedError::CheckMismatch` (section 2.1.2): `Copy`, `Debug`, `Eq`; indexes only, never a character or an expected letter; `indexes()` counts from 0 and `Display` from 1; it has no public constructor |
| `Seed::parse_typed`, `Seed::from_provisioning`, `Seed::identity`, `Seed::history_key`, the encrypting persist and provision functions | `pub` | The seeds that a member can provision are the seeds it can hold: a `Seed` comes only from these constructors, from `SealedSeed::open`, `PendingSeed::confirm` and `BoundProvisioning::take_seed`, and `Account::seed` is `pub(crate)` of `pigeon-core`. No lint row stands in for that. |
| `local_protection::seed_wrap::SealedSeed::seal(&Seed, &RootKey)`, `SealedSeed::open(&self, &RootKey, &[u8; 32]) -> Result<Seed, _>` (the 32 bytes are the stored account binding of the profile) | `pub` | the persist exit: the seed leaves only sealed under the root key, for the `SQLCipher` store; `open` returns a `Seed` again, never bytes. The bytes reach the AEAD through `Seed::seal_for_store(SeedSealing)` (`pub(crate)`), read inside `seed/block.rs`; `SeedSealing` has a private field and only `seed_wrap` builds one, as `creation::Token` |
| `Seed::generate`, raw buffer access (`Seed::canonical_bytes(creation::Token)`, which only `creation` can call, and `Seed::hedge_root_key_into`, which reads the block inside `seed/block.rs` and gives the seed-hedged root key of ADR 0013 row 3, and the in-place writer `Secret::fill_in_place`), `Seed::open_in_place` (the store open: it writes a new seed block in place through the opener and checks the canonical form), the HKDF helper, the `PendingSeed` constructor | `pub(crate)` or `pub(in crate::creation)` | never `pub` |

A client that **receives** a `PendingSeed` (from the SDK, which got it from `begin`) may call `expose_for_display` on it, once, and may call `confirm`; it **cannot construct** one and cannot reach `Seed::generate` (compile-fail tests below). `crates/core` and `crates/sdk` only **forward** the client's closure: the SDK entry point takes the client's `FnOnce(&str) -> R` and passes it unchanged to `expose_for_display`. They never call a closure of their own on it, never read, copy, store or log the `&str`, and between `begin` and `confirm` they move the `PendingSeed` as an opaque value.

Derivations are methods: `Seed::identity() -> IdentityPrivateKey` and `Seed::history_key() -> HistoryKey`, both Pigeon-owned zeroizing types (section 2.7.2 item 3). `Seed`, `IdentityPrivateKey` and `HistoryKey` have no `Debug`, `Display`, `Serialize`, `Clone`, `Copy` or `PartialEq`, one `trybuild` compile-fail test for each.

**Every exit of the secret is an encrypting function, with exactly one exception.** section 2.7.2 item 3 says a secret type "only leaves through an explicit function that encrypts it" and names this exception. Persisting (into `SQLCipher` through the encrypting store) and provisioning (the payload of a libsignal message, [ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps) step 2) are such functions: they take the destination (store key, session) and return or write ciphertext; raw access is a `pub(crate)` helper used only by them. There is no bytes getter, no `AsRef<[u8]>`, no `Deref`, no `to_string`.

**The single non-encrypting exception is the one-time display of the seed [A1]** (section 2.5.2, "the seed is shown only once when the account is created"). It is one function, `expose_for_display`, with this contract:

- **Shape:** `fn expose_for_display<R>(&mut self, show: impl FnOnce(&str) -> R) -> Result<R, AlreadyDisplayed>` (`&mut self` and a `Result`, because the at-most-once rule needs state). The closure **borrows** a `&str` of the **80-character checked text**: for each of the 16 groups, its 4 data characters followed by its check letter (section 2.1.2), with no separators; laying it out on screen is the client's job (section 2.14, "Seed check letters"). The text is built inside the body of `expose_for_display` from the 64 canonical bytes by the check-letter module into a zeroizing buffer of 80 bytes (`Secret<[u8; 80]>`, never a plain array), viewed with `core::str::from_utf8` (all ASCII), borrowed by the closure and wiped when the call returns. It is not the seed block, and nothing keeps it. There is no allocation and no `String`, the signature is unchanged, and no new `pub` function exists. The reference cannot escape the call, and there is no owned `String` or `Vec` variant. The letters leave only here (section 2.1.2, "The letters are seed material").
- **Only on a value of the creation flow, enforced by construction.** `Seed` has no method of this name. The function belongs to the typestate `PendingSeed`, which only the creation module can build (`creation::begin()`, the only caller of `generate`); after the user confirms part of the seed (section 2.5.2, checked inside `crates/crypto`) `PendingSeed` turns into a `Seed`, which has no display function. What the function needs from `Seed` is `pub(in crate::creation)` or `pub(crate)`, never `pub`. `expose_for_display` itself is `pub`: a client may call it on a `PendingSeed` it received, but nothing outside the creation module can construct a `PendingSeed`.
- **No generic expose.** There is no `expose` for clipboard, logs, export, QR or any other use; a request for one is a change of this section. The compiler holds it, not a grep: the `PendingSeed` fields are private (`pending_seed_fields_are_private`, E0616), `expose_for_display` is the one public exit, `public_items.txt` pins every public item (`tests/it/public_inventory.rs`), and the raw bytes of the seed are readable only inside `seed/block.rs` (a leaf module whose functions are a closed list, `the_seed_block_module_has_the_pinned_functions`) and, through `Seed::canonical_bytes(creation::Token)`, by the creation flow.
- **At most once per `PendingSeed`:** a second call returns `Err(AlreadyDisplayed)` without calling the closure (the display is one-time by construction, not only by UI convention).
- **Confirmation [A8]** (section 2.5.2, "the user is asked to confirm part of it"). `PendingSeed::confirm(self, answer)` takes `self` **by value** and works only after a successful display (before it: `Err(NotDisplayed)`). The answer is normalized with the rules of section 2.1.2 into a zeroizing buffer of 5 bytes, and a `match` on the number of kept characters accepts exactly two forms: **4 characters** (the 4 data characters of the asked group) or **5** (the 4 data characters and the check letter that `crates/crypto` computes for the group); any other count is a `Mismatch`. Both forms are needed because the display shows each group with its letter, and a user who copies the group as shown must not fail the creation and lose the paper copy just written. The answer is compared with the seed characters at the asked positions, and with the computed letter when 5 were given, using **`subtle::ConstantTimeEq`** (never `==`, `slice::eq` or `starts_with` on secret bytes; section 2.7.1 rule 4). A match returns `Ok((Seed, CreationWitness))` (the buffer becomes the `Seed`'s, not copied; the witness is bound to the classical identity key that the confirmed seed derives, so it names the account of this seed and no other; `ConfirmError::Internal` if that key cannot be derived, with the seed wiped as on every error); a mismatch zeroizes and frees the buffer. **A failed confirmation restarts the creation with a new seed:** `confirm` consumed the `PendingSeed`, so the old seed is gone and the caller runs `creation::begin` again; there is no retry against the same seed. The user retypes **one of the 16 display groups of 4 characters** (characters `4i` to `4i+3`, `i` in `0..16`), drawn uniformly by `begin` from the OS CSPRNG and shown by `confirmation_group()` (section 2.14 "Seed confirmation" and section 2.5.2). A malformed answer (not 4 or 5 kept characters, a rejected character, a wrong letter) is a `Mismatch` like a wrong one. The error carries no character of the answer or of the seed.
- **Honest limit:** a borrow does not stop the closure from copying the text. The closure belongs to the client and is a review point (it may draw the text and must not store it in a long-lived signal, clipboard or log); the text that the UI framework renders is outside this crate's control, like the typed input.
- **Compile-fail tests (`trybuild`):** (a) `Seed::generate` cannot be called from a dependent crate; (b) `PendingSeed` cannot be built with a struct literal, `Default`, `From` or `Clone`; (c) `expose_for_display` cannot be called on a `Seed`; (d) the `&str` of the closure cannot be returned from it (`R` cannot borrow it); (e) `PendingSeed::confirm` cannot be called twice (the value is moved).

**The sealed seed [A27]** (section 2.7.2 invariant 2; `crates/crypto/src/local_protection/seed_wrap.rs`; the AAD and the nonce are the rows `pigeon.store.seed.v1` and `pigeon.random.seed-nonce.v1` of section 2.3.1). The seed is sealed under the root key and kept inside `SQLCipher`, so a profile reopens with the password (and the keychain factor) alone. Record = `u8 version || nonce (12) || ciphertext of the 64 seed bytes || tag (16)` (93 bytes). The root key is per profile, so a record of another profile fails the tag. The record is opened in place: the ciphertext body is copied into the locked block of the new seed and decrypted there with its tag (`Seed::open_in_place`, called by `SealedSeed::open`). After the tag the block must hold one canonical seed (exactly 64 bytes of `[0-9a-z]`, checked by `Seed::open_in_place`) whose identity derives the same `account_id`, else `LocalProtectionError::Malformed` (a record that opens but holds a seed of another account is local corruption, like a non-canonical plaintext). The bytes reach the AEAD and nothing else: `SeedBlock::seal_for_store(SeedSealing)` is in the closed lists of `crates/crypto/tests/source_scan/capability.rs`; `SeedSealing` has a private field, so only `seed_wrap` builds one; `src/seed.rs`, `src/seed/block.rs` and the sink, `src/local_protection/seed_wrap.rs`, are in the digest manifest `crates/crypto/tests/capability_files.txt` (a body edit there that copies the bytes fails the digest). The record is always written with the account binding in one `SQLCipher` transaction (`pigeon_store::account_binding::bind_with_sealed_seed`, through `crates/sdk/src/profile/stored_seed.rs` `bind_with_seed`): a new profile and the profile of a recovery in their staged database (`profile::key_protection::create_staged`, which fills it with `open::staging::write_records`). An open never writes it: a profile without its sealed seed, its account binding or its device-id record is damaged and every open refuses it with `ProfileError::RecordMissing`, nothing written. The activation of a linked device ([ADR 0025 section 9.10](0025-device-linking-bundle.md#910-the-new-device-after-the-reply)) calls the same helper in its staged database, so a crash between the rename (step 4) and the open (step 5) leaves a profile that opens with the password alone; step 5 opens with `Profile::open_existing_in`.

**The seed creation capability.** The compiler holds the creation flow, not source tests:

| What | Held by |
|---|---|
| `Seed::generate(rng, creation::Token)` | `Token` has a private field and no derive; `creation.rs` makes it and has no non-test child module (a private field is visible to child modules); probes `!Clone`, `!Copy`, `!Default`; the test `the_creation_module_mints_the_token_only_where_pinned` parses the whole of `creation.rs` with `syn` against a closed list of definitions and mentions, refusing every other `mod`, item macro, `include!` and macro call, so a wrapper, a trailing module or a macro that hands one out fails (planted cases in `every_planted_way_to_hand_out_the_token_is_found`); compile-fail cases `seed_generate_is_not_public` (E0624), `creation_token_is_not_nameable` and `creation_token_cannot_be_built_outside_the_crate` (E0603) |
| The block lives in `seed/block.rs`, a leaf module (its field is invisible to `seed::typed` and `seed::generation`, which can only write a new block through `SeedBlock::filled`); `Seed::canonical_bytes(creation::Token)` | `the_seed_block_module_has_the_pinned_functions` (closed list of functions and of the places that read or write the block) and `every_planted_way_to_read_the_seed_block_is_found`; `seed_canonical_bytes_is_not_public` (E0624) |
| `CreationWitness::of_confirmed` (the one place that makes a witness) | the field is private and the function is private to `creation.rs`, which `PendingSeed::confirm` alone calls; no derive, so not `Clone`, `Copy` or `Default`; compile-fail cases `creation_witness_has_no_second_mint` (E0624), `creation_witness_has_no_struct_literal` (E0451), `creation_witness_is_not_clone` (E0599), `creation_witness_is_not_made_by_inference` (E0277), `creation_confirm_mints_one_witness` (E0382), with their twins in `tests/ui/pass/creation_witness_twins.rs`; the witness definitions are part of the closed lists of `creation.rs` in `source_scan/capability.rs` |
| `PendingSeed` fields and constructor are private; `expose_for_display` is the one public exit | `public_items.txt` lists every public item (`tests/it/public_inventory.rs`); `pending_seed_fields_are_private` (E0616) and `pending_seed_struct_literal` (E0451) |

#### 2.5.2 Recovery

- The seed is shown only once when the account is created, and the user is asked to confirm part of it: they retype one of its 16 groups of 4 characters, chosen at random by `crates/crypto` (section 2.14); the shown text has a check letter after each group, and the answer may include it (section 2.14, "Seed check letters"; section 2.5.1). A wrong answer discards that seed and the creation starts again with a new one (section 2.5.1).
- **Check my paper copy** (section 2.14, "Paper-copy check"): Security and recovery lets the user check the written seed without exposing the stored one. The user types **all 64 characters**, or the 80-character form with the check letters (section 2.1.2), in one secret field (under rules 16 and 36 of the [desktop client](../security/desktop-client.md), which has this check: its rule 17), masked by default and cleared after every result and when the screen closes; `crates/crypto` derives the `AccountId` from the typed text, compares it with this account's `AccountId` and drops it (the seed has no general accessor, section 2.5.1). The only answers about the comparison are "matches" and "does not match": **never a partial check**, never per group or per character, and never a hint about which group or character differs **from the stored seed**; the comparison with this account's `AccountId` is always of the full value. A format error (too short, a bad character, a count between the two forms) is the restore sentence and compares nothing. A failed check letter is a format error of the same kind (section 2.14, "Seed check letters"): it comes from the typed text alone, is found before anything is derived, names the groups to retype by number, and compares nothing. Nothing is changed or sent.
- Recovering = entering the seed on a new device, typed as 64 characters or as 80 with the check letters (section 2.1.2; a failed letter stops the recovery before any network call). The identity is derived from it; the account's records come from the directory nodes ([ADR 0014](0014-identity-record-transport.md)); the history comes from the swarms, whose storage is not built yet and whose design is not published yet.
- A device lost under tier T1 ([ADR 0002 section 2.1.1](0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules)) recovers the identity through the seed, and the local data of that device is lost: its history copy, its drafts and the contents of its OS credential store (the ADR 0008 keystore), including the T1 factor value; only what the swarms hold returns (swarm storage is not built yet, and its design is not published yet).
- **Recovery needs the `DeviceList` (flow F08; [ADR 0025 section 9.9](0025-device-linking-bundle.md#99-step-3-the-reply-and-step-4), A9 applied to recovery):** a node that serves the `IdentityDoc` of the account but no `DeviceList` is refused and the user tries another node, because an empty list would pick device id 1 and list a device that the real list does not know. The recovering device takes its device id from the join of the `DeviceList`s it fetched (the lowest free id), never from an empty list. A recovery whose listing may have reached a node keeps its profile, unopened, until a verified served list settles its key ([ADR 0025 section 9.9](0025-device-linking-bundle.md#99-step-3-the-reply-and-step-4)).
- There is no backup of the identity on any node.
- Without devices and without the seed, the account is unrecoverable. This is by design.
- Rotating the identity amounts to creating a new account (accepted limitation; what forces a new account is [ADR 0012 section 10.4](0012-crypto-agility-and-pq-roadmap.md#104-what-forces-a-new-account)).
- A seal (not built yet; designed in [ADR 0022](0022-account-seal.md)) ends an account permanently; it is not a rotation and names no successor.

### 2.6 Wrap libsignal for generation, parse locally

libsignal generates the seed; this crate parses and stores it itself (the alternatives are section 4, items 1 to 3).

- **Generation stays with libsignal.** It is the one place where a subtle bug (modulo bias, a short alphabet) could silently weaken every account; upstream draws with `rand`'s unbiased `slice::Choose` (`lib.rs` l.39-43) and is shared with Signal. The seed itself is not hedged: no secret exists yet (ADR 0013 §3.4). `generate` may leave one or more un-wiped stack copies of the 64 bytes, which cannot be fixed from outside; the mitigation is one small private function with nothing else in its frame, so the copies are as short-lived as possible and are overwritten by the next calls, with process hardening as the backstop.
- **Parsing is local code**, not libsignal's `from_str`: (i) it would put a second, un-wipeable copy of the typed secret on the stack for no gain, as the check is length 64 plus class `[0-9a-z]`; (ii) its error echoes the secret character; (iii) the normalization needs its own pass anyway. Equivalence with upstream is enforced by a test, not by calling it.
- **Storage is our own type**: zeros are allocated first and the secret is written in place, so moving a `Seed` moves a pointer and leaves no stack copies.
- **We do not take (b) now** because it adds an own random-sampling construction to review in exchange for removing transient stack copies of a value that is also transiently present in our own buffer. The triggers for the fallback, and the local generator it would use, are in 2.6.1.

#### 2.6.1 Generation and parsing of the seed

The seed is **generated by libsignal and parsed locally**.

- **Generation [A11].** libsignal's `AccountEntropyPool::generate(&mut rng)` with the OS CSPRNG through the crate's one aborting draw path `crate::random::AbortingRng` ([ADR 0013 section 3.6](0013-randomness.md#36-generator-failure-aborts-the-process-decision-d5)) over `rand::rngs::OsRng` (rand 0.9), health-checked at the first draw ([ADR 0013 section 3.7](0013-randomness.md#37-start-up-health-check-decision-d6)); the seed itself is not hedged, because no secret exists yet ([ADR 0013 section 3.4](0013-randomness.md#34-where-hedging-is-impossible-and-what-covers-it-decision-d4)). The 64 bytes are copied immediately into the crate's own zeroizing buffer with a `core::fmt::Write` sink that writes the `Display` output (no heap `String`; test `generate_into_zeroizing_buffer_without_heap_string`: the pool's text lands in the caller's locked `Secret` block, same address, 64 alphabet bytes; a counting global allocator would need `unsafe`, which the workspace forbids), then the pool is dropped. `generate` may leave **one or more** un-wiped stack copies of the 64 bytes (the pool is returned by value, is neither `Zeroize` nor wiped on drop, and the compiler may keep temporaries or duplicate moves); this cannot be fixed from outside. `generate`, the `Display` sink and the drop of the pool live in **one small crate-private function** of the key adapter (`keys/entropy_pool.rs`, `#[inline(never)]`, no logging, no other secret, no `.await`, nothing else in its body; the pool never leaves it), so that the frame holding the copies is as short-lived as possible and is overwritten by the next calls; process hardening (no core dumps, and the seed's own block in locked memory, section 2.7.1 rule 11; section 2.7.2 item 4) is the backstop. Seed generation and the confirmation group draw through `AbortingRng` (over `OsRng`, poison flag, fixed line with `write_all`, `std::process::abort()`); a source test (`tests/it/source_rules.rs`) refuses `OsRng` outside `src/random.rs` and every library call that picks its own generator.
- **Parsing typed or received seeds** is local code (section 2.1.2), never libsignal's `from_str`. Equivalence with upstream is enforced by a test, not by calling it.
- **Storage.** `Seed` is the crate's own type with storage `Secret<[u8; 64]>`, the handle of the locked-allocation port (section 2.7.1 rule 11): a mapping of its own, locked and on Linux left out of core dumps, or a zeroizing heap block where the lock is refused. Zeros are allocated first and the secret is written in place, so moving a `Seed` moves a pointer and leaves no stack copies. The handle is not a `Box` over the bytes (rule 11). No `Debug`, `Display` or `Clone`. `AccountEntropyPool` never appears in a public signature, field or error.
- **Not used:** libsignal's derivations from the pool (the SVR key and the `BackupKey`).
- **Canary tests** in `crates/crypto` (dev use of libsignal is allowed there): the equivalence test above; the vectors of section 2.4.1; and `libsignal_hazards_are_still_true` (the `Debug` and `Display` leak; `PrivateKey` and `IdentityKeyPair` are `Copy`), so that an upstream change fails loudly and the ADR is revisited.

**Fallback: generate locally too.** Generation implemented locally, with `AccountEntropyPool` removed from product code and kept in tests as a format oracle, is triggered by any of: upstream changes the alphabet, the length or the `generate` signature in a way that changes the format; the equivalence test fails; a security review judges the un-wiped stack copies inside `generate` (one or more, see above) unacceptable. The local generator uses rejection sampling over OS random bytes: accept a byte only if it is below 252, symbol = alphabet[byte % 36] (252 = 7 x 36). It is an own construction and is marked for security review.

### 2.7 Rules for `crates/crypto` on libsignal secret types

1. **Raw bytes never cross the API.** libsignal's secret types print or copy their bytes and are not under our control, so none of them appears in a public signature. The check needs no extra tool and fails by itself on any new public item or trait impl: a `pub use` is denied, every public signature is bound explicitly, and an inventory built from the source must equal a checked-in list. `cargo public-api` is not the list of `crates/crypto`: it builds on rustdoc JSON, which needs a nightly toolchain that only the derived image of `tools/refactor` has, so the stable image checks `crates/crypto` with the inventory. It is the check of `pigeon-keys` (ADR 0004 section 3).
2. **Wrap immediately.** A secret buffer is zeroizing from the line it is created.
3. **Re-derive, do not store.** One persisted root, the `Seed`, and every key from it is derived on demand and used inside one scope, so there is one root and no unwiped serialization to protect. "Root" here means the seed derivations; the root key of ADR 0002 (wrapped) and the keys sealed under it are not determined by the seed alone and are out of this rule. The in-memory `IdentityPrivateKey` of a `Session` is the cache the rule allows.
4. **Never compare secrets with `==`.** `PrivateKey: PartialEq` is not constant-time; compare public keys, or use `subtle::ConstantTimeEq`.
5. **Do not call `serialize()` on private material**: it returns unwiped heap bytes. The plaintext of `message_decrypt` is wrapped in `Zeroizing` in the same expression, in the one helper `session::decrypt::decrypt_wrapped`, and the provisioning payload puts the seed at a fixed place so that `from_provisioning` reads it straight from the `Zeroizing` plaintext. A protobuf `string` or `bytes` field would be turned into an owned value by the decoder, outside any guard and never wiped. libsignal-internal copies of the plaintext are residual (section 3).
6. **`Copy` means every use may leave a copy.** Those copies cannot be wiped from outside; the mitigation is minimal scope and process-level controls.
7. **Errors and logs carry no secret material** and no character of the input.
8. **Test seeds are labelled**; real seeds never appear in the repository.
9. **Crates fixed for this purpose.** RustCrypto crates are allowed only when a decision fixes them. They are the versions already in libsignal's tree, so no second copy of a primitive enters through us. The graph still holds duplicates (libsignal crates, crates below them and build chains pull them in), so the rule is per crate: each of Pigeon's crates depends on one version of each, and `cargo-deny` denies multiple versions with an exact skip for every duplicate except the newest. A third version of an already-duplicated crate, a new version of a skipped crate and a moved skipped version all fail CI until a reviewer decides. Outside `pigeon-crypto`, a random value with a security role comes from the OS CSPRNG and never from `ThreadRng`: it panics when an OS reseed fails and is not reseeded after fork.
10. **State wiping is best effort**: `hkdf` 0.13.0 has no `zeroize` support. A source read found that the HMAC states are wiped on drop, while one stack copy of the PRK and of the last output block, which for a 32-byte output is the derived key itself, stays (2.7.1 rule 10).
11. **`mlock` of the secret buffers** goes through the locked-allocation port in `crates/platform`, the only crate with platform `cfg`, and every fixed-length secret type reaches it through `Secret`. The port returns its own handle type, because on stable Rust a locked buffer cannot be a `Box<T>`: a `Box` built from a raw locked pointer would be freed by the global allocator with no zeroing and no `munlock`. `mlock` works per page and is not reference counted, so every buffer has a mapping of its own; on Linux it is also left out of core dumps. Where the lock is refused or does not exist, the buffer is a zeroizing heap block and the process reports it once (2.7.1 rule 11). The port does not reach stack copies, libsignal's `Copy` types, libsignal-internal buffers or the variable-length secret buffers.
12. **Chosen-key primitives live with their construction.** A function that takes any key and any nonce lets a caller build a construction no review saw: a second AEAD under the root key with its own nonce scheme (the root-wrap nonce of ADR 0013 §3.3 row 6 is safe because only the primitive layer makes it, from the root key it holds), a bare HMAC that rebuilds HKDF without the labels of section 2.3, or an AES-CTR pass that opens a GCM body without its tag. The raw output of a factor source is the hardware secret before the HKDF of ADR 0008 §2.8; read outside `factor.rs`, it could enter a wrap without its label or reach a log. So each name is banned in the crate's `clippy.toml`, the allowed sites are the digest-pinned rows of the suppression list, and a new site is a security review, not an edit.

#### 2.7.1 Rules on secret types and libsignal types

1. **Raw bytes never cross the API.** The libsignal types `PrivateKey`, `IdentityKeyPair`, `KeyPair` and `AccountEntropyPool` do not appear in any `pub` signature, field, trait return or error of `crates/crypto`. The one forced exception is the libsignal `IdentityKeyStore` implementation, whose trait returns `IdentityKeyPair` by value; it lives in a private module, builds the pair from the seed on each call and is listed in the review. The rest is enforced by a public-surface check that needs no extra tool:
   - `crates/crypto` has `#![deny(clippy::pub_use, unreachable_pub)]` (clippy runs with `-D warnings`, pedantic on): no `pub use` re-export, so no libsignal type becomes nameable as `pigeon_crypto::...`.
   - `crates/crypto/public_items.txt` (the inventory test below) pins the signature of every public item. `crates/crypto/tests/it/public_surface.rs` binds by compile every re-exported item (each `use` line of `public_items.txt`, required in the same change) and the signatures it lists, as a second pin, each to its **explicit** signature (for example `let _: fn(&Seed) -> IdentityPrivateKey = Seed::identity;`): a change of one of them, in particular one that mentions a libsignal type, is a compile error there and a reviewed edit.
   - **Inventory test.** `crates/crypto/public_items.txt` is checked in and is the complete list of the public surface, one normalized line per item. `crates/crypto/tests/it/public_inventory.rs` parses every `.rs` file under `crates/crypto/src` with `syn` (dev-dependency only, `full` feature; rule 9), builds the same list from the source and requires it to be **equal** to the file, in both directions: a new `pub` item (fn, method, struct, enum and its variants, trait, type alias, const, static, `mod`, field, `macro_export` macro) that is not in the list fails; a list entry with no item in the source fails (stale entry); a duplicate line fails. Every **trait impl** counts, because `impl Debug for Seed` is public surface without a `pub` token: each `impl Trait for Type` is a line of its own, and each `#[derive(..)]` list is listed per derived trait (so a `#[derive(Clone)]` added to `Seed`, or a manual `impl Serialize for HistoryKey`, fails until the list is edited). Because the lints make `pub` mean "reachable" (`unreachable_pub` is denied; `pub(crate)` and `pub(in ..)` are not listed), the `pub` tokens are the surface; the test also **fails on any `macro_rules!` definition and on any macro invocation in item position** other than a derive, and on any file it cannot parse. The test checks that no line of the list mentions `libsignal`, `PrivateKey`, `IdentityKeyPair`, `KeyPair` or `AccountEntropyPool` in a type position. It runs as an ordinary `cargo test` of the crate (stable toolchain, no rustdoc JSON). It has silent-pass controls against fixture crates that `tests/it/public_inventory.rs` writes to a temporary directory (an empty source directory, an unparseable file, an empty or unparseable list, a list line with an unknown format, a duplicate list line, a new `pub fn`, a new `pub` field, a new `impl Debug for Seed`, a new `#[derive(Clone)]`, a removed item, and a `macro_rules!` that defines a `pub fn`: each makes the inventory fail; the unchanged fixture passes). Every edit of `public_items.txt` is a security review point.
   - A `trybuild` compile-fail test shows that `libsignal_protocol::PrivateKey`, `IdentityKeyPair`, `KeyPair` and `AccountEntropyPool` cannot be obtained from the public API (no public item converts to or from them, and they do not resolve through `pigeon_crypto`).
   - `cargo public-api` is not used for `crates/crypto`: it needs rustdoc JSON, which needs a nightly toolchain that only the derived image of `tools/refactor` has, and the stable dev image runs this inventory. It reads `pigeon-keys` alone (host only). If it is ever adopted for `crates/crypto`, its `public-api` diff replaces the `syn` inventory as the authoritative list and keeps the same rules (it fails on any difference, and the silent-pass fixtures above are ported to it).
2. **Wrap immediately.** Every buffer that holds secret bytes is `Zeroizing<..>` from the line it is created: the HKDF output of a secret type is its locked `Secret` block, which `expand` writes into; never an intermediate `Vec` or `String`.
3. **Re-derive, do not store.** The root of the seed derivations of section 2.4.1 is the `Seed`, and it is persisted only as the sealed record of section 2.5.1. No key derived from it (`IdentityPrivateKey`, the ξ of `IdentityPqKey`, `HistoryKey`) is persisted. The identity private key is derived on demand (`seed.identity()`), used inside one function scope for signing, key agreement or public-key derivation, and only the result leaves. No `IdentityKeyPair` or `PrivateKey` in a struct field, `static`, cache, channel, closure kept alive, or held across an `.await` in the crate's code. The one allowed cache is the in-memory `IdentityPrivateKey` of a `Session`. The cost is one HKDF plus one scalar base multiplication per use; if a hot path proves it needs a cache, cache the 32-byte `IdentityPrivateKey` (a locked `Secret` block, rule 11), never libsignal types. **Out of the scope of this rule:** the root key of [ADR 0002 section 2.1.1](0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules) (wrapped) and the keys sealed under it (section 2.3.1, "Records sealed under the root key"), which the seed alone does not determine.
4. **Never compare secrets with `==`.** `PrivateKey: PartialEq` is derived over a byte array and is not constant-time. The crate's secret types do not implement `PartialEq`. To compare keys, compare **public** keys (`PublicKey: PartialEq` on public data is fine). If equality of secret bytes is ever required, use `subtle::ConstantTimeEq` (subtle 2.6) and record why. It is required once: the seed confirmation of section 2.5.1.
5. **Do not call `serialize()` on private material in product code.** `PrivateKey::serialize()` (`Vec<u8>`) and `IdentityKeyPair::serialize()` (`Box<[u8]>`) return unwiped heap bytes and, for `PrivateKey`, the clamped scalar rather than the seed-derived bytes. Tests may call them. If a libsignal trait ever forces it, the result is wrapped in `Zeroizing` on the same line. The same holds for decryption: the `Vec<u8>` plaintext that libsignal `message_decrypt` returns is wrapped as `Zeroizing::new(message_decrypt(..)?)` in the same expression, in the one helper `session::decrypt::decrypt_wrapped`, in particular for the provisioning message that carries the seed ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps) step 2): `Seed::from_provisioning` reads it through that guard and the guard is dropped at the end of the function. **Payload format requirement** ([ADR 0025 section 9.7](0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload)): `Seed::from_provisioning` reads the seed **directly from the `Zeroizing` plaintext**: the seed sits at a fixed, known place of the plaintext (a version byte followed by the 64 seed bytes, strict total length) and is copied once into the `Seed` buffer (a locked block, rule 11). The seed must **not** travel in a protobuf `string` or `bytes` field that a decoder (`prost`) turns into an owned `String` or `Vec`, because that copy is outside any guard and is never wiped. Other fields (a nonce) may be parsed around the seed bytes, but no intermediate owned value ever holds the seed; a test checks that a payload with the seed anywhere else, with a wrong length or with trailing bytes is rejected. Residual risk, not fixable from our side and not audited here: libsignal-internal copies of the plaintext and of the key material around it (decryption working buffers, buffer growth inside the `Vec` before it is returned, message and chain keys, session state in the record) are outside the wrapper.
6. **`Copy` means every use may leave a copy.** `PrivateKey` and `IdentityKeyPair` are `Copy`, have no `Drop`, and `PrivateKey::deserialize` builds the key through a local array. Wiping of those copies is impossible from outside; the mitigation is minimal scope (rule 3), small functions, and process-level controls (no core dumps, section 2.7.2 item 4). The locked memory of rule 11 holds only the crate's own buffers, not these copies.
7. **Errors and logs carry no secret material and no character of the input** (section 2.1.2, rule 4 of "What the parser must not do"). No `tracing` field, panic message or `expect` string contains a seed, key or derived value.
8. **Test seeds are labelled.** Only the vectors of section 2.4.1 (and generated seeds that exist for one test) appear in tests; real seeds never appear in the repository.
9. **Crates fixed for this purpose [A3]** (the RustCrypto crates are allowed only when a decision fixes them): `hkdf` 0.13.0, `sha2` 0.11 (0.11.1 resolved), `zeroize` 1.8.2 or newer within 1.x (1.9.1 resolved), `subtle` 2.6 (required: seed confirmation and rule 4), `rand` 0.9 (the version libsignal's `generate` signature uses). They are the versions already in libsignal's tree. The graph does not hold one copy of each crate: `rand`, `rand_core`, `getrandom`, `digest`, `syn`, `thiserror` and others come in two or more versions, pulled in by libsignal crates, by crates below them and by build-dependency chains. Which crate pulls which duplicate is read from `cargo tree -d -i <crate>@<version>` on the real workspace lockfile, not from this section.
   - Each of Pigeon's own crates (`crates/*`) depends directly on **one** version of each crate fixed above and of `hmac`, never on a second version. `rand` is split by crate: `pigeon-crypto` uses `rand` 0.9 (under the workspace key `rand09`) and its `Cargo.toml` never names `rand` 0.10; no other member names `rand`, `rand_core` or `getrandom` in any dependency table (the `[[bans.deny]]` rows for `rand`, `rand_core` and `getrandom` of `deny.toml` hold the edge in every dependency kind; `[crypto-rand]` of the metadata check holds the 0.9 series of `pigeon-crypto`), and libp2p still requires `rand` 0.10, so the 0.9/0.10 duplicate exists whatever our crates do. Outside `pigeon-crypto`, a random value with a security role (challenge nonces, unguessable tokens or identifiers) comes from a `pigeon-crypto` function that draws on the aborting path of [ADR 0013 section 3.6](0013-randomness.md#36-generator-failure-aborts-the-process-decision-d5) (row 12: `random::node_challenge_nonce`), never from `ThreadRng`, `rand::rng()` or `rand::random()`: `ThreadRng` panics when an OS reseed fails and is not reseeded after fork. `hkdf`, `hmac`, `zeroize` and `subtle` resolve to a single version in the lockfile; `sha2` resolves to a single version among our crates' direct dependencies (0.11.1). The dev-dependencies `syn` (2.x, `full`) and `trybuild` use a version already in the lockfile where one exists; a new duplicate is decided like any other.
   - `cargo-deny` runs with `bans.multiple-versions = "deny"` and an explicit `[[bans.skip]]` entry (crate and exact version `name@=x.y.z`, with a comment naming the crates that pull it in, taken from `cargo tree -d -i`) for every version of a duplicated crate **except the newest**, so a third version of an already-duplicated crate also fails. The skips are derived from `cargo tree -d` of the real workspace lockfile and nothing else.
   - A skip is exact, not a range. Any new duplicate, a new version of a skipped crate, or a skipped version that moves fails CI until a reviewer decides on it; every libsignal, libp2p or OpenMLS bump re-reads the skip list (section 2.8.1).
10. **State wiping is best effort.** `hkdf` 0.13.0 has no `zeroize` support (no `Drop`, no feature); `hmac` 0.13 and `sha2` 0.11 have an optional `zeroize` feature (`digest/zeroize`). It is enabled on both as direct dependencies of `crates/crypto` and of `crates/crypto-primitives`, the crate that derives from the seed (feature unification covers `hkdf`'s inner `hmac`); a test of that crate binds `Sha256: ZeroizeOnDrop`, so a manifest without the feature does not compile. What remains after use was read from the sources (the module notes of `crates/crypto-primitives/src/seed.rs`, section 2.7.4): the PRK-derived HMAC states are wiped on drop; one stack copy of the PRK and of the last output block, which for a 32-byte output is the derived key itself, stays until the frame is overwritten (a residual risk, section 3). No runtime test checks the residue.
11. **`mlock` of the fixed-length secret buffers: the locked-allocation port** (section 2.7.2 item 4). Every fixed-length secret type (`Seed`, `IdentityPrivateKey`, `HistoryKey`, the root key, `PwKey`, the wrap key, `Factor`, the prekey secrets, ...) holds `Secret<[u8; N]>` of `pigeon-crypto-base`, the one swap point, and `Secret<[u8; N]>` holds `pigeon_platform::locked_memory::LockedBytes<N>`, the handle of the port in `crates/platform`, the only crate with platform `cfg`. The block trait of `Secret` is sealed to byte arrays, so the field type binds every secret to the port at compile time: there is no install step and no window in which a secret lands on the heap first. `crypto-base` reaches `platform` through its one internal edge (ADR 0004 section 3) and names nothing else there; `crates/crypto` contains no `unsafe` or platform call of its own. `RawOutput` and `T1Value` of the keystore port hold `LockedBytes` directly (ADR 0008 section 2.7). Built:
    - **Its own handle type, not a `Box` over the locked bytes.** On stable Rust a locked buffer cannot be a `Box<T>`: `Box<T, A>` with a custom allocator needs the unstable `allocator_api`, and a `Box` built from a raw locked pointer would be freed by the global allocator with no zeroing and no `munlock`. `LockedBytes<N>` is one pointer wide (the descriptor of the mapping, or the heap form below, sits behind it), so moving a secret moves one pointer. It is not `Clone` and has no `Debug`, `Display`, `Serialize`, `Deref` or `AsRef`; the bytes leave only through `bytes` and `bytes_mut`, which `Secret` lends only as `expose` and `fill_in_place`, and no function of `Secret` returns or lends the handle. The rules of section 2.5.1 (no `Clone`, no `Debug`, ...) do not change.
    - **One mapping per buffer.** `mlock` and `munlock` act on whole pages and are not reference counted, so a single `munlock` would unlock a page for every buffer on it. Every buffer is therefore an anonymous page-rounded mapping of its own (`memmap2` `=0.9.12`, `MmapMut::map_anon`, `lock`, `unlock` and `advise`, all safe functions, so `platform` keeps `unsafe_code = "forbid"`): the cost is one page of `RLIMIT_MEMLOCK` per live secret, and the bytes past `N` stay zero. On Linux the mapping is also marked `MADV_DONTDUMP`; a refused map, lock or advice refuses the whole mapping, so a locked buffer is always one a dump leaves out. Each secret costs one `mmap`, `mlock` and `madvise` and, at drop, one `munlock` and `munmap`; one mapping per live secret stays far below `vm.max_map_count`. A secret is allocated only from local state or from bytes a libsignal session has already decrypted and authenticated; no secret allocation is reached from unauthenticated network input.
    - **Drop order:** zero the bytes (`zeroize`), then `munlock`, then `munmap`. The heap form is zeroed, then freed.
    - **Degraded, never failing.** Where the lock does not exist (the web, Windows) or is refused (`RLIMIT_MEMLOCK`; `harden_process` raises the soft limit to the hard one at start on Linux, section 2.12, so only the hard limit of the host counts), the buffer is a zeroizing heap block instead, still wiped on drop, and the process writes one fixed line to standard error, once (an `AtomicBool` swapped before the write, `write_all` with the result ignored, no `log` or `tracing` call): `pigeon: secret memory could not be locked on this host; secrets may reach swap`. The line carries no secret byte, address, length or error text. On the web nothing is printed. Windows locked pages (`VirtualLock`, `WerRegisterExcludedMemoryBlock`) are not built; Windows takes the heap form, and the start gate refuses Windows before any secret exists (section 2.12). macOS is admitted at start and locks with the same unix source, without the advice.
    - **Budget: one page per live secret, against `RLIMIT_MEMLOCK`.** The peak per process kind, every row at its cap in code at once (an upper bound; 4 KiB pages). The client kind is a process with one profile open: `pigeon-cli`, for one command (`crates/cli/src/main.rs`), and the desktop client, while its account is open.

      | Process | Holders | Live at once (cap in code) | Pages |
      |---|---|---|---|
      | client | `Seed`, `IdentityPrivateKey` (key store and session copy), ξ of `IdentityPqKey`, `DeviceAuthKey` | one each per open profile | 5 |
      | client | root key, database key, hedge key, record keys (tag and set) | one each per open profile | 5 |
      | client | unlock and wrap: `Password` (1 024 bytes), `PwKey`, the IKM, `WrapKey`, `Factor`, `RawOutput` (256 bytes), `T1Value` | one unlock at a time | 7 |
      | client | prekeys: the held set (signed, Kyber of 3 169 bytes, the retired pair, one-time) and one new batch (signed, Kyber, one-time) | 4 + `MAX_HELD_ONE_TIME_PREKEYS` (100, `crates/crypto/src/prekeys.rs`) and 2 + `MAX_ONE_TIME_PREKEYS_PER_PUBLISH` (100) | 206 |
      | client | own mailbox keys `MK` and `WK` | 2 per network, `MAX_NETWORKS` (64, `crates/proto/src/identity_records/limits.rs`) | 128 |
      | client | received write keys of one send | one per recipient device, `MAX_DEVICE_ID` (127); a send borrows the profile's one `Receiver` | 127 |
      | client | device linking: temporary identity key, temporary device key, signed, Kyber, one-time prekeys, nonce | 5 + `MAX_ONE_TIME_PREKEYS_PER_PUBLISH` (100) | 105 |
      | client | history: `HistoryKey` and the object key of one seal or open | 2 per call | 2 |
      | client, existing device | received grants carried by device linking (`Profile::with_received_grant`) | one: the planner works on the sealed rows (`Profile::received_grants`, public fields only) and the writer of the provisioning opens one grant at its append and drops it before the next (ADR 0025 section 2.8.6), however many grants the account holds | 1 |
      | client, existing device | grants of the linking reply (`parse_confirmed`, `crates/core/src/linking/reply.rs`) | at most 255 (a one-byte count) | 255 |
      | client, new device | grants parsed from one provisioning (`parse_payload`, a `Vec<ReceivedCarriedGrant>`) | at most 1 828 = floor((258 048 - 5 - 73 - 87 - 2) / 141), the terms of `MAX_CARRIED_CORRESPONDENTS` (ADR 0025 section 2.8.2); 141 = `GRANT_SENDER_BYTES` 64 + the record's `FIXED_LEN` 75 + a one-byte network id + a one-byte node | 1 828 |
      | node | none: the node holds no secret type of `pigeon-crypto`; its libp2p keys stay in libp2p's heap (ADR 0031 R4) | 0 | 0 |

      The bounded client rows sum to 585 + 1 + 255 + 1 828 = 2 669 pages (10 676 KiB), above the Linux default `RLIMIT_MEMLOCK` of 8 MiB (2 048 pages; the default since kernel 5.16, `MLOCK_LIMIT` of `include/uapi/linux/resource.h`); the older default of 64 KiB is 16 pages. Past the limit, later buffers take the heap form with the one report line, in allocation order: under any limit the first buffers stay locked (the unlock chain, then the profile's own keys, come first).
    - **Tests (real syscalls, no mocks; `crates/platform/src/locked_memory/tests.rs`, run under nextest, one process per test):** (a) `dropping_one_keeps_the_other_locked`: two live buffers, drop one, the other's mapping still shows `Locked:` in `/proc/self/smaps` and the dropped one is unmapped; (b) `release_hook_sees_zero_bytes_at_unlock` (a `cfg(test)` hook at the release step, in both forms) and `the_region_is_unlocked_before_it_is_freed` (`Locked: 0` right after the unlock, before the unmap); (c) `degraded_allocation_reports_once`: a child process with `RLIMIT_MEMLOCK` lowered to zero makes three buffers, which work, are zero at release and leave standard error equal to the one line; (d) the compile-fail cases `crates/platform/tests/ui/both/a_locked_buffer_*` (no `Clone`, `Debug`, `Display`, `Deref` or `AsRef`). `secret_pages_are_excluded_from_dumps` finds `dd` and `lo` in the `VmFlags` of a buffer's mapping and no `dd` on the heap. A locked test fails, never skips, when `RLIMIT_MEMLOCK` is below the pages it locks. `pigeon-crypto-base` binds `Secret<[u8; N]>` to `LockedBytes<N>` by compile and checks `a_secret_lives_in_locked_memory`.
    - **What it does not reach:** stack copies. Library copies are inherent: libsignal's `Copy` types and libsignal-internal buffers (rules 5 and 6), the stack PRK and last output block of HKDF (rule 10), and the password residues of [ADR 0002 section 2.10](0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks), R1. Own stack temporaries are wiped on drop, but a by-value move may leave an unwiped copy: the signing randomness of `IdentityPqKey` (one block per signature, the by-value `OneShotBlock`, and the copy that `ml-dsa` draws into its own stack) is not locked and needs no lock, because the security of an ML-DSA key does not rest on that randomness (FIPS 204, section 3.4). The sealed seed is opened in place: its body is copied into the locked block of the seed and decrypted there with its tag (`Seed::open_in_place`), so no plaintext seed passes through the stack. Also outside: the variable-length secret buffers (`SecretPayload`, `PaddedPlaintext`, decrypted plaintexts, serialized session records, decrypted store rows, and the typed password and seed lines before they are parsed into their fixed-length types), which stay zeroizing heap blocks; the linking nonce of `pigeon-sdk`, which sits outside the crypto family, stays a zeroizing array. `mlock` keeps a page out of swap, not out of a hibernation image, which the operating system writes from RAM (threat model section 2.2).
12. **Chosen-key primitives and the raw factor output stay in their construction's file.** [ADR 0008 section 2.7](0008-keystore-second-factor.md#27-the-factor-port) rule 2 keeps labels, HKDF and AEAD in `crates/crypto` and its primitive layer `crates/crypto-primitives`; inside them each stays in the files of a reviewed construction:
    - (a) The raw output of a factor source (`FactorSource::raw_output`, `RawOutput::bytes`) is read only in `crates/crypto-primitives/src/factor.rs`, which asks the source, checks the raw output and makes the `Factor`; every other caller takes a `Factor` from `derive_factor` ([ADR 0008 section 2.7](0008-keystore-second-factor.md#27-the-factor-port)).
    - (b) AES with a caller-chosen key exists only in the key adapter `pigeon-keys` (`crates/keys/src/aead.rs`, section 2.9.1, "The typed key funnel"), whose AES-256-GCM seal and open take the purpose key types `ObjectKey` (the history objects, ADR 0019) and `WrapKey` (the local records, [ADR 0002 section 2.7.1](0002-password-kdf.md#271-salt-fresh-values-password-change-the-wrap)), never raw bytes, and neither converts into the other. `crypto` has no edge to `signal-crypto`, so it cannot name `Aes256GcmEncryption`, `Aes256GcmDecryption`, `Aes256Ctr32`, `aes_256_cbc_encrypt` or `aes_256_cbc_decrypt` at all. AES-CBC and AES-CTR have no product site: neither authenticates, and CTR over a GCM body opens it without its tag.
    - (c) HKDF and HMAC with a caller-chosen key (`hkdf::{Hkdf, HkdfExtract, SimpleHkdf, SimpleHkdfExtract, GenericHkdf, GenericHkdfExtract}`, `hmac::{Hmac, HmacReset, SimpleHmac, SimpleHmacReset}`) are named only in `crates/crypto-primitives/src/seed.rs` (the seed derive), `src/unlock.rs` (the three wrap keys, whose labels are private and whose output goes straight into the `WrapKey` of the key adapter), `src/factor.rs` (the factor, whose label and raw length are rows of its kinds table), `src/local_protection.rs` (the record keys, the tag and the sum element) and `crates/crypto/src/random.rs`; the object key of a history object is expanded in `src/seed.rs` and goes from the locked block straight into the `ObjectKey` of the key adapter. The password hash is named only in `crates/crypto-primitives/src/password.rs`: `crates/crypto` has no edge to `argon2`.
    - Enforcement: the crate-specific entries of `crates/crypto/clippy.toml` ban each name (run with `-D warnings`); no site can silence an entry (the root manifest forbids both lints), and the product file that may name one is held by a digest in `crates/crypto/tests/capability_files.txt`; the negative controls `examples/forbidden_factor_raw_calls.rs` and `forbidden_chosen_key_types.rs` (feature `lint-negative-controls`) are run by `tests/clippy_disallowed.rs`. The wrap key and the password key are held by the surface of the primitive layer (`crates/crypto/tests/it/primitives_surface.rs`: a closed set of parameter shapes, so no function takes a label, a salt rule, a free cost or a length) and by the compile-fail cases `password_key_takes_no_raw_cost`, `cost_is_not_built_by_hand`, `password_key_has_no_byte_exit`, `unlock_takes_no_label`, `unlock_inputs_are_typed`, `unlock_output_is_the_wrap_purpose_key` and `factor_takes_no_raw_output` of `crates/crypto/tests/ui/boundary/`, with their twins in `tests/ui/pass/password_chain_purpose_twins.rs`. The AES of (b) is held by the crate boundary: the compile-fail cases `signal_crypto_aes_gcm`, `aead_takes_a_purpose_key_not_raw_bytes` and `aead_keys_do_not_cross_purposes` of `crates/crypto/tests/ui/boundary/`. The constructors of the purpose keys, `pigeon_keys::aead::WrapKey::new` and `ObjectKey::new`, are public in the adapter, so the `disallowed-methods` entries of `crates/crypto/clippy.toml` ban both in `crates/crypto` (negative control `examples/forbidden_chosen_key_calls.rs`); the key of a root key is made in the primitive layer (`RootKey::aead_key`, no site in `crates/crypto`), and the reviewed site is the test site `tests/it/history_header.rs` (`seal_chunk`); the root key is held by the compile-fail cases `root_key_has_no_byte_exit`, `root_key_is_not_built_from_bytes`, `root_key_field_is_private` and `hedge_key_takes_the_root_key`; the object key of a history object is built in the primitive layer, and the vector tests of `src/history/vector_tests.rs` derive it from the header. A new site is a new row and a security review.

#### 2.7.2 Invariants on secrets (items 1 to 5)

1. The password is never stored, never logged and never leaves the process. It lives only in memory, in `zeroize` types.
2. Private keys and the seed never exist in clear outside the device's memory. On disk they are only inside SQLCipher. They only travel during linking, inside a libsignal session.
3. Secret types (`Password`, `Seed`, `IdentityPrivateKey`, etc.) do not implement `Serialize`, `Debug` or `Display`. They only leave through an explicit function that encrypts them. Single exception: the seed is shown once at account creation (section 2.5.2) via `expose_for_display` (section 2.5.1). That nobody can bypass this is checked with compile tests (`trybuild`).
4. Core dumps are disabled at process start (ADR 0004; `harden_process`: on Linux `RLIMIT_CORE` 1, an empty dump filter and `PR_SET_DUMPABLE` 0, on macOS `RLIMIT_CORE` 0, section 2.12). Every fixed-length secret buffer sits in a mapping of its own, `mlock`ed and, on Linux, marked `MADV_DONTDUMP` (section 2.7.1 rule 11), so it stays out of swap and out of a core dump even where a dump is forced. Not covered (threat model §2.2): the variable-length secret buffers, a host whose hard `RLIMIT_MEMLOCK` refuses the lock (the soft limit is raised to the hard one at start; the heap form, reported once), hibernation images, which the operating system writes from RAM, and Windows, whose locked pages are not built. The gate `target_gate` (`crates/platform/src/target_gate.rs`; [ADR 0004 section 13.5](0004-crate-graph.md#135-decision-rows-about-the-crate-graph)), which `harden_process` asks first, admits Linux and macOS and refuses every other native target, Windows among them. On macOS a core dump is held off by the `RLIMIT_CORE` of 0 alone, and the locked buffers carry no dump mark.
5. No node receives anything it could decrypt.

#### 2.7.3 Module notes: the account and device records of `crates/store` and `crates/core`

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/core/src/account.rs`.**

The identity of one device: the recovery seed, the device id and the
device's `registration_id`.

 The seed creation flow belongs to
`pigeon-crypto` (`creation`); an account is opened from a seed the caller
already holds, or from the one that flow just confirmed.

The account's public keys (`AccountKeys`: the identity key, the ML-DSA-87
key, its `pq_key_hash` and the `AccountId` of both) come from one place,
`seed_account_keys`, which runs `RecordSigner::new` over the seed pair, so
the classical key is never paired with a PQ key from another source (ADR 0012 section 10.6). An `Account` derives them once, on first use, and
keeps them: they are public, and the ML-DSA-87 key expansion is the
expensive step.

The `registration_id` is created once per device and kept with the device
state (ADR 0025 section 10, `pigeon_store::device_state::DeviceState`). `core` has no
storage, so the caller reads it from there and hands it in; every bundle
and every session this account starts then carries that one value.

**Module notes: `crates/store/src/account_binding.rs`.**

The account a profile belongs to (ADR 0025 section 10).

A profile holds one device of one account: its device authentication key is
listed in that account's `DeviceList`, and its published prekeys are signed
for it. Opening the profile with the seed of another account would run the
device key and the prekeys under an identity that never listed them, so the
profile remembers its account id and refuses a seed that derives another.

One record, `account.id.v1`, holds the 32 bytes of the public
`AccountId`; it is not a secret, and it sits inside the `SQLCipher` page
encryption like every record. The first open of a profile binds it
(`Database::put_if_absent`, so two handles that race still end with one
account: the first insert wins and the other compares against it).

Next to it, one record `seed.sealed.v1` holds the account's seed sealed under
the root key (`SealedSeed`, section 2.7.2 invariant 2), so the profile reopens with
the password alone. `bind_with_sealed_seed` writes both records in **one**
`SQLCipher` transaction: a profile never holds a sealed seed without the
binding that names its account. The sealed seed is written once and never
replaced; its AAD names the bound account, and `SealedSeed::open` checks the
opened seed against the binding again.

**Module notes: `crates/store/src/device_state.rs`.**

What one device keeps about itself inside the database (ADR 0025 section 10): its
`registration_id`, created once and reused by every bundle and session, and
its device authentication key.

One record, `device.state.v1`, holds both, so they are written together or
not at all (a single statement is atomic):

```text
wrapped device authentication key (61)   see `DeviceAuthKey::wrap`
registration_id (4, big endian)           in 1..=0x3FFC
```

The key goes in sealed under the root key, on top of the page encryption of
`SQLCipher`, and it is the only form in which it leaves the crypto type: there
is no plaintext exit. The registration id is public (it travels in every
bundle), so it is stored as is, and it is also part of the key's AAD: an
edited id makes the key fail to open instead of changing the device's
identity silently.

`DeviceState::load_or_create` never replaces a record it cannot read: a
malformed or foreign record is an error, not a reason to draw a new
identity. The record is created with `Database::put_if_absent` and then
read back, so two processes or handles that both find the device without a
state still end with one identity: the first insert wins and the other
caller returns that stored state, not the one it drew.

`DeviceState::store_new` writes the same record for a key made elsewhere
(the permanent device key a new device offered in its linking reply), through
the same sealing and insert path, and refuses to return a stored state that is
not the one it was given.

#### 2.7.4 Module notes: the seed, the keys, the derivations and the process of `crates/crypto`

Each note holds the layouts and mechanics behind the module doc of the named file, which points here; where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/crypto/src/account/claim.rs`.**

A received `pq_key_hash` claim: the 32 bytes a sender writes beside its
identity key where no verified keys of its account exist yet (the
unknown-sender first message, the linking responder open).

A claim is a claim: it is built with no check, and every 32-byte value is
well formed (a SHA-256 output has no structure), so the exact length of the
carrying field is the whole form check. It is confirmed only by `AccountId`
equality with verified state: the account it names with the envelope's
identity key (`ClaimedPqKeyHash::claimed_account`) must be the account of
a verified device (`UnboundFirstMessage::bind`), of the held holder
(`ProvisionalSender::held`) or of a verified `IdentityDoc`. Equality with a
verified `AccountId` proves the pair of keys by SHA-256 second-preimage
resistance; an `AccountId` computed from a claim alone is an address, never
a proof.

It never becomes an `IdentityPqKeyHash`: no
`From`, `Into`, `AsRef`, `Deref` or shared trait, and `AccountId::of` does
not take it (compile-fail test
`tests/ui/fail/claimed_pq_key_hash_is_not_an_identity_pq_key_hash.rs`).

**Module notes: `crates/crypto/src/canary_bytes.rs`.**

The private bytes of the three mailbox key types, for the canary scan of
the end-to-end tests (threat model section 2.15, flow F07).

Why: the F07 scene proves that no private mailbox or write key reaches a
node disk, a node log or the traffic in clear, by searching those places for
the key bytes. The keys of a mailbox are drawn at random, so no independent
oracle can recompute them, unlike the seed-derived keys that the scan
derives on its own. This module is the one reader: it copies the scalar of a
`MailboxKey`, a `MailboxWriteKey` or a `ReceivedWriteKey` the test
already holds into a zeroizing array, and nothing else.

Compiled only for the unit tests of this crate and with the `test-support`
feature, which a product build never enables: the `tools/guards` rule
`crypto-test-support` refuses a product edge that switches it on, and
`tools/dev/product-artifact-check.sh` lists this module in `PAC_MARKERS`
and fails a product build whose artifacts carry its symbols. Every public
item is a non-generic `#[inline(never)]` function, so its mangled path
(`12canary_bytes`) survives in every artifact that contains it.

**Invariants.**

- No new exit on the key types: no method, trait, borrow or conversion is
  added to them, so the compile-fail tests `tests/ui/fail/*_no_exit.rs`
  still hold for every caller of the product API.
- Each copy is a `Zeroizing<[u8; 32]>`, filled in place and wiped when the
  caller drops it. A caller keeps every form it derives from the bytes (hex,
  base64, a list for a search) in `Zeroizing` storage too, and never puts
  them in assert text, `Debug`, a panic, a log, the environment or a file
  name.
- A random key has no oracle, so a copy only counts when it is bound to the
  public half that the node serves: the caller checks `key.public_key()`
  against that half before it scans, or the scan is vacuous.
- The callers are the unit tests below and the F07 scene of `pigeon-libp2p-client`
  (`crates/libp2p-client/tests/f07_revoke_device/`), nothing else.

**Module notes: `crates/crypto/src/creation.rs`.**

The seed creation flow (section 2.5.2, ADR 0001 section 2.5).

`begin` makes a new seed and returns it as a `PendingSeed`. The seed
can be shown to the user once (`PendingSeed::expose_for_display`, the
single non-encrypting exit of a secret in this crate), as its 80-character
checked text: each display group followed by its check letter (section 2.1.2). The user then retypes one of its `GROUP_COUNT` display groups
of `GROUP_LEN` characters, with or without its letter, chosen at random
by `begin` (section 2.14, "Seed confirmation"), and
`PendingSeed::confirm` turns the
`PendingSeed` into a `Seed`. A failed confirmation consumes the
`PendingSeed`: the old seed is wiped and the caller runs `begin` again, so
the confirmation is never an oracle for the characters of one seed.

Nothing outside this module can build a `PendingSeed`: it has no public
constructor, field, `Default`, `From` or `Clone`, so a client can only
display or confirm a value it received from `begin`. `crates/core` and
`crates/sdk` only forward the client's closure and move the value.

This file is the only place that makes a `Token`, the capability that
`Seed::generate` and the raw seed access of `Seed` require (ADR 0001 section
2.5, amendment A2). Its field is private and this module has no child module
outside `cfg(test)` (a private field is visible to child modules), so no
other file can make one, and none of the functions here hands one out.

**Module notes: `crates/crypto-primitives/src/seed.rs`.**

The seed-to-key HKDF of ADR 0001 section 2.3, one public function per purpose (`identity_key`, `identity_pq`, `history_root_v1`), each taking the 64 seed bytes alone (ADR 0004 section 13.3, "The seed-derive crate"), and `HistoryRoot::object_key`, the expand-only HKDF of ADR 0019 section 2.3 that takes the 35 canonical header bytes of a parsed header and nothing else.

```text
IKM  = the 64 canonical ASCII bytes of the seed
salt = none  (RFC 5869: HashLen zero bytes)
info = label (ASCII, no NUL, no length prefix)
L    = 32    OKM = HKDF-Expand(HKDF-Extract(salt, IKM), info, 32), SHA-256
```

The registry of labels is the ADR; a label's definition never changes.
The labels are private constants. The output only ever lands in a secret type of the purpose, held in a locked `Secret` block. The identity seeds leave it once, by value; a `HistoryRoot` has no byte exit, and its object key goes from the locked block into the `ObjectKey` of the key adapter.

**What `hkdf` leaves in memory (ADR 0001 rule 10, read from the sources).**

Read in `hkdf` 0.13.0, `hmac` 0.13.0, `digest` 0.11.3 and `sha2` 0.11.1:
`Hkdf` holds one `Hmac<Sha256>` and has no `Drop` of its own; `HmacCore`
holds two `Sha256VarCore` states (inner and outer pad, derived from the PRK)
and has no `Drop` either, but `Sha256VarCore` does: with the `zeroize`
feature of `sha2` (enabled in the workspace `Cargo.toml`, and for `hmac`)
its `Drop` wipes the state, so the PRK-derived HMAC states are wiped when
the `Hkdf` goes out of scope. Not wiped, and not fixable from outside: in
`Hkdf::new` the 32-byte PRK `Output` is discarded as a plain array, and in
`expand` the last output block (`prev`) is a plain `Output` on the stack,
so one stack copy of the PRK and of the key itself stay until the frames are
overwritten. This is the residual risk of ADR 0001 section 3 (stack copies);
the backstop is process hardening, not this module.

**Module notes: `crates/crypto/src/device_fingerprint.rs`.**

The short fingerprint of a device key (ADR 0001 section 2.10).

```text
DeviceFingerprint = first 10 bytes of SHA-256("pigeon.device-fingerprint.v1" || device_auth_public_key (33))
text              = 16 Crockford base32 symbols, written XXXX-XXXX-XXXX-XXXX
```

Every own-device notice names the key it is about by its device id and this
fingerprint, and every row of the Devices list shows the fingerprint of its
key (ADR 0027 section 2.4), so the user finds the device a notice names by
reading that device's own row. 80 bits make a rogue key that shows the
fingerprint of a chosen honest device a second preimage of about 2^80 work
(ADR 0001 section 2.10 rule 3).

The only input is a validated `DeviceAuthPublicKey` (ADR 0001 section 2.9
point 4): a second encoding of a point is refused by
`DeviceAuthPublicKey::from_serialized` before it can be hashed, so one
device key has one fingerprint. The text is display only; code compares
keys, never fingerprints.

**Module notes: `crates/keys/src/lib.rs`.**

The key adapter `pigeon-keys`: the only crate of the workspace with an edge
to libsignal, and the only code that touches libsignal's key types (ADR 0001
section 2.9; ADR 0004 section 13.3, "The key adapter crate"). Only
`pigeon-crypto` depends on it.

Every key kind has one newtype here with private fields, and the only
constructors of a public-key newtype are its canonical parser (exact
length, type byte, canonical encoding, re-serialization equals the input)
and the conversion of a key libsignal itself hands over, which runs the
same parser on its serialization. `pigeon-crypto` holds these newtypes and
cannot name libsignal's `PublicKey`, `PrivateKey`, `KeyPair`, `IdentityKey`,
`IdentityKeyPair` or `kem::Key` at all, so a hash, an identifier or a
signature input cannot be built from a value that has several encodings.

The modules are: `curve` (Curve25519 public and private keys), `kem`
(ML-KEM-1024 keys), `bundle` (libsignal's `PreKeyBundle` behind
`SignalPreKeyBundle`, built only from the key newtypes), `fingerprint`
(libsignal's `Fingerprint`, the safety number), `message` (the session
ciphertext, sealed or parsed from the framed body, with its kind and
serialization, and the session-starting message, libsignal's
`CiphertextMessage` and `PreKeySignalMessage`, and the keys inside them),
`ids` (the prekey ids, the prekey creation time and the device id, and their
conversion to libsignal's types), `records` (prekey records, built only by
the prekey stores of the adapter, never handed out), `store` (the identity
store), `kyber_store` (the Kyber prekey store of a first-message open),
`session_record` (libsignal's `SessionRecord`, read back through its
canonical round-trip), `session_store` (the device address and its one
constructor, the session store that writes only records that meet the
session floor, and the prekey stores of one session), `session_cipher` (the
one-call wrappers of libsignal's initiator step and encrypt), `decrypt` (the
one decrypt, on the floor-checked stores), `aead` (AES-256-GCM of the history
objects and the local records, on the purpose key types), `signal_error`
(the mapping of libsignal's error and the error of a record below the
floor), `entropy_pool` (the generation of a new `AccountEntropyPool`,
section 2.6), `error` (the adapter's errors, which `pigeon-crypto` maps
variant by variant) and `test_support` (test helpers, behind the
`test-support` feature that only the dev-dependency of `pigeon-crypto`
turns on).

**Module notes: `crates/keys/src/store.rs`.**

The libsignal `IdentityKeyStore` of one session (crate-private inside the
adapter: the trait signatures spell `IdentityKey`).

This is the one place where libsignal's trait forces `IdentityKeyPair` out
by value (ADR 0001 section 2.7 rule 1): `get_identity_key_pair` builds the
pair from the 32-byte private key on each call and never stores it. The
store itself owns a locked copy of that 32-byte private key (`CurvePrivateKey`) for the
life of the session: the named exception to "re-derive, do not store" that
ADR 0001 section 2.7 rule 3 allows as a cache of the locked key (see
`Session`), wiped when the store is dropped.

**Which remote identity key this store trusts (ADR 0001 section 2.9 point 4).**

libsignal calls `is_trusted_identity` and then `save_identity` with the
peer's key (a) from the bundle in `process_prekey_bundle` (we initiate) and
(b) from the `PreKeySignalMessage` in `process_prekey` (we accept), and
`is_trusted_identity`/`get_identity` again for every later message. All
three convert the key with `CurvePublicKey::from_libsignal_key` before
comparing, so a non-canonical key is never trusted or used as a map value.

Under `AccountId` v2 one classical key belongs to many accounts (the
account commits to the PQ key too, section 2.9.1), so an address and a
classical key never decide trust together. The store holds, per address,
the **expected** key that the session constructor took from verified state
before libsignal runs: the identity key of a `VerifiedDeviceBundle`, of an
`AccountKeys` (through `SessionPeer`) or of a verified linking target, or,
on the first-message open, the envelope's key with the address computed
inside the crate from that key and the received claim (the claim is
confirmed at `bind`). A key is trusted only at an address that expects
exactly it: an address with no expected key trusts nothing, and nothing is
learned on first use. A verified key moves only between addresses of one
account (the account rule of the address, fixed inside the adapter).

**Module notes: `crates/crypto/src/lib.rs`.**

Facade over the key adapter `pigeon-keys` and the primitive crates fixed by the ADRs; with the adapter, the only crates with cryptographic dependencies.

Module map (each module doc names its ADR): seed and identity (`seed`, `creation`,
`identity`, `identity_pq`, `account`, `device`, `registration_id`); signed records
(`identity_records`, `dual_signature`, `device_bundle`, `prekey_batch`,
`signature_gate`); sessions (`session`, `prekeys`, `safety_number`,
`device_fingerprint`, `device_auth`); mailboxes (`mailbox_key`, `mailbox_write_key`,
`mailbox_registration`, `mailbox_stand_in`, `mailbox_proof`, `mailbox_write_proof`,
`mailbox_read_proof`, `mailbox_confirm_proof`, `mailbox_notify_proof`,
`intro_read_proof`, `intro_confirm_proof`, `intro_notify_proof`, `intro_queue_key`,
`network_access_proof`,
`write_grant`, `received_write_key`,
`secret_payload`); history (`history`); large objects of the data plane (`object_blocks`); local protection (`password`, `kdf`,
`factor`, `local_protection`); node keys at rest (`node_keys`); node identity proof of work (`node_pow`); shared (`clock`, `random`,
`error`).

Facade rule: no libsignal type appears in any public signature (ADR 0001 section 2.7 rule 1,
section 2.7.1 rule 1). `public_items.txt` (`tests/it/public_inventory.rs`) pins every public item;
`tests/it/public_surface.rs` binds every re-exported item and the signatures it lists by
compile. The test-support modules `kdf_timing`, `log_forms` and `canary_bytes` are pinned by the
inventory only; `work_count`, re-exported from `pigeon-crypto-base`, is also bound in
`tests/it/public_surface.rs`.

The secret types (`Password`, `Seed`, `IdentityPrivateKey`, `DeviceAuthKey`, `MailboxKey`,
`MailboxWriteKey`, `ReceivedWriteKey`, `WriteGrant`, `ReceivedWriteGrant`, `SecretPayload`,
`RootKey` and every later one; section 2.7.2 invariant 3, section 2.7.1) zeroize on drop, are filled
only in place, have no `Debug`, `Display`, `Serialize`, `Deserialize`, `Clone`, `Copy`,
`PartialEq`, `Hash`, `Default`, bytes getter, `AsRef` or `Deref`, and leave a product build only
through a function that encrypts them (ADR 0001 section 2.5); `tests/secret_types_ui.rs`
enforces it by compile-fail tests with a printable control type, so the harness cannot pass
vacuously.

The crate reads no system clock (`clippy.toml`, `clock`) and has no platform code;
`pigeon_platform::harden_process` disables core dumps at every process entry point.

**Module notes: `crates/crypto/src/local_protection/seed_wrap.rs`.**

The recovery seed, sealed under the root key for the `SQLCipher` store, so a
profile reopens with the password alone (section 2.7.2 invariant 2: the seed is
on disk only inside `SQLCipher`; ADR 0002 section 2.1.1: everything local is encrypted
under the root key).

```text
sealed form     = version (1) ‖ nonce (12) ‖ sealed seed (64) ‖ GCM tag (16)   93 bytes
AES-256-GCM key = the root key
AAD             = "pigeon.store.seed.v1" ‖ version ‖ account id (32)
```

This is the **persist exit** of the seed (ADR 0001 section 2.5 \[A1\]: every
exit of the secret encrypts): `SealedSeed::seal` for the store to write,
`SealedSeed::open` to read the seed back. The 64 bytes reach the AEAD
through `Seed::seal_for_store`, which reads the block inside `seed/block.rs`
and hands it to a `SeedSealing`; only this module can build one, so no
other code of the crate gets the bytes through that exit. The seal and the
open are in `seal::seed`, behind a permission only this file can make; the
layout is the one of the device key, the private prekeys and the
mailbox keys with another purpose string, so a sealed seed opens as nothing
else and nothing else opens as a seed.

**The account id is in the AAD, and is checked again after the tag.** The
profile stores its account binding (`account.id.v1`) next to this record;
`open` takes that stored id, so a sealed seed of another account copied
into the profile does not open. After the tag verifies, the plaintext must
be one canonical seed (exactly 64 bytes of `[0-9a-z]`,
checked in the locked block by `Seed::open_in_place`) whose identity
derives the same account id (`LocalProtectionError::Malformed`
otherwise). The second check does not trust the sealer: a record sealed under the right root key
with a wrong id in its AAD is still refused.

**Another profile's record does not open.** The root key is drawn per
profile (ADR 0013 row 3), so a record moved from another profile, even one
of the same account, fails the tag.

**The nonce is hedged** (ADR 0013 row 29, section 3.2; domain
`pigeon.random.seed-nonce.v1`, ADR 0001 `[A27]`): `S` is the client hedge
key `HK` of the root key, `X` the 64 seed bytes (a fixed length, so no
length prefix), and the context `u16 BE len(AAD) ‖ AAD`. With a working
generator the nonce is a fresh uniform 96-bit value; under a generator
stuck on one `R` it is a function of (`HK`, seed, AAD), so two seals under
one root key share a nonce only when they seal the same seed for the same
account, and then the two records are identical and leak nothing.

Residual risk, as for every secret in this crate: the AES key schedule and
the GHASH state inside `signal_crypto` have no `Drop` (ADR 0002 section
2.10 R1). The plaintext and the decrypted copy live in `Zeroizing` buffers.

**Module notes: `crates/crypto/src/log_forms.rs`.**

The one check of the log-secret tests: a captured log is searched for every
printed form of each value that must never reach it (section 2.7.2).

Why: a log call can print a value as lowercase or uppercase hex, as the
decimal byte list that `derive(Debug)` makes of an `AccountId` or a
`MailboxId`, as a pretty `{:#?}` list (one byte per line), as text, as the
escaped text of a `Debug`-printed `str`, or as the `Display` of a type. A test
that looks for hex alone stays green when a `?value` field leaks the value.
Every log-secret test of every crate takes its forms from here.

Compiled only with the `test-support` feature, like `crate::mothers`:
the module holds no key and no hook that product code calls (it takes bytes
a test hands it and reads text a test captured), so a product build never
carries it.

**What is matched.**

- `Watched::bytes`: the first and the last `MATCH_PREFIX` bytes (the
  whole value when it is shorter) each in every form: lowercase hex,
  uppercase hex, the comma separated decimal list, the comma separated hex
  lists of `{:x?}` and `{:#x?}`, the `\xNN` escape, the `escape_ascii` escape
  and, when the slice is valid UTF-8, the text itself. A value cut short by a
  `Debug` implementation, or printed from its end only, is still found.
- `Watched::text`: the same forms of the UTF-8 bytes, plus the whole text
  as it is and as the `Debug` of a `str` escapes it (`"` to `\"`, a newline
  to `\n`): a `str` field of a `tracing` event records as quoted `Debug`.
- `Watched::debug` and `Watched::display`: the exact `{:?}`, `{:#?}` or
  `{}` text of the value, for a type whose print is not its bytes.
- `Watched::given`: texts the test names itself (for example the one
  form a source prefix prints as).

**How the log is read.**

All whitespace, and the escapes `\n`, `\r` and `\t` of a `Debug`-printed
`str`, are removed from the log and from every form before the search, so
the pretty `{:#?}` of a byte array (one number per line, also when it
reaches the log as an escaped string field) and a text that a log wraps are
found as the plain forms are. The check is a
substring search: a value of fewer than about eight bytes can match by
chance, so a test watches values that are long and have no uniform bytes
(never `[7; 32]`).

Capture is the test's: this module takes text. A capture that the tests
of a crate share must record every level, the fields of spans and every
thread (a global subscriber, one process per test under nextest); the proof
that it does lives with the capture.

**Module notes: `crates/crypto/src/mothers.rs`.**

Test mothers: the fixed test seeds that the tests of every crate share, with
real derivations.

Why: one source keeps the accounts of a test the same across crates and keeps the
seeds out of the product code.

Compiled only with the `test-support` feature, which a product build never
enables: `tools/dev/product-artifact-check.sh` lists this module in
`PAC_MARKERS` and fails a product build whose artifacts carry its symbols.
Every public function and method is non-generic and `#[inline(never)]`, so its
mangled path (`7mothers`) survives in every artifact that contains it; the
seed bytes are private constants, which emit no symbol of their own. The
payload functions are `const`, so a test crate can name a seed in a `const`
of its own; the function is still compiled into the library, so the marker
still finds it.

**Invariants.**

- No fake cryptography: every `Seed` comes through the product parser
  `Seed::from_provisioning` (exact length, canonical alphabet), and its
  keys come from the product derivations `Seed::identity` and
  `Seed::identity_pq`.
- No new constructor: nothing here takes key bytes, a random generator or a
  cost parameter, and nothing here reads the environment.
- No ban is bypassed: no function here calls a path that the `clippy.toml`
  of any member disallows (methods or types), so a test of another crate
  cannot reach a banned signer, verifier or session step through a mother.
- The five seeds give five different accounts (the unit tests below). A, B
  and C are the ADR 0001 section 2.4 vectors; D and E are plain fixed
  strings with no known-answer value, for tests that need more accounts.
- An account's keys come only from `RecordSigner::new` over the two keys of
  one seed, so the `AccountId` of a mother is the product's (section 2.9.1), never a hex literal or a pairing of keys from two seeds.

**Module notes: `crates/crypto/src/safety_number.rs`.**

The safety number of two accounts: 60 digits that two users compare to confirm they hold the
same identity keys (ADR 0001 section 2.11; flow F09 in `e2e/README.md`).

```text
SafetyNumber = libsignal Fingerprint over (AccountId, identity key) of each side's AccountKeys,
               5200 iterations, shown as 60 digits in 12 groups of 5
```

The only constructor is `SafetyNumber::between`. It takes the `AccountKeys` of each side,
which exist only from a verified `IdentityDoc` or the account's own seed, and whose
`AccountId` commits to both identity keys (section 2.9.1). So the identifier hashed with
each classical key is the account of that key and its ML-DSA-87 key: two accounts that share a
classical key and differ in their PQ key have two numbers, and no function takes bytes, a lone
key or an identifier. The keys inside an `AccountKeys` passed their canonical-form checks
when it was made, so one pair of accounts has exactly one number.

The number is the same from both sides: libsignal writes the smaller of the two 30-digit
halves first. It is public data (derived from two public keys) and is not a secret type: it
may be printed. It has no `PartialEq`, `Eq` or `Hash`, like `crate::device_fingerprint`: code
compares keys, and a person compares the number with `SafetyNumber::matches_typed`.

**Cost.**

One number is 2 x 5200 rounds of SHA-512, about a million bytes hashed; the two `AccountId`
values come with the keys and are not hashed again. Compute it only on a user action (add a contact, show the number, verify it), never per
received message or record.

**Randomness.**

None: the libsignal `Fingerprint` is a pure function (ADR 0013 section 3.5).

**Module notes: `crates/crypto/src/seed/block.rs`.**

The zeroizing block that holds the 64 seed characters, and the only reads of
it (ADR 0001 sections 2.5 and 2.6).

This is a leaf module: it has no child module outside `cfg(test)`, because
a private field is visible to child modules. Its field is private, so no
other file of the crate can read the bytes. Every function here either
derives something from them, checks them, seals them (the provisioning
payload, and the store record through a `SeedSealing` that only
`local_protection::seed_wrap` builds), or (with the creation
flow's `Token`) hands them out. The sibling modules `typed` and `generation` are
children of `seed`, not of this module: they can write a **new** block
through `SeedBlock::filled`, but they have no way to read an existing one.
`tests/it/source_rules.rs` (`the_seed_block_module_has_the_pinned_functions`)
parses this file and refuses any function that is not in its closed list,
and `the_capability_files_match_their_reviewed_digests` fails on any edit of
this file until a security review has passed and the digest is updated.

The notes on `crates/platform/src/data_dir.rs`, `key_log.rs` and `target_gate.rs` are in [ADR 0004 section 13.6](0004-crate-graph.md#136-module-notes-the-data-directory-the-key-log-and-the-target-gate-of-cratesplatform).

### 2.8 The pin is a commit

The workspace pins libsignal by commit, not by tag: a tag can be moved, and the commit is what was reviewed. A bump is a security review: the vectors pass unchanged, the equivalence and hazard tests are re-read, the files that the seed and the keys depend on are diff-reviewed, and every signing caller in the libsignal crates is re-read, so a new signed message prefix reaches the registry before it ships. The session floor of [ADR 0012 section 10.5](0012-crypto-agility-and-pq-roadmap.md#105-stages-and-one-to-one-chats-stage-q0) and the Kyber prekey are re-read the same way, because they hold only while libsignal rejects downgrades and keeps the key type bytes. The Kyber prekey is ML-KEM-1024 (key type `0x0A`) and no second accepted type exists.

#### 2.8.1 The libsignal pin and what a bump re-reads

The product workspace `Cargo.toml` pins libsignal **by commit**, not by tag:

```toml
# libsignal v0.105.4 (annotated tag d1a47923..., commit below), pinned per ADR 0001
libsignal-protocol     = { git = "https://github.com/signalapp/libsignal", rev = "b2a5c30f3245c1bcad04b27b1e752a38321c793d", features = ["mlkem1024"] }
libsignal-account-keys = { git = "https://github.com/signalapp/libsignal", rev = "b2a5c30f3245c1bcad04b27b1e752a38321c793d" }
```

The workspace `Cargo.lock` resolves `libsignal-protocol`, `-account-keys`, `-core` and `-debug` to that commit.

**A libsignal bump requires:**

- the vectors of section 2.4.1 pass unchanged; the equivalence and hazard tests of section 2.6.1 are re-read;
- a security diff review of `rust/account-keys/src/lib.rs`, `rust/core/src/curve.rs` and `rust/protocol/src/identity_key.rs`;
- every `calculate_signature` caller in the libsignal crates of `Cargo.lock` is re-read, and any new signed message prefix is added to `LIBSIGNAL_SIGNING_CONTEXTS` and to [ADR 0011 section 2.2, "Why no domain collides: the check in full"](0011-identity-signing-domains.md#why-no-domain-collides-the-check-in-full) (b);
- the session floor of [ADR 0012 section 10.5](0012-crypto-agility-and-pq-roadmap.md#105-stages-and-one-to-one-chats-stage-q0) is re-read the same way: `min_version` of the PQXDH and SPQR parameters in `rust/protocol/src/ratchet.rs` and the `SessionUsabilityRequirements` flags (`EstablishedWithPqxdh`, `Spqr`) with `has_usable_sender_chain` in `rust/protocol/src/state/session.rs` (the SPQR flag means something only while libsignal rejects downgrades, which `min_version` V1 does at this pin); `tests/it/session_floor.rs` and `src/session/floor/tests.rs` pass unchanged;
- [A33] the Kyber prekey is ML-KEM-1024 of FIPS 203 (libsignal cargo feature `mlkem1024`, key type `0x0A`; ADR 0012 §4; at the pin `libcrux-ml-kem` 0.0.10, drawn through `rand` 0.9.5), so a bump re-reads `rust/protocol/src/kem.rs` (the `KeyType` bytes, `Key::deserialize`, the type check of `Key::decapsulate`) and `rust/protocol/src/kem/mlkem1024.rs` (the draws of `d || z` and `m`), whether the feature still exists or became the default, and the advisories of `libcrux-ml-kem`; then the frozen ACVP vectors of `crates/keys/tests/vectors/ml_kem_1024/` (key generation, encapsulation, decapsulation with implicit rejection, both key checks; `crates/keys/src/canary_tests.rs`) and the canary `libsignal_refuses_a_cross_type_decapsulation` (the shadow of the secret-key type check) pass unchanged.

**`ml-dsa` (`=0.1.1`) and `shake` (`=0.1.0`)** are pinned in the workspace `Cargo.toml` ([ADR 0012 section 10.7](0012-crypto-agility-and-pq-roadmap.md#107-the-ml-dsa-implementation-rustcrypto-ml-dsa-011)). What a bump of either re-reads is [ADR 0012 section 10.7](0012-crypto-agility-and-pq-roadmap.md#107-the-ml-dsa-implementation-rustcrypto-ml-dsa-011) condition 10 (the zeroizing `Drop` bodies and their `cfg`, the `ShakeReader` impl, the `#[doc(hidden)]` `expanded_key()`, the ML-DSA list of `crates/crypto/clippy.toml`, the advisories of RustSec, GHSA and OSV), and then the committed ACVP and OpenSSL vectors of `crates/crypto/tests/vectors/ml_dsa_87/` pass unchanged.

### 2.9 `AccountId`, and a key is hashed only in canonical form

- **A prefixed hash of both identity keys.** `AccountId` is `SHA-256("pigeon.account-id.v2" || identity public key (33) || 0x87 || pq_key_hash (32))`, and `pq_key_hash` is `SHA-256("pigeon.identity-pq-key-hash.v1" || 0x87 || ML-DSA-87 public key (2 592))` (section 2.9.1). The prefixes separate each hash from every other use of the keys, `0x87` names the PQ key kind and is none of libsignal's key type bytes, and every field has a fixed length and a fixed place, so one pair of keys has one input. The prefixes are not HKDF `info`s. The full 32 bytes are kept, with no truncation. Its textual encoding is not frozen: it is a UI and SDK decision that must be injective.
- **The problem checked against the sources.** libsignal `PublicKey::deserialize` accepts any 32 bytes after the type byte and also accepts trailing bytes. The same curve point has several encodings that libsignal treats as equal: curve25519-dalek decodes the field element with `FieldElement::from_bytes`, which masks bit 255 and does not require a canonical representative, and X25519 ignores bit 255 as well. So the same key with bit 255 set, and for `u < 19` the encoding of `u + p`, verify the same signatures and give the same DH result, but hash to a different `AccountId`: one identity, several `AccountId`s, and a signed record replayed under an alias. Within `rust/`, libsignal calls `is_canonical()` in one place only (PQXDH, on the peer's ephemeral key).
- **The type makes the check impossible to skip.** `AccountId` is computed only from a validated `IdentityPublicKey` whose single constructor checks length, type byte, libsignal decode, canonicality and re-serialization, and every entry point that receives an identity key from outside calls it before anything else is done with the key. Five entry points would otherwise each have to remember it.
- **Non-canonical encodings are rejected, not normalized.** Clearing bit 255 or reducing `u` would make two byte strings mean one key at the edge, and would sign or store bytes that differ from the bytes that were hashed. Honest keys are canonical, so rejecting costs one extra scalar multiplication per received key.
- **The typed key funnel** closes the door with types instead of lints: clippy reports a trait-level `TryFrom` or `TryInto` hit without the target type, so a pinned row cannot tell a key parse from any other conversion. libsignal's key types appear only in one adapter crate, `pigeon-keys`, the only crate with an edge to libsignal: a libsignal path anywhere else does not resolve, which is a compile error and not a lint.
- **The `AccountId` commits to the ML-DSA-87 key.** A hash of the classical key alone (the `pigeon.account-id.v1` form) makes an account only as strong as X25519: a quantum attacker could sign a doc with the real classical key and a PQ key of its own, under the real account, and a verifier with no pin took it. Under v2 one classical key with another PQ key is another account, so that doc names an account the victim never had and is refused before any signature. Only the v2 form is an `AccountId`; no verifier accepts the v1 form. Its label stays registered for one use only: the linking temporary identity, which has a classical key only, keeps `SHA-256("pigeon.account-id.v1" || identity public key)` as the `LinkingTemporaryId`, its own type that never converts into an `AccountId`. A further change is another label and another `AccountId` for the same keys, so the definition is frozen like the rest of this ADR.

#### 2.9.1 `AccountId` [A1] and canonical identity keys [A2]

```
pq_key_hash = SHA-256( "pigeon.identity-pq-key-hash.v1" || K_MLDSA87 || ml_dsa_87_public_key )     input 2 623 bytes, output 32
AccountId   = SHA-256( "pigeon.account-id.v2" || identity_public_key || K_MLDSA87 || pq_key_hash )  input 86 bytes, output 32
K_MLDSA87   = 0x87
```

The `AccountId` commits to both identity keys of the account: the classical key and the ML-DSA-87 key of [ADR 0012 section 10.6](0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2), both derived from the seed. One classical key with another PQ key is another account, so a record signed by the real classical key next to a foreign PQ key does not hash to the victim's account and is refused before any signature (the first-sight case, ADR 0012 §2.8). It is referenced by section 2.1.1.

- `"pigeon.identity-pq-key-hash.v1"` (30 ASCII bytes) and `"pigeon.account-id.v2"` (20 ASCII bytes) are domain-separation prefixes of the hash inputs, no NUL, no length prefix, **not** HKDF `info`s. They follow the label naming of section 2.4.1 and the rule that a new definition is a new label.
- `identity_public_key` is the 33-byte serialization of the identity public key (libsignal `PublicKey::serialize()`: `0x05` + 32-byte X25519), the "public key" field of the vectors of section 2.4.1. It is the serialization of a **validated `IdentityPublicKey`** only (below), never arbitrary bytes.
- `ml_dsa_87_public_key` is the 2 592-byte encoding of an `IdentityPqPublicKey`. Its canonical form is its exact length: ρ is 32 free bytes and t1 is 8 × 256 coefficients of 10 bits, every value valid, so every 2 592-byte string is the one encoding of one key (`every_2592_byte_string_round_trips_as_an_ml_dsa_87_public_key`).
- `K_MLDSA87` is the key kind byte of an ML-DSA-87 public key, in both inputs at a fixed offset. It has no parsing role; it separates algorithms should another PQ key kind come, and it is none of the libsignal key type bytes `0x05`, `0x07`, `0x08`, `0x0A`, so a PQ kind never reads as a libsignal key.
- Every field has a fixed length and a fixed place, so one pair of keys has one encoding and one `AccountId`. The output is the **full 32 bytes**, no truncation. The `AccountId` is public, not a secret. Its textual encoding (hex, base32, fingerprint grouping for the recovery confirmation screen) is **not** frozen here: it must be injective and is fixed by the UI and SDK work that needs it; the bytes are the identifier. The account number of [ADR 0025 section 9.3](0025-device-linking-bundle.md#93-fingerprint-invitation-code-check-code-account-number) (the first 10 bytes in Crockford base32) is a truncation, not an injective encoding of the `AccountId`. The short fingerprint of a **device key** is fixed in section 2.10.1: 80 bits, Crockford base32, 16 characters in groups of four, the text form of the account number and the check code of [ADR 0025 section 9.3](0025-device-linking-bundle.md#93-fingerprint-invitation-code-check-code-account-number), which the full handle suffix (10 bytes of the account id, [ADR 0030 section 1](0030-usernames.md#1-what-a-username-is-as-built)) also uses in writing; all 16 characters are always shown and the shortest-prefix display rule of the handle suffix (rule 1 of the username display design, not published yet) never applies to it.
- A successor anchor does not enter this input: it is a commitment in the `IdentityDoc` (ADR 0012 section 2.4).
- Code (`crates/crypto/src/account.rs`): `IdentityPqKeyHash::of(&IdentityPqPublicKey)` is the only constructor of `IdentityPqKeyHash` (no `From<[u8; 32]>`, `Default` or `TryFrom<&[u8]>`), and `AccountId::of(&IdentityPublicKey, &IdentityPqKeyHash)` the only hashing constructor of `AccountId`; there is no one-argument form. `AccountKeys` computes its `AccountId` from both of its keys; the own `AccountId` comes only from the pair derived from one seed. A verifier of an `IdentityDoc` checks exact field lengths, the canonical classical key, `pq_key_hash`, the `AccountId` and its equality with the record's `account_id` before the two signatures (these are steps of the full receiver order, whose home is [ADR 0011 section 2.6.4, "Signed bytes, wire form and the receiver order"](0011-identity-signing-domains.md#signed-bytes-wire-form-and-the-receiver-order)); a record whose keys do not hash to its account costs no signature.
- Crate: `sha2` 0.11 (section 2.7.1 rule 9); no new primitive.
- `pigeon.account-id.v1`, the former classical-only formula, is kept for one use: the **linking temporary id**, `SHA-256("pigeon.account-id.v1" || identity_public_key)` (53 bytes in), of the temporary identity of the linking QR ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps) step 1, ADR 0025). It is its own type, `LinkingTemporaryId` (`crates/crypto/src/identity_records/linking_bundle/temporary_id.rs`), which has no conversion into an `AccountId` and no trait in common with it (compile-fail tests). Every function that derives a value per account for the temporary identity (the bundle's signed message, the close proof, the intro read proof) takes the temporary id through its own named entry; the intro queue key takes the raw 32 bytes. The temporary identity has no PQ key, and its id names nothing outside one linking run.

**Canonical form: `AccountId` is computed only from a validated `IdentityPublicKey`.** A hash, identifier or signature computed over serialized external bytes first validates canonical form (the canonical-form rule).

*The hazard, checked against the sources* (libsignal `b2a5c30`). `PublicKey::deserialize` (`rust/core/src/curve.rs` l.84-104) accepts any 32 bytes after the type byte `0x05` and **also accepts trailing bytes after them** (it only logs a warning, l.92-99). The same curve point has several encodings that libsignal treats as equal: `verify_signature` (`rust/core/src/curve/curve25519.rs` l.125-127) turns the key into an Edwards point with `MontgomeryPoint(..).to_edwards(..)`, and curve25519-dalek decodes the field element with `FieldElement::from_bytes`, which masks bit 255 and does not require a canonical representative (`backend/serial/u64/field.rs`, `FieldElement51::from_bytes`: "it will happily decode 2^255 - 18 to 1"; at 5.1.0, the version in `Cargo.lock`); X25519 ignores bit 255 as well (RFC 7748 §5). So for a key with u-coordinate `u`: (1) the same key with bit 255 set, and (2) for `u < 19`, the encoding of `u + p` (`p = 2^255 - 19`), verify the same XEdDSA signatures and give the same DH result, but hash to a **different `AccountId`**: one identity, several `AccountId`s, and a signed record replayed under an alias. Within `rust/`, libsignal calls `is_canonical()` (`curve.rs` l.188) in one place only: PQXDH, on the peer's ephemeral key (`pqxdh.rs` l.328).

*The rules.*

1. `AccountId` and the linking temporary id are computed **only** from an `IdentityPublicKey`, a Pigeon type in `crates/crypto` (private field, no `pub` constructor except the one below, no `From<&[u8]>`, no `Default`). The hash functions take `&IdentityPublicKey` (and the `AccountId` an `&IdentityPqKeyHash`); no function in the crate computes either from `&[u8]` or from a libsignal `PublicKey`.
2. `IdentityPublicKey::from_serialized(&[u8]) -> Result<Self, IdentityKeyError>` is the **only** constructor and accepts the input only if **all** of these hold, checked in this order:
   - the length is **exactly 33** (so trailing bytes, which libsignal tolerates, and short input are rejected before libsignal sees them);
   - the first byte is **`0x05`** (checked by Pigeon, so a key type added to libsignal later is not accepted without a change of this section);
   - libsignal `PublicKey::deserialize` succeeds on the 33 bytes;
   - **`PublicKey::is_canonical()` is true** (`curve.rs` l.188): it requires `scalar_is_in_range()` (bit 255 clear and `u < p`, l.176-186) **and** `is_torsion_free()` (the point is on the curve, not on the twist, and in the prime-order subgroup, l.165-174). The second condition also rejects the small-order points (`u = 0`, `u = 1`, ...) and the twist, which no honest key is;
   - re-serialization gives back exactly the input bytes (defence in depth: one value, one encoding).

   The error carries no key bytes (`IdentityKeyError::{BadLength, BadType, NotACurvePoint, NotCanonical}`).
3. The keys derived from the seed (the public half of `Seed::identity()`) go through the **same** constructor; there is no `new_unchecked`. The cost (one extra scalar multiplication for the torsion check) is paid where the public key is derived.
4. **Every entry point that receives an identity public key from outside validates it with `from_serialized` before anything else is done with it** (before hashing, before verifying a signature, before storing, before using it as a map key or comparing it): `IdentityDoc` (the "public key" field, section 2.1.1), `DeviceList` (the account identity it is bound to, and the device authentication keys it carries, [ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps), with the same check on the same libsignal type), every signed record that names an identity key, and the **temporary identity of the linking QR** ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps) step 1: its temporary id is computed under this rule too). Signature verification takes an `IdentityPublicKey`, not bytes. A record that carries a non-canonical key is **rejected as a whole**, with no partial effect and no `AccountId` derived. Wire types (`proto`) hold the bytes with a size limit; the conversion to the domain type in `core`, and in `node` where a node checks a record (a bridge node; bridges are not built yet), calls `from_serialized`. Inside `crates/crypto`, the private `IdentityKeyStore` implementation (section 2.7.1 rule 1), when libsignal hands it a remote identity key, converts it with a `pub(crate)` function that serializes and validates the same way before saving or comparing.
5. Non-canonical encodings are **rejected, not normalized**: clearing bit 255 or reducing `u` would make two byte strings mean one key at the edge, and would sign or store bytes that differ from the bytes that were hashed.
6. **Vectors 1 to 3 of section 2.4.1 are honest keys** (an X25519 base-point multiplication), so they are in the prime-order subgroup and canonical. Checked outside libsignal (`python3 -I`, standard library): in each of the three keys bit 255 is clear (last byte `0x62`, `0x6d`, `0x0a`), `u < p`, and the RFC 7748 §5 ladder with scalar `L = 2^252 + 27742317777372353535851937790883648493` (the subgroup order) returns the point at infinity (z = 0).

*Test data (normative for the tests of `crates/crypto`; `python3 -I` + `hashlib`).* The aliases of vector 1 and of the base point `u = 9`:

```
accepted      V1 key             051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662
rejected      V1, bit 255 set    051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d95476e2
   (its temporary-id hash, if it were computed:   1a341f2f8320ab84d163d915fc8125b354b85608488f57d37280381c4ca32a43, not the V1 temporary id)
accepted      u = 9 (base point) 050900000000000000000000000000000000000000000000000000000000000000
rejected      u = 9, bit 255 set 050900000000000000000000000000000000000000000000000000000000000080
rejected      u = 9 + p          05f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
   (temporary-id hash of the alias if computed:    aa2864aab6c1c74cf76440c9db43f6ac95d842d47c9fa538dae61ab1b27a9b52, not c680b6bb...1052 of u = 9)
```

`u = 9` is accepted by `from_serialized` because the check is about the encoding and the subgroup, not about who holds the private key; no honest seed derives it, so it is not used as an account.

*Tests (`crates/crypto`, real libsignal, no mocks).*

- `identity_public_key_accepts_vectors`: the keys of V1, V2, V3 are accepted and `from_serialized(k).serialize() == k`; their temporary ids equal the vectors below.
- `identity_public_key_rejects_bad_length_and_type`: lengths 0, 1, 32, 34 (V1 plus one trailing byte, which libsignal alone accepts), 65; first byte `0x00`, `0x01`, `0x04`, `0x06`, `0xff`.
- `identity_public_key_rejects_bit_255_set_on_every_vector_key`, `identity_public_key_rejects_u_plus_p_for_every_small_u`, `identity_public_key_rejects_the_twist_small_order_and_all_ones_encodings` and `adr_alias_vectors_behave_as_marked`: for V1, V2, V3 **bit 255 flipped** (set) is rejected; for every `u` in `0..19` the encoding of `u + p` is rejected, both with bit 255 clear and set; all-`0xff`, `p - 1` (twist), `u = p` and `u = p + 1` are rejected; `u = 0` and `u = 1` (small order) are rejected; the four vectors above behave as marked.
- `identity_public_key_one_value_one_encoding`: `proptest` over random 32-byte `u` (random bit 255 included, plus a bias towards `u` near `p` and `u < 19`): if `from_serialized` accepts, then bit 255 is clear, `u < p` and re-serialization equals the input; and for every accepted key, the same key with bit 255 set is rejected.
- Entry points, one test each, in the work that owns the record: `IdentityDoc`, `DeviceList` (account identity and device keys), a signed record naming an identity key, and the linking-QR temporary identity each **reject** the aliased V1 key above and derive no `AccountId`.
- `libsignal_accepts_noncanonical_keys_still_true` (canary, next to `libsignal_hazards_are_still_true`): libsignal `PublicKey::deserialize` accepts the V1 alias and `verify_signature` accepts a signature made by V1's key under both encodings. If upstream ever rejects them, this test fails and the ADR is revisited (the validation stays; the canary only records the hazard).
- `trybuild` compile-fail: `AccountId` cannot be computed from `&[u8]` or `libsignal_protocol::PublicKey`; `IdentityPublicKey` cannot be built with a struct literal, `Default` or `From<&[u8]>`; `public_surface.rs` and `public_items.txt` (section 2.7.1 rule 1) list `IdentityPublicKey::from_serialized` and the `AccountId` function with these exact signatures.

**Known-answer vectors (normative).** Computed by `crates/crypto/tests/vectors/account_id_v2_oracle.py` (`python3 -I`, `hashlib` only, outside the Rust code; output `account_id_v2.txt`), from the identity public keys of vectors 1 to 3 of section 2.4.1 (computed outside libsignal) and the ML-DSA-87 public keys of the same seeds made by OpenSSL (`ml_dsa_87/openssl_frozen.txt`, rows `vector<n>.pk`); vector 1 cross-checked with `sha256sum` over `printf` and `xxd -r -p`:

```
vector 1  public key    051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662
          pq_key_hash   56dfb776407410ba1a25f24b3ff56d319661af417e6127ba469b82dc9856e0fc
          AccountId     6db3fbae3505b94f3bdf3b918903b22553dc7a04de2e8daa9273a18de667aaef
          temporary id  a0343cf19f1838335aa15e6f1830ff97c30c56bdfa0f86024c1c05508b497c0c
vector 2  public key    05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d
          pq_key_hash   e45d314d35b5460054ff895008e46026de26ace94483f5439697fb6a5f68f933
          AccountId     51e1381c4330d923c063cabd70e0177e6cd62dcc0682e61df18744a3f56971b3
          temporary id  2a205669e8c0929cba1e79f0fa0ab27910d521d73c6c50c8df589b33653ebf86
vector 3  public key    0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a
          pq_key_hash   236d0a4c4b105e08ed66cab2ebcfb4d2e3ad1250e40a3869a1a8a0fd6ae6368e
          AccountId     38e793fa8a025c611199cad590241c12efd38fbdca9732e217fcc2f36c5eea65
          temporary id  7a79b4f23743efd95f91553fb2936635cc12b61911e5e62f6ff1d31b05b8827c
```

```bash
python3 -I crates/crypto/tests/vectors/account_id_v2_oracle.py \
    crates/crypto/tests/vectors/ml_dsa_87/openssl_frozen.txt crates/crypto/tests/vectors/account_id_v2.txt
```

`crates/crypto` tests, with real libsignal, `hkdf`, `ml-dsa` and `sha2` and no mocks, run the whole chain for the three seeds of section 2.4.1 (seed, both public keys, `pq_key_hash` and `AccountId` equal to the vectors above, the temporary id equal to the linking formula): `pq_key_hash_matches_the_python_oracle`, `account_id_v2_matches_the_python_oracle`, `the_linking_temporary_id_keeps_the_v1_formula`. One test per half of the input shows that the halves are both hashed (`accounts_with_the_same_pq_key_hash_and_different_classical_keys_differ`, `accounts_with_the_same_classical_key_and_different_pq_keys_differ`), and `the_pq_key_kind_byte_is_no_libsignal_key_type` pins `0x87`. `a_doc_with_the_real_classical_key_and_a_foreign_pq_key_is_refused_without_a_pin` is the first-sight case, `a_doc_whose_keys_do_not_hash_to_its_account_costs_no_signature_verify` the order, and `a_seed_wrap_sealed_under_the_v1_account_id_does_not_open` the fail-closed bootstrap. Compile-fail tests: `AccountId::of` with one argument, an `AccountId` from bytes or a libsignal key, an `IdentityPqKeyHash` from bytes, and a `LinkingTemporaryId` used as an `AccountId`.

**The typed key funnel.** The rule "a hash, identifier or signature is computed only from a canonical key" is held by the types, not by a call convention: clippy reports a trait-level `TryFrom` or `TryInto` hit without the target type, so a pinned row cannot tell a key parse from any other conversion.

- **One newtype per key kind**, in `crates/keys/src/` (the key adapter `pigeon-keys`), with private fields. `CurvePublicKey` is 33 bytes, type byte `0x05`, accepted only when libsignal reads it, reports it canonical and serializes it to the same bytes (no trailing byte, which libsignal's `PublicKey::deserialize` would accept). `KemPublicKey` is 1 569 bytes, type byte `0x0A` (ML-KEM-1024; the round-3 `0x08` that libsignal also reads is refused), accepted only when libsignal reads it, it serializes to the same bytes and every one of the 1 024 packed 12-bit coefficients is below 3 329 (FIPS 203 section 7.2, the modulus check of `ByteDecode_12`; a decode check, not a primitive). `CurvePrivateKey` and `KemSecretKey` hold a locked `Secret` block (section 2.7.1 rule 11) and have no `Debug`, `Display`, `Clone` or `Serialize`. The only constructors of a public-key newtype are its canonical parser and the conversion of a key libsignal hands over, which runs the same parser on that key's serialization. The XEdDSA `s < L` rule of [ADR 0011 section 2.6.4, "Signed bytes, wire form and the receiver order"](0011-identity-signing-domains.md#signed-bytes-wire-form-and-the-receiver-order) lives in the same file.
- **The role newtypes** (`IdentityPublicKey`, `DeviceAuthPublicKey`, `MailboxPublicKey`, `MailboxWritePublicKey`, the secret role keys) keep `from_serialized` and `serialize` and wrap these types, so a role value cannot be built from raw bytes (`tests/ui/fail/*_literal.rs`; probes in `crates/crypto/src/key_probes.rs`: no `From<[u8; N]>`, `Default`, `Deref`, `AsRef`).
- **libsignal's key types appear only in `pigeon-keys`.** It is the only crate with an edge to the five libsignal packages (`libsignal-protocol`, `libsignal-core`, `libsignal-account-keys`, `signal-crypto`, `spqr`), and only `crypto` depends on it ([ADR 0004 section 13.3](0004-crate-graph.md), "The key adapter crate"): the `[[bans.deny]]` rows of `deny.toml` and `fuzz/deny.toml` name the exact lock parents of each package, with `pigeon-keys` the one member wrapper, and a row `pigeon-keys:*` with `pigeon-crypto` its one wrapper. A libsignal path in `crypto` or in any crate above it does not resolve, so a libsignal key obtained from a call that names no banned type (an inferred `TryFrom` or `TryInto` target, the `kem` alias, a struct literal, a pattern, a bundle builder) cannot be written there; the compile-fail cases of `crates/crypto/tests/ui/boundary/` cover each of these forms. No public item of `pigeon-keys` names a libsignal type: every newtype keeps its field private, no public type implements a libsignal trait, `unnameable_types`, `private_interfaces`, `private_bounds` and `clippy::pub_use` are `forbid` in its lints table, and its libsignal dependencies never carry `public = true` (`tools/guards/metadata_check.py`). The public API is read from rustdoc by `cargo public-api` (`just public-api-keys`, host and wasm32, default and all features): the reviewed listings `crates/keys/tests/public-api/` name no libsignal item and hold no `pub use` or `pub extern crate` line, and the planted crates of `crates/keys/tests/public-api/plants/` are the controls of that rule. Inside the adapter libsignal's key types are its own business: the clippy ban list carries no libsignal entry.
- **The rules that read libsignal state are fixed inside the adapter.** The identity store's account rule, the session floor of the record store (ADR 0012 section 10.5) and the floor-checked stores that the decrypt takes have no public trait a caller could implement to change them (the boundary cases `same_account_rule_is_not_a_public_trait`, `record_gate_is_not_a_public_trait` and `decrypt_takes_the_floor_gated_stores`). The identity keys `IdentityPrivateKey` and `IdentityPublicKey` stay in `crypto` as wrappers of the adapter's curve keys, and their crate-private methods stay private (`identity_private_key_crate_methods_stay_private`, `identity_public_key_crate_methods_stay_private`).
- **The adapter obeys the non-libsignal rows directly.** `crates/keys/clippy.toml` repeats the shared entries of the clippy ban list that reach its closure and carries the clock rows of `crypto` below its marker; the adapter suppresses none of them.

### 2.10 The short device fingerprint is a display aid

Every own-device notice and every row of the Devices list shows a short fingerprint of a device key, so the user can tell which physical device a notice names by reading it on that device's own row.

- **Own label.** It does not reuse the hash of `pigeon.device-address.v1`: one purpose per string, so either can get a new version without the other.
- **80 bits is a floor, not a comfort figure.** The threat is a rogue device key, added by someone who holds the seed, whose fingerprint equals the one an honest device of the account shows. That is a second preimage on 80 bits against a fixed target. One try is cheap: the attacker walks keys incrementally (private key `k + 1`, public point `P + G`), so a try costs about one point addition and one SHA-256 over 61 bytes, not a scalar multiplication; the canonical check is the verifier's cost, not the attacker's, because a generated key is canonical. Across accounts the input holds no `AccountId`, so one grind serves every account whose seed the attacker holds; the hit lands on a random device of a random account, not a chosen one, and the bound for a chosen victim device stays about 2^80. A birthday collision (about 2^40) needs both keys chosen by the attacker: two attacker keys that share a fingerprint make no honest device look like the attacker's. The suffix-length rule of the username design (not published yet) accepts the same bound for the handle suffix. A 40-bit fingerprint is refused: a second preimage at 2^40 is within reach of one machine.
- **Binding the `AccountId` was considered and not taken.** An input `label || AccountId || key` would make each grind serve one account only. It is not taken: a hit is usable only in an account whose seed the attacker already holds (only the identity key from the seed signs a `DeviceList`); the gain is a factor N that lands on a random device, so it cannot aim at a chosen user; the notice and the Devices row also show the device id; and the handle suffix makes the same choice. It stays the option for `pigeon.device-fingerprint.v2`.
- **Always all 16 symbols, on every surface.** The shortest-unique-prefix rule of the handle suffix is safe for the suffix only because the prefix is a display aid next to a pinned `AccountId`; here the text is what the user compares, and a short prefix is a target that a grind matches in about 2^20 tries.
- **Display only.** No code parses, stores, sends or compares the text, and the type has no `PartialEq`, `Eq` or `Hash`, so no caller can match or index devices by 80 bits instead of by the 33-byte key.

#### 2.10.1 Short device fingerprint [A28]

Every own-device notice (ADR 0027 §2.4) names the key it is about by its device id and a short fingerprint, and every row of the Devices list shows the fingerprint of its key, the "This device" row of each device included. The user tells which physical device a notice names by reading the fingerprint on that device's own row. A custom construction, marked for security review.

```
DeviceFingerprint = first 10 bytes of SHA-256( "pigeon.device-fingerprint.v1" || device_auth_public_key )
text              = Crockford base32 of those 80 bits: 16 symbols, written XXXX-XXXX-XXXX-XXXX
```

1. **Input: the canonical key only.** `device_auth_public_key` is the 33-byte serialization (`0x05` and the 32-byte X25519 `u`) of a **validated `DeviceAuthPublicKey`**: the key passed the checks of section 2.9.1 rule 2 (exactly 33 bytes, type byte `0x05`, libsignal decode, `is_canonical()`, re-serialization to the same bytes), which rule 4 applies to the device keys of a `DeviceList`. The only function is `DeviceFingerprint::of(&DeviceAuthPublicKey)` in `crates/crypto/src/device_fingerprint.rs`. No function takes bytes or a libsignal key, so a second encoding of a point (bit 255 set, `u + p` for `u < 19`, trailing bytes) is refused by `DeviceAuthPublicKey::from_serialized` before it can reach the hasher, and one device key has exactly one fingerprint. The hash input has a fixed length of 61 bytes.
2. **Label.** `pigeon.device-fingerprint.v1`: 28 ASCII bytes, no NUL, no length prefix, kind "hash prefix", registered in section 2.3.1. It is not the hash of `pigeon.device-address.v1` (the full 32-byte device part of a libsignal address, [ADR 0011 section 2.6.4, "The device address"](0011-identity-signing-domains.md#the-device-address)): one purpose per string. A different derivation is `pigeon.device-fingerprint.v2`.
3. **Length: 80 bits, and at least 16 Crockford characters.** The reasons are in the ADR. The same strength as the handle suffix (80 bits: 10 bytes of the account id, [ADR 0030 section 1](0030-usernames.md#1-what-a-username-is-as-built)) and the linking check code ([ADR 0025 section 9.3](0025-device-linking-bundle.md#93-fingerprint-invitation-code-check-code-account-number)). A second preimage on 80 bits against a fixed target is about 2^80 tries; against every listed device of one account at once about 2^80 / 127 ≈ 2^73 (at most 127 ids, [ADR 0011 section 2.6.4, "Fields and caps"](0011-identity-signing-domains.md#fields-and-caps)); across accounts a grind serves every account whose seed the attacker holds, with a hit costing about 2^80 / N for N listed devices in all those accounts together, landing on a random device of a random account, as the bound that the suffix-length rule of the username design (not published yet) accepts for the handle suffix; the bound for a chosen victim device stays about 2^80. A birthday collision (about 2^40) needs both keys chosen by the attacker. The 8-symbol (40-bit) form is refused: a 2^40 second preimage is within reach of one machine. The input holds no `AccountId`; binding it stays the option for `pigeon.device-fingerprint.v2`.
4. **Text.** The 10 bytes are read as one big-endian 80-bit string, 5 bits per symbol, with the alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (Crockford: no `I`, `L`, `O`, `U`): exactly 16 upper-case symbols, no padding, no check symbol, written in four groups of four separated by `-` (19 characters), the grouping of the account number and the check code ([ADR 0025 section 9.3](0025-device-linking-bundle.md#93-fingerprint-invitation-code-check-code-account-number)), which the written form of the handle suffix shares (its text form is in the username design, not published yet). **Always all 16 symbols, on every surface** (Devices rows, own-device notices, CLI, SDK events): never a prefix, never shortened, and never the shortest-unique-prefix display rule of the handle suffix (rule 1 of the username display design, not published yet): a 4-symbol prefix is a 20-bit target that a grind matches in about 2^20 tries (the suffix-length rule of the username design, not published yet), so every bound of rule 3 holds only for the full 16 symbols. The text is **display only**: no code parses, stores, sends or compares it (a notice record stores the key itself, ADR 0027 §2.4, and code compares keys). `DeviceFingerprint` has no `PartialEq`, `Eq` or `Hash` and no public byte accessor, only `Display` (and `Debug`), so no caller can match, deduplicate or index devices by 80 bits instead of by the 33-byte key. It is public data and carries nothing secret.
5. **Crate.** `sha2` 0.11 (section 2.7.1 rule 9); no new dependency and no new primitive. The base32 mapping is an encoding, not a primitive; it is written in `device_fingerprint.rs` because `pigeon-crypto` cannot depend on the linking-code encoder of `pigeon-sdk` (ADR 0004).

**Known-answer vectors (normative).** The three public keys of section 2.4.1 taken as device keys (every canonical key is a valid device key). Hash computed with `openssl dgst -sha256` (OpenSSL 4.1.0) over `printf 'pigeon.device-fingerprint.v1'` followed by the 33 key bytes from `xxd -r -p`, and with `python3 -I` `hashlib`; text computed with Python `base64.b32encode` of the 10 bytes, its RFC 4648 alphabet mapped to Crockford's:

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

`crates/crypto` tests, with real `sha2` and libsignal key checks and no mocks: the three vectors (bytes and text), the encoding of fixed byte strings that walk the whole alphabet, that every one of the 80 bits changes the text, and that a non-canonical, wrongly typed or wrongly sized key encoding is refused by `DeviceAuthPublicKey::from_serialized` with no byte hashed (`work_count`, feature `test-support`).

### 2.11 The safety number is libsignal's `Fingerprint` with values read from its tests

Two users compare a 60-digit number to confirm each other's identity keys. Reusing libsignal's `Fingerprint` adds no primitive; the only choices are the two values it takes.

- **No caller default exists in the pinned tree.** The only non-test call passes both values through, so the values are taken from the display known-answer tests of the tree. 5200 iterations is the test value and the highest work factor the Javadoc lists, and it was chosen for that reason. The number is a pure function, so a different count is a different number: a client that changes it no longer matches the others.
- **The version has no effect on the digits.** The first round hashes a fixed prefix, not the version; the version reaches only the scannable form, which Pigeon does not build. It is passed only because `Fingerprint::new` requires a value. Work that adds a QR form reads the version from source again and decides it there.
- **Both sides come from `AccountKeys`, so the identifiers are never computed from a classical key alone.** An `AccountId` names one classical key and one PQ key (2.9), so the identifier of each side is the `AccountId` of that side's `AccountKeys` (the own keys from the seed, the peer's from a verified `IdentityDoc`), and the classical key hashed with it is the same value's. A key and the identifier hashed with it cannot disagree. libsignal hashes the key and the identifier with no length prefix; that is unambiguous only because the key is 33 bytes and the identifier is the 32 raw `AccountId` bytes, both from validated fixed-size types.
- **The typed comparison removes only U+0020**, so a tab, a no-break space, a letter or a digit of another script all fail, and the `bool` result carries none of the input.
- **No QR form, no randomness, nothing stored.** The number is computed only on a user action and follows the identity key, which never changes for an account.

#### 2.11.1 Account safety number [A31]

Two users confirm that they hold each other's identity keys by comparing a number of 60 digits (flow F09). The number is libsignal's `Fingerprint` over the two accounts, shown as 12 groups of 5 digits. A custom construction (libsignal's, with values taken from its tests), marked for security review.

```
SafetyNumber::between(local, remote)        local, remote: AccountKeys
  = libsignal Fingerprint::new(version 2, iterations 5200,
                               local_id = local.account_id, local_key = local.identity_key,
                               remote_id = remote.account_id, remote_key = remote.identity_key)
    .display_string()                      60 ASCII digits
text = the 60 digits in 12 groups of 5, separated by one space
```

1. **Input: the verified keys of two accounts.** The only constructor is `SafetyNumber::between(&AccountKeys, &AccountKeys)` in `crates/crypto/src/safety_number.rs`. An `AccountKeys` exists only from verified state (`VerifiedIdentityDoc::verify` or `RecordSigner::new`), its classical key is validated by section 2.9.1 rule 2 (33 bytes, type byte `0x05`, libsignal decode, canonical, re-serialization equals the input), and its `AccountId` is the v2 hash of its two identity keys (section 2.9.1), so a key and the identifier hashed with it cannot disagree and the number covers the ML-DSA-87 key through the identifier. Under `AccountId` v2 one classical key belongs to many accounts, so the function takes no classical key alone; no function takes bytes, a libsignal key or an `AccountId`. libsignal hashes `0x0000 || key (33) || id || key (33)` with no length prefix; it is unambiguous only because the key is 33 bytes and the identifier is the 32 raw `AccountId` bytes, both from validated fixed-size types.
2. **Adapter.** `Fingerprint::new` and the libsignal `IdentityKey` it takes are key-adapter work (section 2.7.1 rule 1, section 2.9.1 "The typed key funnel"): the call is in `crates/keys/src/fingerprint.rs`, and `SafetyNumber` holds no libsignal type. The result is checked to be exactly 60 ASCII digits before a `SafetyNumber` exists, otherwise `CryptoError::Internal`.
3. **Values.** At the pin of section 2.8.1 (read from `rust/protocol/src/fingerprint.rs`):
   - **Iterations: 5200.** No caller default exists in the tree: `Fingerprint::new(version, iterations, ...)` (l.194-201) takes both values, the only non-test call (`Fingerprint_New`, `rust/bridge/shared/src/protocol.rs` l.306-323) passes both through, and the Java constructor of `NumericFingerprintGenerator` (`java/shared/java/org/signal/libsignal/protocol/fingerprint/NumericFingerprintGenerator.java`, l.28-30) takes `iterations` from its caller; its Javadoc (same file, l.21-26) lists 1024 (about 109.7 bits), 1400 (over 110 bits) and 5200 (over 112 bits). `fingerprint_test_v1` (l.262) and `fingerprint_test_v2` (l.314) use 5200 for the display known answer `DISPLAYABLE_FINGERPRINT_V1` (l.228-229); the equality tests use 1024 (l.374 and after). 5200 is the test value and the highest work factor the Javadoc lists, and libsignal accepts 2 to 1 000 000 (l.166). The number is a pure function, so a different count is a different number: a client that changes it no longer matches the others.
   - **Version: 2, with no effect on the digits.** The first SHA-512 round hashes a fixed `0x0000` prefix (l.170, l.177), not the version. The version reaches only the scannable form (l.83-89), which this crate does not build, and `fingerprint_test_v2` asserts that version 2 gives the same display string as version 1 (l.343-345). It is passed only because `Fingerprint::new` requires a value (2 is the value of `fingerprint_test_v2`, l.313). Work that adds a QR form reads the version from source again and decides it there.
   - **Rounds and encoding.** First round `SHA-512(0x0000 || key || id || key)`, then `iterations - 1` rounds `SHA-512(previous || key)` (l.170-190); the first 30 bytes of the digest are read as 6 chunks of 5 bytes, each taken mod 100000 and written as 5 digits (l.42-64); the half with the smaller digit string is written first (l.32-39), so both sides show the same number.
4. **Same from both sides, and one number per pair.** The number does not depend on which account is local. A different classical key or a different PQ key (through the `AccountId`) on either side gives a different number; one pair of accounts has one number, because both keys and both identifiers have one encoding (rule 1).
5. **Text and typed comparison.** The text is 12 groups of 5 digits separated by one space (71 characters). It is public data derived from two public keys, so `SafetyNumber` may be printed (`Debug`, `Display`); it has no `PartialEq`, `Eq` or `Hash`, like `DeviceFingerprint` (section 2.10.1 rule 4): code compares keys. A person's comparison is `SafetyNumber::matches_typed(&str) -> bool`: after removing the space character U+0020 and no other, the input is exactly 60 ASCII digits equal to the number. A tab, a no-break space, a letter, a digit of another script, a missing or an extra digit all fail, and a `bool` carries none of the input. No QR or scannable form exists.
6. **Cost and use.** One number is 2 x 5200 SHA-512 rounds, exactly 1 008 806 bytes hashed (the identifiers come from the `AccountKeys`, so no `AccountId` is hashed) (counted exactly by `work_count`, `crates/crypto/tests/work_count.rs`). It is computed only on a user action (add a contact, show the number, verify it), never per received message or record. It follows the identity key, which never changes for an account ([ADR 0012 section 10.4](0012-crypto-agility-and-pq-roadmap.md#104-what-forces-a-new-account), [ADR 0012 section 10.6](0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)): a new key is a new account and a new number. Nothing is stored.
7. **Randomness.** None: libsignal's `Fingerprint` is a pure function (ADR 0013 §3.5).
8. **Crate.** The libsignal pin of section 2.8.1; `sha2` is not used by this module (libsignal hashes inside `Fingerprint`); no new dependency and no new primitive.

**Known-answer vectors (normative):** `crates/crypto/tests/vectors/safety_number_v1.txt`, three pairs of accounts of the vector seeds, each side named by its classical key and its v2 `AccountId`. They are computed by `crates/crypto/tests/vectors/safety_number_oracle.py`, which uses only the Python standard library (`hashlib`) and first reproduces libsignal's `DISPLAYABLE_FINGERPRINT_V1` with the libsignal test keys, the stable identifiers `+14152222222` and `+14153333333` and 5200 iterations (so the oracle matches libsignal, not the crate):

```bash
python3 -I crates/crypto/tests/vectors/safety_number_oracle.py crates/crypto/tests/vectors/safety_number_v1.txt
```

`crates/crypto` tests, with real libsignal and real SHA-512 and no mocks: the vectors from both sides, any change of either classical key or of either PQ key changes the number, the 12-group form, the typed comparison with its bypass cases, that the only entry takes two `AccountKeys` (`work_count`, feature `test-support`) and the exact hashed byte count of one number.

### 2.12 Process hardening: why `RLIMIT_CORE = 0` is not enough on Linux (2.7.2 item 4)

The code is `crates/platform/src/hardening.rs`. Its module doc keeps the contract (the table of what the hardening does on each admitted platform); this section holds the reasons. On Linux `harden_process` also raises the soft `RLIMIT_MEMLOCK` to the hard limit, which needs no privilege, so the locked buffers of section 2.7.1 rule 11 lock up to what the host allows; a refusal is ignored and leaves the heap form of that rule.

A core dump writes the whole address space of a crashed process to disk (or streams it to a helper program), and the secret types (`Seed`, `IdentityPrivateKey`, `Password`) live in that address space. section 2.7.2 item 4 therefore requires core dumps to be off for every process that holds secrets.

**What each platform does.** First, the target must be admitted (`crate::target_gate`): every native target but Linux and macOS gets `HardenError::TargetRefused` before any system call, so the process exits before it holds a secret. The table of the module doc says what the hardening itself does on each platform once its target is admitted (today Linux and macOS, and `wasm32`, which is outside the rule). A native Windows target is refused by `target_gate` before `harden_process` runs, and its crash-dump control comes with the lift named in ADR 0004 section 13.5 (row "native targets other than Linux and macOS refuse; Windows lifts in MPLAT").

**Why `RLIMIT_CORE = 0` is not enough on Linux.** When `/proc/sys/kernel/core_pattern` starts with `|` (systemd-coredump, apport and most desktop distributions), the kernel pipes the dump to a helper program. For a pipe the kernel **ignores `RLIMIT_CORE`**, with one exception: the value 1 is a recursion guard that makes the kernel refuse. A limit of 0 does *not* stop the dump: the full memory image is streamed to the helper, and only a helper that respects the limit keeps no file. For the process itself the `dumpable` attribute closes this case.

**Why the limit is 1 on Linux.** The `dumpable` attribute does not reach a program that the process starts, and the limit does. So the limit has to be the value that also stops the pipe, and `harden_process` sets it to 1, soft and hard. macOS and the BSDs write core files directly and have no such rule, so there it is 0. What happens when a dumpable program with that limit, and with the default dump filter, ends by `SIGABRT`:

| Core pattern | Limit 0 | Limit 1 |
|---|---|---|
| Pipe (`\|`) | The dump program starts and gets the whole image. `systemd-coredump` then declines (`Resource limits disable core dumping`) and stores nothing. Measured. | The kernel logs `RLIMIT_CORE is set to 1, aborting core` and starts no program; no entry, and the wait status has no core flag. Measured. |
| Plain file | No file. Read in the kernel source, not measured. | No file: the limit is below the smallest core the kernel writes for an ELF program, one page. Read in the kernel source, not measured. |
| Socket (`@` from Linux 6.16, `@@` from 6.17) | The image can be sent. Read in the kernel source, not measured. | The image can be sent: this path does not read the limit. Read in the kernel source, not measured. |

With `@@` the program that listens on the socket answers whether it wants the image. `systemd` 262 has a unit, `systemd-coredump-register.service`, that sets the pattern to `@@/run/systemd/coredumpd/kernel`; it was not enabled on the measured system. "Read in the kernel source" means `fs/coredump.c` and `fs/binfmt_elf.c` of the main branch before Linux 7.4, and `fs/coredump.c` of 6.15, 6.16 and 6.17 for the versions of the socket.

The measurements were made on Linux 7.3.8 (x86-64, CachyOS) with `systemd-coredump` 262 and a plain program (`sleep`), three runs for each limit. The web process of the desktop client inside its sandbox, and its network process, were measured once each on the same system, in a release build with an empty profile: limit 1, dump filter `00000000`, and after `SIGABRT` the same line of the kernel and no entry. Other kernels and other dump programs were not measured. The tests are `harden_process_sets_the_core_limit_and_nothing_raises_it_again` (`crates/platform/src/hardening.rs`) and `a_program_started_by_a_hardened_process_is_not_dumped_when_it_aborts` (`crates/platform/src/hardening/core_limit_tests.rs`), which has a control at limit 0 and prints a note where the machine has no dump program that takes an image.

**A hard limit that is already 0** (`LimitCORE=0`, `ulimit -c 0`) cannot be raised to 1 without a privilege. `harden_process` then keeps 0 and still makes the process non-dumpable. The process itself is covered; a program that it starts is in the column "Limit 0" (`a_hard_limit_of_zero_stays_and_the_process_is_still_made_not_dumpable`).

**An empty dump filter for a program that the process starts.** With a core socket, or with a hard limit of 0 from outside, a dump program can still be started for such a program. So `harden_process` also writes 0 to `/proc/self/coredump_filter`, which says what kinds of memory the kernel puts in a dump. A started program inherits the value. The dump then holds no anonymous, shared or file memory of the program, whatever the core pattern and the limit are. What is left is the registers of each thread (a few bytes of a copy in progress), the names of the mapped files, the start of the command line and small mappings of the kernel. A program that runs as root can read the process anyway ([threat model section 2.4](../security/threat-model.md#24-a-compromised-operating-system-or-hypervisor)).

- *Order.* The filter is written before `PR_SET_DUMPABLE`: a process that is not dumpable can read the file, but the kernel refuses the write (`EACCES`), and a started program keeps the old value (`a_process_that_is_not_dumpable_can_no_longer_change_its_dump_filter`).
- *Second call.* A filter that is already 0 is not written again, so the call succeeds.
- *Failure.* A filter that cannot be written (no `/proc`, a kernel without core dumps) does not end the start and is not reported: the process itself is held by `PR_SET_DUMPABLE`, and a program that it starts by the limit of 1.
- *Measured* on Linux 7.3.8, with no crash: a program started after the call reads `00000000`, also with a hard limit of 0; without the call it reads `00000033` (`a_program_started_by_a_hardened_process_has_an_empty_dump_filter`, `the_dump_filter_is_empty_too_where_the_hard_limit_is_zero`). *Read in the kernel source, not measured:* what a dump holds at the value 0.
- *Where.* The file call is `pigeon_fsio::core_filter::exclude_own_memory`, with a fixed path and value ([ADR 0004 section 13.3](0004-crate-graph.md#133-crate-graph-the-values-and-rules)).

`PR_SET_DUMPABLE = 0` marks the process non-dumpable. The kernel produces no core dump for it (file pattern or pipe) and also refuses `ptrace` attach and `/proc/<pid>/mem` access from other processes of the same uid, which protects the secrets from a same-uid attacker as a side effect.

Known limits, none of which `harden_process` can fix:

- **The process can still read its own `/proc/self`** (the kernel lets a process act on its own thread group), so self-introspection and `/proc/self/status` keep working. An unprivileged process of the same uid cannot attach with `ptrace` or read `/proc/<pid>/mem`, which is the point (it also means a debugger cannot attach to a hardened release build).
- **`dumpable` is not inherited across `execve`.** A child that runs a new program is dumpable again (the kernel resets it); only the core limit and the dump filter reach it. The limit of 1 stops a dump file and a dump program for it, but not a core socket; there the empty filter keeps its memory out of the dump. The child may change both for itself: it can lower its soft limit to 0, which lets a dump program start again, and widen its filter. A process that spawns helpers which hold secrets must call `harden_process` in them too.
- **Credential changes and setuid programs reset it.** `setuid`/`setgid` family calls and executing a set-user-ID program reset `dumpable` to the value of `/proc/sys/fs/suid_dumpable`. With `suid_dumpable = 2` ("suidsafe") the kernel then dumps the process, readable by root only, even though it was non-dumpable before; with `0`, the default of the kernel, it stays off. The value 2 is common: `systemd` sets it in its file `50-coredump.conf`, and it was 2 on the measured system. So call `harden_process` *after* any credential change. The value itself is outside `harden_process`; the call is idempotent so it can be repeated.
- A process killed by `SIGKILL` (for example the OOM killer) never dumps core anyway, and swap or hibernation images are not core dumps: swap is covered by the locked memory of section 2.7.1 rule 11, a hibernation image is not (threat model section 2.2).

The `platform` crate keeps `unsafe_code = "forbid"`: both system calls go through `rustix`, whose `setrlimit` and `prctl` wrappers are safe functions.

### 2.13 Secret input and output on the terminal (2.7.2 invariants 1 and 3)

The code is `crates/platform/src/terminal.rs`. The module doc of `terminal` keeps the contract (unbuffered reads into a buffer the caller owns, no echo on a terminal, the platforms); this section holds the reasons and the limits.

**Why not `std::io::stdin()`.** `Stdin` is a `BufReader`: every line read through it passes through, and stays in, a buffer of the standard library that nothing can wipe. The `terminal` module reads a duplicate of the standard input descriptor straight with `read(2)`, one byte at a time, into a buffer that the caller owns and wipes. One byte at a time also means that nothing past the end of the line is consumed, so the next read (the seed question after the password) sees it. The program must not read standard input through `std::io::stdin()` afterwards: it would not see bytes the `terminal` module consumed, and the buffer of `Stdin` is the copy the `terminal` module exists to avoid.

**Without echo.** `Echo::Hidden` on a terminal switches it, for the length of one line, to non-canonical mode with echo, signals and line editing turned off. The `terminal` module edits the line itself (backspace, `Ctrl-U`), and `Ctrl-C` ends the read with `TerminalError::Cancelled` instead of killing the process: that is how the previous terminal state is put back on a cancel (an `ISIG` signal would end the process with the echo still off). The state is also put back when the read fails and when the code unwinds from a panic.

What this does **not** cover: a signal that ends the process without running code (`SIGKILL`, `SIGTERM`, `SIGHUP` from outside, an abort, a power cut) while a hidden read is under way leaves the terminal with echo off; the shell normally resets it for the next prompt, and `stty sane` does it by hand. The kernel's own terminal buffer, and whatever the terminal emulator keeps (scrollback, a screen recorder), are out of reach too.

**Platforms.** Unix does all of it, through the safe termios wrapper of `rustix`. Windows reads unbuffered, but turning the console echo off needs a Win32 call (`SetConsoleMode`, `unsafe`) through a safe wrapper that this workspace does not have, so `Echo::Hidden` on a Windows console fails with `TerminalError::HiddenInputUnsupported` instead of showing the secret. That code path is compiled by no check of this repository (the toolchain image has no Windows target). Every other target, including `wasm32`, has no standard input to read: `UnbufferedStdin::new` fails.

### 2.14 Decision rows of the seed, the secrets and the identity key

The decisions about the secret exits, the seed, the check letters, the `AccountId` and the identity key. The values and rules they cite are in 2.1.1 to 2.11.1 and 2.7.2.

| Topic | Decision |
|---|---|
| Secret exits (amendment 2026-10-22; section 2.5.1) | Secret types leave only through an explicit function that encrypts them, with a single exception: the one-time display of the seed at account creation (section 2.7.2 item 3, section 2.5.2) |
| `AccountId` (amendment 2026-10-22; section 2.9.1; see the row "`AccountId` commits to the ML-DSA-87 identity key" below) | `AccountId` = `SHA-256("pigeon.account-id.v2" || identity_public_key (33 bytes) || 0x87 || pq_key_hash (32 bytes))`, computed only from a validated canonical identity public key and the hash of a validated ML-DSA-87 public key (section 2.1.1, section 2.9.1). The temporary identity of device linking is classical only and keeps its own identifier type with the v1 formula `SHA-256("pigeon.account-id.v1" || identity_public_key)`; that type is never an `AccountId` (ADR 0025 section 10) |
| Seed and password KDF values (spike S2; section 2.1.1, ADR 0002 section 2.1.2; 2026-10-23) | The identity key and the history key are `HKDF-SHA256` over the 64 ASCII bytes of the seed, no salt, with the labels `pigeon.identity.v1` and `pigeon.history.v1` (section 2.1.1). |
| Seed confirmation (decision of 2026-10-23; section 2.5.1) | At account creation, right after the one-time display, the user retypes **one of the 16 display groups of 4 characters** of the seed; `crates/crypto` picks the group at random with the OS random source. The answer is normalized with the rules of section 2.1.2 and compared in constant time (`subtle::ConstantTimeEq`); a wrong answer discards the seed and the creation restarts with a new seed (section 2.5.2) |
| Paper-copy check (decision of 2026-10-23) | Security and recovery has a "Check my paper copy" flow: all 64 typed characters in one secret field, compared through the `AccountId` derived from them, answering only matches or does not match, never a partial check (section 2.5.2) |
| Seed check letters (decision of 2026-11-12; section 2.1.2, section 2.5.1) | Each display group of 4 characters gets one **check letter** (ISO/IEC 7064 MOD 37,36 over the group index and the 4 characters), written as a 5th character next to the group, so the shown text has 80 characters. A typed seed is accepted as exactly 64 kept characters (no letters) or exactly 80 (with letters); with letters, every group's letter is checked before anything is derived or sent, and the groups that fail are named by number, never by a character and never with the expected letter. The letters are seed material: never stored, logged, hashed or signed. The confirmation at creation accepts its group as 4 characters or as 5 (the group and its letter). Never allowed: comparing a typed group with the stored seed. The "Paper-copy check" row above still holds for the comparison with the account: the full `AccountId` only, matches or does not match (section 2.5.2) |
| Seed exposure: a guidance screen, not a migration (decision of 2026-10-24) | A move signed only with the old account cannot be stronger than the stolen seed: the thief can sign a competing move to an account of its own, and contacts cannot tell which is real. So v1 does not move an account. |
| `AccountId` commits to the ML-DSA-87 identity key (nested form) | `AccountId` = `SHA-256("pigeon.account-id.v2" || identity_public_key (33 bytes) || 0x87 || pq_key_hash (32 bytes))` over a fixed 86-byte input, with `pq_key_hash` = `SHA-256("pigeon.identity-pq-key-hash.v1" || 0x87 || ml_dsa_87_public_key (2 592 bytes))` over 2 623 bytes (section 2.9.1); `0x87` is the kind byte `K_MLDSA87`, a value outside every libsignal key type byte. **Why:** the v1 `AccountId` did not cover the post-quantum key, so an attacker who had derived the classical identity key of a victim could sign a dual-signed `IdentityDoc` for the victim's `AccountId` with an ML-DSA key of its own at every first sight anchored by an `AccountId` (full handle, link, QR code, invitation, contact card, node first store, governance list), and the contact pinned the attacker's key; now such a record hashes to another account and is refused at the `AccountId` step, before any signature. **What it gives:** the identity root is post-quantum; the account number and the 60-digit safety number cover the post-quantum key; node first pins and swarm churn are closed; a later post-quantum session design needs no new account. **What it does not give:** libsignal sessions and device authentication keys stay classical, so an active attacker with a quantum computer still impersonates a listed device (ADR 0012 §2.6, R3; threat model §2.12) until the per-device ML-DSA-87 signature of ADR 0012 R3 is built (planned for milestone M2), and the community credentials (the communities work, milestone M6) stay classical. **Consequences:** one classical key now maps to many `AccountId`s, so no code trusts "the key hashes to the address" and every check looks up the verified keys of the account (section 2.1.1); `IdentityDoc` grows by nothing, the key was already in it; the temporary identity of device linking keeps its own type and the v1 formula and is never an `AccountId` (ADR 0025 section 10); `HandleEntry` carries the ML-DSA-87 key and both signatures, and its size cap is the exact maximum of its encoding, 7 646 bytes of fields plus the encoding overhead, derived and not a literal (ADR 0030 section 1); the refusal order of a record is fixed (ADR 0012 section 10.6) |
| ML-DSA-87 parameter rationale (decision of 2026-11-12) | The dual signature of ADR 0012 section 10.6 uses ML-DSA-87 of FIPS 204 (`ml_dsa::MlDsa87` of the same `ml-dsa` `=0.1.1`, no new dependency): public key 2 592 bytes, signature 4 627 bytes, seed label `pigeon.identity-pq.v2`; the label `pigeon.identity-pq.v1` is withdrawn and never derived again (section 2.3.1). The key is the non-rotatable identity root that `AccountId` commits to and the only post-quantum authenticator of v1, so it takes the larger margin: NIST category 5, equal to the ML-KEM-1024 of the prekey, against category 3 for ML-DSA-65. Cost: +640 bytes per key and +1 318 bytes per signature, and a session-starting message with more than about 1 KB of payload moves from the 16 KiB to the 64 KiB bucket; the sizes that follow from the two lengths are in the sections that hold them. HKDF and HMAC stay SHA-256 and the identifiers stay SHA-256, with the justification of ADR 0012 §2.11 (every output is 32 bytes or less; second preimage 2^256 classical; truncated displays bounded by their length; M3 governance entry ids use SHA-384 if a non-admin ever chooses the bytes of an entry). The prekey KEM is ML-KEM-1024, key type `0x0A` (ADR 0012) |

### 2.15 Cryptographic self-test at start

Every native program checks its cryptography once per process, before it reads its command line. The SDK makes the same check before it opens or creates a profile and before it makes the keys of a new linked device, so a program that embeds the SDK is covered too. The check computes seven fixed answers and compares them with published or independently computed values:

| Check | Algorithms | Source of the expected value |
| --- | --- | --- |
| History object | HKDF-SHA256, AES-256-GCM | ADR 0019, vector C (OpenSSL) |
| Classical signature | XEdDSA over Curve25519, SHA-512 | libsignal's own test vector |
| Key agreement | X25519 | RFC 7748, section 6.1 |
| Post-quantum decapsulation | ML-KEM-1024 | NIST ACVP |
| Post-quantum signature | ML-DSA-87, key derivation from a seed | OpenSSL |
| Password key | Argon2id at 1 MiB | ADR 0002, section 2.9.1, vector A |
| Block tree | BLAKE3: a whole input of 102 400 bytes, a block of 64 KiB hashed at its offset, one join of two blocks | The official BLAKE3 vectors for the whole input; for the block and the join a second BLAKE3, written out in Python (`object_manifest_oracle.py`) |

The history, signature and decapsulation checks also change one bit and require that the changed input is not accepted.

**Why.** Several of these libraries choose their code at run time from the features of the processor. A test on the build machine does not show that the code chosen on another machine is correct. A wrong result could write data that no other device can read.

**On failure** the program prints `the cryptographic self-test failed` after its name and exits with code 1. The SDK returns a typed error before the database is opened. The message names no check and shows no value. No option, environment variable or build feature skips the check.

**What it does not do.** It finds faults, not attacks: whoever can change the program can change the check. It runs once, so it does not see a fault that starts later. It does not cover the code inside libsignal sessions that has no published vector, the TLS and QUIC libraries, or SQLCipher, which refuses a page whose authentication code is wrong.

**The Argon2id check and the memory floor.** The check runs at 1 MiB, below the floor of ADR 0002 section 2.3. It is one function without arguments that uses published inputs. It cannot receive a password or a profile's parameters, so the floor for real passwords is unchanged.

**Cost.** The limit is 10 ms per process in a release build on a Ryzen 7 7800X3D; 20 runs took a median of 3.2 ms and at most 4.4 ms. They were measured before the block tree was added, which hashes about 230 KB more.

## 3. Consequences

Positive:

- Derivation, labels and normalization are fixed and testable with vectors that do not depend on the code under test. A libsignal upgrade that silently changed anything fails a test, not accounts.
- The seed never exists as a libsignal `AccountEntropyPool` outside one `generate` call, so the type's `Debug` and `Display` leak and lack of `Zeroize` cannot reach product code or logs.
- No new cryptographic primitive and no own random sampling in the default path.
- A seed written by another Signal-format tool can be typed in (same alphabet and length).

Negative and residual risks:

- **A typo that stays inside the alphabet is caught only with the letters.** Any 64 characters of `[0-9a-z]` are a valid seed (the format is libsignal's) and a wrong seed derives a *different, valid, empty account*. Typed with its check letters, every single substitution is refused with its group, and other errors pass a group's check with a chance of about 1 in 36. Typed without them (a paper copy that has no letters, or a seed from another Signal-format tool), there is no check. The rest of the mitigation is outside this ADR: the recovery screen should show the derived account number and continue only if the user confirms it or an `IdentityDoc` for it is found in the swarms (section 2.5.2 already asks to confirm part of the seed at creation and offers "Check my paper copy").
- A letter written down wrong refuses a seed whose 64 characters are right. The user can type the seed without its letters; the refusal names the group, so the user knows where to look.
- Stack and register copies of the 32 clamped bytes inside libsignal (`deserialize`, `Copy` pairs) and **one or more** 64-byte copies of the pool inside `generate`, and one stack copy of the `hkdf` PRK and of the derived 32-byte key (2.7.1 rule 10), cannot be wiped. Process hardening (section 2.7.2 item 4) is the backstop. The locked memory of 2.7.1 rule 11 covers only our own fixed-length buffers.
- libsignal-internal copies of decrypted plaintext (including the provisioning message that carries the seed) and of key material around `message_decrypt` are outside our control (2.7 rule 5).
- libsignal prekey records at `b2a5c30` are not wiped. Our side is: the one-time, signed and Kyber private keys are kept in `OneTimePrekeySecret` and `SignedPrekeySecret` (each a locked `Secret<[u8; 32]>` block) and `KyberPrekeySecret` (a locked `Secret<[u8; 3169]>` block: the key-type byte and the 3168-byte ML-KEM-1024 secret key, as `kem::Key::serialize` writes it), all wiped on drop, from `generate_one_time_prekeys`, `generate_static_prekeys_with_registration_id` and `generate_prekeys_with_registration_id` until the open of a first message (`Session::accept_at`), and are not written anywhere (the public key, id, creation time and signature kept beside them are not secret). Type-binding tests in `prekeys/secrets.rs` fail to compile if a holder goes back to a libsignal record. What is residual: (a) `KeyPair` and `PrivateKey` are `Copy`, `kem::KeyPair` holds its secret key in a plain `Box<[u8]>`, and the key bytes pass through stack and heap copies while a pair is generated (the `KeyPair` values in `generate` are dropped unwiped at its end) and again when a record is rebuilt; (b) at accept, the open of a first message (`Session::accept_at`) builds one `PreKeyRecord` per one-time key, one `SignedPreKeyRecord` and one `KyberPreKeyRecord` (all `Clone` and `Debug`, each holding the private key in a plain `Vec<u8>` of its `...RecordStructure`); the local record is dropped unwiped after `InMemPreKeyStore::save_pre_key` (and the signed equivalent) clones it, and the clone sits in `InMemPreKeyStore` and `InMemSignedPreKeyStore` (`HashMap`s), whose `get_*` methods clone it and whose `remove_pre_key` drops it unwiped, so an accepted session holds unwiped signed keys, and unwiped one-time keys until they are removed, for its lifetime; the `KyberPreKeyRecord` is held instead by the one-record Kyber store of the key adapter (`HeldKyberPreKeys`, `crates/keys/src/kyber_store.rs`), built for each open of a first message (the first open, and the reopen of the bind, which builds a second store), and its `get_kyber_pre_key` hands libsignal a clone of the record; for each of those opens the record and every clone `get_kyber_pre_key` handed out are dropped unwiped when the open ends (the session's `InMemKyberPreKeyStore` holds none); (c) whenever libsignal decapsulates, it calls `KyberPreKeyRecord::key_pair()`, which runs `kem::KeyPair::from_public_and_private` and so makes another plain `Box<[u8]>` copy of the secret key (`SecretKey::try_from`). Process hardening (section 2.7.2 item 4) is the backstop.
- The one-time display (2.5) hands a `&str` to client code; a closure that copies or logs it, and the text kept by the UI framework while it is on screen, are outside this crate's control and are a code-review point of the client.
- A failed seed confirmation at creation discards the seed and starts again with a new one (2.5): the user rewrites the new seed. Chosen so that the confirmation cannot be used as an oracle and the one-time display stays one-time; the UX words the screen accordingly.
- A peer whose software sends a non-canonical identity key is rejected, not corrected (2.9). No honest key is affected; the cost is one extra scalar multiplication per received key.
- `mlock` is per page (2.7.1 rule 11): the port spends one page of `RLIMIT_MEMLOCK` per live secret (the budget table of rule 11); past the limit a buffer takes the heap form, reported once, and may reach swap.
- The UI layer holds the typed text before it reaches `parse_typed`: the field of the page, then the text of the submit. Both are outside this crate's control. The client empties the field after every submit; what stays in memory is risk R3 of [ADR 0002 section 2.10](0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks).
- Rejecting non-ASCII input (fullwidth digits from some IMEs) costs a retype. Chosen deliberately.
- `Seed::identity()` re-derives each time (small CPU cost) instead of caching a key pair.
- Changing the IKM, salt, labels or normalization later is a breaking change for all accounts. There is deliberately no migration path other than "new account".

Open points (each is open work, not a decision of this ADR):

- Recovery confirmation screen that shows the derived account number (the typo mitigation above), and the injective textual encoding of the `AccountId` itself. For device keys the format is closed (2.10).
- A runtime test of what stays in the `hkdf`, `hmac` and `sha2` state after use (the source read is in 2.7.1 rule 10), and a measurement of `Seed::identity()`.
- What the locked memory of 2.7.1 rule 11 does not cover yet: the variable-length secret buffers (`SecretPayload`, `PaddedPlaintext`, decrypted plaintexts, serialized session records, decrypted store rows, and the typed password and seed lines before they are parsed into their fixed-length types; milestone M5), the linking nonce of `pigeon-sdk` (milestone M5), hibernation images (milestone M5), Windows locked pages (`VirtualLock`, `WerRegisterExcludedMemoryBlock`) before Windows is admitted at start (milestone MPLAT), and a recorded run of the unix lock path on macOS (milestone MMAC).
- `cargo public-api` for `crates/crypto`, as it already is for `pigeon-keys`, would replace the `syn` inventory as the authoritative list (2.7 rule 1); optional.
- Each decoder of an identity key added later (a new record or wire form) calls `IdentityPublicKey::from_serialized` at decode time and adds its entry-point test (2.9); the decoders of the identity records built today do (for example the "key bit 255" case of `crates/crypto/src/identity_records/device_join/tests.rs`).

## 4. Alternatives rejected

1. **Use `AccountEntropyPool` as the stored `Seed` (pure wrap, all paths via libsignal).** Its `Debug` and `Display` print the secret, it has no `Zeroize` or byte accessor and its parse error echoes the character; kept for generation only.
2. **Re-implement everything, including generation, now.** An own sampling construction to remove one transient stack copy; kept as the fallback of 2.6.
3. **Upstream a redacted `Debug` and `Zeroize` to libsignal.** Slow and outside our control; not a v1 dependency.
4. **Decode the 64 characters to a ~331-bit integer or bytes and use that as IKM.** Own base-36 big-number code, diverges from libsignal's calls, no security gain.
5. **Salt = constant string or random stored value.** A constant adds nothing over `info`; a stored salt breaks recovery from the seed alone.
6. **Hash the seed with SHA-256 first, or a slow KDF (PBKDF2, scrypt, Argon2) on the seed.** The seed is high-entropy; slow KDFs are for passwords ([ADR 0002 section 2.1.1](0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules)); extra layers add places for devices to disagree.
7. **Derive the identity with `info` including account data (`AccountId`, device).** Circular or breaks recovery.
8. **Fold confusables, NFKC, strip any non-alphanumeric character, lenient lengths.** Aliases seeds, widens accepted input or hides typos (2.2).
9. **Pin libsignal by tag only.** A tag can move; the commit is what we reviewed.
10. **Store the serialized `IdentityKeyPair` next to the seed.** Two roots, an unwiped serialization (2.7 rule 5), no benefit.
11. **Several `expose_` functions or an owned `String` return for the display.** Each is an unencrypted exit that section 2.5.1 forbids; an owned `String` is an unwiped heap copy (2.5).
12. **`AccountId` as the raw public key, a truncated hash, or an unprefixed hash.** Not a hash, a collision question, or a hash readable in another context (2.9).
13. **`cargo public-api` as the guard of rule 1 for `crates/crypto` now.** Needs nightly rustdoc JSON that the stable image lacks; the derived image of `tools/refactor` runs it for `pigeon-keys` only (2.7 rule 1).
14. **Normalize a non-canonical identity key (clear bit 255, reduce `u` modulo `p`) and hash the result.** Signed, stored and hashed bytes would differ; honest keys are canonical, so rejecting costs nothing (2.9).
15. **Keep `AccountId(&[u8])` and rely on each caller to validate.** Five entry points would each have to remember; the type makes the check impossible to skip (2.9).
16. **Let `Seed::generate` be `pub`, or confirm with `==` and retry on the same seed.** A second generator outside the creation flow, or a confirmation that works as a character oracle (2.5).
17. **Bind the `AccountId` into the device fingerprint.** A factor N against a random device of a random account, for a chosen victim no gain; kept as the option of `pigeon.device-fingerprint.v2` (2.10).

## 5. References

- S2 spike (internal report): libsignal `AccountEntropyPool`, `IdentityKeyPair` from 32 bytes, hazards. Code: spike S2 (not in the public tree): `src/lib.rs`, `kat.py`, `Cargo.toml`, `Cargo.lock`.
- [ADR 0025](0025-device-linking-bundle.md) (devices and linking), [ADR 0002](0002-password-kdf.md) (local key protection), [ADR 0011](0011-identity-signing-domains.md) (identity records).
- RFC 5869 HKDF (§2.2 salt default, §3.1 salt, §3.2 `info`, appendix A.3): https://www.rfc-editor.org/rfc/rfc5869
- RFC 7748 X25519 (§5 ladder and masking of the most significant bit of `u`, §5.2 test vector): https://www.rfc-editor.org/rfc/rfc7748
- libsignal commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (tag v0.105.4), https://github.com/signalapp/libsignal/tree/b2a5c30f3245c1bcad04b27b1e752a38321c793d :
  - `rust/account-keys/src/lib.rs` l.29-37 (struct, `LENGTH`, `ALPHABET`), l.39-43 (`generate`), l.45-48 (`derive_svr_key`, `Hkdf::new(None, ..)`), l.140-152 (`Display`, `Debug` print the secret), l.155-172 (`InvalidAccountEntropyPool`, echoes the char), l.174-196 (`from_str`)
  - `rust/account-keys/src/backup.rs` (`BackupKey::derive_from_account_entropy_pool`, info `20240801_SIGNAL_BACKUP_KEY`)
  - `rust/core/src/curve.rs` l.231-239 (`PrivateKeyData`, `PrivateKey` derives `Clone, Copy, Eq, PartialEq`), l.242-251 (`deserialize`, clamp), l.253 (`serialize`)
  - `rust/protocol/src/identity_key.rs` l.110-115 (`IdentityKeyPair`: `Copy, Clone`), l.194 (`TryFrom<PrivateKey>`)
  - `Cargo.toml` l.146 `hkdf`, l.207 `sha2`, l.213 `subtle`, l.239 `zeroize`
  - `rust/core/src/curve.rs` l.84-104 (`PublicKey::deserialize`, tolerates trailing bytes), l.165-174 (`is_torsion_free`), l.176-186 (`scalar_is_in_range`), l.188 (`is_canonical`); `rust/core/src/curve/curve25519.rs` l.119-127 (`verify_signature`, `to_edwards`); `rust/protocol/src/pqxdh.rs` l.328 (the only `is_canonical` call)
  - `rust/protocol/src/fingerprint.rs` (values of the safety number, lines in section 2.11.1)
- curve25519-dalek 5.1.0 (cargo registry): `montgomery.rs` `to_edwards`, `backend/serial/u64/field.rs` `FieldElement51::from_bytes` (`FieldElement51::from_bytes` masks the high bit, does not require a canonical value).
- hkdf 0.13.0, hmac 0.13.0, sha2 0.11.1 sources (cargo registry): features and `Drop` as stated in 2.7.1 rule 10.
