<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0001 — Seed format and identity derivation

- Status: **Accepted**
- Date: 2026-10-22
- Reviewer: security-lead
- Spec: [`v1-design.md`](../architecture/v1-design.md) §3.13 holds every value below (seed format and typed input, derivations and known answers, the seed API, the pin, `AccountId`, the device fingerprint, the safety number and the registry of `pigeon.` strings). Also §3.1, §3.2, §3.4, §3.5, §4.4.
- Related: ADR 0002 and ADR 0008 (local protection strings), ADR 0004 (crate graph), ADR 0011 (identity signing domains), ADR 0012 (Kyber prekey), ADR 0013 (randomness), ADR 0014 (identity record keys), ADR 0019 (history key sub-keys); threat model `docs/security/threat-model.md`.
- Custom constructions: **yes**, for security-lead review: the prefixed hash of the `AccountId` (2.9), the truncated device fingerprint (2.10) and the choice of the safety number parameters (2.11). No new primitive: libsignal, `hkdf` and `sha2` only.
- Evidence: spike S2 (`spikes/s2-kat/`: `kat.py` computes the vectors outside libsignal; its tests compare them with libsignal and `hkdf`).
- Amended 2026-11-13 by PS-1201: standard form; values moved to the spec; history left to git.
- Amended 2026-11-14 by PS-1181: one check letter per display group, outside the 64 characters (2.2, 2.5, section 3).
- Amended 2026-11-14 by PS-457 (security-lead holder SL-HOLD-PS457): section 3, residual (b): the Kyber prekey record lives for one open of a first message, no longer in the store of an accepted session.

## 1. Context

Spec §3.1 says the identity is an `IdentityKeyPair` derived from the recovery seed, in libsignal's `AccountEntropyPool` format. It leaves open what the HKDF input bytes are, the salt, the label of the history key (§4.4), how typed recovery input is normalized, and how to handle the libsignal types that hold secrets. Whatever is chosen is **frozen the day the first account exists**: changing the input keying material, the salt, a label or the normalization rule changes every identity (or makes a typed seed derive another account), and an account has no backup of its identity (§3.5), so it is account loss.

Facts established by S2 and re-read at libsignal commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (tag `v0.105.4`):

- `AccountEntropyPool` is 64 bytes, alphabet `0123456789abcdefghijklmnopqrstuvwxyz` (36 symbols, 330.9 bits), field private, no accessor (`rust/account-keys/src/lib.rs` l.29-37). It is neither `Clone` nor `Copy`, has no `Drop` or `Zeroize`, and **both `Display` (l.140) and `Debug` (l.148) print the secret**. Its parse error echoes the offending character (`InvalidCharacter(char)`, l.155-158, l.169, l.188-191).
- libsignal derives from the pool only with `Hkdf::<Sha256>::new(None, &pool_ascii_bytes)` and its own infos `20240801_SIGNAL_SVR_MASTER_KEY` (l.45-48) and `20240801_SIGNAL_BACKUP_KEY` (`backup.rs`). It never derives an identity from it.
- `PrivateKey::deserialize(&[u8])` takes exactly 32 bytes and clamps them (`rust/core/src/curve.rs` l.242-251). `PrivateKey` is `#[derive(Clone, Copy, Eq, PartialEq)]` (l.236) over a derived-`PartialEq` `[u8; 32]` (l.231-234), so `==` is not constant-time. `PrivateKey::serialize()` returns an unwiped `Vec<u8>` (l.253). `IdentityKeyPair` is `#[derive(Copy, Clone)]` (`rust/protocol/src/identity_key.rs` l.110-115), built from a private key with `TryFrom<PrivateKey>` (l.194). None of them zeroizes.
- Pigeon's own secret-type rules (§3.4.3; handbook): no `Serialize`, `Debug` or `Display`; zeroize on drop.

## 2. Decision

The rules, with every value, are in spec §3.13. This section says why each group has its form. The numbers 2.1 to 2.11 and the rule numbers of 2.7 are cited elsewhere and stay stable; each matches the spec subsection named in its heading.

### 2.1 The seed is 64 ASCII bytes of `[0-9a-z]` (spec §3.13.1)

It is the format of libsignal's `AccountEntropyPool`, so a Signal-style string is a valid Pigeon seed and the reverse, and no new format has to be reviewed. It is the only form that is stored, transferred or hashed; display grouping is a UI choice and the canonical form never has separators.

### 2.2 Typed or pasted input is normalized by one parser (spec §3.13.1)

One parser in `crates/crypto` reads human-entered seeds, so the rule exists in one place. The table of what is kept, skipped and rejected is closed: everything not listed is rejected loudly.

- **No confusable folding.** `0`/`o` and `1`/`l` are all in the alphabet, so folding `o` to `0` would make a valid seed unreachable. (A typo that stays inside the alphabet is not an error either; see section 3.)
- **ASCII case mapping only.** Unicode `to_lowercase` maps U+212A to `k` and expands U+0130 to two characters.
- **No NFKC or NFKD.** It would need a Unicode-normalization dependency and silently accept fullwidth forms. Rejecting loudly costs the user one retype; accepting wrongly is not recoverable to debug.
- **The error never contains the offending character** (libsignal's does). `index` is a position in the input and reveals nothing about the seed.
- **The separator set is frozen like the rest.** A user may have written the seed down with any listed separator. Widening is backward compatible (a former error becomes an accepted input and every input accepted before still yields the same seed); narrowing would make a written-down seed unreadable, which is account loss. The pinning tests hold the whole classification over every Unicode scalar value, not only the separators: pinning only the separators would let a change that moves a scalar between kept and rejected (for example accepting a fullwidth letter, or rejecting a digit) pass unnoticed.
- **Provisioning is strict.** A seed that arrives from another Pigeon device is exactly 64 canonical bytes, with no normalization: nothing a human typed is in that path.
- **One check letter per display group, outside the 64 characters.** A typo inside the alphabet is otherwise a valid seed of another, empty account (section 3). The letter catches it on the typed text alone, before any derivation and before any network call, and names the group to look at; the hint compares the text with itself, never with a stored seed (user decision 2026-11-12, for hints computed from the typed text alone). ISO/IEC 7064 MOD 37,36 is a published standard over the same 36 symbols, so any implementation of it is an oracle and no construction of our own has to be reviewed; it refuses every single substitution. The group index is fed before the 4 characters, so a group written in another slot fails too. The letters stay outside the canonical form, so the HKDF input, the `AccountId` and the libsignal format do not change, and a letter is never hashed or signed.
- **Both typed forms are accepted, told apart by the exact count.** The letters are a function of the 64 characters and add no secret, so making them mandatory would add no security and could only lock out a user who did not write them down, which cannot be undone. Each seed has one 64-character form and one valid 80-character form, and both give the same bytes. A count between the two is refused, never truncated, because reading a longer input as a shorter seed would give two spellings of one value, or a wrong seed in silence. A wrong letter is refused, never corrected: correcting would turn the check into a guess.

### 2.3 Derivation, labels and the registry of strings (spec §3.13.2, §3.13.10)

- **IKM = the ASCII string.** It mirrors libsignal's own calls, needs no base-36 big-integer code (no hand-written arithmetic to get wrong), and every device reproduces it from the typed string. The 512 input bits carry 330.9 bits of entropy; the 256-bit outputs are below that.
- **No salt.** The IKM is uniform random with more entropy than the output (RFC 5869 §3.1: a salt is optional when the IKM is already strong). A random salt would have to be stored and would break "recover from the seed alone". A constant salt adds nothing: domain separation is the job of `info`.
- **32-byte output**, because `PrivateKey::deserialize` requires exactly 32 bytes and every 32-byte value is a valid key after clamping, so there is no rejection loop.
- **The seed is persisted, not the clamped scalar**, because `PrivateKey::serialize()` returns the clamped scalar, which is not the HKDF output.
- **Labels never repeat libsignal's.** Distinct `info` strings give independent outputs from the same IKM (RFC 5869 §3.2), which also keeps Pigeon's keys independent of anything Signal derives from the same pool.
- **`HistoryKey` is a root.** Using it directly as an AEAD key for more than one purpose would tie two uses to one key, so sub-keys come from it with HKDF-Expand and new infos. Identity key and history key are independent, but both follow from the seed: a device that holds the seed holds both, by design.

**Why one registry of every `pigeon.` string** (spec §3.13.10). A signed message is `domain || fields` and the domain carries no length. If one domain were a prefix of another, every message signed for the longer one would also start with the shorter, and the domain would no longer say which purpose a signature was made for. The registry makes the set prefix-free, keeps every string distinct across kinds, and is checked against the code, so a new purpose cannot take a name that collides with an existing one. A purpose goes from `.v9` to a new name, never to `.v10`, because `.v1` is a prefix of `.v10`.

- **Identity-key domains start with a byte that is no libsignal key type.** The identity key also signs libsignal prekeys, whose signed message is a serialized public key starting with its type byte. Keeping the first byte of every identity-key domain out of that set means no signed record is read as a key and no key signature as a record. The set is a deny set and stays as long as libsignal can parse a key that starts with the byte, whatever Pigeon generates.
- **The identity key and the device auth key are checked prefix-free against each other**, although a signature by one never verifies under the other: it costs nothing and keeps holding if a future design lets one key sign both kinds of message.
- **The node network key** also signs libp2p's own messages, so its domains are checked against every libp2p signing prefix.
- **Strings fixed before they are coded are registered at once**, and a test fails the day the code defines one without taking it off the designed list. Registering early keeps any other card from taking a prefix-related or equal name meanwhile. A retired string stays registered: old signatures exist, and the name must never be reused for another purpose.
- **Records sealed under the root key** use AES-256-GCM with a hedged nonce of their own domain. The kind is the label, and the AAD binds the identifiers (account, mailbox, registration version, public half), so a record moved to another owner, or opened as another kind, fails the tag. The nonce is hedged so that a generator that repeats a value does not repeat a nonce under the root key; a virtual machine resumed twice still repeats the process context (ADR 0013 R4).
- **OS-only keys are never a `DeviceAuthKey`.** A key made with no profile unlocked is a temporary linking key or a stand-in public key (ADR 0013 row 9).

### 2.4 Known-answer vectors are computed outside the code they check (spec §3.13.2)

They were computed outside libsignal and outside the `hkdf` crate, with sanity checks against RFC 5869 and RFC 7748, and then confirmed equal to libsignal's output. Three seeds are used, because the all-zero seed shows the clamping changes the first and last byte and the other two exercise the full 64-character path. A libsignal upgrade that silently changed anything fails a test, not accounts.

### 2.5 Only a validated `Seed` carries seed bytes (spec §3.13.3)

- **One type, no raw access.** `Seed` is the only type through which seed bytes enter or leave, and no public function accepts or returns raw seed or derived bytes: a second place that handles the bytes would be a second place to leak them. `Seed::generate` is crate-private and takes a capability token that only the creation module can make.
- **Every exit of a secret is an encrypting function, with exactly one exception**: the one-time display of the seed at account creation (§3.5). The exception is a single function on a typestate, `PendingSeed`, that only the creation flow can build and that turns into a `Seed`, which has no display function. The closure **borrows** a `&str` into a zeroizing buffer, because an owned `String` would be an unwiped heap copy. The text shown is the seed with its check letters (2.2): the letters are derived from the seed and are seed material, so they leave through this exit only and are wiped with the buffer when the call returns. The confirmation accepts the asked group with or without its letter, because a user who copies the group as displayed must not fail and be sent to a new seed. It runs at most once, so the one-time display is one-time by construction and not only by UI convention. There is no generic expose for clipboard, logs, export or QR: a request for one is a change of the section. The compiler holds this, not a grep.
- **A failed confirmation restarts the creation with a new seed.** `confirm` consumes the `PendingSeed`, so there is no retry against the same seed: the confirmation cannot be used as an oracle for the characters, and the one-time display is not reopened. The group to retype is drawn from the OS CSPRNG by `begin`, and `begin` takes no rng, so no caller passes a weak or seeded generator and a failure aborts the process instead of panicking. The comparison is constant-time.
- **Honest limit.** A borrow does not stop the closure from copying the text. The closure belongs to the client and is a review point; the text that the UI framework renders is outside this crate's control, like the typed input.
- **The sealed seed** lets a profile reopen with the password (and the keychain factor) alone. The record is sealed under the per-profile root key with an AAD that names the account, so a seed opens only for the account the profile is bound to, and after the tag the seed must derive that account id. The bytes reach the AEAD and nothing else, and the account binding is written in the same transaction as the record, so a crash leaves a profile that opens with the password alone.
- **The compiler holds the creation flow**, not source tests: the token has a private field and no derive, the block of seed bytes lives in a leaf module, and the public inventory pins every public item.

### 2.6 Wrap libsignal for generation, parse locally (spec §3.13.4)

This is option (a) of the security review ("wrap") with the part of (b) that is strictly a gain.

- **Generation stays with libsignal.** It is the one place where a subtle bug (modulo bias, a short alphabet) could silently weaken every account; upstream draws with `rand`'s unbiased `slice::Choose` (`lib.rs` l.39-43) and is shared with Signal. The seed itself is not hedged: no secret exists yet (ADR 0013 §3.4). `generate` may leave one or more un-wiped stack copies of the 64 bytes, which cannot be fixed from outside; the mitigation is one small private function with nothing else in its frame, so the copies are as short-lived as possible and are overwritten by the next calls, with process hardening as the backstop.
- **Parsing is local code**, not libsignal's `from_str`: (i) it would put a second, un-wipeable copy of the typed secret on the stack for no gain, as the check is length 64 plus class `[0-9a-z]`; (ii) its error echoes the secret character; (iii) the normalization needs its own pass anyway. Equivalence with upstream is enforced by a test, not by calling it.
- **Storage is our own type**: zeros are allocated first and the secret is written in place, so moving a `Seed` moves a pointer and leaves no stack copies.
- **We do not take (b) now** because it adds an own random-sampling construction to review in exchange for removing transient stack copies of a value that is also transiently present in our own buffer. The triggers for the fallback, and the local generator it would use, are in the spec.

### 2.7 Rules for `crates/crypto` on libsignal secret types (spec §3.13.5)

1. **Raw bytes never cross the API.** libsignal's secret types print or copy their bytes and are not under our control, so none of them appears in a public signature. The check needs no extra tool and fails by itself on any new public item or trait impl: a `pub use` is denied, every public signature is bound explicitly, and an inventory built from the source must equal a checked-in list. `cargo-public-api` was considered and not chosen: it builds on rustdoc JSON, which needs a nightly toolchain, and the dev image is stable-only.
2. **Wrap immediately.** A secret buffer is zeroizing from the line it is created.
3. **Re-derive, do not store.** One persisted root, the `Seed`, and every key from it is derived on demand and used inside one scope, so there is one root and no unwiped serialization to protect. "Root" here means the seed derivations; the root key of ADR 0002 (wrapped) and the keys sealed under it are not determined by the seed alone and are out of this rule. The in-memory `IdentityPrivateKey` of a `Session` is the cache the rule allows.
4. **Never compare secrets with `==`.** `PrivateKey: PartialEq` is not constant-time; compare public keys, or use `subtle::ConstantTimeEq`.
5. **Do not call `serialize()` on private material**: it returns unwiped heap bytes. The plaintext of `message_decrypt` is wrapped on the same line, and the provisioning payload puts the seed at a fixed place so that `from_provisioning` reads it straight from the `Zeroizing` plaintext. A protobuf `string` or `bytes` field would be turned into an owned value by the decoder, outside any guard and never wiped. libsignal-internal copies of the plaintext are residual (section 3).
6. **`Copy` means every use may leave a copy.** Those copies cannot be wiped from outside; the mitigation is minimal scope and process-level controls.
7. **Errors and logs carry no secret material** and no character of the input.
8. **Test seeds are labelled**; real seeds never appear in the repository.
9. **Crates fixed for this purpose.** RustCrypto crates are allowed only when a decision fixes them. They are the versions already in libsignal's tree, so no second copy of a primitive enters through us. The graph still holds duplicates (libsignal crates, crates below them and build chains pull them in), so the rule is per crate: each of Pigeon's crates depends on one version of each, and `cargo-deny` denies multiple versions with an exact skip for every duplicate except the newest. A third version of an already-duplicated crate, a new version of a skipped crate and a moved skipped version all fail CI until a reviewer decides. Outside `pigeon-crypto`, a random value with a security role comes from the OS CSPRNG and never from `ThreadRng`: it panics when an OS reseed fails and is not reseeded after fork.
10. **State wiping is best effort**: `hkdf` 0.13.0 has no `zeroize` support, and what remains in the HKDF state after use is not verified here.
11. **`mlock` of the heap buffers** goes through a locked-allocation port in `crates/platform`, the only crate with platform `cfg`. The port returns its own handle type, because on stable Rust a locked buffer cannot be a `Box<T>`: a `Box` built from a raw locked pointer would be freed by the global allocator with no zeroing and no `munlock`. `mlock` works per page and is not reference counted, so freeing one buffer must not unlock another secret that shares the page. Until the port exists the types use `Box<Zeroizing<..>>` (§3.4.4, "As built today"). The port does not reach stack copies, libsignal's `Copy` types or libsignal-internal buffers.

### 2.8 The pin is a commit (spec §3.13.6)

The workspace pins libsignal by commit, not by tag: a tag can be moved, and the commit is what was reviewed. A bump is a security review: the vectors pass unchanged, the equivalence and hazard tests are re-read, the files that the seed and the keys depend on are diff-reviewed, and every signing caller in the libsignal crates is re-read, so a new signed message prefix reaches the registry before it ships. The session floor of §3.12.5 and the Kyber prekey are re-read the same way, because they hold only while libsignal rejects downgrades and keeps the key type bytes. The Kyber prekey is ML-KEM-1024 (key type `0x0A`) and no second accepted type exists.

### 2.9 `AccountId`, and a key is hashed only in canonical form (spec §3.13.7)

- **A prefixed hash.** `AccountId` is a SHA-256 of a domain prefix and the 33-byte public key: the prefix separates it from every other use of the key, and the type byte makes the input one fixed length. The prefix is not an HKDF `info`. The full 32 bytes are kept, with no truncation. Its textual encoding is not frozen: it is a UI and SDK decision that must be injective.
- **The problem checked against the sources.** libsignal `PublicKey::deserialize` accepts any 32 bytes after the type byte and also accepts trailing bytes. The same curve point has several encodings that libsignal treats as equal: curve25519-dalek decodes the field element with `FieldElement::from_bytes`, which masks bit 255 and does not require a canonical representative, and X25519 ignores bit 255 as well. So the same key with bit 255 set, and for `u < 19` the encoding of `u + p`, verify the same signatures and give the same DH result, but hash to a different `AccountId`: one identity, several `AccountId`s, and a signed record replayed under an alias. Within `rust/`, libsignal calls `is_canonical()` in one place only (PQXDH, on the peer's ephemeral key).
- **The type makes the check impossible to skip.** `AccountId` is computed only from a validated `IdentityPublicKey` whose single constructor checks length, type byte, libsignal decode, canonicality and re-serialization, and every entry point that receives an identity key from outside calls it before anything else is done with the key. Five entry points would otherwise each have to remember it.
- **Non-canonical encodings are rejected, not normalized.** Clearing bit 255 or reducing `u` would make two byte strings mean one key at the edge, and would sign or store bytes that differ from the bytes that were hashed. Honest keys are canonical, so rejecting costs one extra scalar multiplication per received key.
- **The typed key funnel** closes the door with types instead of lints: clippy reports a trait-level `TryFrom` or `TryInto` hit without the target type, so a pinned row cannot tell a key parse from any other conversion. libsignal's key types appear only in one adapter module, held by lints, a digest of the adapter files, a rustc driver and an audit clippy pass, each of which fails closed. The adapter defines no macro, because a macro could split a `cfg` identifier from its group and rejoin them at the call, hiding a branch from the digest and the lint.
- A different derivation is `pigeon.account-id.v2` and a different `AccountId` for the same identity, so the definition is frozen like the rest of this ADR.

### 2.10 The short device fingerprint is a display aid (spec §3.13.8)

Every own-device notice and every row of the Devices list shows a short fingerprint of a device key, so the user can tell which physical device a notice names by reading it on that device's own row.

- **Own label.** It does not reuse the hash of `pigeon.device-address.v1`: one purpose per string, so either can get a new version without the other.
- **80 bits is a floor, not a comfort figure.** The threat is a rogue device key, added by someone who holds the seed, whose fingerprint equals the one an honest device of the account shows. That is a second preimage on 80 bits against a fixed target. One try is cheap: the attacker walks keys incrementally (private key `k + 1`, public point `P + G`), so a try costs about one point addition and one SHA-256 over 61 bytes, not a scalar multiplication; the canonical check is the verifier's cost, not the attacker's, because a generated key is canonical. Across accounts the input holds no `AccountId`, so one grind serves every account whose seed the attacker holds; the hit lands on a random device of a random account, not a chosen one, and the bound for a chosen victim device stays about 2^80. A birthday collision (about 2^40) needs both keys chosen by the attacker: two attacker keys that share a fingerprint make no honest device look like the attacker's. §3.6.7 accepts the same bound for the handle suffix. The 40-bit placeholder of the PS-806 design is refused: a second preimage at 2^40 is within reach of one machine.
- **Binding the `AccountId` was considered and not taken.** An input `label || AccountId || key` would make each grind serve one account only. It is not taken: a hit is usable only in an account whose seed the attacker already holds (only the identity key from the seed signs a `DeviceList`); the gain is a factor N that lands on a random device, so it cannot aim at a chosen user; the notice and the Devices row also show the device id; and the handle suffix makes the same choice. It stays the option for `pigeon.device-fingerprint.v2`.
- **Always all 16 symbols, on every surface.** The shortest-unique-prefix rule of the handle suffix is safe for the suffix only because the prefix is a display aid next to a pinned `AccountId`; here the text is what the user compares, and a short prefix is a target that a grind matches in about 2^20 tries.
- **Display only.** No code parses, stores, sends or compares the text, and the type has no `PartialEq`, `Eq` or `Hash`, so no caller can match or index devices by 80 bits instead of by the 33-byte key.

### 2.11 The safety number is libsignal's `Fingerprint` with values read from its tests (spec §3.13.9)

Two users compare a 60-digit number to confirm each other's identity keys. Reusing libsignal's `Fingerprint` adds no primitive; the only choices are the two values it takes.

- **No caller default exists in the pinned tree.** The only non-test call passes both values through, so the values are taken from the display known-answer tests of the tree. 5200 iterations is the test value and the highest work factor the Javadoc lists, and the security-lead chose it. The number is a pure function, so a different count is a different number: a client that changes it no longer matches the others.
- **The version has no effect on the digits.** The first round hashes a fixed prefix, not the version; the version reaches only the scannable form, which Pigeon does not build. It is passed only because `Fingerprint::new` requires a value. A card that adds a QR form reads the version from source again and decides it there.
- **Both keys are validated, and the identifiers are computed inside the function.** A key and the identifier hashed with it cannot disagree. libsignal hashes the key and the identifier with no length prefix; that is unambiguous only because the key is 33 bytes and the identifier is the 32 raw `AccountId` bytes, both from validated fixed-size types.
- **The typed comparison removes only U+0020**, so a tab, a no-break space, a letter or a digit of another script all fail, and the `bool` result carries none of the input.
- **No QR form, no randomness, nothing stored.** The number is computed only on a user action and follows the identity key, which never changes for an account.

## 3. Consequences

Positive:

- Derivation, labels and normalization are fixed and testable with vectors that do not depend on the code under test. A libsignal upgrade that silently changed anything fails a test, not accounts.
- The seed never exists as a libsignal `AccountEntropyPool` outside one `generate` call, so the type's `Debug` and `Display` leak and lack of `Zeroize` cannot reach product code or logs.
- No new cryptographic primitive and no own random sampling in the default path.
- A seed written by another Signal-format tool can be typed in (same alphabet and length).

Negative and residual risks:

- **A typo that stays inside the alphabet is caught only with the letters.** Any 64 characters of `[0-9a-z]` are a valid seed (the format is libsignal's) and a wrong seed derives a *different, valid, empty account*. Typed with its check letters, every single substitution is refused with its group, and other errors pass a group's check with a chance of about 1 in 36. Typed without them (a paper copy that has no letters, or a seed from another Signal-format tool), there is no check. The rest of the mitigation is outside this ADR: the recovery screen should show the derived account number and continue only if the user confirms it or an `IdentityDoc` for it is found in the swarms (§3.5 already asks to confirm part of the seed at creation and offers "Check my paper copy").
- A letter written down wrong refuses a seed whose 64 characters are right. The user can type the seed without its letters; the refusal names the group, so the user knows where to look.
- Stack and register copies of the 32 clamped bytes inside libsignal (`deserialize`, `Copy` pairs) and **one or more** 64-byte copies of the pool inside `generate` cannot be wiped. Process hardening (§3.4.4) is the backstop. Once the locked-allocation port exists (2.7 rule 11), `mlock` covers only our own heap buffers.
- libsignal-internal copies of decrypted plaintext (including the provisioning message that carries the seed) and of key material around `message_decrypt` are outside our control (2.7 rule 5).
- libsignal prekey records at `b2a5c30` are not wiped. Our side is: the one-time, signed and Kyber private keys are kept in `OneTimePrekeySecret` and `SignedPrekeySecret` (each a `Secret<[u8; 32]>` heap block) and `KyberPrekeySecret` (a `Secret<[u8; 3169]>` block: the key-type byte and the 3168-byte ML-KEM-1024 secret key, as `kem::Key::serialize` writes it), all wiped on drop, from `generate_one_time_prekeys`, `generate_static_prekeys_with_registration_id` and `generate_prekeys_with_registration_id` until `Session::accept`, and are not written anywhere (the public key, id, creation time and signature kept beside them are not secret). Type-binding tests in `prekeys/secrets.rs` fail to compile if a holder goes back to a libsignal record. What is residual: (a) `KeyPair` and `PrivateKey` are `Copy`, `kem::KeyPair` holds its secret key in a plain `Box<[u8]>`, and the key bytes pass through stack and heap copies while a pair is generated (the `KeyPair` values in `generate` are dropped unwiped at its end) and again when a record is rebuilt; (b) at accept, `Session::accept` builds one `PreKeyRecord` per one-time key, one `SignedPreKeyRecord` and one `KyberPreKeyRecord` (all `Clone` and `Debug`, each holding the private key in a plain `Vec<u8>` of its `...RecordStructure`); the local record is dropped unwiped after `InMemPreKeyStore::save_pre_key` (and the signed equivalent) clones it, and the clone sits in `InMemPreKeyStore` and `InMemSignedPreKeyStore` (`HashMap`s), whose `get_*` methods clone it and whose `remove_pre_key` drops it unwiped, so an accepted session holds unwiped signed keys, and unwiped one-time keys until they are removed, for its lifetime; the `KyberPreKeyRecord` is held instead by the one-record Kyber store of the key adapter (`OneKyberPreKey`, `crates/crypto/src/keys/kyber_store.rs`), built for each open of a first message (the first open, and the reopen of the bind, which builds a second store), and `OneKyberPreKey::get_kyber_pre_key` hands libsignal a clone of the record; for each of those opens the record and every clone `get_kyber_pre_key` handed out are dropped unwiped when the open ends (the session's `InMemKyberPreKeyStore` holds none); (c) whenever libsignal decapsulates, it calls `KyberPreKeyRecord::key_pair()`, which runs `kem::KeyPair::from_public_and_private` and so makes another plain `Box<[u8]>` copy of the secret key (`SecretKey::try_from`). Process hardening (§3.4.4) is the backstop.
- The one-time display (2.5) hands a `&str` to client code; a closure that copies or logs it, and the text kept by the UI framework while it is on screen, are outside this crate's control and are a code-review point of the client card.
- A failed seed confirmation at creation discards the seed and starts again with a new one (2.5): the user rewrites the new seed. Chosen so that the confirmation cannot be used as an oracle and the one-time display stays one-time; the UX card words the screen accordingly.
- A peer whose software sends a non-canonical identity key is rejected, not corrected (2.9). No honest key is affected; the cost is one extra scalar multiplication per received key.
- `mlock` is per page (2.7 rule 11): the port spends up to one page of `RLIMIT_MEMLOCK` per secret, or needs a per-page count.
- The UI layer holds the typed text before it reaches `parse_typed` (for example a Dioxus input signal); that string is outside this crate's control, and the client card clears it after submit.
- Rejecting non-ASCII input (fullwidth digits from some IMEs) costs a retype. Chosen deliberately.
- `Seed::identity()` re-derives each time (small CPU cost) instead of caching a key pair.
- Changing the IKM, salt, labels or normalization later is a breaking change for all accounts. There is deliberately no migration path other than "new account".

Open points (each is work of a card, not a decision of this ADR):

- Recovery confirmation screen that shows the derived account number (the typo mitigation above), and the injective textual encoding of the `AccountId` itself. For device keys the format is closed (2.10).
- Check what remains in the `hkdf`, `hmac` and `sha2` state after use (2.7 rule 10), and measure `Seed::identity()`.
- The locked-allocation port in `crates/platform` (card PS-080): handle type instead of `Box`, per-page `mlock` accounting, the tests of the spec (2.7 rule 11).
- A devops card for `cargo-public-api` with a nightly toolchain in a derived dev image would replace the `syn` inventory as the authoritative list (2.7 rule 1); optional.
- The cards that define `IdentityDoc`, `DeviceList`, signed records and the linking QR call `IdentityPublicKey::from_serialized` at decode time and add the entry-point test (2.9).

## 4. Alternatives rejected

1. **Use `AccountEntropyPool` as the stored `Seed` (pure wrap, all paths via libsignal).** Its `Debug` and `Display` print the secret, it has no `Zeroize` or byte accessor and its parse error echoes the character; kept for generation only.
2. **Re-implement everything, including generation (option b), now.** An own sampling construction to remove one transient stack copy; kept as the fallback of 2.6.
3. **Upstream a redacted `Debug` and `Zeroize` to libsignal (option c).** Slow and outside our control; not a v1 dependency.
4. **Decode the 64 characters to a ~331-bit integer or bytes and use that as IKM.** Own base-36 big-number code, diverges from libsignal's calls, no security gain.
5. **Salt = constant string or random stored value.** A constant adds nothing over `info`; a stored salt breaks recovery from the seed alone.
6. **Hash the seed with SHA-256 first, or a slow KDF (PBKDF2, scrypt, Argon2) on the seed.** The seed is high-entropy; slow KDFs are for passwords (§3.3); extra layers add places for devices to disagree.
7. **Derive the identity with `info` including account data (`AccountId`, device).** Circular or breaks recovery.
8. **Fold confusables, NFKC, strip any non-alphanumeric character, lenient lengths.** Aliases seeds, widens accepted input or hides typos (2.2).
9. **Pin libsignal by tag only.** A tag can move; the commit is what we reviewed.
10. **Store the serialized `IdentityKeyPair` next to the seed.** Two roots, an unwiped serialization (2.7 rule 5), no benefit.
11. **Several `expose_` functions or an owned `String` return for the display.** Each is an unencrypted exit the spec forbids; an owned `String` is an unwiped heap copy (2.5).
12. **`AccountId` as the raw public key, a truncated hash, or an unprefixed hash.** Not a hash, a collision question, or a hash readable in another context (2.9).
13. **`cargo-public-api` as the guard of rule 1 now.** Needs nightly rustdoc JSON that the stable-only image lacks (2.7 rule 1).
14. **Normalize a non-canonical identity key (clear bit 255, reduce `u` modulo `p`) and hash the result.** Signed, stored and hashed bytes would differ; honest keys are canonical, so rejecting costs nothing (2.9).
15. **Keep `AccountId(&[u8])` and rely on each caller to validate.** Five entry points would each have to remember; the type makes the check impossible to skip (2.9).
16. **Let `Seed::generate` be `pub`, or confirm with `==` and retry on the same seed.** A second generator outside the creation flow, or a confirmation that works as a character oracle (2.5).
17. **Bind the `AccountId` into the device fingerprint.** A factor N against a random device of a random account, for a chosen victim no gain; kept as the option of `pigeon.device-fingerprint.v2` (2.10).

## 5. References

- S2 spike (studio-internal): libsignal `AccountEntropyPool`, `IdentityKeyPair` from 32 bytes, hazards. Code: `spikes/s2-kat/src/lib.rs`, `kat.py`, `Cargo.toml`, `Cargo.lock`.
- Spec: `docs/architecture/v1-design.md` §3.13 (this ADR's values), §3.1, §3.2, §3.4, §3.5, §4.4.
- RFC 5869 HKDF (§2.2 salt default, §3.1 salt, §3.2 `info`, appendix A.3): https://www.rfc-editor.org/rfc/rfc5869
- RFC 7748 X25519 (§5 ladder and masking of the most significant bit of `u`, §5.2 test vector): https://www.rfc-editor.org/rfc/rfc7748
- libsignal commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (tag v0.105.4), https://github.com/signalapp/libsignal/tree/b2a5c30f3245c1bcad04b27b1e752a38321c793d :
  - `rust/account-keys/src/lib.rs` l.29-37 (struct, `LENGTH`, `ALPHABET`), l.39-43 (`generate`), l.45-48 (`derive_svr_key`, `Hkdf::new(None, ..)`), l.140-152 (`Display`, `Debug` print the secret), l.155-172 (`InvalidAccountEntropyPool`, echoes the char), l.174-196 (`from_str`)
  - `rust/account-keys/src/backup.rs` (`BackupKey::derive_from_account_entropy_pool`, info `20240801_SIGNAL_BACKUP_KEY`)
  - `rust/core/src/curve.rs` l.231-239 (`PrivateKeyData`, `PrivateKey` derives `Clone, Copy, Eq, PartialEq`), l.242-251 (`deserialize`, clamp), l.253 (`serialize`)
  - `rust/protocol/src/identity_key.rs` l.110-115 (`IdentityKeyPair`: `Copy, Clone`), l.194 (`TryFrom<PrivateKey>`)
  - `Cargo.toml` l.146 `hkdf`, l.207 `sha2`, l.213 `subtle`, l.239 `zeroize`
  - `rust/core/src/curve.rs` l.84-104 (`PublicKey::deserialize`, tolerates trailing bytes), l.165-174 (`is_torsion_free`), l.176-186 (`scalar_is_in_range`), l.188 (`is_canonical`); `rust/core/src/curve/curve25519.rs` l.119-127 (`verify_signature`, `to_edwards`); `rust/protocol/src/pqxdh.rs` l.328 (the only `is_canonical` call)
  - `rust/protocol/src/fingerprint.rs` (values of the safety number, lines in spec §3.13.9)
- curve25519-dalek 5.0.0 (cargo registry): `montgomery.rs` `to_edwards`, `backend/serial/u64/field.rs` l.326-336 (`FieldElement51::from_bytes` masks the high bit, does not require a canonical value).
- hkdf 0.13.0, hmac 0.13.0, sha2 0.11.1 sources (cargo registry): features and `Drop` as stated in 2.7 rule 10.
