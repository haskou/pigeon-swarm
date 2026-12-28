<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0002 — Password KDF (Argon2id), header limits, memory handling, normalization

- Status: **Accepted**
- Scope: the values and rules of local key protection are in 2.1.1 to 2.11.1, and the decision row of the seed and password KDF values is in 2.13. The web part is not built yet (2.8). The invariants on secrets that this ADR applies are in [ADR 0001 section 2.7.2](0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5). Invariants 6 and 7 (screen capture and the secret fields of the UI, which the password field follows) are rules 36 and 16 of the [desktop client](../security/desktop-client.md), built there for the screens that exist; on Linux no mechanism keeps a window out of a capture.
- Marked for security review as **own constructions** (threat model section 3): the header-as-AAD rule (2.3), the combination `HKDF(pw_key ‖ factor)` with its labels, the desktop-only no-password mode and its per-wrap salt (2.6), the raise-on-unlock policy with advisory RAM checks and the floor re-wrap (2.4, 2.5).

## 1. Context

The design uses Argon2id for the local password and combines it with the hardware factor as `HKDF-SHA256(pw_key ‖ factor)`, wrapping a random 256-bit root key with AES-256-GCM and AAD (the scheme is in section 2.1.1). It leaves open everything that makes this safe to implement: how the password is normalized, which header values a reader accepts, how memory is allocated and wiped, when parameters may be raised, the HKDF labels and the web floor. Several of these are frozen the day the first wrapped root key exists: the normalization rule and the labels change the derived key, and a silent mismatch would look like a wrong password to every user. Losing the password costs only a recovery from the seed (ADR 0001 section 2.5.2).

Facts established by spike S2, checked against the crate sources and by running code:

- `argon2` 0.5.3 is the version in libsignal's tree (0.6.0 gives byte-identical output). The one-shot `Argon2::hash_password_into` exists only with the `alloc` feature and does `vec![Block::default(); block_count]`: an infallible allocation and no wipe. The API that takes our own buffer is `hash_password_into_with_memory`.
- **A refused allocation aborts the process.** Under `ulimit -v 1048576` a 2 GiB one-shot call dies with SIGABRT; our `try_reserve_exact` path returns an error instead.
- **`try_reserve_exact` alone does not protect on Linux with overcommit.** In the Docker VM (`overcommit_memory = 1`, 3.9 GiB RAM) a request for `u32::MAX` KiB (4 TiB, what a crafted header can ask for) was accepted by the reserve, and the page-touching `resize` then got the process killed by SIGKILL (the OOM killer), not an error. So header caps and an explicit free-RAM check are the only defence on such systems.
- `Params::new` accepts `m` from `8·p` KiB to `u32::MAX` KiB and `p` up to 2^24−1, so the library imposes no useful bound. It rounds `m` down to a multiple of `4·p` KiB without telling.
- The `zeroize` feature wipes only the initial hash and the block hashes. The `blake2` hasher that ingests the password and salt has no `zeroize` support, and `fill_blocks` keeps a 1 KiB stack array unwiped. These residues cannot be wiped from outside (R1).
- `argon2` 0.5.3 has no `parallel` feature: lanes are computed sequentially, so `p` costs the defender nothing extra and gives nothing back.
- `unicode-normalization` is not in libsignal's tree (libsignal's docs only tell clients to trim and NFKD *PINs*). Its iterators keep a `TinyVec` of up to 4 entries inline and spill to a plain heap `Vec` beyond that, never wiped (R1). It exports `char::is_public_assigned`.
- **Clippy cannot name `Argon2::default` or `Params::default`.** Both are trait-impl methods: a `clippy.toml` entry for them says "does not refer to a reachable function" and forbids nothing. The types are forbidden instead (2.4).

## 2. Decision

The values are in the sub-sections 2.x.y below (2.1.1 to 2.11.1); the web part is not built yet (2.8). Each subsection below holds the reasons and says which sub-section carries its values.

### 2.1 Algorithm, parameters, crates

Values: 2.1.1 (the scheme) and 2.1.2.

- **Argon2id**, as RFC 9106 §4 recommends when side channels matter.
- **`p` is fixed at 4.** `p` changes the output but not the attacker's memory cost, and the sequential implementation gives the defender nothing back from other values, so the window is a single value. A different `p` is a new `alg` id.
- **Exact pins, only `crates/crypto`.** `alloc` stays off to remove the one-shot API from our own build; `libsignal-account-keys` requests default features, so Cargo's feature unification puts `alloc`, `password-hash` and `rand` back into the product graph. That is why 2.4 forbids the API with a lint and not only by feature choice. A move to 0.6.x is allowed together with libsignal, with the vectors of 2.9 unchanged.

#### 2.1.1 Local key protection: the scheme and its rules

Sections 2.1.1 to 2.11.1 and 2.13 hold the values and rules of local key protection (the web part, 2.8, is not built
yet) and the decision row of the seed and password KDF values. The reasons are in the section each block sits in.

| Piece | Pigeon |
|---|---|
| Password KDF | Argon2id; floor of 256 MiB and t=3 on desktop. Parameters in the header; raised on unlock if the machine allows it. Fixed in section 2.1.2 and section 2.3.1: p=4, a 16-byte salt per wrap, a header window of 256 MiB to 1 GiB in 64 MiB steps with t=3; the web floor is not decided yet (section 2.8, not built) |
| Second factor | Hardware-backed OS keychain: Secure Enclave on macOS, TPM on Windows/Linux. On the web: passkey PRF or, if there is none, a non-extractable WebCrypto key. Without hardware the factor falls back to the OS credential store or to none, the tier is in the header and never changes silently (ADR 0008) |
| Combination | HKDF-SHA256(pw_key ‖ factor) |
| Root key | 256 random bits, AES-256-GCM with AAD; it wraps the key of the SQLCipher database |
| Local data | **Everything** in SQLCipher: keys, libsignal sessions, MLS state, history |

- On desktop the password is optional **only where the platform offers user presence** (Touch ID on macOS, Windows Hello on Windows; ADR 0008 §2.3 rule 2 and §2.5 D3). The no-password mode exists only at tier T0 (hardware factor) and **requires user presence at every unlock**, enforced by the access policy of the hardware key (Secure Enclave access control, a Windows Hello key, a TPM policy) and not by a prompt in the app. Where presence is unavailable the mode is not offered: there is no no-password mode on Linux (a TPM PIN is a password), and the safe option, a password, is the primary choice where the mode is offered. With a password, the factor and the password are both needed.
- On mobile the password is mandatory in v1: there is no password-free mode.
- On the web the password is mandatory: there is no password-free mode (section 2.6.1, section 2.8).
- Changing the password only re-wraps the root key.
- **The `SQLCipher` database key is random and wrapped under the root key, never derived**. It is 32 random bytes made once per profile and stored as a 61-byte wrapped record under the root key (AES-256-GCM; version 1 byte, nonce 12, sealed key 32, tag 16; AAD `pigeon.store.sqlcipher.v1` followed by the version; `crates/crypto/src/local_protection/database_key.rs`). A password change therefore re-wraps only the root key, a root-key change only the 61-byte database key, and neither re-encrypts the database; the database key never depends on the password. The consequence is stated in the [threat model §2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database): a key-file copy made before a password change, together with the old password, still opens the database. Reasons and rejected alternatives: 2.11 of this ADR.
- When the factor falls back to the OS credential store (T1), the name of the new item is written to a per-profile attempt list before the item is created, so an item whose creation answered late is found and removed later. The list holds at most **8** entries per profile; with a full list a new T1 set-up is a temporary failure until a clean-up retires an entry. The key files, the list and the clean-up rules are in [ADR 0008 section 2.10](0008-keystore-second-factor.md#210-the-locator-file).

#### 2.1.2 Argon2id parameters and crates

The reasons are in 2.1 of this ADR.

| Item | Value |
|---|---|
| Algorithm | Argon2id, version 0x13 (RFC 9106 §4) |
| Memory `m` | 256 MiB = 262 144 KiB (floor, desktop) |
| Passes `t` | 3 (floor) |
| Lanes `p` | 4, fixed in v1; a different `p` needs a new `alg` id (section 2.3.1) |
| Salt | 16 bytes from the OS CSPRNG, new for every wrap (section 2.7.1) |
| Output | 32 bytes = `pw_key` |
| Crate | RustCrypto `argon2` `=0.5.3`, `default-features = false`, `features = ["zeroize"]`; `Params` is always built from the validated header, never from `Params::default()` |
| Normalization crate | `unicode-normalization` `=0.1.25` (`UNICODE_VERSION` 17.0.0), `default-features = false`, `features = ["std"]` |

- Exact pins (`=`) in the workspace `Cargo.toml`; only `crates/crypto` depends on these crates. `hkdf`, `sha2` and `zeroize` are as in [ADR 0001 section 2.7.1](0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) rule 9.
- Do not enable the `argon2` features `alloc`, `std`, `rand`, `simple` or `password-hash`. `libsignal-account-keys` requests default features, so Cargo's feature unification can put `alloc` back into the product graph: this is why section 2.4.1 forbids the one-shot API with a lint.
- A move to `argon2` 0.6.x is allowed later, together with libsignal. The known-answer vectors of section 2.9.1 must pass unchanged.

### 2.2 The password: `Password` type and normalization

Values: 2.2.1.

The type keeps its storage in a fixed `[u8; 1024]` array filled by a bounded writer, not in a `String`: a `String` can only promise "no reallocation" by discipline, because any `push` past the capacity silently reallocates and leaves an unwiped copy, while the array cannot grow and its writer returns an error instead.

**Decision: Unicode NFKC, nothing else.**

- **None (raw UTF-8 bytes) is rejected.** The same visible password reaches us as different bytes by different input paths: precomposed versus combining accents (IMEs, a password manager), Hangul jamo versus syllables, fullwidth forms left on by a Japanese or Chinese IME. The user sees "wrong password" with no way to diagnose it.
- **NFKC rather than NFC.** NFC fixes only canonical equivalence; NFKC also folds fullwidth, circled and ligature forms and non-breaking spaces (U+00A0 and the U+2000 spaces become U+0020), which are exactly those IME accidents. The cost is a negligible loss of distinguishable passwords (`ﬁ` equals `fi`). NIST SP 800-63B §5.1.1.2 says verifiers "SHOULD apply the Normalization Process for Stabilized Strings using either the NFKC or NFKD".
- **NFKC rather than NFKD.** Both split strings into the same equivalence classes, so they accept and reject the same pairs; only the bytes fed to Argon2 differ. NFKC is shorter and is what most platforms and PRECIS-based systems produce. libsignal's NFKD note concerns PINs on a different system and gives no compatibility requirement.
- **No trimming.** Trimming silently edits the secret: two passwords that differ in a trailing space would be equal, and a user who deliberately uses a space is locked out of his own choice. A UI warning at creation is allowed, visibly.
- **No case folding and no confusable folding.** They shrink the password space and alias real passwords.
- **Stabilized strings.** Unicode guarantees that normalization of *assigned* characters never changes. A code point unassigned in Unicode 17.0.0 that later gets a decomposition would normalize differently after a crate bump, and the password would look wrong. So **new passwords may not contain unassigned code points or noncharacters**. Every stored password then consists of code points that were stable when it was set. The check never runs at unlock: a refusal there could not be told from a typo, and it would lock out nobody who could set the password. What is left is R6.
- **A new password has at least 15 Unicode scalar values after NFKC.** A password-only profile (tier T2, ADR 0008 section 2.3) has the password as its only factor against a thief who holds the disk (threat model section 2.2), and NIST SP 800-63B-4 section 3.1.1.2 sets 15 characters as the floor of a password used as a single factor. The floor is the same at every tier: a profile at a higher tier can move to the password-only tier with the same password, so a shorter one would be weak exactly where it is the only secret. It counts Unicode scalar values (`str::chars`), never graphemes, as ADR 0011 counts text, and it counts the normalized result, the bytes Argon2 sees. It is checked at set time only: an unlock takes any length, so a refusal there can never lock a user out. Open item: the same NIST section also requires a check of a new password against a list of common or compromised passwords; it is not built yet and is kept on the hardening list.
- **Private-use code points are rejected at set time for portability, not for normalization stability.** Normalization never changes them. The reason is that their meaning is defined by the OS, the font or the vendor, so they **cannot be typed portably**: U+F8FF is the Apple logo on macOS and a missing-glyph box on Windows, Linux and most web fonts, with no keyboard path to enter it. A password set with it on one device would be unreproducible on the others and would look like "wrong password", with the seed as the only way back. The same `is_public_assigned` test covers them, at set time only, for the reason above. The crypto error stays empty and names no character, position or length. One scan, `first_unassigned_position`, finds the first such code point and its 1-based position among the input code points as typed (before NFKC); `for_set` refuses exactly when it finds one, and the SDK hands the position to the client with the refusal of a new password (`ProfileError::refused_character_position`), whose text names no position, so the client points at the character without a second copy of the Unicode rule.

#### 2.2.1 The password: `Password` and its normalization

`Password` is the only way a password enters `crates/crypto`. Two constructors share one normalizer: `Password::for_set(&str)` (creating or changing a password) and `Password::for_unlock(&str)` (typing an existing one). Both return `Result<Password, PasswordError>` with the variants `Empty`, `TooLong`, `UnassignedCodePoint` and `TooShort` (the last two from `for_set` only). No `Debug`, `Display`, `Clone`, `Serialize` or `PartialEq`; compile-fail tests ([ADR 0001 section 2.7.2](0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5) invariant 3).

Storage is a `Secret<[u8; 1024]>` (a locked block, ADR 0001 section 2.7.1 rule 11, zeroed first and wiped on drop) plus `len`. It is filled in place by a bounded writer that refuses a write past 1024 bytes and never grows the block: no `String` and no `Vec`, so nothing is reallocated and no unwiped copy is left. The error type carries no character, position or length of the input. `Password::as_bytes()` is crate-private and used only by the Argon2 wrapper of section 2.4.1.

| Step | Rule |
|---|---|
| Input | A valid UTF-8 `&str`. Bytes from a platform API that are not valid UTF-8 are rejected, never converted lossily |
| Normalize | Unicode NFKC (UAX #15), computed by a streaming iterator straight into the output buffer |
| Trim | Never. Leading, trailing and inner spaces and all case are part of the password |
| Length | Input at most 1024 bytes and normalized result 1 to 1024 bytes, else `Empty` or `TooLong`. Never truncated |
| Control characters, NUL | Accepted as typed |
| Floor of a new password | `for_set` only: a normalized result of fewer than 15 Unicode scalar values (`NEW_PASSWORD_MIN_SCALAR_VALUES`, counted with `str::chars`, never graphemes) gives `TooShort`, checked after `Empty`. Source: NIST SP 800-63B-4 section 3.1.1.2. `for_unlock` takes any length |
| Unassigned code points | `for_set` only: an input code point for which `unicode_normalization::char::is_public_assigned` is false (unassigned, noncharacter or private-use in Unicode 17.0.0) gives `UnassignedCodePoint`, checked before normalizing, by the one scan `first_unassigned_position` (the 1-based position among the input code points as typed). `for_unlock` never rejects on assignment: NFKC leaves such a code point unchanged and the user gets "wrong password" |

The KDF `alg` id (section 2.3.1) names the whole pipeline, so a change of normalization form is a new id, never a silent change. Reasons: 2.2 of this ADR.

### 2.3 Header: format, reader limits, and what the AEAD covers

Values: 2.3.1 (layout, window, test tuple); the wrap that carries it is 2.7.1.

The header cannot be authenticated before it is used: its AAD check needs the key that its own parameters derive. So the reader validates it before any allocation or Argon2 work. This is the DoS and downgrade defence.

- **The floor is the floor of section 2.1.2.** There is no lower bound below it. The reader never repairs a header and never derives with weaker parameters than it states.
- **Reader window = the set of values a v1 writer can produce on some machine.** The cap of 1 GiB is the largest value the policy of 2.5 can write (the ladder is 64 MiB steps and v1 never raises `t`). RFC 9106 §4 first option is 2 GiB. A window wider than the writer's would be attack surface for nothing. Worst case a crafted header costs one derivation at 1 GiB, t=3 (measured 1.25 to 1.36 s in release) and 1 GiB of RAM, and 2.4 step 2 still asks first when that RAM is missing. A local attacker who can write the header can also delete the file, so this bounds damage; it does not prevent denial of service.
- **`m` is a multiple of 64 MiB** because `argon2` rounds down to a multiple of `4·p` KiB without telling: a canonical step makes the header value exactly the memory used.
- **Downgrade by editing the header** (lower `m` or `t` within the window) changes the Argon2 output, and the header is part of the AAD, so GCM verification fails: the only effect is a failed unlock. Restoring an older complete file (header and wrap that were once valid) is not detectable without a monotonic counter and is out of scope: an attacker who can write the key file also has the old blob (accepted, R7). M1 cannot detect a restore.
- **The test tuple is not a lower bound of the product window.** It is the window of a separate policy that no product artifact contains. Argon2id at the test tuple is real Argon2id (same crate, same `alg`, same normalization), not fake cryptography. A test that pins a production property runs at the production tuple.
- **The test tuple's `m` is a test speed value, not a security value**. It carries no security assertion: every production property is pinned at the production tuple (above), and the separation from the product is by type and build (a separate cost policy, compiled only under `test-support`, no runtime selector, the exact-byte test reader, the product reader's `MemoryBelowFloor` refusal, the `test_cost` marker of the product-artifact check), not by the size of `m`. A leaked test-cost wrap would be unacceptable at any `m`, so these guards, not `m`, bound it; a smaller `m` only widens the gap to the floor (16 MiB is 16 times below 256 MiB). A measurement found the 64 MiB tuple to be 55 to 61 % of the `pigeon-sdk` test CPU; 16 MiB cuts its Argon2 cost by about 78 %. The value stays a multiple of `4·p` KiB (canonical header form), stays multi-segment Argon2id with a real fallible allocation, and no test whose assertion depends on `m` exists (no `NotEnoughMemory` threshold between 16 MiB + 256 MiB and 64 MiB + 256 MiB, no duration).

#### 2.3.1 The KDF header and the reader window

The header is 30 bytes, little-endian integers, and the first part of the AAD of the wrap (section 2.7.1):

```
offset  size  field
0       1     alg      1 = "Argon2id v0x13 over the NFKC password of section 2.2.1, 32-byte output"
1       1     version  0x13
2       4     m_kib    memory in KiB
6       4     t        passes
10      4     p        lanes
14      16    salt
```

The header cannot be authenticated before it is used, because its AAD check needs the key that its own parameters derive. So the reader validates it before any allocation or Argon2 work, against this window:

| Field | Accept | Reject with |
|---|---|---|
| length | exactly 30 bytes | `Length` |
| `alg` | exactly 1 | `Alg` |
| `version` | exactly 0x13 | `Version` |
| `m_kib` | 262 144 to 1 048 576 (256 MiB to 1 GiB) and a multiple of 65 536 (64 MiB) | `MemoryBelowFloor`, `MemoryAboveCap`, `MemoryNotStep` |
| `t` | exactly 3 | `TimeNotFixed` |
| `p` | exactly 4 | `LanesNotFixed` |

- The window is the set of values a v1 writer can produce on some machine. The per-machine rule `m ≤ total RAM / 8` of section 2.5.1 is a writer rule: the reader cannot know which machine wrote the file.
- A header with `m` below the floor or `t` below 3 is refused on desktop. There is no lower bound below the floor of section 2.1.2, and the reader never repairs a header or derives with weaker parameters than it states.
- `t` stays 3, `p` stays 4, and the cap stays 1 GiB. A later `t`, a different `p` or a larger cap is a new `alg` id.
- **Test tuple.** One second tuple exists, for tests only: `m` = 16 384 KiB (16 MiB), `t` = 1, `p` = 4, with `alg` 1, `version` 0x13 and the same 30-byte layout. `m` is a multiple of `4·p` KiB, so the header value is exactly the memory used. It is written and accepted only by the test-cost policy of `pigeon-crypto`, which is compiled only under the `test-support` feature and has no runtime selector: no environment variable, configuration value, command-line flag, `Default`, `Deserialize` or `FromStr`. The product reader is unchanged: it refuses a test-cost header with `MemoryBelowFloor` before any allocation or Argon2 work, so "no lower bound below the spec floor" holds for every product build, and no product artifact contains the test policy (`tools/dev/product-artifact-check.sh`). Tests that pin a production property run at the production tuple: the vectors of section 2.9.1, the window and floor refusals, the raise of section 2.5.1, the re-wrap and upgrade paths, the slot semantics of section 2.6.1, and one end-to-end open per crate. Binaries started by tests (`pigeon-cli`, `pigeon-node`) always run at the production tuple. A product-build test asserts that the product reader refuses the test-cost header.

Code: `crates/crypto/src/kdf/header.rs`. Reasons, and the downgrade and rollback analysis: 2.3 of this ADR.

### 2.4 Mandatory derivation sequence

Values: 2.4.1 (steps, `Proceed` rules, the ban list).

- **One function, our own buffer.** The one-shot call allocates infallibly and does not wipe (section 1). With our own `Zeroizing<Vec<Block>>`, a RAM shortage shows as an error at the `resize` that touches every page, not as an abort in the middle of hashing, and the matrix is wiped by construction. Measured (release, Docker VM on Apple silicon, 4 vCPU): Argon2 takes 0.29 to 0.36 s at 256 MiB, 0.60 to 0.77 s at 512 MiB and 1.25 to 1.36 s at 1 GiB; allocate, touch, wipe and free adds 11 to 16 ms, 21 to 60 ms and 40 to 199 ms. The one-shot call is within noise, so the sequence costs nothing measurable.
- **The RAM check is advisory, never a final refusal.** The probe is a lower bound that can read low (page cache, compression, a container limit read late), and the raised `m` was chosen on an earlier reading. An unlock must not be refused for good on that evidence. The last resort when memory is really not there is the floor re-wrap of 2.5, which needs one successful unlock, and then the seed.
- **`Proceed` is narrow on purpose** (per attempt, user-initiated, never persisted, never chosen by code): a "don't ask again" option or an automatic retry would turn an advisory question into a silent policy.
- **`alloc_zeroed` or `unsafe` allocation is rejected**: it needs `unsafe` in a crate whose point is to be reviewable; `try_reserve_exact` plus `resize` plus `Zeroizing` is safe code.
- **The crate graph names the types, the ban list names the calls.** `Argon2::default()`, `Params::default()` and `ParamsBuilder::new().build()` give a hasher with silent parameters (section 1), and clippy cannot name a default constructor. The types are therefore out of reach, not banned: only the primitive layer `crates/crypto-primitives` depends on `argon2` (the `argon2` row of `deny.toml` and the edge table of `tools/guards/metadata_check.py`), and `crates/crypto` cannot resolve the path (the compile-fail case `argon2_path_does_not_resolve_in_crypto`). The one-shot and PHC entry points (`hash_password_into`, `fill_memory`, `hash_password`, `hash_password_customized`, `verify_password`) stay in the shared ban list, which reaches every crate whose closure holds the package; a `clippy.toml` path that resolves to nothing would forbid nothing silently, so the five are controlled by the guard fixtures (`tools/guards/tests/clippy_bans.rs`) and the case that none names a package that `crates/crypto` depends on (`crates/crypto/tests/clippy_disallowed.rs`).

#### 2.4.1 The derivation sequence

Every Argon2 call of the product that sees a password goes through one function of the primitive layer, `password::pw_key` of `crates/crypto-primitives` (`crates/crypto-primitives/src/password.rs`), which `crates/crypto` calls from `kdf::pw_key` (`crates/crypto/src/kdf/derivation.rs`) after steps 1 and 2. One other function reaches the same core: `password::known_answer`, the fixed known answer of the start-up self-test ([ADR 0001 section 2.15](0001-seed-and-identity-derivation.md)). It takes no argument, uses published inputs at 1 MiB and never sees a user's password or a profile's salt. In this order:

1. **Validate the header** (section 2.3.1). Any error stops here.
2. **Free-RAM check, advisory at unlock.** `MemoryProbe` gives `Option<MemInfo { available, total }>`. With the policy `RamPolicy::Checked` (the default), if the probe is known and `available < m_kib·1024 + 256 MiB`, return `NotEnoughMemory { needed, available }` without allocating. The error is advisory and retryable (`KdfError::is_retryable`), never a final refusal: the UI offers **Retry** (probe again) and **Try anyway**, which calls the same function with `RamPolicy::Proceed`. `Proceed` ignores the probe reading, and only the fallible allocation of step 3 can still fail (`AllocFailed`, also retryable). Rules of `Proceed`:
   - (a) *Per attempt*: it covers exactly one call of `kdf::pw_key`; the next unlock attempt starts again with `Checked`, also after a successful one.
   - (b) *User-initiated*: only an explicit user action on the dialog of this very error (a click or key press on Try anyway) may select it.
   - (c) *Never persisted*: no setting, configuration value, flag in the wrap, environment variable or "don't ask again" option exists, and none may be added without a new ADR.
   - (d) *Never chosen by code*: no automatic retry with `Proceed` after Retry or `AllocFailed`, no fallback, and every non-interactive caller (the raise of section 2.5.1, password change, re-wraps, tests of other modules) passes `Checked`.

   If the probe is unknown (`None`), unlock proceeds without any question; only raises fail closed (section 2.5.1). The error never lowers the parameters and never retries with a smaller `m`. Header errors (step 1) are final in every policy.

   The same check, with `Checked` and at the `m` a new root key is wrapped with, also runs alone before a first run shows a new seed (`local_protection::check_memory_for_new_wrap`, called by the first-run check): a reading of the probe only, with no allocation, no Argon2 and no password; the creation still runs this step and step 3 itself.
3. **Allocate the working matrix ourselves, fallibly:** `Vec::<argon2::Block>::new()`, then `try_reserve_exact(params.block_count())` mapped to `AllocFailed`, then `resize(n, Block::default())` (it touches every page, so a RAM shortage shows here and not in the middle of hashing), held in `Zeroizing<Vec<Block>>`. Never `vec![Block::default(); n]`.
4. **Call** `Argon2::new(Argon2id, V0x13, params).hash_password_into_with_memory(pwd, salt, &mut out, &mut mem[..])` with `out: Zeroizing<[u8; 32]>`. This is the only permitted entry point. `hash_password_into`, `fill_memory`, the `PasswordHasher` / `PasswordVerifier` / PHC-string API, `Argon2::default()` and `Params::default()` are forbidden in product code.
5. **Wipe.** `mem` drops at the end of the function; `Zeroizing<Vec<Block>>` zeroizes every element and the whole spare capacity before freeing. The `Password` buffer is wiped by its owner right after the call returns.
6. Return `pw_key` only as `Zeroizing<[u8; 32]>`.

**Enforcement.** The shared ban list `tools/guards/clippy-bans.toml` (written into every `clippy.toml`, run by `just ci` with `-D warnings`) holds:

- `disallowed-methods` (5): `argon2::Argon2::hash_password_into`, `argon2::Argon2::fill_memory`, `password_hash::PasswordHasher::hash_password`, `password_hash::PasswordHasher::hash_password_customized`, `password_hash::PasswordVerifier::verify_password`.
- Neither lint can be silenced: the root `[workspace.lints.clippy]` sets both to `forbid`, so the compiler refuses an `allow`, `expect` or `warn` of either lint in any form (`allow`, `expect`, crate-level inner attributes, `cfg_attr`, a macro, a group such as `clippy::all`) with error E0453, and the members with a `[lints]` table of their own repeat both lines; `tools/guards/tests/workspace_lints.rs` checks the root table and every member manifest and runs the refusal cases, and `tools/guards` rule `lint-suppression` fails on a lowered level in a manifest. A `-A` flag in a gate file is a gate-file edit (ADR 0029, row 6); in a cargo configuration file it is refused with the file (`Rule::ClippyCfg`), and in the environment of the clippy stage by the compiler oracle (row 7).
- Each entry has a negative control that must fire: the guard fixtures of `tools/guards/tests/clippy_bans.rs` (`tools/guards/fixtures/clippy-bans/`). The types `argon2::Argon2`, `argon2::Params` and `argon2::ParamsBuilder` are not in the list: no crate but the primitive layer can name them, and the compile-fail case `argon2_path_does_not_resolve_in_crypto` of `crates/crypto/tests/secret_types_ui.rs` is the control of that.

Reasons: 2.4 of this ADR.

### 2.5 Raising the parameters on unlock

Values: 2.5.1.

- **Only `m` is raised** (RFC 9106 §7.3-7.4: for a time-bounded defender, memory buys more attacker cost than passes). The policy never lowers parameters by itself.
- **Total RAM / 8 is the stable bound.** Free RAM is a momentary reading. A raised `m` must leave the machine able to unlock it later with the 256 MiB headroom of 2.4 even when it is busy: a 4 GiB machine stops at 512 MiB, an 8 GiB machine reaches 1 GiB, a 2 GiB machine is never raised.
- **The free-RAM rule (section 2.5.1 step 3) is the matrix, plus an equal margin, plus a fixed allowance.** The margin covers estimation error and page-cache or compression pressure; the allowance covers everything else on the machine. An unknown probe (`None`, for example on the web) means no raise.
- **Inside the same unlock call, never in a background task:** a task would keep the `Password` alive.
- **The floor re-wrap is the lockout escape.** A header raised on one reading of the machine can meet a smaller one later (VM resized, container limit, other applications). The user can re-wrap at the floor of section 2.1.2 after one successful unlock; it never goes below the floor, so it cannot create a weaker header than any other writer.
- **`pinned` is read only from the authenticated wrap.** Otherwise whoever can edit a side channel (a file, a setting, the cleartext header) could clear the flag and re-open the lockout of R8, or set it and keep the user at a weaker `m` for good.
- **`MemoryProbe` is a port** in `crates/platform`, so `crates/crypto` keeps platform `cfg` out: only `platform` (and its leaf `win32`) has platform `cfg` ([ADR 0004 section 13.1](0004-crate-graph.md#131-structure)).
- **The probe per target (`crates/platform/src/memory.rs`).** Linux and Android: `MemAvailable` and `MemTotal` of `/proc/meminfo`, each clamped by the cgroup v2 limits of the process's own cgroup and of every ancestor up to the root of the hierarchy (`memory.max` - `memory.current` for `available`, `memory.max` for `total`). A container or flatpak limit is invisible to `MemAvailable`, which is why the clamp exists. A kernel without `MemAvailable` (before 3.14) gives `None`. Browser (`wasm32`): `None`. Browsers do not expose free memory reliably, so the web never raises the parameters (section 2.8). Every other target (macOS, Windows, ...): `None`. The readings of section 2.5.1 there (macOS free + inactive + purgeable pages, Windows `ullAvailPhys` of `GlobalMemoryStatusEx`) are not bound yet (section 2.5.1, "As built"; Windows goes through `pigeon-win32`, ADR 0004 section 11). `None` is the safe answer of the contract: unlock still works and parameters are never raised on a reading that does not exist. An unknown reading lets an unlock proceed without the advisory question and forbids every parameter raise (fail closed).

#### 2.5.1 Raising `m` on unlock; the floor re-wrap

"Raised on unlock if the machine allows it" (section 2.1.1) means this policy, the pure function `plan_upgrade` in `crates/crypto/src/kdf/upgrade.rs`:

1. Only after a **successful** unlock (the root key was unwrapped), and only inside the same unlock call, so the `Password` is not kept alive for a background task. At most one attempt per process start; no retry loop.
2. Only `m` is raised; `t` stays 3 and `p` stays 4. The policy never lowers parameters: new `m` ≥ old `m`, and both inside the window of section 2.3.1. The only way down is the explicit floor re-wrap below.
3. The candidate `m'` is the largest multiple of 64 MiB in `(m, 1 GiB]` for which all of these hold:
   - **Total RAM:** `m' ≤ total / 8`. `total` is physical RAM, clamped by a container limit.
   - **Time:** `last_kdf_time · m'/m ≤ unlock budget`. The default budget is **1000 ms**, the key `unlock_budget_ms` of `settings.toml` in the profile folder (`docs/security/desktop-client.md` section 2.4), with the allowed range 250 to 3000 ms (`UnlockBudget`, `crates/crypto/src/kdf.rs`). `last_kdf_time` is the monotonic time of the Argon2 call just performed, without user typing.
   - **Free RAM:** `available ≥ 2·m' + 1 GiB`. An unknown probe (`None`, for example on the web) means no raise.
4. `available` is read again right before the second derivation, after the first matrix was wiped and freed: the two matrices never exist at the same time.
5. **Re-wrap:** new random salt, new `m'`, derive, wrap the root key with a fresh nonce, check that the new blob decrypts in memory with the same key, then replace the stored blob atomically (write a temporary file, `fsync`, rename). A failure at any step leaves the old blob untouched and is not an unlock failure.

Examples (test `upgrade_is_capped_by_total_ram_over_eight`): a 256 MiB derivation of about 0.3 s on a machine with 16 GiB and 10 GiB free is raised to 832 MiB; one with 3.9 GiB total and 3238 MiB free is raised to 448 MiB; a 4 GiB machine stops at 512 MiB, an 8 GiB machine reaches 1 GiB, and a 2 GiB machine is never raised.

**Explicit re-wrap at the floor** ("Reduce memory use", advanced settings). A user action, offered only after a successful unlock and never triggered by the product: re-wrap with `m` = 256 MiB, `t` = 3, `p` = 4, a fresh salt and nonce, and the same atomic replace as step 5. Never below the spec floor. The wrap carries a `pinned` flag (bit 0 of the flags byte, covered by the AAD) so that step 3 does not raise again at the next unlock; `plan_upgrade(…, pinned = true)` returns no raise. The user clears it with the explicit "Strengthen now" action, which runs step 3 once. **`pinned` is read only from the authenticated wrap:** the value passed to `plan_upgrade` is the one parsed from the AAD of a wrap whose AES-GCM tag has just verified, in the same unlock call. It is never read from a separate file, setting, configuration value, environment variable or from the cleartext header before the tag verified, and an absent or malformed flag makes the wrap unreadable; it is never defaulted. Every re-wrap (this one, a password change) carries the authenticated value into the new wrap unchanged; only "Reduce memory use" and "Strengthen now" change it.

**`MemoryProbe`** is a port implemented in `crates/platform` (`crates/platform/src/memory.rs`); `crates/crypto` only receives `Option<MemInfo { available, total }>`. Contract of every implementation: `available` is a **lower bound** of the memory a process can take now without swapping or being killed, never the total RAM; `total` is physical RAM, or the container limit when that is smaller; a reading that is not possible is `None`, never a guess; no reading is cached. Intended sources: Linux `MemAvailable` and `MemTotal` of `/proc/meminfo`, clamped by the cgroup v2 limits (`memory.max` − `memory.current`; a container or flatpak limit is invisible to `MemAvailable`); macOS free + inactive + purgeable pages; Windows `ullAvailPhys` and `ullTotalPhys` of `GlobalMemoryStatusEx`; the web `None`. **As built:** only Linux and Android read the probe; macOS and Windows return `None` until a later milestone (M4) binds them, so on those targets unlock works and parameters are never raised.

Reasons: 2.5 of this ADR.

### 2.6 Combining password and hardware factor (HKDF labels)

Values: 2.6.1.

- **`pigeon.unlock.v1` has no HKDF salt.** Both IKM parts are uniform 32-byte secrets with at least as much entropy as the output (RFC 5869 §3.1). Domain separation is the job of `info`, and `pw_key` already differs per wrap because its Argon2 salt does.
- **`pigeon.unlock.nopw.v1` has a random per-wrap HKDF salt.** The factor is the same for the life of the install, so with no salt the wrap key would be identical for every wrap: every password removal and re-add, every re-wrap and every backup of an older blob would share one AES-GCM key, and one leaked wrap key would open all of them. With a fresh salt every wrap encrypts exactly once under its own key, which also makes the 96-bit GCM nonce collision question moot. A salt was chosen over "random nonce only" because the nonce does not change the key. (Rejected in section 3.)
- **The no-password mode is a platform capability, not a UI choice.** section 2.1.1 makes the password optional on desktop only, with user presence (ADR 0008 §2.5 D3). On the web the second factor is a non-extractable WebCrypto key or a passkey PRF that any script of the origin can use, so a factor-only wrap there would be unlocked by whoever can run code in the page: the password must be the secret. A blob with the `nopw` mode that reaches a web reader (copied profile, sync bug, tampering) is therefore rejected, not decrypted. The writer and the reader use the same function, so neither can drift.
- **Mode confusion is harmless**: different IKM lengths, labels and salts give different keys, so switching the mode in a stored blob only makes GCM fail.
- **A weak-but-present factor does not weaken `pw_key`, and a leaked `pw_key` does not give the factor;** both are needed. This is an own construction, flagged for security review.

#### 2.6.1 Combining password and factor (HKDF labels)

"HKDF-SHA256(pw_key ‖ factor)" (section 2.1.1) is frozen as:

```
IKM      = pw_key (32 B) ‖ factor (32 B)     fixed order, fixed lengths, no separators
salt     = none                              Hkdf::<Sha256>::new(None, ikm); RFC 5869 §2.2: 32 zero bytes
info     = "pigeon.unlock.v1"                16 ASCII bytes, no NUL, no length prefix
L        = 32
wrap_key = HKDF-Expand(HKDF-Extract(salt, IKM), info, 32)        RFC 5869, SHA-256
```

| Label (`info`) | IKM | Use |
|---|---|---|
| `pigeon.unlock.v1` | `pw_key ‖ factor`, 64 B; no HKDF salt | AES-256-GCM key that wraps the root key: password and factor |
| `pigeon.unlock.nopw.v1` | `factor`, 32 B; HKDF salt = the 16-byte per-wrap salt | Same, with no password: desktop with user presence only (ADR 0008 §2.5 D3; section 2.1.1). The crypto path is built (`crates/crypto/src/factor.rs`, `factor_only` in `crates/crypto-primitives/src/unlock.rs`, the gate `check_mode`); no T0 adapter exists yet, so no wrap of this mode can be written yet (ADR 0008 section 2.9) |
| `pigeon.unlock.pwonly.v1` | `pw_key`, 32 B; no HKDF salt | Same, password only: tier T2, factor kind `none` 0x20 (ADR 0008 §2.3 rule 6, ADR 0008 section 2.9). Its own label and IKM length, so it never equals `pigeon.unlock.v1` over a zero factor; `pw_key` is new for every wrap because its Argon2 salt is (section 2.7.1) |

- The factor port returns exactly 32 bytes: `HKDF-SHA256(raw output, pigeon.factor.<kind>.v1)` computed in `crates/crypto-primitives` ([ADR 0008 section 2.1](0008-keystore-second-factor.md#21-the-factor-contract), [ADR 0008 section 2.8](0008-keystore-second-factor.md#28-kinds-constructions-and-labels-one-construction-per-kind) rule 1), a constant input per kind, unique per install because the hardware key (or the T1 value) is. With both inputs of fixed length, plain concatenation is unambiguous; any other length needs a new label with length prefixes.
- Labels follow the registry style of [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4): `pigeon.<purpose>[.<mode>].v<N>`. A label's definition never changes; a new derivation adds a row. They are independent from the labels of [ADR 0001 section 2.4.1](0001-seed-and-identity-derivation.md#241-derivation-and-known-answers).
- **`pigeon.unlock.nopw.v1` has a random per-wrap HKDF salt:** 16 bytes from the OS CSPRNG, hedged ([ADR 0013 section 3.3](0013-randomness.md#33-inventory-every-random-value-with-a-security-role) row 5: HKDF over fresh OS bytes and the hedge key `HK`, bound to the wrap's preamble), fresh for every wrap whenever the generator works (ADR 0013 §6 R4 states what a constant generator still repeats: a cloned or twice-resumed VM), stored in the blob next to the mode and covered by the AAD. The AES-GCM nonce is a fresh random one per wrap ([ADR 0013 section 3.3](0013-randomness.md#33-inventory-every-random-value-with-a-security-role) row 6, bound to the root key and the full AAD). `wrap_key = HKDF-Expand(HKDF-Extract(salt, factor), "pigeon.unlock.nopw.v1", 32)`.
- **The no-password mode is a platform capability, not a UI choice.** The platform reports it, never the caller: the rule `password_optional` (`PasswordRule`), the build's `NoPasswordCapability` and the `Presence` the adapter reports for its key (`crates/platform/src/capability.rs`). The mode is possible only where user presence is enforced by the hardware key: not on Linux, not on mobile, not on the web (`crates/crypto` has no `cfg`: only `platform` (and its leaf `win32`) has platform `cfg`, [ADR 0004 section 13.1](0004-crate-graph.md#131-structure)). The writer refuses to produce a `nopw` blob and the reader refuses to accept one when the capability is false, before touching the factor, HKDF or the AEAD (`ModeNotAllowed`). Both go through one function, `check_mode`, which takes the pair (mode, kind); the allowed pairs and the presence condition are listed once, in [ADR 0008 section 2.9](0008-keystore-second-factor.md#29-unlock-modes-header-and-aad-no-silent-downgrade) rule 1. The writer runs it before any derivation and again inside the function that seals the wrap; the reader runs it on the mode read from the blob before any derivation.
- Mode confusion is harmless: the modes use different IKM lengths, labels and salts, hence different keys, so switching the mode in a stored blob only makes GCM fail.
- Tests that this section requires: a web reader fed a `nopw` blob returns `ModeNotAllowed` before any HKDF or factor call; a web writer cannot produce one; the wrap stores the per-wrap `nopw` salt and the `pinned` flag inside the AAD; two `nopw` wraps never share a key.
- `pw_key`, the 64-byte IKM buffer and `wrap_key` are `Zeroizing`. State wiping inside `hkdf` and `hmac` is best effort, as in [ADR 0001 section 2.7.1](0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) rule 10.

Code: `crates/crypto-primitives/src/unlock.rs`, called from `crates/crypto/src/kdf/combine.rs`. Reasons: 2.6 of this ADR.

### 2.7 Salt, fresh values, password change

Values: 2.7.1.

A new salt for every wrap means one Argon2 derivation never serves two wraps, and a password change, a raise and a password removal never reuse a key. A password change only re-wraps the root key (section 2.1.1), so it costs one derivation and re-encrypts nothing (2.11).

#### 2.7.1 Salt, fresh values, password change; the wrap

- **Salt.** 16 bytes from the OS CSPRNG, generated for every wrap: first creation, password change and parameter raise. Never derived from the password and never reused. It is drawn through ADR 0013: the aborting draw path (§3.6) and the hedged derivation of row 5 with `HK` (§3.2); the nonce of the same wrap is row 6. The salt is fresh per wrap whenever the generator works; ADR 0013 §6 R4 (a cloned or twice-resumed VM) states what a constant generator still repeats.
- **Every re-wrap opens the current wrap first**, in the same call, so the root key, `m` and `pinned` come from a verified tag.
- **Password change** ("only re-wraps the root key", section 2.1.1). Derive with the new `Password`, a new salt, header parameters equal to the current ones (never below the floor), a new nonce, and the same atomic replace as section 2.5.1 step 5. The old password is wiped by its owner as soon as the old blob is unwrapped.
- **Removing the password** (desktop with user presence only, section 2.6.1) re-wraps under `pigeon.unlock.nopw.v1` with a new 16-byte salt and nonce; **adding one** re-wraps under `pigeon.unlock.v1` with the floor parameters. Both are explicit user actions. On the web neither exists. The crypto path of the no-password wrap is built (`crates/crypto/src/factor.rs`); no T0 adapter exists yet, so no wrap of this mode can be written yet (ADR 0008 section 2.9).
- Setting or changing a password goes through `Password::for_set` (section 2.2.1): unassigned code points and a password below the floor are rejected there and only there. A new wrap accepts only a `for_set` password.
- **The wrap.** AES-256-GCM of the 256-bit root key. AAD = the KDF header (or, in no-password mode, the 16-byte HKDF salt) ‖ format version ‖ mode ‖ factor kind ‖ flags, so the header is the first part of the AAD. The nonce is 12 bytes, the sealed root key 32 bytes plus a 16-byte tag. A password-mode wrap is 94 bytes and a no-password wrap 80 bytes. Offsets, the mode and kind bytes and the flags byte (bit 0 = `pinned`, the other bits 0) are in `crates/crypto/src/local_protection/format.rs` and [ADR 0008 section 2.9](0008-keystore-second-factor.md#29-unlock-modes-header-and-aad-no-silent-downgrade); the version rules are row V4 of [ADR 0012 section 10.2](0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions).
- **The database key record** is in section 2.1.1 (the bullet on the `SQLCipher` database key); the database settings are section 2.11.1.

### 2.8 Web

Values: not built yet.

Section 2.1.2 states the floor for desktop only. Browser limits (per-tab memory, `memory.grow` failing in a wasm32 Worker, mobile Safari) are not measured, and the threat model that decides what the web may promise is a planned document (the web threat model, M4), with wasm timings measured for it. Until the web floor is decided, the web uses the desktop floor and never falls back to lower parameters: a guessed browser limit is not a value.

- wasm linear memory only grows: a 256 MiB matrix, although zeroized and dropped, stays committed to that Worker. Recommendation for the web threat model (milestone M4): derive the password key in a short-lived dedicated Worker and terminate it afterwards, or accept the footprint (R4).
- The web `MemoryProbe` returns `None` (browsers do not expose free memory reliably), so the web never auto-raises.

### 2.9 Known-answer vectors

Values: 2.9.1.

The vectors are computed outside this code base and then re-derived by a second oracle, so a library bump that changes Argon2, HKDF or Unicode behaviour fails a test instead of locking users out. The two oracles (a Python reference and an OpenSSL re-derivation) were run with the spike S2 code, which is not in the public tree. In this tree the vectors are checked with real Argon2 and HKDF by the unit tests of `crates/crypto-primitives/src/unlock/tests.rs` (the password key and the wrap keys, read before the handoff to the key adapter) and `crates/crypto-primitives/src/password/tests.rs` (RFC 9106), and by `crates/crypto/src/kdf/vectors.rs` (the NFKC bytes of the typed passwords and the factor rows) and `the_wrap_key_of_the_typed_password_b_at_the_floor_is_the_known_answer` of `crates/crypto/src/local_protection/seal/tests.rs` (the wrap key of vector B through the sealer).

#### 2.9.1 Known-answer vectors (normative)

The vectors were computed outside this code base: Argon2id v0x13 by the reference C implementation through `argon2-cffi` 25.1.0 (`hash_secret_raw`, type ID, version 19), HKDF per RFC 5869 over Python `hmac` and `hashlib`, NFKC by Python `unicodedata` (Unicode 17.0.0). Each was then re-derived by a second oracle, OpenSSL 3.6.3 (`openssl kdf ARGON2ID`, `openssl kdf HKDF`). The Rust path is also checked against the RFC 9106 §5.3 Argon2id vector through the own-buffer allocation. These are test inputs, not passwords. `crates/crypto-primitives` and `crates/crypto` hold them as unit tests with real Argon2 and HKDF (no mocks): `crates/crypto-primitives/src/unlock/tests.rs`, `crates/crypto/src/kdf/vectors.rs`. The test must pass unchanged on every `argon2`, `unicode-normalization`, `hkdf` and `sha2` bump.

Common inputs: `salt = 00 01 02 ... 0f` (16 B), `factor = 20 21 ... 3f` (32 B).

Vector A (ASCII), password `correct horse battery staple`, NFKC bytes identical to the input:

```
m=256 MiB t=3 p=4  pw_key    446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db
                   wrap_key  c850f3f8b5aad196e2d5fdebd1f05b4b7631e6d40591478013670bb134b08a9c   (pigeon.unlock.v1)
m=1 MiB   t=3 p=4  pw_key    00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19    (below the header floor; fast test only)
                   wrap_key  04476a4003f0608ccc2f9bbb129bbcb346590c9bc02a2c8568f1d7b0e75f48ea
m=512 MiB t=3 p=4  pw_key    d66c294b52a80eb1e501c6639a45d012cdfa843dda98d9e97173868cef8876b4    (a raised header; lockout test)
                   wrap_key  c43a96a78304f40ae2a953920ea0ff65c86bf33cf0240ec98044dcb11aee7c1a
```

Vector B (normalization): input `P`, U+FF41, `ss`, U+2460, space, U+FB01, space, `e`, U+0301, space, U+212B, space, U+1112 U+1161 U+11AB, in UTF-8 `50efbd817373e291a020efac812065cc8120e284ab20e18492e185a1e186ab`; NFKC in UTF-8 `506173733120666920c3a920c38520ed959c` (`Pass1 fi é Å 한`):

```
m=256 MiB t=3 p=4  pw_key    964675743135cbb31628477380e6eae108829306f280bac911df2fa8db3666d4
                   wrap_key  20890d0f45c5eb000c45aefe3ca2a5108a5a5cd7e3b2fe032a9585f7421db520
m=1 MiB   t=3 p=4  pw_key    df5ae356d4ac1b56031791ade8a881c8003479687b74409b197219d4abe20cc6
                   wrap_key  8b9235b73343700fa54f4873ad8964c0bb05b58f42579c16bf813a2b1773135a
```

Vector C (no trimming), password `"  lead and trail  "` (two spaces on each side, bytes unchanged by NFKC):

```
m=256 MiB t=3 p=4  pw_key    e5610ce1be58e969a0ea54ac1dcb9f71c04b65faa097e6eeb0d5ee84ae6cd579
                   wrap_key  935e28c40a10903808002073ce7f3694fd051075029c7030eed1ed0dfda79ddf
m=1 MiB   t=3 p=4  pw_key    229adb21300ba3afa0c24d00f310ff9394524ff4fd45769bb666ab721d3e89b9
                   wrap_key  a562357b75e2912afa61a4d8fd41b3bbeca14574c11096783e67d98b8e4fcb86
```

Vector D (factor only; `pigeon.unlock.nopw.v1`, IKM = the 32 factor bytes, HKDF salt = the per-wrap 16-byte salt):

```
D   salt = 00 01 ... 0f      wrap_key  427ff5899be51eb82770897e250ba2eaf63882e768d30996e9b96fed964659a0
D2  salt = a5 × 16           wrap_key  41043c4e1c5fb7de7267f0151433bac165a1833d01353e6f16e87fcd625e0d5d
```

D2 exists so that the salt dependence is itself a known answer. The unit test also holds the normalization properties of section 2.2.1: NFKC equals Python's on B; `é` precomposed equals `e` + U+0301; case is significant; empty and 1025 bytes are rejected, 1024 accepted; 40 × U+FDFA is rejected; the capacity stays 1024; `for_set` rejects U+0378, U+E000, U+FFFF, U+10FFFF and U+E0080 while `for_unlock` accepts them unchanged. The vectors of the password-only label (`pwonly.*`) are in ADR 0008 §2.11.

### 2.10 Memory hygiene summary and accepted risks

Required: `Password`, `pw_key`, the 64-byte IKM, `wrap_key` and the Argon2 matrix are `Zeroizing` from the line they are created and are never moved into a non-zeroizing container; no `Debug` or `Display`; no logging of any parameter derived from them beyond the header fields (which are not secret).

Accepted risks (each is repeated in the threat model, threat model section 3.1):

- **R1 residues inside the libraries that we cannot wipe.** Complete list:
  1. `blake2` (no wipe support): the hasher state that ingested password and salt.
  2. The 1 KiB `hash` array in `fill_blocks` and compression temporaries: matrix-derived bytes on the stack.
  3. **`unicode-normalization` stack state:** the inline `TinyVec` storage of the decomposition and recomposition iterators (up to 4 entries each) holds password characters on the stack until the frame is reused.
  4. **`unicode-normalization` heap spill:** when a normalization segment (a base character plus its combining marks, or a compatibility expansion) exceeds 4 entries, the `TinyVec` moves to a heap `Vec` that is freed without wiping and holds password characters in decomposed form. U+FDFA gives 18 characters (4 heap allocations measured), a base letter with 5 combining marks gives a 6-entry segment (2 allocations); ordinary text makes exactly one allocation, our own 1024-byte output. Only the affected segment spills, not the whole password; the freed block stays in the process heap until reused. We do not hand-write NFKC to avoid this: a custom normalizer is a worse risk than the residue.

  A heuristic probe (release build, 512 KiB below the caller after a derivation, a 32-byte marker) found 0 stack copies. That is not proof of absence, and **no equivalent probe of the heap residues of items 1 and 4 exists**. Mitigation is process hardening (ADR 0001 section 2.7.2 item 4: dumps off, minimal lifetime), not code. Revisit if `argon2`, `blake2` or `unicode-normalization` gain wiping.

  **Bound:** the residues are in the memory of this process only, every buffer of our own is zeroizing from its first line, and core dumps are off. The locked-memory port ([ADR 0001 section 2.7.1](0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) rule 11) holds the fixed-length blocks of our own (`pw_key`, `wrap_key`, the `Password` block); it does not reach these library copies, which stay in ordinary process memory and can be swapped out. **Pins:** `password_storage_is_exactly_1024_bytes_in_a_secret_block` (`crates/crypto/src/password.rs`), `a_pw_key_is_held_in_zeroize_on_drop_storage` (`crates/crypto/src/kdf/derivation.rs`), `a_wrap_key_is_held_in_zeroize_on_drop_storage` (`crates/crypto/src/kdf/combine.rs`), `a_running_cli_has_core_dumps_disabled` (`crates/cli/tests/it/process_guards.rs`). **Closed in** milestone M5 (the three libraries are read again for wiping at their pins), before Gate M5; that gate depends on it. Accepted on 2026-11-22.
- **R2 the 256 MiB matrix cannot be `mlock`ed under default limits.** Typical `RLIMIT_MEMLOCK` (Linux, a few MiB), the Windows working-set quota for `VirtualLock` and the macOS limits are far below 256 MiB to 1 GiB, and raising them needs privileges the app must not require. The matrix can be swapped out during its 0.3 to 1.4 s life. Impact: the matrix lets an attacker compute `pw_key` (not the password); with the hardware factor present, `pw_key` alone does not unlock. The small secrets (`Password` 1 KiB, `pw_key`, `wrap_key`, root key) are fixed-length blocks of the locked-memory port, so they are `mlock`ed where the host allows it and take a zeroizing heap form, reported once, where it refuses ([ADR 0001 section 2.7.1](0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) rule 11). The matrix is not one of them. The [CLI guide](../guide/cli.md#swap-and-hibernation) recommends OS disk encryption with encrypted swap.
- **R3 UI text.** In the desktop client, a typed secret, the seed while it is shown and message text exist in buffers of the UI, outside the types of this ADR. A typed secret is a password, the one seed group that the set-up asks back, or the whole seed that a restore takes.
  - **In the helper processes of the system webview.** A typed secret is in the field of the page from the first key on, and the client has no listener that brings it to its own process before the submit ([desktop client, rule 15](../security/desktop-client.md#23-secrets-in-the-state-of-the-ui)). After a submit that hands the secret on, and when the screen is left, the client replaces the field with an empty one. A new password that the client itself refuses stays in its masked field until then, so that the person can correct it; it is in the page for longer, with no time limit, as a text that is being typed. The page also holds the shown seed and the messages on screen. The client cannot wipe the memory of these processes. How long a copy stays there after the page dropped the text is not known; what was left on Linux after 60 seconds is under "What stays".
  - **In the client process.** Each submit brings a typed secret once. The request body, the decoded form and the `SecretText` that takes the value are wiped when they are dropped. The password of an unlock, the seed group and a typed seed that is refused are dropped when the call that uses them ends. The text of an accepted seed goes on to the call that clears a pasted copy, where the client makes that call, and stays in memory until the call returns ([desktop client, rule 28](../security/desktop-client.md#27-text-fields)); on a slow or silent owner of the clipboard that has no bound but the end of the process. The parsed seed is kept until the account is found, the person goes back or the app quits; a new password is kept for the later steps of the set-up, until the account is open, the set-up is cancelled or the app quits. The shown seed is in the text nodes of the page and in the edits sent to the webview. Message text is in ordinary strings of the UI and of the chat runtime, at the longest until the lock has closed the account or the app has quit.
  - **Bound.** The global allocator of the client (`WipeOnFree`) zeroes every heap block of Rust code when it is freed, and the old block when one grows or shrinks. On macOS the client also runs with `MallocScribble`, which makes the system allocator overwrite the blocks that it frees; the block sizes for which this was seen are in [desktop client section 5.1](../security/desktop-client.md#51-residuals).
  - **What stays.** Buffers in use: nothing wipes them, and they can reach swap or a hibernation image ([threat model section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)). The memory of the helper processes, which can reach both too. On Linux a helper process is dumpable again after it starts, and it inherits the core limit of 1, at which the kernel starts no dump program. It also inherits an empty dump filter. In two cases a dump program may still start: a core pattern that is a socket, where the kernel does not read the limit, and a hard core limit of 0 set from outside, which the client cannot raise. The image then holds no process memory; what is left is the registers of each thread, the names of the mapped files and the start of the command line. The limit and the inheritance of the filter were measured on Linux 7.3.8 with a plain program and with the web process in its sandbox, which left no entry of the dump program after `SIGABRT`. The two cases were not run with the web process, the content of the image was read in the kernel source, and no other kernel was measured ([ADR 0001 section 2.12](0001-seed-and-identity-derivation.md#212-process-hardening-why-rlimit_core--0-is-not-enough-on-linux-272-item-4)). On Linux, the blocks that code other than Rust frees: nothing overwrites them, in the client process or in a helper process. Measured in the window of a release build with WebKitGTK 2.54.4 and glibc 2.44, 60 seconds after the event, in three runs: the client process still held the whole shown seed in freed blocks (648 to 685 bytes of its spoken labels), and the web process held 4973 to 6053 bytes of the same labels. A typed password of 16 characters was in no writable page of the client process and once or twice in the web process. After a lock, the text of 200 messages was gone from the client process and not from the web process. A switch of glibc (`GLIBC_TUNABLES`) overwrote the copy of the seed in the client process. The client does not set it: the web process kept as many bytes of the seed with it, for the same reader, and every start would run with a changed allocator for a text that is shown once.
  - **Pins:** `the_binary_wipes_every_block_it_frees` and `the_binary_has_the_system_allocator_wipe_freed_blocks_before_it_reads_its_arguments` (`apps/client/tests/source_rules.rs`), `a_freed_block_is_zeroed_before_it_goes_back` and `growing_and_shrinking_move_the_text_and_zero_the_old_block` (`vendor/dioxus-desktop/src/wiping_alloc.rs`). No test reads the memory of the helper processes.
  - **Closed in** milestone MMAC, before Gate MMAC: a crash of a helper process on Linux writes none of its memory to the disk. **Closed in** milestone M5, before Gate M5: a typed secret in the client process is in locked memory; when a step that shows the seed or takes it whole is over, no process of the client holds it, but for the locked page of the live seed; no copy of another typed secret stays in the client process after a submit that is refused or in either process after the submit that hands it on or after its screen is left, or this entry gives the measurement that shows why; every lock takes these texts out of the client process and of the helper processes; and a computer that goes to sleep locks the account first, so that no hibernation image holds one of them. Each gate depends on its part. What is left then has a bound: a text that the window shows, or that a person is typing, is in ordinary memory for that time, and a thief can read it only from swap that is not encrypted. The [CLI guide](../guide/cli.md#swap-and-hibernation) recommends encrypted swap. Accepted on 2026-12-23.
- **R4 wasm linear memory** (2.8).
- **R5 Linux overcommit and the OOM killer.** The RAM check is advisory (a race with other processes); the OOM killer can still kill the process. The header caps and the 256 MiB headroom make it unlikely, not impossible. **Bound:** the check refuses below the matrix plus the headroom before any allocation and offers Retry and Try anyway; an allocation that fails is an error, not an abort; a kill during the derivation writes nothing. **Pins:** `the_ram_check_refuses_below_matrix_plus_headroom_without_allocating`, `the_ram_check_is_advisory_retryable_and_skipped_by_proceed_or_unknown` and `an_impossible_matrix_is_alloc_failed_not_an_abort` (`crates/crypto/src/kdf/derivation.rs`), `not_enough_memory_is_retryable_and_try_anyway_proceeds` (`crates/crypto/src/local_protection.rs`). **Closed in** milestone MMAC (the unlock and create-account screens show the refusal with Retry and Try anyway), before Gate MMAC, which depends on it. Accepted on 2026-11-22.
- **R6 Unicode table drift** (2.2). New passwords cannot contain code points unassigned in the pinned Unicode version, which removes the realistic case. What remains is Unicode's stability policy being broken by a crate bump (unlikely, and the vectors of 2.9 would fail) or a password created by a build with an older table. If a mismatch did happen, the user sees "wrong password" and **can recover only from the seed (ADR 0001 section 2.5.2), which the user may have lost**; with neither the old table nor the seed the account is gone. **Bound:** a new password with a code point the pinned table does not assign is refused at set, never at unlock, and the vectors of 2.9 fail on any change of the normalization at a crate bump. **Pins:** `set_rejects_unassigned_code_points_but_unlock_never_does` and `normalization_matches_python_nfkc_and_never_trims` (`crates/crypto/src/password.rs`), `kat_floor_256mib_t3_p4_through_pw_key` (`crates/crypto-primitives/src/unlock/tests.rs`). **Closed in** milestone MMAC (the unlock screen names the seed recovery after a wrong password, and the create-account screen sets the password under the same rule), before Gate MMAC, which depends on it. Accepted on 2026-11-22.
- **R7 file rollback** to an older valid blob (2.3), and with it the profile file. Attacker: whoever can put an old copy back (the user restoring a backup, or a local writer of the profile directory who lacks the database key). Without the database key a writer can roll back only the whole file: a file in which only some leaf, interior, head or freelist pages or page 1 come from an older copy (a per-page rollback, an old leaf joined to the overflow tail of another record, or an older freelist trunk or page-1 header whose free list or page count differs from the current file, refused by `PRAGMA quick_check`) fails the next open with `StoreError::RecordSetAuthentication`, and a record whose parts come from two records (an older overflow page under a current cell, whose bytes the open does not check) fails its read with `StoreError::RecordAuthentication` and then stays unreadable, with the seed as its recovery (2.12, Bound). Within the session that is open while the pages are put back, a read can return an earlier whole value of a record, never a mixed one, until that next open. The store has no monotonic counter and a password-only profile has nowhere else to keep one, so the store alone cannot stop the key reuse and the replay below. The version floor of the node does not bound it: the floor refuses a superseded write key or grant (ADR 0021 section 2.6.1), and a ratchet state is neither (also in [threat model section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database) and [section 2.4](../security/threat-model.md#24-a-compromised-operating-system-or-hypervisor)). Accepted on 2026-11-03; the widening of 2026-11-14 below was accepted on 2026-11-14.
  - **Key reuse.** The profile file holds the persisted session records (ADR 0011), so a restored copy rolls every ratchet back to its state at the time of the copy, and a later send encrypts under a message key that an earlier send already used. The message cipher is AES-256-CBC with an HMAC, with key and IV both taken from the message key (pinned libsignal `b2a5c30`, `double_ratchet.rs`, `triple_ratchet.rs`). Every plain ratchet message (every message of the responder, and every message of the initiator after it decrypted a reply) carries 11 fresh bytes in its first AES block (padding version 2, ADR 0011; ADR 0013 row 31), and a session-starting message carries 10 fresh bytes of its CB1 binding there (an `XEdDSA` signature from byte 6 of its padded plaintext, randomized and made again for each message). So a reused key and IV show an observer nothing beyond the header. The observer is any swarm node of the mailbox, by its role, at no extra cost: it sees that two blobs repeat one ratchet header (a counter sent twice), not what they hold, because there is no outer layer until sealed sender is built (design in milestone M2.4, built in milestone M2.8, before Gate M2; the web client, built in milestone M4, uses the same sealed sender).
  - **Harm.** At most the number of messages sent on that chain since the copy (a post-quantum epoch started from fresh randomness after the restore gives other keys). A peer that received those counters refuses each of them (libsignal `DuplicatedMessage`, `CryptoError::DuplicateMessage` here), so those messages do not open; a counter it never received opens. A restored copy also rolls back its receiving chains, so a blob it had already read opens again if a node serves it again. The harm is lost messages, old messages shown again, and a restored copy that forgets what the contact's later lists taught. An older copy of the profile can bring back an unsent text that was sent since; it reads as not sent, and only a press sends it again.
  - **Send side (confidentiality).** The copy puts back the session rows that a revocation had deleted and an older contact list that lists a revoked key as active, so a send could seal for that key and, with an inline grant, hand it this device's write key. The first send per device address after each profile open fetches the contact's `DeviceList` from a node whatever the provenance byte says, and an answer that does not come seals nothing (ADR 0011 section 2.6.3, rule R4; `first_send.rs`). Pins: `a_restored_profile_fetches_the_list_before_its_first_send_and_seals_nothing_for_a_revoked_key` and its siblings for the grant-only message and for a correspondent added first (`a_restored_profile_fetches_the_list_before_accepting_a_correspondent_and_seals_nothing_for_a_revoked_key`), `a_first_send_after_open_without_an_answer_seals_nothing_and_keeps_the_row`, `two_opens_make_two_list_fetches`. What stays, and its bound, is residual R9 of ADR 0014.
  - **Receive side (integrity), bounded per open.** A thief who holds a revoked device of a contact (its keys and its session) can still make a restored copy open a `SignalMessage` or a session-starting message on the rows and the older list the copy put back. Such a message is returned as `InboxOutcome::UnconfirmedMessage`: its text with no sender, because no `DeviceList` a node served in this open confirmed the device as the active holder of its id. A message names its sender only when a served-list fetch of this open recorded the sender's device address (`ListsFetched`: in memory, empty at every open, never filled from the list a first message carries; `ConfirmedSender`, `crates/core/src/send/fetched_lists.rs`). The check runs per open, not per detected restore, because M1 cannot detect a restore (2.3), so it covers every restore. When no served list of this open confirms the device a message of a held contact opened on, the receiver fetches that contact's `DeviceList` and opens the message once more; the first open is rolled back whole, and once a node answered, the second is final and that list is not fetched for a message again in this open. Only a message that decrypted on the stored session of a device the held list names (or a first message bound to a device the contact rules accepted), from an accepted correspondent, triggers the fetch: a claim alone, a blob that does not open, a stranger and a sender of a message request trigger none. An answer with no usable list (not found, denied, or a list the contact rules refuse) leaves the message with no sender at once, a message of a device the served list does not name is refused, and the confirmation is never read from the store.
  - **Receive side, no answer: the message waits at the node.** A fetch that no node answered (a transport error, or no answer in its time) leaves the message unopened at the node, and the fetch is made again after the first wait of the outbox settings (15 s to 30 s at the defaults), which counts from the failure. A fetch that the program only stopped waiting for did not fail: on a slow line it goes on over the calls (ADR 0021 section 2.6.2, "The work after an open"), and no other list is asked for while it is out. The wait ends 10 minutes after the first failed fetch was asked for, or after the first failed one since a node last answered one, so many contacts wait no longer in total than one; a fetch that is out at that moment is waited for, 30 s more at most. The limit is a validated field of the outbox settings (`list_hold`, `crates/core/src/outbox/settings.rs`): **10 minutes by default, allowed 2 to 30 minutes**. Below 2 minutes there may be no second try, because two tries are up to 60 s apart: 30 s for the answer and 30 s of wait; above 30 minutes a full page of held messages (64 blobs) keeps back the mail behind it for too long. When the wait is over, or the clock shows a time before its start, the message is handed out once with no sender, no history row, no id and no acknowledgement (ADR 0021 section 2.6.2, "Acknowledged means stored"); a later message of that contact starts one more fetch when one is due and is not held again. A list that a send, an accept or `confirm_senders` fetched ends the wait as well. A round of the receiver makes at most one such fetch that no node answers. This limit is only for the list fetch of the receive side: the first seal of an acknowledgement, a held grant and the answer to an intro in the same round may each fetch a list of their own. A list that one of them records does not end the wait of a contact whose list was not asked for yet: the next round asks for it. The state lives in memory, empty at every open, so a crash loses nothing: the blob is still at the node. The decision is one pure function (`ListHolds::step`, `crates/core/src/send/list_hold.rs`). **What a node can do with it:** a node that does not answer delays the text of a contact by at most the limit and then causes a message with no sender; it gets no false acknowledgement, and it can withhold the mail itself for ever anyway. The repeated fetches tell the class N node only that a message of that account still waits.
  - **Receive side, no sender: what is handed out.** The outcome with no sender is for an accepted account only, and it is unbounded in number. The text of a message request never comes out of the open: it is kept under the account that sent it and marked unconfirmed, at most 65 536 charged bytes for each of at most 64 requests, and it enters the chat only at the acceptance, when the list served for that acceptance still names the device that sent it, under the same key (ADR 0028 section 2.10, "The texts of a message request").
  - **Bound at the defaults.** Messages of a removed device shown as the contact's after a restore: 0 at a node that serves the revoking list. Unconfirmed messages: unbounded in number, shown with no sender (availability, not integrity).
  - **What stays.** A node that withholds the revoking list, or an honest node that has not stored it, confirms the revoked device at the first fetch of the open, and its messages are then shown as the contact's: unbounded in number and time against a withholding node. Against an honest node it lasts until the next list fetch for the contact after the node stores the list: the next send or accept (one fetch per send), or the first message of the contact in a later open (one answered fetch per contact per open). Cost to the attacker: the keys and session of a device the contact revoked, a restored copy, and being, or isolating the receiver onto, the one directory node a send or the receive-side fetch asks; a message of the revoked device now triggers that fetch itself. This is residual R9 of ADR 0014 on the receive side, closed in milestone M2.6b, before Gate M2; the work of milestone M3 detects a restored client profile copy, fetches every contact list after it and resets the session ratchets, which closes the key-reuse row.
  - **Partial restores and the closer.** The store refuses a partial restore at the open (2.12), so the M3 closer of the restore detection only has to detect a whole restore. Its generation may be any record of this store, or the write counter `W` of the record-set head, and must not live outside the store: a generation outside it could stay current while the records roll back.
  - **Pins** (`crates/sdk/src/profile/sessions/first_message/tests/sessions/`): `rolled_back_profile.rs` holds `a_restored_profile_copy_shares_no_cipher_block_beyond_the_header_and_the_peer_refuses_the_repeat` (one payload sent twice under the reused key shares no cipher block beyond the header, the repeated counter is refused, the next counter opens), `a_restored_session_starting_copy_shares_nothing_beyond_the_header` and `a_restored_copy_opens_a_blob_it_had_already_read`; `first_send_after_open.rs` and `first_send_after_open/receive_standing.rs` hold the send-side and receive-side pins, among them `a_restored_profile_shows_no_message_of_a_revoked_key_as_the_contact_and_refuses_it_after_a_list_fetch`, `a_restored_profile_shows_none_of_many_messages_of_a_revoked_device_as_the_contact` and `a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_after_a_restore`. `first_send_after_open/receive_fetch.rs` holds the pins of the receive-side fetch: `a_reopened_profile_names_a_held_contact_after_one_receive_fetch`, `a_first_message_of_a_held_contact_after_reopen_is_named`, `a_stranger_claiming_a_held_contact_makes_no_receive_fetch`, `a_blob_that_does_not_decrypt_makes_no_receive_fetch`, `a_message_request_sender_makes_no_receive_fetch`, `a_refused_list_leaves_the_message_unnamed`, `two_messages_of_one_contact_make_one_receive_fetch`, `the_confirmation_is_never_restored_so_two_opens_make_two_receive_fetches`, `the_deferred_open_leaves_ratchet_history_and_seen_ids_unchanged`, `a_restored_profile_refuses_a_message_of_a_revoked_device_after_the_receive_fetch` and `a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_by_the_receive_fetch`; `first_send_after_open/receive_hold.rs` holds the pins of the wait: `a_text_whose_list_is_not_served_twice_waits_and_is_stored_and_named_at_the_third_try`, `the_hold_ends_10_minutes_after_the_first_failed_fetch_and_the_text_has_no_sender`, `a_clock_that_is_set_back_ends_the_hold`, `a_node_that_answers_with_no_list_ends_the_wait_at_once` and `a_restart_during_the_hold_loses_nothing`; the decision table is `crates/core/src/send/list_hold/tests.rs`, and what the receiver does between two tries is `crates/sdk/src/messenger/receiver/tests/hold.rs`.
- **R8 parameter lockout.** A header raised on one reading of the machine can meet a smaller one later. Mitigations: the raise is capped at total RAM / 8 (2.5), the headroom check is advisory with Retry and Try anyway (2.4), and the floor re-wrap exists after one successful unlock (2.5). If the allocation really cannot succeed, the last resort is the seed (ADR 0001 section 2.5.2), not a silent weaker derivation. **Pins:** `upgrade_is_capped_by_total_ram_over_eight` (`crates/crypto/src/kdf/upgrade.rs`), `the_ram_check_is_advisory_retryable_and_skipped_by_proceed_or_unknown` (`crates/crypto/src/kdf/derivation.rs`); the bound these pins hold is the cap and the advisory check, not the floor re-wrap. **Closed in** milestone MMAC (as R5), before Gate MMAC, which depends on it. Accepted on 2026-11-22.
- **R9 a password change does not revoke an old key-file copy** (2.11; [threat model section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)). A key-file copy made before the change, together with the old password, still unwraps the root key and the database key and opens the database. Accepted for the normal password change on 2026-10-23. **Bound:** the current key file refuses the old password; the copy opens only together with the old password, and only the database state that the copy's keys open; a copy alone gives the Argon2 cost of guessing that password and nothing more. **Pins:** `a_changed_password_refuses_the_old_password` and `a_changed_password_opens_the_profile_with_the_new_password` (`crates/sdk/src/profile/tests/change_password.rs`: the root key, and so the wrap of the database key, does not change), `all_state_is_in_the_database_and_a_password_change_only_rewrites_the_key_file` (`crates/store/tests/it/database/sqlcipher.rs`: the database file is byte-equal after the change). An old copy opens because of exactly these two facts, so these pins fail on any change that would make it stop opening; no test of its own is needed. **Closed in** milestone M2.10 (the rotation of the root key and the database key after a suspected compromise; after it the old copy no longer opens the database), before Gate M2, which depends on it. Accepted on 2026-11-22.
- **R10 the rollback journal keeps the earlier version of every changed page until the medium reuses its blocks** (2.11.1, `journal_mode` `DELETE`; [threat model section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)). `secure_delete` overwrites with zeros the pages of the database file only. Before a transaction changes a page, `SQLite` writes the original page to the rollback journal, encrypted under the same database key, and deletes the journal file at commit without overwriting it. A journal can hold the earlier version of every page a transaction changed: deleted history rows and seen ids (a retention prune chunk, the delete of a conversation), the texts of a message request that was accepted, deleted or evicted (`message-request.v1.t.`), superseded session states (the chain keys of an older ratchet step), deleted one-time prekey private keys and deleted write keys. Attacker: a thief who holds the disk, the key file and the password (and, at tier T1, the factor of the OS credential store); carving the freed blocks and decrypting their pages with the database key gives back rows and secrets that were deleted, and an old session state can open a blob that a node kept of a message the user deleted. **Bound:** the content of the database file and of the live journal; the freed blocks of earlier journals stay on the medium until it reuses them. On a copy-on-write file system (btrfs, APFS, ZFS) or a medium that remaps blocks, the earlier page of the database file itself can stay on the medium too, so full-disk encryption is the only mitigation there; a file system that discards freed blocks only narrows the in-place case. A `MEMORY` or `OFF` journal would remove the residue and lose atomic commit across a power loss: a cut transaction leaves half-written pages, the page check refuses them and the profile is lost, and with it the durability that `synchronous` `EXTRA` and the rollback journal give a committed revocation, ratchet advance or secret deletion (2.11.1); neither is used. **Pins:** `the_sqlcipher_policy_is_applied_and_reads_back` (`crates/sqlcipher/src/backend/tests.rs`: `journal_mode` `DELETE`, no journal or WAL left after a commit) and `a_deleted_secret_cannot_be_recovered_from_the_file` (`crates/store/tests/it/database/sqlcipher.rs`: the file holds no copy). **Closed in** milestone M2.10 (the journal is zero-filled before it is unlinked, and a profile on an unencrypted volume is reported), before Gate M2, which depends on it. Accepted on 2026-12-10.

### 2.11 The database key is random and wrapped under the root key, not derived

The `SQLCipher` database key is 32 bytes from the OS CSPRNG, made once per profile (ADR 0013 row 7), and stored wrapped under the root key. Values (record layout, AAD): 2.1.1, the bullet on the database key; the database settings are 2.11.1. It is never derived from the password, from the unlock key or from the root key.

- **A password change re-wraps only the root key; a root-key change re-wraps only the 61-byte database key; neither re-encrypts the database.** Changing the password, removing or adding one, a parameter raise and a new factor change only the wrap of the root key (2.5, 2.7). A key derived from the password or from the root key would change on each of those actions, and the whole database would have to be re-encrypted (a rekey rewrites every page).
- **The database key never depends on the password.** The password protects the root key only. A database key derived from the password would inherit the password's entropy and its Argon2id cost model, and a wrong guess of the password would also be a guess of the database key. An independent random key is 256 bits whatever the password is, for a copy of the database made without the key file. A copy of the key file together with the password still unwraps the root key and then this key ([threat model section 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database)).
- **The label is the purpose.** The AAD names the purpose, so this ciphertext cannot be taken for any other wrap under the same root key (registered in [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4), amendment A9).

Consequence, stated in the threat model: because the root key and the database key do not change with the password, a key-file copy made before a password change, together with the old password, still unwraps the root key and then the database key and opens the database ([threat model 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database); the closer is the milestone M2.10 work that rotates the root key and the database key after a suspected compromise). The residual was accepted for the normal password change on 2026-10-23; the rule is stated in [section 2.1.1](#211-local-key-protection-the-scheme-and-its-rules).

#### 2.11.1 The `SQLCipher` database settings

The client profile database is `SQLCipher` built from bundled sources with a vendored OpenSSL, opened with the raw database key (section 2.1.1, so no PBKDF2 stretches the key; `SQLCipher` still derives the page HMAC key from it and the file salt with 2 iterations of PBKDF2-HMAC-SHA512, ADR 0013 section 3.5). On every open the backend of the store, `crates/sqlcipher` (`pigeon-sqlcipher`), applies, in this order: `cipher_memory_security` `ON` (process-wide, proved before the key statement, so `SQLCipher` wipes its own key and page buffers), the key, the `cipher_version` check (an empty one, a plain `SQLite`, fails the open before any data is written), then `cipher_log_level` `NONE`, the cipher settings a file of this build is written with (`cipher_page_size` 4096, `cipher_hmac_algorithm` `HMAC_SHA512`, `cipher_kdf_algorithm` `PBKDF2_HMAC_SHA512`, `kdf_iter` 256000, inert under the raw key, `cipher_use_hmac` `ON` and `cipher_plaintext_header_size` 0, so a library whose defaults moved refuses the file instead of reading it otherwise; a committed database file, `crates/store/tests/it/database/frozen/`, opens in a test), `secure_delete` `ON` (a deleted secret is not left in a free page), `journal_mode` `DELETE` (a rollback journal; no WAL, whose old frames keep superseded pages), `temp_store` `MEMORY`, `synchronous` `EXTRA` and `fullfsync` `ON`. Every value is read back, and a value that does not read back as set fails the open. Code and the reason for each value: `crates/sqlcipher/src/policy.rs` and its module notes below. A test decrypts every page with the `openssl` command, independently of `SQLCipher`, to show that a deleted secret cannot be recovered (`a_deleted_secret_cannot_be_recovered_from_the_file`, `crates/store/tests/it/database/sqlcipher.rs`). After every statement `crates/sqlcipher` reads `PRAGMA cipher_status`, and a page that failed its HMAC fails the operation with `StoreError::ContainerAuthentication` and every later one on that connection (`SQLCipher` zeroes such a page and hands it to `SQLite` as read, so an overflow page would otherwise come back as a zero value tail with no error).

**Module notes: the pragma reasons of `crates/store`.**

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there.
The rules above state the SQLCipher settings; this table holds the reason of each pragma. Where a note and the code or its module doc differ, the code and the rules above apply.

**Module notes: `crates/sqlcipher/src/policy.rs`.**

The `SQLCipher` database and its fixed policy (ADR 0002 section 2.1.1, ADR 0006 section
2.3), in the order it is applied.

| Pragma | Value | Why |
|---|---|---|
| `key` | `x'<64 hex>'` | raw-key mode: the database key is already a random 256-bit key wrapped under the root key, so no PBKDF2 over a passphrase; the page HMAC key is still derived from it (`cipher_kdf_algorithm` below, ADR 0013 section 3.5) |
| `cipher_memory_security` | `ON` | `SQLCipher` wipes its own key and page buffers; the bundled build has it off by default (ADR 0006 fact M4, measured). It is a process-wide setting, so it is switched on once per process on a throwaway in-memory connection and checked again on each connection, **before** the key statement, so the key's own buffers are already wiped |
| `cipher_log_level` | `NONE` | no `SQLCipher` log output at all (default `WARN`, measured) |
| `cipher_page_size` | `4096` | the page size the files of this build are written with; pinned with the next five, so a library whose defaults moved refuses the file instead of reading it with other settings (a committed file, `crates/store/tests/it/database/frozen/`, opens in a test) |
| `cipher_hmac_algorithm` | `HMAC_SHA512` | the page HMAC of the files of this build |
| `cipher_kdf_algorithm` | `PBKDF2_HMAC_SHA512` | derives the HMAC key from the raw key; another value fails the file (measured) |
| `kdf_iter` | `256000` | inert under the raw key (measured: a connection with `kdf_iter` 1 opens the file); read back with the rest, so a change of the key mode cannot take another count unseen |
| `cipher_use_hmac` | `ON` | every page carries its HMAC (the rules above). Reads back as `1` |
| `cipher_plaintext_header_size` | `0` | no plain header: page 1 is encrypted whole |
| `secure_delete` | `ON` | deleted rows are overwritten with zeros, so a deleted secret is not left in a free page |
| `journal_mode` | `DELETE` | rollback journal, removed at commit; no WAL, whose old frames keep superseded pages until a checkpoint (ADR 0006 section 2.3) |
| `temp_store` | `MEMORY` | temporary tables and indices never reach a temporary file |
| `synchronous` | `EXTRA` | a committed change survives power loss: `EXTRA` also syncs the directory after the rollback journal is deleted, so a committed revocation, ratchet advance or secret deletion cannot come back as the journal's old pages. Reads back as `3` |
| `fullfsync` | `ON` | on macOS `SQLite` asks for `F_FULLFSYNC`, because plain `fsync` there does not flush the drive's cache. On other platforms the flag is stored and reads back as `1` but changes nothing |

### 2.12 Record tags and the record-set sum

`SQLCipher` authenticates each page on its own: the page HMAC covers the page ciphertext, its IV and its page number (`sqlcipher_page_hmac`, `SQLCipher` 4.20.0), and nothing that names the version of the file. An attacker who can write `profile.db` and holds older copies of it, but not the database key, can therefore put back an older version of any page at its own place, and the page passes. Two attacks follow: a leaf page of an older copy rolls back only the records on that page while the others stay current (a partial restore), and an older leaf whose cell points to an overflow page that now holds another record makes a read return the old local part of one record joined to the current tail of the other. Both were shown on a real file before this design (`crates/store/tests/it/database/page_authentication/splice.rs`). The store therefore authenticates every record, and the set of records, itself.

**Keys.** One HKDF-SHA256 extract of the database key `Kd` with no salt, then two expands of 32 bytes: the tag key `Kt` with info `pigeon.store.record-tag.v1` and the record-set key `Ks` with info `pigeon.store.record-set.v1` (26 bytes each). `Kd` stays `SQLCipher`'s raw key; the two labels keep `Kt` and `Ks` apart from it and from each other. The derivation is `record_keys` of `crates/crypto-primitives/src/local_protection.rs`, called by `DatabaseKey::record_keys` (`crates/crypto/src/local_protection/database_key.rs`, the only reader of the bytes of `Kd` besides `seal.rs`); the keys are the secret type `RecordKeys` (the wrapper in `crates/crypto/src/local_protection/record_tag.rs` over the type of the primitive layer, which holds both blocks and has no byte exit), derived at each connect and dropped with the connection. Crates: `hkdf` 0.13.0, `hmac` 0.13.0, `sha2` 0.11.1, `subtle` 2.6.1, as pinned in the workspace; no new crate.

**Record tag.** `T = HMAC-SHA256(Kt, u32 BE len(name) || name || u64 BE seq || value)`, 32 bytes, checked in constant time by `hmac`'s `verify_slice` after an exact length check. `seq` is the write sequence number of the row: each row write takes `W + 1` from the head row (below) and sets `W` to it, so no two writes of one database share a tag, also when they store the same value.

**Record-set sum.** The element of a row is `e = HMAC-SHA256(Ks, T)`. The sum `S` is the sum of the elements of every row, each read as a 256-bit little-endian integer, mod 2^256 (four 64-bit limbs, with carry; removal adds the two's complement). It is additive and not XOR: with XOR an element seen twice cancels out, with a sum it does not (a keyed form of the incremental multiset hash MSet-Add-Hash of Clarke et al., 2003). Sums are compared in constant time (`subtle`).

**Layout.** `records (name TEXT PRIMARY KEY NOT NULL, seq INTEGER NOT NULL CHECK (seq > 0), tag BLOB NOT NULL CHECK (length(tag) = 32), value BLOB NOT NULL) WITHOUT ROWID`: `seq` and `tag` come before `value`, so they stay in the local part of the cell, and the value and every compare-and-swap on it are unchanged. `record_set (slot INTEGER PRIMARY KEY CHECK (slot = 0), writes INTEGER NOT NULL CHECK (writes >= 0), sum BLOB NOT NULL CHECK (length(sum) = 32))`, one row of 40 bytes with no tag of its own: it is never on an overflow page, so a splice can only put back an older genuine head. The creation of a profile makes both tables and the head of the empty set (`writes` 0, `sum` 0) in one transaction before any record; an open never makes a table, and an empty file, a file without one of the tables or without its head, or a head of another shape is refused.

**Rules** (`crates/store/src/database/rows.rs` and `record_set.rs`):

1. Every read of a row (a get, and the old row that a put, a `put_if_absent` that finds a row, a `replace_if`, a delete, a `delete_if_present` and a `delete_name_range` read, and the required row of a `delete_if_present`) reads `seq`, `tag` and `value` and checks the tag; a bad tag, a tag of another length or a negative `seq` is `StoreError::RecordAuthentication`, and nothing is returned or written. The value stays in a zeroizing buffer until it verified.
2. Every row change runs inside one `IMMEDIATE` transaction (its own for the single-record operations of `Database`, the caller's for `Transaction`) that reads the head, applies `S := S - e(old) + e(new)` and `W := seq`, and writes the row and the head; the two commit together (rollback journal, `synchronous` `EXTRA`), so a power loss never leaves them apart. Neither `S` nor `W` is cached between transactions (two handles on one file). The no-op paths (a `put_if_absent` that finds a row, a `replace_if` that finds another value) change nothing.
3. Every open, after the `SQLCipher` checks, runs `PRAGMA quick_check`, then reads the head and then the `name` and the `tag` of every row (never a value) in primary-key order, all three in one `DEFERRED` read transaction so that they see one snapshot (a commit of another handle between them would otherwise look like tampering). `quick_check` is the standard structure check of `SQLite`: it walks every b-tree and the freelist and reports a page used twice or never, a free-page count that does not match the header of page 1 and a page beyond the file; any answer other than the single row `ok` is `StoreError::RecordSetAuthentication`. It covers what the rows cannot show: a freelist trunk page of an older copy put back still lists a page that a later commit took into `records`, so the rows, the sum and the order are current and the next write that needs a page would take that live leaf and overwrite it, and an older page 1 holds an older first trunk, free-page count and page count. An older trunk page or page 1 whose free list or page count differs from the current file is refused; one that agrees with it changes nothing. It reads every page in use (b-tree, overflow and freelist trunk pages), so each of them also passes its page HMAC at the open; a free leaf page is listed, not read, and holds no row. It checks the length of each tag, sums the elements and compares the sum with the head, and checks that each name is strictly greater than the one before in byte order, which is the `BINARY` collation of `name`: any difference is `StoreError::RecordSetAuthentication`. The sum checks which rows the file holds, the order checks that they form a search tree: an interior page of an older copy put back over current leaves that hold the same rows in another layout keeps the sum but sends a lookup to the wrong leaf, so a get would find no row for a name that is there (the scan walks the b-tree itself, with no sort step, so it sees that tree out of order). A value is checked against its tag when it is read, not at the open.
4. The listing of names reads names only; a value of a listed name is read through a get, which checks it.
5. The row `profile.format` is a row like any other, so rules 1 to 4 cover it. Its value, its creation and its refusals are in [ADR 0028 section 2.5.9](0028-where-rules-and-ports-live.md#259-the-profile-format-record-and-the-absence-rule).

**Bound.** At rest (a thief, a backup, a sync folder, a local writer without `Kd`): an open accepts only a set of rows whose sum equals the head the store committed. Putting back any subset of older leaf, interior, head or freelist pages or page 1, from one copy or from several, fails the open unless the rows seen are the whole set of one committed state, in name order (an older interior page over leaves of another layout keeps the set but not the order), in a file whose free pages and page-1 header pass `quick_check` (an older freelist trunk or page 1 whose free list or page count differs from the current file does not; one that agrees with it changes nothing), which is a rollback of the whole file: accepted risk R7 (2.10), unchanged. An overflow page is the exception: the open checks the tags of the local parts of the cells, and `quick_check` the overflow chain but not its bytes, so an older overflow page put back under the cell of a current record passes the open and is refused at the read of that record (its tag). That record then cannot be read, overwritten or deleted, because a put, a `replace_if` and a delete read and check the old row first; the other records stay readable, and the recovery of the profile is the seed (ADR 0001 section 2.5.2). An older leaf whose cell points to an overflow page that now holds another record is refused at the open (the sum). Forging a tag succeeds with probability 2^-256 per try and a set collision with at most 2^-255 per try, and each try costs the victim an open: without `Kd` there is no offline oracle. Inside one session (a writer of the file while the app runs, threat model §2.3): a read can return an earlier whole value of a record, or no value, never a mixed one (the tag); the next open refuses the file, and app writes in between do not repair it, because every write has a new `seq`. The window is until the next open. Cost to the user: a refused open means the profile does not open, and the recovery is the seed (ADR 0001 section 2.5.2); the same attacker can already delete the file, so no availability is lost that was not lost before.

**Cost.** 40 bytes more per row. Per write: two HMACs over the value (none for a new name), two HMACs of 32 bytes, one row read and one head write. Per read: one HMAC over the value. Per open: one `quick_check`, which reads every page in use (b-tree, overflow and freelist trunk pages), and one scan of the names and tags, one HMAC of 32 bytes and one name compare per row. Measured on the Linux development box (dev build, dependencies at `opt-level` 2), the open of a file of 10 000 rows of 1 KiB (46 174 208 bytes, about 44 MiB: 11 273 pages of 4 KiB, as each 1 KiB value spills to one overflow page) takes about 115 ms (113.6 to 115.9 ms over three runs; about 21 ms with the row checks alone), about 2.6 ms per MiB of file: `record_set::tests::measure_the_open_of_ten_thousand_rows_of_one_kib`, run by hand with `--run-ignored only`. No budget is set for the open; the unlock budget of section 2.5.1 bounds the key derivation only.

**Custom-construction checklist** (a custom construction from standard primitives, listed in threat model §3):

- *Denial of service before the refusal:* `quick_check` is linear in the pages of the file and the open scan is linear in the rows and reads only `name` and `tag`, one HMAC of 32 bytes and one name compare per row (about 115 ms for 10 000 rows of 1 KiB in a file of about 44 MiB, about 2.6 ms per MiB, Cost above); a read costs one HMAC over its value. No attacker without `Kd` can add rows that pass.
- *Bypass:* every statement on `records` is in `crates/sqlcipher` (`pigeon-sqlcipher`), the one backend, which `Database` reaches only through the record backend trait (ADR 0028 §2.1); above the trait `rows.rs` tags and checks every read and change of a row, `record_set.rs` checks the scan of the open, and `Database::names_with_prefix` lists names only; the test planter `plant_row_for_a_test` writes through the tagged path. A later table of `profile.db` (for example the tables of the `OpenMLS` storage provider, ADR 0006 M4) is outside the tags and the sum unless its statements go through `rows.rs`, so the change that adds it must meet the same claim. The web store has no `SQLCipher` pages and must meet the same claim in its own change (threat model §2.2 says it does not yet); the node store is the attacker class of threat model §2.8 and is out of this construction.
- *Revocation and expiry timing:* a partial restore is refused at the next open; head and row change in one commit.
- *Bootstrap and stale state:* the head is made at the creation before any row; an open never makes it; an empty or headless file is refused.
- *Secrets:* `Kt` and `Ks` are a secret type (zeroized on drop, no `Debug`, `Display`, `Clone`, `Copy`, `Default` or `Serialize`; compile-fail tests `crates/crypto/tests/ui/fail/record_keys_*.rs`); `T`, `S` and `e` are MACs kept inside `SQLCipher`, never logged, with no `Debug`; the errors carry no bytes and no name.
- *Canonical form:* the name has a 4-byte length prefix, `seq` is a fixed 8 bytes and the value is last; a tag and a sum are exactly 32 bytes before use; the input of an element is the fixed 32 bytes of `T`.

**Rejected.** (1) A proof that every record parser refuses a spliced value: a protobuf parser accepts a concatenation (later fields win), so a mixed session record can parse, and a parser cannot see a partial rollback at all. (2) An XOR of the elements: an element seen twice cancels out. (3) Documenting the partial restore as part of R7 and leaving its detection to the R7 closer: the closer keeps its generation in this file, so a partial restore that keeps that record current and rolls the session records back would defeat it. (4) A rekey of the whole database at every open: it rewrites every page at every open and still accepts the pages of a copy made after the last open. (5) A tag without `seq`: an app write of the value it read after an in-session splice would cancel the splice's term in the sum.

**Pins.** `an_old_leaf_page_put_back_does_not_roll_back_its_records_alone` and `an_old_leaf_page_over_a_reused_overflow_page_does_not_join_two_records` (`crates/store/tests/it/database/page_authentication/splice.rs`); `every_operation_refuses_a_row_that_does_not_match_its_tag_and_changes_nothing` and `writing_the_same_value_twice_changes_the_sequence_number_and_the_tag` (`crates/store/src/database/rows/tests.rs`); `a_file_without_its_head_or_with_another_head_is_refused`, `a_record_set_other_than_the_committed_one_is_refused` and `an_older_row_put_back_fails_the_next_open_whatever_the_app_writes_after_it` (`crates/store/src/database/record_set/tests.rs`); `a_tree_whose_sibling_leaves_swapped_places_scans_out_of_name_order`, `the_scan_of_the_open_check_walks_the_tree_without_a_sort_step` and `an_older_freelist_trunk_or_header_put_back_fails_the_scan` (`crates/sqlcipher/src/backend/tests/page_tests.rs`), with `a_scan_whose_rows_sum_to_the_head_out_of_name_order_is_refused` (`crates/store/src/database/record_set/tests.rs`), which refuses the out-of-order scan at the open; the layer-2 cases of the conformance suite (`crates/store/src/database/conformance/suite.rs`) on the `SQLCipher` backend and on the in-memory test backend (`the_sqlcipher_backend_passes_the_conformance_suite`, `crates/store/src/database/sqlcipher/tests.rs`; `the_memory_backend_passes_the_conformance_suite`, `crates/store/src/database/conformance/tests.rs`); the known answers of `crates/crypto/tests/vectors/record_tag_kat.txt`, computed by `record_tag_kat_openssl.sh` with OpenSSL and Python outside the code under test (`crates/crypto/src/local_protection/record_tag/tests.rs`).

#### 2.12.1 Module notes: the transaction of `crates/store`

The module notes of the transaction of `crates/store` are in [ADR 0028 section 2.1.1](0028-where-rules-and-ports-live.md#211-module-notes-the-transaction-of-cratesstore).

#### 2.12.2 Module notes: the password KDF and the local protection of `crates/crypto` and `crates/crypto-primitives`

The module doc of each named file points here. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/crypto-primitives/src/argon2_group.rs`.**

The runtime check of the `argon2-heavy` nextest group.

Why: every Argon2id derivation of the password KDF allocates its matrix
(256 MiB or more, ADR 0002 section 2.4), and the tests of a run share the
host's memory. `.config/nextest.toml` caps the derivations that run at once
by putting every test that derives into the group `argon2-heavy`, whose
`max-threads` it sizes to the memory of the host (max-threads x 2 x 256 MiB
plus the rest of a run must fit).
A source scan (`tools/dev/nextest-groups-check.py`) can only guess which
tests reach the KDF; nextest itself knows the group of the running test and
tells it through the environment. So the entry that builds the KDF's
Argon2id (`password::argon2id` of `crates/crypto-primitives`, behind every product-tuple password
derivation and the 1 MiB vectors) asks this module first, and a test that
derives outside its group fails with a message that names the group. The
test-cost derivation of ADR 0002 section 2.3 (`kdf::cost::test_cost`, 16 MiB and `t` = 1) does not ask: it reaches the
hook-free `argon2id_core` through `derive_at_test_cost` and `Cost::test`, so it runs outside
the group, while a production derivation outside the group is still refused.

The one other builder of `argon2::Argon2` is the RFC 9106 vector
`rfc9106_argon2id_vector_with_own_buffer` in `password/tests.rs` of the
primitive layer (`Argon2::new_with_secret`, 32 KiB): it skips the hook, needs
no memory bound, and is a test of that crate. No new builder can appear
outside it: `crates/crypto` has no edge to `argon2` and the `argon2` row of
`deny.toml` lists the primitive layer as its only member parent.

**Verdict.**

Read from the two variables nextest sets for every test (nextest 0.9.90 or
later, `NEXTEST_TEST_GROUP`; the pinned version is newer):
- `NEXTEST` unset: not a nextest run (plain `cargo test`, which runs one
  test binary at a time and has no groups): allowed.
- `NEXTEST` set and `NEXTEST_TEST_GROUP` is `argon2-heavy`: allowed.
- `NEXTEST` set and `NEXTEST_TEST_GROUP` is `nested-cargo`: allowed. A test
  that both derives and starts a nested `cargo` lands in `nested-cargo`
  (`max-threads = 1`), because the first matching override of
  `.config/nextest.toml` wins and that override comes first on purpose: it is
  the stricter group, and its memory is in the budget of that file.
- `NEXTEST` set and `NEXTEST_TEST_GROUP` is `cli-kdf`: allowed. That group
  holds the `pigeon-cli` `notices` tests (`.config/nextest.toml`,
  `max-threads = 2`, the slot count of the cli KDF lock). Each of them spawns
  the cli binary, which inherits the variable and, built for the tests with
  the `test-support` feature, carries this hook: the derivation of that
  process is the one the group bounds.
- `NEXTEST` set and `NEXTEST_TEST_GROUP` anything else (`@global` outside
  every group, another group, or missing as with an older nextest):
  refused, the test panics. Missing fails closed, so a runner that
  stops setting the variable cannot switch the check off.

**Invariants.**

- Compiled only under `cfg(test)` or the `test-support` feature, which a
  product build never enables: `tools/dev/product-artifact-check.sh` lists
  this module in `PAC_MARKERS` and fails a product build whose artifacts
  carry its symbols. The hook is `#[inline(never)]` so its mangled path
  (`12argon2_group`) survives in every artifact that contains it.
- The refusal message holds the group names and the value of
  `NEXTEST_TEST_GROUP`, nothing derived from the password, the salt or the
  parameters of the derivation.
- The check never changes a result: it returns, or the test panics before
  any matrix is allocated.

**Module notes: `crates/crypto/src/kdf.rs`.**

The password KDF of ADR 0002: Argon2id over the NFKC password, the header
that carries its parameters, the raise-on-unlock policy and the HKDF
combination with the hardware factor (section 2.1.1).

This module names no `argon2` type: `pigeon-crypto-primitives` holds
the one derivation (`password::pw_key`, the only place in the product that
names the types), and the crate graph keeps the types out of this crate
(section 2.4, "The crate graph names the types, the ban list names the
calls"). The derivation here validates the header and the cost window and
calls that function with the NFKC password (ADR 0002 section 2.4.1).

- `header`: the 30-byte header, its strict reader window (section 2.3);
- `derivation`: `pw_key`, the mandatory sequence of section 2.4;
- `combine`: the unlock labels and wrap keys (section 2.6, ADR 0008 2.9);
- `upgrade`: `plan_upgrade` and the floor header (section 2.5);
- `cost`: the cost policy a wrap is read, written, raised and derived
  with: `cost::KdfCost::PRODUCTION` in every product build, and the
  gated test cost of section 2.3.

Public here: the policy and budget values a caller passes in
(`RamPolicy`, `UnlockBudget`) and the errors of the derivation
(`KdfError`, `HeaderError`), and the cost policy an unlock
environment carries (`cost::KdfCost`). The derivation itself is crate-private:
callers reach it through `crate::local_protection`.

**Module notes: `crates/crypto-primitives/src/unlock.rs` and `crates/crypto/src/kdf/combine.rs`.**

The unlock labels and wrap keys (ADR 0002 section 2.6, ADR 0008 section 2.9), derived in the primitive layer straight into the `WrapKey` of the key adapter; `kdf/combine.rs` holds the reading permissions and maps the one error.

```text
pigeon.unlock.v1        IKM = pw_key ‖ factor (64 B)  salt = none
pigeon.unlock.nopw.v1   IKM = factor (32 B)           salt = the 16-byte per-wrap salt
pigeon.unlock.pwonly.v1 IKM = pw_key (32 B)           salt = none
wrap_key = HKDF-Expand(HKDF-Extract(salt, IKM), label, 32), SHA-256
```

Each mode has its own label and IKM length, so no two modes can share a
wrap key; in particular password-only is never `pigeon.unlock.v1` over a
zero factor (ADR 0008 section 2.3 rule 6). The mode/kind check of ADR 0008
section 2.9 runs before any of these (`local_protection`), so a web reader
never reaches the factor-only key. `hkdf` state wiping is as read in
`seed.rs` of the primitive layer (ADR 0001 rule 10): the HMAC states are wiped on drop, one
stack copy of the PRK and of the last block stays.

**The wrap key is a type.** A child of `local_protection` that
holds the `Secrets` of an unlock can derive the wrap key again, so its bytes
would decrypt the key file and give the root key. Only `seal.rs` can make the
permission to read a `WrapKey`; only `combine.rs` reads a `PwKey` or a `Factor`
for it, through the `CombineUse` it makes, and the three functions of
`unlock.rs` take them by reference and keep no label, salt rule or length for a
caller to choose. The content of `combine.rs` is held by its reviewed digest in
`tests/capability_files.txt`, and the surface of `unlock.rs` by
`crates/crypto-primitives/public_items.txt`.

**Module notes: `crates/crypto/src/kdf/cost.rs`.**

The Argon2id cost policy of a password wrap: which 30-byte headers it
reads, which header it writes, whether it raises `m`, and how it derives
`pw_key` (ADR 0002 sections 2.3 to 2.5).

`KdfCost::PRODUCTION` is the only value a product build can name. It
delegates byte for byte to the reader window of `header` (unchanged), the
raise policy of `upgrade` and the derivation of `derivation`.

The one other policy is the test cost of the ADR 0002 section 2.3
(`test_cost`, `m` = 16 MiB, `t` = 1, `p` = 4). It is
compiled only with the `test-support` feature and has no runtime selector:
no environment variable, configuration value, command-line flag,
`Default`, `Deserialize` or `FromStr` reaches it. Code that names it fails
a product build, and `tools/dev/product-artifact-check.sh` fails a product
artifact that holds its symbols.

The rules trait `CostRules` is crate-private, so no other crate can add a policy.

**Module notes: `crates/crypto/src/kdf/cost/test_cost.rs`.**

The test-cost Argon2id policy of the ADR 0002 section 2.3 (section 2.3.1,
"Test tuple"): `m` = 16384 KiB (16 MiB), `t` = 1, `p` = 4, with `alg` 1,
`version` 0x13 and the same 30-byte layout as a product header.

Compiled only with the `test-support` feature (its `mod` line in
`kdf/cost.rs`), which no product build enables; `tools/dev/product-artifact-check.sh`
lists `test_cost` in `PAC_MARKERS`, so a product artifact that holds this
module fails. Selected only by code that a product build does not compile
(a `cfg(test)` item, a `tests/` file), through `policy`, or by the sdk method
`ProfileEnvironment::test_cost` under the sdk `test-support` feature; there is no
runtime selector.

- Writer: the test tuple on every write, whatever `m` is asked (a new wrap,
  a password change, "Reduce memory use", "Strengthen now", a T1 re-wrap);
  the `pinned` flag is the wrap's, as in the product.
- Reader: the bytes of the exact test tuple (any salt), else the unchanged
  product read, so every refusal is the product error for the same bytes.
- Raise: never.
- Derivation: the test tuple (`Cost::test` of the primitive layer) through the hook-free entry of `derivation`,
  so a test-cost derivation runs outside the `argon2-heavy` nextest group;
  any other header through the product derivation and its group check.

Every rule is a non-generic `#[inline(never)]` function of this module, so
its mangled path (`9test_cost`) is in every artifact that holds it.

**Module notes: `crates/crypto/src/kdf/derivation.rs`.**

`pw_key`: the mandatory derivation sequence of ADR 0002 section 2.4.

1. the header is validated (a `KdfHeader` value is always inside the
   window, its constructors check it);
2. advisory free-RAM check with `RamPolicy::Checked`, without allocating;
3. the matrix is allocated in `password::pw_key` of the primitive layer,
   fallibly (`try_reserve_exact`), and every page is touched (`resize`)
   before hashing, inside `Zeroizing`;
4. `Argon2::hash_password_into_with_memory`, the only permitted entry point;
5. the matrix is wiped and freed when it drops at the end of the function;
6. `pw_key` leaves only as a `PwKey` of the primitive layer, whose bytes only
   `unlock` reads, and the password's bytes are read only in this file,
   through the `PasswordRead` it makes. The content of this file is held by
   its reviewed digest in `tests/capability_files.txt`; the window of the
   cost is the `Cost` type of the primitive layer, which is made only by
   `Cost::product`.

The product derives only at `t` = 3, through `password::argon2id` and its
group check. The one other entry, `derive_at_test_cost`, exists only with the
`test-support` feature, for the test tuple of ADR 0002 section 2.3
(`Cost::test`).

**Module notes: `crates/crypto/src/kdf_timing.rs`.**

The time that an unlock measured around its Argon2id derivation, for tests
only (ADR 0002 section 2.5 step 3).

Why: the raise policy of an unlock scales the measured derivation time to the
larger memory cost and compares it with the unlock time budget. A test of
the product path that finds the stored cost unraised cannot tell a product
fault from a host that derives too slowly for the budget unless it sees the
very time the policy saw. `clippy.toml` bans the clock start in the tests of
the SDK, and the wall time of an open over-approximates (it holds the
database open and the second derivation of a raise), so the measurement is
recorded where the policy receives it.

Compiled only with the `test-support` feature, which a product build never
enables: `tools/dev/product-artifact-check.sh` lists this module in
`PAC_MARKERS` and fails a product build whose artifacts carry its symbols.
The record hook is `#[inline(never)]` so its mangled path (`10kdf_timing`)
survives in every artifact that contains it.

**Invariants.**

- The slot belongs to the calling thread: an unlock that runs on another
  thread is not seen, so a test that reads it runs the open on its own
  thread.
- Recording never changes a result or an error: the hook is one statement
  placed in the unlock path, with no value flowing back.
- Only a duration is kept, never a password, a salt, a key or a parameter.
- A record replaces the earlier one, so after one unlock the slot holds the
  time that unlock handed to the raise policy.

**Module notes: `crates/crypto/src/local_protection.rs`.**

Local key protection (section 2.1.1): a random 256-bit `RootKey`, wrapped with
AES-256-GCM under a key derived from the password (Argon2id, ADR 0002) and
the keystore factor (ADR 0008).

Every write draws a fresh salt and nonce, checks that the new wrap opens again with the same
key, and returns the `WrappedRootKey` for the caller (`pigeon-store`) to store atomically
(temporary file, `fsync`, rename; ADR 0002 section 2.5 step 5); nothing here touches a disk.
Tier T2 (`pigeon.unlock.pwonly.v1`) runs through the functions below; the factor modes
(`pigeon.unlock.v1`, `pigeon.unlock.nopw.v1`) are `factor_modes`, which takes the keystore
adapter itself, never a factor or a presence claim. Rules:
- the (mode, kind) pair is checked before any Argon2, factor, HKDF or AEAD work, on write and
  read (ADR 0008 section 2.9 rule 1); no-password mode is refused where the password is
  mandatory (web), where the platform has no such mode (web, mobile), with `linux-tpm`, and
  unless the adapter reports "presence enforced" for its key (ADR 0008 section 2.5 D3);
- mode, kind and `pinned` are in the AAD; `pinned` is used only after the tag verified;
- unlock raises `m` at most once per `UpgradeGate`, never lowers it, and a failed raise is
  not an unlock failure (ADR 0002 section 2.5);
- re-wraps and raises use `RamPolicy::Checked`; only the caller's unlock may pass `Proceed`
  (ADR 0002 section 2.4 rule (d));
- every re-wrap opens the current wrap first, in the same call, so the root key, `m` and
  `pinned` it carries over come from a verified tag.

**Module notes: `crates/crypto/src/local_protection/database_key.rs`.**

The `SQLCipher` database key, wrapped under the root key (section 2.1.1: the
root key "wraps the key of the `SQLCipher` database"; ADR 0002 section 2.11).

```text
database key    = 32 bytes from the OS CSPRNG, made once per profile
wrapped form    = version (1) ‖ nonce (12) ‖ sealed key (32) ‖ GCM tag (16)   61 bytes
AES-256-GCM key = the root key
AAD             = "pigeon.store.sqlcipher.v1" ‖ version
```

The database key is independent of how the root key is protected: a
password change, a raise or a new factor re-wraps the root key only, and
the wrapped database key and the database file stay as they are. The AAD
names the purpose (registered in ADR 0001 section 2.3, amendment A9), so this
ciphertext cannot be taken for any other wrap under the same root key.

`DatabaseKey` is a secret type: zeroized on drop, no `Debug`,
`Display`, `Clone`, `Serialize` or bytes getter. It leaves only as the
`SQLCipher` `PRAGMA key` statement, built in a zeroizing buffer and lent to
the caller's closure (`DatabaseKey::with_sqlcipher_key_statement`).
`SQLCipher` copies the statement into its own memory (SQLite's parser and
the codec's key context); it wipes those copies only when its process-wide
`cipher_memory_security` is on, so `pigeon-store` switches that on, and
checks it, before it runs this statement on any connection.

**Module notes: `crates/crypto/src/local_protection/format.rs`.**

The byte layout of a wrapped root key (section 2.1.1; ADR 0002 sections 2.3,
2.5, 2.6; ADR 0008 section 2.9, which leaves the offsets to this module).

```text
password modes (password and factor, password only), 94 bytes:
  0   1  format version = 1
  1   1  mode            0x01 password and factor, 0x03 password only
  2   1  factor kind     ADR 0008 section 2.8 (0x20 for password only)
  3   1  flags           bit 0 = pinned (ADR 0002 section 2.5); other bits 0
  4  30  KDF header      ADR 0002 section 2.3
 34  12  AES-GCM nonce   fresh per wrap
 46  48  sealed root key (32) ‖ GCM tag (16)
no-password mode (desktop, kinds 0x02 and 0x03 with presence enforced), 80 bytes:
  0   4  version, mode 0x02, kind, flags (must be 0)
  4  16  HKDF salt       fresh per wrap (ADR 0002 section 2.6)
 20  12  nonce
 32  48  sealed root key ‖ tag
AAD = KDF header (or salt) ‖ version ‖ mode ‖ kind ‖ flags
```

The KDF header is the first part of the AAD, as ADR 0002 section 2.3 says;
the mode, the kind and the pinned flag follow, so an edit of any of them
fails the GCM check. The cleartext copies are read before the tag is
verified only to choose the derivation; `pinned` is used only after the tag
verified (ADR 0002 section 2.5). Every length is fixed by the mode byte, so
one wrap has exactly one encoding and nothing is parsed past a fixed size.

**Module notes: `crates/crypto/src/local_protection/record_tag.rs` and `crates/crypto-primitives/src/local_protection.rs`.**

The record tags and the keyed record-set sum of the client store (ADR 0002
section 2.12): the MACs and the sum run in the primitive layer, and `crypto`
holds the public types `RecordKeys`, `RecordTag` and `RecordSetSum` around
them.

```text
PRK = HKDF-SHA256-Extract(salt = none, IKM = database key)
Kt  = HKDF-Expand(PRK, "pigeon.store.record-tag.v1", 32)
Ks  = HKDF-Expand(PRK, "pigeon.store.record-set.v1", 32)
T   = HMAC-SHA256(Kt, u32 BE len(name) || name || u64 BE seq || value)   32 bytes
e   = HMAC-SHA256(Ks, T)                                                 32 bytes
S   = sum of e over every record, each e a 256-bit little-endian integer, mod 2^256
```

`SQLCipher` authenticates each page on its own (ciphertext, IV, page number),
so a page of an older copy of the file, put back at its own place, still
passes. The tag `T` binds a record's name, its write sequence number and its
whole value, so a value whose local part and overflow tail come from two
records does not verify. The sum `S` binds the whole set of records: the
store keeps it in one head row and checks it at every open, so a file in
which only some pages were put back fails the open. `S` is additive and not
XOR: with XOR an element seen twice cancels out, with a sum it does not.

The keys are derived by `record_keys` of the primitive layer, which
`DatabaseKey::record_keys` in `database_key.rs` calls with the database key
bytes (that file is the only reader of them besides `seal.rs`; `record_keys`
takes exactly 32 bytes and no label). `RecordKeys` is a secret type: zeroized
on drop, no `Debug`, `Display`, `Clone`, `Copy`, `Default`, `Serialize` or
bytes getter (compile-fail tests in `tests/ui/fail/record_keys_*.rs` for the
type of `crypto`, and the boundary cases `record_keys_*` for the type of the
primitive layer). `RecordTag` and `RecordSetSum` are MACs stored inside
`SQLCipher`; neither derives `PartialEq` or `Debug`, and the sum is compared
in constant time (`RecordSetSum::ct_eq`). The element `e` never leaves the
primitive layer: `add` and `remove` take the sum and the tag and nothing else.

**Module notes: `crates/crypto/src/password.rs`.**

The local password (ADR 0001 section 2.7.2, ADR 0002 section 2.2).

**Normalization.**

Unicode NFKC (UAX #15) of the typed text, computed by
`unicode-normalization` 0.1.25 (Unicode 17.0.0) as a streaming iterator
straight into the fixed 1024-byte block. Never trimmed, never case-folded,
never truncated: the input is at most 1024 bytes and the normalized result
1 to 1024 bytes, otherwise `PasswordError::TooLong` or
`PasswordError::Empty`. `Password::for_set` (creating or changing a
password) also refuses any input code point that is unassigned, a
noncharacter or private-use in the pinned Unicode version
(`PasswordError::UnassignedCodePoint`, found by the one scan
`first_unassigned_position`) and a normalized result of fewer than 15
Unicode scalar values (`PasswordError::TooShort`); `Password::for_unlock`
does neither, so a mismatch at unlock is just a wrong password. No error
carries a character, a position or a length of the input.

**Residues we cannot wipe (ADR 0002 section 2.10, R1 items 3 and 4).**

The normalizer's iterators keep up to 4 decomposed characters inline on the
stack (`TinyVec`), and a segment longer than that (a base letter with 4 or
more combining marks, or a compatibility expansion such as U+FDFA, 18
characters) spills to a heap `Vec` that is freed without wiping. Ordinary
text never spills. These are accepted risks of the ADR; the mitigation is
process hardening. The `[bans] allow` list of `deny.toml` holds the exact
`unicode-normalization` version and refuses any other, so a bump re-opens the
residue review (and the vectors of section 2.9) before it lands.

### 2.13 Decision row of the password KDF values

The decision row of the seed and password KDF values
(the seed half of the row is in ADR 0001 2.14). The values it cites are in 2.1.1 to 2.9.1.

| Topic | Decision |
|---|---|
| Seed and password KDF values (spike S2; [ADR 0001 section 2.14](0001-seed-and-identity-derivation.md#214-decision-rows-of-the-seed-the-secrets-and-the-identity-key), section 2.1.2; 2026-10-23) | The password KDF is Argon2id 0x13 with RustCrypto `argon2` 0.5.3 called directly (libsignal's Argon2 is for PIN hashing): floor 256 MiB and t=3, p=4, a 16-byte salt per wrap, a header window of 256 MiB to 1 GiB in 64 MiB steps with t=3 and p=4; raised on unlock in 64 MiB steps, at most one eighth of the machine's RAM, inside a time budget of 1000 ms by default (section 2.1.1). A test-only tuple 16 MiB/t=1/p=4 exists under `test-support` (section 2.3.1); the product window is unchanged. The web floor is not decided yet (section 2.8, not built) |

## 3. Rejected alternatives

1. **Keep scrypt N=2^18 r=8 p=1.** Argon2id is the RFC 9106 recommendation and is memory-hard with a better-studied tuning story.
2. **Argon2d or Argon2i.** Argon2d is exposed to side channels; Argon2i needs more passes for the same resistance.
3. **The RFC 9106 second option (64 MiB, t=3) or the OWASP minimum as the floor.** section 2.1.1 sets 256 MiB.
4. **Higher `t` instead of higher `m` when raising.** RFC 9106 §7.3-7.4: memory gives a time-bounded defender more attacker cost per second.
5. **`hash_password_into` (one-shot), the `PasswordHasher` or PHC-string API, or `argon2` 0.6.0's own allocation.** Unwiped matrix, infallible allocation (abort, section 1), lenient variable-length text parsing of untrusted headers. A PHC string `$argon2id$v=19$m=...` as the header was rejected for the same reason: the fixed 30-byte binary header has no optional fields, no base64 variants and no parameter reordering to normalize before it is used as AAD.
6. **`try_reserve_exact` without a RAM check and caps.** Shown not to protect with overcommit (section 1: a 4 TiB reserve accepted, then SIGKILL).
7. **`alloc_zeroed` or `unsafe` custom allocation for the matrix** (2.4).
8. **Lowering parameters automatically when memory is short.** A silent weaker derivation changes the AAD, fails to unwrap, and trains users to accept degraded security. (Not the same as the explicit, user-chosen floor re-wrap of 2.5, which needs a successful unlock and a decision.)
9. **Normalization: none, NFC, NFKD, trim (libsignal's PIN note), PRECIS OpaqueString, confusable and case folding** (2.2).
10. **HKDF salt = the Argon2 salt, or `info` including the header.** Adds coupling for no gain: the header is in the AAD and in `pw_key` already, and the factor-only mode has no Argon2 salt.
11. **A cap larger than 1 GiB, `p` free, `t` up to 10 (the S2 proposal: 64 MiB to 4 GiB, t 1 to 10, p 1 to 16), or a reader window of `t` 3 to 6 with a writer that only writes 3.** Every value the product never writes is attack surface on a header that cannot be authenticated before use.
12. **Raising parameters in a background task after unlock.** It would keep the `Password` alive for the task.
13. **Deciding a web floor now by guessing browser limits.** No spec value and no measurement; deferred (2.8) with a safe default.
14. **Enabling `mlock` on the whole matrix by raising the memlock limit.** It requires privilege; recorded as R2.
15. **A hard "available ≥ m + headroom" refusal at unlock.** A low probe reading would lock the user out of parameters that an earlier reading had raised; replaced by the advisory check (2.4).
16. **Raising `m` bounded only by free RAM and time.** Free RAM is a momentary reading; `total / 8` is the stable bound (2.5).
17. **`pigeon.unlock.nopw.v1` on the web** (the password optional everywhere). The web factor is usable by any script of the origin (2.6).
18. **No salt for the factor-only key, or only a fresh GCM nonce per wrap.** The first leaves one wrap key for the life of the install; the second does not change the key (2.6).
19. **Rejecting unassigned code points at unlock as well as at set.** It would lock out or confuse a user who could never have set that password; a mismatch at unlock is just a wrong password (2.2).

## 4. Consequences

Positive:

- Every derivation path is fixed and testable against vectors computed outside the code under test; a library bump that changes Argon2 or Unicode behaviour fails a test instead of locking users out.
- A crafted or corrupted header cannot allocate more than 1 GiB, cannot request weaker-than-spec cost or more than `t = 3`, and cannot abort the process through the allocator; the working matrix is wiped by construction instead of being left to the allocator.
- The one-shot API is forbidden by a lint, so a future contributor cannot reintroduce the unwiped, aborting path by accident (including through feature unification with libsignal).

Negative and costs:

- The unlock that performs a raise takes up to about twice as long once; every later unlock costs the raised time (about 1.0 s at the default budget, which is configurable).
- NFKC helps users with different password habits across platforms, but passwords with characters that NFKC folds (`ﬁ`, fullwidth) get slightly fewer distinguishable values.
- The free-RAM check needs a platform probe; the web has none, so the web never raises parameters.
- Changing `alg`, the labels, the normalization, the window or the Argon2 pipeline later requires a new `alg` id and a re-wrap on the next unlock; there is no silent migration.
- 256 MiB to 1 GiB of transient RAM per unlock. A low-memory machine gets an advisory, retryable `NotEnoughMemory` (Retry or Try anyway) rather than a lower parameter set: a retryable question is recoverable, a silent downgrade is not. The only way down is the user's explicit floor re-wrap.
- The no-password mode does not exist on the web; a web user always has a password.

## 5. References

- [ADR 0001](0001-seed-and-identity-derivation.md): style and crate pins; [ADR 0001 section 2.7.1](0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) rules 9 and 10, [section 2.7.2](0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5) (invariants on secrets) and [section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) (label registry style).
- [ADR 0004 section 13.1](0004-crate-graph.md#131-structure) (only `platform` (and its leaf `win32`) has platform `cfg`); [ADR 0008](0008-keystore-second-factor.md) (the second factor and the unlock modes).
- RFC 9106 Argon2 (§4 parameters, §5.3 test vector, §7.3-7.4): https://www.rfc-editor.org/rfc/rfc9106.html
- RFC 5869 HKDF (§2.2, §3.1): https://www.rfc-editor.org/rfc/rfc5869
- NIST SP 800-63B §5.1.1.2 (NFKC or NFKD for memorized secrets): https://pages.nist.gov/800-63-3/sp800-63b.html
- UAX #15 Unicode Normalization Forms (stability, §12.1 stabilized strings): https://www.unicode.org/reports/tr15/
- RustCrypto `argon2` 0.5.3 and `blake2` 0.10.6 sources; `unicode-normalization` 0.1.25: https://crates.io/crates/unicode-normalization
