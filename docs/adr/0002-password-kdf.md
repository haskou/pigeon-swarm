<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0002 — Password KDF (Argon2id), header limits, memory handling, normalization

- Status: **Accepted** (2026-10-22: PS-067 Done; amended by PS-107, see section 10)
- Date: 2026-10-22 · amended 2026-11-02 by card PS-913 (section 2.10, R7: the consequence of a rolled-back profile
  file for the persisted sessions, a residual row, signed by the user on 2026-11-03) · amended 2026-11-11 by card
  PS-951 (section 2.10, R7: fresh bytes in the first block of every plain ratchet message; the leak sentences leave) · amended 2026-11-14 by card PS-947 (section 2.10, R7: the harm sentence states the send-side and receive-side effects of a rolled-back contact list and their closers)
- Author: CE-PS067, reworked as CE-PS067-r2 after review SL-PS067, addendum PS-107 (CE-PS107) after review SL-PS067-r2
  (crypto-engineer) · Reviewer: security-lead
- Spec: `docs/architecture/v1-design.md` §3.3, §3.4, §9
- Inputs: spike S2 report, libsignal APIs §4 and §5 (studio-internal), security review of S2, ADR 0001 (style, crate pins)
- Evidence: spike code `spikes/s2-argon/` (studio-internal, throwaway; 19 tests green plus 2 measurement tests, a clippy proof and an
  OpenSSL oracle script; reproduce commands in section 8)
- Marked for security-lead review as **own constructions** (spec §9): the header-as-AAD rule (2.3), the
  combination `HKDF(pw_key ‖ factor)` with its labels, the desktop-only no-password mode and its per-wrap
  salt (2.6), the raise-on-unlock policy with advisory RAM checks and the floor re-wrap (2.4, 2.5).

## 1. Context

Spec §3.3 replaces scrypt with Argon2id for the local password: "floor of 256 MiB and t=3 on desktop.
Parameters in the header; raised on unlock if the machine allows it", combined with the hardware
factor as `HKDF-SHA256(pw_key ‖ factor)`, wrapping a random 256-bit root key with AES-256-GCM and AAD.
The spec leaves open everything that makes this safe to implement: how the password is normalized, which
header values a reader accepts, how memory is allocated and wiped, when parameters may be raised, the HKDF
labels, and the web floor. Several of these are frozen the day the first wrapped root key exists (the
normalization rule and the labels change the derived key; losing the password costs only a recovery from
the seed, spec §3.5, but a silent mismatch would look like a wrong password to every user).

Facts established by S2 and re-checked here against the sources in the cargo registry volume
(`argon2-0.5.3`, `blake2-0.10.6`) and by running code (section 8):

- `argon2` 0.5.3 (the version in libsignal's tree; 0.6.0 gives byte-identical output, S2) exposes
  `Argon2::hash_password_into_with_memory(pwd, salt, out, memory_blocks: impl AsMut<[Block]>)`. The
  one-shot `Argon2::hash_password_into` is `#[cfg(feature = "alloc")]` and does
  `vec![Block::default(); block_count]` (`src/lib.rs` l.226-231): infallible allocation, no wipe.
- **A refused allocation aborts the process.** Under `ulimit -v 1048576`, a 2 GiB one-shot call dies with
  SIGABRT, stderr `memory allocation of 2147483648 bytes failed` (test `one_shot_api_aborts_on_alloc_failure`).
  Under the same limit our `try_reserve_exact` path returns an error (test
  `try_reserve_exact_fails_instead_of_aborting`).
- **`try_reserve_exact` alone does not protect on Linux with overcommit.** In the Docker VM
  (`/proc/sys/vm/overcommit_memory = 1`, 3.9 GiB RAM) a first version of the spike requested
  `u32::MAX` KiB (4 TiB, what a crafted header can ask for): the reserve was *accepted*, the page-touching
  `resize` followed, and the test process was killed by **SIGKILL** (OOM killer), not by an error. The same
  SIGKILL hit a parallel run of several 256 MiB tests. So header caps and an explicit free-RAM check are not
  optional niceties; they are the only defence on such systems.
- `Params::new` accepts `m` from `8·p` KiB to `u32::MAX` KiB (4 TiB) and `p` up to 2^24-1
  (`src/params.rs` l.42-67); the library imposes no useful upper bound. `m` is silently rounded down to a
  multiple of `4·p` KiB (`block_count`, l.236).
- The `zeroize` feature wipes only the initial hash and block hashes (`src/lib.rs` l.322, l.501-504). The
  `blake2` 0.10.6 hasher that ingests the password and salt has no `zeroize` feature and no `Drop` code
  (grep: no match in `Cargo.toml` or `src/`), and `fill_blocks` keeps a 1 KiB stack array
  `let mut hash = [0u8; Block::SIZE]` (l.316) unwiped. These residues cannot be wiped from outside (2.7, R1).
- `argon2` 0.5.3 has no `parallel` feature: lanes are computed sequentially, so `p` costs the defender nothing
  extra and gives nothing back; it only has to match what the attacker must also compute.
- The `unicode-normalization` crate is not in libsignal's tree (S2 4.2 item 5 only quotes libsignal's *docs*
  that tell clients to trim and NFKD PINs); it is a new dependency of `crates/crypto`. Its iterators keep a
  `TinyVec<[(u8, char); 4]>` (`src/decompose.rs` l.35) and a `TinyVec<[char; 4]>` (`src/recompose.rs` l.30):
  inline for up to 4 entries, a plain heap `Vec` beyond that, never wiped. It also exports
  `char::is_public_assigned` (`src/lib.rs` l.93: assigned and not private-use, in `UNICODE_VERSION`).
- **Clippy cannot name `Argon2::default` or `Params::default`.** Both are trait-impl methods; in
  `clippy.toml` they produce "`argon2::Argon2::default` does not refer to a reachable function" and forbid
  nothing (proven by `lint_check.sh`). The types are forbidden instead (2.4).

## 2. Decision

### 2.1 Algorithm, parameters, crates

| Item | Value |
|---|---|
| Algorithm | **Argon2id**, version **0x13** (RFC 9106 §4: Argon2id when side channels matter) |
| Memory `m` | **256 MiB = 262144 KiB** (floor, desktop) |
| Passes `t` | **3** (floor) |
| Lanes `p` | **4**, fixed in v1 (RFC 9106 §4; a different `p` needs a new `alg` id) |
| Salt | **16 bytes** from the OS CSPRNG, new for every wrap (2.7) |
| Output | **32 bytes** = `pw_key` |
| Crate | RustCrypto `argon2` **=0.5.3**, `default-features = false, features = ["zeroize"]`; `Params` always built from the validated header, never `Params::default()` |
| Normalization crate | `unicode-normalization` **=0.1.25** (`UNICODE_VERSION` = 17.0.0, measured), `default-features = false, features = ["std"]` |

Crate rules (ADR 0001 style): exact pins (`=`) in `crates/crypto/Cargo.toml`; only `crates/crypto` depends
on them; `hkdf` 0.13.0, `sha2` 0.11.x, `zeroize` 1.x as in spec §3.13.5 rule 9. Do **not** enable
`argon2`'s `alloc` (removes the one-shot API from our own build; but note that `libsignal-account-keys`
requests default features, so Cargo's feature unification puts `alloc` back in the product graph, hence the
lint in 2.4), `std`, `rand`, `simple` or `password-hash`. Moving to 0.6.x is allowed later together with
libsignal; the known-answer vectors of 2.9 must pass unchanged.

### 2.2 The password: `Password` type and normalization

`Password` is the only way a password enters `crates/crypto`. Two constructors with one shared normalizer:
`Password::for_set(&str)` (creating or changing a password) and `Password::for_unlock(&str)` (typing an
existing one), both `-> Result<Password, PasswordError>`; no `Debug`, `Display`, `Clone`, `Serialize`, `PartialEq`; compile-fail
tests (`trybuild`, spec §3.4.3). Storage is a `Secret<[u8; 1024]>` (the heap block of spec §3.13.4, zeroed
first and wiped on drop) plus `len: usize`, filled in place through a **bounded writer** that refuses a write
that would pass 1024 bytes and never grows the block (no `String`, no `Vec`, so nothing is ever reallocated:
a realloc leaves an unwiped copy; test `password::tests` asserts the array type is exactly `[u8; 1024]`, that
a write to exactly 1024 bytes succeeds, that one more byte is refused without any partial write, and that the
heap block keeps its address). The normalizer of 2.2 writes each NFKC character with the writer and maps its
refusal to `PasswordError::TooLong`. The error type carries no character or length of the input.

**Amendment 2026-10-22 (PS-017 rework r2, producer decision M2; security-lead reviews).** The first text of this
paragraph said the storage is a `Zeroizing<String>` allocated once at 1024 bytes. That is replaced by the
fixed array above: a `String` can only promise "no reallocation" by discipline (any `push` past the capacity
silently reallocates and leaves an unwiped copy of the password), while the array cannot grow at all and its
writer returns an error instead. The test `normalization_limits` of 2.9 now asserts the exact capacity (1024)
of the array, not `capacity() == 1024` of a `String`. No normative value changes: the limits (input
at most 1024 bytes, normalized result 1 to 1024 bytes), the NFKC rule and the error type are as before.

**Decision: Unicode NFKC, nothing else.**

| Step | Rule |
|---|---|
| Input | A valid UTF-8 `&str`. Bytes from a platform API that are not valid UTF-8 are rejected, never converted lossily (U+FFFD substitution would make different inputs equal) |
| Normalize | NFKC (UAX #15), computed with a streaming iterator straight into the output buffer |
| Trim | **Never.** Leading/trailing/inner spaces and all case are part of the password |
| Length | Input ≤ 1024 bytes and normalized result 1 to 1024 bytes, else `PasswordError::{Empty, TooLong}`. **Never truncated.** (U+FDFA expands to 18 characters, so the output is bounded separately: test `normalization_limits`) |
| Control characters, NUL | Accepted as typed (they are bytes to Argon2). Strength policy is UX, not crypto |
| Unassigned code points | **`for_set` only**: any *input* code point for which `unicode_normalization::char::is_public_assigned` is false (unassigned, noncharacter or private-use in the pinned Unicode 17.0.0) gives `PasswordError::UnassignedCodePoint`, checked before normalizing (unassigned and noncharacters for normalization stability, private-use for portability: see "Stabilized strings" and "Private-use code points" below). **`for_unlock` never rejects on assignment**: NFKC leaves such a code point unchanged, the user just gets "wrong password". The error carries no character, position or length (test `set_rejects_unassigned_code_points_but_unlock_never_does`) |

Reasoning:

- **None (raw UTF-8 bytes) is rejected.** The same visible password is produced as different bytes by
  different input paths: precomposed vs combining accents (macOS and Linux IMEs, copy/paste from a
  password manager), Hangul jamo vs syllables, fullwidth forms from Japanese/Chinese IMEs left in
  fullwidth mode. The user sees "wrong password" with no way to diagnose it.
- **NFKC rather than NFC.** NFC fixes only canonical equivalence; NFKC also folds fullwidth/circled/ligature
  and non-breaking-space forms (U+00A0 and the U+2000 spaces become U+0020), which are exactly the IME
  accidents above. The cost is a negligible loss of distinguishable passwords (`ﬁ` equals `fi`). NIST SP
  800-63B §5.1.1.2 says verifiers "SHOULD apply the Normalization Process for Stabilized Strings using either
  the NFKC or NFKD" (https://pages.nist.gov/800-63-3/sp800-63b.html).
- **NFKC rather than NFKD.** Both partition strings into the same equivalence classes (NFKC(x) = NFKC(y) iff
  NFKD(x) = NFKD(y)), so they accept and reject exactly the same pairs; only the bytes fed to Argon2
  differ. NFKC is shorter and is what most platforms and PRECIS-based systems already produce. libsignal's
  NFKD note concerns PINs on a different system and gives no compatibility requirement.
- **No trimming.** Trimming is a silent edit of the secret: two passwords differing only in a trailing
  space would be equal, and a user who deliberately uses a space is locked out of his own choice. If the
  UI wants to warn about leading/trailing whitespace at creation it can, visibly (follow-up for UX).
- **No case folding, no confusable folding.** They shrink the password space and alias real passwords.
- **Stabilized strings.** Unicode guarantees that normalization of *assigned* characters never changes;
  a code point unassigned in Unicode 17.0.0 that later gets a decomposition would normalize differently
  after a crate bump, and the password would then look wrong. So **new passwords may not contain unassigned
  code points or noncharacters** (set/change check above). Every stored password
  therefore consists of code points that were assigned when it was set and are stable by Unicode's own
  policy. The check never runs at unlock: it would lock out nobody who could set the password, and a refusal
  there could not be told from a typo. What is left is residual R6 (the policy itself being broken by a
  crate bump), caught by the vectors of 2.9. The KDF `alg` id (2.3) names the pipeline, so changing the
  normalization form is a new id, never a silent change.
- **Private-use code points (U+E000-U+F8FF, planes 15 and 16) are rejected at set time for portability, not for
  normalization stability.** Normalization never changes a private-use code point (it has no decomposition and
  Unicode will never assign one), so stability is not the reason; the same `is_public_assigned` check simply
  covers them because it is a single test. The real reason: the meaning of a private-use code point is defined by
  the OS, the font or the vendor, so it **cannot be typed portably across operating systems and fonts**. Example:
  U+F8FF is the Apple logo on macOS and a missing-glyph box (or nothing) on Windows, Linux and most web fonts, and
  those systems offer no keyboard or IME path to enter it. A password set with it on one device would be
  unreproducible on the user's other devices and would look like "wrong password" there, with the seed
  (spec §3.5) as the only way back. The check is at set time only, for the same reason as above: at unlock a
  refusal could not be told from a typo, and `for_unlock` still accepts the code point unchanged.

Where the password goes next: `Password::as_bytes()` is crate-private, used only by the Argon2 wrapper of 2.4.

### 2.3 Header: format, reader limits, and what the AEAD covers

Canonical header, fixed 30 bytes, little-endian integers:

```
offset  size  field
0       1     alg      1 = "Argon2id v0x13 over the NFKC password of 2.2, 32-byte output"
1       1     version  0x13 (the Argon2 version number; a header whose version is not 0x13 is rejected)
2       4     m_kib    memory in KiB
6       4     t        passes
10      4     p        lanes
14      16    salt
```

The 30 bytes are the first part of the AAD of the AES-256-GCM wrap of the root key (spec §3.3). The wrap
format (card PS-021 and the keystore/wrap ADR) appends its own fields (format version, whether a password
and which factor kind are in use) to the AAD and owns the nonce; this ADR fixes only the header bytes.

**The header cannot be authenticated before it is used**: its AAD check needs the key that its own
parameters derive. So the reader validates the header *before any allocation or Argon2 work*, with a
strict window (this is the DoS and downgrade defence; test `header_window_and_encoding`):

| Field | Accept | Reject with |
|---|---|---|
| `alg` | exactly 1 | `Alg` |
| `version` | exactly 0x13 | `Version` |
| `m_kib` | `262144 ≤ m ≤ 1048576` (256 MiB to **1 GiB**) **and** a multiple of 65536 (64 MiB) | `MemoryBelowFloor` / `MemoryAboveCap` / `MemoryNotStep` |
| `t` | exactly **3** | `TimeNotFixed` |
| `p` | exactly **4** | `LanesNotFixed` |
| length | exactly 30 bytes | `Length` |

- **Floor = spec floor.** On desktop a header with `m < 256 MiB` or `t < 3` is refused. There is no lower
  bound below the spec floor (S2's "64 MiB" proposal is dropped; 64 MiB is RFC 9106's second recommended
  option, which spec §3.3 explicitly exceeds). The reader does not "repair" a header and never derives with
  weaker parameters than the header states.
- **Amendment 2026-11-10 (CI-fit milestone; security-lead ruling SL-CIDEC, user delegated 2026-11-10: SL
  pick).** One second parameter tuple exists, for tests only: `m = 65536` KiB (64 MiB), `t = 1`, `p = 4`, with
  `alg` 1, `version` 0x13 and the same 30-byte layout. It is written and accepted only by the test-cost policy
  of `pigeon-crypto`, which is compiled only under the `test-support` feature and has no runtime selector: no
  environment variable, configuration value, command-line flag, `Default`, `Deserialize` or `FromStr`. The
  product reader of this section is unchanged. Its window stays `m` from 256 MiB to 1 GiB in 64 MiB steps,
  `t = 3`, `p = 4`, so it refuses a test-cost header with `MemoryBelowFloor` before any allocation or Argon2
  work, and the statement "there is no lower bound below the spec floor" holds for every product build. The
  test tuple is not a lower bound of the product window: it is the window of a separate policy that no product
  artifact contains (product-artifact-check `check` and its markers). Argon2id at the test tuple is real
  Argon2id (same crate, same `alg`, same normalization), not fake cryptography. Tests that pin a production
  property run at the production tuple: the known-answer vectors of 2.9, the window and floor refusals of this
  section, the raise of 2.5, the rewrap and upgrade paths, the slot semantics of 2.6, and one end-to-end open
  per crate. Binaries started by tests (`pigeon-cli`, `pigeon-node`) always run at the production tuple. A
  product-build test asserts that the product reader refuses the test-cost header.
- **Upper cap 1 GiB, `t` fixed at 3.** RFC 9106 §4 first option is 2 GiB; 1 GiB is the largest the policy
  of 2.5 can ever write in v1 (the ladder is 64 MiB steps; v1 never raises `t`, so it only ever writes
  `t = 3`). **Reader window = the set of values a v1 writer can produce on some machine**: `m` in 64 MiB
  steps from 256 MiB to 1 GiB, `t = 3`, `p = 4`. (The per-machine rule `m ≤ total RAM / 8` of 2.5 is a
  writer rule; the reader cannot know which machine wrote the file.) An earlier draft accepted `t` 3 to 6
  while never writing it; that was attack surface for nothing and is removed. A later `t` is a new `alg`
  id. Worst case a crafted header costs one derivation at 1 GiB, t=3 (measured 1.25-1.36 s in release) and
  1 GiB of RAM, and 2.4 step 2 still asks first when that RAM is not available. A local attacker who can
  write the header can also delete the file, so this is bounding damage, not preventing denial of service.
- **`m` multiple of 64 MiB.** `argon2` rounds `m` down to a multiple of `4·p` KiB without telling; a canonical
  step makes the header value exactly the memory used.
- **`p` fixed at 4.** `p` changes the output but not the attacker's memory cost; the defender gains nothing
  from other values in v1, so the window is a single value. A different `p` is a new `alg` id.
- **Downgrade by editing the header** (lower `m` or `t` within the window): the Argon2 output changes and the
  header is part of the AAD, so GCM verification fails; the only effect is a failed unlock. Restoring an
  older complete file (header and wrap that were once valid) is not detectable without a monotonic counter
  and is out of scope: an attacker who can write the key file also has the old blob (accepted, R7).

### 2.4 Mandatory derivation sequence

All Argon2 calls in the product go through **one function** in `crates/crypto` (`kdf::pw_key`). It must do,
in this order (`derive_pw_key` / `argon_raw` / `alloc_blocks` in `spikes/s2-argon/src/lib.rs` are the
reference; every step has a test there):

1. **Validate the header** (2.3). Any error stops here.
2. **Free-RAM check, advisory at unlock**: `MemoryProbe` gives `Option<MemInfo { available, total }>`. With
   policy `RamPolicy::Checked` (the default), if the probe is known and
   `available < m_kib·1024 + 256 MiB` return `NotEnoughMemory { needed, available }` **without allocating**
   (test `derive_rejects_bad_header_before_allocating_and_checks_ram`). This error is **advisory and
   retryable** (`KdfError::is_retryable`), never a final refusal: the UI offers **Retry** (probe again after
   the user closed applications; test `unlock_headroom_is_advisory_with_retry_path`) and **Try anyway**,
   which calls the same function with `RamPolicy::Proceed`: the probe reading is ignored and only the
   fallible allocation of step 3 can still fail (`AllocFailed`, also retryable). **`Proceed` rules:**
   (a) *per attempt*: it covers exactly one call of `kdf::pw_key`; the next unlock attempt starts again with
   `Checked`, also after a successful one; (b) *user-initiated*: only an explicit user action on the dialog of
   this very error (a click or key press on Try anyway) may select it; (c) *never persisted*: no setting, config
   value, flag in the wrap, environment variable or "don't ask again" / "always try" option exists, and none may
   be added without a new ADR; (d) *never chosen by code*: no automatic retry with `Proceed` after Retry or
   `AllocFailed`, no fallback, and every non-interactive caller (the raise of 2.5, password change, re-wraps,
   tests of other modules) passes `Checked`. If the probe is unknown
   (`None`) unlock proceeds without any question; only *upgrades* fail closed (2.5). The error never
   lowers the parameters and never retries with a smaller `m`. Header errors (step 1) are final in every
   policy. Rationale: the probe is a lower bound that can read low (page cache, compression, a container
   limit read late) and the raised `m` was chosen on an earlier reading; an unlock must not be refused for
   good on that evidence. The last resort when memory is really not there is 2.5's floor re-wrap, which
   needs one successful unlock, and then the seed (spec §3.5).
3. **Allocate the working matrix ourselves, fallibly**: `Vec::<argon2::Block>::new()`,
   `try_reserve_exact(params.block_count())` mapped to `AllocFailed`, then `resize(n, Block::default())` (the
   `resize` touches every page, so a RAM shortage appears here and not in the middle of hashing), wrapped in
   `Zeroizing<Vec<Block>>`. Never `vec![Block::default(); n]`.
4. **Call `Argon2::new(Argon2id, V0x13, params).hash_password_into_with_memory(pwd, salt, &mut out, &mut mem[..])`**
   with `out: Zeroizing<[u8; 32]>`. This is the only permitted entry point. `hash_password_into`,
   `fill_memory`, the `PasswordHasher` / `PasswordVerifier` / PHC-string API, `Argon2::default()` and
   `Params::default()` are forbidden in product code.
5. **Wipe**: `mem` drops at the end of the function; `Zeroizing<Vec<Block>>` zeroizes every element and the
   whole spare capacity before freeing (`Block: Zeroize` with the feature; test
   `own_buffer_matches_one_shot_and_is_wiped` checks the full capacity is zero and the result equals the
   one-shot call). The `Password` buffer is wiped by its owner right after the call returns.
6. Return `pw_key` only as `Zeroizing<[u8; 32]>`.

Enforcement: a workspace `clippy.toml`, run by `just ci` with `-D warnings`. The tested content is
`spikes/s2-argon/clippy.toml`:

- `disallowed-methods` (5 entries): `argon2::Argon2::hash_password_into`, `argon2::Argon2::fill_memory`,
  `password_hash::PasswordHasher::hash_password`, `password_hash::PasswordHasher::hash_password_customized`,
  `password_hash::PasswordVerifier::verify_password` (a blanket impl over `PasswordHasher`: it re-derives
  with an unwiped matrix and parses an untrusted PHC string).
- `disallowed-types` (3 entries): `argon2::Argon2`, `argon2::Params`, `argon2::ParamsBuilder`. This is how
  `Argon2::default()` and `Params::default()` are forbidden: clippy resolves a method by the path of the
  callee, and for a trait impl that path is not nameable (section 1), so a `disallowed-methods` entry would
  be a dead line that only emits a warning. Forbidding the *types* outside the one `kdf` module catches the
  default constructors, `ParamsBuilder::new().build()` (library defaults) and any other way to get a hasher
  with silent parameters. The `kdf` module carries the only `#[allow(clippy::disallowed_types)]` (and no
  other module may allow it, in any form: `allow`, `expect`, crate-level `#![allow(...)]` / `#![expect(...)]`
  and `[lints]` tables are all caught by the CI grep of follow-up 1).
- `lint_check.sh` proves it on the pinned toolchain: library and tests clean under `-D warnings`; the
  negative control `examples/forbidden_calls.rs` fires 5 `disallowed_methods` errors, one per method path;
  `examples/forbidden_defaults.rs` fires 3 `disallowed_types` errors, one per entry:
  `argon2::Argon2::default()`, `argon2::Params::default()` and `argon2::ParamsBuilder::new()` (the script
  fails on any other count); and any `clippy.toml` warning fails the script (a path that resolves to
  nothing would otherwise forbid nothing silently).
- Cargo's feature unification puts `alloc`, `password-hash` and `rand` back into the product graph via
  `libsignal-account-keys` (default features), so these entries are a real, not hypothetical, guard.

`clippy.toml` is a shared file, so writing it is a follow-up for the card that owns it, not done here.

Measured cost of the own-buffer path (release build, Docker VM on Apple silicon, 4 vCPU, `MemAvailable`
3238 MiB, noisy, 3 repetitions):

| m | t | p | Argon2 total (own buffer) | allocate + touch | allocate + touch + wipe + free |
|---|---|---|---|---|---|
| 256 MiB | 3 | 4 | 0.29 - 0.36 s | 4 - 8 ms | 11 - 16 ms |
| 512 MiB | 3 | 4 | 0.60 - 0.77 s | 8 - 28 ms | 21 - 60 ms |
| 1 GiB | 3 | 4 | 1.25 - 1.36 s | 16 - 100 ms | 40 - 199 ms |

The one-shot call is within noise of the own-buffer path (0.28-0.31 s at 256 MiB), so the mandatory
sequence costs nothing measurable. (Re-run during the rework while two other builds loaded the VM: 256 MiB
0.50-0.69 s own-buffer vs 0.47-0.54 s one-shot, same ordering, much noisier; the table above is the quiet run.)

### 2.5 Raising the parameters on unlock

Spec: "raised on unlock if the machine allows it". Policy (pure function `plan_upgrade`, test
`upgrade_policy`):

1. Only after a **successful** unlock (the root key was unwrapped), and only inside the same unlock call, so
   the `Password` is not kept alive for a background task. At most one attempt per process start; no retry loop.
2. Only `m` is raised (RFC 9106 §7.3-7.4: for a time-bounded defender, memory buys more attacker cost than
   passes). `t` stays at 3 and `p` at 4. **The policy never lowers parameters by itself**: new `m ≥` old `m`
   and both inside the window of 2.3. The only way down is the explicit user action below.
3. Candidate `m'` = the largest multiple of 64 MiB in `(m, cap]` such that **all** of:
   - **total RAM**: `m' ≤ total / 8` (and `cap = 1 GiB`). A raised `m` must leave the machine able to
     unlock it later with the 256 MiB headroom of 2.4 even when it is busy: a 4 GiB machine stops at 512 MiB,
     an 8 GiB machine reaches 1 GiB, a 2 GiB machine (`total / 8` = 256 MiB) is never raised (test
     `upgrade_is_capped_by_total_ram_over_eight`). `total` is physical RAM, clamped by a container limit;
   - time: `last_kdf_time · m'/m ≤ unlock budget` (default **1000 ms**, a value in the validated config file,
     allowed range 250-3000 ms; `last_kdf_time` is the monotonic time of the Argon2 call just performed,
     excluding user typing);
   - **free RAM**: `available ≥ 2·m' + 1 GiB` (the matrix plus an equal margin for estimation error
     and page-cache/compression pressure, plus 1 GiB for everything else). The probe unknown
     (`None`, e.g. web) means **no upgrade**.
4. `available` is read *again* right before the second derivation, after the first matrix was wiped and
   freed; the two matrices never exist at the same time.
5. Re-wrap: new random salt, new `m'`, derive, wrap the root key with a fresh nonce, check the new blob
   decrypts in memory with the same key, then replace the stored blob atomically (write temp, fsync, rename).
   A failure at any step leaves the old blob untouched and is not an unlock failure.

**Explicit re-wrap at the spec floor** (the lockout escape; test `raised_parameters_cannot_lock_the_user_out`).
A user action ("Reduce memory use", advanced settings), offered only after a successful unlock and never
triggered by the product: re-wrap with `floor_rewrap_header`: `m` = 256 MiB, `t` = 3, `p` = 4, a fresh
salt and nonce, same atomic replace as step 5. Never below the spec floor, so it cannot create a weaker
header than any other writer. The wrap records a `pinned` flag (a bit of PS-021's wrap format, covered by
its AAD) so that step 3 does not raise the parameters again at the next unlock; the user clears it with an
explicit "Strengthen now" action, which runs step 3 once. `plan_upgrade(…, pinned = true)` returns no upgrade.
**`pinned` is read only from the authenticated wrap**: the value passed to `plan_upgrade` is the one parsed from
the AAD of a wrap whose AES-GCM tag has just verified, in the same unlock call (step 1). It is never read from
a separate file, setting, config value, environment variable or the cleartext header before the tag verified,
and an absent or malformed flag makes the wrap unreadable; it is never defaulted. Otherwise whoever can edit
that side channel could clear it (and re-open the lockout of R8) or set it (and keep the user at a weaker `m`
for good). Every re-wrap (this step, 2.7 password change) carries the authenticated value into the new wrap
unchanged; only the user's explicit "Reduce memory use" and "Strengthen now" actions change it.

`MemoryProbe` is a port (trait) implemented in `crates/platform`; `crates/crypto` only receives
`Option<MemInfo { available, total }>` (keeps the platform `cfg` out of crypto, spec §2.2). Contract for
implementations: `available` is a **lower bound** of the memory a process can take right now without swapping
or being killed; `total` is physical RAM, or the container limit when that is smaller. Linux
`/proc/meminfo` `MemAvailable` clamped by the cgroup v2 limit (`memory.max` − `memory.current`, a container or
flatpak limit is invisible to `MemAvailable`; the spike's `linux_mem_info` does exactly this and read
3238 MiB in the VM), macOS the free + inactive + purgeable pages, Windows `ullAvailPhys` of
`GlobalMemoryStatusEx` (`ullAvailPhys`, `ullTotalPhys`). Never report total RAM as `available`. The Linux
spike reads `MemTotal` clamped by `memory.max` for `total`. The exact calls are the platform card's decision.

Worked examples (all in `upgrade_is_capped_by_total_ram_over_eight`). A 256 MiB derivation of about 0.3 s on
a 16 GiB machine with 10 GiB free is raised to **832 MiB** (the time budget allows 853 MiB, `total / 8`
allows 2 GiB, the RAM rule allows 4.5 GiB, the 64 MiB ladder gives 832 MiB); the next unlock then costs about
1.0 s. The Docker VM of the measurements (3.9 GiB total, 3238 MiB available, 0.3 s) would be raised only to
**448 MiB**: `total / 8` = 489 MiB rounds down to 7 steps. The first draft, with no total-RAM rule, would
have raised it to 832 MiB.

### 2.6 Combining password and hardware factor (HKDF labels)

Spec §3.3 "Combination: HKDF-SHA256(pw_key ‖ factor)", frozen as:

```
IKM   = pw_key (32 B) ‖ factor (32 B)      fixed order, fixed lengths, no separators
salt  = none                                (hkdf crate: Hkdf::<Sha256>::new(None, ikm); RFC 5869 §2.2: 32 zero bytes)
info  = "pigeon.unlock.v1"                  16 ASCII bytes, no NUL, no length prefix
L     = 32
wrap_key = HKDF-Expand(HKDF-Extract(salt, IKM), info, 32)        RFC 5869, SHA-256
```

| Label (`info`) | IKM | Use |
|---|---|---|
| `pigeon.unlock.v1` | `pw_key ‖ factor`, 64 B | AES-256-GCM key that wraps the root key, password **and** factor |
| `pigeon.unlock.nopw.v1` | `factor`, 32 B, HKDF salt = the 16-byte per-wrap salt below | same, **desktop with user presence only (ADR 0008 §2.5 D3)**, without password (spec §3.3 "without it, the keychain factor is enough to unlock") |
| `pigeon.unlock.pwonly.v1` | `pw_key`, 32 B, no salt | **[PS-210]** same, **password only** (tier T2, factor kind `none` 0x20, ADR 0008 §2.3 rule 6 and §2.9): its own label and IKM length, so it never equals `pigeon.unlock.v1` over a zero factor; `pw_key` is new for every wrap because its Argon2 salt is (2.7) |

Rules:

- The factor port returns **exactly 32 bytes** (a hardware-backed PRF output over a fixed per-install input).
  **[PS-210]** Narrowed by ADR 0008 §2.1 and §2.8 rule 3: the per-install secret is the hardware key (or the T1
  value), and the input is a constant **per kind**, the same on every install, recomputed by `crypto` at every
  use; the factor is still unique per install because the key is. The 32 bytes are
  `HKDF-SHA256(raw output, pigeon.factor.<kind>.v1)` computed in `crypto` (ADR 0008 §2.8 rule 1).
  With both inputs fixed-length, plain concatenation is unambiguous; any other length needs a new label
  with length prefixes (a keystore-ADR requirement).
- Labels follow the registry style of spec §3.13.10: `pigeon.<purpose>[.<mode>].v<N>`, a label's definition never
  changes, a new derivation adds a row. They are independent from the labels of spec §3.13.2.
- **`pigeon.unlock.v1` has no HKDF salt**: both IKM parts are uniform 32-byte secrets with at least as much
  entropy as the output (RFC 5869 §3.1); domain separation is `info`'s job, and `pw_key` already differs per
  wrap because the Argon2 salt is new for every wrap (2.7).
- **`pigeon.unlock.nopw.v1` has a random per-wrap HKDF salt.** Decision (review SL-PS067, finding 4): the
  factor is the same for the life of the install, so with no salt the wrap key would be *identical for every
  wrap*: every password removal/re-add, every re-wrap and every backup of an older blob would share one
  AES-GCM key, and one leaked wrap key would open all of them. Fix: `salt` = 16 bytes from the OS CSPRNG
  (**[PS-235]** hedged per ADR 0013 §3.3 row 5: HKDF over fresh OS bytes and the hedge key `HK`, bound to the wrap's
  preamble; fresh per wrap whenever the generator works),
  **new for every wrap**, stored in the blob next to the mode and covered by the blob's AAD, used as the HKDF
  salt: `wrap_key = HKDF-Expand(HKDF-Extract(salt, factor), "pigeon.unlock.nopw.v1", 32)`. Every wrap then
  encrypts exactly once under its own key, which also makes the 96-bit GCM nonce collision question moot;
  PS-021 still draws a fresh random nonce per wrap (**[PS-235]** hedged per ADR 0013 §3.3 row 6 and bound to the root
  key and the full AAD, so a constant generator can repeat a nonce only with the same plaintext and AAD). A salt was chosen over "random nonce only" because the
  nonce does not change the key. This changes vector D (2.9); no blob has ever been written, so the label
  keeps its name (this ADR was still Proposed then; now that it is Accepted a label's definition never changes).
- **The no-password mode is desktop-only: a platform capability, not a UI choice.** **[PS-226]** It is narrower
  than "desktop": user decision D3 (2026-10-23, ADR 0008 §2.5 D3, §2.9) allows it only where user presence is
  enforced by the hardware key (not on Linux, not on mobile, not on the web). The platform adapter
  reports `password_optional` (true on desktop, false on web; `crates/crypto` has no `cfg`, spec §2.2). The
  **writer** refuses to produce a `nopw` blob and the **reader** refuses to accept one when the capability is
  false, *before* touching the factor, HKDF or the AEAD (`ModeNotAllowed`); both go through the same
  function (`check_mode`, test `nopw_mode_is_desktop_only`, and `wrap_key_no_password` fails on web).
  **[PS-210]** `check_mode` takes the pair (mode, kind) of ADR 0008 §2.9: password and factor with kinds
  `0x01`-`0x04` and `0x10`; no password with `0x01`, `0x02` and `0x03` only when the adapter of the wrap's kind
  reports "presence enforced" (asked from that adapter before its factor call, never from the caller); password
  only (`pigeon.unlock.pwonly.v1`) with `0x20` only, and `0x20` with no other mode. The writer runs it before any
  derivation and again inside the function that seals the wrap.
  Reason: spec §3.3 makes the password optional on desktop only, and on web the second factor is a
  non-extractable WebCrypto key or passkey PRF that any script of the origin can use, so a factor-only
  wrap there would be unlocked by whoever can run code in the page; the password must be the secret. A blob
  carrying the `nopw` mode that reaches a web reader (copied profile, sync bug, tampering) is therefore
  rejected, not decrypted. The blob-level reader test (a web reader fed a `nopw` blob returns
  `ModeNotAllowed` and calls no HKDF) belongs to PS-021, which owns the wrap format (follow-up 2).
- Mode confusion is harmless: the two modes use different IKM lengths, labels and salts, hence different
  keys, so switching the mode in a stored blob only makes GCM fail. The wrap format still puts the mode in
  the AAD, and the capability check above runs on the mode read from the blob before any derivation.
- `pw_key`, the 64-byte IKM buffer and `wrap_key` are `Zeroizing`. State wiping inside `hkdf`/`hmac` is
  best effort exactly as in spec §3.13.5 rule 10 (not re-verified here).
- A weak-but-present factor does not weaken `pw_key`, and a leaked `pw_key` does not give the factor; both are
  needed. This is an own construction (spec §9) and is flagged for security-lead review.

### 2.7 Salt, fresh values, password change

- Salt: 16 bytes from the OS CSPRNG (`getrandom`), **generated for every wrap**: first creation, password
  change, and parameter upgrade. Never derived from the password or reused. **[PS-235]** Drawn through ADR 0013:
  the aborting draw path (§3.6) and the hedged derivation of row 5 with `HK` (§3.2); the nonce of the same wrap is
  row 6. Lengths, layout and vectors are unchanged; ADR 0013 §6 R4 states what a constant generator still repeats.
- Changing the password (spec: "only re-wraps the root key"): derive with the new `Password`, new
  salt, header params = current params (never below the floor), new nonce, same atomic replace as 2.5 step 5.
  The old password is wiped by its owner as soon as the old blob is unwrapped.
- Removing the password (**desktop only**, 2.6) rewraps under `pigeon.unlock.nopw.v1` with a new 16-byte
  salt and nonce; adding one rewraps under `pigeon.unlock.v1` with the floor parameters. Both are explicit
  user actions. On web neither exists: the password is mandatory.
- Setting or changing a password goes through `Password::for_set` (2.2): unassigned code points are
  rejected there and only there.

### 2.8 Web

The spec states the 256 MiB / t=3 floor for **desktop** only and gives no web value. Browser limits (per-tab
memory, `memory.grow` failing in a wasm32 Worker, mobile Safari) are not measured in this card, and the
threat model that decides what the web may promise is PS-072 (`docs/security/web-threat-model.md`, M4); wasm
timings are PS-069. Decision:

- The **web floor is decided in M4** by PS-072 with PS-069's wasm measurements, by an addendum to this ADR.
  Until that addendum exists, **the web build uses the desktop floor and the same header window**; it never
  falls back to lower parameters. If the allocation fails (`try_reserve_exact` returns an error in wasm when
  `memory.grow` fails), the web unlock/creation fails with a clear error. No web value below 256 MiB may be
  written or accepted without that addendum.
- The web `MemoryProbe` returns `None` (browsers do not expose free memory reliably), so the web never
  auto-raises parameters (2.5).
- **Web: a password is mandatory and `pigeon.unlock.nopw.v1` does not exist** (2.6): web never writes such a
  blob and its reader rejects one. **[PS-226]** The same holds on mobile and Linux; where the mode exists it needs
  user presence (ADR 0008 §2.5 D3).
- wasm linear memory only grows: a 256 MiB matrix, although zeroized and dropped, stays committed to that
  Worker. Recommendation for PS-072: derive the password key in a short-lived dedicated Worker and terminate
  it afterwards (or accept the footprint). Also the passkey-PRF / WebCrypto factor lives in PS-072's scope.
- **Gap to report:** PS-072's acceptance criteria (tasks.yaml) do not mention the KDF floor. The producer
  should add one ("web floor for Argon2id decided and written as addendum to ADR 0002") or move it to
  PS-069.

### 2.9 Known-answer vectors (normative)

Computed **outside this code base** in Python 3 (`spikes/s2-argon/kat.py`): Argon2id v0x13 by the reference C
implementation through `argon2-cffi` 25.1.0 (`hash_secret_raw`, type ID, version 19), HKDF per RFC 5869
over `hmac`/`hashlib` (asserted against RFC 5869 A.1), NFKC by `unicodedata` (Unicode 17.0.0). **Every
vector below was then re-derived by a second, independent oracle**, OpenSSL 3.6.3 on the host
(`openssl kdf ARGON2ID`, `openssl kdf HKDF`; `spikes/s2-argon/openssl_check.sh`, 16 of 16 match, and a
tampered `kat.out` makes it fail). Normalization is outside OpenSSL's scope and stays Python plus the Rust
test. Confirmed equal
to the output of `argon2` 0.5.3 + `hkdf` 0.13.0 + `sha2` 0.11.1 + `unicode-normalization` 0.1.25 (Unicode
17.0.0) through the spike's own wrapper (tests `kat_small_params_and_wrap_key`,
`kat_floor_256mib_t3_p4_through_derive_pw_key`, `raised_parameters_cannot_lock_the_user_out` (512 MiB),
`nopw_label_vector_salt_and_label_separation`,
`normalization_matches_python_nfkc_and_never_trims`). The Rust Argon2 path is additionally checked against
the RFC 9106 §5.3 Argon2id vector, which exercises secret and associated data, through our allocation helper
(test `rfc9106_argon2id_vector_with_own_buffer`, tag `0d640df5...e659`). These are test inputs, **not
passwords**.

Common inputs: `salt = 00 01 02 ... 0f` (16 B), `factor = 20 21 ... 3f` (32 B, bytes 32 to 63).

Vector A (ASCII), password `correct horse battery staple`, NFKC bytes identical to input:

```
m=256 MiB t=3 p=4  pw_key    446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db
                   wrap_key  c850f3f8b5aad196e2d5fdebd1f05b4b7631e6d40591478013670bb134b08a9c   (pigeon.unlock.v1)
m=1 MiB   t=3 p=4  pw_key    00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19    (below the header floor; fast test only)
                   wrap_key  04476a4003f0608ccc2f9bbb129bbcb346590c9bc02a2c8568f1d7b0e75f48ea
m=512 MiB t=3 p=4  pw_key    d66c294b52a80eb1e501c6639a45d012cdfa843dda98d9e97173868cef8876b4    (a raised header; lockout test)
                   wrap_key  c43a96a78304f40ae2a953920ea0ff65c86bf33cf0240ec98044dcb11aee7c1a
```

Vector B (normalization): input `P`, U+FF41, `ss`, U+2460, space, U+FB01, space, `e`, U+0301, space, U+212B, space,
U+1112 U+1161 U+11AB, i.e. UTF-8
`50efbd817373e291a020efac812065cc8120e284ab20e18492e185a1e186ab`; NFKC UTF-8
`506173733120666920c3a920c38520ed959c` (`Pass1 fi é Å 한`):

```
m=256 MiB t=3 p=4  pw_key    964675743135cbb31628477380e6eae108829306f280bac911df2fa8db3666d4
                   wrap_key  20890d0f45c5eb000c45aefe3ca2a5108a5a5cd7e3b2fe032a9585f7421db520
m=1 MiB   t=3 p=4  pw_key    df5ae356d4ac1b56031791ade8a881c8003479687b74409b197219d4abe20cc6
                   wrap_key  8b9235b73343700fa54f4873ad8964c0bb05b58f42579c16bf813a2b1773135a
```

Vector C (no trimming), password `"  lead and trail  "` (two spaces each side, bytes unchanged by NFKC):

```
m=256 MiB t=3 p=4  pw_key    e5610ce1be58e969a0ea54ac1dcb9f71c04b65faa097e6eeb0d5ee84ae6cd579
                   wrap_key  935e28c40a10903808002073ce7f3694fd051075029c7030eed1ed0dfda79ddf
m=1 MiB   t=3 p=4  pw_key    229adb21300ba3afa0c24d00f310ff9394524ff4fd45769bb666ab721d3e89b9
                   wrap_key  a562357b75e2912afa61a4d8fd41b3bbeca14574c11096783e67d98b8e4fcb86
```

Vector D (factor only, desktop; `pigeon.unlock.nopw.v1`, IKM = the 32 factor bytes, HKDF salt = the per-wrap
16-byte salt; **changed from the first draft** `783dd15d…9ad4`, which had no salt):

```
D   salt = 00 01 ... 0f      wrap_key  427ff5899be51eb82770897e250ba2eaf63882e768d30996e9b96fed964659a0
D2  salt = a5 × 16           wrap_key  41043c4e1c5fb7de7267f0151433bac165a1833d01353e6f16e87fcd625e0d5d
```

Vectors A, B and C are unchanged by the rework (their wrap key has no HKDF salt) and were re-verified; only D
changed. D2 exists so that the salt dependence is itself a known answer.

`crates/crypto` must contain A, B, C, D, D2 as a unit test with real Argon2/HKDF (no mocks) and the
normalization properties of 2.2 (NFKC equals Python's on B; `é` precomposed equals `e`+U+0301; case
significant; empty and 1025 bytes rejected; 1024 accepted; 40 × U+FDFA rejected; capacity stays 1024;
`for_set` rejects U+0378, U+E000, U+FFFF, U+10FFFF and U+E0080 while `for_unlock` accepts them unchanged).
The test must pass unchanged on every `argon2`, `unicode-normalization`, `hkdf` bump.

### 2.10 Memory hygiene summary and accepted risks

Required: `Password`, `pw_key`, the 64-byte IKM, `wrap_key` and the Argon2 matrix are `Zeroizing` from the
line they are created and are never moved into a non-zeroizing container; no `Debug`/`Display`; no logging
of any parameter derived from them beyond the header fields (which are not secret).

Accepted risks (each is to be repeated in the threat model, spec §9):

- **R1 residues inside the libraries that we cannot wipe.** Complete list:
  1. `blake2` 0.10.6 (no wipe support): the hasher state that ingested password and salt.
  2. The 1 KiB `hash` array in `fill_blocks` and compression temporaries: matrix-derived bytes on the stack.
  3. **`unicode-normalization` stack state**: the inline `TinyVec` storage of the decomposition and
     recomposition iterators (up to 4 entries each) holds password characters on the stack until the frame
     is reused.
  4. **`unicode-normalization` heap spill**: when a normalization segment (a base character plus its
     combining marks, or a compatibility expansion) exceeds 4 entries, the `TinyVec` moves to a heap `Vec`
     that is freed without wiping and that holds characters of the password in decomposed form. The
     expansion is large for few characters: U+FDFA gives 18 characters (4 heap allocations measured), a
     base letter with 5 combining marks gives a 6-entry segment (2 allocations). Ordinary text makes
     exactly one allocation, our own 1024-byte output (test
     `normalization_heap_spill_is_measurable_and_confined_to_long_segments`, per-thread counting allocator:
     ASCII 1, accents/ligature 1, base + 5 marks 2, U+FDFA 4). Only the affected segment spills, not the
     whole password; the freed block stays in the process heap until reused. We do not hand-write NFKC
     to avoid this (no hand-rolled primitives, and a custom normalizer is a worse risk than the residue).
  A heuristic probe (test `stack_residue_probe`, release build, 512 KiB below the caller after a derivation,
  marker of 32 bytes) found 0 stack copies; this is not proof of absence, and **no equivalent probe of the heap
  residues of items 1 and 4 exists**. Mitigation is process hardening (spec §3.4.4: dumps off, minimal
  lifetime), not code. Revisit if `argon2`, `blake2` or `unicode-normalization` gain wiping.
- **R2 the 256 MiB matrix cannot be `mlock`ed under default limits.** Typical `RLIMIT_MEMLOCK` (Linux,
  a few MiB), the Windows working-set quota for `VirtualLock`, and macOS limits are all far below 256 MiB-1 GiB,
  and raising them needs privileges the app must not require (the Docker VM reports `unlimited`, which
  is not representative; host limits were not measured here). The matrix can be swapped out during its
  0.3-1.4 s life. Impact: the matrix lets an attacker compute `pw_key` (not the password); with the hardware
  factor present, `pw_key` alone does not unlock. `mlock` **is** feasible and required where it exists for the small secrets
  (`Password` 1 KiB, `pw_key`, `wrap_key`, root key). User documentation should recommend OS disk encryption
  with encrypted swap.
- **R3 UI text.** The typed text exists in the UI layer before `Password::for_set` / `for_unlock` (Dioxus input signal); same
  follow-up as ADR 0001 (clear the field after submit).
- **R4 wasm linear memory** (2.8).
- **R5 Linux overcommit/OOM**: the RAM check is advisory (a race with other processes); the OOM killer can
  still kill the process. Header caps and the 256 MiB headroom make it unlikely, not impossible.
- **R6 Unicode table drift** (2.2). New passwords cannot contain code points unassigned in the pinned
  Unicode version, which removes the realistic case; what remains is Unicode's stability policy being broken
  by a crate bump (unlikely, and the vectors of 2.9 would fail) or a password created by a build with an
  older table. If a normalization mismatch did happen, the user sees "wrong password" and **can recover only
  from the seed (spec §3.5), which the user may have lost**; with neither the old table nor the seed the
  account is gone. The wording "recoverable via the seed" of the first draft overstated this.
- **R8 parameter lockout.** A header raised on one reading of the machine can meet a smaller one later
  (VM resized, container limit, other applications). Mitigations: raise capped at total RAM / 8 (2.5),
  headroom advisory with Retry and Try anyway (2.4), explicit floor re-wrap after one successful unlock
  (2.5). If the allocation really cannot succeed, the last resort is the seed (spec §3.5), not a silent
  weaker derivation.
- **R7 file rollback** to an older valid blob (2.3).
  **Residual row added 2026-11-02 (card PS-913, from the review SL-PS484 of card PS-484). Signed by the user, 2026-11-03: delegated to the safest option on security-lead review SL-ASK-M11.** The profile file also holds the persisted session records (one row per device address, spec §3.11.5), so restoring an old copy of the profile file rolls every ratchet back to the state of that
  copy. A later send then encrypts under a message key that an earlier send already used.
  Cost, read by SL-PS913 in the pinned libsignal (`b2a5c30`, `double_ratchet.rs`, `triple_ratchet.rs`): the message cipher is AES-256-CBC with an HMAC, the key and the IV both taken from the message key. Every plain ratchet message (every message of the responder, and every message of the initiator after it decrypted a reply) carries 11 fresh bytes in its first AES block (padding version 2, spec §3.11.2; ADR 0013 row 31, card PS-951), and a session-starting message carries 10 fresh bytes of its CB1 binding there (an `XEdDSA` signature from byte 6 of its padded plaintext, randomized and made again for each message), so a reused key and IV show an observer nothing beyond the header, although the peer still refuses the repeated counter. The number of
  messages affected is at most the number sent on that chain since the copy was taken (a post-quantum epoch started
  from fresh randomness after the restore gives other keys). A peer that received those counters refuses each of them (libsignal `DuplicatedMessage`, `CryptoError::DuplicateMessage` here), so those messages do not open (a counter it never received opens). A restored copy also rolls back its receiving chains, so a blob it had already read opens again if a node serves it again. The harm is lost messages and old messages shown again, and the restored copy forgets what the contact's later lists taught (card PS-947, finding S1 of review SL-PS928, finding F1 of SL-HOLD-PS947). **Send side (confidentiality).** The copy puts back the session rows that a revocation had deleted (PS-348) and an older contact list that lists a revoked key as active, so a send could seal for that key and, with an inline grant, hand it this device's write key. Since PS-947 the first send per device address after each profile open fetches the contact's `DeviceList` from a node whatever the provenance byte says, and an answer that does not come seals nothing (spec §3.11.4, rule R4, `first_send.rs`; pins `a_restored_profile_fetches_the_list_before_its_first_send_and_seals_nothing_for_a_revoked_key` and its two siblings for the grant-only message and `accept_correspondent`, `a_first_send_after_open_without_an_answer_seals_nothing_and_keeps_the_row`, `two_opens_make_two_list_fetches`); what stays, and its bound, is the residual of ADR 0014 section 2.9, row 1. **Receive side (integrity), bounded by PS-947 (user decision 2026-11-14).** A thief who holds a revoked device of a contact (its keys and its session) can still make a restored copy open a `SignalMessage` or a session-starting message on the rows and the older list the copy put back. Such a message is returned as `InboxOutcome::UnconfirmedMessage`: its text with no sender, because no `DeviceList` a node served in this open confirmed the device as the active holder of its id. A message names its sender only when a served-list fetch of this open recorded the sender's device address (`ListsFetched`: in memory, empty at every open, never filled from the list a first message carries; `ConfirmedSender`, `crates/sdk/src/profile/device_send/first_send.rs`). The check runs per open, not per detected restore (M1 cannot detect a restore, section 2.3), so it covers every restore. **Bound at the defaults:** messages of a removed device shown as the contact's after a restore: 0 at a node that serves the revoking list; unconfirmed messages: unbounded in number, shown with no sender (availability, not integrity). **What stays:** a node that withholds the revoking list, or an honest node that has not stored it, confirms the revoked device at the first fetch of the open, and its messages are then shown as the contact's. This is unbounded in number and time against a withholding node. Against an honest node it lasts until the next send or accept to the contact on the product path (one list fetch per send), or until the next open on the Profile path, after the node stores the list. Cost to the attacker: the keys and session of a device the contact revoked, a restored copy, and being, or isolating the receiver onto, the one directory node a send asks. This is row 1 of ADR 0014 section 2.9 on the receive side, with its closer PS-925 (milestone M2.6, before Gate M2); PS-1157 (milestone M3) adds the fetch of every contact list after a detected restore. **Pins:** `a_restored_profile_shows_no_message_of_a_revoked_key_as_the_contact_and_refuses_it_after_a_list_fetch`, `a_restored_profile_shows_none_of_many_messages_of_a_revoked_device_as_the_contact`, `a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_after_a_restore` (`first_send_after_open/receive_standing.rs`). Signed 2026-11-14 by the security lead under the user's delegation of 2026-11-12 (user decision 2026-11-14). The observer is any swarm node of the mailbox, by its role, at no extra
  cost: it sees that two blobs repeat one ratchet header (a counter sent twice), not what they hold, because there is no outer layer until the adapted sealed sender (milestone M4, card PS-1081; spec §1, decision-log row of 2026-11-08). Attacker: whoever can put an old copy of the
  file back (the user restoring a backup, or a local writer of the profile directory who lacks the database key and
  can therefore only roll back, not edit). The version floor of the node does not bound it: the floor refuses a
  superseded write key or grant (spec §4.5.7), and a ratchet state is neither (the same sentence is in
  `docs/security/threat-model.md`, sections 2.2 and 2.4). Tests that pin the bound (`crates/sdk/src/profile/first_message/tests/sessions/rolled_back_profile.rs`, a real profile and real libsignal): `a_restored_profile_copy_shares_no_cipher_block_beyond_the_header_and_the_peer_refuses_the_repeat` (plain ratchet messages: one payload sent twice under the reused key shares no cipher block beyond the header, the repeated counter is refused, the next counter opens); `a_restored_session_starting_copy_shares_nothing_beyond_the_header`; `a_restored_copy_opens_a_blob_it_had_already_read`; and, for the contact list the copy rolls back, `first_send_after_open.rs` and `first_send_after_open/receive_standing.rs` in the same folder (the send-side and receive-side pins named above). The store has no monotonic counter (2.3) and a password-only profile has nowhere else to keep one, so the store alone cannot stop the key reuse and the replay; the row closes in PS-1157 (milestone M3), which detects a restored client profile copy and resets its session ratchets.

### 2.11 The database key is random and wrapped under the root key, not derived

Decision (audit item 3, user, 2026-11-12). The `SQLCipher` database key is 32 bytes from the OS CSPRNG, made once per profile (ADR 0013 row 7), and stored wrapped under the root key: AES-256-GCM, a 61-byte record (version 1 byte, nonce 12, sealed key 32, tag 16), AAD `pigeon.store.sqlcipher.v1` followed by the version (`crates/crypto/src/local_protection/database_key.rs`). It is never derived from the password, from the unlock key or from the root key.

Why:

- **A password change re-wraps only the root key; a root-key change re-wraps only the 61-byte database key; neither re-encrypts the database.** Changing the password, removing or adding one, a parameter raise and a new factor change only the wrap of the root key (2.5, 2.7). The wrapped database key and the database file stay as they are. A key derived from the password or from the root key would change on each of those actions, and the whole database would have to be re-encrypted (a rekey rewrites every page).
- **The database key never depends on the password.** The password protects the root key only. A database key derived from the password inherits the password's entropy and its Argon2id cost model, and a wrong guess of the password would also be a guess of the database key; an independent random key is 256 bits whatever the password is, for a copy of the database made without the key file; a copy of the key file together with the password still unwraps the root key and then this key (threat model §2.2).
- **The label is the purpose.** The AAD names the purpose, so this ciphertext cannot be taken for any other wrap under the same root key (registered in ADR 0001 section 2.3, amendment A9).

Consequence, stated in the threat model: because the root key and the database key do not change with the password, a key-file copy made before a password change, together with the old password, still unwraps the root key and then the database key and opens the database ([threat model 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database); the closer is the M4 card that rotates the root key and the database key after a suspected compromise). The residual is accepted for the normal password change (user decision 2026-10-23); the spec states the rule in [spec 3.3](../architecture/v1-design.md#33-local-key-protection).

Rejected: deriving the database key from the root key or from the password (both above).

## 3. Consequences

Positive:

- Every derivation path is fixed and testable against vectors computed outside the code under test; a library
  bump that changed Argon2 or Unicode behaviour fails a test instead of locking users out.
- A crafted or corrupted header cannot allocate more than 1 GiB, cannot request weaker-than-spec cost or more
  than `t = 3`, and
  cannot abort the process through the allocator; the working matrix is wiped by construction instead of
  left to the allocator.
- The one-shot API is forbidden by a lint, so a future contributor cannot reintroduce the unwiped,
  aborting path by accident (including through feature unification with libsignal).

Negative / costs:

- The unlock that performs an upgrade takes up to about twice as long once; every later unlock costs the
  raised time (about 1.0 s in the example). The budget is configurable.
- Users with incompatible password habits across platforms are helped by NFKC, but passwords containing
  characters that NFKC folds (`ﬁ`, fullwidth) get slightly fewer distinguishable values.
- Free-RAM checks need a platform probe; web has none, so the web never raises parameters.
- Changing `alg`, labels, normalization, window or the Argon2 pipeline later requires a new `alg` id and a
  re-wrap on the next unlock; there is no silent migration.
- 256 MiB-1 GiB of transient RAM per unlock; low-memory machines get an advisory, retryable
  `NotEnoughMemory` (Retry / Try anyway) rather than a lower parameter set (a deliberate choice: a retryable
  question is recoverable, a silent downgrade is not). The only way down is the user's explicit floor re-wrap.
- The no-password mode does not exist on web; a web user always has a password.

## 4. Alternatives rejected

1. **Keep scrypt N=2^18 r=8 p=1.** The spec replaces it; Argon2id is the RFC 9106 recommendation and is
   memory-hard with a better-studied tuning story.
2. **Argon2d or Argon2i.** Argon2d is exposed to side channels; Argon2i needs more passes for the same
   resistance. RFC 9106 §4 recommends Argon2id.
3. **The RFC 9106 second option (64 MiB, t=3) or OWASP minimum as the floor.** Spec §3.3 sets 256 MiB; S2's
   64 MiB lower bound is dropped.
4. **Higher `t` instead of higher `m` when raising.** RFC 9106 §7.3-7.4: memory gives a time-bounded defender
   more attacker cost per second.
5. **`hash_password_into` (one-shot), the `PasswordHasher`/PHC-string API, or `argon2` 0.6.0's own
   allocation.** Unwiped matrix, infallible allocation (abort, section 1), lenient variable-length text parsing
   of untrusted headers. A PHC string `$argon2id$v=19$m=...` as the header was rejected for the same reason: the
   fixed 30-byte binary header has no optional fields, no base64 variants and no parameter reordering to
   normalize before it is used as AAD.
6. **`try_reserve_exact` without a RAM check and caps.** Shown not to protect with overcommit (section 1: 4 TiB
   reserve accepted, then SIGKILL).
7. **`alloc_zeroed`/calloc or `unsafe` custom allocation for the matrix.** Needs `unsafe` in a crate whose
   point is to be reviewable; `try_reserve_exact` + `resize` + `Zeroizing` is safe code and measured at
   4-100 ms.
8. **Lowering parameters automatically when memory is short.** A silent weaker derivation changes the AAD,
   fails to unwrap, and trains users to accept degraded security. (Not the same as the explicit, user-chosen
   floor re-wrap of 2.5, which is accepted because it needs a successful unlock and a decision.)
9. **Normalization: none / NFC / NFKD / trim (libsignal's PIN note) / PRECIS OpaqueString / confusable and
   case folding.** See 2.2.
10. **HKDF salt = the Argon2 salt, or `info` including the header.** Adds coupling for no gain: the header is
    in the AAD and in `pw_key` already, and the factor-only mode has no Argon2 salt.
11. **Cap larger than 1 GiB, `p` free, `t` up to 10 (S2 proposal 64 MiB-4 GiB, t 1-10, p 1-16).** Every value
    the product never writes is attack surface on a header that cannot be authenticated before use.
12. **Raising parameters in a background task after unlock.** Would keep the `Password` alive for the task.
13. **Deciding a web floor now by guessing browser limits.** No spec value, no measurement; deferred (2.8)
    with a safe default (desktop floor, no downgrade).
14. **Enabling `mlock` on the whole matrix by raising the memlock limit.** Requires privilege; recorded as R2.
15. **A hard "available ≥ m + headroom" refusal at unlock** (first draft). A low probe reading then locked
    the user out of parameters that an earlier reading had raised; replaced by the advisory check (2.4).
16. **Raising `m` bounded only by free RAM and time** (first draft). Free RAM is a momentary reading;
    `total / 8` is the stable bound (2.5).
17. **`pigeon.unlock.nopw.v1` on web** (the password optional everywhere). Rejected: the web factor is usable
    by any script of the origin (2.6).
18. **No salt for the factor-only key, or only a fresh GCM nonce per wrap.** The first leaves one wrap key for
    the life of the install; the second does not change the key (2.6).
19. **A reader window of `t` 3 to 6 with a writer that only writes 3** (first draft). Attack surface for no
    capability; `t = 3` exactly (2.3).
20. **Rejecting unassigned code points at unlock as well as at set.** Would lock out or confuse a user who
    could never have set that password; a mismatch at unlock is just a wrong password (2.2).

## 5. Follow-ups (proposed cards)

1. technical-director: shared `clippy.toml` with the 5 `disallowed-methods` and 3 `disallowed-types` of 2.4
   (copy `spikes/s2-argon/clippy.toml`, run `lint_check.sh`'s two negative controls, 5 + 3 errors, as a CI test), plus a
   CI check that only the `kdf` module calls `hash_password_into_with_memory` or suppresses the lint. The grep
   must catch **every** form of suppression of `disallowed_types` (and `disallowed_methods`) outside `kdf`:
   `#[allow(...)]` and `#[expect(clippy::disallowed_types)]` (an `expect` suppresses the lint just as an `allow`
   does), the crate-level inner forms `#![allow(...)]` / `#![expect(...)]` at the top of any `lib.rs`, `main.rs`
   or module file, `cfg_attr(..., allow(...))` / `cfg_attr(..., expect(...))`, an `allow` or `expect` of a group
   that contains them (`clippy::all`, `clippy::style`, `warnings`), `-A clippy::disallowed_types` in flags or
   `[lints]` / `[workspace.lints]` tables of any `Cargo.toml` that sets the lint to `allow`. Like every rule it
   ships a negative control: one fixture per form that the grep must flag (spike precedent:
   `examples/forbidden_defaults.rs`) (1 pt).
2. crypto-engineer (in PS-021): implement 2.2-2.7 in `crates/crypto` with the vectors of 2.9 (A-D2),
   `trybuild` tests for `Password`, `Zeroizing<Vec<Block>>` wipe test, verify `hkdf`/`hmac`/`sha2` wiping
   (spec §3.13.5 rule 10), **and these reader/writer tests**: a web reader fed a `nopw` blob returns
   `ModeNotAllowed` before any HKDF or factor call; a web writer cannot produce one; the wrap format stores
   the per-wrap `nopw` salt and the `pinned` flag inside the AAD; two `nopw` wraps never share a key.
3. platform owner: `MemoryProbe` per OS (2.5) returning `available` and `total`, conservative, with a Linux
   cgroup test; the `password_optional` capability (true on desktop, false on web).
4. security-lead / producer: add the web KDF floor to PS-072 or PS-069 (2.8); decide whether to treat a
   dedicated throwaway Worker as required.
5. ux-designer: password strength policy (minimum length, whitespace warning), message for an unassigned
   code point at set/change, **and for a private-use code point (2.2: it cannot be typed on other devices; the
   UI holds the typed text locally (R3) and may point at the offending character itself, but the crypto error
   stays empty: `PasswordError::UnassignedCodePoint` carries no character, position or length)**, the
   `NotEnoughMemory` dialog with Retry and Try anyway (per attempt, no "don't ask again", 2.4), the "Reduce memory use" /
   "Strengthen now" settings, the "improving protection" state on the upgrading unlock.
6. client-engineer: clear the password field after submit (R3).

## 6. References

- S2 spike report (studio-internal): libsignal APIs §4 (libsignal's Argon2 use, recommendation, constraints), §5.
- ADR 0001: `docs/adr/0001-seed-and-identity-derivation.md` (why); spec §3.13.5 rules 9-10 and §3.13.10 (label registry style).
- Spec: `docs/architecture/v1-design.md` §2.2, §3.3, §3.4, §3.5, §9.
- RFC 9106 Argon2 (§4 parameters, §5.3 test vector, §7.3-7.4): https://www.rfc-editor.org/rfc/rfc9106.html
- RFC 5869 HKDF (§2.2, §3.1, §3.2, appendix A.1): https://www.rfc-editor.org/rfc/rfc5869
- NIST SP 800-63B §5.1.1.2 (NFKC or NFKD for memorized secrets): https://pages.nist.gov/800-63-3/sp800-63b.html
- UAX #15 Unicode Normalization Forms (stability, §12.1 stabilized strings): https://www.unicode.org/reports/tr15/
- RustCrypto `argon2` 0.5.3 sources (cargo registry): `src/lib.rs` l.126-139 (limits), l.226-231 (one-shot,
  `cfg(feature = "alloc")`), l.243-266 (`hash_password_into_with_memory`), l.289-295 (`block_count` bound),
  l.316-318 (stack `hash` array), l.322, l.501-504 (zeroize use); `src/params.rs` l.42-67, l.107-135, l.236;
  `Cargo.toml` features. `blake2` 0.10.6: no `zeroize` feature or code.
- `unicode-normalization` 0.1.25 (published 2025-10-30; 0.1.26 published 2026-10-16 was not used because it is
  six days old): https://crates.io/crates/unicode-normalization
- Evidence code: `spikes/s2-argon/src/lib.rs`, `spikes/s2-argon/src/tests.rs`, `spikes/s2-argon/kat.py`,
  `spikes/s2-argon/kat.out`, `spikes/s2-argon/Cargo.toml`, `spikes/s2-argon/Cargo.lock`.

## 7. Compliance with the card

- Criterion 1 (Argon2id m=256 MiB t=3 p=4, header limits, free-RAM check before raising): sections 2.1, 2.3
  (`t` = 3 exactly, `m` 256 MiB to 1 GiB), 2.5 (free RAM and total RAM / 8 before raising, advisory unlock
  check, floor re-wrap).
- Criterion 2 (mandatory `hash_password_into_with_memory` with own, wiped buffer; normalization decided):
  sections 2.4 and 2.2.

## 8. Reproduce

From the project root (no Rust on the host; everything runs in the pinned dev image through `./dev`; the
Python reference runs in a throwaway container from `python:3-slim` pinned by digest, as the calling user
(never root), and installs `argon2-cffi` 25.1.0 inside it only; the OpenSSL oracle uses the host's `openssl` 3.6
and installs nothing):

```bash
# Rust tests (19 passed, 2 ignored). --test-threads=1: several 256 MiB tests in parallel were OOM-killed
# in the 3.9 GiB Docker VM (the hazard of section 1).
cd spikes/s2-argon && DEV_VOL_TARGET=pigeon-target-ps067 ../../dev cargo test --locked -- --test-threads=1

# Measurements of 2.4 and the stack probe of R1 (release build)
cd spikes/s2-argon && DEV_VOL_TARGET=pigeon-target-ps067 ../../dev cargo test --locked --release -- --ignored --test-threads=1 --nocapture

# clippy.toml proof of 2.4: library clean, 5 forbidden methods (5 errors) and 3 forbidden types (3 errors) fire
sh spikes/s2-argon/lint_check.sh

# Independent vectors of 2.9, oracle 1: diff against spikes/s2-argon/kat.out must be empty. Image pinned by
# digest (the multi-arch index of python:3-slim, 3.15.1, unicodedata 17.0.0, resolved 2026-10-22 with
# `docker buildx imagetools inspect python:3-slim`; the tag moves, the digest does not). Non-root
# (`--user`), read-only root fs, repo mounted read-only; /tmp is a tmpfs that must be `exec` because the cffi
# extension is loaded from it. Needs network for the one pip download. Only one run at a time (fixed name).
docker run --rm --name pigeon-ps107-oracle --user "$(id -u):$(id -g)" --read-only --tmpfs /tmp:exec \
  -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD/spikes/s2-argon":/w:ro -w /w \
  python:3-slim@sha256:044d5bd747976e21f8bc4d746c3479b19a84bb8ae6261b802acdd26b29036c93 sh -c \
  'pip install -q --target /tmp/deps argon2-cffi==25.1.0 >/dev/null 2>&1; PYTHONPATH=/tmp/deps python3 kat.py' \
  | diff - spikes/s2-argon/kat.out && echo ORACLE 1 MATCHES
# Cold time (fresh container, empty pip cache, image already in the local store; measured twice on the Docker VM
# of 2.4, Apple silicon, wheel downloaded from PyPI each time): 3 s wall clock. A cold
# `docker pull` of the pinned image adds a one-time download of 44.5 MB (unpacked size; not re-measured, the
# image was already local). Container exit is clean and leaves no volume or image behind.

# Independent vectors of 2.9, oracle 2: OpenSSL re-derives all 16 vectors of kat.out (prints ALL 16 VECTORS MATCH)
sh spikes/s2-argon/openssl_check.sh
```

## 9. Review SL-PS067: findings and where they are fixed

| # | Finding | Fix | Test (spike) |
|---|---|---|---|
| 1 | MEDIUM lockout: parameters only go up, unlock refused when the probe reads low | Raise capped at total RAM / 8 (2.5); headroom advisory at unlock with Retry and Try anyway (2.4); explicit floor re-wrap after a successful unlock, with a `pinned` flag (2.5); residual R8 | `upgrade_is_capped_by_total_ram_over_eight`, `unlock_headroom_is_advisory_with_retry_path`, `raised_parameters_cannot_lock_the_user_out`, `upgrade_policy` |
| 2 | MEDIUM: no-password mode must be desktop-only | Platform capability `password_optional`; web never writes nor accepts `nopw`; web password mandatory (2.6, 2.7, 2.8); blob-level reader test is PS-021's (follow-up 2) | `nopw_mode_is_desktop_only` |
| 3 | LOW: unassigned code points; R6 wording | `Password::for_set` rejects via `is_public_assigned`, `for_unlock` never (2.2); R6 states the seed may be lost | `set_rejects_unassigned_code_points_but_unlock_never_does` |
| 4 | LOW: nopw wrap key identical for every wrap | Random 16-byte per-wrap HKDF salt in the blob and AAD; vector D recomputed, D2 added; all 16 vectors re-verified with OpenSSL (2.6, 2.9) | `nopw_label_vector_salt_and_label_separation`, `openssl_check.sh` |
| 5 | LOW: reader `t` 3-6 vs writer `t` = 3 | Reader accepts `t` = 3 only; "reader window = writer window" reworded (2.3) | `header_window_and_encoding` |
| 6 | LOW: clippy list incomplete | Added `PasswordVerifier::verify_password`; `Argon2::default` and `Params::default` cannot be named as methods, so the argon2 types are forbidden outside `kdf` (2.4) | `lint_check.sh` (7 entries fire) |
| 7 | LOW: R1 must list the normalization crate's heap residues | R1 lists blake2, `fill_blocks`, the `TinyVec` stack state and the heap spill (U+FDFA expands to 18) (2.10) | `normalization_heap_spill_is_measurable_and_confined_to_long_segments` |
| nit | Swapped section numbers 2.5/2.6 in the spike comments | Fixed in `lib.rs` | - |

## 10. Amendments log

| Date | Card | Change |
|---|---|---|
| 2026-10-22 | PS-067 | ADR proposed (r1), reworked after review SL-PS067 (section 9, r2) |
| 2026-10-22 | PS-107 | **Status Proposed -> Accepted.** Addendum for the LOW findings of review SL-PS067-r2 (below). No change to any normative value, label, vector or header window; 2.9 vectors untouched |
| 2026-10-22 | PS-017 (r2) | **Amendment (security-lead reviewed, SL-PS017-r2):** 2.2 Password storage changes from `Zeroizing<String>` (capacity 1024) to `Secret<[u8; 1024]>` plus `len` with a bounded writer that refuses to exceed 1024 bytes (producer decision M2, review SL-PS017). No normative value, label, vector or header window changes |
| 2026-10-22 | PS-089 | Editorial: spec path `docs/architecture/v1-design.md` (English), spike reports in the studio-internal folder, spec quotes in English. Spec §3.3 now states that the web has no password-free mode (2.6, 2.8) |
| 2026-10-23 | PS-018 | Editorial: card PS-018 maps **spike S2 (Argon2 question) to this ADR** and to ADR 0001. Spec §3.3 now quotes the values fixed here (p=4, 16-byte salt per wrap, header window 256 MiB to 1 GiB in 64 MiB steps with t=3), the §8 S2 row records the result and the §1 decision log has a row for them. The web floor of 2.8 is gate G3 of ADR 0005; the factor kinds and tiers behind 2.6 are ADR 0008. No normative value, label, vector or header window changes |
| 2026-10-23 | PS-021 | Implementation record, no normative change: the wrap format that section 2.3 leaves to PS-021 is `crates/crypto/src/local_protection/format.rs` (preamble format version 1, mode `0x01` password and factor / `0x02` no password / `0x03` password only, the ADR 0008 kind byte, flags bit 0 = `pinned`; then the 30-byte header or the 16-byte `nopw` salt, a 12-byte nonce and the 48-byte sealed root key). AAD = header (or salt) ‖ preamble, so the header is its first part as 2.3 says. AES-256-GCM is libsignal's `signal_crypto` at the pinned commit. Every re-wrap (password change, "Reduce memory use", "Strengthen now") opens the current wrap first in the same call, so `pinned`, `m` and the root key come from a verified tag. Producer decisions on PS-021: (D1) `SQLCipher` 4.14.0 (bundled, vendored OpenSSL) with raw key, `cipher_memory_security=ON`, `cipher_log_level=NONE`, `secure_delete=ON`, `journal_mode=DELETE`, `temp_store=MEMORY`, all read back on open, `cipher_memory_security` switched on process-wide before any key statement (rework after review SL-R-PS021) (`crates/store/src/database.rs`); a new wrap (creation, password change) accepts only a `Password::for_set` password (`PasswordNotForSet`); the "deleted secret cannot be recovered" oracle decrypts every page with the `openssl` command (AES-256-CBC per page, `SQLCipher` 4 layout) independently of `SQLCipher`, with a `secure_delete=OFF` negative control (`crates/store/tests/it/database.rs`). (D2) the database key is 32 random bytes wrapped with AES-256-GCM under the root key, AAD = `pigeon.store.sqlcipher.v1` ‖ version (`crates/crypto/src/local_protection/database_key.rs`, ADR 0001 [A9], now spec §3.13.10). (D3) files `<db>.rootkey` and `<db>.locator-<kind hex>`, 0600, `fsync`, atomic rename, directory `fsync` (`crates/platform/src/key_files.rs`, `crates/store/src/key_files.rs`, crash-order tests in `crates/store/tests/it/key_files.rs`). Flagged for security-lead review with the card |
| 2026-10-23 | PS-235 | Text amendment, no normative value changes: the wrap salts (2.6, 2.7) and nonces come from ADR 0013's hedged derivation (rows 5 and 6) through its aborting draw path; marked `[PS-235]` |
| 2026-10-23 | PS-226 | Pointer only, no normative value changes: the "desktop-only" no-password mode of 2.6 and 2.8 is narrowed by ADR 0008 §2.5 D3 (user presence required; not offered on Linux, mobile or the web). Marked `[PS-226]` |
| 2026-10-31 | PS-210 | Addendum announced by ADR 0008 (section 5), no change to a value, label definition, vector or header window: 2.6 gains the `pigeon.unlock.pwonly.v1` row (defined by ADR 0008 §2.9, registered in ADR 0001 [A7], now spec §3.13.10; vectors `pwonly.*` of ADR 0008 §2.11), the "per-install input" wording is narrowed as in ADR 0008 §2.1, and `check_mode` is stated with the factor kind and the adapter's presence report. Marked `[PS-210]` |
| 2026-11-08 | PS-1099 (technical-director TD-PS1099; SL-PS1092-REV FU1) | 2.10 restore residual (the observer paragraph): "until sealed sender (Phase 2)" reads "until the adapted sealed sender (milestone M4, card PS-1081)", the placement of spec §1 (decision-log row of 2026-11-08, card PS-1092). Placement only; no value, rule or wire change |
| 2026-11-10 | PS-1127 (security-lead SL-CIDEC ruling P6, holder SL-HOLD-S02S07; user delegated 2026-11-10: SL pick) | **Amendment of 2.3:** a test-only tuple `m = 65536` KiB, `t = 1`, `p = 4` (same `alg`, `version` and 30-byte layout), written and read only by the test-cost policy of `pigeon-crypto` (`kdf::cost::test_cost`, compiled only under `test-support`, no runtime selector). The product reader window, writer, raise policy and the 2.9 vectors are unchanged; a product build refuses a test-cost header with `MemoryBelowFloor` before any allocation (test `the_product_reader_refuses_a_test_cost_wrap`). Spec decision row "Seed and password KDF values" carries the matching sentence |
| 2026-11-11 | PS-951 (holder SL-HOLD-PS951 and its addendum 1) | **2.10 R7 narrows, the user signature stands:** every plain ratchet padded plaintext carries 11 fresh bytes in its first AES block (padding version 2, spec §3.11.2; ADR 0013 row 31), so the leak sentences leave the row (a reused key and IV now show an observer nothing beyond the header); key reuse, refused repeated counters (lost messages), re-opened read blobs (replay), the attacker, the observer and the version-floor sentence stay, and the row now closes in PS-1157 (milestone M3: detect a restored client profile copy and reset its session ratchets); the first pin test is renamed `a_restored_profile_copy_shares_no_cipher_block_beyond_the_header_and_the_peer_refuses_the_repeat` and flips to "no shared block". The citations of ADR 0013 rows 5 and 6 in 2.6 now name section 3.3, where those rows are. |
| 2026-11-14 | PS-947 (holder SL-HOLD-PS947; user rule 2026-11-03, security first, on review SL-PS928 S1; user decision 2026-11-14, bound pick SL-PICK-PS947 option (b), per open) | **2.10 R7 harm sentence corrected and its receive side bounded** (the signature of 2026-11-03 covered the ratchet rollback; this amendment widens what the row says): a restored profile also puts back an older contact list. Send side (confidentiality: a seal for a key the current list revokes): closed at a current node by the first send per device address after each open fetching the list (spec §3.11.4 rule R4). Receive side (integrity): a message names its sender only through a confirmation from a `DeviceList` a node served in this open of the profile (`ListsFetched::confirm`, `ConfirmedSender`); every other message is `InboxOutcome::UnconfirmedMessage`, its text with no sender, and the CLI marks it on standard error, so at a node that serves the revoking list no message of a removed device is shown as the contact's. What stays on both sides is row 1 of ADR 0014 section 2.9 (closer PS-925, M2.6); PS-1157 (M3) adds the fetch of every contact list after a detected restore. Pins: `first_send_after_open.rs` and `first_send_after_open/receive_standing.rs` in `crates/sdk/src/profile/first_message/tests/sessions/`. Signed by the security lead (2.10 R7) |
| 2026-11-15 | PS-1180 (technical-director TD-PS1180; audit item 3, user 2026-11-12) | **New 2.11, no value changes:** why the `SQLCipher` database key is random and wrapped under the root key and not derived (a password change re-wraps only the root key; a root-key change only the 61-byte database key; the database key never depends on the password); links the threat-model consequence (an old key-file copy with the old password still opens the database) and spec 3.3. |

PS-107 findings of SL-PS067-r2 and where they are fixed:

| # | Finding | Fix | Evidence |
|---|---|---|---|
| 1 | LOW: `argon2::ParamsBuilder` in `disallowed-types` had no negative control | `argon2::ParamsBuilder::new()` added to `examples/forbidden_defaults.rs`; `lint_check.sh` step 3 expects exactly 3 `disallowed_types` errors (2.4) | `spikes/s2-argon/lint_check.sh` step 3 |
| 2 | LOW: oracle command used floating `python:3-slim` as root, no cold time | Image pinned by digest, `--user "$(id -u):$(id -g)"`, read-only root fs, `argon2-cffi` pinned to 25.1.0, cold time stated (section 8) | section 8; output identical to `kat.out` |
| 3 | LOW: wrong reason for rejecting private-use code points | 2.2 "Private-use code points": portability across OS and fonts (U+F8FF), not normalization stability; UX follow-up 5 adds the case (UI may point at the character locally; crypto error stays empty) | 2.2, follow-up 5 |
| 4 | LOW: `Proceed` scope, `pinned` source, CI grep | 2.4 `Proceed` rules (per attempt, user-initiated, never persisted, never chosen by code); 2.5 `pinned` read only from the authenticated wrap; follow-up 1 grep also catches `expect(...)`, crate-level allows and group allows | 2.4, 2.5, follow-up 1 |
