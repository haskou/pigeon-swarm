<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0002 — Password KDF (Argon2id), header limits, memory handling, normalization

- Status: **Accepted**
- Date: 2026-10-22
- Spec: `docs/architecture/v1-design.md` §3.3 (values: §3.3.1 to §3.3.10), §3.4, §9
- Marked for security-lead review as **own constructions** (spec §9): the header-as-AAD rule (2.3), the combination `HKDF(pw_key ‖ factor)` with its labels, the desktop-only no-password mode and its per-wrap salt (2.6), the raise-on-unlock policy with advisory RAM checks and the floor re-wrap (2.4, 2.5).
- Evidence: spike S2, `spikes/s2-argon/` (throwaway tests, a clippy proof and two vector oracles; commands in 2.9).

Amended 2026-10-22 by PS-017 (password storage), PS-107 (Proposed to Accepted), PS-089, PS-021.
Amended 2026-10-23 by PS-018, PS-235, PS-226.
Amended 2026-10-31 by PS-210.
Amended 2026-11-02 by PS-913.
Amended 2026-11-08 by PS-1099.
Amended 2026-11-10 by PS-1127.
Amended 2026-11-11 by PS-951.
Amended 2026-11-14 by PS-947.
Amended 2026-11-15 by PS-1180.
Amended 2026-11-16 by PS-1284 (values moved to spec §3.3.1 to §3.3.10; this page keeps the reasons).
Amended 2026-11-20 by PS-1434 (test tuple `m` lowered; reasons in 2.3).

## 1. Context

Spec §3.3 replaces scrypt with Argon2id for the local password and combines it with the hardware factor as `HKDF-SHA256(pw_key ‖ factor)`, wrapping a random 256-bit root key with AES-256-GCM and AAD. The spec leaves open everything that makes this safe to implement: how the password is normalized, which header values a reader accepts, how memory is allocated and wiped, when parameters may be raised, the HKDF labels and the web floor. Several of these are frozen the day the first wrapped root key exists: the normalization rule and the labels change the derived key, and a silent mismatch would look like a wrong password to every user. Losing the password costs only a recovery from the seed (spec §3.5).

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

The values are in spec §3.3.1 to §3.3.10; each subsection below holds the reasons and says which spec section carries its values.

### 2.1 Algorithm, parameters, crates

Values: spec §3.3.1.

- **Argon2id**, as RFC 9106 §4 recommends when side channels matter.
- **`p` is fixed at 4.** `p` changes the output but not the attacker's memory cost, and the sequential implementation gives the defender nothing back from other values, so the window is a single value. A different `p` is a new `alg` id.
- **Exact pins, only `crates/crypto`.** `alloc` stays off to remove the one-shot API from our own build; `libsignal-account-keys` requests default features, so Cargo's feature unification puts `alloc`, `password-hash` and `rand` back into the product graph. That is why 2.4 forbids the API with a lint and not only by feature choice. A move to 0.6.x is allowed together with libsignal, with the vectors of 2.9 unchanged.

### 2.2 The password: `Password` type and normalization

Values: spec §3.3.2.

The type keeps its storage in a fixed `[u8; 1024]` array filled by a bounded writer, not in a `String`: a `String` can only promise "no reallocation" by discipline, because any `push` past the capacity silently reallocates and leaves an unwiped copy, while the array cannot grow and its writer returns an error instead.

**Decision: Unicode NFKC, nothing else.**

- **None (raw UTF-8 bytes) is rejected.** The same visible password reaches us as different bytes by different input paths: precomposed versus combining accents (IMEs, a password manager), Hangul jamo versus syllables, fullwidth forms left on by a Japanese or Chinese IME. The user sees "wrong password" with no way to diagnose it.
- **NFKC rather than NFC.** NFC fixes only canonical equivalence; NFKC also folds fullwidth, circled and ligature forms and non-breaking spaces (U+00A0 and the U+2000 spaces become U+0020), which are exactly those IME accidents. The cost is a negligible loss of distinguishable passwords (`ﬁ` equals `fi`). NIST SP 800-63B §5.1.1.2 says verifiers "SHOULD apply the Normalization Process for Stabilized Strings using either the NFKC or NFKD".
- **NFKC rather than NFKD.** Both split strings into the same equivalence classes, so they accept and reject the same pairs; only the bytes fed to Argon2 differ. NFKC is shorter and is what most platforms and PRECIS-based systems produce. libsignal's NFKD note concerns PINs on a different system and gives no compatibility requirement.
- **No trimming.** Trimming silently edits the secret: two passwords that differ in a trailing space would be equal, and a user who deliberately uses a space is locked out of his own choice. A UI warning at creation is allowed, visibly.
- **No case folding and no confusable folding.** They shrink the password space and alias real passwords.
- **Stabilized strings.** Unicode guarantees that normalization of *assigned* characters never changes. A code point unassigned in Unicode 17.0.0 that later gets a decomposition would normalize differently after a crate bump, and the password would look wrong. So **new passwords may not contain unassigned code points or noncharacters**. Every stored password then consists of code points that were stable when it was set. The check never runs at unlock: a refusal there could not be told from a typo, and it would lock out nobody who could set the password. What is left is R6.
- **Private-use code points are rejected at set time for portability, not for normalization stability.** Normalization never changes them. The reason is that their meaning is defined by the OS, the font or the vendor, so they **cannot be typed portably**: U+F8FF is the Apple logo on macOS and a missing-glyph box on Windows, Linux and most web fonts, with no keyboard path to enter it. A password set with it on one device would be unreproducible on the others and would look like "wrong password", with the seed as the only way back. The same `is_public_assigned` test covers them, at set time only, for the reason above. The UI holds the typed text locally (R3) and may point at the offending character itself; the crypto error stays empty and names no character, position or length.

### 2.3 Header: format, reader limits, and what the AEAD covers

Values: spec §3.3.3 (layout, window, test tuple); the wrap that carries it is spec §3.3.7.

The header cannot be authenticated before it is used: its AAD check needs the key that its own parameters derive. So the reader validates it before any allocation or Argon2 work. This is the DoS and downgrade defence.

- **Floor = spec floor.** There is no lower bound below the spec floor; spike S2's 64 MiB proposal is dropped (64 MiB is RFC 9106's second recommended option, which spec §3.3 explicitly exceeds). The reader never repairs a header and never derives with weaker parameters than it states.
- **Reader window = the set of values a v1 writer can produce on some machine.** The cap of 1 GiB is the largest value the policy of 2.5 can write (the ladder is 64 MiB steps and v1 never raises `t`). RFC 9106 §4 first option is 2 GiB. A window wider than the writer's would be attack surface for nothing. Worst case a crafted header costs one derivation at 1 GiB, t=3 (measured 1.25 to 1.36 s in release) and 1 GiB of RAM, and 2.4 step 2 still asks first when that RAM is missing. A local attacker who can write the header can also delete the file, so this bounds damage; it does not prevent denial of service.
- **`m` is a multiple of 64 MiB** because `argon2` rounds down to a multiple of `4·p` KiB without telling: a canonical step makes the header value exactly the memory used.
- **Downgrade by editing the header** (lower `m` or `t` within the window) changes the Argon2 output, and the header is part of the AAD, so GCM verification fails: the only effect is a failed unlock. Restoring an older complete file (header and wrap that were once valid) is not detectable without a monotonic counter and is out of scope: an attacker who can write the key file also has the old blob (accepted, R7). M1 cannot detect a restore.
- **The test tuple is not a lower bound of the product window.** It is the window of a separate policy that no product artifact contains. Argon2id at the test tuple is real Argon2id (same crate, same `alg`, same normalization), not fake cryptography. A test that pins a production property runs at the production tuple.
- **The test tuple's `m` is a test speed value, not a security value** (amendment 2026-11-20, PS-1434). It carries no security assertion: every production property is pinned at the production tuple (above), and the separation from the product is by type and build (a separate cost policy, compiled only under `test-support`, no runtime selector, the exact-byte test reader, the product reader's `MemoryBelowFloor` refusal, the `test_cost` marker of the product-artifact check), not by the size of `m`. A leaked test-cost wrap would be unacceptable at any `m`, so these guards, not `m`, bound it; a smaller `m` only widens the gap to the floor (16 MiB is 16 times below 256 MiB). The PS-1397 measurement found the 64 MiB tuple to be 55 to 61 % of the `pigeon-sdk` test CPU; 16 MiB cuts its Argon2 cost by about 78 %. The value stays a multiple of `4·p` KiB (canonical header form), stays multi-segment Argon2id with a real fallible allocation, and no test whose assertion depends on `m` exists (no `NotEnoughMemory` threshold between 16 MiB + 256 MiB and 64 MiB + 256 MiB, no duration).

### 2.4 Mandatory derivation sequence

Values: spec §3.3.4 (steps, `Proceed` rules, the ban list).

- **One function, our own buffer.** The one-shot call allocates infallibly and does not wipe (section 1). With our own `Zeroizing<Vec<Block>>`, a RAM shortage shows as an error at the `resize` that touches every page, not as an abort in the middle of hashing, and the matrix is wiped by construction. Measured (release, Docker VM on Apple silicon, 4 vCPU): Argon2 takes 0.29 to 0.36 s at 256 MiB, 0.60 to 0.77 s at 512 MiB and 1.25 to 1.36 s at 1 GiB; allocate, touch, wipe and free adds 11 to 16 ms, 21 to 60 ms and 40 to 199 ms. The one-shot call is within noise, so the sequence costs nothing measurable.
- **The RAM check is advisory, never a final refusal.** The probe is a lower bound that can read low (page cache, compression, a container limit read late), and the raised `m` was chosen on an earlier reading. An unlock must not be refused for good on that evidence. The last resort when memory is really not there is the floor re-wrap of 2.5, which needs one successful unlock, and then the seed.
- **`Proceed` is narrow on purpose** (per attempt, user-initiated, never persisted, never chosen by code): a "don't ask again" option or an automatic retry would turn an advisory question into a silent policy.
- **`alloc_zeroed` or `unsafe` allocation is rejected**: it needs `unsafe` in a crate whose point is to be reviewable; `try_reserve_exact` plus `resize` plus `Zeroizing` is safe code.
- **The ban list forbids types, not only methods**, because clippy cannot name the default constructors (section 1). Forbidding `Argon2`, `Params` and `ParamsBuilder` outside the one `kdf` module catches `Argon2::default()`, `Params::default()`, `ParamsBuilder::new().build()` and every other way to a hasher with silent parameters. Feature unification makes the guard real, not hypothetical. A `clippy.toml` path that resolves to nothing would forbid nothing silently, so each entry has a negative control that must fire.

### 2.5 Raising the parameters on unlock

Values: spec §3.3.5.

- **Only `m` is raised** (RFC 9106 §7.3-7.4: for a time-bounded defender, memory buys more attacker cost than passes). The policy never lowers parameters by itself.
- **Total RAM / 8 is the stable bound.** Free RAM is a momentary reading. A raised `m` must leave the machine able to unlock it later with the 256 MiB headroom of 2.4 even when it is busy: a 4 GiB machine stops at 512 MiB, an 8 GiB machine reaches 1 GiB, a 2 GiB machine is never raised.
- **The free-RAM rule (spec §3.3.5 step 3) is the matrix, plus an equal margin, plus a fixed allowance.** The margin covers estimation error and page-cache or compression pressure; the allowance covers everything else on the machine. An unknown probe (`None`, for example on the web) means no raise.
- **Inside the same unlock call, never in a background task:** a task would keep the `Password` alive.
- **The floor re-wrap is the lockout escape.** A header raised on one reading of the machine can meet a smaller one later (VM resized, container limit, other applications). The user can re-wrap at the spec floor after one successful unlock; it never goes below the floor, so it cannot create a weaker header than any other writer.
- **`pinned` is read only from the authenticated wrap.** Otherwise whoever can edit a side channel (a file, a setting, the cleartext header) could clear the flag and re-open the lockout of R8, or set it and keep the user at a weaker `m` for good.
- **`MemoryProbe` is a port** in `crates/platform`, so `crates/crypto` keeps platform `cfg` out (spec §2.2).

### 2.6 Combining password and hardware factor (HKDF labels)

Values: spec §3.3.6.

- **`pigeon.unlock.v1` has no HKDF salt.** Both IKM parts are uniform 32-byte secrets with at least as much entropy as the output (RFC 5869 §3.1). Domain separation is the job of `info`, and `pw_key` already differs per wrap because its Argon2 salt does.
- **`pigeon.unlock.nopw.v1` has a random per-wrap HKDF salt.** The factor is the same for the life of the install, so with no salt the wrap key would be identical for every wrap: every password removal and re-add, every re-wrap and every backup of an older blob would share one AES-GCM key, and one leaked wrap key would open all of them. With a fresh salt every wrap encrypts exactly once under its own key, which also makes the 96-bit GCM nonce collision question moot. A salt was chosen over "random nonce only" because the nonce does not change the key. (Rejected in section 3.)
- **The no-password mode is a platform capability, not a UI choice.** Spec §3.3 makes the password optional on desktop only, with user presence (ADR 0008 §2.5 D3). On the web the second factor is a non-extractable WebCrypto key or a passkey PRF that any script of the origin can use, so a factor-only wrap there would be unlocked by whoever can run code in the page: the password must be the secret. A blob with the `nopw` mode that reaches a web reader (copied profile, sync bug, tampering) is therefore rejected, not decrypted. The writer and the reader use the same function, so neither can drift.
- **Mode confusion is harmless**: different IKM lengths, labels and salts give different keys, so switching the mode in a stored blob only makes GCM fail.
- **A weak-but-present factor does not weaken `pw_key`, and a leaked `pw_key` does not give the factor;** both are needed. This is an own construction, flagged for security-lead review.

### 2.7 Salt, fresh values, password change

Values: spec §3.3.7.

A new salt for every wrap means one Argon2 derivation never serves two wraps, and a password change, a raise and a password removal never reuse a key. A password change only re-wraps the root key (spec §3.3), so it costs one derivation and re-encrypts nothing (2.11).

### 2.8 Web

Values: spec §3.3.8.

The spec states the floor for desktop only. Browser limits (per-tab memory, `memory.grow` failing in a wasm32 Worker, mobile Safari) are not measured, and the threat model that decides what the web may promise is PS-072 (`docs/security/web-threat-model.md`, M4), with wasm timings from PS-069. Until the web floor is decided, the web uses the desktop floor and never falls back to lower parameters: a guessed browser limit is not a value.

- wasm linear memory only grows: a 256 MiB matrix, although zeroized and dropped, stays committed to that Worker. Recommendation for PS-072: derive the password key in a short-lived dedicated Worker and terminate it afterwards, or accept the footprint (R4).
- The web `MemoryProbe` returns `None` (browsers do not expose free memory reliably), so the web never auto-raises.

### 2.9 Known-answer vectors

Values: spec §3.3.9.

The vectors are computed outside this code base and then re-derived by a second oracle, so a library bump that changes Argon2, HKDF or Unicode behaviour fails a test instead of locking users out. Reproduce from the project root (the Python reference runs in a throwaway container from `python:3-slim` pinned by digest, non-root; the OpenSSL oracle uses the host's `openssl` 3.6 and installs nothing):

```bash
# Oracle 1: Python reference; the diff against kat.out must be empty
docker run --rm --user "$(id -u):$(id -g)" --read-only --tmpfs /tmp:exec -e HOME=/tmp \
  -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD/spikes/s2-argon":/w:ro -w /w \
  python:3-slim@sha256:044d5bd747976e21f8bc4d746c3479b19a84bb8ae6261b802acdd26b29036c93 sh -c \
  'pip install -q --target /tmp/deps argon2-cffi==25.1.0 >/dev/null 2>&1; PYTHONPATH=/tmp/deps python3 kat.py' \
  | diff - spikes/s2-argon/kat.out && echo ORACLE 1 MATCHES
# Oracle 2: OpenSSL re-derives all 16 vectors (prints ALL 16 VECTORS MATCH)
sh spikes/s2-argon/openssl_check.sh
```

### 2.10 Memory hygiene summary and accepted risks

Required: `Password`, `pw_key`, the 64-byte IKM, `wrap_key` and the Argon2 matrix are `Zeroizing` from the line they are created and are never moved into a non-zeroizing container; no `Debug` or `Display`; no logging of any parameter derived from them beyond the header fields (which are not secret).

Accepted risks (each is repeated in the threat model, spec §9):

- **R1 residues inside the libraries that we cannot wipe.** Complete list:
  1. `blake2` (no wipe support): the hasher state that ingested password and salt.
  2. The 1 KiB `hash` array in `fill_blocks` and compression temporaries: matrix-derived bytes on the stack.
  3. **`unicode-normalization` stack state:** the inline `TinyVec` storage of the decomposition and recomposition iterators (up to 4 entries each) holds password characters on the stack until the frame is reused.
  4. **`unicode-normalization` heap spill:** when a normalization segment (a base character plus its combining marks, or a compatibility expansion) exceeds 4 entries, the `TinyVec` moves to a heap `Vec` that is freed without wiping and holds password characters in decomposed form. U+FDFA gives 18 characters (4 heap allocations measured), a base letter with 5 combining marks gives a 6-entry segment (2 allocations); ordinary text makes exactly one allocation, our own 1024-byte output. Only the affected segment spills, not the whole password; the freed block stays in the process heap until reused. We do not hand-write NFKC to avoid this: a custom normalizer is a worse risk than the residue.

  A heuristic probe (release build, 512 KiB below the caller after a derivation, a 32-byte marker) found 0 stack copies. That is not proof of absence, and **no equivalent probe of the heap residues of items 1 and 4 exists**. Mitigation is process hardening (spec §3.4.4: dumps off, minimal lifetime), not code. Revisit if `argon2`, `blake2` or `unicode-normalization` gain wiping.

  **Bound:** the residues are in the memory of this process only, every buffer of our own is zeroizing from its first line, and core dumps are off. **Pins:** `password_storage_is_exactly_1024_bytes_in_a_secret_block` (`crates/crypto/src/password.rs`), `a_pw_key_is_held_in_zeroize_on_drop_storage` (`crates/crypto/src/kdf/derivation.rs`), `a_wrap_key_is_held_in_zeroize_on_drop_storage` (`crates/crypto/src/kdf/combine.rs`), `a_running_cli_has_core_dumps_disabled` (`crates/cli/tests/it/process_guards.rs`). **Closed by** card PS-080 (M2: secret buffers locked and out of dumps), before Gate M2 (PS-038), and a row of card PS-916 (M5: the three libraries are read again for wiping at their pins), before Gate M5 (PS-065); both gates depend on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **R2 the 256 MiB matrix cannot be `mlock`ed under default limits.** Typical `RLIMIT_MEMLOCK` (Linux, a few MiB), the Windows working-set quota for `VirtualLock` and the macOS limits are far below 256 MiB to 1 GiB, and raising them needs privileges the app must not require. The matrix can be swapped out during its 0.3 to 1.4 s life. Impact: the matrix lets an attacker compute `pw_key` (not the password); with the hardware factor present, `pw_key` alone does not unlock. `mlock` is required where it exists for the small secrets (`Password` 1 KiB, `pw_key`, `wrap_key`, root key). The [CLI guide](../guide/cli.md#swap-and-hibernation) recommends OS disk encryption with encrypted swap.
- **R3 UI text.** The typed text exists in the UI layer before `Password::for_set` or `for_unlock` (the Dioxus input signal); the client clears the field after submit (the same rule as ADR 0001).
- **R4 wasm linear memory** (2.8).
- **R5 Linux overcommit and the OOM killer.** The RAM check is advisory (a race with other processes); the OOM killer can still kill the process. The header caps and the 256 MiB headroom make it unlikely, not impossible. **Bound:** the check refuses below the matrix plus the headroom before any allocation and offers Retry and Try anyway; an allocation that fails is an error, not an abort; a kill during the derivation writes nothing. **Pins:** `the_ram_check_refuses_below_matrix_plus_headroom_without_allocating`, `the_ram_check_is_advisory_retryable_and_skipped_by_proceed_or_unknown` and `an_impossible_matrix_is_alloc_failed_not_an_abort` (`crates/crypto/src/kdf/derivation.rs`), `not_enough_memory_is_retryable_and_try_anyway_proceeds` (`crates/crypto/src/local_protection.rs`). **Closed by** card PS-052 (M4: the unlock screen of the client shows the refusal with Retry and Try anyway), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **R6 Unicode table drift** (2.2). New passwords cannot contain code points unassigned in the pinned Unicode version, which removes the realistic case. What remains is Unicode's stability policy being broken by a crate bump (unlikely, and the vectors of 2.9 would fail) or a password created by a build with an older table. If a mismatch did happen, the user sees "wrong password" and **can recover only from the seed (spec §3.5), which the user may have lost**; with neither the old table nor the seed the account is gone. **Bound:** a new password with a code point the pinned table does not assign is refused at set, never at unlock, and the vectors of 2.9 fail on any change of the normalization at a crate bump. **Pins:** `set_rejects_unassigned_code_points_but_unlock_never_does` and `normalization_matches_python_nfkc_and_never_trims` (`crates/crypto/src/password.rs`), `kat_floor_256mib_t3_p4_through_pw_key` (`crates/crypto/src/kdf/vectors.rs`). **Closed by** card PS-052 (M4: the unlock screen names the seed recovery after a wrong password), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **R7 file rollback** to an older valid blob (2.3), and with it the profile file. Attacker: whoever can put an old copy back (the user restoring a backup, or a local writer of the profile directory who lacks the database key and can therefore only roll back, not edit). The store has no monotonic counter and a password-only profile has nowhere else to keep one, so the store alone cannot stop the key reuse and the replay below. The version floor of the node does not bound it: the floor refuses a superseded write key or grant (spec §4.5.7), and a ratchet state is neither (also in `docs/security/threat-model.md` §2.2 and §2.4). Signed by the user on 2026-11-03 (delegated to the safest option on the security-lead review SL-ASK-M11); the 2026-11-14 widening below is signed by the security lead under the user's delegation of 2026-11-12.
  - **Key reuse.** The profile file holds the persisted session records (spec §3.11.5), so a restored copy rolls every ratchet back to its state at the time of the copy, and a later send encrypts under a message key that an earlier send already used. The message cipher is AES-256-CBC with an HMAC, with key and IV both taken from the message key (pinned libsignal `b2a5c30`, `double_ratchet.rs`, `triple_ratchet.rs`). Every plain ratchet message (every message of the responder, and every message of the initiator after it decrypted a reply) carries 11 fresh bytes in its first AES block (padding version 2, spec §3.11.2; ADR 0013 row 31), and a session-starting message carries 10 fresh bytes of its CB1 binding there (an `XEdDSA` signature from byte 6 of its padded plaintext, randomized and made again for each message). So a reused key and IV show an observer nothing beyond the header. The observer is any swarm node of the mailbox, by its role, at no extra cost: it sees that two blobs repeat one ratchet header (a counter sent twice), not what they hold, because there is no outer layer until the adapted sealed sender (M4, PS-1081; spec §1, decision-log row of 2026-11-08).
  - **Harm.** At most the number of messages sent on that chain since the copy (a post-quantum epoch started from fresh randomness after the restore gives other keys). A peer that received those counters refuses each of them (libsignal `DuplicatedMessage`, `CryptoError::DuplicateMessage` here), so those messages do not open; a counter it never received opens. A restored copy also rolls back its receiving chains, so a blob it had already read opens again if a node serves it again. The harm is lost messages, old messages shown again, and a restored copy that forgets what the contact's later lists taught.
  - **Send side (confidentiality).** The copy puts back the session rows that a revocation had deleted and an older contact list that lists a revoked key as active, so a send could seal for that key and, with an inline grant, hand it this device's write key. The first send per device address after each profile open fetches the contact's `DeviceList` from a node whatever the provenance byte says, and an answer that does not come seals nothing (spec §3.11.4, rule R4; `first_send.rs`). Pins: `a_restored_profile_fetches_the_list_before_its_first_send_and_seals_nothing_for_a_revoked_key` and its siblings for the grant-only message and `accept_correspondent`, `a_first_send_after_open_without_an_answer_seals_nothing_and_keeps_the_row`, `two_opens_make_two_list_fetches`. What stays, and its bound, is residual R9 of ADR 0014.
  - **Receive side (integrity), bounded per open by PS-947 (user decision 2026-11-14).** A thief who holds a revoked device of a contact (its keys and its session) can still make a restored copy open a `SignalMessage` or a session-starting message on the rows and the older list the copy put back. Such a message is returned as `InboxOutcome::UnconfirmedMessage`: its text with no sender, because no `DeviceList` a node served in this open confirmed the device as the active holder of its id. A message names its sender only when a served-list fetch of this open recorded the sender's device address (`ListsFetched`: in memory, empty at every open, never filled from the list a first message carries; `ConfirmedSender`, `crates/sdk/src/profile/devices/lists_fetched.rs`). The check runs per open, not per detected restore, because M1 cannot detect a restore (2.3), so it covers every restore.
  - **Bound at the defaults.** Messages of a removed device shown as the contact's after a restore: 0 at a node that serves the revoking list. Unconfirmed messages: unbounded in number, shown with no sender (availability, not integrity).
  - **What stays.** A node that withholds the revoking list, or an honest node that has not stored it, confirms the revoked device at the first fetch of the open, and its messages are then shown as the contact's: unbounded in number and time against a withholding node. Against an honest node it lasts until the next send or accept to the contact on the product path (one list fetch per send), or until the next open on the Profile path, after the node stores the list. Cost to the attacker: the keys and session of a device the contact revoked, a restored copy, and being, or isolating the receiver onto, the one directory node a send asks. This is residual R9 of ADR 0014 on the receive side, closed by PS-925 (milestone M2.6, before Gate M2); PS-1157 (milestone M3) detects a restored client profile copy, fetches every contact list after it and resets the session ratchets, which closes the key-reuse row.
  - **Pins** (`crates/sdk/src/profile/sessions/first_message/tests/sessions/`): `rolled_back_profile.rs` holds `a_restored_profile_copy_shares_no_cipher_block_beyond_the_header_and_the_peer_refuses_the_repeat` (one payload sent twice under the reused key shares no cipher block beyond the header, the repeated counter is refused, the next counter opens), `a_restored_session_starting_copy_shares_nothing_beyond_the_header` and `a_restored_copy_opens_a_blob_it_had_already_read`; `first_send_after_open.rs` and `first_send_after_open/receive_standing.rs` hold the send-side and receive-side pins, among them `a_restored_profile_shows_no_message_of_a_revoked_key_as_the_contact_and_refuses_it_after_a_list_fetch`, `a_restored_profile_shows_none_of_many_messages_of_a_revoked_device_as_the_contact` and `a_node_that_withholds_the_revoking_list_confirms_the_revoked_device_after_a_restore`.
- **R8 parameter lockout.** A header raised on one reading of the machine can meet a smaller one later. Mitigations: the raise is capped at total RAM / 8 (2.5), the headroom check is advisory with Retry and Try anyway (2.4), and the floor re-wrap exists after one successful unlock (2.5). If the allocation really cannot succeed, the last resort is the seed (spec §3.5), not a silent weaker derivation. **Pins:** `upgrade_is_capped_by_total_ram_over_eight` (`crates/crypto/src/kdf/upgrade.rs`), `the_ram_check_is_advisory_retryable_and_skipped_by_proceed_or_unknown` (`crates/crypto/src/kdf/derivation.rs`); the bound these pins hold is the cap and the advisory check, not the floor re-wrap. **Closed by** card PS-052 (M4, as R5), before Gate M4 (PS-057). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **R9 a password change does not revoke an old key-file copy** (2.11; threat model §2.2). A key-file copy made before the change, together with the old password, still unwraps the root key and the database key and opens the database. Accepted for the normal password change by the user decision of 2026-10-23 (row U6). **Bound:** the current key file refuses the old password; the copy opens only together with the old password, and only the database state that the copy's keys open; a copy alone gives the Argon2 cost of guessing that password and nothing more. **Pins:** `a_changed_password_refuses_the_old_password` and `a_changed_password_opens_the_profile_with_the_new_password` (`crates/sdk/src/profile/tests/change_password.rs`: the root key, and so the wrap of the database key, does not change), `all_state_is_in_the_database_and_a_password_change_only_rewrites_the_key_file` (`crates/store/tests/it/database/sqlcipher.rs`: the database file is byte-equal after the change). An old copy opens because of exactly these two facts, so these pins fail on any change that would make it stop opening; no test of its own is needed. **Closed by** card PS-251 (M4: the rotation of the root key and the database key after a suspected compromise; after it the old copy no longer opens the database), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.

### 2.11 The database key is random and wrapped under the root key, not derived

The `SQLCipher` database key is 32 bytes from the OS CSPRNG, made once per profile (ADR 0013 row 7), and stored wrapped under the root key. Values (record layout, AAD): spec §3.3, the bullet on the database key. It is never derived from the password, from the unlock key or from the root key.

- **A password change re-wraps only the root key; a root-key change re-wraps only the 61-byte database key; neither re-encrypts the database.** Changing the password, removing or adding one, a parameter raise and a new factor change only the wrap of the root key (2.5, 2.7). A key derived from the password or from the root key would change on each of those actions, and the whole database would have to be re-encrypted (a rekey rewrites every page).
- **The database key never depends on the password.** The password protects the root key only. A database key derived from the password would inherit the password's entropy and its Argon2id cost model, and a wrong guess of the password would also be a guess of the database key. An independent random key is 256 bits whatever the password is, for a copy of the database made without the key file. A copy of the key file together with the password still unwraps the root key and then this key (threat model §2.2).
- **The label is the purpose.** The AAD names the purpose, so this ciphertext cannot be taken for any other wrap under the same root key (registered in ADR 0001 §2.3, amendment A9; spec §3.13.10).

Consequence, stated in the threat model: because the root key and the database key do not change with the password, a key-file copy made before a password change, together with the old password, still unwraps the root key and then the database key and opens the database ([threat model 2.2](../security/threat-model.md#22-a-thief-with-the-disk-or-a-copy-of-the-database); the closer is the M4 card that rotates the root key and the database key after a suspected compromise). The residual is accepted for the normal password change (user decision 2026-10-23); the spec states the rule in [spec 3.3](../architecture/v1-design.md#33-local-key-protection).

## 3. Rejected alternatives

1. **Keep scrypt N=2^18 r=8 p=1.** The spec replaces it; Argon2id is the RFC 9106 recommendation and is memory-hard with a better-studied tuning story.
2. **Argon2d or Argon2i.** Argon2d is exposed to side channels; Argon2i needs more passes for the same resistance.
3. **The RFC 9106 second option (64 MiB, t=3) or the OWASP minimum as the floor.** Spec §3.3 sets 256 MiB.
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

- ADR 0001 (`docs/adr/0001-seed-and-identity-derivation.md`): style and crate pins; spec §3.13.5 rules 9 and 10 and §3.13.10 (label registry style).
- Spec: `docs/architecture/v1-design.md` §2.2, §3.3, §3.4, §3.5, §9.
- RFC 9106 Argon2 (§4 parameters, §5.3 test vector, §7.3-7.4): https://www.rfc-editor.org/rfc/rfc9106.html
- RFC 5869 HKDF (§2.2, §3.1): https://www.rfc-editor.org/rfc/rfc5869
- NIST SP 800-63B §5.1.1.2 (NFKC or NFKD for memorized secrets): https://pages.nist.gov/800-63-3/sp800-63b.html
- UAX #15 Unicode Normalization Forms (stability, §12.1 stabilized strings): https://www.unicode.org/reports/tr15/
- RustCrypto `argon2` 0.5.3 and `blake2` 0.10.6 sources; `unicode-normalization` 0.1.25: https://crates.io/crates/unicode-normalization
- Evidence code: `spikes/s2-argon/` (`src/`, `kat.py`, `kat.out`, `openssl_check.sh`, `clippy.toml`, `lint_check.sh`).
