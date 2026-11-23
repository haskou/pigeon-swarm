<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0013 — Randomness: sources, hedging and generator failure

- Status: **Accepted**. Section 5.1 records a **user decision of 2026-10-23** (no
  user-supplied entropy).
- Date: 2026-10-23
- Author: SL-PS234 (security-lead) · Reviewer: technical-director (card PS-234)
- Spec: `docs/architecture/v1-design.md` §3.16 (the values and rules of this ADR), §1 (decision log), §3.2 (devices,
  linking), §3.3 (local key protection), §3.4 (invariants on secrets), §4.5 (mailboxes, challenges)
- Inputs: spec §3.13.10 (registry of `pigeon.` strings), §3.13.4 (seed generation), §3.13.5 rule 9 (which
  generator each crate uses); spec §3.3.3 to §3.3.7 (wrap format, salts, nonces); ADR 0006 (OpenMLS); ADR 0008
  (keystore factor); card PS-021 (wrapped `SQLCipher` key, `crates/crypto/src/local_protection/database_key.rs`)
- Relation to other ADRs: **refines spec §3.3.6 and §3.3.7** (where the wrap salts and nonces come from), spec
  §3.13.4 and §3.13.3 (`OsRng.unwrap_err()` becomes the aborting draw path of section 3.6) and spec §3.15.3 row `0x10`
  (the T1 value, row 20); **layout, lengths, keys and vectors are unchanged**
- Open follow-ups: section 7

Amended 2026-10-23 by PS-234 (ADR written; user decisions: no user-supplied entropy, no hedge for libsignal key generation in v1).
Amended 2026-10-23 by PS-235 and PS-265 (rows 3 to 8 go through the aborting draw path; row 21, ML-DSA signing randomness).
Amended 2026-10-24 by PS-243, PS-367 and PS-376 (the rules `RngImpl`, `MacroRng` and `GeneratedCode` of spec §3.16.8 rule 8).
Amended 2026-10-24 by PS-117, PS-420, PS-387, PS-188 and PS-492 (rows 22 to 27; row 10 withdrawn).
Amended 2026-10-25 by PS-510 and PS-592 (row 28; row 16, the QR nonce is OS only).
Amended 2026-10-29 by PS-238 and PS-746 (F1 done; rows 3 and 9 take the process context).
Amended 2026-10-30 by PS-826 (row 29).
Amended 2026-11-01 by PS-211, PS-750, PS-741 and PS-864 (row 20 hedged; OS-only keys are their own types in rows 9, 26 and 27; row 30).
Amended 2026-11-04 by PS-934 (the CLI runs the start-up health check).
Amended 2026-11-06 by PS-973 (row 20 takes the process context).
Amended 2026-11-07 by PS-516, PS-585 and PS-1022 (the `OUT_DIR` files of `pigeon-proto`; the body states the decision in force).
Amended 2026-11-08 by PS-970 (section 3.5: `Fingerprint` draws no randomness).
Amended 2026-11-11 by PS-951 (row 31).
Amended 2026-11-14 by PS-1217 (residual risk R4 states the rotation of the root key).
Amended 2026-11-16 by PS-1261 (rows 32 to 34: the bounded uniform draw).
Amended 2026-11-16 by PS-1293 (values and rules moved to spec §3.16; this page keeps the reasons).

## 1. Context

Every key, salt, nonce and unguessable identifier Pigeon makes starts as output of a random generator. Spec §3.13.5
rule 9 fixed **which** generator each crate calls (`rand09::rngs::OsRng` in `pigeon-crypto`, `rand::rngs::SysRng`
elsewhere, never `ThreadRng`), but nothing said what happens when the generator is **weak** instead of absent, which
values could survive a weak generator, or what the process does when the generator fails. This ADR fixes the threat
model, makes the values Pigeon derives itself **hedged** (they stay unpredictable if either the generator or the
device secret is good), and fixes failure handling and a start-up health check; spec §3.16.3 lists every random
value with a security role and its source.

Every draw site is listed in the inventory of spec §3.16.3 (column "Made in"); section 9 gives the search that finds them.

## 2. Threat model (decision D1)

**Out of scope: a compromised operating system or hypervisor.** Whoever controls the kernel, the hypervisor or the
process's memory reads the seed, the root key and every session key directly; making the generator stronger
changes nothing for them. The same holds for malware running as the user on desktop (it can read the process or
the keystore through the user's session; spec §3.4 and ADR 0008 deal with that, not this ADR).

**In scope: a generator whose output is weak or repeated while the rest of the system is honest.** Known classes,
each with a real precedent:

| Class | Example | What it does to us |
|---|---|---|
| Library bug in the generator | Debian OpenSSL, CVE-2008-0166 (2006-2008): the PRNG seeded with at most 2^15 values, so every key generated on Debian and Ubuntu was guessable | Keys, salts and nonces drawn in that window are enumerable by anyone |
| Faulty CPU instruction | AMD Ryzen 3000 `RDRAND` returned `0xFFFFFFFF` with the success flag set (2019); AMD Zen 5 `RDSEED` 16- and 32-bit forms return 0 with the success flag set (AMD-SB-7055, CVE-2025-62626) | A source that trusts the instruction alone gets constant output |
| Cloned virtual machine or restored snapshot | A VM image cloned after first boot, or a running VM snapshotted and resumed twice | Any user-space generator state (a seeded `ChaCha`, `ThreadRng`) and any in-memory secret are duplicated; both copies produce the same "random" values |
| Fork without exec | A process forks and both halves keep using a user-space generator | Same as a clone, inside one machine |
| Early boot or a sandbox without the syscall | `getrandom(2)` blocked or filtered; fallback to an unseeded source | Low-entropy output, or an error |
| Wrong use of a good generator | A seeded `StdRng`, `seed_from_u64`, a test generator in product code | Deterministic output |

Goals: (G1) no single generator failure makes a Pigeon-derived salt, nonce, key or identifier **predictable** to
someone who does not hold a device secret; (G2) no generator failure makes two AES-GCM encryptions under one key
**reuse a nonce with different inputs**; (G3) a generator that **fails** (returns an error) or is **grossly broken**
(all zeros, constant output) stops the process before any value is used; (G4) the cases hedging cannot cover are
named, with what covers them.

## 3. Decision

Each subsection 3.N below states the decision and its reasons. Its values and rules are in spec §3.16.N (the same N). "Rule 3.8.N" is rule N of spec §3.16.8.

### 3.1 One source: the operating system's generator, drawn per value (decision D2)

Every random value with a security role starts from the operating system's generator, drawn per value through `getrandom`. No user-space generator state in Pigeon code holds a value with a security role between draws, no Pigeon process forks without exec, and Pigeon never calls a library function that picks its own generator when a variant that takes an `rng` exists (rules 1 to 4: spec §3.16.1). The kernel generators mix many sources (interrupt timing, CPU instruction, boot seed) and, on Linux since 5.18, reseed when a VM generation ID changes; a cloned VM or a fork would duplicate user-space generator state.

### 3.2 The hedged derivation (decision D3)

A value that Pigeon itself derives (not one drawn inside libsignal, OpenMLS, libp2p or `SQLCipher`) is **hedged** whenever a device secret exists when the value is made. The condition (at least 256 bits of entropy), the derivation (`R`, `S`, `X`, HKDF-SHA-256) and the hedge secrets are in spec §3.16.2.

Why this shape:

- **Either input is enough.** If `R` is uniform and unknown, `HMAC(R, ·)` is a PRF keyed by `R` and the output is
  uniform even if `S` leaks. If `R` is weak or known (Debian-style bug, stuck CPU instruction), HKDF-Extract with a
  known salt is still an extractor over `S` (RFC 5869 §3.1 lets the salt be public; Krawczyk 2010) and the output
  is unpredictable to anyone without `S`. Putting `R` in the salt and the secret in the IKM, never XOR, is what
  makes both directions hold.
- **Nonces are bound to what they protect (G2).** For an AES-GCM nonce, `X` is the plaintext and `context` is the
  full AAD, so under a **constant** `R` the nonce is a function of (key-derived `S`, plaintext, AAD): two seals that
  get the same nonce under the same key have the same plaintext and AAD (up to a 2^-96 collision of the 96-bit
  output), so their ciphertexts and tags are identical and nothing leaks (no keystream reuse, no GHASH-key
  recovery). With a uniform `R` the nonce is a uniform 96-bit value, exactly as today. This is the
  misuse-resistance of a synthetic IV (the argument behind RFC 8452), obtained without changing the AEAD that spec §3.3
  fixes.
- **Values made many times carry a counter.** Values a device or node makes repeatedly (identifiers, challenge
  nonces) put a process-local counter and the wall-clock start time in `context`, so a constant `R` still yields
  distinct values inside one process and across restarts.

Why these hedge secrets:

- Using a key derived from the root key (`HK`) rather than the root key itself keeps the root key out of every other derivation (one key, one purpose).
- Until the node has a persistent secret, node values stay on the OS generator alone, because a hedge key drawn at start from the same generator adds no independence.
- The password is not a hedge secret: it has low entropy, and the root-key wrap already depends on it. A factor of ADR 0008 is not one either: it exists only on some tiers, and a construction that changes with the tier is harder to test than the gain is worth.

### 3.3 Inventory: every random value with a security role

The inventory is in spec §3.16.3: one numbered row per value, with its length, where it is made, its source, its rule, its `S` and `X`, its domain, its `context` and its card. "ADR 0013 row N" cites row N of that table. Randomness that is designed later (for example the private-network secret of ADR 0003 and ADR 0010, invitation tokens) joins the inventory, with its source and rule, in the card that designs it.

### 3.4 Where hedging is impossible, and what covers it (decision D4)

Hedging needs a device secret. At account creation nothing secret exists yet: the seed is the first secret of the account, and every later secret derives from it. The same holds for the root key when no seed is in memory (row 3) and for the node's first identity (row 18). What covers them, and the other cases of this kind, is in spec §3.16.4. A generator that is subtly weak (low entropy but not constant) at that moment is not detected; that is residual risk R1 (section 6).

### 3.5 Randomness drawn inside libraries

**libsignal XEdDSA is hedged by construction.** Read from source, libsignal `b2a5c30`,
`rust/core/src/curve/curve25519.rs`, `PrivateKey::calculate_signature` (l.66-117):

```rust
let mut random_bytes = [0u8; 64];
csprng.fill_bytes(&mut random_bytes);
let key_data = self.secret.to_bytes();
...
let mut hash1 = Sha512::new();
let hash_prefix = [0xFEu8, 0xFFu8, /* 30 more 0xFF */ 0xFFu8];
hash1.update(&hash_prefix[..]);
hash1.update(&key_data[..]);
for message_piece in message { hash1.update(message_piece); }
hash1.update(&random_bytes[..]);
let r = Scalar::from_hash(hash1);
```

The signing nonce is `r = SHA-512(0xFE ‖ 0xFF^31 ‖ k ‖ M ‖ Z)` with `k` the private scalar and `Z` 64 bytes from the
generator Pigeon passes (`hash1` of the XEdDSA specification, signal.org/docs/specifications/xeddsa). A repeated,
constant or all-zero `Z` therefore gives a deterministic signature (as Ed25519 does), never a reused nonce under two
messages, so a broken generator cannot leak the device auth key or the identity key through signatures (no
ECDSA-style `k` reuse). Every Pigeon signature goes through this function (`crates/crypto/src/device_auth.rs`
`sign`, prekey signatures in `prekeys.rs`, identity records per ADR 0011).

**libsignal key generation is not hedged.** `PrivateKey::new` (same file, l.26-37) clamps 32 bytes straight from the
generator; `kem::KeyPair::generate`, PQXDH (`rust/protocol/src/session.rs` l.237 base key, `ratchet.rs` l.55 Kyber
encapsulation) and the ratchet (`ratchet.rs` l.77) draw the same way. These values (row 14) rely on the OS
generator. Feeding libsignal a hedged stream instead (`HK` as `S`, a counter as `context`) would cover them against
a predictable generator; it puts a Pigeon construction under every session key (question F5). **Decided (user decision 2026-10-23): libsignal key generation keeps the plain OS generator in v1, without a hedge; revisit later.**

**libsignal `Fingerprint` draws no randomness.** Read from source, libsignal `b2a5c30`,
`rust/protocol/src/fingerprint.rs`: `Fingerprint::new` (l.194-209) and `get_fingerprint` (l.160-192) are SHA-512 over their
arguments and take no generator; the file imports `rand` only inside its `#[cfg(test)]` module (l.219, l.363, l.428 and l.483). The account safety
number of `pigeon-crypto` (`SafetyNumber::between`, spec §3.13.9) is a pure function of two public keys and
adds no row to section 3.3.

**OpenMLS (note for the MLS cards, F4 = PS-241).** Read from source, `openmls_rust_crypto` 0.6.0 `src/provider.rs`: the
provider `RustCrypto` holds `rng: RwLock<rand_chacha::ChaCha20Rng>` seeded **once** by `ChaCha20Rng::from_entropy()`
(l.50; `rand_core` 0.6.4, which calls `getrandom` 0.2 and **panics** on failure), never reseeded. Every
`OpenMlsRand::random_array`/`random_vec` (l.695) and every `signature_key_gen` (l.282-353) draws from that state. A
fork or a VM snapshot duplicates it, which D2 rule 2 forbids for Pigeon's own values. HPKE inside the provider uses
`hpke-rs-rust-crypto` 0.7.0 `HpkeRustCrypto::prng()` (`src/lib.rs` l.293): a fresh `ChaCha20Rng` seeded from
`UnwrapErr(SysRng)` per `Hpke` instance (also panics on failure). The requirements for the MLS cards are in spec §3.16.5.

**libp2p.** `libp2p-identity` 0.3.0 `src/ed25519.rs` l.190 generates the node key with
`rand::make_rng::<rand::rngs::StdRng>()`; `libp2p-noise` 0.47.0 `src/protocol.rs` l.172 gives `snow` a fresh
`StdRng` from `make_rng` per handshake. With the `thread_rng` feature of `rand` 0.10.3 enabled in our graph
(`cargo tree -e features -i rand@0.10.3`), `make_rng` seeds from `ThreadRng`: ChaCha12, reseeded from `SysRng` every
1024 blocks, panics if a reseed fails, and **not reseeded on fork** (`rand-0.10.3/src/rngs/thread.rs`). D2 rule 3
(no fork without exec) and the health check cover it; the node key becomes persistent in PS-103.

**`SQLCipher`.** Per-page IVs and the file salt come from `sqlcipher_openssl_random`, i.e. OpenSSL 3.6 `RAND_bytes`
(bundled `sqlite3.c` of `libsqlite3-sys` 0.38.2). With the raw-key mode of PS-021 the file salt is not used for key
derivation. An IV repeat under a broken generator would reveal equal leading blocks of two versions of a page
(AES-CBC); page HMACs keep integrity. Accepted as third-party (residual risk R2).

### 3.6 Generator failure aborts the process (decision D5)

A generator that returns an error is not retried and not replaced by another generator, and no partially filled buffer is used (rules: spec §3.16.6). Why an explicit abort in `pigeon-crypto`: libsignal's APIs take an infallible `CryptoRng`, so the generator handed to them is `OsRng.unwrap_err()` in behaviour. `UnwrapErr` panics on error (`rand_core-0.9.5/src/lib.rs` l.300-317), and the workspace builds with `panic = "unwind"`: a tokio task turns a panic into a `JoinError` and an FFI boundary may catch it, so the process would go on after unwinding out of libsignal in the middle of an operation, with session stores possibly half updated. The abort is written with `write_all`, not `eprintln!`: it panics when standard error cannot be written, and under `panic = "unwind"` that panic would leave the failure path before the abort.

Why a poison flag and a Worker host on the web: on `wasm32-unknown-unknown`, `std::process::abort()` is an `unreachable` trap: the call that trapped ends, but the Worker, its wasm memory (with any key in it) and its event loop survive, and there is no standard error.

### 3.7 Start-up health check (decision D6)

Once per process, before the first value with a security role is drawn, a health check draws two blocks from the OS source and refuses an all-zero block or two equal blocks; its refusal is the failure of section 3.6 (rules: spec §3.16.7). What it is not: it catches a stuck or zero-filling source (the RDRAND and RDSEED cases, an unfilled buffer, a broken backend), not low entropy; no test can measure the entropy of 64 bytes. Low entropy is what the hedging of section 3.2 covers where a secret exists, and residual risk R1 where none does.

### 3.8 Rules for code (summary for PS-235 and PS-236)

The rules are in spec §3.16.8. One decision of rule 8 is kept here with its reason: the scan of the rule `RngImpl` is lexical and does not expand macros: `cargo expand` is not in the dev image, `rustc -Zunpretty=expanded` needs a full build, and the guards are a per-file scan that runs before any build.

What stays open: (a) a `macro_rules!` crate from a dependency is an ordinary library in the lock and
the metadata, so it is not told apart (a dependency on `rand_core` is legitimate for a library); (b) a procedural
macro that spells the trait without `rand_core` in its own closure, relying on a `rand` the calling crate names,
is not seen by the lockfile rule (`rand` 0.10 is allowed in product crates), so a new procedural-macro package in
`Cargo.lock` stays a review item; (c) the guard checks that the listed build script is the listed one and that
nothing else is included, not what the listed script writes: a change to `crates/proto/build.rs` is a review item
(it is also a normal non-test file, so the lexical scans read it); (d) the macro rule reads the kinds from a
cargo cache, so it needs the manifests of the locked packages on disk (`cargo fetch --locked`), and fails loudly
when they are not; (e) build scripts of dependencies are not members and are not read.

## 4. Review checklist of the custom constructions

Three constructions are introduced: C1 the hedged derivation (3.2), C2 the health check (3.7), C3 the aborting draw
path (3.6).

| Item | C1 hedged derivation | C2 health check | C3 aborting draw |
|---|---|---|---|
| DoS cost paid before rejection | One OS draw of 32 bytes and two HMAC-SHA-256 per value. The only remote trigger is a node challenge (row 12, after PS-240), issued after the connection and request limits of PS-128 and the challenge caps of PS-166; the cost is of the order of today's draw (one 32-byte OS draw on the aborting path, PS-774) | Two 32-byte draws once per process; not remotely triggerable | None; abort is immediate |
| Bypass paths | Direct `OsRng`/`SysRng`/`ThreadRng` calls in other crates (PS-236 guard, plus rule 3.8.4); library-internal generators (section 3.5: libsignal keys, unhedged by decision F5, OpenMLS PS-241, libp2p, `SQLCipher`); on the web a page script replacing `crypto.getRandomValues` (covered by the dedicated Worker and CSP of gate G6, PS-072); the outbound side: weak keys made by a **peer's** device hurt that peer's sessions and are outside our control | A library that seeds its own generator before the check runs (OpenMLS provider; requirement (d) of spec §3.16.5); a binary that skips the explicit call still gets the `OnceLock` check on the first `pigeon-crypto` draw | On wasm32 the abort is a trap that leaves the Worker alive: closed by the poison flag and the Worker host (3.6). A caught panic from a library's own `unwrap_err` (OpenMLS, `ThreadRng` in libp2p) is not routed through C3; listed in residual risk R3 |
| Revocation and expiry timing | `HK` lives while the profile is unlocked and is zeroized on lock; a password change does not change the root key, so `HK` is unchanged (correct: its secret did not change). `NHK` follows the node secret's lifetime (PS-103) | Valid for the life of the process; a source that breaks later is caught only by the per-draw all-zero check | — |
| Bootstrap and stale-state recovery | First secrets (seed, root key without a seed, node identity) cannot be hedged (3.4). A cloned running VM duplicates `HK` and may repeat `R`: values then repeat **across** the clones (same profile in both), while counters and the plaintext and AAD binding keep them distinct **inside** each clone. The root key (row 3) and the device auth key (row 9) carry the process context of rows 26 and 27 (start time read once ‖ per-domain counter), so a restart, a second draft or a re-link under the same seed gets a new value; so does the T1 value (row 20), so a second re-wrap of one root key onto T1 gets a new factor; a VM resumed twice repeats the context (R4) | Runs again at every start, so a restored snapshot is checked when its process restarts, not when a running process is resumed | — |
| Secrets reaching env, disk or logs | `HK`, `NHK` and `R` live in zeroizing secret types, never logged or stored; derived salts and nonces are public by design and stored in the wraps | Failure message is fixed text; the drawn blocks are zeroized | Fixed text written with `write_all`, no error detail, no bytes; on the web no text, and the Worker host terminates the Worker, dropping its memory (3.6) |
| Canonical form of every hashed input | `R` 32 bytes; `S` and `X` fixed length per domain (or u32 BE length prefix); `info = domain ‖ 0x00 ‖ context`, domains registered and NUL-free; context fields fixed length or u16 BE length-prefixed in table order | No hashing | No hashing |

## 5. Alternatives rejected

### 5.1 User-supplied entropy (mouse movement, device motion) — user decision 2026-10-23

Asking the user to move the mouse or the phone at account creation, and mixing those samples into the seed, is
**rejected** (user decision 2026-10-23, through the producer). Reasons:

1. **The OS pools already mix many sources**, including input timing on desktops, and on Linux `getrandom` (flags
   `0`, which both `getrandom` versions use, spec §3.16.1) blocks until the kernel generator is seeded, so there is no
   "not yet seeded" window for the user to fill.
2. **The entropy is unmeasurable.** Pointer paths and accelerometer traces are highly predictable and are quantized,
   smoothed and rate-limited by the OS and the browser; nothing can say how many bits a gesture added, so the step
   gives no guarantee to point to.
3. **Malware can read the same sensors.** Input events and motion sensors are readable by other software running as
   the user (and on the web by the page's scripts), so the samples are not secret from exactly the attacker who
   might also weaken the generator.
4. **It adds friction at account creation**, the step where the user already writes down and confirms the seed
   (spec §3.5), for no measurable gain.
5. **On the web, motion sensors need a permission** (iOS Safari `DeviceMotionEvent.requestPermission()`, the
   `accelerometer`/`gyroscope` permission policy), which adds a prompt and fails on desktops without sensors.

Hedging (3.2) and the health check (3.7) cover the in-scope threats where they can be covered; user entropy would not
change residual risk R1 measurably.

### 5.2 Other alternatives

- **Read `RDRAND`/`RDSEED` directly or add a CPU source of our own.** The kernel already mixes the CPU instruction
  with other sources; the AMD cases of section 2 show raw CPU output can be stuck while reporting success.
  `getrandom` uses its `rdrand` backend only for SGX or when a build selects it with the `getrandom_backend` cfg (`backends.rs`); our builds do neither.
- **A user-space generator seeded once (as the OpenMLS provider does).** Faster, but its state is duplicated by a
  fork or a VM clone and does not react to a VM generation change; a draw per value from the kernel does.
- **Fully deterministic values (derivation without `R`).** With a good generator the hedged form is never weaker,
  and a derivation without fresh input makes every past "random" value a pure function of the secret, so one later
  secret leak reveals all of them and repeated wraps always reveal their equality.
- **AES-GCM-SIV for the wraps.** Spec §3.3 fixes AES-256-GCM with AAD; binding the hedged nonce to the
  plaintext and the AAD gives these wraps the same nonce-misuse property without a format change or a new AEAD.
- **The password or the ADR 0008 factor as a hedge secret.** The password has low entropy; the factor exists only on
  some tiers (3.2).
- **`panic = "abort"` for the whole workspace instead of an explicit abort.** It would change the behaviour of every
  panic in every product, including the Node.js binding, which is outside this card; the explicit abort is local to
  the draw path.
- **Hedging libsignal's key generation in v1.** Rejected for v1 (F5, user decision 2026-10-23): it would put a Pigeon
  construction under every session key; libsignal keeps the plain OS generator, and the question may be revisited later (3.5).

## 6. Consequences

- Pigeon-derived salts, nonces, keys and identifiers hedged with a hedge secret of section 3.2 (every row of section 3.3 whose rule is "Hedged", except row 25; row 3 only when a seed is in memory, section 3.4; row 12 only from PS-240) stay unpredictable to an outsider if either the generator or the device secret is good; row 25, whose secret is shared, gets G2 only; and an AES-GCM nonce can repeat under one key only together with its plaintext and
  AAD (G1, G2).
- A failing or grossly broken generator stops the process before any value is used (G3).
- Three new crate-private pieces in `pigeon-crypto` (C1 to C3), one registered `pigeon.random.` domain per derived row of section 3.3 (spec §3.13.10, `crates/proto/src/signing_domains.rs`), and one new secret type
  (`HK`).

Residual risks (G4):

- **R1** A generator that is weak but not constant at the moment the **first** secret is made (seed, root key
  without a seed, node identity) is not detected or compensated. Every later secret derives from or is hedged with
  that first one, so its quality bounds the account's. Mitigated only by the OS generator's own design (3.1).
  **Bound:** a stuck, all-zero or failing source is refused before the first value is drawn and the process aborts;
  what passes the check is the OS generator's output. **Pins:** `the_health_check_refuses_zero_constant_and_failing_generators`
  and `every_refusal_aborts_the_process_with_the_fixed_line` (`crates/crypto/src/random.rs`). **Closed by** card PS-255
  (M4: the same health check at the start of the desktop client and the web Worker), before Gate M4 (PS-057). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **R2** Values drawn inside libsignal (row 14), OpenMLS (row 17, until PS-241), libp2p (row 18) and `SQLCipher` (row 19)
  are not hedged; libsignal signatures are (row 15). libsignal key generation stays unhedged by the user decision of
  2026-10-23 (F5: not in v1, revisit later); its draws still go through the aborting path of 3.6. **Pins:**
  `the_aborting_generator_fills_and_varies` and `every_refusal_aborts_the_process_with_the_fixed_line`
  (`crates/crypto/src/random.rs`). **Closed by** card PS-241 (M6: the OpenMLS provider draws from the crypto
  generator), before Gate M6 (PS-088), and the seed row of card PS-916 (M5: the libp2p and other dependency draws without
  the hedge, `SQLCipher` row 19 among them), before Gate M5 (PS-065); both gates depend on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **R3** Libraries that panic on generator failure (`ThreadRng`, `from_entropy`, `UnwrapErr(SysRng)` in hpke-rs) do
  not go through the abort of C3; under `panic = "unwind"` a caught panic may let the process continue. No value is
  returned from a failed draw, so this is a consistency risk, not a weak-value risk. **Bound:** our own draws abort
  the process on any refusal; a library panic returns no value. **Pins:** `every_refusal_aborts_the_process_with_the_fixed_line`
  (`crates/crypto/src/random.rs`) and `an_all_zero_r_aborts_the_draw` (`crates/crypto/src/random/uniform/tests.rs`). **Closed by** card PS-241 (M6: the
  OpenMLS provider, and with it hpke-rs, draws through the abort of C3), before Gate M6 (PS-088), and the seed row of
  card PS-916 (M5, `ThreadRng` in libp2p), before Gate M5 (PS-065); both gates depend on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12.
- **R4** Clones of a running VM (or a VM resumed twice from one snapshot) share `HK`, the process start time and the counters, and may repeat `R`, so their hedged values, the root key and the device key (rows 3 and 9) included, can be equal across clones;
  this is the state-duplication problem of any cloned device and is not solved by randomness. The same holds under
  any **constant `R`** (a stuck generator that the health check did not catch, or a clone): the wrap salts of
  row 5 depend only on `HK` and the preamble, so the **no-password HKDF salt repeats for a given preamble** and every
  no-password wrap of that root key and factor gets the same wrap key, which is the situation spec §3.3.6
  (finding 4 of SL-PS067) avoids with a per-wrap salt. It stays safe: the nonce is bound to the plaintext and the
  AAD (section 3.2), so the repeated wraps are byte-identical encryptions of the same root key, with no nonce reuse
  over different inputs, and a leaked wrap key opens only wraps of the root key it was made for, so it gives nothing
  that a leak of the current wrap key would not give. The salt depends on the root key through `HK`, so the rotation
  of the root key after a suspected compromise (user decision 2026-10-23, milestone M4, card PS-251) makes a new `HK`
  and with it new values of rows 5 to 8, so a wrap key of the old root key opens none of the new wraps. Under a constant
  `R` this holds only if the new root key differs from the old one: the source and rule of the rotated root key join
  row 3 in the card that builds the rotation (section 3.3), which hedges it (PS-251). A VM resumed twice also repeats the fresh bytes of row 31, so two plain ratchet
  messages under one reused message key show their common leading cipher blocks again; the clones share the whole
  profile; on Linux since 5.18 the kernel reseeds on a VM generation change (section 3.1), and other platforms have no
  such reseed. Likewise a password wrap keeps its Argon2 salt across password changes, so an
  attacker holding an old and a new wrap of one user tests each guess against both for one Argon2 cost; the salt's
  job, separating users, is kept by `HK`. With a working generator both salts are fresh per wrap, as spec §3.3.7
  requires. Under a constant `R` the database key of row 7 also repeats for a given root key (its only inputs are `HK`
  and the format version); it is made once per root key (at profile creation, and again only by the rotation above,
  after a new `HK`), so this matters only for a profile re-created from the same root key (PS-235 review).
  **Bound:** clones repeat values only where every hedge input repeats; a different process start time or a
  different input gives a different value under a constant `R`, and repeated wraps are byte-identical, never a nonce
  over two inputs. **Pins:** `a_constant_r_still_gives_distinct_nonces_and_salts_for_distinct_inputs`
  (`crates/crypto/src/random.rs`), `two_start_times_give_distinct_device_keys_under_a_constant_r` and
  `a_constant_generator_still_gives_each_profile_its_own_key` (`crates/crypto/src/local_protection/device_key_hedge_tests.rs`).
  **Closed by** card PS-251 (M4: the rotation of the root key, with the rotated key hedged), before Gate M4 (PS-057),
  which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12; the rotation
  is the user decision of 2026-10-23.

## 7. Open follow-ups

- **F3 = PS-240** Node hedge key from the persistent node secret, hedged challenge nonces behind
  `random::node_challenge_nonce` (rows 11, 12; the abort on generator failure holds since PS-774) — node-engineer,
  2 points, after PS-103 (which must provide a persistent node secret of ≥ 256 bits).
- **F4 = PS-241** Pigeon `OpenMlsProvider` with the `pigeon-crypto` generator (spec §3.16.5 requirements a to d) — the MLS
  provider card of phase 3 (crypto-engineer).
- **F5 — decided, no card.** Whether libsignal receives a hedged generator (row 14): **no, not in v1** (user decision
  2026-10-23); libsignal key generation keeps the plain OS generator through the aborting draw path of 3.6; revisit later.
- F1 (PS-238, rows 9, 23 and 24) and F6 (PS-242, the guard of the draw sites) are done; F2 (PS-239, row 10) is withdrawn (spec §4.5.10).

## 8. References

- RFC 5869, HKDF: https://www.rfc-editor.org/rfc/rfc5869 (§3.1 salt, §3.2 info)
- H. Krawczyk, "Cryptographic Extraction and Key Derivation: The HKDF Scheme", CRYPTO 2010: https://eprint.iacr.org/2010/264
- RFC 8452, AES-GCM-SIV (synthetic-IV misuse resistance): https://www.rfc-editor.org/rfc/rfc8452
- XEdDSA and VXEdDSA specification: https://signal.org/docs/specifications/xeddsa/
- CVE-2008-0166 (Debian OpenSSL predictable PRNG): https://www.debian.org/security/2008/dsa-1571
- AMD Ryzen 3000 `RDRAND` returning `0xFFFFFFFF` (2019): https://www.phoronix.com/news/Ryzen-3K-RdRand-Systemd-Maybe
  and https://www.metzdowd.com/pipermail/cryptography/2019-October/035421.html
- AMD-SB-7055, Zen 5 `RDSEED` returning 0 with success (CVE-2025-62626): https://www.phoronix.com/news/AMD-SB-7055-RDSEED-Zen-5
- `getrandom(2)`, Linux man page: https://man7.org/linux/man-pages/man2/getrandom.2.html
- Sources read in the cargo volumes, at the versions of spec §3.16: libsignal `rust/core/src/curve/curve25519.rs`,
  `rust/protocol/src/session.rs`, `rust/protocol/src/ratchet.rs`, `rust/protocol/src/state/kyber_prekey.rs`;
  `rand_core-0.9.5/src/lib.rs`; `rand_core-0.6.4/src/lib.rs` (`from_entropy`); `rand-0.10.3/src/lib.rs`
  (`make_rng`) and `src/rngs/thread.rs`; `getrandom-0.3.4` and `getrandom-0.4.3` `src/backends.rs` and backends;
  `libp2p-identity-0.3.0/src/ed25519.rs`; `libp2p-noise-0.47.0/src/protocol.rs`;
  `openmls_rust_crypto-0.6.0/src/provider.rs`; `hpke-rs-rust-crypto-0.7.0/src/lib.rs`;
  `libsqlite3-sys-0.38.2/sqlcipher/sqlite3.c`

## 9. Reproduce

Every source claim above and in spec §3.16 can be re-read through `./dev` (the cargo volumes are mounted; nothing is written):

```sh
grep -rnE 'OsRng|SysRng|thread_rng|rand::rng|rand::random|fill_bytes|random_range' crates apps --include='*.rs'   # every draw site; skip test code
./dev sh -c 'cd /usr/local/cargo/git/checkouts/libsignal-*/b2a5c30/rust && sed -n 66,117p core/src/curve/curve25519.rs'
./dev sh -c 'cd /usr/local/cargo/registry/src/*/ && sed -n 30,52p openmls_rust_crypto-0.6.0/src/provider.rs \
  && sed -n 286,295p hpke-rs-rust-crypto-0.7.0/src/lib.rs && sed -n 186,192p libp2p-identity-0.3.0/src/ed25519.rs \
  && sed -n 168,174p libp2p-noise-0.47.0/src/protocol.rs && sed -n 103,113p rand-0.10.3/src/lib.rs \
  && grep -n "getrandom_fn(" getrandom-0.3.4/src/backends/linux_android_with_fallback.rs'
./dev cargo tree --locked --offline -e features -i rand@0.10.3   # shows rand feature "thread_rng"
```

The `openmls_rust_crypto` and `hpke-rs-rust-crypto` sources are in the registry volume because spike S4 fetched them
(`spikes/s4/Cargo.lock`); they are not yet in the workspace lockfile.
