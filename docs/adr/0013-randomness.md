<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0013 — Randomness: sources, hedging and generator failure

- Status: **Accepted**. Section 5.1 records a **decision** (no
  user-supplied entropy).
- Spec: the values and rules of this ADR are in section 3 of this page. The designs it touches: [ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps) (devices,
  linking), [ADR 0002 section 2.1.1](0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules) (local key protection), [ADR 0001 section 2.7.2](0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5) (invariants on
  secrets), [ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) (mailboxes, challenges).
- Inputs: ADR 0001 section 2.3.1 (registry of `pigeon.` strings), section 2.6.1 (seed generation), section 2.7.1 rule 9
  (which generator each crate uses); ADR 0002 sections 2.3.1 to 2.7.1 (wrap format, salts, nonces); ADR 0006 (OpenMLS); ADR 0008
  (keystore factor); the wrapped `SQLCipher` key (`crates/crypto/src/local_protection/database_key.rs`)
- Relation to other ADRs: **refines ADR 0002 section 2.6.1 and ADR 0002 section 2.7.1** (where the wrap salts and nonces come from), ADR 0001 section 2.6.1 and ADR 0001 section 2.5.1 (`OsRng.unwrap_err()` becomes the aborting draw path of section 3.6) and ADR 0008 §2.8 row `0x10`
  (the T1 value, row 20); **layout, lengths, keys and vectors are unchanged**
- Open follow-ups: section 7

## 1. Context

Every key, salt, nonce and unguessable identifier Pigeon makes starts as output of a random generator. ADR 0001 section 2.7.1
rule 9 fixed **which** generator each crate calls (`rand09::rngs::OsRng` in `pigeon-crypto`, `rand::rngs::SysRng`
elsewhere, never `ThreadRng`), but nothing said what happens when the generator is **weak** instead of absent, which
values could survive a weak generator, or what the process does when the generator fails. This ADR fixes the threat
model, makes the values Pigeon derives itself **hedged** (they stay unpredictable if either the generator or the
device secret is good), and fixes failure handling and a start-up health check; section 3.3 lists every random
value with a security role and its source.

Every draw site is listed in the inventory of section 3.3 (column "Made in"); section 9 gives the search that finds them.

## 2. Threat model (decision D1)

**Out of scope: a compromised operating system or hypervisor.** Whoever controls the kernel, the hypervisor or the
process's memory reads the seed, the root key and every session key directly; making the generator stronger
changes nothing for them. The same holds for malware running as the user on desktop (it can read the process or
the keystore through the user's session; ADR 0001 section 2.7.2 and ADR 0008 deal with that, not this ADR).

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

Each subsection 3.N below states the decision and its reasons, then the values and rules of the same N. "Rule 3.8.N" is rule N of section 3.8. D1 to D6, G1 to G4, R1 to R4, C1 to C3 and F1 to F6 name its decisions, goals, residual risks, constructions and follow-ups. The rows of section 3.3 are cited by number as "ADR 0013 row N".

Versions read from source on 2026-10-23 (cargo volumes `pigeon-cargo-git` and `pigeon-cargo-registry`, through `./dev`): libsignal commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (v0.105.4, [ADR 0001 section 2.8.1](0001-seed-and-identity-derivation.md#281-the-libsignal-pin-and-what-a-bump-re-reads)); `rand` 0.9.5 and 0.10.3; `rand_core` 0.6.4 and 0.9.5; `getrandom` 0.2.17, 0.3.4 and 0.4.3; `libp2p-identity` 0.3.0; `libp2p-noise` 0.47.0; `snow` 0.10.0; `openmls` 0.9.2, `openmls_rust_crypto` 0.6.0, `hpke-rs-rust-crypto` 0.7.0 (not yet in the workspace lockfile); `openssl-src` 300.6.1+3.6.3; `quinn-proto` 0.11.19, `libp2p-quic` 0.14.0, `libp2p-tls` 0.7.0, `rcgen` 0.13.2. Read from source on 2026-12-05, at the versions of the workspace lockfile: `getrandom` 0.2.17 (its Linux backend, section 3.1 rule 1); `libsqlite3-sys` 0.40.0 with `sqlcipher-src` 420.0.0+sqlcipher-4.20.0-sqlite-3.54.1-libtomcrypt-1.18.2 (bundled `SQLCipher` 4.20.0) and `openssl-src` 300.6.1+3.6.3 (section 3.5). Read from source on 2026-12-23: `rustls` 0.23.46, `aws-lc-rs` 1.18.2 and `aws-lc-sys` 0.46.0 (section 3.5)

### 3.1 One source: the operating system's generator, drawn per value (decision D2)

Every random value with a security role starts from the operating system's generator, drawn per value through `getrandom`. No user-space generator state in Pigeon code holds a value with a security role between draws, no Pigeon process forks without exec, and Pigeon never calls a library function that picks its own generator when a variant that takes an `rng` exists (rules 1 to 4 below). The kernel generators mix many sources (interrupt timing, CPU instruction, boot seed) and, on Linux since 5.18, reseed when a VM generation ID changes; a cloned VM or a fork would duplicate user-space generator state.

1. Every random value with a security role starts from the **operating system's generator**, read through
   `getrandom`, and only `pigeon-crypto` reads it: through `rand09::rngs::OsRng` (rand 0.9, `getrandom` 0.3). Every
   other crate takes such a value from a `pigeon-crypto` function (row 12; ADR 0001 section 2.7.1 rule 9). Three `getrandom`
   versions are in the graph: 0.3, the one Pigeon reads; 0.4, under libp2p; and 0.2, under `password-hash` (through
   `rand_core` 0.6, from which Pigeon never draws) and under `ring`, whose `SystemRandom` makes the TLS certificate key
   of row 18. Read from source for 0.3 and 0.4: on Linux both call the `getrandom` syscall with flags `0`
   (`getrandom-0.3.4/src/backends/linux_android_with_fallback.rs`, `getrandom-0.4.3/.../linux_android_with_fallback.rs`),
   which blocks until the kernel generator is seeded, and fall back to `/dev/urandom` only after polling
   `/dev/random` (`use_file.rs`). Read from source for 0.2.17, which on `x86_64` and `aarch64` Linux compiles
   `src/linux_android_with_fallback.rs` (`src/lib.rs`; the crate feature `linux_disable_fallback` is off in our graph):
   `getrandom_inner` calls `util_libc::getrandom_syscall`, which is `libc::syscall(SYS_getrandom, buf, len, 0)`, so flags
   `0`, which blocks until the kernel generator is initialised; `util_libc::sys_fill_exact` continues a short read and
   retries `EINTR`, and returns any other error to the caller. The fallback is taken only when a zero-length probe call
   fails with `ENOSYS` (a kernel older than 3.17) or `EPERM` (blocked by seccomp) (`is_getrandom_available`); it then reads
   `/dev/urandom`, opened once and never closed, and only after `use_file::wait_until_rng_ready` has seen `/dev/random`
   readable through `poll` with no timeout (`src/use_file.rs`, `get_rng_fd`). macOS uses `getentropy`, Windows 10+ `ProcessPrng`, the web build
   `crypto.getRandomValues` (`wasm_js` backend, ADR 0005). The kernel generators mix many sources
   (interrupt timing, CPU instruction, boot seed) and, on Linux since 5.18, reseed when a VM generation ID changes.
2. **No user-space generator state for any value with a security role.** Each value is drawn when it is needed; no
   seeded `StdRng`, `ChaCha*Rng`, `SmallRng`, `ThreadRng`, `rand::rng()` or `rand::random()` holds state between
   draws in Pigeon code (a cloned VM or a fork would duplicate it). A guard enforces this in every product crate.
3. **No fork without exec.** No Pigeon process calls `fork` and continues running Rust code in the child
   (`std::process::Command`, which execs, is fine). Library generators that keep state (`ThreadRng` under libp2p,
   section 3.5) are then not duplicated inside one machine.
4. Pigeon never calls a library function that picks its own generator when a variant that takes an `rng` exists.
   Known case: libsignal `KyberPreKeyRecord::generate` (`rust/protocol/src/state/kyber_prekey.rs`, draws from its own
   `OsRng.unwrap_err()`); `crates/crypto/src/prekeys.rs` builds the record with `KyberPreKeyRecord::new` from a key
   pair generated with Pigeon's generator, and must keep doing so. The same rule covers the generators Pigeon code
   names: only the draw functions of section 3.8 rule 9 hold an operating-system generator, and no body holds
   `ThreadRng` or the mock `StepRng`.

### 3.2 The hedged derivation (decision D3)

A value that Pigeon itself derives (not one drawn inside libsignal, OpenMLS, libp2p or `SQLCipher`) is **hedged** whenever a device secret with at least 256 bits of entropy exists when the value is made. The derivation (`R`, `S`, `X`, HKDF-SHA-256) and the hedge secrets are below.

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
  recovery). With a uniform `R` the nonce is a uniform 96-bit value, like a plain random nonce. This is the
  misuse-resistance of a synthetic IV (the argument behind RFC 8452), obtained without changing the AEAD that ADR 0002 section 2.1.1
  fixes.
- **Values made many times carry a counter.** Values a device or node makes repeatedly (identifiers, challenge
  nonces) put a process-local counter and the wall-clock start time in `context`, so a constant `R` still yields
  distinct values inside one process and across restarts.

Why these hedge secrets:

- Using a key derived from the root key (`HK`) rather than the root key itself keeps the root key out of every other derivation (one key, one purpose).
- A node value is hedged only with a secret that was not drawn from the same generator at start: `NHK` derives from the node secret that the first start sealed under the operator key, so a node that has no sealed node secret hedges nothing and makes no hedged value (it never falls back to the generator alone).
- The password is not a hedge secret: it has low entropy, and the root-key wrap already depends on it. A factor of ADR 0008 is not one either: it exists only on some tiers, and a construction that changes with the tier is harder to test than the gain is worth.

The derivation of such a value:

```
R    = 32 fresh bytes from the OS generator (section 3.1), one draw per value; an all-zero R aborts (section 3.7)
IKM  = S ‖ X
         S  the row's secret (section 3.3), fixed length per domain
         X  the row's extra secret input: empty, or, for an AEAD nonce, the plaintext being sealed
            (fixed length per domain; a future domain with variable plaintext writes u32 BE length ‖ plaintext)
PRK  = HKDF-Extract(salt = R, IKM)                                      RFC 5869, HMAC-SHA-256
OKM  = HKDF-Expand(PRK, info = domain ‖ 0x00 ‖ context, L)              L = the value's length (≤ 64)
```

- **Canonical inputs.** `R` is 32 bytes; `S` and `X` have a fixed length per domain (or a u32 BE length prefix);
  the domain is a registered `pigeon.` string ([ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4), kind "HKDF info"), which never contains `0x00`,
  so the `0x00` after it ends it unambiguously and two domains can never produce the same `info`; every `context`
  field has a fixed length or a u16 BE length prefix, in the order the table gives. One value of the inputs has one
  encoding.
- **Secret buffers.** The `S ‖ X` input buffer, `R` and the PRK live in zeroizing buffers that are wiped when
  the derivation returns; `S ‖ X` is never built in a plain `Vec` or array.
- **No new primitive.** HKDF-SHA-256 is the `hkdf` 0.13 and `sha2` 0.11 already fixed by [ADR 0001 section 2.7.1](0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) rule 9; the
  derivation is a custom construction and is reviewed as one (section 4).

**The hedge secrets.**

- **Client hedge key** `HK = HKDF-Expand(HKDF-Extract(salt = none, IKM = root key), "pigeon.random.hedge-key.v1", 32)`.
  It exists while the profile is unlocked, is a secret type in `pigeon-crypto` (zeroized on drop; no `Clone`,
  `Debug`, `Display`, `Serialize` or bytes getter; a `trybuild` test bound to its field type, not a hand-written
  marker impl), and is never stored.
- **Seed** (64 canonical ASCII bytes, [ADR 0001 section 2.1.2](0001-seed-and-identity-derivation.md#212-the-seed-canonical-form-and-typed-input)): the hedge secret of the root key, when a seed is in memory
  at the moment the root key is made (account creation, restore, linking after provisioning).
- **Node hedge key** `NHK = HKDF-Expand(HKDF-Extract(salt = none, IKM = the node secret of one network (32 bytes)),
  "pigeon.random.node-hedge-key.v1", 32)`: one secret per network, so one `NHK` per network (ADR 0031 section 5.2:
  one sealed file per secret per network). The node secret, its seal and `NHK` are built in `pigeon-crypto`
  (`node_keys`, rows 11 and 37 to 40). The node opens its sealed node secret at start and derives `NHK` once for its
  challenge nonce source (row 12); the `admission-token issue` command opens the same sealed secret and the draw of
  row 45 derives `NHK` inside `pigeon-crypto`, so neither caller holds `NHK` bytes (there is no byte exit).
- **Not hedge secrets:** the password and a factor of ADR 0008 (the reasons are above).

### 3.3 Inventory: every random value with a security role

The inventory below has one numbered row per value, with its length, where it is made, its source, its rule, its `S` and `X`, its domain, and its `context`. "ADR 0013 row N" cites row N of that table.

"OS" means the OS generator of section 3.1 with the failure rule of section 3.6. "Hedged" means section 3.2 with the
listed `S`, `X`, domain and context. Domains are registered in [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4).
This subsection **refines [ADR 0002 section 2.6.1](0002-password-kdf.md#261-combining-password-and-factor-hkdf-labels) and [ADR 0002 section 2.7.1](0002-password-kdf.md#271-salt-fresh-values-password-change-the-wrap)** (rows 5 and 6: the salts and nonces stay 16 and 12 bytes, fresh
per wrap whenever the generator works, in the same place of the same layout) and ADR 0008 §2.8 row `0x10` (row 20);
layout, lengths, keys and vectors are unchanged. Randomness that is designed later (for example the private-network
secret of ADR 0003 and ADR 0010, invitation tokens) joins this inventory, with its source and rule, in the design that
adds it.

| # | Value | Length | Made in | Source | Rule (v1) | `S` / `X` | Domain | `context` (in order) |
|---|---|---|---|---|---|---|---|---|
| 1 | Recovery seed (`AccountEntropyPool`) | 64 chars | `keys/src/entropy_pool.rs` through `crypto/src/seed/generation.rs`, via `creation::begin` | libsignal `AccountEntropyPool::generate` with `AbortingRng`, the aborting draw path (section 3.6) | OS only: **no secret exists yet** (section 3.4) | — | — | — |
| 2 | Seed confirmation group | index 0..16 | `crypto/src/creation.rs` | `AbortingRng` (section 3.6), `random_range` | OS only; no secret role (it says which group to retype, [ADR 0001 section 2.5.1](0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed)) | — | — | — |
| 3 | Root key | 32 | `crypto/src/local_protection/key_material.rs` `RootKey::generate` (context from `create_password_only_with_seed`) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs`; `random::fill` without a seed | Hedged when a seed is in memory; OS only otherwise (section 3.4). A repeated `R` with the same seed does not repeat the root key | seed (64) / — | `pigeon.random.root-key.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter (as rows 26 and 27; a value made many times, section 3.2) |
| 4 | Client hedge key `HK` | 32 | `crypto/src/local_protection/hedge_key.rs` | — | Derived from the root key (section 3.2), not drawn | root key | `pigeon.random.hedge-key.v1` | — (plain HKDF, no `R`) |
| 5 | Argon2 salt of a password wrap; HKDF salt of a no-password wrap | 16 | `crypto/src/local_protection/wrap_writer.rs` `write` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged | `HK` / — | `pigeon.random.wrap-salt.v1` | version ‖ mode ‖ kind ‖ flags (the 4 preamble bytes of the wrap, [ADR 0002 section 2.7.1](0002-password-kdf.md#271-salt-fresh-values-password-change-the-wrap) layout) |
| 6 | AES-GCM nonce of a root-key wrap | 12 | `crates/crypto-primitives/src/local_protection.rs` `RootKey::wrap_nonce` (the root key never leaves the primitive layer; `seal.rs` `root_key_wrap_nonce` only calls it) | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD | `HK` / root key (32) | `pigeon.random.wrap-nonce.v1` | u16 BE len(AAD) ‖ AAD (the wrap's full AAD: KDF header or salt ‖ version ‖ mode ‖ kind ‖ flags) |
| 7 | `SQLCipher` database key | 32 | `crypto/src/local_protection/database_key.rs` `create_database_key` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged | `HK` / — | `pigeon.random.database-key.v1` | format version (1 byte) |
| 8 | AES-GCM nonce of the wrapped database key | 12 | `database_key.rs` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD | `HK` / database key (32) | `pigeon.random.database-key-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.store.sqlcipher.v1` ‖ version) |
| 9 | Device auth key ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps)) | 32 | `crypto/src/device_auth.rs` `DeviceAuthKey::generate_hedged` (a profile's own key; `store` `DeviceState` creates it), the only drawing constructor of the type; OS only: `TemporaryDeviceAuthKey::generate` (`crypto/src/identity_records/linking_bundle/temporary_device_key.rs`, the temporary linking key, row 16) and `DeviceAuthPublicKey::stand_in` (stand-in public keys, the scalar dropped inside `crypto`) | `random::hedged` (`R` from the aborting draw path, section 3.6); `random::fill` for the OS-only keys | Hedged when a profile is unlocked; OS only otherwise. The same seed gives the same root key and `HK` on every profile of an account, and a device list refuses a key it ever listed, so a repeated `R` must not repeat the key. An OS-only key is never a `DeviceAuthKey`: the temporary linking key is its own type `TemporaryDeviceAuthKey` with no conversion into `DeviceAuthKey` and no sealing, and a stand-in is only a public key; `DeviceAuthKey` is built only by `generate_hedged` and by `open_sealed`, which decrypts the stored key inside `device_auth.rs`, so no writable key block leaves that file; tests draw OS-only keys through `DeviceAuthKey::generate_for_tests`, compiled only with the `test-support` feature | `HK` / — | `pigeon.random.device-auth-key.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter (as rows 26 and 27) |
| 10 | ~~Mailbox id ([ADR 0021 section 2.1.1](0021-mailbox-write-permission.md#211-keys-and-identifiers-values-and-rules))~~ **Withdrawn** ([ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules), [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) [A21]): the id is not drawn: it is `SHA-256("pigeon.mailbox-id.v1" ‖ MK_public)` | 32 | — (not drawn) | — | None: derived from the mailbox key (row 26) | — | `pigeon.random.mailbox-id.v1` stays registered, never defined | — |
| 11 | Node hedge key `NHK` | 32 | `crypto-primitives/src/node_keys.rs` `NodeHedgeKey::derive`, reached through `crypto/src/node_keys.rs` `NodeHedgeKey::derive` (takes the `NodeCharter`) and inside `OperatorKey::seal_new_identity_seed` (row 40) | — | Derived from the node secret of one network, not drawn: one secret per network, so one `NHK` per network | node secret of the network | `pigeon.random.node-hedge-key.v1` | — (plain HKDF, no `R`) |
| 12 | Read and register challenge nonce ([ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)), the nonce of a notify stream ([ADR 0036](0036-mailbox-new-message-notice.md) rule 3: the same draw, one per stream, kept only in the task of its stream), and the order in which a pull asks its forwarders ([ADR 0040](0040-member-node-forwarding.md) section 2.1: the same draw, one per candidate, which are asked in the order of their nonces; these nonces are never sent, logged or kept) | 32 | `crypto/src/random.rs` `random::node_challenge_nonce(&NodeCharter, &NodeHedgeKey, &dyn Clock) -> Result<[u8; 32], CryptoError>`; callable only by crates that depend on `pigeon-node-charter`; the one holder of the `NodeHedgeKey` in `pigeon-node` is `node/src/nonce_source.rs` (section 3.8 rule 4) | `random::fill` (the aborting draw path, section 3.6) | Hedged with `NHK` (section 3.2): the node derives `NHK` once at start from its sealed node secret and hands it to its nonce source. When the clock cannot give the process start time the draw returns a typed error with no byte, the node issues no challenge and asks no forwarder, and nothing falls back to the generator alone | `NHK` / — | `pigeon.random.challenge-nonce.v1` | u64 BE process start time (ms) ‖ u64 BE process counter |
| 13 | libsignal registration id, prekey ids | u32 ranges | `crypto/src/session.rs`, `prekeys.rs` | `AbortingRng` (section 3.6), `random_range` | OS; public identifiers (sent in bundles), uniqueness only | — | — | — |
| 14 | libsignal key pairs: one-time, signed and Kyber prekeys; PQXDH base key and Kyber encapsulation; ratchet keys | 32 / ML-KEM seeds | inside libsignal, from the `rng` `crypto` passes (`prekeys.rs`, `session.rs`) | `AbortingRng` (section 3.6) | OS, through the aborting generator of section 3.6; **not hedged in v1** (section 3.5; F5, a decision) | — | — | — |
| 15 | XEdDSA signature randomness `Z` (device auth key, identity key) | 64 | inside libsignal `calculate_signature` | `rng` passed by `crypto` | OS; **hedged by libsignal itself** (section 3.5) | — | — | — |
| 16 | Linking: temporary identity, temporary device key and QR nonce ([ADR 0025 section 10](0025-device-linking-bundle.md#10-devices-the-user-steps), step 1) | nonce 16 | `crypto/src/identity_records/linking_bundle/temporary.rs` `generate_with` (the nonce, `random::fill`) and `crypto/src/identity_records/linking_bundle/temporary_device_key.rs` (the temporary device key) | — | Temporary identity: row 14; temporary device key: row 9, OS only. QR nonce (the linking nonce): **OS only**, through the aborting draw path, no domain: the profile is made only by linking, so `HK` never exists when the nonce is drawn, and a hedge of the nonce alone would add nothing while the temporary key pairs (row 14) are not hedged (ADR 0025 §2.1) | — | — | — |
| 17 | OpenMLS: leaf and path secrets, HPKE ephemeral keys, signature keys | — | the communities work (milestone M6) | `openmls_rust_crypto` provider generator (section 3.5) | Requirements for the MLS build in section 3.5 (F4) | — | — | — |
| 18 | libp2p internals: the client's connection identity; TLS ephemeral keys (X25519 and ML-KEM-768) and hello randoms; QUIC connection ids, stateless-reset key, address-validation tokens; TLS certificate key; the `pnet` nonce of each connection of a private network (24 bytes, sent in clear) | 32 / varies | inside libp2p, `libp2p-pnet`, `quinn-proto`, `rcgen`; the client's connection identity inside libp2p in `libp2p-client` (`SwarmBuilder::with_new_identity()`, a fresh Ed25519 key per connection, ADR 0018) | Connection identity: `StdRng` seeded from `ThreadRng`; TLS ephemeral keys and hello randoms: `aws-lc-rs`, `RAND_bytes` of AWS-LC, a generator per thread that takes OS entropy at each seeding (section 3.5); QUIC: `rand::rng()` (`ThreadRng`) in `quinn-proto` `cid_generator.rs`, `token.rs`, `config/mod.rs` l.187, except the reset key, which `libp2p-quic` `config.rs` l.167-172 derives from the keypair that the node hands it, built from the opened seed of row 40 (`derive_secret`, called inside libp2p, never by the node); TLS certificate key: `rcgen` `KeyPair::generate_for` with `ring` `SystemRandom` (OS) (section 3.5); `pnet` nonce: `rand::fill` (`ThreadRng`) in `libp2p-pnet` 0.27.0 `lib.rs`, 24 random bytes per connection | OS through rand's `ThreadRng`, `ring` or the generator of AWS-LC; covered by D2 rule 3 and by the health check, which the node runs at start before any of these draws, and the CLI at start before it builds a connection (section 3.7); the node's own identity is not drawn by libp2p (row 40) | — | — | — |
| 19 | `SQLCipher` per-page IVs and file salt | 16 | inside `SQLCipher` | OpenSSL 3.6 `RAND_bytes` (`sqlcipher.c` of `sqlcipher-src`, `sqlcipher_openssl_random`; section 3.5) | OS through OpenSSL's DRBG (reseeds on fork: the `fork_id` check of `providers/implementations/rands/drbg.c`); not hedged (third-party) | — | — | — |
| 20 | T1 `os-keychain` factor value (ADR 0008 §2.3 rule 3, ADR 0008 §2.8 row `0x10`) | 32 | `crypto/src/local_protection/factor_modes/os_keychain.rs` `create_with_os_keychain` (when the T1 tier is set up for a new root key) and `rewrap_onto_os_keychain` (each time an existing root key is re-wrapped onto T1: a move of a password-only profile, the link of a new device), one shared draw | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6) | Hedged; drawn by `pigeon-crypto` and handed to the `platform` store adapter. Both flows have the root key **before** the T1 value (the root key takes no input from the factor), so `HK` always exists. The re-wrap of an existing root key repeats `HK`, so under a constant `R` an empty context would give the same value at every retry and every later move, and a superseded item would open the new wrap | `HK` / — | `pigeon.random.os-keychain-value.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter (as rows 3, 9, 26 and 27; a value made many times, section 3.2) |
| 21 | ML-DSA signing randomness `rnd` ([ADR 0012 section 10.7](0012-crypto-agility-and-pq-roadmap.md#107-the-ml-dsa-implementation-rustcrypto-ml-dsa-011) condition 7) | 32 | `crypto/src/identity_pq.rs` `IdentityPqKey::sign` | `random::nonzero_block` | OS: drawn by `pigeon-crypto` through the aborting path (an all-zero block aborts, section 3.7) and handed to `sign_randomized` in a one-shot generator; **hedged by FIPS 204 itself** (ρ″ = H(K ‖ rnd ‖ μ)), as row 15 is by libsignal | — | — | — |
| 22 | History object id (ADR 0019 §2.4) | 32 | `crypto/src/history/object_id.rs` `fresh` | `random::nonzero_block` for `R` | Hedged, bound to the plaintext | `HK` / u32 BE len(plaintext) ‖ plaintext | `pigeon.random.history-object-id.v1` | format version ‖ cipher id ‖ key version ‖ u64 BE process start time (ms) ‖ u64 BE process counter |
| 23 | AES-GCM nonce of the wrapped device auth key | 12 | `crypto/src/local_protection/device_key_wrap.rs` `DeviceAuthKey::wrap` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD | `HK` / device auth key (32) | `pigeon.random.device-auth-key-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.store.device-auth-key.v1` ‖ version ‖ u32 BE registration_id) |
| 24 | AES-GCM nonce of the sealed private prekeys | 12 | `crypto/src/local_protection/prekey_wrap.rs` `PrivatePrekeys::seal` | `random::hedged_pieces` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD | `HK` / u32 BE len(plaintext) ‖ plaintext of the private prekeys (at most 16 820 bytes; a variable-length `X`, section 3.2) | `pigeon.random.private-prekeys-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.store.private-prekeys.v1` ‖ version ‖ u32 BE registration_id ‖ u8 device_id) |
| 25 | AES-GCM nonce of a sealed rendezvous record of a private network ([ADR 0010 section 2.3](0010-rendezvous-on-amino.md#23-private-networks-a-sealed-ipns-record-accepted-construction); not built yet) | 12 | not in code | — | Hedged from the first version, bound to plaintext and AAD; `R` from the aborting draw path. `S` is the per-epoch **nonce key**, derived from the network key and shared by every member: it is not a device secret, so it gives G2 (no nonce reuse with different inputs, even across members with the same broken generator) and not G1, which a nonce does not need | nonce key of the epoch (32) / the padded plaintext (8 192, fixed) | `pigeon.random.rendezvous-nonce.v1` | u16 BE len(AAD) ‖ AAD (41 bytes: blob version ‖ name public key (32) ‖ u64 BE seq) |
| 26 | Mailbox key `MK` ([ADR 0021 section 2.1.1](0021-mailbox-write-permission.md#211-keys-and-identifiers-values-and-rules) and [ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules); a libsignal `KeyPair`, one per mailbox) | 32 | `crypto/src/mailbox_key.rs` `MailboxKey::generate` (takes the root key, no `Option`), the only drawing constructor of the type; OS only: `MailboxPublicKey::stand_in` (`crypto/src/mailbox_stand_in.rs`) and `MailboxRegistration::stand_in` (`crypto/src/mailbox_registration.rs`), stand-in keys, the scalar dropped inside `crypto` | — | Hedged; a profile is always unlocked when a mailbox is made. An OS-only key is never a `MailboxKey`: the constant-work stand-ins use their own types `StandInMailboxKey` and `StandInMailboxWriteKey`, with no conversion and no sealing, and the node gets only their public results; `MailboxKey` is built only by `generate` and by `open_sealed`, which decrypts the stored key inside `crypto/src/mailbox_scalar.rs`, so no writable key block leaves that file; tests draw OS-only keys through `MailboxKey::generate_for_tests`, compiled only with the `test-support` feature | `HK` / — | `pigeon.random.mailbox-key.v1` | u64 BE process start time (ms, read through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter (a value made many times, section 3.2) |
| 27 | Mailbox write key `WK` ([ADR 0021 section 2.1.1](0021-mailbox-write-permission.md#211-keys-and-identifiers-values-and-rules) and [ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules); a libsignal `KeyPair`, one per mailbox and registration version) | 32 | `crypto/src/mailbox_write_key.rs` `MailboxWriteKey::generate` (takes the root key, no `Option`), the only drawing constructor of the type; OS only: `MailboxWritePublicKey::stand_in` (stand-in public keys, the scalar dropped inside `crypto`) | — | Hedged. As row 26. A write key another device made is never a `MailboxWriteKey`: the grant reader of `crypto/src/write_grant.rs` yields a `ReceivedWriteKey`, its own type with no conversion into `MailboxWriteKey`, and its seal is row 30; `MailboxWriteKey` is built only by `generate` and `open_sealed` (`generate_for_tests` in tests; `duplicate` only repeats the same key) | `HK` / — | `pigeon.random.mailbox-write-key.v1` | the same as row 26, with the counter of its own domain |
| 28 | AES-GCM nonce of the sealed mailbox key `MK` and write key `WK` | 12 | `crypto/src/local_protection/mailbox_key_wrap.rs` `MailboxKey::wrap`, `MailboxWriteKey::wrap` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD (rule D3 of section 3.2: the root key, hence `HK`, is in hand whenever a key is sealed; as rows 6 and 8). The count bound of random 96-bit nonces is not what the hedge covers: it covers a generator that repeats `R` (a cloned VM, a fork), which would give two seals under one root key the same nonce and leak the XOR of two scalars and the GHASH key | `HK` / the 32-byte scalar of the key | `pigeon.random.mailbox-key-nonce.v1` (`MK`), `pigeon.random.mailbox-write-key-nonce.v1` (`WK`) | u16 BE len(AAD) ‖ AAD (label `pigeon.store.mailbox-key.v1` or `pigeon.store.mailbox-write-key.v1` ‖ version ‖ mailbox id (32) ‖ public half (33): 93 or 99 bytes) |
| 29 | AES-GCM nonce of the sealed recovery seed ([ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) [A27]) | 12 | `crypto/src/local_protection/seed_wrap.rs` `SealedSeed::seal` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD (rule D3 of section 3.2: the root key, hence `HK`, is in hand whenever the seed is sealed; as rows 23 and 28). Sealed once per profile (creation, recovery, linking activation, or the first seed-holding open of a profile that has no sealed seed yet) | `HK` / the 64 seed bytes (fixed length) | `pigeon.random.seed-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.store.seed.v1` ‖ version ‖ account id (32)) |
| 30 | AES-GCM nonce of a sealed received write key ([ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) [A30], [ADR 0021 section 2.5.1](0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules)) | 12 | `crypto/src/local_protection/mailbox_key_wrap/received.rs` `ReceivedWriteKey::wrap` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD (rule D3 of section 3.2: the root key, hence `HK`, is in hand whenever a received key is sealed; as row 28, with the same reason). The scalar `X` is chosen by the granter, not by this device. That does not weaken the nonce: `HK` and `R` stay secret, and a repeated `R` with the same scalar and AAD gives the same nonce only over the same plaintext | `HK` / the 32-byte scalar of the received key | `pigeon.random.received-write-key-nonce.v1` | u16 BE len(AAD) ‖ AAD (label `pigeon.store.received-write-key.v1` ‖ version ‖ mailbox id (32) ‖ public half (33): 100 bytes) |
| 31 | Fresh bytes of a plain ratchet padded plaintext ([ADR 0011, Plain ratchet padding](0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2), padding version 2) | 11 | `crypto/src/random/padding_fresh.rs` `padding_fresh_bytes` (one caller: `core/src/padding.rs` `ratchet_header`) | `random::fill`, the aborting draw path (section 3.6) | **OS only**, no domain: the bytes only stop block equality under a message key that a rolled-back profile uses again (ADR 0002 §2.10, R7); why the hedge rule of section 3.2 does not bind is below the table | — | — | — |
| 32 | Delay before a write-key rotation ([ADR 0021 section 2.6.1](0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules): uniform over 1 h to 48 h in whole seconds, one draw per mailbox) | 8 per try | `crypto/src/random/uniform.rs` `uniform_below` with `UniformUse::RotationDelay` (caller: the write-key rotation) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6), once per try | Hedged; a rotation is planned only while a profile is unlocked, so `HK` exists: the function takes the root key itself, never an `Option`, and has no OS-only path. **Uniform by rejection sampling**, with no modulo reduction of a rejected value: a try is the 8 output bytes read as a `u64` BE `x`; with the bound `n` (a `NonZeroU64`, so a bound of 0 cannot be written) the zone is `n.wrapping_neg() % n` (that is, 2^64 mod n); a try with `x > u64::MAX - zone` is rejected and the next try draws a fresh `R` with the next counter, otherwise the result is `x mod n`. Bound 1 still draws one try and gives 0. No cap on the tries: a try is rejected with a chance below 1/2 at any bound and below 2^-46 at bounds up to 169 201, so a cap would be a branch that never runs. A generator error or an all-zero `R` aborts (section 3.6 and section 3.7); the only errors are the clock reading (`CryptoError::ClockBeforeEpoch`, `CryptoError::Internal`) and the derivation of `HK` (`CryptoError::Internal`) | `HK` / — | `pigeon.random.rotation-delay.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter, advanced once per **try**, not once per call (the context of rows 26 and 27; a value made many times, section 3.2) |
| 33 | Interval to the next re-check of the own device list (ADR 0027 O1: uniform over 15 to 45 minutes, drawn per network; the bounds are a validated client setting) | 8 per try | `crypto/src/random/uniform.rs` `uniform_below` with `UniformUse::RecheckInterval` (caller: the re-check of the own device list) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6), once per try | Hedged; the re-check runs only while a profile is unlocked. The rule of row 32 (rejection sampling, zone, bound 1, no cap, abort on a generator failure) | `HK` / — | `pigeon.random.recheck-interval.v1` | as row 32, with the counter of its own domain, advanced once per try |
| 34 | Node a re-check of the own device list asks (ADR 0027 O1: a randomly picked node of the network; the bound is the number of candidate nodes) | 8 per try | `crypto/src/random/uniform.rs` `uniform_below` with `UniformUse::RecheckNode` (caller: the re-check of the own device list) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6), once per try | Hedged; as row 33. The rule of row 32 | `HK` / — | `pigeon.random.recheck-node.v1` | as row 32, with the counter of its own domain, advanced once per try |
| 35 | Message id of a queued copy of the durable outbox (ADR 0021 §2.6.2): the identity of one sealed copy among the copies of its device | 16 | `crypto/src/random/message_id.rs` `message_id_bytes` (one caller: `core/src/outbox.rs` `MessageId::fresh`, called only by the seal path and the keep path of a pending copy of `pigeon-sdk`) | `random::fill`, the aborting draw path (section 3.6) | **OS only**, no domain: an id with no secret in it (a name of a row of the profile, shown in a delivery report, and sent only inside the session encryption: as the message id entry `0x0E` of the payload envelope, and named back by the delivery acknowledgement `0x0F`, ADR 0021 §2.6.2; no node and no observer of the wire sees it); a repeated id is refused by the put-if-absent of the store and by the check of the finished record of that name, a visible failure that loses no queued copy; a hedge would add a root-key read to every send for nothing, the reasoning of row 31 | — | — | — |
| 36 | Jitter of the wait before a queued copy is sent again (ADR 0021 §2.6.2: uniform in `[d × (1 − j), d]` of a backoff `d`, in milliseconds; the share `j` is a validated outbox setting) | 8 per try | `crypto/src/random/uniform.rs` `uniform_below` with `UniformUse::OutboxRetryJitter` (caller: the drain of the outbox in `pigeon-sdk`, through `core/src/outbox/timing.rs` `OutboxSettings::next_attempt`) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6), once per try | Hedged; the drain runs only while a profile is unlocked, so `HK` exists. The rule of row 32 (rejection sampling, zone, bound 1, no cap, abort on a generator failure). The draw is the one thing that keeps many clients from retrying a node at the same moment after it comes back | `HK` / — | `pigeon.random.outbox-retry-jitter.v1` | as row 32, with the counter of its own domain, advanced once per try |
| 37 | Operator hedge key `OHK` ([ADR 0031 section 6.2](0031-node-key-at-rest.md#62-new-rows-of-adr-0013-proposed-domains-are-working-names-until-registered-in-adr-0001-section-231)) | 32 | `crypto-primitives/src/node_keys.rs`, derived inside `OperatorKey::seal_new_node_secret` and `OperatorKey::seal_new_identity_seed` for one seal; never a type of its own, never returned | — | Derived from the operator key, not drawn | operator key | `pigeon.random.operator-hedge-key.v1` | — (plain HKDF, no `R`) |
| 38 | AES-GCM nonce of a sealed node key file (kinds `0x01` to `0x03`, ADR 0031 section 5.2) | 12 | `crypto-primitives/src/node_keys.rs` `OperatorKey::seal_new_node_secret` and `OperatorKey::seal_new_identity_seed`, called by `crypto/src/node_keys.rs` `seal_new_node_secret` and `seal_new_identity_seed` | the hedged derivation of section 3.2 (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD (as rows 6, 8 and 23; ADR 0031 section 6.1): the operator key exists whenever a node file is sealed | `OHK` / the 32-byte plaintext | `pigeon.random.node-file-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.node.sealed-key.v1` ‖ version ‖ kind ‖ n ‖ network id: 28 to 283 bytes) |
| 39 | Node secret of one network (ADR 0031 section 2) | 32 | `crypto-primitives/src/node_keys.rs` `OperatorKey::seal_new_node_secret`, reached only through `crypto/src/node_keys.rs` `seal_new_node_secret`, which returns the sealed file and nothing else | the hedged derivation of section 3.2 (`R` from the aborting draw path, section 3.6) | Hedged with `OHK`: the operator key exists before the first node secret (ADR 0031 section 6.1). The secret leaves `pigeon-crypto` only sealed; a node secret value exists only from `open_node_secret` | `OHK` / — | `pigeon.random.node-secret.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter ‖ u8 len(network id) ‖ network id (empty for the public instance; the length byte is written by `pigeon-crypto-primitives`) |
| 40 | Node identity key seed of one network (the Ed25519 seed of its `PeerId`, ADR 0031 section 5.5) | 32 | `crypto-primitives/src/node_keys.rs` `OperatorKey::seal_new_identity_seed`, reached only through `crypto/src/node_keys.rs` `seal_new_identity_seed`, which returns the sealed file and nothing else | the hedged derivation of section 3.2 (`R` from the aborting draw path, section 3.6) | Hedged with the `NHK` of the node secret of the same network, derived inside the seal (the caller never holds it on this path); made after that node secret exists. The seed leaves `pigeon-crypto` only sealed; a seed value exists only from `open_identity_seed` | `NHK` / — | `pigeon.random.node-identity-key.v1` | as row 39, with the counter of its own domain |
| 44 | Operator key (ADR 0031 section 5.1 rule 1) | 32 | `crypto/src/node_keys.rs` `draw_operator_key` (for the host command; written straight into the locked block of `pigeon-platform`, takes the `NodeCharter`) | `random::nonzero_block`, the aborting draw path (section 3.6) | **OS only**: it is the first secret of a node host, so no secret exists yet to hedge it with (section 3.4); an all-zero block aborts (section 3.7); no `OperatorKey` value is built on this path | — | — | — |
| 45 | Admission token of a node ([ADR 0021 section 2.3.1](0021-mailbox-write-permission.md#231-registration-values-and-rules)): the single-use secret a node owner hands to one person to open one mailbox on a token node | 32 | `crypto/src/admission_token.rs` `AdmissionToken::draw(&NodeCharter, &NodeSecret, &dyn Clock) -> Result<AdmissionToken, CryptoError>` (callable only with a `NodeCharter`; called from the `admission-token issue` subcommand of `pigeon-node`) | `random::fill`, the aborting draw path (section 3.6) | Hedged with `NHK`: the draw takes the `NodeSecret` and derives `NHK` inside `pigeon-crypto`, so the issuing command never holds `NHK`. `issue` holds the data-directory lock, reads the operator key and opens the node secret that the first start sealed; with no sealed node secret it is refused with a typed error, makes no node secret and never falls back to the generator alone. When the clock cannot give the process start time the draw returns a typed error and no token is made. The token is stored only as its hash (`pigeon.admission-token.v1`) | `NHK` / — | `pigeon.random.admission-token.v1` | u64 BE process start time (ms) ‖ u64 BE process counter |
| 46 | Id of one row of the local chat history ([ADR 0021 section 2.6.2](0021-mailbox-write-permission.md#262-durable-outbox-sender-side), "The id of a sent message"): the lasting name of a sent or received message among the rows of a conversation, which joins the row to the copies of its send | 16 | `crypto/src/random/history_row_id.rs` `history_row_id_bytes` (callers: `core/src/history/row_id.rs` `RowId::fresh`, called once per send by the sender's row and once per received text by `pigeon-sdk`) | `random::fill`, the aborting draw path (section 3.6) | **OS only**, no domain, for the reasoning of row 35: an id with no secret in it (a name of a record of the profile and a value shown to the front end); it is never sent, never in a payload, a request or a log line, and never equal to a copy id of row 35 or to the index of a row, because the index starts again at 0 when a conversation is deleted; a repeated id is refused by the put-if-absent of its pointer record (`HistoryDamaged`), a visible failure that stores nothing; a hedge would add a root-key read to every send for nothing | — | — | — |
| 47 | ML-KEM-1024 encapsulation to a new key of the security chip ([ADR 0008 section 2.8](0008-keystore-second-factor.md#28-kinds-constructions-and-labels-one-construction-per-kind), row `0x05`): the message `m` of FIPS 203, from which the shared secret and the ciphertext follow | 32 | inside libsignal, from the `rng` that `crypto/src/local_protection/factor_modes/hardware_key.rs` `make_key` passes to `pigeon_keys::kem::encapsulate` (once per new key, for `create_with_new_hardware_key` and `rewrap_onto_new_hardware_key`; a password change keeps the key and its ciphertext) | `AbortingRng` (section 3.6) | **OS only, not hedged**, as the Kyber encapsulation of row 14: section 3.2 hedges the values that Pigeon derives itself, not those drawn inside libsignal, and a hedged value here would need a second generator type (section 3.1). The secret is half of the input of a factor, and the P-256 half does not depend on this draw | — | — | — |

Rows 37 to 40 are those of [ADR 0031](0031-node-key-at-rest.md) section 6.2, and row 44 is the operator key of its
section 5.1. Row 47 is the encapsulation of [ADR 0008 section 2.8](0008-keystore-second-factor.md#28-kinds-constructions-and-labels-one-construction-per-kind). Row 45 is the admission token of [ADR 0021 section 2.3.1](0021-mailbox-write-permission.md#231-registration-values-and-rules). Rows 41 to 43 are reserved for decided designs that are not built: rows 41 and 42 for
[ADR 0032](0032-device-auth-pq-signature.md) section 9.2 and row 43 for the capacity challenge nonce of
[ADR 0033](0033-swarm-placement-capacity-and-loss.md) section 2.4. Each row is written here by the work that builds it,
with the number reserved here.

Rows 5 and 6 cover both wrap modes (password modes and the no-password mode); the mode byte in `context` and the AAD
keeps their outputs independent.

Rows 3, 9, 20, 26, 27, 32 to 34 and 36 share one context and one helper (`crates/crypto/src/random/process_context.rs`). The **process start
time** is read once per process, from the first value of any of the nine domains, through the `pigeon_platform::clock` port; the
**counter** is per domain (a root key does not consume a mailbox-key value), starts at 0 and counts the values of that domain made by
this process. For rows 32 to 34 and 36 a value is one try of a uniform draw, so the counter moves once per try, a rejected try included.
The context is 16 bytes, `u64 BE start time (ms) ‖ u64 BE counter`, appended to `info` after `domain ‖ 0x00` exactly as in
rows 26 and 27. Why rows 3 and 9: the same seed gives the same root key and the same `HK` on every profile of one account,
and `DeviceSet::add` refuses a device key that was ever listed (a revoked key never comes back); with a repeated `R` the
second profile of the account (a linking retry after a failed activation, a re-link after a removal, a recovery after a
wipe) would have made the same root key and the same device key and failed every time. The loss was availability only: the
repeated value is still unpredictable to anyone without the seed. The domain strings are `.v1`: a root key and a device key
are stored, never recomputed. A clock that reads before 1970 on the first value of the process refuses
the value (`CryptoError::ClockBeforeEpoch`; for a root key `LocalProtectionError::Internal`). Rows 39 and 40 take the
same 16 bytes from the same helper, each with a counter of its own, and append `u8 len(network id) ‖ network id`, so
two networks of one node never share a node secret or a seed under a repeated `R` (a clock before 1970:
`NodeKeyFileError::ClockBeforeEpoch`).

Why row 20 takes the process context: a profile that moves onto T1, or a new device
that links onto T1, re-wraps its **existing** root key, so `HK` is the same at every retry, every restart and every later
move onto T1. With an empty context a generator that repeats `R` would draw the same T1 value each time, and an item a
later move supersedes (ADR 0008 §2.3 rule 7 (c), a kept old factor, an entry still on the attempt list, a keyring backup)
would be a valid factor of the new wrap. section 3.2 gives one context shape per domain, so the set-up of a new root key
takes the same context as the re-wrap. The counter makes the values distinct inside one process and the start time
across restarts; a clone or a VM resumed twice is residual risk R4 (section 6), as for rows 3 and 9, and adds no new
residual (the clones share the whole profile). The domain is `.v1` (as for rows 3 and 9: the label and the value format
are those of the first version, and no stored T1 value is ever recomputed). Under a constant `R` the salt of row 5 (its context is the preamble) and the nonce of row 6 repeat across two
re-wraps of one root key, but the wrap key differs because the factor differs, so no (key, nonce) pair repeats.

Rows 26 and 27 ([ADR 0021 section 2.9.1](0021-mailbox-write-permission.md#291-randomness-and-the-strings-of-the-registry-values-and-rules); domains registered by [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) [A21]) are the keys of a mailbox: the
mailbox key and the write key, both drawn on the device. Row 10 is withdrawn: the mailbox id is derived from the mailbox
key, so nothing is drawn for it. The intro ticket of [ADR 0021 section 2.7.1](0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules) uses row 12 (the challenge nonce) unchanged; the
`Put` timestamp and `confirm_ts` come from the clock port and are not drawn.

Row 25 ([ADR 0010 section 2.3](0010-rendezvous-on-amino.md#23-private-networks-a-sealed-ipns-record-accepted-construction), not built yet; domain registered by [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) [A19]) is the first row whose `S` is a
**shared** secret. That is enough for what a nonce needs: under a constant `R` the nonce is a function of (nonce key,
plaintext, AAD), so two seals under one epoch key that get the same nonce have the same plaintext and AAD (up to a
2^-96 collision), whoever made them. The hedge secrets listed in section 3.2 stay the only ones for values that must be
unpredictable (G1).

Why row 31 is OS only, as row 16 argues for the linking nonce: (a) the value only stops two plain ratchet messages
under one reused message key from showing their common leading cipher blocks; those message keys and the ratchet keys
they come from are row 14, drawn from the OS without a hedge, so a generator weak enough
to defeat 11 OS bytes already makes those keys predictable, and a hedge here would protect nothing then; (b) in the case
the value exists for (a copy of the profile file put back, R7) the generator is live and independent of the copy, so the
OS bytes are fresh; (c) a hedge over the process context does not help in R4 (a VM resumed twice repeats `R`, the start
time and the counter), and a hedge bound to the payload would need `HK`, hence a read of the root key on every send path
of `pigeon-core` and `pigeon-sdk` and an HMAC over up to 258 KB per message: more exposure of the root key for a residual
that row 14 already leaves open. Rule 2 of section 3.8 (known-answer vectors) does not apply, because the row is not hedged, and no
domain of [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4) is registered. The bytes are not a secret and nothing hashes, signs or deduplicates the padded plaintext that holds them ([ADR 0011, Plain ratchet padding](0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2)), so a reader accepts any value.

Why row 20 is hedged rather than OS only: the T1 value is the only software factor, read back from a store the user's
login protects, and it guards the root-key wrap of every T1 desktop; a predictable T1 value would reduce that wrap to
the password alone. Hedging costs one derivation at set-up, and the factor is still independent of the root key for
anyone without `HK` (a PRF output reveals nothing of its key). Knowing the T1 value (malware reading the keychain)
reveals nothing about `HK` or the root key.

### 3.4 Where hedging is impossible, and what covers it (decision D4)

Hedging needs a device secret. The values made where none exists, or where hedging is not used, are below, each with what covers it.

- **Seed creation (row 1).** At account creation nothing secret exists yet: the seed is the first secret of the
  account, and every later secret derives from it. The same holds for the **root key** when no seed is in memory
  (row 3). What covers them: the OS generator only (section 3.1:
  `getrandom` blocks until the kernel pool is seeded, the kernel mixes several sources and reseeds on VM generation
  change), the start-up health check against gross failure (section 3.7; the node runs it at start, before it makes the operator key or any node key file, rows 44 and 37 to 40), the abort on error (section 3.6), and the
  rule that no user-space generator state is involved (D2 rule 2). A generator that is subtly weak (low entropy but
  not constant) **at that moment** is not detected; that is residual risk R1 (section 6).
- **Operator key (row 44).** The host command makes it before any node file exists: it is the first secret of a
  node host, so nothing exists to hedge it with. What covers it: the OS generator only (section 3.1), the health
  check that runs before the first draw of the process (section 3.7), the abort on error (section 3.6) and the
  refusal of an all-zero block, at the draw (section 3.7) and again when the node reads the file (ADR 0031 section
  5.1 rule 4). A generator that is subtly weak at that moment is residual risk R1 (section 6). Every later node key
  file is hedged with it (rows 37 to 40).
- **Hedged root key, repeated `R`.** With a seed in memory the root key (row 3) is hedged with the seed and the
  process context (start time ‖ root-key counter), so two root keys made from one seed never repeat inside one process
  or across restarts even when the generator repeats `R`. The same context is in rows 9 and 20, so
  two T1 values of one root key (two re-wraps onto T1) never repeat either. A clone of a running VM, or a VM
  resumed twice, repeats the context too: that is residual risk R4 (section 6), which the context does not remove.
- **libsignal and OpenMLS internals (rows 14, 17)** are drawn inside the libraries; section 3.5.
- **Fresh bytes of a plain ratchet padded plaintext (row 31).** Drawn from the OS without a hedge although a secret
  (`HK`) exists on every sending device: the bytes protect only against block equality under message keys that row 14
  draws unhedged, so a hedge would add a root-key read to every send for no gain (reasons (a) to (c) under the table of
  section 3.3). What covers them: the OS generator (section 3.1), the health check (section 3.7) and the abort
  (section 3.6); a VM resumed twice is residual risk R4 (section 6).
- **Message id of a queued copy (row 35).** Drawn from the OS without a hedge although `HK` exists on every sending
  device: the id is a public local name, so no secret leaves through it and none protects it, and a repeat is refused
  by the store (the put-if-absent and the check of the finished record), which fails the send visibly and loses no
  queued copy. A hedge would add a root-key read to every send for nothing (the reasoning of row 31). What covers it:
  the OS generator (section 3.1), the health check (section 3.7) and the abort (section 3.6).
- **Third-party transports and storage (rows 18, 19)** use their own generators; section 3.5.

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
a predictable generator; it puts a Pigeon construction under every session key (question F5). **Decided: libsignal key generation keeps the plain OS generator in v1, without a hedge; revisit later.**

**libsignal `Fingerprint` draws no randomness.** Read from source, libsignal `b2a5c30`,
`rust/protocol/src/fingerprint.rs`: `Fingerprint::new` (l.194-209) and `get_fingerprint` (l.160-192) are SHA-512 over their
arguments and take no generator; the file imports `rand` only inside its `#[cfg(test)]` module (l.219, l.363, l.428 and l.483). The account safety
number of `pigeon-crypto` (`SafetyNumber::between`, ADR 0001 section 2.11.1) is a pure function of two public keys and
adds no row to section 3.3.

**AWS-LC, below the TLS of libp2p, keeps a generator per thread.** Read from source, `rustls` 0.23.46 with its `aws-lc-rs`
provider: the X25519 and ML-KEM-768 keys of a handshake, the hello randoms and the ECDSA nonces of the handshake
signature all come from `RAND_bytes` of AWS-LC (`aws-lc-sys` 0.46.0, `crypto/fipsmodule/rand/rand.c`). It is an AES
CTR-DRBG for each thread, seeded again after 4 096 calls, and before the next output when the process has forked
(`rand_check_ctr_drbg_uniqueness`; it seeds again on every call where the platform cannot detect a fork). Each
seeding takes two inputs: CPU jitter with OS entropy, or OS entropy with the CPU instruction (`RDRAND`, `RNDR`) where the
build option `AWS_LC_SYS_NO_JITTER_ENTROPY` is set or AWS-LC detects support for virtual machine snapshots
(`entropy/entropy_sources.c`). So OS entropy enters each seeding in both forms, and a failed source stops the
process (`abort`). Pigeon neither seeds nor configures it, and does not hedge it (third-party, as `SQLCipher` in row 19).

**OpenMLS (note for the MLS build, F4).** Read from source, `openmls_rust_crypto` 0.6.0 `src/provider.rs`: the
provider `RustCrypto` holds `rng: RwLock<rand_chacha::ChaCha20Rng>` seeded **once** by `ChaCha20Rng::from_entropy()`
(l.50; `rand_core` 0.6.4, which calls `getrandom` 0.2 and **panics** on failure), never reseeded. Every
`OpenMlsRand::random_array`/`random_vec` (l.695) and every `signature_key_gen` (l.282-353) draws from that state. A
fork or a VM snapshot duplicates it, which D2 rule 2 forbids for Pigeon's own values. HPKE inside the provider uses
`hpke-rs-rust-crypto` 0.7.0 `HpkeRustCrypto::prng()` (`src/lib.rs` l.293): a fresh `ChaCha20Rng` seeded from
`UnwrapErr(SysRng)` per `Hpke` instance (also panics on failure). The requirements for the MLS build, not built yet (there is no `openmls` dependency), are in the next paragraph.

**OpenMLS.** Requirements for the MLS build: (a) Pigeon
implements its own `OpenMlsProvider` whose `RandProvider` is the `pigeon-crypto` generator (aborting, health-checked,
hedged with `HK` where a domain is registered), keeping `RustCrypto` only as the `CryptoProvider`; (b) the per-device
MLS signature key (its design is not published yet) is made by `pigeon-crypto`, not by `signature_key_gen`; (c) the build verifies from
source which remaining paths still draw from `RustCrypto`'s own state and, if any, keeps provider instances
short-lived; (d) the panics of `from_entropy` and `UnwrapErr(SysRng)` become aborts under section 3.6 (the health
check runs before a provider exists).

**libp2p.** `libp2p-identity` 0.3.0 `src/ed25519.rs` l.190 generates a key (`Keypair::generate_ed25519`) with
`rand::make_rng::<rand::rngs::StdRng>()`; the node never calls it, because its key is built from the opened seed of
row 40 (ADR 0031 section 5.5) and `crates/node/clippy.toml` bans the call, while the client still draws its
per-connection identity this way (row 18). With the `thread_rng` feature of `rand` 0.10.3 enabled in our graph
(`cargo tree -e features -i rand@0.10.3`), `make_rng` seeds from `ThreadRng`: ChaCha12, reseeded from `SysRng` every
1024 blocks, panics if a reseed fails, and **not reseeded on fork** (`rand-0.10.3/src/rngs/thread.rs`). D2 rule 3
(no fork without exec) and the health check cover it (the node runs the check at start, before it makes any node key file).

**`SQLCipher`.** Read from source on 2026-12-05 at the lockfile versions: `libsqlite3-sys` 0.40.0 compiles the
amalgamation `sqlcipher/sqlcipher.c` of `sqlcipher-src` 420.0.0 (`SQLCipher` 4.20.0; `build.rs`, `build_bundled::main`).
Under the feature `bundled-sqlcipher-vendored-openssl`, which `pigeon-sqlcipher` enables, that build defines no
`SQLCIPHER_CRYPTO_*` macro and compiles none of the libtomcrypt files that `sqlcipher-src` also ships, so `sqlcipher.c`
falls back to `SQLCIPHER_CRYPTO_OPENSSL` and registers `sqlcipher_openssl_setup` as the provider, linked against the
static OpenSSL 3.6.3 of `openssl-src`. The provider's `random` is `sqlcipher_openssl_random`: one OpenSSL `RAND_bytes`
call under the mutex `SQLCIPHER_MUTEX_PROVIDER_RAND`, which returns `SQLITE_ERROR` when `RAND_bytes` does not return 1.
It is called in three places:

- `sqlcipher_codec_ctx_init_kdf_salt` (from `sqlcipher_cipher_ctx_key_derive`): the 16-byte file salt
  (`FILE_HEADER_SZ`) is read from the file header, and drawn only when that read fails, that is for a new file.
- `sqlcipher_page_cipher`: on every page encryption the whole reserve area of the page is drawn; its first 16 bytes are
  the page's AES-256-CBC IV, and the page HMAC is then written over its own slot of that area.
- `sqlcipher_extra_init`, when `SQLCipher` initialises: the seed of the calling thread's xoshiro256++ state (other
  threads seed theirs from the address of that state), a generator that `SQLCipher` uses only to overwrite memory,
  never for a key, salt or IV; and the shield mask that `sqlcipher_shield` XORs over the page key and the HMAC key while
  they are held in memory.

A failed draw makes the call that needed it fail with an `SQLite` error (no salt, no page written); it does not go
through the abort of section 3.6. The wrapped `SQLCipher` key is passed as a raw key of 32 bytes
(`PRAGMA key = "x'<64 hex digits>'"`, `with_sqlcipher_key_statement` in
`crates/crypto/src/local_protection/database_key.rs`). For that form `sqlcipher_cipher_ctx_key_derive` uses the 32
bytes as the page key with no PBKDF2 over them, but still derives the page HMAC key from the page key and the file salt:
PBKDF2 with the configured `PBKDF2_HMAC_SHA512` (ADR 0002 section 2.11.1), 2 iterations (`FAST_PBKDF2_ITER`), over the
salt XORed with `0x3a` (`HMAC_SALT_MASK`). A predictable salt therefore gives nothing to an attacker without the page key,
and a repeated salt repeats the HMAC key only together with the page key, which is made once per root key (row 7). An
IV repeat under a broken generator would reveal equal leading blocks of two versions of a page (AES-CBC); page HMACs
keep integrity. Accepted as third-party (residual risk R2).

### 3.6 Generator failure aborts the process (decision D5)

A generator that returns an error is not retried and not replaced by another generator, and no partially filled buffer is used (rules below). Why an explicit abort in `pigeon-crypto`: libsignal's APIs take an infallible `CryptoRng`, so the generator handed to them is `OsRng.unwrap_err()` in behaviour. `UnwrapErr` panics on error (`rand_core-0.9.5/src/lib.rs` l.300-317), and the workspace builds with `panic = "unwind"`: a tokio task turns a panic into a `JoinError` and an FFI boundary may catch it, so the process would go on after unwinding out of libsignal in the middle of an operation, with session stores possibly half updated. The abort is written with `write_all`, not `eprintln!`: it panics when standard error cannot be written, and under `panic = "unwind"` that panic would leave the failure path before the abort.

Why a poison flag and a Worker host on the web: on `wasm32-unknown-unknown`, `std::process::abort()` is an `unreachable` trap: the call that trapped ends, but the Worker, its wasm memory (with any key in it) and its event loop survive, and there is no standard error.


- **In `pigeon-crypto`.** `pigeon-crypto` has **one** crate-private draw path: an adapter
  implementing `rand09::RngCore + CryptoRng` over `OsRng.try_fill_bytes` whose error path sets the poison flag
  (below), writes one fixed line to standard error ("the operating-system random generator failed", no bytes, no
  error detail) with `std::io::Write::write_all` on `std::io::stderr()`, ignoring the result, and calls
  `std::process::abort()`. Not `eprintln!` (the reason is above). It lives in `pigeon-crypto-primitives` (`random::fill`, `random::AbortingRng`), the one crate that names the operating-system generator. Every draw in the workspace (the `rng` handed to libsignal, the `R` of every hedged value, `random::nonzero_block`, and every OS-only value of section 3.3 made in `pigeon-crypto`) goes through it. No error variant for a generator failure exists (there is no
  `LocalProtectionError::Random`, and `DeviceAuthKey` has no fallible `generate`): every failure aborts.
- **Web (wasm32).** On `wasm32-unknown-unknown` (the reason is above) two measures apply:
  - **Poison flag.** A process-wide `AtomicBool` in `pigeon-crypto`, set before the abort on every failure
    path (a draw error, a refused health check, an all-zero `R`). Every draw and the health check test it **first**
    and, if it is set, trap again at once without drawing, so a later call into the same Worker can never use the
    generator or continue a half-finished operation. On native the flag is set and the process then ends, so it
    changes nothing there.
  - **Worker host.** Not built yet (no Worker host exists). The page-side code that owns the crypto Worker treats any trap or uncaught error of
    that Worker (`error` event, a `WebAssembly.RuntimeError`) as fatal: it calls `worker.terminate()`, which drops
    the Worker's memory, and shows a fixed error with no detail; it never restarts crypto work in the same Worker
    (the browser-hardening gate G6 of [ADR 0005 section 2.2](0005-web-client.md#22-gates), which already puts all cryptography in a dedicated Worker).
- **Outside `pigeon-crypto`** there is no draw path. The node's challenge nonce (row 12) comes from
  `pigeon_crypto::random::node_challenge_nonce`, which draws on the aborting path above: a generator failure sets the
  poison flag, writes the one fixed line and aborts the node (its supervisor restarts it and the health check runs
  again); no fallback generator is tried and no partly filled buffer leaves the function. The node's `NonceSource`
  port returns the typed error `NonceSourceError` (no bytes) when `node_challenge_nonce` returns an error (the clock
  could not give the process start time) and when a test-injected source fails; on that error the node issues no
  challenge and asks no forwarder, and nothing falls back to the generator alone. An abort is not a panic: nothing
  unwinds past it.

### 3.7 Start-up health check (decision D6)

The rules of the health check are below. What it is not: it catches a stuck or zero-filling source (the RDRAND and RDSEED cases, an unfilled buffer, a broken backend), not low entropy; no test can measure the entropy of 64 bytes. Low entropy is what the hedging of section 3.2 covers where a secret exists, and residual risk R1 where none does.

- **When.** Once per process, before the first value with a security role is drawn: `pigeon-crypto` runs it on its
  first draw (a `OnceLock`, so a library user such as an SDK bot gets it without calling anything), and the CLI,
  the node and the desktop client call it explicitly at start, through `pigeon_platform::secure_process`, so a failure
  shows before any network or storage work (the Node.js binding and the web Worker do not call it yet: Not built yet). The first-draw check alone covers the
  draws through `pigeon-crypto` (row 12) only; the libp2p draws of row 18 (QUIC, TLS, the client's connection identity) run before
  the node's first `pigeon-crypto` draw, so the node's call at start is what covers them.
- **What.** Draw two blocks of 32 bytes from the same OS source the production path reads, but **below its gate**:
  the check calls `OsRng.try_fill_bytes` directly, not the gated draw
  path, so running it inside the `OnceLock` initializer never re-enters the `OnceLock`. Refuse if either block is all
  zero or if the two blocks are equal. The blocks are zeroized and never used for anything else.
- **On every hedged draw** (section 3.2), an all-zero `R` is refused the same way. Nothing else is kept between
  draws (no stored previous output).
- **Refusal** is the failure of section 3.6: poison flag and abort in `pigeon-crypto` (a trap on the web, handled by
  the Worker host); the node reaches only this abort (it passes `pigeon_crypto::random::check_generator` to `secure_process` at start, and its draw of row 12
  is a `pigeon-crypto` call). The CLI and the desktop client
  reach only the
  `pigeon-crypto` abort: they pass `pigeon_sdk::check_generator` (a re-export of `pigeon_crypto::random::check_generator`,
  because neither has a dependency on `pigeon-crypto`, ADR 0004), so a refusal ends the CLI with `SIGABRT` on Unix
  (shell status 134) and exactly the line of section 3.6, with no prefix of the CLI; the node and the desktop client end the same way,
  with no prefix of the node or the client. There is no second, returning path:
  the call has no result to swallow.
- **Who calls it at start.** The CLI, the node and the desktop client call `pigeon_platform::secure_process`
  as the first call of `main`, and pass the check and the cryptographic self-test of
  [ADR 0001 section 2.15](0001-seed-and-identity-derivation.md) as its two function arguments, so `pigeon-platform` stays a leaf
  (ADR 0004 section 2 rule 1) and the order is written once: `harden_process` (which draws nothing, and a refusal is an
  abort, so core dumps must already be off), then the check, then the `SSLKEYLOGFILE` guard, then the self-test. All three call it before
  the command-line parser, the logger, the runtime and any read of standard input; the node also before the data
  directory, the store, the node key files (rows 39 and 40) and the listen. The desktop client prints one fixed line to
  standard error when the platform cannot disable core dumps and continues. `pigeon-crypto` also runs the check before its
  own first draw.
  Not built yet: the Node.js binding and the web Worker (which
  will also carry the Worker-host trap handling of section 3.6).

### 3.8 Rules for code (summary)

The rules are below. One decision of rule 8 is kept here with its reason: the scan of the rule `RngImpl` is lexical and does not expand macros: `cargo expand` is not in the dev image, `rustc -Zunpretty=expanded` needs a full build, and the guards are a per-file scan that runs before any build.

What stays open: (a) a `macro_rules!` crate from a dependency is an ordinary library in the lock and
the metadata, so it is not told apart (a dependency on `rand_core` is legitimate for a library); (b) a procedural
macro that spells the trait without `rand_core` in its own closure, relying on a `rand` the calling crate names,
is not seen by the lockfile rule; no member but `pigeon-crypto` names `rand` or `rand_core` (the `[[bans.deny]]` rows
of `deny.toml`, ADR 0004 section 6), so (b) holds only for `pigeon-crypto`'s `rand` 0.9, and a new procedural-macro
package in `Cargo.lock` stays a review item; (c) the guard checks that the listed build script is the listed one and that
nothing else is included, not what the listed script writes: a change to `crates/proto/build.rs` is a review item
(it is also a normal non-test file, so the lexical scans read it); (d) the macro rule reads the kinds from a
cargo cache, so it needs the manifests of the locked packages on disk (`cargo fetch --locked`), and fails loudly
when they are not; (e) build scripts of dependencies are not members and are not read.

1. Every draw in the workspace goes through the one aborting path of section 3.6, which is `random::fill` of
   `pigeon-crypto-primitives`; no other `OsRng` use in any crate's non-test code.
2. Every row of section 3.3 whose rule is "Hedged" uses the hedged derivation of section 3.2 with exactly
   the listed `S`, `X`, domain and `context`; each domain has a known-answer test (in `pigeon-crypto-primitives`, `random::hedge`) computed outside the `hkdf` crate
   (`openssl kdf HKDF` of OpenSSL 3.0 or later, `crates/crypto/tests/vectors/hedge_kat_openssl.sh`, or Python `hmac`, the tool and version named next to the answer), and a test that a planted constant `R` still gives distinct
   nonces for distinct (plaintext, AAD) and distinct wrap salts for distinct preambles.
3. The health check has a test with a planted all-zero generator and a planted constant generator, both refused.
4. Outside `pigeon-crypto`, non-test code of Pigeon's crates draws no random value itself: a value with a security
   role comes from a `pigeon-crypto` function on the aborting path of section 3.6. Row 12 is `random::node_challenge_nonce`,
   which takes a `&NodeCharter` of the leaf `pigeon-node-charter`, a `&NodeHedgeKey` and a `&dyn Clock` and returns a
   `Result`; `node/src/nonce_source.rs` is the one holder of the `NodeHedgeKey` in `pigeon-node`. Only `pigeon-crypto` and `pigeon-node` depend on that
   leaf, in any dependency kind (`ALLOWED_EDGES` of `tools/guards/metadata_check.py` and the `wrappers` row of
   `deny.toml`; [ADR 0004 section 13.3](0004-crate-graph.md#133-crate-graph-the-values-and-rules), Graph rule 12), so only
   those two crates can call the draw. Its calls are `pigeon-node` `src/nonce_source.rs` (the one product call) and the
   tests of `pigeon-crypto`; a further call inside either crate is held by review, not by a check. It has no
   suppression, and none can be written: the root manifest sets both ban-list lints to `forbid`. `pigeon-crypto-primitives`
   is exempt from the clippy entries for `OsRng` and `SysRng` (the `exempt` key of `tools/guards/clippy-bans.toml`), and
   the bodies of its two draw functions `random::fill` and `random::{impl#0}::try_fill` (rule 9) are held by the
   draw-site scan and by the gate path `crates/crypto-primitives/`, where every change needs the review of a gate
   file, instead of a suppression. The unit tests of the key adapter draw through the `AbortingRng` of the
   primitive layer (a dev-dependency of `pigeon-keys`, [ADR 0004 section 9](0004-crate-graph.md)); the adapter's
   product code draws nothing. Never `ThreadRng`, `rand::rng()`, `rand::random()` or a seedable generator; rule 9 and the
   clippy bans it names hold this in every unit, test units included.
5. The hedge keys are secret types ([ADR 0001 section 2.7.2](0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5), invariant 3); no hedge key, `R` or derived secret value reaches a
   log, the environment or the disk.
6. D2 rule 4 (no library function that picks its own generator, e.g. `KyberPreKeyRecord::generate`) is a source
   test in `pigeon-crypto`.
7. D2 rule 3 (no fork without exec) is enforced by the workspace lint `unsafe_code = "forbid"` (every `fork` in
   `libc` and `nix` is `unsafe`) together with the randomness guard; a dependency that wraps `fork` in a safe API
   (a daemonizing crate) is refused in review and by the randomness guard.
8. No hand-written generator in product code. `tools/guards` (rule `RngImpl`, `src/rngimpl.rs`) refuses, in
   every non-test file of every workspace member, an `impl` of any generator trait by name: `RngCore`, `TryRngCore`,
   `CryptoRng`, `TryCryptoRng`, `SeedableRng`, `BlockRngCore`, the `rand_core` 0.10 names `TryRng`, `Rng`, `Generator`
   and `CryptoBlockRng`, and `CryptoRngCore`. The spelling does not matter (qualified path, re-export, generics,
   `unsafe impl`, a `macro_rules!` body in the same file). A `use … Trait as Alias` is refused too, and so is an
   `impl` header the guard cannot read (a macro fragment `$trait`, a bracket group, a header that never ends); the
   guard matches names and does not resolve imports. Test code (exactly `#[cfg(test)]`, a `#![cfg(test)]` file
   and the crate's `tests/` files) is exempt from this lexical scan entirely; at the approved sites it reads,
   aliases, macro fragments and unreadable headers are still refused. Only four files may
   implement a generator, each for the listed traits (`RNG_IMPL_SITES` of
   `tools/guards/src/random_sites.rs`), and `tools/guards/tests/rng_impls.rs` fails if a site or its
   `impl` vanishes. The first three are non-test code; the fourth is a unit-test module, a row because the scan
   still reads the approved site file whole (rule 9):
   - `pigeon-crypto-primitives` `src/random.rs`, `AbortingRng`: `RngCore` and `CryptoRng`. It is the one draw path handed to
     libsignal, and it aborts on failure (section 3.5 and section 3.6).
   - `pigeon-crypto` `src/identity_pq.rs`, `OneShotBlock`: `TryRng` and `TryCryptoRng`. It gives ML-DSA signing its
     one 32-byte block of randomness, drawn through the aborting path ([ADR 0012 section 10.7](0012-crypto-agility-and-pq-roadmap.md#107-the-ml-dsa-implementation-rustcrypto-ml-dsa-011) condition 4; section 3.3 row 21).
   - `pigeon-crypto` `examples/forbidden_ml_dsa_calls.rs`, the `Zeros` stand-in: `TryRng` and `TryCryptoRng`. It is a
     lint negative control behind the `lint-negative-controls` feature, and it is never run ([ADR 0012 section 10.7](0012-crypto-agility-and-pq-roadmap.md#107-the-ml-dsa-implementation-rustcrypto-ml-dsa-011)
     condition 6).
   - `pigeon-keys` `src/canary_tests.rs`, `AcvpRandomness`: `RngCore` and `CryptoRng`. It is a `#[cfg(test)]`
     module that replays the published ACVP randomness to libsignal's ML-KEM-1024 in the known-answer tests (ADR 0001
     §2.6 and §2.9).

   Each site pins the exact implementations as (trait, self type) pairs, each once: a second `impl` of a
   pinned pair, a pinned trait for another type, or a macro fragment as the self type is refused.

   Macros: the scan is lexical and does not expand macros (the reason is at the start of this section). It refuses what it can see: a macro defined in a workspace member is read at its definition (its body is
   not an approved site, and a `quote!` body whose trait is an interpolation, `impl #tr for #name`, is refused as an
   unreadable header); a generator trait name passed to any macro call, as an identifier or as a word of a string
   literal (split on every character that is not a letter, digit or `_`, so `"rand_core::RngCore"` and
   `"RngCore + Send"` are caught), is refused at the call; a derive or attribute that names one
   (`#[derive(RngCore)]`) is refused. Accepted false positives: a string in a macro call or attribute that merely
   mentions a listed name as a word (`"uses RngCore inside"`, `#[doc = "RngCore is a trait"]`) is refused too; reword
   it. A string with an escape the lexer does not decode (`"\x52ngCore"`) and a byte string (`b"RngCore"`,
   `br#"RngCore"#`) are not read at all.

   What the source scan cannot see, two lockfile-level rules close:

   - Dependency macros (rule `MacroRng`, `src/macrorng.rs`). A macro, derive or attribute from a dependency can spell the
     trait in its own body. The rule walks `Cargo.lock` for every workspace member (the walk never enters another
     member), finds the packages in the closure that reach a `rand_core` package (any version; `rand-core` and
     `rand_core_*` lookalikes count as the package reached; every dependency kind and target-specific entries count,
     because the lock does not say which are active). A package is never exempt by its own name: a procedural macro
     called `rand_core_derive` or `rand-core-macros` that depends on `rand_core` is checked and refused like
     `evil-derive` (fixture `macro-rng-escapes`). The rule asks `cargo metadata --offline --locked` which of them have a target of kind
     `proc-macro` (`src/packagekinds.rs`; cargo is started only when such a package exists, and a locked package the
     metadata does not list is an error, never a pass). A procedural-macro package of that set is refused unless
     `APPROVED_MACRO_PACKAGES` names it with its exact version, a reason and a source. The list holds one entry today:
     `hax-lib-macros` 0.3.7, whose `rand_core` is reachable only through its `[target."cfg(hax)".dependencies]`
     (`hax-lib-macros-types` -> `uuid` -> `getrandom`; registry source `hax-lib-macros-0.3.7/Cargo.toml`), a cfg no
     build of this workspace sets. A new version is unlisted until someone reads it again.
   - Build scripts (rule `GeneratedCode`, `src/buildcode.rs`). A `build.rs` can write `impl rand_core::RngCore for W {}`
     with a plain `fs::write`, and the crate pulls the file in with `include!(concat!(env!("OUT_DIR"), …))`, directly
     or through a dependency macro that expands to it. Cargo lists the build script of a member as a `custom-build`
     target, so the rule refuses any member build script that `APPROVED_BUILD_SCRIPTS` does not list (member, exact
     script path, reason, source), and pins the `OUT_DIR` files the listed member may `include!`
     (`pigeon-proto`: `build.rs`, the three prost files `pigeon.identity.v1.rs`, `pigeon.directory.v0.rs` and
     `pigeon.mailbox.v1.rs`). An `include!` of an `OUT_DIR` file that the row does not name, or in a crate with no
     listed script, is refused; every other `include!` shape the guard cannot place is a `SourceScope` violation
     already. `include_str!` and `include_bytes!` of `OUT_DIR` files are data, and `include!` in test code is exempt.
   - Both lists are enforced in both directions: an unlisted entry fails `just guards`, and
     `tools/guards/tests/approved_lists.rs` fails when a listed entry is no longer used by the real workspace.

   What stays open: items (a) to (e) at the start of this section.

9. What the lexical scans of rules 1, 4 and 8 cannot name by spelling is held by clippy rows over every re-export
   path, a census of the dependency graph, and a per-function allowance in the draw-site scan.
   The data of the scans is one file, `tools/guards/src/random_sites.rs` (`DRAW_SITES`, `GENERATOR_TYPES`,
   `RNG_IMPL_SITES`). The mechanism is the draw-site scan `tools/guards/src/drawsite.rs`, the implementation scan `tools/guards/src/rngimpl.rs`, the census of `random_sites.rs` and the `disallowed-types` rows of `crates/crypto/clippy.toml`; this rule states what it holds.
   - *Generator types by rows.* `GENERATOR_TYPES` (`rand_core::OsRng`, `getrandom::SysRng`,
     `rand::rngs::ThreadRng`, `rand::rngs::mock::StepRng`) are `disallowed-types` rows of `crates/crypto/clippy.toml`
     and `tools/guards/clippy-bans.toml`. clippy matches the defining item, so a type reached through any re-export
     path (`argon2::password_hash::rand_core::OsRng`, `sha2::digest::common::getrandom::SysRng`, the 13 paths of the
     census) is reported; each path is a permanent fixture spelling of the `rand-spellings` member of
     `tools/guards/fixtures/clippy-bans`, red without its row. `just census` lists the generator types that the
     packages of the graph define and compares them with the rows both ways, and a re-export under another name than
     `OsRng` or `SysRng` is red.
   - *Value positions.* clippy does not see the value of a unit struct (`let _ = argon2::password_hash::rand_core::OsRng;`).
     `tools/guards/src/drawsite.rs` refuses an `OsRng` or `SysRng` identifier in any path segment or value position of
     non-test code in every file; in `pigeon-crypto-primitives` `src/random.rs` it is allowed only inside the bodies of the draw
     functions of `DRAW_SITES` that list it: `random::fill` and the `EntropySource` implementation of `OperatingSystem`
     (`random::{impl#0}::try_fill`). `ThreadRng` and `StepRng` are listed by no draw function. The two draw functions
     carry no `#[expect]`: `pigeon-crypto-primitives` is exempt from the clippy entries for the two operating-system
     generators, so the draw-site scan and the gate path `crates/crypto-primitives/` hold their bodies, and every
     other crate keeps both entries.
   - *Implementations.* Every `impl` of a generator trait matches one row of `RNG_IMPL_SITES` (rule 8, `rngimpl.rs`).
   - *What the scans do not judge.* The type the compiler records in a draw-function body (an alias or an inferred
     `Default` that names no type); the scans hold the careless spellings and the gate path pins the two
     draw bodies. Two shapes are judged by nothing: (1) a generator value in test code (`tests/` files and `cfg(test)`
     modules), because the draw-site scan skips test code and clippy does not see the value of a unit struct; (2) a
     generator value that a dependency function returns with no type spelled at the call
     (`let rng = dependency::make_rng();`), which neither a clippy row nor the scan names. A type alias
     (`type Os = OsRng;`) is red outside the draw functions and unseen only inside one of them. The census finds no
     generator type that no row can name.
   - *Clippy bans.* The block "randomness bans" of `tools/guards/clippy-bans.toml` holds 39 entries: the four generator
     types, and the functions and methods that draw from or seed a generator by name (`getrandom`, `rand`,
     `rand_core::SeedableRng`, `rand_pcg`, `rustix`, `libc`); `tools/guards/tests/clippy_bans.rs` holds the type entries
     equal to `GENERATOR_TYPES`.

### 3.9 Module notes: the random draws, the hedged keys and their seals in `crates/crypto`

Each note holds the layouts and mechanics behind the module doc of the named file, which points here; where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/crypto/src/device_auth.rs`.**

The device authentication key (ADR 0025 section 10).

Each device owns a Curve25519 key pair, separate from the account identity,
that signs mailbox challenges with `XEdDSA`. The public half travels in the
`DeviceList`; any node can verify with it. The private half never leaves
the device and is not derived from the seed. It is persisted only sealed
under the root key (`crate::local_protection::device_key_wrap`).

**Two constructors (ADR 0013 row 9).** A profile's own key is
made while the profile is unlocked, so the root key is in hand:
`DeviceAuthKey::generate_hedged` hedges the 32 bytes with the client hedge
key `HK` (ADR 0013 section 3.2), and the key stays unpredictable if either
the operating system generator or `HK` is good. A stored key comes back
through `DeviceAuthKey::open_sealed`, which decrypts straight into the
key block inside this file, so no writable key block ever leaves it. There
is no other way to build the type: its field is private to this file.

**OS-only keys are other types.** A key made when no profile is unlocked is
never a device's key: the temporary device key of a linking bundle is a
`TemporaryDeviceAuthKey` (ADR 0025 section 2.1, ADR 0013 row 16), with no
conversion into this type and no sealing, and a constant-work stand-in is
only a public key, `DeviceAuthPublicKey::stand_in`, whose private half is
dropped here. Tests outside this crate draw keys through
`DeviceAuthKey::generate_for_tests`, compiled only with the `test-support`
feature.

**Module notes: `crates/crypto/src/local_protection/device_key_wrap.rs`.**

The device authentication key, sealed under the root key for the
`SQLCipher` store (ADR 0025 section 10: the private half stays on the device; ADR 0002 section 2.1.1: everything local is encrypted under the root key).

```text
wrapped form    = version (1) ‖ nonce (12) ‖ sealed key (32) ‖ GCM tag (16)   61 bytes
AES-256-GCM key = the root key
AAD             = "pigeon.store.device-auth-key.v1" ‖ version ‖ registration_id (4, big endian)
```

This is the **only** way the bytes of a `DeviceAuthKey` leave the type,
and they leave encrypted: `DeviceAuthKey::wrap` for the store to write,
`DeviceAuthKey::open_sealed` to read it back. There is no plaintext
accessor. The open lives in `device_auth.rs`, the file that owns the key
block, and decrypts straight into it; this file gives it only the public
parts of the record (nonce, sealed bytes, AAD), never a writable key block.
Only a `DeviceAuthKey` can be sealed here: the temporary
device key of a linking bundle is another type with no wrap.
The layout is the one of the wrapped database key
(`super::database_key`) with another purpose string in the AAD, so a
wrapped device key cannot be opened as a database key or the other way
round. The seal, the open and the AAD are in `seal.rs`.

**The registration id is in the AAD.** The device's `registration_id`
(ADR 0025 section 10) is stored next to the wrapped key and is public, so nothing
else would notice an edit of it; with the id authenticated here, a record
whose id was changed does not open, and the key and the id stay one pair.

**The nonce is hedged** (ADR 0013 row 23, section 3.2; domain
`pigeon.random.device-auth-key-nonce.v1`, ADR 0001 `[A17]`): `S` is the
client hedge key `HK` of the root key, `X` the 32 bytes of the key being
sealed, and the context `u16 BE len(AAD) ‖ AAD`. With a working generator
the nonce is a fresh uniform 96-bit value; under a generator stuck on one
`R` it is a function of (`HK`, key, AAD), so two wraps under one root key
share a nonce only when they seal the same key for the same registration
id, and then the two records are identical and leak nothing.

**Module notes: `crates/crypto/src/local_protection/mailbox_key_wrap.rs`.**

The mailbox key `MK` and the mailbox write key `WK`, sealed under the root
key for the `SQLCipher` store (ADR 0021 section 2.2: "inside `SQLCipher`";
ADR 0002 section 2.1.1: everything local is encrypted under the root key).

```text
wrapped form    = version (1) ‖ nonce (12) ‖ sealed scalar (32) ‖ GCM tag (16)   61 bytes
AES-256-GCM key = the root key
AAD             = label ‖ version ‖ mailbox_id (32) ‖ public key (33)
label           = "pigeon.store.mailbox-key.v1"        for MK
                  "pigeon.store.mailbox-write-key.v1"  for WK
                  "pigeon.store.received-write-key.v1" for a received key
```

The only way the store gets the bytes of a `MailboxKey` or a
`MailboxWriteKey` is sealed: `wrap` for the store to write,
`MailboxKey::open_sealed` and `MailboxWriteKey::open_sealed` to read them
back. There is no accessor for the scalar in clear. The seal and the AAD are
in `seal::scalar`; the opening decrypts into the block inside
`mailbox_scalar.rs`, the file that owns it, so no writable block leaves it.
This file keeps the record and the hedged nonce. The layout
is the one of the sealed device key (`super::device_key_wrap`), with the
purpose string, the mailbox id and the public half of the key in the AAD.

**Kind.** Each kind has its own label, so a sealed `MK` does not open as a
`WK` (or as a device key, database key or set of prekeys) even under the
same root key, mailbox id and public key. The two public types differ as
well, so the store cannot mix them up by accident. A write key read from a
grant is a third kind, in the child module `received`.

**Mailbox and key are one unit.** The mailbox id and the public half are
stored next to the sealed record in clear, so nothing else would notice an
edit of one of them, or a record moved to another mailbox's row (or, for a
`WK`, to another registration version's row, whose public half differs).
Both are in the AAD, and `open_sealed` takes the pair the store holds: the
tag verifies only for the pair the key was sealed for. After the tag
verified, `open_sealed` derives the public half of the opened scalar and
requires it to be the one given, so the bytes the store holds are a key
that signs for it.

**Canonical form.** The record is exactly 61 bytes with a version inside
the reader's window (`WrappedMailboxKey::from_bytes`); the public half
and the mailbox id are validated types (33 bytes, type byte `0x05`,
canonical `u` coordinate; 32 bytes). The scalar is any 32 bytes (libsignal
clamps it when it reads it) and has no second form to refuse: it is the
secret the key was made from, authenticated by the tag.

**Nonce.** 12 bytes, hedged like the nonce of the wrapped database key (ADR
0013 section 3.2 rule D3, row 28): `HKDF(salt = R, IKM = HK ‖ scalar, info =
domain ‖ 0x00 ‖ u16 BE len(AAD) ‖ AAD)`, with `HK` derived from the root key
and `R` from the aborting draw path (section 3.6). A generator that repeats
`R` (a cloned VM, a fork) still gives a different nonce to a different key
or AAD, so two seals under one root key do not share a nonce, which would
leak the XOR of two scalars and the GHASH key. The domain is one per kind
(`pigeon.random.mailbox-key-nonce.v1`,
`pigeon.random.mailbox-write-key-nonce.v1`, ADR 0001 \[A23\];
`pigeon.random.received-write-key-nonce.v1`, \[A30\]).

Residual risk, as for every secret in this crate: the AES key schedule and
the GHASH state inside `signal_crypto` have no `Drop` (ADR 0002 section 2.10
R1). The opened scalar is decrypted straight into its locked `Secret` block.

**Module notes: `crates/crypto/src/local_protection/seal.rs`.**

The one AES-256-GCM under the root key (ADR 0002 section 2.1.1), and the one under a wrap
key: one typed sealer and one typed opener per kind of record.

| Kind | Sealer takes | AAD built here |
| --- | --- | --- |
| root key (under the wrap key) | `&RootKey`, `&WrapKey`, `&Wrap` | `Wrap::aad` |
| device key | `&DeviceAuthKey`, `RegistrationId` | `device_key_aad` |
| mailbox, write and received key | the key type, `&MailboxId` | `scalar::scalar_aad` |
| database key | `&DatabaseKey` | `database_key_aad` |
| private prekeys | `&PrivatePrekeys` | `prekeys::prekeys_aad` |
| seed | the block's bytes, for `SeedUse` only | `seed::seed_aad` |

**No caller chooses a label, an AAD or a plaintext.** The block functions
(`seal_block`, `open_block_into`) are private here and the root-key bytes
are read only through a `RootKeyUse` (`key_material.rs`), so 32 bytes from
the operating system cannot be sealed under the AAD of a kind and then opened
as an unhedged key of that kind. A caller passes the nonce only;
the builders of the AADs are visible because an AAD is public data and the
hedged nonce of a record is bound to it (ADR 0013 section 3.2). An opener takes
the record's own version byte, so a later reader still opens an older record
(ADR 0012 AG3).

Through libsignal's own implementation (`signal_crypto::Aes256GcmEncryption`
and `Aes256GcmDecryption`, the pinned commit of ADR 0001 section 2.8), called
through the key adapter (`pigeon_keys::aead`), so no AEAD crate outside
libsignal enters the graph. The adapter's `WrapKey::new` is banned in
`crates/crypto` by `clippy.toml` (ADR 0001 section 2.7.1 rule 12 (b)) and has no
site there: the AES-256-GCM key of a root key is made by `RootKey::aead_key` in
`pigeon-crypto-primitives`, and `seal.rs` takes it through a `RootKeyUse`.

A decryption writes straight into the zeroizing block of the key it opens and
verifies the tag before the key is returned; on a bad tag the block is
dropped, and so wiped, before the error leaves. Not wiped, and not reachable
from outside: the AES key schedule and the GHASH state inside `signal_crypto`
(no `Drop`), the same residual class as ADR 0002 section 2.10 R1.

The content of this file and of its three child modules is held by reviewed
digests in `tests/capability_files.txt`: rustc cannot refuse an edit inside
them, and a child sees what is private here. The children are this file split
by kind of record.

**Module notes: `crates/crypto/src/mailbox_key.rs`.**

The mailbox key `MK`, the mailbox id and the `XEdDSA` signature type of the
mailbox keys (ADR 0021 sections 2.1 and 2.9, ADR 0013 row 26).

A mailbox key is a Curve25519 key pair made for one mailbox on one device.
It is never the device authentication key, the identity key or any key in
a record, and never derived from them or from the seed. Its private half
stays inside this type: `MailboxKey` leaves it only sealed under the root
key for the `SQLCipher` store (`crate::local_protection::mailbox_key_wrap`,
ADR 0021 section 2.2, ADR 0001 `[A23]`), in a product build; tests read
it through `canary_bytes`. The mailbox id is the `SHA-256` of a fixed prefix
and the validated public half, so only the holder of `MK` can register that
id (section 2.1, "Self-certifying id").

**Two constructors (ADR 0013 row 26).** A mailbox key is made
while the profile is unlocked, so the root key is in hand:
`MailboxKey::generate` takes it (never an `Option`) and hedges the scalar
with `HK`. A stored key comes back through `MailboxKey::open_sealed`,
which decrypts straight into the key block inside `mailbox_scalar.rs`, so
no writable block leaves that file. There is no other way to build the
type: its field is private to this file, whose content is held by its
reviewed digest in `tests/capability_files.txt`. Keys made with no profile
unlocked exist only as the stand-ins of `crate::mailbox_stand_in`, with
no conversion into this type and no sealing; the node gets their public
halves through `MailboxPublicKey::stand_in`. Tests outside this crate
draw keys through `MailboxKey::generate_for_tests`, compiled only with the
`test-support` feature.

`MK` signs only under its registered domains, held by the type
`SigningDomain<MailboxKey>`: `pigeon.mailbox-keys.v1` in
`crate::mailbox_registration`, `pigeon.mailbox-read.v1` in
`crate::mailbox_read_proof`, `pigeon.mailbox-confirm.v1` in
`crate::mailbox_confirm_proof` and `pigeon.mailbox-notify.v1` in
`crate::mailbox_notify_proof`. A product build has no public method that signs
fields of the caller's choice; `MailboxKey::sign_for_tests` exists only in test
builds.

**Module notes: `crates/crypto/src/mailbox_scalar.rs`.**

The private curve scalar behind `MailboxKey`, `MailboxWriteKey` and
`ReceivedWriteKey` (ADR 0021 sections 2.1, 2.5 and 2.9, ADR 0013 rows 26, 27
and 30).

One crate-private type holds the 32 bytes and does the jobs the keys share:
hedged generation, the opening of a sealed key, the public half and an
`XEdDSA` signature. The public key types wrap it, so each has its own type
and its own list of signing domains (a mailbox key never signs for the write
key and the other way round), and none exposes the bytes.

**This file owns the key block.** A scalar is made hedged
with the profile's `HK` (`CurveScalar::generate`, which takes the root
key itself, never an `Option`) or decrypted from its sealed record
(`CurveScalar::open_sealed`) straight into its zeroizing block, inside
this file: no writable block ever leaves it (`zeroed` and `fill_in_place`
are private here). There is no OS-only constructor; the OS-only keys of the
constant-work stand-ins are other types (`crate::mailbox_stand_in`). The
content of this file is held by its reviewed digest in
`tests/capability_files.txt`.

**Module notes: `crates/crypto/src/mailbox_stand_in.rs`.**

The OS-only mailbox keys of the constant-work stand-ins (ADR 0021 section
2.5, ADR 0013 rows 26 and 27).

A node answers a request for an unknown mailbox with the same work as for a
known one, so it needs a mailbox public key, a write public key and a
signed registration that nobody holds the keys of. No profile is unlocked
there, so the keys come from the operating system generator alone. They are
never mailbox keys: `StandInMailboxKey` and `StandInMailboxWriteKey`
are separate types with no `From`, `Into` or field path into
`crate::mailbox_key::MailboxKey` or
`crate::mailbox_write_key::MailboxWriteKey`, and no wrap for the store.
Their constructors and methods are crate-private: the node receives only the
public results, `MailboxPublicKey::stand_in`,
`MailboxWritePublicKey::stand_in` and
`MailboxRegistration::stand_in`, and the private halves are dropped, so
wiped, inside this crate.

This module is a sibling of `mailbox_key`, `mailbox_write_key` and
`mailbox_scalar`, never a child, so the private fields of the real key
types and of their scalar are out of its reach: a `pub(crate)` wrapper here
that returned a real key would not compile (`tests/ui/fail/mailbox_stand_in_*`).

**Module notes: `crates/crypto/src/mailbox_write_key.rs`.**

The mailbox write key `WK` (ADR 0021 sections 2.1 and 2.9, ADR 0013 row 27).

A write key is a Curve25519 key pair made by the owner device, one per
mailbox and per registration version. Its public half goes into the
registration record, signed by the mailbox key; its private half travels
only inside an end-to-end encrypted write grant to the devices that may
write (section 2.5), through the grant export of `crate::write_grant`, in
a product build; tests read it through `canary_bytes`. It
is a different key kind from the mailbox key, with its own list of signing
domains (`pigeon.mailbox-put.v1`, `crate::mailbox_write_proof`).

**Constructors (ADR 0013 row 27).** As for the mailbox key: a
write key this device makes comes from `MailboxWriteKey::generate`, which
takes the root key of the unlocked profile (never an `Option`) and hedges
the scalar with `HK`, and a stored key from `MailboxWriteKey::open_sealed`,
which decrypts inside `mailbox_scalar.rs`. A key another device made is never
this type: a write grant yields a
`crate::received_write_key::ReceivedWriteKey`, with no conversion into this
type. The field is
private to this file, held by its reviewed digest in
`tests/capability_files.txt`; OS-only write keys exist only as
`crate::mailbox_stand_in::StandInMailboxWriteKey`, with no conversion into
this type and no sealing, and the node gets their public halves through
`MailboxWritePublicKey::stand_in`.

**Module notes: `crates/crypto/src/node_keys.rs`, `node_keys/file.rs` and `crates/crypto-primitives/src/node_keys.rs`.**

The long-lived node keys at rest ([ADR 0031](0031-node-key-at-rest.md) sections 5.1, 5.2, 5.5 and 5.8; rows 11, 37 to
40 and 44).

```text
sealed file  = version 0x01 ‖ kind ‖ n ‖ network id (n) ‖ nonce (12) ‖ ciphertext (32) ‖ tag (16)   63 + n bytes
kind         = 0x01 identity seed, 0x02 node secret, 0x03 pnet key (its own slot only), 0x04 reserved
AES-256-GCM key = the operator key
AAD          = "pigeon.node.sealed-key.v1" ‖ version ‖ kind ‖ n ‖ network id      (28 to 283 bytes)
```

**Where each part lives.** The three key blocks (`OperatorKey`, `NodeSecret`, `NodeHedgeKey`) are locked
`Secret<[u8; 32]>` blocks of `pigeon-crypto-primitives`, with no byte exit: the AES key of the operator key and `OHK`
(row 37) are made inside each seal or open and never returned, the labels of rows 11 and 37 to 40 are private
constants of that file, and no row is a `HedgeDomain` variant (their `S` is not `HK`); the rows go through
`random::hedge::hedged_node_value`, the derivation of section 3.2 with a fresh `R`. A seal refuses an AAD over 283
bytes or a network id over 255 bytes before `R` is drawn. `pigeon-crypto` wraps each block in a type with a private
field, adds two locked blocks of its own, the slot and the process context, and takes the `NodeCharter` on every
function that draws, builds, seals or opens. The two blocks are the identity seed (`NodeIdentitySeed`, consumed once
by `with_keypair_bytes`, ADR 0031 section 5.5 requirement 1) and the `pnet` key of a private network (`NetworkKey`,
consumed once by `with_pnet_key_bytes`, ADR 0031 section 5.8); each is filled in place by its opener
(`open_identity_seed`, `open_network_key`) through `OperatorKey::open_block_into`, and the AAD separates the kinds.

**The slot decides** (`node_keys/file.rs`). The slot is the function (node secret, identity seed or `pnet` key) and a
`NodeInstance` (`Public`, or `Private` with a `NetworkId` of 1 to 255 bytes, so `n = 0` exactly for the public
instance). `open_network_key` takes a `NetworkId` and no `NodeInstance`, so a `pnet` slot is never the public one. One
builder writes the header and the AAD from the slot; the reader takes neither from the file. It refuses, in this order
and before any AEAD work: more than 319 bytes; fewer bytes than the header fields it names; a version outside
`[1, 1]`; an unknown kind; the reserved kind `0x04`; another kind than the slot's (`KindMismatch`); an `n` its kind
does not allow (`0x03` needs 1 to 255); another `n` or network id than the slot's (`NetworkMismatch`); a length other
than `63 + n`. Then AES-GCM opens with the AAD of the slot; a failed tag zeroes the target block and builds no key
value.

**What leaves.** A new node secret (row 39) or identity seed (row 40) leaves only as the bytes of a sealed file
(`seal_new_node_secret`, `seal_new_identity_seed`); its value exists only after the file is opened, so the key on disk
is the key in use (ADR 0031 section 5.3 rule 3). The `pnet` key (kind `0x03`) has no sealer in a product build:
`seal_network_key_for_tests` seals it with rows 37 and 38 and exists under the `test-support` feature only, until the
invitation work (ADR 0031 section 5.8). The process start time comes from the clock port passed in (this crate reads
no clock), the counters are the rows' own in `random/process_context.rs`. The operator key of the host command (row
44) is drawn straight into the locked block of `pigeon-platform` (`draw_operator_key`); a read key is built only from
the platform reader's block (`OperatorKey::from_file_block`, which refuses all zero). `NodeHedgeKey` also hedges two
values of the node, each from `NHK` as `S` over the process context of its row (`NodeHedgeKey::challenge_nonce`, row
12, and `NodeHedgeKey::admission_token_into`, row 45; the labels are private constants of the primitive file, and
`AdmissionToken::draw` derives the key from the `NodeSecret` it is given and drops it). The instance locator of a file
name is `public` or the lowercase hex SHA-256 of the network id. Residual: the AES key schedule inside `signal_crypto`
has no `Drop` (ADR 0002 section 2.10, R1 class).

**Module notes: `crates/crypto-primitives/src/random.rs` and `random/hedge.rs`.**

The one way the workspace draws randomness (ADR 0013). `pigeon-crypto-primitives` names the operating-system
generator and the hedge construction; `crates/crypto/src/random.rs` is the facade that the rest of the workspace
calls and keeps `node_challenge_nonce`.

Three constructions, each a review item of ADR 0013 section 4:

- **C3, the aborting draw path** (`fill`, `AbortingRng`): every draw
  reads the operating system's generator (`rand09::rngs::OsRng`, section
  3.1) per value, with no user-space state. A generator error is never
  retried or replaced: the process-wide poison flag is set, one fixed line
  is written to standard error with `write_all` (not `eprintln!`, which
  panics when standard error is closed and would unwind past the abort),
  and `std::process::abort()` ends the process, which `panic = "unwind"`
  cannot catch (section 3.6). On `wasm32` the abort is a trap that leaves
  the Worker alive, so every draw checks the poison flag **first** and traps
  again without drawing. `AbortingRng` is also the generator of the unit
  tests of `pigeon-keys`, a dev-dependency (ADR 0004 section 9).
- **C2, the health check** (`check_generator`): once per process, inside a
  `OnceLock` run by the first draw, two 32-byte blocks are read **below the
  gate** (straight from `OsRng`, so the initializer never re-enters the
  `OnceLock`) and refused if either is all zero or both are equal
  (section 3.7). Binaries also call `check_generator` at start.
- **C1, the hedged derivation** (`hedge::hedged`, and `hedge::hedged_pieces` for a row
  whose `X` is a variable-length plaintext given in pieces): for a value that
  `pigeon-crypto` derives while a device secret `S` exists,
  `OKM = HKDF-Expand(HKDF-Extract(salt = R, IKM = S ‖ X), domain ‖ 0x00 ‖ context, L)`
  with `R` 32 fresh bytes from the draw path (an all-zero `R` is refused):
  the output stays unpredictable if either `R` or `S` is good (section 3.2).
  The caller names a closed `HedgeDomain` (one variant per hedged row of section
  3.3), the `HedgeKey` (`S`), `X` and the context fields of that row; a table in
  the module holds the shape of each domain (the `X` form, the context fields, the
  output length), writes both length prefixes (the `u32` of `X` and the `u16` of
  the associated data) itself, and refuses a wrong shape before `R` is drawn. No
  function takes `R`, a label or a length; the only way to plant an `R` is the
  `with_planted_r` of the `test-support` feature, which no product artifact holds
  (`tools/dev/product-artifact-check.sh`). `S ‖ X` is fed to HMAC piece by piece
  (`HkdfExtract::input_ikm`), so it is never concatenated into a buffer; `R` is in a
  zeroizing buffer and the PRK copy that `hkdf` returns is wiped at once. `hkdf`'s own
  stack residue is the one described in `crate::derive` (ADR 0001 rule 10). `HedgeKey`
  is derived from the root key bytes (`HedgeKey::derive`) and has no byte exit.

A value that a device makes many times (rows 3, 9, 20, 26, 27, 32 to 34 and 36) adds the
process context of `process_context` (in `pigeon-crypto`) to `context`: the process start time
and a counter of its own domain, so a constant `R` still gives distinct
values inside one process and across restarts.

Every other use of `OsRng` in non-test code is refused by
`tests/it/source_rules.rs` (ADR 0013 rule 3.8.1), and so is every library
function that picks its own generator (rule 3.8.6).

The API of the primitive layer is deliberately small: `random::{check_generator, fill,
nonzero_block, AbortingRng}` and `random::hedge::{HedgeKey, HedgeDomain, hedged,
hedged_pieces}` and `local_protection::RootKey` (`generate`, `generate_hedged`, `open`, `seal`, `aead_key`, `wrap_nonce`, `same_as`; row 3 is `generate_hedged`, the aborting draw is `generate`); `crates/crypto/src/random.rs` adds the public
`node_challenge_nonce(&NodeCharter, &NodeHedgeKey, &dyn Clock)` (ADR 0013 row 12), the one draw `pigeon-node` makes: it takes the next context of its row (`Counted::ChallengeNonce`) and derives with `NodeHedgeKey::challenge_nonce`; a failing clock gives `CryptoError::ClockBeforeEpoch` or `CryptoError::Internal` and no byte.

**Module notes: `crates/crypto/src/random/message_id.rs`.**

The 16 bytes of the id of one queued copy of the durable outbox (ADR 0013 row 35; ADR 0021 section 2.6.2). The id names a row
of the profile and shows in a delivery report; it is not derived from the content, so two equal messages to one device
have two ids, and it is not a key. The draw is the operating system's generator through the aborting draw path (ADR 0013
sections 3.6 and 3.8 rule 1), with no hedge, one draw per call, never cached. The file is held by its reviewed digest in
`tests/capability_files.txt`, as every child of `random.rs` that draws.

**Module notes: `crates/crypto/src/random/history_row_id.rs`.**

The 16 bytes of the id of one row of the local chat history (ADR 0013 row 46; ADR 0021 section 2.6.2). The id names a
row of the profile and is shown to the front end; it is not derived from the text, the time or the place of the row, so two
equal texts have two ids and an index that restarts at 0 after a delete never names an old id, and it is not a key and
not the id of a copy (row 35). The draw is the operating system's generator through the aborting draw path (sections 3.6
and 3.8 rule 1), with no hedge, one draw per call, never cached. The file is held by its reviewed digest in
`tests/capability_files.txt`, as every child of `random.rs` that draws.

**Module notes: `crates/crypto/src/random/padding_fresh.rs`.**

The fresh bytes of a plain ratchet padded plaintext (ADR 0013 row 31; ADR
0011 section 2.6, padding version 2).

The pinned libsignal encrypts a message body with AES-256-CBC under a key
and an IV that both come from the message key; no IV is drawn per message.
A profile put back to an older copy (ADR 0002 section 2.10, risk R7) sends
again under a message key it already used, so two equal leading plaintext
blocks would give two equal ciphertext blocks. `pigeon-core` writes these
bytes into the first 16-byte block of every plain ratchet padded plaintext,
after the version and the length: the first cipher block then differs
between two such sends, and CBC chaining makes every later block differ too.

The draw is the operating system's generator through the aborting draw path
(ADR 0013 sections 3.6 and 3.8 rule 1), with no hedge: the value only stops
block equality under a reused message key, and those message keys are
themselves drawn from the operating system unhedged (ADR 0013 row 14 and
section 3.4), so a hedge here would protect nothing a weak generator had
not already given away.

**Module notes: `crates/crypto/src/random/process_context.rs`.**

The process context of a hedged value that a device makes many times (ADR
0013 section 3.2, "values made many times carry a counter"; rows 3, 9, 20,
26, 27, 32 to 34, 36, 39 and 40).

The `context` of those rows is the process start time (`u64` BE
milliseconds, read once through the `pigeon_platform::clock` port) followed
by a per-domain process counter (`u64` BE), so a constant `R` still gives
distinct values inside one process (the counter) and across restarts (the
start time). One helper serves every row: the root key (3), the device
authentication key (9), the T1 `os-keychain` value (20: a root
key re-wrapped onto T1 more than once never draws the same value again), the
mailbox key (26), the mailbox write key (27) and the tries of the uniform
draws of `random::uniform` (`uniform_below`): the delay before a write-key
rotation (32), the interval to the next re-check of the own device list (33)
the node that re-check asks (34) and the jitter of the wait before a queued
copy is sent again (36), whose counter moves once per try, not once per draw. The history object id (row 22) takes the same type through
a state of its own and puts its version bytes in front of the context
(`history::object_id`).
Two profiles of one account made from the same seed, or a linking retry
after a failed activation, therefore never repeat a root key or a device
key even when the generator repeats `R`. Residual risk R4 (a virtual machine
resumed twice repeats the context too) stays named in ADR 0013 section 6.

**Module notes: `crates/crypto/src/random/uniform.rs`.**

A uniform whole number below a bound, drawn from the hedged generator
(ADR 0013 section 3.3 rows 32 to 34 and 36): the delay before a write-key rotation
(ADR 0021 section 2.6.1), the interval and node of a re-check of the own device
list (ADR 0027 O1) and the jitter of the wait before a queued copy is sent again
(ADR 0021 section 2.6.2).

ADR 0021 section 2.6.1 asks for a draw "by rejection sampling, with no modulo bias".
A try is one hedged value of 8 bytes (ADR 0013 section 3.2, `S = HK`, `X`
empty, `context = start time ‖ counter` of the use's own domain), read as a
big-endian `u64` `x`. With the bound `n`, the last `2^64 mod n` values of
the `u64` range would make the low residues more likely, so a try that
lands there is rejected and the next try draws a fresh `R` with the next
counter; any other `x` gives `x mod n`, and every result below `n` has
the same chance. A rejected value is never reduced.

No cap on the tries: a try is rejected with a chance below 1/2 at any
bound, and below 2^-46 at bounds up to 169 201 (the 1 h to 48 h range of
the rotation delay, in seconds), so a cap would be a branch that never runs. A generator failure aborts inside the hedged
derivation (ADR 0013 sections 3.6 and 3.7) and never reaches this loop.

This file draws only through `process_context` and never names the
operating system's generator; its content is held by its reviewed digest in
`tests/capability_files.txt`, as every child of `random.rs` that draws.

**Module notes: `crates/crypto/src/received_write_key.rs`.**

The write key another device gave this account (ADR 0021 section 2.5, ADR
0013 row 30).

A grant record holds 32 private bytes that the granter chose. They become a
`ReceivedWriteKey`, never a `crate::mailbox_write_key::MailboxWriteKey`:
the hedge of ADR 0013 row 27 covers the keys this device makes, and a key
read from a record has only the quality the granter gave it. The two types
have no conversion in either direction, so a received key does not reach
what takes an own key: `crate::write_grant::WriteGrant::new`,
`MailboxWriteKey::wrap`, the store of the account's own mailboxes.

A received key does three things: it signs `Put` proofs
(`crate::mailbox_write_proof::PutSigner`), it goes on inside a
`crate::secret_payload::SecretPayload` to another device of the account
(`crate::write_grant::ReceivedWriteGrant`), and it is sealed under the
root key as its own kind
(`crate::local_protection::mailbox_key_wrap::received::WrappedReceivedWriteKey`).
Its private bytes leave it in no other way, in a product build; tests read
them through `canary_bytes`. It is built by the grant reader and by
`ReceivedWriteKey::open_sealed` only. The field is private to this file,
held by its reviewed digest in `tests/capability_files.txt`.

## 4. Review checklist of the custom constructions

Three constructions are introduced: C1 the hedged derivation (3.2), C2 the health check (3.7), C3 the aborting draw
path (3.6).

| Item | C1 hedged derivation | C2 health check | C3 aborting draw |
|---|---|---|---|
| DoS cost paid before rejection | One OS draw of 32 bytes and two HMAC-SHA-256 per value. The only remote trigger is a node challenge (row 12, once the node hedge key exists), issued after the connection and request limits and the challenge caps; the cost is of the order of one 32-byte OS draw on the aborting path | Two 32-byte draws once per process; not remotely triggerable | None; abort is immediate |
| Bypass paths | Direct `OsRng`/`SysRng`/`ThreadRng` calls in other crates (randomness guard, plus rule 3.8.4); library-internal generators (section 3.5: libsignal keys, unhedged by decision F5, OpenMLS (row 17), libp2p, `SQLCipher`); on the web a page script replacing `crypto.getRandomValues` (covered by the dedicated Worker and CSP of the browser-hardening gate G6 of ADR 0005); the outbound side: weak keys made by a **peer's** device hurt that peer's sessions and are outside our control | A library that seeds its own generator before the check runs (OpenMLS provider; requirement (d) of section 3.5); a binary that skips the explicit call still gets the `OnceLock` check on the first `pigeon-crypto` draw | On wasm32 the abort is a trap that leaves the Worker alive: closed by the poison flag and the Worker host (3.6). A caught panic from a library's own `unwrap_err` (OpenMLS, `ThreadRng` in libp2p) is not routed through C3; listed in residual risk R3 |
| Revocation and expiry timing | `HK` lives while the profile is unlocked and is zeroized on lock; a password change does not change the root key, so `HK` is unchanged (correct: its secret did not change). `NHK` follows the node secret's lifetime | Valid for the life of the process; a source that breaks later is caught only by the per-draw all-zero check | — |
| Bootstrap and stale-state recovery | First secrets (seed, root key without a seed, operator key) cannot be hedged (3.4). A cloned running VM duplicates `HK` and may repeat `R`: values then repeat **across** the clones (same profile in both), while counters and the plaintext and AAD binding keep them distinct **inside** each clone. The root key (row 3) and the device auth key (row 9) carry the same process context as rows 26 and 27 (start time read once ‖ per-domain counter), so a restart, a second draft or a re-link under the same seed gets a new value; so does the T1 value (row 20), so a second re-wrap of one root key onto T1 gets a new factor; a VM resumed twice repeats the context (R4) | Runs again at every start, so a restored snapshot is checked when its process restarts, not when a running process is resumed | — |
| Secrets reaching env, disk or logs | `HK`, `NHK` and `R` live in zeroizing secret types, never logged or stored; derived salts and nonces are public by design and stored in the wraps | Failure message is fixed text; the drawn blocks are zeroized | Fixed text written with `write_all`, no error detail, no bytes; on the web no text, and the Worker host terminates the Worker, dropping its memory (3.6) |
| Canonical form of every hashed input | `R` 32 bytes; `S` and `X` fixed length per domain (or u32 BE length prefix); `info = domain ‖ 0x00 ‖ context`, domains registered and NUL-free; context fields fixed length or u16 BE length-prefixed in table order | No hashing | No hashing |

## 5. Alternatives rejected

### 5.1 User-supplied entropy (mouse movement, device motion) — a decision

Asking the user to move the mouse or the phone at account creation, and mixing those samples into the seed, is
**rejected**. Reasons:

1. **The OS pools already mix many sources**, including input timing on desktops, and on Linux `getrandom` (flags
   `0`, which both `getrandom` versions use, section 3.1) blocks until the kernel generator is seeded, so there is no
   "not yet seeded" window for the user to fill.
2. **The entropy is unmeasurable.** Pointer paths and accelerometer traces are highly predictable and are quantized,
   smoothed and rate-limited by the OS and the browser; nothing can say how many bits a gesture added, so the step
   gives no guarantee to point to.
3. **Malware can read the same sensors.** Input events and motion sensors are readable by other software running as
   the user (and on the web by the page's scripts), so the samples are not secret from exactly the attacker who
   might also weaken the generator.
4. **It adds friction at account creation**, the step where the user already writes down and confirms the seed
   (ADR 0001 section 2.5.2), for no measurable gain.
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
- **AES-GCM-SIV for the wraps.** ADR 0002 section 2.1.1 fixes AES-256-GCM with AAD; binding the hedged nonce to the
  plaintext and the AAD gives these wraps the same nonce-misuse property without a format change or a new AEAD.
- **The password or the ADR 0008 factor as a hedge secret.** The password has low entropy; the factor exists only on
  some tiers (3.2).
- **`panic = "abort"` for the whole workspace instead of an explicit abort.** It would change the behaviour of every
  panic in every product, including the Node.js binding, which is outside this ADR; the explicit abort is local to
  the draw path.
- **Hedging libsignal's key generation in v1.** Rejected for v1: it would put a Pigeon
  construction under every session key; libsignal keeps the plain OS generator, and the question may be revisited later (3.5).

## 6. Consequences

- Pigeon-derived salts, nonces, keys and identifiers hedged with a hedge secret of section 3.2 (every row of section 3.3 whose rule is "Hedged", except row 25; row 3 only when a seed is in memory, section 3.4; row 12 only once the node hedge key exists) stay unpredictable to an outsider if either the generator or the device secret is good; row 25, whose secret is shared, gets G2 only; and an AES-GCM nonce can repeat under one key only together with its plaintext and
  AAD (G1, G2).
- A failing or grossly broken generator stops the process before any value is used (G3).
- Three new crate-private pieces in `pigeon-crypto` (C1 to C3), one registered `pigeon.random.` domain per derived row of section 3.3 (ADR 0001 section 2.3.1, `crates/proto/src/signing_domains.rs`), and one new secret type
  (`HK`).

Residual risks (G4):

- **R1** (recorded 2026-10-23) A generator that is weak but not constant at the moment the **first** secret is made (seed, root key
  without a seed, operator key) is not detected or compensated. Every later secret derives from or is hedged with
  that first one, so its quality bounds the account's. Mitigated only by the OS generator's own design (3.1).
  **Bound:** a stuck, all-zero or failing source is refused before the first value is drawn and the process aborts;
  what passes the check is the OS generator's output. **Pins:** `the_health_check_refuses_zero_constant_and_failing_generators`
  and `every_refusal_aborts_the_process_with_the_fixed_line` (`crates/crypto-primitives/src/random/tests.rs`). **Closed by** the generator health check at client start work, before Gate M4: the desktop client runs it at start (built); the web Worker half is planned work, not built yet.
- **R2** (recorded 2026-10-23) Values drawn inside libsignal (row 14), OpenMLS (row 17, until the OpenMLS provider uses the crypto generator), libp2p (row 18) and `SQLCipher` (row 19)
  are not hedged; libsignal signatures are (row 15). libsignal key generation stays unhedged by a decision
  (F5: not in v1, revisit later); its draws still go through the aborting path of 3.6. **Pins:**
  `the_aborting_generator_fills_and_varies` and `every_refusal_aborts_the_process_with_the_fixed_line`
  (`crates/crypto-primitives/src/random/tests.rs`). **Closed by** the OpenMLS provider on the crypto generator work, before Gate M6, and the unhedged dependency draws work, before Gate M5 (planned work, not built yet): the OpenMLS provider draws from the crypto
  generator, and the seed row of the planned guard work covers the libp2p and other dependency draws without
  the hedge (`SQLCipher` row 19 among them).
- **R3** (recorded 2026-10-23) Libraries that panic on generator failure (`ThreadRng`, `from_entropy`, `UnwrapErr(SysRng)` in hpke-rs) do
  not go through the abort of C3; under `panic = "unwind"` a caught panic may let the process continue. No value is
  returned from a failed draw, so this is a consistency risk, not a weak-value risk. **Bound:** our own draws abort
  the process on any refusal; a library panic returns no value. **Pins:** `every_refusal_aborts_the_process_with_the_fixed_line`
  (`crates/crypto-primitives/src/random/tests.rs`) and `an_all_zero_r_aborts_the_draw` (`crates/crypto/src/random/uniform/tests.rs`). **Closed by** the OpenMLS provider on the crypto generator work, before Gate M6, and the unhedged dependency draws work, before Gate M5 (planned work, not built yet): the
  OpenMLS provider, and with it hpke-rs, draws through the abort of C3, and the seed row of
  the planned guard work covers `ThreadRng` in libp2p.
- **R4** (recorded 2026-10-23) Clones of a running VM (or a VM resumed twice from one snapshot) share `HK`, the process start time and the counters, and may repeat `R`, so their hedged values, the root key and the device key (rows 3 and 9) included, can be equal across clones;
  this is the state-duplication problem of any cloned device and is not solved by randomness. The same holds under
  any **constant `R`** (a stuck generator that the health check did not catch, or a clone): the wrap salts of
  row 5 depend only on `HK` and the preamble, so the **no-password HKDF salt repeats for a given preamble** and every
  no-password wrap of that root key and factor gets the same wrap key, which is the situation ADR 0002 section 2.6.1
  avoids with a per-wrap salt. It stays safe: the nonce is bound to the plaintext and the
  AAD (section 3.2), so the repeated wraps are byte-identical encryptions of the same root key, with no nonce reuse
  over different inputs, and a leaked wrap key opens only wraps of the root key it was made for, so it gives nothing
  that a leak of the current wrap key would not give. The salt depends on the root key through `HK`, so the rotation
  of the root key after a suspected compromise makes a new `HK`
  and with it new values of rows 5 to 8, so a wrap key of the old root key opens none of the new wraps. Under a constant
  `R` this holds only if the new root key differs from the old one: the source and rule of the rotated root key join
  row 3 in the work that builds the rotation (section 3.3), which hedges it. A VM resumed twice also repeats the fresh bytes of row 31, so two plain ratchet
  messages under one reused message key show their common leading cipher blocks again; the clones share the whole
  profile; on Linux since 5.18 the kernel reseeds on a VM generation change (section 3.1), and other platforms have no
  such reseed. Likewise a password wrap keeps its Argon2 salt across password changes, so an
  attacker holding an old and a new wrap of one user tests each guess against both for one Argon2 cost; the salt's
  job, separating users, is kept by `HK`. With a working generator both salts are fresh per wrap, as ADR 0002 section 2.7.1
  requires. Under a constant `R` the database key of row 7 also repeats for a given root key (its only inputs are `HK`
  and the format version); it is made once per root key (at profile creation, and again only by the rotation above,
  after a new `HK`), so this matters only for a profile re-created from the same root key.
  **Bound:** clones repeat values only where every hedge input repeats; a different process start time or a
  different input gives a different value under a constant `R`, and repeated wraps are byte-identical, never a nonce
  over two inputs. **Pins:** `a_constant_r_still_gives_distinct_nonces_and_salts_for_distinct_inputs`
  (`crates/crypto-primitives/src/random/hedge/tests.rs`), `two_start_times_give_distinct_device_keys_under_a_constant_r` and
  `a_constant_generator_still_gives_each_profile_its_own_key` (`crates/crypto/src/local_protection/device_key_hedge_tests.rs`).
  **Closed by** planned work (not built yet): the rotation of the root key, with the rotated key hedged.
  The rotation of the root key is a decision of its own.

## 7. Open follow-ups

- **F4** Pigeon `OpenMlsProvider` with the `pigeon-crypto` generator (section 3.5 requirements a to d), part of the MLS
  build (the communities work, milestone M6).
- **F5 — decided, no work item.** Whether libsignal receives a hedged generator (row 14): **no, not in v1** (a decision);
  libsignal key generation keeps the plain OS generator through the aborting draw path of 3.6; revisit later.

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
- Sources read in the cargo volumes, at the versions of section 3: libsignal `rust/core/src/curve/curve25519.rs`,
  `rust/protocol/src/session.rs`, `rust/protocol/src/ratchet.rs`, `rust/protocol/src/state/kyber_prekey.rs`;
  `rand_core-0.9.5/src/lib.rs`; `rand_core-0.6.4/src/lib.rs` (`from_entropy`); `rand-0.10.3/src/lib.rs`
  (`make_rng`) and `src/rngs/thread.rs`; `getrandom-0.3.4` and `getrandom-0.4.3` `src/backends.rs` and backends;
  `libp2p-identity-0.3.0/src/ed25519.rs`;
  `openmls_rust_crypto-0.6.0/src/provider.rs`; `hpke-rs-rust-crypto-0.7.0/src/lib.rs`;
  `getrandom-0.2.17/src/lib.rs`, `src/linux_android_with_fallback.rs`, `src/util_libc.rs` and `src/use_file.rs`;
  `libsqlite3-sys-0.40.0/build.rs`; `sqlcipher-src-420.0.0+sqlcipher-4.20.0-sqlite-3.54.1-libtomcrypt-1.18.2/sqlcipher/sqlcipher.c`

## 9. Reproduce

Every source claim above and in section 3 can be re-read through `./dev` (the cargo volumes are mounted; nothing is written):

```sh
grep -rnE 'OsRng|SysRng|thread_rng|rand::rng|rand::random|fill_bytes|random_range' crates apps --include='*.rs'   # every draw site; skip test code
./dev sh -c 'cd /usr/local/cargo/git/checkouts/libsignal-*/b2a5c30/rust && sed -n 66,117p core/src/curve/curve25519.rs'
./dev sh -c 'cd /usr/local/cargo/registry/src/*/ && sed -n 30,52p openmls_rust_crypto-0.6.0/src/provider.rs \
  && sed -n 286,295p hpke-rs-rust-crypto-0.7.0/src/lib.rs && sed -n 186,192p libp2p-identity-0.3.0/src/ed25519.rs \
  && sed -n 103,113p rand-0.10.3/src/lib.rs \
  && grep -n "getrandom_fn(" getrandom-0.3.4/src/backends/linux_android_with_fallback.rs \
  && cat getrandom-0.2.17/src/linux_android_with_fallback.rs getrandom-0.2.17/src/use_file.rs \
  && grep -n -A10 "fn getrandom_syscall" getrandom-0.2.17/src/util_libc.rs \
  && grep -n "bundled-sqlcipher\|SQLCIPHER_CRYPTO" libsqlite3-sys-0.40.0/build.rs'
./dev sh -c 'cd /usr/local/cargo/registry/src/*/sqlcipher-src-420.0.0*/sqlcipher && grep -n \
  "define SQLCIPHER_CRYPTO_OPENSSL\|provider->random\|RAND_bytes\|define FAST_PBKDF2_ITER\|define HMAC_SALT_MASK" sqlcipher.c'
./dev cargo tree --locked --offline -e features -i rand@0.10.3   # shows rand feature "thread_rng"
./dev cargo tree --locked --offline -e features -i getrandom@0.2.17   # no feature "linux_disable_fallback"
```

The `openmls_rust_crypto` and `hpke-rs-rust-crypto` sources are not in the workspace lockfile, so the registry
volume does not hold them: read them from crates.io at the versions of section 3. The `getrandom`, `libsqlite3-sys` and
`sqlcipher-src` sources are in the workspace lockfile (`./dev cargo fetch --locked` puts them in the registry volume).

## 10. Decision-log row

**Randomness (ADR 0013; a decision on user entropy)**

Threat model: a compromised OS is out of scope (it reads secrets directly); weak or repeated generator output (library bugs such as Debian OpenSSL 2008, faulty `RDRAND`/`RDSEED`, cloned VMs, fork) is in scope. Every random value starts from the OS generator, drawn per value, with no user-space generator state. Every salt, nonce and key Pigeon derives itself is **hedged**: HKDF-SHA256 with 32 fresh OS bytes as salt, a device secret as input keying material (the client hedge key from the root key; the seed for the root key; a node hedge key once the node has a persistent secret) and a registered `pigeon.random.*` domain plus context; AES-GCM nonces are also bound to their plaintext and AAD. The seed (and a root key made without a seed) cannot be hedged: no secret exists yet, so the OS generator and the health check cover it. libsignal's XEdDSA signatures are hedged by libsignal itself; libsignal key generation keeps the plain OS generator in v1, without a hedge (a decision; revisit later). A generator error aborts the process (`pigeon-crypto`) or is fatal for it (node, SDK), never retried or replaced; a start-up health check refuses all-zero or repeated output. **User-supplied entropy (mouse or device motion) is rejected**: OS pools already mix sources, its entropy is unmeasurable, malware can read the same sensors, it adds friction at creation and web motion sensors need a permission (section 3.3, section 3.4 and ADR 0013 §5.1)
