<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0013 — Randomness: sources, hedging and generator failure

- Status: **Accepted**. Section 5.1 records a **user decision of 2026-10-23** (no
  user-supplied entropy).
- Date: 2026-10-23 (later changes: section 10)
- Author: SL-PS234 (security-lead) · Reviewer: technical-director (card PS-234)
- Spec: `docs/architecture/v1-design.md` §1 (decision log), §3.2 (devices, linking), §3.3 (local key protection),
  §3.4 (invariants on secrets), §4.5 (mailboxes, challenges)
- Inputs: spec §3.13.10 (registry of `pigeon.` strings), §3.13.4 (seed generation), §3.13.5 rule 9 (which
  generator each crate uses); spec §3.3.3 to §3.3.7 (wrap format, salts, nonces); ADR 0006 (OpenMLS); ADR 0008
  (keystore factor); card PS-021 (wrapped `SQLCipher` key, `crates/crypto/src/local_protection/database_key.rs`)
- Relation to other ADRs: **refines spec §3.3.6 and §3.3.7** (where the wrap salts and nonces come from), spec
  §3.13.4 and §3.13.3 (`OsRng.unwrap_err()` becomes the aborting draw path of section 3.6) and spec §3.15.3 row `0x10`
  (the T1 value, row 20); **layout, lengths, keys and vectors are unchanged**
- Implementation: **PS-235** (crypto-engineer: the hedged derivation, the health check and the abort, section 7),
  **PS-236** (technical-director: the guard over every product crate), PS-211 (row 20), PS-934 (health check in the
  CLI), PS-254 and PS-255 (health check and trap handling in the Node.js binding, the desktop client and the web
  Worker); follow-up cards
  PS-238 to PS-242 (F1 to F4, F6; section 7); F5 is decided (no hedge for libsignal key generation in v1, user
  decision 2026-10-23)
- Versions read from source on 2026-10-23 (cargo volumes `pigeon-cargo-git` and `pigeon-cargo-registry`, through
  `./dev`): libsignal commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d` (v0.105.4, spec §3.13.6); `rand` 0.9.5 and
  0.10.3; `rand_core` 0.6.4 and 0.9.5; `getrandom` 0.2.17, 0.3.4 and 0.4.3; `libp2p-identity` 0.3.0; `libp2p-noise`
  0.47.0; `snow` 0.10.0; `openmls` 0.9.2, `openmls_rust_crypto` 0.6.0, `hpke-rs-rust-crypto` 0.7.0 (pinned by
  `spikes/s4/Cargo.lock`, not yet in the workspace lockfile); `libsqlite3-sys` 0.38.2 (bundled `SQLCipher`) with
  `openssl-src` 300.6.1+3.6.3; `quinn-proto` 0.11.19, `libp2p-quic` 0.14.0, `libp2p-tls` 0.7.0, `rcgen` 0.13.2

## 1. Context

Every key, salt, nonce and unguessable identifier Pigeon makes starts as output of a random generator. Spec §3.13.5
rule 9 fixed **which** generator each crate calls (`rand09::rngs::OsRng` in `pigeon-crypto`, `rand::rngs::SysRng`
elsewhere, never `ThreadRng`), but nothing said what happens when the generator is **weak** instead of absent, which
values could survive a weak generator, or what the process does when the generator fails. This ADR fixes the threat
model, lists every random value with a security role and its source, makes the values Pigeon derives itself
**hedged** (they stay unpredictable if either the generator or the device secret is good), and fixes failure
handling and a start-up health check.

Every draw site is listed in section 3.3 (column "Made in"); section 9 gives the search that finds them.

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

### 3.1 One source: the operating system's generator, drawn per value (decision D2)

1. Every random value with a security role starts from the **operating system's generator**, read through
   `getrandom`: in `pigeon-crypto` through `rand09::rngs::OsRng` (rand 0.9, `getrandom` 0.3); outside it through
   `rand::rngs::SysRng` (rand 0.10, `getrandom` 0.4), as spec §3.13.5 rule 9 already says. Read from source: on
   Linux both versions call the `getrandom` syscall with flags `0`
   (`getrandom-0.3.4/src/backends/linux_android_with_fallback.rs`, `getrandom-0.4.3/.../linux_android_with_fallback.rs`),
   which blocks until the kernel generator is seeded, and fall back to `/dev/urandom` only after polling
   `/dev/random` (`use_file.rs`); macOS uses `getentropy`, Windows 10+ `ProcessPrng`, the web build
   `crypto.getRandomValues` (`wasm_js` backend, spec §1 "Web client"). The kernel generators mix many sources
   (interrupt timing, CPU instruction, boot seed) and, on Linux since 5.18, reseed when a VM generation ID changes.
2. **No user-space generator state for any value with a security role.** Each value is drawn when it is needed; no
   seeded `StdRng`, `ChaCha*Rng`, `SmallRng`, `ThreadRng`, `rand::rng()` or `rand::random()` holds state between
   draws in Pigeon code (a cloned VM or a fork would duplicate it). PS-236 enforces this in every product crate.
3. **No fork without exec.** No Pigeon process calls `fork` and continues running Rust code in the child
   (`std::process::Command`, which execs, is fine). Library generators that keep state (`ThreadRng` under libp2p,
   section 3.5) are then not duplicated inside one machine.
4. Pigeon never calls a library function that picks its own generator when a variant that takes an `rng` exists.
   Known case: libsignal `KyberPreKeyRecord::generate` (`rust/protocol/src/state/kyber_prekey.rs`, draws from its own
   `OsRng.unwrap_err()`); `crates/crypto/src/prekeys.rs` builds the record with `KyberPreKeyRecord::new` from a key
   pair generated with Pigeon's generator, and must keep doing so.

### 3.2 The hedged derivation (decision D3)

A value that Pigeon itself derives (not one drawn inside libsignal, OpenMLS, libp2p or `SQLCipher`) is **hedged**
whenever a device secret with at least 256 bits of entropy exists when the value is made:

```
R    = 32 fresh bytes from the OS generator (section 3.1), one draw per value; an all-zero R aborts (section 3.7)
IKM  = S ‖ X
         S  the row's secret (section 3.3), fixed length per domain
         X  the row's extra secret input: empty, or, for an AEAD nonce, the plaintext being sealed
            (fixed length per domain; a future domain with variable plaintext writes u32 BE length ‖ plaintext)
PRK  = HKDF-Extract(salt = R, IKM)                                      RFC 5869, HMAC-SHA-256
OKM  = HKDF-Expand(PRK, info = domain ‖ 0x00 ‖ context, L)              L = the value's length (≤ 64)
```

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
- **Canonical inputs.** `R` is 32 bytes; `S` and `X` have a fixed length per domain (or a u32 BE length prefix);
  the domain is a registered `pigeon.` string (spec §3.13.10, kind "HKDF info"), which never contains `0x00`,
  so the `0x00` after it ends it unambiguously and two domains can never produce the same `info`; every `context`
  field has a fixed length or a u16 BE length prefix, in the order the table gives. One value of the inputs has one
  encoding.
- **Secret buffers.** The `S ‖ X` input buffer, `R` and the PRK live in zeroizing buffers that are wiped when
  the derivation returns; `S ‖ X` is never built in a plain `Vec` or array.
- **No new primitive.** HKDF-SHA-256 is the `hkdf` 0.13 and `sha2` 0.11 already fixed by spec §3.13.5 rule 9; the
  derivation is a custom construction and is reviewed as one (section 4).

**The hedge secrets.**

- **Client hedge key** `HK = HKDF-Expand(HKDF-Extract(salt = none, IKM = root key), "pigeon.random.hedge-key.v1", 32)`.
  It exists while the profile is unlocked, is a secret type in `pigeon-crypto` (zeroized on drop; no `Clone`,
  `Debug`, `Display`, `Serialize` or bytes getter; a `trybuild` test bound to its field type, not a hand-written
  marker impl), and is never stored. Using a key derived from the root key rather than the root key itself keeps the
  root key out of every other derivation (one key, one purpose).
- **Seed** (64 canonical ASCII bytes, spec §3.13.1): the hedge secret of the root key, when a seed is in memory
  at the moment the root key is made (account creation, restore, linking after provisioning).
- **Node hedge key** `NHK = HKDF-Expand(HKDF-Extract(salt = none, IKM = the node's persistent 32-byte secret),
  "pigeon.random.node-hedge-key.v1", 32)`. The node has no persistent secret today (its libp2p identity is generated
  at every start, `crates/node/src/node.rs`); card PS-103 fixes the persistent node secret. Until then node values
  stay on the OS generator alone, because a hedge key drawn at start from the same generator adds no independence.
- **Not hedge secrets:** the password (low entropy; and the root-key wrap already depends on it), and a factor of
  ADR 0008 (it exists only on some tiers, and a construction that changes with the tier is harder to test than the
  gain is worth).

### 3.3 Inventory: every random value with a security role

"OS" means the OS generator of section 3.1 with the failure rule of section 3.6. "Hedged" means section 3.2 with the
listed `S`, `X`, domain and context. Domains are registered in spec §3.13.10.
This section **refines spec §3.3.6 and §3.3.7** (rows 5 and 6: the salts and nonces stay 16 and 12 bytes, fresh
per wrap whenever the generator works, in the same place of the same layout) and spec §3.15.3 row `0x10` (row 20);
layout, lengths, keys and vectors are unchanged. Randomness that is designed later (for example the private-network
secret of ADR 0003 and ADR 0010, invitation tokens) joins this inventory, with its source and rule, in the card that
designs it.

| # | Value | Length | Made in | Source | Rule (v1) | `S` / `X` | Domain | `context` (in order) | Card |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Recovery seed (`AccountEntropyPool`) | 64 chars | `crypto/src/seed/generation.rs` via `creation::begin` | libsignal `AccountEntropyPool::generate(&mut OsRng.unwrap_err())` | OS only: **no secret exists yet** (section 3.4) | — | — | — | PS-235 (abort, health check) |
| 2 | Seed confirmation group | index 0..16 | `crypto/src/creation.rs` | `OsRng`, `random_range` | OS only; no secret role (it says which group to retype, spec §3.5) | — | — | — | — |
| 3 | Root key | 32 | `crypto/src/local_protection/key_material.rs` `RootKey::generate` (context from `create_password_only_with_seed`) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs`; `random::fill` without a seed | Hedged when a seed is in memory; OS only otherwise (section 3.4). A repeated `R` with the same seed does not repeat the root key | seed (64) / — | `pigeon.random.root-key.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter (as rows 26 and 27; a value made many times, section 3.2) | PS-235, PS-746 |
| 4 | Client hedge key `HK` | 32 | new | — | Derived from the root key (section 3.2), not drawn | root key | `pigeon.random.hedge-key.v1` | — (plain HKDF, no `R`) | PS-235 |
| 5 | Argon2 salt of a password wrap; HKDF salt of a no-password wrap | 16 | `crypto/src/local_protection/wrap_writer.rs` `write` | `OsRng` (`engine::random`) | Hedged | `HK` / — | `pigeon.random.wrap-salt.v1` | version ‖ mode ‖ kind ‖ flags (the 4 preamble bytes of the wrap, spec §3.3.7 layout) | PS-235 |
| 6 | AES-GCM nonce of a root-key wrap | 12 | `seal.rs` `root_key_wrap_nonce` (PS-863: only `seal.rs` reads the root key for it) | `OsRng` | Hedged, bound to plaintext and AAD | `HK` / root key (32) | `pigeon.random.wrap-nonce.v1` | u16 BE len(AAD) ‖ AAD (the wrap's full AAD: KDF header or salt ‖ version ‖ mode ‖ kind ‖ flags) | PS-235 |
| 7 | `SQLCipher` database key | 32 | `crypto/src/local_protection/database_key.rs` `create_database_key` | `OsRng.try_fill_bytes` | Hedged | `HK` / — | `pigeon.random.database-key.v1` | format version (1 byte) | PS-235 |
| 8 | AES-GCM nonce of the wrapped database key | 12 | `database_key.rs` | `OsRng` (`engine::random`) | Hedged, bound to plaintext and AAD | `HK` / database key (32) | `pigeon.random.database-key-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.store.sqlcipher.v1` ‖ version) | PS-235 |
| 9 | Device auth key (spec §3.2) | 32 | `crypto/src/device_auth.rs` `DeviceAuthKey::generate_hedged` (a profile's own key; `store` `DeviceState` creates it), the only drawing constructor of the type; OS only: `TemporaryDeviceAuthKey::generate` (`crypto/src/identity_records/linking_bundle/temporary_device_key.rs`, the temporary linking key, row 16) and `DeviceAuthPublicKey::stand_in` (stand-in public keys, the scalar dropped inside `crypto`) | `random::hedged` (`R` from the aborting draw path, section 3.6); `random::fill` for the OS-only keys | Hedged when a profile is unlocked; OS only otherwise. The same seed gives the same root key and `HK` on every profile of an account, and a device list refuses a key it ever listed, so a repeated `R` must not repeat the key. An OS-only key is never a `DeviceAuthKey`: the temporary linking key is its own type `TemporaryDeviceAuthKey` with no conversion into `DeviceAuthKey` and no sealing, and a stand-in is only a public key; `DeviceAuthKey` is built only by `generate_hedged` and by `open_sealed`, which decrypts the stored key inside `device_auth.rs`, so no writable key block leaves that file; tests draw OS-only keys through `DeviceAuthKey::generate_for_tests`, compiled only with the `test-support` feature | `HK` / — | `pigeon.random.device-auth-key.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter (as rows 26 and 27) | PS-238, PS-746, PS-750 |
| 10 | ~~Mailbox id (spec §4.5)~~ **Withdrawn** (spec §4.5.10, spec §3.13.10 [A21]): the id is no longer drawn, it is `SHA-256("pigeon.mailbox-id.v1" ‖ MK_public)` | 32 | — (not drawn) | — | None after the change: derived from the mailbox key (row 26) | — | `pigeon.random.mailbox-id.v1` stays registered, never defined | — | PS-239 withdrawn |
| 11 | Node hedge key `NHK` | 32 | new | — | Derived from the node's persistent secret (PS-103), not drawn | node secret | `pigeon.random.node-hedge-key.v1` | — (plain HKDF, no `R`) | PS-240 |
| 12 | Read and register challenge nonce (spec §4.5) | 32 | `node/src/nonce_source.rs` | `SysRng` | OS only until PS-103; then hedged | `NHK` / — | `pigeon.random.challenge-nonce.v1` | u64 BE process start time (ms) ‖ u64 BE process counter | PS-240 |
| 13 | libsignal registration id, prekey ids | u32 ranges | `crypto/src/session.rs`, `prekeys.rs` | `OsRng`, `random_range` | OS; public identifiers (sent in bundles), uniqueness only | — | — | — | PS-235 (abort) |
| 14 | libsignal key pairs: one-time, signed and Kyber prekeys; PQXDH base key and Kyber encapsulation; ratchet keys | 32 / ML-KEM seeds | inside libsignal, from the `rng` `crypto` passes (`prekeys.rs`, `session.rs`) | `OsRng.unwrap_err()` | OS, through the aborting generator of section 3.6; **not hedged in v1** (section 3.5; F5, user decision 2026-10-23) | — | — | — | PS-235 (abort) |
| 15 | XEdDSA signature randomness `Z` (device auth key, identity key) | 64 | inside libsignal `calculate_signature` | `rng` passed by `crypto` | OS; **hedged by libsignal itself** (section 3.5) | — | — | — | — |
| 16 | Linking: temporary identity, temporary device key and QR nonce (spec §3.2 step 1) | nonce 16 | not in code | — | Temporary identity: row 14; temporary device key: row 9, OS only. QR nonce (the linking nonce): **OS only**, through the aborting draw path, no domain: the profile is made only by linking, so `HK` never exists when the nonce is drawn, and a hedge of the nonce alone would add nothing while the temporary key pairs (row 14) are not hedged (ADR 0025 §2.1) | — | — | — | PS-594, PS-024 |
| 17 | OpenMLS: leaf and path secrets, HPKE ephemeral keys, signature keys | — | phase 3 | `openmls_rust_crypto` provider generator (section 3.5) | Requirements for the MLS cards in section 3.5 (F4) | — | — | — | PS-241 |
| 18 | libp2p internals: node identity, Noise ephemeral keys; QUIC connection ids, stateless-reset key, address-validation tokens; TLS certificate key | 32 / varies | inside libp2p, `quinn-proto`, `rcgen` | Identity and Noise: `StdRng` seeded from `ThreadRng`; QUIC: `rand::rng()` (`ThreadRng`) in `quinn-proto` `cid_generator.rs`, `token.rs`, `config/mod.rs` l.187, except the reset key, which `libp2p-quic` `config.rs` l.167-172 derives from the node keypair (`derive_secret`); TLS certificate key: `rcgen` `KeyPair::generate_for` with `ring` `SystemRandom` (OS) (section 3.5) | OS through rand's `ThreadRng` or `ring`; covered by D2 rule 3 and the health check; node identity persistence by PS-103 | — | — | — | — |
| 19 | `SQLCipher` per-page IVs and file salt | 16 | inside `SQLCipher` | OpenSSL 3.6 `RAND_bytes` (`sqlite3.c`, `sqlcipher_openssl_random`) | OS through OpenSSL's DRBG (reseeds on fork); not hedged (third-party) | — | — | — | — |
| 20 | T1 `os-keychain` factor value (ADR 0008 §2.3 rule 3, spec §3.15.3 row `0x10`) | 32 | `crypto/src/local_protection/factor_modes/os_keychain.rs` `create_with_os_keychain` (when the T1 tier is set up for a new root key) and `rewrap_onto_os_keychain` (each time an existing root key is re-wrapped onto T1: a move of a password-only profile, the link of a new device), one shared draw | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6) | Hedged; drawn by `pigeon-crypto` and handed to the `platform` store adapter. Both flows have the root key **before** the T1 value (the root key takes no input from the factor), so `HK` always exists. The re-wrap of an existing root key repeats `HK`, so under a constant `R` an empty context would give the same value at every retry and every later move, and a superseded item would open the new wrap | `HK` / — | `pigeon.random.os-keychain-value.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter (as rows 3, 9, 26 and 27; a value made many times, section 3.2) | PS-211 (with PS-210), PS-973 |
| 21 | ML-DSA signing randomness `rnd` (spec §3.12.7 condition 7) | 32 | `crypto/src/identity_pq.rs` `IdentityPqKey::sign` | `random::nonzero_block` | OS: drawn by `pigeon-crypto` through the aborting path (an all-zero block aborts, §3.7) and handed to `sign_randomized` in a one-shot generator; **hedged by FIPS 204 itself** (ρ″ = H(K ‖ rnd ‖ μ)), as row 15 is by libsignal | — | — | — | PS-265 |
| 22 | History object id (ADR 0019 §2.4) | 32 | `crypto/src/history/object_id.rs` `fresh` (PS-387) | `random::nonzero_block` for `R` | Hedged, bound to the plaintext | `HK` / u32 BE len(plaintext) ‖ plaintext | `pigeon.random.history-object-id.v1` | format version ‖ cipher id ‖ key version ‖ u64 BE process start time (ms) ‖ u64 BE process counter | F1 (PS-387) |
| 23 | AES-GCM nonce of the wrapped device auth key (PS-117) | 12 | `crypto/src/local_protection/device_key_wrap.rs` `DeviceAuthKey::wrap` | `random::hedged` (`R` from the aborting draw path, section 3.6; PS-238) | Hedged, bound to plaintext and AAD | `HK` / device auth key (32) | `pigeon.random.device-auth-key-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.store.device-auth-key.v1` ‖ version ‖ u32 BE registration_id) | PS-238 |
| 24 | AES-GCM nonce of the sealed private prekeys (PS-420) | 12 | `crypto/src/local_protection/prekey_wrap.rs` `PrivatePrekeys::seal` | `random::hedged_pieces` (`R` from the aborting draw path, section 3.6; PS-238) | Hedged, bound to plaintext and AAD | `HK` / u32 BE len(plaintext) ‖ plaintext of the private prekeys (at most 11 856 bytes; a variable-length `X`, section 3.2) | `pigeon.random.private-prekeys-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.store.private-prekeys.v1` ‖ version ‖ u32 BE registration_id ‖ u8 device_id) | PS-238 |
| 25 | AES-GCM nonce of a sealed rendezvous record of a private network (spec §4.3.3.4, PS-188) | 12 | not in code | — | Hedged from the first version, bound to plaintext and AAD; `R` from the aborting draw path. `S` is the per-epoch **nonce key**, derived from the network key and shared by every member: it is not a device secret, so it gives G2 (no nonce reuse with different inputs, even across members with the same broken generator) and not G1, which a nonce does not need | nonce key of the epoch (32) / the padded plaintext (4 096, fixed) | `pigeon.random.rendezvous-nonce.v1` | u16 BE len(AAD) ‖ AAD (41 bytes: blob version ‖ name public key (32) ‖ u64 BE seq) | PS-030 |
| 26 | Mailbox key `MK` (spec §4.5.1 and §4.5.10; a libsignal `KeyPair`, one per mailbox) | 32 | `crypto/src/mailbox_key.rs` `MailboxKey::generate` (takes the root key, no `Option`), the only drawing constructor of the type; OS only: `MailboxPublicKey::stand_in` (`crypto/src/mailbox_stand_in.rs`) and `MailboxRegistration::stand_in` (`crypto/src/mailbox_registration.rs`), stand-in keys, the scalar dropped inside `crypto` | — | Hedged; a profile is always unlocked when a mailbox is made. An OS-only key is never a `MailboxKey`: the constant-work stand-ins use their own types `StandInMailboxKey` and `StandInMailboxWriteKey`, with no conversion and no sealing, and the node gets only their public results; `MailboxKey` is built only by `generate` and by `open_sealed`, which decrypts the stored key inside `crypto/src/mailbox_scalar.rs`, so no writable key block leaves that file; tests draw OS-only keys through `MailboxKey::generate_for_tests`, compiled only with the `test-support` feature | `HK` / — | `pigeon.random.mailbox-key.v1` | u64 BE process start time (ms, read through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter (a value made many times, section 3.2) | PS-493, PS-741 |
| 27 | Mailbox write key `WK` (spec §4.5.1 and §4.5.10; a libsignal `KeyPair`, one per mailbox and registration version) | 32 | `crypto/src/mailbox_write_key.rs` `MailboxWriteKey::generate` (takes the root key, no `Option`), the only drawing constructor of the type; OS only: `MailboxWritePublicKey::stand_in` (stand-in public keys, the scalar dropped inside `crypto`) | — | Hedged. As row 26. A write key another device made is never a `MailboxWriteKey`: the grant reader of `crypto/src/write_grant.rs` yields a `ReceivedWriteKey`, its own type with no conversion into `MailboxWriteKey`, and its seal is row 30; `MailboxWriteKey` is built only by `generate` and `open_sealed` (`generate_for_tests` in tests; `duplicate` only repeats the same key) | `HK` / — | `pigeon.random.mailbox-write-key.v1` | the same as row 26, with the counter of its own domain | PS-493, PS-741, PS-864 |
| 28 | AES-GCM nonce of the sealed mailbox key `MK` and write key `WK` (PS-510) | 12 | `crypto/src/local_protection/mailbox_key_wrap.rs` `MailboxKey::wrap`, `MailboxWriteKey::wrap` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD (rule D3 of section 3.2: the root key, hence `HK`, is in hand whenever a key is sealed; as rows 6 and 8). The count bound of random 96-bit nonces is not what the hedge covers: it covers a generator that repeats `R` (a cloned VM, a fork), which would give two seals under one root key the same nonce and leak the XOR of two scalars and the GHASH key | `HK` / the 32-byte scalar of the key | `pigeon.random.mailbox-key-nonce.v1` (`MK`), `pigeon.random.mailbox-write-key-nonce.v1` (`WK`) | u16 BE len(AAD) ‖ AAD (label `pigeon.store.mailbox-key.v1` or `pigeon.store.mailbox-write-key.v1` ‖ version ‖ mailbox id (32) ‖ public half (33): 93 or 99 bytes) | PS-510 |
| 29 | AES-GCM nonce of the sealed recovery seed (PS-826; spec §3.13.10 [A27]) | 12 | `crypto/src/local_protection/seed_wrap.rs` `SealedSeed::seal` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD (rule D3 of section 3.2: the root key, hence `HK`, is in hand whenever the seed is sealed; as rows 23 and 28). Sealed once per profile (creation, recovery, linking activation, or the first seed-holding open of a profile that has no sealed seed yet) | `HK` / the 64 seed bytes (fixed length) | `pigeon.random.seed-nonce.v1` | u16 BE len(AAD) ‖ AAD (`pigeon.store.seed.v1` ‖ version ‖ account id (32)) | PS-826 |
| 30 | AES-GCM nonce of a sealed received write key (PS-864; spec §3.13.10 [A30], spec §4.5.5) | 12 | `crypto/src/local_protection/mailbox_key_wrap/received.rs` `ReceivedWriteKey::wrap` | `random::hedged` (`R` from the aborting draw path, section 3.6) | Hedged, bound to plaintext and AAD (rule D3 of section 3.2: the root key, hence `HK`, is in hand whenever a received key is sealed; as row 28, with the same reason). The scalar `X` is chosen by the granter, not by this device. That does not weaken the nonce: `HK` and `R` stay secret, and a repeated `R` with the same scalar and AAD gives the same nonce only over the same plaintext | `HK` / the 32-byte scalar of the received key | `pigeon.random.received-write-key-nonce.v1` | u16 BE len(AAD) ‖ AAD (label `pigeon.store.received-write-key.v1` ‖ version ‖ mailbox id (32) ‖ public half (33): 100 bytes) | PS-864 |
| 31 | Fresh bytes of a plain ratchet padded plaintext (spec §3.11.2, padding version 2) | 11 | `crypto/src/random/padding_fresh.rs` `padding_fresh_bytes` (one caller: `core/src/padding.rs` `ratchet_header`) | `random::fill`, the aborting draw path (section 3.6) | **OS only**, no domain: the bytes only stop block equality under a message key that a rolled-back profile uses again (ADR 0002 §2.10, R7); why the hedge rule of section 3.2 does not bind is below the table | — | — | — | PS-951 |
| 32 | Delay before a write-key rotation (spec §4.5.7: uniform over 1 h to 48 h in whole seconds, one draw per mailbox) | 8 per try | `crypto/src/random/uniform.rs` `uniform_below` with `UniformUse::RotationDelay` (caller: card PS-808) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6), once per try | Hedged; a rotation is planned only while a profile is unlocked, so `HK` exists: the function takes the root key itself, never an `Option`, and has no OS-only path. **Uniform by rejection sampling**, with no modulo reduction of a rejected value: a try is the 8 output bytes read as a `u64` BE `x`; with the bound `n` (a `NonZeroU64`, so a bound of 0 cannot be written) the zone is `n.wrapping_neg() % n` (that is, 2^64 mod n); a try with `x > u64::MAX - zone` is rejected and the next try draws a fresh `R` with the next counter, otherwise the result is `x mod n`. Bound 1 still draws one try and gives 0. No cap on the tries: a try is rejected with a chance below 1/2 at any bound and below 2^-46 at bounds up to 169 201, so a cap would be a branch that never runs. A generator error or an all-zero `R` aborts (sections 3.6 and 3.7); the only errors are the clock reading (`CryptoError::ClockBeforeEpoch`, `CryptoError::Internal`) and the derivation of `HK` (`CryptoError::Internal`) | `HK` / — | `pigeon.random.rotation-delay.v1` | u64 BE process start time (ms, read once through the `pigeon_platform::clock` port) ‖ u64 BE per-domain process counter, advanced once per **try**, not once per call (the context of rows 26 and 27; a value made many times, section 3.2) | PS-1261 |
| 33 | Interval to the next re-check of the own device list (ADR 0027 O1: uniform over 15 to 45 minutes, drawn per network; the bounds are a validated client setting) | 8 per try | `crypto/src/random/uniform.rs` `uniform_below` with `UniformUse::RecheckInterval` (caller: card PS-808) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6), once per try | Hedged; the re-check runs only while a profile is unlocked. The rule of row 32 (rejection sampling, zone, bound 1, no cap, abort on a generator failure) | `HK` / — | `pigeon.random.recheck-interval.v1` | as row 32, with the counter of its own domain, advanced once per try | PS-1261 |
| 34 | Node a re-check of the own device list asks (ADR 0027 O1: a randomly picked node of the network; the bound is the number of candidate nodes) | 8 per try | `crypto/src/random/uniform.rs` `uniform_below` with `UniformUse::RecheckNode` (caller: card PS-808) | `random::hedged` through the shared helper `crypto/src/random/process_context.rs` (`R` from the aborting draw path, section 3.6), once per try | Hedged; as row 33. The rule of row 32 | `HK` / — | `pigeon.random.recheck-node.v1` | as row 32, with the counter of its own domain, advanced once per try | PS-1261 |

Rows 5 and 6 cover both wrap modes (password modes and the no-password mode); the mode byte in `context` and the AAD
keeps their outputs independent.

Rows 3, 9, 20, 26, 27 and 32 to 34 share one context and one helper (`crates/crypto/src/random/process_context.rs`). The **process start
time** is read once per process, from the first value of any of the eight domains, through the `pigeon_platform::clock` port; the
**counter** is per domain (a root key does not consume a mailbox-key value), starts at 0 and counts the values of that domain made by
this process. For rows 32 to 34 a value is one try of a uniform draw, so the counter moves once per try, a rejected try included.
The context is 16 bytes, `u64 BE start time (ms) ‖ u64 BE counter`, appended to `info` after `domain ‖ 0x00` exactly as in
rows 26 and 27. Why rows 3 and 9: the same seed gives the same root key and the same `HK` on every profile of one account,
and `DeviceSet::add` refuses a device key that was ever listed (a revoked key never comes back); with a repeated `R` the
second profile of the account (a linking retry after a failed activation, a re-link after a removal, a recovery after a
wipe) would have made the same root key and the same device key and failed every time. The loss was availability only: the
repeated value is still unpredictable to anyone without the seed. The domain strings are `.v1`: a root key and a device key
are stored, never recomputed. A clock that reads before 1970 on the first value of the process refuses
the value (`CryptoError::ClockBeforeEpoch`; for a root key `LocalProtectionError::Internal`).

Why row 20 takes the process context: a profile that moves onto T1, or a new device
that links onto T1, re-wraps its **existing** root key, so `HK` is the same at every retry, every restart and every later
move onto T1. With an empty context a generator that repeats `R` would draw the same T1 value each time, and an item a
later move supersedes (ADR 0008 §2.3 rule 7 (c), a kept old factor, an entry still on the attempt list, a keyring backup)
would be a valid factor of the new wrap. Section 3.2 gives one context shape per domain, so the set-up of a new root key
takes the same context as the re-wrap. The counter makes the values distinct inside one process and the start time
across restarts; a clone or a VM resumed twice is residual risk R4 (section 6), as for rows 3 and 9, and adds no new
residual (the clones share the whole profile). The domain is `.v1` (as for rows 3 and 9: the label and the value format
are those of the first version, and no stored T1 value is ever recomputed). Under a constant `R` the salt of row 5 (its context is the preamble) and the nonce of row 6 repeat across two
re-wraps of one root key, but the wrap key differs because the factor differs, so no (key, nonce) pair repeats.

Rows 26 and 27 (spec §4.5.10; domains registered by spec §3.13.10 [A21]) are the keys of a mailbox: the
mailbox key and the write key, both drawn on the device. Row 10 is withdrawn: the mailbox id is derived from the mailbox
key, so nothing is drawn for it. The intro ticket of spec §4.5.8 uses row 12 (the challenge nonce) unchanged; the
`Put` timestamp and `confirm_ts` come from the clock port and are not drawn.

Row 25 (spec §4.3.3.4; domain registered by spec §3.13.10 [A19]) is the first row whose `S` is a
**shared** secret. That is enough for what a nonce needs: under a constant `R` the nonce is a function of (nonce key,
plaintext, AAD), so two seals under one epoch key that get the same nonce have the same plaintext and AAD (up to a
2^-96 collision), whoever made them. The hedge secrets listed in 3.2 stay the only ones for values that must be
unpredictable (G1).

Why row 31 is OS only, as row 16 argues for the linking nonce: (a) the value only stops two plain ratchet messages
under one reused message key from showing their common leading cipher blocks; those message keys and the ratchet keys
they come from are row 14, drawn from the OS without a hedge (F5, user decision 2026-10-23), so a generator weak enough
to defeat 11 OS bytes already makes those keys predictable, and a hedge here would protect nothing then; (b) in the case
the value exists for (a copy of the profile file put back, R7) the generator is live and independent of the copy, so the
OS bytes are fresh; (c) a hedge over the process context does not help in R4 (a VM resumed twice repeats `R`, the start
time and the counter), and a hedge bound to the payload would need `HK`, hence a read of the root key on every send path
of `pigeon-core` and `pigeon-sdk` and an HMAC over up to 258 KB per message: more exposure of the root key for a residual
that row 14 already leaves open. Rule 3.8.2 (known-answer vectors) does not apply, because the row is not hedged, and no
spec §3.13.10 domain is registered. The bytes are not a secret and nothing hashes, signs or deduplicates the padded plaintext that holds them (spec §3.11.2), so a reader accepts any value.

Why row 20 is hedged rather than OS only: the T1 value is the only software factor, read back from a store the user's
login protects, and it guards the root-key wrap of every T1 desktop; a predictable T1 value would reduce that wrap to
the password alone. Hedging costs one derivation at set-up, and the factor is still independent of the root key for
anyone without `HK` (a PRF output reveals nothing of its key). Knowing the T1 value (malware reading the keychain)
reveals nothing about `HK` or the root key.

### 3.4 Where hedging is impossible, and what covers it (decision D4)

- **Seed creation (row 1).** At account creation nothing secret exists yet: the seed is the first secret of the
  account, and every later secret derives from it. The same holds for the **root key** when no seed is in memory
  (row 3) and for the **node's first identity** (row 18). What covers them: the OS generator only (section 3.1:
  `getrandom` blocks until the kernel pool is seeded, the kernel mixes several sources and reseeds on VM generation
  change), the start-up health check against gross failure (section 3.7), the abort on error (section 3.6), and the
  rule that no user-space generator state is involved (D2 rule 2). A generator that is subtly weak (low entropy but
  not constant) **at that moment** is not detected; that is residual risk R1 (section 6).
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
`UnwrapErr(SysRng)` per `Hpke` instance (also panics on failure). Requirements for the MLS cards: (a) Pigeon
implements its own `OpenMlsProvider` whose `RandProvider` is the `pigeon-crypto` generator (aborting, health-checked,
hedged with `HK` where a domain is registered), keeping `RustCrypto` only as the `CryptoProvider`; (b) the per-device
MLS signature key (spec §3.14.3) is made by `pigeon-crypto`, not by `signature_key_gen`; (c) the card verifies from
source which remaining paths still draw from `RustCrypto`'s own state and, if any, keeps provider instances
short-lived; (d) the panics of `from_entropy` and `UnwrapErr(SysRng)` become aborts under section 3.6 (the health
check runs before a provider exists).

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

A generator that returns an error is not retried, not replaced by another generator, and no partially filled buffer
is used.

- **In `pigeon-crypto`.** libsignal's APIs take an infallible `CryptoRng`, so the generator handed to them is
  `OsRng.unwrap_err()` in behaviour. `UnwrapErr` panics on error (`rand_core-0.9.5/src/lib.rs` l.300-317), and the
  workspace builds with `panic = "unwind"`: a tokio task turns a panic into a `JoinError` and an FFI boundary may
  catch it, so the process would go on after unwinding out of libsignal in the middle of an operation, with session
  stores possibly half updated. `pigeon-crypto` therefore has **one** crate-private draw path: an adapter
  implementing `rand09::RngCore + CryptoRng` over `OsRng.try_fill_bytes` whose error path sets the poison flag
  (below), writes one fixed line to standard error ("the operating-system random generator failed", no bytes, no
  error detail) with `std::io::Write::write_all` on `std::io::stderr()`, ignoring the result, and calls
  `std::process::abort()`. Not `eprintln!`: it panics when standard error cannot be written, and under
  `panic = "unwind"` that panic would leave the failure path before the abort. Every draw in the crate (the `rng` handed to libsignal, the `R` of every hedged value, `random::nonzero_block`, and every OS-only value of section 3.3 made in `pigeon-crypto`) goes through it. `LocalProtectionError::Random` and the "random source failed" path of
  `DeviceAuthKey::generate` then can no longer happen: they are removed or documented as unreachable, and
  `public_items.txt` is updated.
- **Web (wasm32).** On `wasm32-unknown-unknown`, `std::process::abort()` is an `unreachable` trap: the call that
  trapped ends, but the Worker, its wasm memory (with any key in it) and its event loop survive, and there is no
  standard error. Two measures close this:
  - **Poison flag.** A process-wide `AtomicBool` in `pigeon-crypto`, set before the abort on every failure
    path (a draw error, a refused health check, an all-zero `R`). Every draw and the health check test it **first**
    and, if it is set, trap again at once without drawing, so a later call into the same Worker can never use the
    generator or continue a half-finished operation. On native the flag is set and the process then ends, so it
    changes nothing there.
  - **Worker host.** The page-side code that owns the crypto Worker treats any trap or uncaught error of
    that Worker (`error` event, a `WebAssembly.RuntimeError`) as fatal: it calls `worker.terminate()`, which drops
    the Worker's memory, and shows a fixed error with no detail; it never restarts crypto work in the same Worker
    (spec §2.2.2 gate G6, which already puts all cryptography in a dedicated Worker).
- **Outside `pigeon-crypto`** (row 12, `crates/node/src/nonce_source.rs`, until PS-240 moves it onto the `pigeon-crypto` API). The `SysRng`
  error is mapped to a typed error that carries no bytes (`NonceSourceError`), the buffer is
  discarded, no fallback generator is tried, and the error is **fatal for the process**: the node logs the fixed
  message and exits with a non-zero status (its supervisor restarts it and the health check runs again). Spec §3.13.5 rule 9 ("error handled,
  no panic") stays true: this is an orderly exit, not a panic.

### 3.7 Start-up health check (decision D6)

- **When.** Once per process, before the first value with a security role is drawn: `pigeon-crypto` runs it on its
  first draw (a `OnceLock`, so a library user such as an SDK bot gets it without calling anything), and each binary
  (node, CLI, desktop client, the Node.js binding when loaded, the web Worker at start) calls it explicitly at start
  so a failure shows before any network or storage work. The node also runs it over `SysRng`, the path its own
  draws use (`getrandom` 0.4 there, 0.3 in `pigeon-crypto`).
- **What.** Draw two blocks of 32 bytes from the same OS source the production path reads, but **below its gate**:
  the check calls `OsRng.try_fill_bytes` (or `SysRng.try_fill_bytes` in the node) directly, not the gated draw
  path, so running it inside the `OnceLock` initializer never re-enters the `OnceLock`. Refuse if either block is all
  zero or if the two blocks are equal. The blocks are zeroized and never used for anything else.
- **On every hedged draw** (section 3.2), an all-zero `R` is refused the same way. Nothing else is kept between
  draws (no stored previous output).
- **Refusal** is the failure of section 3.6: poison flag and abort in `pigeon-crypto` (a trap on the web, handled by
  the Worker host), exit with a non-zero status and the fixed message in the node. The CLI reaches only the
  `pigeon-crypto` abort: it calls `pigeon_sdk::check_generator` (a re-export of `pigeon_crypto::random::check_generator`,
  because the CLI has no dependency on `pigeon-crypto`, ADR 0004), so a refusal ends the CLI with `SIGABRT` on Unix
  (shell status 134) and exactly the line of section 3.6, with no prefix of the CLI. There is no second, returning path:
  the call has no result to swallow.
- **Who calls it at start.** Node: PS-240. CLI: PS-934, as the first call of `main` after `harden_process` (which
  draws nothing, and a refusal is an abort, so core dumps must already be off) and before the `SSLKEYLOGFILE`
  guard, the command-line parser, the logger, the runtime and any read of standard input. Node.js binding: PS-254.
  Desktop client and web Worker: PS-255. `pigeon-crypto`'s own first-draw check: PS-235.
- **What it is not.** It catches a stuck or zero-filling source (the RDRAND and RDSEED cases, an unfilled buffer, a
  broken backend), not low entropy; no test can measure the entropy of 64 bytes. Low entropy is what the hedging of
  section 3.2 covers where a secret exists, and residual risk R1 where none does.

### 3.8 Rules for code (summary for PS-235 and PS-236)

1. Every draw in `pigeon-crypto` goes through the one aborting path of section 3.6; no other `OsRng` use in the
   crate's non-test code.
2. Every row of section 3.3 whose rule is "Hedged" uses the hedged derivation of section 3.2 with exactly
   the listed `S`, `X`, domain and `context`; each domain has a known-answer test computed outside the `hkdf` crate
   (`openssl kdf HKDF` of OpenSSL 3.0 or later, `crates/crypto/tests/vectors/hedge_kat_openssl.sh`, or Python `hmac`, the tool and version named next to the answer), and a test that a planted constant `R` still gives distinct
   nonces for distinct (plaintext, AAD) and distinct wrap salts for distinct preambles.
3. The health check has a test with a planted all-zero generator and a planted constant generator, both refused.
4. Outside `pigeon-crypto`, non-test code draws a security-role value only through `SysRng` at the site row 12 lists
   (`crates/node/src/nonce_source.rs`, the `pigeon-node` entry of `DRAW_SITES` in `tools/guards/src/rules.rs`) until PS-240 moves it; never `ThreadRng`, `rand::rng()`, `rand::random()` or a seedable
   generator (PS-236).
5. The hedge keys are secret types under the handbook rules; no hedge key, `R` or derived secret value reaches a
   log, the environment or the disk.
6. D2 rule 4 (no library function that picks its own generator, e.g. `KyberPreKeyRecord::generate`) is a source
   test in `pigeon-crypto`.
7. D2 rule 3 (no fork without exec) is enforced by the workspace lint `unsafe_code = "forbid"` (every `fork` in
   `libc` and `nix` is `unsafe`) together with the PS-236 guard; a dependency that wraps `fork` in a safe API
   (a daemonizing crate) is refused in review and by PS-236.
8. No hand-written generator in product code. `tools/guards` (rule `RngImpl`, `src/rngimpl.rs`) refuses, in
   every non-test file of every workspace member, an `impl` of any generator trait by name: `RngCore`, `TryRngCore`,
   `CryptoRng`, `TryCryptoRng`, `SeedableRng`, `BlockRngCore`, the `rand_core` 0.10 names `TryRng`, `Rng`, `Generator`
   and `CryptoBlockRng`, and `CryptoRngCore`. The spelling does not matter (qualified path, re-export, generics,
   `unsafe impl`, a `macro_rules!` body in the same file). A `use … Trait as Alias` is refused too, and so is an
   `impl` header the guard cannot read (a macro fragment `$trait`, a bracket group, a header that never ends); the
   guard matches names and does not resolve imports. Test code (exactly `#[cfg(test)]`, a `#![cfg(test)]` file
   and the crate's `tests/` files) is exempt entirely; at the three approved sites, aliases, macro fragments and
   unreadable headers are still refused. Only three files may
   implement a generator, each for the listed traits, and `tools/guards/tests/rng_impls.rs` fails if a site or its
   `impl` vanishes:
   - `pigeon-crypto` `src/random.rs`, `AbortingRng`: `RngCore` and `CryptoRng`. It is the one draw path handed to
     libsignal, and it aborts on failure (sections 3.5 and 3.6).
   - `pigeon-crypto` `src/identity_pq.rs`, `OneShotBlock`: `TryRng` and `TryCryptoRng`. It gives ML-DSA signing its
     one 32-byte block of randomness, drawn through the aborting path (spec §3.12.7 condition 4; ADR 0013 §3.3 row 21).
   - `pigeon-crypto` `examples/forbidden_ml_dsa_calls.rs`, the `Zeros` stand-in: `TryRng` and `TryCryptoRng`. It is a
     lint negative control behind the `lint-negative-controls` feature, and it is never run (spec §3.12.7
     condition 6).

   Each site pins the exact implementations as (trait, self type) pairs, each once: a second `impl` of a
   pinned pair, a pinned trait for another type, or a macro fragment as the self type is refused.

   Macros: the scan is lexical and does not expand macros, a decision: `cargo expand` is not in the dev image,
   `rustc -Zunpretty=expanded` needs a full build, and the guards are a per-file scan that runs before any build.
   Instead it refuses what it can see: a macro defined in a workspace member is read at its definition (its body is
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
| DoS cost paid before rejection | One OS draw of 32 bytes and two HMAC-SHA-256 per value. The only remote trigger is a node challenge (row 12, after PS-240), issued after the connection and request limits of PS-128 and the challenge caps of PS-166; the cost is of the order of today's `SysRng` draw | Two 32-byte draws once per process; not remotely triggerable | None; abort is immediate |
| Bypass paths | Direct `OsRng`/`SysRng`/`ThreadRng` calls in other crates (PS-236 guard, plus rule 3.8.4); library-internal generators (section 3.5: libsignal keys, unhedged by decision F5, OpenMLS PS-241, libp2p, `SQLCipher`); on the web a page script replacing `crypto.getRandomValues` (covered by the dedicated Worker and CSP of gate G6, PS-072); the outbound side: weak keys made by a **peer's** device hurt that peer's sessions and are outside our control | A library that seeds its own generator before the check runs (OpenMLS provider; requirement 3.5 (d)); a binary that skips the explicit call still gets the `OnceLock` check on the first `pigeon-crypto` draw | On wasm32 the abort is a trap that leaves the Worker alive: closed by the poison flag and the Worker host (3.6). A caught panic from a library's own `unwrap_err` (OpenMLS, `ThreadRng` in libp2p) is not routed through C3; listed in residual risk R3 |
| Revocation and expiry timing | `HK` lives while the profile is unlocked and is zeroized on lock; a password change does not change the root key, so `HK` is unchanged (correct: its secret did not change). `NHK` follows the node secret's lifetime (PS-103) | Valid for the life of the process; a source that breaks later is caught only by the per-draw all-zero check | — |
| Bootstrap and stale-state recovery | First secrets (seed, root key without a seed, node identity) cannot be hedged (3.4). A cloned running VM duplicates `HK` and may repeat `R`: values then repeat **across** the clones (same profile in both), while counters and the plaintext and AAD binding keep them distinct **inside** each clone. The root key (row 3) and the device auth key (row 9) carry the process context of rows 26 and 27 (start time read once ‖ per-domain counter), so a restart, a second draft or a re-link under the same seed gets a new value; so does the T1 value (row 20), so a second re-wrap of one root key onto T1 gets a new factor; a VM resumed twice repeats the context (R4) | Runs again at every start, so a restored snapshot is checked when its process restarts, not when a running process is resumed | — |
| Secrets reaching env, disk or logs | `HK`, `NHK` and `R` live in zeroizing secret types, never logged or stored; derived salts and nonces are public by design and stored in the wraps | Failure message is fixed text; the drawn blocks are zeroized | Fixed text written with `write_all`, no error detail, no bytes; on the web no text, and the Worker host terminates the Worker, dropping its memory (3.6) |
| Canonical form of every hashed input | `R` 32 bytes; `S` and `X` fixed length per domain (or u32 BE length prefix); `info = domain ‖ 0x00 ‖ context`, domains registered and NUL-free; context fields fixed length or u16 BE length-prefixed in table order | No hashing | No hashing |

## 5. Alternatives rejected

### 5.1 User-supplied entropy (mouse movement, device motion) — user decision 2026-10-23

Asking the user to move the mouse or the phone at account creation, and mixing those samples into the seed, is
**rejected** (user decision 2026-10-23, through the producer). Reasons:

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
- **R2** Values drawn inside libsignal (row 14), OpenMLS (row 17, until PS-241), libp2p (row 18) and `SQLCipher` (row 19)
  are not hedged; libsignal signatures are (row 15).
- **R3** Libraries that panic on generator failure (`ThreadRng`, `from_entropy`, `UnwrapErr(SysRng)` in hpke-rs) do
  not go through the abort of C3; under `panic = "unwind"` a caught panic may let the process continue. No value is
  returned from a failed draw, so this is a consistency risk, not a weak-value risk.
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

## 7. Implementation map and follow-ups

- **PS-235** (crypto-engineer, depends on this card and PS-021): C3 (the one aborting draw path, every `OsRng` use in
  `pigeon-crypto`, the poison flag, the `write_all` message), C2 (health check below the gate, with planted-bad
  tests), C1 for rows 3 to 8 with their KATs, the `HK` secret type and its compile tests; removes
  `LocalProtectionError::Random` (section 3.6) and updates `public_items.txt`; the source test of rule 3.8.6 (D2
  rule 4); removes the domains it defines from `DESIGNED_NOT_YET_IN_CODE` and writes the real "Defined in" cells in
  ADR 0001 (now spec §3.13.10); **amends the text of ADR 0002 §2.6 and §2.7 and of ADR 0001 §2.6 and [A8] (now spec §3.13.4 and §3.13.3)** to point to this ADR.
- **PS-236** (technical-director): the guard of rule 3.8.4 in every product crate; with `unsafe_code = "forbid"` it
  also carries D2 rule 3 (rule 3.8.7).
- **PS-211** (crypto-engineer, with PS-210): row 20, the hedged T1 value (domain `pigeon.random.os-keychain-value.v1`,
  KAT), the root key made before it, and the spec §3.15.3 row `0x10` text; `rewrap_onto_os_keychain` re-wraps an
  existing root key onto T1 through the same draw, with the process context of rows 3, 9, 26 and 27 for every T1 value.
- **Start-up health check per binary** (section 3.7): node **PS-240**; CLI **PS-934** (sdk-engineer); Node.js binding **PS-254**
  (sdk-engineer); desktop client and web Worker **PS-255** (client-engineer), which also carries the Worker-host
  trap handling of section 3.6.

Follow-ups:

- **F1 = PS-238** Hedge the device auth key with `HK` (row 9), the nonce of its wrap (row 23) and the nonce of the sealed private prekeys (row 24) — crypto-engineer, 1 point.
  Done: `DeviceAuthKey::generate_hedged`, the hedged nonces of `device_key_wrap.rs` and `prekey_wrap.rs`,
  three known answers in `crates/crypto/tests/vectors/hedge_kat.txt`; spec §3.13.10 [A25].
  Rows 3 and 9 carry the process context of rows 26 and 27 (`crates/crypto/src/random/process_context.rs`); spec §3.13.10 [A26].
- **F2 = PS-239** Draw mailbox ids through the `pigeon-crypto` hedged API (row 10) — sdk-engineer, 1 point.
  **Withdrawn (spec §4.5.10):** the mailbox id is derived, not drawn; the hedged keys are rows 26 and 27.
- **F3 = PS-240** Node hedge key from the persistent node secret, hedged challenge nonces, fatal exit on generator failure
  (rows 11, 12) — node-engineer, 2 points, after PS-103 (which must provide a persistent node secret of ≥ 256 bits).
- **F4 = PS-241** Pigeon `OpenMlsProvider` with the `pigeon-crypto` generator (section 3.5 requirements a to d) — the MLS
  provider card of phase 3 (crypto-engineer).
- **F5 — decided, no card.** Whether libsignal receives a hedged generator (row 14): **no, not in v1** (user decision
  2026-10-23); libsignal key generation keeps the plain OS generator through the aborting draw path of 3.6; revisit later.
- **F6 = PS-242** Extend the guard to refuse `OsRng`/`SysRng` outside the draw path of 3.6 and the site of row 12 —
  technical-director, 1 point (after PS-236).
  Done: `DRAW_SITES` and `OS_SEEDING_FUNCTIONS` (`tools/guards/src/rules.rs`), `tools/guards/tests/draw_sites.rs`.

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
- Sources read in the cargo volumes, at the versions of the header: libsignal `rust/core/src/curve/curve25519.rs`,
  `rust/protocol/src/session.rs`, `rust/protocol/src/ratchet.rs`, `rust/protocol/src/state/kyber_prekey.rs`;
  `rand_core-0.9.5/src/lib.rs`; `rand_core-0.6.4/src/lib.rs` (`from_entropy`); `rand-0.10.3/src/lib.rs`
  (`make_rng`) and `src/rngs/thread.rs`; `getrandom-0.3.4` and `getrandom-0.4.3` `src/backends.rs` and backends;
  `libp2p-identity-0.3.0/src/ed25519.rs`; `libp2p-noise-0.47.0/src/protocol.rs`;
  `openmls_rust_crypto-0.6.0/src/provider.rs`; `hpke-rs-rust-crypto-0.7.0/src/lib.rs`;
  `libsqlite3-sys-0.38.2/sqlcipher/sqlite3.c`

## 9. Reproduce

Every source claim above can be re-read through `./dev` (the cargo volumes are mounted; nothing is written):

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

## 10. Decision log

Every change to this ADR after its first text, newest last. The body above states only what is in force. A date that
the amended text itself gave is that date; any other date is the commit date of the change in the history of this file.

| Date | Source | Change |
|---|---|---|
| 2026-10-23 | PS-234 | ADR written: threat model D1, one OS source drawn per value D2, hedged derivation D3, where hedging is impossible D4, abort on failure D5, start-up health check D6, inventory, checklist and follow-ups F1 to F6; reworked after review findings 1 to 6. The list of draws of that day (found by the search of section 9, non-test code) was: `crates/crypto` `creation.rs`, `seed/generation.rs`, `session.rs`, `prekeys.rs`, `device_auth.rs`, `local_protection/key_material.rs`, `local_protection/engine.rs`, `local_protection/database_key.rs` (all `OsRng`); `crates/node/src/nonce_source.rs` and `crates/sdk/src/messenger.rs` (`SysRng`); `crates/node/src/node.rs` and `node/swarm.rs` (`libp2p::identity::Keypair::generate_ed25519()`, which draws inside libp2p, section 3.5) |
| 2026-10-23 | PS-234 (user decisions, through the producer) | Section 5.1: no user-supplied entropy. F5: libsignal key generation keeps the plain OS generator in v1, without a hedge; revisit later. Follow-ups F1 to F6 carded by the producer |
| 2026-10-23 | PS-234, amendment A10 of ADR 0001 | The `pigeon.random.*` domains of this ADR are registered in ADR 0001 section 2.3 [A4] (now spec §3.13.10) |
| 2026-10-23 | PS-235 | Relation to other ADRs: the cards that amend the texts this ADR refines are PS-235 (ADR 0002 section 2.6 and 2.7, ADR 0001 section 2.6 and [A8], now spec §3.13.4 and §3.13.3) and PS-211 (spec §3.15.3 row `0x10`). The one crate-private draw path of section 3.6 is made by PS-235; its scope was widened to rows 3 to 8 by the producer |
| 2026-10-23 | PS-265 | Row 21: ML-DSA signing randomness, OS only, hedged by FIPS 204 itself |
| 2026-10-24 | PS-243 | Section 3.8 rule 8: rule `RngImpl`, the eleven generator trait names and the three approved sites |
| 2026-10-24 | PS-367 | Section 3.8 rule 8: each site pins its exact (trait, self type) pairs, each once; macro arguments, derives and attributes are refused; the scan does not expand macros, a decision |
| 2026-10-24 | PS-376 | Section 3.8 rule 8: rules `MacroRng` and `GeneratedCode` over `Cargo.lock` and build scripts; the open items (a) to (e) |
| 2026-10-24 | PS-117, PS-420, PS-387 | Rows 22 to 24 added (history object id, nonce of the wrapped device auth key, nonce of the sealed private prekeys) |
| 2026-10-24 | PS-188 | Row 25 added: nonce of a sealed rendezvous record (spec §4.3.3.4, domain registered by spec §3.13.10 [A19]) |
| 2026-10-24 | PS-492 | Rows 26 and 27 added (mailbox key and write key, spec §4.5.10, domains registered by ADR 0001 [A21], now spec §3.13.10); row 10 withdrawn (the mailbox id is derived, not drawn); follow-up F2 (PS-239) withdrawn, the hedged keys are rows 26 and 27 (PS-493) |
| 2026-10-25 | PS-510 | Row 28 added: nonce of the sealed mailbox key and write key |
| 2026-10-25 | PS-592 (ADR 0025 section 2.1) | Row 16: the QR nonce (linking nonce) is OS only, through the aborting draw path, with no domain |
| 2026-10-29 | PS-238 | Follow-up F1 done: `DeviceAuthKey::generate_hedged`, the hedged nonces of `device_key_wrap.rs` and `prekey_wrap.rs`, three known answers in `crates/crypto/tests/vectors/hedge_kat.txt`; ADR 0001 [A25] (now spec §3.13.10). Rule 3.8.2 carried the mark "the last three since PS-238" on its row list |
| 2026-10-29 | PS-746 (audit finding AUD-CRY L5, verdict real LOW by SL-AUDL5) | Rows 3 and 9 take the process context of rows 26 and 27 (`crates/crypto/src/random/process_context.rs`): the same seed gives the same root key and `HK` on every profile of an account, and a device list refuses a key it ever listed, so a repeated `R` must not repeat the key. The domains stay `.v1`; the `root-key` and `device-auth-key` known answers were recomputed; ADR 0001 [A26] (now spec §3.13.10). Before this change the context was empty and no key made before it is re-derived |
| 2026-10-29 | PS-745 | Status line updated: the condition "moves to Accepted when the technical director approves the card and QA verifies it" is met by PS-234 Done, 2026-10-23 |
| 2026-10-30 | PS-826 | Row 29 added: nonce of the sealed recovery seed (ADR 0001 [A27], now spec §3.13.10); a profile made before PS-826 seals its seed on its first seed-holding open |
| 2026-11-01 | PS-211 (with PS-210; spec §3.15.3 row `0x10`) | Row 20: the T1 `os-keychain` value is the hedged derivation, domain `pigeon.random.os-keychain-value.v1`, with a known answer in `hedge_kat.txt` |
| 2026-11-01 | PS-750 | Row 9: an OS-only key is never a `DeviceAuthKey`; the temporary linking key is its own type `TemporaryDeviceAuthKey`; `DeviceAuthKey` is built only by `generate_hedged` and `open_sealed` |
| 2026-11-01 | PS-741 | Rows 26 and 27: an OS-only key is never a `MailboxKey` or `MailboxWriteKey`; the constant-work stand-ins use their own types; the keys are built only by `generate` and `open_sealed` |
| 2026-11-01 | PS-864 | Row 27: a write key another device made is a `ReceivedWriteKey`; row 30 added: nonce of a sealed received write key (ADR 0001 [A30], now spec §3.13.10; spec §4.5.5) |
| 2026-11-04 | PS-934 | The CLI's start-up health check is its own card, split from PS-254, user decision 2026-11-03, because the CLI ships in M1; section 3.7 states how a refusal reaches the CLI; section 7 lists the cards |
| 2026-11-06 | PS-973 (security-lead holder SL-HOLD-PS973 3/7, pick A, finding F4) | Row 20 takes the process context of rows 3, 9, 26 and 27 for every T1 value, made at the T1 set-up and at the re-wrap of an existing root key onto T1 (`rewrap_onto_os_keychain`); its domain, length and value format are unchanged; the `os-keychain-value` known answer was recomputed (OpenSSL 4.1.0 and Python `hmac`); before this change the context was empty |
| 2026-11-07 | PS-516, PS-585 | Section 3.8 rule 8: the `OUT_DIR` files of `pigeon-proto` are `pigeon.identity.v1.rs`, `pigeon.directory.v0.rs` and `pigeon.mailbox.v1.rs`; `pigeon.mailbox.v0.rs` left the list when PS-585 retired `/pigeon/mailbox/0` (spec §4.5.11) |
| 2026-11-07 | SL-RULE-PS1022 | Section 3.6: the list of rows that go through the aborting draw path is replaced by what it covers (every draw in `pigeon-crypto`); the list named rows 10 to 12, which are outside the crate, and missed rows 21 to 24 and 28 to 30 |
| 2026-11-07 | SL-RULE-PS1022 (producer decision under user delegation 2026-11-07) | Section 3.8 rule 2 covers every hedged row of section 3.3; its list (rows 3, 5 to 9, 20, 23, 24) had missed rows 22 and 25 to 30; rows 22 and 26 to 30 already had their known answers and constant-`R` tests, row 25 gets them in PS-030 |
| 2026-11-07 | SL-RULE-PS1022 | Section 6: the G1 consequence names the hedged rows by rule, not by number; the old list claimed rows 10 to 12, which are withdrawn or not yet hedged, and missed rows 20, 22 to 24 and 26 to 30; row 25 gives G2 only |
| 2026-11-07 | SL-RULE-PS1022 | Section 6: the count of domains is replaced by a pointer to the registry; eleven at the first text, 21 registered on 2026-11-07, four of them not defined in code |
| 2026-11-07 | SL-RULE-PS1022 | Section 3.8 rule 2: the oracle is any OpenSSL 3.0 or later or Python `hmac`, as the script states; the answers name the version that computed them (3.6.3, 4.1.0) |
| 2026-11-07 | SL-RULE-PS1022 | Row 10, section 3.6, rule 3.8.4 and F6: the row 10 draw site ended when PS-501 removed `new_mailbox_id` from `crates/sdk/src/messenger.rs` and its `DRAW_SITES` entry; the only draw site outside `pigeon-crypto` is row 12 (`crates/node/src/nonce_source.rs`) until PS-240; the SDK has no draw site, so its error path in section 3.6 is gone |
| 2026-11-07 | PS-1022 | Body rewritten to state the decision in force: every amendment mark above moved out of the body into this log, the list of draws of the first text moved into the PS-234 row and the search that finds draw sites into section 9, the section numbers, the headings and the row numbers are unchanged, and so is every rule except as the SL-RULE-PS1022 rows above state; the user decisions of section 5.1 and F5 and the residual risks R1 to R4 are kept byte for byte |
| 2026-11-08 | PS-970 (ADR 0001 [A31], now spec §3.13.9) | Section 3.5: libsignal `Fingerprint`, the base of the account safety number, draws no randomness (file and lines); no row of section 3.3 |
| 2026-11-11 | PS-951 (holder SL-HOLD-PS951, addendum 1) | Row 31: the 11 fresh bytes of a plain ratchet padded plaintext (spec §3.11.2, padding version 2), OS only through the aborting draw path, with the reasons under the table of section 3.3; a bullet in section 3.4; a sentence in R4 (section 6). No new domain, no `DRAW_SITES` change (`padding_fresh.rs` calls `random::fill` and names no generator) |
| 2026-11-14 | PS-1217 (security-lead ruling SL-DOCS-1217) | Section 6, R4: the parenthesis "the root key never changes in v1" was stale, because the root-key and database-key rotation of PS-251 (user decision 2026-10-23, milestone M4) changes it in v1; R4 now says the leaked wrap key opens only wraps of its own root key, that a rotation makes a new `HK` and new values of rows 5 to 8, and that under a constant `R` this needs a rotated root key that differs from the old one, whose source and rule join row 3 in PS-251 (section 3.3); the database-key sentence says once per root key. No rule, row, domain or value changes |
