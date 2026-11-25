<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# How Pigeon Swarm works today

This page describes the system **as it is built**, so that an engineer can understand the
mechanics without reading the code. It covers how keys are made and kept, what is signed, how
a message is meant to travel, what a node does and what it stores.

Read it with three rules in mind:

- It describes code, not intentions. Where the [v1 design](v1-design.md) or an ADR says something
  else, this page says what the code does, and the last section lists the difference.
- Every paragraph ends with a `Source:` line: the crate and the module path that hold the
  behaviour. Read those modules when you need the exact rule.
- It was checked against the code at commit `0ad7f3e`. Two guides list what the binaries do today,
  flag by flag: [the command-line client](../guide/cli.md) and [running a node](../guide/node.md). A
  test in each binary fails when its guide and its command line disagree.

## 1. The parts and how they fit

Pigeon Swarm today is two programs that talk over the network: the headless client
`pigeon-cli` and the node `pigeon-node`. The desktop and web client is a placeholder, and the
Node.js binding for bots is empty.

| Crate | What it holds today |
| --- | --- |
| `pigeon-crypto` | Every cryptographic operation: libsignal (pinned to commit `b2a5c30`), ML-DSA-87 (`ml-dsa` 0.1.1), Argon2id (`argon2` 0.5.3), HKDF and SHA-256, and P-256 hash-to-curve for the hardware factor input. No other crate may depend on a cryptographic library. |
| `pigeon-proto` | The wire types (protobuf through `prost`), their size caps and their one canonical encoding. No cryptography. |
| `pigeon-core` | Domain logic with no I/O: accounts, contact cards, envelopes, padding, the sending and receiving state machines, the signer of the account's own device list. |
| `pigeon-store` | The client's encrypted local storage: a `SQLCipher` database and the key files next to it. |
| `pigeon-net` | The `libp2p` codecs of the two node protocols, shared by node and client. |
| `pigeon-platform` | Operating-system services: process hardening, clocks, durable key files, the system key store adapter, terminal input without echo, the profile lock, a memory probe. |
| `pigeon-win32` | The only crate with Win32 `unsafe` calls, behind safe functions; only `pigeon-platform` uses it. |
| `pigeon-image` | A pure-Rust image codec; only `pigeon-core` may depend on it, and nothing does yet. |
| `pigeon-new-device` | The new-device side of device linking. Empty until card PS-779 moves the state machine into it; it has no edge to `pigeon-store` or `pigeon-platform`, so it holds the account secrets in memory only; only `pigeon-sdk` uses it. |
| `pigeon-sdk` | The use cases (create, recover, link, register a mailbox, send, receive) and the `libp2p` adapters that reach a node. |
| `pigeon-cli` | The headless client: seven commands on top of `pigeon-sdk`. |
| `pigeon-node` | The node: `libp2p`, the directory of identity records and prekeys, mailboxes, intro queues. |
| `pigeon-sdk-node` | Empty. |
| `apps/client` | A binary that runs the start-up guards and exits. |

The dependency graph is fixed and checked by `tools/guards` (`just guards`, part of `just ci`): `crypto` ← `core`
← `sdk` ← `cli`, and `node` depends only on `proto`, `crypto`, `net` and `platform`, never on
`core` or `sdk`. The node therefore runs none of the client's domain logic: it only checks
signatures and sizes and stores bytes.

Source: `Cargo.toml` of each crate; `tools/guards` (`rules.rs`, `ALLOWED_EDGES`).

Every binary starts the same way, before it reads its command line: it disables core dumps
(core limit zero, and `PR_SET_DUMPABLE=0` on Linux) and refuses to start when `SSLKEYLOGFILE`
is set, so no TLS secret can reach a file. The CLI also checks the operating-system random
generator once and aborts the process if it fails.

Source: `pigeon-platform` `hardening`; `pigeon-cli` `startup`; `pigeon-node` `startup`.

The client and the node speak two request-response protocols over one authenticated `libp2p`
connection:

- `/pigeon/directory/0`: publish and fetch the public identity records, publish a device
  bundle and batches of one-time prekeys, fetch a bundle.
- `/pigeon/mailbox/1`: register a mailbox, read it after a challenge, write a blob with a write
  proof, and the intro queue and device-linking requests.

Every request is read with a hard size cap, then checked for one canonical protobuf form,
before any field is used.

Source: `pigeon-net` `directory`, `mailbox_v1`; `pigeon-proto` `directory`, `mailbox_v1`,
`one_body`.

## 2. Identity and keys

### 2.1 The keys that exist

| Key or value | Kind | How it is made | Where it lives |
| --- | --- | --- | --- |
| Recovery seed | 64 characters of `[0-9a-z]` (about 330 bits) | libsignal `AccountEntropyPool::generate`, fed by the OS generator | Shown once; sealed in the profile database |
| Identity key | Curve25519, signs with `XEdDSA` | HKDF from the seed | Never stored; derived again for each use |
| Post-quantum identity key | ML-DSA-87 | HKDF from the seed gives its 32-byte FIPS 204 seed | Never stored; derived again for each use |
| `AccountId` | 32 bytes | SHA-256 of a prefix, the identity public key, the key kind byte `0x87` and the hash of the ML-DSA-87 public key | Public |
| Device authentication key | Curve25519, `XEdDSA` | Random, hedged with the profile's hedge key | Sealed in the profile database |
| Registration id | Number in `1..=0x3FFC` | Random, once per device | Profile database |
| Device id | Number in `1..=127` | 1 for the first device, then the lowest free id | Profile database and the `DeviceList` |
| Signed prekey, ML-KEM-1024 prekey | X25519 and ML-KEM-1024 (FIPS 203) | libsignal; both signed by the identity key | Private halves sealed in the profile |
| One-time prekeys | X25519 | libsignal; ids drawn at random from 24 bits | Private halves sealed in the profile |
| Mailbox key `MK` | Curve25519, `XEdDSA` | Random, hedged; one per mailbox | Sealed in the profile database |
| Mailbox write key `WK` | Curve25519, `XEdDSA` | Random, hedged; one per mailbox and registration version | Sealed in the profile database |
| Root key | 32 bytes | Random, hedged with the seed | Only wrapped, in the key file |
| Database key | 32 bytes | Random, hedged with `HK` | Wrapped under the root key, in the key file |
| Hedge key `HK` | 32 bytes | HKDF from the root key | Memory only |
| Key store value (tier T1) | 32 bytes | Random, hedged with `HK` | The system key store |
| Temporary linking identity | Curve25519 identity, device key and prekeys | Random | Memory only, for one invitation |
| Node identity | Ed25519 (`libp2p`) | Random at every start | Memory only |
| Client connection identity | Ed25519 (`libp2p`) | Random for every connection | Memory only |

```mermaid
flowchart TD
    OS["OS random generator"] --> SEED["Recovery seed, 64 chars"]
    SEED -->|"HKDF pigeon.identity.v1"| IK["Identity key, Curve25519"]
    SEED -->|"HKDF pigeon.identity-pq.v2"| PQ["ML-DSA-87 identity key"]
    PQ -->|"SHA-256 pigeon.identity-pq-key-hash.v1"| PQH["pq_key_hash"]
    IK -->|"SHA-256 pigeon.account-id.v2"| AID["AccountId"]
    PQH --> AID
    PW["Password"] -->|"Argon2id"| PWK["pw_key"]
    KS["Key store value, T1 only"] -->|"HKDF"| FAC["Factor"]
    PWK --> WRAPKEY["Wrap key, HKDF"]
    FAC --> WRAPKEY
    WRAPKEY -->|"wraps, AES-256-GCM"| RK["Root key, per profile"]
    RK -->|"wraps, AES-256-GCM"| DBK["SQLCipher database key"]
    RK -->|"HKDF"| HK["Hedge key HK"]
    RK -->|"seals, AES-256-GCM"| SEALED["Seed, prekeys"]
    RK -->|"seals, AES-256-GCM"| DAK["Device auth key"]
    RK -->|"seals, AES-256-GCM"| MBK["Mailbox keys MK, WK"]

    HR(["Hedged HKDF for the root key"])
    HH(["Hedged HKDF"])
    OS -->|"hedge: salt R, 32 fresh bytes"| HR
    SEED -->|"hedge: S = seed"| HR
    HR -->|"makes"| RK
    OS -->|"hedge: salt R, 32 fresh bytes"| HH
    HK -->|"hedge: S = HK"| HH
    HH -->|"makes"| DAK
    HH -->|"makes"| MBK
    HH -->|"makes"| KS
    HH -->|"makes"| DBK
```

Two kinds of edge reach the root key and the keys below it, and they never merge. A **hedge**
edge says how a key is made: fresh OS randomness `R` as the HKDF salt and a device secret `S`
as the input (`HK` for every key except the root key, the seed for the root key). The
formula is in [section 2.4](#24-randomness) and in spec section 3.16.2 (the spec summarizes
it in section 1, row "Randomness"). A **wraps** or **seals** edge says how a key is protected
at rest: AES-256-GCM under the root key, or under the wrap key for the root key itself
([section 2.5](#25-the-password-and-the-root-key)). Three keys have both edges: the device
auth key, the mailbox keys and the database key are made by the hedge and then sealed or
wrapped under the root key. The hedge does not reach the seed, which has no secret to mix
with yet (spec section 3.16.4).

The loop from `RK` through `HK` and the key store value to the wrap key is an order in time,
not a cycle: the root key exists first, `HK` comes from it, the hedge makes the key store
value from `HK`, and only then does the wrap key take the value as its factor (spec section 3.16.3,
row 20).

### 2.2 The seed and the account keys

The seed is libsignal's `AccountEntropyPool`: 64 characters of the alphabet `[0-9a-z]`. It is
generated by libsignal with the project's random source and copied straight into a zeroizing
heap block. At creation the CLI shows it once as 16 groups of 4 characters, each followed by
one check letter (ISO/IEC 7064 MOD 37,36 over the group number and its 4 characters), and asks
the user to retype one group chosen at random, with or without its letter; a wrong answer
throws the seed away and starts again with a new one. When a user types a seed, upper case is
folded to lower case and twelve separator characters (space, tab, CR, LF, no-break space, the
hyphen and six Unicode dashes) are skipped; any other character is refused, and exactly 64
characters (the seed) or exactly 80 (the seed with its 16 check letters) must remain. With
letters, each group is checked before anything is derived and the groups that fail are named
by number; the letters are never part of the seed and no hash or key uses them.

Source: `pigeon-crypto` `seed`, `seed::generation`, `seed::typed`, `creation`.

Both identity keys come from the seed with one HKDF construction, SHA-256, no salt, the 64
ASCII bytes of the seed as input keying material and a fixed label as `info`, 32 bytes out:

```text
identity key  = HKDF-SHA256(salt = none, IKM = seed, info = "pigeon.identity.v1",    L = 32)
ML-DSA seed ξ = HKDF-SHA256(salt = none, IKM = seed, info = "pigeon.identity-pq.v2", L = 32)
pq_key_hash   = SHA-256("pigeon.identity-pq-key-hash.v1" || 0x87 || ML-DSA-87 public key (2592 bytes))
AccountId     = SHA-256("pigeon.account-id.v2" || identity public key (33 bytes) || 0x87 || pq_key_hash)
```

libsignal clamps the 32 bytes when it reads them as a Curve25519 private key. The public key
is 33 bytes, `0x05` followed by the X25519 `u` coordinate. The ML-DSA-87 key is built from ξ
for each signature and dropped right after; its public key is 2592 bytes and a signature 4627
bytes. The `AccountId` commits to both public keys (spec §3.13.7), so a record that carries the
classical key of an account next to another post-quantum key hashes to another account and is
refused before any signature is checked. Neither private key is ever stored: every device that holds the seed derives the same
two keys, which is why the seed alone recovers an account. A third label,
`pigeon.history.v1`, derives the root key of the encrypted history format, which
`pigeon-crypto` can already seal and open; no use case outside it calls that yet.

Source: `pigeon-crypto` `derive`, `identity`, `identity_pq`, `account`, `history`.

A public identity key is accepted from outside only in canonical form: exactly 33 bytes, type
byte `0x05`, bit 255 clear, `u < p`, in the prime-order subgroup, and it must serialize back to
the same bytes; the ML-DSA-87 key must be exactly 2592 bytes. The `AccountId` can only be
computed from a pair of keys that passed those checks, so one key set cannot have two ids. The
reverse does not hold: one classical key can sit in many accounts, so every check looks up the
keys that were verified for an `AccountId`, never the classical key alone. The same check applies to device keys, mailbox keys and prekeys.

Source: `pigeon-crypto` `identity` (`IdentityPublicKey::from_serialized`), `keys::curve`.

### 2.3 Device keys

Each device has its own authentication key, separate from the account identity and not derived from
the seed. It is listed in the account's `DeviceList`, so any node and any contact can verify what it
signs: the device bundle, the batches of one-time prekeys, the session binding of a first message
and the read proof of the device's intro queue. A device also has a registration id (drawn once and
put in every bundle) and a device id. The short fingerprint shown to users is the first 10 bytes of
`SHA-256("pigeon.device-fingerprint.v1" || device public key)`, written as 16 Crockford base32
symbols in four groups (`XXXX-XXXX-XXXX-XXXX`); code compares keys, never fingerprints.

Source: `pigeon-crypto` `device_auth`, `registration_id`, `device`, `device_fingerprint`.

The prekeys follow libsignal's PQXDH: one signed X25519 prekey and one ML-KEM-1024 prekey (type
byte `0x0A`), both signed by the identity key, and X25519 one-time prekeys. A one-time prekey
id is drawn at random from `1..=0xFF_FFFF` and never one the device used before, so a node
cannot count how many keys a device made. One batch holds at most 100 one-time prekeys, and a
device holds at most 100 private one-time prekeys.

Source: `pigeon-crypto` `prekeys`, `prekey_batch`; `pigeon-store` `prekey_ids`, `private_prekeys`.

### 2.4 Randomness

All randomness in `pigeon-crypto` goes through one path. Each draw reads the operating system
generator; a failure is never retried: the process writes one fixed line to standard error and
aborts. The first draw of a process also runs a health check (two 32-byte blocks, refused when
either is all zero or both are equal).

A key made while a device secret already exists is **hedged**, so it stays unpredictable if
either the generator or the device secret is good:

```text
OKM = HKDF-Expand(HKDF-Extract(salt = R, IKM = S || X), domain || 0x00 || context, L)
R   = 32 fresh bytes from the OS generator (all zero is refused)
S   = the device secret: the seed for the root key, the hedge key HK for the others
```

Keys made many times (root key, device key, mailbox key, write key, key store value) also put
the process start time and a per-domain counter into `context`, so a generator stuck on one
value still gives distinct keys. Every AES-GCM nonce used under the root key is hedged the same
way over the key it seals and its AAD.

Source: `pigeon-crypto` `random`, `random::process_context`, `local_protection::hedge_key`.

### 2.5 The password and the root key

A profile has one random 256-bit root key. When the account seed is in memory (create and recover),
the root key is hedged with it. The root key is never stored in the clear: it is wrapped with
AES-256-GCM under a wrap key that comes from the password and, on tier T1, from a second factor.

The password is 1 to 1024 bytes of UTF-8, normalized with NFKC; a new password also refuses a
character that Unicode 17 does not assign, a noncharacter and a private-use character. It is stretched with Argon2id:

| Parameter | Value |
| --- | --- |
| Algorithm | Argon2id, version `0x13`, 32-byte output (`pw_key`) |
| Memory `m` | at least 256 MiB, at most 1 GiB, in steps of 64 MiB |
| Passes `t` | 3 |
| Lanes `p` | 4 |
| Salt | 16 bytes, new for every wrap |
| Header | 30 bytes: algorithm, version, `m`, `t`, `p` (little-endian), salt |

The header is checked against that window before any memory is allocated, because its own
parameters decide the work. After a successful unlock, `m` may be **raised**, at most once per unlock: to the
largest 64 MiB step up to 1 GiB that stays under total RAM divided by 8, keeps the expected
time under the unlock budget (1 s by default, 0.25 to 3 s) and leaves twice the new matrix
plus 1 GiB of free memory. It is never lowered by that rule. A raise rewrites the key file
under the same password and root key.

Source: `pigeon-crypto` `password`, `kdf`, `kdf::header`, `kdf::derivation`, `kdf::upgrade`,
`kdf::cost`.

The wrap key is one HKDF over `pw_key` and the factor, with a label per mode, so no two modes
can share a key:

```text
pigeon.unlock.v1         IKM = pw_key || factor (64 bytes)   salt = none
pigeon.unlock.pwonly.v1  IKM = pw_key (32 bytes)             salt = none
pigeon.unlock.nopw.v1    IKM = factor (32 bytes)             salt = 16-byte per-wrap salt
wrap_key = HKDF-Expand(HKDF-Extract(salt, IKM), label, 32), SHA-256
```

Two tiers are reachable today. **T1** (`pigeon.unlock.v1`) needs the password and a 32-byte
random value that the system key store keeps; on Linux this is the Secret Service of the
desktop session. The factor is `HKDF-SHA256(value, info = "pigeon.factor.os-keychain.v1")`.
**T2** (`pigeon.unlock.pwonly.v1`) is the password alone; a new profile gets it only when no
key store exists, for example in a container. A store that exists but cannot answer (a locked
keyring) stops the creation instead, unless the user asks for T2 with `--password-only`. Before a T1 item is created, its name goes into a
per-profile attempt list (at most 8 entries), so an item whose creation answered late can be
found and removed later. The hardware tier T0 (Secure Enclave, TPM) and the factor-only mode
`pigeon.unlock.nopw.v1` exist in the code, but no hardware adapter is built, so the product
never selects them. macOS and Windows have no key store adapter yet and always get T2.

Source: `pigeon-crypto` `kdf::combine`, `factor`, `local_protection::factor_modes`,
`local_protection::factor_modes::os_keychain`; `pigeon-platform` `keystore`,
`keystore::selection`, `keystore::secret_service`, `key_files::attempt_list`.

The wrapped root key has a fixed layout, and the mode, the factor kind and the flags are in the
AAD, so an edit of any of them fails the GCM tag:

```text
password modes, 94 bytes:
  version (1) || mode (1) || factor kind (1) || flags (1) || KDF header (30)
  || nonce (12) || sealed root key (32) || GCM tag (16)
AAD = KDF header || version || mode || kind || flags
```

A wrong password and a wrong factor give the same error. Changing the password re-wraps the
root key only: the database and its key do not change, so an old copy of the key file still
opens with the old password.

Source: `pigeon-crypto` `local_protection`, `local_protection::format`, `local_protection::mode`.

### 2.6 What is on disk, and how it is protected

A profile is a database file and a few small files next to it:

| File | Content |
| --- | --- |
| `<profile>` | The `SQLCipher` database. |
| `<profile>.rootkey` | Version, the wrapped root key (80 or 94 bytes), the wrapped database key (61 bytes). No secret in the clear. |
| `<profile>.locator-<kind>` | On T1, the name of the key store item. Not a secret. |
| `<profile>.t1-attempts` | The T1 attempt list. |

The key files are written owner-only (`0600`), with `fsync`, an atomic rename and a directory
`fsync`.

The database key is 32 random bytes, hedged with `HK`. `SQLCipher` gets it in raw-key form (`PRAGMA
key = "x'<64 hex>'"`), so `SQLCipher`'s own PBKDF2 is not used; the password work is the Argon2id
above. The store applies and reads back a fixed policy on every open: `cipher_memory_security` on
(set before the key), no `SQLCipher` log, `secure_delete` on, a rollback journal (no write-ahead
log), temporary data in memory, `synchronous = EXTRA` and `fullfsync` on.

Source: `pigeon-store` `key_files`, `database`; `pigeon-crypto`
`local_protection::database_key`; `pigeon-platform` `key_files`.

Each secret is also sealed on its own under the root key with AES-256-GCM (through libsignal's
own AES-GCM), so inside the encrypted database it is encrypted twice. Each kind has a purpose
string in its AAD, so that one kind of record never opens as another:

| Record | AAD |
| --- | --- |
| Recovery seed (93 bytes) | `pigeon.store.seed.v1` ‖ version ‖ `AccountId` |
| Device authentication key (61 bytes) | `pigeon.store.device-auth-key.v1` ‖ version ‖ registration id |
| Private prekeys | `pigeon.store.private-prekeys.v1` ‖ version ‖ registration id ‖ device id |
| Mailbox key, write key | `pigeon.store.mailbox-key.v1` or `…mailbox-write-key.v1` ‖ version ‖ mailbox id ‖ public key |
| Received write key (a private `WK` from a write grant) | `pigeon.store.received-write-key.v1` ‖ version ‖ mailbox id ‖ public key |
| Database key (in the key file) | `pigeon.store.sqlcipher.v1` ‖ version |

The sealed seed is why `send` and `receive` need only the password. After it decrypts, the seed
must be canonical and must derive the `AccountId` the profile is bound to, so a seed of another
account copied into the profile is refused. The database also holds public state: the
registration id, the used one-time prekey ids, the exact signed records the device published
about itself, each contact with its pinned key and its last accepted records, the libsignal
session records and the own-device notices. A received write grant (one record per sender
device and network) keeps its mailbox id, public key and registration version in the clear
inside the database and its private write key in the sealed form of the table above.

Source: `pigeon-crypto` `local_protection::seal`, `seal::scalar`, `seed_wrap`,
`device_key_wrap`, `mailbox_key_wrap`, `prekey_wrap` (all under `local_protection`);
`pigeon-store` `lib` (one module per record), `received_grants`.

In memory, every secret type (password, seed, identity keys, device key, mailbox keys, root
key, factor and the rest) lives in a zeroizing heap block that is wiped on drop and has no
`Debug`, `Display`, `Clone`, `Serialize` or byte getter; compile-fail tests hold that. The
blocks are not locked in memory (`mlock`) and not excluded from dumps (no `MADV_DONTDUMP`):
process hardening against core dumps is the only protection against a dump, and a secret page
can reach swap or a hibernation image. Some library internals (the AES key schedule inside libsignal, stack copies inside
`hkdf` and `ml-dsa`, and the stack copies that libsignal's `AccountEntropyPool` can leave when
a seed is generated) are not wiped; the module documentation names each one.

Source: `pigeon-crypto` `secret`, `seed::generation`, `lib` (secret-type policy),
`tests/secret_types_ui.rs`.

## 3. Records: what is signed, and how it is checked

### 3.1 The three identity records

An account publishes three public records, each with a version that only goes up:

- `IdentityDoc`: the two identity public keys and the networks the account is in (at most
  64 network ids of 1 to 255 bytes).
- `DeviceList`: every device key ever listed, with the device id it was added under and its
  state, `listed` or `revoked` (at most 1024 entries).
- `Profile`: a display name (at most 128 bytes), optional inline thumbnails of an avatar
  (192 x 192, WebP, at most 12 KiB) and a banner (768 x 256, WebP, at most 24 KiB), and
  references (SHA-256, length, format, size) to their originals.

Each record is **dual-signed**: an `XEdDSA` signature by the identity key and an ML-DSA-87
signature by the post-quantum identity key, over the same message. The message is not the
protobuf bytes; it is rebuilt from the decoded values as `domain || layout`, with fixed-width
big-endian integers, a length before every variable part and a count before every list:

```text
IdentityDoc  "pigeon.identity-doc.v1" || account_id (32) || u64 version
             || identity_public_key (33) || identity_pq_public_key (2592)
             || u8 count || count x (u8 len || network_id)          ascending
DeviceList   "pigeon.device-list.v1"  || account_id (32) || u64 version
             || u16 count || count x (device key (33) || u8 device_id || u8 state)
Profile      "pigeon.profile.v1"      || account_id (32) || u64 version
             || u16 len || display_name || thumbnails || original references
```

The domain doubles as the FIPS 204 context string of the ML-DSA signature. A record is at most
65 520 bytes.

Source: `pigeon-proto` `identity_records`, `identity_records::layout`,
`identity_records::limits`; `pigeon-crypto` `identity_records`, `dual_signature`.

### 3.2 The canonical encoding rule

A value that is hashed or signed must have exactly one encoding, so that nobody can make two
byte strings that mean the same record. Every reader applies, in this order:

1. The size cap, before protobuf reads a byte; the entries of repeated fields are counted from
   the bytes before protobuf collects them.
2. Protobuf decoding, then a re-encode that must give exactly the received bytes. This refuses
   unknown fields, fields out of order, explicit default values and padded varints.
3. Exact field lengths, lists in strictly ascending order, closed lists of states and formats.
4. Every key in canonical form (section 2.2), before anything is hashed.
5. Every `XEdDSA` signature with a canonical scalar (`s < L`). An ML-DSA signature must be exactly
   4627 bytes and is decoded strictly, which refuses non-canonical hints and an out-of-range `z`.

Source: `pigeon-proto` `identity_records::codec`, `one_body`; `pigeon-crypto`
`identity_records`, `identity_pq`.

### 3.3 How a client and a node verify a record

The verifier runs the cheap checks first and the signatures last: structure, canonical keys, then
the account (`AccountId` must be the record's account, and for an `IdentityDoc` the hash of its own
two keys, before any signature), then the version (higher than the one held), then the post-quantum key pin (a contact pins the
ML-DSA key of the first verified `IdentityDoc`; another key is refused), then the two signatures
under the keys of a verified `IdentityDoc`, `XEdDSA` first and ML-DSA only when that passed. A
record that carries a different post-quantum key for a pinned account can still serve as proof of an
identity conflict, from its classical signature alone; it is never accepted as a record.

Source: `pigeon-crypto` `identity_records`, `identity_records::identity_conflict`;
`pigeon-sdk` `contacts`, `peer`.

Device lists merge instead of replacing each other. Per device key, the merge keeps the lower device
id and ORs the revoked flag, so a revocation always wins and a revoked key never comes back. Which
key holds a device id is computed from the merged set: the largest non-revoked key with that id is
**active**, the others are **standby**. A contact joins every verified list into the one it holds,
and a list at or below the held version still teaches its revocations. A device id can be reused by
a new key, because sessions are addressed by the device key's hash (section 4.3), not by the id.

Source: `pigeon-crypto` `identity_records::device_list`, `identity_records::device_list::merge`,
`identity_records::device_list::entry`.

A node is a directory of these records. Any holder of a valid record may publish it: the
signature is the authorization. A node takes a first `IdentityDoc` from a client only when its
owner allows new identities, has room under its maximum, and the document lists a network the
node serves. After that, the node keeps one floor per record and refuses anything at or below
it, except a byte-identical retry (a lower `DeviceList` still teaches its revocations). It
keeps a join of every `DeviceList` it accepted, refuses a
list that would make a revoked key active again, and deletes a device's bundle and one-time
prekeys in the same transaction as soon as its key is no longer the active holder of its id.

Source: `pigeon-node` `records`, `records::device_list`, `records::identity_doc`,
`records::bundle`, `records::prekeys`; `pigeon-crypto` `identity_records::device_join`.

### 3.4 What a device signs

The device key signs two directory messages, each with its own domain:

```text
DeviceBundle  "pigeon.device-bundle.v1" || account_id || u8 device_id || u64 version
              || u32 registration_id || identity key || device key
              || signed prekey (id, key, signature) || ML-KEM prekey (id, key, signature)
PrekeyBatch   "pigeon.prekey-batch.v1" || u8 len || node_peer_id || account_id
              || u8 device_id || u64 sequence || u8 count || count x (u32 id || key)
```

The bundle is signed by the device key so that a node cannot serve the bundle of a revoked
holder under a reused id. A prekey batch is signed **for one node**: the node puts its own peer
id into the message before it verifies, so a batch never verifies at another node. The node
checks the account, the writer (the active holder of the device id) and the signature before
it decodes the 100 curve points of a batch.

Source: `pigeon-proto` `directory::bundle`, `directory::prekey_batch`; `pigeon-crypto`
`device_bundle`, `prekey_batch`.

All signing domains defined today, and who signs them:

| Domain | Signed by | Over |
| --- | --- | --- |
| `pigeon.identity-doc.v1`, `pigeon.device-list.v1`, `pigeon.profile.v1` | Identity key and ML-DSA key | The identity records |
| `pigeon.device-bundle.v1`, `pigeon.prekey-batch.v1` | Device key | Bundle, one-time prekey batch |
| `pigeon.session-binding.v1` | Device key | The CB1 binding of a first message |
| `pigeon.intro-read.v1` | Device key (or a temporary device key) | Read of an intro queue |
| `pigeon.mailbox-keys.v1` | Mailbox key `MK` | Mailbox registration record |
| `pigeon.mailbox-read.v1` | Mailbox key `MK` | Read of a mailbox |
| `pigeon.mailbox-put.v1` | Write key `WK` | Write of a blob |
| `pigeon.mailbox-confirm.v1` | Mailbox key `MK` | Confirm of read blobs; the node deletes them and keeps their digests |
| `pigeon.intro-confirm.v1` | Device key | Confirm of read intro blobs; the custodian node deletes them |
| `pigeon.linking-bundle.v1`, `pigeon.linking-close.v1`, `pigeon.linking-confirm.v1` | Temporary linking keys | Device linking |

A test refuses any two registered domains, across all keys, where one is a prefix of the other.

Source: `pigeon-proto` `signing_domains` (tests), `session_binding`, `mailbox_v1::domains`;
`pigeon-crypto` `mailbox_confirm_proof`, `intro_confirm_proof`.

## 4. Messages

### 4.1 What works today, in one paragraph

All the pieces of a 1:1 message exist and are tested, but no two CLIs exchange a message yet.
Writing into someone's mailbox needs that person's write key, which arrives only in a **write
grant** inside an encrypted session, and the CLI does not receive grants yet. So `pigeon-cli
receive` registers a mailbox and waits, and `pigeon-cli send` registers its own mailbox, writes its
card and stops with `no write grant`; the end-to-end test of the two CLIs asserts exactly that. In
the SDK tests a message does cross from one device to another, through stand-in nodes that check
every proof, when the test hands the sender the write key. The device-linking flow (`e2e/flows/f06_link_device`) goes
further: it puts first messages composed in the test, with a write key the test hands over, into
real `pigeon-node` binaries, and a real `pigeon-cli receive` decrypts one. The only grants the code
moves today are an account's own, inside the device-linking provisioning (section 6.1).

Source: `pigeon-cli` `commands::messaging`; `e2e/flows/skeleton_two_cli_roundtrip`;
`pigeon-sdk` `messenger`, `tests/it/messenger.rs`, `tests/f06_link_device.rs`.

There are two sending paths in the code, side by side:

- The **device-bound path** is the design: the sender fetches the recipient's records and
  bundle from a node, the first message carries a signed binding and the sender's records, and
  sessions are stored one per device. It is built in the SDK profile and tested, and it ends by
  returning a sealed blob; nothing puts that blob in a mailbox yet.
- The **account-only path** is the older skeleton that `send` and `receive` still use: the
  bundle travels inside a contact card, sessions live in memory for one run, and there is no
  binding. It is kept until a later removal.

Source: `pigeon-core` `outbound`, `inbox`; `pigeon-sdk` `profile::device_send`,
`profile::first_message`, `messenger`.

### 4.2 Mailboxes and the write permission

A device has one mailbox per network. The mailbox has its own key `MK`, random, never the
device key and in no public record; its id is `SHA-256("pigeon.mailbox-id.v1" || MK public)`.
The device registers it on a node with a record signed by `MK`:

```text
pigeon.mailbox-keys.v1 || MK public (33) || u64 version || WK public (33)
```

The record names the current write key `WK`. A node keeps the highest version it saw, even
after a removal, so an old record cannot bring a mailbox back; a refused registration makes the
device sign the next version with a new write key.

- **Reading** (`Get`): the node issues a single-use challenge (32-byte nonce, 30 s by default) for
  the peer that asked; the device signs `pigeon.mailbox-read.v1 || u8 len(node peer id) || node peer
  id || mailbox id (32) || nonce (32)` with `MK`. A proof is good at that node only.
- **Writing** (`Put`): the writer signs `pigeon.mailbox-put.v1 || mailbox id || u64 timestamp_ms ||
  SHA-256(blob)` (93 bytes) with `WK`. The proof is not bound to a node, so a replica could verify
  it later. The node checks the timestamp (within 300 s of its clock by default), then the signature
  under the current `WK`, and only then its quotas. A connection from a configured `--peer` node
  that sets the `replica` flag on its `Put` gets replica treatment: no lower timestamp bound (a
  replicated write may arrive late), no confirm floor and no admission switch; the proof must still
  verify. A client that sets the flag is refused with `INVALID`.
- **Granting**: the owner gives the private `WK` to a correspondent inside an encrypted session, as
  a grant record (`u8 version || u8 len(network id) || network id || mailbox id (32) || WK private
  (32) || u64 registration version`, at most 329 bytes). The received key is kept sealed and can
  only sign a `Put`.

The node answers every refusal of a registration, a read or a write with the same `DENIED`, so
it does not tell a prober which mailboxes it holds; the quota and closed-node answers go only
to a request whose record has a valid signature. A mailbox id is never a write capability.

Source: `pigeon-crypto` `mailbox_key`, `mailbox_write_key`, `mailbox_registration`,
`mailbox_read_proof`, `mailbox_write_proof`, `write_grant`; `pigeon-node` `registry`,
`registration`, `mailbox_v1`, `mailbox_v1::replica`, `challenge`.

A device keeps two connection classes apart, so no single node sees both its own mailbox and
its account: class U (register and read the own mailbox) and class N (directory lookups and
writes to others), on different nodes when two are reachable. Each connection gets a fresh
`libp2p` identity, so a peer id does not follow the client between connections.

Source: `pigeon-sdk` `node_roles`, `transport`.

### 4.3 Setting up a session (device-bound path)

1. The sender fetches the recipient's `IdentityDoc` and `DeviceList` from a node and verifies
   them (section 3.3), then fetches the bundle of the device's active key. Fetching a bundle
   hands out one one-time prekey, under a rate limit per requester and per target device; at
   the limit the node serves the bundle without one, which PQXDH accepts.
2. It verifies the bundle under the device key that the verified list makes active.
3. libsignal runs **PQXDH** (X25519 plus ML-KEM-1024) and the ratchet. Pigeon refuses to store
   any session state that was not set up with PQXDH or does not carry the SPQR state, so every
   kept session is the post-quantum Triple Ratchet.
4. The session is addressed by `hex(AccountId) "." hex(SHA-256("pigeon.device-address.v1" || device
   key))`, so a new key that reuses a device id never finds the old holder's session.
5. While the session is still "session-starting", every message carries a **first-message
   frame** inside its encrypted, padded plaintext: a version byte, the 64-byte **CB1
   binding**, the sender's `IdentityDoc` and `DeviceList` (each after a 4-byte length) and the
   payload. The binding is an `XEdDSA` signature by the sender's device key over 190 bytes:
   `pigeon.session-binding.v1`, both accounts, both device ids, both device keys and the PQXDH
   base key. It proves that this sender's device started this very session state.
6. The plaintext is padded inside the encryption, so a node learns the bucket but not the
   message length. The padded plaintext is 1, 13, 61 or 252 KiB (the largest is 258048 bytes),
   which leaves room under the buckets of 4, 16, 64 and 256 KiB for the envelope header and the
   cipher overhead. A stored blob is therefore a little under its bucket, and its exact length
   shows the bucket and whether the message starts a session: a session-starting message carries the PQXDH key agreement material
   (mostly the ML-KEM-1024 ciphertext) and is about 2.4 KiB longer than a ratchet message of the
   same bucket. A first message never goes below the 16 KiB bucket. After the first reply, the
   first 16-byte block of each padded plaintext holds 11 fresh random bytes, so a profile
   restored from an old copy never repeats a cipher block.
7. The blob is the clear envelope header (version, the sender's 33-byte identity key, the
   sender's device id) followed by the libsignal ciphertext.

Before the blob is returned, the advanced session record is written back in one transaction,
so a lost write can never make the next message reuse a message key.

Source: `pigeon-sdk` `peer`, `profile::device_send`; `pigeon-crypto` `session`,
`session::floor`, `session::binding`, `address`; `pigeon-proto` `session_binding`;
`pigeon-core` `frame`, `padding`, `envelope`.

The receiver handles every session-starting message with **decrypt-then-bind**: it decrypts on
copies of its state, so a bad message spends nothing; verifies the attached records; takes the
active holder of the claimed device id from the verified list; checks the binding under that
key; and only then, in one database transaction, stores the contact, the session and the spent
one-time prekey. Only after that commit does it hand out the plaintext. A session may send a
secret (such as a grant) only when it is "send-ready" (provenance byte `0x02`): started from a
bundle this device verified, or confirmed once against a list fetched from a node.

Source: `pigeon-sdk` `profile::first_message`, `profile::first_message::commit`,
`profile::device_send::confirmation`; `pigeon-crypto` `session::first_message`,
`session::provenance`, `session::record`.

```mermaid
sequenceDiagram
    participant S as Sender device
    participant D as Node, directory
    participant M as Node, mailbox
    participant R as Recipient device
    R->>M: Register mailbox, record signed by MK
    S->>D: Fetch IdentityDoc, DeviceList, bundle
    D-->>S: Signed records, bundle, one one-time prekey
    Note over S: verify records and bundle, PQXDH, sign CB1, pad, encrypt
    S->>M: Put blob with write proof by WK
    Note over S,M: built and tested, but the CLI cannot put yet, no grant received
    R->>M: Challenge, then Get with proof by MK
    M-->>R: Blobs, oldest first
    Note over R: decrypt on copies, verify records and CB1, one commit, plaintext
```

### 4.4 Intro queues: first contact

A stranger has no write key, so a first message is meant to go to the recipient device's **intro
queue** at its **custodian**, the node that holds the device's one-time prekeys. The queue is named
`SHA-256("pigeon.intro-queue-key.v1" || AccountId || device id)`. The writer first takes a
single-use ticket (`ReserveIntro`, rate-limited per requester, per target and per source prefix) and
then stores one blob with it (`PutIntro`); the device reads its queue with a challenge signed by its
device key (`ReadIntro`). The node answers those three calls and the SDK has the client adapter, but today only device
linking uses intro queues. `ConfirmIntro` (device key, this node's join) deletes the named blobs
of the oldest read window, and `ConfirmMailbox` (`MK`) deletes the named mailbox blobs; a bad or
unknown key is `DENIED`. An intro blob also leaves by expiry or the linking confirm (`ConfirmLinkingIntro`).

Source: `pigeon-crypto` `intro_queue_key`, `intro_read_proof`; `pigeon-node` `intro`,
`mailbox_v1`; `pigeon-sdk` `libp2p_node::intro`.

### 4.5 What a node sees, and what it cannot see

A node can see:

- the mailbox id, `MK` public and `WK` public of every registration, and when it was made;
- every blob, its bucket size, its write timestamp and its proof; the exact length of a blob also
  shows whether the message starts a session or continues one (section 4.3, step 6), and with the
  clear header below a node can pair the sender, the mailbox and the time of a new session;
- the clear envelope header of a blob, which carries the sender's identity key and device id,
  so a node can compute the sender's `AccountId`;
- which `AccountId` (and device id) anyone looks up in the directory, and from which address;
- the public records, bundles and one-time prekeys it serves;
- the IP address and timing of every connection.

A node cannot see the plaintext of any message, the length of a message (only its bucket and the
message type), the contents of a first-message frame (the sender's records and binding travel
inside the encryption), any private key, the seed or the password, or which device owns a mailbox
from any key or record. IP addresses and timing can still link a mailbox to its owner; the class
U/N split reduces that.

Source: `pigeon-core` `envelope`, `padding`; `pigeon-node` `store`, `mailbox_v1::write`;
`pigeon-sdk` `node_roles`.

## 5. Nodes

### 5.1 Transport

A node is one `libp2p` 0.57 swarm. It listens on TCP with Noise (which authenticates the peer
id) and Yamux. QUIC is built in, but the node listens on QUIC only on an address its owner
passes to `--listen`, and warns once at start, because nothing limits QUIC handshakes yet. The
behaviours are `identify` (protocol version string `/pigeon/0`), `ping` and the two
request-response protocols. A client must dial an address that ends in `/p2p/<peer-id>`, so the Noise
handshake proves it reached the right node.

The node identity is a new Ed25519 key at every start: the peer id and therefore the address
change at each restart. Peers come only from `--peer`; there is no discovery, no DHT and no
replication. The node forwards nothing.

Source: `pigeon-node` `node`, `node::swarm`, `main`; `pigeon-sdk` `transport`.

### 5.2 How a node starts

```mermaid
flowchart TD
    A["Disable core dumps, refuse SSLKEYLOGFILE"] --> B["Parse flags and PIGEON_ variables"]
    B --> C["Install the log filter"]
    C --> D["Runtime with a fixed blocking-thread cap"]
    D --> E["Validate every setting, else exit 1"]
    E --> F["Create the data directory, remove a stale status file"]
    F --> G["Open mailboxes.db, migrate its schema, compute the mailbox share"]
    G --> H["New Ed25519 identity, so a new peer id"]
    H --> I["Open directory.db, bound to the peer id"]
    I --> J["Open intro.db and the mailbox service"]
    J --> K["Build the swarm: TCP, QUIC if listed, Noise, Yamux"]
    K --> L["Listen, print one LISTEN line per address"]
    L --> M["Dial the --peer nodes, start the intro expiry sweep"]
    M --> N["Serve until Ctrl-C or SIGTERM, then remove the status file"]
```

There is no configuration file: every setting is a flag with a `PIGEON_*` variable, validated
at start. A value that cannot work stops the node with exit code 1 and names the flag.

Source: `pigeon-node` `main`, `startup`, `config`, `mailbox_v1::wiring`, `directory`,
`status_publisher`.

### 5.3 The limits a node enforces

Every limit is a validated setting; [running a node](../guide/node.md#settings) lists the flags,
defaults and ranges. The main groups:

- **Connections.** The connection gate is the first behaviour, so a refused connection costs no
  stream: 128 established and 128 in handshake by default, 4 per peer, 16 per source prefix
  (IPv4 /32, IPv6 /56), 4 streams per connection per protocol, an idle timeout of 60 s.
- **Request rate.** 10 mailbox requests per second per connection with a burst of 20; a request over
  the rate is dropped unanswered. A closed connection's bucket is kept under its source prefix, so
  reconnecting does not refill it. Configured `--peer` nodes are exempt from this rate, and their
  connections also get replica treatment on the mailbox protocol (section 4.2, `Put`): no lower
  timestamp bound, no confirm floor and no admission switch for a write that sets the `replica`
  flag.
- **Record verification.** An ML-DSA check is the most expensive thing a node does, so one gate
  bounds concurrent signature checks (by default half the cores, at most 64) with a queue of 64
  places; a publish that finds the queue full is dropped unanswered. Each source prefix may
  have 2 publishes in flight, and publishes and fetches have separate job bounds, so a flood of
  publishes never blocks a fetch.
- **The `Register` rate.** Per source prefix, 64 at once, then 60 an hour, counted before any
  signature check; per mailbox, 16 accepted registrations at once, then one a minute.
- **Mailbox jobs.** `Register`, writes and reads run on blocking threads in three classes with
  their own bounds (16, 32, 32); a request that finds its class full is dropped unanswered.
- **Quotas.** New mailboxes only with `--allow-new-mailboxes` and a `--max-mailboxes`; total
  blob bytes (1 GiB by default) shared out: each mailbox may hold the total divided by
  `--max-mailboxes` (or by the number held, when larger), and the node refuses to start when
  that share is under 1 MiB; at most 10000 blobs per mailbox. A full mailbox answers
  `QUOTA_EXCEEDED` to its writer only, after the proof; nothing is ever deleted to make room.
- **Intro queues.** A budget of their own (1/16 of the mailbox total by default), a cap per
  queue and per source prefix, a reserve for linking, and expiry after 30 days.
- **One-time prekeys.** 10 an hour with a burst of 5 per requester and target device, 200 an
  hour per target device; at the limit the bundle is served without one.
- **Challenges.** 30 s lifetime, 65536 open in total, 16 per peer.

Source: `pigeon-node` `config`, `connection_gate`, `request_limiter`, `node::request_policy`,
`node::mailbox_jobs`, `node::directory_jobs`, `store`, `intro`, `challenge`,
`mailbox_v1::replica`; `pigeon-crypto` `signature_gate`.

### 5.4 What a node stores

All in its data directory, in plain SQLite files (the node holds no secret of its users;
protection at rest is the host's disk encryption):

| File | Content |
| --- | --- |
| `mailboxes.db` | Mailbox registrations with their version floors and tombstones; blobs with their timestamp and write proof (72 bytes each). |
| `directory.db` | `IdentityDoc`, `DeviceList` join, `Profile`, device bundles and one-time prekey pools, with their floors. |
| `intro.db` | Intro queue blobs, with their expiry. |
| `node-status.txt` | The health status that `pigeon-node health` reads. |

The two blob databases use `secure_delete`, a rollback journal and `synchronous = FULL`, and the
node refuses to start if a setting does not take hold. Linking bundles, rate buckets and
challenges are kept in memory only, and a restart forgets them. Logs never contain blobs,
proofs, keys, account or device ids, or the source prefix of a requester.

Source: `pigeon-node` `store`, `storage_policy`, `records`, `intro`, `status_file`, `logging`.

## 6. Device linking and recovery

### 6.1 Linking a new device

Linking moves the account to a new device by sending it the seed inside an encrypted session.
It is built and tested end to end in the SDK (`e2e/flows/f06_link_device`); there is no CLI
command for it yet.

1. **The new device invites.** It makes a temporary identity in memory (identity key, device key,
   prekeys, all random, never from a seed) and a 1881-byte linking bundle signed by that temporary
   identity, publishes it at a node of the public network, and only then shows a code. The code
   `psw1…` (Crockford base32) holds the node address, the temporary id, the fingerprint of
   the bundle (SHA-256 over `pigeon.linking-fingerprint.v1` and the bundle) and a 16-byte nonce. It
   lives 120 s, plus 60 s of grace for a provisioning in flight.
   The temporary identity has no post-quantum key, so its identifier keeps the hash of the temporary
   identity key alone and is a `LinkingTemporaryId`, a type that never converts into an `AccountId`
   (spec §3.2; ADR 0025 §2.3, "The temporary id").
2. **The existing device checks.** It reads the code, connects to the node (which must prove
   the peer id in the code), fetches the bundle, compares its fingerprint, derives the
   temporary id from the bundle's key and checks all three signatures. It then shows a **check
   code**, the first 10 bytes of that temporary id in Crockford base32, for the user
   to compare with the new device's screen.
3. **The existing device sends.** Sending needs the result of a password (or presence) check,
   passed into the SDK call. It starts a libsignal session to the verified temporary bundle and
   sends one provisioning message, padded to the 256 KiB bucket and bound with CB1: the seed, the nonce
   and the write grants that fit. It keeps the pending linking in memory for 10 minutes.
4. **The new device accepts and confirms.** It reads its temporary intro queue, checks the
   provisioning (the seed must belong to the sender's account), withdraws the invitation at the
   node, and shows the **account number** of the account it received (first 10 bytes of its
   `AccountId`). The user compares it with the existing device's own account number. If they
   match, the new device makes its keys and a draft profile in memory, registers its own
   mailboxes and answers once on the same session;
   the reply goes into the existing device's own mailbox, written with the grant that the
   provisioning carried for it. If not, it sends a refusal and wipes everything.
5. **The existing device lists it.** It checks the reply, signs `DeviceList` v+1 with the new
   device key under the lowest free id and publishes it. The new device waits at most 12
   minutes (on a clock that counts suspended time) for a list that lists its key. Then it
   writes its profile to disk and publishes its bundle and one-time prekeys. Without such a
   list, it wipes the seed, its keys and its draft profile.

The seed is sent at step 3, so the comparison at step 4 is a check, not a take-back: someone who
received the seed holds the account, and only a new account stops them.

Source: `pigeon-sdk` `linking`, `linking::new_device_side::invitation`, `linking::existing_side::existing`,
`linking::wire::payload`, `linking::new_device_side::new_device`, `linking::new_device_side::new_device::reply_step`, `linking_code`,
`linking_code::check_code`; `new_device_draft`;
`pigeon-crypto` `identity_records::linking_bundle`, `session::linking`.

```mermaid
sequenceDiagram
    participant N as New device
    participant X as Nodes, public network
    participant E as Existing device
    N->>X: Publish temporary linking bundle
    N-->>E: Code psw1, shown on screen
    E->>X: Fetch bundle, check fingerprint and signatures
    Note over N,E: user compares the check code
    Note over E: password check, then seal the provisioning
    E->>X: PutIntro provisioning: seed, nonce, grants
    N->>X: ReadIntro, then close the invitation
    Note over N,E: user compares the account numbers
    N->>X: Put one reply into the existing device's mailbox
    E->>X: Get own mailbox, the linking handler takes the reply
    E->>X: Publish DeviceList v+1 listing the new key
    N->>X: Fetch DeviceList until listed, then publish bundle
```

### 6.2 Recovering from the seed

`pigeon-cli recover` brings an account to a new device from its seed. It derives the account
from the seed, fetches the `IdentityDoc` and `DeviceList` from the node and verifies them under
the seed's own keys; a mistyped seed derives another account that no node knows, and nothing
is made. A node that has the `IdentityDoc` but not the `DeviceList` is refused, because without
the list no device id can be chosen safely. The command shows the found `AccountId`, makes the
profile, takes the lowest free device id, signs `DeviceList` v+1 that keeps every entry and adds
the new device key, publishes it, then the bundle and the one-time prekeys. If the node answers
that another list was published meanwhile, it joins that list and signs again above it.

A recovery that stops after its list may have reached a node keeps its profile, marked
**unconfirmed**, because its key may already be listed. `--finish`, `--give-up` (which
publishes a list that revokes the key) and `--resume` settle it. Recovery brings back the
identity only: there is no history to recover yet.

Source: `pigeon-sdk` `recovery`, `recovery::activate`, `recovery::finish`,
`recovery::resume`; `pigeon-core` `own_list`, `device_id`, `recovery`.

### 6.3 Own-device notices

Every time a device verifies a `DeviceList` of its own account, it compares it with the set of
devices it has already seen. A device added or revoked that this device did not do itself (and
the removal of this device) raises a notice, stored in the profile and printed on standard error
by every command that opens the profile, until the user answers it with `answer-change`. A notice names the device by
its id and its short fingerprint and says that, if the user did not make the change, someone
else holds the seed. A device that sees its own key removed signs and sends nothing more for
the account.

Source: `pigeon-crypto` `identity_records::device_list::observation`; `pigeon-store`
`own_device_notices`; `pigeon-sdk` `profile::own_observation`; `pigeon-cli` `notices`.

### 6.4 Revoking a device

`pigeon-sdk` can revoke a device: `publish_device_revocation` (another device's key) and
`publish_own_key_revocation` (its own key) each sign a `DeviceList` that marks the key revoked,
keep it and publish it in one call. Both take a `UserAuthorization`, made from a password
confirmation and spent by the call, so a call without it does not compile; a standby or removed
device revokes no other device. No CLI command revokes a device except `recover --give-up`
(section 6.2).

While unlocked, a device is meant to fetch its own `DeviceList` again every 15 to 45 minutes
(random, per network, on a short-lived class N connection), so a change by another holder of the
seed shows up before the next unlock; no binary drives this schedule today.

Source: `pigeon-sdk` `revocation`, `identity::revoke`, `profile::own_exit`, `own_recheck`.

## 7. What is not built yet

Each item is one line; the guides list the details of what the binaries cannot do yet
([client](../guide/cli.md#what-is-not-implemented-yet),
[node](../guide/node.md#not-implemented-yet)).

- Sending a message between two devices: grants are not received, and the device-bound blob is
  not put.
- Write grants between contacts and the write-key rotation after a revocation.
- First contact through intro queues: no use case calls the client adapter.
- Confirming read blobs from the client: the node deletes confirmed blobs, no SDK path confirms.
- Linking as a CLI command; the overflow of grants that do not fit the provisioning.
- A CLI command to revoke a device (only `recover --give-up`). The own-list re-check runs in the CLI `receive` command only, for the network of `--network` (PS-1304); the client carries the same criterion for every network of the profile.
- Hardware key stores (Secure Enclave, TPM) and the password-free mode; key store adapters for
  macOS and Windows.
- Locked memory (`mlock`) and the exclusion of secret pages from dumps (`MADV_DONTDUMP`).
- Contact verification with the 60-digit safety number: the type exists, nothing shows it.
- The `AccountId` v2 and the ML-DSA-87 identity key: sections 2.1 to 3.3 describe them as the spec
  fixes them (spec §3.12.6 and §3.13.7, ADR 0012 §2.4); the code of `pigeon-crypto` follows with the
  cards PS-1248 and PS-1177, and this page is checked against the code again when they are Done.
- The encrypted history: `pigeon-crypto` seals and opens history objects, nothing stores them.
- Publishing a `Profile` (name and pictures) from the CLI, usernames, and finding a contact
  other than by a contact card file.
- A persistent node identity, discovery, bootstrap, replication and swarm storage.
- Private networks, governance and administration.
- OpenMLS and communities: OpenMLS is not a dependency yet.
- The desktop and web client, and the Node.js binding.

## Where the design documents differ from the code

Each line names the document and its section, what it says, and what the code does.

- `docs/adr/0004-crate-graph.md` §1, point 1, and §2, decision 1 — say the secret buffers come
  from a locked-allocation port in `pigeon-platform`; `pigeon-platform` has no such port.
- `docs/architecture/v1-design.md` §3.1, first bullet and "Identity records" — the identity is
  one libsignal key pair and `IdentityDoc` holds "public key, networks"; the seed also derives
  an ML-DSA-87 key and `IdentityDoc` carries both public keys (`pigeon-proto`
  `identity_records::layout`).
- `docs/architecture/v1-design.md` §3.1, `Profile` images — originals "use the same simple
  form" (WebP only); an original reference may name PNG, JPEG or WebP (`pigeon-proto`
  `identity_records::profile_fields`); only thumbnails must be WebP.
- `docs/architecture/v1-design.md` §3.2, "Linking a device", step 2 — the provisioning is
  "seed and nonce" sent "as a normal libsignal message" (step 4 adds grants); the code sends one
  CB1-bound message padded to the 256 KiB bucket (`pigeon-crypto` `session::linking`).
- `docs/adr/0018-client-peer-id.md` header — "Proposed"; only option A (a fresh key per
  connection) and the no-proof-of-work rule are decided (`docs/architecture/v1-design.md` §1,
  row "No proof of work for client `PeerId`s"; open point O9 reconciles), the rest is proposed;
  every client connection already uses a fresh `libp2p` identity (`pigeon-sdk` `transport`), and
  v1-design §4.5 relies on it.
- `docs/architecture/v1-design.md` §4.3, "Node address and authentication" — a node address is
  `pigeon://<peer-id>@host:port`; every address in the code is a `libp2p` multiaddr ending in
  `/p2p/<peer-id>` (CLI `--node`, contact card, linking code).

Two other documents disagree with the code in the same way:

- `docs/flows.yaml`, flow `skeleton` — titled "two CLIs exchange an E2EE payload through a
  mailbox"; its test asserts that `send` stops with `no write grant` and `receive` times out.
- `docs/guide/cli.md`, opening paragraph — says `send` and `receive` "prove one thing end to
  end"; its own `send` section, and the code, say `send` cannot write yet.
