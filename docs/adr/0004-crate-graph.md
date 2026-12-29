<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0004 — Allowed internal crate graph

- Status: **Accepted.** Section 13.2 of this page fixes the dependency rules and section 3 lists every allowed edge.
  Beside the two chains of section 13.2, `node` and `crypto` may depend on `platform` (section 5 and section 4),
  and each leaf of section 3 has the edges in that its row names.
- Sources: [ADR 0001](0001-seed-and-identity-derivation.md) section 2.7.2 item 4 (process hardening) and section 2.7.1
  rule 11 (locked allocation). The crate list, the dependency rules and the values and rules of this ADR
  (section 13.1, section 13.2 and section 13.3) are in section 13 of this page.
- Enforced by: `just guards` (`tools/guards`). Its dependency rules are one stdlib Python script run by the guard
  binary, `tools/guards/metadata_check.py`, which reads `cargo metadata --locked --offline` and `Cargo.lock` and
  prints each finding under the tag of its rule (`[direction]`, `[crypto]`, `[codec-dependency]`,
  `[transitive-crypto]`, `[unsafe-leaf]`). The tables of sections 3 and 9 are parsed by
  `tools/guards/tests/adr_graph.rs` against `ALLOWED_EDGES` and `DEV_ONLY_EDGES` of that script; section 6 by its
  `[crypto]` and `[transitive-crypto]` rules, `tools/guards/crypto-exceptions.txt` and the rows of the root
  `deny.toml` that bound `getrandom`, `rand`, `rand_core`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `openssl-sys`,
  `openssl-src`, the gateways `libp2p` and `rusqlite` (by the crates that may name them) and the features of
  `rusqlite` and `libsqlite3-sys` (`tools/guards/tests/deny_dependency_policy.rs` holds each row with a
  negative control); section 7 by `[codec-dependency]` and `[transitive-codec]`; section 8 by `Rule::ClippyBans`;
  section 11 by `[unsafe-leaf]` and the compiler (rustc error E0453); section 12 by `[direction]`, the block of
  `crates/new-device/clippy.toml` (`tools/guards/tests/clippy_bans.rs`) and the `fs` ban of `deny.toml`. The script
  also refuses a cargo configuration of the tree that replaces a source, sets `paths` or sets the
  `getrandom_backend` cfg (`[cargo-config]`). The residuals
  that no code checks are in ADR 0029.

## 1. Context

Section 13.2 fixes two chains, `crypto` ← `core` ← `sdk` ← {`client`, `cli`, `sdk-node`} and
`node` → {`proto`, `crypto`, `net`} (never `core` or `sdk`). The chains do not say where `proto`, `store`,
`net` and `platform` sit; the whole graph is the table of section 3. Two edges go beyond those
chains:

1. **`crypto -> platform`.** Today it carries the `Clock` trait, the `Timer` port and `MaybeSend`, which live in
   `platform` and which `crypto` re-exports (section 4). The locked-allocation port of ADR 0001 section 2.7.1
   rule 11 is in `crates/platform` too (`locked_memory`), because only `platform` may hold platform `cfg`: `mlock`
   and, on Linux, `MADV_DONTDUMP` on unix; the web and Windows take the unlocked heap form, and Windows locked pages
   (`VirtualLock`) are not built. The secret buffers of `crypto` reach the port through `Secret` of `crypto-base`,
   whose one internal edge is `platform` (section 3), so `crypto` keeps no `unsafe` or platform call of its own.
2. **`node -> platform`.** The node holds secrets (its identity, mailbox keys) and must call
   `pigeon_platform::secure_process` at start-up (no core dumps, ADR 0001 section 2.7.2 item 4).

A conflict comes with the first edge: a `SystemClock` **in `platform`** that implements a `Clock`
trait of `crypto` needs `platform -> crypto`, which with `crypto -> platform` is a cycle. Cargo rejects a
normal-dependency cycle but accepts one closed by a dev-dependency, so the guard has to forbid it explicitly.

**Why Rust everywhere.**

- A single language for everything critical.
- Protocol types are shared between node and client.
- libsignal and OpenMLS are native Rust.

## 2. Decision

1. **`platform` is a leaf.** Its only internal dependencies are the Win32 leaf `pigeon-win32` (section 11), the
   macOS leaf `pigeon-macos` (section 15), the file and clock leaf `pigeon-fsio` (section 13.3, "The file and clock leaf crate"), the Secret Service bus leaf
   `pigeon-secret-bus` (section 13.3, "The Secret Service bus leaf crate") and the charter leaf
   `pigeon-key-protection-charter` (Graph rule 17), which depend on no internal crate. It holds the operating-system services the other layers consume: process
   hardening, the clocks, the keystore, key-file and data-directory adapters, and the locked-allocation port of ADR
   0001 section 2.7.1 rule 11 (`locked_memory`). The transport adapter is not in `platform`: it is in `pigeon-libp2p-client`
   (ADR 0028 section 2.4; section 14 item 3).
   Being a leaf is what makes `crypto -> platform` safe: nothing below `crypto` can reach back up.
   The services, by module of `crates/platform/src`:
   - `secure_process` (`startup`): `harden_process` (ADR 0001 section 2.7.2), then the generator check it is given as a `fn()` (ADR 0013 section 3.7), then the start-up refusal of `SSLKEYLOGFILE` (`refuse_key_log_env`), then the cryptographic self-test it is given as a second function (ADR 0001 section 2.15), in that order;
   - the wall clock (`clock`, section 4) and the suspend-counting monotonic clock of deadlines (`monotonic`);
   - the local UTC offset at an instant (`utc_offset`: the `LocalOffset` port, `SystemLocalOffset` and `local_utc_offset`), read by `jiff` and UTC when the system gives none, so a client shows message times without reading the time zone itself;
   - the memory probe of the password KDF (`memory`, ADR 0002 sections 2.4 and 2.5) and the platform
     capabilities of the key protection (`capability`, ADR 0008 section 2.9 rule 1);
   - the owner-only, atomic key files next to the database (`key_files`, ADR 0008 section 2.10) and the
     single-open lock of a profile file (`profile_lock`);
   - the keystore factor port (`keystore`, ADR 0008 section 2.7) with its Linux Secret Service adapter;
   - the unbuffered, optionally echo-free reading of secret lines (`terminal`) and the owner-only data
     directory of the node, created `0700` and refused when another local user could reach it (`data_dir`,
     the node guide);
   - the default profile folder of the user (`default_dir`), for a client that is started without a folder:
     `default_profile_dir` gives `<base>/pigeon-swarm` on Linux, where the base is `XDG_DATA_HOME` when it is set and not empty, else
     `.local/share` of the home (`HOME`, then the user database), and `~/Library/Application Support/Pigeon Swarm` on macOS, where the
     home comes from the user database (`pigeon_macos::user::home_of_effective_user`) and no variable is read. A base that is not a full
     path is refused and never ignored, because another folder than the one the user meant would open. A base that is missing is refused
     and never made, because its disk may not be mounted. The module makes only `.local` and `.local/share`, one by one with mode `0700`,
     under a home that exists; `data_dir::prepare_held` then makes, locks and judges the profile folder itself, its ancestors included. The parents
     are made before that judgement, so under a home that it then refuses these two empty folders can stay. Every other
     target gets `DefaultDirError::Unsupported`. The crate `dirs` is not used: it skips a relative value without a word and reads `HOME` on macOS;
   - the admission of native targets (`target_gate`): every native target but Linux and macOS is refused before any
     profile file is created or read; `harden_process` and `ProfileLock::acquire` ask for its clearance first;
   - the one text of an error and its causes, for the binaries that print a failure (`error_chain`):
     `pigeon_platform::error_chain::chain_text` is the one printer of an error chain of the binaries; a crate
     that may not depend on `platform` logs the error as tracing's error value, never a hand-built chain.
   - the one table of log caps of the binaries (`log_caps`): each dependency target held at a ceiling (one whose events can carry a
     secret or that a peer can make loud), its highest level and why; the node and the CLI turn it into their filter, and the table itself
     needs no logging dependency.
   - the one write to the system pasteboard (`clipboard`, Linux and macOS, under the feature `pasteboard`): `write_public_text` puts a public
     text value (a node ID) on the pasteboard through `arboard` (exact pin, no default feature: no image data and no Wayland
     data-control backend, so on Linux only the X11 and XWayland backend is built) and calls `Clipboard::set_text` only. This function never
     reads or clears the pasteboard and gives it nothing but text, and the text is never logged or kept in the error (`ClipboardFault` holds no data). Only
     the caller can keep a secret out: it passes public values only. The call blocks (on X11 a socket connect and write, under the process
     lock), so it does not run on a UI thread; on X11 the text stays in process memory until another program takes the selection or the
     process ends, and after the X server is lost every later write fails until the process restarts. The feature follows the rule of
     `tokio-timer` (section 4 item 5): `arboard` is an optional dependency, and only `apps/client` enables the feature, so `arboard`
     and the X11 libraries are in no other closure (the node, the CLI, `crypto`, the fuzz targets); the tests of `platform` build the
     module without it.
   - the one read of the system pasteboard (`pasted_secret`, Linux and macOS, under the same feature; on another target the function does
     nothing): `clear_if_still_held` reads the pasteboard once (on Linux also the PRIMARY selection), compares it with a text the caller
     already holds, white space ignored, and clears it when they are equal. Nothing that was read leaves the module: the function gives back
     no text, no match and no error, so it is no general read of the pasteboard, and any other read needs its own decision. It takes a
     handle of its own and never the lock of `clipboard`; on X11 the library shares one connection in the process, but it reads a selection
     of another program through a separate one, so an owner that does not answer does not hold up a copy. The call blocks without a bound (on X11 the owner of the selection decides
     when it answers), so it runs on a thread that nothing waits for.

   The test-support helpers are compiled only under `cfg(test)` or the `test-support` feature, which other
   crates enable from `[dev-dependencies]` only (`tools/guards` rule `platform-test-support`), and
   `tools/dev/product-artifact-check.sh` fails a product artifact that carries their symbols (`PAC_MARKERS`):
   `hardening::denying` (re-exported as `pigeon_platform::denying`: `run_with_core_limit_denied` runs a closure
   on a dedicated scoped thread whose seccomp filter answers `EPERM` to every change of `RLIMIT_CORE`, so a test
   can watch a real process fail to disable core dumps, and `run_with_generator_failing` does the same with `EIO` for every
   `getrandom`, so a test can watch a real process meet a broken generator; the filter never reaches the calling thread or the
   other threads of the process; it returns what the closure returned, returns `Unavailable` off Linux and on
   an architecture `seccompiler` does not know, with the closure not run, and panics on Linux when the filter
   cannot be built or installed (a test failure, never a skip) and with the panic of the closure), the clock
   doubles `clock::FixedClock` and `clock::ManualClock` and `monotonic::ManualMonotonicClock`, the mode
   helpers `key_files::permission_bits` and `key_files::widen_permission_bits`, and the data-directory
   helpers `data_dir::set_permission_bits` and `data_dir::private_tempdir`.
2. **`crypto -> platform` is allowed.** It carries the `Clock` trait, the `Timer` port and `MaybeSend` that `crypto`
   re-exports (decision 4; section 4 item 5). The locked-allocation port of ADR 0001 section 2.7.1 rule 11 reaches
   `crypto` through `Secret` of `crypto-base`, whose one internal edge is `platform`. Only `crypto` may use cryptographic libraries, besides the closed lists of `keys` and `crypto-primitives` (section 13.2, `[crypto]` of
   `metadata_check.py`), and that rule applies to `platform` too: `platform` allocates, locks and wipes bytes, it
   never derives, encrypts or signs.
3. **`node -> platform` is allowed** (process hardening). `node` already reaches `platform`
   through `crypto`; the direct edge only lets it name `secure_process`. `node` still never reaches
   `core` or `sdk`, not even transitively.
4. **The clock conflict is resolved by putting the `Clock` trait in `platform`.** The port is a
   generic time source, not cryptography. `pigeon_platform::clock` defines the trait and the `SystemClock`
   adapter; `pigeon_crypto::clock` re-exports the trait, so `pigeon_crypto::clock::Clock` is the same trait. `platform` never depends on `crypto`. Where each part lives: section 4.
5. **`core` stays free of direct I/O** (section 13.1): its direct edges are `crypto` and `proto`, and the
   pure codec leaf `image` is allowed with the first use (section 7; no I/O, no platform call). With decision 2 it reaches `platform`
   transitively through `crypto`, which is harmless: Rust code can name only its direct dependencies, so
   `core` cannot call `platform`. `core` reaches neither `store` nor `net`, not even transitively.

Alternatives rejected for the clock:

- **`SystemClock` in `sdk`**: `node` cannot depend on `sdk` (section 13.2), and the wasm path needs platform `cfg`, which only `platform` may have.
- **Trait stays in `crypto`, implemented for `pigeon_platform::SystemClock`**: `platform` could not ship the fixed-clock double (it cannot implement a `crypto` trait).
- **A new leaf crate for the trait** (`pigeon-time`): one trait does not justify a crate of its own (section 7's codec does).

## 3. Allowed edges

One row per allowed edge, read "row crate may depend on column crate". A crate with no edge has one
row with `—`. Every dependency kind counts (normal, build, dev) and any internal edge not listed
fails `just guards` (`[direction]` of `metadata_check.py`). This table is parsed by `tools/guards/tests/adr_graph.rs`:
keep the format (backticked package names, three cells).

<!-- crate-graph:begin -->
| Crate | May depend on | Why (one line) |
|---|---|---|
| `pigeon-proto` | — | Leaf: wire types shared by node and client (section 13.1); they must compile everywhere with no logic below them. |
| `pigeon-platform` | `pigeon-win32` | Wraps the Win32 `unsafe` calls (owner-only check, console input, dump control, memory probe, durable rename) in its own ports; the only dependent of the Win32 leaf (section 11). |
| `pigeon-win32` | — | Leaf: one of the two crates with `unsafe_code = "deny"`, every Win32 call behind a safe typed function; depends on no internal crate (section 11). |
| `pigeon-platform` | `pigeon-macos` | Calls the Keychain of the macOS T1 adapter, the check of the program's own signature, the ACL judge and the list of preferred languages through the safe typed functions of the macOS leaf and keeps every decision; the only dependent of the macOS leaf (section 15). |
| `pigeon-macos` | — | Leaf: the other crate with `unsafe_code = "deny"`, every macOS call behind a safe typed function; depends on no internal crate (section 15). |
| `pigeon-platform` | `pigeon-fsio` | Makes its raw file and clock calls (the exclusive owner-only create and the keep of a new file, the mode setters, the durability barrier, the lock sidecars of a database and of the data directory, the data directory, the no-follow open of a node key file, the dump filter of the process, the system time) through the purpose-typed functions of the leaf and re-exports none of its items; the only dependent of the leaf (section 13.3, "The file and clock leaf crate"). |
| `pigeon-fsio` | — | Leaf: the raw file and clock calls behind functions whose argument types carry the policy; depends on no internal crate and holds platform `cfg` (section 13.3, "The file and clock leaf crate"). |
| `pigeon-platform` | `pigeon-secret-bus` | On Linux, the Secret Service adapter opens its bus connection and sends its calls only through the leaf (the checked stream, the owner pin, the call bound and the operation deadline) and re-exports none of its items; the only dependent of the leaf (section 13.3, "The Secret Service bus leaf crate"). |
| `pigeon-secret-bus` | — | Leaf: the checked D-Bus connection of the Secret Service adapter (the bus address, the peer check, the owner pin, the first call and its race repeat, the bounds); depends on no internal crate and holds platform `cfg` (section 13.3, "The Secret Service bus leaf crate"). |
| `pigeon-test-support` | — | Leaf: file and process helpers for the tests of other members; depends on no internal crate and on no external crate, and no product edge names it (section 9). |
| `pigeon-image` | — | Leaf: pure-Rust image codec (built: the received simple-lossy-WebP check and decode; not built yet: PNG and JPEG decode and the encoders, ADR 0017 sections 2.2 and 2.3); limits come in as parameters, so it needs no wire type, no crypto and no platform call (ADR 0017 section 2.8). |
| `pigeon-crypto-base` | `pigeon-platform` | Below `crypto`: the locked block of the secret types (`Secret<[u8; N]>` holds the handle `locked_memory::LockedBytes<N>` of the locked-allocation port, ADR 0001 section 2.7.1 rule 11), `DeviceId`, `ACCOUNT_ID_LEN`, their error and the test-only operation counts (`work_count`); it names nothing else of `platform`, has no platform `cfg`, no cryptographic library, no `rand`, `rand_core` or `getrandom`, and only `crypto`, `keys` and `crypto-primitives` depend on it (section 13.3, "The crypto base crate"). |
| `pigeon-keys` | `pigeon-crypto-base` | The key adapter, the only crate with an edge to libsignal: its key types are built on `Secret` and it names `DeviceId` and `ACCOUNT_ID_LEN`; only `crypto` and the primitive layer depend on it (section 13.3, "The key adapter crate"). |
| `pigeon-crypto-primitives` | `pigeon-crypto-base` | The primitive layer: the HKDF of the seed (ADR 0001 section 2.3) behind one function per purpose, each taking the 64 seed bytes and nothing else, the password key (Argon2id inside the cost window, ADR 0002 section 2.4), the three wrap keys (ADR 0002 section 2.6), the keystore factor (ADR 0008 section 2.7), the object key of a history object (ADR 0019 section 2.3) the record keys of the client store (ADR 0002 section 2.12) and the draw and hedged derivation of every random value (ADR 0013 sections 3.2 and 3.6, module `random`) and the node key blocks (the operator key, the node secret and the node hedge key, with the seal of a new node key file under a hedged nonce: ADR 0031 sections 5.1 and 5.2, ADR 0013 rows 11 and 37 to 40, module `node_keys`), each returning a type of its own that holds a `Secret` or the purpose key of the adapter; no public function takes a label, a salt rule, a free cost or a length, and no public item names a hash, MAC, KDF or password-hash type; only `crypto` depends on it, and `keys` in its tests (section 13.3, "The primitive layer crate"). |
| `pigeon-crypto-primitives` | `pigeon-keys` | The HKDF output of a wrap key goes from the locked block straight into the `WrapKey` of the adapter (`WrapKey::new`), and that of an object key into its `ObjectKey` (`ObjectKey::new`), so no byte of either leaves the layer. |
| `pigeon-crypto-primitives` | `pigeon-platform` | The factor derive takes the sealed `FactorSource` port with its input and raw-output types (ADR 0008 section 2.7); it names nothing else of `platform`. |
| `pigeon-node-charter` | — | Leaf: holds `NodeCharter`, the argument of the challenge nonce draw of `pigeon-crypto` (ADR 0013 row 12) and the first argument of every function of `pigeon_crypto::node_keys` that draws, builds, seals or opens a node key (ADR 0031 section 5.1); only `pigeon-crypto` and `pigeon-node` may depend on it, so no other crate can name the charter or call the draw (13.3, rule 12). |
| `pigeon-store-charter` | — | Leaf: holds `StoreCharter`, the argument of the raw constructors of the stored revoked set and reload state of `pigeon-crypto` (ADR 0011 section 2.6.7); only `pigeon-crypto` and `pigeon-store` may depend on it, so only the rows of the store become a stored set (13.3, rule 13). |
| `pigeon-key-protection-charter` | — | Leaf: holds `KeyProtectionCharter`, the last argument of the functions of `pigeon-crypto` that create, unlock or re-wrap a root key or hand it out of an unlock, of the key file items of `pigeon-store` that edit the attempt list of a profile, and of the one constructor of the T1 store of `pigeon-platform` (ADR 0008 section 2.3 rule 5 (a), ADR 0028 section 2.5.5); only `pigeon-crypto`, `pigeon-platform`, `pigeon-store` and `pigeon-key-protection` may depend on it, and only `pigeon-key-protection` enables its feature `mint` on a normal edge (13.3, rule 17). |
| `pigeon-directory-charter` | — | Leaf: holds `DirectoryCharter`, the argument of the constructor of a fetched device list in `pigeon-crypto` (ADR 0011 section 2.6.5); only `pigeon-crypto` and `pigeon-directory` may depend on it, so only the one fetch of rule R3 can make the list its decision reads (13.3, rule 15). |
| `pigeon-directory` | `pigeon-crypto` | The seam of the R3 fetch: names the account and the fetched-list and answer-set types of `crypto`, and the `MaybeSend` bound of its source ports (ADR 0011 section 2.6.5; ADR 0025 section 9.7); only `pigeon-sdk` depends on it (13.3, rule 16). |
| `pigeon-directory` | `pigeon-directory-charter` | `fetch_for_r3` and `fetch_every_answer` mint the charter for `FetchedDeviceList::from_node` and `FetchedAnswers::from_node` (ADR 0011 section 2.6.5; ADR 0025 section 9.7): the one product caller. |
| `pigeon-crypto` | `pigeon-proto` | Encodes and verifies the signed records whose wire form `proto` defines. |
| `pigeon-crypto` | `pigeon-platform` | The `Clock` trait, the `Timer` port and `MaybeSend` it re-exports (decision 4; section 4 item 5); the locked-allocation port for secret buffers (ADR 0001 section 2.7.1 rule 11) reaches it through `crypto-base`; `SelfTestFailed`, the error of the start-up self-test (ADR 0001 section 2.15). |
| `pigeon-crypto` | `pigeon-crypto-base` | The items that the key adapter `pigeon-keys` and the rest of the crate both need; `crypto` keeps their public paths, and turns the base error into `CryptoError` with one function that lists every variant. |
| `pigeon-crypto` | `pigeon-keys` | Sessions, prekeys, history objects, local records and seeds reach libsignal only through the adapter, whose public API names Pigeon types only (section 13.3, "The key adapter crate"). |
| `pigeon-crypto` | `pigeon-crypto-primitives` | The operator key, the node secret, the identity seed of a node and the node hedge key come from `node_keys`, which `crypto` wraps with the slot and the file layout of ADR 0031 section 5.2. The identity key, the ML-DSA seed and the history root key of key version 1 come from its purpose functions, the object key of a history header from `HistoryRoot::object_key`, the record keys from `local_protection::record_keys`, and the root key (drawn, hedged, opened, sealed, its AES-256-GCM key and the nonce of its wrap) from `local_protection::RootKey`; `crypto` wraps their outputs in its own types and names no `hkdf` or `hmac` item for them. |
| `pigeon-crypto` | `pigeon-node-charter` | `random::node_challenge_nonce` takes a `&NodeCharter` (ADR 0013 row 12, section 3.8 rule 4), and so does every function of `node_keys` that draws, builds, seals or opens a node key (ADR 0013 section 3.9); the tests of `crypto` mint one, no public item returns or re-exports it. |
| `pigeon-crypto` | `pigeon-store-charter` | `StoredRevocations::from_store` and `StoredReloadState::from_store` take a `&StoreCharter` (ADR 0011 section 2.6.7); the tests of `crypto` mint one, no public item returns or re-exports it. |
| `pigeon-crypto` | `pigeon-directory-charter` | `FetchedDeviceList::from_node` and `FetchedAnswers::from_node` take a `&DirectoryCharter` (ADR 0011 section 2.6.5); the tests of `crypto` mint one, no public item returns or re-exports it. |
| `pigeon-crypto` | `pigeon-key-protection-charter` | `create_password_only`, `create_password_only_with_seed`, `unlock_password_only`, `change_password`, `create_with_factor`, `unlock_with_factor`, `change_password_with_factor`, `create_with_os_keychain`, `rewrap_onto_os_keychain`, `create_with_new_hardware_key`, `rewrap_onto_new_hardware_key`, `ExistingRootKeyT1Wrap::into_attempt` and `Unlocked::into_parts` take a `&KeyProtectionCharter` as their last argument; the code and the unit tests of `crypto` call private twins, its integration tests mint one through a dev edge with `mint`, and no public item returns or re-exports the charter. |
| `pigeon-platform` | `pigeon-key-protection-charter` | `keystore::os_keychain_source` takes a `&KeyProtectionCharter`, the one product constructor of the T1 store, and so does `keystore::security_chip_source`, the one of the security chip of a Mac; `platform` has no `mint` edge of any kind, so its tests call a private twin. |
| `pigeon-store` | `pigeon-store-charter` | The load path of the contact rows mints the charter for `StoredRevocations::from_store` and `StoredReloadState::from_store` (ADR 0011 section 2.6.7): the one product caller. |
| `pigeon-store` | `pigeon-key-protection-charter` | `KeyFiles::record_attempt`, `create_t1`, `create_staging_database_for_attempt`, `clean_up_attempts`, `remove_anyway`, `remove_anyway_preview`, `change_kind`, `change_kind_to_t1`, `create`, `replace_root_key` and `RemoveAnywayConfirmation::confirmed_by_the_user` take a `&KeyProtectionCharter` as their last argument; the code and the unit tests of `store` call private twins (`change_kind_to_t1` forwards the charter it was given), its integration tests mint one through a dev edge with `mint`. |
| `pigeon-store` | `pigeon-crypto` | Database key handling and record encryption go through the facade, never a crypto library (section 13.2). |
| `pigeon-store` | `pigeon-proto` | Persists wire types as received (mailbox blobs, records). |
| `pigeon-store` | `pigeon-platform` | Disk location, key files and the profile lock of the `SQLCipher` backend; the platform primitives of any other backend live in `platform`, never in `store` (ADR 0028 section 2.1). |
| `pigeon-store` | `pigeon-sqlcipher` | The `SQLCipher` backend of the record backend trait (ADR 0028 section 2.1): `store` forwards each operation of the trait to it and never names `rusqlite` (section 14 item 1). |
| `pigeon-sqlcipher` | `pigeon-crypto` | Takes the `DatabaseKey` of the facade to key the database; it names no cryptographic library (section 14 item 1). |
| `pigeon-store` | `pigeon-core` | Built: `pigeon-store` depends on `pigeon-core` in its `Cargo.toml`; the edge is allowed and checked (this row and `ALLOWED_EDGES` of `metadata_check.py`). Use: `correspondents::trust` applies the `TrustVerdict` that only `core` mints (ADR 0028 section 2.6); `core` never reaches `store`. |
| `pigeon-net` | `pigeon-proto` | Sends and receives the wire types. |
| `pigeon-core` | `pigeon-crypto` | Section 13.2 chain `crypto` ← `core`: account, device and sync logic over the crypto facade. |
| `pigeon-core` | `pigeon-proto` | Builds and reads the wire types of its flows; `core` does no I/O and owns no port (ADR 0028 section 2.4). |
| `pigeon-core` | `pigeon-image` | Built: `pigeon-core` depends on `pigeon-image`, and `profile_record` checks the thumbnails of a `Profile` against `validate_received`, before they are signed and after the signatures of a received one (ADR 0017 section 2.4). The edge is allowed and checked (this row and `ALLOWED_EDGES` of `metadata_check.py`). Not built: `DisplayPng` and the link previews; `core` will re-export `DisplayPng` for `sdk` (ADR 0017 sections 2.5 and 2.6). |
| `pigeon-new-device` | `pigeon-crypto` | The keys and bundle types of the linking and the `Clock`, `MonotonicClock` and `Timer` it is given, behind the facade (section 13.2; section 12). |
| `pigeon-new-device` | `pigeon-proto` | The wire types of the mailbox and directory protocols that its connector port carries (section 12). |
| `pigeon-new-device` | `pigeon-core` | Padding, envelope and account derivation that the two sides of the linking share (section 12); `core` has no I/O, so the edge adds none. |
| `pigeon-key-protection` | `pigeon-core` | The account and the account keys of a seed (`stored_account`, `check_open_account`), so the handle of the root key opens the seed it keeps into an account. |
| `pigeon-key-protection` | `pigeon-crypto` | The root key, its wraps, the unlock and the hedged draws, behind the facade; the crate is the one holder of the root key (section 13.3, "The key protection crate"). |
| `pigeon-key-protection` | `pigeon-proto` | The network id of a mailbox that the handle seals the mailbox keys for. |
| `pigeon-key-protection` | `pigeon-platform` | The T1 store port, the profile lock, the clocks and the memory probe that a set-up, an unlock and a clean-up borrow. |
| `pigeon-key-protection` | `pigeon-store` | The key files, the attempt list, the sealed records and the database the handle opens or seals under the root key. |
| `pigeon-key-protection` | `pigeon-key-protection-charter` | The one crate that enables `mint` on a normal edge: it makes the charter for every callee above and lends it to nobody (13.3, rule 17). |
| `pigeon-sdk` | `pigeon-core` | Section 13.2 chain `core` ← `sdk`: the stable API over the domain logic. |
| `pigeon-sdk` | `pigeon-crypto` | Uses the crypto facade inside its use cases and in the signatures of its ports (`sdk::port`), which the adapters of `pigeon-libp2p-client` implement (ADR 0028 section 2.4). Outside `sdk::port` no public signature of `sdk` names a type of `crypto`, `store`, `proto` or `core`, except `From<lower error>` for an sdk error type (a `?` turns a lower error into an sdk error; no value comes out of it), and the sdk re-exports no item of them but `check_generator` (ADR 0013 section 3.7). A client names sdk types, each with a private field and at most one parser (`RecordKind` is a plain enum), and none with a `From`, `TryFrom`, `AsRef`, `Deref` or `Borrow` into or out of a lower type; a failure of a parser or of a constructor is an sdk cause struct that carries the lower error and shows its text. Holders: `assert_no_from!` (`assert_not_impl!` of `From` both ways) in the unit tests of `identifiers` holds that no `From` exists for the account and record types (`AccountId`, `AccountKeys`, `IdentityPublicKey`, `IdentityPqPublicKey`, `LinkingTemporaryId`, `VerifiedIdentityDoc`, `VerifiedDeviceList`, `DeviceSet`, `RemoteDevice`), not for the other sdk types and not for `TryFrom`, `AsRef`, `Deref` or `Borrow`, which review with `just public-api` holds; the private fields and the compile-fail cases `verified_records_made_by_hand` and `verified_identity_doc_made_by_hand` of `crates/sdk/tests/ui` hold that no account or record value is made by hand; `sdk_types_are_not_the_lower_types` (same folder) holds that a re-export is a different type. A new public signature is held by review with `just public-api`. |
| `pigeon-sdk` | `pigeon-proto` | Names wire-level types in its ports (`sdk::port`) and use cases; no public signature outside the ports names one, the sdk types stand for them (the same compile-fail case). |
| `pigeon-sdk` | `pigeon-store` | Opens the profile database and uses the typed record modules over the record backend of `store` (ADR 0028 section 2.1). |
| `pigeon-sdk` | `pigeon-platform` | Wires platform adapters (clock, keychain) into the ports of `sdk`. |
| `pigeon-sdk` | `pigeon-new-device` | Runs the new-device state machine and implements its ports over the store and the node connection (section 12). |
| `pigeon-sdk` | `pigeon-key-protection` | Opens, creates and changes the key files of a profile through it and keeps the handle of the root key in its vault; no module of `sdk` calls a key-protection callee or obtains a `RootKey` (section 13.3, "The key protection crate"). |
| `pigeon-sdk` | `pigeon-directory` | Fetches the device list of rule R3 through it, behind the source port that `sdk` implements over its directory connection (ADR 0011 section 2.6.5). |
| `pigeon-libp2p-client` | `pigeon-sdk` | Implements the ports of `sdk` and takes its permit types, its errors and its sealed intro signer (ADR 0028 section 2.4). |
| `pigeon-libp2p-client` | `pigeon-core` | Used by the tests only: the unit test of the smallest intro blob pins `MIN_INTRO_BLOB_BYTES` of `pigeon-proto` to the first padding bucket, and the integration tests build accounts and records with it. No product code of the crate names `core`. |
| `pigeon-libp2p-client` | `pigeon-crypto` | Signs the mailbox proof of a connection and checks the typed records a port answers with, behind the facade. |
| `pigeon-libp2p-client` | `pigeon-proto` | The wire types of the two node protocols and of the intro calls. |
| `pigeon-libp2p-client` | `pigeon-net` | The `libp2p` codecs of the node protocols, and the dial filter (`dial_filter::check_dial`) that judges every address the person did not type. |
| `pigeon-libp2p-client` | `pigeon-platform` | The native timer behind the `Timer` port (section 4 item 5). |
| `pigeon-client` | `pigeon-sdk` | Section 13.2: the UI reaches everything through `sdk` and only translates types. |
| `pigeon-client` | `pigeon-platform` | Platform differences of the app (and `secure_process` on desktop, with the generator check and the self-test of `sdk`) come from `platform`, never from `cfg` in the UI (section 13.2). |
| `pigeon-client` | `pigeon-libp2p-client` | Composition root, as `cli`: gives the libp2p connector to `sdk` (ADR 0028 section 2.4; section 13.3 rule 11) and names no other item of the crate. |
| `pigeon-cli` | `pigeon-sdk` | Section 13.2: headless client and bot runner over `sdk`. |
| `pigeon-cli` | `pigeon-libp2p-client` | Composition root: gives the libp2p connector to `sdk` (ADR 0028 section 2.4). |
| `pigeon-cli` | `pigeon-platform` | Calls `secure_process` at start-up (ADR 0001 section 2.7.2, ADR 0013 section 3.7, ADR 0001 section 2.15) and uses platform adapters. |
| `pigeon-sdk-node` | `pigeon-sdk` | Section 13.2: the napi-rs binding only translates `sdk` types; no protocol logic. |
| `pigeon-node` | `pigeon-proto` | Section 13.2: the node speaks the wire types. |
| `pigeon-node` | `pigeon-crypto` | Section 13.2: verifies signatures and mailbox auth through the facade. |
| `pigeon-node` | `pigeon-net` | Section 13.2: libp2p transport and discovery. |
| `pigeon-node` | `pigeon-platform` | Calls `secure_process` at start-up (no core dumps, ADR 0001 section 2.7.2; the generator check, ADR 0013 section 3.7; the cryptographic self-test, ADR 0001 section 2.15). |
| `pigeon-node` | `pigeon-node-charter` | `SystemNonceSource` mints the charter for the challenge nonce draw (ADR 0013 row 12): the one product caller. |
<!-- crate-graph:end -->

The graph properties the guard proves (acyclic, the leaves, what `node` and `core` cannot reach) are in section 13.3,
"Graph".

## 4. Where the clock lives

Section 13.3, "The `Clock` trait", holds the layout. The reasons:

1. The trait lives in `platform` and `SystemClock` is not in `crypto`, because `platform` must never depend on `crypto`
   (decision 4).
2. The wall clock is read in `pigeon-fsio` only, at `pigeon_fsio::clock::system_time`. `crates/fsio/clippy.toml` carries
   no `SystemTime::now` row, so that call needs no lint suppression. `crypto` and `keys` ban `SystemTime::now` in their
   own `clippy.toml` (section 13.3, "The `Clock` trait"); the other members are held by review.
3. `pigeon-crypto` is never added to `crates/platform/Cargo.toml`, not even under `[dev-dependencies]`: a dev edge
   closes the cycle that Cargo accepts and the guard must refuse (section 1).
4. **The monotonic clock (`crates/platform/src/monotonic.rs`).** `pigeon-crypto` re-exports `MonotonicClock` as `pigeon_crypto::local_protection::MonotonicClock`, the same way as `crate::clock::Clock` (this section): the adapter needs platform `cfg`, which only this crate may have, and it must implement the port. A deadline measured on a clock that stops while the machine sleeps outlives the suspend: a laptop closed for an hour with a pending linking (ADR 0025 section 2.8.4, value LV10) or with a new device waiting for its device list (ADR 0025 section 2.8.5, value LV12, "measured on a monotonic clock that counts the time the device is suspended") would wake up still inside its window. `std::time::Instant` is such a clock on Linux, Android, macOS and iOS (`CLOCK_MONOTONIC` and `CLOCK_UPTIME_RAW`). `SuspendCountingClock` reads, per target:
   - **Linux and Android**: `CLOCK_BOOTTIME`, "identical to `CLOCK_MONOTONIC`, except that it also includes any time that the system is suspended" (`clock_gettime(2)`), through `rustix`.
   - **macOS, iOS and the other Apple targets**: `CLOCK_MONOTONIC`, which on Apple "will continue to increment while the system is asleep" (Apple `Libc`, `clock_gettime(3)`). `Libc` computes it as the calendar time minus the boot time, and the kernel moves the boot time by the same amount when the calendar is set (`xnu`, `clock_set_calendar_microtime`), so setting the device clock does not move it. `mach_continuous_time` also counts sleep, but only through an `unsafe` foreign call, which this crate forbids (`unsafe_code = "forbid"` in the root `Cargo.toml`); `rustix` reads `CLOCK_MONOTONIC` safely. Apple's `CLOCK_UPTIME_RAW`, the one `std` uses, "does not increment while the system is asleep".
   - **Windows**: `std::time::Instant`, which is `QueryPerformanceCounter` there. Microsoft documents that it returns "the total number of ticks that have occurred since the Windows operating system was started, including the time when the machine was in a sleep state such as standby, hibernate, or connected standby" ("Acquiring high-resolution time stamps"). `QueryInterruptTime` counts sleep too, but only through an `unsafe` foreign call.
   - **The browser (`wasm32`)**: no browser API promises to count a suspend (the High Resolution Time specification leaves it open and engines differ), so a reading is the larger of the `performance.now()` time and the `Date.now()` wall time since the clock started. A deadline therefore ends at the first of the monotonic deadline and a wall-clock deadline taken at start: a wall clock moved forward can only end it earlier, and one moved back never extends it, because the monotonic part still counts.

   Every other target fails to compile: a clock that silently stops during a suspend must not ship. Two rules hold on every target, whatever the source does:
   - the reported time never decreases (a high-water mark), so a wall clock that jumps forward and then back on the web cannot reopen a deadline it already ended;
   - a reading that cannot be taken (on the web: no `performance` object) fails closed. From then on every read reports `UNREADABLE_READING_STEP` more than the read before, so every deadline open at that point ends at the next read instead of waiting on a clock that does not run.
5. **The timer port and `MaybeSend` (`crates/platform/src/timer.rs`, `crates/platform/src/maybe_send.rs`).** Domain code sleeps and times out through `Timer` and `timeout` instead of `tokio::time`, and port futures use `MaybeSend` instead of `+ Send`, so a wasm executor can meet both. `sdk` and `new-device` take every sleep and time-out from the port and write `MaybeSend` on their port futures, and the clippy rows of item 6 hold both. The reasons:
   - **Liveness only.** A timer ends a pause between retries or a bound on a network wait; it is never a deadline authority. Every deadline verdict (values LV10 and LV12, ADR 0025 sections 2.8.4 and 2.8.5) stays a `MonotonicClock` read before and after each await, so a timer that stops during a suspend cannot extend one. `TokioTimer` uses the tokio clock, which does stop in a suspend.
   - **In `platform`.** `MaybeSend` needs `cfg(target_arch = "wasm32")` and only `platform` may have platform `cfg`; `TimerSleep` carries its own `cfg` because a non-auto trait cannot follow `dyn`. `crypto` re-exports `Timer`, `TimerSleep`, `Elapsed`, `timeout` and `MaybeSend` like `Clock`, so `core`, `new-device` and `sdk` need no edge to `platform` for them; `TokioTimer` is not re-exported, so a crate that may not name `platform` cannot name an adapter.
   - **Bounds follow the target.** `Timer` is `MaybeSend + MaybeSync` and `TimerSleep` drops `Send` on `wasm32` through its own `cfg`, so a browser timer that holds a JS handle compiles there; `maybe_send.rs` carries a `wasm32` assertion that an `Rc` is `MaybeSend + MaybeSync`, `timer.rs` one that an `Rc` is a `Timer`, and a native test that `dyn Timer` is `Send + Sync`. `timeout` boxes its future so that the future of a caller holds it once (`clippy::large_futures`).
   - **Not sealed.** Unlike `MonotonicClock`, a `Timer` grants no authority over a deadline, so a crate test may implement it with a scripted sleep.
   - **The feature `tokio-timer`.** `TokioTimer` and the optional `tokio` dependency of `platform` exist only under it, and only `sdk` and `libp2p-client` enable it: `crypto` depends on `platform`, and a plain dependency would put an async runtime in the product closure of `crypto` and of the fuzz targets.
   - **No browser adapter yet.** On `wasm32` there is no `Timer` implementation, so a build that needs one fails to compile; the browser adapter comes with the web client.

6. **The timer rows (`crates/sdk/clippy.toml`, `crates/new-device/clippy.toml` and `crates/libp2p-client/clippy.toml`).** The clock rule block of each member bans `tokio::time::{sleep, sleep_until, timeout, timeout_at, interval, interval_at}` and `std::thread::sleep` in `disallowed-methods`, so a sleep or a time-out outside the port is a red under `clippy -D warnings`, tests included, with no `expect` and no row that excuses a use (`std::thread::sleep` also blocks the executor and panics on `wasm32`).
   - **One block, three members.** `libp2p-client` and `new-device` carry every row of the `sdk` block. `SuspendCountingClock::start` is private and `SuspendCountingClock::process` returns the one clock of the process, so no member needs a row for the origin of a clock: a deadline taken on one reader is always comparable with another (`crates/platform/tests/process_clock.rs`). Without this block the wait of the new device (value LV12, ADR 0025 section 2.8.5, in `machine/wait.rs`) could be measured on `std::time::Instant` with no red. `tools/guards/tests/clippy_bans/clock_rows.rs` holds the equality (`the_new_device_clock_rows_are_the_sdk_rows`) and plants every row and spelling (rename, glob, function value, module alias, local macro, `tokio::select!` arm) in `tools/guards/fixtures/clippy-bans/workspace/sdk-clock`.
   - **Where the port is built.** The native adapter is built where the suspend-counting clock is: `Environment::system` and `Environment::without_raise` (through `Environment::with_ports`) for a profile, `NewDeviceLinking::publish` for a linking, which hands it to the state machine of `new-device`. `Invitation::next_event` and the libp2p connections take no timer in their public signatures, so they use the adapter directly. `TokioTimer` has no origin and no size, so no row restricts where it is built.
   - **Tests use the port.** A test sleeps and times out through `TokioTimer` and `timeout`; tokio paused time still drives it, because the adapter sleeps on the tokio clock. A synchronous test that must wait for a second task waits on an event it receives (a channel `recv_timeout` with a bound that only ends a failing run); a timed wait that no sender can end is a timer under another name, and review refuses it.
   - **What the rows do not hold.** `tokio-util` time and `tokio-stream` are denied by `deny.toml`, and a new timer crate (`futures-timer`) needs a `Cargo.toml` edit that the review of that gate file reads; `async_io::Timer` has its own row; a timer inside another workspace crate is that crate's adapter and outside this per-member rule.

## 5. Consequences

- **The `node` rule.** `node` also depends on `platform` (process hardening, decision 3 of section 2); it still never depends on `core` or `sdk`.
- **Changing the table** needs an amendment of this ADR and a review of the graph change; the
  sync test makes a change in only one of the two places fail.

## 6. Cryptographic toolkits below other crates

**Context.** Section 13.2 and this ADR say only `crypto` depends on cryptographic libraries. The guard checked only
direct dependencies (`[crypto]` of `metadata_check.py`, `CRYPTO_PATTERNS`), and it names `rusqlite` as not cryptographic. The gap: a
crate can enable a feature that pulls a native cryptographic toolkit below it, and no rule would notice. `crates/sqlcipher`
does: `rusqlite` with `bundled-sqlcipher-vendored-openssl` makes `libsqlite3-sys` depend on `openssl-sys` and
`openssl-src`. The `libp2p` facade brings `ring` (through `libp2p-tls` and `libp2p-quic`) and
`aws-lc-rs` / `aws-lc-sys` (through `rustls`, below both) below `pigeon-node`, `pigeon-libp2p-client` and `pigeon-net`.

**Decision.** The values are in section 13.3, "Cryptographic toolkits below other crates". The reasons:

1. **Two groups of exceptions, nothing else.** SQLCipher needs a crypto provider for page encryption of the database
   at rest (ADR 0001 section 2.7.2); the vendored build keeps it reproducible and independent of a system
   OpenSSL. It is not a protocol primitive of Pigeon Swarm. The `libp2p` toolkits are what TLS over TCP and over QUIC
   pulls in under the facade rule. `ring` is not pure Rust (it has a C and assembly core) and `aws-lc` is a native C
   library; both are listed, not waved through.
2. **Store code never calls OpenSSL directly.** The direct-dependency rule and `unsafe_code = "forbid"` keep any
   store source from naming `openssl` or writing FFI to libcrypto; the database key reaches SQLCipher only through
   `pigeon-crypto`.
3. **The closure is checked, not only the direct dependencies** (`[transitive-crypto]` of `metadata_check.py`), because a wrapper crate
   could add the same kind of dependency below any other crate. The RustCrypto crates and the Rust TLS
   stack are not on the list: the facade rule accepts them and they are not a second native implementation.
4. **The allow-list is explicit and bound to a gateway.** An entry excuses a package only below its gateway, the
   crates.io package named by the member's own lock entry, so a git or path package with the same name excuses
   nothing. The lock is unified over the workspace and cannot say which crate enabled a feature, so a second check
   refuses a member that enables the feature without an entry of its own. A malformed or stale entry stops the guard
   (exit 2); it is never a pass.
5. **No third group for the desktop client (decided 2026-12-05; built; it runs on Linux and macOS).** `pigeon-client` takes its UI runtime
   from Dioxus 0.7.10, the version of ADR 0007. The crates.io release of `dioxus-desktop` 0.7.10 was measured on a
   scratch copy of the workspace (`cargo tree -p pigeon-client -e normal,build --target all`, then
   `metadata_check.py`): it puts `native-tls`, `ring` and `aws-lc-rs` in the closure of the client, through
   `tungstenite`, whose TLS feature it enables on every target and behind no Cargo feature, and it brings the `image`
   crate with every codec of its default set (section 7). Its closure is 533 packages over all targets and it adds 326
   packages to `Cargo.lock`. The client opens no TLS connection, so a third group would excuse a TLS stack that no
   code path of the client uses, and there is none. The workspace patches `dioxus-desktop` with a copy
   (`vendor/dioxus-desktop`, through `[patch.crates-io]`, as `vendor/yamux`; its `PIGEON-PATCH.md` lists every changed
   file and line and the condition under which the copy goes away). Two more crates of the runtime are patched the
   same way, each with its own `PIGEON-PATCH.md`: `vendor/dioxus-interpreter-js` wipes the buffers of
   the edit channel when it is reset, so the text of the last batch (a shown seed among it) does not stay in their
   capacity, and its page script sends no key event but Escape (the key listeners of the client are the dialog and the Escape scope of the four setup screens that have a
   cancel control, both in `components/dialog.rs`, and the listeners of a bubbling event sit on the root, so
   without this every key typed in a secret field would reach the process); it goes away when an upstream
   release wipes the buffers and the client needs no key listener; `vendor/muda` builds the macOS menu icon without a
   PNG encoder, so no image codec is in the closure (section 7), and goes away when `muda` puts that code behind a
   Cargo feature. The copy of `dioxus-desktop` makes six changes:
   - **Code removed.** The dependencies `image`, `infer`, `rfd`, `tray-icon`, `global-hotkey`, `webbrowser` and
     `dioxus-devtools` go, with the code that names them: the tray icon, the global shortcuts, the native file
     dialog, the decoding of a window icon, the call that hands an address to the operating system, the hot-reload
     client and the web inspector.
   - **Navigation denied by default.** A navigation to an address that is not the app's own is refused unless the
     application allows it; the release allows it unless the application refuses.
   - **No socket for the edits.** The release sends every change of the page to the webview over a WebSocket on a
     TCP listener of the loopback interface (`tungstenite`, with two 256-byte keys from `rand` compared with
     `subtle`). Any local process, and any page open in a browser on the same machine, can connect to that listener
     and reach its handshake parser, and everything the client renders crosses the loopback interface in clear. The
     copy replaces it (`src/edits.rs`): the page asks the custom protocol it is served from for the next batch of
     changes and the client answers that request when a batch is ready, so the process opens no socket at all. A
     request is answered only when it comes from the page of that webview (exact path, `GET`, the count header, no
     `Origin` header or the app's own). `tungstenite`, `rand` 0.9 and `subtle` leave the closure with it.
   - **The web process in its sandbox (Linux).** The GTK 3 build of WebKitGTK runs its web process, which lays out
     the text of other people, with every right of the user unless the program asks for the sandbox, and `wry` has no
     call for it. The copy starts the process again with `WEBKIT_FORCE_SANDBOX=1` before anything else runs
     (`src/webkit_env.rs`), and makes no window without it. The release also asked for the X11 backend on a Wayland
     session; the copy does not. In a run with that variable the window was a Wayland window all the same, and only
     the web process inherited it. Where the system cannot run that sandbox, the client says so in a message of GTK
     with no webview and ends (`src/webkit_sandbox.rs`). For that message and for the refusal of the inspector of GTK
     the copy names `gtk` 0.18.2 on Linux, the release that `tao` and `wry` bring; the lock gains no package.
   - **A press on a link is refused** before the webview acts on it, because WebKitGTK connects to the host before it
     asks the navigation handler.
   - **No raw keys of the display (Linux).** `tao` is built without its feature `x11`, whose thread asks an X11
     display for the keys of every program and keeps them in memory.

   Measured with the three copies and without `router` (2026-12-07): the union of the closures of `dioxus` and
   `dioxus-desktop` is 379 packages over all targets (177 on macOS; `cargo tree -e normal,build`), the client adds 222
   packages to `Cargo.lock`, `[transitive-crypto]` and `[transitive-codec]` report nothing below `pigeon-client`, and
   the running process holds no TCP and no UDP socket (`lsof` on macOS, 2026-12-05). `pigeon-client` names `dioxus`
   with `default-features = false` and the features `macro`, `html`, `signals` and `hooks` (no `router`: the client
   has one window and no route), and `dioxus-desktop` with `default-features = false` and the
   feature `tokio_runtime`. It never enables the feature `desktop` of `dioxus`, which would switch the default
   features of `dioxus-desktop` back on (`devtools` among them), and never `devtools`, `logger`, `fullstack`,
   `server`, `liveview`, `web` or `native`.

   The translation layer of the client ([ADR 0037](0037-client-translation-layer.md)) adds one direct dependency,
   `fluent-bundle` 0.16.0 (`=0.16.0`, `default-features = false`), and one dev-dependency, `fluent-syntax` 0.12.0
   (`=0.12.0`, the syntax tree the catalogue test walks). Together they add nine packages to `Cargo.lock`:
   `fluent-bundle`, `fluent-syntax`, `fluent-langneg`, `intl-memoizer`, `intl_pluralrules`, `self_cell`, `type-map`,
   `unic-langid` and `unic-langid-impl`. None is a cryptographic or codec package, none has a build script or a
   procedural macro, and none moves the version of a package that was already in the lock.

   The QR code of the own contact card adds one direct dependency, `qrcode` 0.14.1 (`=0.14.1`,
   `default-features = false`, named in `apps/client/src/model/shell/qr.rs` only), and one dev-dependency, the decoder
   `quircs` 0.10.3 (`=0.10.3`, `default-features = false`, named in the tests of that module only), which proves
   that a drawn code holds the text. With no default features `qrcode` has no dependency of its own and builds no
   renderer: it returns the grid of modules, and the client draws the grid itself, so the `image` and `png` packages
   stay out of the closure. The decoder was chosen against `rqrr` 0.11.0 for the fewer packages it adds. Together
   they add three packages to `Cargo.lock`: `qrcode`, `quircs` and `num-derive` (a procedural-macro package that
   `quircs` uses for its enums). The QR code is derived from the public text of the card (an account id and node
   addresses) and holds no key. None of the three is a cryptographic package, none has a build script, and none moves
   the version of a package that was already in the lock.

   The log filter of the client (`apps/client/src/logging.rs`, `docs/security/desktop-client.md` rules 32 and 33) adds
   two direct dependencies, `tracing` and `tracing-subscriber`, with the workspace entries that `pigeon-cli` takes. The
   client names `tracing-subscriber` in that one module and installs the subscriber over stderr with
   `tracing::subscriber::set_global_default`; it builds no `EnvFilter` and reads no environment variable for its
   levels. Both packages were in the lock already, so they add no package to `Cargo.lock`.
6. **What stays below the UI runtime is not a toolkit, and the client can call none of it.** These packages are in
   the closure of `pigeon-client` with the copy of item 5. None is on the toolkit list and none is a direct
   dependency of the client (`[crypto]`), so no client source can name one:

   | Package | Parent below `pigeon-client` | Why it stays |
   |---|---|---|
   | `sha2` 0.10.9 with `digest` 0.10.7 | `wry` | `wry` hashes a script for a content security policy on Android only (`target_os = "android"`). |
   | `rand` 0.7.3 and 0.8.8 with their `rand_core`, `rand_chacha`, `rand_hc`, `rand_pcg` and `getrandom` 0.1.16 and 0.2.17 | `phf_generator` 0.8.0, 0.10.0 and 0.11.3, below the HTML parser `kuchikiki` that `wry` uses on Android only (`target_os = "android"`) | Build-time generation of perfect-hash tables. They draw nothing at run time. |

   The UI runtime draws no random number at run time and holds no key: the copy has no socket to protect.
7. **Security advisories cover the patched copies too.** `cargo-deny` matches an advisory only against a package that
   comes from a registry, and Cargo gives a path package no source, so its run over the product graph passes over
   `vendor/yamux`, `vendor/libp2p-tls`, `vendor/libp2p-quic`, `vendor/libp2p-relay`, `vendor/dioxus-desktop`,
   `vendor/dioxus-interpreter-js` and `vendor/muda`. `vendor/released.json` names the crates.io release that each copy is made from, and `just deny` checks
   those releases in a run of its own, with the `[advisories]` section of `deny.toml` and without a network. The file is a
   `cargo metadata` document written by hand: it adds nothing to `Cargo.lock`, and the check downloads none of the seven
   crates. The recipe is red when a release has a published advisory (a vulnerability, unsound code or an unmaintained crate), when the
   version in the file differs from the manifest of the copy, and when a copy is missing from the file. An advisory
   names the release, not the copy, so a copy that already carries the fix is red as well until it moves to the fixed
   release. An `ignore` entry for a copy needs a policy file of its own for this run: in `deny.toml` it would match
   nothing in the product graph, and an unused entry fails there. The database is RustSec, as for every
   other package: this check does not see an advisory published only elsewhere (GitHub's database holds three for
   `yamux` releases before 0.13.10 that RustSec does not have). Those are looked for once per milestone, at its
   security review, and not in every change: `osv-scanner` compares the lock files, the patched copies included, with
   the database of osv.dev, which holds both lists (`docs/dev.md`, "Second list of known security holes: osv-scanner").
8. **The TLS provider of `libp2p`.** Every TCP and QUIC connection between Pigeon peers runs TLS 1.3 with one key
   exchange group, X25519MLKEM768. `aws-lc-rs` and `aws-lc-sys` provide it and run on every handshake; `ring` stays
   below `libp2p-tls`, `libp2p-quic`, `rcgen` and `rustls-webpki`. They leave when a `ring` or pure-Rust provider of
   `rustls` ships the group. `libp2p-tls` 0.7.0 has no setting for the groups, so `vendor/libp2p-tls` is that release
   with three changes: the group list holds X25519MLKEM768 alone, no key log is installed, and no session is kept to
   resume, because a ticket holds a certificate of up to 64 KiB that the peer chose (`PIGEON-PATCH.md`). No parameter,
   feature or environment variable brings another group, the key log or the tickets back.

   How it is tested. No crate outside `pigeon-crypto` names a TLS library, in tests too. The group list and the
   resumption settings of the two configuration functions, which TCP and QUIC share, and the group negotiated on a TCP connection are read through
   the `libp2p` facade. The peer without the hybrid group is `go-libp2p` with `GODEBUG=tlsmlkem=0`, over TCP and
   QUIC, as dialer and as listener; the same peer with its default groups connects, which shows that the group alone
   is refused (`e2e/flows/f35_hybrid_key_exchange`).
9. **The cipher of `pnet`.** `pigeon-node` alone turns on the `pnet` feature of `libp2p`, in its own manifest. It adds two
   packages to the lock, both pinned by version in `deny.toml`: `libp2p-pnet` 0.27.0, unmodified, and `salsa20` 0.11.0, the
   RustCrypto XSalsa20 it puts under every byte of a private connection. `salsa20` is pure Rust and stays below the `libp2p`
   facade, so it needs no exception. `libp2p-pnet` draws the nonce of each connection from `rand` and is therefore in the
   list of the parents of `rand` (ADR 0013 row 18). Cargo unifies features over the workspace, so a build of the whole
   workspace compiles `pnet` below the other users of `libp2p` too; none of them can hold a network key, which only
   `pigeon-node` opens.
10. **Hole punching.** `pigeon-node` alone turns on the `dcutr` feature of `libp2p`, in its own manifest. It adds one
    package to the lock, pinned by version in `deny.toml`: `libp2p-dcutr` 0.15.0, unmodified. It has no cryptography, no
    random numbers and no edge to a package that the lock did not have, so it needs no exception.

**Consequences.** Adding a native toolkit anywhere but under `pigeon-crypto` fails `just guards` until an
amendment adds an entry, reviewed as a security change. The feature-unification effect on `Cargo.lock` and the
follow-up is in section 13.3. The check reads `Cargo.lock` only, so it runs offline on
hand-written fixtures.

**The decision row** (the recorded exceptions):

| Topic | Decision |
|---|---|
| The UI runtime of the desktop client (section 6 items 5 and 6, section 7; 2026-12-05; built; it runs on Linux and macOS) | No toolkit exception for `pigeon-client`. Dioxus 0.7.10 enters through `dioxus` (`default-features = false`; `macro`, `html`, `signals`, `hooks`) and `dioxus-desktop` (`default-features = false`; `tokio_runtime`), both pinned exactly; `dioxus-desktop` is the copy `vendor/dioxus-desktop`, because the crates.io release brings `native-tls`, `ring`, `aws-lc-rs` and the `image` codecs behind no Cargo feature and sends every change of the page over a WebSocket on a loopback TCP listener. The copy removes code (no `image`, `infer`, `rfd`, `tray-icon`, `global-hotkey`, `webbrowser`, `dioxus-devtools`), denies navigation outside the app by default, and sends the changes of the page over the app's own custom protocol, so the client process opens no socket for its UI (no `tungstenite`, `rand` 0.9 or `subtle`). Two more copies with one change each: `vendor/dioxus-interpreter-js` wipes the buffers of the edit channel on reset (`vendor/dioxus-interpreter-js/PIGEON-PATCH.md`), and `vendor/muda` builds the macOS menu icon without `png`, so no codec is in the closure and there is no codec exception. The copy goes away when a Dioxus release puts those dependencies behind Cargo features and offers an edit transport without a listener |
| Crypto-library exceptions (section 6; 2026-10-23) | section 13.2 "only `crypto` depends on cryptographic libraries" has two recorded exceptions, nothing else: OpenSSL, vendored by `openssl-src` and linked by `openssl-sys`, below `rusqlite` with the feature `bundled-sqlcipher-vendored-openssl`, enabled by `pigeon-sqlcipher` alone (the `SQLCipher` backend of `pigeon-store`, section 14 item 1), for SQLCipher page encryption (no code of either crate calls OpenSSL directly; the SQLCipher and SQLite C sources come from the crate `sqlcipher-src` 420.0.0, which also carries libtomcrypt sources that the native build does not compile, and no new toolkit is linked; the `wasm32` SQLCipher route would compile libtomcrypt and is not built in v1); and the `libp2p` transport toolkits `ring` and `aws-lc-rs` / `aws-lc-sys`, accepted below the `libp2p` facade of `pigeon-node`, `pigeon-libp2p-client` and `pigeon-net`, which records what TLS over TCP and over QUIC pulls in under the existing facade rule (`ring` is not pure Rust; `aws-lc-rs` and `aws-lc-sys` stay as the only `X25519MLKEM768` provider and run on every handshake, section 6 item 8). The guard (`just guards`) walks the dependency closure of every crate but `pigeon-crypto` for cryptographic toolkits (`openssl*`, `boring*`, `aws-lc*`, `ring`, `wolfssl*`, `mbedtls*`, `botan*`, `nettle*`, `gnutls*`, `bssl*`, `s2n-tls*`, `pqcrypto*`, `oqs*`, `secp256k1-sys`, `blst`, `native-tls`, `libsodium-sys*`, `sodiumoxide`) and allows only the entries of an explicit allow-list (`tools/guards/crypto-exceptions.txt`) |
| Apple Security framework bindings (section 6; 2026-12-17) | `core-foundation` 0.9.4 and `core-foundation-sys` 0.8.7, and an `extern "C"` block of Security framework functions declared in the macOS leaf `pigeon-macos` (section 15), bind an operating-system service: they hold no algorithm of their own (the Security framework and `securityd` do the work), the class of `windows-sys` in the Win32 leaf (section 11). They are not cryptographic libraries under this section, and no toolkit pattern names them. They are allowed only in the macOS leaf, under `cfg(target_os = "macos")`, with exact pins; the leaf declares only the keychain functions that the design of the macOS T1 store lists and the three that check the signature of the running program (section 15, item 10), so no other Security function can be called, and it never derives, encrypts, signs or draws randomness. `security-framework-sys` is not used. The wrapper crate `security-framework` is banned for this use: it frees the password buffers it returns without wiping them (ADR 0008 section 2.7 rule 1) and compiles its TLS, random and key wrappers with no feature gate; the Secure Enclave route B, if chosen, lifts the ban in its own design |

## 7. The image codec crate `pigeon-image`

**Decision** (ADR 0017 section 2.8; its encoder choice,
ADR 0017 section 2.3, stays proposed until the image codec is built). A new leaf crate `pigeon-image` (`crates/image`): a
pure-Rust image codec that depends on no internal crate. Its only allowed dependant is `pigeon-core` (the edge
`core -> image`, allowed and built: `profile_record` of `core` uses the picture check); `core` will re-export what `sdk` must name, as it does for `Clock`. `node`, `net`, `crypto`, `proto` and
`platform` never reach it, so the node carries no codec; `store` reaches it only through the edge `store -> core` of
section 14, which adds no I/O because `image` is pure computation. The reasons, and why not `core`, `platform` or
`sdk`, are in ADR 0017 section 2.8. The two rows are in the section 3 table; the codec rule and its list are in section 13.3,
"The image codec crate". A second rule of the same script, `[transitive-codec]`, refuses the same
packages anywhere in the closure of a member other than `pigeon-image` (a member's own dependencies are walked, never
another member's), so a third-party crate cannot carry a codec into a crate that may not name one.

**No codec below the UI runtime of the desktop client (decided 2026-12-05; amended 2026-12-07).** The rule exists so
that no crate but `pigeon-image` decodes a picture that came from outside. The crates.io release of `dioxus-desktop`
0.7.10 breaks it twice: it depends on `image` 0.25.10 with its default codecs (to decode a window icon), and on
`muda` 0.17.2, the menu bar, which depends on `png` 0.17.16 on macOS behind no Cargo feature. The copy of section 6
item 5 removes `image` and the icon code. `muda` stays: on macOS the Edit menu is what makes the paste shortcut reach
a text field of the webview, and the client needs it for the recovery seed and the contact card. `muda` used `png` as
an encoder only (`platform_impl/macos/icon.rs` turned the RGBA pixels of a menu icon into PNG bytes for `NSImage`),
and the client gives the menu no icon. So `muda` is patched too (`vendor/muda`, through `[patch.crates-io]`; its
`PIGEON-PATCH.md` lists the change and the condition under which the copy goes away): the macOS icon is an empty
`NSImage` of the asked size, and `png` with its compression crates leaves `Cargo.lock`. `[transitive-codec]` keeps
its rule unchanged and reports nothing below `pigeon-client`; there is no codec exception and no allow-list for one.

## 8. Adding a crate, and the clippy ban list every member carries

Clippy reads the nearest `clippy.toml` only, so a crate that has no file of its own falls back to the root file
and is not subject to any ban. The ban list is therefore one file, `tools/guards/clippy-bans.toml`, and each
member's `clippy.toml` repeats the entries that reach it; `Rule::ClippyBans` compares them. The values are in section 13.3,
"The clippy ban list". The reasons:

- **`CLIPPY_CONF_DIR` is a closed list of exact lines, not a search for exports.** Clippy reads it from the
  environment, so a value from a shell, a setup script or a build file would lint a run against another
  `clippy.toml` and drop the ban list. A search for exports would miss a spelling; the list names the one line that
  is allowed.
- **File bans are a hand-written block**, so a deleted or misspelled entry in one member is residual row 6 of
  ADR 0029: review reads every edit of a `clippy.toml`.
- **The key-protection, device-key, root-key, seed and listing-grant rows are held by the compiler, and no member
  carries them.** The callees that only `pigeon-key-protection` may call take a `&KeyProtectionCharter` (section 13.3,
  Graph rule 17), the device signing key signs through a crate-private method, the root key leaves an unlock only
  through `Unlocked::into_parts` (which takes the charter), and a member provisions only a seed it can hold (ADR 0001
  section 2.5.1). A member that wants to call a charter callee needs the charter, and only the crates that have the edge can name
  it; `DeviceAuthKey::sign` is callable only inside `pigeon-crypto`. A member without the right fails to compile, so
  no `clippy.toml` block repeats the rule.
- **A crate that needs `unsafe` is not added by this list.** `unsafe_code` is `forbid` in every member and only
  the unsafe leaves `pigeon-win32` (section 11) and `pigeon-macos` (section 15) may lower it.

The crates added by the list so far are `pigeon-image` (section 7), `pigeon-win32` (section 11), `pigeon-new-device` (section 12), `pigeon-libp2p-client` (section 14 item 3; it carries the file-ban block), `pigeon-test-support` (section 9; a dev-only leaf with no ban), `pigeon-crypto-base` (section 13.3, "The crypto base crate"), `pigeon-node-charter` (section 13.3, Graph rule 12), `pigeon-store-charter` (section 13.3, Graph rule 13), `pigeon-directory-charter` (section 13.3, Graph rule 15), `pigeon-directory` (section 13.3, Graph rule 16), `pigeon-keys` (section 13.3, "The key adapter crate"; its own rows are the four clock rows) and `pigeon-crypto-primitives` (section 13.3, "The seed-derive crate"; no row of its own) and `pigeon-key-protection` (section 13.3, "The key protection crate") and `pigeon-key-protection-charter` (section 13.3, Graph rule 17).
`pigeon-fsio` (section 13.3, "The file and clock leaf crate") was added by the same list; its crate block bans the file calls it never makes.
`pigeon-secret-bus` (section 13.3, "The Secret Service bus leaf crate") was added by the same list; its crate block bans the bus connection calls it never makes and the file calls of the durability block of `platform`.
`pigeon-macos` (section 15) was added by the same list, as an unsafe leaf on the pattern of `pigeon-win32`; its crate block is the one of `pigeon-win32`.

## 9. Dev-only edges: the Argon2 group holder, the device signing key of `sdk` and the test helper crate

**Context.** A derivation of the password KDF at the production cost allocates a matrix of 256 MiB or more (ADR 0002 section 2.4.1), and `.config/nextest.toml` caps how many run at once with the nextest group `argon2-heavy`. The production
entry of `pigeon-crypto-primitives` (`password::argon2id`) fails a nextest test outside that group
(`crates/crypto-primitives/src/argon2_group.rs`). The check is compiled only under `cfg(test)` or the `test-support` feature of
`pigeon-crypto-primitives` (which the `test-support` feature of `pigeon-crypto` turns on), so a product build never carries it (`tools/dev/product-artifact-check.sh`). A test build of another
crate gets the check only when its own graph enables the feature: `cargo nextest run --workspace` unifies it from any
dev-dependency of the workspace, but `cargo nextest run -p <crate>` does not, and a crate whose `-p` run derives
without the check is an escape. `pigeon-sdk`, `pigeon-store` and `pigeon-node` already have a `crypto` edge and add
the feature in their `[dev-dependencies]`, and so does `pigeon-libp2p-client`. These crates cannot:

- `pigeon-cli` opens profiles (production Argon2id) in its tests through `sdk`, and section 13.2 gives it no `crypto`
  edge. The `test-support` feature of `sdk` forwards `pigeon-crypto/test-support`, but
  `tools/dev/nextest-groups-check.py` asks every package for an entry of its own (section 13.3), so the holder never
  depends on what `sdk` forwards.
- `pigeon-client` reaches `crypto` through `sdk`: the desktop start-up runs the generator check of `sdk`, so every
  test build of the client links `crypto`, and the holder would be compiled out of `-p pigeon-client` the same way.
- `pigeon-crypto` itself: its unit tests have `cfg(test)`, but its integration binaries (`tests/*.rs`) link the
  library without it.

The self edge of `pigeon-sdk` is of another kind: `sdk` has its own dev entry on `pigeon-crypto`, so the holder does
not need it. Its self dev-dependency compiles `Profile::device_key_for_test`, the one way for the integration tests of
`sdk` to reach the device signing key without a `SendPermit` (ADR 0027 section 2.4), `ProfileEnvironment::test_cost`
(ADR 0002 section 2.3), `ProfileEnvironment::without_key_store` and `ProfileEnvironment::with_real_key_store` (ADR 0008
section 2.13) and the module `test_support`, and no product build carries any of them.

The edge of `pigeon-libp2p-client` to `pigeon-store` carries no feature. The tests of `pigeon-libp2p-client` open the
databases of test profiles, so they name `pigeon-store`; its library must not, because the store opens key files and
holds mailbox keys. The edges of `pigeon-libp2p-client`, `pigeon-cli` and `pigeon-client` to `pigeon-sdk` with
`test-support` need no row: these crates may depend on `sdk` (section 3), and the rule `sdk-test-support` refuses the
feature outside `[dev-dependencies]`.

The edges to `pigeon-test-support` are of one more kind: `pigeon-test-support` is a leaf with no dependency that holds the thin wrappers of the
`std::fs` mutators and readers and of `std::process::Command::new` that tests need. A member bans those calls in its `clippy.toml`,
because its product code must never make them; its tests call them through this crate, whose own `clippy.toml` has no
such ban, so no test file of a member carries a lint suppression for them. Only the members that the table below lists may name it, each as a `[dev-dependencies]` entry with no feature. The crate names no
member, no cryptographic library and no `cfg`, so a test helper that needs a seed, a signature or a call into a member
stays in that member.

The self dev-dependency of `pigeon-secret-bus` compiles the call seam of the leaf (`call_seam`, the
hooks the Secret Service daemon tests plant before a call) into the tests of the leaf, and no product build carries it.

The self dev-dependency of `pigeon-store` compiles `sessions::plant_row_for_a_test` into the
integration binaries of the store, which plant session rows with no check of their bytes, and no product build carries it.

The edge from `pigeon-sqlcipher` to `pigeon-platform`, with `test-support`, exists because the unit tests of the backend
connect with a real database key of the password chain (no test constructor of a key type exists), and the unlock
environment of that chain takes the memory probe and the monotonic clock of `platform`. The library has no normal or
build edge to `platform` (section 3).

The self dev-dependency of `pigeon-crypto-primitives` compiles the group holder `argon2_group` and the test items of the layer (`Cost::test`, the test factor) into the integration binaries of the layer, which link the library without `cfg(test)`, and no product build carries it. `pigeon-crypto` forwards its own `test-support` feature to it, so the holder reaches every test build that links `crypto`.

The edge from `pigeon-keys` to `pigeon-crypto-primitives`, with no feature, exists because the unit and integration tests of the key adapter generate keys and sign, and a draw takes the aborting generator `AbortingRng` of the primitive layer, so the workspace holds one operating-system draw and the adapter holds none, not even a test one. The primitive layer depends on the adapter (section 3), so the edge closes a cycle that cargo accepts for a dev-dependency (only the `rand` traits cross it) and that no product build contains.

**Decision.** The dev-only edges are the rows of this table, each allowed only as a `[dev-dependencies]` entry whose features are exactly the one
of its row (`none`: no feature):

<!-- crate-graph-dev-only:begin -->
| Crate | Dev-dependency | Feature | Why |
|---|---|---|---|
| `pigeon-cli` | `pigeon-crypto` | `test-support` | Compiles the Argon2 group holder into every test build of `cli`, also `-p pigeon-cli`; its tests open profiles through `sdk`. |
| `pigeon-client` | `pigeon-crypto` | `test-support` | Compiles the Argon2 group holder into every test build of `client`, also `-p pigeon-client`; it reaches `crypto` through `sdk`. |
| `pigeon-crypto` | `pigeon-crypto` | `test-support` | Self dev-dependency: compiles the holder into the integration binaries of `crypto`, which link the library without `cfg(test)`; cargo resolves it to the same package. |
| `pigeon-crypto-primitives` | `pigeon-crypto-primitives` | `test-support` | Self dev-dependency: compiles the group holder `argon2_group` and the test items (`Cost::test`, the test factor) into the integration binaries of the primitive layer, which link the library without `cfg(test)`; cargo resolves it to the same package. `pigeon-crypto` forwards its own `test-support` feature to it. |
| `pigeon-key-protection` | `pigeon-key-protection` | `test-support` | Self dev-dependency: compiles the T1 store doubles and the lock held by nobody into the integration binaries of the crate, which link the library without `cfg(test)`; `pigeon-sdk` enables the same feature in its dev-dependency for its tests. |
| `pigeon-secret-bus` | `pigeon-secret-bus` | `test-support` | Self dev-dependency: compiles the call seam into the tests of the leaf, which test it without `cfg(test)`; cargo resolves it to the same package. |
| `pigeon-sdk` | `pigeon-sdk` | `test-support` | Self dev-dependency: compiles `Profile::device_key_for_test`, the one way to reach the device signing key from outside the crate, into the integration binaries of `sdk`, which link the library without `cfg(test)`; cargo resolves it to the same package. |
| `pigeon-store` | `pigeon-store` | `test-support` | Self dev-dependency: compiles `sessions::plant_row_for_a_test`, the writer of a session row with no check of its bytes, into the integration binaries of `store`, which link the library without `cfg(test)`; cargo resolves it to the same package. |
| `pigeon-sqlcipher` | `pigeon-platform` | `test-support` | The unit tests of the backend connect with a real database key of the password chain; its unlock environment takes the memory probe and the monotonic clock of `platform`, whose stepping test clock exists only under `test-support`. The library names no `platform` item. |
| `pigeon-keys` | `pigeon-crypto-primitives` | none | The tests generate keys and sign through the aborting generator `AbortingRng` of the primitive layer, the one operating-system draw of the workspace; the library never names it. The primitive layer depends on the adapter, so this closes a dev-dependency cycle, which cargo accepts. |
| `pigeon-libp2p-client` | `pigeon-store` | none | The integration tests open the databases of test profiles and plant mailbox rows; the library never names the store (ADR 0028 section 2.4). |
| `pigeon-client` | `pigeon-proto` | none | The tests publish real accounts to a directory in memory, a test double of the transport port of `sdk`, whose requests and answers are types of `proto`; the client never names the wire. |
| `pigeon-cli` | `pigeon-test-support` | none | The tests plant password files, snapshots and lock files in a temporary directory. |
| `pigeon-client` | `pigeon-test-support` | none | The tests read the client sources, the files a backend run leaves and the core-file limit of the process. |
| `pigeon-crypto` | `pigeon-test-support` | none | The compile-fail harness reads the error-code rule of the trybuild cases from the shared helper `trybuild::refused_error_lines`; the self-test tests start a child process with the planted fault. |
| `pigeon-directory` | `pigeon-test-support` | none | The compile-fail harness of the directory charter reads the same error-code rule from the shared helper. |
| `pigeon-fsio` | `pigeon-test-support` | none | The tests plant files, directories and modes in a temporary directory to show what each file call leaves. |
| `pigeon-key-protection` | `pigeon-test-support` | none | The tests plant, move and remove the files of a temporary profile. |
| `pigeon-libp2p-client` | `pigeon-test-support` | none | The device-revocation flow test copies the files of its temporary profiles. |
| `pigeon-platform` | `pigeon-test-support` | none | The unit tests plant files, directories, links and modes in a temporary directory and start a child process. |
| `pigeon-sdk` | `pigeon-test-support` | none | The unit tests plant, move and remove the files of a temporary profile. |
| `pigeon-sqlcipher` | `pigeon-test-support` | none | The tests plant, move and remove database files in a temporary directory. |
| `pigeon-store` | `pigeon-test-support` | none | The integration tests plant, move and remove the files of a temporary directory and start a system tool as an oracle. |
<!-- crate-graph-dev-only:end -->

The rules are in section 13.3, "Dev-only `test-support` edges". They are not product edges: they are not in
the section 3 table. Changing this table needs the same review as section 3,
and the sync test fails when only one side changes. The reasons for the other rules: `[direction]` accepts the
edge only with exactly its features, so a product build never carries `test-support`; and
`tools/dev/nextest-groups-check.py` requires the feature in every package whose graph reaches `pigeon-crypto`, so a
new crate cannot add tests that derive outside the holder.

## 10. Gate residuals

The attacker class of the guards, the eight residual rows outside the repository (host shell, Docker daemon, base images, image-build fetches, named volumes, an edit of a gate file, `--cap-lints` in the environment, the Forgejo gate executor) and the date each was accepted are in [ADR 0029](0029-gate-residuals.md). This ADR holds the crate graph only.

## 11. The Win32 leaf `pigeon-win32`

**Context.** The Windows half of the product is written and linted but not admitted yet (the target refusal of section 13.5 refuses every native target but Linux until the platform milestone MPLAT). Five things on Windows need a Win32 call that no safe wrapper in the
dependency tree covers: the owner-only check of the profile files (a DACL, set at creation and read at check; ADR 0008 section 2.10), hidden console input (`ReadConsoleW` into a wiped buffer; the console echo cannot be turned off
through `std`), crash-dump control (Windows Error Reporting, ADR 0001 section 2.7.2 invariant 4), the memory probe of the
password KDF (`GlobalMemoryStatusEx`, ADR 0002 section 2.5.1) and the durable rename of the power-loss rule. Each needs raw
pointers or handles, and the workspace sets `unsafe_code = "forbid"`, which no `allow` can lower. The decision is one leaf crate that holds every such call. Rejected: safe wrappers only (they do not reach the
DACL or WER calls) and a scoped exception inside `platform` (it would put `unsafe` in a crate that has much
more code and every other platform `cfg`).

**Decision.** The values are in section 13.3, "The Win32 leaf". Items 1 to 4 below are items 1 to 4 there, item 5 is
items 5 and 6 there, item 6 is item 7 there and item 7 is item 8 there. Item 8 is part of item 5 there.

1. **One crate, `pigeon-win32`, in `crates/win32`.** A leaf with one dependent, `pigeon-platform`. The two rows of
   the section 3 table carry the edge, so a second dependent fails `[direction]`. `platform` stays a leaf of the
   product graph, and `crypto -> platform` stays acyclic because `win32` depends on nothing internal.
2. **Safe typed functions only.** The unsafe part is behind a typed boundary and the portable half is tested on
   Linux in CI.
3. **The one secret-bearing call** is `ConsoleInput::read`, into a fixed-capacity buffer that has no `Debug`,
   `Display`, `Clone` or `Serialize` and zeroizes on `clear`, on drop and on a failed read. Nothing else in the
   crate touches a secret and nothing in it is a cryptographic primitive.
4. **The five functions** (durable rename, owner-only access, console input, crash-dump control, memory status) and
   what each does are in section 13.3, "The Win32 leaf", item 4. The rename is three steps (flush the source, move with write-through, flush the
   moved file), so the new name never points at data that is still only in the cache; its flag set is the one of
   the power-loss rule.
5. **`unsafe_code` stays `forbid` in every member but the unsafe leaves (`pigeon-win32`, `pigeon-macos`,
   section 15), held by the compiler and one manifest rule.** `rustc` refuses an `allow(unsafe_code)` under
   `forbid` (error E0453), so no source edit in another member can open an `unsafe` block; the manifest rule closes the one gap, a member that does not inherit the workspace table. Flags from
   outside the manifests were probed: only `--cap-lints` lifts the `forbid`, through every variable that carries
   rustc flags, so the build files that can carry the cap are gate paths and the compiler oracle refuses the cap
   in the environment of the build (rows 6 and 7 of ADR 0029). The levels, the variables, the tests and the
   holders are written once, in section 13.3, "The Win32 leaf", item 6.
6. **Every `windows-sys` function is an `unsafe` foreign call**, so the binding surface of the leaf is held by what
   holds every `unsafe` block: the call compiles only inside the leaf, `clippy` forces one documented operation per
   block, a security review reads every block in the change that adds it, and the leaf manifests are gate paths.
7. **Platform `cfg` in the unsafe leaves.** The Windows half exists only under `cfg(windows)` (and the macOS half
   of `pigeon-macos` only under `cfg(target_os = "macos")`), so `Rule::PlatformCfg` exempts both unsafe leaves
   like `pigeon-platform` and scans every other member.
8. **Recorded exception: two planted generators in test trees.** Section 13.3, "The Win32 leaf", item 5.

**Consequences.**

- Review holds what no guard reads: section 13.3, "The Win32 leaf", item 9, and the two files of item 5.
- Today a Linux CI run proves the portable half, and the `clippy` rows for `x86_64-pc-windows-msvc` type-check and lint the Windows half, tests included, without running it. Running the Windows tests on a real Windows runner comes with the platform milestone MPLAT.

**Source.** The Win32 documentation of
`MoveFileExW`, `FlushFileBuffers`, `ReadConsoleW`, `SetConsoleMode`, `GlobalMemoryStatusEx`, `SetErrorMode`,
`SetUnhandledExceptionFilter`, `WerSetFlags`, `GetNamedSecurityInfoW`, `SetNamedSecurityInfoW` and
`ConvertStringSecurityDescriptorToSecurityDescriptorW`; the declarations of `windows-sys` 0.61.2; rustc error index
E0453.

## 12. The new-device linking crate `pigeon-new-device`

**Context.** **The new device holds the account's secrets in memory only until it is activated** (ADR 0025 section 2.8.5 and ADR 0025 section 10); the existing device writes the
store. A source scan cannot hold that, because it cannot see a wrapper type that reaches the disk; a crate boundary can, and the compiler enforces it.

**Decision.**

1. **One crate, `pigeon-new-device` (`crates/new-device`, library `pigeon_new_device`).** It holds the new-device state
   machine of ADR 0025 sections 2.8.3 to 2.8.5: accept the provisioning, wait for the confirmation of the account number,
   send the one reply, wait for the `DeviceList` that lists the device, wipe on every other exit.
2. **Edges** (the four rows of section 3). Out: `crypto` (keys, bundle types, `Clock`, `MonotonicClock`), `proto` (the
   wire types of `/pigeon/mailbox/1` and `/pigeon/directory/0` that the connector port names, the directory layer being
   in `proto` like the mailbox one) and `core` (padding, envelope and account derivation that both sides of the
   linking share). It has no edge to `net`: `libp2p` is not a dependency of the crate, so it opens no connection, and
   the codecs that carry the wire types stay in `net`. In: `sdk` only, so `node`, which reaches
   neither `core` nor `sdk`, never reaches it, and `client`, `cli` and `sdk-node` reach it through `sdk`. **Never
   `pigeon-store` and never `pigeon-platform`, in any dependency kind, `[dev-dependencies]` included.** `store` holds
   the database and profile types; `platform` holds every disk adapter (key files, the profile lock, the data
   directory, the keystore). A crate that cannot name them cannot open a profile, and `[direction]` fails
   `just guards` on either edge. The crate reaches `platform` below `crypto`, as `core` does, and cannot name
   it (decision 5 of section 2).
3. **Ports.** Every effect on the world outside the process is a trait the crate defines and `pigeon-sdk` implements;
   The code fixes the names, this ADR fixes the rule and the three kinds. (a) The node connection: the mailbox and
   directory requests of the linking (today `LinkingConnector` and `LinkingNode` in `crates/sdk/src/port.rs`). (b) The
   draft: `DeviceDraft` (the profile, the root key, the device key and the mailbox keys of a device that is not
   active), which `pigeon-sdk` implements in memory (`MemoryDrafter`) and whose activation writes the store; the crate
   only asks for the keys, uses them for the reply and orders the erase. The seed and the `DeviceDrafter` that derives
   the draft from it stay in `pigeon-sdk` (decision 4): the port the crate defines takes no seed. (c) The clocks, as the
   `Clock` and the sealed `MonotonicClock` of `pigeon-crypto`, injected. The reason for ports and not for the types
   themselves: each edge above is exactly what a port signature needs, and nothing it does not need is nameable.
4. **No file and no process, by a clippy block with no row.** `crates/new-device/clippy.toml` carries below its marker
   one block of hand entries: every function of `std::fs`, the five functions of `std::os::unix::fs` (`symlink`,
   `chown`, `lchown`, `fchown`, `chroot`) and the file-system methods of `std::path::Path` (`exists`, `metadata`,
   `read_dir`, `canonicalize` and the rest) in `disallowed-methods`; the types of `std::fs` (`File`, `OpenOptions`,
   `DirBuilder`, `ReadDir`, `DirEntry`, `Metadata`, `Permissions`, `FileType`, `FileTimes`) and `std::process::Command`
   and `Child` in `disallowed-types`. The lint runs on every target of the crate, tests included. **The seed stays in
   the sdk**: the same `disallowed-types` array bans
   `pigeon_crypto::seed::Seed`, so the crate names no `Seed` type, in no field, parameter or item, private ones
   included. The reason is the type system: a `pub` trait method that takes a `&Seed` (a `SeedDerive`) would let any
   crate that names `pigeon-new-device`, an out-of-workspace Rust front end included, where `[direction]` does not
   run, write an implementation and receive the plain account seed, against ADR 0025 section 10 (a front end never holds it).
   `ProvisionedSeed`, `DeviceDrafter` and `MemoryDrafter` stay in `pigeon-sdk` with their `pub(crate)` seed getters; the
   crate holds the seed only as an opaque sdk type behind a port whose methods take no seed, and the accept step
   (`BoundProvisioning::take_seed`) stays in `pigeon-sdk`. The seed is held by types, not by clippy rows: `Account::seed` is `pub(crate)` in `pigeon-core`, the account writes its own seed into a provisioning (`Account::provision_seed_into`), the profile opens its sealed seed into a new account for each use (`Vault::stored_account`) and the seed of a received provisioning leaves `pigeon-crypto` only through `BoundProvisioning::take_seed` (ADR 0001 section 2.5.1). The `sdk` block bans only `Seed::provision_into`, with no call site. **There is no suppression**: the root manifest forbids both lints, so an
   `expect(clippy::disallowed_methods)` or `expect(clippy::disallowed_types)` anywhere in the crate is refused by the compiler
   (E0453). A test that must read a file does not belong in this crate: it runs in `pigeon-sdk`
   (decision 6). The list is hand-written. Each entry, the `Seed` entry included (the fixture names the stub of `pigeon-crypto`), has a planted use
   in `tools/guards/fixtures/clippy-bans/workspace/new-device` and fires exactly once there
   (`every_new_device_row_fires_exactly_once_on_its_planted_use`). The same file carries a second hand block, the
   clock rule block of `pigeon-sdk` (section 4 item 6): the wait of the
   new device (ADR 0025 section 2.8.5) lives in this crate and is a `MonotonicClock` read, so `Instant`, the tokio
   timers and `std::thread::sleep` are banned here too.
5. **The surfaces that need no entry, and why.** `tokio::fs` and `tokio::process`: the features `fs` and `process` of
   `tokio` are denied for every member by `deny.toml` (`tools/guards/tests/deny_tokio_fs_ban.rs` runs both), so the paths do not exist in any build, and a clippy entry for a
   path that does not exist forbids nothing (it warns, and `-D warnings` does not fail on the warning).
   `std::os::windows::fs`: it exists only under `cfg(windows)`, and only `platform`, `win32` and `fsio` may carry a platform
   `cfg` (`Rule::PlatformCfg`), so this crate has no code that could name it.
6. **Tests that need the clock doubles live in `pigeon-sdk`.** `ManualClock` and `ManualMonotonicClock` are in
   `pigeon-platform` behind its `test-support` feature, which also exports the key-file mode helpers and the data
   directory helpers. A dev edge to `platform` would hand a test of this crate the whole disk adapter, and the
   fixture `bad-new-device-edges` plants exactly that edge. The unit tests of the state machine that need no clock are in this crate; the tests that need a clock double run in `pigeon-sdk` against the public API of this crate, as the
   sdk already has the dev edge. `pigeon-crypto` with `test-support` is the one dev edge, because every package that
   reaches `crypto` has to carry it (section 9).

**Alternatives rejected.**

- **A deny list of disk words in the source scan**: every new wrapper type is a new word, and
  a scan cannot see a type that wraps the disk.
- **The new-device state machine stays in `pigeon-sdk`, with a clippy ban on `Profile` and the store types**: the
  ban would be a list of what the crate must not name, where the crate boundary is a list of what it may.
- **`pigeon-platform` as a dev edge for the clock doubles**: see decision 6.

**Consequences.**

- Section 13 lists the new crate and its rules: 13.1 (the crate list), 13.2 (the dependency rules), 13.3 ("Graph",
  items 3, 5 and 6, and the new crate) and the row "Internal crate graph" of 13.5, because the values of this ADR live
  there.
- **Held by review, not by a mechanism.** The external dependencies of `crates/new-device/Cargo.toml`: a third-party
  crate that opens files itself (`tempfile`, `rustix`) is not a `std::fs` path and no entry names it. The expected external dependencies are `thiserror`, `tokio`, `tracing` and `zeroize`;
  any other is a security decision, read in the diff of the manifest.
- Changing section 3 or this section needs the same review as any amendment of the table; the sync test
  (`tools/guards/tests/adr_graph.rs`) fails when the table and `ALLOWED_EDGES` of `metadata_check.py` differ.

**Source.** The `fs` feature ban of `tokio` in `deny.toml`; the clippy documentation of `disallowed_methods` and `disallowed_types`, checked by the
fixture tests of `tools/guards/tests/clippy_bans.rs` on the pinned toolchain; the case "new-device names no store and no platform, and only sdk names it" of
`tools/guards/tests/metadata_check.rs`.

## 13. Values: the crate list, the dependency rules and the decision rows

The values and rules that sections 1 to 12 give the reasons for: the crate list (13.1), the dependency rules (13.2), the values and rules of the crate graph (13.3), the `sdk` and `cli` crates (13.4) and the decision rows about the crate graph (13.5), and the module notes of three `platform` files (13.6). `just guards` checks 13.3; the tables of sections 3 and 9 are the ones that `tools/guards/tests/adr_graph.rs` reads. What the workspace does not build yet is marked "Not built yet".

### 13.1 Structure

```
Cargo.toml                 workspace
rust-toolchain.toml        pinned Rust version
justfile                   `just ci` = the same as CI
crates/
  proto      network types in protobuf (prost), versioned; shared between node and client
  crypto     facade over the key adapter `keys` and the KDF/AEAD crates (OpenMLS is not a dependency yet: communities are not built); with `keys` and `crypto-primitives`, the ONLY crates with cryptographic dependencies
  keys       the key adapter: the ONLY crate with an edge to libsignal; its public API names Pigeon types only, and only `crypto` depends on it (section 13.3)
  crypto-primitives  the primitive layer: the seed derive, the object key of a history object, the record keys of the store, the password key, the wrap keys and the factor, the draw and hedged derivation of every random value (`random`) and the node key blocks of the operator key, the node secret and the node hedge key (`node_keys`), one purpose-typed function each; only `crypto` depends on it (section 13.3)
  crypto-base  the locked block of the secret types, `DeviceId`, `ACCOUNT_ID_LEN`, their error and the test-only `work_count`, below `crypto`; no cryptographic library (section 13.3)
  store      encrypted local storage behind the record backend trait (ADR 0028 section 2.1); the record tags and the record-set sum of ADR 0002 section 2.12 stay in `Database`, above the trait; SQLCipher is the one backend, a second backend is a crate of its own
  net        the libp2p codecs of the two node protocols and the byte budget (the wire layers are in proto)
  core       account, device, network and sync logic as pure rules over values: no I/O and no ports (ADR 0028 section 2.4)
  platform   per-platform adapters: keystore, key files, data directory, clocks and timer, locked memory. With its leaves `win32`, `macos`, `fsio` and `secret-bus`, the ONLY place with platform cfg
  win32      the one crate with Win32 `unsafe` calls, behind safe typed functions; a leaf, `platform` is its only dependent (section 11)
  macos      the one crate with macOS `unsafe` calls (the Keychain of the T1 adapter, the check of the program's own signature, the extended ACLs, the preferred languages), behind safe typed functions; a leaf, `platform` is its only dependent (section 15)
  fsio       the raw file and clock calls of `platform` behind purpose-typed functions; a leaf, `platform` is its only dependent (section 13.3)
  secret-bus the checked D-Bus connection of the Secret Service adapter of `platform`, Linux only; a leaf, `platform` is its only dependent (section 13.3)
  image      pure-Rust image codec; built: the received simple-lossy-WebP check and decode, not built yet: PNG and JPEG decode and the encoders (ADR 0017 sections 2.2 and 2.3); depends on no internal crate
  node-charter  the `NodeCharter` argument of the challenge nonce draw (ADR 0013 row 12) and the first argument of every node key function of `crypto` (`node_keys`); a leaf, only `crypto` and `node` depend on it
  store-charter the `StoreCharter` argument of the raw constructors of the stored sets (ADR 0011 section 2.6.7); a leaf, only `crypto` and `store` depend on it
  directory-charter the `DirectoryCharter` argument of the constructor of a fetched device list (ADR 0011 section 2.6.5); a leaf, only `crypto` and `directory` depend on it
  key-protection-charter the `KeyProtectionCharter` argument of the key protection callees of `crypto`, `store` and `platform`; a leaf, only those three and `key-protection` depend on it, and only `key-protection` makes one in a product build
  directory  the one fetch of a device list for rule R3, the only maker of a fetched list; only `sdk` depends on it (section 13.3)
  key-protection the key protection of a profile: set-up, unlock, change and clean-up of its key files, and the handle that keeps the root key; only `sdk` depends on it (section 13.3)
  new-device the new-device side of device linking: a port-driven state machine, no edge to `store` or `platform`, no file or process access (section 12)
  sdk        stable public API + event stream; owns the ports that the node adapters implement (ADR 0028 section 2.4)
  libp2p-client  the libp2p adapters of the ports of sdk; a composition root depends on it (ADR 0028 section 2.4)
  sdk-node   napi-rs binding → npm package for bots
  cli        headless client / bot runner
  node       the node: libp2p, swarms, mailboxes, governance, administration, serves the web client (feature)
  test-support  dev-only leaf: file and process helpers for the tests of other members (section 9); no product edge names it
apps/
  client     Dioxus UI (desktop + web with the same code)
e2e/         harness: N nodes + N clients in containers; flows.yaml lists the user flows, each with its e2e test
docs/
  architecture/  how-it-works, the flow map and the redirect index of the old spec headings
  adr/       architecture decision records
```

Not built yet, in this listing: the web adapter of `store` (the page-encrypted SQLite adapter over OPFS, `sqlite-wasm-rs` `sahpool`, is ADR 0005 gate G4); the
OpenMLS part of `crypto` (the communities); the PNG and JPEG decoders and the encoders of `image`; the node discovery and selection (`net` holds the `libp2p` codecs of
`/pigeon/directory/0` and `/pigeon/mailbox/1` and the byte budget; their wire layers are in `proto`); the swarms, the governance, the administration and the serving of
the web client of `node` (it is the public-network mailbox node, and its manifest has no feature for the web); the
`napi-rs` binding of `sdk-node` (an empty skeleton); the web build of `client` (its desktop UI is built, with the first-run
set-up, the contacts and the chats). Every crate and folder of the listing exists.

### 13.2 Dependency rules (checked in CI)

- `crypto` ← `core` ← `sdk` ← {`client`, `cli`, `sdk-node`}.
- `node` depends on `proto`, `crypto` and `net`, never on `core` or `sdk`. It may also depend on `platform` (process hardening, ADR 0001 section 2.7.2 item 4; decision 3 of section 2) and on the leaf `node-charter` (section 13.3, Graph rule 12).
- `crypto` may depend on `platform` (the `Clock` trait, the `Timer` port and `MaybeSend`, which live in `pigeon_platform` and are re-exported by `crypto`; the locked-memory port for secret buffers of ADR 0001 section 2.7.1 rule 11 reaches `crypto` through `crypto-base`, whose one internal edge is `platform`). `platform` is a leaf of the product graph apart from `win32`, `fsio`, `secret-bus` (below) and `key-protection-charter` (Graph rule 17): its only internal dependencies are these four leaves, and it never derives, encrypts or signs. The full allowed crate graph is the table of section 3.
- `core` may also depend on `image` (ADR 0017 section 2.8; section 7). `image` is a leaf: it depends on no internal crate, does pure computation on bytes, and only `core` may have an edge to it (`profile_record` uses the picture check), so the node carries no codec. Only `image` may depend directly on an image-codec library (`image-webp`, `zenwebp`, `png`, `zune-*`, …); the guard checks it.
- `store` may also depend on the leaf `store-charter` (section 13.3, Graph rule 13), as `crypto` may.
- `crypto`, `platform`, `store` and `key-protection` may depend on the leaf `key-protection-charter` (section 13.3, Graph rule 17); only `key-protection` enables its feature `mint` on a normal edge.
- `crypto` may also depend on the leaf `directory-charter` (section 13.3, Graph rule 15), and `sdk` on the seam crate `directory` (rule 16), which depends on `crypto` and `directory-charter` only.
- `store` may depend on `core` (ADR 0028 section 2.6): `core` makes the verdicts that a record writer of `store` takes in place of the facts, and no other crate can make them. `core` never depends on `store`. The edge is built; what holds it is in section 14 item 2.
- `sdk` owns the ports of the node connections (ADR 0028 section 2.4). Their libp2p adapters live in `libp2p-client`, which depends on `sdk`, `core`, `crypto`, `proto`, `net` and `platform`; only a composition root (`cli`, and `client` and `sdk-node` when they wire a node) depends on it. `sdk` has no direct dependency on `libp2p` and no edge to `net`.
- `new-device` holds the new-device side of device linking (section 12): `crypto` ← `core` ← `new-device` ← `sdk`. Its direct edges are `crypto`, `proto` (the wire types of both client-to-node protocols) and `core`, never `net`, `store` or `platform`, in any dependency kind, and only `sdk` depends on it. It reaches the disk only through ports that `sdk` implements: its clippy configuration bans the `std::fs`, `std::os::unix::fs` and `std::process::Command` surface and the file-system methods of `std::path::Path`, with no row that excuses a use. It also carries the clock rule block of `sdk`, so the wait of the new device is measured on the injected `MonotonicClock` only and never on `Instant` or a tokio timer (section 4 item 6).
- `key-protection` holds the root key of a profile behind `RootKeyHandle` (section 13.3, "The key protection crate"). Its direct edges are `core`, `crypto`, `proto`, `platform`, `store` and the leaf `key-protection-charter` (Graph rule 17), and only `sdk` depends on it, in every dependency kind (`ALLOWED_EDGES` and the `[[bans.deny]]` row `pigeon-key-protection:*` of `deny.toml`).
- `win32` is the one crate that holds Win32 `unsafe` calls (section 11): the Windows owner-only access check, console input into a caller-owned wiped buffer, crash-dump control, the memory probe and the durable rename. It exposes safe typed functions only, depends on no internal crate, and only `platform` depends on it. `macos` is the one crate that holds macOS `unsafe` calls (section 15), on the same terms. `unsafe_code` is `forbid` in the workspace lints and in every member but `win32` and `macos`, where it is `deny`; `rustc` refuses an `allow(unsafe_code)` under `forbid` (error E0453), and the guard refuses a lints table of its own in any other member. Platform `cfg` may appear in `platform`, in `win32`, in `macos`, in `fsio` and in `secret-bus` only.
- No crate outside `crypto`, `keys` and `crypto-primitives` may depend on cryptographic libraries (`libsignal-*`, `openmls*`, `aes*`, `ed25519*`, `x25519*`, `argon2`, `hkdf`, `sha2`, `ring`, etc.), only `keys` may depend on the libsignal packages (section 13.3, "The key adapter crate") and `crypto-primitives` names `hkdf`, `hmac` and `sha2` alone (section 13.3, "The seed-derive crate").
- In `apps/client` no `#[cfg(target_arch…)]` or `#[cfg(target_os…)]` is allowed. Platform differences go in `platform`.
- `sdk-node` and the UI only translate types. They contain no protocol logic.

### 13.3 Crate graph: the values and rules

The values and rules of this ADR follow; sections 1 to 12 hold the reasons. The allowed internal edges are the two tables of section 3 (product edges) and section 9 (dev-only edges); `tools/guards/tests/adr_graph.rs` fails when a table and `ALLOWED_EDGES` or `DEV_ONLY_EDGES` of `tools/guards/metadata_check.py` differ. `just guards` checks every rule below. Changing a table needs an amendment of this ADR and a review of the graph change.

**Graph.**

1. Every dependency kind counts (normal, build, dev). Any internal edge not in the table fails `just guards` (`[direction]`).
2. The graph is acyclic (every crate's closure excludes itself), dev edges included.
3. `proto` is a leaf. `platform` is a leaf of the product graph apart from its edges to `win32`, `macos`, `fsio`, `secret-bus` and `key-protection-charter`, which are leaves. `crypto-base` has one edge, to `platform` (the locked-allocation port), and only `crypto`, `keys` and `crypto-primitives` have an edge to it. `crypto`, `crypto-base`, `keys`, `crypto-primitives`, `proto`, `platform`, `win32`, `macos`, `image` and `net` reach neither `core` nor `sdk`; `store` reaches `core` only through rule 10 and never reaches `sdk`.
4. `win32`, `macos`, `fsio` and `secret-bus` are leaves and only `platform` has an edge to any of them. `crypto-base`, `keys`, `crypto`, `store`, `node`, `sdk`, `libp2p-client`, `client` and `cli` reach them through `platform` and cannot name them; `net` depends on `proto` only and does not reach them.
5. `node`'s closure contains none of `core`, `sdk` and `new-device`.
6. `core` has no direct edge to `store`, `net` or `platform`, and its closure contains neither `store` nor `net`. Its direct edges are `crypto` and `proto`, and `image` is the third (the picture check of `profile_record`); it reaches `platform` only through `crypto`, so it gets the clock through the `pigeon_crypto::clock::Clock` re-export. `core` does no I/O: the ports and their adapters are outside `core` (ADR 0028 section 2.4).
7. `image` is a leaf and only `core` may have an edge to it; the edge exists, so the closure of every crate that reaches `core` contains it and no other closure does: `new-device`, `sdk` and the crates above `sdk` do, and so does `store`, through the edge of rule 10; `node`'s does not: a node carries no codec.
8. `platform` never derives, encrypts or signs: the rule that only `crypto` uses cryptographic libraries (`[crypto]`) applies to it too.
9. `new-device` has no direct edge to `store` or `platform` and its closure contains no `store`; it reaches `platform` only through `crypto` and cannot name it. Only `sdk` has an edge to it.
10. `store` may depend on `core`, besides `crypto`, `proto` and `platform` (ADR 0028 section 2.6). `core` never reaches `store`, so the graph stays acyclic, and the closure of `store` then contains `core`, `crypto`, `image`, `platform` and `proto` (`image`, since `core` depends on it). The edge is built; its row, fixtures and tests are listed in section 14 item 2.
11. `libp2p-client` (ADR 0028 section 2.4) may depend on `sdk`, `core`, `crypto`, `proto`, `net` and `platform`. Only a composition root depends on it (`cli`, and `client` and `sdk-node` when they wire a node); `sdk` has no edge to it, and it carries the file-ban block of the clippy ban list. `store` is a dev-only edge of it (section 9).
12. `node-charter` is a leaf with no dependency, feature or build script, and only `crypto` and `node` have an edge to it, in any dependency kind (`ALLOWED_EDGES` and the `[[bans.deny]]` row of `deny.toml` whose wrappers are those two crates). It holds `NodeCharter`: a private field, no derive and no trait impl, one constructor `NodeCharter::mint`. `random::node_challenge_nonce` takes a `&NodeCharter`, so a crate without the edge can neither name the charter nor call the draw (ADR 0013 row 12, section 3.8 rule 4). The same charter is the first argument of every function of `pigeon_crypto::node_keys` that draws, builds, seals or opens a node key (the operator key, the node secret, the identity seed, the node hedge key; ADR 0031 section 5.1), so only `node` reaches them. The node compile-fail cases hold only the absence of `Clone`, `Copy` and `Default`; a `From` or `TryFrom` impl or a new public item inside the leaf is held by the folder entry `crates/node-charter/` of `.forgejo/gate-paths.txt`, which makes every edit of the leaf a gate change. No public item of `crypto` returns, holds or re-exports the charter (`crates/crypto/public_items.txt`).
13. `store-charter` is a leaf with no dependency, feature or build script, and only `crypto` and `store` have an edge to it, in any dependency kind (`ALLOWED_EDGES` and the `[[bans.deny]]` row of `deny.toml` whose wrappers are those two crates). It holds `StoreCharter`: a private field, no derive and no trait impl, one constructor `StoreCharter::mint`, and no `std` or `alloc`. `StoredRevocations::from_store` and `StoredReloadState::from_store` take a `&StoreCharter`, so a crate without the edge can neither name the charter nor make a stored set from raw values: the SDK, the client and the node read and rebuild the lists through the types only (ADR 0011 section 2.6.7). A new public item inside the leaf is held by the folder entry `crates/store-charter/` of `.forgejo/gate-paths.txt`. No public item of `crypto` returns, holds or re-exports the charter (`crates/crypto/public_items.txt`).
13. `keys` depends on `crypto-base` alone among the members, and only `crypto` has an edge to it, in any dependency kind (`ALLOWED_EDGES` and the `[[bans.deny]]` row `pigeon-keys:*` of `deny.toml` whose one wrapper is `pigeon-crypto`), so no other crate can build a key from bytes or read a private key. It is the only crate with an edge to libsignal ("The key adapter crate").
14. `crypto-primitives` depends on `crypto-base`, `keys` and `platform` among the members, and only `crypto` has an edge to it, in any dependency kind (`ALLOWED_EDGES` and the `[[bans.deny]]` row `pigeon-crypto-primitives:*` of `deny.toml` whose one wrapper is `pigeon-crypto`), so no other crate can derive a key from the seed, a password key or a wrap key. It has no other internal edge, one feature (`test-support`, dev-only, ADR 0004 section 9) and no platform `cfg` ("The primitive layer crate").
15. `directory-charter` is a leaf with no dependency, feature or build script, and only `crypto` and `directory` have an edge to it, in any dependency kind (`ALLOWED_EDGES` and the `[[bans.deny]]` row of `deny.toml` whose wrappers are those two crates). It holds `DirectoryCharter`: a private field, no derive and no trait impl, one constructor `DirectoryCharter::mint`, and no `std` or `alloc`. `FetchedDeviceList::from_node` takes a `&DirectoryCharter`, so a crate without the edge can neither name the charter nor make a fetched list from raw bytes (ADR 0011 section 2.6.5). A new public item inside the leaf is held by the folder entry `crates/directory-charter/` of `.forgejo/gate-paths.txt`. No public item of `crypto` returns, holds or re-exports the charter (`crates/crypto/public_items.txt`).
16. `directory` depends on `crypto` and `directory-charter` among the members, and only `sdk` has an edge to it, in any dependency kind (`ALLOWED_EDGES` and the `[[bans.deny]]` row of `deny.toml` whose wrapper is `pigeon-sdk`). It holds the port `DeviceListSource` and `fetch_for_r3`, which makes the one `DirectoryCharter` outside the tests of the leaf and of `crypto`; the transport, the directory client and every permit stay in `sdk` (ADR 0011 section 2.6.5, ADR 0027 sections 2.2 and 2.4).
17. `key-protection-charter` is a leaf with no dependency and no build script; its one feature, `mint`, makes the constructor `KeyProtectionCharter::mint`, and without it the charter cannot be made at all. Only `crypto`, `platform`, `store` and `key-protection` have an edge to it (`ALLOWED_EDGES` and the `[[bans.deny]]` row `pigeon-key-protection-charter:*` of `deny.toml`, whose wrappers are those four crates). It holds `KeyProtectionCharter`: a private field, no derive and no trait impl, and no `std` or `alloc`. The functions that create, unlock or re-wrap a root key (`create_password_only`, `create_password_only_with_seed`, `unlock_password_only`, `change_password`, `create_with_factor`, `unlock_with_factor`, `change_password_with_factor`, `create_with_os_keychain`, `rewrap_onto_os_keychain`, `create_with_new_hardware_key`, `rewrap_onto_new_hardware_key`, `ExistingRootKeyT1Wrap::into_attempt`), `Unlocked::into_parts`, the key file items of `store` that edit the attempt list or the key files of a profile (`record_attempt`, `create_t1`, `create_staging_database_for_attempt`, `clean_up_attempts`, `remove_anyway`, `remove_anyway_preview`, `RemoveAnywayConfirmation::confirmed_by_the_user`, `change_kind`, `change_kind_to_t1`, `create`, `replace_root_key`) and `os_keychain_source` of `platform` take a `&KeyProtectionCharter` as their last argument; each is a thin wrapper over a crate-private twin that the code and the unit tests of its own crate call, except `change_kind_to_t1`, which forwards the charter to `ExistingRootKeyT1Wrap::into_attempt`. Only `key-protection` enables `mint` on a normal edge, and it lends the charter to no other crate. `crypto` and `store` enable it in `[dev-dependencies]` for their integration tests; `platform` takes no `mint` edge of any kind, and `tools/dev/product-member-check.sh` builds each of the four alone, so a `mint` in the product build of `crypto`, `platform` or `store` fails to compile. The T1 store that `sdk` and `key-protection` pass around is `T1Store` of `key-protection`, which makes its source from the charter and offers no other constructor in a product build. A new public item inside the leaf is held by the folder entry `crates/key-protection-charter/` of `.forgejo/gate-paths.txt`.

**The `Clock` trait.**

1. The trait is `fn now(&self) -> SystemTime`, `Send + Sync`. It lives in `crates/platform/src/clock.rs` with `SystemClock`, which implements it. `crates/crypto/src/clock.rs` holds `pub use pigeon_platform::clock::Clock;` in place of the trait, and `crates/crypto/Cargo.toml` depends on `pigeon-platform`. `crates/crypto/public_items.txt` lists the re-export.
2. `SystemClock` reads `pigeon_fsio::clock::system_time`, which on native calls `SystemTime::now`, the only place that reads the wall clock (`crates/fsio/clippy.toml` has no row for it; `crates/crypto/clippy.toml` and `crates/keys/clippy.toml` ban `SystemTime::now`, and the other members are held by review). In the browser it uses the `js` `Date` under `cfg(target_arch = "wasm32")`. `platform` gains no internal dependency but its leaves.
3. `epoch_millis` and `crypto`'s internal `FixedClock` stay in `crypto`. The fixed-clock test double for other callers lives in `platform`.
4. `pigeon-crypto` is never added to `crates/platform/Cargo.toml`, not even under `[dev-dependencies]`: `just guards` fails (fixture `bad-platform-edges`). Tests that need both live in `crypto`.
5. The timer port: `Timer` and `timeout` live in `crates/platform/src/timer.rs`; `TokioTimer` is native, under the feature `tokio-timer` of `pigeon-platform`, and only `sdk` and `libp2p-client` may enable it (only they do; `sdk`, `new-device` and `libp2p-client` call no `tokio::time` and no `std::thread::sleep`, held by the clock rule rows of their `clippy.toml`, section 4 items 5 and 6); `MaybeSend` and `MaybeSync` live in `crates/platform/src/maybe_send.rs` (`Send` and `Sync` natively, every type on `wasm32`), and `Timer` is `MaybeSend + MaybeSync`, so a browser timer need not be either. `crates/crypto/src/clock.rs` re-exports `Timer`, `TimerSleep`, `Elapsed`, `timeout` and `MaybeSend`, not `TokioTimer`; `crates/crypto/public_items.txt` lists the re-exports. The reasons are in section 4 item 5.

**Cryptographic toolkits below other crates (ADR 0004 section 6).**

1. The only cryptographic libraries allowed in the dependency closure of a crate other than `pigeon-crypto` are two groups:
   - OpenSSL, as built by `openssl-src` and linked by `openssl-sys`, below `rusqlite` with the feature `bundled-sqlcipher-vendored-openssl`, enabled by `pigeon-sqlcipher` alone; `pigeon-store` reaches it only through `pigeon-sqlcipher` and names no `SQLite` or OpenSSL item. It is SQLCipher page encryption of the database at rest (ADR 0001 section 2.7.2), not a protocol primitive of Pigeon Swarm.
   - The `libp2p` transport toolkits, `ring` and `aws-lc-rs` / `aws-lc-sys`, below the `libp2p` facade of `pigeon-node`, `pigeon-libp2p-client` and `pigeon-net`. They reach `node`, `libp2p-client` and `net` only: `cli` gets them through `libp2p-client`, and the walk does not enter another member. `aws-lc-rs` stays in the tree: it is the only `X25519MLKEM768` provider of `rustls` and runs on every TCP and QUIC handshake (section 6 item 8).
2. No crate named `openssl*` (or any other entry of `CRYPTO_PATTERNS`) is a direct dependency of `pigeon-sqlcipher`, of `pigeon-store` or of any crate but `pigeon-crypto` (`[crypto]`). The workspace lint `unsafe_code = "forbid"` blocks hand-written FFI to libcrypto. The database key reaches SQLCipher only through `pigeon-crypto` (`DatabaseKey::with_sqlcipher_key_statement`, ADR 0002 section 2.1.1), as a `PRAGMA key` statement.
3. `[transitive-crypto]` walks the resolved graph of `Cargo.lock` from every workspace member except `pigeon-crypto` (never into another member, which is walked on its own) and refuses a package of `TRANSITIVE_CRYPTO_PATTERNS`, reporting the path that reaches it: `openssl*`, `boring*`, `aws-lc*`, `ring`, `wolfssl*`, `mbedtls*`, `botan*`, `nettle*`, `gnutls*`, `bssl*`, `s2n-tls*`, `pqcrypto*`, `oqs*`, `secp256k1-sys`, `blst`, `native-tls`, `libsodium-sys*`, `sodiumoxide`. Each is also in `CRYPTO_PATTERNS` (a test checks it). The RustCrypto crates and the Rust TLS stack (`sha2`, `rustls`, …) are not on the list: the facade rule accepts them and they are not a second native implementation.
4. The allow-list is `tools/guards/crypto-exceptions.txt`, one line per member, gateway and feature: `pigeon-sqlcipher` / `rusqlite` / `bundled-sqlcipher-vendored-openssl` (`openssl-src`, `openssl-sys`), and `pigeon-node`, `pigeon-libp2p-client` and `pigeon-net` / `libp2p` / `tls` (`ring`, `aws-lc-rs`, `aws-lc-sys`) and `quic` (`aws-lc-rs`, `aws-lc-sys`). An entry excuses its packages only below its gateway, the crates.io package that the member's own lock entry names (a git or path package with the same name is not the gateway); the same packages reached any other way are reported. Several entries may share a gateway (two members on `libp2p`): a package is excused when any entry of a gateway on its path lists it.
5. The lock is unified over the whole workspace, so it cannot say which crate enabled a feature. A second check closes that: a member with no entry of its own for a gateway and feature that enables the feature on the gateway, in a dependency entry or in its `[features]` table (`<key>/<feature>` and `<key>?/<feature>`), is a violation.
6. A malformed entry, an entry for a crate, dependency, feature or package the workspace does not have, a feature the member enables only as a dev or build dependency, a gateway that is not a crates.io package, a package not reached below the gateway from the entry's own member (a stale entry) or a duplicate stops the guard with an error (exit 2), never a pass. A missing file is an empty list.
7. Adding a native toolkit anywhere but under `pigeon-crypto` fails `just guards` until an amendment of this ADR adds an entry, reviewed as a security change.
8. `Cargo.lock` is feature-unified: `pigeon-node` lists `rusqlite` (feature `bundled`) directly, and the lock shows OpenSSL below it too, because `sqlcipher` enables SQLCipher in the same workspace. `cargo build --workspace` therefore builds one `libsqlite3-sys` with SQLCipher for both crates, while `cargo build -p pigeon-node` does not. The guard does not decide it. Features enabled per member through another dependency's features and the `links` key of the native crates are follow-ups as well. The check reads `Cargo.lock` only (no registry access), so it runs offline.

**The image codec crate (ADR 0004 section 7).** `pigeon-image` (`crates/image`) is a pure-Rust image codec that depends on no internal crate; its only allowed dependant is `pigeon-core`, which will re-export what `sdk` must name, as it does for `Clock`. Built: `pigeon-core` depends on it and its `profile_record` module runs the received-picture check on the thumbnails of a `Profile`. Not built: `DisplayPng` does not exist, so the re-export has nothing to carry; the edge is in the table of section 3 and in `ALLOWED_EDGES` of `metadata_check.py` and checked by `[direction]`. `node`, `net`, `crypto`, `proto` and `platform` never reach it; `store` reaches it only through the edge of rule 10 (ADR 0028 section 2.6), which adds no I/O because `image` is pure computation. `[codec-dependency]` of `metadata_check.py` refuses the codec packages of `CODEC_PATTERNS` (`tools/guards/metadata_check.py`; the list is ADR 0017 section 2.8) as direct dependencies of every crate but `pigeon-image`, in every dependency kind, matched on the real package: a rename (`package = "png"` under another key) is refused too. The `deny.toml` skip of `miniz_oxide` is ADR 0017 section 2.8.

**The crypto base crate (ADR 0004 section 3).** `pigeon-crypto-base` (`crates/crypto-base`) holds the items that the key adapter `pigeon-keys` and the rest of `crypto` both need: `secret::Secret` (the locked block of every secret type: `Secret<[u8; N]>` holds the handle `pigeon_platform::locked_memory::LockedBytes<N>`, ADR 0001 sections 2.6.1 and 2.7.1 rule 11; the block trait is sealed to byte arrays, no function returns or lends the handle; no `Debug`, `Display`, `Clone` or `Serialize`, filled only in place), `device::DeviceId`, `account::ACCOUNT_ID_LEN`, `error::BaseError` and, behind its `test-support` feature, `work_count` (the operation counts of the constant-work tests; the feature is reached only through the `test-support` features of `pigeon-crypto` and `pigeon-keys`). It may hold plain types and constants with no cryptographic act: its normal, dev and build dependencies name no cryptographic library (`[crypto]`), no `rand`, `rand_core` or `getrandom` (`deny.toml`) and no member but `platform`, for the locked-allocation port (`[direction]`; it names nothing else of `platform` and has no platform `cfg`, a review point); `crypto` and `keys` are its only dependants, in every dependency kind (`[direction]` and the `[[bans.deny]]` row of `deny.toml` whose wrappers are `pigeon-crypto` and `pigeon-keys`), so no other crate can name `Secret`. `crypto` keeps the public paths `pigeon_crypto::device::DeviceId`, `pigeon_crypto::error::BaseError`, `pigeon_crypto::account::ACCOUNT_ID_LEN` and `pigeon_crypto::work_count` as re-exports listed in `public_items.txt`, so the error of a re-exported constructor stays nameable above `crypto`; it names `Secret` in no public item, and turns `BaseError` into `CryptoError` with one function that lists every variant (`CryptoError::from_base`, behind `From<BaseError>` and the `const` constructor `device::from_number`, which a crate above `crypto` calls to build a `DeviceId` with `CryptoError`; a new variant is a compile error there, never `CryptoError::Internal`). Controls: `tools/guards/tests/metadata_check.rs` (`the_test_support_and_crypto_base_crates_name_no_cryptographic_library`), `tools/guards/tests/support/metadata_check_units.py` (`test_each_closed_crate_has_exactly_its_listed_edges_and_dependants`: the one edge of the base crate is `pigeon-platform`, and `pigeon-keys` and `pigeon-crypto` are its only dependants), `tools/guards/tests/deny_dependency_policy.rs` (`a_listed_parent_passes_and_any_other_parent_fails_for_every_wrapped_crate`, a second parent planted) and `tools/guards/tests/adr_graph.rs` (`a_missing_or_extra_edge_makes_the_graphs_differ`, a `core` row planted in this table).

**The key adapter crate (ADR 0004 section 3).** `pigeon-keys` (`crates/keys`) is the only crate with an edge to the five libsignal packages (`libsignal-protocol`, `libsignal-core`, `libsignal-account-keys`, `signal-crypto`, `spqr`), and `crypto` reaches libsignal only through it. The `[[bans.deny]]` rows of `deny.toml` and `fuzz/deny.toml` name, for each of the five, exactly its parents in the lock, with `pigeon-keys` the one member wrapper (`libsignal-core` and `spqr` have no member parent), and a row `pigeon-keys:*` whose one wrapper is `pigeon-crypto`; `[key-adapter]` of `metadata_check.py` refuses a libsignal dependency of any other member, in every dependency kind and under a rename. A `libsignal` path in `crypto` therefore does not resolve (E0432, E0433), and the compile-fail cases of `crates/crypto/tests/ui/boundary/` hold it (`secret_types_ui.rs`). The rules of its API, stated in the module documentation of `crates/keys/src/lib.rs`:

- R1: every public function takes and returns Pigeon types only. Key bytes enter through the canonical parsers (exact length, type byte, canonical encoding, re-serialization equal to the input), never straight into a libsignal decoder. The constructors of the curve private key and of the wrap key take a `Secret<[u8; 32]>` by value, never a bare array or a slice, so no unwiped copy of the key bytes stays with the caller.
- R2: no libsignal item is public. Every newtype keeps its field private and no public type implements a libsignal trait; `unnameable_types`, `private_interfaces` and `private_bounds` are `forbid` in its own lints table, which otherwise repeats the workspace table, together with `clippy::pub_use`; no libsignal dependency carries `public = true` and the library has no doctest (`metadata_check.py` refuses both).
- R3: a leaf adapter, not a protocol layer. Session, prekey, framing and seed policy stay in `crypto`. The rules that read libsignal state are fixed inside the adapter with no trait a caller implements: the session floor of the record store (ADR 0012 section 10.5), the account rule of the identity store, and the floor-checked stores that the decrypt takes. The history and record AEAD takes the purpose key types `ObjectKey` and `WrapKey`, never raw bytes.

The identity keys `IdentityPrivateKey` and `IdentityPublicKey` stay in `crypto` (`crates/crypto/src/identity.rs`), as wrappers of the adapter's curve keys: a re-export would carry every public method of the adapter's keys. The `test-support` feature of the adapter holds the helpers that the tests of `crypto` need to compare with libsignal; only the dev-dependency of `crypto` turns it on (`crates/crypto/tests/it/history_padded.rs`). Its `clippy.toml` repeats the shared entries of its closure and carries, below the marker, the four clock rows of `crypto`; the libsignal entries of the clippy ban list are gone, since only the adapter can name libsignal. Controls: `tools/guards/tests/deny_dependency_policy.rs`, `tools/guards/tests/metadata_check.rs` (`the_key_adapter_keeps_the_workspace_lints_plus_the_api_forbids_and_no_doctest`, `a_public_libsignal_dependency_of_the_adapter_is_refused_in_every_table_and_spelling`), the closed-leaf row of `tools/guards/tests/support/metadata_check_units.py`, `tools/guards/tests/clippy_bans.rs` (`every_key_adapter_clock_row_fires_on_its_planted_use`), the host rows `just public-api-keys` and `just public-api-keys-plants` (`tools/refactor/public-api.sh --keys`, a host step of the gate job: the `cargo public-api` listings and the messages of `exported_private_dependencies` on host and wasm32 against the reviewed files of `crates/keys/tests/public-api/`, each planted exposure red), whose files `crates/keys/tests/public_api.rs` holds to the rule, `crates/keys/tests/it/keys_digest.rs` (every file rustc reads for the library, from its dep-info files, lies in the crate and matches the reviewed digest) and `crates/crypto/tests/doctest_boundary.rs` (a doctest of `crypto` that names a libsignal item does not compile, E0433).

**The primitive layer crate (ADR 0004 section 3).** `pigeon-crypto-primitives` (`crates/crypto-primitives`) holds the HKDF of the seed (ADR 0001 section 2.3) behind one function per purpose in its one public module `seed`: `identity_key`, `identity_pq` and `history_root_v1`, each taking `&[u8; 64]` and returning a type of its own (`IdentityKeySeed`, `IdentityPqSeed`, `HistoryRoot`) that holds a `Secret<[u8; 32]>`; the two identity seeds leave it through `into_secret(self)`, by value, consumed in one expression of `crypto`, and `HistoryRoot` has no byte exit: `HistoryRoot::object_key(&[u8; 35])` expands the object key of a parsed header (ADR 0019 section 2.3) from the locked block straight into the `ObjectKey` of the adapter. The labels, the absent salt and the length are private constants of the crate, so a second caller can only recompute the same value: no public function takes a label, a salt rule, a cost or a length, and no public item names a hash, MAC or KDF type. Beyond the seed derive it holds six more modules. `password`: `pw_key(&[u8], &[u8; 16], Cost)` is the one Argon2id call of the product that sees a password (ADR 0002 section 2.4), and `known_answer()` takes no argument and gives the fixed output of the start-up self-test (ADR 0001 section 2.15); a `Cost` is made only by `Cost::product`, which checks the window of section 2.3, so no function takes a cost number; the result is a `PwKey` with no byte exit. `unlock`: `password_and_factor`, `factor_only` and `password_only` take the `PwKey` and the `Factor` and return the `WrapKey` of the key adapter; the three labels and the expander are private. `factor`: `derive` takes the sealed `FactorSource`, the `KeyLocator` and the typed `HardwareInput`, refuses an input of another shape than the kind's before the adapter is asked, checks the raw output and makes the `Factor` with HKDF; `of_t1_value` does the same for a drawn T1 value. `local_protection`: `record_keys(&[u8; 32])` expands the tag key and the record-set key of a database key (ADR 0002 section 2.12) into `RecordKeys`, whose `tag`, `verify`, `add` and `remove` make and check the tag of a record and fold it into the sum; the element of a tag never leaves the module, and the keys have no byte exit. `random`: the aborting draw path `fill`, the health check of the generator and the hedged derivation `hedge` of ADR 0013 sections 3.2, 3.6 and 3.7; the operating-system generator is named in two bodies of that module and nowhere else of the workspace, and no public function takes `R`, a domain label or an output length that the domain does not fix. `node_keys`: `OperatorKey`, `NodeSecret` and `NodeHedgeKey`, each a locked block with no byte exit; the operator key seals and opens the 60-byte body of a sealed node key file under AES-256-GCM (its AES key and its hedge key are made inside each call and never returned), and a new node secret or identity seed leaves the module only sealed, under a nonce hedged over its plaintext and the AAD (ADR 0013 rows 37 to 40); the slot, the file header and the AAD are built in `crypto`, whose `node_keys` functions all take the `NodeCharter` first. The `test-support` feature adds `Cost::test`, `Factor::from_test_bytes`, `Factor::test_bytes` and `HistoryRoot::test_bytes` and the group check `argon2_group` (section 9). Its internal edges are `crypto-base` (for `Secret`), `keys` (for `WrapKey` and `ObjectKey`) and `platform` (for the factor port); `crypto` is its only dependant, in every dependency kind, and `keys` its only other, as a dev-dependency for the aborting test generator (`[direction]`, the `[[bans.deny]]` row `pigeon-crypto-primitives:*` of `deny.toml` whose wrappers are `pigeon-crypto`, `pigeon-keys` and the crate itself, and the closed row of `metadata_check_units.py`); of the cryptographic libraries it names `argon2`, `hkdf`, `hmac` (for the `zeroize` feature of the inner HMAC state, ADR 0001 rule 10), `sha2` and `subtle` alone, and `rand` (as `rand09`) for the operating-system draw `random::fill` and the generator traits (the `rand` row of `deny.toml` lists it beside `crypto` and `keys`); it names no `rand_core` or `getrandom` itself (`API_LEAVES` of `metadata_check.py`; the `argon2` row of `deny.toml` lists it as the one member parent), and its lints table is the one of the key adapter (the workspace table plus the API forbids and `clippy::pub_use`). Its surface equals `crates/crypto-primitives/public_items.txt`, read by the inventory of `crypto` (`crates/crypto/tests/it/primitives_surface.rs`): every function parameter is one of a closed set of shapes, each allowed in the named functions only (the receiver, the 64 seed bytes, the 35 header bytes, the 32 database key bytes, the name, sequence number, value, tag and sum of a record, the password bytes, the 16-byte salt, a `Cost`, a `PwKey`, a `Factor` and the factor port types), and no public path of `crypto` resolves into this crate or into `hkdf`, `hmac`, `sha2`, `digest`, `argon2`, `password_hash` or `blake2`. The compile-fail cases `seed_*` of `crates/crypto/tests/ui/boundary/` hold the purpose types (no label, one input length, no crossed outputs, no field, byte getter, `Clone`, `Debug`, `Default` or struct expression), with their twins in `tests/ui/pass/seed_purpose_twins.rs`; the cases `argon2_*`, `password_key_*`, `cost_*`, `unlock_*` and `factor_*` hold the password key, the wrap keys and the factor the same way, with their twins in `tests/ui/pass/password_chain_purpose_twins.rs`; the cases `history_*` and `record_keys_*` hold the object key and the record keys the same way, with their twins in `tests/ui/pass/storage_keys_purpose_twins.rs`. A second `Hkdf` site in the crate changes a gate path (`.forgejo/gate-paths.txt`), so it is a reviewed diff.

**The key protection crate (ADR 0004 section 3, ADR 0028 sections 2.5.5 and 2.5.8).** `pigeon-key-protection` (`crates/key-protection`) holds the code that decides how the root key of a profile is protected and the only holder of the root key itself: the set-up, unlock, change, clean-up and removal of the key files, the creation and the open of a profile up to its database, the held single-open lock (`HeldLock`) and the keys of the draft of a new device. The root key lives behind `RootKeyHandle`, which has no `Clone`, `Debug`, `Display`, `Serialize`, accessor or public constructor and zeroizes on drop; its operations seal and open the records that the root key protects (private prekeys, received write grants, own mailboxes, the device state and the stored seed) and never return or lend the key. `pigeon-sdk` is its only dependent, so no `sdk` module can obtain or hold a `RootKey`: the compile-fail tests of both crates hold it, and `crates/key-protection/public_items.txt` lists every public item, none of which names the root key. The crate re-exports no item of a lower crate, and its `test-support` feature (the T1 store doubles and the lock held by nobody) is enabled from `[dev-dependencies]` only.

**The file and clock leaf crate (ADR 0004 section 3).** `pigeon-fsio` (`crates/fsio`) holds the raw file and clock calls of `platform` behind functions whose argument types carry the policy, so no member needs a lint suppression for them: `clock::system_time` (the one read of the system clock; `Date.now()` on `wasm32`), `owner_only` (the exclusive create with mode `0600`, which mints the `NewFile` that alone may remove that file or become a `SyncedTemporary`; the restriction of a file to `0600` and of a directory to `0700`; no mode argument but the test-only `set_mode_for_a_test`; `NewFile::write_sync_and_keep` sets mode `0600` on the new file by `restrict_to_owner`, writes, syncs the file and its directory and keeps the file at its own name, and removes it on any failure (the operator key file, ADR 0031 section 5.1 rule 3)), `barrier` (the four commits of a file of the durability barrier of ADR 0008 section 2.10, `replace` and `link_new` taking a `SyncedTemporary` by value, and two commits of a new folder: `name_folder` syncs every file of a complete folder and the folder, renames it and syncs the directory that holds it, and `keep_folder` syncs the directory that holds a folder that was just made; the node reaches the two only as `name_complete_folder` and `keep_new_folder` of `pigeon_platform::data_dir`, for the stores of a private network; every single step is crate-private), `lock` (the sidecar `<db>.lock`, and the sidecar `node.lock` inside the data directory, opened without following a link and not inherited by a child process (ADR 0031 section 5.3 rule 1); both owner-only and never truncated, and a `LockSidecar` locks once into a `HeldSidecar`), `key_file` (the read-only open of a node key file with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, whose `OpenedKeyFile` reads its `KeyFileFacts` from `fstat` of that descriptor and reads into a caller's buffer or up to a caller's cap; `KeyFileFacts` is a plain value, not a token) and, on unix, `data_dir` (the create with mode `0700`, the open without following a link, and the mode set again only through the `CreatedDir` of the create, which holds the descriptor that the create opened right after it, so the mode is set on no descriptor a caller opened; a swap of the path between the create and that open is excluded by the parent that `platform` checked before, which only root and the node's user can change). On Linux and Android there is also `core_filter`: `exclude_own_memory()` writes 0 to `/proc/self/coredump_filter`, with the path and the value fixed in the module and no argument, so no caller can write another file of `/proc` or widen the filter (ADR 0001 section 2.12); on other targets the module does not exist. Off unix every file function answers `Unsupported` before any call, `key_file` and the data directory sidecar included. Every token has private fields and no `Clone`, `Copy`, `Default`, `Serialize` or `Display`, and its `Debug` shows no path. The rules that bind a call to the profile lock stay in `platform` (`KeyFileTarget`, `StagingPromotion`), whose crate-private paths reach this crate. Its only dependent is `platform`, in every dependency kind (`ALLOWED_EDGES`, held by the `Graph` control `test_each_closed_crate_has_exactly_its_listed_edges_and_dependants` of `tools/guards/tests/support/metadata_check_units.py`, and the `[[bans.deny]]` row of `deny.toml` whose one wrapper is `pigeon-platform`), which re-exports none of its items; its public API is recorded in `crates/fsio/public-api.txt`, which the review of the gate path compares with the output of `tools/refactor/public-api.sh pigeon-fsio`, and the whole crate is a gate path (`.forgejo/gate-paths.txt`). It may carry platform `cfg` and target-specific dependencies (`rustix` with `fs` on unix, `js-sys` on `wasm32`), names no member and no cryptographic library, and its `test-support` feature is turned on only by the `test-support` feature of `platform` and by the dev-dependency of `platform` for its own tests (rule `platform-test-support` of `tools/guards`, and `just product`). Its `clippy.toml` bans every file call of the durability block of `platform` that it does not make, but `std::os::unix::fs::symlink`, which only its test-support `test_files::symlink` makes; it carries no `SystemTime::now` row (section 4 item 2). Its `test-support` feature adds `test_files`, the link and the raw open that the tests of `platform` call, so no test file of another crate needs a lint suppression. The compile-fail cases of the tokens are `crates/fsio/tests/purpose_types_ui.rs`.

**The Secret Service bus leaf crate (ADR 0004 section 3).** `pigeon-secret-bus` (`crates/secret-bus`) holds the bus layer of the Secret Service adapter of `platform` (ADR 0008 section 2.7, "The bus"), so no member needs a lint suppression to open a D-Bus connection or to send on it: the bus address (`BusEnvironment`: every entry a local socket, else none is opened), the peer check (`open_checked_stream` reads the effective uid and the overflow uid itself and mints a `CheckedBusStream` only after the uid of the peer is checked, before any byte is sent), the one opener `run_on_bus` (it spends the `CheckedBusStream` by value, runs the operation on a scoped worker with `OPERATION_DEADLINE`, and builds the connection with the call bound `CALL_BOUND` in a private function, so a `Bus` exists only there), the owner pin of `Bus::call` (no destination parameter: the first reply pins its sender) and the first call with its race repeat (`call_first`, `FirstCall`). `BusError` holds a D-Bus error name, never its description or body; `platform` turns it into its own failure table with one `From` that lists every variant. The public API names no zbus item that opens, holds or sends on a connection and no socket item, and re-exports nothing of `zbus`, `nix` or `rustix`; `zbus::Message` is the reply of a call. `CheckedBusStream` has a private field and no `Clone`, `Copy`, `Default`, `Serialize`, `Display`, conversion to or from a socket or descriptor access; the compile-fail cases are `crates/secret-bus/tests/checked_stream_ui.rs`. The whole crate is `cfg(target_os = "linux")`, so it is empty on every other target; it may carry platform `cfg` and target-specific dependencies (`zbus`, `nix`, `rustix` with `net`, `serde`, on Linux), names no member and no cryptographic library, and its `test-support` feature (the call seam of the daemon tests, `PAC_MARKERS` entry `call_seam`) is turned on only by its own dev-dependency and by the dev-dependency of `platform`. Its only dependent is `platform`, in every dependency kind (`ALLOWED_EDGES`, held by the `Graph` control `test_each_closed_crate_has_exactly_its_listed_edges_and_dependants` of `tools/guards/tests/support/metadata_check_units.py`, and the `[[bans.deny]]` row of `deny.toml` whose one wrapper is `pigeon-platform`), which re-exports none of its items, and the whole crate is a gate path (`.forgejo/gate-paths.txt`). Its `clippy.toml` bans every bus connection call of the Secret Service block of `platform` but the two it makes (`zbus::connection::Builder::unix_stream`, `zbus::connection::Connection::call_method`), the five peer-credential calls that build a pid (it reads the peer uid through `nix` `getsockopt` of `PeerCredentials`), and the file calls of the durability block of `platform`, with no suppression site; `platform` bans all of them, those two included, with no suppression site.

**The new-device crate (ADR 0004 section 12).** `pigeon-new-device` (`crates/new-device`) holds the state machine of the new side of device linking (ADR 0025 sections 2.8.3 to 2.8.5). It takes `crypto`, `proto` and `core`, has no edge to `net`, `store` or `platform`, so the invariant "the new device holds the account's secrets in memory only until it is activated" is structural: the crate can name no database, key file or profile type, and `[direction]` fails `just guards` on such an edge in any dependency kind, `[dev-dependencies]` included. What it needs from the outside it takes as ports that `sdk` implements: the node connection, the in-memory draft of the device (the activation that writes the store stays in `sdk`), and the injected clocks. Its clippy configuration carries a block that bans every function of `std::fs`, the five functions of `std::os::unix::fs`, the file-system methods of `std::path::Path`, the types of `std::fs` and `std::process::Command` and `Child`, and no suppression can silence them (the root manifest forbids both lints); the `fs` and `process` features of `tokio` are denied by `deny.toml`.

**The clippy ban list (ADR 0004 section 8).**

1. The ban list is one file, `tools/guards/clippy-bans.toml` (one `[[ban]]` per path: `kind`, `package`, `reason`, `source`). Each member's `clippy.toml` repeats the entries that reach it: those whose package (and version prefix) is in the member's resolved closure in `Cargo.lock`, above a marker line. Entries only that crate may carry go below the marker.
2. `Rule::ClippyBans` fails on a missing, changed, extra or reordered shared entry, on `allow-invalid`, on a missing root key or marker, on a member without its own file, on a `.clippy.toml`, on `CLIPPY_CONF_DIR` in a build file (item 3), on a list entry that is a type alias (kind `type-alias`), starts with a Cargo rename key or names an unlocked package, and on a locked version of a pinned package that is not in `REVIEWED_PINS` (`tools/guards/src/lockfile/pins.rs`; ADR 0012 section 10.7 condition 10).
3. `tools/guards/tests/clippy_bans.rs` proves that clippy resolves each path: clippy runs on `tools/guards/fixtures/clippy-bans/` (one planted use per entry, a build script and the never-spelled targets) and each entry is reported exactly once; on the repository, every "does not refer to a reachable ..." warning must be a `[[unreachable]]` row of the list, because `-D warnings` exits 0 on it.
4. `CLIPPY_CONF_DIR` is a closed list of exact lines, not a search for exports. Per file, one line that names it is allowed, compared after trimming spaces, tabs and carriage returns: `unexport CLIPPY_CONF_DIR` in the `justfile`, and the line is required. Any other line that names the variable fails, a comment and the same line in another file included. The rule reads the `justfile`, `dev`, both `Dockerfile`s, `.env`, `.envrc`, `Makefile`, every file of `.cargo/` and `.config/`, and every non-Rust file under `tools/` except the directories `fixtures`, `target` and `node_modules`. `tools/dev/clippy-conf-dir-selftest.sh`, which has to spell the variable to prove the line takes effect, is the one other file allowed to: it is accepted only while the SHA-256 of its bytes is the reviewed digest in `tools/guards/src/clippybans/member/conf_dir.rs`, so an edit, or a copy at another path, fails until the digest is changed in a reviewed change. The self-test, with a fake `cargo`, shows that every clippy stage and recipe runs without the variable, over every `justfile` recipe that runs clippy (a new recipe that starts clippy is counted there). The nested `cargo clippy` runs of Rust tests remove the variable from the child environment (`crates/crypto/tests/clippy_disallowed.rs`, `crates/keys/tests/it/keys_digest.rs`, `tools/guards/tests/clippy_bans.rs`, and `tools/guards/tests/workspace_lints.rs`, `lint_gates.rs` and `unsafe_leaf_lints.rs`, which share `tools/guards/tests/support/clippy_cargo.rs` and run its test over `Command::get_envs` each). A name built by concatenation or indirection is not found by the text; the self-test is the only proof for the entries it knows.
5. File bans: below the marker of the `disallowed-methods` array, each member carries a hand-written block between the lines `# ---- file bans: begin` and `# ---- file bans: end ----`. It bans the `std::fs` and `std::os::unix::fs` mutators (20 paths), the minting and mutators of `pigeon_platform::profile_lock::ProfileLock` and `pigeon_platform::key_files` (10 paths) and `pigeon_store::database::Database::create`, so a file of a profile is written only through `pigeon-store` and `pigeon-platform`. A new member with `pigeon-sdk` or `pigeon-platform` in its closure carries the block. `tokio::fs` is kept out by the `[[bans.features]]` row of `deny.toml` instead of by entries. No guard compares the members with one another (residual row 6 of ADR 0029); `tools/guards/tests/clippy_bans.rs` holds the paths of the block (the cases `each_file_ban_fires_exactly_once_in_the_fixture` and `every_spelling_of_a_file_mutator_is_reported`) and the real-workspace test holds that each path resolves in a member whose closure loads its crate (a path of a crate the member does not load is silent until the dependency arrives). In `pigeon-platform`, `pigeon-store` and `pigeon-sqlcipher` the block runs from `# ---- durability barrier file bans: begin` to `# ---- durability barrier file bans: end ----` (below the marker) and bans the same 20 `std` paths, plus `std::process::Command::new`; `pigeon-platform` also bans the `rustix::fs` mutators, and `pigeon-sqlcipher` the `SQLite` openers it never calls, `rusqlite::Connection::{open, open_with_flags_and_vfs, open_in_memory_with_flags, open_in_memory_with_flags_and_vfs}` (`pigeon-store` has no `rusqlite` edge). No site is allowed to silence a ban: the root manifest forbids both lints, so no `allow` or `expect` can open one. The three driver calls of `pigeon-sqlcipher` (`open_with_flags`, `open_in_memory` and `set_limit`) stand only in its private module `limited`, whose two openers set `SQLITE_LIMIT_ATTACHED` to 0 before any SQL, so no SQL text attaches or vacuums into a file (section 14 item 1). Status of the members (read from the member files on 2026-11-24): the block of `pigeon-cli`, `pigeon-client`, `pigeon-core`, `pigeon-sdk` and `pigeon-sdk-node` holds the 20 `std` paths, the 10 platform paths and `Database::create`; the block of `pigeon-crypto` and `pigeon-node` holds the 10 platform paths only and has no row for the `std` mutators.
6. Adding a crate is, in order: (1) the member in the root `Cargo.toml` (`[workspace]` and `[workspace.dependencies]`) and its `Cargo.lock` lines; (2) the rows in the section 3 table and `ALLOWED_EDGES` of `metadata_check.py`, with the crate-count and fixture tests (`tools/guards/tests/fixtures.rs`, `tests/metadata_check.rs`, the `Graph` controls of `tests/support/metadata_check_units.py`); (3) the crate's `clippy.toml`: the two root keys, the shared entries that reach it and the marker, as the guard expects (the failure message names what is missing); entries the list does not carry go below the marker, each with its negative control; (4) a new entry for the list: a `[[ban]]` table, a planted use in `tools/guards/fixtures/clippy-bans/workspace/bans`, its path in `fixtures/clippy-bans/planted.txt`, and the regenerated `clippy.toml` of every member that reaches it; (5) a new package behind an all-methods entry set: a row in `REVIEWED_PINS`; (6) a crate that needs `unsafe` is not added by this list: `unsafe_code` is `forbid` in every member, and the one crate that may lower it is `pigeon-win32`; a new Win32 call goes into that crate.

**Dev-only `test-support` edges (ADR 0004 section 9).**

1. Each edge of the table of section 9 is allowed only as a `[dev-dependencies]` entry with exactly the features of its row; the table and `DEV_ONLY_EDGES` are the only list of them, and the sync test fails when only one side changes. `pigeon-test-support` is a leaf: it is in `ALLOWED_EDGES` with no edge, and in no allowed list, so any normal, build or target-specific edge to it fails `[direction]` or `[platform-cfg]`, and it names no cryptographic library. They are not product edges: they are not in the section 3 table and not in `ALLOWED_EDGES`. `just product` proves that no product artifact carries `test-support` code.
2. `[direction]` accepts an edge of `DEV_ONLY_EDGES` only as a `[dev-dependencies]` entry with exactly the features of its row: the same edge under `[dependencies]` or `[build-dependencies]`, or with other features, fails (fixtures `pass-dev-only-crypto-edges/` and `bad-dev-only-crypto-edges/`; `pass/crates/libp2p-client` holds the row without a feature). `cli` source still names only `sdk`, `libp2p-client` and `platform` types, and `client` source only `sdk` and `platform` types, and `Libp2pConnector` of `libp2p-client` in `src/backend/connector.rs` alone (held by the `source_rules` test of the client): Rust code could name `pigeon_crypto` in a test, which is the price of the edge, and it stays test code.
3. `tools/dev/nextest-groups-check.py` (run by `just test` and `just ci-crate`) fails when a workspace package whose dependency graph reaches `pigeon-crypto` does not enable `test-support` in its own `[dev-dependencies]`, so a new crate cannot add tests that derive outside the `argon2-heavy` nextest group (ADR 0002 section 2.4.1).
4. Changing the dev-only table needs the same review as the section 3 table, and the sync test fails when only one side changes.
5. The Argon2 group check (`crates/crypto-primitives/src/argon2_group.rs`) is compiled only under `cfg(test)` or the `test-support` feature of `pigeon-crypto-primitives`, and `tools/dev/product-artifact-check.sh` (marker `argon2_group`) proves that no product artifact carries it. The test-cost policy (the test tuple of ADR 0002 section 2.3.1, `kdf::cost::test_cost`, 16 MiB) is a second Argon2id entry, gated by the same feature and reached only through the hook-free `argon2id_core`, so a test at the test cost runs outside the group; the marker `test_cost` in `PAC_MARKERS` keeps it out of every product artifact.

**The Win32 leaf (ADR 0004 section 11).**

1. `pigeon-win32` (`crates/win32`) is a leaf: it depends on no internal crate. Its only dependent is `pigeon-platform`, which wraps the functions in its own ports; a second dependent fails `[direction]` (fixture `bad-win32-edges`).
2. Its public functions are safe and typed. None is `unsafe`, none takes or returns a raw pointer or a `HANDLE`, and the caller never reads `GetLastError` by hand. Each module has a portable half, compiled on every target and unit-tested on Linux in CI, and a Windows half under `cfg(windows)` in `src/sys` that only translates between the typed values and the system call. The Windows half is type-checked and linted for `x86_64-pc-windows-msvc` in the toolchain image, its test code included; its tests do not run on a Windows machine before the platform milestone MPLAT.
3. The one secret-bearing call is `ConsoleInput::read`. It reads UTF-16 units into a `ConsoleLine` that the caller owns: a fixed-capacity buffer (no reallocation, so no copy of the secret is left behind) that has no `Debug`, `Display`, `Clone` or `Serialize` (proved by an `implements!`-style probe with its positive control) and that zeroizes its whole storage on `clear`, on drop and when a read fails. The conversion to UTF-8 and the normalisation of the password are the caller's, in code that is not `unsafe`. Nothing else in the crate touches a secret; nothing in it is a cryptographic primitive, and the closure rule of "Cryptographic toolkits" above applies to `win32` like to every crate.
4. The five functions:
   - `rename::durable_rename(from, to, policy)`, three steps: `FlushFileBuffers` on `from` (so the new name never points at data that is still only in the cache), `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` always, plus `MOVEFILE_REPLACE_EXISTING` for the replacing policy only (the create-only policy keeps exactly one winner among concurrent creators; the loser gets `AlreadyExists`), never `MOVEFILE_COPY_ALLOWED`; then `FlushFileBuffers` on the moved file. The flag set is a portable function with a unit test (`rename::move_file_flags`).
   - `owner`: create a file or a directory with the owner-only descriptor given at creation (`SECURITY_ATTRIBUTES`), restrict an existing object (the caller names its `ObjectKind`), and read an object's owner and DACL into typed values that `owner::judge` rules on: owner is the current user, a DACL exists, it is protected from inheritance, every entry is known, every allowing entry names the owner and one does. A planted widening (an `Everyone` entry, a second user, an unprotected list, a null DACL, a foreign owner, an entry of a type that is not read) fails each in its own test. A directory's entry is inheritable (`OICI`, `ObjectKind::Directory`): the access check passes on the traverse right, so the list of a directory does not protect a file inside it, and a file that the standard library or SQLite creates there would otherwise start with the default list of the user's token (`SYSTEM`, and `Administrators` when elevated). `restrict_to_owner` on a directory re-applies the inheritable entry to the children that exist, which keeps the owner's access to them. `judge` reads one object's owner, protection and trustees; it does not read inheritance flags, so the children of a directory are judged one by one by their callers.
   - `console::ConsoleInput`: raw mode without echo, line editing or `Ctrl-C` processing for its life, restored on drop (also on unwind); `Ctrl-C` arrives as a unit so the caller ends the read with the mode put back.
   - `dump::disable_crash_dumps`: the error mode (`SetErrorMode` with the three "no dialog" bits, read back), an unhandled-exception filter that ends the process without the default filter (which is what starts WER and its dump), and `WerSetFlags` (no heap, no UI), reported per control. A fail-fast (`abort`) bypasses the filter and goes to WER, so a `LocalDumps` policy still gets a dump there: that residual is the caller's to state.
   - `memory::read_memory_status`: `GlobalMemoryStatusEx`, `available` never above `total`.
5. `unsafe_code` is `forbid` in the root `[workspace.lints.rust]` and every member inherits it with `[lints] workspace = true`, except the unsafe leaves (`pigeon-win32` and `pigeon-macos`, the `UNSAFE_LEAVES` of `tools/guards/metadata_check.py`). Under `forbid`, `rustc` refuses an `allow(unsafe_code)` anywhere in the crate (error E0453), including one behind `cfg_attr`; the test `tools/guards/tests/unsafe_leaf.rs` runs `rustc` on a probe member with each spelling and requires E0453. That holds only for a member that inherits the table, so `[unsafe-leaf]` fails on a member other than the unsafe leaves without `[lints] workspace = true` or with any other key under `lints` (a `[lints.rust]` table, a dotted or inline spelling, a `[workspace]` table with `lints`), and on a root table whose `unsafe_code` is not `"forbid"`. The rule reads each manifest as TOML, as Cargo does, so text inside a multi-line string cannot pass for `[lints]` or `workspace = true` (fixtures `bad-unsafe-leaf-fake-{inheritance,forbid,entry}`). The leaf has a lints table of its own, because Cargo does not merge `workspace = true` with other keys: the guard requires it to be the workspace table with `unsafe_code = "deny"` (each module with `unsafe` opts in with `#[allow(unsafe_code)]` on its own `mod`, so the portable half cannot hold one) and `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` added at `deny`, and nothing else. Recorded exception: two planted generators in test trees. `crates/cli/tests/generator_check/planted_generator.rs` and `crates/node/tests/generator_check/planted_generator.rs` hold raw `unsafe` (a shadow of the C library's `getrandom` that the test loads with `LD_PRELOAD` into the real binary). They are not cargo targets: the tests compile them with plain `rustc` at test time, so the workspace `forbid` does not reach them, and no safe form exists, because a preloaded shadow of a C symbol is an `extern "C"` definition. What holds them is review of those two paths: a diff that touches either file is read in review as `unsafe` code, and no guard scans them. Nothing else in a test tree is built that way: the seccomp filter of the `pigeon-cli` core-limit test and of the `pigeon-client` generator test comes from the `seccompiler` crate behind the `test-support` feature of `pigeon-platform`, so that test holds no `unsafe` and compiles nothing. A third such file is an edit of this item, read in review as `unsafe` code; no check counts the files. The compiler bounds the exception: the `forbid` covers every target that cargo builds for a member (library, binary, test, bench, example and build script), so a planted file that is pulled into one with `mod`, `#[path]` or `include!` does not compile (item 6 names the one way to lift the `forbid`), and no product artifact can hold it.
6. Flags from outside the manifests: `-A unsafe_code`, `-A warnings`, `-W unsafe_code`, `-D unsafe_code` and `--force-warn unsafe_code` in `RUSTFLAGS` do not lift the `forbid`; only the cap does. `--cap-lints allow` and `--cap-lints warn` let even a bare `unsafe` block compile, `--cap-lints deny` removes the E0453 refusal of a source `allow(unsafe_code)`, so that source's `unsafe` block compiles while a bare block stays refused, and `--cap-lints forbid` is refused with E0453, so `forbid` is the only harmless level. The cap does so through every variable that carries rustc flags (`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS` with the separator `0x1f`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_TARGET_<host>_RUSTFLAGS`), so one cap in the environment of the build lifts the `forbid` for every member, the leaf rule of item 5 included. The test `only_the_lint_cap_lifts_the_forbid_from_outside_the_manifests` sets each of the four variables on a probe and pins that `allow` and `warn` lift the `forbid` for a bare block, and `the_cap_level_deny_lifts_a_source_allow_and_forbid_still_refuses_it` pins that `deny` lifts it for a source `allow` and not for a bare block and that `forbid` is refused with E0453, so a `rustc` change is seen; the lint flags and the levels `deny` and `forbid` are probed in `RUSTFLAGS` only. The `rows_probe_case` of `tools/dev/clippy-rows-selftest.sh` plants the source `allow` and an `unsafe` block under the inherited `forbid` and requires E0453 on every clippy row but `win32`. The build files that can carry the cap are gate paths (row 6 of ADR 0029: an edit of a gate file needs its own approval), a cargo configuration file is refused anywhere by `Rule::ClippyCfg` and the root one must decode empty (`decoded_keys` in `tools/guards/src/clippycfg/cargoconfig.rs`, run by the test `the_real_repository_decodes_an_empty_cargo_config`), and the compiler oracle refuses the cap in the environment of the build and in the root `.cargo` (row 7; the script `tools/dev/lint-oracle.sh`).
7. The leaf's one binding dependency is `windows-sys` 0.61.2, `default-features = false`, with one feature per Win32 module the crate calls. Every function of `windows-sys` is an `unsafe` foreign call, so a call to a new one, whatever feature brings it, is an `unsafe` block: it compiles only inside the leaf (item 5), `clippy` forces one operation and a `// SAFETY:` comment on it (item 10), a security review reads it (item 9), and the leaf manifests are gate paths (`.forgejo/gate-paths.txt`), so a new feature is a reviewed gate change. No list of the features is kept beside the manifest.
8. The Windows half exists only under `cfg(windows)`, in the source and in the manifest (`[target.'cfg(windows)'.dependencies]`). `Rule::PlatformCfg` therefore exempts the unsafe leaves (`pigeon-win32`, and `pigeon-macos` for its macOS half, section 15) like `pigeon-platform` (`rules::may_have_platform_cfg`); every other member is scanned (fixtures `bad-platform-cfg`, `bad-win32-edges`).
9. Review holds what no guard reads: that every `unsafe` block has one operation and a true `// SAFETY:` comment (the two clippy lints check that the comment exists and the operation count, not that the comment is right), that a public function is never `unsafe` or raw-pointer typed, and that a new `allow` or `expect` stays inside the leaf. A security review reads every `unsafe` block of this crate in the change that adds it. Review of the two planted generators is item 5.
10. The two `unsafe` lints must fire on the Windows half, which no host `clippy` run compiles. `tools/guards/tests/unsafe_leaf_lints.rs` runs `clippy` for `x86_64-pc-windows-msvc` on a probe with the leaf's real lints tables: an undocumented block and a two-operation block each fire once, a documented one-operation block does not, and the same probe is clean for the host target. The `clippy` recipe of the `justfile` lints `pigeon-win32` itself for that target (`cargo clippy -p pigeon-win32 --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings`), with no feature unification from other members, because `-p` alone builds the leaf. A dependency of `windows-sys` that is not in the lock fails the license and ban check (`deny`); the crate adds none.

### 13.4 The `sdk` and `cli` crates

- `sdk` is the public API. It exposes asynchronous operations (create identity, connect to a node, link, revoke, manage networks, administer the node) and a stream of typed events.
- Its contract is stable and versioned with semver. Secret types are not serializable (ADR 0001 section 2.7.2). Not built yet: the contract is not stable (the workspace version is 0.0.0), and the SDK has no managing of networks, no administering of the node and no general stream of typed events (only the stream of the own-device notices, `OwnDeviceEvents`).
- `cli` is a headless client on top of `sdk`: it serves for scripts, for the e2e harness and as a bot runner.

### 13.5 Decision rows about the crate graph

The decision rows about the crate graph. The web sentence of the `Platforms` decision is in ADR 0005 section 2.6. The desktop UI of the `Platforms` row is built (`pigeon-client`, section 6 item 5); the native targets that start
today are Linux and macOS (macOS as a local ad-hoc build, not a release), and every other native target refuses to start
(the last row).

| Topic | Decision |
|---|---|
| Language | Rust everywhere: core, node, SDK, CLI and UI. napi-rs binding for Node.js |
| Platforms | Native first (desktop). |
| Licence | AGPL-3.0 across the whole monorepo, with REUSE compliance |
| Docker | One image, one node. Several nodes only in `e2e/` |
| Internal crate graph (amendment 2026-10-22; ADR 0004) | `node` may also depend on `platform` (process hardening); `crypto` may depend on `platform` (the `Clock` trait lives in `pigeon_platform::clock` and `crypto` re-exports it; the locked-memory port of ADR 0001 section 2.7.1 rule 11 is in `platform` and reaches `crypto` through `crypto-base`); `platform` is a leaf of the product graph apart from its leaves `win32`, `fsio` and `secret-bus` (section 13.2); a twelfth crate, the leaf `image` (image codec), may have one edge in, from `core` (ADR 0017 section 2.8, section 7; built: `core` depends on it for the picture check of a `Profile`); a thirteenth crate, the leaf `win32` (Win32 `unsafe` calls), has one edge in, from `platform` (section 11); a fourteenth crate, `new-device` (the new-device side of device linking), takes `crypto`, `proto` and `core`, has one edge in, from `sdk`, and no edge to `net`, `store` or `platform` in any dependency kind (section 12); decided 2026-11-25 (ADR 0028 sections 2.4 and 2.6): `store` may depend on `core` and does (ADR 0028 section 2.6; built, section 14 item 2), and a fifteenth crate, `libp2p-client`, holds the libp2p adapters of `sdk` and has one edge in, from each composition root; seven more crates have the edges of their section 3 rows: the dev-only leaf `test-support` (section 9), `crypto-base` below `crypto`, with one edge to `platform`, the seed-derive leaf `crypto-primitives` above `crypto-base` and below `crypto`, the leaves `fsio` and `secret-bus` below `platform`, the leaf `node-charter` below `crypto` and `node` (section 13.3), and `sqlcipher`, the `SQLCipher` backend below `store` (section 14) |
| Where rules and ports live (decision of 2026-11-25; ADR 0028) | The store is a trait over the record key-value (`RecordBackend` in `store`, 13 operations; the record tags and the record-set sum of ADR 0002 section 2.12 stay in `Database`, above the trait), so the storage backend is swappable; `SQLCipher` is the only implementation now, and a second backend ships only with the amendment of the claims that name `SQLCipher` (ADR 0028 sections 2.1 and 3). `store` depends on `core` and takes verdict tokens that only `core` makes (`TrustVerdict`, applied by `correspondents::trust`; ADR 0028 section 2.6). The ports stay in `sdk`; the libp2p adapters are in a fifteenth crate, `libp2p-client` (ADR 0028 section 2.4): `sdk` takes `PeerId` and `Multiaddr` from `libp2p-identity` and `multiaddr`, its tests drive scripted nodes, the tests of the real adapters are in the new crate, and the intro proofs are signed through the sealed `IntroSigner`. `Profile` gets capability handles (ADR 0028 section 2.5): `Vault` is built, the other waves are not. The device-list rules stay in `crypto` (ADR 0028 section 2.3). |
| Key adapter crate | The key adapter is the crate `pigeon-keys`, the only crate with an edge to libsignal; `crypto` reaches libsignal only through it, a libsignal path elsewhere does not resolve, and `deny.toml` refuses the edge for every other member (section 13.3, "The key adapter crate"). |
| native targets other than Linux and macOS refuse; Windows lifts in MPLAT (decision of 2026-11-21) | Linux and macOS are admitted (macOS since its own owner-only files, directory barrier and crash-dump control are built, as a local ad-hoc build and not a release); every other native target fails closed until its lift is built (Windows in the platform milestone MPLAT): `pigeon_platform` answers every owner-only check, owner-only restriction and directory barrier with `io::ErrorKind::Unsupported` off unix until the platform's own implementation replaces it, and refuses in `harden_process` and in `ProfileLock::acquire` on every native target it does not admit, so `pigeon-cli`, `pigeon-node` and every SDK or Node-binding call that opens a profile return a typed refusal before any key file, password file, lock or database is created or read. No test switch, environment variable, feature or configuration value admits a target; only a code change of the admitted list does. The refusal is compiled natively under `cfg(test)` and tested on Linux, and the cross clippy rows type-check it for Windows and macOS. No product binary or Node-binding prebuild for a target other than Linux is built for release or published before Gate MPLAT. wasm32 is outside this rule; the web keeps F24 and its own gate in M4. |

### 13.6 Module notes: the data directory, the key log and the target gate of `crates/platform`

The module doc of each named file points here. Where a note and the code or its module doc differ, the code and the numbered rules that the note cites (ADR 0001 section 2.7, ADR 0003 rule 10) apply.

**Module notes: `crates/platform/src/data_dir.rs`.**

The data directory of the node: created owner-only, and refused when
another local user could reach it (the node guide, "The node").

The node keeps its databases (`directory.db`, `mailboxes.db`, `intro.db`)
and its status file here, and every store reopens its file by path. A local
user who could write the directory, or any directory above it, could plant a
write-ahead log or a hot journal that `SQLite` replays when it opens the
file, or a status file that makes `health` report a healthy node. So
`prepare` (start) and `check` (`pigeon-node health`) judge:

1. **The ancestors** of the resolved path, from `/` down to the parent: each
   is owned by root or by the node's user, and is not writable by group or
   others unless it has the sticky bit (`/tmp`). A parent that is itself a
   symbolic link is resolved once, and everything below that uses the
   resolved path (`DataDir::path`).
2. **The directory itself**, opened without following a link and judged on
   the open descriptor only (no second path lookup that a swap could
   outrun): it is a directory, owned by the node's user, with no group or
   other permission bit.
3. **Its entries** (one level): each is owned by root or by the node's user,
   and a file (not a directory) has no second name, so a file planted or
   linked while the directory was loose does not survive a later
   `chmod 700`.

`prepare_locked` and `check_locked` take, between the directory (2) and its entries (3), the exclusive lock of the data directory on `node.lock` inside it (ADR 0031 section 5.3 rule 1): taken once, never waiting, not inherited by a child process, and held by the `DataDirLock` for its holder's life. Under the lock they remove the temporaries that a crash of a node key write left, names rebuilt from the closed grammar `<sealed file>.tmp-<digits>` and `node-proof.public.v1.tmp` and never read, so a crash between the link and the unlink of a create does not fail the entries check.

`prepare_held` (`data_dir/profile_folder.rs`) is `prepare` for the profile folder of a program that runs on it, the desktop client. Between the directory (2) and its entries (3) it judges, by the rule of the entries, the files that its two locks open, takes the lock `<holder>.lock` of the program and gives it to the caller. When the key file of the profile has a second name it also takes the lock of the profile, removes each numbered temporary that is the key file itself (ADR 0008 section 2.10, "The temporaries") and holds that lock until the entries are judged. A lock of the profile that is not free removes nothing and refuses nothing by itself: the entries are judged as they are.

A missing directory is created by `prepare` with mode `0700` (never
below a missing parent, and never inside an unsafe one); an existing
directory is never changed with `chmod`. Root, `CAP_DAC_OVERRIDE` and code
of the node's own user are outside the class "another local user" (threat
model sections 2.3 and 2.4), and file systems whose mode comes from mount
options (`vfat`, CIFS) are trusted as the kernel reports them.

The check is one unix body for Linux and macOS (`data_dir/unix.rs`). On
macOS it also refuses an extended ACL allow entry on the directory, an
ancestor or an entry (section 15 item 8), since macOS checks such an entry
before the mode bits.
The node ships as one Linux image (the node guide) and its locked data
directory and key files stay Linux only; every other target gets
`DataDirError::Unsupported` instead of a check that silently does nothing (the
DACLs of Windows are not in `st_mode`).

**Module notes: `crates/platform/src/key_log.rs`.**

Start-up refusal of `SSLKEYLOGFILE`.

`rustls` (used by libp2p over TCP and over QUIC) writes the TLS
session secrets of each handshake to the file named by `SSLKEYLOGFILE`
when a `KeyLogFile` is configured. Anyone who reads that file can decrypt
the recorded transport traffic. No Pigeon process configures a key log on
purpose, but a dependency or a future change could; refusing to start while
the variable is present closes that path for every binary through one
implementation (this module), before any transport exists.

The dependency is not hypothetical: the release of `libp2p-tls` (0.7.0) always sets `crypto.key_log = Arc::new(rustls::KeyLogFile::new())`
in both its client and server configuration builders, with no option to
turn it off. The copy that Pigeon builds, `vendor/libp2p-tls`, sets no key
log (section 6 item 8); the refusal stays as the second lock. The test
`libp2p_tls_is_the_reviewed_version` fails when the locked `libp2p-tls`
version changes, and when its `Cargo.lock` entry has a `source`, which means
that the build took a release and not the copy. An upgrade therefore forces
a re-read of its key log use (and of this guard).

The variable counts as present when it is set at all, even to an empty
string. Its value is never read into a message: it is a file path and is
treated as sensitive.

**Module notes: `crates/platform/src/target_gate.rs`.**

Which native targets may create or open a profile.

Linux and macOS are the admitted native targets: both run the unix
owner-only files, directory barrier and crash-dump control. Every other
native target fails closed until its own implementation of those lands: off
unix nothing proves a key file owner-only, and the other unix kernels are not
tested. `wasm32` (the web
client) is outside the rule; the browser keeps its own storage port and its
own gate.

The rule is one pure predicate, `target_verdict`, over the values of
`std::env::consts::OS` and `std::env::consts::FAMILY`. It carries no `cfg`
and takes no other input: no test switch, environment variable, feature or
configuration value admits a target, only a change of the admitted names
does. `clear_this_build` is the one reader of the constants, and its
`ClearedTarget` is the only way past a choke point: `harden_process` at
process start, `ProfileLock::acquire` before any profile file, and the SDK's
lock-free first-run check. Each choke point asks for the clearance as its
first statement, before it looks at any path, so a refused target creates
and reads nothing.

The refusal, `TargetRefused`, carries no data: no path, no target name and
no secret can be in it (ADR 0001 section 2.7.2), and it prints one fixed line.

## 14. The record backend, the verdict edge and the adapter crate (ADR 0028)

ADR 0028 decides three changes to the graph and to what the guards hold. All three are built. This section
is the record of the rows, tests and probes each one carries. The table of section 3, `ALLOWED_EDGES` of `metadata_check.py` and the
test `tools/guards/tests/adr_graph.rs` that compares them change together in the change that builds an edge or a crate,
and in no other; the table is the graph that exists. Parts of ADR 0028 section 2.5 (the capability handles of `Profile`) are not built; they are not part of these three changes.

**Rows and edges, in the order they are built.**

1. **The record backend** (ADR 0028 section 2.1). Built. The trait is inside `store`; its one backend, `SQLCipher`,
   is the crate `pigeon-sqlcipher` (`crates/sqlcipher`) below it: rows `pigeon-store` -> `pigeon-sqlcipher` and
   `pigeon-sqlcipher` -> `pigeon-crypto` (the `DatabaseKey` whose key statement it lends to its connection), and no
   other dependant (the closed-crate row of the `Graph` controls of
   `tools/guards/tests/support/metadata_check_units.py`, and the `[[bans.deny]]` row of `deny.toml` whose one wrapper
   is `pigeon-store`). The `rusqlite` gateway with the SQLCipher feature belongs to `pigeon-sqlcipher` alone
   (`deny.toml` wrappers of `rusqlite`: `pigeon-node`, `pigeon-sqlcipher`; the first line of
   `tools/guards/crypto-exceptions.txt`); `store` has no `rusqlite` edge of any kind and names no `SQLite` item. The
   public API of `pigeon-sqlcipher` names no driver item: its one way to a connection is `SqlCipherBackend::connect`,
   on the two openers of its private module `limited`, which set the limit of attached databases to 0 before any SQL
   text (compile-fail cases `crates/sqlcipher/tests/opener_ui.rs`; public items `crates/sqlcipher/public-api.txt`,
   compared in review with `tools/refactor/public-api.sh pigeon-sqlcipher`); its `clippy.toml` repeats the file rows
   of the store's durability block and bans the four `rusqlite` openers it never calls, with no allowed site; the whole
   crate is a gate path (`.forgejo/gate-paths.txt`). Its `test-support` feature (the planting hooks of the store's
   tests, module `test_hooks`) is turned on only by the `[dev-dependencies]` of `store`, and `just product` keeps the
   module out of every product binary. Neither crate has a `cfg(target_arch)` or a `cfg(target_os)`.
   The test backend and the suite sit under `cfg(test)` of `store` only;
   the constructor `Database::with_backend` and `Tables` are crate-private, so the set of backends is closed by
   visibility (a compile-fail case of `crates/store/tests/key_files_ui` pins it); the change that adds a second backend
   crate opens the constructor and the suite access, with its own hold, under security review. No public backend
   setter exists on `ProfileEnvironment`. The record tags and the record-set sum of ADR 0002 section 2.12 stay in
   `Database`, above the trait, and the suite runs their cases (an old row put back alone, a spliced row) on a test
   backend with planting hooks as well as on `SQLCipher`.
2. **`pigeon-store` -> `pigeon-core`** (ADR 0028 section 2.6). Built: one row in the table and one entry in `ALLOWED_EDGES` of `metadata_check.py`, the fixture `edge-store-core`, `core -> store` added to
   `bad-direction`, and the `pigeon-core` dependency in the `Cargo.toml` of `store`, which `correspondents::trust` uses to apply the
   `TrustVerdict`. The closure of `store` in `cargo tree` is `core`, `crypto`, `platform` and `proto`, and `image`, since
   `core` depends on it (as the edge table of the `Graph` controls of
   `tools/guards/tests/support/metadata_check_units.py` counts it). The test
   `Graph.test_image_is_a_leaf_that_only_core_depends_on` of that file asserts that the closure of `pigeon-store`
   holds `pigeon-image`, and keeps the assertions for `crypto`, `net`, `node`, `platform` and `proto`.
3. **`pigeon-libp2p-client`** (ADR 0028 section 2.4). Built: the member in the root `Cargo.toml` and `Cargo.lock`; rows
   `pigeon-libp2p-client` -> `pigeon-sdk`, `pigeon-core`, `pigeon-crypto`, `pigeon-proto`, `pigeon-net`,
   `pigeon-platform` and `pigeon-cli` -> `pigeon-libp2p-client`; no row `pigeon-sdk` -> `pigeon-net`, because the
   adapters and the codec use are in this crate; the `clippy.toml` of the crate with the file-ban block (its closure holds
   `pigeon-sdk`) and the rows of the sdk file that name items the crate reaches; the dev-only row to `pigeon-store` (section 9); the counts of `tools/guards/tests/fixtures.rs` and the edge
   cases of `tests/metadata_check.rs`. Two lines of `tools/guards/crypto-exceptions.txt` name `pigeon-libp2p-client`; `cli` gets `ring` and `aws-lc-*` through it, and the walk of `[transitive-crypto]` does
   not enter another member. Probes: none of `SendPermit`, `PreActivationPermit`, `ViaClient` and `IntroSigner` can be
   built from the crate, and the signer accessors of `Profile` and the type `DeviceSigner` cannot be named from it
   (the intro proofs are signed through the sealed typed signer of `sdk`).

**Closures** (check with `cargo tree -p <package> -e normal,build,dev --prefix none --no-dedupe`;
each list of a crate that reaches `core` holds `image`, since `core` depends on it):
`store`: `core`, `crypto`, `image`, `platform`, `proto`, `sqlcipher`. `sdk`: `core`, `crypto`, `image`, `new-device`, `platform`, `proto`, `sqlcipher`, `store`.
`node`: `crypto`, `net`, `platform`, `proto`. `libp2p-client`: `sdk` and its closure plus `net`. For `cli`
the line lists direct edges, not a closure: `sdk`, `platform` and `libp2p-client`; its closure is the union of theirs.

**Probes the changes carry** (each has a legal path that compiles as its control, so a probe that fails for another
reason fails the control):

- the verdict token of ADR 0028 section 2.6 cannot be built from `store` or `sdk`, and a token decided for one subject
  is refused by the writer of another subject whose record holds the same bytes;
- `SendPermit`, `PreActivationPermit` and `ViaClient` cannot be built from `pigeon-libp2p-client`, and no `pub` or
  `test-support` constructor of them exists;
- a test backend that checks no name still refuses a write into the sessions namespace through `Database` and
  `Transaction`;
- an old row planted below the tags fails the next open and a spliced row fails its read, on the test backend and on
  `SQLCipher` (ADR 0002 section 2.12);
- `Profile::signer()` is not reachable from outside `sdk` (the probe is in `pigeon-libp2p-client`).

**Review.** Every row, test and exception line above is a gate hunk: a security review reads it, and the
table change gets its own graph review (section 13.3: changing a table needs an amendment of this ADR and that review).

## 15. The macOS leaf `pigeon-macos`

**Context.** The T1 tier on macOS stores the 32-byte value of a profile in the Keychain (ADR 0008 section 2.7). No
safe wrapper fits: the wrapper crate `security-framework` frees the password buffer it returns without wiping it,
copies the value into a `CFData` it frees unwiped, cannot build an access list or read the keychain status, and
compiles TLS, random and key wrappers with no feature gate. The Keychain calls take raw pointers, and the workspace
sets `unsafe_code = "forbid"`. The decision is a second unsafe leaf, on the pattern of the Win32 leaf (section 11).

**Decision.**

1. **One crate, `pigeon-macos`, in `crates/macos`.** A leaf with one dependent, `pigeon-platform`, under
   `[target.'cfg(target_os = "macos")'.dependencies]`; the two rows of the section 3 table carry the edge, so a second
   dependent fails `[direction]`. On every other target it is an empty library.
2. **Dependencies.** `core-foundation` =0.9.4, `core-foundation-sys` =0.8.7 and `libc`, under
   `cfg(target_os = "macos")`, and `zeroize`; all were already in the lockfile, so the leaf adds no package.
   `security-framework` and `security-framework-sys` are banned outright by `deny.toml`.
3. **Its own `extern "C"` block** (`src/sys/security.rs`), linked to the Security framework, with exactly fifteen
   functions, twelve of the keychain and the three of item 10: `SecKeychainOpen`, `SecKeychainGetStatus`, `SecKeychainGetUserInteractionAllowed`,
   `SecKeychainSetUserInteractionAllowed`, `SecItemCopyMatching`, `SecKeychainFindGenericPassword`,
   `SecKeychainItemFreeContent`, `SecKeychainItemCreateFromContent`, `SecKeychainItemDelete`, `SecAccessCreate`,
   `SecAccessCopyMatchingACLList` and `SecACLSetContents`, and the `kSec` constants its queries name. A Security
   function that is not declared there cannot be called, so no ban list is kept. A search asks for attributes only,
   never `kSecReturnData`.
4. **Safe typed functions only.** No public function is `unsafe` or takes or returns a raw pointer or a Core
   Foundation reference. Each module has a portable half, compiled and unit-tested on every target, and a macOS half
   under `cfg(target_os = "macos")` in `src/sys` that only translates between the typed values and the system call.
   The macOS half is type-checked and linted for `aarch64-apple-darwin` by the macOS row of the `clippy` recipe, its
   test code included; its tests run only on a Mac.
5. **The secret-bearing calls** are `Keychain::read_value` and the two of item 11 that write chip results. For
   `Keychain::read_value` the length of the framework's buffer is compared with
   the expected one before any copy, the value is copied once into a `Zeroizing<Vec<u8>>`, and the buffer is wiped
   before `SecKeychainItemFreeContent` frees it (`take_value`). `Keychain::create` passes the caller's buffer by
   pointer and makes no `CFData` of it. `StoredValue` has no `Debug`, `Display` or `Clone`. Nothing in the crate is a
   cryptographic primitive.
6. **The lints and the `unsafe` rules are the ones of the Win32 leaf** (section 13.3, "The Win32 leaf", items 5, 6, 9
   and 10): the same lints table, checked by `[unsafe-leaf]` for every name of `UNSAFE_LEAVES` in
   `metadata_check.py`; `#[allow(unsafe_code)]` on the `mod sys` line only; one operation and a `// SAFETY:` comment
   per `unsafe` block; a security review reads every block in the change that adds it; the leaf manifests are gate
   paths (the folder `crates/macos/`).
7. **Platform `cfg` in `macos`.** The macOS half exists only under `cfg(target_os = "macos")`, so `Rule::PlatformCfg`
   exempts `pigeon-macos` like `pigeon-win32` (`rules::may_have_platform_cfg`).
8. **The extended ACL calls** (`src/sys/acl.rs`, module `acl`). macOS checks an extended ACL allow entry before the
   mode bits, so the owner-only judges of `pigeon-platform` read it. A second `extern "C"` block, of the C library
   every program links, declares exactly seven functions of `sys/acl.h`: `acl_get_fd_np`, `acl_get_link_np`,
   `acl_get_entry`, `acl_get_tag_type`, `acl_init`, `acl_set_fd_np` and `acl_free`; no binding crate and no ACL item
   of `libc` is used. `acl_get_file` (it follows a link) and every permission, qualifier, flag or membership call are
   not declared: the safe answer, per open descriptor or per path that is never followed, is a kind
   (`NoExtendedAcl`, `DenyOnly` or `GrantsAccess`) folded from the entry tags alone, at most 128 entries
   (`ACL_MAX_ENTRIES`), and an unknown tag, a failed entry read or a longer list is an error. The clear sets an empty
   ACL on a descriptor. Every ACL the system returns is freed once, on every path. `pigeon-platform` decides what
   passes (`owner_only`: any allow entry and every error are refused, deny entries pass).
9. **The preferred languages** (`src/sys/language.rs`, module `language`). `CFLocaleCopyPreferredLanguages` of
   `core-foundation-sys` gives the languages of the user for the first start of the desktop client. At most the first
   8 names are read, each copied into a buffer of 64 bytes; a longer name and an entry that is no text are left out.
   No name is logged or kept. `pigeon-platform` hands the list out (`preferred_ui_languages`); the client maps it.
10. **The signature of the running program** (`src/sys/signature.rs`, module `signature`). One safe call,
    `check_own_signature`, over `SecCodeCopySelf`, `SecRequirementCreateWithString` and `SecCodeCheckValidity`: is the
    code of this process valid, and is its signature an Apple-issued one (ADR 0008 section 2.3 rule 3)? The fixed
    requirement names the classes for which macOS records the team of the signer: App Store, Developer ID, Mac
    development and Mac distribution. An Apple root alone is not enough, and TestFlight, which has a team too, is
    left out on purpose: such a build gets T2, not a lock-out. It takes no argument, reads no file, variable or setting, reaches no keychain and
    returns the status as it came. `pigeon-platform` has the table: only a success lets the T1 adapter set up a
    Keychain key (ADR 0008 section 2.3 rule 3). It is no authorization of another program and nothing else reads it.
11. **The security chip** (`src/chip.rs`, `src/sys/chip.rs`, `swift/chip.swift`). CryptoKit has no C interface, so a
    small Swift part makes the calls of the kind `macos-se-hybrid` (ADR 0008 section 2.7), with one P-256 key and one
    ML-KEM-1024 key.
    - *Build.* `build.rs` runs `/usr/bin/xcrun --sdk macosx swiftc`, with `DEVELOPER_DIR`, `SDKROOT` and `TOOLCHAINS`
      removed, only when the target is `aarch64-apple-darwin` and the host is a Mac; there a missing compiler or an
      error stops the build. Everywhere else it does nothing. The result is a static library for macOS 11.0, the least
      version of the Rust target; all calls of macOS 26 stand behind an availability check, so a program still starts
      on an older system. The script writes no Rust and sets no `cfg`. The Swift version is recorded, not pinned.
    - *Interface.* Three C functions: `pigeon_chip_probe`, `pigeon_chip_create` and `pigeon_chip_derive`. Every buffer
      belongs to Rust, starts zeroed and has a fixed size; the lengths that vary are checked on both sides before a
      pointer is read. The answer is one number per step that failed, with no error text; a number that no step has is
      `ChipError::Unknown`. There is no call to delete a key: a key exists only as its key file, which the chip
      encrypts, and nothing is stored in a Keychain. `pigeon-platform` holds the time limit and decides what a failure
      means for the key.
    - *Order.* The ML-KEM key is loaded and used before the P-256 file is loaded, in the probe too. Inside CryptoKit a
      `try!` ends the program at some P-256 files, and no caller can catch it (seen on macOS 27.3.1 with one changed bit).
      The chip refused every changed ML-KEM file with an error, at the latest when the key was used. ADR 0008 section 2.10
      has the check that keeps a damaged file away from the chip, and what is not known of the files of another chip.
    - *Secrets.* One Swift function per half asks for its result and copies it once, by `copyHalf`, into the
      32 bytes that the caller lent; it is never in a `Data`, an `Array` or a `String`. What the Apple library does
      with its own copy is in ADR 0008 section 2.7 rule 1.
    - *Access.* Both keys get `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` with no flags, given by the Swift part
      and never left to a default of the library.
    - *Tests.* A second Swift file, `swift/software_keys.swift`, runs the same two functions with software keys of known
      bytes, for the tests only. It is its own object file, which a program that does not name it does not link.
    - An Intel Mac has no Swift part and every call answers `ChipError::Absent`.

**Consequences.** A Linux run proves the portable half; the macOS row of the `clippy` recipe type-checks and lints the
macOS half, tests included, without running it. No Linux run reads the Swift files, the match between the Swift and the
Rust declarations, or the link. The real-keychain tests and the tests of the security chip run on a Mac
(`docs/dev.md`, "The security chip on a Mac").

**Source.** The macOS SDK headers `SecKeychain.h`, `SecKeychainItem.h`, `SecItem.h`, `SecAccess.h`, `SecACL.h`,
`SecCode.h`, `SecRequirement.h`, `CSCommon.h`, `SecBase.h`, `CFLocale.h`, `CFArray.h`, `CFString.h` and `sys/acl.h`; the declarations of `core-foundation` 0.9.4, `core-foundation-sys` 0.8.7 and `libc` 0.2.191;
the Apple pages of
[`SecureEnclave.P256.KeyAgreement.PrivateKey`](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey),
[`SecureEnclave.MLKEM1024.PrivateKey`](https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem1024/privatekey) and
[`MLKEM1024.PrivateKey`](https://developer.apple.com/documentation/cryptokit/mlkem1024/privatekey) (the seed is d, then z).
