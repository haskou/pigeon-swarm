<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0031 — Where the long-lived node secrets live at rest

- Status: **Accepted** (2026-12-10; proposed 2026-11-22). Built in milestone M2.1: the operator key file and the host
  command that makes it (`pigeon-node operator-key create`, section 5.1), the sealed node secret and identity seed files
  (section 5.2), the start order of section 5.3 rule 2 including step 7 (the proof of work of the node key), the refusals
  of rule 4, the data directory lock of rule 1 for the node and for every command that reads a key file (`admission-token list` and `revoke` take none: rule 1), the node-side key holder and the
  libp2p bans of section 5.5, the feature row of `ed25519-dalek` in `deny.toml` (section 8), the canary and the e2e restart
  flow of sections 5.6 and 5.8. Not built: the per-network ML-DSA-87 key and the
  `pnet` delivery (milestone M3). Decision source: option B, decided on 2026-11-22. The checklist of section 6 was walked on
  2026-12-10 with no open critical, high or medium finding. The design texts of section 4.3 carry the replacement sentences (section 4.3).
- Decided: option B of section 3 (2026-11-22): the secrets are sealed with an AES-256-GCM wrap under an operator key
  that is read from an owner-only file outside the data directory.
- Custom construction: **yes.** The sealed node key file of section 5.2 (a layout, an AAD and a nonce rule of ours over
  the AES-256-GCM that `crates/crypto` already uses) and the start rules of section 5.3 are not a standard
  construction. Section 6 holds the checklist. Every primitive is the one ADR 0002 and ADR 0013 already fix; no new
  algorithm, no new dependency and no new crate edge.
- Spec: the persistence of the per-network key is in the governance design (section 4.6.10, "The witness key") and the
  networks design (sections 4.2.1 and 4.3.3.5), which are not published; both say "in its data directory" and neither
  says how. This ADR says how, and states the conflict that the plain reading creates (section 4.1).
- Related: ADR 0001 sections 2.6.1 and 2.7.2 (secret types, core dumps), ADR 0004 sections 13.2 and 13.3 (the
  crate graph), ADR 0008 section 2.3 rule 7 (the first recorded exception to "no secret outside SQLCipher"), ADR 0012
  AG3 and AG4 (the version window of a stored record), ADR 0013 sections 3.2, 3.4 and rows 6, 11, 18 (randomness),
  ADR 0021 section 2.0 (the node never holds private keys), ADR 0024 (witnessed finality), threat model sections 2.2,
  2.3, 2.8 and 2.12.
- Non-goals: any code; the proof-of-work format of the node `PeerId` (its own ADR); the delivery of the `pnet` key by
  an invitation (milestone M3); the per-network ML-DSA-87 node key (milestone M3), for which section 5.2 only reserves
  a kind byte; rotation of a node key (not in v1, governance design section 4.6.10).

## 1. Context

Today the node makes a fresh Ed25519 identity at every start (`Keypair::generate_ed25519` in
`crates/node/src/node.rs`, `crates/node/src/main.rs` and `crates/node/src/node/swarm.rs`), and the node guide says that
the `PeerId` changes at every start. Milestone M2 needs a key that survives a restart:

- The governance design pins the **witness key** at admission by the node's per-network `PeerId`: a node that restarts
  with a new key is no longer a member and no longer a witness (section 4.6.10, "Which key").
- The key signs the head messages and votes of witnessed finality (ADR 0024) and the envelope of the sealed
  rendezvous record (networks design section 4.3.3.5), so a copy of it is an identity: whoever holds it signs as that
  witness (section 7, R1).
- The directory stores bind the one-time prekey batches they accept to the node's `PeerId` (ADR 0014 section 2.6), and
  every start would make those batches useless.
- The node computes a proof of work for each `PeerId` it uses on the public network; a key that changes at every start
  repeats that cost at every start.

The two design texts say "the node persists it per network in its data directory". Two other texts forbid it as
written. ADR 0021 section 2.0 says the node "never holds plaintext, private keys or passwords", and the project's rule
on secrets at rest says that no secret rests on disk outside `SQLCipher`. The node has no `SQLCipher`: its
`crates/node/Cargo.toml` enables no `SQLCipher` feature of `rusqlite` (only `hooks`), and its mailbox and directory
databases hold ciphertext and signed public records. The rule already has one recorded exception (ADR 0008
section 2.3 rule 7, the T1 factor). This ADR records a second one, with its conditions, instead of leaving a plain
0600 file as an unwritten one.

## 2. Scope: every long-lived node secret that M2 creates

| Secret | Size | Made by | Where it matters | Kept sealed? |
|---|---|---|---|---|
| Per-network libp2p identity key (Ed25519 seed) | 32 | the node, once per network, through `pigeon-crypto` | authenticates the TLS handshakes, is the witness key (governance design 4.6.10), signs the rendezvous envelope (4.3.3.5) | yes |
| Node secret, one per network | 32 | the node, once per network, through `pigeon-crypto` | the input of the node hedge key `NHK` (ADR 0013 section 3.2, row 11); knowing it removes only the hedge of the node's own random values | yes |
| `pnet` key of a private network | 32 | the network's administrators; the node receives it | the transport secret of TCP with `pnet` (networks design 4.2.1); stealing it lets a stranger reach the handshake layer, not the membership gate | yes |
| Proof of work of the node `PeerId` | 9 bytes (section 5.3, rule 9) | the node, once per key | public: it is shown to every peer; integrity only | no (section 5.3, rule 9) |
| Operator key | 32 | the operator, with a host command, once per node | seals the three secrets above; the only secret that is not in the data directory | it is the seal, kept in a file outside `/data` |

Not in scope: account secrets (a node never holds them); the mailbox and directory databases (ciphertext and signed
records only); the TLS certificate keys (made by libp2p in memory for each process) and ephemeral keys (for each handshake,
ADR 0013 row 18); the first-start code and the reclaim code of ADR 0023 (shown once on a terminal, never written); the
per-network ML-DSA-87 node key (milestone M3).

## 3. Options

Each option is judged for what an attacker gets with (a) a copy of the disk, a snapshot or a copied volume, (b) a
backup of the data directory, (c) a container escape or root on the host. The threat model classes are 2.2 (a thief
with the disk), 2.3 (malware as the same user), 2.4 (a compromised operating system) and 2.8 (someone who can write to
the node's disk).

| | A. Plain owner-only files in the data directory | B. The same files sealed under an operator key from a file outside it | C. A `SQLCipher` database in the node | D. No persistence |
|---|---|---|---|---|
| Cost | Least: the `key_files` write path of `pigeon-platform` and a read. | One typed sealer and opener in `pigeon-crypto` over the existing AES-256-GCM, one reader in `pigeon-platform`, five registry strings, a second mount for the operator key file, one host command. No dependency, no crate edge. | `pigeon-node` would depend on `pigeon-store`, which depends on `pigeon-core`; ADR 0004 section 13.2 says the node never reaches `core` or `sdk`. The other route enables the `rusqlite` feature `bundled-sqlcipher-vendored-openssl` in the node, a second member in the OpenSSL exception of ADR 0004 section 13.3 and a change of the node's databases. The `SQLCipher` key then needs a home: a file (that is option B with a larger dependency) or a typed password (a node runs unattended). | None, and it is what the node does today. |
| Risk | Any copy of `/data` is the node key and the witness key. Contradicts ADR 0021 section 2.0 with no control in its place. | A construction of ours (section 6). Protection is exactly the gap between the data directory and the key file (section 7). | The same as B for the key file, plus a larger native build and a second database format. | The `PeerId` changes at every start: no membership, no witness, no stable address, a proof of work at every start (section 1). |
| (a) disk copy | Gets the key. | Gets nothing usable from a copy of the data volume alone; a copy of a disk that also holds the operator key file gets the key (section 7, R2). | As B. | Nothing on disk. |
| (b) backup of `/data` | Gets the key. | As (a), as long as the operator key file is not in the same backup (section 5.1). | As B. | Nothing in the backup. |
| (c) container escape or host root | Gets the key. | Gets the key: the operator key file is mounted into the container and is readable by the host. B does not help here. | As B. | Gets the key of the running process only (from memory). |
| Verdict | Rejected: the copy of a volume, a snapshot or a backup is the common leak, and A gives nothing there. | **Chosen.** The smallest change that makes a copy of `/data` useless, in code that exists, claiming no more than that. | Rejected: more cost than B and the same protection. | Rejected: governance and the proof of work need a stable key. |

Neither B nor C helps against a thief who holds the key file too: no option on a host with no hardware key store does.
A hardware-backed source of the same 32 bytes (a TPM, an HSM) is a later source for the operator key, not another
option (section 10).

## 4. Decision

### 4.1 The conflict, and why it is resolved by an exception with conditions

Three texts stand against the governance design's "the node persists it per network in its data directory":
ADR 0021 section 2.0 ("It never holds plaintext, private keys or passwords"), the project's rule that no secret rests
on disk outside `SQLCipher`, and the node guide, which says the peer id is generated again at every start. The first
two are about what a node holds; the governance design needs the node to hold exactly one kind of private key. The
rules are not wrong: they exist so that a copy of the disk is not a copy of a secret. Option B keeps that property for
the cases the rules are written for (section 7 says which cases are left), and states the exception once, here.

### 4.2 What option B is

The node keeps its secrets (section 2, the first three rows) in files in the data directory, each sealed with
AES-256-GCM under one 32-byte **operator key**. The operator key is read from an owner-only file **outside** the data
directory, created by a host command and never by the serving node. The AAD of each file binds the kind of the secret,
the network and the format version. A node that cannot read the operator key, or cannot open a sealed file, refuses to
start and never makes or overwrites a key.

### 4.3 The replacement sentences

Four texts change when this ADR is accepted. The first three are written (2026-12-10): ADR 0021 section 2.0, and
the two bullets of the governance design (section 4.6.10) with the node guide, "The data directory". The project's
rule file carries the fourth.

1. ADR 0021 section 2.0, replacing "It never holds plaintext, private keys or passwords.": "It never holds a user's
   plaintext, a user's private keys or passwords. Its own long-lived secrets (the per-network identity key, the node
   secret, the `pnet` key) are on disk only sealed under the operator key (ADR 0031), which it reads from an owner-only
   file outside the data directory, never from an environment variable, a flag value or a compose value."
2. Governance design 4.6.10, "No seed derives it": "the node persists it per network in its data directory, sealed
   under the operator key (ADR 0031)".
3. Governance design 4.6.10, "Host compromise": "Whoever can read both the data directory and the operator key file, or
   the node's memory, holds the key (threat model section 2.8); a copy of the data directory alone does not."
4. The project's rule on secrets at rest: "on disk outside `SQLCipher` or the operator-key seal of node secrets
   (ADR 0031)".

### 4.4 Other texts that follow

| Text | Change with the build (milestone M2.1) |
|---|---|
| Node guide, "Ports and addresses" | The peer id is kept across restarts; the paragraph about a new peer id at every start goes. |
| Node guide, "The data directory" and the settings table | "The data directory" states the seal, the rule to back the key file up apart from `/data` and where to keep it (written 2026-12-10). The settings table follows with the build: the operator key file setting (a path only) and the host command that makes the file. |
| ADR 0013 rows 11, 12, 18 and section 3.4 | Rows 37 to 40 of section 6.2 are added; row 11 becomes per network (the node secret and `NHK` are one per network, section 2); row 12 uses the `NHK` of the network the request arrived on; row 18 no longer lists the node identity as drawn inside libp2p; section 3.4 no longer lists the node's first identity as unhedged. |
| Threat model 2.8, 3.1 and 2.12 | The 2.8 paragraph, the section 3 entry and the change-log row are written (2026-12-10); R7 of section 7 is the item [threat model 2.12, "Node keys stay classical"](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals) (written 2026-12-10, with ADR 0012 section 8, R18); the row of section 7 for 3.1, in the form of 2.12, follows with the build. |
| `e2e/README.md`, "Node configuration" | The identity is no longer random at every start; the one-mount check becomes two mounts (section 5.7). |

## 5. Requirements on the implementation

### 5.1 The operator key file and its host command

1. **Content.** Exactly 32 bytes, raw: no header, no encoding, no newline. Made by `pigeon-crypto` from the operating
   system generator (the aborting draw path of ADR 0013 section 3.6). An all-zero block is refused when read.
2. **Where.** The path is a validated setting of the node (the path only, never the key). The file is outside the data
   directory: after every symbolic link is resolved, the resolved path is not inside the resolved data directory.
3. **Who makes it.** A host command (a separate subcommand, run by the operator on the host, never by the serving
   node) creates it with `O_CREAT | O_EXCL` at mode `0600`, refuses an existing path and refuses a path inside the data
   directory. The serving node never creates, repairs, replaces or deletes it. If the file is wrong, the node says so
   and stops (rule 4 of section 5.3). The create is the exclusive owner-only create of `pigeon-fsio`
   (`owner_only::create_new`), reached through `pigeon-platform` (ADR 0004 section 3).
4. **What the node checks, in this order, before it reads a byte.** The file is opened with `O_NOFOLLOW`, and every
   check reads the open descriptor: a regular file; owned by the node's user (`geteuid`); no group or other
   permission bit (`mode & 0o077 == 0`); one hard link; length exactly 32 (read at most 33 bytes). The parent chain
   follows rule 2 of the node guide's data directory rule (every ancestor owned by root or by the node's user and not
   writable by group or others unless it has the sticky bit). Then the bytes are read into a zeroizing block and
   refused if all zero. The reader is a function of `pigeon-platform`; its raw open and descriptor calls are
   purpose-typed functions of its leaf `pigeon-fsio`, which the node never names (ADR 0004 section 3).
5. **Where it lives in memory.** An `OperatorKey` secret type in `pigeon-crypto`: no `Debug`, `Display`, `Serialize` or
   `Clone`; zeroized on drop; a `Secret` block written in place, in locked memory (ADR 0001 section 2.6.1, "Storage"). The node holds it
   only while it opens or seals files at start; a later seal (the `pnet` key, milestone M3) reads the file again.
6. **Backup.** The operator guide says: keep a copy of the operator key file apart from every backup of `/data`. A
   backup that holds both is option A with extra steps (section 7, R2).

### 5.2 The sealed key file, one format for every kind

One file per secret per network. The name is a locator only (`node-secret.<instance>.v1`, `identity.<instance>.v1`,
`pnet.<instance>.v1`; `<instance>` is `public` or the lowercase hex SHA-256 of the network id, computed in
`pigeon-crypto`); what binds a file to its meaning is the AAD.

```text
offset  length  field
0       1       format version, 0x01 (a version window of [1, 1], ADR 0012 AG4)
1       1       kind byte (table below)
2       1       n, the length of the network id; 0 for the public instance, 1 to 255 for a private network
3       n       network id
3+n     12      AES-GCM nonce
15+n    32      ciphertext (the 32-byte secret)
47+n    16      AES-GCM tag
```

The file is exactly `63 + n` bytes. The AAD is `"pigeon.node.sealed-key.v1" || version || kind || n || network id`
(the purpose string is a proposed registry entry, section 6.2). The key is the operator key; the plaintext is the
32-byte secret.

| Kind byte | Secret | `n` allowed | Plaintext length | Loaded in M2 |
|---|---|---|---|---|
| `0x01` | Ed25519 identity key (the seed, 32 bytes) | 0 to 255 | 32 | yes |
| `0x02` | node secret | 0 to 255 | 32 | yes |
| `0x03` | `pnet` key | 1 to 255 | 32 | yes |
| `0x04` | reserved for the per-network ML-DSA-87 node key (milestone M3) | not fixed here | fixed by that work | no: refused |

The post-quantum node key adds a kind value and its own exact length; it does not change this layout. The
`PeerId` stays Ed25519 until then: `libp2p-identity` 0.3.0 has the key types Ed25519, RSA, secp256k1 and ECDSA only
(`src/keypair.rs`).

**The slot, not the header, decides.** The reader is told the slot it opens: the kind comes from the role of the file
(the identity key, the node secret or the `pnet` key slot of the node) and the network id from the configured network
(empty for the public instance). It never takes either from the file's own header. It reads at most 319 bytes (63 plus
the longest network id, plus one so that a trailing byte is seen), checks the version byte, then compares the header's
kind and `n` and network id with the slot's and refuses a difference with a typed error (`KindMismatch`,
`NetworkMismatch`) before any AEAD work. It then checks the exact length for that kind, and only then decrypts, with
an AAD built from the slot's expected values, not from the header. An unknown kind, a reserved kind, a length that is
not `63 + n`, trailing bytes, a version outside the window, an `n` that its kind does not allow, or a header that names
another kind or network is refused. So a file moved to another network, from the public instance to a private network
or the other way, or from one kind's slot to another's, is refused twice: by the header comparison and, if that were
bypassed, by the tag. One secret has one encoding.

### 5.3 Creating the files, the start order and the refusals

1. **One process per data directory.** Before it reads or creates a key file, the start takes an exclusive advisory
   lock on the data directory (the pattern of `pigeon_platform::profile_lock`, whose sidecar is opened and locked
   once through `pigeon_fsio::lock`, `File::try_lock`). Two processes with
   one key would sign as one witness twice (governance design 4.6.13, H1).
   The same lock covers every command that reads a key file: it takes the lock with a try that never waits, refuses with a
   typed error while a node serves or another command runs, and holds the lock for its whole run (`admission-token issue`
   and `invitation create` are such commands). Five commands take no lock and run beside a serving node: `health` (it
   reads the status file), `operator-key create` (it writes a file outside the data directory), `admission-token list`
   and `admission-token revoke` (they read no key file; they open the node's registry file, `mailboxes.db`, read-write,
   which the node also holds, and wait at most `REGISTRY_BUSY_TIMEOUT` for its writes), and `network-member` (it reads no
   key file; it opens the `directory.db` of a private network, read-write, and the node looks for its changes: ADR 0039
   section 2.3).
2. **Order at start.** (1) Check and read the operator key file (section 5.1). (2) Check the data directory (node
   guide) and take the lock. (3) Classify the files of each network (the table below). (4) First start only: make the
   node secret, seal it, write it, then derive `NHK`. (5) Make the identity seed hedged by `NHK`, seal it, write it.
   (6) Build the libp2p key from the opened seed (section 5.5). (7) Compute and store the proof of work if it is missing
   or does not verify. (8) Only now open the stores that bind the `PeerId`, build the swarm and listen.
3. **Nothing plain on disk.** A secret is sealed in memory before any file is created. No temporary file, pipe or log
   line holds a plaintext key.
4. **Refusals.** The start stops, with a typed error that names the path and the fix and carries no key bytes, when:
   the operator key file is missing, loose, owned by another user, a symbolic link, inside the data directory, of the
   wrong length or all zero; a sealed file does not open (wrong operator key, any byte of the AAD, nonce, ciphertext
   or tag changed); a sealed file is malformed (section 5.2); a file cannot be read for any reason other than "does not
   exist" (an error is never read as "absent"); or the set of files is inconsistent (the table). The node never makes
   or overwrites a node key in any of these cases.
5. **Creating a file.** The exclusive create of `pigeon_platform::key_files` (temporary file `O_CREAT | O_EXCL` at mode
   `0600` in the same directory, `fsync`, link without replacing, `fsync` of the directory), or a sibling in
   `pigeon-platform`, bound to the data directory lock of rule 1. Its file calls are `owner_only::create_new` and the
   `link_new` commit of the barrier of `pigeon-fsio`; no second copy of that code in the node or in `pigeon-platform`.
   A lost race is not an error: the start reads again and uses what is there.
6. **Permissions at start.** An existing sealed file is opened with `O_NOFOLLOW` and judged on the descriptor: regular,
   owned by the node's user, no group or other bit, one hard link, exact length. A temporary file left by a crash holds
   only sealed bytes, is never read as a key and is removed at the next start.
7. **No key in the status file, a log, a metric or an error.** Logs name the `PeerId` (public), never key bytes.
8. **State at start, per network.**

| Node secret | Identity key | Action |
|---|---|---|
| absent | absent | first start: make both (rule 2, steps 4 and 5) |
| opens | absent | a crash between the two writes, or a deleted identity file: make the identity key |
| opens | opens | normal start |
| absent | present | refuse (`NodeSecretMissing`): never make a node secret beside an existing identity key |
| any file does not open or is malformed | | refuse |

   A key made over a deleted identity file is a new `PeerId`; for a witness that is a new admission, not a restore
   (governance design 4.6.10, "Rotation"). The `pnet` file, when present, must open; when absent the network has no
   TCP `pnet` yet.
9. **The proof of work** is stored next to the identity key in the file `node-proof.public.v1` (the proof exists on the
   public instance only), in the clear, exactly 9 bytes ([ADR 0034 section 2.1](0034-node-peerid-proof-of-work.md)). It
   is public and any peer verifies it against the public key, so it is not sealed. A proof that does not verify against
   the stored key at the node's own difficulty ([ADR 0034 section 2.7](0034-node-peerid-proof-of-work.md)) is treated
   as absent and computed again; the key is never touched, so a floor raise never changes a `PeerId`. A new key always
   needs a new proof. This rule is the one home of the file; ADR 0034 points here. It is the one node file that the
   start replaces: a new proof is written with the replacing atomic write of `pigeon_platform::key_files` (exclusive
   temporary file, `fsync`, rename over the old file, `fsync` of the directory) under the data directory lock of rule 1.
   The sealed files are created only by the exclusive create of rule 5 and are never replaced.

### 5.4 Environment, arguments and descriptors

No node secret, `pnet` key source or operator key is ever read from an environment variable, a command-line flag, a
configuration value or a compose value: `/proc/<pid>/environ`, `docker inspect`, process listings and logs expose them.
The only source is an owner-only file; an inherited file descriptor is the only other source allowed and is not built
in M2. The setting that names the operator key file carries a path and nothing else. The node has no setting whose
value is key bytes, and a test lists every flag and every `PIGEON_` variable to say so.

### 5.5 The libp2p boundary

The node builds a libp2p `identity::Keypair` today. What the pinned libp2p-identity 0.3.0 and libp2p 0.57.1 sources
show (read in the pinned toolchain's cargo registry):

| Item | Traits and exposure |
|---|---|
| `identity::Keypair` | `Clone` and `Debug` (the `Debug` text holds the public key only); no `Display`, no `Serialize`; no `Drop` of its own; its Ed25519 variant holds an `ed25519_dalek::SigningKey`, which zeroizes on drop (the feature `zeroize` of `ed25519-dalek` 3.0.0 is a default feature and `libp2p-identity` does not turn it off) |
| `identity::ed25519::Keypair` | `Clone`, `Debug` (public key only); `to_bytes()` returns the 64 secret and public bytes in a plain array; `secret()` returns a `SecretKey` |
| `identity::ed25519::SecretKey` | `Clone`, `AsRef<[u8]>`, `Debug` (the name only); a plain `[u8; 32]`: no `Drop`, no zeroize |
| `Keypair::to_protobuf_encoding`, `derive_secret` | return the private key, or an HKDF output of it, in a plain `Vec<u8>` or `[u8; 32]` |
| `Keypair::ed25519_from_bytes(impl AsMut<[u8]>)` | builds the key from 32 bytes and zeroes the input on success; on a wrong length it returns an error and leaves the input |
| `Keypair::generate_ed25519` | draws from libp2p's own generator (ADR 0013 row 18): not used for a persistent key |

What the swarm keeps. `SwarmBuilder::with_existing_identity` takes the key by value. In libp2p 0.57.1 the TLS
configuration takes it by reference and signs one certificate for each end, keeping only the signatures; the QUIC configuration clones
it once and drops that clone when the transport is built (`Transport::new`); the builder drops its own copy when
`build()` returns. After `build()` the swarm holds the `PeerId` and one derived value: the QUIC stateless-reset key,
`HKDF-SHA-256(seed, "libp2p quic stateless reset key")` in a `ring::hmac::Key`. libp2p does not wipe that key, and it
does not reveal the seed.

The requirements:

1. **The wrapper.** `pigeon-crypto` holds the seed in a secret type (the node identity seed): no `Debug`, `Display`,
   `Serialize`, `Clone`, `PartialEq` or `Eq`; zeroized on drop; a locked `Secret` block written in place. It is the only form in
   which the seed leaves the opener. The node consumes it once, in one function, with
   `Keypair::ed25519_from_bytes(&mut block)`.
2. **The node-side holder.** One node type owns the `Keypair`: no `Clone`, `Debug`, `Display` or `Serialize`; it offers
   `public()`, `sign(..)`, and one function that hands a single clone to the swarm builder. Nothing else in the node
   names `identity::Keypair`.
3. **The bound on copies.** At most two live copies while the swarm is built (the holder's and the builder's), and one
   (the holder's) afterwards. Each is a `SigningKey`. The copies libp2p makes are the QUIC clone and the transient
   plain arrays of `secret()` and `derive_secret()` during the build; they are not held for the life of the process.
4. **Banned calls.** Product code in the node does not call `Keypair::generate_ed25519`,
   `to_protobuf_encoding`, `try_into_ed25519`, `derive_secret`, `ed25519::Keypair::to_bytes` or `secret`. The
   `clippy.toml` of the node lists them as disallowed methods, with a planted call that fails (the negative control).
   Tests may call `generate_ed25519`.
5. **Drawing.** The identity seed and the node secret are drawn in `pigeon-crypto` (section 6.2), never by libp2p.

### 5.6 Evidence the implementation must bring

1. A `trybuild` fail case for each missing trait of the wrapper and of the `OperatorKey` (`Debug`, `Display`,
   `Serialize`, `Clone`), bound to the real field types, and a zeroize test on the real field type. A hand-written
   marker impl is not evidence.
2. A canary: start the node with known test values for the operator key and the seed, then scan the captured logs at
   the most verbose level (also on each refusal), the status file, every file in the data directory (the sealed files
   must not hold the plaintext) and, when the process is killed with a fatal signal, any core file, for the canary in
   raw, hex and base64 form.
3. One start test per refusal of section 5.3, rule 4, and one per row of the state table; a known-answer vector for the
   seal, a test for every changed byte of the AAD, the nonce, the ciphertext and the tag, and one test
   for each mismatch between the file and its slot: another kind (the node secret file in the identity slot), another
   network, the public instance's file in a private network's slot and the reverse; each is refused before any AEAD
   work, and a file whose header was edited to match the slot still fails the tag.
4. A restart test: the same `PeerId` after a restart, and a start with another operator key refuses.
5. A mechanical check that fails when the `zeroize` feature of the resolved `ed25519-dalek` is off, which is what makes
   the `SigningKey` that libp2p holds zeroize (section 5.5), with its planted negative control (value V3 of section 8).

### 5.7 What a restore from backup means for a witness

The sealed files are written once and never rewritten, so a restore never brings back a different key, only older
state. For the witness that state is the vote store, and the rules are those of the governance design:

- A node restored from an older copy of `/data` keeps its key and may have voted after the copy was taken. H6 makes it
  vote only above every epoch it can find, H9 re-signs its head with a higher counter, H7 treats a vote or head of its
  own that its store does not hold as a key-exposure signal, and H10 closes the restore race while the dishonest
  witnesses stay within the margin (section 4.6.13). What stays open is R-W12 (ADR 0024 section 3.4).
- The operator rule of section 4.6.10 stands unchanged: never restore a witness's data directory from a backup; after a
  loss of state have the node expelled and admitted again with a new key; if a backup was restored anyway, declare it
  with the host command (W-4, section 4.6.13) before the node starts.
- Option B adds two facts. A copy of `/data` without the operator key file cannot start the node (rule 4 of
  section 5.3): the restore fails closed, and the node never makes a new key over the restored state. And B has no
  counter: it cannot tell a restored `/data` from an ordinary one, so detection stays with H10 c.

### 5.8 The `pnet` key in the harness, and the container

- **Harness hand-over.** Until the invitation work (milestone M3) there is no source of the `pnet` key except the
  end-to-end harness. The shipped node binary has no code that loads a key from the harness and no switch that turns
  such code on. The harness copies a fixed test operator key and one `pnet.<instance>.v1` file sealed under it into
  the volumes of its private nodes before they start. Both are public test values, kept in
  `crates/crypto/tests/vectors/pnet_key_file.txt`; a test of `pigeon-crypto` seals the file again and compares it. The
  sealer is exposed under the `test-support` feature only, until the invitation work (no product build compiles it).
  The node then reads the same sealed file it will read in production. A harness-only build feature of the node was
  rejected: the end-to-end node image is the release build.
- **The container.** The operator key file is a second mount: a read-only bind of an owner-only file owned by the
  node's user (`65532` in the image), at a fixed path such as `/run/secrets/pigeon-operator-key`. The end-to-end
  check "exactly one mount" becomes "the data volume read-write and exactly one read-only file mount". The harness makes
  each node's operator key with the host command in a one-off container, except for the private nodes, which take the
  fixed test key. Inside a container the check of section 5.1
  rule 2 sees only the container's paths: a host file inside the host directory or volume that backs `/data` passes it.
  The node guide tells the operator to keep the host file outside every directory and volume that holds `/data`, and
  the harness does so.

## 6. The custom-construction checklist (option B)

| Item | Answer |
|---|---|
| DoS cost paid before rejection | No network input reaches the loader: it runs at start, on local files. Before any AEAD it does a descriptor check and a read of at most 33 bytes (operator key) or 319 bytes (a sealed file) and a length, version, slot (kind and network id) and `n` check. One AES-GCM decrypt of 48 bytes per file follows; the number of files is bounded by the networks the operator configures. |
| Bypass paths | No plaintext or libp2p-encoded key file is read: the version byte refuses it, and there is no migration. No environment, flag or compose source exists (section 5.4). A file moved to another network or kind is refused by the slot comparison before any AEAD work, and fails the tag if that were bypassed (the AAD is built from the slot's kind and network id). A file cut or extended fails the exact length. An operator key inside `/data` is refused after links are resolved; a hard link to it is refused by the link count. A read error is never "absent". Two processes are refused by the lock. |
| Revocation and expiry timing | None for a sealed file: the key lives as long as the node's membership (governance design 4.6.10, "Lifetime and revocation") and is not rotated in v1. A node whose key may be exposed is expelled and its host joins again with a new key. Replacing the operator key does not revoke older copies of `/data`: the node key inside them is unchanged. Only a new node key does (value V1 of section 8). |
| Bootstrap and stale-state recovery | The state table of section 5.3, rule 8. A crash between the two writes leaves a node secret and no identity key, which the next start completes. A lost operator key means the node cannot start and has to get a new key (expelled and admitted again for a witness). A rolled-back `pnet` file brings back an older key and costs availability only (R3). |
| Secrets reaching env, disk or logs | The operator key is never in the environment, an argument or a log, and is held in a zeroizing type only while files are opened or sealed. The node secret, the identity seed and the `pnet` key are on disk only sealed; no plaintext temporary file exists (section 5.3, rule 3). Core dumps are off (`harden_process`, ADR 0001 section 2.7.2 item 4). The status file, logs and errors carry no key bytes. |
| Canonical form of hashed and signed inputs | A fixed layout, one encoding per value, exact length per kind, version window `[1, 1]`, a reserved kind refused. The AAD has fixed-length fields and a one-byte length before the network id. The `<instance>` name is the SHA-256 of the network id, and only a locator. The `PeerId` taken from the identity key is the canonical identity multihash of the Ed25519 public key (networks design 4.2.3 rule 6). |

### 6.1 What the nonce of each sealed file draws from

The operator key is the device secret that exists when a node file is made (ADR 0013 section 3.2 hedges a value
whenever a secret of 256 bits or more exists). The seal follows rows 6, 8 and 23 of ADR 0013: a nonce hedged with a key
derived from the sealing key, bound to the plaintext and the AAD. The root-key wrap takes its nonce from the root key
and `HK` (row 6); a node file takes its nonce from the plaintext, the AAD and `OHK`, the hedge key of the operator key.

### 6.2 New rows of ADR 0013 (proposed; domains are working names until registered in ADR 0001 section 2.3.1)

| # | Value | Length | Source and rule | `S` / `X` | Domain | `context` |
|---|---|---|---|---|---|---|
| 37 | Operator hedge key `OHK` | 32 | derived, not drawn | operator key | `pigeon.random.operator-hedge-key.v1` | none (plain HKDF, no `R`) |
| 38 | AES-GCM nonce of a sealed node file (kinds `0x01` to `0x03`) | 12 | `random::hedged`, `R` from the aborting draw path; bound to the plaintext and the AAD | `OHK` / plaintext (32) | `pigeon.random.node-file-nonce.v1` | u16 BE len(AAD) ‖ AAD |
| 39 | Node secret | 32 | `random::hedged`; the first value of a network, hedged with `OHK` because the operator key exists | `OHK` / none | `pigeon.random.node-secret.v1` | u64 BE process start time (ms) ‖ u64 BE per-domain counter ‖ u8 len(network id) ‖ network id |
| 40 | Identity key seed | 32 | `random::hedged`, after the node secret exists | `NHK` / none | `pigeon.random.node-identity-key.v1` | as row 39 |

The row numbers after 36 are reserved in the inventory of [ADR 0013 section 3.3](0013-randomness.md#33-inventory-every-random-value-with-a-security-role); this ADR takes rows 37 to 40.

`NHK` is row 11, derived from the node secret of the same network. Rows 39 and 40 replace the libp2p draw that row 18
lists for the node identity; the `PeerId` is therefore Pigeon-drawn and hedged, and the aborting path covers a failing
generator (ADR 0013 section 3.6). The purpose string `pigeon.node.sealed-key.v1` (AEAD associated data) is the fifth
registry entry.

## 7. Residuals

Each item has the form of the threat model section 2.12. **What B guards:** only copies of `/data` taken without the
operator key file (a backup, a snapshot, a copied or leaked volume). **What B does not guard:** host root, a container
escape, a reader of the node's memory, a copy of `/data` that includes the operator key file, and a rollback of a
sealed file to an older one. Without these statements B would give the look of protection and nothing else.

**R1. A stolen node key signs as the witness.**

- *Attacker:* whoever holds the operator key file and a sealed file (host root, a container escape, a backup that holds
  both) or reads the node's memory.
- *Bound today:* the thief authenticates as that `PeerId` in its network, signs votes and head messages as that
  witness, and signs rendezvous envelopes for that network until the node is expelled. That is one dishonest witness
  within assumption A-W, which tolerates at most `m(n)` of them (governance design 4.6.9); two votes that break H1
  or H2 are evidence for the administrators (H8); a vote or head of its own that the node's store does not hold is a
  signal to its owner (H7); the majority rule expels the node (4.6.10, "Lifetime and revocation"), and the node leaves
  the counted set after the expelling entry is final. The thief cannot sign as an administrator, reach an account key,
  read message content (the node holds ciphertext) or change governance alone. On the public network the thief
  impersonates one node whose data is signed or ciphertext; a client rejects a forged record by its signature.
- *Closes it:* inherent for this attacker (the host is trusted for the node, threat model 2.8); expulsion and a new
  key bound the damage.

**R2. A backup that holds the operator key file.**

- *Attacker:* whoever copies a backup, a volume or a disk that holds both the key file and `/data`.
- *Bound today:* the same as R1. The operator guide says to keep the key file apart from `/data` backups (section 5.1).
- *Closes it:* inherent; a hardware-backed source of the operator key narrows it (section 10).

**R3. A rollback to an older sealed file.**

- *Attacker:* a writer of `/data` (threat model 2.8).
- *Bound today:* the identity and node secret files are written once, so an older copy holds the same key; the proof
  file is re-verified; an older `pnet` file brings back an older transport key and costs availability only (the node
  cannot use TCP with `pnet` until it learns the current one; threat model section 3.1). B has no counter and cannot
  detect it.
- *Closes it:* inherent (an attacker that writes the disk can also replace the code, threat model 2.8).

**R4. Memory and swap.**

- *Attacker:* a reader of the node's memory, a swap file or a hibernation image.
- *Bound today:* the keys are in memory while the node runs. Core dumps are off. The wrapper and the `SigningKey`
  zeroize on drop; libp2p leaves transient plain copies (`secret()`, `derive_secret()`) during the build and the QUIC
  stateless-reset key for the life of the process (section 5.5). Secret types built on `Secret` (the operator key, the node secret, the node hedge key and the identity seed each
  hold one `Secret` block: sections 5.1 item 5 and 5.5 item 1 point to ADR 0001 section 2.6.1, "Storage") sit in locked pages,
  excluded from core dumps, where the host's `RLIMIT_MEMLOCK` allows (ADR 0001 section 2.7.1 rule 11); the libp2p
  copies above are not locked. The attacker is the host class of R1.
- *Closes it:* inherent for the host class; the node guide recommends encrypted swap.
- The `pnet` key: libp2p-pnet holds it in `PreSharedKey`, a plain copyable array that nothing wipes. One copy lives in
  the transport while the swarm runs, one more in each handshake in progress, and each connection holds two cipher
  states derived from it. The networks of a node and their keys are fixed at start, so freed memory holds no key that
  the process does not still use, and a reader of that memory reads the live key as well. *Closes it:* the key rotation
  work (milestone M3), which must leave no copy of a retired key in a running process.

**R5. A weak operator key.**

- *Attacker:* anyone who guesses a hand-made key file (`echo` into a file).
- *Bound today:* the node refuses an all-zero or wrong-length file and cannot judge anything else; the host command is
  the documented way to make one. The key is drawn by `pigeon-crypto` under ADR 0013's residual R1 (a subtly weak
  generator is not detected).
- *Closes it:* inherent.

**R6. A lost operator key.**

- *Attacker:* none; an availability loss.
- *Bound today:* the node cannot start; the secrets are unrecoverable by design. For a witness the host is expelled and
  admitted again with a new key (4.6.10).
- *Closes it:* inherent.

**R7. A classical node key.**

- *Attacker:* an attacker with a quantum computer, against the Ed25519 `PeerId` and the witness key.
- *Bound today:* the sealing is AES-256-GCM under a 256-bit key and holds; the identity key is classical; the node's
  signatures are not post-quantum. This joins the items of threat model 2.12.
- *Closes it:* the per-network ML-DSA-87 node key (milestone M3). Section 5.2 reserves kind `0x04` for it, so it fits
  this layout without a format break.

## 8. Values decided at acceptance

The four values that were open are decided (2026-12-10); section 11 holds the decision rows.

| # | Question | Answer |
|---|---|---|
| V1 | Is a host command that re-seals the files under a new operator key built in M2? | No: a rotation is a new node key; one fewer construction to review. |
| V2 | The exact length and name of the proof file. | `node-proof.public.v1`, exactly 9 bytes, replaced only by the atomic write of section 5.3, rule 9. |
| V3 | What fails when the resolved `ed25519-dalek` no longer zeroizes the `SigningKey` that libp2p holds. | A `cargo-deny` `[[bans.features]]` entry for `ed25519-dalek` (standard tool configuration) with `exact = true` and the full allow list of the features that the lock enables, so that a missing `zeroize` fails, with a planted negative control. |
| V4 | The five registry strings and rows 37 to 40 are proposals; the names may change at registration. | Registered by the implementation work. |

## 9. Consequences

- The node keeps one `PeerId` per network across restarts, the directory stores keep their one-time prekey batches,
  and the proof of work is paid once.
- The operator has one more file to make, mount and back up apart from `/data`.
- `pigeon-crypto` gains one typed sealer and opener, one secret type for the operator key and one for the identity
  seed. `pigeon-platform` gains the file reader and the data directory lock, whose raw file calls are purpose-typed
  functions of its leaf `pigeon-fsio` (the open without following a link, the lock sidecar). `crates/node` gains a key
  module and the holder of section 5.5. There is no new dependency, and no crate edge beyond `pigeon-platform` ->
  `pigeon-fsio` of ADR 0004 section 3, which the node never names; `pigeon-node` stays without `SQLCipher`.
- The first three rows of the scope table are never plaintext on disk. Plaintext of them exists only in memory.

## 10. Alternatives rejected

- **A passphrase typed at start.** A node runs unattended; an environment or compose passphrase breaks section 5.4.
- **The operating system's keyring, a kernel keyring or a TPM as the only store.** A container has no keyring of its
  own and a TPM is host-specific. They remain possible sources of the 32 operator-key bytes in a later version; the
  sealed file format does not change.
- **A `Docker` or `Kubernetes` secret store as a separate option.** It is a way to deliver the operator key file (a
  read-only file mount); the rules of section 5.1 apply to the mounted file.
- **Options A, C and D** are in section 3.

## 11. Decision rows

The rows of the decision log of the node secrets at rest, with the answer each one fixes and its date. The rules are in
sections 4 to 6 and the residuals in section 7.

| Topic | Decision |
|---|---|
| Where the long-lived node secrets live at rest (decided on 2026-11-22: option B of section 3) | The per-network identity key, the node secret and the `pnet` key are on disk only sealed with AES-256-GCM under one 32-byte operator key, which the node reads from an owner-only file outside the data directory, never from an environment variable, a flag value or a compose value. The AAD of each file binds its kind, its network and its format version (section 5.2). The node refuses to start, and never makes or overwrites a key, when the operator key file is missing, loose, owned by another user, inside the data directory, of the wrong length or all zero, or when a sealed file does not open (section 5.3, rule 4). The operator key is made once by a host command and backed up apart from `/data` (section 5.1). The exception to "no secret outside `SQLCipher`" is recorded here (section 4.1) |
| What the seal guards (decided on 2026-11-22) | Only copies of `/data` taken without the operator key file: a backup, a snapshot, a copied or leaked volume. It guards nothing against host root, a container escape, a reader of the node's memory, a copy that includes the key file, or a rollback to an older sealed file (the seal has no counter). Section 7 states each as a residual and the threat model, section 2.8, states the bound |
| The proof file and the four values that were open (decided on 2026-12-10; [ADR 0034](0034-node-peerid-proof-of-work.md)) | Proof file: `node-proof.public.v1`, next to `identity.public.v1`, in the clear, exactly 9 bytes, the proof of ADR 0034 section 2.1; public instance only. It is the one node file the start replaces, by the replacing atomic write of `pigeon_platform::key_files` under the data directory lock; sealed files are created only by the exclusive create and never replaced (section 5.3, rule 9). A proof that does not verify at the node's own difficulty is ground again for the same key. V1: no host command that re-seals the files in M2. V3: a `cargo-deny` `[[bans.features]]` entry for `ed25519-dalek` that requires `zeroize` (`exact = true`), with a planted negative control. V4: the five registry strings and rows 37 to 40 are registered by the build |
| The connections and peers of a private network (decided on 2026-12-22) | `--max-incoming-connections` (118) stays the total of the whole node, because the memory bound of [ADR 0021 section 2.14](0021-mailbox-write-permission.md) is sized for that many connections and a full set of limits for each network would break it with one network. Each private network takes `--private-max-incoming-connections` of it, 16 by default: the share of one source prefix, so one network costs the public instance no more than one source does. The dials to its own peers count in that share, because a dialled connection holds as much memory as an accepted one. The public instance keeps at least half of the total, or the start is refused, so that private networks never crowd out the public service: at the defaults a node runs at most 3. At most 8 `--private-peer` for each network, half of the default share, so that a network keeps places for members that dial in. The caps of a source prefix and of the IPv6 levels are the smaller of the node value and the share |

## Sources

- `crates/node/src/node.rs`, `crates/node/src/main.rs`, `crates/node/src/node/swarm.rs` (the identity made at every
  start); `crates/node/Cargo.toml` (`rusqlite` with `hooks` only).
- `crates/crypto/src/local_protection/seal.rs` (the AES-256-GCM seal of 32-byte blocks, its AAD and nonce shape);
  `crates/platform/src/key_files.rs`, `profile_lock.rs`, `hardening.rs`, `data_dir.rs`.
- libp2p-identity 0.3.0 (`src/keypair.rs`, `src/ed25519.rs`), libp2p 0.57.1 (`src/builder`), libp2p-quic 0.14.0
  (`src/config.rs`, `src/transport.rs`), libp2p-tls 0.7.0 (`src/lib.rs`, `src/certificate.rs`), ed25519-dalek 3.0.0 (`SigningKey`).
- [Node guide, "The data directory"](../guide/node.md#the-data-directory); `e2e/README.md`, "Node configuration".
- ADR 0004 sections 13.2 and 13.3; ADR 0013 sections 3.2, 3.4, 3.6 and rows 6, 8, 11, 12, 18, 23; ADR 0021 section 2.0.
- Governance design sections 4.6.9, 4.6.10 and 4.6.13 (H1, H6 to H10, W-4); the networks design sections 4.2.1, 4.2.3
  and 4.3.3.5 (not published).
- [Threat model](../security/threat-model.md) sections 2.2, 2.3, 2.8, 2.12 and 3.1.
