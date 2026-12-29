<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# How Pigeon Swarm works

This is the architecture reference of Pigeon Swarm. It describes the system **as it is built**,
so that an engineer or an auditor can understand the mechanics without reading the code: how
keys are made and kept, what is signed, how a message travels, what a node does and what it
stores, and where the post-quantum protection starts and stops.

Read it with three rules in mind:

- It describes code, not intentions. Normative values (sizes, limits, labels, flows) have one
  home each, in the [decision records](../adr/) and, for the flows, in
  [e2e/README.md](../../e2e/README.md), and this page links them instead of owning them. The
  [design index](v1-design.md) maps the numbered design sections that code comments cite to the record that holds each one now. Where a decision
  record says something else than the code does, this page says what the code does.
- Every paragraph ends with a `Source:` line: the crate and module path that hold the behaviour,
  or the decision record section that fixes the rule. Read those when you need the exact rule.
- It is checked against the code at each stage gate. Two guides list what the binaries do
  today, flag by flag: [the command-line client](../guide/cli.md) and
  [running a node](../guide/node.md). A test in each binary fails when its guide and its command
  line disagree.

Looking for the rule, the explanation and the code of one topic or flow? Start at [the map](map.md).

| Section | What it answers |
| --- | --- |
| [What happens when you use it](#what-happens-when-you-use-it) | Eight things a person does, as plain steps |
| [1](#1-the-parts-and-how-they-fit) | Which programs and crates exist, and who may depend on whom |
| [2](#2-post-quantum-protection) | What is protected against a quantum computer, and what is not |
| [3](#3-identity-and-keys) | Which keys exist, how they are made, how they are kept |
| [4](#4-records-what-is-signed-and-how-it-is-checked) | What is signed, and how a client and a node verify it |
| [5](#5-messages) | How a message travels from one device to another |
| [6](#6-nodes) | What a node does, limits and stores |
| [7](#7-device-linking-recovery-and-revocation) | How accounts move between devices |
| [8](#8-what-is-not-built-yet) | What is not built |

## What happens when you use it

Eight things a person does, each as plain steps and one diagram. All of them run today in
`pigeon-cli`. The desktop client runs all but two of them: adding a device and revoking one are
not in it yet, and the web client is not built (section 8). Each journey names its
command, links its walk-through in [the command-line guide](../guide/cli.md) and links the
sections of this page that hold the rules. A step says no more than those sections and the code
say. The journeys are checked against the code at each stage gate.

### Create an account

Command: `pigeon-cli create-identity` ([walk-through](../guide/cli.md#create-an-account-flow-f01),
flow F01). Rules: sections [3.2](#32-the-seed-and-the-account-keys),
[3.5](#35-the-password-and-the-root-key), [3.6](#36-what-is-on-disk-and-how-it-is-protected),
[4.1](#41-the-three-identity-records) and [4.3](#43-how-a-client-and-a-node-verify-a-record).

1. You type a password, twice. It opens the profile on this device.
2. The device makes a seed and shows it once, as 16 groups of four characters, each with a
   check letter. You write it on paper.
3. You retype the one group the program asks for. A wrong answer throws that seed away and
   starts again with a new one.
4. The device creates the profile: a database and its key files, with the root key wrapped
   under your password. The seed stays in it, sealed.
5. The device signs the account's records and publishes them at the node you named: the
   `IdentityDoc`, the `DeviceList` that lists this device, the device bundle and the one-time
   prekeys. A node takes a new account only if it allows new identities, has room and serves
   one of the networks you listed.
6. The device reads the two records back from the node and prints the account id.

```mermaid
sequenceDiagram
    participant U as You
    participant D as This device
    participant N as Node
    U->>D: Password, twice
    D-->>U: Seed, once, 16 groups
    U->>D: One group, retyped from paper
    Note over D: Create the profile, wrap the root key
    D->>N: IdentityDoc, DeviceList, bundle, one-time prekeys
    N-->>D: Stored
    D->>N: Read both records back
    D-->>U: account-id
```

The SDK can also sign and publish a `Profile` (a display name, a bio and two small
pictures, [section 4.1](#41-the-three-identity-records)); no command of the CLI does it yet
([section 8](#8-what-is-not-built-yet)).

Source: `pigeon-cli` `commands::identity` (`publish_identity`); `pigeon-sdk` `identity`
(`publish`); [ADR 0001](../adr/0001-seed-and-identity-derivation.md) sections 2.1, 2.2
and 2.6; [ADR 0014](../adr/0014-identity-record-transport.md) section 2.4.

### Unlock the app

Command: `pigeon-cli unlock` ([walk-through](../guide/cli.md#unlock-a-profile-flow-f04), flow
F04); every other command that opens the profile does the same first. **There is no server
login.** The password opens the profile file on this device, and `unlock` contacts no node.
Rules: sections [3.5](#35-the-password-and-the-root-key) and
[3.6](#36-what-is-on-disk-and-how-it-is-protected).

1. You give the password. `unlock` reads it from a pipe or a file, not from the terminal.
2. The device stretches it with Argon2id and unwraps the root key. A profile made with a system
   key store also asks that store for the value kept for this profile.
3. The root key unwraps the database key. Every open checks the stored rows before it reads one.
4. A wrong password and a wrong key store value give the same error, so nothing tells which
   one failed.
5. The device prints `profile unlocked: key protection os-keychain` or `password-only`. Pending
   own-device notices come first ([7.3](#73-own-device-notices)).

```mermaid
sequenceDiagram
    participant U as You
    participant D as This device
    participant K as System key store
    U->>D: Password
    Note over D: Argon2id, then unwrap the root key
    D->>K: Value of this profile (profiles with a key store only)
    K-->>D: Random value
    Note over D: Unwrap the database key, check the stored rows
    D-->>U: profile unlocked: key protection os-keychain
```

On a Mac with Apple silicon and macOS 26 or later the key store is the security chip, and the label is
the hardware one (section 3.5). Not built yet: hardware key stores on Linux and Windows
([section 8](#8-what-is-not-built-yet)).

Source: `pigeon-cli` `profile` (`credentials`), `main`; `pigeon-sdk` `profile`; `pigeon-crypto`
`kdf`, `local_protection`; [ADR 0002](../adr/0002-password-kdf.md) sections 2.1 to 2.6 and 2.11.

### Change the password

Command: `pigeon-cli change-password`
([walk-through](../guide/cli.md#change-the-password-flow-f05), flow F05). It contacts no node.
Rules: sections [3.5](#35-the-password-and-the-root-key) and
[3.6](#36-what-is-on-disk-and-how-it-is-protected).

1. You give the current password, then the new one twice.
2. The device opens the profile with the current password (and the key store value, on a
   profile that has one). A wrong one stops here and changes nothing.
3. It wraps the same root key under a key made from the new password and writes the key file
   again, with an atomic rename.
4. The database and its key do not change. From now on the old password is refused by the new
   key file.
5. An old copy of the key file (a backup) still opens with the old password, because only the
   wrap of the root key changed.

```mermaid
sequenceDiagram
    participant U as You
    participant D as This device
    U->>D: Current password, new password twice
    Note over D: Open the profile with the current password
    Note over D: Wrap the same root key under the new password
    Note over D: Write the key file again, atomic rename
    D-->>U: password changed
```

Not built yet: replacing the root key. No command does it or re-encrypts the database, so step 5
stays open ([section 8](#8-what-is-not-built-yet)).

Source: `pigeon-sdk` `profile` (`change_password`); `pigeon-crypto` `local_protection`;
[ADR 0002](../adr/0002-password-kdf.md) section 2.7.

### Add a device

Commands: `pigeon-cli link-device` on the new device and `pigeon-cli approve-link` on an
existing one ([walk-through](../guide/cli.md#link-a-second-device-flow-f06), flow F06). Rules:
section [7.1](#71-linking-a-new-device).

1. The new device makes a temporary identity in memory, publishes a temporary linking bundle at
   a node of the public network and shows a code and a check code. The code lives 120 seconds.
2. On the existing device you paste the code. It checks the node, the bundle and its three
   signatures, and shows its check code. You compare all four groups with the new device's.
3. You type `yes` and your password. The existing device sends one message to the new device:
   the seed, a nonce and the write grants that fit.
4. The new device shows the **account number** of the account it received. You compare it with
   the existing device's account number. If they differ, the new device refuses and wipes
   everything it received.
5. If they match, the new device makes its keys and registers its mailboxes. It answers once, into
   the existing device's mailbox.
6. The existing device signs `DeviceList` v+1 with the new key and publishes it. The new device
   waits at most 12 minutes for a list that lists its key, then writes its profile and
   publishes its bundle and prekeys. Without such a list it wipes what it made.

The seed was sent at step 3, so step 4 is a check and not a take-back: whoever received the
seed holds the account.

```mermaid
sequenceDiagram
    participant N as New device
    participant X as Node
    participant E as Existing device
    N->>X: Publish temporary linking bundle
    N-->>E: Code and check code, on screen
    E->>X: Fetch bundle, check fingerprint and signatures
    Note over N,E: You compare the check code
    E->>X: Provisioning: seed, nonce, grants
    N->>X: Read it, close the invitation
    Note over N,E: You compare the account numbers
    N->>X: One reply, into the existing device's mailbox
    E->>X: Publish DeviceList v+1 with the new key
    N->>X: Fetch the list, then publish bundle and prekeys
```

Not built yet: linking by QR code (the CLI links by the pasted code only), and sending the write
grants that do not fit the provisioning ([section 8](#8-what-is-not-built-yet)).

Source: see section 7.1.

### Revoke a device

Commands: `pigeon-cli devices`, then `pigeon-cli revoke-device`
([walk-through](../guide/cli.md#revoke-a-device-flow-f07), flow F07). Rules: sections
[7.4](#74-revoking-a-device) and [7.3](#73-own-device-notices).

1. You list the devices and read the fingerprint of the one to revoke
   ([3.3](#33-device-keys)).
2. You run `revoke-device` with its id. The command shows the device and asks you to type `yes`,
   then your password.
3. The device signs a `DeviceList` v+1 that marks the key revoked, keeps it and publishes it to
   one node of each network of the account that it knows; it reads the newest identity document
   first, because another device may have joined one. A revoked key never becomes active again
   ([4.3](#43-how-a-client-and-a-node-verify-a-record)).
4. When no network answers, nothing is signed. A network that did not take the list is named, also
   after a restart: `pigeon-cli receive` in that network sends the list again, and
   `pigeon-cli publish-device-list` finishes it when a new signature is needed.
5. When another device of the account sees the new list, it raises a notice, and each remaining
   device registers its mailbox again with a new write key, at a random time some hours later.
6. The revoked device finds out when it verifies its own list: it prints a notice and signs and
   sends nothing more for the account.

A contact that has not yet seen the new list still accepts the messages of the revoked device.

```mermaid
sequenceDiagram
    participant U as You
    participant D as This device
    participant N as Node
    participant O as Other devices
    U->>D: devices, then revoke-device with the id
    D-->>U: Shows the device, asks yes and the password
    U->>D: yes, password
    Note over D: Sign DeviceList v+1 with the key revoked, keep it
    D->>N: Publish the list
    O->>N: Later: fetch the list
    Note over O: Notice on each device, new write key some hours later
```

In the command line only `receive` runs the mailbox rotation and the re-check of the own list; the
desktop client runs both while an account is open ([section 8](#8-what-is-not-built-yet)).

Source: see sections 7.3 and 7.4.

### Recover from the seed

Command: `pigeon-cli recover` ([walk-through](../guide/cli.md#recover-an-account-on-a-new-device-flow-f08a),
flow F08a). Rules: sections [7.2](#72-recovering-from-the-seed) and
[3.2](#32-the-seed-and-the-account-keys).

1. You type a password twice and the seed, with its check letters or without. With letters,
   each group is checked and the ones that fail are named by number.
2. The device derives the account from the seed, fetches the `IdentityDoc` and the
   `DeviceList` from the node and verifies them under the seed's own keys. A mistyped seed
   derives another account that no node knows, and nothing is made.
3. It shows the account it found and does not wait for an answer. If that is not yours, press
   Ctrl-C at once: nothing has been made yet.
4. It makes the profile, takes the lowest free device id, signs `DeviceList` v+1 that keeps
   every entry and adds this device, and publishes it, then the bundle and the one-time
   prekeys. If another list was published meanwhile, it joins it and signs again above it.
5. If the command stops after its list may have reached a node, the profile stays, marked
   unconfirmed. `--finish`, `--give-up` or `--resume` settle it.

```mermaid
sequenceDiagram
    participant U as You
    participant D as New device
    participant N as Node
    U->>D: Password twice, then the seed
    D->>N: Fetch IdentityDoc and DeviceList
    N-->>D: Signed records
    Note over D: Verify under the keys the seed derives
    D-->>U: Account found
    Note over D: Make the profile, take the lowest free device id
    D->>N: Publish DeviceList v+1 with this device added
    D->>N: Publish bundle and one-time prekeys
```

A linked or recovered device starts with an empty chat history: linking and recovery bring back
the identity only, never past messages ([section 5.7](#57-local-chat-history)).

Source: see section 7.2.

### Verify a contact

Commands: `pigeon-cli add-contact`, then `pigeon-cli verify`
([walk-through](../guide/cli.md#verify-a-contact-flow-f09), flow F09). Rules: section
[5.6](#56-verifying-a-contact). The safety number here is not the account number of linking
([7.1](#71-linking-a-new-device)).

1. You and your contact each write a contact card with `receive` and swap the cards as files.
2. Each of you runs `add-contact` with the other's card. The device asks the nodes of the card for the account's
   records and stores the contact only when they verify. The contact starts as unverified.
3. The device prints the safety number, 60 digits. Once your contact has added you too, their
   device shows the same digits.
4. You call your contact and read the number to each other.
5. You pipe the number into `verify`. If all 60 digits match, the contact is marked verified.
   If they differ, nothing is recorded.
6. If a verified contact's identity changes later, `send` stops until you run `reconfirm` with
   the number compared again. An account whose identity changed before you accepted it is not
   accepted at all until you do the same.

```mermaid
sequenceDiagram
    participant A as You
    participant B as Your contact
    participant D as Your device
    participant N as Node
    B-->>A: Contact card, as a file (you send yours too)
    A->>D: add-contact with the card
    D->>N: Fetch IdentityDoc and DeviceList
    Note over D: Verify the records, store the contact as unverified
    D-->>A: Safety number, 60 digits
    A-->>B: Both read the number aloud, on a call
    A->>D: verify, number on standard input
    Note over D: Recompute from the keys it holds, compare
    D-->>A: contact verified
```

Source: see section 5.6.

### Talk to someone for the first time

Commands: `pigeon-cli receive` for the recipient and `pigeon-cli send` for you
([`receive`](../guide/cli.md#receive), [`send`](../guide/cli.md#send)). Rules: sections
[5.1](#51-what-works-today-in-one-paragraph), [5.3](#53-setting-up-a-session) and
[5.4](#54-intro-queues-first-contact).

1. The person you write to runs `receive`. It registers a mailbox at a node, writes a contact
   card (their account id and one to four node addresses) and waits.
2. They give you the card as a file. The command line has no other lookup: it cannot look up or
   publish a username. The node and the SDK have usernames ([section 6.5](#65-usernames)).
3. You run `send` with the card. The device proves the account on the card: it fetches the
   `IdentityDoc` from a node of the card and checks that its two keys hash to the account on
   the card. Then it fetches the device list and the bundles.
4. For each active device of that account it starts a session, pads and encrypts the message.
   You hold no write grant yet, so the message goes into that device's intro queue.
5. Their `receive` reads the intro queue, decrypts on copies of its state, verifies the records and
   the session binding, stores the contact and the session in one transaction, and only then
   shows the message.
6. Their reply carries a grant of their mailbox. From then on your next message is a `Put` into
   that mailbox.

```mermaid
sequenceDiagram
    participant S as You, sender
    participant N as Nodes
    participant R as Recipient device
    R->>N: receive: register a mailbox
    R-->>S: Contact card, as a file
    S->>N: Fetch IdentityDoc, DeviceList, bundle
    Note over S: Check the records, start the session, pad, encrypt
    S->>N: First message into the recipient's intro queue
    R->>N: Read the intro queue
    Note over R: Decrypt on copies, verify, one commit, then show
    R->>N: Reply into the sender's intro queue, with a grant
    S->>N: Next message: Put into the recipient's mailbox
```

The CLI sends the copies that no node took again with `resend --to <card>`, and `send` does it first
([section 5.1](#51-what-works-today-in-one-paragraph)). Not built yet: a lookup other than a card file (the CLI has no username
command), and a conversation view in the CLI. Each run sends or reads one message ([section 8](#8-what-is-not-built-yet)); the
SDK keeps the text of each 1:1 chat ([section 5.7](#57-local-chat-history)).

Source: see sections 5.1, 5.3 and 5.4.

## 1. The parts and how they fit

Pigeon Swarm today is three programs that talk over the network: the desktop client
`pigeon-client`, the headless client `pigeon-cli` and the node `pigeon-node`. The web client is
not built, and the Node.js binding for bots is empty.

| Crate | What it holds today |
| --- | --- |
| `pigeon-crypto` | Every cryptographic operation: libsignal (pinned to commit `b2a5c30`), ML-DSA-87 (`ml-dsa` 0.1.1), Argon2id (`argon2` 0.5.3), HKDF and SHA-256, and P-256 hash-to-curve for the hardware factor input. No other crate may depend on a cryptographic library. |
| `pigeon-crypto-primitives` | The seed derive: the HKDF of the 64 seed bytes behind one function per purpose (identity key, ML-DSA seed, history root key), each returning a type of its own that holds a locked `Secret`; beside it the object key of a history header and the record keys of the store, built the same way, the draw and hedged derivation of every random value, and the node key blocks (the operator key, the node secret and the node hedge key, with the seal of a new node key file). No function takes a label, a salt rule or a length, so a second caller can only recompute the same value; only `pigeon-crypto` depends on it, and its surface is a checked-in list. |
| `pigeon-crypto-base` | The plain items that `pigeon-crypto` and its key adapter both need: `Secret`, the locked block of the secret types (on the locked-memory port of `pigeon-platform`, its one internal edge), `DeviceId`, the account id length and their error. No cryptographic library; `pigeon-crypto`, its key adapter and the seed derive depend on it, and `pigeon-crypto` keeps their public paths. |
| `pigeon-proto` | The wire types (protobuf through `prost`), their size caps and their one canonical encoding. No cryptography. |
| `pigeon-core` | Domain logic with no I/O: accounts, envelopes, padding, the first-message frame, the receiving state machine, the rules of the own device list and of write grants. |
| `pigeon-store` | The client's encrypted local storage: a record backend behind a port, with `SQLCipher` as its one implementation, and the key files next to it. |
| `pigeon-sqlcipher` | The `SQLCipher` backend of that port: the only openers of the database; only `pigeon-store` uses it. |
| `pigeon-net` | The `libp2p` codecs of the two node protocols, shared by node and client. |
| `pigeon-platform` | Operating-system services: the target gate, process hardening, clocks, durable key files, the system key store adapter, terminal input without echo, the profile lock, the data directory check, a memory probe. Its raw file and clock calls are in the leaf `pigeon-fsio`, its Secret Service bus in the leaf `pigeon-secret-bus`, its macOS calls (Keychain, extended ACLs, the preferred languages) in the leaf `pigeon-macos`. |
| `pigeon-fsio` | The raw file and clock calls of `pigeon-platform`, behind functions whose argument types carry the policy (owner-only create, the durability barrier, the lock sidecar, the data directory); only `pigeon-platform` uses it. |
| `pigeon-secret-bus` | The checked D-Bus connection of the Secret Service adapter (Linux only); only `pigeon-platform` uses it. |
| `pigeon-win32` | The only crate with Win32 `unsafe` calls, behind safe functions; only `pigeon-platform` uses it. |
| `pigeon-macos` | The only crate with macOS `unsafe` calls: the Keychain calls of the system key store adapter, the extended ACL calls and the list of preferred languages, each behind a safe typed function; it depends on no internal crate and only `pigeon-platform` uses it. |
| `pigeon-image` | A pure-Rust image codec: the check and decode of a received lossy WebP picture. Only `pigeon-core` may depend on it, and it does, to check the thumbnails of a `Profile`. |
| `pigeon-new-device` | The new-device side of device linking: a state machine over ports. It has no edge to `pigeon-store` or `pigeon-platform`, so it holds the account secrets in memory only; only `pigeon-sdk` uses it. |
| `pigeon-keys` | The key adapter: the only crate with an edge to libsignal, and its public API names Pigeon types only. `pigeon-crypto` depends on it. |
| `pigeon-key-protection` | The key protection of a profile: set-up, unlock, change and clean-up of its key files, and the handle that keeps the root key; the only caller of the crypto and store functions that create, unlock and re-wrap a root key. `pigeon-sdk` depends on it. |
| `pigeon-directory` | The one fetch of a contact's device list for rule R3: the only crate that makes a fetched device list, through the directory charter. |
| `pigeon-directory-charter` | `DirectoryCharter`, the argument of the constructor of a fetched device list; only `pigeon-directory` and the crates allowed to name it depend on it. |
| `pigeon-key-protection-charter` | `KeyProtectionCharter`, the last argument of the key protection callees of `pigeon-crypto`, `pigeon-store` and `pigeon-platform`; only those crates and `pigeon-key-protection` may depend on it, and only `pigeon-key-protection` makes one. |
| `pigeon-sdk` | The use cases (create, recover, link, revoke, add a contact, send, receive, rotate the mailbox write key), the ports that reach a node, and `Handle`, the owned handle a front end holds (below). |
| `pigeon-libp2p-client` | The `libp2p` adapters of the ports of `pigeon-sdk`. |
| `pigeon-cli` | The headless client: its commands sit on top of `pigeon-sdk`, over the adapters of `pigeon-libp2p-client`. |
| `pigeon-node` | The node: `libp2p`, the directory of identity records and prekeys, mailboxes, intro queues. |
| `pigeon-node-charter` | `NodeCharter`, the argument of the challenge nonce draw of `pigeon-crypto` and the first argument of every node key function of `pigeon-crypto`; only `pigeon-crypto` and `pigeon-node` may name it, so no client can draw a node challenge or make a node key. |
| `pigeon-store-charter` | `StoreCharter`, the argument of the raw constructors of the stored revoked set and reload state of `pigeon-crypto`; only `pigeon-crypto` and `pigeon-store` may name it, so only the rows of the store become a stored set. |
| `pigeon-sdk-node` | Empty. |
| `pigeon-test-support` | The file and process helpers of the tests of other crates; a dev-dependency only, so no product build contains it. |
| `apps/client` | The desktop client `pigeon-client`: one window with the first-run set-up and the app shell. It holds an open account through `Handle` and reaches a node over the adapters of `pigeon-libp2p-client`. The web client is not built. |

```mermaid
flowchart TD
    cli["pigeon-cli"] --> adapters["pigeon-libp2p-client"]
    client["pigeon-client"] --> adapters
    adapters --> sdk["pigeon-sdk"]
    adapters --> net["pigeon-net"]
    sdk --> newdev["pigeon-new-device"]
    sdk --> store["pigeon-store"]
    sdk --> core["pigeon-core"]
    store --> core
    newdev --> core
    core --> crypto["pigeon-crypto"]
    core --> image["pigeon-image"]
    store --> crypto
    node["pigeon-node"] --> net
    node --> crypto
    crypto --> proto["pigeon-proto"]
    net --> proto
    crypto --> platform["pigeon-platform"]
    store --> platform
    node --> platform
    platform --> win32["pigeon-win32 (Windows only)"]
```

The diagram leaves out edges that a longer path already implies (for example `pigeon-sdk` also
depends directly on `pigeon-crypto`, `pigeon-proto` and `pigeon-platform`, and `pigeon-cli` on
`pigeon-platform`). The graph is fixed and checked by `tools/guards` (`just guards`, part of
`just ci`): `crypto` <- `core` <- `new-device` <- `sdk` <- `libp2p-client` <- {`cli`, `client`}, and `node`
depends only on `proto`, `crypto`, `net` and `platform`, never on `core`, `sdk` or `new-device`.
The node therefore runs none of the client's domain logic: it only checks signatures and sizes and
stores bytes.

Source: `Cargo.toml` of each crate; [ADR 0004](../adr/0004-crate-graph.md) section 3 (the table
of allowed edges) and section 13.2 (the rules); `tools/guards/metadata_check.py` (`ALLOWED_EDGES`).

`Profile`, the open profile of `pigeon-sdk`, is not `Sync`, and the messenger that sends and
receives borrows it, so no async task of a Node.js binding or a desktop client can hold one.
`Handle` is the type they hold instead. It starts one operating-system thread per profile; that
thread opens the profile, so the profile never leaves it, and keeps the messenger and every
receiver. The caller sends one command of a closed list over a bounded queue and waits for the
reply. The handle gives out no profile, no key and no closure to run on the profile, so what a
caller can do is the list of commands and reads. Commands run one at a time, in the order they
arrive. Reads of the profile that ask no node have a queue of their own and are answered also while
a command waits for a node, so a silent node does not hold up a list or a chat. A text that the
person sent is stored beside the running command, so a silent node does not hold it up either. A
full queue answers `Busy` and queues nothing. A caller that stops waiting cancels a read, but not
a send: a message that was read is confirmed to the node only after the caller has it. The
desktop client uses the handle for every open account; `pigeon-cli` calls the messenger itself, and
the Node.js binding, the other front end that needs the handle, is not built (section 8).

Through the handle a front end shows the number of a held contact (`contact_safety_number`), reads
its trust state (`contact_trust`) and takes the number the user typed (`verify_contact`,
`reconfirm_contact`). The typed number crosses the queue in a type that prints no digit; the
owner thread compares it with the number it computes from the keys the profile holds, a wrong
number writes nothing, and the refusal carries no digit. When an add is refused because the keys
of the account changed, the front end may hold only a card or a search entry; it gets the account
of the stored contact from `held_account_of_claim`, and that answer does not say that the contact
is accepted or verified. None of the five asks a node.
The paper-copy check (`check_paper_seed`) takes the seed the user typed in a type that prints
nothing and answers only match, no match, which groups to retype, or that the text is not a
seed; it compares the account the typed seed derives with the one of the profile and asks no
node.

Inside the same crate two types hold the keys of an open profile. `Vault` holds the root key and has one method per
use of it (seal or open one family of records); no method returns the key. `DeviceSigner` holds
the device key, and every signature made with it is a method of `PermittedSigner`, or of the `IntroSigner` that a
`PermittedSigner` turns into for one proof of the own intro queue. Only
`Profile::permitted_signer` makes one, and only after the check that this device has not been
removed (the refusal of [ADR 0027](../adr/0027-own-device-list-change-notice.md) section 2.4).
Each method takes the permit by value, so a permit serves one call, and it signs a typed
statement, never bytes. Both types are private to the crate; a lint ban on the methods that return
a key and a compile-fail test on the way to the signer keep the rest of the crate and the crates
above it from reaching a key.

Source: `pigeon-sdk` `handle` (`Handle`, `Command`, `Handle::spawn`, `HandleError::Busy`),
`profile::capability::vault` (`Vault`), `profile::capability::device_signer` (`PermittedSigner`,
`Profile::permitted_signer`); `crates/sdk/clippy.toml`;
`crates/libp2p-client/tests/ui/fail/profile_signer_is_crate_private.rs`;
[ADR 0028](../adr/0028-where-rules-and-ports-live.md) sections 2.5 and 2.9.

Every native binary starts the same way, before it reads its command line: it refuses to start
on a native target other than Linux and macOS, disables core dumps (on Linux a core limit of 1,
at which the kernel starts no dump program, an empty dump filter and `PR_SET_DUMPABLE=0`), checks
the operating-system random generator once and aborts the process if the check fails, refuses to start when `SSLKEYLOGFILE` is set, so no TLS secret
can reach a file, and refuses to start when the cryptographic self-test gives a wrong answer.

Source: `pigeon-platform` `target_gate`, `hardening`, `startup` (`secure_process`, called by
`pigeon-cli`, `pigeon-node` and `pigeon-client`); [ADR 0013](../adr/0013-randomness.md) sections 3.6 and 3.7;
`pigeon-crypto` `self_test`; [ADR 0001](../adr/0001-seed-and-identity-derivation.md) section 2.15.

The client and the node speak two request-response protocols over one authenticated `libp2p`
connection:

- `/pigeon/directory/0`: publish and fetch the public identity records, publish a device
  bundle and batches of one-time prekeys, fetch a bundle, publish a username record and read
  username records by full-handle key or by name key ([section 6.5](#65-usernames)).
- `/pigeon/mailbox/1`: register a mailbox, read it after a challenge, write a blob with a write
  proof, confirm read blobs, the intro queue and the device-linking requests.

Every request is read with a hard size cap, then checked for one canonical protobuf form,
before any field is used.

Source: `pigeon-net` `directory::codec`, `mailbox_v1`; `pigeon-proto` `directory`, `mailbox_v1`,
`one_body`; [ADR 0014](../adr/0014-identity-record-transport.md) section 2.1.

## 2. Post-quantum protection

What a quantum computer that records traffic today could read later, and what it could forge,
depends on the part. This table says what the code does; the roadmap is
[ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md).

| Part | Protection today | Post-quantum? |
| --- | --- | --- |
| Content of a 1:1 message | PQXDH with ML-KEM-1024, then the Triple Ratchet with SPQR | Yes, against recorded traffic |
| Identity records (`IdentityDoc`, `DeviceList`, `Profile`) | An `XEdDSA` and an ML-DSA-87 signature, both required | Yes |
| The `AccountId` | Commits to both identity public keys | Yes: the ML-DSA-87 key cannot be swapped under the same account |
| Who is on the other end of a session | The classical identity key, prekey signatures and the `XEdDSA` session binding | **No**: an attacker with a quantum computer who derives a listed device's key from its public key can open a session as that device |
| Mailbox, intro and device proofs | `XEdDSA` | No |
| The `libp2p` connection between client and node, and between nodes | TLS 1.3 with the hybrid X25519MLKEM768 key exchange and no other group; classical signatures | Yes, against recorded traffic. It protects metadata only |
| Community (group) messages | Not built | Not applicable |

Source: [ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md) sections 2.5, 2.6, 2.8 and 2.10
(section 2.10 is the wording the project uses in public).

### 2.1 PQXDH: the ML-KEM-1024 prekey

Every device publishes one ML-KEM-1024 prekey (FIPS 203) next to its signed X25519 prekey. A
session starts with libsignal's PQXDH, which mixes the shared secret of an X25519 exchange with
the one of an ML-KEM-1024 encapsulation to that prekey. Pigeon accepts exactly one KEM key type:
the serialized public key is 1569 bytes, a type byte `0x0A` followed by the 1568 bytes of
FIPS 203. libsignal itself still reads the round-3 Kyber1024 type `0x08`, of the same length;
Pigeon refuses it. `KemPublicKey::from_serialized` checks the length, the type byte and that
every one of the 1024 coefficients is below `q = 3329`, before libsignal reads the key. A key
that fails is `CryptoError::InvalidBundle`. The same check runs for a key that libsignal hands
back, and a stored secret key is accepted only when it has the type byte `0x0A`, embeds its
public key and decapsulates a fresh encapsulation. The Kyber prekey is signed by the identity
key, so its type byte cannot be swapped inside a bundle.

Source: `pigeon-crypto` `keys::kem` (`check_form`, `KemPublicKey::from_serialized`,
`KemSecretKey::from_serialized`); `pigeon-proto` `directory::limits` (`ML_KEM_1024_KEY_TYPE`,
`0x0A`); [ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md) section 2.6.

### 2.2 The Triple Ratchet with SPQR

After PQXDH, libsignal runs the Triple Ratchet: the Double Ratchet and SPQR, a post-quantum
ratchet that sends ML-KEM chunks inside the messages. Pigeon does not trust the pin to do this
forever. It refuses to keep or import any session record whose current state was not
established with PQXDH or does not carry the SPQR state, so every session that is stored is a
post-quantum one. The check runs when a record is imported and again whenever one is written,
whoever asks. A pin bump of libsignal re-reads both flags.

Source: `pigeon-crypto` `session::floor` (`FLOOR`, `meets`, `require`);
[ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md) section 2.6 ("Floor").

### 2.3 The ML-DSA-87 identity key

The seed also derives an ML-DSA-87 key (FIPS 204): its 32-byte seed ξ comes from the seed with
the label `pigeon.identity-pq.v2` (section 3.2). The public key is 2592 bytes and a signature
4627 bytes. The key is built from ξ for each signature and dropped after it; each signature is
randomized with one 32-byte block from the operating-system generator, and the record's domain
is the FIPS 204 context string. Verification checks both lengths first and never panics on
network input. The identity records carry both signatures and every verifier requires both
(section 4.3). The `AccountId` hashes both public keys (section 3.2), so a record that pairs the
classical key of an account with another ML-DSA key hashes to another account and is refused
before any signature is checked.

Source: `pigeon-crypto` `identity_pq`, `dual_signature`, `account`;
[ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md) sections 2.4 and 2.8;
[ADR 0001](../adr/0001-seed-and-identity-derivation.md) section 2.9.

### 2.4 What it costs on the wire

A session-starting message is longer than a ratchet message of the same size bucket, because it
carries the PQXDH material. The extra bytes come from libsignal's `PreKeySignalMessage`, which
wraps the ratchet message (`wire.proto` and `protocol.rs` at the pinned commit):

```text
outer version byte                                        1
kyber_ciphertext: tag 1 + length 2 + (type byte 1 + 1568)  1572
base_key:         tag 1 + length 1 + 33                      35
identity_key:     tag 1 + length 1 + 33                      35
registration_id:  tag 1 + varint 1..2                        2..3
signed_pre_key_id, kyber_pre_key_id: tag 1 + varint 1..5 each  4..12
pre_key_id (only when a one-time prekey was used): tag 1 + varint 1..4   0 or 2..5
message field:    tag 1 + length 2..3                        3..4
                                                          ----------
                                                  1652 to 1667 bytes
```

That is about 1.6 KiB, mostly the ML-KEM-1024 ciphertext. A node that sees a blob length can
therefore tell a session-starting message from a ratchet message of the same bucket. The SPQR
field is carried by both kinds of message and is not part of this difference. The code bounds the
whole overhead of a session-starting message, the PQXDH material and libsignal's framing
together, to at most 2 KiB: the padded plaintexts of the three smaller buckets leave 3 KiB
under the bucket and the largest leaves 4 KiB (`CIPHERTEXT_OVERHEAD_BYTES`), and
`the_largest_plaintext_fits_the_largest_blob_after_a_session_starting_message` requires the
measured overhead plus half of that reserve (kept free for the padding header) to fit in it.

The other cost is the published bundle: its ML-KEM-1024 prekey is 4 + 1569 + 64 = 1637 bytes
(id, key, signature), and the dual signature adds 7219 bytes to an `IdentityDoc` and 4627 bytes
to every `DeviceList` and `Profile` (section 4.1).

Source: `pigeon-core` `padding` (`PADDED_PLAINTEXT_BYTES`, `BUCKET_BYTES`);
`pigeon-crypto` `session` (`CIPHERTEXT_OVERHEAD_BYTES`), `keys::kem` (`KEM_PUBLIC_KEY_LEN`),
`bundle_wire`; `crates/crypto/tests/it/session.rs`;
[ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md) section 3.3.

### 2.5 The roadmap

[ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md) section 2.5 names the stages. Q0, the
confidentiality of 1:1 chats, and Q2, the dual signatures on the records, are built and are
described above. Q1, post-quantum community messages, is not built: OpenMLS is not a dependency
yet (section 8). The hybrid post-quantum key exchange of the `libp2p` connection is built, over TCP
and over QUIC: the TLS handshake offers X25519MLKEM768 and nothing else, so a peer without that
group gets no connection (ADR 0012 section 7, item 9, and residual R5 in section 8). Post-quantum
authentication of the connection is planned for the nodes of a private network only (milestone M3,
not built yet), and inside libsignal it is not planned; the roadmap's review at each stage gate
(PQ-16) watches the libraries for it. Pigeon's own session
binding gets a second, post-quantum signature by a per-device ML-DSA-87 key in milestone M2
(planned, not built; ADR 0012 residual R3). Until then the classical authentication of sessions
stays the residual of section 2's table, and the safety number does not show an attacker with a
quantum computer.

Source: [ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md) sections 2.5, 2.6, 2.10, 7
(item 9) and 8 (R3, R5); `Cargo.toml` (no `openmls` entry).

## 3. Identity and keys

### 3.1 The keys that exist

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
| Record tag key, record-set key | 32 bytes each | HKDF from the database key | Memory only, for one connection |
| Temporary linking identity | Curve25519 identity, device key and prekeys | Random | Memory only, for one invitation |
| Operator key | 32 bytes | Random, by `pigeon-node operator-key create` | An owner-only file outside the data directory |
| Node secret, node identity seed | 32 bytes each, one pair per network | Random, made once at the first start: the node secret is hedged with the operator key, the identity seed with the key derived from the node secret | Sealed under the operator key (AES-256-GCM), in the data directory |
| Node identity | Ed25519 (`libp2p`) | Built from the node identity seed at every start | Memory only, with the seed sealed on disk |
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
formula is in [section 3.4](#34-randomness) and in
[ADR 0013](../adr/0013-randomness.md) section 3.2 (the decision row is its section 10). A
**wraps** or **seals** edge says how a key is protected at rest: AES-256-GCM under the root
key, or under the wrap key for the root key itself ([section 3.5](#35-the-password-and-the-root-key)).
Three keys have both edges: the device auth key, the mailbox keys and the database key are made
by the hedge and then sealed or wrapped under the root key. The hedge does not reach the seed,
which has no secret to mix with yet (ADR 0013 section 3.4).

The loop from `RK` through `HK` and the key store value to the wrap key is an order in time,
not a cycle: the root key exists first, `HK` comes from it, the hedge makes the key store
value from `HK`, and only then does the wrap key take the value as its factor (ADR 0013
section 3.3, row 20).

Source: `pigeon-crypto` `seed`, `derive`, `account`, `random`, `local_protection`;
[ADR 0013](../adr/0013-randomness.md) sections 3.2 to 3.4.

### 3.2 The seed and the account keys

The seed is libsignal's `AccountEntropyPool`: 64 characters of the alphabet `[0-9a-z]`. It is
generated by libsignal with the project's random source and copied straight into a locked
`Secret` block. At creation the CLI shows it once as 16 groups of 4 characters, each followed by
one check letter (ISO/IEC 7064 MOD 37,36 over the group number and its 4 characters), and asks
the user to retype one group chosen at random, with or without its letter; a wrong answer
throws the seed away and starts again with a new one. When a user types a seed, upper case is
folded to lower case and twelve separator characters (space, tab, CR, LF, no-break space, the
hyphen and six Unicode dashes) are skipped; any other character is refused, and exactly 64
characters (the seed) or exactly 80 (the seed with its 16 check letters) must remain. With
letters, each group is checked before anything is derived and the groups that fail are named
by number; the letters are never part of the seed and no hash or key uses them.

Source: `pigeon-crypto` `seed`, `seed::generation`, `seed::typed`, `creation`;
[ADR 0001](../adr/0001-seed-and-identity-derivation.md) sections 2.1, 2.2 and 2.6.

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
bytes. The `AccountId` commits to both public keys
([ADR 0001](../adr/0001-seed-and-identity-derivation.md) section 2.9), so a record that
carries the classical key of an account next to another post-quantum key hashes to another
account and is refused before any signature is checked. Neither private key is ever stored:
every device that holds the seed derives the same two keys, which is why the seed alone
recovers an account. A third label, `pigeon.history.v1`, derives the root key of the encrypted
history format, which `pigeon-crypto` can already seal and open; no use case outside it calls
that yet.

Source: `pigeon-crypto` `derive`, `identity`, `identity_pq`, `account`, `history`;
[ADR 0001](../adr/0001-seed-and-identity-derivation.md) sections 2.3 and 2.9.

A public identity key is accepted from outside only in canonical form: exactly 33 bytes, type
byte `0x05`, bit 255 clear, `u < p`, in the prime-order subgroup, and it must serialize back to
the same bytes; the ML-DSA-87 key must be exactly 2592 bytes. The `AccountId` can only be
computed from a pair of keys that passed those checks, so one key set cannot have two ids. The
reverse does not hold: one classical key can sit in many accounts, so every check looks up the
keys that were verified for an `AccountId`, never the classical key alone. The same check
applies to device keys, mailbox keys and prekeys.

Source: `pigeon-crypto` `identity` (`IdentityPublicKey::from_serialized`), `keys::curve`;
[ADR 0001](../adr/0001-seed-and-identity-derivation.md) section 2.9.

### 3.3 Device keys

Each device has its own authentication key, separate from the account identity and not derived from
the seed. It is listed in the account's `DeviceList`, so any node and any contact can verify what it
signs: the device bundle, the batches of one-time prekeys, the session binding of a first message
and the read and confirm proofs of the device's intro queue. A device also has a registration id
(drawn once and put in every bundle) and a device id. The short fingerprint shown to users is the
first 10 bytes of `SHA-256("pigeon.device-fingerprint.v1" || device public key)`, written as 16
Crockford base32 symbols in four groups (`XXXX-XXXX-XXXX-XXXX`); code compares keys, never
fingerprints.

Source: `pigeon-crypto` `device_auth`, `registration_id`, `device`, `device_fingerprint`;
[ADR 0001](../adr/0001-seed-and-identity-derivation.md) section 2.10.

The prekeys follow libsignal's PQXDH (section 2.1): one signed X25519 prekey and one ML-KEM-1024
prekey, both signed by the identity key, and X25519 one-time prekeys. A one-time prekey id is
drawn at random from `1..=0xFF_FFFF` and never one the device used before, so a node cannot count
how many keys a device made. One batch holds at most 100 one-time prekeys, and a device holds at
most 100 private one-time prekeys; a new batch is merged into the held set and refused when it
would go over the cap or repeats an id.

Source: `pigeon-crypto` `prekeys`, `prekey_batch`; `pigeon-store` `prekey_ids`,
`private_prekeys`; [ADR 0014](../adr/0014-identity-record-transport.md) sections 2.6 and 2.8.

### 3.4 Randomness

All randomness in `pigeon-crypto` goes through one path. Each draw reads the operating system
generator; a failure is never retried: the process writes one fixed line to standard error and
aborts. The first draw of a process also runs a health check (two 32-byte blocks, refused when
either is all zero or both are equal); the CLI, the node and the desktop client run it at start (section 1).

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

Source: `pigeon-crypto` `random`, `random::process_context`, `local_protection::hedge_key`;
[ADR 0013](../adr/0013-randomness.md) sections 3.1, 3.2, 3.6 and 3.7.

### 3.5 The password and the root key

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
`kdf::cost`; `pigeon-crypto-primitives` `password`; [ADR 0002](../adr/0002-password-kdf.md) sections 2.1 to 2.5.

The wrap key is one HKDF over `pw_key` and the factor, with a label per mode, so no two modes
can share a key:

```text
pigeon.unlock.v1         IKM = pw_key || factor (64 bytes)   salt = none
pigeon.unlock.pwonly.v1  IKM = pw_key (32 bytes)             salt = none
pigeon.unlock.nopw.v1    IKM = factor (32 bytes)             salt = 16-byte per-wrap salt
wrap_key = HKDF-Expand(HKDF-Extract(salt, IKM), label, 32), SHA-256
```

Three tiers are reachable today. **T0** (`pigeon.unlock.v1` too) needs the password and two results
of the security chip of a Mac with Apple silicon and macOS 26 or later: a P-256 agreement and an
ML-KEM-1024 decapsulation. A copied disk does not hold them. A chip that may be there and cannot
answer stops the creation as a locked keyring does. While the chip is asked with a stored key, the file
`<profile>.chip-asked` is there: if the program ends in between, the next unlock answers "try again"
once without asking the chip. **T1** (`pigeon.unlock.v1`) needs the password and a 32-byte
random value that the system key store keeps; on Linux this is the Secret Service of the
desktop session. The factor is `HKDF-SHA256(value, info = "pigeon.factor.os-keychain.v1")`.
**T2** (`pigeon.unlock.pwonly.v1`) is the password alone; a new profile gets it only when no
key store exists, for example in a container. A store that exists but cannot answer (a locked
keyring) stops the creation instead, unless the user asks for T2 with `--password-only`. Before a T1 item is created, its name goes into a
per-profile attempt list (at most 8 entries), so an item whose creation answered late can be
found and removed later. The factor-only mode `pigeon.unlock.nopw.v1` exists in the code, but the product
never selects it, and no TPM adapter is built. Every native target other than Linux and macOS refuses to create or open a profile,
so no other key store adapter is needed yet.

Source: `pigeon-crypto` `kdf::combine`, `factor`, `local_protection::factor_modes`,
`local_protection::factor_modes::os_keychain`; `pigeon-crypto-primitives` `unlock`, `factor`; `pigeon-platform` `keystore`,
`keystore::selection`, `keystore::secret_service`, `key_files::attempt_list`, `target_gate`;
[ADR 0002](../adr/0002-password-kdf.md) section 2.6; [ADR 0008](../adr/0008-keystore-second-factor.md).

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

### 3.6 What is on disk, and how it is protected

A profile is a database file and a few small files next to it:

| File | Content |
| --- | --- |
| `<profile>` | The `SQLCipher` database. |
| `<profile>.rootkey` | Version, the wrapped root key (80 or 94 bytes), the wrapped database key (61 bytes). No secret in the clear. |
| `<profile>.locator-<kind>` | On T1, the name of the key store item; on T0, the key files of the chip, which only that chip can use, and an ML-KEM ciphertext. Not a secret. |
| `<profile>.t1-attempts` | The T1 attempt list. |
| `<profile>.chip-asked` | On T0, there only while the security chip is asked. Empty. |
| `<profile>.lock` | The lock that lets one process open the profile; no data. |

The key files are written owner-only (`0600`), with `fsync`, an atomic rename and a directory
`fsync`.

The database key is 32 random bytes, hedged with `HK`. `SQLCipher` gets it in raw-key form (`PRAGMA
key = "x'<64 hex>'"`), so `SQLCipher`'s own PBKDF2 is not used; the password work is the Argon2id
above. The store applies and reads back a fixed policy on every open: `cipher_memory_security` on
(set before the key), no `SQLCipher` log, `secure_delete` on, a rollback journal (no write-ahead
log), temporary data in memory, `synchronous = EXTRA` and `fullfsync` on.

`SQLCipher` authenticates each page alone, so an attacker who can write the file and holds an
older copy could put one old page back. The store therefore tags every record row with an
HMAC-SHA256 under a key derived from the database key, and keeps a keyed sum over the tags of
all rows in a head row. The tags and the sum are made above the storage backend, which is a port
of thirteen row operations; `SQLCipher` is its only implementation, and the set of backends is
closed. Every read checks the tag; every open runs `PRAGMA quick_check` and
compares the sum. At open, a set of rows that is not the whole set of one committed state is
refused. An older overflow page passes the open and is refused at the read of its record, which
then cannot be read or changed. While the profile is open, a writer of the file can make a read
return an earlier whole value, until the next open refuses the file. Putting back the whole file
is a rollback that this does not detect: [ADR 0002](../adr/0002-password-kdf.md) section 2.10
(risk R7) accepts it.

Source: `pigeon-store` `key_files`, `database`, `database::sqlcipher`; `pigeon-crypto`
`local_protection::database_key`, `local_protection::record_tag`; `pigeon-platform`
`key_files`, `profile_lock`; [ADR 0002](../adr/0002-password-kdf.md) sections 2.10 to 2.12 (the
database key, the settings and the record tags);
[ADR 0008](../adr/0008-keystore-second-factor.md#210-the-locator-file) section 2.10 (the key
files and the profile lock).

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
about itself, each contact with its pinned key, its trust state and its last accepted records,
the libsignal session records and the own-device notices. A received write grant (one record per
sender device and network) keeps its mailbox id, public key and registration version in the
clear inside the database and its private write key in the sealed form of the table above.

Source: `pigeon-crypto` `local_protection::seal`, `seal::scalar`, `seed_wrap`,
`device_key_wrap`, `mailbox_key_wrap`, `prekey_wrap` (all under `local_protection`);
`pigeon-store` `lib` (one module per record), `received_grants`;
[ADR 0001](../adr/0001-seed-and-identity-derivation.md) section 2.5.

In memory, every fixed-length secret type (seed, identity keys, device key, mailbox keys, root
key, password key, factor and the rest) lives in a locked block that has no `Debug`, `Display`,
`Clone`, `Serialize` or byte getter; compile-fail tests hold that. Each block is a page-rounded
mapping of its own, locked in memory (`mlock`) and, on Linux, excluded from core dumps
(`MADV_DONTDUMP`); on drop it is zeroed, unlocked and unmapped. A host that refuses the lock
gets a zeroizing heap block instead, and the process writes one fixed line to standard error,
once. The variable-length secret buffers (message plaintexts, serialized session records, decrypted
store rows, the typed password and seed lines before they are parsed, a pasted linking code) are
zeroizing heap buffers that are not locked, and every page can reach a hibernation image
(threat model section 2.2). Some library internals (the AES key schedule inside libsignal, stack copies inside
`hkdf` and `ml-dsa`, and the stack copies that libsignal's `AccountEntropyPool` can leave when
a seed is generated) are not wiped; the module documentation names each one.

Source: `pigeon-crypto-base` `secret`, `pigeon-platform` `locked_memory`, `pigeon-crypto-primitives`
`seed`, `pigeon-crypto` `seed::generation`, `lib` (secret-type policy), `tests/secret_types_ui.rs`;
[ADR 0001](../adr/0001-seed-and-identity-derivation.md) sections 2.7 and 2.12.

## 4. Records: what is signed, and how it is checked

### 4.1 The three identity records

An account publishes three public records, each with a version that only goes up:

- `IdentityDoc`: the two identity public keys and the networks the account is in (at most
  64 network ids of 1 to 255 bytes).
- `DeviceList`: every device key ever listed, with the device id it was added under and its
  state, `listed` or `revoked` (at most 1024 entries).
- `Profile`: a display name (at most 128 bytes), a bio (at most 190 characters and 760 bytes),
  optional inline thumbnails of an avatar
  (192 x 192, WebP, at most 12 KiB) and a banner (768 x 256, WebP, at most 24 KiB), and
  references (SHA-256, length, format, size) to their originals.

Each of the three also carries a `format` (the version of its signing domain, 2 today), a list
of capability ids (at most 32) and a list of extensions (at most 8, each a type, a critical flag
and opaque bytes, at most 4096 bytes of values in total). No capability id and no extension type
is defined yet. A reader refuses a record with an extension it does not know that is marked
critical, keeps an unknown non-critical extension byte for byte inside the signatures, and keeps
an unknown capability without acting on it. A device that publishes a new version copies the
unknown capabilities and non-critical extensions of the record it replaces, so an older device
never erases what a newer one published.

Each record is **dual-signed**: an `XEdDSA` signature by the identity key and an ML-DSA-87
signature by the post-quantum identity key, over the same message. The message is not the
protobuf bytes; it is rebuilt from the decoded values as `domain || layout`, with fixed-width
big-endian integers, a length before every variable part and a count before every list:

```text
IdentityDoc  "pigeon.identity-doc.v2" || account_id (32) || u64 version
             || identity_public_key (33) || identity_pq_public_key (2592)
             || u8 count || count x (u8 len || network_id)          ascending
             || extras
DeviceList   "pigeon.device-list.v2"  || account_id (32) || u64 version
             || u64 floor || u32 compacted_count
             || u16 count || count x (device key (33) || u8 device_id || u8 state
                                      || u64 added_at)                ascending key
             || extras
Profile      "pigeon.profile.v2"      || account_id (32) || u64 version
             || u16 len || display_name || u16 len || bio || thumbnails
             || original references
             || extras
extras       u8 count || count x u32 capability                    ascending
             || u8 count || count x (u32 type || u8 critical || u16 len || value)
                                                                   ascending type
```

A `DeviceList` carries a checkpoint: `floor` is a version and `compacted_count` the number of
tombstones the owner dropped below it. Every entry records `added_at`, the version of the first
list that listed it, so a key absent from a list and first listed below its floor counts as
revoked; the floor never goes down and the count never shrinks. The owner compacts only when an
addition finds the list at its 1 024 entries.

The `format` field is not repeated in the layout: it selects the domain, so a changed format
fails both signatures.

The domain doubles as the FIPS 204 context string of the ML-DSA signature. A record is at most
65 520 bytes.

The display name and the bio are free text and untrusted. Neither may hold a control character
(the bio may hold line feeds), so a program that prints a contact's text cannot be made to rewrite a
terminal; the bio is counted in Unicode scalar values, never graphemes. An empty bio is absent.

**Your own profile.** `Messenger::publish_own_profile` (in the SDK) checks every field and
every picture before it signs; a picture with camera metadata (`EXIF`, `ICCP`, `XMP`) is
refused, so none is ever signed. The version is the held one plus one, the unknown capabilities and
extensions of the held profile are carried forward, and the signed bytes are stored in the profile
file before the first request leaves, so a resend sends the very bytes. If another device of the
account already published a newer version, the node answers `STALE`: the device reads that profile,
verifies it with its own keys, holds it, and returns an error so the edit is applied again on top of it.

**A contact's profile.** `Messenger::fetch_contact_profile` asks the nodes of the contact's card
and `Messenger::contact_profile` shows what is held. The bytes are checked in this order: size,
canonical form, format, caps and text rule; the account of the record equals the contact's; the
version is above the held one (the very bytes held again change nothing and cost no signature);
then both signatures, against the keys the stored contact record pins and never a key the record
or the node supplies. Only a verified newer profile replaces the held one. A picture that fails
the picture check is dropped and the rest of the profile is shown.

Source: `pigeon-proto` `identity_records`, `identity_records::layout`,
`identity_records::limits`; `pigeon-crypto` `identity_records`, `dual_signature`;
[ADR 0011](../adr/0011-identity-signing-domains.md) sections 2.2 and 2.6.

### 4.2 The canonical encoding rule

A value that is hashed or signed must have exactly one encoding, so that nobody can make two
byte strings that mean the same record. Every reader applies, in this order:

1. The size cap, before protobuf reads a byte; the entries of repeated fields are counted from
   the bytes before protobuf collects them.
2. Protobuf decoding, then a re-encode that must give exactly the received bytes. This refuses
   unknown fields, fields out of order, explicit default values and padded varints. Then the
   record's `format` must be 2; any other value is refused before any other check.
3. Exact field lengths, lists in strictly ascending order, closed lists of states and formats,
   and an unknown extension marked critical is refused.
4. Every key in canonical form (section 3.2), before anything is hashed.
5. Every `XEdDSA` signature with a canonical scalar (`s < L`). An ML-DSA signature must be exactly
   4627 bytes and is decoded strictly, which refuses non-canonical hints and an out-of-range `z`.

Source: `pigeon-proto` `identity_records::codec`, `one_body`; `pigeon-crypto`
`identity_records`, `identity_pq`; [ADR 0011](../adr/0011-identity-signing-domains.md)
section 2.6.

### 4.3 How a client and a node verify a record

The verifier runs the cheap checks first and the signatures last: structure, canonical keys, then
the account (`AccountId` must be the record's account, and for an `IdentityDoc` the hash of its own
two keys, before any signature), then the version (higher than the one held), then the post-quantum key pin (a contact pins the
ML-DSA key of the first verified `IdentityDoc`; another key is refused), then the two signatures
under the keys of a verified `IdentityDoc`, `XEdDSA` first and ML-DSA only when that passed. A
record that carries a different post-quantum key for a pinned account can still serve as proof of an
identity conflict, from its classical signature alone; it is never accepted as a record.

Source: `pigeon-crypto` `identity_records`, `identity_records::identity_conflict`;
`pigeon-sdk` `contacts`, `peer`; [ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md)
section 2.8.

Device lists merge instead of replacing each other. Per device key, the merge keeps the lower device
id and ORs the revoked flag (a key that a list's floor drops also counts as revoked, section 4.1), so a revocation always wins and a revoked key never comes back. Which
key holds a device id is computed from the merged set: the largest non-revoked key with that id is
**active**, the others are **standby**. A contact joins every verified list into the one it holds,
and a list at or below the held version still teaches its revocations. A device id can be reused by
a new key, because sessions are addressed by the device key's hash (section 5.3), not by the id.

Source: `pigeon-crypto` `identity_records::device_list`, `identity_records::device_list::merge`,
`identity_records::device_list::entry`; [ADR 0011](../adr/0011-identity-signing-domains.md)
section 2.6.4.

A node is a directory of these records. Any holder of a valid record may publish it: the
signature is the authorization. A node takes a first `IdentityDoc` from a client only when its
owner allows new identities, has room under its maximum, and the document lists a network the
node serves. After that, the node keeps one floor per record and refuses anything at or below
it, except a byte-identical retry (a lower `DeviceList` still teaches its revocations). It
keeps a join of every `DeviceList` it accepted, refuses a
list that would make a revoked key active again, and deletes a device's bundle and one-time
prekeys in the same transaction as soon as its key is no longer the active holder of its id.

A client can ask one node whether it holds an account (`directory::account_at_node`), so that a node
without the account is told apart from a node that did not answer. It fetches the `IdentityDoc` and
nothing else, on a connection of its own, and stores nothing. The node **holds** the account when the
document it serves verifies and names that account, also when it is an older one; it does **not hold**
it when it answers that it has no such record or account. Every other case (another refusal, no
answer, a time-out, bytes that do not verify, the document of another account) is an error and says
nothing about the account. The node learns that this account was asked for, from this internet
address, at this time. That a node holds the document is no proof that it serves the account: the
records are public, and a node can lie.

Source: `pigeon-node` `records`, `records::device_list`, `records::identity_doc`,
`records::bundle`, `records::prekeys`; `pigeon-crypto` `identity_records::device_join`;
`pigeon-sdk` `directory`;
[ADR 0014](../adr/0014-identity-record-transport.md) sections 2.4 and 2.9.

### 4.4 What a device signs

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
`device_bundle`, `prekey_batch`; [ADR 0014](../adr/0014-identity-record-transport.md) section 2.6.

Every signing domain the code registers, and who signs it. The list is the one in
`crates/proto/src/signing_domains/registry.rs`, which the tests compare with the registry of
[ADR 0001](../adr/0001-seed-and-identity-derivation.md) section 2.3:

| Signed by | Domains | Over |
| --- | --- | --- |
| Identity key and ML-DSA key | `pigeon.identity-doc.v2`, `pigeon.device-list.v2`, `pigeon.profile.v2`, `pigeon.handle-entry.v1` | The identity records and the handle entry |
| Temporary identity key (`XEdDSA` only: it has no ML-DSA key) | `pigeon.linking-bundle.v1` | The temporary bundle of a device-linking invitation |
| Device key | `pigeon.device-bundle.v1`, `pigeon.prekey-batch.v1` | Bundle, one-time prekey batch |
| Device key | `pigeon.session-binding.v1` | The CB1 binding of a first message |
| Device key | `pigeon.intro-read.v1` | Read of an intro queue (also by a temporary device key) |
| Device key | `pigeon.intro-confirm.v1` | Confirm of read intro blobs; the custodian node deletes them |
| Device key | `pigeon.intro-notify.v1` | Subscribe to the notices of an intro queue |
| Device key | `pigeon.network-access.v1` | Proof of an account on a connection, for the networks it opens |
| Temporary device key | `pigeon.linking-close.v1`, `pigeon.linking-confirm.v1` | Device linking: close an invitation, confirm its intro queue |
| Mailbox key `MK` | `pigeon.mailbox-keys.v1` | Mailbox registration record |
| Mailbox key `MK` | `pigeon.mailbox-read.v1` | Read of a mailbox |
| Mailbox key `MK` | `pigeon.mailbox-confirm.v1` | Confirm of read blobs; the node deletes them and keeps their digests |
| Mailbox key `MK` | `pigeon.mailbox-notify.v1` | Subscribe to the notices of a mailbox |
| Write key `WK` | `pigeon.mailbox-put.v1` | Write of a blob |
| Device key, retired | `pigeon.mailbox-get.v1`, `pigeon.mailbox-register.v1` | Nothing signs them any more; they stay registered |
| Identity key, retired | `pigeon.identity-doc.v1`, `pigeon.device-list.v1`, `pigeon.profile.v1` | The first layout of the identity records; nothing signs or reads them, they stay registered |
| Registered, no code yet | `pigeon.governance-op.v1`, `pigeon.mls-binding.v1`, `pigeon.account-seal.v1` (identity key); `pigeon.rendezvous-envelope.v1` (node key) | Designed, not built (section 8) |

A domain of the device key, the identity key, the mailbox key or the write key has a type
that names its key kind (`SigningDomain<K>`). These keys sign and verify only under a domain
of their own kind: anything else does not compile. A test that reads the source holds that
every other `pigeon.` string is registered.

A test refuses any two registered domains, across all keys, where one is a prefix of the other.
An identity-key domain also never starts with a libsignal key type byte (`0x05`, `0x07`, `0x08`,
`0x0A`), because the identity key also signs serialized prekeys, so a signed record can never be
read as a signed prekey.

Source: `pigeon-proto` `signing_domain` (the type), `signing_domains` (the lists and the
tests), `session_binding`,
`mailbox_v1::domains`, `challenge`; `pigeon-crypto` `mailbox_confirm_proof`,
`intro_confirm_proof`; [ADR 0011](../adr/0011-identity-signing-domains.md) section 2.2.

## 5. Messages

### 5.1 What works today, in one paragraph

Two CLIs exchange messages through nodes. `pigeon-cli receive` registers a mailbox, writes a
contact card and waits. `pigeon-cli send` reads that card, proves the account it names, starts a
session with every active device of the account and delivers one message per device. A device
whose write grant the sender holds gets the message in the mailbox it granted, with a `Put` at the
node the grant names (ADR 0021 section 2.16.1). Any other device gets it in its intro queue. A first message
therefore goes by the intro queue and carries no grant, because a grant in a first message is dropped. The
receiver reads its intro
queue and opens the message, and a reply to it carries a grant of the replier's mailbox. From
then on the first sender holds a grant and the next message is a `Put`. The end-to-end test of
the two CLIs (`e2e/flows/skeleton_two_cli_roundtrip`) asserts both routes on the CLI log, and
that the stored blob holds no plaintext. The messages are one per run: the CLI shows no
conversation and there is no group. The SDK stores every sealed copy in a durable outbox in the
same transaction that moves the ratchet; a copy that no node took stays queued, is sent again by
`Handle::resend_queued` (also after a restart), and ends when a node took it, when it is
older than 7 days or when its key is revoked; the drop on an account seal waits for the seal path.
A send answers with an error only when nothing was committed (a contact with no active device
included); once one copy is committed it answers with a report that names the committed copies and
marks the rest failed, and its `taken_for_every_device` says that a node took a copy for every
device, never that a device has the message (only an acknowledgement says that). The report of
`resend_queued` also says what is left after the run, read from the stored rows: the copies and
kept texts to send, the copies that await an acknowledgement and the time of the next attempt, so
the same numbers come back after a restart. Every message of the history, sent or received, also has
one lasting id of its own, 16 random bytes that stay on the device: a send names the id of its row,
a history page gives the same id for each message also after a restart, and `delivery_of_rows` reads
the delivery of a page of own messages by those ids (at most 100), device by device, saying `Gone`
for a copy whose finished record was pruned and `Unknown` for an id no own row has. After a
restart `contacts_to_send` lists, page by page and without asking a node, the contacts that still
have a queued copy, a kept text or a copy awaiting its acknowledgement.
Every text carries the id of its copy inside the session. The receiving device acknowledges each
text of an accepted correspondent with an acknowledgement-only message, queued like any copy and
sent into the sender's mailbox after a jittered delay, at the node of the grant held, also when the
contact is reached by a target made of a held contact (ADR 0021 section 2.16.1, item 5); a copy of a text a node
took shows as sent until that acknowledgement arrives, then as acknowledged. An acknowledgement means that the receiving
device stored the text in its history: a text the history refuses (conversation or profile full, damaged, unavailable) is handed out
once, marked as not saved, and acknowledged by nobody; its second copy is stored and acknowledged once there is room, and while the
history stays full a text may be shown twice. A text that is handed out with no sender has no history row either and is
acknowledged by nobody. A copy that no
acknowledgement answers
within 72 hours (a setting from 1 hour to 7 days) is sealed again once, from the text in the local
history, under the same message id; the new copy goes on another session state than the first one,
started from fresh keys when needed, so it also reaches a person who deleted the contact or the
request; if that gets no acknowledgement either it ends as failed (not acknowledged, or not answered
when the contact never granted a mailbox), and the user can send it again by hand. The new seal does not
wait that long in two cases: when the device of the contact starts a new session, all the texts that a
node took for that device and that still wait for their first new seal follow at the next try, and when
one text got no answer on a session state, the other such texts sealed on that state follow it. A message request
is acknowledged by nothing before the user accepts it. Its texts are stored with the
request, in the encrypted profile, and the user reads them there (`message_request_texts`) before the decision: at most 64 KiB for each
request, and the list says when a text did not fit and was not kept, which is then never acknowledged. When the user accepts, by an
answer, a first message or an add, the texts move into the chat in their order; a text of a device that the account has
removed is deleted and counted, not moved. An acceptance is refused, with the request as it was, when the chat history has no room for the
texts. Once the account is accepted the answer says so, also when the reply to it could not be made. A
profile keeps at most 64 message requests: when a stranger's first message arrives at that number,
the request first seen longest ago is evicted with everything stored for it and the new one is
kept, and an evicted account that writes again with a text this device has not shown is a new request. The user can
see the open requests in a list of their own, apart from the contacts, and delete one or all of them; a delete removes
everything kept for the request through the same body as the eviction, settles the acknowledgements owed for its texts and
makes no network request. A text that was already shown builds no request again when it arrives again, and a message of
the session that the delete removed is refused when it is a ratchet message or rests on a one-time prekey, and makes a new
request when it is a text on the last-resort prekey. Its sender seals the text again after 72 hours on a new session, and it
then appears as a new request, with the time it arrived. A first message that carries no text is refused for an
account with no request that the user did not accept, and nothing of it is stored: it makes no empty request and no
other request is evicted for it. One limit is known: a delete is not synchronised to the other devices of the account, each of
which keeps its own requests. A setting, off by default and of this device only, refuses the first messages of strangers: a message of an account
that this device holds neither as a contact nor as a request is dropped before it is decrypted and is confirmed to the node.
The node still stores such messages until the device reads them, and can tell a refused one from an opened one (ADR 0021
section 4, "Refusing strangers"). A first message is refused for
good, and nothing of it is stored, when its account would list more live base keys than it may (64
for a request, 254 for an accepted correspondent or the own account), or when it is a request
whose session data would pass one largest message. The
receiver shows a text once, by its message id: the original and its new seal both open and are
acknowledged under the one id, and the second one is not shown again (the ids it keeps are bounded
per sender and expire).
A message never leaves the network it was sent in: each stored copy names that network, and a send or a resend in another
network neither tries it nor asks a node for it (ADR 0021 section 2.6.2, "The network of a copy").
`Handle::end_network` ends the use of one network on this device: its inbox closes, its unsent texts are deleted, the copies that
wait there end, and no node and no contact is told. Contacts, the history and the other networks stay. Opening an inbox there is
refused until `Handle::use_network_again`, which takes the same mailbox back with a new write key and tells the contacts once the
inbox is open. While a revocation has not reached the network the end is refused, unless the caller says to go on (ADR 0021
section 2.6.2, "The end of the use of a network"). The command line has both as `end-network` and `use-network`.
The CLI sends the queued copies again with `resend --to <card>`, and `send` does it first. A text
for an accepted contact that could not be sealed yet, because no node gave the keys of the contact,
is kept in the same outbox with no text of its own (the text stays in the local history), shows as
queued, and is sealed by the next resend that reaches a node; it is dropped when its contact, its
device or its conversation is gone and fails as expired after 7 days. A front end that has no open
inbox yet, because the own node was not reached since the start, keeps a text the same way with
`Handle::keep_text`; it goes out, in the order written, once the inbox is open. The
SDK keeps the text of a 1:1 chat in a local history ([section 5.7](#57-local-chat-history)).

Source: `pigeon-cli` `commands::messaging`; `pigeon-sdk` `messenger`, `messenger::send`,
`messenger::send::outbox`, `messenger::send::pending`, `messenger::send::reseal`, `messenger::receiver`, `profile::sessions::delivery_ack`; `pigeon-store` `outbox`;
`e2e/flows/skeleton_two_cli_roundtrip`; [ADR 0021](../adr/0021-mailbox-write-permission.md) sections 2.5.1, 2.6.2
and 2.7.1.

A contact card says who to write to. It holds the account id (a claim, not a proof) and one to
four node addresses. The first node holds the mailbox the device registered; the nodes after it
hold the device's bundle and one-time prekeys and its intro queue. The sender proves the claim
by fetching the `IdentityDoc` from a card node and checking that its two keys hash to the
account on the card, and only then fetches the device list and the bundles.

A contact added by its card keeps the nodes of the card that served the records it holds after the
add, at most three and never the mailbox node of a card with more than one. They stay with the
contact until the user adds it again or deletes it, also after a restart and after the contact sent
a write grant. `Messenger::target_of_contact` makes the target of a held contact: the kept nodes
when there are some, or else the directory node of the device (a contact added by its username has
none), never both. A second card of the same account replaces them, and the add says so. The kept
nodes are not copied to a linked device ([ADR 0021](../adr/0021-mailbox-write-permission.md) section
2.16.1, item 4).

A card also has a text form, for a person to paste: `PIGEON://CARD/` followed by the card bytes in
Crockford base32, upper case, with no checksum and one canonical text per card
([ADR 0021](../adr/0021-mailbox-write-permission.md) section 2.12). The reader takes that text only,
within fixed size limits, and then checks the bytes as a card.

Every conversation is device-bound: a session is stored per device and the stored record
carries a provenance byte. `0x02` ("send-ready") means the session was started here from a
bundle this device verified, or was confirmed once against a device list fetched from a node.
`0x01` means a first message was bound but not yet confirmed. Only a send-ready session may
carry a secret, a write grant included.

Source: `pigeon-sdk` `contact_card`, `messaging_target`, `messenger::contact_target`, `messenger::send`,
`profile::sessions`; `pigeon-store` `kept_nodes`;
`pigeon-core` `outbound`, `inbox`; `pigeon-crypto` `session::provenance`;
[ADR 0011](../adr/0011-identity-signing-domains.md) section 2.6.5.

### 5.2 Mailboxes and the write permission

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
  (32) || u64 registration version || u8 len(node) || node`, at most 585 bytes). The received key is kept sealed and can
  only sign a `Put`.

A grant goes only to the active devices of an **accepted correspondent**: an account the user
chose to talk to by sending to it, by answering its message, or by adding it as a contact. It
goes only on a send-ready session. A received grant is stored only when the sender is the active
holder of its device id in the verified list, the network is one the receiver is in, and the
mailbox id and version agree with what is already held. A grant that arrives on a `0x01` session
is held in memory and stored only after the receiver fetched the sender's device list and that
list promoted the session to `0x02`. One fetch serves the grants of that device for every network.

The node answers every refusal of a registration, a read or a write with the same `DENIED`, so
it does not tell a prober which mailboxes it holds; the quota and closed-node answers go only
to a request whose record has a valid signature. A mailbox id is never a write capability.

Source: `pigeon-crypto` `mailbox_key`, `mailbox_write_key`, `mailbox_registration`,
`mailbox_read_proof`, `mailbox_write_proof`, `write_grant`; `pigeon-node` `registry`,
`registration`, `mailbox_v1`, `mailbox_v1::replica`, `challenge`; `pigeon-sdk`
`profile::sessions::device_send::grant_confirm`;
[ADR 0021](../adr/0021-mailbox-write-permission.md) sections 2.1 to 2.5.2.

A device keeps two connection classes apart, so no single node sees both its own mailbox and
its account: class U (register and read the own mailbox) and class N (directory lookups, intro
calls and writes to others), on different nodes when two are reachable. Each connection gets a
fresh `libp2p` identity, so a peer id does not follow the client between connections.

Source: `pigeon-sdk` `node_roles`; `pigeon-libp2p-client` `transport`;
[ADR 0021](../adr/0021-mailbox-write-permission.md) section 2.13.1.

### 5.3 Setting up a session

1. The sender fetches the recipient's `IdentityDoc` and `DeviceList` from a node and verifies
   them (section 4.3), then fetches the bundle of the device's active key. Fetching a bundle
   hands out one one-time prekey, under a rate limit per requester and per target device; at
   the limit the node serves the bundle without one, which PQXDH accepts.
2. It verifies the bundle under the device key that the verified list makes active.
3. libsignal runs **PQXDH** (X25519 plus ML-KEM-1024) and the ratchet. Pigeon refuses to store
   any session state that was not set up with PQXDH or does not carry the SPQR state, so every
   kept session is the post-quantum Triple Ratchet (section 2.2).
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
   shows the bucket and whether the message starts a session: a session-starting message carries
   the PQXDH key agreement material and is about 1.6 KiB longer than a ratchet message of the
   same bucket (section 2.4). A first message never goes below the 16 KiB bucket. After the first
   reply, the first 16-byte block of each padded plaintext holds 11 fresh random bytes, so a
   profile restored from an old copy never repeats a cipher block.
7. The blob is the clear envelope header (version, the sender's 33-byte identity key, the
   sender's 32-byte `pq_key_hash` claim and the sender's device id: 67 bytes) followed by the
   libsignal ciphertext. The identity key and the claim together name the sender's `AccountId`;
   the receiver treats both as claims until the message is decrypted and bound.

Before the blob is returned, the advanced session record is written back in one transaction,
so a lost write can never make the next message reuse a message key.

Source: `pigeon-sdk` `peer`, `profile::sessions::device_send`; `pigeon-crypto` `session`,
`session::floor`, `session::binding`, `address`; `pigeon-proto` `session_binding`;
`pigeon-core` `frame`, `padding`, `envelope`;
[ADR 0011](../adr/0011-identity-signing-domains.md) section 2.6.5.

The receiver handles every session-starting message with **decrypt-then-bind**: it decrypts on
copies of its state, so a bad message spends nothing; verifies the attached records; takes the
active holder of the claimed device id from the verified list; checks the binding under that
key; and only then, in one database transaction, stores the contact, the session and the spent
one-time prekey. Only after that commit does it hand out the plaintext. A message that never
opens (garbled, replayed, from an unknown sender) is confirmed in the round it is classed, so the
node frees its space; one refused for a local cause is not confirmed and is opened again.

A message names its sender only when a `DeviceList` that a node served in this open of the
profile names the device it opened on; the list that a first message carries confirms nothing,
and the confirmation lives in memory and is never read from the store. After a lock the open
profile has fetched nothing yet, so a receiver that has a directory connection fetches the list
of an accepted correspondent when a message of that contact opened
and no list of this open names its device. The trigger is the open itself, never the claim in
the envelope: the first open authenticates the device on the stored session (or binds a first
message to a device the contact rules accepted) and is rolled back whole, the receiver fetches
and verifies the list, and the blob is opened once more; that second open is final. A node that
answers with no usable list leaves the message with no sender at once, and a message of a device
the list does not name is refused. While no node answers, the message waits at the node,
unopened and with nothing stored, and the fetch is tried again every 15 to 30 seconds; the wait
ends 10 minutes after the first failed fetch (a setting from 1 to 30 minutes), or when the clock
is set back, and the text is then handed out once with no sender, no history row and no
acknowledgement. A crash during the wait loses nothing, because the node still holds the
message. A stranger, a sender of a message request, a claim that does not open and a control message or a
copy of an established-session text shown before start no fetch. A receiver without a directory
connection never holds a message back (ADR 0002 section 2.10, R7).

Source: `pigeon-sdk` `profile::sessions::first_message`, `messenger::receiver`;
`pigeon-crypto` `session::first_message`, `session::provenance`, `session::record`;
[ADR 0011](../adr/0011-identity-signing-domains.md) section 2.6.5.

```mermaid
sequenceDiagram
    participant S as Sender device
    participant D as Node, directory and intro
    participant M as Node, mailbox
    participant R as Recipient device
    R->>M: Register mailbox, record signed by MK
    S->>D: Fetch IdentityDoc, DeviceList, bundle
    D-->>S: Signed records, bundle, one one-time prekey
    Note over S: verify, PQXDH, sign CB1, pad, encrypt
    S->>D: First message into the intro queue (no grant yet)
    R->>D: ReadIntro, challenge signed by the device key
    D-->>R: Intro blobs
    Note over R: decrypt on copies, verify records and CB1, one commit
    R->>D: Reply into the sender's intro queue, with a grant of R's mailbox
    Note over S: stores the grant of R
    S->>M: Put blob with write proof by WK (the grant)
    R->>M: Challenge, then Get with proof by MK
    M-->>R: Blobs, oldest first
    R->>M: ConfirmMailbox for blobs it is done with
```

### 5.4 Intro queues: first contact

A stranger has no write key, so a first message goes to the recipient device's **intro queue** at
its **custodian**, the node that holds the device's one-time prekeys. The queue is named
`SHA-256("pigeon.intro-queue-key.v1" || AccountId || device id)`. The writer first takes a
single-use ticket (`ReserveIntro`, rate-limited per requester, per target and per source prefix)
and then stores one blob with it (`PutIntro`); the device reads its queue with a challenge signed
by its device key (`ReadIntro`). The blob is padded to the 16 KiB bucket at least, so it cannot
be told from a first message by its size. The queues of the nodes in a card are tried one at a
time, in card order, and the first node that takes the blob ends the send for that device.

Reading removes nothing. `ConfirmIntro` (device key, this node's join) deletes the named blobs
of the oldest read window, and `ConfirmMailbox` (`MK`) deletes the named mailbox blobs; the
receiver sends a confirm only for a blob it is done with, and a bad or unknown key is `DENIED`.
An intro blob also leaves by expiry or the linking confirm (`ConfirmLinkingIntro`).

Source: `pigeon-crypto` `intro_queue_key`, `intro_read_proof`, `intro_confirm_proof`;
`pigeon-node` `intro`, `mailbox_v1`; `pigeon-libp2p-client` `libp2p_node::intro`; `pigeon-sdk` `messenger::receiver`;
[ADR 0021](../adr/0021-mailbox-write-permission.md) sections 2.7.1 and 2.8.1.

### 5.5 What a node sees, and what it cannot see

A node can see:

- the mailbox id, `MK` public and `WK` public of every registration, and when it was made;
- every blob, its bucket size, its write timestamp and its proof; the exact length of a blob also
  shows whether the message starts a session or continues one (section 5.3, step 6), and with the
  clear header below a node can pair the sender, the mailbox and the time of a new session;
- the clear envelope header of a blob, which carries the sender's identity key, the sender's
  `pq_key_hash` claim and the device id, so a node can compute the sender's `AccountId`;
- which `AccountId` (and device id) anyone looks up in the directory, and from which address;
- the public records, bundles and one-time prekeys it serves;
- the IP address and timing of every connection.

A node cannot see the plaintext of any message, the length of a message (only its bucket and the
message type), the contents of a first-message frame (the sender's records and binding travel
inside the encryption), any private key, the seed or the password, or which device owns a mailbox
from any key or record. IP addresses and timing can still link a mailbox to its owner; the class
U/N split reduces that.

Source: `pigeon-core` `envelope`, `padding`; `pigeon-node` `store`, `mailbox_v1::write`;
`pigeon-sdk` `node_roles`; [ADR 0021](../adr/0021-mailbox-write-permission.md) section 3.

### 5.6 Verifying a contact

A contact is stored with its pinned keys and a trust state: `unverified` or `verified`, each with
or without the mark "identity changed". `add-contact` treats a contact card as a claim (section
5.1). It asks the intro nodes of the card, at most four, for the `IdentityDoc` and the
`DeviceList`, and stores the contact, as `unverified`, only when the account is the hash of the
keys of a verified `IdentityDoc` and both records verify on at least one node (section 4.3).

The **safety number** is 60 digits in 12 groups of five: libsignal's `Fingerprint` over the
`AccountId` and the identity key of each side, with 5200 rounds of SHA-512 per side. Both sides get
the same digits. It is public data and is computed only when the user acts (`add-contact`,
`verify`, `reconfirm`, or the screen that shows it, `contact_safety_number`). `verify` reads the number the user typed from standard input (never an
argument, never a terminal), computes it again from the keys the profile holds and not from the
card, and marks the contact `verified` only when all 60 digits match.

A contact is marked changed when a record signed by its identity key carries another ML-DSA-87
key than the pinned one (section 4.3). A verified contact stays verified, and `send` refuses it
until `reconfirm`, which accepts the changed key after the user has typed the number again. A
changed contact that was never verified still gets the message, with one warning line on standard
error, but only when the user had accepted it before the change. An account that was marked before
it was accepted, for example the writer of an open message request, is refused, verified or not:
the answer to its request, a first `send` and `add-contact` end with one error that says to compare
the safety number and reconfirm it, nothing is sent, and the request waits. After `reconfirm` the
same action goes on. A person with a new seed has another account, so the rule does not touch them.

Source: `pigeon-cli` `commands::contacts`; `pigeon-core` `contacts::trust`; `pigeon-sdk` `contacts`,
`contact_card`, `profile::directory::stored_contacts::accept`; `pigeon-crypto` `safety_number`; [ADR 0001](../adr/0001-seed-and-identity-derivation.md)
section 2.11.

### 5.7 Local chat history

The SDK keeps the text of every 1:1 conversation on the device, inside the encrypted profile
database and nowhere else. A conversation is the account of the contact, and its messages are
numbered in the order this device stored them (the time shown is the local clock at the moment of
storing and is for display only; the sender time a text carries on the wire is not shown and not kept in the history; only the seen
message ids keep it, for the eviction watermark). Two messages are stored: a
text the user sent, once per send and only when the transaction that queues a copy for at least one device of the
contact committed (a node may not have taken the copy yet), and a
text the contact sent, once per message and only after the sender is confirmed by a fetched device
list. A message that fails any check, a message of an accepted contact whose device no list confirmed, a control message and a
message of a sibling device are never stored. The text of a message request is kept with its request and becomes part of the
conversation when the user accepts it. A history that cannot be written does not lose a
received message: the text is still handed out, with a typed error beside it. A send is refused,
before anything is sent, when its text cannot be stored.

The history is bounded in bytes, so that opening the profile stays quick: one bound for the whole
history (64 MiB by default, 4 to 64 MiB) and one for each conversation (32 MiB by default, 1 to 32 MiB,
at most half of the first). Each message counts its stored size plus 1 024 bytes, so many short
messages count too; a sent message also counts the small record that joins it to its copies (1 024
bytes plus 43 and 17 for each device it reached). At a bound nothing is deleted: a send is refused with an error that names the
conversation or the whole history, and a received text is shown and not saved, and can be shown a
second time when its sender sends it again; the user makes room by deleting a conversation. `history_usage` reports what a conversation and the whole history
hold against the bounds. The CLI has `delete-history --to <card>` and `history-retention --keep <rows>
| --off` for this, and a send it refuses names them ([the guide](../guide/cli.md#the-local-history)).

The user may also turn on a retention rule (`set_history_retention`; off by default): each
conversation then keeps its newest rows, 100 to 100 000 as chosen, and the older ones are deleted, a
hundred rows at a time. The other calls of the handle get their turn after each hundred, so a person
can read and write while many old messages are deleted; the call that set the rule answers when the
deletion is done. The setting is stored in the profile, so it holds across opens. The rule
runs after the first receive round of each open, every 24 hours, and at once when it is turned on
or lowered. A conversation with a text that may still go out to a node is not touched; for a text
not yet acknowledged that may still be sealed again, that row and every newer one stay, and only the
rows below it are deleted.
The ids of the messages already shown stay, so a deleted text cannot come back.
`history_retention` reads the setting.

Each message has a lasting id of 16 random bytes, made when it is stored and never sent: a page
carries it with every message, and the delivery of an own message is read by it, also after a
reopen. After a delete, a new message that takes the place of an old one never answers for it.

The device keeps the place up to which the user read each conversation, and the list of conversations
gives the number of messages of the contact after it. A front end moves the place with
`mark_conversation_read`, naming a message of a page it showed; the place never moves back. Messages the
user sent are not counted, and neither are the texts of an open message request. The place is stored in the
encrypted profile and goes nowhere else: it is not a read receipt, and no message or request carries it.
Each row of the list also carries the local name and the trust state of the contact; a trust record that
does not read back gives no state at all.

A front end reads a conversation page by page, the newest messages first (50 by default, 1 to 100),
and hands back the cursor of the last page to get the older one. It deletes a conversation whole, in
one transaction. There is no search and no sync to another device. Storing and layout: [ADR 0028](../adr/0028-where-rules-and-ports-live.md) section
2.10.

Source: `pigeon-store` `history`; `pigeon-sdk` `profile::history`, `handle::history`,
`messenger::send`; `pigeon-cli` `commands::history`; [ADR 0028](../adr/0028-where-rules-and-ports-live.md) sections 2.9 and 2.10.

## 6. Nodes

### 6.1 Transport

A node is one `libp2p` 0.57 swarm. It listens on TCP with TLS 1.3 (which authenticates the peer id)
and Yamux. QUIC is built in, but the node listens on QUIC only on an address its owner passes to
`--listen`, and warns once at start, because only a firewall rule on the host limits what a flood of
QUIC handshakes from real addresses costs ([node guide](../guide/node.md#quic-listener)). A forged
address gets no handshake: the node first asks a source to show that it receives there (a Retry
packet). QUIC handshakes have slots of their own, so a flood takes none of the TCP slots. The
behaviours are the connection gate, `identify` (protocol version string `/pigeon/0`), the two
request-response protocols (mailbox and directory), the notify streams, the circuit relay, hole
punching between two nodes that meet through a relay and, between nodes only, the bulk streams of
the forwarding and of stored objects. A node is a relay for others, forwards for others and stores
objects only when the operator says so. A node that nobody can reach asks up to 3 relays for a place
by default ([node guide](../guide/node.md#nodes-behind-a-router-and-the-circuit-relay)). A client must dial an address that ends in `/p2p/<peer-id>`, so the TLS
handshake proves it reached the right node.

For each private network that its owner lists, the node runs one more swarm, with an identity, a port and
connections of its own: TCP with the key of the network (`pnet`), TLS and Yamux, for other nodes only. It
serves `identify`, the forwarding described below and the stored objects of that network; clients of every network use the swarm above
([ADR 0003](../adr/0003-private-network-transport.md) section 4,
[ADR 0038](../adr/0038-client-access-to-the-networks-of-a-node.md)).

The node identity is an Ed25519 key built at every start from the identity seed that the node keeps
sealed in its data directory ([ADR 0031](../adr/0031-node-key-at-rest.md)): the peer id and
therefore the address stay the same across restarts. Peers come only from `--peer`, and for the time of a pull
from the order of the owner; there is no discovery, no DHT and no replication.
With `--member-forwarding true`, which is off by default, the node passes encrypted bulk bytes on between two
other nodes of one network that cannot reach each other, inside limits and only over connections that are already there
([ADR 0040](../adr/0040-member-node-forwarding.md)). A node that pulls an object from one that it
cannot reach directly goes through such a node: a relay that the address in the order names, or a member of the private
network with a connection. A node with objects serves them on the paths that come over the connections of its relay places,
or over those that it dialed in a private network (`pigeon-net` `forwarding`, `pigeon-node` `forwarding` and `objects`).

Source: `pigeon-node` `node`, `node::swarm`, `data_plane`, `relay`, `punch`, `private_network`, `networks`, `main`; `pigeon-libp2p-client` `transport`.

#### What a client dials

A client tells two kinds of node address apart. The first kind is an address that the person typed
on this device (the `--node` value of a command): it equals, as a parsed multiaddr with its `/p2p`
id, one of the typed nodes that the client was built with, and it may be at loopback or on the local
network, because the person chose it. Every other address was written by someone else: a contact
card, a linking code, an invitation or a device record. Such an address passes the dial filter
of `pigeon-net` on every IP address that its host resolves to, before any socket opens, on the first
dial and on every redial, whatever the port. A name is looked up at each connection, and one refused
address among the answers refuses the dial.

Under the setting `PublicOnly`, which is the default, only addresses that another machine on the
public network can reach pass. Under `AdmitInternal` (`--allow-internal-addresses` of the command
line, for a network that is private by construction) the ranges of RFC 1918, unique local addresses and
carrier-grade NAT also pass; loopback, link-local, multicast, the unspecified address, port 0 and
IPv4-mapped addresses stay refused. Both kinds also refuse an address that no node can be at (the
unspecified, a multicast and the IPv4 broadcast address).

A refused address may still name the node that the person uses, for example when one of two people
typed `127.0.0.1` and the other `localhost`. The dial then goes to the address that the person typed,
when all three hold: the filter refused an address that someone else wrote; its `/p2p` id is the id
of a typed node; and all the typed addresses end in that one id. The refused address itself is never
dialled, the handshake proves the id as for any dial, and a redial follows the same rule. If the dial
of the typed address fails, its failure is the one reported. No other failure (a failed lookup, a
refused connection, a timeout, another node id) starts such a dial. The dial of the address in a
linking code never does; the reply and the list fetch of the new device, which come after it, follow
the rule. An address that the filter admits is dialled as written also when it names the own node, so
no missing dial shows the author of a card that the person uses that node. The add of a contact asks
the nodes of its card (at most three) at the same time and waits for each of them, so the time between
two of the requests does not show it either. A later message, confirm or profile fetch still can: it
stops at the first kept node that answers, and the write grant in a message names the node of the
person in any case (threat model [2.1](../security/threat-model.md#21-network-and-node-attackers),
"the nodes of a card are kept with the contact"). The own node sees the lookup of that
contact, as it sees the lookup of a username. Two public spellings of one node are not covered,
because neither is refused; nor is a person who typed two node ids, because the nodes may have split
roles.

The rule fails closed. The list of typed nodes is fixed when the connector is built, so a node typed
later is judged as written by someone else until the connector is rebuilt; text that does not parse
as an address names no typed node; an address written by someone else that does not start with a
name or an IP address is refused. The client swarm has no DNS transport, so the addresses checked
are the addresses dialled.

Source: `pigeon-sdk` `node_address::{TypedNodes, ThirdPartyAddresses, check_destination}`;
`pigeon-libp2p-client` `resolve`; `pigeon-net` `dial_filter`; `pigeon-cli` `args`; threat model
[2.1](../security/threat-model.md).

#### Why a node cannot be used

A client that is given a node it cannot use says why, with one state for each reason that a person can
act on. Each state is classified where it arises and carries no address, no name and no text of the
resolver or of the node: the person is shown only the node name and port that they typed.

| State | What happened |
| --- | --- |
| Name lookup failed | The name did not resolve, or it resolved to no address of a usable family. A lookup that does not answer in time is a time-out, not this state. |
| Destination refused | An address of the name is one that no node is dialled at (unspecified, multicast, broadcast), or, for an address that someone else wrote, one that the dial filter refuses under the setting and that does not name the one typed node (an address in a linking code is refused also when it names that node). Nothing was dialled. |
| Connection refused | Every address that was dialled answered that nothing accepts the connection. A mix of refusals and other failures is a connection failure with no state. |
| Changed node id | The node at an address proved another id than the one that is pinned. On the first use of a typed node the id is learned, and a later connection that proves another id is refused: nothing is stored, the connection is not used, and the person accepts the new id or does not. The connector reports the same fact, for an address that holds its id, when the handshake proves another peer. |
| Registration closed | The node answered `REGISTRATION_CLOSED` to the first publication of an account or to the first registration of a mailbox of the device, on the authenticated connection. |

A connection that fails in any other way is a connection failure with no state. Its cause names only
the kind: no address gave a connection, the handshake failed, a limit of the client denied it, or the
attempt was not carried out. The addresses that were dialled and the text of the transport library
are dropped where the failure is classified, so neither the printed error nor a log line of the
client that holds it shows an address that a name resolved to. At the levels that the programs start
with, no line of the transport libraries names an address that they dial
([log hygiene](../security/logging.md)). On the command line, `RUST_LOG` at `debug` or `trace` turns
on lines of those libraries that do; the desktop client reads no `RUST_LOG`.

Registration closed shows only after the attempt to join. For a mailbox the node answers it after the
signature of the record is checked ([ADR 0021](../adr/0021-mailbox-write-permission.md) section 2.3.1), so only a
device that holds a validly signed record sees it, and there is no anonymous query of that policy
(that would tell anybody which nodes take new mailboxes). For an account the node answers before any
signature check ([ADR 0014](../adr/0014-identity-record-transport.md) section 2.4.1), so whether a node takes new
accounts is not secret. A mailbox that the node accepted before is not a join: its refusals stay
transport answers.

A typed host is lower-cased once when it is parsed, so letter case alone never gives two pins, and a
host that ends in a number but is not a dotted IPv4 address (`127.1`, `0x7f.0.0.1`, `1.2.3`) is refused, because the
system resolver reads it as an address and one destination would have two spellings. A
stored node address is at most 255 bytes in binary form (the cap of a contact card and a linking
code), so a node that is stored can always be written into either.

Source: `pigeon-sdk` `node_address::{ConnectFailure, ReachError, NodeEndpoint}`, `registration`
(`SdkError::RegistrationClosed`); `pigeon-libp2p-client` `resolve`, `learn`.

### 6.2 How a node starts

```mermaid
flowchart TD
    A["Refuse a target other than Linux and macOS, disable core dumps, check the random generator, refuse SSLKEYLOGFILE, run the cryptographic self-test"] --> B["Parse flags and PIGEON_ variables"]
    B --> C["Install the log filter"]
    C --> D["Runtime with a fixed blocking-thread cap"]
    D --> E["Validate every setting, else exit 1"]
    E --> E2["Read the operator key file, refuse one that is loose, foreign, linked, inside the data directory or the wrong size"]
    E2 --> F["Create the data directory, take its lock, remove a stale status file"]
    F --> G["Open the sealed node secret and identity seed, or make them at the first start; build the Ed25519 key once, so the peer id is the same after a restart"]
    G --> H["Open mailboxes.db (refuse a schema it does not know), compute the mailbox share"]
    H --> H2["If there is an objects.db, delete the files of objects that have no row in it"]
    H2 --> I["Open directory.db, bound to the peer id"]
    I --> J["Open intro.db and the mailbox service"]
    J --> K["Build the swarm: TCP with TLS and Yamux, QUIC if listed"]
    K --> L["Start the intro expiry sweep"]
    L --> M["Listen, print one LISTEN line per address, dial the --peer nodes"]
    M --> N["Serve until Ctrl-C or SIGTERM, then remove the status file"]
```

There is no configuration file: every setting is a flag with a `PIGEON_*` variable, validated
at start. A value that cannot work stops the node with exit code 1 and names the flag.

A node with no peer takes its first ones from two sources, in this order: the peer cache, a file of
the data directory that holds the peers this node proved before, and the addresses of an invitation
given with `--invitation-file`. Each address passes the dial filter and is pinned to the peer it
names. A peer counts as authenticated, and is written to the cache, only after a dial this node
made whose handshake, node proof and signed Identify record all name that peer; a connection the
peer opened never writes the cache. The node reports the count in `authenticated_peers` of its
status file.

Source: `pigeon-node` `main`, `config`, `identity`, `mailbox_v1::wiring`, `directory`,
`status_publisher`, `bootstrap`, `peer_cache`; `pigeon-net` `dial_filter`.

### 6.3 The limits a node enforces

Every limit is a validated setting; [running a node](../guide/node.md#settings) lists the flags,
defaults and ranges. The main groups:

- **Connections.** The connection gate is the first behaviour, so a refused connection costs no
  stream: 118 established and 128 in handshake by default, 4 per peer, 16 per source prefix
  (IPv4 /32, IPv6 /56), 4 streams per connection per protocol, an idle timeout of 60 s.
  The established limit is the total of the node: each private network takes a fixed share of it
  (16 by default) and the public instance keeps the rest, at least half. Each instance counts its
  own connections, so a flood on one never takes a slot of another.
- **Request rate.** Mailbox and directory requests spend tokens from one bucket per connection
  ([ADR 0014](../adr/0014-identity-record-transport.md#211-values-and-rules) section 2.1.1); the
  rate and the burst are node settings, with their defaults in the node guide. A request over
  the rate is dropped unanswered. A closed connection's bucket is kept under its source prefix, so
  reconnecting does not refill it. Configured `--peer` nodes are exempt from this rate, and their
  connections also get replica treatment on the mailbox protocol (section 5.2, `Put`): no lower
  timestamp bound, no confirm floor and no admission switch for a write that sets the `replica`
  flag.
- **Record verification.** An ML-DSA check is the most expensive thing a node does, so one gate
  bounds concurrent signature checks (by default half the cores, at most 64) with a queue of 64
  places; a publish that finds the queue full is dropped unanswered. Each source prefix may
  have 2 publishes in flight, and publishes and fetches have separate job bounds, so a flood of
  publishes never blocks a fetch.
- **The `Register` rate.** Per source prefix, 64 at once, then 60 an hour, counted before any
  signature check; per mailbox, 16 accepted registrations at once, then one a minute.
- **Byte budgets.** Each of the two protocols has a budget of request bytes in flight and a budget
  of answer bytes in flight, so a flood of large requests cannot hold more than the budget, and one
  source prefix holds at most an eighth of an answer budget, or one largest answer if that is more. A request that does not fit is
  answered `INTERNAL` (mailbox) or dropped unanswered (directory) before its body is read or
  before it runs. The defaults and ranges are in the node guide.
- **Mailbox jobs.** `Register`, writes and reads run on blocking threads in three classes with
  their own bounds (16, 32, 32); a request that finds its class full is dropped unanswered.
- **Quotas.** New mailboxes only with `--mailbox-admission open` (one source prefix takes at most its share) or `token` (a single-use token the owner issued) and a `--max-mailboxes`; total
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
`mailbox_v1::replica`; `pigeon-crypto` `signature_gate`;
[ADR 0021](../adr/0021-mailbox-write-permission.md) section 2.14.

### 6.4 What a node stores

All in its data directory, in plain SQLite files (the node holds no secret of its users;
protection at rest is the host's disk encryption):

| File | Content |
| --- | --- |
| `mailboxes.db` | Mailbox registrations with their version floors and tombstones; blobs with their timestamp and write proof (72 bytes each). |
| `directory.db` | `IdentityDoc`, `DeviceList` join, `Profile`, device bundles and one-time prekey pools, with their floors; the username records ([section 6.5](#65-usernames)). |
| `intro.db` | Intro queue blobs, with their expiry. |
| `node-status.txt` | The health status that `pigeon-node health` reads. |

A node whose owner stores large objects also has `objects.db`, with one row for each object, and the folder `objects/`,
with the ciphertext and the block proofs of each object as plain files
([ADR 0009](../adr/0009-data-plane.md#210-objects-of-a-node) section 2.10). The node serves them to the other nodes of
the same network, inside the limits of that section. The owner can also order a pull on the host (`pigeon-node object
pull`): the command writes the order into `objects.db`, and the running node fetches the object
from the nodes that the order names, over direct connections or through a node that forwards, checks each block and keeps it. No request of a peer starts a pull, and no node
fetches an object without an order.

The two blob databases and `objects.db` use `secure_delete`, a rollback journal and `synchronous = FULL`, and the
node refuses to start if a setting does not take hold. Linking bundles, rate buckets and
challenges are kept in memory only, and a restart forgets them. Logs never contain blobs,
proofs, keys, account or device ids, or the source prefix of a requester.

Source: `pigeon-node` `store`, `storage_policy`, `records`, `intro`, `objects`, `status_file`, `logging`.

### 6.5 Usernames

The node and the SDK have usernames; the command line does not (no `pigeon-cli` command publishes,
finds or withdraws one). The rules and every value are [ADR 0030](../adr/0030-usernames.md).

- **The record.** A username is a `HandleEntry`: a name, the account, both identity public keys, a
  version and a time, signed twice (XEdDSA and ML-DSA-87) by the account. A withdrawal is the same
  record with another kind. Each record also says for which of the two keys it is, so an account
  signs one record per key and a copy sent under the other key is refused. The node checks the size, the form, the keys and the held version
  before it checks any signature, and stores only a record whose two signatures it verified itself
  (ADR 0030 section 2.1).
- **The node's store.** One table in `directory.db`, one row per network, index kind, key and
  account. There are two keys per name: the full handle (name plus the account suffix) for a lookup,
  and the bare name for a search. The node has caps per key, per account and a share of its byte
  budget; it never evicts a record to make room. A record expires a fixed time after its signed
  time (ADR 0030 section 2.2). A reader can look up one full handle or search one
  name; no request lists all names.
- **Three states.** The account chooses per network: not published, findable by full handle only, or
  findable by name too. A rename withdraws the old name and publishes the new one, at most once
  a day, and the client enforces that limit, because no node sees both names (ADR 0030 section 3).
  A name counts as withdrawn only when the node confirmed it or serves no entry for it any more;
  until then the status says it may be found, and no renewal takes it (ADR 0030 section 3).
- **The SDK.** The owned `Handle` has `publish_username`, `rename_username`, `withdraw_username`,
  `username_status`, `find_username`, `find_full_handle`, `search_usernames`,
  `renew_username_if_due` and `add_contact_from_entry`. `find_full_handle` takes the text that a person
  typed, reads it as a full handle, and then runs the lookup of `find_username`; text that is not a
  full handle is refused before anything is queued. Each signed step is kept in the store before it is sent, so an interrupted
  call sends the same bytes next time. An entry is valid for 90 days from its signed time, so
  `renew_username_if_due` signs the next version once the entry is old enough (ADR 0030 section 3).
  The desktop client calls it when an account opens and every 24 hours while it stays open; a name
  whose device does not open the client lapses 90 days (plus the clock skew) after its last signed
  `published_at` that a node holds.
  A removed device publishes, renews and withdraws no username.
  A found entry names an account and no node; `add_contact_from_entry` then runs the add of a contact
  card, and the keys served for the account must hash to the account of the entry.
- **Not a credential.** A username is an alias. The contact is pinned by account id and the safety
  number stays the proof of who someone is ([section 5.6](#56-verifying-a-contact)).

Source: `pigeon-node` `records::handle_entry`, `directory::service`; `pigeon-core` `handle_publication`;
`pigeon-sdk` `profile::username`, `handle::username_calls`, `handle::username_command`;
[ADR 0030](../adr/0030-usernames.md); [ADR 0028](../adr/0028-where-rules-and-ports-live.md) section 2.9.

### 6.6 The new-message notice

A client learns that a message arrived by reading its mailbox and its intro queue. Reading in
rounds makes the wait the latency of a message and keeps an idle client busy, so a node also tells a
client that holds a stream open to it when something was stored.

- **One byte, no content.** The notice says "something was stored since you last asked". It carries
  no blob, digest, sender, size or count, and two blobs that land together give one notice. The
  client then reads with the unchanged requests; reading stays the only way to get a blob.
- **Two streams, one per connection class.** The client opens `/pigeon/mailbox-notify/1` on the
  connection of its mailbox reads and `/pigeon/intro-notify/1` on the connection of its intro queue
  reads, so a client behind a NAT needs no inbound port. A connection holds at most one stream.
- **The same proof as a read.** The node sends a nonce, and the client signs it with the key that owns
  the mailbox (the device authentication key for the intro queue). An unknown id costs the node the
  same work as a bad proof. The `PeerId` of the connection proves nothing.
- **Frames.** After a status byte the node writes one frame at a time, a notice or a heartbeat after
  30 seconds without one, and the client answers each with one byte. A stream with no frame for 60
  seconds is dropped by either side.
- **Polling stays as the fallback.** The receiver of `pigeon-sdk` waits on the stream and reads when a
  notice comes; if a node has no stream or it drops, the receiver polls at the interval it was given,
  never below 500 ms.

Source: `pigeon-node` notify streams; `pigeon-net` notify stream; `pigeon-libp2p-client` stream of a
connection; `pigeon-sdk` `messenger::receiver`; [ADR 0036](../adr/0036-mailbox-new-message-notice.md).

## 7. Device linking, recovery and revocation

### 7.1 Linking a new device

Linking moves the account to a new device by sending it the seed inside an encrypted session.
It is built end to end: `pigeon-cli link-device` runs on the new device and `pigeon-cli
approve-link` on an existing one (`e2e/flows/f06_link_device`).

1. **The new device invites.** It makes a temporary identity in memory (identity key, device key,
   prekeys, all random, never from a seed) and a 1881-byte linking bundle signed by that temporary
   identity, publishes it at a node of the public network, and only then shows a code. The code
   `psw1…` (Crockford base32) holds the node address, the temporary id, the fingerprint of
   the bundle (SHA-256 over `pigeon.linking-fingerprint.v1` and the bundle) and a 16-byte nonce. It
   lives 120 s, plus 60 s of grace for a provisioning in flight.
   The temporary identity has no post-quantum key, so its identifier keeps the hash of the temporary
   identity key alone and is a `LinkingTemporaryId`, a type that never converts into an `AccountId`
   ([ADR 0001](../adr/0001-seed-and-identity-derivation.md) section 2.9, which keeps the
   `pigeon.account-id.v1` label for this one use).
2. **The existing device checks.** It reads the code, connects to the node (which must prove
   the peer id in the code), fetches the bundle, compares its fingerprint, derives the
   temporary id from the bundle's key and checks all three signatures. It then shows a **check
   code**, the first 10 bytes of the bundle's fingerprint in Crockford base32, for the user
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
   list, it wipes the seed, its keys and its draft profile. After a transport error when the
   existing device publishes that list, it sends no second publication. It fetches the list once:
   if the list shows the new key, the linking succeeded. If not, or if the fetch fails, the linking
   ends, and the user has the existing device sign a list that revokes the offered key before a
   new linking (ADR 0025, R12 and R13).

The seed is sent at step 3, so the comparison at step 4 is a check, not a take-back: someone who
received the seed holds the account, and only a new account stops them.

Source: `pigeon-sdk` `linking`, `linking::new_device_side`, `linking::existing_side`,
`linking::wire::payload`, `linking_code`, `linking_code::check_code`, `new_device_draft`;
`pigeon-new-device` `machine`, `invitation`, `reply`, `timers`; `pigeon-crypto`
`identity_records::linking_bundle`, `session::linking`;
[ADR 0025](../adr/0025-device-linking-bundle.md) sections 2.1 to 2.8.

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

### 7.2 Recovering from the seed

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
publishes a list that revokes the key) and `--resume` settle it.
If the device was removed from the account before its keys went out, `--resume` says so and
`--give-up` deletes the profile, only when the node serves a list that revokes the key.
Recovery brings back the
identity only: the local chat history is not carried over ([section 5.7](#57-local-chat-history)).

Source: `pigeon-sdk` `recovery`, `recovery::activate`, `recovery::finish`,
`recovery::resume`; `pigeon-core` `own_list`, `device_id`, `recovery`.

### 7.3 Own-device notices

Every time a device verifies a `DeviceList` of its own account, it compares it with the set of
devices it has already seen. A device added or revoked that this device did not do itself (and
the removal of this device) raises a notice. So does a list that displaces this device: one that
lists a larger key under this device's id, or this device's key under another id, or lists this
device's key without revoking a larger key that this device's first observed set already held as
revoked (ADR 0027 section 2.4, rule (c)). So does a list that carries a key which the observed
set, full at 1 024 entries, cannot hold. A notice is stored in the profile and printed on standard error
by every command that opens the profile, until the user answers it with `answer-change`. A notice that names a key shows the device by
its id and its short fingerprint and says that, if the user did not make the change, someone
else holds the seed. A device that sees its own key removed signs and sends nothing more for
the account.

An app that holds the owned handle of the SDK lists the pending notices grouped by change
(`Handle::own_device_notices`), answers one change as "mine" or "not mine"
(`Handle::answer_own_device_change`) and is woken when a notice is raised or answered
(`Handle::own_device_notice_wake`), which carries no notice itself: the stored list is read again. The
answer is local: it signs, revokes and sends nothing. A device that was removed still lists and answers
its notices and shows its history, and refuses every send.

When a contact removes or adds a device, the app gets one line for each kind for that contact, with
the number of devices removed or added since the user last said "got it"
(`Handle::contact_device_changes`), a call that gives one line back
(`Handle::acknowledge_contact_device_change`) and a wake
(`Handle::contact_device_notice_wake`). Showing a line does not end it, and a change that came after
it was shown stays to be seen while the app keeps one list of a contact and lists again after each
answer. The first list of a contact raises nothing: there is nothing to compare it with. A line does
not say who made the change, and it blocks no send. In the CLI, `receive` prints the lines beside a
message of that account and `contact-devices` shows them and ends one.

Each device of the user raises its own lines about a contact, and none is synchronised. So a line that
was closed on one device still waits on the other, and it can have another time or another number there.
A newly linked device receives the account ids of the contacts and not their lists, so the first list it
fetches is its baseline and it shows no earlier change.

Source: `pigeon-crypto` `identity_records::device_list::observation`; `pigeon-store`
`own_device_notices`, `contact_device_notices`; `pigeon-sdk` `profile::devices::own_observation`,
`profile::contact_device_notices`; `pigeon-cli` `notices`, `commands::contact_devices`; [ADR 0027](../adr/0027-own-device-list-change-notice.md) sections 2.2 and 2.4.

### 7.4 Revoking a device

The user can give each device of the account a local name, such as "Laptop". Only the device where
he gives it keeps it, in its encrypted profile: it is not synchronised and no message or record carries
it, like the local name of a contact. The name belongs to the key of the device, so a new device under
the same id has none, and a removed device keeps its name in the list
([ADR 0028](../adr/0028-where-rules-and-ports-live.md) section 2.9, "Local names").

`pigeon-cli devices` lists the devices of the account and `pigeon-cli revoke-device` revokes one
by id. `pigeon-sdk` does the work: `revoke_device_in_networks` (another device's key) and
`revoke_own_key_in_networks` (its own key) each sign a `DeviceList` that marks the key revoked,
keep it and publish it in each network of the account that the device knows, in one call.
Both take a `UserAuthorization`, made from a password confirmation and spent by the call, so a call without it
does not compile; a standby or removed
device revokes no other device. When the node cannot be reached after the signature,
`publish-device-list` publishes the list kept on the device. `recover --give-up` also revokes a
key (section 7.2).

A revocation by one device is followed by a **rotation** of the own mailbox: the revoked device
may still hold the write key, so every remaining device registers its mailbox again with a new
write key, at a time drawn at random some hours later. Removing a device is finished when your node
took the new key. Contacts are told one by one; until then their messages take a slower way. The new
grant goes, through the intro queue, to every active device of each accepted correspondent that ADR
0021 section 2.15 names and to the own other devices.
`receive` and the desktop client run the rotation that is due and retry it on a doubling schedule
when it does not complete; `receive` writes each change of its state on standard error.
A contact that has not yet seen the new list still accepts the messages of the revoked device.

While unlocked, a device fetches its own `DeviceList` at the unlock and again at a random interval
of 15 to 45 minutes, per network, on a short-lived class N connection, so a change by another holder
of the seed shows up before the next unlock. `receive` drives this schedule for the network named by
`--network`, and the desktop client for its network while an account is open; the other commands of
the command line do not.

Source: `pigeon-sdk` `revocation`, `identity::revoke_in_networks`, `identity::revoke`,
`profile::devices::own_exit`, `own_recheck`, `messenger::rotation_run`, `Messenger::fan_out_grants`,
`profile::sibling_grant_send`; `pigeon-cli`
`commands::revoke_device`, `commands::recheck`;
[ADR 0021](../adr/0021-mailbox-write-permission.md) sections 2.6.1 and 2.15;
[ADR 0027](../adr/0027-own-device-list-change-notice.md) section 2.2.

## 8. What is not built yet

Each item is one line; the guides list the details of what the binaries cannot do yet
([client](../guide/cli.md#what-is-not-implemented-yet),
[node](../guide/node.md#not-implemented-yet)).

- Looking up a contact other than by a contact card file in the command line, and usernames there:
  the CLI cannot look up or publish a username; the node and the SDK have them ([section 6.5](#65-usernames),
  [ADR 0030](../adr/0030-usernames.md)).
- The write grants that do not fit the linking provisioning: they are held and not sent, and the
  new device reaches each of those contacts by a first message.
- Linking by QR code: the CLI links by the pasted code only.
- Hardware key stores of Linux and Windows (TPM) and the password-free mode; Windows profiles
  (the native target gate admits Linux and macOS and refuses every other target) and a supported
  macOS build (the CLI and the unlock, lock and upgrade paths of the Keychain, tier T1, have not
  been proven on a Mac).
- Locked memory for the variable-length secret buffers, and Windows locked pages.
- Replacing the root key: no command does it or re-encrypts the database (section 3.5).
- The own-list re-check and the rotation in the command line outside `receive`: its other commands
  run neither.
- The synced history: `pigeon-crypto` seals and opens history objects for swarms, nothing stores them
  there; the local chat history of a device is built ([section 5.7](#57-local-chat-history)).
- A `Profile` command in the CLI and the full-size avatar and banner (their references stay in
  the record; the bytes need the swarm storage). The SDK signs, publishes and reads the profile.
- Post-quantum authentication: a second, post-quantum signature on the session binding is planned for
  milestone M2, that of the `libp2p` connection for the nodes of a private network only (milestone
  M3), and inside libsignal it is not planned (section 2.5). The key exchange of the connection is
  hybrid already.
- The measurements of the new-message notice: the command line and the desktop client read at a
  notice and poll only while no stream is up ([section 6.6](#66-the-new-message-notice)), but the
  time from a send to its display and the requests of an idle client are not measured yet.
- Discovery beyond the peer cache and invitations (mDNS, the public DHT, peer exchange), replication and swarm storage.
- Private networks for clients: a node runs one instance for each private network and keeps stores of
  its own for it ([ADR 0003](../adr/0003-private-network-transport.md) section 4,
  [ADR 0038](../adr/0038-client-access-to-the-networks-of-a-node.md)). The owner of the node enters
  accounts by command, and the node takes the proof of an account on a connection
  ([ADR 0039](../adr/0039-account-proof-on-a-private-connection.md)); the client library and the
  command line open a private network and prove the account, the desktop client names only the
  public network, and the certificate half of the membership gate is not built.
- Governance and administration.
- OpenMLS and communities: OpenMLS is not a dependency yet.
- The web client and the Node.js binding (section 1).
- Adding a device and revoking one in the desktop client; the command line does both.
