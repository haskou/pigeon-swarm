<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Threat model

This page lists who can attack Pigeon Swarm, what each attacker can and cannot do, and where the protection stops.
It restates decisions that are made elsewhere; it makes none. Every claim links the section that decides it. If this
page and a linked section disagree, the linked section wins.

Links: the [design spec](../architecture/v1-design.md) is the highest authority, then the decision records (ADRs)
in [`docs/adr/`](../adr/).

## 1. What is protected

- Message content is end-to-end encrypted, and no node receives anything it could decrypt ([spec §3.4, invariant 5](../architecture/v1-design.md#34-invariants-on-secrets)).
- Private keys and the seed never exist in clear outside the device's memory. On disk they are only inside SQLCipher ([spec §3.4, invariant 2](../architecture/v1-design.md#34-invariants-on-secrets)).
- The root key is wrapped under the password and, where the device has one, a hardware second factor; the root key in turn wraps the key of the SQLCipher database ([spec §3.3](../architecture/v1-design.md#33-local-key-protection); [ADR 0002 §2.6](../adr/0002-password-kdf.md#26-combining-password-and-hardware-factor-hkdf-labels)).
- Without devices and without the seed, the account is unrecoverable. This is by design ([spec §3.5](../architecture/v1-design.md#35-recovery)).

## 2. Attacker classes

### 2.1 Network and node attackers

These are the 14 rows of [spec §4.8](../architecture/v1-design.md#48-what-each-actor-can-learn), in its order. The last row (squatter) is shortened here; the others keep the spec's content.

| Attacker | Can learn or do | Cannot |
|---|---|---|
| Gateway node | Your IP, which mailboxes you request, when, padded sizes | Content, keys, password, the identity behind each mailbox |
| Swarm node | That a mailbox exists and its padded volume | Content, who it belongs to |
| Node serving or forwarding a record or bundle fetch | The raw `account_id` (and device id) asked for, the time and the requester's IP, so who looks up whom; a bundle fetch also says that this address is about to open a session with that device. For a publisher, its IP and when it published | Who the requester is as an account (a fetch carries no identity, key or signature), whether the pool of one-time prekeys is empty or the limit was hit (the answer is the same), any key it can use ([ADR 0014 §2.11](../adr/0014-identity-record-transport.md#211-what-a-node-learns-from-fetches-privacy)) |
| Bridge node | Your public identity records in both networks | Nothing private |
| Malicious node | Refuse to serve or to store | Read or forge; losses are detected with encrypted acknowledgements |
| Network scanner without key or certificate | That the node listens and on how many ports; that it is a node of a Pigeon private network if the same port answers over TCP (24 bytes and silence) and over QUIC. In networks with QUIC turned on: the node's PeerId in each network, stable even if it changes IP, and that it is libp2p | Which network each port belongs to, its members, the content |
| Whoever controls an announced address of a member | In networks with QUIC turned on: the PeerId in that network of the node that connects to it | The same as the scanner |
| Global traffic observer | Timing patterns | Content |
| Anyone who can read the swarm of a network where the user published the handle | The `HandleEntry`: `name`, `AccountId`, identity key, and (through `IdentityDoc`) which networks list the identity. A handle is a stable pseudonym, so it links the identity across the networks where it is published, and to the real person if the user uses a real name | The real name, email or phone number (none is ever collected) |
| Anyone who can read the swarm of a network where the handle is not published (the default for a new network) | The `AccountId`, `IdentityDoc`, `DeviceList` and `Profile`; no username. A lookup or a search for the handle there finds nothing, but the lookup itself reaches them (see the lookup row below) | The username, even if it is public in another network (bridge nodes never copy `HandleEntry`, [spec §3.6.4](../architecture/v1-design.md#364-binding-to-the-accountid-and-publication-per-network)) |
| Anyone who can read the name key of a network | For each name, the list of accounts that chose "findable by name" for it in that network (`HandleEntry` of each: name, `AccountId`, identity key), i.e. a directory of the names in use; names can be tried one by one, there is no list-all of names | Accounts that did not publish in that network, or published for full-handle lookup only |
| Node serving a search by name, in any network the client queries | The name key searched, and with it the name: the key is a hash, but a guessed name is confirmed by hashing it; and when; also in a network where nobody published it. The client queries only the network the search was opened from unless the user chooses others ([spec §3.6.6](../architecture/v1-design.md#366-how-clients-show-it-anti-impersonation)) | Who asked, if the client uses the same path as other reads |
| Node serving a handle lookup, in any network the client queries | The index key, and with it the handle looked up: the key is a hash, but anyone who can guess the name and knows the suffix confirms the guess. This happens also in a network where the target did not publish: the lookup there finds nothing but still sends the key. The client therefore queries only the network the search was opened from, unless the user chooses others ([spec §3.6.6](../architecture/v1-design.md#366-how-clients-show-it-anti-impersonation)) | Who asked, if the client uses the same path as other reads; the content of any conversation |
| Squatter or impersonator | Reuse a name; appear as plain `alice` where the client has not seen the real owner; fill the slots of a name key | Take over an `AccountId`, forge an entry, pass the safety-number check |

Not protected in v1: hiding who sends to whom, hiding the IP from the gateway, and resistance to a global observer
([spec §4.8](../architecture/v1-design.md#48-what-each-actor-can-learn), closing paragraph). Anyone who shares two
networks with you can correlate them, because the identity is the same in all of them (accepted;
[spec §9](../architecture/v1-design.md#9-risks-and-points-to-verify)).

Denial of service: each incoming QUIC handshake costs asymmetric cryptography before the node can reject it, and a
flood with spoofed addresses is limited only by the host's global cap, until address validation (Retry) exists; that is
why QUIC is off by default in private networks ([spec §9](../architecture/v1-design.md#9-risks-and-points-to-verify); [ADR 0003 §3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic-r2-new)).
The membership gate of private networks is a custom construction, reviewed on every transport
([ADR 0003 §3.3](../adr/0003-private-network-transport.md#33-membership-gate-custom-construction--security-lead-review-r2-rewritten)).

### 2.2 A thief with the disk or a copy of the database

Cannot open the data without the password (or, in the T0 no-password mode, without the chip and the user's presence): the
wrap key is derived with Argon2id (floor of 256 MiB and t=3 on desktop) and, where a chip exists, combined with the
hardware factor, which is not on the copied disk
([spec §3.3](../architecture/v1-design.md#33-local-key-protection); [ADR 0002 §2.1](../adr/0002-password-kdf.md#21-algorithm-parameters-crates);
[ADR 0008 §2.12, rule 1](../adr/0008-keystore-second-factor.md#212-ps-189-same-user-malware-and-the-chip-threat-note)).
How much the disk alone is worth depends on the tier below. The attacker can roll the file back to an older valid
copy ([ADR 0002 §2.10, R7](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)).
User documentation should recommend a long password and OS disk encryption with encrypted swap
([ADR 0002 §2.10, R2](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)).

### 2.3 Malware running as the same user

This is the class where the tiers differ. The second factor is bound to the device, not to the application
([spec §9](../architecture/v1-design.md#9-risks-and-points-to-verify)).

**T1 sentence** ([ADR 0008 §2.3 rule 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)),
verbatim: "an unencrypted Secret Service collection (an empty login password, autologin, a collection stored in clear
under `~/.local/share/keyrings`) reduces T1 to T2, although the UI says "protected by your system login"; and other
processes of the same user can read the item, because Secret Service and Credential Manager have no per-app access
control (the macOS Keychain asks only for items created by another signed app)".

What same-user malware can do with the chip, per tier
([ADR 0008 §2.12](../adr/0008-keystore-second-factor.md#212-ps-189-same-user-malware-and-the-chip-threat-note)):

| Case | What malware running as the same user can do |
|---|---|
| T0, no-password mode | It can ask the chip, but the hardware key's access policy makes the OS show a Touch ID or Windows Hello prompt. It cannot get the factor silently. It can still try to time its request to a moment when the user expects a prompt. |
| T0, with a password | The factor carries no presence requirement. The malware asks the chip silently and gets the factor (K3). The password is the only barrier left: the malware needs it as well (a keylogger gives it). |
| T1 | Any process of the same user reads the item ([ADR 0008 §2.3 rule 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)). Presence does not apply. |
| T2 | There is no factor. The password is the only protection. |

Tier definitions: T0 is a hardware factor, T1 a random value in the OS credential store, T2 no factor
([ADR 0008 §2.3](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)).
The no-password mode exists only at T0 and requires user presence at every unlock
([spec §3.3](../architecture/v1-design.md#33-local-key-protection); [ADR 0008 §2.3 rule 2](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)).

What follows from it ([ADR 0008 §2.12](../adr/0008-keystore-second-factor.md#212-ps-189-same-user-malware-and-the-chip-threat-note)):

- Presence protects only the no-password mode. With a password, T0 protects against a stolen or copied disk, not
  against code running as the user on the same machine. The UI and the documents must not say "hardware-protected"
  in a way that promises more (rule 1).
- Requiring presence in the password mode too would be a UX change that no one has decided (rule 2).
- Presence does not help once the app is unlocked. Malware that reads the memory of the running process or replaces
  the application binary is outside this protection (rule 4).
- A user who picks the no-password wrap accepts that anyone who can pass the presence check on that device opens the
  data (rule 5).

### 2.4 A compromised operating system or hypervisor

Out of scope. Whoever controls the kernel, the hypervisor or the process memory reads the seed, the root key and every
session key directly ([ADR 0013 §2](../adr/0013-randomness.md#2-threat-model-decision-d1)). Process hardening (core dumps off, `mlock`
where it exists) lowers the exposure but does not change this ([spec §3.4, invariant 4](../architecture/v1-design.md#34-invariants-on-secrets)).
Residues of the password inside libraries that cannot be wiped, and a 256 MiB Argon2 matrix that cannot be locked in
memory, are accepted risks ([ADR 0002 §2.10, R1 and R2](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)).

The other accepted risks of the password derivation, all from
[ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks):

- R3: the typed text exists in the UI layer before it becomes a `Password`.
- R4: wasm linear memory only grows, so a zeroized Argon2 matrix stays committed to the web Worker.
- R5: the free-memory check on Linux is advisory (a race with other processes), and the OOM killer can still stop the
  process.
- R6: Unicode table drift. If a password normalizes differently after a table change, the user sees "wrong password"
  and can recover only from the seed, which may be lost.
- R7: a file can be rolled back to an older valid copy (also in section 2.2).
- R8: a header raised on one reading of the machine can meet a smaller machine later; the last resort is the seed,
  never a silently weaker derivation.

### 2.5 A weak or repeated random generator

In scope, while the rest of the system is honest: library bugs, faulty `RDRAND`/`RDSEED`, cloned virtual machines
and forks ([ADR 0013 §2](../adr/0013-randomness.md#2-threat-model-decision-d1)). Every random value starts from the
operating system generator, and a generator error stops the process. The seed cannot be hedged, because no secret
exists yet when it is made ([spec §1, randomness row](../architecture/v1-design.md#1-decisions); [ADR 0013 §3.4](../adr/0013-randomness.md#34-where-hedging-is-impossible-and-what-covers-it-decision-d4)).

### 2.6 A revoked device, and a thief who holds the seed

Revocation protects against a lost device that stays locked. It does not protect against someone who holds the seed:
that person can sign a new `DeviceList` and re-authorize a revoked device. The node cannot tell that device from the
owner, and the remedy is a new account
([ADR 0014 §2.4, "What authorization does not give"](../adr/0014-identity-record-transport.md#24-who-may-write)).

There is also a window. A node may hold a newer `DeviceList` that still lists a revoked key, until the list that
revokes it reaches the node. Until then the node does not know about the revocation, and the revoked key can still
write its bundle there. Once the node holds any signed list that revokes the key, no list of any version makes the key
active again on that node. A contact's existing session with the revoked device lasts until the contact holds a list
that revokes it ([ADR 0014 §2.4, "Revocations that arrive below the floor"](../adr/0014-identity-record-transport.md#24-who-may-write)).
The node stops serving a bundle signed by that key, and stops accepting its writes, only from the moment it holds a
list that revokes the key. Between the newer list and the revoking one, the key is still an active writer there and a new
session could start through that node ([ADR 0014 §2.4, table of both orders of arrival](../adr/0014-identity-record-transport.md#24-who-may-write)).

### 2.7 The origin that serves the web client

The web client is less secure: whoever serves the code could modify it. The UI says so, and the recommendation is a
reproducible bundle served from a trusted origin ([spec §9](../architecture/v1-design.md#9-risks-and-points-to-verify)).
Process memory protection (invariant 4) cannot be achieved in a browser, and the browser cannot block screen capture
([spec §3.4, invariants 4 and 6](../architecture/v1-design.md#34-invariants-on-secrets);
[spec §1, web client row](../architecture/v1-design.md#1-decisions)).

## 3. Custom constructions that need external review

The spec lists the constructions that are ours although built from standard primitives: identity derivation from the
seed, the password and factor combination, the governance log, the MLS and libsignal credential binding, `DeviceList`
merging, the membership gate, the hardware factor derivations and the sealed rendezvous record
([spec §9](../architecture/v1-design.md#9-risks-and-points-to-verify)).
