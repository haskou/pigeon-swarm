<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0026 — Linking a device of an account that lives in private networks: client-endpoint hints in the provisioning

- Status: **Accepted**: security-lead approval, round 2, 2026-10-25; user decision D1 = H with M as fallback,
  2026-10-25 (section 8.1). Custom construction: **yes, small** (a new length-prefixed
  section of the provisioning payload of ADR 0025 §2.8.2, parsed by the new device). The independent security-lead
  review of card PS-603 is done; code may follow once the public network id is fixed in the spec (section 4.2,
  "The public network is refused").
- Closes, once decided, follow-up **F-R2a** of ADR 0025 §2.13 and the second caveat of ADR 0025 §2.14.
- **Amends (option H, decided by the user 2026-10-25):** ADR 0025 §2.7 (a new check E7a before the gate), §2.8.2 (a trailer after the
  grant entries), §2.8.3 (N3 parses it; a new step N9 on where the new device sends), §2.8.4 (which network carries
  the reply). The exact text is in section 9. Nothing of what card PS-594 builds changes (section 6).
- Date: 2026-10-25

## 1. Context

### 1.1 The problem as ADR 0025 states it

The user chose option (a) for ADR 0025 (LV11, 2026-10-25): the invitation code names a node of the **public** network
and the whole temporary exchange (publish, fetch, `PutIntro`, `ReadIntro`, close) runs there. After the provisioning,
the new device must still do two things in the **account's own networks** (ADR 0025 §2.8.1, §2.8.4):

- **R3**: fetch the account's `DeviceList` before its one send, to check that the initiator key is still the active
  holder;
- **the step-3 reply**: a `Put` into the existing device's own mailbox, with the grant whose sender is the existing
  device (ADR 0021 §2.7 step 3).

It must also register its own mailboxes, one per network of the account (ADR 0021 §2.3, class U), before it sends the
reply, because the reply carries their grants. For an account whose networks are all private, every one of these
requests goes to a private network. ADR 0025 §2.13 F-R2a records the gap as "the new device has no `pnet` key and no
membership certificate".

### 1.2 What the gap really is: reachability, not a credential

The documents already fix how a **client** reaches a private network, and no client, old or new, holds either
credential:

- **No client holds the `pnet` key.** Spec §4.3 ("The client never holds the `pnet` key"); ADR 0003 §3.1 (the row
  "Client ↔ gateway node: not a network member; never pnet") and §3.7 ("Clients never hold the PSK (§4.6 gives it to
  nodes only)").
- **The membership certificate names a node.** ADR 0003 §3.3 rule 6: the admission entry names the node's
  per-network `PeerId`. A client presents a fresh random `PeerId` per connection (ADR 0018 §3.1), so no certificate
  could name it.
- **The client endpoint of a private-network node admits any `PeerId`.** ADR 0018 §1 and O8 (a node test proves that a
  `PeerId` in no membership log is accepted on the client endpoint and refused on the node-to-node endpoint). The
  membership gate of spec §4.2 applies to node-to-node connections only.
- **Admission to a private network is per account, and the account already has it.** Spec §4.2 ("An identity entering
  a private network ... through a node of that network whose owner allows new identities") and §4.5 (the "allow new
  identities" switch covers creating an identity and an existing identity entering a network **for the first time**).
  The account's `IdentityDoc` lists the network and the network's nodes hold it; a new device of that account is not a
  new identity there (ADR 0014 §2.4: an update of a known account is accepted).
- The requests the new device needs are all ordinary client requests: a `DeviceList` fetch and a `Put` (class N), and
  mailbox registrations (class U) (ADR 0021 §2.13). None of them asks for anything beyond the client endpoint.

So the existing device of a private-only account reaches its networks with **no credential at all**, only with the
**client-endpoint addresses** of some nodes of those networks. What the new device lacks is exactly that: an address.
Spec §4.3.1 gives a client these layers to find nodes, and for a new device of a private-only account each one is
empty or closed:

| Layer (spec §4.3.1) | For the new device |
|---|---|
| 1. Peer cache | empty: the device is new |
| 2. Addresses in invitations | it holds an invitation code of ADR 0025, which names one **public** node (LV11) |
| 3. mDNS | only if a node of the network is on the same LAN |
| 4. Amino rendezvous | public network: providers; **private network: a sealed record that a client cannot open** (ADR 0010 O6, §2.3.2) |
| 5. Peer exchange | needs a first connection to a node of that network |

The gap is therefore wider than F-R2a says: an account that is in the public network **and** in private networks can
finish linking through the public network, but its new device can register no mailbox in, and read nothing of, its
private networks, for the same reason. The design below covers both.

### 1.3 Constraints

- ADR 0018 §3.1: a fresh random client key per connection, one connection per node per class (as amended by ADR 0021
  §2.13: class U and class N never mixed, and with two reachable nodes they go to different nodes, user decision Q3
  of 2026-10-24); no stable key that links the device's connections.
- Spec §4.3.1: no hard-coded addresses of our own; a client finds nodes only through the layers above.
- ADR 0025: the provisioning is padded to exactly 258 048 bytes (LV8); the payload layout is strict, with one encoding
  (2.8.2); nothing in the provisioning is in clear outside the libsignal session.
- No hand-rolled primitive; no new key, signature, hash or domain.
- Spec §4.2, last bullet: "The data of a private network only passes through nodes of that network." The public node
  of the code never carries a private network's data; it carries the provisioning, which is encrypted end to end.

## 2. Who is involved

| Actor | Role here |
|---|---|
| Public node of the code | holds the temporary bundle and queue; relays the provisioning (ADR 0025 §2.6, §2.11) |
| Private-network gateway | a node of a private network whose client endpoint the new device dials |
| Other members | the other nodes of that private network (replicas of the mailbox, swarm nodes of the account's records) |
| Network administrators | the owners who sign the governance log of the private network (spec §4.6) |
| Existing device, new device | the two devices of the account |

## 3. Options

Five options. The first three are the ones the card asks to weigh; H and M answer the gap as section 1.2 restates it.

### 3.1 Option P: the `pnet` key and a membership certificate in the provisioning

**How.** The existing device puts, for each private network, the network's PSK and a membership certificate (its own,
or one delegated to the new device) into the provisioning payload. The new device then dials the network's
node-to-node endpoint as a member.

**Why it cannot be built as stated.**

- The existing device **has neither**: it is a client (section 1.2). Only a node owner receives the PSK and a
  certificate, "E2EE-encrypted to its owner's identity" (spec §4.6, joining step 3), and the certificate names the
  owner's **node**, not a device.
- A certificate for a device would have to name a `PeerId` the device keeps: that makes a stable client key, which
  ADR 0018 §3.1 rejects (it links every connection of the device at every node, across IP changes), and it makes the
  device a member of the gated swarm, which ADR 0003 §3.1 and §3.7 reserve for nodes. A "delegated" certificate
  needs a new governance operation that only administrators can sign (option G).
- It contradicts spec §4.3 ("The client never holds the `pnet` key").

**If it were built anyway.**

| | Who can decrypt or see the credential | |
|---|---|---|
| PSK and certificate in transit | only the new device (libsignal session to the temporary identity); the public node sees 256 KiB of ciphertext | |
| At rest | every linked device of every member account holds the PSK of each of its networks | |

| Actor | Before | After |
|---|---|---|
| Public node of the code | ADR 0025 R7 | unchanged (constant size, encrypted) |
| Private gateway | the client's IP, mailbox traffic | the device's **stable** per-network `PeerId`, on every connection, linkable across IPs |
| Other members | nothing about the device | its stable `PeerId` in the governance log (if a certificate is issued) |
| Network administrators | nothing | must sign a certificate per device (G below) |
| Anyone who steals one phone | the account's data (threat model §2.6) | **also the PSK of every network of the account**: pnet no longer hides that network's nodes from that thief (spec §4.2, "What an outsider sees") |

**What the private node learns:** the device's stable `PeerId` and, through the log, that the account added a device.
**Revocation when the device is removed:** removing the device must expel its certificate and **rotate the network's
PSK** (spec §4.6: expelling rotates the key, by a majority of administrators), for every network of the account,
every time any member removes any device. **Cost:** a governance redesign (M3), a PSK on every client, an ADR 0018 and
spec §4.3 reversal. **Rejected.**

### 3.2 Option G: admission of the new device through the network's governance

**How.** The existing device asks the network's administrators to admit the new device (a new governance operation,
"admit device", signed up to the admission threshold), and the nodes then accept the device.

| Actor | Before | After |
|---|---|---|
| Public node of the code | ADR 0025 R7 | unchanged |
| Private gateway, other members | nothing about the device | **every member node** replicates the log (spec §4.6), so every node learns, permanently (the log is append-only and hash-chained), that the account added a device, and when |
| Network administrators | nothing | learn every device addition of every member account and must approve it |
| New device | — | still knows no node address: G admits it but does not tell it where to connect (section 1.2) |

**What the private node learns:** that the account adds a device, written into a log that every node keeps.
**Revocation:** a governance operation (expel needs a majority, spec §4.6). **Cost:** a new governance operation in M3;
approval latency (hours or days for a human administrator) against the 10-minute pending-linking timeout of the
existing device (ADR 0025 LV10); the reachability gap remains. And it gates something nothing gates today: a client
endpoint admits any `PeerId` (ADR 0018 O8). **Rejected.**

### 3.3 Option U: v1 does not support linking for private-only accounts

**How.** The existing device refuses to send a provisioning when the account has no public network (before the
password gate: "this account cannot link a device in v1"), and the new device of a mixed account reaches its private
networks only after the user enters a node address by hand (option M).

| Actor | Before | After |
|---|---|---|
| Everyone | — | unchanged; nothing is learned because nothing is sent |

**What the private node learns:** nothing. **Revocation:** nothing new. **Cost:** none to build (one refusal); a
private-only account stays on one device in v1 (and loses its account when that device is lost, unless it restores
from the seed, spec §3.5), which is the usability cost; the spec §3.2 sentence of section 9 states it.

### 3.4 Option M: the user enters a node address on the new device

**How.** Spec §4.3 already lets a client "choose the node by pasting or scanning its address". At step 3, when the new
device finds no reachable node of the account's networks, it asks the user for a node address; the existing device
offers to show the address of its own gateway of that network as a QR or text (a `pigeon://` address, spec §4.3).

| Actor | Before | After |
|---|---|---|
| Public node of the code | ADR 0025 R7 | unchanged |
| Private gateway | — | as option H (section 4.6) |
| Bystander | — | sees the address on screen: the IP and `PeerId` of a private-network node (not a secret, but the network keeps them unlisted, spec §4.3.1 item 4) |

**What the private node learns:** as H. **Revocation:** nothing (an address is not a credential). **Cost:** a second
transfer by the user inside the LV10 window (10 minutes), a screen on each device, an address on screen. Viable alone;
recommended as the **fallback** of H (section 4.4, step N9).

### 3.5 Option H (recommended; chosen by the user on 2026-10-25): client-endpoint hints inside the provisioning

**How.** The existing device copies into the provisioning payload, per private network of the account, the
client-endpoint addresses of a few nodes it has used for that network, in the exact form that ADR 0010 §2.3.1 fixes
for `client_addresses`. The new device dials them like any client dials a node, with a fresh key per connection.
This is spec §4.3.1 layers 1 and 2 applied to the account's own device: the existing device's known nodes, handed over
inside a message that is authenticated to the existing device (ADR 0025 N2, N5). Nothing else is carried: no PSK, no
certificate, no new key.

Details in section 4; per-actor table in 4.6; revocation in 4.7; cost in section 6.

### 3.6 Comparison

| | P | G | U | M | **H** |
|---|---|---|---|---|---|
| Private-only accounts can link | no (existing device has nothing to give) | only with an administrator on line, and still no address | **no** | yes, with a second manual transfer | **yes** |
| Mixed accounts reach their private networks on the new device | yes | no address | only with M | yes | **yes** |
| New secret on the client | PSK | none | none | none | **none** |
| What a private node learns beyond a normal device addition | a stable device `PeerId` | everything, in a permanent log | nothing | as H | **nothing (4.6)** |
| Device removal | PSK rotation by majority | governance expel | — | — | **nothing to revoke (4.7)** |
| Contradicts | spec §4.3, ADR 0003 §3.7, ADR 0018 §3.1 | ADR 0018 O8 (adds a gate where none exists) | — | — | **nothing, provided N9 sends class U and class N to different nodes when two are reachable (4.4, ADR 0021 §2.13, Q3); with one reachable node it uses it on separate connections, as that rule allows, and the linkage is residual H-R6** |
| Changes PS-594 | no | no | no | no | **no** |
| Changes PS-024 | — | — | one refusal | a screen on each device | **payload trailer, E7a, N3, N9** |

## 4. Option H in detail

### 4.1 What the existing device puts in

For every network of the account's `IdentityDoc` **other than the public network**, the existing device takes up to
**8** client-endpoint addresses of nodes that served that network to this device: first the nodes it connected to most
recently with success, and **at least two distinct nodes per network** when it knows that many (a node is one `/p2p`
peer id, so its QUIC and WebRTC-direct addresses count as one node): so the new device can send class U and class N to
different nodes (4.4, ADR 0021 §2.13, Q3). The source is the device's known nodes: the addresses the user pasted or scanned (spec §4.3)
and, once card PS-030 lands, its peer cache (spec §4.3.1 item 1). It includes an address only if it passes every rule
of ADR 0010 §2.3.1 for a `client_addresses` entry (product shape: QUIC-v1, or WebRTC-direct with exactly one
`certhash`; canonical bytes; refused address classes; Ed25519 identity `/p2p`), and it includes both shapes of a node
when it knows both. A network for which it knows no address is left out; a network for which it knows one node is listed with that node
(the linking can finish, 4.4). The recency decides **which** addresses enter the set; the encoding then forces
bytewise order (4.2), so the order in which the new device dials is bytewise, and that order does not matter for
security: every listed node is authenticated by its `/p2p` peer id and none is trusted more for being first. The
public network is never listed: every
device reaches it through spec §4.3.1 items 1 to 5.

The device never puts in a member (node-to-node) address, a `pnet` key, a certificate, a rendezvous record or
anything it learned from an unauthenticated source: each address is one it dialled, and whose `/p2p` peer id the
transport authenticated.

### 4.2 Layout: a trailer after the grant entries

The payload of ADR 0025 §2.8.2 gains a trailer **after** the last grant entry. Offsets 0 to 86 and the entries are
unchanged. Every integer is one byte; there are no varints.

| Bytes | Field | Rule |
|---|---|---|
| 1 | `hint_network_count` | 0 to the number of networks in the frame's `IdentityDoc` other than the public network: at most 63 when the `IdentityDoc` lists the public network, at most 64 when it does not |
| then, `hint_network_count` times: | | |
| 1 | `network_id_length` | 1 to 255 (`MAX_NETWORK_ID_BYTES`) |
| n | `network_id` | listed in the `network_ids` of the `IdentityDoc` carried in the provisioning frame (ADR 0025 N2); strictly ascending bytewise across the trailer (the order of `IdentityDoc::network_ids`), so one network appears once; **never the public network id** (its byte value is not yet fixed in the spec, see "The public network is refused" below): a reader refuses a trailer that lists it |
| 1 | `address_count` | 1 to 8 |
| then, `address_count` times: | | |
| 1 | `address_length` | 1 to 128 |
| m | `address` | a binary multiaddr under every rule of ADR 0010 §2.3.1 for one `client_addresses` entry; strictly ascending bytewise within the network |

- **One encoding.** The payload is exactly `87 + sum of entry lengths + trailer length` bytes; the zero run that
  follows belongs to the padding layer (ADR 0025 §2.8.1). A writer builds each list from a set; a reader never sorts,
  de-duplicates or repairs, it refuses.
- **The public network is refused.** Every device reaches the public network through spec §4.3.1 items 1 to 5, so a
  trailer entry for it carries nothing a writer needs and would only steer the new device to nodes of the writer's
  choice for the network that has no gateway rule. The reader compares each `network_id` with the public network id
  and refuses the whole blob on a match, before it reads that entry's addresses. **Open point:** the byte value of the
  public network id is not yet defined in the spec (spec §4.2 does not give it). It must be fixed there, by the card
  that owns the spec, before PS-024 is Ready; this ADR does not choose a value.
- **Caps before allocation.** Each count and each length is checked against its cap before anything is read or copied
  (handbook: every network input is size-limited before parsing; the whole plaintext is already bounded at 258 048
  bytes).
- **Size.** At most `1 + 64 x (1 + 255 + 1 + 8 x 129)` = **82 497 bytes** (64 = `MAX_NETWORKS`, the most networks an
  `IdentityDoc` lists; the worst case is a private-only account with 64 private networks, and 63 when the public one is
  listed). A typical account with two private networks and a 32-byte network id writes at most
  `1 + 2 x (1 + 32 + 1 + 8 x 102)` = 1 701 bytes (102 = the longest product address of ADR 0010 §2.3.1, 101 bytes,
  plus its length byte).
- **Room.** The trailer is built **before** the grants are chosen: the existing device writes the trailer first in its
  plan, then fills the remaining room with grant entries, and the entries that do not fit follow after step 4 by `Put`
  exactly as ADR 0025 §2.8.2 already says (`total_grant_count > grant_count`). Without a reachable network the
  linking cannot finish, so hints take precedence over grants. At the worst case above about 172 000 bytes remain for
  grants (about 440 entries at the longest network id), at the typical case the room of ADR 0025 §2.8.2 shrinks by
  under 1 %.
- **The provisioning stays 258 048 bytes** (LV8). The trailer changes nothing that the public node of the code or any
  observer can see.
- **Version.** `provisioning_version` stays `0x01`: the layout is amended before any code exists (PS-024 is in
  Backlog). If PS-024 has shipped version 1 without the trailer by the time this is decided, the trailer comes as
  version `0x02` instead and version `0x01` is refused.

### 4.3 The existing device: check E7a, before the password gate

**E7a. The linking can finish.** Before E8 (the question and the password or presence gate), the existing device
checks that at least one network of the account's `IdentityDoc` meets both:

1. the device holds its **own** write grant for that network (its own mailbox there, ADR 0021 §2.5), which is where
   the reply will be written; and
2. the network is the public network, or the trailer it is about to write lists at least one address for it.

Otherwise it stops before asking anything: "This device knows no node of your networks that the new device could
reach. Connect this device to a node of one of your networks, then try again." No seed leaves the device for a linking
that cannot finish.

### 4.4 The new device: N3 and a new step N9

- **N3** (ADR 0025 §2.8.3) parses the trailer with the rest of the payload, strictly: the counts, the network order,
  each `network_id` in the frame's `IdentityDoc` and not the public network id (value to be fixed in the spec, 4.2), each address under ADR 0010 §2.3.1 (with the same parser, so the
  negative tests of ADR 0010 §2.3.11 cover it). Any failure refuses the whole blob, as for a malformed grant. The
  addresses stay in the `Zeroizing` plaintext with the rest until N8; they are not secret, but nothing of a refused
  provisioning may be stored, shown or logged (ADR 0025 N6).
- **N9. Where the new device sends** (new; before the reply of ADR 0025 §2.8.4, after the user confirmed the safety
  number):
  - For each network of the trailer it dials the listed addresses in the listed order (bytewise; the order does not
    matter for security, 4.1), with a fresh key per connection (ADR 0018 §3.1), and keeps up to **two distinct**
    nodes: the first two, by position in the list and not by which dial finishes first, whose authenticated `PeerId` equals the address's `/p2p` component and differ from each other
    (a mismatch is a failed dial, never a fallback to the unauthenticated node; the two shapes of one node are one
    node). It stops dialling that network at two. The public network, when the account lists it, is reached as any
    client reaches it.
  - **One class per node when two are reachable** (ADR 0021 §2.13 Default, Q3). The first node kept for a network
    takes class N (R3, the reply, the step-4 bundle naming account A); the second takes class U (mailbox
    registrations). When only one node of a network is reachable it takes both, on separate connections with separate
    fresh keys, one class per connection (residual H-R6).
  - **Mailboxes** (class U): it registers its mailbox in every network it reached, at that network's class U node
    (ADR 0021 §2.3). A network it could not reach gets no mailbox now; the device registers it when it first reaches a node of that network, and the reply
    carries grants only for the mailboxes it registered (ADR 0025 §2.8.4 already allows 0 to the number of networks).
  - **R3** (class N): the `DeviceList` fetch goes to the class N node of any reached network of the account.
  - **The reply** (class N, at that network's class N node): a `Put` into the existing device's mailbox of a reached network for which the payload
    carries the existing device's own grant (2.8.2 entry whose sender is the existing device). When several qualify,
    the public network first, then the trailer order.
  - **Fallback (option M).** If no such network is reached, the device says which networks it could not reach and
    offers the node-address input of spec §4.3 while the existing device's pending linking lasts (LV10). If the user
    does not give a working address, the device sends no reply and wipes everything it received, as for "the numbers
    differ" (spec §3.2 step 3); the seed cannot be recalled (same residual as ADR 0025 R6).
  - **Step 4** (the new device's bundle publication, which names account A) goes to the class N node of each reached
    network, that is the first node kept for that network, as the class N bullet above states.
  - **Peer cache.** An address enters the new device's known nodes only after a connection to it passed the `PeerId`
    check above, never straight from the payload.

### 4.5 Values

| # | Value | Value and source |
|---|---|---|
| HV1 | addresses per network | at most 8: the `client_addresses` cap of ADR 0010 §2.3.1 (derived) |
| HV2 | address bytes | 1 to 128, product shape: ADR 0010 §2.3.1 (derived) |
| HV3 | networks in the trailer | at most the networks of the frame's `IdentityDoc` other than the public network: at most 63 when it lists the public network, 64 otherwise (`MAX_NETWORKS`, PS-020 Q1) (derived) |
| HV4 | which addresses enter the set | most recent successful connection first, with at least two distinct nodes per network when known (derived from spec §4.3.1 item 1 and ADR 0021 §2.13, Q3); the encoding then orders them bytewise, which does not matter for security |
| HV5 | nodes the new device keeps per network | at most 2, distinct `PeerId`s: one for class U, one for class N (ADR 0021 §2.13, Q3) (derived) |

No new value is invented. The option itself is the user's decision D1 (section 8.1: H, 2026-10-25).

### 4.6 What each actor learns (option H against ADR 0025 as decided)

"Before" is ADR 0025 under LV11 as it stands: a private-only account cannot link, and a mixed account's new device
uses only the public network.

| Actor | Before | After |
|---|---|---|
| Public node of the code | ADR 0025 §2.11 and R7: the account adds a device, when, both devices' addresses | **unchanged**: the provisioning is still exactly 258 048 bytes and encrypted to the temporary identity; it cannot tell whether a trailer exists or how long it is |
| Private-network gateway the new device dials | nothing (private-only: linking fails; mixed: the new device never comes) | what it learns from **any** device of the account that connects (spec §4.8 "Gateway node" row). **When two nodes are reachable (the default), the class N node** learns the new device's IP and the `DeviceList` fetch of the account (R3: this IP is interested in account A), the reply `Put` into the existing device's mailbox, whose clear header names the **temporary** `AccountId` and device 1 (an account with no record in the network), and later the new device's bundle publication (step 4, names the account): **"account A adds a device, at IP Y"**, the fact that step 4's `DeviceList` v+1 tells every node of the network anyway; and **the class U node** learns only the new device's IP and its mailbox registrations, with no account named. The two nodes can compare notes only by colluding (they are different nodes of the network; a fresh key per connection leaves nothing else to match). **When only one node is reachable** it sees both classes on separate connections with separate keys and can tie the registrations to account A by IP and time (residual H-R6). No node learns a PSK, certificate or key, or anything of the payload |
| Other members (replicas, swarm nodes) | nothing | `DeviceList` v+1 and the new device's bundle (public records in that network, as for every linking, spec §4.7); a replica of the existing device's mailbox sees the reply blob's header (temporary `AccountId`), as ADR 0025 §2.11 says for the node that stores that mailbox |
| Network administrators | nothing | **nothing**: no governance operation, no log entry, no approval |
| A node named in the trailer that the new device does not reach | nothing | nothing, with one exception: a node with the **wrong peer id** at a listed address (the node left the network, moved, or the address now belongs to another host) is still dialled, so the transport handshake completes before the new device sees the mismatch and closes; that host learns the new device's IP and that it speaks the Pigeon client protocol, nothing of the account |
| Network observer | — | that the new device's IP talks to a client endpoint (spec §4.8 scanner row: a Pigeon port, not which network) |
| New device | — | the client endpoints of the account's gateways: the same account and owner |
| Colluding public node of the code and private gateway | — | the code node maps the temporary `AccountId` to account A (R7); the private node holding the existing device's mailbox sees the temporary `AccountId` write to it; together they tie that mailbox to account A's existing device, which ADR 0021 otherwise hides from a node (residual H-R1). The same pair already ties it for a mailbox in the public network under ADR 0025 §2.11 |

**What the private network node learns, in one line:** that the account adds a device and the new device's IP (the class N node; the class U node only the IP and its registrations), which
the `DeviceList` v+1 of step 4 and the device's later traffic reveal to it under any option that lets the device
work; nothing about the network's credentials, because none travel.

### 4.7 Revocation when the device is removed

Nothing is revocable because nothing was granted. The addresses are not credentials: a client endpoint admits any
`PeerId` (ADR 0018 O8), so a removed device that remembers them can do exactly what any stranger with those addresses
can do, which is bounded by the node's ordinary client rules (rate limits, quotas; spec §4.5). Its authority in the
account ends with `DeviceList` v+1 (spec §3.2 "Revoking a device"), its mailboxes and grants follow ADR 0021 (the
intro queue of a revoked key is purged; a node does not refuse a revoked device's reads of its own mailboxes, spec
§4.5, unchanged by this ADR). No PSK rotation, no governance operation. If the account wants the removed device to
stop knowing where its networks' nodes are, only the nodes moving can do that, as for a former member's knowledge
today (threat model §2.6).

## 5. Threats

| # | Attacker | Attack | Defence | Result |
|---|---|---|---|---|
| H-T1 | Public node of the code | learns the account's private nodes from the provisioning | encrypted to the temporary identity; constant 258 048 bytes (LV8) | nothing learned |
| H-T2 | Someone who saw the code and sends a provisioning of its own account (ADR 0025 T12) with hints to its own nodes | steers the new device's first connections to attacker nodes | N4, N5, N6 refuse before N9; a lone racer is caught at the safety number, before N9 dials anything | no dial happens before the user confirmed the right account |
| H-T3 | A compromised existing device | lists attacker nodes as the account's gateways | the new device authenticates each node by its `/p2p` peer id; a node of the wrong network cannot serve the account's records (they are signed, ADR 0014) and the new device's own requests are those of any client | a compromised existing device already holds the seed; nothing is worse |
| H-T4 | Anyone | a malformed trailer (bad counts, oversized length, wrong order, unknown network, the public network id, non-canonical or relayed address) | caps before allocation; strict parse with the ADR 0010 §2.3.1 parser, public network id refused (4.2); any failure refuses the blob | refused; nothing stored or logged |
| H-T5 | A trailer that lists LAN or RFC 1918 addresses | makes the new device dial inside its LAN | only an authenticated provisioning of the confirmed account can carry it; ADR 0010 §2.3.1 allows private ranges on purpose (LAN-only networks) | at most 8 authenticated dials per network, each with a fresh key (as the ADR 0010 §2.3.2 residual) |
| H-T6 | A node named in the trailer that is no longer reachable, has another key, or has been expelled from the network | the new device reaches nobody, or reaches a node that no longer serves the network | the `/p2p` check proves only that the node holds the key the existing device saw; it does **not** prove current membership (an expelled node keeps its key, and a client cannot verify membership); option M fallback (N9) | an unreachable or re-keyed node: linking fails closed, no reply, everything wiped (H-R2). An expelled node that still answers: residual H-R5 |
| H-T7 | Thief of the new device after linking | learns the account's private nodes | — | the same as the thief of any device of the account (threat model §2.6): addresses, not credentials |

## 6. Effect on cards, and cost

- **PS-594 (crypto-engineer, node side): no change.** The bundle (ADR 0025 §2.2, §2.3), the fingerprint and code
  (§2.4), the wire on `/pigeon/mailbox/1` (§2.5), the node's publish order, witness, lifetime, fetch, close and limits
  (§2.6), the verified linking target (§2.8.1) and the registry rows (§2.12) are untouched. PS-594 can be scheduled
  independently of this ADR.
- **PS-024 (sdk-engineer, the flow): changes (H decided).** The payload builder writes the trailer first and the
  grants in the remaining room (4.2); check E7a (4.3); N3 parses the trailer (4.4); step N9 with its fallback
  (4.4); tests (section 7, item 7).
- **ADR 0010 §2.3.1 parser.** H reuses the `client_addresses` entry parser (shape, class, canonical bytes). If PS-024
  runs before the rendezvous card (PS-030) builds it, PS-024 builds that parser where PS-030 can reuse it, in
  `crates/net`, so the two never diverge (requirement on the scheduling, not a new rule).
- **Cost of H:** about 1 point inside PS-024 (a length-prefixed section, one check, one step, their tests); no node
  change; no governance change; no spec value.

## 7. Custom-construction checklist for the security lead

1. One encoding: fixed one-byte counts and lengths, no varints, strict order of networks and of addresses, exact
   payload length, canonical multiaddr bytes by decode and re-encode (ADR 0010 §2.3.1) (4.2).
2. Every count and length is checked against its cap before anything is allocated or copied (4.2).
3. A trailer network must be listed in the `IdentityDoc` that the provisioning frame carries and that N2 verified;
   nothing is accepted for a network outside the account (4.4).
4. No secret is carried: no PSK, no certificate, no key; the trailer is not a credential and needs no revocation
   (4.1, 4.7).
5. The trailer is used only after N4 to N6 and the safety-number confirmation; no dial happens before (4.4, H-T2).
6. Each dial is authenticated by the address's `/p2p` peer id; a mismatch is a failure, never a fallback (4.4). The
   check proves the node's key, not its current membership of the network (H-T6, H-R5).
6a. Class U and class N go to different hinted nodes when two are reachable (ADR 0021 §2.13, Q3); the existing device
   lists at least two distinct nodes per network when it knows them (4.1, 4.4).
6b. The trailer never lists the public network id (4.2).
7. **Tests PS-024 must ship** (real libsignal, no fake crypto; each refusal with a planted-bug control that skips the
   check and is then accepted): `a_trailer_network_absent_from_the_identity_doc_refuses_the_provisioning`,
   `trailer_networks_out_of_order_refuse_the_provisioning`, `a_duplicate_trailer_network_refuses_the_provisioning`,
   `an_address_count_of_zero_or_above_eight_refuses_the_provisioning`,
   `an_address_length_above_128_is_refused_before_allocation`,
   `a_non_canonical_or_relayed_address_refuses_the_provisioning`, `a_trailing_byte_after_the_trailer_is_refused`,
   `the_trailer_is_built_before_the_grants_and_overflow_grants_follow_by_put`,
   `the_existing_device_refuses_before_the_gate_when_no_network_can_carry_the_reply`,
   `a_hinted_node_with_another_peer_id_is_not_used`,
   `class_u_and_class_n_go_to_different_hinted_nodes_when_two_are_reachable`,
   `a_trailer_listing_the_public_network_refuses_the_provisioning`,
   `the_reply_goes_to_a_reached_network_that_holds_the_existing_device_grant`,
   `no_reachable_network_sends_no_reply_and_wipes_everything`,
   `a_hint_network_count_above_the_non_public_networks_is_refused_before_reading_entries`,
   `a_network_id_length_of_zero_or_a_truncated_trailer_refuses_the_provisioning`,
   `one_reachable_node_carries_class_u_and_class_n_on_separate_connections_with_fresh_keys`,
   `a_hinted_address_enters_the_peer_cache_only_after_the_peer_id_check`, and the F06 e2e test with an account whose only network
   is private (native; under F24, a browser new device with a WebRTC-direct hint).
8. No hand-rolled primitive: nothing new is hashed, signed or encrypted; the provisioning session of ADR 0025 carries
   the trailer.

## 8. Decisions and residual risks

### 8.1 Decisions

| # | Decision | Options | Recommendation | Decision |
|---|---|---|---|---|
| D1 | How a new device of an account with private networks reaches them | H (hints in the provisioning, with M as fallback); M alone; U (not in v1); P and G rejected (3.1, 3.2) | **H with M as fallback**: it closes F-R2a and the mixed-account gap, carries no secret, adds nothing a private node learns beyond what step 4 tells it, needs no node or governance change, and does not touch PS-594 | **H with M as the fallback, chosen by the user on 2026-10-25** (the option "addresses in the provisioning (recommended)", relayed by the producer; translated from the user's words); recorded in spec §1 by the producer. Not chosen: M alone, U |

### 8.2 Residual risks under H

| # | Risk | Status |
|---|---|---|
| H-R1 | A colluding pair (the public node of the code and the private node that holds the existing device's mailbox) ties that mailbox to the account through the temporary `AccountId` (4.6) | Not protected in v1, as ADR 0025 §2.11 for the public case; sealed sender (Phase 2) removes the clear headers |
| H-R2 | Stale hints (nodes left or moved) make linking fail; the seed was already sent | Fail closed (N9); E7a uses the most recent successful nodes; option M fallback; same seed residual as ADR 0025 R6 |
| H-R3 | A browser new device needs a WebRTC-direct address; an existing native device may know only QUIC addresses of its gateways | The new device reports "no address for this browser" and falls back to M; linking from a device that knows both shapes avoids it |
| H-R5 | R3 is answered by a node the existing device chose and the `/p2p` check cannot tell whether it is still a member: such a node can drop the reply, serve a stale but validly signed `DeviceList`, or take a `Register` that no member replicates | Not protected by this ADR; the same already holds for any client's peer cache (spec §4.3.1 item 1). Signed records stop forgery, not staleness or silence; the new device fails closed on silence (N9) and the next `DeviceList` fetch from a live node corrects staleness |
| H-R6 | When only one node of a network is reachable it sees class U and class N from the new device, on separate connections with separate fresh keys, and can tie the registrations to account A by IP and time. **Across networks:** ADR 0021 §2.13 applies per network, and one node can serve several networks (spec §4.2, "Identity and networks"). A node that serves two of the account's networks can therefore be class N in one and class U in the other, and tie the new device's mailbox registrations to account A by IP and time | Accepted as ADR 0021 §2.13 allows one node when only one is reachable; avoided when the existing device lists two nodes (4.1). **Follow-up to ADR 0021 §2.13:** a general cross-network class rule for every client (one node never takes class N in one network and class U in another for the same device); this ADR does not add it |
| H-R4 | The R7 metadata of ADR 0025 (the account adds a device) still goes to a public node for a private-only account | Unchanged by this ADR; it comes from LV11, not from F-R2a |

## 9. Changes in other documents (D1 = H)

Applied by this card: the threat model gains rows in §2.11 (section "Linking into private networks"); ADR 0025 §2.13
and §2.14 point to this ADR at F-R2a, and its §11 records it; the ADR 0025 digest points to it.

Exact text for the cards that own the other documents (D1 = H, decided 2026-10-25):

- **ADR 0025 §2.7**, insert after E7: "**E7a. The linking can finish** (ADR 0026 §4.3). At least one network of the
  account's `IdentityDoc` must be one where this device holds its own write grant and that is the public network or
  is listed with at least one address in the trailer of 2.8.2; otherwise stop before E8, with the message of ADR 0026
  §4.3. No seed is sent for a linking that cannot finish."
- **ADR 0025 §2.8.2**, after the entry table: "After the last entry comes the **trailer of client-endpoint hints**
  (ADR 0026 §4.2): `hint_network_count (1) || [network_id_length (1) || network_id || address_count (1) ||
  [address_length (1) || address] x address_count] x hint_network_count`. The payload is exactly `87 + sum of entry
  lengths + trailer length` bytes. The trailer is planned before the grants." In the "One encoding" bullet, replace
  "the payload is exactly `87 + sum of entry lengths` bytes" with "the payload is exactly `87 + sum of entry lengths +
  trailer length` bytes (ADR 0026 §4.2)".
- **ADR 0025 §2.8.3 N3**, append: "and the trailer of ADR 0026 §4.2 (counts of at most the networks of the frame's
  `IdentityDoc` other than the public network, order, each network in the `IdentityDoc` and not the public network id
  (a byte value that spec §4.2 must still define before PS-024 is Ready), each address under ADR 0010 §2.3.1)". After N8, add: "**N9.** Reach the account's networks through the trailer,
  keeping up to two distinct nodes per network (class N to the first, class U to the second; one node only when only
  one is reachable), and send the reply on a reached network (ADR 0026 §4.4)."
- **ADR 0025 §2.8.4**, in "When the new device sends it", replace "by `Put` into the existing device's mailbox with
  the grant whose sender is the existing device" with "by `Put` into the existing device's mailbox of a network that
  the new device reached (ADR 0026 §4.4, N9), with the grant whose sender is the existing device for that network".
- **ADR 0025 §2.14**, replace the bullet "Private-only accounts cannot finish linking (follow-up F-R2a, 2.13)" with:
  "**Private networks are reached through hints (ADR 0026).** The provisioning carries client-endpoint addresses of
  the account's private-network nodes; the new device uses them for R3, the reply and its mailboxes. No credential is
  involved: a client never holds the `pnet` key and a client endpoint admits any `PeerId`."
- **Spec §3.2**, in step 1, after "a node of a private network refuses the linking requests at its gate.", add: "The
  existing device puts into the provisioning the client-endpoint addresses of a few nodes of each of the account's
  private networks, so the new device can reach them; no network key or certificate is carried, because a client
  never holds them (ADR 0026)."
- **Spec §4.3.1**, item 2, append: "A linking provisioning carries the client-endpoint addresses of a few nodes of
  each of the account's private networks, chosen by the existing device from its known nodes (ADR 0026)."
- **Spec §4.8**, in the row "Node of a linking code", no change (the provisioning size is constant). No new row: the
  private gateway learns what the "Gateway node" row already lists.

Option U was **not chosen** (D1, 8.1); its text is withdrawn.

## 10. Compliance with the card

| Card requirement | Where |
|---|---|
| Design how a new device receives or proves the right to reach those networks | 1.2 (the right already exists per account; the gap is reachability), 3.5, section 4 |
| Credential in the provisioning; admission by the existing device; v1 does not support it | 3.1 (P), 3.2 (G), 3.3 (U), plus M (3.4) and H (3.5) |
| For each: who can decrypt or see, per-actor before/after, what the private node learns, revocation, cost | 3.1 to 3.4, 4.6, 4.7, section 6 |
| Threat model rows | `docs/security/threat-model.md` §2.11, "Linking into private networks"; section 5 |
| ADR amendment or new ADR | this ADR; pointers in ADR 0025 §2.13, §2.14, §11 |
| ADR 0018 §3.1 and stable-key linkage | 1.3, 4.4 (fresh key per connection, class U and N apart); P rejected for the stable key |
| No hand-rolled primitive; custom construction flagged | section 7 |
| Does it change PS-594 | section 6: no |
| Independent security-lead review, at most two rounds | in the card's Review column (reviewer: security-lead) |
| User decision recorded | D1 = H with M as fallback, user 2026-10-25 (8.1) |

## 11. References

- Spec `docs/architecture/v1-design.md` §3.2, §4.2, §4.3, §4.3.1, §4.5, §4.6, §4.8.
- ADR 0003 §3.1, §3.3, §3.7 (clients and the membership gate); ADR 0010 §2.3.1, §2.3.2 (`client_addresses`, O6);
  ADR 0014 §2.4; ADR 0018 §1, §3.1, O8; ADR 0021 §2.3, §2.5, §2.13; ADR 0025 §2.7, §2.8, §2.11, §2.13, §2.14, R6, R7.
- `crates/proto/src/identity_records/limits.rs` (`MAX_NETWORKS` = 64, `MAX_NETWORK_ID_BYTES` = 255).

## 12. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-25 | PS-603 | ADR written: options P, G, U, M, H; H recommended with M as fallback; user decision D1 pending; status Proposed |
| 2026-10-25 | PS-603 (user decision, relayed by the producer) | D1 = H with M as the fallback (8.1); section 9 keeps the H text only, the U variant withdrawn; status stays Proposed until the security-lead review |
| 2026-10-25 | PS-603 (rework after security-lead review SL-R6, round 1 of 2) | N9 keeps up to two distinct hinted nodes per network, class N to one and class U to the other (ADR 0021 §2.13, Q3), and the existing device prefers two nodes (1.3, 3.6, 4.1, 4.4, 4.5 HV4 and HV5, 4.6, 7 item 6a, new residual H-R6); the trailer refuses the public network id and its count is capped at the non-public networks (4.2, HV3, 7 item 6b, H-T4, section 9 N3); H-T6 no longer claims the `/p2p` check proves membership, new residual H-R5, and 4.6 says a wrong-peer-id host learns the new device's IP; the dial order is bytewise and irrelevant to security (4.1); two tests added (7 item 7) |
| 2026-10-25 | PS-603 (rework after security-lead review SL-R7, round 2 of 2) | Status set to Accepted (security-lead approval, round 2; D1 = H with M as fallback). The public network id is no longer cited as defined by spec §4.2: its byte value must be fixed in the spec before PS-024 is Ready (4.2, 4.4, section 9). H-R6 names the cross-network case and the follow-up to ADR 0021 §2.13. Four tests added (7 item 7). N9: "the first two" is by position in the list; step 4 goes to the class N node of each reached network (4.4) |
| 2026-10-30 | PS-606 (review SL-PS606, fix before Done) | Notes only, nothing decided. Section 9 quotes the spec §3.2 sentence "a node of a private network refuses the linking requests at its gate"; PS-606 rewrote it to the text of ADR 0025 §2.14 "Refusals under (a)" (PS-616: the handler answers `DENIED`, the client endpoint has no gate), so the quote in section 9 no longer matches the spec. **Open point:** 4.2 "Version" assumed that no code existed, but PS-024 already parses `provisioning_version` `0x01` without the trailer, so whether the trailer keeps `0x01` or comes as `0x02` is open for card PS-608 (criterion 6). The code cards of this ADR are now PS-608 (formerly PS-024, PS-683 duplicates it) |
