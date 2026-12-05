<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0026 — Linking a device of an account that lives in private networks: client-endpoint hints in the provisioning

- Status: **Accepted** on 2026-10-25, after an independent security review; decision D1 = H with M as fallback,
  2026-10-25 (section 8.1). Custom construction: **yes, small** (a new length-prefixed
  section of the provisioning payload (ADR 0025 section 9.7), parsed by the new device). Not built yet: the trailer,
  E7a, N3's trailer parse and N9 are planned for milestone M3, once the byte value of the public network id is fixed
  (open point O1, planned for milestone M2.5a; section 4.2, "The public network is refused").
- Closes follow-up **F-R2a** of ADR 0025 §2.13 and the second caveat of ADR 0025 §2.14.
- **Amends (option H, decision D1):** ADR 0025 section 9.6 (a new check E7a before the gate), section 9.7 (a trailer
  as the last part of the payload), section 9.8 (N3 parses it; a new step N9 on where the new device sends), section
  9.9 (which network carries the reply). ADR 0025 marks E7a and N9 "not built yet (ADR 0026)"; its sections 9.7 and
  9.9 state today's payload and reply, without the trailer. Nothing on the node side changes (section 6).
- Spec: not built yet. Section 4 sums up the rules and values of option H; the linking steps it amends are in ADR 0025
  sections 9.6 to 9.9 and 9.12. Built text it leans on: ADR 0009 section 2.7 (the control-plane message cap), ADR 0021
  section 2.0 (mailboxes and quotas), threat model section 2 (what each actor learns).
- Where the values are: section 4 of this page (not built yet). This page also keeps the reasons, the residual risks
  and the open points of section 11.

## 1. Context

### 1.1 The problem as ADR 0025 states it

Option (a) was chosen for ADR 0025 (LV11): the invitation code names a node of the **public** network
and the whole temporary exchange (publish, fetch, `PutIntro`, `ReadIntro`, close) runs there. After the provisioning,
the new device must still do two things in the **account's own networks** (ADR 0025 section 9.7, ADR 0025 section 9.9):

- **R3**: fetch the account's `DeviceList` before its one send, to check that the initiator key is still the active
  holder;
- **the step-3 reply**: a `Put` into the existing device's own mailbox, with the grant whose sender is the existing
  device (ADR 0021 section 2.7.1 step 3).

It must also register its own mailboxes, one per network of the account (ADR 0021 section 2.3.1, class U), before it sends the
reply, because the reply carries their grants. For an account whose networks are all private, every one of these
requests goes to a private network. ADR 0025 §2.13 F-R2a records the gap as "the new device has no `pnet` key and no
membership certificate".

### 1.2 What the gap really is: reachability, not a credential

The documents already fix how a **client** reaches a private network, and no client, old or new, holds either
credential:

- **No client holds the `pnet` key.** The networks design (not published yet) says so in three places: "The client
  never holds the `pnet` key", the row "Client ↔ gateway node: not a network member; never pnet", and "Clients never
  hold the PSK" (only nodes receive it, when they join).
- **The membership certificate names a node.** Rule 6 of the membership gate in the networks design (not published yet): the admission entry names the node's
  per-network `PeerId`. A client presents a fresh random `PeerId` per connection (ADR 0018 §3.1), so no certificate
  could name it.
- **The client endpoint of a private-network node admits any `PeerId`.** ADR 0018 §1 and O8 (a node test proves that a
  `PeerId` in no membership log is accepted on the client endpoint and refused on the node-to-node endpoint). The
  membership gate of the networks design (not built yet) applies to node-to-node connections only.
- **Admission to a private network is per account, and the account already has it.** The networks design ("An identity entering
  a private network ... through a node of that network whose owner allows new identities") and the node's "allow new
  identities" switch (`--allow-new-identities`, [node guide](../guide/node.md); ADR 0014 section 2.4) cover creating
  an identity and an existing identity entering a network **for the first time**.
  The account's `IdentityDoc` lists the network and the network's nodes hold it; a new device of that account is not a
  new identity there (ADR 0014 section 2.4: an update of a known account is accepted).
- The requests the new device needs are all ordinary client requests: a `DeviceList` fetch and a `Put` (class N), and
  mailbox registrations (class U) (ADR 0021 section 2.13.1). None of them asks for anything beyond the client endpoint.

So the existing device of a private-only account reaches its networks with **no credential at all**, only with the
**client-endpoint addresses** of some nodes of those networks. What the new device lacks is exactly that: an address.
The bootstrap rules of the networks design (not published yet) give a client these layers to find nodes, and for a new
device of a private-only account each one is empty or closed:

| Layer (not built yet) | For the new device |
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

- ADR 0018 §3.1: a fresh random client key per connection, one connection per node per class (as amended by ADR 0021 section 2.13.1: class U and class N never mixed, and with two reachable nodes they go to different nodes, decision Q3); no stable key that links the device's connections.
- The networks design (not built yet): no hard-coded addresses of our own; a client finds nodes only through the layers above.
- ADR 0025 section 9.7: the provisioning is padded to exactly 258 048 bytes (LV8); the payload layout is strict, with one encoding; nothing in the provisioning is in clear outside the libsignal session.
- No hand-rolled primitive; no new key, signature, hash or domain.
- The networks design (not built yet): "The data of a private network only passes through nodes of that network." The public node
  of the code never carries a private network's data; it carries the provisioning, which is encrypted end to end.

## 2. Who is involved

| Actor | Role here |
|---|---|
| Public node of the code | holds the temporary bundle and queue; relays the provisioning (ADR 0025 section 9.5, threat model section 2) |
| Private-network gateway | a node of a private network whose client endpoint the new device dials |
| Other members | the other nodes of that private network (replicas of the mailbox, swarm nodes of the account's records) |
| Network administrators | the owners who sign the governance log of the private network (not built yet) |
| Existing device, new device | the two devices of the account |

## 3. Options

Five options: P and G are rejected and U is not chosen (D1, 8.1); H is chosen with M as its fallback. H and M
answer the gap as section 1.2 restates it.

### 3.1 Option P: the `pnet` key and a membership certificate in the provisioning

**Rejected.** The existing device would put each network's PSK and a membership certificate into the provisioning.
It has neither: it is a client (section 1.2), only a node owner receives them (joining step 3 of the governance design,
not built yet), and the certificate names a node. A device certificate needs a stable client key, which ADR 0018 §3.1
rejects, a membership of the gated swarm, which the networks design reserves for nodes, and a governance operation (G);
it contradicts the networks design ("The client never holds the `pnet` key"), puts the PSK of every network on every
device a thief can take, and makes every device removal rotate the PSK of every network of the account (not built yet).

### 3.2 Option G: admission of the new device through the network's governance

**Rejected.** The network's administrators would admit the new device by a new governance operation. Every member
node would learn, permanently in the replicated log (not built yet), that the account added a device, and when; a human
approval takes longer than the 10-minute pending linking (ADR 0025 LV10); it gates a client endpoint, which admits any
`PeerId` (ADR 0018 O8); and the new device would still know no node address (section 1.2).

### 3.3 Option U: v1 does not support linking for private-only accounts

**Not chosen** (D1, 8.1). The existing device would refuse to link an account without a public network, and a mixed
account would reach its private networks only through M: a private-only account would stay on one device in v1.

### 3.4 Option M: the user enters a node address on the new device

**How.** The networks design (not built yet) already lets a client "choose the node by pasting or scanning its address". At step 3, when the new
device finds no reachable node of the account's networks, it asks the user for a node address; the existing device
offers to show the address of its own gateway of that network as a QR or text (a `pigeon://` address, not built yet).

| Actor | After |
|---|---|
| Public node of the code | unchanged from ADR 0025 R7 |
| Private gateway | as option H (section 4.6) |
| Bystander | sees the address on screen: the IP and `PeerId` of a private-network node (not a secret, but the network keeps them unlisted: bootstrap item 4 of the networks design, the sealed rendezvous record) |

**What the private node learns:** as H. **Revocation:** nothing (an address is not a credential). **Cost:** a second
transfer by the user inside the LV10 window (10 minutes), a screen on each device, an address on screen. It is the
**fallback** of H (D1, section 4.4, step N9).

### 3.5 Option H (recommended and chosen): client-endpoint hints inside the provisioning

**How.** The existing device copies into the provisioning payload, per private network of the account, the
client-endpoint addresses of a few nodes it has used for that network, in the exact form that the `client_addresses` entry rules of the networks design (not published yet; ADR 0010 section 2.3 explains the field) fix
for `client_addresses`. The new device dials them like any client dials a node, with a fresh key per connection.
This is bootstrap layers 1 and 2 (section 1.2) applied to the account's own device: the existing device's known nodes, handed over
inside a message that is authenticated to the existing device (ADR 0025 N2, N5). Nothing else is carried: no PSK, no
certificate, no new key.

Details in section 4 (not built yet); per-actor table in 4.6; revocation in 4.7; cost in section 6.

### 3.6 Comparison

| | P | G | U | M | **H** |
|---|---|---|---|---|---|
| Private-only accounts can link | no (existing device has nothing to give) | only with an administrator on line, and still no address | **no** | yes, with a second manual transfer | **yes** |
| Mixed accounts reach their private networks on the new device | yes | no address | only with M | yes | **yes** |
| New secret on the client | PSK | none | none | none | **none** |
| What a private node learns beyond a normal device addition | a stable device `PeerId` | everything, in a permanent log | nothing | as H | **nothing (4.6)** |
| Device removal | PSK rotation by majority | governance expel | — | — | **nothing to revoke (4.7)** |
| Contradicts | the networks design ("The client never holds the `pnet` key"); ADR 0018 §3.1 | ADR 0018 O8 (adds a gate where none exists) | — | — | **nothing, provided N9 sends class U and class N to different nodes when two are reachable (4.4, ADR 0021 section 2.13.1, Q3); with one reachable node it uses it on separate connections, as that rule allows, and the linkage is residual H-R6** |

## 4. Option H in detail

Not built yet; the work is planned for milestone M3. Each subsection below sums up the rules and values of option H,
with no value added, and keeps the reasons.

### 4.1 What the existing device puts in

For every network of the account's `IdentityDoc` other than the public network, the existing device takes up to 8
client-endpoint addresses of nodes that served that network to this device: first the nodes it connected to most
recently with success, and at least two distinct nodes per network when it knows that many (a node is one `/p2p` peer
id, so its QUIC and WebRTC-direct addresses count as one node), so that the new device can send class U and class N to
different nodes (4.4). An address goes in only if it passes the `client_addresses` entry rules of the networks design (not published yet; ADR 0010 section 2.3 explains the field) (QUIC-v1, or WebRTC-direct with exactly one
`certhash`; canonical bytes; the refused address classes; an Ed25519 `/p2p` identity). A network for which it knows no
address is left out. It never puts in a node-to-node address, a `pnet` key, a certificate, a rendezvous record or
anything it learned from an unauthenticated source: each address is one it dialled and whose `/p2p` peer id the
transport authenticated. The order in which the new device dials does not matter for
security: every listed node is authenticated by its `/p2p` peer id and none is trusted more for being first.

### 4.2 Layout: a trailer after the grant entries

The payload of ADR 0025 section 9.7 gains a trailer as its last part: **after** the grant entries and after the
accepted correspondents that follow them. Offsets 0 to 86, the entries and the correspondents are unchanged. The
payload is exactly `87 + sum of entry lengths + 2 + 32 x correspondent_count + trailer length` bytes; the zero run that
follows belongs to the padding layer (ADR 0025 section 9.7).

Every integer of the trailer is one byte; there are no varints.

| Bytes | Field | Rule |
|---|---|---|
| 1 | `hint_network_count` | 0 to the number of networks in the frame's `IdentityDoc` other than the public network: at most 63 when the `IdentityDoc` lists the public network, at most 64 when it does not |
| then, `hint_network_count` times: | | |
| 1 | `network_id_length` | 1 to 255 (`MAX_NETWORK_ID_BYTES`) |
| n | `network_id` | listed in the `network_ids` of the `IdentityDoc` carried in the provisioning frame (ADR 0025 N2); strictly ascending bytewise across the trailer, so one network appears once; never the public network id |
| 1 | `address_count` | 1 to 8 |
| then, `address_count` times: | | |
| 1 | `address_length` | 1 to 128 |
| m | `address` | a binary multiaddr under the `client_addresses` entry rules (4.1); strictly ascending bytewise within the network |

- **One encoding.** A writer builds each list from a set; a reader never sorts, de-duplicates or repairs: it refuses.
- **Caps before allocation.** Each count and each length is checked against its cap before anything is read or copied.
- **Size.** At most `1 + 64 x (1 + 255 + 1 + 8 x 129)` = 82 497 bytes (64 = `MAX_NETWORKS`). A typical account with two
  private networks and a 32-byte network id writes at most 1 701 bytes. The provisioning stays 258 048 bytes (LV8).
- **The public network is refused.** Every device reaches the public network through bootstrap items 1 to 5 (section 1.2), so a
  trailer entry for it carries nothing a writer needs and would only steer the new device to nodes of the writer's
  choice for the network that has no gateway rule. The reader compares each `network_id` with the public network id
  and refuses the whole blob on a match, before it reads that entry's addresses. The open point on its byte value is O1.
- **Room.** The trailer is built **before** the other grants are chosen: the existing device plans its own grants
  (which always fit, ADR 0025 §2.8.2) and the trailer first, then fills the remaining room with the accepted
  correspondents and the other grant entries, and the entries that do not fit follow after step 4 as
  ordinary own-device messages through the new device's intro queue (`ReserveIntro`, `PutIntro`), never by `Put` into
  a mailbox of the new device: ADR 0025 §2.8.6 (B3, C4) and ADR 0021 section 2.5.1 item 1 and §2.11 (a mailbox write would tie
  the new device's mailbox to the account). ADR 0025 section 9.7 sets the count rule (`total_grant_count > grant_count`).
  Without a reachable network the linking cannot finish, so hints take precedence over grants. With the largest
  trailer ("Size" above) and the typical records, about 163 000 bytes remain for grants, about 415 entries at the
  longest network id (ADR 0025 §2.8.2, "The fit, derived", gives the figures); at the typical case the room of
  ADR 0025 section 9.7 shrinks by under 1 %.
- The trailer changes nothing that the public node of the code or any observer can see.
- **Version.** `0x01` is the layout without the trailer that the SDK builds today (`PROVISIONING_VERSION` in
  `crates/core/src/linking/payload.rs`); one version byte names one layout, so the trailer cannot reuse it. The
  linking flow moves the writer and the reader to `0x02`, and a reader refuses any other value, `0x01` included, with a
  test.

### 4.3 The existing device: check E7a, before the password gate

Before E8 (the question and the password or presence gate), the existing device checks that at least one network of
the account's `IdentityDoc` meets both: (1) the device holds its own write grant for that network, which is where the
reply will be written; and (2) the network is the public network, or the trailer it is about to write lists at least
one address for it. Otherwise it stops before asking anything and tells the user to connect this device to a node of
one of the account's networks first. No seed leaves the device for a linking that cannot finish. ADR 0025 section 9.6
marks E7a "not built yet".

### 4.4 The new device: N3 and a new step N9

ADR 0025 section 9.8 names the two steps in the order of the flow; both are not built yet.

- **N3** parses the trailer with the rest of the payload, strictly (the counts, the network order, each `network_id` in
  the frame's `IdentityDoc` and not the public network id, each address under the `client_addresses` entry rules, with
  the same parser). Any failure refuses the whole blob, as for a malformed grant; nothing of a refused provisioning is
  stored, shown or logged (ADR 0025 N6).
- **N9. Where the new device sends** (after the user confirmed the account number, before the reply). For each network
  of the trailer it dials the listed addresses in the listed order, with a fresh key per connection (ADR 0018 §3.1),
  and keeps up to two distinct nodes: the first two by position in the list whose authenticated `PeerId` equals the
  address's `/p2p` component (a mismatch is a failed dial, never a fallback). The first node kept takes class N (R3,
  the reply, the step-4 bundle that names the account); the second takes class U (mailbox registrations), as ADR 0021
  section 2.13.1 asks (Q3). With only one reachable node, that node takes both, on separate connections with separate
  fresh keys (residual H-R6). The reply is a `Put` into the existing device's mailbox of a reached network for which the
  payload carries the existing device's own grant; when several qualify, the public network first, then the trailer
  order. If no such network is reached, the device names the networks it could not reach and offers the node-address
  input of option M while the pending linking lasts (LV10); without a working address it sends no reply and wipes
  everything it received. An address enters the new device's known nodes only after a connection to it passed the
  `PeerId` check.

### 4.5 Values

Not built yet. No new value is invented; each is derived from a rule named in its row. The option itself is the
decision D1 (section 8.1: H).

| # | Value | Value and source |
|---|---|---|
| HV1 | addresses per network | at most 8: the `client_addresses` cap (derived) |
| HV2 | address bytes | 1 to 128, product shape of the `client_addresses` entry rules (derived) |
| HV3 | networks in the trailer | at most the networks of the frame's `IdentityDoc` other than the public network: at most 63 when it lists the public network, 64 otherwise (`MAX_NETWORKS`) (derived) |
| HV4 | which addresses enter the set | most recent successful connection first, with at least two distinct nodes per network when known (derived from bootstrap layer 1 and ADR 0021 section 2.13.1, Q3); the encoding then orders them bytewise, which does not matter for security |
| HV5 | nodes the new device keeps per network | at most 2, distinct `PeerId`s: one for class U, one for class N (ADR 0021 section 2.13.1, Q3) (derived) |

### 4.6 What each actor learns (option H against ADR 0025 as decided)

Without this ADR, under LV11 of ADR 0025, a private-only account cannot link, and a mixed account's new device uses
only the public network: the private-network gateway (the new device never came, or the linking failed), the other
members, the network administrators and a node named in the trailer learned nothing of the new device; what the
public node of the code learns before is in its cell.

| Actor | After |
|---|---|
| Public node of the code | **unchanged** from threat model section 2 and ADR 0025 R7 (the account adds a device, when, both devices' addresses): the provisioning is still exactly 258 048 bytes and encrypted to the temporary identity; it cannot tell whether a trailer exists or how long it is |
| Private-network gateway the new device dials | what it learns from **any** device of the account that connects (threat model section 2 "Gateway node" row). **When two nodes are reachable (the default), the class N node** learns the new device's IP and the `DeviceList` fetch of the account (R3: this IP is interested in account A), the reply `Put` into the existing device's mailbox, whose clear header names the **temporary** `AccountId` and device 1 (an account with no record in the network), and later the new device's bundle publication (step 4, names the account): **"account A adds a device, at IP Y"**, the fact that step 4's `DeviceList` v+1 tells every node of the network anyway; and **the class U node** learns only the new device's IP and its mailbox registrations, with no account named. The two nodes can compare notes only by colluding (they are different nodes of the network; a fresh key per connection leaves nothing else to match). **When only one node is reachable** it sees both classes on separate connections with separate keys and can tie the registrations to account A by IP and time (residual H-R6). No node learns a PSK, certificate or key, or anything of the payload |
| Other members (replicas, swarm nodes) | `DeviceList` v+1 and the new device's bundle (public records in that network, as for every linking, not built yet); a replica of the existing device's mailbox sees the reply blob's header (temporary `AccountId`), as ADR 0025 §2.11 says for the node that stores that mailbox |
| Network administrators | **nothing**: no governance operation, no log entry, no approval |
| A node named in the trailer that the new device does not reach | nothing, with one exception: a node with the **wrong peer id** at a listed address (the node left the network, moved, or the address now belongs to another host) is still dialled, so the transport handshake completes before the new device sees the mismatch and closes; that host learns the new device's IP and that it speaks the Pigeon client protocol, nothing of the account |
| Network observer | that the new device's IP talks to a client endpoint (threat model section 2 scanner row: a Pigeon port, not which network) |
| New device | the client endpoints of the account's gateways: the same account and owner |
| Colluding public node of the code and private gateway | the code node maps the temporary `AccountId` to account A (R7); the private node holding the existing device's mailbox sees the temporary `AccountId` write to it; together they tie that mailbox to account A's existing device, which ADR 0021 otherwise hides from a node (residual H-R1). The same pair already ties it for a mailbox in the public network under ADR 0025 §2.11 |

**What the private network node learns, in one line:** that the account adds a device and the new device's IP (the class N node; the class U node only the IP and its registrations), which
the `DeviceList` v+1 of step 4 and the device's later traffic reveal to it under any option that lets the device
work; nothing about the network's credentials, because none travel.

### 4.7 Revocation when the device is removed

Nothing is revocable because nothing was granted. The addresses are not credentials: a client endpoint admits any
`PeerId` (ADR 0018 O8), so a removed device that remembers them can do exactly what any stranger with those addresses
can do, which is bounded by the node's ordinary client rules (rate limits, quotas; ADR 0021 section 2.0). Its authority in the
account ends with `DeviceList` v+1 (ADR 0025 section 10 "Revoking a device"), its mailboxes and grants follow ADR 0021 (the
intro queue of a revoked key is purged; a node does not refuse a revoked device's reads of its own mailboxes, ADR 0021 section 2.0, unchanged by this ADR). No PSK rotation, no governance operation. If the account wants the removed device to
stop knowing where its networks' nodes are, only the nodes moving can do that, as for a former member's knowledge
today (threat model §2.6). The write keys that the removed device holds for the account's own mailboxes
stop working once the remaining devices rotate them (ADR 0021 §2.6, ADR 0021 section 2.6.1); flow F07 proves that end to end.

## 5. Threats

| # | Attacker | Attack | Defence | Result |
|---|---|---|---|---|
| H-T1 | Public node of the code | learns the account's private nodes from the provisioning | encrypted to the temporary identity; constant 258 048 bytes (LV8) | nothing learned |
| H-T2 | Someone who saw the code and sends a provisioning of its own account (ADR 0025 T12) with hints to its own nodes | steers the new device's first connections to attacker nodes | N4, N5, N6 refuse before N9; a lone racer is caught at the account number, before N9 dials anything | no dial happens before the user confirmed the right account |
| H-T3 | A compromised existing device | lists attacker nodes as the account's gateways | the new device authenticates each node by its `/p2p` peer id; a node of the wrong network cannot serve the account's records (they are signed, ADR 0014) and the new device's own requests are those of any client | a compromised existing device already holds the seed; nothing is worse |
| H-T4 | Anyone | a malformed trailer (bad counts, oversized length, wrong order, unknown network, the public network id, non-canonical or relayed address) | caps before allocation; strict parse with the `client_addresses` entry parser (not built yet), public network id refused (4.2); any failure refuses the blob | refused; nothing stored or logged |
| H-T5 | A trailer that lists LAN or RFC 1918 addresses | makes the new device dial inside its LAN | only an authenticated provisioning of the confirmed account can carry it; the `client_addresses` entry rules of the networks design allow private ranges on purpose (LAN-only networks) | at most 8 authenticated dials per network, each with a fresh key (as the ADR 0010 §2.3.2 residual) |
| H-T6 | A node named in the trailer that is no longer reachable, has another key, or has been expelled from the network | the new device reaches nobody, or reaches a node that no longer serves the network | the `/p2p` check proves only that the node holds the key the existing device saw; it does **not** prove current membership (an expelled node keeps its key, and a client cannot verify membership); option M fallback (N9) | an unreachable or re-keyed node: linking fails closed, no reply, everything wiped (H-R2). An expelled node that still answers: residual H-R5 |
| H-T7 | Thief of the new device after linking | learns the account's private nodes | — | the same as the thief of any device of the account (threat model §2.6): addresses, not credentials |

## 6. Effect on the work, and cost

- **Node side: no change.** The bundle (ADR 0025 section 9.2), the fingerprint and code
  (ADR 0025 section 9.3), the wire on `/pigeon/mailbox/1` (ADR 0025 section 9.4), the node's publish order, witness,
  lifetime, fetch, close and limits (ADR 0025 section 9.5), the verified linking target (ADR 0025 section 9.7) and the
  registry rows (ADR 0025 section 9.12) are untouched.
- **SDK, the linking flow (not built yet).** The payload builder plans the own grants and the trailer first,
  then fills the remaining room with the accepted correspondents and the other grants (4.2); check E7a (4.3); N3 parses the trailer (4.4); step N9 with its fallback
  (4.4); tests (section 7, item 7).
- **The `client_addresses` parser (not built yet).** H reuses the `client_addresses` entry parser (shape, class, canonical bytes). If the
  linking flow is built before the rendezvous work builds it, the flow builds that parser where that work can reuse it, in
  `crates/net`, so the two never diverge (requirement on the scheduling, not a new rule).
- **Cost of H:** no node change; no governance change; no new spec value (the public network id it refuses is a spec value still to be fixed: O1, 4.2).

## 7. Custom-construction checklist for the security lead

1. One encoding: fixed one-byte counts and lengths, no varints, strict order of networks and of addresses, exact
   payload length, canonical multiaddr bytes by decode and re-encode (not built yet) (4.2).
2. Every count and length is checked against its cap before anything is allocated or copied (4.2).
3. A trailer network must be listed in the `IdentityDoc` that the provisioning frame carries and that N2 verified;
   nothing is accepted for a network outside the account (4.4).
4. No secret is carried: no PSK, no certificate, no key; the trailer is not a credential and needs no revocation
   (4.1, 4.7).
5. The trailer is used only after N4 to N6 and the account-number confirmation; no dial happens before (4.4, H-T2).
6. Each dial is authenticated by the address's `/p2p` peer id; a mismatch is a failure, never a fallback (4.4). The
   check proves the node's key, not its current membership of the network (H-T6, H-R5).
6a. Class U and class N go to different hinted nodes when two are reachable (ADR 0021 section 2.13.1, Q3); the existing device
   lists at least two distinct nodes per network when it knows them (4.1, 4.4).
6b. The trailer never lists the public network id (4.2).
7. **Tests the linking flow must ship** (real libsignal, no fake crypto; each refusal with a planted-bug control that skips the
   check and is then accepted): `a_trailer_network_absent_from_the_identity_doc_refuses_the_provisioning`,
   `trailer_networks_out_of_order_refuse_the_provisioning`, `a_duplicate_trailer_network_refuses_the_provisioning`,
   `an_address_count_of_zero_or_above_eight_refuses_the_provisioning`,
   `an_address_length_above_128_is_refused_before_allocation`,
   `a_non_canonical_or_relayed_address_refuses_the_provisioning`, `a_trailing_byte_after_the_trailer_is_refused`,
   `the_trailer_is_built_before_the_grants_and_overflow_grants_follow_through_the_intro_queue`,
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
| D1 | How a new device of an account with private networks reaches them | H (hints in the provisioning, with M as fallback); M alone; U (not in v1); P and G rejected (3.1, 3.2) | **H with M as fallback**: it closes F-R2a and the mixed-account gap, carries no secret, adds nothing a private node learns beyond what step 4 tells it, needs no node or governance change, and does not touch the node side | **H with M as the fallback**, decided on 2026-10-25. Not chosen: M alone, U |

### 8.2 Residual risks under H

| # | Risk | Status |
|---|---|---|
| H-R1 | A colluding pair (the public node of the code and the private node that holds the existing device's mailbox) ties that mailbox to the account through the temporary `AccountId` (4.6) | Not protected yet, as ADR 0025 §2.11 for the public case; the adapted sealed sender (designed in milestone M2.4, built in milestone M2.8, before Gate M2; the web client in M4) removes the clear headers |
| H-R2 | Stale hints (nodes left or moved) make linking fail; the seed was already sent | Fail closed (N9); E7a uses the most recent successful nodes; option M fallback; same seed residual as ADR 0025 R6 |
| H-R3 | A browser new device needs a WebRTC-direct address; an existing native device may know only QUIC addresses of its gateways | The new device reports "no address for this browser" and falls back to M; linking from a device that knows both shapes avoids it |
| H-R5 | R3 is answered by a node the existing device chose and the `/p2p` check cannot tell whether it is still a member: such a node can drop the reply, serve a stale but validly signed `DeviceList`, or take a `Register` that no member replicates | Not protected by this ADR; the same already holds for any client's peer cache (bootstrap layer 1, section 1.2). Signed records stop forgery, not staleness or silence; the new device fails closed on silence (N9) and the next `DeviceList` fetch from a live node corrects staleness |
| H-R6 | When only one node of a network is reachable it sees class U and class N from the new device, on separate connections with separate fresh keys, and can tie the registrations to account A by IP and time. **Across networks:** ADR 0021 section 2.13.1 applies per network, and one node can serve several networks (the networks design, "Identity and networks"; not built yet). A node that serves two of the account's networks can therefore be class N in one and class U in the other, and tie the new device's mailbox registrations to account A by IP and time | Accepted as ADR 0021 section 2.13.1 allows one node when only one is reachable; avoided when the existing device lists two nodes (4.1). **Follow-up to ADR 0021 section 2.13.1:** a general cross-network class rule for every client (one node never takes class N in one network and class U in another for the same device); this ADR does not add it |
| H-R4 | The R7 metadata of ADR 0025 (the account adds a device) still goes to a public node for a private-only account | Unchanged by this ADR; it comes from LV11, not from F-R2a |

## 9. Changes in other documents (D1 = H)

threat model section 2 needs no change: the provisioning size is constant, so the row "Node of a linking code" stays as it is,
and there is no new row, because the private gateway learns what the "Gateway node" row already lists.

## 10. References

- ADR 0025 section 10 (devices), ADR 0009 section 2.7 (the control-plane message cap), ADR 0021 section 2.0 (mailboxes
  and quotas), threat model section 2 (what each actor learns).
- The networks design, not published yet (clients, the membership gate and the client rules); ADR 0010 §2.3.2 (`client_addresses`, O6);
  ADR 0014 section 2.4; ADR 0018 §1, §3.1, O8; ADR 0021 section 2.3.1, ADR 0021 section 2.5.1 and ADR 0021 section 2.13.1; ADR 0025 sections 9.6 to 9.9 and 9.12; threat model section 2; ADR 0025 §2.13, §2.14, R6, R7.
- Threat model §2.11 (`docs/security/threat-model.md`, "Linking into private networks").
- `crates/proto/src/identity_records/limits.rs` (`MAX_NETWORKS`, `MAX_NETWORK_ID_BYTES`).

## 11. Open points

- **O1. The byte value of the public network id.** Not defined yet (section 4.2, "The public network is refused").
  It closes when that value is fixed, planned for milestone M2.5a.
- **O2. Closed on 2026-12-05.** Section 4.2 now states the layout of ADR 0025 section 9.7: the entries, then the
  accepted correspondents, then the trailer, with the length `87 + sum of entry lengths + 2 + 32 x correspondent_count
  + trailer length`. Code state: `crates/sdk/src/linking/wire/payload.rs` (`PROVISIONING_VERSION` = 1 in
  `crates/core/src/linking/payload.rs`) writes the entries, then the accepted correspondents; no trailer is built yet.

## 12. Consequences

This section adds no rule and no claim; it points at the text that holds each one.

- What option H leaves open, with the status of each: [section 8, decisions and residual risks](#8-decisions-and-residual-risks).
- What each actor learns: section 4.6. The threats: section 5.
- The effect on the work and its cost: section 6.
- What is not decided yet: section 11.
