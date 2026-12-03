<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0026 — Linking a device of an account that lives in private networks: client-endpoint hints in the provisioning

- Status: **Accepted**: security-lead approval; user decision D1 = H with M as fallback
  (section 8.1). Custom construction: **yes, small** (a new length-prefixed
  section of the provisioning payload (ADR 0025 section 9.7), parsed by the new device). Code may follow
  once the public network id is fixed in the spec (open point O1; section 4.2, "The public network is refused").
- Closes follow-up **F-R2a** of ADR 0025 §2.13 and the second caveat of ADR 0025 §2.14.
- **Amends (option H, decided by the user):** ADR 0025 section 9.6 (a new check E7a before the gate), §3.8.7 (a trailer after the
  grant entries), §3.8.8 (N3 parses it; a new step N9 on where the new device sends), §3.8.9 (which network carries
  the reply); applied there. Nothing on the node side changes (section 6).
- Spec: the values and rules of this ADR are not built yet; the linking steps it amends are in ADR 0025 sections 9.6 to 9.9 and 9.12; also `docs/architecture/v1-design.md` §4.2,
  §4.3, §4.5, §4.6, §4.8
- Where the values are: **the values and rules of option H are not built yet**. This page keeps the reasons, the
  residual risks and the open points of section 11.

## 1. Context

### 1.1 The problem as ADR 0025 states it

The user chose option (a) for ADR 0025 (LV11): the invitation code names a node of the **public** network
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

- **No client holds the `pnet` key.** Not built yet ("The client never holds the `pnet` key"); the design that is not built yet (the row
  "Client ↔ gateway node: not a network member; never pnet") and §4.2.8 ("Clients never hold the PSK (§4.6 gives it to
  nodes only)").
- **The membership certificate names a node.** Rule 6 of the design that is not built yet: the admission entry names the node's
  per-network `PeerId`. A client presents a fresh random `PeerId` per connection (ADR 0018 §3.1), so no certificate
  could name it.
- **The client endpoint of a private-network node admits any `PeerId`.** ADR 0018 §1 and O8 (a node test proves that a
  `PeerId` in no membership log is accepted on the client endpoint and refused on the node-to-node endpoint). The
  membership gate of the design that is not built yet applies to node-to-node connections only.
- **Admission to a private network is per account, and the account already has it.** The design that is not built yet ("An identity entering
  a private network ... through a node of that network whose owner allows new identities") and §4.5 (the "allow new
  identities" switch covers creating an identity and an existing identity entering a network **for the first time**).
  The account's `IdentityDoc` lists the network and the network's nodes hold it; a new device of that account is not a
  new identity there (ADR 0014 section 2.4: an update of a known account is accepted).
- The requests the new device needs are all ordinary client requests: a `DeviceList` fetch and a `Put` (class N), and
  mailbox registrations (class U) (ADR 0021 section 2.13.1). None of them asks for anything beyond the client endpoint.

So the existing device of a private-only account reaches its networks with **no credential at all**, only with the
**client-endpoint addresses** of some nodes of those networks. What the new device lacks is exactly that: an address.
the design that is not built yet gives a client these layers to find nodes, and for a new device of a private-only account each one is
empty or closed:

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

- ADR 0018 §3.1: a fresh random client key per connection, one connection per node per class (as amended by ADR 0021 section 2.13.1: class U and class N never mixed, and with two reachable nodes they go to different nodes, user decision Q3); no stable key that links the device's connections.
- not built yet: no hard-coded addresses of our own; a client finds nodes only through the layers above.
- ADR 0025 section 9.7: the provisioning is padded to exactly 258 048 bytes (LV8); the payload layout is strict, with one encoding; nothing in the provisioning is in clear outside the libsignal session.
- No hand-rolled primitive; no new key, signature, hash or domain.
- not built yet, last bullet: "The data of a private network only passes through nodes of that network." The public node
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
It has neither: it is a client (section 1.2), only a node owner receives them (not built yet, joining step 3), and the
certificate names a node. A device certificate needs a stable client key, which ADR 0018 §3.1 rejects, a membership
of the gated swarm, which the design that is not built yet reserves for nodes, and a governance operation (G); it contradicts the design that is not built yet ("The client never holds the `pnet` key"), puts the PSK of every network on every device a thief can take,
and makes every device removal rotate the PSK of every network of the account (not built yet).

### 3.2 Option G: admission of the new device through the network's governance

**Rejected.** The network's administrators would admit the new device by a new governance operation. Every member
node would learn, permanently in the replicated log (not built yet), that the account added a device, and when; a human
approval takes longer than the 10-minute pending linking (ADR 0025 LV10); it gates a client endpoint, which admits any
`PeerId` (ADR 0018 O8); and the new device would still know no node address (section 1.2).

### 3.3 Option U: v1 does not support linking for private-only accounts

**Not chosen** (D1, 8.1). The existing device would refuse to link an account without a public network, and a mixed
account would reach its private networks only through M: a private-only account would stay on one device in v1.

### 3.4 Option M: the user enters a node address on the new device

**How.** The design that is not built yet already lets a client "choose the node by pasting or scanning its address". At step 3, when the new
device finds no reachable node of the account's networks, it asks the user for a node address; the existing device
offers to show the address of its own gateway of that network as a QR or text (a `pigeon://` address, not built yet).

| Actor | After |
|---|---|
| Public node of the code | unchanged from ADR 0025 R7 |
| Private gateway | as option H (section 4.6) |
| Bystander | sees the address on screen: the IP and `PeerId` of a private-network node (not a secret, but the network keeps them unlisted, item 4 of the design that is not built yet) |

**What the private node learns:** as H. **Revocation:** nothing (an address is not a credential). **Cost:** a second
transfer by the user inside the LV10 window (10 minutes), a screen on each device, an address on screen. It is the
**fallback** of H (D1, section 4.4, step N9).

### 3.5 Option H (recommended; chosen by the user): client-endpoint hints inside the provisioning

**How.** The existing device copies into the provisioning payload, per private network of the account, the
client-endpoint addresses of a few nodes it has used for that network, in the exact form that the design that is not built yet fixes
for `client_addresses`. The new device dials them like any client dials a node, with a fresh key per connection.
This is layers 1 and 2 of the design that is not built yet applied to the account's own device: the existing device's known nodes, handed over
inside a message that is authenticated to the existing device (ADR 0025 N2, N5). Nothing else is carried: no PSK, no
certificate, no new key.

Details in section 4 (the rules are not built yet); per-actor table in 4.6; revocation in 4.7; cost in section 6.

### 3.6 Comparison

| | P | G | U | M | **H** |
|---|---|---|---|---|---|
| Private-only accounts can link | no (existing device has nothing to give) | only with an administrator on line, and still no address | **no** | yes, with a second manual transfer | **yes** |
| Mixed accounts reach their private networks on the new device | yes | no address | only with M | yes | **yes** |
| New secret on the client | PSK | none | none | none | **none** |
| What a private node learns beyond a normal device addition | a stable device `PeerId` | everything, in a permanent log | nothing | as H | **nothing (4.6)** |
| Device removal | PSK rotation by majority | governance expel | — | — | **nothing to revoke (4.7)** |
| Contradicts | not built yet; ADR 0018 §3.1 | ADR 0018 O8 (adds a gate where none exists) | — | — | **nothing, provided N9 sends class U and class N to different nodes when two are reachable (4.4, ADR 0021 section 2.13.1, Q3); with one reachable node it uses it on separate connections, as that rule allows, and the linkage is residual H-R6** |

## 4. Option H in detail

The rules and values of option H are not built yet. Each subsection below says where, and keeps the reasons.

### 4.1 What the existing device puts in

Rules: not built yet, "What the existing device puts in". The order in which the new device dials does not matter for
security: every listed node is authenticated by its `/p2p` peer id and none is trusted more for being first.

### 4.2 Layout: a trailer after the grant entries

Rules: not built yet, "Layout: a trailer of hints" (the table, one encoding, caps before allocation, size, version).

The payload of ADR 0025 section 9.7 gains a trailer **after** the last grant entry. Offsets 0 to 86 and the entries are
unchanged. The payload is exactly `87 + sum of entry lengths + trailer length` bytes; the zero run that
follows belongs to the padding layer (ADR 0025 section 9.7). (These two sentences keep their old words; open point O2.)

- **The public network is refused.** Every device reaches the public network through items 1 to 5 of the design that is not built yet, so a
  trailer entry for it carries nothing a writer needs and would only steer the new device to nodes of the writer's
  choice for the network that has no gateway rule. The open point on its byte value is O1.
- **Room.** The trailer is built **before** the grants are chosen: the existing device writes the trailer first in its
  plan, then fills the remaining room with grant entries, and the entries that do not fit follow after step 4 as
  ordinary own-device messages through the new device's intro queue (`ReserveIntro`, `PutIntro`), never by `Put` into
  a mailbox of the new device: ADR 0025 §2.8.6 (B3, C4) and ADR 0021 section 2.5.1 item 1 and §2.11 (a mailbox write would tie
  the new device's mailbox to the account). ADR 0025 section 9.7 sets the count rule (`total_grant_count > grant_count`).
  Without a reachable network the linking cannot finish, so hints take precedence over grants. At the worst case above
  about 163 000 bytes remain for grants (258 048 − 5 − 73 − 87 − 12 182 bytes of typical records − 82 497 = 163 204, about 415
  entries of 393 bytes at the longest network id, ADR 0025 §2.8.2), at the typical case the room of
  ADR 0025 section 9.7 shrinks by under 1 %.
- The trailer changes nothing that the public node of the code or any observer can see.
- **Version.** `0x01` is the layout without the trailer that the SDK builds today (`PROVISIONING_VERSION` in
  `crates/core/src/linking/payload.rs`); one version byte names one layout, so the trailer cannot reuse it. The
  linking flow moves the writer and the reader to `0x02`, with a test that refuses `0x01`.

### 4.3 The existing device: check E7a, before the password gate

Rule: not built yet, "E7a. The linking can finish", and ADR 0025 section 9.6, E7a.

### 4.4 The new device: N3 and a new step N9

Rules: not built yet, "N3 and N9, on the new device" (ADR 0025 section 9.8 names the two steps in the order of the flow).

### 4.5 Values

HV1 to HV5 are not built yet ("Values"). No new value is invented. The option itself is the user's decision D1
(section 8.1: H).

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
| H-T4 | Anyone | a malformed trailer (bad counts, oversized length, wrong order, unknown network, the public network id, non-canonical or relayed address) | caps before allocation; strict parse with the parser that is not built yet, public network id refused (4.2); any failure refuses the blob | refused; nothing stored or logged |
| H-T5 | A trailer that lists LAN or RFC 1918 addresses | makes the new device dial inside its LAN | only an authenticated provisioning of the confirmed account can carry it; the design that is not built yet allows private ranges on purpose (LAN-only networks) | at most 8 authenticated dials per network, each with a fresh key (as the ADR 0010 §2.3.2 residual) |
| H-T6 | A node named in the trailer that is no longer reachable, has another key, or has been expelled from the network | the new device reaches nobody, or reaches a node that no longer serves the network | the `/p2p` check proves only that the node holds the key the existing device saw; it does **not** prove current membership (an expelled node keeps its key, and a client cannot verify membership); option M fallback (N9) | an unreachable or re-keyed node: linking fails closed, no reply, everything wiped (H-R2). An expelled node that still answers: residual H-R5 |
| H-T7 | Thief of the new device after linking | learns the account's private nodes | — | the same as the thief of any device of the account (threat model §2.6): addresses, not credentials |

## 6. Effect on the work, and cost

- **Node side: no change.** The bundle (ADR 0025 section 9.2), the fingerprint and code
  (§3.8.3), the wire on `/pigeon/mailbox/1` (§3.8.4), the node's publish order, witness, lifetime, fetch, close and limits
  (§3.8.5), the verified linking target (§3.8.7) and the registry rows (§3.8.12) are untouched.
- **SDK, the linking flow (not built yet).** The payload builder writes the trailer first and the
  grants in the remaining room (4.2); check E7a (4.3); N3 parses the trailer (4.4); step N9 with its fallback
  (4.4); tests (section 7, item 7).
- **The parser of the design that is not built yet.** H reuses the `client_addresses` entry parser (shape, class, canonical bytes). If the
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
| D1 | How a new device of an account with private networks reaches them | H (hints in the provisioning, with M as fallback); M alone; U (not in v1); P and G rejected (3.1, 3.2) | **H with M as fallback**: it closes F-R2a and the mixed-account gap, carries no secret, adds nothing a private node learns beyond what step 4 tells it, needs no node or governance change, and does not touch the node side | **H with M as the fallback, chosen by the user** (the option "addresses in the provisioning (recommended)", relayed by the project lead; translated from the user's words); recorded as a project decision by the project lead. Not chosen: M alone, U |

### 8.2 Residual risks under H

| # | Risk | Status |
|---|---|---|
| H-R1 | A colluding pair (the public node of the code and the private node that holds the existing device's mailbox) ties that mailbox to the account through the temporary `AccountId` (4.6) | Not protected in v1, as ADR 0025 §2.11 for the public case; the adapted sealed sender (milestone M4, the adapted sealed sender) removes the clear headers |
| H-R2 | Stale hints (nodes left or moved) make linking fail; the seed was already sent | Fail closed (N9); E7a uses the most recent successful nodes; option M fallback; same seed residual as ADR 0025 R6 |
| H-R3 | A browser new device needs a WebRTC-direct address; an existing native device may know only QUIC addresses of its gateways | The new device reports "no address for this browser" and falls back to M; linking from a device that knows both shapes avoids it |
| H-R5 | R3 is answered by a node the existing device chose and the `/p2p` check cannot tell whether it is still a member: such a node can drop the reply, serve a stale but validly signed `DeviceList`, or take a `Register` that no member replicates | Not protected by this ADR; the same already holds for any client's peer cache (item 1 of the design that is not built yet). Signed records stop forgery, not staleness or silence; the new device fails closed on silence (N9) and the next `DeviceList` fetch from a live node corrects staleness |
| H-R6 | When only one node of a network is reachable it sees class U and class N from the new device, on separate connections with separate fresh keys, and can tie the registrations to account A by IP and time. **Across networks:** ADR 0021 section 2.13.1 applies per network, and one node can serve several networks (not built yet, "Identity and networks"). A node that serves two of the account's networks can therefore be class N in one and class U in the other, and tie the new device's mailbox registrations to account A by IP and time | Accepted as ADR 0021 section 2.13.1 allows one node when only one is reachable; avoided when the existing device lists two nodes (4.1). **Follow-up to ADR 0021 section 2.13.1:** a general cross-network class rule for every client (one node never takes class N in one network and class U in another for the same device); this ADR does not add it |
| H-R4 | The R7 metadata of ADR 0025 (the account adds a device) still goes to a public node for a private-only account | Unchanged by this ADR; it comes from LV11, not from F-R2a |

## 9. Changes in other documents (D1 = H)

threat model section 2 needs no change: the provisioning size is constant, so the row "Node of a linking code" stays as it is,
and there is no new row, because the private gateway learns what the "Gateway node" row already lists.

## 10. References

- Spec `docs/architecture/v1-design.md` §3.2, §3.8.13, §4.2, §4.3, §4.3.1, §4.5, §4.6, §4.8.
- not built yet (clients, the membership gate and the client rules); ADR 0010 §2.3.2 (`client_addresses`, O6);
  ADR 0014 section 2.4; ADR 0018 §1, §3.1, O8; ADR 0021 section 2.3.1, ADR 0021 section 2.5.1 and ADR 0021 section 2.13.1; ADR 0025 section 9.6 to §3.8.9, §3.8.12; threat model section 2; ADR 0025 §2.13, §2.14, R6, R7.
- Threat model §2.11 (`docs/security/threat-model.md`, "Linking into private networks").
- `crates/proto/src/identity_records/limits.rs` (`MAX_NETWORKS`, `MAX_NETWORK_ID_BYTES`).

## 11. Open points

- **O1. The byte value of the public network id.** Not defined in the spec; see the design that is not built yet, "The public network is
  refused". It closes when the spec defines the byte value (milestone M3).
- **O2. Two sentences of section 4.2 are stale against ADR 0025 section 9.7.** Section 4.2 says the trailer comes after the last
  grant entry and that the payload is `87 + sum of entry lengths + trailer length` bytes. ADR 0025 section 9.7 puts the accepted
  correspondents between the entries and the trailer and counts them in the payload length. Section 4.2 keeps its
  old words; the owner rewrites it to the spec. Owner: project lead +
  security lead.
  Code state: `crates/sdk/src/linking/wire/payload.rs` (module doc; `PROVISIONING_VERSION` = 1 in
  `crates/core/src/linking/payload.rs`) writes the entries, then the accepted correspondents, and the payload length is `87 + sum of entry lengths + 2 + 32 x correspondent_count`; no
  trailer is built yet. The code and ADR 0025 section 9.7 agree; the two sentences of section 4.2, and its heading
  "a trailer after the grant entries", are the stale side.

## 12. Consequences

This section adds no rule and no claim; it points at the text that holds each one.

- What option H leaves open, with the status of each: [section 8, decisions and residual risks](#8-decisions-and-residual-risks).
- What each actor learns: section 4.6. The threats: section 5.
- The effect on the work and its cost: section 6.
- What is not decided yet: section 11.
