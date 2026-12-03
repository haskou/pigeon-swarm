<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0010 — Rendezvous on Amino: provider records for the public network, sealed IPNS records for private ones

- Status: **Accepted** (after a security review of the private construction) for 2.1, 2.2 and 2.3 with 2.3.1,
  2.3.9 to 2.3.12, 2.5 and 2.6, and for the rules of the design that is not built yet that carry them. **2.3.2 stays Proposed:** O6 needs the
  project owner's decision. The mechanism (2.1, 2.2) is forced by
  the S8 evidence and keeps the properties the spec already states. The sealed-record construction for private networks
  (2.3) is a custom construction (threat model section 3.1); the blockers R1 to R7 that the first security review found in it are
  resolved in the design that is not built yet, and O1 to O5 are decided or escalated in 2.4. The values that 2.4 lists as
  open (epoch length, slot count, republish interval and the other O1 parameters) are parameters that the implementation fixes
  inside the bounds of the design that is not built yet; the security argument does not depend on their exact value, and none
  of them changes who sees what. Any change to the construction of the design that is not built yet needs a new security-lead
  review. Nothing is implemented yet: the sealed-record construction of 2.3 (in `crypto`, `proto`, `net` and `node`), the
  public provider record of 2.2 and the Kademlia settings are not built yet.
- Spec: the values and rules of this ADR are not built yet; also `docs/architecture/v1-design.md` §4.3.1 (item 4), §4.2, §7.1
  point 4, §7.2 (F26, F27), §8 (S8), §9
- Inputs: spike S8 report (not in the public tree), the design that is not built yet (a private instance never joins Amino with its per-network
  PeerId)
- Evidence: spike code `spikes/s8/` (throwaway, not in the public tree; 18 unit and 4 swarm tests, a Kubo proof, a
  3-container end-to-end run and the Amino benchmark); vector generator and independent oracle (not in the public
  tree, never imported by a product crate)

## 1. Context

The spec's original design for item 4 of §4.3.1 (rejected alternative 1, section 4): nodes reachable from the Internet
publish a signed record under a well-known key in the public IPFS DHT (Amino); for private networks the key is derived
from the network secret (`HKDF(psk, "pigeon.rendezvous.v1")`, the design that S8-2 rejects) and the record is encrypted
with the network key, so that "only members can find each other, and their nodes cannot be enumerated from outside".
The S8 row of §8 asks whether rust-libp2p can join Amino, publish and read signed and encrypted records, with latency
below 10 s at p95; its fail path is to bring plan B (signed records in the BitTorrent Mainline DHT, pkarr) forward.

Facts S8-1 to S8-7 (S8; the blockers R1 to R7 of the security review are a different list, in 2.3; rust-libp2p 0.57.1,
libp2p-kad 0.49.0, Kubo 0.43.1 with go-libp2p-kad-dht v0.42.2 pinned by digest on an internal Docker network):

| # | Fact |
|---|---|
| S8-1 | rust-libp2p joins Amino in client mode with the standard bootstrap list. The list has **7 multiaddrs for 6 distinct peers**; five peers have RSA identities, so the `rsa` feature is required. Kubo no longer ships a static list; it fetches one from an AutoConf URL, which the design that is not built yet forbids. |
| S8-2 | **`PUT_VALUE` under a raw or namespaced custom key is rejected** by a go-libp2p-kad-dht server: `validating record: invalid record keytype`. The default validator has exactly two namespaces, `/pk` and `/ipns`. The spec's design (a signed or sealed record at a derived 32-byte key) does not work on Amino. Only go-libp2p-kad-dht v0.42.2 (what Amino servers overwhelmingly run) was tested, on one node, so replication to the 20 closest servers is not shown. rust-libp2p's own default store accepts any key, which is why local tests looked fine. |
| S8-3 | `ADD_PROVIDER` with a raw 32-byte key or a 34-byte SHA-256 multihash is accepted and served back by `GET_PROVIDERS` with the provider's address; a key longer than 80 bytes is rejected. The provider record is **not encrypted and not signed**; the server sees `(key -> PeerId + IP:port)`. `ADD_PROVIDER` has no response. |
| S8-4 | Amino's WAN DHT drops non-public addresses from provider records (`manet.IsPublicAddr`), so only nodes with public addresses are found this way. |
| S8-5 | A sealed record as the `Value` of an `/ipns/<name>` V2-signed IPNS record is accepted and read back; the **serialized record is limited to 10 240 bytes** (10 241 is rejected). A record signed by another key is rejected (negative control). |
| S8-6 | Latency (full 7-entry list, two passes pooled): first valid result, warm: p95 6.16 s with alpha 3 and 0.13 s with alpha 10; cold start p95 0.93 s and 0.31 s. A **full DHT walk** (what publishing needs): p95 22.4 s (alpha 3) and 16.7 s (alpha 10), p50 12.4 and 11.3 s, floored by the 10 s connection timeout of the rust-libp2p builder because some of the 20 closest servers are unreachable. Series B and C used popular content as a stand-in: **the read latency of one of our own records was not measured.** |
| S8-7 | Plaintext provider records for a private network would put members' IP and port on about 20 servers for 24 to 48 h, make Sybil placement cheap, link the private PeerId to the node's public instance by IP, and let anyone holding the derived key list all members. That contradicts the design that is not built yet ("encrypted"), §9 ("cannot be enumerated") and weakens §4.2. |

**Observed server behaviour** (network-engineer review, 2026-10-24; not re-run by the author; the setup of
the pinned Kubo with go-libp2p-kad-dht v0.42.2 on an internal Docker network, a fresh `dhtclient` per `routing put`,
records built with the encoder of the ADR oracle, not built yet): V2-only records of 4 286 and 4 290 bytes were accepted. A
higher `seq` replaced the stored record; a lower one was refused (`old record`); an identical re-put was accepted.
`seq = u64::MAX` on a fresh name was accepted, and afterwards every honest put to that name failed (`selecting record:
record is malformed`): the freeze of R2 is real, which is why names rotate per epoch. On a name that already held a
record, `seq >= 2^63` was refused and `2^63 - 1` accepted, so a freeze over an occupied slot uses a value at most
`2^63 - 1`; both are above `H` (not built yet) and both count as frozen. Only one server, so replication is still S8b
(O5).

## 2. Decision

### 2.1 Plan B is not brought forward for v1

What fails is `PUT_VALUE` on custom keys, not read latency. Reads pass; only the background publish is slow. Layers 1
to 3 of the design that is not built yet (peer cache, invitation addresses, mDNS) stay the primary path; Amino is the fallback. Plan B
(Mainline DHT / pkarr) has a defined entry point (not built yet) and explicit switch triggers (2.6).

### 2.2 Public network: provider records under a well-known key

The values and rules are not built yet.

- The provider record carries only addresses. A reader dials each provider and trusts the **PeerId authenticated by
  Noise** and the **signed peer record of Identify**; the S8 run showed the dial-by-PeerId chain works. The spec's
  "signed record" is thus carried by Identify, not stored in the DHT.
- The set of providers is capped and probed under a policy against junk providers (O4, 2.4). That anyone can enumerate
  public nodes is accepted by threat model section 3.1 (they are public by definition).
- Because of S8-4, only nodes with public addresses are listed, which is the intended population.

### 2.3 Private networks: a sealed IPNS record (Accepted construction)

- **Names:** for each epoch and each of K slots, an Ed25519 name key derived from the network key (not built yet); the
  name `/ipns/<hash of the public key>` changes every epoch and whenever the network key rotates. Without the network
  key a name cannot be tied to a network, to another epoch or to another slot.
- **Value:** the node's signed envelope `{node_key, issued_at, ttl, addresses, capabilities, client_addresses}`
  (not built yet), signed by the node's per-network key and bound to the name and the IPNS sequence
  number, padded to a fixed size and sealed with AES-256-GCM under a per-epoch key from the network key, with a hedged
  nonce and an AAD that binds the format version, the name and the sequence number (not built yet). It travels inside a
  V2-only IPNS record, below the limit of S8-5 (the bound is not built yet). DHT servers see a fixed-size opaque
  value, not the member's IP.
- **Readers** read the K names of the current epoch (and of the previous one just after a boundary) and use a record
  only after every check of the design that is not built yet. Only holders of the network key can derive the names.
- **Plaintext provider records are not used for private networks.** They need the project owner's *written* acceptance of S8-7;
  none exists.
- This is an own construction (threat model section 3.1: name derivation, slot and epoch scheme, seal, envelope, publish and
  sequence-number rules, read order, rotation). The security-lead reviewed it. Product code goes through
  `crates/crypto` (derivations, seal and open, envelope signature) and `pigeon-proto` (encodings and the envelope
  domain); the spike's encoders are hand-rolled and spike-only and are not reused.
- **Labels.** The spike's labels `pigeon.rendezvous.v1/name/` followed by the slot (name key) and
  `pigeon.rendezvous.v1.enc` (AEAD key) do not fit the label form of ADR 0001 section 2.3.1 (a `/` inside the purpose, the
  version not last), and R3, R5 and R6 change their inputs. They are replaced by the HKDF infos and the signing domain
  registered in ADR 0001 section 2.3.1 [A19]; item 4 of the design that is not built yet lists the four HKDF labels, and the envelope signing domain is
  in the design that is not built yet. The bare label `pigeon.rendezvous.v1` was the
  info string of the DHT key of the rejected design (S8-2, alternative 1) and has no role. The spike's known-answer
  values (`c6d8367b…3bd07808`, `72086a88…dd0e9609`) are spike values, not product vectors; the product vectors,
  including the name key, are not built yet.
- **Reading map.** Not built yet: the `capabilities` and `client_addresses` fields; 2.3.1 why `client_addresses` is a
  separate field; 2.3.2 how a client learns client addresses (Proposed); not built yet: key schedule, epochs and names;
  §4.3.3.4 seal; §4.3.3.5 envelope signature and the remaining fields; §4.3.3.6 publishing; §4.3.3.7 reading and the
  typed error; §4.3.3.8 network key rotation; 2.3.9 who publishes from where (O2) and the insider (O3), with the rules
  not built yet; 2.3.10 what each actor sees, with the costs not built yet; tests and vectors, not built yet;
  2.3.12 the security checklist.

**Blockers R1 to R7 of the first security review, and where each is resolved.**

| # | Blocker | Resolution |
|---|---|---|
| R1 | AEAD nonce: every member seals under the same shared key, so a random nonce needs a bound on the number of seals per key (and a rotation), or a construction that does not reuse a nonce across members | not built yet: a new seal key every epoch and with every network key; a seal budget per node and epoch, so at most (publishing members) x `S_max` seals per key; a nonce hedged per ADR 0013 §3.2 (row 25), uniform with a working generator and bound to plaintext and AAD without one, so two members with the same broken generator never reuse a nonce on different inputs |
| R2 | Sequence-number freeze: any member can publish a slot with `seq = u64::MAX`, which locks it for everybody; names must rotate by epoch (see R3) so a locked slot expires | not built yet: names rotate every epoch, so a frozen slot is free again at the next one; honest sequence numbers have a bounded range, a slot above it counts as frozen and writers move to another slot; the insider who repeats it every epoch is O3 (2.3.9) |
| R3 | Linkage: a fixed name per slot lets observers link a network's records over time; the names rotate by epoch | not built yet: one name per (network key, epoch, slot), unlinkable without the key; not built yet: a fresh Amino identity per session; the value has a fixed size (not built yet); the residual (the IP) is in 2.3.10 |
| R4 | Inner envelope checks: the signed envelope inside the sealed value is checked (fields, freshness, signature) before any of its content is used. The field rules for `capabilities` and `client_addresses` are proposed in the design that is not built yet; the security review adds the rules for the other fields | not built yet: signer, domain, binding and the rules for `node_key`, `issued_at`, `ttl` and `addresses`; not built yet: the complete order of checks with one typed error; not built yet: one negative test per variant |
| R5 | The slot encoding in the name derivation is fixed-width (the spike uses a 2-byte big-endian slot; the product width is decided in the security review) | not built yet: slot u16 BE and epoch u64 BE after a `0x00` that ends the label |
| R6 | The salt of the derivations: a defined, fixed-width salt where the spike uses none; the exact requirement is stated in the security review | not built yet: one HKDF-Extract with the salt "not provided" of RFC 5869, written out as 32 zero bytes, and why no other salt adds anything |
| R7 | Names derived from an old PSK are retired when the key rotates | not built yet: old keys dropped and old names neither read nor written from the moment a node applies the rotation; what an expelled node and a stale node still see |

### 2.3.1 The client-facing address is a separate field (answer to ADR 0015 O7)

Options: (a) a flag on each entry of `addresses`; (b) a separate field. **Decided: (b), a separate field
`client_addresses`.** Reasons: `addresses` keeps its meaning and its encoding (members only, behind `pnet` and the
membership gate, not built yet), so a flag cannot be forgotten or misread by code that only wants member addresses; the
client endpoint is its own listener with its own `(protocol, port)` in the port registry (not built yet) and, as the design that is not built yet and ADR 0018 leave open, may show another identity than `peer_id`, so an entry has to carry its own
`/p2p/<peer id>` component; and a separate list can be checked as a whole (disjoint from `addresses`, one canonical
order) without a per-entry rule. The values and rules of both fields are not built yet.

### 2.3.2 Who reads the record for a client (answers O6; proposed, needs decision)

A client is not a network member and never holds the `pnet` key (not built yet; ADR 0018 §1),
so it cannot derive the AEAD key and **cannot open the sealed record**. item 4 of the design that is not built yet says of the record: "Only
members can find and read it, and their nodes cannot be enumerated from outside the network by reading the records".
That property is about reading the records, which stays true; a gateway answer is **another way to enumerate** that the
sentence does not cover, so it is the project owner's decision (below), not something the spec text already allows. The client's
need is small: for a given signal key, the client endpoints of the nearest nodes that serve `/pigeon/signal/0` (ADR 0015
§2.3, §2.8.2). Four ways to give it that:

| | 1. Member gateway resolves (recommended) | 2. Invitation and peer cache | 3. Gateway forwards the signals | 4. Recipient names its nodes |
|---|---|---|---|---|
| How | The gateway the client already talks to reads the slots as a member and answers one new client-protocol request: given the derived key, return up to a few `client_addresses` entries of the nearest records whose `capabilities` list the service. Nothing else of the record leaves the gateway | Invitation (item 2 of the design that is not built yet) and the client's peer cache carry client endpoints of a few nodes | The client sends `Send` and `Listen` to its gateway, which sends them to the nearest signal nodes over the member network and relays the answers | The recipient picks nodes it reached and tells each contact, inside the E2EE session, with the `signal_id` (ADR 0015 O1) |
| A non-member learns | For each query, the client endpoint (IP, port, `PeerId`, `certhash`) of a few members, and that these IPs are in **this** network. By repeating queries with other keys, a non-member who reaches any gateway can list every member that runs a client endpoint. A port scan finds a Pigeon listener but not its network | Only what the inviter chose to list; no new exposure | Nothing new: the client sees only its gateway | Nothing, unless a contact is not trusted (then the named nodes) |
| A malicious gateway can | **Deny** calls (empty list, dead nodes): no new power, it already sees the client's IP and mailbox traffic and can drop all of it. **Observe, which is new power:** it chooses which nodes receive the client's `Listen` and `Send`, so it can return itself or colluding members (any member can be one) for a `signal_id` of its choice. Those nodes see `signal_id`, the IP, the `PeerId` and the timing (ADR 0015 §2.5), and with both parties behind gateways of one attacker they see the call pattern. Today the gateway sees only the derived key, never `signal_id`. The client cannot check the answer: it holds no trust root for members, and a member can sign any record (O3) | The inviter is checked by the signature on the invitation; a gateway cannot change the list | Drop, delay, or read the metadata of every signal (`signal_id`, time); the payload stays E2EE. Same power as for mailboxes | Not involved in choosing |
| Cost | One request type, a read the gateway already does to know its members, one cached answer per key. The client connects to up to 5 nodes with a fresh key each (ADR 0018); in a browser each is a WebRTC-direct connection (measure in the calls spike, ADR 0015 O2) | Nothing new to build, but the list is small and stale: nodes leave, addresses change | Amends ADR 0015 §2.2 ("no node-to-node forwarding") and its alternative 5.3; signal nodes see the gateway's IP, so every client of a gateway shares one source prefix in the per-prefix limits (the problem ADR 0014 O1 already names); the gateway holds one long poll per listening client | Every change of node needs a message to every contact; a stale list means a missed ring (ADR 0015 §2.7) |
| Fits "the 3 closest" (ADR 0015 §2.3, §2.8.2) | **Yes, as far as the gateway can read.** The gateway orders the records it has read; a slot holds one record, so the order is complete only as far as K slots, the per-member slot choice and the insider overwrite allow (O1, O3). Sender and recipient get the same nearest nodes while their gateways have the same view | **No.** A client with a few nodes cannot compute the closest among all members; sender and recipient hold different lists and rings are missed | Yes (the gateway computes it), but the client never sees the list | Replaces the rule: no closest-node set at all |

**Recommended: 1, bounded as follows (all proposed, needs decision).** It is the only one that keeps ADR 0015's rule and
its client-side send as they are. Item 2 stays what it is, the way a client finds its **first** gateway (items 1 and 2 of the design
that is not built yet); it cannot give the nearest set. Item 3 has the least exposure **for non-members** and one connection per client, which suits
a browser, but the gateway then learns `signal_id` itself (not only the derived key), the ring times and which client
listens, which is more than item 1 gives it. It is the alternative to take if the project owner refuses the exposure of item 1 or the calls spike shows that
several connections from a browser cost too much; it needs ADR 0015 §2.2 and §5.3 amended and is separate work. Item 4
is a different design of ADR 0015 §2.3 and is not proposed here.

- **What the gateway returns.** Only `client_addresses` entries, filtered by the gateway itself: it drops a record whose
  `capabilities` lack `/pigeon/signal/0` or whose `client_addresses` is empty (not built yet), so the client learns
  `capabilities` only as "in the list". At most **8** entries per answer (proposed; `signal_nodes + signal_slack` is 5,
  and the rest cover a node found absent at negotiation, ADR 0015 §2.8.2). Never `addresses`, never `issued_at`, never
  a record that failed the checks of the design that is not built yet.
- **What it is allowed to answer, and why a per-request limit is not enough.** The attacker chooses the key and the
  answer is the 8 nearest, so enumeration is cheap. A walk that always asks just past the last answer needs about N/8 to
  N/4 queries for N members; random keys (author's simulation, uniform ids, 8 nearest) took about 59 queries for N = 100
  and about 1 200 for N = 1 000, the same order as (N/8)·H_N (about 65 and 940); estimates, not measurements of a product. A per-prefix limit does not stop this: prefixes are scarcer but not
  unforgeable (ADR 0018 §3.2), and an IPv6 attacker has many. Without (a) below, enumeration of a network of hundreds of
  members costs hundreds of requests. Proposed set (needs decision):
  (a) bind the query budget to the **admitted account** when the network's policy requires an invitation (not built yet),
  not to the prefix; (b) a gateway-wide budget of **distinct `client_addresses` disclosed per window to callers that are
  not admitted**, after which the gateway answers only from the set it has already disclosed; (c) a cap on distinct
  derived keys per connection and per prefix per day. The values are for the implementation. Whether (a) applies, that
  is, whether only admitted accounts are answered, is **part of the decision of the project owner** below.
- **What the client does with the answer (it is untrusted).** It re-applies the shape rule and the address class of
  the design that is not built yet to every returned entry (product shape, canonical bytes, refused classes, not relayed), refuses an answer with
  more than 8 entries, and refuses an entry whose `/p2p` id is not the Ed25519 identity form. **Residual:** private
  ranges stay allowed in the design that is not built yet (a private network can be LAN-only), so a lying gateway can still make the client dial
  RFC 1918 or LAN addresses, at most 8 QUIC or WebRTC-direct dials with a fresh key each. A client setting that
  forbids private ranges outside LAN-only networks would close it; proposed, needs decision.
- **Order and completeness.** The gateway can only order what it can read (O1, O3); the client cannot check the order, so
  a lying gateway can put its own nodes first. ADR 0015 §2.8.5 relies on this and is qualified there.

- **What the gateway learns.** The derived key `SHA-256("pigeon.signal-key.v1" || signal_id)` for each query, as a
  node on a public lookup path does (ADR 0015 §2.3); not `signal_id`. It already knows the client's IP.
- **What each actor sees, before and after (option 1, honest gateway; the lying gateway is in the table above).**

| Actor | Before | After |
|---|---|---|
| Gateway | The client's IP and mailbox traffic; for a signal-node query nothing | Also the derived key of each signal-node query; not `signal_id`, not the ring times |
| Client (and anyone who connects) | Its own gateway | Also the client endpoints of up to 8 members per query, and that those IPs are in this network |
| Signal node | A `Send` or `Listen` for a `signal_id` from a client IP and fresh `PeerId` | The same; it is chosen by the gateway, not by the client's own computation |
| Other members | Not visible to clients | Their client endpoints are visible to clients, if they set `client_addresses` and the service on |
| Lying gateway with colluding members | Could drop the client's traffic | Also place observers on a chosen `signal_id` (table above) |

- **Needs the project owner's decision (it changes what a client, and so what anyone who can connect, sees):** that a gateway in a
  private network tells its clients the client endpoints of other members; and whether it tells only admitted accounts,
  with the query budget bound to the account (a).
  Proposed sentences for threat model section 2 (not edited here): *Gateway of a private network: also learns the derived key of
  every signal-node query; it tells the client, for that key, the client endpoint (address, `PeerId`) of up to 8 members
  that serve signalling. A non-member who is served this learns that those IPs are in the network.*
- **Same question in the public network.** The client swarm runs no Kademlia and no Identify (ADR 0018 §1.1), so the
  lookup of ADR 0015 §2.8.4 cannot be run by the client either; the gateway would run it. Out of scope here; recorded as a
  follow-up in ADR 0015 O6.

### 2.3.9 Who publishes and reads, from which identity (O2), and the insider (O3)

**O2, decided (security-lead).** The rules (a dedicated Amino swarm per private network and per session, a fresh random
key per session, Kademlia in client mode, no listen address) are not built yet.

- **Why.** A stable Amino `PeerId` would let colluding servers link the K names of a network within an epoch and
  across epochs, the names of two networks of one node, and the node's public `PeerId`. A fresh key per session
  leaves the IP address as the only link.
- **Residual, accepted by item 4 of the design that is not built yet and §9** ("the DHT servers that store a slot see the IPs that publish and
  read it"): an operator holding servers near several names of one epoch sees the same IPs read all of them and learns
  that those IPs form one private network (not which one) for that epoch, and across epochs only through the IPs. A
  Pigeon value is also recognisable (an opaque `Value` of the fixed length of the design that is not built yet, not an IPFS path), so the operator learns that the
  IP uses some Pigeon private network, which the spec's caveat already states. Hiding the IP is not in v1 (threat model section 2). This decision exposes nothing beyond the spec's caveat, so it needs no decision of the project owner.

**O3, decided (security-lead): the insider residual is accepted with these mitigations.**

- **Still possible for a member:** overwrite or freeze any slot of any epoch (every member derives every name key),
  repeat it every epoch, and freeze names of coming epochs ahead of time (Amino keeps a record up to 48 h); so a
  persistent insider can disable the Amino layer of its network until it is expelled and the key rotated (admin expulsion and key rotation, M3). It reads
  every record, by design (members find each other).
- **No longer possible:** copying another member's envelope into another slot, epoch or sequence number, or
  publishing an envelope in another node's name (not built yet); a freeze that outlives its epoch without being repeated
  (not built yet); making readers use the record of a non-member (`SignerNotMember`); disturbing the other layers of the design that is not built yet (peer cache, invitations, mDNS, peer exchange).
- **Detection:** the rule is not built yet.
- **Why nothing stronger.** A name key held by one member only would make names either unpredictable to readers
  (who derive names from the network key alone) or fixed (linkable), and Amino servers cannot check a membership
  certificate. Plan B (Mainline, BEP44) has the same shared-key property.

### 2.3.10 What each actor sees, before and after; costs

What each actor sees with the rules (not built yet). The client's view (2.3.2) does not change. The costs are not built yet.

| Actor | After |
|---|---|
| DHT server that stores or routes a name | A name for one epoch; IPs and a random `PeerId` per session; sequence numbers within one epoch; a value of fixed length |
| Operator of servers near several names | Links names within one epoch through the IPs; across epochs only through the IPs |
| Outsider without the network key | As a DHT server; cannot write any name |
| Member (insider) | Reads everything; overwrites or freezes slots one epoch at a time, repeatably, until expelled; cannot copy or forge another node's envelope; records of non-members are skipped |
| Expelled node (old key) | Sees only nodes that have not yet applied the rotation; nothing new after that |
| Reader (member node) | Uses nothing before the 13 checks of the design that is not built yet |
| Client | Cannot open records (2.3.2) |

### 2.3.12 Security checklist of the construction

Custom constructions touched (threat model section 3.1): the name derivation (not built yet), the seal (§4.3.3.4), the envelope (§4.3.3.5), the
publish and sequence rules (§4.3.3.6), the read order (§4.3.3.7) and the rotation (§4.3.3.8). Against the spec: item 4 of the design that is not built yet
asks for names derived from the network secret and rotating with it, a value encrypted with a key derived from
the same secret, within the size bound stated there, readable and findable only by members, and not enumerable by reading the
records; all hold. Two differences from the spec's original wording: the labels (`HKDF(psk, "pigeon.rendezvous.v1/name/" +
slot)` becomes the registered labels with epoch and slot of the design that is not built yet) and the names also rotate per epoch; item 4 of the design that is not built yet
carries both.

| Item | Finding |
|---|---|
| DoS cost paid before rejection | Without the network key: one parse of at most the largest valid record (not built yet) and one Ed25519 verification per record. A member: at most two verifications, one AES-256-GCM open of 4 112 bytes and 32 multiaddr decodes per record. Bound per lookup in the design that is not built yet. Every count and length is checked before allocation; the fixed value length is checked before AEAD |
| Bypass paths | Other transports and relays: the record only lists addresses; every dial still goes through the gate (rule 4 of the design that is not built yet: only `PeerId`s in `M`; rendezvous never adds to `M`); no relayed member address (not built yet). Clients: 2.3.2 (Proposed); a gateway applies these checks before it answers. Outbound side: the Amino session is a separate swarm without the per-network key, so an Amino peer reaches no private-network handler (2.3.9). Another backend (plan B, not built yet) runs the same checks |
| Revocation and expiry timing | A revoked member's records are skipped (`SignerNotMember`) from the moment the revocation is in the reader's log; key rotation in the design that is not built yet; a record ends at its `Validity`, at most `end(e) + W`, and Amino drops it after 48 h |
| Bootstrap and stale-state recovery | A new member derives the names from the key it receives with its certificate (not built yet); a node back after any absence computes the epoch from its clock; a clock wrong by more than `W + skew` reads the wrong epoch, finds nothing and falls back to the other layers (no security failure); a stale key: the design that is not built yet |
| Secrets reaching env, disk or logs | `PRK`, the name keys, the seal and nonce keys and `R` are secret types in `crates/crypto`: zeroized on drop; no `Clone`, `Debug`, `Display`, `Serialize` or bytes getter; a compile-fail (`trybuild`) test bound to their field types, not a hand-written `ZeroizeOnDrop` marker. They are derived on demand and never stored: the network key is the only stored input, in `SQLCipher` with the governance state. `EnvelopeError` has no field; logs carry the variant and the slot index only, never an address. The Amino session key is never written |
| Canonical form of every hashed or signed input | HKDF `info` = label, `0x00`, fixed-width fields; the name is a fixed-length multihash; IPNS `data` is strict DAG-CBOR, verified over the received bytes; the AAD, the nonce IKM and the nonce `info` have fixed lengths (not built yet); the signed message has a fixed-width prefix and a body whose canonical form is checked after the signature over the received bytes; `node_key` is a canonical point; every address re-encodes to the identical bytes |

### 2.4 Open points (neither the spec, the project owner nor a spike decided them) and their status

| # | Point | Where it is decided | Status |
|---|---|---|---|
| O1 | Number of slots K, the per-member slot choice, the republish interval and the sequence-number handling | the private rendezvous implementation, with the security-lead | **Decided** (not built yet): epochs, slot choice, the sequence-number rule and its bound `H`, the seal budget, the read set. **Values escalated (needs decision):** `E`, `W`, `K`, the republish interval, `S_max` and `Q`, with their constraints and recommended values in the design that is not built yet; the implementation proposes them and the security-lead reviews them there. None changes who sees what |
| O2 | **Which identity and which IP publishes a private network's record.** Not built yet: a private instance never joins Amino with its per-network PeerId. So the publish and the K reads must come from the node's public-network instance or from an Amino-only identity, and an Amino server then sees that IP reading and writing opaque names. S8 did not analyse this | security-lead review of 2.3 | **Decided** (not built yet): a dedicated Amino swarm per network and session, a fresh random key per session, client mode, no listen address; the IP stays visible, as the spec's caveat already says |
| O3 | Mitigation of the **insider overwrite**: every member derives the same signing keys, so any member can overwrite a slot or bump its sequence number. K slots and a later membership certificate (not built yet) limit it; they do not remove it | security-lead review of 2.3 | **Decided** in 2.3.9: the residual (overwrite and freeze one epoch at a time until expelled) is accepted with the mitigations listed there |
| O4 | Probing policy and caps for public providers (2.2) | the public provider record and the peer cache (both not built yet) | **Escalated** to the owners of those two pieces of work, with these security requirements: a cap on providers taken per lookup; a provider becomes a peer only after a dial whose Noise-authenticated `PeerId` is the provider's and whose Identify signed peer record verifies; nothing enters the peer cache before such a connection; a private network never publishes provider records (2.3) |
| O5 | The public publication test (S8b): `ADD_PROVIDER` on a random key read from a second process at 0, 5 and 30 minutes; a sealed IPNS record under a throwaway name; how many of about 20 servers reject a custom-key `PUT_VALUE`. About 100 small RPCs to 20 to 40 servers whose operators see the testing host's IP. **Not run.** | the project owner | **Approved** by the project owner with conditions (a project decision, decision log, "Public Amino test run approved with conditions"): after the first gate of the release plan, a random key (not the product multihash), test-only keys, no "pigeon" in Identify, agent or protocol strings, no republish, the shortest record validity and no private addresses; the egress (home IP or VPN) is asked of the project owner before the run. The sealed IPNS record is the record of this ADR (a throwaway network key, one epoch name, a record of the largest size, not built yet) |
| O6 | **A client cannot open the sealed record.** The record is sealed under a key from the PSK, and a client never holds the PSK (not built yet). **Proposed answer in 2.3.2: a member gateway reads the slots and returns only the `client_addresses` of the nearest nodes that serve the signal service, over the client protocol.** It exposes those members' client endpoints, and their membership of this network, to every client the gateway answers, which the spec's "cannot be enumerated from outside the network by reading the records" (§4.3.1 item 4) does not cover, because this is a second way to enumerate; a lying gateway can also place observers next to a chosen `signal_id`; **needs the project owner's decision**, with the second decision of whether only admitted accounts are answered (the query budget bound to the account, 2.3.2). The invitation and the peer cache stay the way to find a first gateway but cannot give the nearest set; forwarding signals through the gateway is the fallback if the project owner refuses (2.3.2) | technical-director and security-lead, with ADR 0015's owner; the project owner for the exposure | **Open**: needs the project owner's decision (2.3.2 stays Proposed) |
| O7 | The values of the design that is not built yet (the caps of `capabilities` and `client_addresses`, the ASCII alphabet, the separate field instead of a flag, "no fallback to `addresses`", the blob version byte as the only version, the product shape, the refused address classes) | technical-director and security-lead | **Decided** by the security-lead (not built yet); **confirmed** by the technical director (registered as row V19 in ADR 0012 section 10.2) |

### 2.5 Interface and settings for `crates/net`

A `RendezvousBackend` trait with `publish` and `lookup`, so Mainline/pkarr can slot in; the embedded bootstrap list is
never fetched from an AutoConf URL. The interface, the Kademlia settings, the packet size and the `rsa` feature are in
the design that is not built yet.

### 2.6 Switch triggers for plan B

Switch to Mainline/pkarr, or add it as a second backend, if any of these holds: sealed IPNS records are not
replicated or served reliably on the real network (needs O5); the read p95 of our own records is above 10 s; the
slot-overwrite problem or the republish load is unacceptable; or option 2.3 fails the security review.

## 3. Consequences

Positive:
- The spec's privacy properties for private networks (encrypted record, not enumerable) are kept, on a mechanism
  Amino accepts.
- Names rotate every epoch: a one-time freeze heals at the next epoch, and outsiders cannot link a network's names
  across epochs; the value has a fixed size, so it does not tell how a node is configured (not built yet).
- No piece is ours and no piece is a single point of failure (threat model section 3.1): peer cache, invitations and mDNS come first.

Negative / accepted:
- The public record is unsigned in the DHT; trust comes from the connection. Junk providers need a cap and probing.
- K reads per private lookup instead of one; the republish load is ours; a full walk takes 16.7 to 22.4 s at p95 (S8-6), so
  publishing is a background task and never blocks.
- Any member can overwrite or freeze slots one epoch at a time until it is expelled (O3, 2.3.9); the IPs that
  publish and read stay visible to Amino servers (O2, 2.3.9).
- A size cap per private record, K names per epoch and a new publish every epoch (not built yet).
- `addresses` holds IP literals only and no relayed form (not built yet): a network whose nodes are all behind NAT without a
  mapped port, or that depend on DNS names, gets nothing from this layer and relies on the other layers of the design that is not built yet (peer cache, invitation addresses, mDNS, peer exchange).
- The Amino bootstrap list can go stale; it is refreshed per release.
- Without O5 nothing is known about replication, expiry or our own record's read latency on the real network.

## 4. Alternatives rejected

1. **The spec's original design** (signed or sealed value at a derived raw key with `PUT_VALUE`): rejected by
   go-libp2p-kad-dht servers (S8-2).
2. **Plaintext provider records for private networks:** S8-7; only with the written acceptance of the project owner.
3. **Mainline/pkarr as the primary backend now:** its latency is unmeasured and Amino reads already pass; kept as plan B.
4. **A fetched AutoConf URL for the bootstrap list:** a URL in the code, forbidden by the design that is not built yet.
5. **Our own DHT or relay for rendezvous:** no URL and no node of our own may be required (not built yet).

## 5. Follow-ups

All of these are not built yet.

| Title | Owner |
|---|---|
| S8b: public publication test on Amino and the Mainline/pkarr equivalent (publish and read 20 times, p50 and p95); approved by the project owner with conditions (O5) | network-engineer |
| With the network key work of the node: the network key is 32 bytes from the aborting OS draw path, with a row in the ADR 0013 inventory; the rotation event drives the design that is not built yet | node-engineer |
| With the public provider record: register `pigeon.rendezvous.public.v1` (2.2) in ADR 0001 section 2.3.1 when it is written, with a kind for a whole hashed string or a renamed string and the matching spec edit | network-engineer |
| With the sealed record in `crypto` and `proto`: take the five [A19] strings off `DESIGNED_NOT_YET_IN_CODE` | crypto-engineer |
| With the sealed record in `net` and `node`: an interop test against pinned Kubo (the observed setup of section 1) covering `seq` order (higher replaces, lower refused), an identical re-put, a record of the largest size (not built yet) and the `u64::MAX` freeze (every later honest put fails, the reader reports the slot frozen) | network-engineer |
| Fuzz targets for the read path of the design that is not built yet (IPNS parse, plaintext and envelope parse, multiaddr canonical check), after the sealed record is built | security-lead |
| Network-health event when every slot of a network is frozen or failing for two epochs (not built yet): owner-facing text and place in the node administration UI | ux-designer with network-engineer |
| `RendezvousBackend` trait and the Kademlia packet size of the design that is not built yet in `crates/net` | network-engineer |
| Kademlia settings of the design that is not built yet and the `rsa` feature in `crates/net` | security-lead |
| Embedded bootstrap list of the design that is not built yet, configurable, refreshed per release | network-engineer |

## 6. References

- S8 report (not in the public tree): "Blocking finding", "Latency", "Bootstrap list and AutoConf", "Privacy", "Recommendation",
  "Public publication test".
- go-libp2p-kad-dht `internal/config/config.go`, `records/value_store.go`, `handlers.go`, `dual/dual.go`,
  `amino/defaults.go` (commit 4a66705); boxo `autoconf/fallbacks.go` and `ipns/validation.go` (v0.43.0);
  the configuration reference of Kubo 0.43.1 (upstream `config.md`).
- IPNS record specification: https://specs.ipfs.tech/ipns/ipns-record/
- not built yet, threat model section 3.1.
- Vectors of the design that is not built yet: generator `main.rs`, `build.sh`, `oracle.py` and `reproduce.sh` in
  the vector folder of the ADR (not in the public tree; its README gives the command and the expected result).
