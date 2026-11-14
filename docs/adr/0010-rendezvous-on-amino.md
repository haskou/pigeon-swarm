<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0010 — Rendezvous on Amino: provider records for the public network, sealed IPNS records for private ones

- Status: **Accepted** (2026-10-24, security review of the private construction) for 2.1, 2.2, 2.3 with 2.3.1 and
  2.3.3 to 2.3.12, 2.5 and 2.6. The mechanism (2.1, 2.2) is forced by the S8 evidence and keeps the properties the
  spec already states. The sealed-record construction for private networks (2.3) is a custom construction (spec §9);
  the blockers R1 to R7 that the first security review found in it are resolved in 2.3.3 to 2.3.9, and O1 to O5 are
  decided or escalated in 2.4. The values that 2.4 still lists as open (epoch length, slot count, republish interval
  and the other O1 parameters) are parameters that PS-900 fixes inside the bounds of 2.3.3 to 2.3.7; the security
  argument does not depend on their exact value, and none of them changes who sees what. **2.3.2 stays Proposed:** O6
  needs the user's decision. Any change to the construction of 2.3.3 to 2.3.8 needs a new security-lead review.
  Nothing is implemented: PS-899 (crypto and proto) and PS-900 (net and node) implement 2.3, PS-898 the public record
  of 2.2 and PS-109 the Kademlia settings of 2.5.
- History: the decision log of section 9; earlier wording in git 79d8b74.
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S8 report of NE-PS008-r2 and the review TD-PS008 · Reviewer:
  code-reviewer (card PS-018); security-lead for 2.3. Sections 2.3.3 to 2.3.12 and the resolutions of R1 to R7 and
  O1 to O5: SL-PS188 (security-lead, card PS-188) · Reviewer: network-engineer
- Spec: `docs/architecture/v1-design.md` §4.2, §4.3.1 (item 4), §7.1 point 4, §7.2 (F26, F27), §8 (S8), §9
- Inputs: spike S8 report (studio-internal), ADR 0003 §3.1 (a private instance never joins Amino with its
  per-network PeerId)
- Evidence: spike code `spikes/s8/` (studio-internal, throwaway; 18 unit and 4 swarm tests, a Kubo proof, a
  3-container end-to-end run and the Amino benchmark; reproduce commands and cold time in section 8)

## 1. Context

Spec §4.3.1 item 4 said, before it carried this ADR: nodes reachable from the Internet publish a signed record under a well-known key in the
public IPFS DHT (Amino); for private networks the key is derived from the network secret
(`HKDF(psk, "pigeon.rendezvous.v1")`, the design that S8-2 rejects) and the record is encrypted with the network key, so that "only members can
find each other, and their nodes cannot be enumerated from outside". The S8 row of §8 asks whether rust-libp2p can
join Amino, publish and read signed and encrypted records, with latency below 10 s at p95; its fail path is to bring
plan B (signed records in the BitTorrent Mainline DHT, pkarr) forward.

Facts S8-1 to S8-7 (S8; the blockers R1 to R7 of the security review are a different list, in 2.3; rust-libp2p 0.57.1, libp2p-kad 0.49.0, Kubo 0.43.1 with go-libp2p-kad-dht v0.42.2 pinned by digest on an
internal Docker network):

| # | Fact |
|---|---|
| S8-1 | rust-libp2p joins Amino in client mode with the standard bootstrap list. The list has **7 multiaddrs for 6 distinct peers**; five peers have RSA identities, so the `rsa` feature is required. Kubo no longer ships a static list; it fetches one from an AutoConf URL, which spec §4.3.1 forbids. |
| S8-2 | **`PUT_VALUE` under a raw or namespaced custom key is rejected** by a go-libp2p-kad-dht server: `validating record: invalid record keytype`. The default validator has exactly two namespaces, `/pk` and `/ipns`. The spec's design (a signed or sealed record at a derived 32-byte key) does not work on Amino. Only go-libp2p-kad-dht v0.42.2 (what Amino servers overwhelmingly run) was tested, on one node, so replication to the 20 closest servers is not shown. rust-libp2p's own default store accepts any key, which is why local tests looked fine. |
| S8-3 | `ADD_PROVIDER` with a raw 32-byte key or a 34-byte SHA-256 multihash is accepted and served back by `GET_PROVIDERS` with the provider's address; a key longer than 80 bytes is rejected. The provider record is **not encrypted and not signed**; the server sees `(key -> PeerId + IP:port)`. `ADD_PROVIDER` has no response. |
| S8-4 | Amino's WAN DHT drops non-public addresses from provider records (`manet.IsPublicAddr`), so only nodes with public addresses are found this way. |
| S8-5 | A sealed record as the `Value` of an `/ipns/<name>` V2-signed IPNS record is accepted and read back; the **serialized record is limited to 10 240 bytes** (10 241 is rejected). A record signed by another key is rejected (negative control). |
| S8-6 | Latency (full 7-entry list, two passes pooled): first valid result, warm: p95 6.16 s with alpha 3 and 0.13 s with alpha 10; cold start p95 0.93 s and 0.31 s. A **full DHT walk** (what publishing needs): p95 22.4 s (alpha 3) and 16.7 s (alpha 10), p50 12.4 and 11.3 s, floored by the 10 s connection timeout of the rust-libp2p builder because some of the 20 closest servers are unreachable. Series B and C used popular content as a stand-in: **the read latency of one of our own records was not measured.** |
| S8-7 | Plaintext provider records for a private network would put members' IP and port on about 20 servers for 24 to 48 h, make Sybil placement cheap, link the private PeerId to the node's public instance by IP, and let anyone holding the derived key list all members. That contradicts spec §4.3.1 ("encrypted"), §9 ("cannot be enumerated") and weakens §4.2. |

## 2. Decision

### 2.1 Plan B is not brought forward for v1

What fails is `PUT_VALUE` on custom keys, not read latency. Reads pass; only the background publish is slow. Layers 1
to 3 of spec §4.3.1 (peer cache, invitation addresses, mDNS) stay the primary path; Amino is the fallback. Plan B
(Mainline DHT / pkarr) has a defined entry point (2.5) and explicit switch triggers (2.6).

### 2.2 Public network: provider records under a well-known key

- Nodes reachable from the Internet call `ADD_PROVIDER` for one well-known key, the 34-byte SHA-256 multihash of
  `pigeon.rendezvous.public.v1`, and republish within the 48 h record validity.
- A provider record carries only addresses. A reader dials each provider and trusts the **PeerId authenticated by
  Noise** and the **signed peer record of Identify**; the S8 run showed the dial-by-PeerId chain works. The spec's
  "signed record" is thus carried by Identify, not stored in the DHT.
- The set of providers is capped and probed under a policy against junk providers (PS-898 sets the values inside the
  requirements of O4, 2.4; not invented here). That anyone can enumerate public nodes is accepted by spec §9 (they are public by definition).
- Because of S8-4, only nodes with public addresses are listed, which is the intended population.

### 2.3 Private networks: a sealed IPNS record (Accepted construction, PS-188)

- **Names:** for each epoch and each of K slots, an Ed25519 name key derived from the network key (2.3.3); the name
  `/ipns/<hash of the public key>` changes every epoch and whenever the network key rotates. Without the network key a
  name cannot be tied to a network, to another epoch or to another slot.
- **Value:** the node's signed envelope `{node_key, issued_at, ttl, addresses, capabilities, client_addresses}`
  (2.3.5 and 2.3.1), signed by the node's per-network key and bound to the name and the IPNS sequence number, padded
  to a fixed size and sealed with AES-256-GCM under a per-epoch key from the network key, with a hedged nonce and an
  AAD that binds the format version, the name and the sequence number (2.3.4). It travels inside a V2-only IPNS
  record of at most 4 290 bytes, below the 10 240 bytes of S8-5. DHT servers see a fixed-size opaque value, not the
  member's IP.
- **Readers** read the K names of the current epoch (and of the previous one just after a boundary) and use a record
  only after every check of 2.3.7. Only holders of the network key can derive the names.
- **Plaintext provider records are not used for private networks.** They need the user's *written* acceptance of S8-7;
  none exists.
- This is an own construction (spec §9: name derivation, slot and epoch scheme, seal, envelope, publish and
  sequence-number rules, read order, rotation). The security-lead reviewed it in PS-188 (this section). Product code
  goes through `crates/crypto` (derivations, seal and open, envelope signature) and `pigeon-proto` (encodings and the
  envelope domain); the spike's encoders are hand-rolled and spike-only and are not reused.
- **Labels.** The spike's labels `pigeon.rendezvous.v1/name/` followed by the slot (name key) and
  `pigeon.rendezvous.v1.enc` (AEAD key) do not fit the label form of spec §3.13.10 (a `/` inside the purpose,
  the version not last), and R3, R5 and R6 change their inputs. They are replaced by four registered HKDF infos and
  one signing domain (spec §3.13.10 [A19]): `pigeon.rendezvous.name-key.v1`, `pigeon.rendezvous.seal-key.v1`,
  `pigeon.rendezvous.nonce-key.v1`, `pigeon.random.rendezvous-nonce.v1` and `pigeon.rendezvous-envelope.v1`. The
  bare label `pigeon.rendezvous.v1` was the info string of the DHT key of the rejected design (S8-2, alternative 1)
  and has no role. The spike's known-answer values (`c6d8367b…3bd07808`, `72086a88…dd0e9609`) are spike values,
  not product vectors; the product vectors, including the name key, are in 2.3.11.
- **Reading map.** 2.3.1 the `capabilities` and `client_addresses` fields; 2.3.2 how a client learns client
  addresses (Proposed); 2.3.3 key schedule, epochs and names; 2.3.4 seal; 2.3.5 envelope signature and the remaining
  fields; 2.3.6 publishing; 2.3.7 reading and the typed error; 2.3.8 network key rotation; 2.3.9 who publishes from
  where (O2) and the insider (O3); 2.3.10 what each actor sees, and costs; 2.3.11 tests and vectors; 2.3.12 the
  security checklist.

**Blockers R1 to R7 of the first security review, and where each is resolved.**

| # | Blocker | Resolution |
|---|---|---|
| R1 | AEAD nonce: every member seals under the same shared key, so a random nonce needs a bound on the number of seals per key (and a rotation), or a construction that does not reuse a nonce across members | 2.3.4: a new seal key every epoch and with every network key; a seal budget per node and epoch, so at most (publishing members) x `S_max` seals per key; a nonce hedged per ADR 0013 §3.2 (row 25), uniform with a working generator and bound to plaintext and AAD without one, so two members with the same broken generator never reuse a nonce on different inputs |
| R2 | Sequence-number freeze: any member can publish a slot with `seq = u64::MAX`, which locks it for everybody; names must rotate by epoch (see R3) so a locked slot expires | 2.3.3 and 2.3.6: names rotate every epoch, so a frozen slot is free again at the next one; honest sequence numbers have a bounded range, a slot above it counts as frozen and writers move to another slot; the insider who repeats it every epoch is O3 (2.3.9) |
| R3 | Linkage: a fixed name per slot lets observers link a network's records over time; the names rotate by epoch | 2.3.3: one name per (network key, epoch, slot), unlinkable without the key; 2.3.9: a fresh Amino identity per session; the value has a fixed size (2.3.4); the residual (the IP) is in 2.3.10 |
| R4 | Inner envelope checks: the signed envelope inside the sealed value is checked (fields, freshness, signature) before any of its content is used. The field rules for `capabilities` and `client_addresses` are proposed in 2.3.1; PS-188 adds the rules for the other fields | 2.3.5: signer, domain, binding and the rules for `node_key`, `issued_at`, `ttl` and `addresses`; 2.3.7: the complete order of checks with one typed error; 2.3.11: one negative test per variant |
| R5 | The slot encoding in the name derivation is fixed-width (the spike uses a 2-byte big-endian slot; the product width is decided by PS-188) | 2.3.3: slot u16 BE and epoch u64 BE after a `0x00` that ends the label |
| R6 | The salt of the derivations: a defined, fixed-width salt where the spike uses none; the exact requirement is stated by PS-188 | 2.3.3: one HKDF-Extract with the salt "not provided" of RFC 5869, written out as 32 zero bytes, and why no other salt adds anything |
| R7 | Names derived from an old PSK are retired when the key rotates | 2.3.8: old keys dropped and old names neither read nor written from the moment a node applies the rotation; what an expelled node and a stale node still see |

### 2.3.1 Envelope fields: `capabilities` and the client-facing address (decided, PS-188)

For ADR 0015 §2.8.3, §2.8.7 and O7. **Every value of this subsection is decided** (O7, 2.4): by the security-lead,
confirmed by the technical director on 2026-11-01 (registered as row V19 in spec §3.12.2). Nothing here is implemented; the
spike's plaintext is opaque and has no envelope encoder. It applies to the sealed record of a private network only. The public network
has no envelope (2.2): there the protocols a node serves are the list of Identify.

**Format version.** The spike's sealed blob (`spikes/s8/src/record.rs`, `BLOB_VERSION = 1`) is
`version(1) || nonce(12) || ciphertext || tag(16)` with the version inside the AAD; its inner envelope has no
encoding or version of its own. The **blob version byte is the only version**: it selects the whole format, inner
envelope included, and stays in the AAD. This subsection is part of blob version 1. Nothing is published, so adding
the two fields now breaks no reader. After the first release, **any new, removed or re-defined envelope field needs a
new blob version**, and a reader refuses a version it does not know (`EnvelopeError::UnknownFormatVersion`); it never
guesses. The version byte is the first byte of the sealed value, of the AAD and of the signed message (2.3.4, 2.3.5),
so it is authenticated twice and a reader learns it before any AEAD work.

**`capabilities`: what a node serves.**

| Rule | Value (decided, PS-188) |
|---|---|
| Meaning | The libp2p protocol ids the node serves to the network's members and clients, as in Identify. A node with the call-signal service on lists `/pigeon/signal/0` (ADR 0015 §2.8.3). The list is a **hint to pick whom to dial**: Identify, after the gate, confirms or corrects it, and a correction wins |
| Entries | At most **16** per record; each at most **64 bytes**; at least 2 bytes |
| Alphabet | Starts with `/`; every byte is printable ASCII (0x21 to 0x7E). ASCII is a subset of UTF-8, so the field is valid UTF-8 by construction. libp2p allows any UTF-8 in a protocol id; this ADR is stricter on purpose, because one value must have one byte string (the record is signed, and Unicode has several encodings of the same text) |
| Order | **Strictly ascending**, comparing the bytes lexicographically (shorter first when one is a prefix of the other). Strictly ascending is "sorted and without duplicates" in one rule: one set has exactly one list |
| Empty list | **Allowed.** It means "serves nothing beyond membership". A record with no `capabilities` is not an error |
| Unknown ids | **Accepted and ignored.** A new service must not make old nodes refuse the record. Unknown ids count against the 16 and 64 limits like any other |
| Encoding | One byte for the count, then each entry as one byte of length and its bytes. No varints (a varint has non-minimal forms). The count and each length are checked against the caps **before** anything is allocated or copied |

Space: at most `1 + 16 x (1 + 64)` = **1 041 bytes**, a tenth of the 10 240 bytes of the IPNS record (S8-5).

**`client_addresses`: which address is client-facing (answer to ADR 0015 O7).** Options: (a) a flag on each entry of
`addresses`; (b) a separate field. **Decided: (b), a separate field `client_addresses`.** Reasons: `addresses` keeps
its meaning and its encoding (members only, behind `pnet` and the membership gate, ADR 0003 §3.1), so a flag cannot
be forgotten or misread by code that only wants member addresses; the client endpoint is its own listener with its
own `(protocol, port)` in the port registry (ADR 0003 §3.2) and, as ADR 0003 §3.7 and ADR 0018 leave open, may
show another identity than `peer_id`, so an entry has to carry its own `/p2p/<peer id>` component; and a separate list
can be checked as a whole (disjoint from `addresses`, one canonical order) without a per-entry rule.

| Rule | Value (decided, PS-188) |
|---|---|
| Meaning | The addresses a client, which is not a member and never holds the `pnet` key (ADR 0003 §3.1, §3.7), can dial: the client endpoint, QUIC for a native client, WebRTC-direct for a browser (with its `certhash`). Empty when the node does not run the client endpoint |
| Entries | At most **8** per record; each at most **128 bytes**, as the binary multiaddr. The longest entry of the product profile below is **101 bytes**: IPv6 literal 17 + `udp` 4 + `webrtc-direct` 2 + exactly one `certhash` 37 (2 code, 1 length, 34 for a SHA-256 multihash) + `/p2p` 41 (2 code, 1 length, 38 for the identity multihash of an Ed25519 key). The QUIC-v1 form with IPv6 is 64 bytes. 128 is kept as a rounded pre-parse bound above 101 (a one-byte length could reach 255); anything that fits the bound but not the profile is refused by the shape rule. The pinning test uses the 101-byte case (accepted) and a 129-byte entry (refused) |
| Shape (the product profile) | **Exactly one of two forms, nothing else:** `/ip4/<a>/udp/<port>/quic-v1/p2p/<id>` or `/ip6/<a>/udp/<port>/quic-v1/p2p/<id>`, and the same with `/webrtc-direct/certhash/<h>` between the port and `/p2p/` (exactly one `certhash`: ADR 0003 §3.7 persists one certificate; a rotation with two is not in v1). `<port>` is not 0. `<id>` is the identity multihash of an Ed25519 key (a SHA-256 multihash or another key type is refused). Only these protocol codes are known; any other component, a DNS name, `/p2p-circuit` (bulk data never goes through the circuit relay: spec §4.3, "The circuit relay only carries signalling. Never bulk data") and TCP are refused. ADR 0009 §2.2 only lists the client transports; the shape rule is set here |
| Canonical bytes | Each entry must **decode and re-encode to the identical bytes**: minimal varints for protocol codes and lengths, the fixed component order above, big-endian port, the address bytes at their fixed width. The reader decodes with a strict parser, re-encodes, and compares with the received bytes; a difference is refused |
| Address class | Refused in `client_addresses`: port 0, unspecified (`0.0.0.0`, `::`), loopback, multicast, IPv4 broadcast, link-local (`169.254.0.0/16`, `fe80::/10`; a multiaddr carries no zone) and IPv4-mapped IPv6 (`::ffff:a.b.c.d`; write the IPv4 form). These are never reachable by another machine, or they redirect the dial. **Private ranges (RFC 1918, ULA) stay allowed**, because a private network can be LAN-only; so no policy flag is needed. `addresses` uses the same class rule (2.3.5) |
| Disjoint | No entry of `client_addresses` may equal an entry of `addresses`. The comparison is on the **canonical form with the `/p2p` component stripped on both sides** (the reader strips it and canonicalises each `addresses` entry in memory for this comparison only; an `addresses` entry that does not parse cannot match; its own rules are in 2.3.5). A TCP+`pnet` or gated-QUIC member address is useless to a client and a client that dialled it would only show its IP to the gate. The port registry (ADR 0003 §3.2) already forbids one `(protocol, port)` for two instances, so an equal endpoint is the same listener |
| Order and encoding | As `capabilities`: strictly ascending bytewise on the canonical bytes, count as one byte, each entry as one byte of length, no varints in the list framing |
| Empty list | **Allowed.** The node is a member but cannot be reached by a client |

Space: at most `1 + 8 x (1 + 128)` = **1 033 bytes**. With `capabilities` that is 2 074 bytes. 2.3.5 fixes the cap of
`addresses` and the total size: every field of blob version 1 at its cap is 2 447 bytes, an envelope is at most 4 094
bytes, the sealed value is exactly 4 125 bytes and the IPNS record at most 4 290 bytes, below the 10 240 of S8-5.

**What a reader acting for a client does with a record.** A client cannot open the record itself, so the reader is
the member gateway of 2.3.2 (O6; proposed, needs decision). It uses `client_addresses` and ignores `addresses`.
A record with an empty `client_addresses` is **skipped for client use**: the reader never falls back to
`addresses`, never guesses a port and never rewrites an address. A node that lists `/pigeon/signal/0` but has no
`client_addresses` is not a signal node for clients (ADR 0015 §2.8.3, reachability). If no record has a client-facing address, the client's layer is
empty and goes on with the other layers of spec §4.3.1 (peer cache, invitation addresses). This does not make the
list of `capabilities` depend on `client_addresses`; the reader combines them.

**Checks in R4.** The complete order of checks, from the IPNS record to the membership of the signer, is in 2.3.7.
The sealed value has exactly one length (2.3.4), so its size variant is `SealedValueWrongSize`. The reader uses no field
until every check has passed, and `EnvelopeError` carries no content of the record.

**Canonical form: one encoding per value.** Because the record is signed, the signature is verified over the received
bytes and never over a re-encoding; the canonical-form checks (step 11 of 2.3.7) then guarantee that the received bytes are the only
encoding of the decoded value: for `capabilities`, fixed-width counts and lengths, strict order, ASCII only; for
`client_addresses`, the strict shape plus the decode-and-re-encode comparison per entry (a binary multiaddr alone
has several encodings: non-minimal varints, identity or SHA-256 multihash in `/p2p`, extra or reordered `certhash`),
and no trailing bytes. A
reader never "fixes" a list by sorting or de-duplicating it: it refuses it. A writer builds the list from a set, so
it is sorted and unique by construction. Each variant has a negative test (list in 2.3.11: mutate one byte class,
expect that variant); a signed envelope whose list is out of order must be refused although its signature is
valid. Two negative tests are required by name: an entry with a non-minimal varint (for example the `udp` code
written with a redundant continuation byte) gives `ClientAddressNotCanonical`, and the same address listed twice in
two byte forms never reaches the sort check as two entries.

### 2.3.2 Who reads the record for a client (answers O6; proposed, needs decision)

A client is not a network member and never holds the `pnet` key (ADR 0003 §3.1, §3.7; ADR 0018 §1),
so it cannot derive the AEAD key and **cannot open the sealed record**. Spec §4.3.1 item 4 says of the record: "Only
members can find and read it, and their nodes cannot be enumerated from outside the network by reading the records".
That property is about reading the records, which stays true; a gateway answer is **another way to enumerate** that the
sentence does not cover, so it is the user's decision (below), not something the spec text already allows. The client's
need is small: for a given signal key, the client endpoints of the nearest nodes that serve `/pigeon/signal/0` (ADR 0015
§2.3, §2.8.2). Four ways to give it that:

| | 1. Member gateway resolves (recommended) | 2. Invitation and peer cache | 3. Gateway forwards the signals | 4. Recipient names its nodes |
|---|---|---|---|---|
| How | The gateway the client already talks to reads the slots as a member and answers one new client-protocol request: given the derived key, return up to a few `client_addresses` entries of the nearest records whose `capabilities` list the service. Nothing else of the record leaves the gateway | Invitation (spec §4.3.1 item 2) and the client's peer cache carry client endpoints of a few nodes | The client sends `Send` and `Listen` to its gateway, which sends them to the nearest signal nodes over the member network and relays the answers | The recipient picks nodes it reached and tells each contact, inside the E2EE session, with the `signal_id` (ADR 0015 O1) |
| A non-member learns | For each query, the client endpoint (IP, port, `PeerId`, `certhash`) of a few members, and that these IPs are in **this** network. By repeating queries with other keys, a non-member who reaches any gateway can list every member that runs a client endpoint. A port scan finds a Pigeon listener but not its network | Only what the inviter chose to list; no new exposure | Nothing new: the client sees only its gateway | Nothing, unless a contact is not trusted (then the named nodes) |
| A malicious gateway can | **Deny** calls (empty list, dead nodes): no new power, it already sees the client's IP and mailbox traffic and can drop all of it. **Observe, which is new power:** it chooses which nodes receive the client's `Listen` and `Send`, so it can return itself or colluding members (any member can be one) for a `signal_id` of its choice. Those nodes see `signal_id`, the IP, the `PeerId` and the timing (ADR 0015 §2.5), and with both parties behind gateways of one attacker they see the call pattern. Today the gateway sees only the derived key, never `signal_id`. The client cannot check the answer: it holds no trust root for members, and a member can sign any record (O3) | The inviter is checked by the signature on the invitation; a gateway cannot change the list | Drop, delay, or read the metadata of every signal (`signal_id`, time); the payload stays E2EE. Same power as for mailboxes | Not involved in choosing |
| Cost | One request type, a read the gateway already does to know its members, one cached answer per key. The client connects to up to 5 nodes with a fresh key each (ADR 0018); in a browser each is a WebRTC-direct connection (measure in the calls spike, ADR 0015 O2) | Nothing new to build, but the list is small and stale: nodes leave, addresses change | Amends ADR 0015 §2.2 ("no node-to-node forwarding") and its alternative 5.3; signal nodes see the gateway's IP, so every client of a gateway shares one source prefix in the per-prefix limits (the problem ADR 0014 O1 already names); the gateway holds one long poll per listening client | Every change of node needs a message to every contact; a stale list means a missed ring (ADR 0015 §2.7) |
| Fits "the 3 closest" (ADR 0015 §2.3, §2.8.2) | **Yes, as far as the gateway can read.** The gateway orders the records it has read; a slot holds one record, so the order is complete only as far as K slots, the per-member slot choice and the insider overwrite allow (O1, O3). Sender and recipient get the same nearest nodes while their gateways have the same view | **No.** A client with a few nodes cannot compute the closest among all members; sender and recipient hold different lists and rings are missed | Yes (the gateway computes it), but the client never sees the list | Replaces the rule: no closest-node set at all |

**Recommended: 1, bounded as follows (all proposed, needs decision).** It is the only one that keeps ADR 0015's rule and
its client-side send as they are. Item 2 stays what it is, the way a client finds its **first** gateway (spec §4.3.1
items 1 and 2); it cannot give the nearest set. Item 3 has the least exposure **for non-members** and one connection per client, which suits
a browser, but the gateway then learns `signal_id` itself (not only the derived key), the ring times and which client
listens, which is more than item 1 gives it. It is the alternative to take if the user refuses the exposure of item 1 or the calls spike shows that
several connections from a browser cost too much; it needs ADR 0015 §2.2 and §5.3 amended and is a separate card. Item 4
is a different design of ADR 0015 §2.3 and is not proposed here.

- **What the gateway returns.** Only `client_addresses` entries, filtered by the gateway itself: it drops a record whose
  `capabilities` lack `/pigeon/signal/0` or whose `client_addresses` is empty (2.3.1), so the client learns
  `capabilities` only as "in the list". At most **8** entries per answer (proposed; `signal_nodes + signal_slack` is 5,
  and the rest cover a node found absent at negotiation, ADR 0015 §2.8.2). Never `addresses`, never `issued_at`, never
  a record that failed the R4 checks.
- **What it is allowed to answer, and why a per-request limit is not enough.** The attacker chooses the key and the
  answer is the 8 nearest, so enumeration is cheap. A walk that always asks just past the last answer needs about N/8 to
  N/4 queries for N members; random keys (author's simulation, uniform ids, 8 nearest) took about 59 queries for N = 100
  and about 1 200 for N = 1 000, the same order as (N/8)·H_N (about 65 and 940); estimates, not measurements of a product. A per-prefix limit does not stop this: prefixes are scarcer but not
  unforgeable (ADR 0018 §3.2), and an IPv6 attacker has many. Without (a) below, enumeration of a network of hundreds of
  members costs hundreds of requests. Proposed set (needs decision):
  (a) bind the query budget to the **admitted account** when the network's policy requires an invitation (spec §4.6),
  not to the prefix; (b) a gateway-wide budget of **distinct `client_addresses` disclosed per window to callers that are
  not admitted**, after which the gateway answers only from the set it has already disclosed; (c) a cap on distinct
  derived keys per connection and per prefix per day. The values are for the implementing card. Whether (a) applies, that
  is, whether only admitted accounts are answered, is **part of the user decision** below.
- **What the client does with the answer (it is untrusted).** It re-applies the shape rule and the address class of
  2.3.1 to every returned entry (product shape, canonical bytes, refused classes, not relayed), refuses an answer with
  more than 8 entries, and refuses an entry whose `/p2p` id is not the Ed25519 identity form. **Residual:** private
  ranges stay allowed in 2.3.1 (a private network can be LAN-only), so a lying gateway can still make the client dial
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

- **Needs user decision (it changes what a client, and so what anyone who can connect, sees):** that a gateway in a
  private network tells its clients the client endpoints of other members; and whether it tells only admitted accounts,
  with the query budget bound to the account (a).
  Proposed sentences for spec §4.8 (not edited here): *Gateway of a private network: also learns the derived key of
  every signal-node query; it tells the client, for that key, the client endpoint (address, `PeerId`) of up to 8 members
  that serve signalling. A non-member who is served this learns that those IPs are in the network.*
- **Same question in the public network.** The client swarm runs no Kademlia and no Identify (ADR 0018 §1.1), so the
  lookup of ADR 0015 §2.8.4 cannot be run by the client either; the gateway would run it. Out of this card; recorded as a
  follow-up in ADR 0015 O6.

### 2.3.3 Key schedule, epochs and names (R3, R5, R6)

Input: `psk`, the network's current `pnet` key (ADR 0003 §3.1; spec §4.6 delivers and rotates it), 32 bytes: the
fixed length of a libp2p `pnet` pre-shared key. The construction assumes a uniform 256-bit key. Its generation is designed by the governance card (PS-042), not here; the
requirement on it: 32 bytes from the OS generator through the aborting draw path (ADR 0013 §3.1 and §3.6), with its
own row in the ADR 0013 inventory.

```
PRK            = HKDF-Extract(salt = none, IKM = psk)           RFC 5869, SHA-256; "none" = 32 zero bytes (RFC 5869 §2.2)
e              = floor(unix_time / E)                          u64; E = epoch length in seconds (O1)
name_seed(e,s) = HKDF-Expand(PRK, "pigeon.rendezvous.name-key.v1"  || 0x00 || u64 BE e || u16 BE s, 32)
seal_key(e)    = HKDF-Expand(PRK, "pigeon.rendezvous.seal-key.v1"  || 0x00 || u64 BE e, 32)
nonce_key(e)   = HKDF-Expand(PRK, "pigeon.rendezvous.nonce-key.v1" || 0x00 || u64 BE e, 32)
N(e,s)         = Ed25519 public key of the secret key name_seed(e,s) (RFC 8032 §5.1.5), 32 bytes
IPNS name      = 0x00 0x24 0x08 0x01 0x12 0x20 || N(e,s)        identity multihash of the libp2p key encoding, 38 bytes
DHT key        = "/ipns/" || IPNS name
start(e) = e x E, end(e) = (e + 1) x E;   s in [0, K), K <= 65 536 (O1)
```

- **R5, fixed width.** The slot is a u16 BE and the epoch a u64 BE, after a `0x00` that ends the label (no
  registered label contains `0x00`, ADR 0013 §3.2): each `(label, e, s)` has exactly one `info`, and no `info` of one
  label is a prefix of an `info` of another. The spike's 2-byte slot width is kept; 65 536 slots is far more than a
  reader can afford to read (2.3.10).
- **R6, the salt.** The salt is "not provided" in RFC 5869 terms, written out as 32 zero bytes
  (`Hkdf::<Sha256>::new(None, psk)`), the same choice and reason as spec §3.13.2: the IKM is a uniform 256-bit key, for
  which RFC 5869 §3.1 makes the salt optional; a constant salt adds nothing that `info` does not already separate; a
  random salt would have to travel with the key and would break "every member derives the same names from the key
  alone". It is one fixed value of one fixed width, in the vectors (2.3.11). There is one Extract per network key;
  every key of the record is an Expand of that PRK under its own registered label (spec §3.13.10 [A19]).
- **R3, linkage.** A name lives for one epoch and one key generation. Without `psk`, names of two epochs, two slots or
  two networks are independent pseudorandom Ed25519 keys (HKDF-Expand is a PRF of `PRK`), so a DHT server cannot tie a
  name to its network or to the names of another epoch. What still links them is the IP that publishes and reads
  (2.3.9, 2.3.10).
- **One key, one purpose.** A name key signs IPNS records of its name only; the seal key only seals; the nonce key is
  only the hedge secret of the nonce. Each is made on demand from `PRK` and dropped after use (2.3.12).
- **Epoch values (O1).** `E` bounds how long one name can be linked and how long a frozen slot stays frozen.
  `W` (the boundary window) covers clock skew and the hand-over between epochs. Constraints: `W` is at least the
  node's maximum clock skew (spec §3.6.4, default 5 minutes) and `2 x W <= E`. Recommended (needs decision, O1):
  `E` = 24 h aligned to UTC days (`e` = the day number), `W` = 1 h.

### 2.3.4 Seal (R1)

```
P      = u16 BE len(envelope) || envelope || 0x00 bytes       exactly 4 096 bytes; 1 <= len(envelope) <= 4 094
AAD    = u8 0x01 (blob version) || N(e,s) (32) || u64 BE seq    41 bytes
R      = 32 fresh bytes from the aborting OS draw path (ADR 0013 §3.6; an all-zero R aborts, §3.7)
nonce  = HKDF-Expand(HKDF-Extract(salt = R, IKM = nonce_key(e) || P),
                     "pigeon.random.rendezvous-nonce.v1" || 0x00 || u16 BE 41 || AAD, 12)    ADR 0013 §3.2, row 25
C || T = AES-256-GCM(key = seal_key(e), nonce, plaintext = P, AAD)                          4 096 + 16 bytes
V      = 0x01 || nonce (12) || C || T                            the IPNS Value: exactly 4 125 bytes
```

- **Seal bound and rotation (R1).** The seal key changes every epoch and with every network key. A node seals only
  when the content or the sequence number of its record changes (a new epoch, an address change, a lost slot), at
  most `S_max` times per epoch (O1; recommended 64), and a refresh re-puts the same bytes without sealing again
  (2.3.6). One key therefore sees at most `q = (publishing members) x S_max` seals. With uniform 96-bit nonces the
  chance that two of them share a nonce is at most `q^2 / 2^97`: below 2^-53 for 65 536 publishing members at
  `S_max = 64` (`q = 2^22`). The limit of NIST SP 800-38D §8.3 for random nonces, 2^32 seals per key, would need
  2^26 publishing members at that budget.
- **No nonce reuse across members.** Every member seals under the same key, so the nonce is hedged: with a working
  generator it is a uniform 96-bit value; with a constant or repeated `R` (the same broken generator on two members,
  a cloned virtual machine) it is a function of (nonce key, plaintext, AAD), so two seals can share a nonce only if
  they seal the same plaintext under the same AAD, which leaks nothing (ADR 0013 §3.2, "Nonces are bound to what
  they protect"). The hedge secret is the per-epoch nonce key, shared by the members: enough for a nonce, which must
  not repeat but need not be unpredictable (ADR 0013 row 25).
- **Fixed size.** Padding to 4 096 bytes hides from DHT servers how many addresses, capabilities and client
  addresses a node lists, and so whether the network has QUIC turned on (it adds addresses, spec §4.3.1 item 4) or the
  node runs a client endpoint. The padding bytes are zero and are checked; a value of any other length is refused
  before any AEAD work (2.3.7).
- **What the AAD binds.** The version byte (the whole format, 2.3.1), the name (network key, epoch and slot) and the
  IPNS sequence number, the same binding as the envelope signature (2.3.5). An outsider cannot move a value anyway
  (it cannot sign an IPNS record for the name); the AAD keeps a value from opening under any other name or seq.
- **The IPNS record.** V2 only: protobuf field 8 (`signatureV2`) and field 9 (`data`), no V1 field and no `pubKey`
  (the Ed25519 key is inside the name). `data` is DAG-CBOR with exactly the five keys `TTL`, `Value`, `Sequence`,
  `Validity`, `ValidityType`, in DAG-CBOR order, with minimal integers; `ValidityType` 0 (end of life);
  `Validity` = the RFC 3339 UTC time with nanoseconds (30 bytes) of `issued_at + ttl` of the envelope; `Value` = V;
  `TTL` is a cache hint the reader ignores (PS-900 sets it). The signature is the IPNS V2 signature by the name key
  over `"ipns-signature:" || data`. Largest possible record: **4 290 bytes** (`Sequence` and `TTL` at `u64::MAX`;
  vector in 2.3.11), 5 950 bytes below the 10 240 of S8-5.

### 2.3.5 The signed envelope: signer, domain, binding and fields (R4; PS-356 review items 6 and 7)

**Signer key source.** The node's **per-network libp2p identity key** (Ed25519): the key that authenticates its Noise
and TLS handshakes in that network and whose `PeerId` its membership certificate names (ADR 0003 §3.1 and §3.3 rule
6; persisted per network by PS-103). Never the public-instance key, an account key, a name key or the Amino session
key (2.3.9). The envelope carries the 32-byte public key `node_key`; the reader computes the `PeerId` as its identity
multihash, so an RSA or secp256k1 key, a SHA-256 `PeerId` or a second encoding of one key cannot appear.

**Signed message and binding.**

```
signed message = "pigeon.rendezvous-envelope.v1" || u8 0x01 (blob version) || N(e,s) (32) || u64 BE seq || body
envelope       = body || Ed25519 signature (64) over the signed message
```

The domain is registered in spec §3.13.10 [A19] (kind "signing domain (node network key)"): prefix-free against every
other Pigeon signing domain and against the messages libp2p signs with the same key (the Noise static-key payload, the
TLS certificate extension and the signed envelopes). `N(e,s)` is a PRF output of the network key, the epoch and the
slot, so it binds the **network** (its current key), the **name** and the epoch; `seq` binds the position in the
slot's history. An envelope that a member copies into another slot, epoch or network, or under another sequence
number, fails the signature: there is no replay into another slot. Re-putting the identical record is possible for
anyone who saw it and changes nothing (the servers keep the highest sequence number). The reader rebuilds the signed
message from the name it asked for, the `Sequence` of the IPNS record and the received body bytes; it never verifies a
re-encoding. Verification is `verify_strict` of `ed25519-dalek` 3.0.0 (it refuses small-order keys and `R` values
and a non-canonical `S`), not libp2p's `PublicKey::verify`, which is not strict.

**Body of blob version 1** (fields in this order; no varints in the framing):

| Field | Encoding | Rules (variant of 2.3.7 on refusal) |
|---|---|---|
| `node_key` | 32 bytes | A canonical Ed25519 point encoding (decoding then encoding gives the same bytes), not of small order (`NodeKeyNotCanonical`). Its `PeerId` must be in `M(net)` at the reader's log head (`SignerNotMember`) |
| `issued_at` | u64 BE, Unix seconds | `start(e) - W - skew <= issued_at` (`OutsideEpoch`); `issued_at <= now + skew` (`IssuedInFuture`) |
| `ttl` | u32 BE, seconds | `issued_at + ttl <= end(e) + W + skew` (`OutsideEpoch`; checked arithmetic, an overflow is `OutsideEpoch`); `now < issued_at + ttl` (`Expired`) |
| `addresses` | u8 count, 1 to **8**; each entry u8 length, 1 to **32**, then the binary multiaddr | **Shape: exactly one of** `/ip4/<a>/tcp/<port>`, `/ip6/<a>/tcp/<port>`, `/ip4/<a>/udp/<port>/quic-v1`, `/ip6/<a>/udp/<port>/quic-v1`, `<port>` not 0; no `/p2p` (the key is `node_key`), no DNS name, no other component. A `/p2p-circuit` component gives `AddressRelayed`, checked before the shape; anything else outside the shape, or bytes that differ after decoding and re-encoding (minimal varints, fixed order, big-endian port, fixed-width address), gives `AddressNotCanonical`; bytes that do not parse give `AddressMalformed`. **Address class:** the refusals of `client_addresses` in 2.3.1 (port 0, unspecified, loopback, multicast, IPv4 broadcast, link-local, IPv4-mapped IPv6) give `AddressNotRoutable`; private ranges stay allowed. **Order:** strictly ascending bytewise (`AddressesNotSorted`, `AddressesDuplicate`). Count 0 gives `NoMemberAddress`, more than 8 `TooManyAddresses`, an entry length of 0 `EmptyListEntry`, above 32 `AddressTooLong` |
| `capabilities` | 2.3.1 | 2.3.1 |
| `client_addresses` | 2.3.1 | 2.3.1; the `Disjoint` rule compares against `addresses` with the shape above |
| `signature` | 64 bytes | `BadSignature` |

`skew` is the node's maximum clock skew from its validated configuration (spec §3.6.4, default 5 minutes); `E` and
`W` are the O1 values of 2.3.3.

Reasons:

- **8 x 32 for `addresses`.** The longest entry of the shape is 23 bytes (`/ip6` 17, `/udp` 4, `/quic-v1` 2); the
  IPv4 TCP form is 8. Eight entries cover IPv4 and IPv6, TCP and QUIC, on two interfaces (LAN and public). 32 is a
  pre-parse bound above 23, as 128 is for `client_addresses`. Space: `1 + 8 x (1 + 32)` = 265 bytes.
- **No relayed member address in blob version 1.** A node with no direct address only reads (2.3.6); other members
  reach it on the connections it opens and through peer exchange (spec §4.3.1 item 5). Listing a relayed form needs
  a new blob version.
- **At least one address.** The record exists to be dialled by members.
- **QUIC entries when the reader's network has QUIC off** (log skew between nodes) are not refused; the dialer ignores
  them.
- **Total size.** Every field of blob version 1 at its cap: `32 + 8 + 4 + 265 + 1 041 + 1 033 + 64` = **2 447
  bytes**. The envelope cap is **4 094 bytes** (what the padded plaintext holds), which leaves 1 647 bytes for the
  fields that may still be added before blob version 1 is first released (PS-472 names capacity fields); after the
  first release a new field needs blob version 2 (2.3.1). The sealed value is exactly **4 125 bytes**, the IPNS record
  at most **4 290 bytes** (below the 10 240 bytes of S8-5).
- **Post-quantum note.** An attacker who can break Ed25519 can sign IPNS records for names it has seen, which is the
  insider's overwrite power (2.3.9), for one epoch at a time; it cannot seal without the network key, so readers
  refuse its values (`SealOpenFailed`). Spec §3.12.6 keeps this record classical.

### 2.3.6 Publishing (R2; O1)

1. **Who.** A node with at least one direct member address of the shape of 2.3.5. A node without one only reads.
2. **When.** Once per epoch, at a random time in the last `W` of the previous epoch (so readers find the new names at
   the boundary), or at once when it joins or starts in the middle of an epoch; again when its addresses change; and
   a refresh that re-puts the identical bytes every republish interval (O1; below the 48 h maximum record age of the
   Amino servers, S8 sources, and below `E`).
3. **Slot choice.** The node reads the K names of the target epoch and picks, uniformly at random, a **free** slot: no
   record; or a record that fails a check of 2.3.7; or a valid record whose signer is no longer in `M` or that has
   expired; or its own record. A slot with a valid, unexpired record of another current member is **not free**. A slot
   whose sequence number is above the honest maximum `H` (item 4) is **frozen** for this epoch. If no slot is free,
   the node does not publish; it stays reachable through the other layers of spec §4.3.1. After a put it reads the
   slot back; if another member's valid record holds it (two nodes chose it at once), it moves to another free slot,
   inside its seal budget. If the read-back shows neither its own record nor a valid record of another member (the
   servers refused the put as an `old record`, or a record that fails 2.3.7 with a sequence number between the
   writer's and `H` holds the slot), the slot is **blocked** for the epoch: the node picks another free slot inside
   `S_max` and counts the blocked slot for the detection of 2.3.9, like a frozen one.
4. **Sequence numbers.** `seq = max(previous seq of this node for this name + 1, milliseconds since start(e) - W)`.
   Writes for epoch `e` happen between `start(e) - W` and `end(e)`, so an honest `seq` is at most
   `H = (E + W + skew) x 1000 + S_max`. A reader refuses a record above `H` (`SequenceOutOfRange`) and a writer
   treats its slot as frozen. An honest node never raises `seq` to win a slot, so it can never freeze one.
5. **Seal budget.** At most `S_max` seals per node and epoch (O1). A node that reaches it stops publishing for the
   epoch.
6. **Validity.** The IPNS `Validity` is `issued_at + ttl`, and `issued_at + ttl <= end(e) + W`.
7. **Rotation.** 2.3.8.

**Server behaviour, reviewer-observed** (network-engineer, review of PS-188, 2026-10-24; not re-run by the author):
pinned Kubo 0.43.1 with go-libp2p-kad-dht v0.42.2 on an internal Docker network, a fresh `dhtclient` per
`routing put`, records built with the encoder of the ADR oracle (2.3.11). V2-only records of 4 286 and 4 290 bytes
were accepted. A higher `seq` replaced the stored record; a lower one was refused (`old record`); an identical re-put
was accepted. `seq = u64::MAX` on a fresh name was accepted, and afterwards every honest put to that name failed
(`selecting record: record is malformed`): the freeze of R2 is real, which is why names rotate per epoch. On a name
that already held a record, `seq >= 2^63` was refused and `2^63 - 1` accepted, so a freeze over an occupied slot uses
a value at most `2^63 - 1`; both are above `H` and both count as frozen. Only one server, so replication is still S8b
(O5).

### 2.3.7 Reading: order of checks and the typed error (R4)

**What is read.** The K names of the current epoch, and during the first `W` of an epoch also the K names of the
previous one; all names of one read go through one Amino session (2.3.9). Per name the reader evaluates at most `Q`
records received for it (O1; recommended 20, the bucket size of the Amino servers, S8 sources), and it may stop as
soon as it has enough usable peers for the bootstrap (PS-900).

**Order.** Each record goes through these checks in order. The first failure ends the record: it is skipped and
counted (one metric per variant; a log line names the variant and the slot index, never content or an address).
Nothing from the record is used before step 13 passes. Every failure is a variant of one typed error,
`EnvelopeError`, whose variants carry no field: no record content, no key.

| Step | Check | Variant(s) |
|---|---|---|
| 1 | The IPNS record is at most 4 290 bytes, the largest record of 2.3.4, before any parsing (Amino servers allow 10 240, S8-5; nothing larger than 4 290 is valid here) | `IpnsRecordTooLarge` |
| 2 | Strict IPNS parse: only fields 8 and 9, each exactly once, minimal varints, a 64-byte signature; `data` is DAG-CBOR with exactly the five keys of 2.3.4 in order, minimal integers, no duplicate key, `ValidityType` 0, a 30-byte RFC 3339 UTC `Validity`; nothing left over | `IpnsRecordNotCanonical` |
| 3 | The V2 signature over `"ipns-signature:" \|\| data` verifies under `N(e,s)`, the name the reader asked for (never a key taken from the record) | `IpnsSignatureInvalid` |
| 4 | `now` is before `Validity`; `Sequence <= H` (2.3.6) | `IpnsRecordExpired`, `SequenceOutOfRange` |
| 5 | `Value` is exactly 4 125 bytes; its first byte is a known blob version (1) | `SealedValueWrongSize`, `UnknownFormatVersion` |
| 6 | AES-256-GCM opens under `seal_key(e)` with the AAD of 2.3.4 | `SealOpenFailed` |
| 7 | Plaintext: the length prefix is 1 to 4 094 (0 gives `EnvelopeTruncated`: no envelope can be empty; above 4 094 `EnvelopeTooLarge`); every padding byte is zero | `EnvelopeTruncated`, `EnvelopeTooLarge`, `PaddingNotZero` |
| 8 | Envelope structure, before any allocation or copy: every count and length within its cap, no field cut short, no byte left after the signature. A zero-length entry of `addresses` or `client_addresses` gives `EmptyListEntry`; a capability of length 0 or 1 gives `CapabilityTooShort` (its minimum is 2, 2.3.1) | `EnvelopeTruncated`, `EmptyListEntry`, `NoMemberAddress`, `TooManyAddresses`, `AddressTooLong`, `TooManyCapabilities`, `CapabilityTooLong`, `CapabilityTooShort`, `TooManyClientAddresses`, `ClientAddressTooLong`, `TrailingBytes` |
| 9 | `node_key` is a canonical point, not of small order | `NodeKeyNotCanonical` |
| 10 | `verify_strict` of the signature over the signed message of 2.3.5 | `BadSignature` |
| 11 | Alphabet and canonical form, field by field: `addresses` (parses, not relayed, shape, identical re-encoding, class, strict order), then `capabilities` and `client_addresses` as in 2.3.1 (with `Disjoint` against `addresses`) | `AddressMalformed`, `AddressRelayed`, `AddressNotCanonical`, `AddressNotRoutable`, `AddressesNotSorted`, `AddressesDuplicate`, `CapabilityNotProtocolId`, `CapabilitiesNotSorted`, `CapabilitiesDuplicate`, `ClientAddressMalformed`, `ClientAddressRelayed`, `ClientAddressNotCanonical`, `ClientAddressNotRoutable`, `ClientAddressesNotSorted`, `ClientAddressesDuplicate`, `ClientAddressAlsoMember` |
| 12 | Epoch window first (it also excludes an overflow), then the future, then expiry (2.3.5) | `OutsideEpoch`, `IssuedInFuture`, `Expired` |
| 13 | The `PeerId` of `node_key` is in `M(net)` at the reader's log head (ADR 0003 §3.3) | `SignerNotMember` |

**After the checks.** When several valid records carry the same `node_key`, the reader keeps the one with the highest
(`issued_at`, `seq`). What it hands to the dialer is (`PeerId`, `addresses`, `capabilities`, `client_addresses`); the
dialer adds `/p2p` itself and dials only `PeerId`s in `M` (ADR 0003 §3.3 rule 4). Rendezvous records never add to `M`.

**Why this order.** Steps 1 to 5 cost no secret-key work, and someone without the network key reaches at most step 3
(one Ed25519 verification), because it cannot sign for `N(e,s)`. Steps 6 to 13 are reached only with a valid name
signature, that is by a member or by someone holding a leaked network key. The signature (step 10) is checked over
the received bytes, before the canonical-form checks (step 11), which then make those bytes the only encoding of the
decoded value (2.3.1); the PS-356 review found both orders safe.

### 2.3.8 Network key rotation: old names retired (R7)

When a node applies the governance operation that rotates the network key (spec §4.6), in the same step it:

1. drops `PRK` and every key derived from the old network key (zeroized), cancels every scheduled publish and refresh
   under them, and stops reading the names of the old key;
2. derives the new key schedule and publishes for the current epoch under the new names (2.3.6, a fresh slot choice);
3. never derives names from any key other than its current one, and keeps no list of old keys for rendezvous.

Old records are not overwritten (any holder of the old key could freeze them anyway). They are no longer refreshed and
disappear at their `Validity`, at most `end(e) + W`, and at the latest when the Amino servers drop them (48 h).

- **Expelled node** (it keeps the old key): it can read the old names and see the records of nodes that have not yet
  applied the rotation; once a node applies it, that node's next addresses are published only under the new key. The
  window is the time the rotation takes to reach each node. It can also write the old names, which only nodes still
  on the old key read.
- **Stale node** (it missed the rotation, ADR 0003 §3.4): it reads and writes the old names, where it finds only other
  stale nodes and possibly the expelled node, which its gate admits only while its log lacks the revocation.
  **Residual (low):** an expelled node can follow a stale node's address changes until the stale node recovers.
  Rendezvous adds no new connection path: the expelled node is already in the stale node's peer cache. Recovery is
  the one of ADR 0003 §3.4 (open point for the governance design, M3).

### 2.3.9 Who publishes and reads, from which identity (O2), and the insider (O3)

**O2, decided (security-lead).**

- A private network's names are published and read by a **dedicated libp2p swarm per private network and per
  session**. A session is one of: a publish (the read of the K names for the slot choice, the put and the read-back,
  all in the same session), a refresh (one re-put), or one read of an epoch's names. It has a **fresh random Ed25519
  key per session**, made in memory by the library and dropped with the swarm (ADR 0013 row 18; the key protects
  nothing, so it is not hedged). It is never the per-network key (ADR 0003 §3.1), never the public-instance key,
  never derived from any secret, and never shared by two networks or two sessions.
- The swarm runs Kademlia in **client mode** (never server mode, never announces the Kademlia protocol), has **no
  listen address**, no relay reservation, no mDNS, and pushes no address with Identify; if Identify runs, it sends no
  listen address and the library's default agent string, nothing that names Pigeon. It uses the embedded bootstrap
  list and the settings of 2.5. It is a separate swarm: no private-network behaviour, gate or handler is reachable
  through it.
- One session never reuses another session's swarm or key. This is by analogy with ADR 0018 §3.1 item 4 (one swarm per
  client connection, no redial; that ADR is Proposed). Its "one connection per node" does not carry over: an Amino
  session dials many servers under its one key, and what is bounded is the key's lifetime (one session), not the
  number of connections.
- **Why.** A stable Amino `PeerId` would let colluding servers link the K names of a network within an epoch and
  across epochs, the names of two networks of one node, and the node's public `PeerId`. A fresh key per session
  leaves the IP address as the only link.
- **Residual, accepted by spec §4.3.1 item 4 and §9** ("the DHT servers that store a slot see the IPs that publish and
  read it"): an operator holding servers near several names of one epoch sees the same IPs read all of them and learns
  that those IPs form one private network (not which one) for that epoch, and across epochs only through the IPs. A
  Pigeon value is also recognisable (a 4 125-byte opaque `Value`, not an IPFS path), so the operator learns that the
  IP uses some Pigeon private network, which the spec's caveat already states. Hiding the IP is not in v1 (spec
  §4.8). This decision exposes nothing beyond the spec's caveat, so it needs no user decision.

**O3, decided (security-lead): the insider residual is accepted with these mitigations.**

- **Still possible for a member:** overwrite or freeze any slot of any epoch (every member derives every name key),
  repeat it every epoch, and freeze names of coming epochs ahead of time (Amino keeps a record up to 48 h); so a
  persistent insider can disable the Amino layer of its network until it is expelled and the key rotated (PS-044, slice
  M3, Gate M3). It reads
  every record, by design (members find each other).
- **No longer possible:** copying another member's envelope into another slot, epoch or sequence number, or
  publishing an envelope in another node's name (2.3.5); a freeze that outlives its epoch without being repeated
  (2.3.3); making readers use the record of a non-member (`SignerNotMember`); disturbing the other layers of spec
  §4.3.1 (peer cache, invitations, mDNS, peer exchange).
- **Detection.** A node that finds every slot of its network frozen or failing for two consecutive epochs raises a
  network-health event for its owner (a metric and one log line with counts only; PS-900, slice M2.4). The IPNS signature is made with a
  shared key, so the event cannot name the member; an envelope that verifies does name its signer, which the owner can
  report to the administrators. The UI of that event is PS-1080 (slice M3; section 5).
- **Why nothing stronger.** A name key held by one member only would make names either unpredictable to readers
  (who derive names from the network key alone) or fixed (linkable), and Amino servers cannot check a membership
  certificate. Plan B (Mainline, BEP44) has the same shared-key property.

### 2.3.10 What each actor sees, before and after; costs

What each actor sees with 2.3.3 to 2.3.9. In the first draft of 2.3 the names were fixed per network key, the value
had a variable length, the publishing identity was open and R1 to R7 were open; the decision log has that history.
The client's view (2.3.2) does not change.

| Actor | After |
|---|---|
| DHT server that stores or routes a name | A name for one epoch; IPs and a random `PeerId` per session; sequence numbers within one epoch; a value of fixed length |
| Operator of servers near several names | Links names within one epoch through the IPs; across epochs only through the IPs |
| Outsider without the network key | As a DHT server; cannot write any name |
| Member (insider) | Reads everything; overwrites or freezes slots one epoch at a time, repeatably, until expelled; cannot copy or forge another node's envelope; records of non-members are skipped |
| Expelled node (old key) | Sees only nodes that have not yet applied the rotation; nothing new after that |
| Reader (member node) | Uses nothing before the 13 checks of 2.3.7 |
| Client | Cannot open records (2.3.2) |

**Costs** (formulas; `K`, `Q`, `S_max` and the intervals are O1 values):

- **Reader, per lookup:** `n = K x (1 or 2 epochs)` names; at most `n x Q` records evaluated. A record forged by
  someone without the network key costs at most a parse of 4 290 bytes and one Ed25519 verification (steps 1 to 3);
  a member's record at most two Ed25519 verifications, one AES-256-GCM open of 4 112 bytes and at most 32 multiaddr
  decodes (8 `addresses` and 8 `client_addresses` entries, each decoded once to check it and once more in canonical
  form for the `Disjoint` comparison). Bound per lookup: `2 x n x Q` verifications and `n x Q` opens. With the recommended K = 16, Q = 20 and
  two epochs: 640 records, at most 1 280 verifications and 640 opens. Bytes: at most `n x Q x 4 290`, about 137 KB
  when each of 32 names returns one record.
- **Publisher, per epoch:** one read of the K names (slot choice), one put of at most 4 290 bytes to the about 20
  closest servers (a full walk, p95 16.7 to 22.4 s, S8-6, in the background), at most `S_max` seals; a refresh
  re-puts the same bytes every republish interval.
- **Amino:** per network at most `K x 4 290` bytes per epoch, on about 20 servers each, two epochs alive at a
  boundary.

### 2.3.11 Tests and vectors (for PS-899 and PS-900)

**One negative test per `EnvelopeError` variant.** Each starts from a valid record built with real keys (the vector
below, or one the test builds; no fake crypto), changes one thing, re-signs and re-seals where needed so that only
the intended check fails, and asserts exactly that variant:

| Variant | Mutation |
|---|---|
| `IpnsRecordTooLarge` | a 4 291-byte record (the 4 290-byte record of the vectors passes step 1) |
| `IpnsRecordNotCanonical` | each of: an extra protobuf field (field 1), field 9 twice, a non-minimal length varint, two CBOR keys swapped, `Sequence` as a non-minimal integer, a duplicate CBOR key, `ValidityType` 1, one byte after `data`; each re-signed by the name key |
| `IpnsSignatureInvalid` | one bit of `data` flipped; a record signed by `N(e, s+1)` read under `N(e,s)` |
| `IpnsRecordExpired` | `Validity` equal to `now` |
| `SequenceOutOfRange` | `seq = H + 1` (and `H` passes); `seq = u64::MAX` |
| `SealedValueWrongSize` | 4 124 and 4 126 bytes |
| `UnknownFormatVersion` | first byte 0x02 |
| `SealOpenFailed` | one tag bit flipped; sealed under `seal_key(e+1)`; AAD with `seq + 1`; AAD with `N(e, s+1)` |
| `EnvelopeTooLarge` | length prefix 4 095 |
| `EnvelopeTruncated` (prefix) | length prefix 0 |
| `PaddingNotZero` | the last padding byte 0x01 |
| `EnvelopeTruncated` | an address count of 2 with one entry |
| `NoMemberAddress`, `TooManyAddresses`, `AddressTooLong` | 0 addresses; 9; one entry of 33 bytes (32 passes) |
| `TooManyCapabilities`, `CapabilityTooLong`, `CapabilityTooShort` | 17 entries; 65 bytes; 1 byte |
| `TooManyClientAddresses`, `ClientAddressTooLong` | 9 entries; 129 bytes (the 101-byte entry passes) |
| `TrailingBytes` | one byte after the signature inside the length prefix |
| `NodeKeyNotCanonical` | a small-order point; a non-canonical encoding (y at least p) |
| `BadSignature` | one bit of the body flipped; signed by another key; the envelope of slot `s` presented in slot `s+1` and under `seq + 1` (each sealed again under the matching AAD, so that only the signature fails) |
| `AddressMalformed`, `AddressRelayed`, `AddressNotCanonical` | a cut multiaddr; `/ip4/<a>/tcp/<p>/p2p/<id>/p2p-circuit` (reported before the shape); the `udp` code with a redundant continuation byte, a `/p2p` suffix, a `/dns4` name |
| `AddressNotRoutable` | each of port 0, `127.0.0.1`, `::`, `fe80::1`, `224.0.0.1`, `::ffff:203.0.113.7`; `10.0.0.1` passes |
| `AddressesNotSorted`, `AddressesDuplicate` | two entries swapped; one entry twice |
| `CapabilityNotProtocolId` | an entry without the leading `/` (`pigeon/signal/0`); an entry with a byte outside 0x21 to 0x7E (a space, 0x80) |
| `CapabilitiesNotSorted` | two entries swapped (`/b`, `/a`); a longer entry before its prefix (`/ab`, `/a`) |
| `CapabilitiesDuplicate` | the same entry twice in a row |
| `ClientAddressMalformed` | a cut multiaddr (the `/p2p` multihash shorter than its length byte) |
| `ClientAddressRelayed` | `/ip4/<a>/udp/<p>/quic-v1/p2p/<id>/p2p-circuit/p2p/<id2>` (reported before the shape) |
| `ClientAddressNotCanonical` | the two tests required by name in 2.3.1: the `udp` code written with a redundant continuation byte; the same address listed twice in two byte forms, which must fail here and never reach the sort check; also a SHA-256 `/p2p` multihash, two `certhash` components, a TCP form |
| `ClientAddressNotRoutable` | each of port 0, `0.0.0.0`, `127.0.0.1`, `::1`, `169.254.1.1`, `fe80::1`, `224.0.0.1`, `255.255.255.255`, `::ffff:203.0.113.7`; `192.168.1.10` and `fd00::1` pass |
| `ClientAddressesNotSorted` | two valid entries swapped |
| `ClientAddressesDuplicate` | one valid entry twice in the same byte form |
| `EmptyListEntry` | an `addresses` entry of length 0; a `client_addresses` entry of length 0 |
| `ClientAddressAlsoMember` | a client entry equal to a member entry once `/p2p` is stripped |
| `OutsideEpoch` | `issued_at = start(e) - W - skew - 1`; `issued_at + ttl = end(e) + W + skew + 1`; `issued_at = u64::MAX` |
| `IssuedInFuture` | `issued_at = now + skew + 1` |
| `Expired` | `now = issued_at + ttl` |
| `SignerNotMember` | a valid key that is not in `M`; the same key after its revocation enters the log |

Also required: (a) **order**, a record with two faults reports the earlier step (at least steps 5 and 6, 7 and 8,
10 and 11, 11 and 12); (b) **known answers**, the product code reproduces the vectors below, with a planted-change
control that fails; (c) **publisher**, it never overwrites a valid record of another member, follows the `seq` rule,
stops at `S_max`, and pads every combination of fields to the same length; (d) **rotation**, after a rotation no
request for an old name leaves the node; (e) **secret types**, the compile tests of 2.3.12.

**Vectors.** Inputs: `psk` = `0x07` repeated 32 times; epoch `e` = 20 750 (an example: the vectors take `e` as a
number and do not depend on `E`); node key seed `0x11` repeated 32 times; `R` = `0x42` repeated 32 times; `seq` =
7 200 000; `issued_at` = 1 792 803 600; `ttl` = 82 800; addresses `/ip4/203.0.113.7/tcp/4001` and
`/ip6/2001:db8::7/udp/4001/quic-v1`; capability `/pigeon/signal/0`; client address
`/ip4/203.0.113.7/udp/4002/quic-v1/p2p/<the node's PeerId>`; IPNS `TTL` 3 600 000 000 000 ns.

| Value | Hex |
|---|---|
| `PRK` | `6b1ed2c6952dc03e34eb9a8561d66c4d061e5feb759ce63e2799c1b64ab917ad` |
| `name_seed(e, 0)` | `f2371df9764c7ca5e2bf57aa9356b9e544faa2201ff97e98d0adc82641a3cd39` |
| `N(e, 0)` | `d9f903e6fd88d78a5862e7de8ee2b10a65ee47f8b55982bf42265f4cfb828299` |
| `N(e, 1)` | `d0f82ebb50a4ac32217e1488799e4c6897f8efd6ca0eefdf03ce8c00249b0eb5` |
| `N(e + 1, 0)` | `7db35151ddf881ce521c9febdc90deae17ae6e754ddcdad6ce74199b3f23ad28` |
| `N(e, 65 535)` | `d5b746f774b273e846f984bf1a80b28bbca29bece34b8ea823ba15f54feac79e` |
| `seal_key(e)` | `edd8e7e5c33debc22c1f4b1780d0739b36d90a6dac32f2353fbda73ebc64b001` |
| `seal_key(e + 1)` | `a800dbff0c70996fba46ef84f2184af5d9b14792146305828256829dd0da25e7` |
| `nonce_key(e)` | `36c0788a7699fda5c8d795b0f28c6d398d1f2b64b2e48cb53560c6fff0c4ad5f` |
| `node_key` | `d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737` |
| envelope signature (slot 0) | `87915e5cef735b75c183a3ed3820d4283ff16f1a08ae7dd826eedb67fba383ebf707ac4920f8c51637c0cd3143e179cf38287da6034fbe40ec571fcd18845303` |
| envelope | 214 bytes |
| nonce | `27842cf28b446cf05309a93c` |
| sealed value (4 125 bytes), SHA-256 | `c7f0441f745168e57e7181af6b7438ab46d5be8908e183c96f899da981908514` |
| GCM tag | `07bcecf7edfdf0e71568403aa793b2cb` |
| IPNS record (4 286 bytes), SHA-256 | `7a46cd4554b658f5a8b2ad704c67f350095fa9dc40105c54b5b1a5d307403534` |
| largest IPNS record | 4 290 bytes |

The full values (every `info`, routing key, the envelope bytes, the signed message, the AAD and the nonce `info`)
are printed by the generator (section 8). It uses `hkdf` 0.13.0, `sha2` 0.11.1, `ed25519-dalek` 3.0.0 and libsignal's
`signal-crypto` (the product AES-256-GCM); an independent oracle recomputes every value with Python's `hashlib` and
`hmac` and the host's OpenSSL 3.6.3 (HKDF, Ed25519, AES), with GHASH, the multiaddr and the CBOR bytes written from
their specifications: 40 of 40 values equal.

### 2.3.12 Security checklist of the construction

Custom constructions touched (spec §9): the name derivation (2.3.3), the seal (2.3.4), the envelope (2.3.5), the
publish and sequence rules (2.3.6), the read order (2.3.7) and the rotation (2.3.8). Against the spec: spec §4.3.1
item 4 asks for names derived from the network secret and rotating with it, a value encrypted with a key derived from
the same secret, at most 10 240 bytes, readable and findable only by members, and not enumerable by reading the
records; all hold. Two differences from the spec's wording: the labels (`HKDF(psk, "pigeon.rendezvous.v1/name/" +
slot)` becomes the registered labels with epoch and slot of 2.3.3) and the names also rotate per epoch; the spec text
to update is a follow-up (section 5).

| Item | Finding |
|---|---|
| DoS cost paid before rejection | Without the network key: one parse of at most 4 290 bytes and one Ed25519 verification per record. A member: at most two verifications, one AES-256-GCM open of 4 112 bytes and 32 multiaddr decodes per record. Bound per lookup in 2.3.10. Every count and length is checked before allocation; the fixed value length is checked before AEAD |
| Bypass paths | Other transports and relays: the record only lists addresses; every dial still goes through the gate (ADR 0003 §3.3 rule 4: only `PeerId`s in `M`; rendezvous never adds to `M`); no relayed member address (2.3.5). Clients: 2.3.2 (Proposed); a gateway applies these checks before it answers. Outbound side: the Amino session is a separate swarm without the per-network key, so an Amino peer reaches no private-network handler (2.3.9). Another backend (plan B, 2.5) runs the same checks |
| Revocation and expiry timing | A revoked member's records are skipped (`SignerNotMember`) from the moment the revocation is in the reader's log; key rotation in 2.3.8; a record ends at its `Validity`, at most `end(e) + W`, and Amino drops it after 48 h |
| Bootstrap and stale-state recovery | A new member derives the names from the key it receives with its certificate (spec §4.6); a node back after any absence computes the epoch from its clock; a clock wrong by more than `W + skew` reads the wrong epoch, finds nothing and falls back to the other layers (no security failure); a stale key: 2.3.8 |
| Secrets reaching env, disk or logs | `PRK`, the name keys, the seal and nonce keys and `R` are secret types in `crates/crypto`: zeroized on drop; no `Clone`, `Debug`, `Display`, `Serialize` or bytes getter; a compile-fail (`trybuild`) test bound to their field types, not a hand-written `ZeroizeOnDrop` marker. They are derived on demand and never stored: the network key is the only stored input, in `SQLCipher` with the governance state. `EnvelopeError` has no field; logs carry the variant and the slot index only, never an address. The Amino session key is never written |
| Canonical form of every hashed or signed input | HKDF `info` = label, `0x00`, fixed-width fields; the name is a fixed 38-byte multihash; IPNS `data` is strict DAG-CBOR, verified over the received bytes; the AAD is 41 fixed bytes; the nonce IKM (32 + 4 096) and `info` have fixed lengths; the signed message has a fixed-width prefix and a body whose canonical form is checked after the signature over the received bytes; `node_key` is a canonical point; every address re-encodes to the identical bytes |

### 2.4 Open points (neither the spec, the user nor a spike decided them) and their status

| # | Point | Where it is decided | Status (PS-188) |
|---|---|---|---|
| O1 | Number of slots K, the per-member slot choice, the republish interval and the sequence-number handling | the private rendezvous card (PS-900), with the security-lead | **Decided** in 2.3.3, 2.3.6 and 2.3.7: epochs, slot choice, the sequence-number rule and its bound `H`, the seal budget, the read set. **Values escalated (needs decision):** PS-900 proposes them and the security-lead reviews them there, inside the constraints given: `E` (recommended 24 h, UTC days), `W` (recommended 1 h; at least the clock skew, `2 x W <= E`), `K` (recommended 16), the republish interval (below `E` and 48 h; recommended at most `E / 4`), `S_max` (recommended 64), `Q` (recommended 20). None changes who sees what |
| O2 | **Which identity and which IP publishes a private network's record.** ADR 0003 §3.1: a private instance never joins Amino with its per-network PeerId. So the publish and the K reads must come from the node's public-network instance or from an Amino-only identity, and an Amino server then sees that IP reading and writing opaque names. S8 did not analyse this | security-lead review of 2.3 | **Decided** in 2.3.9: a dedicated Amino swarm per network and session, a fresh random key per session, client mode, no listen address; the IP stays visible, as the spec's caveat already says |
| O3 | Mitigation of the **insider overwrite**: every member derives the same signing keys, so any member can overwrite a slot or bump its sequence number. K slots and a later membership certificate (spec §4.6) limit it; they do not remove it | security-lead review of 2.3 | **Decided** in 2.3.9: the residual (overwrite and freeze one epoch at a time until expelled) is accepted with the mitigations listed there |
| O4 | Probing policy and caps for public providers (2.2) | PS-898 (the public provider record) and PS-030 (the peer cache) | **Escalated** to PS-898 and PS-030 (their owners), with these security requirements: a cap on providers taken per lookup; a provider becomes a peer only after a dial whose Noise-authenticated `PeerId` is the provider's and whose Identify signed peer record verifies; nothing enters the peer cache before such a connection; a private network never publishes provider records (2.3) |
| O5 | The public publication test (S8b): `ADD_PROVIDER` on a random key read from a second process at 0, 5 and 30 minutes; a sealed IPNS record under a throwaway name; how many of about 20 servers reject a custom-key `PUT_VALUE`. About 100 small RPCs to 20 to 40 servers whose operators see the testing host's IP. **Not run.** | the user | **Approved** by the user on 2026-10-30 with conditions (spec §1 decision log, "Public Amino test run approved with conditions"; card PS-108): after Gate M1, a random key (not the product multihash), test-only keys, no "pigeon" in Identify, agent or protocol strings, no republish, the shortest record validity and no private addresses; the egress (home IP or VPN) is asked of the user before the run. The sealed IPNS record is the record of this ADR (a throwaway network key, one epoch name, a 4 290-byte record) |
| O6 | **A client cannot open the sealed record.** The record is sealed under a key from the PSK, and a client never holds the PSK (ADR 0003 §3.1, §3.7). **Proposed answer in 2.3.2: a member gateway reads the slots and returns only the `client_addresses` of the nearest nodes that serve the signal service, over the client protocol.** It exposes those members' client endpoints, and their membership of this network, to every client the gateway answers, which the spec's "cannot be enumerated from outside the network by reading the records" (§4.3.1 item 4) does not cover, because this is a second way to enumerate; a lying gateway can also place observers next to a chosen `signal_id`; **needs user decision**, with the second decision of whether only admitted accounts are answered (the query budget bound to the account, 2.3.2). The invitation and the peer cache stay the way to find a first gateway but cannot give the nearest set; forwarding signals through the gateway is the fallback if the user refuses (2.3.2) | technical-director and security-lead, with ADR 0015's owner; the user for the exposure | **Open**: needs the user's decision (2.3.2 stays Proposed) |
| O7 | The values of 2.3.1 (16 x 64 for `capabilities`, 8 x 128 for `client_addresses`, the ASCII alphabet, the separate field instead of a flag, "no fallback to `addresses`", the blob version byte as the only version, the product shape, the refused address classes) | technical-director and security-lead (PS-188) | **Decided** by the security-lead in 2.3.1 and 2.3.5; **confirmed** by the technical director on 2026-11-01 (card PS-480, registered as row V19 in spec §3.12.2) |

### 2.5 Interface and settings for `crates/net`

- A `RendezvousBackend` trait with `publish` and `lookup`, so Mainline/pkarr can slot in. BEP44 mutable items
  (Ed25519-signed, no namespace validators, about 1 000 bytes of payload in pkarr) fit the sealed-record design
  directly; their latency was **not** measured.
- Embed the fallback bootstrap list (the 7 multiaddrs of S8-1, from boxo `autoconf/fallbacks.go` at v0.43.0), make it
  configurable, **never fetch an AutoConf URL**, and refresh the embedded list with each release.
- Kademlia: alpha 10, stop reads at the first valid result, publish in the background, tune the connection timeout
  (a 3 s timeout gave a moderate improvement in the first run), do not wait for a full `bootstrap()` (2 to 3 minutes
  with alpha 3; a cold lookup answers in under a second).
- Enable the libp2p `rsa` feature (S8-1). It pulls `ring` into the graph; the architecture guard of ADR 0004 must accept
  it for `crates/net` when PS-109 turns it on (to be confirmed then).
- Accept a `get_record` result only after verification (`Node::get_valid` in the spike): results can come from
  malicious peers. For a private network that verification is the whole order of 2.3.7; a second backend (plan B)
  runs the same checks on its own record format before any content is used.
- Set the Kademlia maximum packet size explicitly (not a library default), large enough for a 4 290-byte record and
  its framing, so a library upgrade cannot silently refuse or admit other sizes.
- Private-network names are published and read only by the per-session Amino swarm of 2.3.9, never by the public
  instance or by a private-network swarm.

### 2.6 Switch triggers for plan B

Switch to Mainline/pkarr, or add it as a second backend, if any of these holds: sealed IPNS records are not
replicated or served reliably on the real network (needs O5); the read p95 of our own records is above 10 s; the
slot-overwrite problem or the republish load is unacceptable; or option 2.3 fails the security review.

## 3. Consequences

Positive:
- The spec's privacy properties for private networks (encrypted record, not enumerable) are kept, on a mechanism
  Amino accepts.
- Names rotate every epoch: a one-time freeze heals at the next epoch, and outsiders cannot link a network's names
  across epochs; the value has a fixed size, so it does not tell how a node is configured (2.3.3, 2.3.4).
- No piece is ours and no piece is a single point of failure (spec §9): peer cache, invitations and mDNS come first.

Negative / accepted:
- The public record is unsigned in the DHT; trust comes from the connection. Junk providers need a cap and probing.
- K reads per private lookup instead of one; the republish load is ours; a full walk takes 16.7 to 22.4 s at p95 (S8-6), so
  publishing is a background task and never blocks.
- Any member can overwrite or freeze slots one epoch at a time until it is expelled (O3, 2.3.9); the IPs that
  publish and read stay visible to Amino servers (O2, 2.3.9).
- At most 4 290 bytes per private record, K names per epoch and a new publish every epoch (2.3.6, 2.3.10).
- `addresses` holds IP literals only and no relayed form (2.3.5): a network whose nodes are all behind NAT without a
  mapped port, or that depend on DNS names, gets nothing from this layer and relies on the other layers of spec
  §4.3.1 (peer cache, invitation addresses, mDNS, peer exchange).
- The Amino bootstrap list can go stale; it is refreshed per release.
- Without O5 nothing is known about replication, expiry or our own record's read latency on the real network.

## 4. Alternatives rejected

1. **The spec's original design** (signed or sealed value at a derived raw key with `PUT_VALUE`): rejected by
   go-libp2p-kad-dht servers (S8-2).
2. **Plaintext provider records for private networks:** S8-7; only with the user's written acceptance.
3. **Mainline/pkarr as the primary backend now:** its latency is unmeasured and Amino reads already pass; kept as plan B.
4. **A fetched AutoConf URL for the bootstrap list:** a URL in the code, forbidden by spec §4.3.1.
5. **Our own DHT or relay for rendezvous:** no URL and no node of our own may be required (spec §4.3.1).

## 5. Follow-ups

| Title | Owner | Points |
|---|---|---|
| S8b (PS-108): public publication test on Amino and the Mainline/pkarr equivalent (publish and read 20 times, p50 and p95); approved by the user with conditions on 2026-10-30 (O5) | network-engineer | 3 |
| PS-042 (inside it): the network key is 32 bytes from the aborting OS draw path, with a row in the ADR 0013 inventory; the rotation event drives 2.3.8 | node-engineer | inside PS-042 |
| PS-898 (inside it): register `pigeon.rendezvous.public.v1` (2.2) in spec §3.13.10 when it is written, with a kind for a whole hashed string or a renamed string and the matching spec edit | network-engineer | inside PS-898 |
| PS-899 (inside it): take the five [A19] strings off `DESIGNED_NOT_YET_IN_CODE` | crypto-engineer | inside PS-899 |
| PS-900 (inside it): an interop test against pinned Kubo (the reviewer-observed setup of 2.3.6) covering `seq` order (higher replaces, lower refused), an identical re-put, a 4 290-byte record and the `u64::MAX` freeze (every later honest put fails, the reader reports the slot frozen) | network-engineer | inside PS-900 |
| Fuzz targets for the read path of 2.3.7 (IPNS parse, plaintext and envelope parse, multiaddr canonical check), after PS-899 and PS-900 | security-lead | 2 |
| Network-health event when every slot of a network is frozen or failing for two epochs (2.3.9): owner-facing text and place in the node administration UI (PS-1080) | ux-designer with network-engineer | 1 |
| `RendezvousBackend` trait and the Kademlia packet size of 2.5 in `crates/net` | network-engineer | inside PS-900 |
| Kademlia settings of 2.5 and the `rsa` feature in `crates/net` | security-lead | inside PS-109 |
| Embedded bootstrap list of 2.5, configurable, refreshed per release | network-engineer | no host card yet |

**Spec text proposed here**, now the private-networks bullet of spec §4.3.1 item 4 (since 2026-11-01; the spec adds
the label list): *Private networks: a sealed IPNS record (ADR 0010 §2.3). For each epoch and slot a name key is derived from the
network secret (HKDF with the labels of ADR 0010 §2.3.3); the names change every epoch and whenever the key rotates.
The value is the node's record (its per-network key, addresses, capabilities), signed by that key, padded to a fixed
size and encrypted with a key derived from the same secret; the IPNS record is at most 4 290 bytes. Only members can
find and read it, and their nodes cannot be enumerated from outside the network by reading the records; caveat (ADR
0010 §2.3.9): the DHT servers that store a slot see the IPs that publish and read it, so a server operator can learn
which IPs take part in some private network, though not which one. Any member can overwrite or freeze a slot, one
epoch at a time, until it is expelled. Plaintext provider records are not used for private networks. Each node's
record lists its addresses in that network: TCP (`pnet`) and, if the network has QUIC turned on, QUIC.*

## 6. References

- S8 report (studio-internal): "Blocking finding", "Latency", "Bootstrap list and AutoConf", "Privacy", "Recommendation",
  "Public publication test".
- go-libp2p-kad-dht `internal/config/config.go`, `records/value_store.go`, `handlers.go`, `dual/dual.go`,
  `amino/defaults.go` (commit 4a66705); boxo `autoconf/fallbacks.go` and `ipns/validation.go` (v0.43.0);
  Kubo 0.43.1 `docs/config.md`.
- IPNS record specification: https://specs.ipfs.tech/ipns/ipns-record/
- Reviewer-observed Kubo behaviour (network-engineer, review of PS-188, 2026-10-24): 2.3.6; pinned Kubo 0.43.1,
  go-libp2p-kad-dht v0.42.2, internal Docker network, records from the ADR 0010 oracle encoder.
- ADR 0003 §3.1; spec §4.2, §4.3.1, §9.

## 7. Compliance with the card

The criteria of PS-018, PS-356, PS-359 and PS-188 (all Done): the rendezvous decision, 2.1 to 2.6, and the spec text of
section 5 (in the spec since PS-480); the envelope fields, 2.3.1, with the R4 row, O6 and O7; who reads the record for
a client, 2.3.2 and O6; R1 to R7 resolved and O1 to O5 decided or escalated, 2.3 and 2.4; the envelope domain, signer
key, binding and sizes, 2.3.4 and 2.3.5; one negative test per `EnvelopeError` variant, 2.3.11.

## 8. Reproduce

From the repository root, through the pinned non-root image, with `spikes/s8/` mounted read-only (own Docker
objects are named `pigeon-ps008-*`): `spikes/s8/run.sh 'cargo build --release --locked --bin s8'`;
`S8_SHARED_RO=1 spikes/s8/run.sh 'cargo test --release --locked --offline'` (22 tests); `spikes/s8/kubo-probe.sh <out>`
(about 2 minutes, no Internet; the Kubo image is pinned by digest `sha256:b293923d…a7be48`); the 3-container end to end run
(`docker compose -f spikes/s8/docker-compose.yml …`); and the Amino latency run `spikes/s8/bench-all.sh <out>`
(read-only against the public DHT, about 35 minutes, idle machine). Cold build with fresh volumes and `-j2`:
1 min 47 s; warm rebuild 12 to 35 s.

Vectors of 2.3.11. The programs are in the repository under `internal/adr-vectors/0010/` (studio-internal,
gitignored like `spikes/` and excluded from `just reuse`; never imported by any product crate): `main.rs` generator,
`build.sh` container side, `oracle.py`, `reproduce.sh`. From the repository root, with an output directory of your own
outside the repository:

```sh
sh internal/adr-vectors/0010/reproduce.sh "$PWD" <your output dir>
```

It runs the generator through `./dev` with `CARGO_TARGET_DIR=/tmp/sl-ps188-target` inside the container and
`--offline` (it writes to no shared volume and to nothing in the repository), then the oracle. Expected: `rust
generator: 39 lines, last: done: all assertions passed` and `oracle: 40 PASS, all oracle checks passed`. The generator
also asserts its own negative controls (the envelope does not verify under another slot or sequence number; the value
does not open with another sequence number in the AAD). Controls of the oracle: a one-character change in one value
of the generator output makes it fail on exactly that value, and a generator built with the label
`pigeon.rendezvous.name-key.v2` fails 27 values (every value downstream of the name keys).

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written |
| 2026-10-23 | PS-018 (rework) | Status Proposed as a whole; blockers R1 to R7 listed as required before Accepted (card PS-188); the bare label `pigeon.rendezvous.v1` has no role, the `/name/` label has no vector yet; the S8 facts are renumbered S8-1 to S8-7 so they do not clash with the blockers R1 to R7 |
| 2026-10-24 | PS-356 | New 2.3.1: `capabilities` defined (sorted, de-duplicated, at most 16 entries of at most 64 bytes), the client-facing address as a separate field `client_addresses` (ADR 0015 O7), the R4 checks with typed errors, the canonical-form rules and the format-version answer; R4 row points to it; O6 (a client cannot open the sealed record) and O7 (the proposed values) added; all proposed, needs decision |
| 2026-10-24 | PS-356 (rework) | 2.3.1: `client_addresses` entries are canonical (two product shapes, one `certhash`, Ed25519 identity `/p2p`, decode and re-encode to identical bytes, `ClientAddressNotCanonical`), address-class refusals (`ClientAddressNotRoutable`), `Disjoint` defined on the canonical form with `/p2p` stripped, the 128-byte cap justified against the 101-byte profile, the relay rule cited to spec §4.3, the reader-for-a-client wording tied to O6 (card PS-359); O6 notes that the gateway candidate exposes members' client endpoints to non-members |
| 2026-10-24 | PS-359 | New 2.3.2: four ways a client without the PSK can learn `client_addresses` and the serving nodes compared (what a non-member learns, what a lying gateway can do, cost, fit with the 3-closest rule); recommended: the member gateway answers a bounded query with `client_addresses` only; exposure of members' client endpoints to clients needs user decision; O6 answered and the reader paragraph of 2.3.1 names the gateway; proposed |
| 2026-10-24 | PS-359 (rework) | 2.3.2: a lying gateway can observe, not only deny; before/after table per actor; client-side checks on the answer and the LAN-address residual; enumeration cost stated (simulated) and a mitigation set (a) to (c), with the admitted-account binding in the user decision; item 3 exposure qualified; gateway order depends on O1 and O3 |
| 2026-10-24 | PS-188 | Status Accepted except 2.3.2. 2.3 rewritten for the accepted construction, R1 to R7 resolved; new 2.3.3 to 2.3.12: key schedule with one Extract (salt 32 zero bytes), epoch u64 and slot u16, per-epoch names, seal and nonce keys; fixed 4 096-byte padded plaintext and 4 125-byte sealed value with a hedged nonce (ADR 0013 row 25); envelope signed by the per-network node key under `pigeon.rendezvous-envelope.v1`, bound to name and sequence number; rules and caps for `node_key`, `issued_at`, `ttl`, `addresses` (8 x 32) and the total (2 447 bytes of fields, 4 094 cap); publishing, sequence bound `H`, read order with 13 steps and every `EnvelopeError` variant; rotation (R7); O2 and O3 decided, O1 values, O4 and O5 escalated; before/after table and costs; one negative test per variant; vectors with an independent oracle. 2.3.1: values decided (O7, technical-director confirmation pending), check table moved to 2.3.7, `SealedValueTooLarge` becomes `SealedValueWrongSize`. Labels registered in spec §3.13.10 [A19] |
| 2026-10-24 | PS-188 (review fixes, network-engineer) | 2.3.11: explicit negative tests for every `Capabilities*` and `ClientAddress*` variant and for `EmptyListEntry`; 2.3.7 steps 7 and 8: length prefix 0 is `EnvelopeTruncated`, a zero-length list entry is the new variant `EmptyListEntry`; 2.3.6: a blocked slot on read-back, and the reviewer-observed Kubo behaviour (seq order, re-put, 4 290 bytes, the `u64::MAX` freeze, `2^63` on an occupied name); 2.3.9: session scope and ADR 0018 cited as an analogy; §3: no gain for all-NAT or DNS-only networks; §5: the two spec §9 bullets and the Kubo interop test for PS-030; 2.5: explicit kad packet size; 2.3.1 table headings read decided |
| 2026-11-01 | PS-480 (technical-director) | O7 closed: the technical director confirms the values of 2.3.1 (2.3.1 and 2.4 now say so); the confirmation is recorded in ADR 0012 (amendment of 2026-11-01) and the blob version is registered as row V19 in spec §3.12.2. No value changed |
| 2026-11-07 | PS-1019 (technical-director TD-PS1019) | Body rewritten as the decision in force, still Accepted except 2.3.2 (Proposed); no rule added, dropped or changed in meaning; headings (except the host card of 2.3.11), section numbers, the ids S8-1 to S8-7, R1 to R7 and O1 to O7, the items of 2.3.6 and 2.3.8, the 13 steps of 2.3.7, every `EnvelopeError` variant, the code blocks of 2.3.3 to 2.3.5, the tables of 2.3.2, 2.3.5, 2.3.7 and 2.3.11, the 2.3.1 rule tables (except the end of the `client_addresses` Shape cell, O7 wording), the vectors, the 2.5 Kademlia line and the section 5 spec text unchanged; contradictions K1 and K2 listed on the card with both texts, ruled by the producer (rows below) |
| 2026-11-07 | PS-1019 (technical-director TD-PS1019, summary) | Header: card chatter cut from the Status line, History line added; Context: spec §4.3.1 item 4 "said" (it now carries this ADR); 2.3.1: the PS-356 "proposed reads decided" rule replaced by the decided wording itself (O7 values only; the reader paragraph stays proposed, O6), the `SealedValueTooLarge` rename left to the PS-188 row; 2.3.2 and O6: the corrected ADR 0015 §2.8.3 sentence cut (ADR 0015 carries the correction); 2.3.3: the 32-byte length of `psk` rests on the libp2p `pnet` key, not on ADR 0003 §3.1; 2.3.6: item 7 moved above the server paragraph; history in git 79d8b74 |
| 2026-11-07 | PS-1019 (technical-director TD-PS1019, summary) | Host cards from tasks.yaml (PS-030 split into PS-898, PS-899 and PS-900; PS-109 holds the Kademlia settings): Status, 2.2, 2.3.4 `TTL`, 2.3.7 read stop, 2.3.11 heading, O1 and O4 (requirements unchanged), 2.5 `rsa` feature, and the section 5 rows; section 5: rows done cut (PS-188 review; PS-480 spec edits and spec §3.12.2 row V19), the embedded bootstrap list has no host card yet; 2.3.10: the Before column cut, the intro keeps the draft state in one sentence, the Client cell states the fact; section 7 cut to one paragraph; history in git 79d8b74 |
| 2026-11-07 | PS-1019 (producer, ruling note 15:46, K1) | 2.4 O5 and the section 5 S8b row: the user approved the public Amino test with conditions on 2026-10-30 (spec §1 decision log, card PS-108); O5 reads Approved with those conditions, not run; the recommendation becomes the record the run uses. No rule of this ADR changes |
| 2026-11-07 | PS-1019 (producer, ruling note 15:46, K2) | Section 3: the full-walk latency reads p95 16.7 to 22.4 s, as S8-6 and 2.3.10 state (11 to 12 s are the p50 values). No rule changes |
| 2026-11-08 | PS-1078 (technical-director TD-PS1078; SL-RULE-SLOTS row 18, user rule 2026-11-08) | 2.3.9, O3: the insider overwrite ends with expulsion and key rotation (PS-044), the detection event is built by PS-900 and its owner screen by PS-1080 (before: "a follow-up"); section 5 row of the network-health event names PS-1080. No rule changes |
