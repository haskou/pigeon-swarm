<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0010 — Rendezvous on Amino: provider records for the public network, sealed IPNS records for private ones

- Status: **Proposed.** The mechanism (2.1, 2.2) is forced by the S8 evidence and keeps the properties the spec
  already states. The sealed-record construction for private networks (2.3) is a custom construction (spec §9), and
  the security review of PS-018 found blockers R1 to R7 in it. The ADR moves to **Accepted** only when review card
  PS-188 has resolved them (list in 2.3, "Required before Accepted") and decided or escalated O1 to O7 (2.4). Open
  values are listed in 2.4 and are not invented here.
- Date: 2026-10-23
- Author: TD-PS018 (technical-director), from the S8 report of NE-PS008-r2 and the review TD-PS008 · Reviewer:
  code-reviewer (card PS-018); security-lead for 2.3
- Spec: `docs/architecture/v1-design.md` §4.2, §4.3.1 (item 4), §7.1 point 4, §7.2 (F26, F27), §8 (S8), §9
- Inputs: spike S8 report (studio-internal), ADR 0003 §3.1 (a private instance never joins Amino with its
  per-network PeerId)
- Evidence: spike code `spikes/s8/` (studio-internal, throwaway; 18 unit and 4 swarm tests, a Kubo proof, a
  3-container end-to-end run and the Amino benchmark; reproduce commands and cold time in section 8)

## 1. Context

Spec §4.3.1 item 4 says: nodes reachable from the Internet publish a signed record under a well-known key in the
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
- The set of providers is capped and probed under a policy against junk providers (card PS-030 sets the values;
  not invented here). That anyone can enumerate public nodes is accepted by spec §9 (they are public by definition).
- Because of S8-4, only nodes with public addresses are listed, which is the intended population.

### 2.3 Private networks: a sealed IPNS record (Proposed construction)

- **Name keys:** an Ed25519 key per slot, `HKDF(psk, "pigeon.rendezvous.v1/name/" + slot)`, K slots. The name
  `/ipns/<hash of the public key>` cannot be tied to a network without the PSK.
- **Value:** the signed envelope `{peer_id, addresses, capabilities, issued_at, ttl}` (2.3.1 proposes one more field,
  `client_addresses`, and defines `capabilities`), sealed with AES-256-GCM under
  a key from `HKDF(psk, "pigeon.rendezvous.v1.enc")`, AAD binding the name and the IPNS sequence number, inside a
  V2-signed IPNS record of at most 10 240 bytes. DHT servers see opaque bytes, not the member's IP.
- **Readers** read K names. Only holders of the PSK can derive them.
- **Plaintext provider records are not used for private networks.** They need the user's *written* acceptance of S8-7;
  none exists.
- This is an own construction (name derivation, slot scheme, AAD binding, republish and sequence-number rules). The
  spike's encoders are hand-rolled and spike-only; product code goes through `crates/crypto`. The security-lead
  reviews it before use.
- **Labels.** The bare label `pigeon.rendezvous.v1` was the info string of the DHT key of the rejected design
  (S8-2, alternative 1); in this decision it **no longer has a role** as a derivation input and is not entered in the
  registry. It survives only as the prefix of the two real labels: `pigeon.rendezvous.v1/name/` followed by the
  slot (name key) and `pigeon.rendezvous.v1.enc` (AEAD key). The spike's known-answer test against OpenSSL 3.6.3
  (PSK `0x07` repeated 32 times) covers the bare label (`c6d8367b…3bd07808`) and `pigeon.rendezvous.v1.enc`
  (`72086a88…dd0e9609`); **the `/name/` + slot label has no known-answer vector yet**, so the vector for the bare
  label is not a product vector and a new one for `/name/` is part of PS-188. The two real labels are to be entered
  in the label registry (ADR 0001 §2.3 [A4]) by card PS-188, not by PS-090, which covers identity signing domains.

**Required before Accepted (blockers R1 to R7 of the PS-018 security review; owner: review card PS-188, which
resolves them in this section and moves the ADR to Accepted).** They are not solved here. The numbering follows the
order of the acceptance criterion of PS-188; the security-lead may renumber when resolving them.

| # | Blocker |
|---|---|
| R1 | AEAD nonce: every member seals under the same shared key, so a random nonce needs a bound on the number of seals per key (and a rotation), or a construction that does not reuse a nonce across members |
| R2 | Sequence-number freeze: any member can publish a slot with `seq = u64::MAX`, which locks it for everybody; names must rotate by epoch (see R3) so a locked slot expires |
| R3 | Linkage: a fixed name per slot lets observers link a network's records over time; the names rotate by epoch |
| R4 | Inner envelope checks: the signed envelope inside the sealed value is checked (fields, freshness, signature) before any of its content is used. The field rules for `capabilities` and `client_addresses` are proposed in 2.3.1; PS-188 adds the rules for the other fields |
| R5 | The slot encoding in the name derivation is fixed-width (the spike uses a 2-byte big-endian slot; the product width is decided by PS-188) |
| R6 | The salt of the derivations: a defined, fixed-width salt where the spike uses none; the exact requirement is stated by PS-188 |
| R7 | Names derived from an old PSK are retired when the key rotates |

### 2.3.1 Envelope fields: `capabilities` and the client-facing address (proposed, needs decision)

Added by PS-356 for ADR 0015 §2.8.3, §2.8.7 and O7. **Every value in this subsection is proposed, needs decision**
(technical-director and security-lead, in review card PS-188). Nothing here is implemented; the spike's plaintext is
opaque and has no envelope encoder. It applies to the sealed record of a private network only. The public network
has no envelope (2.2): there the protocols a node serves are the list of Identify.

**Does the format carry a version?** The ADR text names none. The spike's sealed blob (`spikes/s8/src/record.rs`,
`BLOB_VERSION = 1`) is `version(1) || nonce(12) || ciphertext || tag(16)` with the version inside the AAD, but the
inner envelope has no encoding or version of its own. Proposed: the **blob version byte is the only version**; it
selects the whole format, inner envelope included, and stays in the AAD. This subsection is part of blob version 1.
Nothing is published, so adding the two fields now breaks no reader. After the first release, **any new, removed or
re-defined envelope field needs a new blob version**, and a reader refuses a version it does not know
(`EnvelopeError::UnknownFormatVersion`); it never guesses. PS-188 confirms that the version byte is kept in the
product format.

**`capabilities`: what a node serves.**

| Rule | Proposed value |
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
`addresses`; (b) a separate field. **Proposed: (b), a separate field `client_addresses`.** Reasons: `addresses` keeps
its meaning and its encoding (members only, behind `pnet` and the membership gate, ADR 0003 §3.1), so a flag cannot
be forgotten or misread by code that only wants member addresses; the client endpoint is its own listener with its
own `(protocol, port)` in the port registry (ADR 0003 §3.2) and, as ADR 0003 §3.7 and ADR 0018 leave open, may
show another identity than `peer_id`, so an entry has to carry its own `/p2p/<peer id>` component; and a separate list
can be checked as a whole (disjoint from `addresses`, one canonical order) without a per-entry rule.

| Rule | Proposed value |
|---|---|
| Meaning | The addresses a client, which is not a member and never holds the `pnet` key (ADR 0003 §3.1, §3.7), can dial: the client endpoint, QUIC for a native client, WebRTC-direct for a browser (with its `certhash`). Empty when the node does not run the client endpoint |
| Entries | At most **8** per record; each at most **128 bytes**, as the binary multiaddr. The longest entry of the product profile below is **101 bytes**: IPv6 literal 17 + `udp` 4 + `webrtc-direct` 2 + exactly one `certhash` 37 (2 code, 1 length, 34 for a SHA-256 multihash) + `/p2p` 41 (2 code, 1 length, 38 for the identity multihash of an Ed25519 key). The QUIC-v1 form with IPv6 is 64 bytes. 128 is kept as a rounded pre-parse bound above 101 (a one-byte length could reach 255); anything that fits the bound but not the profile is refused by the shape rule. The pinning test uses the 101-byte case (accepted) and a 129-byte entry (refused) |
| Shape (the product profile) | **Exactly one of two forms, nothing else:** `/ip4/<a>/udp/<port>/quic-v1/p2p/<id>` or `/ip6/<a>/udp/<port>/quic-v1/p2p/<id>`, and the same with `/webrtc-direct/certhash/<h>` between the port and `/p2p/` (exactly one `certhash`: ADR 0003 §3.7 persists one certificate; a rotation with two is not in v1). `<port>` is not 0. `<id>` is the identity multihash of an Ed25519 key (a SHA-256 multihash or another key type is refused). Only these protocol codes are known; any other component, a DNS name, `/p2p-circuit` (bulk data never goes through the circuit relay: spec §4.3, "The circuit relay only carries signalling. Never bulk data") and TCP are refused. ADR 0009 §2.2 only lists the client transports; the shape rule is this ADR's proposal |
| Canonical bytes | Each entry must **decode and re-encode to the identical bytes**: minimal varints for protocol codes and lengths, the fixed component order above, big-endian port, the address bytes at their fixed width. The reader decodes with a strict parser, re-encodes, and compares with the received bytes; a difference is refused |
| Address class | Refused in `client_addresses`: port 0, unspecified (`0.0.0.0`, `::`), loopback, multicast, IPv4 broadcast, link-local (`169.254.0.0/16`, `fe80::/10`; a multiaddr carries no zone) and IPv4-mapped IPv6 (`::ffff:a.b.c.d`; write the IPv4 form). These are never reachable by another machine, or they redirect the dial. **Private ranges (RFC 1918, ULA) stay allowed**, because a private network can be LAN-only; so no policy flag is needed. The same class rule for `addresses` is owned by PS-188 |
| Disjoint | No entry of `client_addresses` may equal an entry of `addresses`. The comparison is on the **canonical form with the `/p2p` component stripped on both sides** (the reader strips it and canonicalises each `addresses` entry in memory for this comparison only; an `addresses` entry that does not parse cannot match, and its own rules are PS-188's). A TCP+`pnet` or gated-QUIC member address is useless to a client and a client that dialled it would only show its IP to the gate. The port registry (ADR 0003 §3.2) already forbids one `(protocol, port)` for two instances, so an equal endpoint is the same listener |
| Order and encoding | As `capabilities`: strictly ascending bytewise on the canonical bytes, count as one byte, each entry as one byte of length, no varints in the list framing |
| Empty list | **Allowed.** The node is a member but cannot be reached by a client |

Space: at most `1 + 8 x (1 + 128)` = **1 033 bytes**. With `capabilities` that is 2 074 bytes; PS-188 fixes the cap of
`addresses` and the total envelope size so that the sealed value stays within 10 240 bytes with the other fields.

**What a reader acting for a client does with a record.** A client cannot open the record itself, so the reader is
the member gateway of 2.3.2 (O6, card PS-359; proposed, needs decision). It uses `client_addresses` and ignores `addresses`.
A record with an empty `client_addresses` is **skipped for client use**: the reader never falls back to
`addresses`, never guesses a port and never rewrites an address. A node that lists `/pigeon/signal/0` but has no
`client_addresses` is not a signal node for clients (ADR 0015 §2.8.3, reachability). If no record has a client-facing address, the client's layer is
empty and goes on with the other layers of spec §4.3.1 (peer cache, invitation addresses). This does not make the
list of `capabilities` depend on `client_addresses`; the reader combines them.

**Checks in R4 (proposed).** The reader runs them on the unsealed bytes, in this order, and uses no field until every
one has passed. Each failure is a variant of one typed error, `EnvelopeError`, which carries no content of the record:

| Order | Check | Error variant |
|---|---|---|
| 1 | The sealed value is at most 10 240 bytes and the blob version is known (before AEAD) | `SealedValueTooLarge`, `UnknownFormatVersion` |
| 2 | The AEAD opens, with the name and sequence number in the AAD | `SealOpenFailed` |
| 3 | The envelope is at most its total cap (PS-188), counts and lengths are within caps before any allocation, no byte is left over | `EnvelopeTooLarge`, `TooManyCapabilities`, `CapabilityTooLong`, `CapabilityTooShort`, `TooManyClientAddresses`, `ClientAddressTooLong`, `TrailingBytes` |
| 4 | The signature of the node's key over the exact received bytes of the envelope verifies | `BadSignature` |
| 5 | Alphabet and canonical form: capability bytes printable ASCII starting with `/`; both lists strictly ascending (equal neighbours are the duplicate case); each `client_addresses` entry parses, is not relayed (a `/p2p-circuit` component gives `ClientAddressRelayed`, checked **before** the shape check, so it never shows up as `ClientAddressNotCanonical`), has the product shape, re-encodes to identical bytes, is not in a refused address class, and is disjoint (canonical, `/p2p` stripped) from `addresses` | `CapabilityNotProtocolId`, `CapabilitiesNotSorted`, `CapabilitiesDuplicate`, `ClientAddressesNotSorted`, `ClientAddressesDuplicate`, `ClientAddressMalformed` (does not parse), `ClientAddressNotCanonical` (parses, but not the shape or not identical on re-encoding), `ClientAddressRelayed`, `ClientAddressNotRoutable`, `ClientAddressAlsoMember` |
| 6 | Freshness: `issued_at` and `ttl` (rules of PS-188) | `Expired`, `IssuedInFuture` |

**Canonical form: one encoding per value.** Because the record is signed, the signature is verified over the received
bytes and never over a re-encoding; the checks of step 5 then guarantee that the received bytes are the only
encoding of the decoded value: for `capabilities`, fixed-width counts and lengths, strict order, ASCII only; for
`client_addresses`, the strict shape plus the decode-and-re-encode comparison per entry (a binary multiaddr alone
has several encodings: non-minimal varints, identity or SHA-256 multihash in `/p2p`, extra or reordered `certhash`),
and no trailing bytes. A
reader never "fixes" a list by sorting or de-duplicating it: it refuses it. A writer builds the list from a set, so
it is sorted and unique by construction. Each variant above has a negative test in PS-030 or PS-188 (mutate one byte
class, expect that variant); a signed envelope whose list is out of order must be refused although its signature is
valid. Two negative tests are required by name: an entry with a non-minimal varint (for example the `udp` code
written with a redundant continuation byte) gives `ClientAddressNotCanonical`, and the same address listed twice in
two byte forms never reaches the sort check as two entries.

### 2.3.2 Who reads the record for a client (answers O6; proposed, needs decision)

Added by PS-359. A client is not a network member and never holds the `pnet` key (ADR 0003 §3.1, §3.7; ADR 0018 §1),
so it cannot derive the AEAD key and **cannot open the sealed record**. Spec §4.3.1 item 4 says of the record: "Only
members can find and read it, and their nodes cannot be enumerated from outside the network by reading the records".
That property is about reading the records, which stays true; a gateway answer is **another way to enumerate** that the
sentence does not cover, so it is the user's decision (below), not something the spec text already allows. ADR 0015
§2.8.3 said the client "reads the K slots it already reads"; it does not, and that text is corrected. The client's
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

### 2.4 Open points (neither the spec, the user nor a spike decided them)

| # | Point | Where it is decided |
|---|---|---|
| O1 | Number of slots K, the per-member slot choice, the republish interval and the sequence-number handling | the rendezvous card (PS-030), with the security-lead |
| O2 | **Which identity and which IP publishes a private network's record.** ADR 0003 §3.1: a private instance never joins Amino with its per-network PeerId. So the publish and the K reads must come from the node's public-network instance or from an Amino-only identity, and an Amino server then sees that IP reading and writing opaque names. S8 did not analyse this | security-lead review of 2.3 |
| O3 | Mitigation of the **insider overwrite**: every member derives the same signing keys, so any member can overwrite a slot or bump its sequence number. K slots and a later membership certificate (spec §4.6) limit it; they do not remove it | security-lead review of 2.3 |
| O4 | Probing policy and caps for public providers (2.2) | PS-030 |
| O5 | The public publication test (S8b): `ADD_PROVIDER` on a random key read from a second process at 0, 5 and 30 minutes; a sealed IPNS record under a throwaway name; how many of about 20 servers reject a custom-key `PUT_VALUE`. About 100 small RPCs to 20 to 40 servers whose operators see the testing host's IP. **Needs the user's approval; not run.** | the user |
| O6 | **A client cannot open the sealed record.** The record is sealed under a key from the PSK, and a client never holds the PSK (ADR 0003 §3.1, §3.7). ADR 0015 §2.8.3 said a client "reads the K slots it already reads"; that is corrected. **Proposed answer in 2.3.2 (PS-359): a member gateway reads the slots and returns only the `client_addresses` of the nearest nodes that serve the signal service, over the client protocol.** It exposes those members' client endpoints, and their membership of this network, to every client the gateway answers, which the spec's "cannot be enumerated from outside the network by reading the records" (§4.3.1 item 4) does not cover, because this is a second way to enumerate; a lying gateway can also place observers next to a chosen `signal_id`; **needs user decision**, with the second decision of whether only admitted accounts are answered (the query budget bound to the account, 2.3.2). The invitation and the peer cache stay the way to find a first gateway but cannot give the nearest set; forwarding signals through the gateway is the fallback if the user refuses (2.3.2) | technical-director and security-lead, with ADR 0015's owner; the user for the exposure |
| O7 | The values of 2.3.1 (16 x 64 for `capabilities`, 8 x 128 for `client_addresses`, the ASCII alphabet, the separate field instead of a flag, "no fallback to `addresses`", the blob version byte as the only version, the product shape, the refused address classes) | technical-director and security-lead (PS-188) |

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
  it for `crates/net` when PS-030 turns it on (to be confirmed then).
- Accept a `get_record` result only after verification (`Node::get_valid` in the spike): results can come from
  malicious peers.

### 2.6 Switch triggers for plan B

Switch to Mainline/pkarr, or add it as a second backend, if any of these holds: sealed IPNS records are not
replicated or served reliably on the real network (needs O5); the read p95 of our own records is above 10 s; the
slot-overwrite problem or the republish load is unacceptable; or option 2.3 fails the security review.

## 3. Consequences

Positive:
- The spec's privacy properties for private networks (encrypted record, not enumerable) are kept, on a mechanism
  Amino accepts.
- No piece is ours and no piece is a single point of failure (spec §9): peer cache, invitations and mDNS come first.

Negative / accepted:
- The public record is unsigned in the DHT; trust comes from the connection. Junk providers need a cap and probing.
- K reads per private lookup instead of one; the republish load is ours; a full walk takes 11 to 22 s at p95, so
  publishing is a background task and never blocks.
- Insider overwrite (O3) and the publisher's IP (O2) are open.
- 10 240 bytes per private record.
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
| S8b: public publication test on Amino and the Mainline/pkarr equivalent (publish and read 20 times, p50 and p95); **needs the user's approval** | network-engineer | 3 |
| PS-188: security review of the slot, name and AEAD construction (R1 to R7), including O2 and O3; moves this ADR to Accepted | security-lead | 3 |
| `RendezvousBackend` trait, embedded bootstrap list, kad settings in `crates/net` (inside PS-030) | network-engineer | inside PS-030 |

## 6. References

- S8 report (studio-internal): "Blocking finding", "Latency", "Bootstrap list and AutoConf", "Privacy", "Recommendation",
  "Public publication test".
- go-libp2p-kad-dht `internal/config/config.go`, `records/value_store.go`, `handlers.go`, `dual/dual.go`,
  `amino/defaults.go` (commit 4a66705); boxo `autoconf/fallbacks.go` and `ipns/validation.go` (v0.43.0);
  Kubo 0.43.1 `docs/config.md`.
- IPNS record specification: https://specs.ipfs.tech/ipns/ipns-record/
- ADR 0003 §3.1; spec §4.2, §4.3.1, §9.

## 7. Compliance with the card

- Criterion 1, item "rendezvous": sections 2.1 to 2.6.
- PS-356: section 2.3.1 (the fields), the R4 row in 2.3 and O6 and O7 in 2.4.
- PS-359: section 2.3.2 (who reads the record for a client), the reader paragraph of 2.3.1 and O6 in 2.4.
- Criterion 2: the §4.3.1 item 4 text, the §9 risk bullets, the decision-log row and the S8 row of spec §8.

## 8. Reproduce

From the repository root, through the pinned non-root image, with `spikes/s8/` mounted read-only (own Docker
objects are named `pigeon-ps008-*`): `spikes/s8/run.sh 'cargo build --release --locked --bin s8'`;
`S8_SHARED_RO=1 spikes/s8/run.sh 'cargo test --release --locked --offline'` (22 tests); `spikes/s8/kubo-probe.sh <out>`
(about 2 minutes, no Internet; the Kubo image is pinned by digest `sha256:b293923d…a7be48`); the 3-container end to end run
(`docker compose -f spikes/s8/docker-compose.yml …`); and the Amino latency run `spikes/s8/bench-all.sh <out>`
(read-only against the public DHT, about 35 minutes, idle machine). Cold build with fresh volumes and `-j2`:
1 min 47 s; warm rebuild 12 to 35 s.

## 9. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-23 | PS-018 | ADR written |
| 2026-10-23 | PS-018 (rework) | Status Proposed as a whole; blockers R1 to R7 listed as required before Accepted (card PS-188); the bare label `pigeon.rendezvous.v1` has no role, the `/name/` label has no vector yet; the S8 facts are renumbered S8-1 to S8-7 so they do not clash with the blockers R1 to R7 |
| 2026-10-24 | PS-356 | New 2.3.1: `capabilities` defined (sorted, de-duplicated, at most 16 entries of at most 64 bytes), the client-facing address as a separate field `client_addresses` (ADR 0015 O7), the R4 checks with typed errors, the canonical-form rules and the format-version answer; R4 row points to it; O6 (a client cannot open the sealed record) and O7 (the proposed values) added; all proposed, needs decision |
| 2026-10-24 | PS-356 (rework) | 2.3.1: `client_addresses` entries are canonical (two product shapes, one `certhash`, Ed25519 identity `/p2p`, decode and re-encode to identical bytes, `ClientAddressNotCanonical`), address-class refusals (`ClientAddressNotRoutable`), `Disjoint` defined on the canonical form with `/p2p` stripped, the 128-byte cap justified against the 101-byte profile, the relay rule cited to spec §4.3, the reader-for-a-client wording tied to O6 (card PS-359); O6 notes that the gateway candidate exposes members' client endpoints to non-members |
| 2026-10-24 | PS-359 | New 2.3.2: four ways a client without the PSK can learn `client_addresses` and the serving nodes compared (what a non-member learns, what a lying gateway can do, cost, fit with the 3-closest rule); recommended: the member gateway answers a bounded query with `client_addresses` only; exposure of members' client endpoints to clients needs user decision; O6 answered and the reader paragraph of 2.3.1 names the gateway; proposed |
| 2026-10-24 | PS-359 (rework) | 2.3.2: a lying gateway can observe, not only deny; before/after table per actor; client-side checks on the answer and the LAN-address residual; enumeration cost stated (simulated) and a mitigation set (a) to (c), with the admitted-account binding in the user decision; item 3 exposure qualified; gateway order depends on O1 and O3 |
