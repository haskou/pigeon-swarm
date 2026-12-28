<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0033 — Swarm placement, capacity and loss: one placement function, a signed capacity declaration, a storage challenge and the handling of lost objects

- Status: **Accepted (provisional)** on 2026-12-10; provisional:
  the rows of section 3 marked open stay open until their milestone decides them, and no code fixes one before. Custom
  construction: **yes, three**. (1) The weighted placement function of rule (a): a score over a hash, a correction pass
  and a diversity filter that every reader and every node must compute with the same result. (2) The signed capacity
  declaration of rule (b): a new record under a new signing domain of the node key. (3) The random-block storage
  challenge of rule (c): a domain-separated hash over a fresh nonce and a whole block. Each gets a security review
  before its code merges. The values of section 3 were decided on 2026-12-10 (section 3.1), except the rows that stay
  open with their measurement and milestone; no code fixes an open value before it is decided.
- Spec: the design of swarms, quotas, the rendezvous envelope and the administration policy is sections 4.4, 4.5, 4.6,
  4.8, 6.4, 9 and 4.3.3.5 of the [design index](../architecture/v1-design.md); the text of the unbuilt parts is not
  published. Nothing of this ADR is built. Section 4 lists the edit that each home file gets.
- Source: the placement study (not in the public tree: `options.md`, `sim.py`, `sim2.py`, `sim3.py`, digests in
  section 9). Its numbers reproduce with the commands of section 10.
- Related: ADR 0001 section 2.3 (the registry of `pigeon.` strings), ADR 0004 section 13.2 (crate rules), ADR 0009
  (data plane), ADR 0010 section 2.3 (sealed rendezvous record), ADR 0012 (signature modes), ADR 0013 (randomness
  inventory), ADR 0014 (directory protocol, `QUOTA_EXCEEDED`), ADR 0018 section 5 (limits by source prefix), ADR 0019
  (history objects), ADR 0021 section 2.0 (mailbox quotas, never evict), ADR 0023 and ADR 0024 (governance), ADR 0028
  section 2.2 (where a rule lives), threat model sections 2.9 and 2.12.
- Shape: Context, the decision as rules (a) to (g) in section 2, the values and the decision rows (3), the edits (4),
  the security section (5), Consequences, Alternatives rejected, Open points, Sources and the reproduce commands.
- Date: 2026-12-10

Claim tags used on every number and rule below:

- **[S]** source: a sentence of the spec, an ADR, the code or a dependency's source, named where it is used.
- **[D]** derived: exact arithmetic or a deduction from [S] claims; nothing was run.
- **[M]** measured: printed by a script of the study (a model, not the node: random 64-bit node ids, equal-size
  objects, no failures, 20 seeds). Every [M] number reproduces with the commands of section 10.
- **[V]** verified here: a number that the script of section 10 computes, or a statement about a dependency that was
  read in its pinned source (named where used). The study's own tag `[V]` meant "open value"; here that is **NV n**.

A value that no source gives is never filled in: it is a row of section 3, written **NV n**.

## 1. Context

A swarm stores every object of a network on several nodes. Three questions were open, and one function answers all
three, so they are decided together.

1. **Partial replicas (Q1).** Nodes have different quotas. The design lets a node that cannot hold everything
   "store what it can and declare it" [S, 4.4], and says nothing is ever deleted to make room [S, 4.5; ADR 0021
   section 2.0; ADR 0014 section 2.10.1]. A full node therefore cannot evict, so which node holds which object is
   decided when the object is written [D]. If each node keeps an object by an independent hash of the key against its
   share `f_i = q_i / D`, the fraction of objects with no copy is the product of `(1 - f_i)`: 5 nodes of 20 GB over
   100 GB of data leave **32.8 %** of objects with no copy, 16 nodes leave **2.8 %** [D, section 10].
2. **Mass loss (Q2).** With `k` copies on distinct nodes and `n` of `N` nodes failing together, an object is lost
   with probability `C(n,k) / C(N,k)`: for `N = 32`, `k = 8` that is 0.12 % at `n = 16`, 1.2 % at `n = 20`, **7.0 %**
   at `n = 24` and 29.5 % at `n = 28`; for `N = 16`, `k = 8`, `n = 12` it is 3.8 % [D, `sim.py`]. For independent
   failures of a fraction `f` it is about `f^k` (10 % at `f = 0.75`) [D]. Only a client can know that an object with
   no live holder ever existed [D].
3. **Capacity (Q3).** Strict placement with unequal quotas rejects writes early. With 24 nodes of 20 GB and 8 of
   100 GB and `k = 8`, writes are refused at **38.7 %** of the ideal total when the `k` closest nodes must all have
   room; weighted placement reaches 81.4 % and weighted placement with redirect 99.4 % [M, `sim.py`]. A node that
   declares more capacity than it has attracts writes it drops [D].

What the design already fixes, which this ADR keeps:

- Full mode for `N <= T` (default 16), `k` copies above it (default 8), hysteresis 1.25 T and 0.75 T; the node count
  is exact in a private network (certificates of the governance log) and estimated from the routing table in the
  public one [S, 4.4]. A private network's policy can set "always full" or change `T` and `k` [S, 4.4].
- A full node answers the typed error `QUOTA_EXCEEDED` and removes nothing [S, ADR 0014 section 2.2.1, error 7; ADR 0021
  section 2.0]. Records that arrive by replication are to be bounded by a per-network quota that no document
  specifies yet [S, ADR 0014 section 5, O6].
- Capacity is in no record today. The sealed rendezvous envelope carries `capabilities` (protocol ids only) and keeps
  **1 116 bytes** for capacity fields before its first release (an 8 190-byte envelope cap, 2 447 bytes of other fields
  and 4 627 bytes kept for an ML-DSA-87 signature); after the first release a new field needs blob version 2 [S, 4.3.3.5;
  ADR 0010 amendment line and section 2.3.1].
- The node key of a network is an Ed25519 key. The only entry of `NODE_KEY_SIGNING_DOMAINS` today is the envelope
  domain `pigeon.rendezvous-envelope.v1` [S, `crates/proto/src/signing_domains/registry.rs`; ADR 0001 section 2.3.1].
- The data plane splits objects into blocks "identified and verified with streaming BLAKE3", each block "verified on
  arrival against the signed manifest" [S, design 4.3, decided by the verdict of ADR 0009]. The study cites this as
  ADR 0009; ADR 0009 itself does not publish it. Not decided: the manifest format and the block size, a configuration
  value (O3). Rule (c) needs only that a block is a byte string of the configured block size that the challenger can
  hold whole.

## 2. Decision

### 2.0 The rules and where each one lives

| Rule | Decides | Question |
| --- | --- | --- |
| (a) | The placement function: inputs, score, tie-break, correction pass, diversity filter, responsible set | Q1, Q3 |
| (b) | The signed capacity declaration: fields, signer, carriers, rate limit, expiry, gone nodes | Q3 |
| (c) | The weight cap and the random-block challenge, with who may challenge and what a failure does | Q3 |
| (d) | At-quota behaviour, the redirect marker and its reserve, the warnings | Q3 |
| (e) | Loss handling per class of object and the typed `ObjectUnavailable` | Q2 |
| (f) | Repair with a grace period, the node-gone rule, smoothing of `N` in the public network | Q2 |
| (g) | What is deferred: client audit and re-seed, erasure coding, archive overflow | Q2 |

Where the code of each piece lives, by the placement rule of ADR 0028 section 2.2 and the crate rules of ADR 0004
section 13.2 [S]. This is a design: the building work may refine file names, not crates.

| Piece | Crate | Reason |
| --- | --- | --- |
| Declaration record: wire form, limits, canonical decode, domain strings | `pigeon-proto` | A node and a client both parse it (ADR 0028 2.2 item 1) |
| Verification of a declaration, the challenge answer function, the placement score and the fixed-point `ln` | `pigeon-crypto` | A hash or a signature check: only `crypto` depends on hash and signature libraries (ADR 0004 13.2); a rule whose inputs come from a cryptographic act stays in that crate (ADR 0028 2.2 item 2) |
| The holder list: the correction pass, the diversity filter and the responsible-set walk, as one pure function over values (members; the effective weights, a `pigeon-crypto` type minted only from a `VerifiedCapacityDeclaration`, from the public `v_i = 1` default or as zero, so no caller passes an unverified weight; domains; key; `k`; the live and room flags, which can only remove a node) | `pigeon-crypto`, beside the score | Nodes run it (repair, the redirect walk, the check before a delete, a member choosing a block to challenge) and clients run it (reads). `node` may depend on `proto`, `crypto` and `net`, never on `core` (ADR 0004 13.2), so a rule that `node` also runs lives in `proto` or `crypto` (ADR 0028 2.2 item 1); its weights come from verified declarations (item 2). One implementation for both |
| The challenge verdict: the constant-time compare of an answer and the own-view weight it gives | `pigeon-crypto` | Node and client challengers both run it (ADR 0028 2.2 items 1 and 2) |
| Challenge handler, budgets, deadline, redirect marker store, quota warnings | `pigeon-node` | I/O and a clock (ADR 0028 2.2 item 4) |
| Challenge issuing, `Have` probes and the store of the own-view weights | `pigeon-node` (a member or a public peer) and `pigeon-sdk` (a client) | I/O and a clock; each calls the functions of `pigeon-crypto` above and holds no rule of its own |
| Client audit | `pigeon-sdk` | I/O and a clock |

### 2.1 Q1: partial replicas

1. There is one placement function (rule (a)) for full mode and for `k` mode. A node's quota enters it only as its
   declared, capped weight (rules (b) and (c)). A reader computes the holders of an object locally from the member
   list and the declared weights; no lookup is needed [D, study 1b].
2. The holders of an object are the `k` best nodes of the order of rule (a). When the declared quotas sum to
   `Q >= k * D` (`D` = bytes of data) every object has exactly `k` copies; when `Q < k * D` the network is
   under-replicated by `k * D - Q` bytes and the owner is shown that number, in bytes. A network is never silently
   under-replicated [D].
3. Discovery order: the computed holders first; `Have(key)` to the other members only as a fallback, and only while
   `N <= 1.25 T` (at most 19 asks of about 100 bytes per miss in full mode) [D]. An ask reveals the key hash to the
   node asked, so the computed holders are asked first [D]. Reconciliation sets that a member already holds give the
   inventory of its peers for free [S, 4.4].
4. A node may keep an extra set of the objects its own clients asked for, at most a fraction `p` of its quota
   (NV 5). It adds no durability and no weight and is a read cache [D]. In M2 `p` is 0: there is no read cache.
5. Rejected for Q1: "newest first, evict old" (it contradicts 4.5 and drops data from the owner's view) and
   "first come, never evict" (newest objects exist only on big nodes and nothing bounds the minimum number of copies)
   [D, study 1a].

### 2.2 Rule (a): the placement function

**Inputs.** `key`: the 32-byte key of the object. `members`: the node keys of the network, from the certificates of
the governance log in a private network and from the reader's routing-table view in the public one. For each member:
the effective weight `w_i` of rule (c) and a diversity domain `d_i`. `k`, and `scheme_version` (one byte, 1).
**A member whose `w_i` is zero is removed before any scoring**, so the score never divides by zero: a gone node, a
member below `q_min`, a member with a declared weight of zero, and, in a private network, a member with no live
declaration from any carrier of rule (b) (the sealed envelope or the membership-gated fetch). If no member is
left, there are no holders: writes are refused with `QUOTA_EXCEEDED` and the owner is told that no node counts.

**Diversity domain.** Private network: the owner account named in the node's certificate. Public network: the
network prefix the reader observed for the node's address, of the length of NV 17 (IPv4 /16, IPv6 /32; an
IPv4-mapped IPv6 address counts as its IPv4 address); a declared domain would be a claim the node could choose [D].

**Order in a private network (weighted rendezvous).**

```
h_i = first 8 bytes, big endian, of
      SHA-256("pigeon.placement-score.v1" || scheme_version (1) || node_key_i (32) || key (32))
u_i = (h_i + 1) / 2^64                       in (0, 1]
s_i = -ln(u_i) / w_i                         smaller is better
```

The holders are listed by ascending `s_i`; an equal `s_i` (a collision of `h_i`, so about 2^-64) is broken by the
smaller `node_key_i`, compared as bytes. The order is total. This is the exponential race of the study's section 3,
whose first place goes to node `i` with probability `w_i / sum(w)` (a property of the exponential race) [D].

**Order in the public network (virtual nodes).** Each node has `v_i = ceil(w_i / q_unit)` virtual positions (`q_unit`:
NV 15). Position `j` is `SHA-256("pigeon.placement-vnode.v1" || node_key_i || u32 BE j)`. The distance of a position
to the key is the XOR of the two 256-bit values, read as a big-endian integer; the distance of a node is the smallest
distance of its positions; nodes are listed by ascending distance, ties as above. The cost grows with `V = sum(v_i)`
in routing entries and republish work, and the share noise is about `1 / sqrt(v)`: 100 % at `v = 1`, 10 % at `v = 100`
[D, study 3, option B]. A public reader that has no declaration of a node in its routing table uses `v_i = 1`, the
least a node can have, which silence cannot grow; a node with `w_i = 0` has no position.

**Arithmetic.** The score is computed in integer or fixed-point arithmetic. Floating point is refused: two
implementations must give one order, bit for bit, and `ln` of a float is not specified to the last bit across
platforms [D]. The fixed-point `ln`, its precision and its known-answer vectors are fixed by the building work
(NV 18); a vector file pins every order.

**Correction pass.** Successive sampling without replacement under-fills the big nodes. With 24 nodes of weight 2 000
and 8 of weight 10 000 and `k = 8`, a big node's share of the copies is `k * w / sum(w) = 0.625` and a small node's
is 0.125, but the race gives them inclusion probabilities of **0.555** and **0.147** [V, section 10]. A correction
pass therefore replaces the effective weights `w_i` by adjusted weights `w'_i` that depend only on the declared
weight vector and `k`, chosen so that every node's inclusion probability equals its share
`min(1, k * w_i / sum(w))`. The pass is deterministic, in the same arithmetic as the score, and every reader and node
computes it from the same vector. Its algorithm, its iteration limit and its tolerance are not in the study: NV 18.
Its acceptance test is the simulation of section 10 and also weight vectors at the cap of rule (c): with the pass,
every node's inclusion probability is within the tolerance of its share. The vector file of NV 18 holds one vector
for each case above: a zero weight, an empty counted set, a private member with no declaration, a public node with no
declaration, and a vector at the cap.

**Diversity filter.** The order is walked from the best; a node is skipped when a node of the same diversity domain is
already chosen for this key; the walk stops at `k` chosen nodes. If the order ends with fewer than `k` chosen, the
skipped nodes are added in their order of rank until there are `k`, and the shortfall of distinct domains is counted
and shown to the owner [D, study 2a option D].

**Responsible set (redirect).** The responsible set of a key at a time is the first `k` nodes of the filtered order
that are live (rule (f)) and have room (rule (d)). A node that refused the write because it is at quota is skipped
and the walk continues. A copy that sits on a node beyond the first `k` of the order because the closer ones were full
is a held copy of the responsible set, so repair (rule (f)) never moves it back and never counts it as a missing copy
[D]. The walk of a write is bounded by `max_redirect_steps` (NV 22): each node of the member list is tried at most
once per write or read.

**What changes the order.** A change of a member's weight moves about `D * k * |dq| / Q` bytes (the consistent-hashing
minimum) [D]; that is why rule (b) limits the rate of weight changes. The hysteresis of 4.4 stays as written, with
`N` a node count: a 100 GB node is one failure domain, not five. The check "the `k` copies are confirmed on the new
nodes before anything is deleted" uses this ordered, filtered holder set, and a quota change goes through the same
check [D, study 4].

### 2.3 Rule (b): the signed capacity declaration

**Who signs.** The node, with its per-network node key (Ed25519): the key behind its `PeerId` in that network, the same
key that signs the envelope of ADR 0010 section 2.3 [S]. No account key, mailbox key or device key signs it. The
node key is per network (private networks) or the public-network key, so the signature binds the network and the
record carries no network id [S, 4.3.3.5; `signing_domains/registry.rs`].

**Encoding.** One exact-length encoding, no varints, big-endian integers. The body is 68 bytes:

| Field | Bytes | Rule |
| --- | --- | --- |
| `format_version` | 1 | `0x01` |
| `scheme_version` | 1 | the version of the placement scheme of rule (a); an unknown value is refused |
| `node_key` | 32 | A canonical Ed25519 point encoding, not of small order, as in 4.3.3.5; its `PeerId` is the member the record is about |
| `quota` | 8 | `u64`, bytes the node offers to this network |
| `weight` | 8 | `u64`, bytes; the declared weight before the cap of rule (c); `weight <= quota` or the record is refused |
| `seq` | 8 | `u64`, one higher for every declaration; it orders only records of the same `issued_at` |
| `issued_at` | 8 | `u64`, Unix seconds; the primary freshness order of the records of one node |
| `free_bucket` | 1 | the coarse bucket of free space (NV 16); a value above the last bucket is refused |
| `archive` | 1 | `0x00` or `0x01`; any other value is refused |

The signed record is `body || signature` with a 64-byte Ed25519 signature: **132 bytes exactly**, so one value has
one encoding [D]. The signed message is `domain || body`, where the domain is
`pigeon.capacity-declaration.v1` (30 bytes), in the form `pigeon.<purpose>.v<N>` of ADR 0001 section 2.3.
**The domain is named here and not registered here**: the building work registers it in ADR 0001 section 2.3.1, in
`NODE_KEY_SIGNING_DOMAINS` and in the "designed, not yet in code" list, with the rules of that section (prefix-free
against every other signing domain of every key and against the libp2p signing contexts, never `.v10`) [S, ADR 0001
section 2.3.1]. The three hash prefixes `pigeon.capacity-challenge.v1` (rule (c)), `pigeon.placement-score.v1` and
`pigeon.placement-vnode.v1` (rule (a)) are named the same way. A second format (the dual signature below) is
`format_version` `0x02` and the domain `pigeon.capacity-declaration.v2`, never a reuse of `.v1`.

**Order of checks on receipt.** Cheap and general first; no signature work before the first six steps pass.

1. The length is exactly 132 bytes; otherwise `BadLength`.
2. `format_version`, `scheme_version`, `archive` and `free_bucket` are in range, and `weight <= quota` (`NotCanonical`).
3. `node_key` is a canonical point, not of small order (`NodeKeyNotCanonical`), and is the key of the member the
   reader expected: the authenticated peer of the connection, or the member named by the envelope (`WrongSigner`). In a
   private network the `PeerId` must be in the reader's membership at its log head (`SignerNotMember`).
4. `issued_at <= now + skew` (`IssuedInFuture`) and `now < issued_at + declaration_ttl` (`Expired`); `skew` is the
   node's configured clock skew, `declaration_ttl` is NV 2, checked arithmetic.
5. **The pair (`issued_at`, `seq`) is higher, compared in that order, than the pair of the last record the reader
   accepted for this `node_key`; otherwise `Stale`**. This refuses a `seq` at or below the last one for the same
   `issued_at`, an older `issued_at` whatever its `seq`, and the identical bytes. The reader keeps that pair in its
   store (bound below), so a restart does not reset it. A reader with no entry for the node accepts the first valid
   record. Because step 4 bounds `issued_at` by `now + skew`, a forged or faulty record, even with `seq = 2^64 - 1`,
   sits at most `skew` ahead of the clock: the honest node's next record is accepted once its clock passes that
   `issued_at`, and rule 6 then also refuses its record for `declaration_interval` (`weight_period` when the forged
   record changed the weight), so a node can be locked out for at most `skew` plus that interval and never for good. A
   `seq` alone never orders records across different `issued_at`.
6. The rate rule: a record whose `weight` differs from the last accepted `weight` is refused (`TooSoon`) when
   `issued_at` is less than `weight_period` (NV 8) after the `issued_at` of the last accepted weight change; a record
   that keeps the weight (a refresh, or a change of only `free_bucket`, `quota` or `archive`) is refused when it is less
   than `declaration_interval` (NV 20) after the last accepted record.
7. The signature, `verify_strict` over `domain || body` (it refuses small-order keys and a non-canonical `S`, as the
   envelope does) [S, 4.3.3.5]. Only a `VerifiedCapacityDeclaration` reaches the placement function.

Steps 1 to 6 cost no signature check; each refusal is typed and carries no field of the record.

**Signature mode (a `NODE_KEY_SIGNING_DOMAINS` row).**

| Domain | Key | Mode today | Closing work and milestone |
| --- | --- | --- | --- |
| `pigeon.capacity-declaration.v1` (not registered) | node network key, Ed25519 | **Classical**, one signature | The per-network ML-DSA-87 node key and the dual node signature (stored governance, M3): the declaration moves to `format_version` `0x02`, signed by both keys, both required |

The reason for classical now: the node key has no post-quantum partner until that work exists, and an ML-DSA-87
signature is 4 627 bytes [S, ADR 0012 section 3.4], more than the 1 116 bytes the envelope keeps for capacity fields. The envelope's own
signature stays classical [S, 4.3.3.5, post-quantum note]. When the dual form lands, the envelope carries only the
declaration's `seq` and its SHA-256 digest, and the full record travels on the fetch of the public carrier below; that
change is part of the closing work. The residual of a classical declaration is T12 and R8 of section 5.

**Carriers.**

- **Private network.** The 132-byte record is one field of the sealed envelope (blob version 1, before its first
  release; 4.3.3.5), after `client_addresses`. The envelope is signed by the same key, so a member checks the envelope
  and then the record with the one function above; the record is verifiable on its own wherever a member got it
  (envelope, relay, fetch). Cost: 64 bytes more than a record without its own signature, and one more verification
  per envelope [D]. Sizes: the 2 447 bytes of the other envelope fields of blob version 1 plus 132 make 2 579 of the
  8 190-byte cap, and 984 of the 1 116 bytes kept for capacity fields stay free [D, 4.3.3.5]. The envelope carries the record current when it was sealed; a new declaration does not re-seal
  the envelope, because readers also take it from the fetch below.
- **Private network, the membership-gated fetch.** A member also fetches the record of each other member over a
  connection that passed the membership gate [S, ADR 0003 3.3], so a member's weight never depends on holding a
  rendezvous slot (row T13 of section 5):
  - **Request:** `u8 version (0x01) || node_key (32)`, **33 bytes exactly**; a request of another length or an unknown
    version is refused before any parse (`Malformed`). It is the request of the public carrier below, behind the gate.
  - **Answer:** the **132-byte record** the answering member holds for that `node_key`: its own, or the last record it
    accepted for another member (its store below), or the typed refusal `NotHeld` of a few bytes. The asker reads at
    most 132 bytes and drops an answer of any other length before any check.
  - **From whom:** the member named by `node_key` first; when it gives no live record (unreachable, `NotHeld` or a
    refused record), one other member, taken in turn among the members not yet asked for that `node_key` since the
    asker's last accepted record of it. Per `node_key` the asker sends at most these two fetches per
    `declaration_interval` (NV 20).
  - **Answerer bound:** counted per asking member (its authenticated `PeerId`, over all its connections), before any
    store read: a request whose `node_key` is not a member at the answerer's log head gets `NotHeld`; a second request
    for the same `node_key` within `declaration_interval`, or a request beyond the member count of requests within
    `declaration_interval`, gets `TooSoon`. The state per asking member is at most the member count of entries. A member
    can therefore take at most the member count times 132 bytes per interval over any number of connections, and every
    answer comes from the bounded store, so a fetch causes no disk read and no signature work at the answerer [D].
  - **Validation:** steps 1 to 7 above, where the member step 3 expects is the `node_key` of the request (it must be a
    member at the asker's log head), whoever answered. A member that relays another member's record cannot forge it
    (signature) or roll it back (step 5); it can only withhold it or serve an older live one: step 5 refuses that once
    the reader holds a newer record, and a reader with no entry can be given it, stale by at most `declaration_ttl` (T8,
    R5). The reader keeps the newest record from any carrier, ordered by step 5.
- **Public network.** The record is returned by a request on a Pigeon stream protocol of the node (the protocol id
  belongs to the wire work), with the 33-byte request and the 132-byte answer of the fetch above for the node's own
  record, and cached by the reader under `node_key`. A reader fetches it when it first dials a node and again at most
  once per `declaration_interval` (the fetch protocol and the store below are built with the declaration work); it never
  needs the record's freshness for correctness, because a stale `free_bucket` costs at most one refused write that goes
  to the next node of the order. The node answers only its own record, at most once per connection per
  `declaration_interval` (a repeat gets `TooSoon` before any read); the connection limits by source prefix of ADR 0018
  section 5 bound the connections.
- **The carrier is not the libp2p Identify record.** Identify carries only an unsigned `agent_version` and
  `protocol_version` string and an optional signed peer record whose signed bytes begin with the libp2p domain
  `libp2p-peer-record` (or the legacy `libp2p-routing-state`) and a fixed payload type, and whose payload is a peer id,
  a sequence number and addresses [V, `libp2p-identify` 0.48.0 `protocol.rs`, `libp2p-core` 0.44.0 `peer_record.rs`].
  Against the three points of this rule: (1) **domain:** a Pigeon field inside it would be signed under a libp2p
  domain, which ADR 0001 section 2.3.1 keeps prefix-free from every Pigeon domain, and the strings are unsigned and
  free-form; (2) **canonical form:** the payload is protobuf, which has no single encoding for a value (field order,
  unknown fields), and the strings have no length rule; (3) **signature mode:** one signature by the node key only, so
  the dual form could not be added. Each point alone refuses it [D].

**The reader's store is bounded.** A reader keeps one entry per node key: the pair (`issued_at`, `seq`) of the last
accepted record, the `issued_at` of the last weight change, and the cached record (132 bytes), from which a member
answers the membership-gated fetch. Entries exist only for
authenticated peers of the network: at most the member count in a private network and the routing-table size in the
public one, so a network-input flood cannot grow it. When the public store is full the entry seen longest ago is
evicted; an evicted node falls back to "no record" and the reader accepts the next valid one, which T8 bounds to
`declaration_ttl` of staleness.

**Who may read it.** Members in a private network (it travels in the sealed envelope and on the membership-gated
fetch); any dialer in the public one.
The privacy consequence is row T9 of section 5.

**A node that is gone.** The declaration of a node is live for `declaration_ttl` after its `issued_at`. A node that
is online reissues it before it ends (a later `issued_at` and a higher `seq`, so a bound of one record per
`declaration_interval`). A reader that
holds no live declaration of a member, and has had no authenticated contact with it for the node-gone threshold
(NV 2), counts it as gone: weight zero in rule (a), no challenge, no repair target (rule (f)). The old record is not
deleted and not trusted again: a node that returns publishes a new record with a later `issued_at`. A member removed
from a private network (expelled, or its certificate ended) loses its record at once, since step 3 refuses a signer
that is not a member. Nothing is deleted from the node's own store by this rule.

### 2.4 Rule (c): the weight cap and the random-block challenge

**The cap.** A reader's effective weight of a member is

```
w_eff = min(weight, quota, c * median(quota of the members that count))
```

`c` is NV 4. A member counts when its quota is at least `q_min` (NV 9) and it is not gone; **a member that does not
count has `w_eff = 0`**, so an empty counted set gives every member zero weight and the median is never taken of
nothing. **Exception, public network only:** a node with no declaration takes `v_i = 1` (rule (a)) and is not in the
median set. The median of an even number of quotas is the lower middle one, in integers, never an average. A declaration
above the cap is not refused; the reader clamps it. The largest ratio between two effective weights (NV 10) is implied
by the cap, at most `c * median / q_min`, and has no setting of its own. Weighted placement removes most off-closest
copies: at 80 % fill with 24 nodes of 20 GB and 8 of 100 GB, 31.7 % of copies sit off the `k` closest when unweighted
and 0.0 % when weighted; at 90 %, 36.5 % and 2.8 % [M, `sim3.py`].

**The challenge.** A challenger asks a node to prove that it holds a block it declared.

```
request: u8 version (0x01) || object key (32) || u32 BE block index || nonce (32)        69 bytes exactly
answer : SHA-256("pigeon.capacity-challenge.v1" || nonce (32) || block bytes)           32 bytes exactly
```

- The nonce is 32 bytes, one per request, used for one request and never again. It is drawn by a new draw function
  of `pigeon-crypto` (named by the building work) with the rules of row 12 of ADR 0013 section 3.3: hedged under rule
  D3 of section 3.2, `S` the node hedge key `NHK` at a node [S] and the client hedge key `HK` at a client [D], context
  the process start time in milliseconds and the process counter (each `u64` big endian), domain
  `pigeon.random.capacity-challenge-nonce.v1` (named here, not registered). It is not `random::node_challenge_nonce`:
  that function is row 12 itself, with its own domain, `NHK` only and a single permitted caller in `node`, so it
  carries neither a second domain nor a client draw. The new function has its own row in ADR 0013 section 3.3, row
  43 (rows 37 to 40 are named by ADR 0031 and rows 41 and 42 by ADR 0032), and its own call
  sites restricted as ADR 0013 section 3.8 rule 4 restricts those of row 12.
  A node before its persistent secret exists uses the OS generator alone, as row 12 does; T10 states that residual.
- **The answer is a domain-separated hash over the nonce and the whole block.** It is computed only in `pigeon-crypto`
  (ADR 0004 13.2), never in `node` or `sdk`. The challenger recomputes it from the bytes of the block it holds and
  compares in constant time. Because the nonce is fresh and chosen by the challenger, **the answer cannot be derived
  from the block id, the manifest, a stored hash or a precomputed table**: the only input that yields it is the full
  block bytes read after the request arrived [D].
- The challenger must hold the block bytes: a member picks a block of its own store for which the challenged node is
  in the responsible set; a client or a public-network peer that holds none first fetches a block (its cost is a block
  of download) [D].
- **Which block.** A block the node acknowledged storing at least `challenge_settle` ago (NV 19), so "not held"
  means a lie or a loss, never lag [D]. The node reads exactly one block: no range, no count field.
- **Probes.** A round is `m` requests, each with its own nonce and a randomly chosen block (NV 11: `m = 20`). A node
  that lacks a fraction `p` of its objects is caught by at least one probe of a round with probability
  `1 - (1 - p)^m`: 87.8 % at `p = 0.10`, `m = 20` (the study's 88 %), 64.2 % at `p = 0.05`, 18.2 % at `p = 0.01`
  [D, section 10]. Rounds repeat at the challenge round cadence (NV 11, open), and `r` rounds catch it with
  `1 - (1 - p)^(m * r)`.
- **Deadline.** The answer must arrive within `challenge_deadline` of the request (NV 19), set below the time to fetch
  the block from another holder over the data plane, so that answering by fetching on demand fails or costs the
  node a block of bandwidth per challenge [D]. A node that outsources its storage to a colluding peer with a fast link
  is not caught by this: row T4 of section 5.

**Who may challenge, and the bounds.**

| | Private network | Public network |
| --- | --- | --- |
| Who | Members only: the request comes over a connection that passed the membership gate [S, ADR 0003 3.3] | Any peer |
| Budget | Counted per source prefix (IPv4 /32, IPv6 /56, ADR 0018 section 5) [S] before any disk read: at most `challenge_budget` blocks per prefix per `challenge_budget_period` | The same, and the same node-wide ceiling |
| Node-wide | At most `challenge_ceiling` of the node's read budget goes to challenges | The same |
| Request | Exactly 69 bytes; a different length is refused before any parse | The same |

(`challenge_budget`, `challenge_budget_period` and `challenge_ceiling` are NV 12.) **No I/O amplification:** a request
names one block, so the node reads at most one block per request; the budget is checked first, and every request that
passes the length check is charged one block to its prefix budget before the held lookup, so `NotHeld` answers spend the
budget too, so a request that is over budget, malformed, for a block the node does not hold or of an unknown version
costs no disk read and gets a typed refusal of a few bytes (`OverBudget`, `Malformed`, `NotHeld`). The disk bytes one
source prefix can make the node read are bounded by `challenge_budget` times the block size per
`challenge_budget_period`, not by the number of requests [D]. The answer is 32 bytes. The challenger's own cost is the
same read: it must read the block to check the answer.

**What a failed challenge does.** A failure is any reply to a well-formed request for a block the node acknowledged at
least `challenge_settle` ago other than the correct 32-byte answer within `challenge_deadline`: a wrong answer, no
answer, a closed stream, `NotHeld`, `Malformed`, and `OverBudget` when the challenger sent from its source prefix no
more than the floor of NV 12 (40 blocks) in the current `challenge_budget_period`. A refusal is never a way out:
otherwise a node that lacks the block answers `OverBudget` to every probe. A challenger behind a prefix shared with
others can see a false failure, in its own view only (T5). It acts **only on the challenger's own view of the challenged
node**, in both kinds of network:

- The challenger sets that node's effective weight to zero in its own placement and read order for
  `challenge_local_period` (NV 22: the node-gone threshold, 24 h), and records the failure in its own log for its
  operator. It sends no report.
- No node ever demotes, expels or ignores another node because a third party said it failed a challenge: a message that
  claims a failed challenge is not a type of this protocol, and a node that receives an accusation has nothing to
  act on [D].
- **Private network:** an administrator who sees the failures in operator logs may expel the node through the governance
  log with the existing majority rule [S, 4.6]; the log entry is a human decision with the signatures that
  already govern it, never an effect of the challenge. Object loss needs all `k` holders to lie, which has probability
  about `a^k` for a share `a` of the declared weight [D, study 3].
- **Public network:** nothing beyond the challenger's own view. There is no shared ban list and no accusation.
- Consequence: members' views of a node's weight can differ, so their orders differ; a read that does not find the
  object at the computed holders falls back to `Have` (section 2.1 item 3). A difference costs probes, never
  correctness [D].

**The proof of work bounds identities, not capacity.** The proof of work of the node `PeerId` (design 4.4; ADR 0018
section 11 for clients, which carry none; [ADR 0034](0034-node-peerid-proof-of-work.md) for nodes) raises the cost of
creating identities. It says nothing about the capacity an identity claims: the cap and the challenge are the defence
against a claim that is false.

### 2.5 Rule (d): at quota

- At quota the node answers `QUOTA_EXCEEDED` [S, ADR 0014 error 7] to a write, with the hint "try other nodes", and
  refuses incoming replicas the same way. It never evicts [S, 4.5]. It keeps serving reads, redirect markers and
  reconciliation. The quota work gives the node a pre-flight answer before any byte of the object is sent (the study
  cites an `admit` pre-flight of the earlier design) [D].
- **Redirect marker.** A node that refuses a write which passed all its other checks stores a marker of about 64 bytes:
  "key `x` was refused here". A reader that asks the node for `x` and finds only the marker continues down the order of
  rule (a). The marker draws from a reserve of the quota, **a fraction of the quota (NV 6: 1 %) that writes cannot
  use**;
  when the reserve is full the node stops making markers and answers `QUOTA_EXCEEDED` without one (the reader then
  uses the order and `Have`), so a flood of refused writes is bounded by the reserve and evicts nothing [D]. A marker
  is removed when the node has room again and takes the copy back through reconciliation, and never otherwise.
- **Warnings** at three fractions of quota (NV 7: 80, 90 and 95 %) in the administration UI, in the node status file
  and in the coarse `free_bucket` of the declaration; and a network-level notice when the headroom drops under a
  threshold (NV 13: the headroom falls below the share of the ideal capacity `sum(quota) / k` that the first warning
  leaves free, 20 % with the values above). The headroom shown to the owner is the minimum over the placement,
  `sum(free) / k` for ideal weighted placement, not `sum(free)` [D].
- Redirect alone is cheap (96.8 % of the ideal in the mixed case) but leaves 31.7 % of copies off the closest set at
  80 % fill, so readers pay probes and markers; weighting removes almost all of it [M, `sim.py`, `sim3.py`]. Both are
  decided together.

### 2.6 Rule (e): loss handling and `ObjectUnavailable`

**The typed error.** A read that finds no live copy returns the typed error `ObjectUnavailable` (never a string, never
"lost"): it carries the object key and the number of holders asked and nothing else. A node never declares an object
lost, only unavailable: copies on powered-off disks may return [D].

**Detection.** Only a client can know that an object with no holder existed: it holds a manifest or an id. A node knows
the set of objects of full mode (members reconcile it) and can show "known objects with no reachable holder" there; in
`k` mode only clients know [D].

**Recovery per class** (all [D]):

| Class | After total loss | Recovery |
| --- | --- | --- |
| Message in flight | The sender shows "No confirmation so far. This person may have it." | ADR 0021 section 2.6.2 governs. While no node took the copy, the outbox sends the **same sealed bytes** again. After every holder of a copy a node took is lost, the only recovery is **one re-seal**: the same message id and history index, a new ratchet step and a new blob (once a node took the copy the outbox keeps no blob, only the awaiting record, and a copy the receiver already opened would be a replay it refuses). A second loss ends the text as `Failed(Unacknowledged)` or `Failed(Unanswered)`, shown to the user and never silent; there is no other resend path |
| Mailbox registration | The recipient cannot read | A device registers again with the same key; what a registration after total loss means under "first writer wins" is the open point O2 |
| `IdentityDoc`, `DeviceList`, `Profile` | Absent | Any client republishes them [S, 4.7 item 1] |
| Static bundle, one-time prekeys | Absent | The device republishes; a lost pool gives a bundle without a one-time prekey, which PQXDH accepts [S, 4.5] |
| History object | A gap "N messages unavailable" with "Restore from this device" | A device that holds the local copy re-encrypts it under a **new object id** and updates the index: every encryption draws a fresh id [S, ADR 0019 section 2.4]. A device that never held the data cannot recover it |
| Attachment | "File unavailable" | Any device that downloaded it re-seeds the same blocks, which are verified by their hashes; else "ask the sender" |
| Admin view | Histogram of the minimum and average copies [S, 4.4] | "Cannot repair, X GB short" |

### 2.7 Rule (f): repair, grace and the gone rule

- **Repair** runs in `k` mode: swarm members re-replicate an object that has fewer than `k` live copies onto the next
  nodes of the responsible set after `G_repair` (NV 1: 1 h) of the holder's absence. A reboot or an outage shorter than
  the grace triggers nothing; a false trigger wastes `k * D / N` bytes [D].
- **Cost.** The bytes to repair are the sum over objects of the missing copies times their size. With 24 of 32 nodes
  lost and `D = 100 GB`, about 6 copies per object are missing: roughly **560 GB** over 8 survivors [D, study 2a].
  Repair fits only if the survivors can hold `k * D`; with 8 nodes of 20 GB they cannot, and the quota refuses
  (rule (d)). Repair leaves a reserve for new writes (NV 21): it stops when the free space falls under the reserve,
  and new writes keep priority.
- **Gone.** A node that has been absent for the node-gone threshold (NV 2: 24 h) leaves the placement (its weight is
  zero, rule (b)); the copies made during repair then become the responsible set. Before that, a returning node resumes
  its place. The copies made by a repair that a returning node makes unneeded are kept: nothing is deleted silently
  (O1).
- **Smoothing of `N`: public network only.** The estimate of `N` is the median over a window (NV 3: 24 h) and the mode
  may switch to full only after a dwell time (NV 3: 24 h), otherwise an outage flips the mode and every survivor starts
  pulling everything. The node switches to full only after the smoothed `N` stayed under 0.75 T without a break for
  the dwell; one sample at or above 0.75 T restarts the dwell; the switch toward `k` mode has no dwell. With these
  values no outage, isolation or routing-table eclipse shorter than 36 h flips the mode [D]. A private network needs
  neither: `N` comes from certificates [D, study 2a].
- **Repair never decides who is gone by a third party's word**; each member uses its own contact and the declarations
  it holds.

### 2.8 Rule (g): what is deferred

- **Client audit and re-seed:** each device keeps the ids of its history and attachment objects, probes `Have` in
  batches with jitter and re-uploads from local data or any verified copy. One sweep of 100 000 objects is about 10 MB
  per sweep, daily [D]. It is built with the attachment work of phase 3 and the history synchronisation, not
  here. A device that never held the data cannot repair it, and the probes add a timing pattern that the gateway
  already sees on reads [D].
- **Erasure coding:** deferred past the first version. RS(4,32) costs 8 times the storage and survives 28 of 32
  losses; RS(10,16) at 24 of 32 loses about all [D]. It changes the data plane (blocks are verified whole, repair
  decodes, mailboxes are 4 to 256 KiB), so it needs its own decision. The minimum `k` stays 8; a network that wants
  fewer losses on correlated failure sets a larger `k` in policy: `k = 16` at 24 of 32 gives 0.12 % at twice the
  storage [D, section 10].
- **Archive overflow:** optional and off by default; in M2 it cannot be turned on (the configuration refuses it, and
  `archive = 0x01` has no placement effect) while its margin (NV 14) is open. A write that finds fewer than `k` nodes
  with room may also go to an archive node, which needs at least `D * (1 + margin)` (NV 14). At least two archive nodes,
  never required for correctness; in the public network a self-declared archive counts only as one extra copy [D, study
  3, option E].

### 2.9 The mass-loss flow and the order of the work

**Flow ids.** F22 is split as F08 was (F08a, F08b); a new number would collide with the rule that later-phase flows
start at F30, and F29 to F31 are taken. Proposed titles, to be registered with the flow registry:

- **F22a**: "A swarm node goes down and the swarm repairs itself" (the existing F22, renamed).
- **F22b**: "Every holder of an object is lost: clients detect it and recover what they hold".

**Where it is built.** The building work is planned per milestone: the declaration record, the placement function
with its correction pass and vectors, and both carriers of the declaration in M2.5b; the challenge, repair and the surplus
copies of O1 in M2.6b; the recovery path of F22b (typed unavailable, re-seal, register again, history re-seed under a new id) after
the history writer, with the history synchronisation, in M2.10; O2 is decided before the mailbox renewal and re-register work
of M2.7 is built; `ObjectUnavailable`,
the copies histogram and the shortfall in bytes with the data plane in M2.3b, which also gets `Have` and the challenge
request; the redirect markers, their reserve and the warnings with the quota work in M2.7.

**Order.** This ADR, then the capacity fields of the envelope (before blob version 1 ships), then the placement and
declaration work, then the quota work and the error type with the data plane, then repair after placement, then the
audit in the attachment work.

## 3. The values

The values were decided on 2026-12-10 (section 3.1). The "Value" column gives the decided value with its reason, or
**open** with the measurement and the milestone that decide it; no code fixes an open value before it is decided.
"Kind" says where the value lives: a **constant** of the protocol (the public network has no administrators) or a
**policy** field of a private network, or both. "One value in M2" means that a private network cannot change it before
the governance operations that change policy exist (M3).

| NV | Value | Decided value, or open | Consumer | Kind |
| --- | --- | --- | --- | --- |
| 1 | `G_repair`, grace before repair | **1 h**; a policy range from 1 h up to less than NV 2. Grace stays shorter than gone; lower gives false triggers (`k * D / N` bytes each), higher leaves objects on `k - 1` copies longer | Repair work | policy and constant |
| 2 | Node-gone threshold, and `declaration_ttl` (one value) | **24 h**, one value in M2. It is above `G_repair` and above `2 * declaration_interval + skew` (3 h at the largest skew), so a reader that fetches once per `declaration_interval` refreshes before expiry; it is the replay window of R5. It holds because the private declaration also travels on the membership-gated fetch (2.3, T13): with the envelope as its only carrier it would have to exceed the epoch plus its window plus the skew (26 h) | Placement and repair work | policy and constant |
| 3 | `N` smoothing window, and the dwell time before 0.75 T | **Window 24 h (median); dwell 24 h**: the switch to full waits until the smoothed `N` stayed under 0.75 T without a break for the dwell, one sample at or above 0.75 T restarts it, and the switch toward `k` mode has no dwell (2.7). With no dwell an outage, an isolation or a routing-table eclipse longer than 12 h flips the node to full and it pulls everything; with 24 h nothing shorter than 36 h does. A late switch costs little: below 12 nodes, `k = 8` already holds 8 copies on at most 12 nodes | Repair work | constant (public only) |
| 4 | Weight-cap factor `c` | **4**: a constant of the public network; a policy range of 2 to 4 in a private one. `c` bounds a liar's pull (`w_eff <= c * median`); 4 clips 100 GB to 80 GB at a 20 GB median and leaves 0.0 % of copies off the closest at 80 % fill [M, `sim3.py`]; 8 doubles a liar's pull with no measured gain | Placement work | policy and constant |
| 5 | Pin fraction `p` of quota for the read cache | **0 in M2** (one value): the cache adds no durability and no weight, and adds a fill surface and a record of client reads. A value above 0 needs a measured hit rate and a new decision | Node quota work | policy |
| 6 | Redirect reserve, fraction of quota | **1 %** of quota, one value in M2. It bounds T7 (64-byte markers: about 3.1 million in 20 GB); 0 is unsafe above 1.25 T, where there is no `Have` fallback and a redirected copy could not be found | Quota work | policy and constant |
| 7 | Warning thresholds, fraction of quota | **80, 90 and 95 %**: operator notices only, no security difference | Quota work | policy and constant |
| 8 | `weight_period`: minimum time between weight changes | **24 h**, one value in M2. Shorter raises the move amplification of T6 (`D * k * \|dq\| / Q` per change); longer extends how long a forged weight holds under T12 (period plus skew) | Placement work | policy and constant |
| 9 | `q_min`: smallest quota that counts as a swarm member | **Open**: measured by a re-run of `sim3.py` in M2.5b, as the smallest quota that adds placement value at the mixes of the study; it must be above 0 | Placement work | policy and constant |
| 10 | Largest ratio of two effective weights | **Implied**, at most `c * median / q_min` (2.4); no setting of its own. An explicit cap only if the vectors of NV 18 cannot cover the implied one | Placement work | implied by NV 4 and NV 9 |
| 11 | Challenge probes `m`, and the challenge round cadence | **`m = 20`**; a policy range of 20 to 40: 87.8 % per round at `p = 0.10`, and rounds compound as `1 - (1 - p)^(m * r)`; 40 (98.5 %) for a network that pays the reads; never below 20. **The round cadence is open**: decided in M2.6b with the challenge work | Challenge work | policy and constant |
| 12 | `challenge_budget` per source prefix, `challenge_budget_period` and `challenge_ceiling` | **Open**, all three measured in M2.6b on nodes of the test network, from the node read budget. Floor: the budget is at least 40 blocks per prefix per budget period, so one honest round of the largest `m` from one prefix fits. The ceiling of M2.6b is provisional; the data-plane benchmark before Gate M5 makes it final (T5) | Challenge work | constant |
| 13 | Network headroom notice threshold | **The first warning threshold of NV 7**: the notice shows when the headroom `sum(free) / k` falls below the share of `sum(quota) / k` that this threshold leaves free (20 % with the values of NV 7); no setting of its own. Operator notice only | Quota work | follows NV 7 |
| 14 | Archive margin | **Open**: archive overflow cannot be turned on in M2 (the configuration refuses it; 2.8), so no value is needed before it can | Placement work | policy |
| 15 | `q_unit` of a virtual position | **`q_unit = q_min`**: every counted member has at least one position, and a node has at most `ceil(c * median / q_min)` positions, a bound set by the cap and not by network input. The share noise is confirmed by the re-run of `sim3.py` in M2.5b | Placement work | constant (public only) |
| 16 | The buckets of `free_bucket` | **4 buckets**: the value is the number of thresholds of NV 7 the node has reached (0 to 3); 4 to 255 are refused. At most 2 bits per declaration (T9), the fewest that carry the warnings | Declaration work | constant |
| 17 | Prefix length of the public diversity domain | **IPv4 /16, IPv6 /32**; an IPv4-mapped IPv6 address counts as its IPv4 address. Source: the network groups of Bitcoin Core (`src/netgroup.cpp`, `GetGroup`), coarser than the limits of ADR 0018 section 5 as required. Too coarse is safe: the fill-back of 2.2 adds the skipped nodes, so the cost is a counted shortfall, never a missing copy. A confirmation on real Amino address data needs a public measurement, which is not run | Placement work | constant (public only) |
| 18 | Correction-pass algorithm, iteration limit, tolerance; fixed-point `ln` and its precision | **Open**: a design with its vector file, made by the placement work in M2.5b | Placement work | constant |
| 19 | `challenge_settle` and `challenge_deadline` | **Open**, measured in M2.6b on nodes of the test network. Rule: the deadline is below the lowest measured one-block fetch from another holder and above the measured honest answer time (block read and SHA-256, p99, on the slowest supported disk class); if there is no gap, T4 is not defended by the deadline and the challenge work says so. `challenge_settle` is at least the measured p99 from the write acknowledgement to the block on disk | Challenge work | constant |
| 20 | `declaration_interval`: minimum time between two declarations | **1 h**: a forged or faulty record locks a node out for at most `skew + declaration_interval`, 2 h at the largest skew (2.3 step 5, T12); 24 records of 132 bytes per node per day; it meets NV 2 above; a new declaration re-seals no envelope (2.3) | Declaration work | constant |
| 21 | Reserve that repair leaves for new writes | **Open**: decided in M2.6b from the mass-loss scenario of F22b. Rule: repair stops when the free space falls under the reserve; the reserve is at least the bytes to repair divided by the measured repair rate, times the measured write rate; a fraction of quota, as NV 6; new writes keep priority | Repair work | policy and constant |
| 22 | `max_redirect_steps` and `challenge_local_period` | **`max_redirect_steps` is the size of the member list of rule (a)** (certificates in a private network, the reader's routing view in the public one): each node is tried at most once per write or read, no separate constant. **`challenge_local_period` is NV 2 (24 h)**: a node that failed is treated in the challenger's view as gone for the same time; 1 h would re-admit a liar every hour | Placement and challenge work | constant |

Rows 1 to 8 and 13 are the values the study tagged as open (row 5 without a number). Row 11 is the study's probe
count. Rows 9, 10, 12 and 14 are needed by rules (c) and (g) and have no number in the study. Rows 15 to 22 are values
this ADR found it needs.

### 3.1 Decision rows

| Topic | Decision |
|---|---|
| Placement, capacity and loss values (decided on 2026-12-10) | `G_repair` 1 h (policy from 1 h to less than the gone threshold); node-gone threshold and `declaration_ttl` 24 h, valid with the membership-gated fetch of the private declaration; `N` smoothing by a 24 h median with a 24 h dwell before full mode, restarted by any sample at or above 0.75 T, no dwell toward `k` mode; `c = 4` (private policy 2 to 4); pin fraction 0; redirect reserve 1 % of quota; warnings at 80, 90 and 95 %; `weight_period` 24 h; the weight ratio implied by the cap; `m = 20` (policy 20 to 40); headroom notice at the first warning threshold; `q_unit = q_min`; `free_bucket` in 4 buckets; diversity prefix IPv4 /16 and IPv6 /32; `declaration_interval` 1 h; `max_redirect_steps` the size of the member list; `challenge_local_period` 24 h. Open with their milestone: `q_min` (M2.5b), the challenge budget, budget period, ceiling and round cadence (M2.6b; the ceiling final before Gate M5), the archive margin (archive overflow off in M2), the correction pass and fixed-point `ln` (M2.5b), the challenge settle time and deadline (M2.6b), the repair reserve (M2.6b). Homes: design `networks.md` 4.4 and 4.4.2, ADR 0021 section 2.0, design `governance.md` 4.6, design `product.md` 6.4, threat model sections 2.1, 3 and 3.1 (section 3 above) |

## 4. Edits this ADR forces

The files are the homes of the design (the design index maps each old section number to one file); the old index
`v1-design.md` is never edited. "Design `x.md`" is a file of the unpublished design folder. "State" says whether the
edit is written; an edit not yet written comes with the building work of its milestone (section 2.9).

| File | Section anchor | Sentence or field to add | State |
| --- | --- | --- | --- |
| Design `networks.md` | 4.4 Swarms, "Partial replica" | The rule of 2.1: one placement function, deficit in bytes, `Have` fallback | Written 2026-12-10 |
| Design `networks.md` | 4.4, "Replication adapts" and "Synchronization"; a new subsection 4.4.2 | Weights, diversity, the declaration and both of its private carriers, the challenge, repair with grace, node-gone, typed unavailable, smoothing of `N` (public only), with the values of section 3 | Written 2026-12-10 |
| Design `networks.md` | 4.3.3.5 body table and 4.3.3.1 | The field `capacity_declaration`, 132 bytes, after `client_addresses`; sizes and the 984 bytes left | Written 2026-12-10 |
| `docs/adr/0010-rendezvous-on-amino.md` | 2.3.1 envelope | The same field, before blob version 1 ships | Written 2026-12-10 (amendment line of its Status) |
| `docs/adr/0001-seed-and-identity-derivation.md` | 2.3.1 registry; `signing_domains/registry.rs` | The four strings of 2.3 and 2.2; the node-key rule row | With the declaration work (M2.5b) |
| `docs/adr/0013-randomness.md` | 3.3 inventory | Row 43, the capacity challenge nonce: a new draw function with the hedge rules of row 12 (`NHK` at a node, `HK` at a client), domain `pigeon.random.capacity-challenge-nonce.v1`, call sites restricted as for row 12 (section 3.8 rule 4) | With the declaration work (M2.5b) |
| `docs/adr/0009-data-plane.md` | Status; 2.1 and a new subsection | A pointer line now; the `Have` request and the 69-byte challenge request and 32-byte answer with the data plane | Pointer written 2026-12-10; the subsection with the data plane (M2.3b) |
| `docs/adr/0014-identity-record-transport.md` | 5, O1 and O6 | O6: intake bounded by the same quota rules as rule (d); O1: the custodian route is unchanged | Written 2026-12-10 |
| `docs/adr/0019-encrypted-history-format.md` | 2.4 | Re-seed of a lost history object is a re-encryption under a new id | Written 2026-12-10 |
| `docs/adr/0021-mailbox-write-permission.md` | 2.0 quota | At-quota behaviour, the redirect reserve and the warning thresholds | Written 2026-12-10 |
| `docs/guide/node.md` | "The data directory" | The quota, reserve and warning settings of the node | With the quota work (M2.7) |
| Design `governance.md` | 4.6 default policy | Policy fields: weighted yes or no, `G_repair`, the node-gone threshold, `c`, the pin fraction, the redirect reserve, the warnings, `weight_period`, `q_min`, the probe count, the archive margin and the repair reserve (every row of section 3 whose kind is policy and that has a setting) | Written 2026-12-10 |
| Design `product.md` | 6.4 States and errors | "File unavailable", "N messages unavailable", "cannot repair, X GB short" | Written 2026-12-10 |
| `docs/security/threat-model.md` | 2.1 (what each actor learns); 3; 3.1 | A row for the declared quota and fill level and the holder probe; a row for the capture of the rendezvous slots (T13); the entry of the three custom constructions; the correlated-failure bound `C(n,k) / C(N,k)` | Written 2026-12-10 |
| `e2e/flows.yaml` and `e2e/README.md` | v1 flows | F22 renamed F22a; F22b added with its red test | Written 2026-12-10 |

## 5. Security

Reviewed attacks: lying capacity, placement bias, the proof of work bounding identities and not capacity, the challenge
as an attack surface, the declaration as a signed input, and the carriers of the private declaration. Each residual has
the form of threat model section 2.12: the attacker, the bound today, what closes it (or "inherent"). An integrity
residual has a bound written here.

### 5.1 Checklist

| Item | Finding |
| --- | --- |
| DoS cost paid before rejection (declaration) | Steps 1 to 6 of 2.3 are length, range, one point check, two comparisons and a store read: no signature. One `verify_strict` for a record that passes them |
| DoS cost paid before rejection (challenge) | A fixed 69-byte request, one budget check by source prefix, then at most one block read and one SHA-256 over it. Over budget, malformed, unknown version or not held: no disk read, typed refusal of a few bytes |
| Canonical form of every signed or hashed input | Declaration: 132 bytes, fixed layout, `weight <= quota`, 0 or 1 flags, canonical key; challenge: fixed layout, 32-byte nonce first, block last, so no input is ambiguous; score: fixed-width fields |
| Domains and prefixes | Four new strings of the form `pigeon.<purpose>.v<N>`, named and not registered; prefix-free by ADR 0001 section 2.3.1 once registered; not libp2p signing contexts |
| Signature mode | Classical today with a reason and a closing milestone (2.3, T12); `verify_strict` |
| Randomness | The challenge nonce is drawn by the new `pigeon-crypto` draw function of rule (c), domain `pigeon.random.capacity-challenge-nonce.v1`, hedged under ADR 0013 rule D3 (`NHK` at a node, `HK` at a client; OS only until a node has a persistent secret, T10), single use. Its unpredictability is the bound of T10, so it is hedged although it is not a key |
| Secrets in env, disk or logs | None: the declaration is public, the nonce is public and spent; a log line names the refusal and no field |
| Comparison | The challenger compares the 32-byte answer in constant time |
| DoS cost paid before rejection (declaration fetch) | A fixed 33-byte request, refused at any other length; one answer per `node_key` per asking member per `declaration_interval`, at most the member count of requests per member per interval, counted before the store read, from the bounded store, so no disk read and no signature work at the answerer; the asker reads at most 132 bytes and verifies a record only after steps 1 to 6 |
| Bypass paths | A relay or a client reaches the challenge handler only through the gate (private) or the budget (public); the record verifies the same wherever it arrives (envelope, membership-gated fetch, public fetch), and a relaying member can withhold or serve an older record, never a forged or rolled-back one (T13); a refusal to a well-formed probe counts as a failure, `OverBudget` within the floor included (2.4) |
| Revocation and expiry | An expelled member's record is refused at step 3; every record ends at `issued_at + declaration_ttl`; a gone node weighs zero; a record ahead of the clock by at most `skew` locks a node out for at most `skew` plus `declaration_interval` (`weight_period` if the weight changed; step 5, T12) |
| Stale-state recovery | A reader with no entry (or an evicted one) accepts the first valid record, stale by at most `declaration_ttl` (T8); a returning node issues a later `issued_at`; the store is bounded by the member count or the routing table |

### 5.2 Attacks, bounds and residuals

**T1. Over-declared capacity.** *Attacker:* an operator who declares more quota than it has, to attract writes it will
drop. *Bound today:* `w_eff <= min(weight, quota, c * median(quota))`, so a node cannot weigh more than `c` times the
median; the challenge catches a node that lacks a fraction `p` of its objects with `1 - (1 - p)^m`; in a private network
an administrator may expel; losing an object needs all `k` holders to lie, about `a^k` for a share `a` of the declared
weight [D]. *Residual R1:* a node that lacks a fraction `p` of its objects passes one round of `m` probes with
probability `(1 - p)^m`: 12.2 % at `p = 0.10`, `m = 20`, and 81.8 % at `p = 0.01` [V, section 10]. Rounds repeat and the
node must keep passing; a lost object still needs all `k` holders to lack it. *Closes it:* the round cadence of NV 11
and the budget of NV 12, decided in M2.6b, before Gate M2 (`m = 20` is decided); the remainder is inherent to a storage
claim that cannot be audited in full.

**T2. Under-declared capacity.** *Attacker:* an operator that declares little to avoid storage. *Bound today:* it
weighs less, so it gets fewer objects and gains no power over placement; below `q_min` it is not a member that counts.
No integrity effect. *Closes it:* inherent.

**T3. Placement bias by grinding node keys.** *Attacker:* generates node keys until its nodes score best for a chosen
key, to hold all `k` copies of it and withhold it (a copy it altered fails the BLAKE3 check against the signed
manifest on the reader, design 4.3). *Bound today:* the score is a hash of the node key and the key, so a key must be
ground for each target; one node among `N` is a holder of a given key with probability about `k / N`, so a node costs
about `N / k` candidates, and holding all `k` costs `k` identities each with its proof of work; the diversity filter
counts several identities in one domain (certificate owner, observed prefix) as one, so the identities must also sit
in distinct domains. The proof of work bounds the number of identities, **not the capacity they claim**; the cap of
rule (c) and the challenge bound the claim [D]. *Residual R2:* an attacker with `k` identities in `k` domains can
withhold one chosen object. Withholding makes the object unavailable (rule (e)); altering it fails the manifest check
of the data plane. *Closes it:* the difficulty and measured cost of [ADR 0034
§4.3](0034-node-peerid-proof-of-work.md#43-the-targeted-grind-an-identity-inside-the-responsible-set-of-one-chosen-key),
before Gate M2; the public network is otherwise inherent.

**T4. Challenge evasion by fetching the block from another holder.** *Attacker:* a node that stores nothing answers a
challenge by fetching the block from a real holder. *Bound today:* the deadline of NV 19 is below the data-plane fetch
time, every challenge needs a fresh whole block, so each answer costs the node a block of bandwidth. *Residual R3:* a
set of colluding nodes with fast links to one disk. They are one operator; the diversity filter counts the same owner
or prefix once, so the copies they hold count once. *Closes it:* inherent to storage by proxy; bounded by diversity.

**T5. Challenge flood and false accusation.** *Attacker:* floods challenges to make the node read disk, or colludes to
get a node demoted. *Bound today:* one block per request, a budget per source prefix and a node-wide ceiling checked
before the read (NV 12), so disk bytes per prefix per budget period are bounded; a failed challenge acts only on the
challenger's own view, and no message of the protocol carries an accusation, so a colluding group demotes the node in
its own views only. *Residual R4:* a group of colluders that controls many source prefixes can use the ceiling
(public network). *Bound:* the node-wide ceiling caps challenge reads at a share of its read budget. *Closes it:* the
measurement of the ceiling in the data-plane benchmark, before Gate M5.

**T6. Flapping weights as move amplification.** *Attacker:* changes its weight often to make the swarm move data.
*Bound today:* a weight change is accepted once per `weight_period` (NV 8, 24 h); each change moves about
`D * k * |dq| / Q` bytes; a record changing only the fill bucket is limited by `declaration_interval` and moves nothing.
*Closes it:* the period of NV 8; the amplification per change is derived above.

**T7. Redirect-marker floods.** *Attacker:* writes many keys to a full node to fill it with markers. *Bound today:*
markers draw only from the reserve of NV 6; at the limit no marker is made and the node answers `QUOTA_EXCEEDED`; a
marker is made only for a write that passed the node's other checks. *Closes it:* the reserve.

**T8. Replay and rollback of capacity declarations (a required row).** *Attacker:* replays an older declaration of a
node, for example one with a higher weight, to a reader, or serves a stale one. *Bound today:* a reader refuses a
record whose (`issued_at`, `seq`) is not above the last it accepted for that key (including the identical bytes)
before any signature work, and keeps it across restarts, in a store bounded by the member count or the routing table;
every record ends at `issued_at + declaration_ttl`, so a reader with no memory (a new client) can be given an old
record for at most that time; the effect is bounded by the cap (`w_eff`), by the rate rule (a weight differs from its
predecessor by one allowed change), and by the challenge. A replay across networks fails because the key is per
network. *Residual R5:* a new reader can be given one stale record for up to `declaration_ttl`. *Closes it:* inherent;
the effect is a reorder of holders that costs probes, not integrity.

**T9. The privacy of a declared quota and fill level.** *Attacker:* anyone who reads declarations. *Bound today:* the
quota and a coarse fill bucket are visible to members in a private network (sealed envelope, membership-gated fetch)
and to any dialer in the
public one; nothing about accounts or content. This is one row for the "what each actor can learn" section of the
threat model (edit table, section 4). *Residual R6:* a public node's size and rough fill level are public, which tells
an observer which nodes are big. *Closes it:* inherent for the public network; private networks see it only through
the seal.

**T10. Passing a challenge without the data (a required row).** *Attacker:* a node that keeps only hashes (stored
block hashes, the manifest, a Merkle path) or a precomputed table of answers and discards the blocks. *Bound today:*
the answer is a hash over a **fresh nonce chosen by the challenger** and the **whole block bytes**: the nonce is not
known until the request arrives, and no hash of the block, manifest entry or id determines the answer. A table of
answers needs the nonce first; keeping the block is the only way to compute one in the deadline. The nonce is single
use, so a replayed answer to a new request is wrong. The nonce is hedged (rule (c)), so a weak or stuck OS generator
does not let a node predict the coming nonces. *Residual R9:* until the node has a persistent secret (ADR 0013 section
3.2), the nonce of a node challenger rests on the OS generator alone, and a node that can predict a broken generator
can precompute answers; a client challenger is hedged by `HK`. *Closes it:* the persistent node secret and `NHK`, in
M2.1; the answer function in `pigeon-crypto` carries a negative control (a node with hashes only must fail).

**T11. The median can be moved.** *Attacker:* adds identities with small quotas to lower the median and with large ones
to raise it, changing the cap `c * median`. *Bound today:* moving the median needs more than half of the members that
count, each with its proof of work (public) or certificate (private), and each must also pass challenges as it grows;
the median counts only members with a quota of at least `q_min`. *Residual R7:* an attacker with a majority of counted
identities controls the cap. *Closes it:* [ADR 0034
§4.1](0034-node-peerid-proof-of-work.md#41-the-sybil-bound-cost-per-identity-at-the-decided-difficulty) measures that
cost, before Gate M2; a majority of the identities is outside the threat model of any open network.

**T12. A classical declaration under a quantum attacker.** *Attacker:* an attacker with a quantum computer derives the
node key from its public key and forges a declaration, for example to set another node's weight to the cap or to zero
(with a later `issued_at`). *Bound today:* the forged weight is clamped by the cap, a weight change is rate-limited
per node, and a forged record cannot make a node hold data it lacks; the challenge works on the node's own answers.
Freshness is ordered by `issued_at`, which step 4 holds within `skew` of the clock, so a forged record, whatever its
`seq`, locks the honest node out of its own readers for at most `skew` plus `declaration_interval`, and a forged
weight holds for at most `weight_period` plus `skew`; the forger cannot remove a node for good by one record. In a
private network the forger must also be a member's key. *Residual R8:* until the dual signature exists, the attacker
can repeat the forgery and keep a node at weight zero (no placement, no repair target) for as long as it keeps
signing; the effect is a loss of that node's share, a reorder of holders and a cost in probes, never a change of
stored data. *Closes it:* the per-network ML-DSA-87 node key and the dual node signature, in M3, with `format_version`
`0x02` (section 2.3).

**T13. Capture of the rendezvous slots starves the private declarations.** *Attacker:* a member of a private network
that holds or freezes all `K` rendezvous slots of each epoch (ADR 0010 section 2.3, an accepted residual that disables
the Amino layer until the member is expelled), or a network where no member gets a slot (more publishing members than
`K`, no Amino server that accepts the record, a LAN-only network). If the sealed envelope were the only private carrier,
every member without a live envelope would weigh zero after `declaration_ttl`, every write would get `QUOTA_EXCEEDED`,
and with more than `K` publishers the weighted set would be a lottery of slots each epoch that bypasses `weight_period`
(T6). *Bound today:* the declaration also travels on the membership-gated fetch (2.3), from the member itself or from
any member that holds it, and a reader keeps the newest record from any carrier; so a member's weight needs one gated
contact per `declaration_ttl` (24 h) with that member or with one member that holds its record, never a slot. A relaying
member cannot forge a record (signature) or roll it back (step 5); it can give a reader with no entry an older live
record, the stale record of T8; the fetch costs the answerer at most the member count times 132 bytes per asking member
per `declaration_interval` and no disk read. *Residual R10:* a member that no reader reaches over the gate, directly or
through a holder, for 24 h weighs zero in that reader's view, which is the gone rule (2.3). *Closes it:* inherent: a
node that no member can reach cannot hold data for the network.

## 6. Consequences

- One function serves placement, partial replicas and weights, so a quota change is a small placement change, and every
  reader computes the holders alone. The price is a deterministic fixed-point score and a correction pass that every
  implementation must reproduce bit for bit; a vector file pins both.
- The capacity declaration is a new signed input and the envelope grows by 132 bytes. The domain, the strings and the
  checks are added to the registry by the building work. A private network carries it twice, in the envelope and on the
  membership-gated fetch, so the weights do not depend on the rendezvous slots.
- The challenge is the only protocol that makes a node read a whole block for a 69-byte request. It is bounded by
  budgets, and it is a new surface for a security review.
- Views of weights can differ between members, which costs probes and never correctness; there is no shared
  accusation to defend.
- Repair after a mass loss is only possible when the survivors can hold `k * D`; otherwise the quota refuses and the
  owner is told how many bytes are short.
- Client audit, re-seed and erasure coding are not built; until they are, an object with no live holder is
  unavailable and only a device that holds it recovers it.

## 7. Alternatives rejected

- **No weighting, strict reject (study 3, option A):** the network refuses at 38.7 % of its capacity in a mixed
  network [M].
- **Redirect without weighting:** 96.8 % of capacity but 31.7 % of the copies off the closest set [M].
- **Independent key-hash coverage (study 1a, option C):** about `e^-c` of objects with no copy [D].
- **Eviction of old objects:** contradicts 4.5 and drops data silently.
- **Capacity in the libp2p Identify record:** section 2.3, three points.
- **A challenge answered from a stored hash or a Merkle path:** the answer would be a function of data the node can
  keep without the block (T10).
- **A challenge verified by a signed accusation of peers:** a third party's report would demote a node; the rule
  is own view only.
- **Erasure coding in the first version:** deferred (section 2.8).

## 8. Open points

- **O1. Surplus copies after a false repair trigger.** A returning node makes some repaired copies unneeded. Nothing
  is deleted silently; the rule that releases them is not decided here. Closing: the repair work, M2.6b.
- **O2. What a mailbox re-registration after total loss means** under "first writer wins". Closing: the mailbox
  renewal and re-register work, M2.7, with a security review.
- **O3. The manifest format and the block size** are not decided here; blocks are BLAKE3 under a signed manifest
  (section 1). Rule (c) assumes only a whole block of the configured size. Closing: the data-plane work, M2.3b.
- **O4. The open rows of section 3:** NV 9 and NV 18 (M2.5b), NV 11 (the round cadence), NV 12, NV 19 and NV 21
  (M2.6b), and NV 14 (archive overflow stays off until it is decided).

## 9. Sources

- The placement study (not published). SHA-256: `options.md`
  `9d87e879066c487ea2de13dc2a80ea02ca2463584abeedd660cee956e95102a7`; `sim.py`
  `3faff84faeb47ee47215f5e27d9f0c0e3a4b5d81160cdccdf115b37fd8d047bd`; `sim2.py`
  `41f8d93561cda840f8984acfaf6cb10ad0aff18e728370875a7b85640588bad0`; `sim3.py`
  `c2c604c464164786c835e8dc3cba1ff9c1889bbfee1ae31765af91a76afcae81`.
- Design sections 4.4, 4.5, 4.6, 4.8, 6.4, 9 and 4.3.3.5, and the milestone plan of M2 (the open items of
  the budget), through the design index.
- ADR 0001 section 2.3, ADR 0009, ADR 0010 section 2.3, ADR 0012 section 2.8, ADR 0013 section 3.3, ADR 0014
  sections 2.5 and 5, ADR 0018 sections 5 and 11, ADR 0019 section 2.4, ADR 0021 section 2.0, ADR 0028 section 2.2.
- `crates/proto/src/signing_domains/registry.rs` (`NODE_KEY_SIGNING_DOMAINS`, `LIBP2P_SIGNING_CONTEXTS`).
- `libp2p-identify` 0.48.0 (`src/protocol.rs`, `src/behaviour.rs`) and `libp2p-core` 0.44.0 (`src/peer_record.rs`),
  read in the pinned cargo registry.

## 10. Reproduce

Run from the study folder with Python 3 (3.14.10 here); the scripts use fixed seeds, so the output is identical on
every run.

```
python3 sim.py ; python3 sim2.py ; python3 sim3.py
```

Verified output (every number of section 2 and 5 that cites `sim.py`, `sim2.py` or `sim3.py` is one of these lines):

```
hypergeo loss N=32 k=8
8 9.507239763079586e-08
12 4.706083682724395e-05
16 0.0012235817575083426
20 0.011976269929551354
24 0.06992299135791906
28 0.2954949944382647
N=16 k=8
8 7.77000777000777e-05
10 0.0034965034965034965
12 0.038461538461538464
32x equal 20
unweighted k=8   strict   objects at first reject: mean  76.3% of Q/k  min  49.6%  util of Q  76.3%
weighted k=8     strict   objects at first reject: mean  96.0% of Q/k  min  94.8%  util of Q  96.0%
unweighted k=8   redirect objects at first reject: mean  98.7% of Q/k  min  97.3%  util of Q  98.7%
weighted k=8     redirect objects at first reject: mean  99.8% of Q/k  min  99.6%  util of Q  99.8%
24x20 + 8x100
unweighted k=8   strict   objects at first reject: mean  38.7% of Q/k  min  24.8%  util of Q  38.7%
weighted k=8     strict   objects at first reject: mean  81.4% of Q/k  min  80.4%  util of Q  81.4%
unweighted k=8   redirect objects at first reject: mean  96.8% of Q/k  min  91.8%  util of Q  96.8%
weighted k=8     redirect objects at first reject: mean  99.4% of Q/k  min  99.0%  util of Q  99.4%
31x20 + 1x100
unweighted k=8   strict   objects at first reject: mean  67.8% of Q/k  min  44.1%  util of Q  67.8%
weighted k=8     strict   objects at first reject: mean  91.2% of Q/k  min  90.3%  util of Q  91.2%
unweighted k=8   redirect objects at first reject: mean  88.7% of Q/k  min  87.4%  util of Q  88.7%
weighted k=8     redirect objects at first reject: mean  94.7% of Q/k  min  94.5%  util of Q  94.7%
16 k=8 unweighted max/mean 1.01  rel std 0.01
32 k=8 unweighted max/mean 1.33  rel std 0.17
64 k=8 unweighted max/mean 1.59  rel std 0.25
0.5 unweighted off-closest copies 6.2%
0.5 weighted off-closest copies 0.0%
0.8 unweighted off-closest copies 31.7%
0.8 weighted off-closest copies 0.0%
0.9 unweighted off-closest copies 36.5%
0.9 weighted off-closest copies 2.8%
```

The column of the policy name of the three tables of `sim.py` is printed wider; the spacing above is shortened and the
numbers are as printed.

The measurement of this ADR, **[M2]**, and the arithmetic of sections 1, 2.2, 2.4 and 2.8, in one script:

```python
import math, random
from math import comb
print("no-copy 5x20GB D=100GB  %.1f%%" % (100 * (1 - 0.2) ** 5))
print("no-copy 16x20GB D=100GB %.1f%%" % (100 * (1 - 0.2) ** 16))
for m, p in ((20, 0.10), (20, 0.05), (20, 0.01)):
    print("detect m=%d p=%.2f  %.1f%%" % (m, p, 100 * (1 - (1 - p) ** m)))
print("f=0.75 k=8  %.1f%%" % (100 * 0.75 ** 8))
print("k=16 n=24 N=32 %.2f%%" % (100 * comb(24, 16) / comb(32, 16)))
w = [2000] * 24 + [10000] * 8
k = 8
share = [k * x / sum(w) for x in w]
rnd = random.Random(1)
trials = 100000
inc = [0] * len(w)
for _ in range(trials):
    t = [-math.log(1 - rnd.random()) / x for x in w]
    for i in sorted(range(len(w)), key=lambda i: t[i])[:k]:
        inc[i] += 1
print("share small %.3f big %.3f" % (share[0], share[-1]))
print("incl  small %.3f big %.3f" % (inc[0] / trials, inc[-1] / trials))
```

```
no-copy 5x20GB D=100GB  32.8%
no-copy 16x20GB D=100GB 2.8%
detect m=20 p=0.10  87.8%
detect m=20 p=0.05  64.2%
detect m=20 p=0.01  18.2%
f=0.75 k=8  10.0%
k=16 n=24 N=32 0.12%
share small 0.125 big 0.625
incl  small 0.147 big 0.555
```
