<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0024 — Governance finality witnessed by member nodes

- Status: **Proposed** (2026-10-25, card PS-552). Reviewer: technical-director. Custom construction: it needs the spike
  of section 9 and an independent security review before it moves to Accepted; **this ADR stays Proposed until the
  spike W-S passes**. Decided by the producer on 2026-10-25 (section 10): **Q-W1**, under the user's standing rule
  "security first, no later rework": the witness quorum `q(n) = floor(2n / 3) + 1`, more than two thirds of the counted
  set; **Q-W2**, option (A): the finality freeze by a withholding thief-hosted witness is accepted (R-W11); **Q-W3**,
  option (D), written as H10, with the strong wait after a declared or detected restore (residual R-W12), and its cost
  decided as option (1): the lasting finality cost under churn is accepted for now, with always-on guidance and a
  warning for churning witnesses (R-W2), while W-S evaluates option (2). Items that depend on the user's pending
  decision on ADR 0023 Q3 are marked "pending Q3(a)", "pending Q3(b)" or "pending Q3(c)".
- History: the decision log of section 13; the text before this rewrite is in git 79d8b74.
- Date: 2026-10-25
- Author: SL-PS552 (security-lead) · Reviewer: technical-director (card PS-552)
- Spec: `docs/architecture/v1-design.md` §4.2 (per-network `PeerId`, membership gate), §4.3 (control plane, 64 KiB
  messages), §4.5 (request rate), §4.6 (administration of a private network, governance log), §4.8 (what each actor
  learns), §7.3 (attacks that must fail)
- Inputs: ADR 0011 §2.7 (governance log, spine, epochs, fork choice; finding G1 with options A to C and the producer's
  decision for option B; "Requirements on PS-552", items 1 to 9; S4, S5, R1 to R4, O1 to O5, V7); ADR 0023 §2.4 to §2.8
  (the PS-552 rows of the F4 table, R1, R11; the "first valid sibling" rule); ADR 0022 §2.8 and §2.10; ADR 0001 [A4]
  and [A19] (`NODE_KEY_SIGNING_DOMAINS`); ADR 0003 §3.1 to §3.4 (per-network key, membership gate, missed rotation); ADR
  0010 §2.3.5 (the node key signs the rendezvous envelope, `verify_strict`); ADR 0013 row 18 (node key generation);
  PS-528 finding F1 (Exploits A and B); threat model `docs/security/threat-model.md` §2.6 and §2.8
- Custom construction: **yes**. New: the witness vote (a signed object of the node key), the justification and
  finality rules, the counted witness set, witness status (a checkpoint item kind and a spine operation), the
  provisional head above the last final entry, the witnesses' refusal rule for seals, and the gate and key-rotation
  rules on a reorganisation. Section 2.18 holds the checklist.
- Non-goals: any code; the bytes of the kind values (PS-563 fixes them); the `pnet` key transition at a rotation
  (PS-044, ADR 0003 §3.4); the delivery path of seals to nodes (ADR 0022 §2.7); a per-network `PeerId` rotation (not
  in v1, ADR 0003 §3.4).

## 1. Context

ADR 0011 §2.7 makes every quorum-signed spine entry stand against every side entry (admissions and seals) as a
matter of validity (S5) only, and points here for finality: an entry is final only under this ADR's §2.5, and a seal
of an administrator that reaches the witnesses before an entry is justified beats that entry when it needs that
administrator's approval and omits its seal (this ADR's §2.9). Between spine entries, ADR 0011 §2.7 leaves one case
open, finding G1: two conflicting spine entries that both meet their threshold. They exist only if some
approver approved both: an administrator that equivocates, an honest administrator that moved its vote (R3), or one key
held by two parties, a seed holder and the user. Against a stolen key that was decisive at some height (every network's
creator at its first heights, and every sole administrator), no rule computed from administrator signatures alone can
tell the honest entry from the thief's: the two logs carry the same signatures in the same structure, and there is no
trusted time (ADR 0011 §2.7, "Why the log cannot decide"). On 2026-10-25 the producer chose option B: member nodes
witness the governance heads with keys that no seed derives. This ADR designs it.

Witnesses add the one thing that the log lacks: a record, signed by parties outside the administrator set, of which
entry they saw first. Two findings made while designing it change the wording of option B in ADR 0011 §2.7:

- **D1. "More than half of the member nodes" is not safe against one thief-hosted witness.** When the number of
  witnesses `n` is odd, two sets of more than half of them share at least one witness. Exploit A's own setting has a
  thief-hosted member node `N`. With witnesses `{H1, H2, N}`, the honest entry `X` and the thief's sibling `Y` (signed
  with the stolen key) race: `H1` sees `X` first, `H2` sees `Y` first, and `N` attests both. `{H1, N}` and `{H2, N}`
  are both more than half, so both siblings would be final. In general a quorum of `q` out of `n` witnesses is safe
  against `b` dishonest witnesses only while `b < 2q − n`: two quorums share at least `2q − n` witnesses, and one honest
  witness among them never supports both. The quorum is therefore a value with a security meaning, which the spec did
  not give: question Q-W1, decided as more than two thirds (section 10).
- **D2. "Never attest two siblings at one height", read literally, freezes finality after any split.** If the honest
  witnesses split between `X` and `Y`, neither reaches the quorum, and no witness may ever support the other sibling,
  then neither becomes final, and nothing above that height can become final either. Criterion 4 of the card asks what
  happens then. The witnesses must be able to vote again, under rules that keep safety. This ADR uses the rules of
  Casper FFG over (entry, epoch) pairs, as Ethereum's Gasper does, adapted to a log with no clock: a witness never signs
  two votes for one epoch, never signs a vote that surrounds another of its votes, and votes from the highest justified
  point. The literal rule survives where it matters: **once a witness knows that one sibling is justified, it never votes for
  another one**; before that, it changes sides only in a later epoch and only by counting head messages, never by O4 or O5 (2.6,
  2.8). A witness that has not yet learned of a justification may still move; that costs liveness at worst, never
  safety (P1).

**Result in one paragraph.** Member nodes with witness status vote, with their per-network key, for the governance
head they saw first. An entry is final after two consecutive rounds of votes from a quorum of the witnesses that the
last final entry fixes; the rounds advance on messages only. A final entry never leaves the spine, whatever key signed a
sibling of it, so a stolen key that was ever decisive cannot rewrite anything that was final before the theft (G1-a),
and a sole administrator's handover that becomes final first stands against the seed holder (ADR 0023 R1). A witness
that holds a seal does not vote for entries that need the sealed key, so the seal binds the seed holder of a sealed
sole administrator once it reaches the witnesses (G1-b). Above the last final entry, the provisional head follows the
witnesses' latest head messages, which need no epoch; O1 to O5 decide only where no witness has spoken yet. Removals act at the membership gate as
soon as the expelling entry is the provisional head, without the quorum (P8: at once while the online honest witnesses
outnumber the dishonest and offline ones); additions, join deliveries and key switches wait for finality. Nodes that a branch admits vote only after an entry
that lists them is final, and in networks with two administrators or more a stolen key alone cannot give a node witness
status. What it does not do: it does not stop a holder of the sole administrator key who acts first (R1, unchanged),
it holds only while the dishonest witnesses stay within the margin of the quorum of more than two thirds (Q-W1,
decided), and a thief-hosted witness that withholds stops finality for good wherever fewer than `q(n)` honest witnesses
remain, its own expulsion included (Q-W2, decided: accepted; the exit is a new network).

## 2. Decision (proposed)

### 2.1 Terms, assumption and claimed properties

- **Witness**: a member node of the private network that holds witness status (2.3). It acts with its per-network key
  (2.2).
- **Witness epoch**: a counter (`u64`) that the witnesses advance together, on messages only (2.6, H5). It is not a
  time.
- **Point**: a pair (spine entry, witness epoch), written `(E, e)`. The **genesis point** is `(genesis entry, 0)`.
- **Vote**: a witness's signature over a link from a source point to a target point (2.4). A vote attests the target
  entry and every entry between the source and the target.
- **Justified point** and **finalized point**: 2.5. **Final entry**: the entry of a finalized point, and every ancestor
  of it. **Last final entry** `F`: the final entry of greatest height known to the node.
- **Counted set** `W(B)`: the witnesses in the state after a final entry `B` (2.3). `n = |W(B)|`; `q(n) = floor(2n / 3) + 1`
  is the witness quorum (Q-W1, decided); `m(n) = 2q(n) − n − 1` is its margin.
- **Provisional head**: the head chosen above the last final entry (2.7). Wherever ADR 0011 §2.7 says "canonical head",
  read the provisional head.

**Assumption A-W**, for every counted set `W(B)`: at most `m(n)` of its witnesses are dishonest, that is, have their
key used by someone who breaks the rules of 2.6 (a thief-hosted node, a node whose host is compromised). Safety needs
only A-W. Liveness (a new entry becomes final) also needs at least `q(n)` honest witnesses of `W(B)` online, not in a
restore wait (H10 c), exchanging messages, and each of them connected, directly or by a relayed member circuit, to at
least `q(n) − 1` other witnesses at the moment it signs a vote (H10 a, rule W-12).

**Properties claimed under A-W:**

- **P1.** No two conflicting entries are final. If two are (A-W broken), then at least `2q − n` witnesses of one counted
  set signed two votes that break rule H1 or H2 (2.6), and those votes prove it.
- **P2.** A final entry stays on the spine at every node, whatever arrives later: a sibling signed with any
  administrator key, a seal, a replacement signed later, a taller branch.
- **P3.** An entry becomes final only with votes from at least `q(n)` witnesses; the dishonest witnesses alone (at most
  `m(n) < q(n)`) never make an entry final.
- **P4.** A node that a branch admits, or grants witness status, above the last final entry never votes before that
  grant is final; a node that a branch expels above the last final entry still counts until that expulsion is final.
- **P5.** An honest witness votes, at a fork it meets for the first time, for the first acceptable entry it received,
  never by O4 or O5; it moves to another sibling only while it knows of no justified sibling at that fork. A witness
  that has not yet learned of a justification may still move (safety does not depend on it, P1).
- **P6.** Nothing reads a clock: votes carry no time, and epochs advance on messages.
- **P7.** Justification and finality are monotone in the votes and certificates a node holds: receiving more never
  turns a finalized point back (2.5, J2 and J6). A node may therefore act on finality at once: prune, refuse siblings,
  deliver join bundles, wipe keys.
- **P8.** The provisional head advances on head messages, without epochs and without the quorum: an entry reaches it once
  the witnesses that head for it outweigh every other candidate at its fork, stale heads of offline witnesses included
  (ties by seniority). So a removal acts at the gate whenever the online honest witnesses outnumber the dishonest and
  offline ones (2.7, 2.10).

### 2.2 The witness key and its lifecycle

- **Which key.** The node's per-network libp2p identity key (Ed25519): the key that authenticates its Noise and TLS
  handshakes in that network and whose `PeerId` its admission names (ADR 0003 §3.1, §3.3 rule 6); the same key signs
  the rendezvous envelope (ADR 0010 §2.3.5). The log therefore pins the witness key at admission already: no second key,
  no key registration and no binding statement are needed, and nothing new can be revoked separately from membership.
- **No seed derives it.** libp2p generates it from the operating system's generator (ADR 0013 row 18), and the node
  persists it per network in its data directory (PS-103). No account seed, identity key or administrator secret enters
  it, so stealing a seed gives no witness.
- **Who uses it.** Only the node process, by the rules of 2.6. No administration action of the node (spec §4.6, "Of the
  node") signs, triggers, delays, selects or exports a vote or the key: the owner, honest or a seed holder before a
  reclaim (ADR 0023 §2.3), cannot make the node vote for anything. Requirement on PS-040: no UI-overridable value
  touches the witness role. A value that only limits connections (spec §4.5) can starve a witness of peers; that witness
  then counts as offline, which costs liveness only (R-W10).
- **Lifetime and revocation.** Witness status lasts as long as the node's membership (2.3). It ends with the node's
  expulsion: the gate closes the node's connections as soon as the expelling entry is on the provisional head (2.10),
  and the node leaves the counted set from the first counted set after the expelling entry is final. Until then it
  keeps a governance-only connection (2.10, G1′), so that, if honest, it can still vote, also for its own expulsion. No
  expiry, no time.
- **Rotation.** None in v1. A per-network `PeerId` rotation would lock out every node that has not yet seen it (ADR 0003
  §3.4, not in v1), and the same holds for the witness key. A node whose key may be compromised is expelled by the
  majority rule; its host joins again with a new key, as a new admission, and needs witness status again (2.3).
- **Reclaim (ADR 0023).** A reclaim changes the node's owner, not its key or its membership: witness status is
  unchanged, and the old owner never could use the key.
- **Host compromise.** Whoever can read the node's disk holds the key (threat model §2.8). That witness is dishonest in
  the sense of A-W.
- **Backup restore and lost state.** A node restored from an older copy of its data directory may have voted after the
  copy was taken. Rule H6 (2.6) makes it vote only above every epoch it can find, so it never signs a vote that breaks
  H1 or H2 against a forgotten vote that one of its peers holds. The **restore race** is the remaining case: a vote that
  reached no honest node, witness or other member (only a dishonest node, which keeps it), followed by a restore of an
  older backup. H10 closes it: the vote's whole intent was held by `q(n) − 1` other witnesses as their intent floor before
  the vote was signed, an honest one among them refuses the restored witness's different intent and returns the floor,
  and the restored witness then votes only above it. What stays open is in R-W12 (undeclared restores with the dishonest
  witnesses exactly at the margin; and, for any restore, `n = 1`, `n = 2` with a thief, `n = 3` with two). **Operator guide** (card W-11): never restore a witness's data directory from a backup;
  after a loss of state, have the node expelled and admitted again with a new key; if a backup was restored anyway,
  declare it with the host command before the node starts. A reused head counter only costs weight until H9 re-signs.
- **Secrets.** The key never appears in a vote, a log line, an error or a metric. A vote carries the public key only
  inside the voter's `PeerId`.

### 2.3 Witness status and the counted set

- **WS1. Genesis.** The genesis entry names the creator's node (its per-network `PeerId`) as the first member and the
  first witness. This is a requirement on the genesis contents, which PS-042 fixes; PS-563 builds it (section 9,
  W-1).
- **WS2. Admission with witness status.** A new checkpoint item kind `0x03`, "admission with witness status", lists an
  admission by its entry id, like kind `0x01`. It is valid only if the admission is valid in that epoch (ADR 0011 §2.7,
  V4) **and** its approvals from eligible administrators also meet the threshold of the *change administrators* kind
  under the policy after the parent (default: more than half). An admission is listed under one kind at most (`0x01` or
  `0x03`, never both), in addition to the (kind, key) order of ADR 0011 §2.7. An admission that meets only the admission
  threshold (default 1) makes a member without witness status. Reason: the witnesses decide which change of
  administrators stands, so granting that power must cost what a change of administrators costs.
- **WS3. Grant witness status.** A new spine operation of a majority kind, with the threshold of *change
  administrators*. Its canonical bytes name a list of per-network `PeerId`s, strictly ascending, not empty, each a member
  without witness status in the state before the operation, at most `MAX_WITNESS_GRANTS_PER_OPERATION`: a named constant
  that PS-563 derives from the 64 KiB control-plane message (spec §4.3) with a compile-time check, as PS-042 derives
  `MAX_ADMINISTRATOR_ADDITIONS_PER_OPERATION` (ADR 0023 §2.6), and feeds into `MAX_CHECKPOINT_ITEMS`. A grant whose
  list, added to the witnesses of the state before the operation, would pass `MAX_WITNESSES` (2.16) is refused with
  these list checks, before any signature work. There is no operation that removes witness status without
  expelling the node.
- **WS4. At least one witness, at most `MAX_WITNESSES`.** A spine entry whose state after it has no witness is invalid
  (V2 gains this check), as a change of administrators that empties the administrator set is refused (ADR 0023
  §2.6). A spine entry whose state after it has more than `MAX_WITNESSES` witnesses (2.16) is invalid too (a second
  V2 check): it covers every way a witness is added, `0x03` listings (WS2), grants (WS3), both in one entry, and
  additions over several entries. The count follows from the parent's state and the entry's own items, so the
  check runs before any signature work.
- **WS5. The counted set is fixed by a final entry.** The witnesses that count for a link are the set in force at its
  target's parent, and the link counts only once the entry that last changed that set is final and lies at or below the
  link's source (2.5, J2). Whatever a branch
  does above its last final entry (admissions with witness status, grants, expulsions) changes nobody's vote until an
  entry that contains it is final. A branch's own admissions therefore never vote for that branch, and a branch's own
  expulsions never silence the witnesses that would vote against it.
- **WS6. Seniority.** Witnesses are ranked by the height of the entry that granted their status (genesis first), then
  by their `PeerId` bytes. Seniority breaks exact ties only (2.6, 2.7, 2.8). It is fixed by the log, and nobody can raise
  a node's rank after the fact; within one granting entry the `PeerId` order can be ground by whoever generated the key
  (R-W5).

### 2.4 The witness vote

The signed bytes, Ed25519 under the node's per-network key. The domain is a signing domain of the node network key
under ADR 0001 [A19]: PS-563 registers it in `NODE_KEY_SIGNING_DOMAINS` and in the ADR 0001 [A4] table (it is
prefix-free against `pigeon.governance-op.v1`, `pigeon.rendezvous-envelope.v1`, the working names of ADR 0023 §2.6 and
the libp2p signing contexts; the [A19] tests check it).

```text
vote = "pigeon.governance-witness.v1"                       -- 28 bytes, node-key domain
       || u8 len(network_id) || network_id                  -- 1 to 255 bytes
       || u8 len(voter_peer_id) || voter_peer_id            -- canonical Ed25519 PeerId, 38 bytes
       || source entry id (32) || u64 source height (BE) || u64 source epoch (BE)
       || target entry id (32) || u64 target height (BE) || u64 target epoch (BE)
       || target's previous spine entry id (32)
```

- Entry ids are those of ADR 0011 §2.7: `SHA-256` of the rebuilt signed message, never over a signature. Heights are
  spine heights (genesis 0). A target that is the genesis entry has 32 zero bytes as its previous id.
- Size: 197 to 451 bytes signed, plus the 64-byte signature. On the wire a vote is `vote bytes || signature` and nothing
  else; the receiver decodes, rebuilds the bytes from the decoded values and compares (ADR 0011 §2.1).
- The vote binds the network, the voter, both entry ids, both heights, both epochs and the target's position (its
  parent). A vote copied to another network, epoch, height or position fails its signature.
- Ed25519 signatures are deterministic (RFC 8032): signing the same vote twice gives the same bytes, so there is no
  randomness that a signer could grind. Verification is `verify_strict` of `ed25519-dalek` (it refuses small-order keys
  and `R` values and a non-canonical `S`), as ADR 0010 §2.3.5 does, never libp2p's non-strict `PublicKey::verify`; one
  vote has exactly one valid encoding. Signing and verification sit where the rendezvous envelope's do (ADR 0010
  §2.3.5; verification in `pigeon-crypto`, ADR 0004).
- No time, no seal list, no base and no free field: which witness set a vote counts over follows from its target alone
  (J2), so a voter that believes in a stale state cannot choose an older set.

**Verification order, cheapest first:**

1. Length: exactly the length that its two length bytes give, at most 451 + 64 bytes, before any decoding;
   `network_id` equal to this network's; `voter_peer_id` canonical (ADR 0003 §3.3 rule 6), 38 bytes.
2. Rebuild and compare.
3. Shape that needs no entry: source epoch below target epoch; target epoch inside the open window, or the vote is part
   of an advance proof (2.16).
4. Voter: a witness of a witness set the node holds, looked up by `PeerId`.
5. Duplicates: identical bytes from the same voter are dropped. A second vote by one voter for one target epoch with
   other content is verified once and kept as evidence (H8); a third is dropped unverified.
6. `verify_strict` under the key inside the `PeerId`. A failing signature disconnects the relaying peer (W-9), before any
   fetch.
7. Entries: the source and target held by the node (on the spine or as kept competitors), with matching heights, the
   target's parent equal to the field, the source equal to the target or an ancestor of it; an entry the node does not
   hold is fetched by sync, never trusted, and the vote counts only once it is held. Whether the link counts (J2) and
   whether the voter is in the set in force at the target's parent are decided when the node computes 2.5: a vote on a
   link that does not count yet is kept, because the set change below it may become final.

A node relays every vote it accepts to its member peers, and sync ships votes and certificates (2.15), so every node
computes 2.5 and 2.7 over the same votes, however late it joined.

**The head message.** Votes are paced by epochs, which open only when `q(n)` witnesses vote (H5), and a
witness casts one vote per epoch (H1); with fewer than `q(n)` witnesses voting, latest votes would carry the provisional
head one entry and then stop, so a later removal would never reach the gate. The provisional head therefore counts a
second, lighter signed object that needs no epoch and never enters justification or finality:

```text
head = "pigeon.governance-head.v1"                          -- 25 bytes, node-key domain
       || u8 len(network_id) || network_id                  -- 1 to 255 bytes
       || u8 len(voter_peer_id) || voter_peer_id            -- canonical Ed25519 PeerId, 38 bytes
       || u64 counter (BE)                                  -- strictly increasing per witness
       || head entry id (32) || u64 head height (BE)
       || u64 intended source epoch (BE) || u64 intended target epoch (BE)
       || intended vote digest (32)            -- H10: SHA-256 of the intended vote's signed bytes; zeros without intent
```

- Same key, same signing and verification as the vote (`verify_strict`), its own domain registered under [A19] by
  PS-563 (prefix-free against the vote's and the others). Size: 162 to 416 bytes signed, plus the 64-byte signature.
- A witness's **latest head** is its head message with the greatest counter. Two different head messages with one
  counter are evidence (H8); while that counter is the witness's greatest, it counts for none in the provisional head,
  and it counts again from a head with a greater counter.
- **Storage, relay and exchange.** Every node keeps in its store the latest head of each witness of `W(F)` and at most
  one evidence pair per witness, the pair at that witness's greatest counter (it replaces an older pair); it relays
  every head that changes what it holds; on every new connection with a member both sides send each other their latest
  heads, their evidence pairs and the **floor heads** of H10 (at most one of each per witness); sync ships them (2.15);
  a node at start pulls them before it computes a provisional head or answers a request (H6). So a node that restarts, catches up or missed the gossip holds the
  same heads as its peers after one exchange.
- **Replay.** A head is accepted as the latest head only with a counter above the one held for that witness, so an old
  head replayed to a node that holds a newer one is dropped unverified from that path. Floor heads have their own path
  (next bullet but one). A node that lost its store can be fed an old head by a dishonest
  peer; its next exchange with any honest peer replaces it (monotone counters), and a node all of whose peers are
  dishonest is eclipsed (R-W6).
- Verification order: length; rebuild; `network_id`; canonical `PeerId`; the voter in a witness set the node holds; a
  counter not above the voter's held counter is dropped unverified (the same counter with other content is verified
  once, as evidence); **`verify_strict`; only then**, if the head entry is not held, the entry is fetched (the head
  counts nowhere until it is held). A failing signature is caught before any fetch, so the peer that relayed it is
  disconnected (W-9).
- **Floor intake, separate from the counter filter** (H10 b). A head that carries an intent (in the connect exchange, in
  sync, in an acknowledgement request, a refusal or an answer) is also offered to the floor path, whatever its counter:
  it is dropped unverified unless its intended target epoch is above the held floor's or it is byte-identical to the held
  floor head; otherwise it is verified once (`verify_strict`) and, if valid, becomes the floor head. So floor heads,
  acknowledgement requests, refusals and answers are never lost to the latest-head filter, and each new floor head costs
  one verification. Heads signed while an intent is outstanding carry that intent.
- **Per-link coalescing.** A node's outgoing queue on each link keeps at most one unsent head per witness
  (a newer head replaces the unsent older one; an evidence pair is queued once) and sends heads only after the votes,
  entries and certificates queued on that link, round-robin over the witnesses. One witness that signs heads as fast as
  it can, honest relays included, therefore fills at most one slot per witness on each link and never displaces votes
  under the per-connection request rate of spec §4.5. No new value is needed.
- Head messages decide nothing final: they feed L2 only, so P1 and P7 do not depend on them.

### 2.5 Justification and finality

For a link `L = (s → t)` with `s = (S, e_s)` and `t = (T, e_t)`:

- **J1. Shape.** `e_t > e_s`, and `T` is `S` or a descendant of `S`.
- **J2. Counted set, and set changes.** Let `C(T)` be the last entry at or below `T`'s parent that changes the witness set
  (a `0x03` listing, a grant, or the expulsion of a witness; genesis if none). The link counts only if `C(T)` is final
  and is `S` or an ancestor of `S`. Its counted set is `W(C(T))`, the set in force at `T`'s parent. Votes name no base:
  every vote for the same source and target counts over the same set, whatever its voter believed.
- **J3** (a consequence of J2, kept as a note). No link targets an entry above a set-changing entry `C` until `C` is
  final, and no counted link has its source below `C` and its target above it; `C` itself is finalized by links counted
  over the set before it. So a branch's own set changes never count (WS5), and nothing reaches back past a set change to
  an older set. The cost is liveness: entries above a set-changing entry wait for its finality (two epochs).
- **J4. Justified.** The genesis point is justified. A point `t` is justified when some link `(s → t)` with `s`
  justified, satisfying J1 and J2, carries valid votes from at least `q(|W(C(T))|)` distinct witnesses of `W(C(T))`.
- **J5. Finalized.** The genesis point is finalized. A justified point `s = (S, e_s)` is finalized when a link `s → (T,
  e_s + 1)` justifies its target (J4): two consecutive epochs agree. This is Casper FFG's finality rule over (entry,
  epoch) pairs, as in Gasper.
- **J6. Final entries, and monotonicity.** The entry of a finalized point and all its ancestors. Every condition of J2
  to J5 asks only that some votes or certificates exist; none asks that something does not exist. So justification and
  finality are monotone in what a node holds (P7): more votes justify or finalize more points, never fewer. A node
  computes them as the least fixpoint, and any order of arrival gives the same final entries.
- **J7. Certificates.** The votes of the link that justified a finalized point, plus the votes of the link that
  finalized it, form its finality certificate. A node verifies a certificate on its own: it needs the spine and the
  finality of the set changes below it, which the certificates of the set-changing entries give (2.15). So finality
  travels: a node that never saw the individual votes accepts a certificate.
- **J8. Conflicting certificates.** If a node holds two conflicting finalized points, or two conflicting justified
  points of one epoch (A-W broken), it stops voting; its gate keeps the members after the last final entry common to
  both, minus every node expelled on either branch (fail closed); it keeps and shows the evidence, and the
  administrators' only exit is a new network (R-W1).

**Accountable safety (P1), sketch.** By J2 every counted link is counted over the set in force at its target's parent,
a set-changing entry must be final before any link targets above it, and no counted link spans it. Take two conflicting final entries,
their fork entry `φ`, and on each branch the lowest finalized point above `φ`, `a` and `b`. Every link that targets an
entry above `φ` and up to `a` or `b`, in particular each link that finalizes `a` or `b` and each link that justifies a
point conflicting with them, is counted over `W(φ)`: a set change between `φ` and `a` (or `b`) would have to be final
first, below `a` (or `b`). Gasper's argument over (entry, epoch) pairs then gives two quorums of `W(φ)` whose common
witnesses, at least `2q − n`, each signed two votes with the same target epoch (breaks H1) or a vote that surrounds
another (breaks H2). The counted-set rule is this ADR's own adaptation for a witness set that changes at final
entries; the spike of section 9 checks it exhaustively on bounded models before PS-563 builds it.

**Executable check (input to the spike).** A throwaway checker of the counting rules (random spine trees with
witness-set changes, honest witnesses that obey H1 and H2 and may hold a stale view, dishonest witnesses within the
margin of every set that vote every candidate link) found no conflicting final entries and no loss of finality in
40 000 random cases under J2 as written, and on directed cases showed why J2 has this form: (1) votes that name the
voter's own finalized base, counted over that base's set, are unsafe: two honest laggards that still name the old base
and one dishonest witness finalize a sibling of an entry finalized under the new set, with A-W intact in both sets; (2)
adding Casper's rear-set quorum (votes from both the named set and the previous one) does not repair it when the base
is stale by two set changes; (3) the first version of this section (the base taken from what the node knows, with a
no-spanning rule) loses finality when a late vote arrives, as the review showed. J2 refuses all three: a laggard's vote
is counted over the set in force at its target, whatever it believed. Random search finds set-change attacks poorly,
which is why the spike replaces it with an exhaustive bounded model.

**Liveness.** From any state, honest witnesses that reach the quorum can justify and finalize a new point without
breaking H1 or H2, by voting from the highest justified point to a target at a new epoch (FFG's plausible liveness;
note under 2.6). No message-only protocol can guarantee termination against a scheduler that controls delivery (Fischer,
Lynch and Paterson); in practice the witnesses converge as soon as they see the same votes (2.8).

### 2.6 What an honest witness does

- **H1. One vote per target epoch.** It never signs two different votes with the same target epoch.
- **H2. No surround.** It never signs two votes `(s1 → t1)` and `(s2 → t2)` with `e_s1 < e_s2 < e_t2 < e_t1`.
- **H3. Source.** The source is the highest justified point it knows (greatest epoch). The seal rule of H4 c never
  applies to the source or to anything below it (2.9).
- **H4. Its head and its target.** Its **head** is computed like the provisional head (2.7, L3, with the latest heads
  of L2), starting from its source's entry, with three differences: children that are not acceptable (c) are left out;
  stay is not a candidate while an acceptable child exists (it moves forward); and at a fork where its own latest head
  lies in no child it takes **the first acceptable child it received** instead of the weights or O1 to O5 (several
  received in one batch, a sync or a restart: the heaviest, then seniority, then the batch order). Where its own latest
  head lies in one child, the weights decide, and it keeps its child at equal weight unless the other child's top
  supporter is more senior.
  - c. **acceptable** means: valid (ADR 0011 §2.7, V2); not a sibling of a final entry; and, for an entry above the
    source, not needing the approval of an administrator whose seal the witness keeps (2.9, "Seal keeping") while the
    entry's checkpoint omits that seal. "Needing" is meant as in V2: counted without that administrator, the entry falls below
    its threshold (2.9). The source, every entry below it and every final entry are always acceptable;
  - d. its **vote target** is its head, cut back to the first entry above the last final entry that changes the witness
    set if that entry is not final (J2: it may vote for that entry, not beyond it). The target epoch is the next epoch
    (H5). It never chooses by O1 to O5.
- **H5. Pacing, without a clock.** Let `e*` be the greatest epoch for which it holds votes from at least `q(n)` distinct
  witnesses of `W(F)` (whatever their targets), or the epoch of the highest justified point if that is greater; `e*`
  never decreases, also when `F` advances and `W(F)` changes. The **next epoch** is `e* + 1`. It votes at the next
  epoch, once, only if that epoch is above the target epoch of every vote it has signed (and of every intent it has signed,
  H10 a, unless it is that same intent), and only if there is work: its H4 target differs from
  the source's entry, or the source's entry is not final. Otherwise it stays quiet. Dishonest witnesses are fewer than
  `q(n)`, so they cannot open epochs; quiet witnesses send nothing. A node or witness that is behind raises its `e*` from
  an **advance proof**: valid votes from `q(n)` distinct witnesses of `W(F)` that share one target epoch above its `e*`
  (2.16).
- **H6. Persistence and restart.** It writes each vote to its store, in the transaction that records it, before it sends
  it. At every start, before its first vote or head and before it computes a provisional head, it fetches from its peers
  the certificates it lacks, the latest advance proof, the latest heads and the floor heads (H10 b), and votes only at an epoch greater than the target epoch of every vote of its own that it finds in its store or
  on the network.
- **H7. Own message not recorded.** A vote or a head message signed with its own key that its store does not hold (a
  restore, or a stolen key steering the provisional head and the gate by heads alone) is a key-exposure signal: the
  node alerts its owner and its metrics, does not adopt it, and keeps H6 and H9: it re-signs its head at once with a
  greater counter, which replaces the foreign one everywhere. It does the same when it holds evidence against its own
  greatest counter (a counter reused after a restore), so it does not stay counted for none. (A stolen key can burn the
  counter up to its maximum; that witness is dishonest under A-W anyway, and its remedy is expulsion.)
- **H8. Evidence.** It keeps and relays any pair of votes by one witness that breaks H1 or H2, and any two head
  messages of one witness with one counter (one pair of each per witness); the administration screens show them, so
  that the administrators can expel that node by the majority rule. Vote evidence never changes justification or
  finality (J4 counts every valid vote; discounting it would make a final entry lose finality when evidence arrives
  later). Head evidence makes the witness count for none in L2 while that counter is its greatest (2.4).
- **H9. Head messages.** Whenever its head (H4) changes, it signs a head message with its counter plus
  one, writes it to its store before sending it, and relays it. At every start it takes a counter above every head
  message of its own found in its store or on the network (as H6), and re-signs its current head with that counter even
  if the head did not change, so that a counter reused by a restore is superseded at once. Otherwise it sends nothing
  while its head does not change. A node relays an evidence pair once.

- **H10. Acknowledged intent, signed intent floors and restore detection** (Q-W3, option D).
  - a. **Intent.** Before it signs a vote it signs a head message whose intent fields name that whole vote: its source
    epoch, its target epoch and the digest of its signed bytes. The intent is fixed once signed, also if the vote is not
    signed in the end: a witness never signs two different intents for one target epoch (H5 counts its intents as it
    counts its votes), and the vote it signs is exactly the intended one (the source point is its highest justified point
    at that moment, still justified; the target entry is fixed too). It signs the vote only once `q(n) − 1` other
    witnesses of `W(F)` have acknowledged the intent over a member connection (direct, or a relayed member circuit; rule
    W-12), and only if, at that moment, the intended vote is still acceptable (H4 c: not a sibling of a final entry, and
    not needing a key whose seal it now holds above its source, 2.9) and there is still work (H5); otherwise the intent
    lapses unsigned and the witness moves to the next epoch with a new intent. One more round trip per vote; no new
    value.
  - b. **Signed intent floors.** Every node keeps, for each witness of `W(F)`, a **floor head**: the signed head message
    of that witness with the greatest intended target epoch it has verified. The floor is the floor head's intended
    source epoch, target epoch and digest. **The floor travels only as that signed head** (in the connect exchange, in
    sync, in refusals, in answers), and a node raises a floor only from a head that passes `verify_strict` under that
    witness's key; bare values are never accepted, so nobody but the witness itself can raise its floor. The floor head
    is stored apart from the latest head and never lowered (an ordinary head without an intent leaves it unchanged). An
    honest witness **acknowledges** an intent head iff it verifies, its target epoch is above the floor's and its source
    epoch is not below the floor's, or it is identical to the floor head's intent (a retransmission, which signs the same
    vote); it stores the new floor head **before** it sends the acknowledgement. Otherwise it **refuses** and returns the
    floor head. Acknowledgement counts by the floor, not by head bytes, so a head change during the wait does not reset
    it. At start (H6) a node pulls the floor heads before it answers any request, so an ordinary crash of an acknowledger
    cannot erode the holders.
  - c. **Detection, only from verified objects of its own.** A witness has been restored when it verifies, at any time, an
    object signed with its own key that lies beyond its own store: a head message with a counter above its own greatest
    counter; a vote with a target epoch above its own greatest vote target epoch, or at an epoch it voted with other
    bytes; an intent head above its own floor (a greater intended target epoch, or the same one with another digest).
    An old object of its own replayed to it (an old head, an old intent) is below those and detects nothing; a forged one
    fails `verify_strict`. Refusals and answers count only from witnesses of `W(F)` answering a request it has
    outstanding. A restore declared by the operator with the host command (W-4) counts the same. Then it signs no vote
    until `min(q(n), n − 1)` other witnesses of `W(F)` have answered with the floor head they hold for it (the strong wait,
    producer decision, section 10), and it votes only above the greatest intended target epoch and from a source
    epoch not below the greatest intended source epoch found. An ordinary restart never waits: H6 and H9 write every
    vote, head and intent before sending it, so a crash loses nothing that was sent.
  - d. **What it closes.** The lost intent was acknowledged by `q(n) − 1` others, of which at least `q(n) − 1 − b` are
    honest (`b` dishonest witnesses in the set), and each stored its floor head before acknowledging. Detection: a stale
    intent of the restored witness collects acknowledgements only from witnesses that do not hold the lost floor head, at
    most `n − q(n) + b` of them (honest ones that missed it, and the dishonest), fewer than `q(n) − 1` exactly when
    `b < m(n)`; so while `b ≤ m(n) − 1` every restore race is detected by refusal. Closing: for `q(n) ≤ n − 1`, the
    answerers include an honest holder whenever one exists, because `min(q(n), n − 1) = q(n) > n − q(n) + b` (the
    witnesses that can answer without being honest holders) exactly when `b ≤ m(n)`; for `q(n) = n` all `n − 1` others
    answer and `n − 1 > b`. So a declared or detected restore is closed for every `b ≤ m(n)`, except where no honest
    witness need hold the floor head (`b ≥ q(n) − 1`: `n = 1`; `n = 2` with one dishonest witness; `n = 3` with two).
    Dishonest answers, stale, replayed or missing, do not change this, and none can raise a floor.
  - e. **Cost and bound of the wait.** A dishonest witness that stays silent keeps a restored witness waiting where
    fewer than `min(q(n), n − 1)` others answer: for `n` up to 6 that is while any other witness is silent. The producer
    accepted it: restores are rare (the guide forbids them), only that witness's availability is at stake, and the exit
    exists (expel and admit again with a new key, W-11). Against the liveness part of A-W: a waiting witness counts as
    offline, and only a witness whose own store was rolled back can be made to wait (detection needs a verified object
    signed with its own key beyond its own store, which nobody else can produce), so a thief can stall exactly the
    witnesses whose operators restored backups, never an ordinary restart and never by forged or replayed refusals. If
    those stalls leave fewer than `q(n)` honest witnesses active, finality waits as in R-W11 until the operators re-key
    them or the silent witness answers (measured in 2.7: 4 of 2 000 runs).

**Why H3 to H6 never break H1 or H2** (FFG's plausible-liveness lemma). Every earlier source of the witness was a
justified point no higher than its current highest justified point, and every earlier target epoch is below the new
one; a vote from the highest justified point to the next epoch therefore neither surrounds nor is surrounded by an
earlier vote, and uses a new target epoch. For a restored node (H6) the same holds: the votes it forgot had justified
sources no higher than the highest justified point it now knows, and target epochs below the epoch it now uses.

**Normal case.** An entry `X` is published above the last final entry `F`. In one epoch the witnesses vote from the
highest justified point to `(X, e + 1)`, which justifies it; in the next, `(X, e + 1) → (X, e + 2)` finalizes `(X, e +
1)`. `X` is final after two rounds of votes, with no new spine entry and no administrator action.

### 2.7 The provisional head: the fork choice above the last final entry

This replaces the role of the order O1 to O5 of ADR 0011 §2.7 above the last final entry. It is computed from the log
and the votes alone, identically on every node that holds them.

- **L1.** Start at the entry of the highest justified point, or at the last final entry `F` if `F` is a descendant of
  it.
- **L2.** For each witness of `W(F)` (`F` the last final entry), take its **latest head** (2.4, head message). A
  witness with two different head messages at its greatest counter counts for none. Below the start, a head counts for
  the candidate whose subtree holds it (2.7, L3), or nowhere if no candidate's subtree holds it. Placement is structural, never by arrival time: a witness with no head, or whose
  latest head is the start entry of L1 or an ancestor of it, counts for stay at the start; a head that conflicts with
  the start (on another branch) counts nowhere.
- **L3.** At the current entry `B`, the candidates are **stay** (its weight: the witnesses whose latest head is `B`
  itself) and each child `C` (its weight: the witnesses whose latest head is `C` or a descendant of `C`). Take
  the candidate of greatest weight; at equal weight, the one whose most senior supporter is more senior (WS6). If every
  weight is zero, descend into the child that the order O1 to O5 of ADR 0011 §2.7 prefers (there is no witness
  information), or stop if there is no child. No epoch and no quorum are needed (P8). Repeat from the chosen child; stop when stay is chosen.
- **L4.** Final entries are always on the spine. A sibling of a final entry is never a candidate.

Consequences: a witnessed entry wins against a taller branch that no witness heads for (requirement 2); an entry that
only dishonest witnesses head for, while the honest ones stay (for example because they hold a seal, 2.9), loses to
stay; and O1 to O5 decide only where no witness's head lies yet.

**Delivery models (input to the spike; rules, parameters and pseudocode in Appendix A, which is the model as run).**
Model v3.1 implements the rules of this text: H10 with signed floor heads, detection only from verified own
objects beyond the store, one intent per target epoch, and the strong wait; acknowledgements and answers as messages
over the member links; the witness mesh of W-12 and sparse links for other members; per-link rate with head coalescing;
the real connect exchange and start sync; restarts with the store kept or an old snapshot restored; dishonest witnesses
that vote anything, equivocate heads, replay old honest heads, forge heads of others with inflated intents, inject bare
inflated floors, refuse with forged floor heads or with replayed old intent heads of the requester, acknowledge the
rest, and answer a wait with a stale floor head or not at all. In 2 000 runs (seed 552) of the rule as written: no
conflicting final entries (P1); no loss of finality while a node's data only grows (P7); no divergence of provisional
head or gate set between honest nodes connected by honest paths (22 runs had a non-witness member whose every peer was
dishonest, R-W6, and were excluded); no P8 failure in 1 542 checked runs; **no margin breach** in a final counted set
(25 without H10); a restore detected in 1 690 runs, every detection at a restored witness; a restored witness still
waiting at the end in 8 runs, 4 of which left fewer than `q(n)` honest witnesses active (H10 e). Broken rules each fail a
check: floors as bare values (runs with finality 582 against 809), refusals accepted without verification (463, with
30 restored or falsely detected witnesses still waiting), detection from objects the store does not hold (508, 45
waiting), the floor read from the latest head (2 margin breaches), no head coalescing under a flood (725 backlog, 90
divergent runs, 229 runs whose honest quorum was lost to blocked traffic; with coalescing the backlog stayed at 17 and
nothing diverged). Finality under churn, share of runs that reach any finality, runs three times longer than usual so
that latency is not counted: no churn 195 against 198 of 300 (H10 against none); nodes offline about a tenth of the time
174 against 197 (about 12 % fewer); about a third 144 against 191 (about 25 % fewer). In the long runs (three times longer,
nodes offline about a third of the time) H10 left 3 margin breaches against 13 without it, all R-W12 (ii): two in a
one-witness counted set and one at `n = 2` with a thief, each after a declared restore whose strong wait was answered
only by the dishonest witness or by nobody. Model v3.1 also showed why H10 a
keeps one intent per target epoch: a witness re-forming an unfinished intent for the same epoch with another target
detected itself as restored. The directed check of the review r4 trace (Appendix A.3) shows the intent floor is
needed.

### 2.8 When the witnesses split (criterion 4)

Take two acceptable siblings `X` and `Y` at one height, the honest witnesses divided by what they saw first, and no link
reaching the quorum in that epoch:

1. The epoch still completes once `q(n)` witnesses have voted, whatever their targets, so the next epoch opens (H5).
2. Every witness now sees the same latest heads. By H4, the witnesses on the side with fewer latest heads move to the
   other sibling (at equal weight, to the side with the more senior top supporter) at the next epoch, from the same
   justified source: no vote breaks H1 or H2. A witness moves only while it knows of no justified sibling; once it knows
   one, H3 makes it vote from that point (P5). A witness that has not yet learned of a justification may still move,
   which can delay finality but never breaks it (P1).
3. The next epoch justifies the chosen sibling and the one after it finalizes it. The other sibling never becomes final;
   the operation it carried is proposed again at the next height (the cost named by ADR 0023 R11).

The dishonest witnesses can, in a split: head and vote like anyone else (their heads count in the weights, as those
of legitimate voters); sign two heads with one counter (counted for none in the weights while that counter is their
greatest, and evidence) or vote for both (evidence; it does not touch the weights); or withhold (which delays epochs only
when fewer than `q(n)` honest witnesses are online). Under A-W they cannot make both siblings final (P1). With fewer than
`q(n)` honest witnesses online, a split height stays without finality; the provisional head still follows the honest
plurality (2.7), and finality resumes when enough witnesses are back.

Examples, under the decided quorum (Q-W1, option (c)):

- `n = 4`, all honest, split 2 to 2, the genesis node supports `X`: at the next epoch all four vote `X`; one epoch later
  `X` is justified, one more and it is final.
- `n = 3`, `{H1, H2, N}`: `H1` heads and votes for `X`, `H2` for `Y`, `N` signs two heads with one counter, one for
  each, and votes for both. In the weights `X` and `Y` have one each (`N` counts for none); seniority chooses, and the
  minority moves. With `q = 3` nothing becomes final while `N` withholds;
  the provisional head follows the two honest witnesses. With a quorum of more than half (`q = 2`), `X` and `Y` would
  both be final (D1).
- `n = 2`, split 1 to 1: seniority chooses; the junior witness moves.

### 2.9 Seals: how S5 narrows (requirement 8)

S5 stays a validity rule: a spine entry is never judged again because of a seal that it does not list (ADR 0011 §2.7).
What changes is what the witnesses do:

- A witness that keeps a seal of administrator `A` ("Seal keeping", at the end of this section; verified under the
  pinned keys, S1) does not vote for an entry **above its source** that needs `A`'s approval and omits `A`'s seal, or
  for anything above such an entry (H4 c), and it lets an unsigned intent for such an entry lapse (H10 a). Its source
  (its highest justified point), everything below it and every final entry stay acceptable: a seal never
  stops what a quorum has already justified, and never freezes the spine above a final entry. An entry justified before
  the seal reached the witnesses had its quorum first; the witnesses that already voted from it could not leave it
  without breaking H2, so it proceeds to finality.
- **Effect.** Once `A`'s seal has reached the witnesses, an entry that only `A`'s key can carry gets votes only from
  witnesses that have not received the seal and from dishonest ones. It loses the provisional head to stay (2.7) and does
  not become final (P3). **The sealed key's approvals thus count for nothing in every entry that is not yet justified
  when the seal reaches the witnesses**, which is what ADR 0011 §2.7 asked ("not yet final"), sharpened to the point
  after which a quorum is committed; it acts through the witnesses and not through node-local validity. A node
  relays a newly verified kept seal ("Seal keeping") to its member peers (at most one per account, S1), so seals reach the witnesses by the same
  gossip as votes; the path that brings a seal to the first node is that of ADR 0022 §2.7.
- **G1-b closed.** In a network whose sole administrator is sealed without handover, the seed holder's entries that omit
  the seal get no honest vote: the zero-administrator freeze binds the seed holder too, from the moment the seal has
  reached the witnesses. Before that it is a race: an entry that the witnesses justify before they hold the seal stands
  (P2).
- **A seal that reaches the witnesses before an entry is justified beats it; an entry justified or final first beats a
  later seal.** A final entry stays (P2); a justified entry is the source or below it, where H4 c never applies. A node
  drops a seal only under "Seal keeping" below, never because the provisional head already follows an entry that
  removes its account.
- **Two administrators, and the last final entry needed `A`** (every entry of a two-administrator network needs both).
  `A`'s seal arrives; the last final entry stays acceptable because it is final, so `B` alone folds the seal in with a
  checkpoint (S4: more than half of one after the checkpoint), and the witnesses vote it final. A seal never freezes
  witnessed finality where an honest administrator can still act (test W23), also when that administrator already
  approved, at that height, an entry that needs `A` and is not justified: its vote moves by the relief of 2.11 (test
  W27).
- **The S4 exemption for the closing state's own replacement (ADR 0023 §2.7; pending Q3(b)).** A witness cannot tell
  the user's replacement of `A` from the seed holder's replacement of `A`: both need `A`'s approval and omit `A`'s seal.
  The witness rule therefore has no exemption. The S4 exemption (what an administrator's client approves) helps only
  while the replacement is justified before the seal reaches the witnesses. This is the caveat that ADR 0011 S4 and ADR
  0023 §2.7 state, given its exact meaning, and one more reason to hand over first (ADR 0023 section 3).
- Admissions: S2 is unchanged (a node voids the sealed key's approvals of the open epoch's admissions as soon as it
  holds the seal).

**Seal keeping: which seals a node keeps, and when it drops one**. This is the one statement of the rule;
ADR 0011 §2.7 V3, S1 and its seal bound, H4 c, H10 a and the relay rule above point here.

- **The keeping set.** Let `F` be the last final entry the node knows. The **keeping set** `K` is the set of accounts
  that are administrators in the state after `F` or in the state after some spine entry on the path from `F` to the
  provisional head; at a witness, also on the path from `F` to its own head (H4), so that H4 c sees every seal that its
  own walk needs. A node keeps a valid seal (S1: canonical, both signatures verified under the keys the log pinned for
  that account) while its account is in `K`, at most one per account, and drops it only when the account leaves `K`: a
  removal of it becomes final with no later entry on those paths adding it again, or the paths move to a branch on
  which the account is an administrator nowhere above `F` (and not after `F`). **A node never drops a seal because its account
  is no longer an administrator after the provisional head.** So when the provisional head already follows a
  replacement of `A` that is not final (the witnesses headed for it before the seal arrived), `A` is still in `K`:
  every node keeps and relays `A`'s seal, and each honest witness that receives it applies H4 c to that replacement
  (test W6 c).
- **Why `F`, and not the provisional head or the highest justified point.** The provisional head moves on head messages
  alone (P8), so an entry that removes `A` reaches it before it is justified; dropping by the provisional head would
  let that entry shed the very seal that must beat it. A justified point that is not final can still lose to a
  conflicting justified point of a later epoch (J8 stops only on two of one epoch), and a dropped seal is not offered
  again by itself (ADR 0022 §2.7 path 6 step 2 offers it again only when the log adds that account), so dropping at
  justification could lose the seal for the branch that wins. Keeping a seal past a justified removal changes no vote:
  H3 and H4 c never apply a seal to the source or below it, so an entry justified first still beats a later seal. A
  final removal never leaves the spine (P2); the seal is then of no further use and is dropped.
- **Pending and held for the witnesses.** A kept seal whose account is an administrator after the provisional head is
  **pending** (ADR 0011 §2.7 V3): it is in the open epoch's seal set, S2 voids that account's approvals of the open
  epoch's admissions, and S4 folds it in. Every other kept seal is **held for the witnesses** only: it is not in the
  seal set, no checkpoint on that branch can list it (V5 needs an administrator of the epoch's state), and it serves H4
  c, H10 a and relaying. It is pending again, with no new verification, as soon as the provisional head moves to a
  branch on which its account is an administrator after the head. Both kinds are kept seals: a node drops either only
  when its account leaves `K`, and the read-back of ADR 0022 §2.7 path 6 (by `account_id`, one seal or "none") is answered
  with either and counts both, because the client cannot see which one a node holds.
- **Cost and bounds.** The lookup of the account in `K` happens before any signature work, in the order of S1 (size,
  canonical form, account lookup, one seal per account, then the two signatures). `K` is maintained with the states
  that the node computes for the path from `F` to the provisional head anyway (V1). At most one seal is kept per
  account of `K`, which holds the administrators after `F` and those that the entries on that path add, each added by a
  quorum-signed entry (at a witness, also those on the path to its own head); a seal held for the witnesses takes no
  checkpoint room. While finality stalls (R-W11), `K` grows with every administrator that an entry above `F` adds: a
  sole administrator's seed holder that adds and removes accounts can make each node keep one seal of 3 412 bytes, at
  one dual verification, per account added, which is linear in the quorum-signed spine entries the node already
  stores above `F` (each added account needs one), under the spine bounds of ADR 0011 §2.7.
- **Restart, sync and reorganisation.** Kept seals are persisted with the open epoch's side entries, survive a restart,
  are shipped by sync (2.15) and exchanged with them. When `F` advances, the node drops the seals whose account left
  `K`. A seal whose account enters `K` again (a reorganisation to a branch that adds it) comes back by sync or by the
  offer of ADR 0022 §2.7 path 6 step 2.

### 2.10 Provisional state, membership gate and key rotations (requirement 1)

The spine part of V7 is provisional above the last final entry, and the provisional head can move to another branch (a
reorganisation) while votes arrive. The rules:

- **G1. Gate set.** `M(net)` (ADR 0003 §3.3) is the set of members of the state after the last final entry `F`, minus
  every node expelled by a spine entry on the path from `F` to the provisional head. A node admitted above `F` (listed by
  an entry that is not final) or in the open epoch is not in `M` until the listing entry is final. Removal is
  provisional and immediate (fail closed); addition waits for finality. "Immediate" means: as soon as the expelling
  entry is the provisional head, which needs head messages, not epochs (P8). It holds whenever the online honest
  witnesses outnumber the dishonest and the offline ones (stale heads count for stay); at an exact tie the senior
  witness's side decides (with `n = 2` and a thief-hosted witness, the removal acts only if the honest witness is the
  senior one); with fewer online honest witnesses than dishonest plus offline ones, the removal waits until offline
  witnesses return. This replaces the side part of V7 for the gate;
  the screens still show the open epoch's admissions, as "approved, waiting for witnesses".
- **G1′. A witness expelled but not yet final.** A witness of the counted set that an entry on the provisional head
  expels keeps a **governance-only** connection: the governance protocol alone (votes, head messages, entries, seals,
  certificates, advance proofs and evidence), no other protocol, no data plane and no new key (K1), until the expulsion is final or its branch loses. An
  honest expelled witness therefore still votes, also for its own expulsion (witnesses do not judge content). This needs
  a governance-only connection class in the membership gate (ADR 0003 §3.3; section 8). The node held the governance log
  already, so the channel discloses nothing it did not have. **Cost in the freeze of R-W11:** if the expulsion never
  becomes final, the expelled thief keeps this channel and its weight in L2 and L3 for good, and receives every later
  entry, vote, head message and seal of the network (governance data only: no key, no data plane, no other protocol). Its
  weight is one witness among the counted set, so it does not move the provisional head against the honest majority.
- **G2. Re-check on every change.** Every change of `F` or of the provisional head is a new generation, and the gate
  re-evaluates every open connection against the full set (ADR 0003 §3.3 rules 7 and 8, unchanged). After a
  reorganisation, a node expelled only on the losing branch is admitted again, and a node expelled on the new branch is
  closed.
- **G3. Join delivery.** The join bundle (certificate, `pnet` key, governance log; spec §4.6, joining step 3) is
  delivered only once the admission is final. No key reaches a node whose admission sits only on a branch that can still
  lose.
- **K1. Who receives a new key.** The key of the latest rotation entry `R` on the provisional head's path goes to every
  node of `M` at that moment, and to each node that later enters `M` while `R` is still the latest rotation on that path.
  By G1 none of them is a member only of a branch that can still lose.
- **K2. Which key a node uses.** A node switches its `pnet` key (and the key of the sealed rendezvous records, ADR 0010)
  to `R`'s key when `R` is final, never earlier; until then it uses the key of the last final rotation and holds `R`'s
  key. Delivery may happen while `R` is still provisional, so the key is ready at finality. The transition at the switch
  (how long a node still accepts the previous final key from members, so that nodes that learn the finality late can
  still connect and learn it) is PS-044's, under ADR 0003 §3.4; the gate applies under both keys.
- **K3. When a node discards a key.** A held key whose rotation entry can no longer become final (that entry, or an
  ancestor of it, is a sibling of a final entry) is wiped at once. The previous final key is kept and discarded as PS-044
  and ADR 0003 §3.4 decide for a missed rotation.
- **K4. Consequence.** Between an expulsion on the provisional head and its finality, the expelled node is refused by the
  gate but still knows the current `pnet` key (the outer layer only; the rendezvous records sealed under that key stay
  readable to it). The window is two epochs of votes while `q(n)` witnesses of the counted set vote, the expelled one
  included when it is honest (G1′). If the expelled witness withholds and fewer than `q(n)` of the others remain (any
  thief-hosted witness while `n` is at most 3), the expulsion never becomes final and the window never closes (Q-W2,
  decided: accepted; R-W8, R-W11).

### 2.11 Administrators' votes, the progress rule and O1 to O5 (requirements 2 and 6)

- R1 to R4 of ADR 0011 §2.7 apply only above the last final entry. A client never approves a spine message at a height
  at or below the last final entry's height, and it stops showing a split there. "Canonical head" in R1 is the
  provisional head (2.7).
- A move (R3) matters only above the last final entry. A sibling completed later, by a moved or stale approval or by a
  second holder of the same key, is a sibling of a final entry once the first one is final, and is refused (L4, 2.15).
  Before finality, the witnesses already head for the first acceptable complete sibling they saw (H4), so the later
  one loses the provisional head (L3), at every node and in both arrival orders. A sibling completed by a vote that
  moved under the relief below wins instead at the witnesses that hold the seal, because there the earlier one is not
  acceptable (H4 c); witnesses that do not hold it yet still take the earlier one first, and the split is resolved as
  in 2.8 while the seal spreads (2.9).
- **Relief from R3: a complete entry left out for a seal**. Without it, a seal that reaches the
  witnesses before a complete entry `E` is justified freezes governance whenever an honest administrator approved
  `E`: the witnesses leave `E` out (H4 c, 2.9), and the entry that folds the seal in at `E`'s height needs that
  administrator's vote, which R3 forbids because `E` met its threshold. Example: of `{A, B, C}`, the seed holder of `A`
  proposes `X` and `C`'s user approves it; `A`'s owner seals `A` before `X` is justified; `X` dies, and the checkpoint
  at `X`'s parent needs `B` and `C` (more than half of two after the checkpoint). The same with `{A, B}` and a handover
  approved by `A` and `B`. So, at the client of an administrator, a complete entry `E` at its head height does not
  count for R3 and R4 of ADR 0011 §2.7, nor as an open proposal for S4, while all three hold:
  - a. **Left out for a seal.** `E`, or an ancestor of `E` above the highest justified point the client knows, needs
    the approval of an administrator whose seal the client holds, verified under the keys the log pinned for that
    account (ADR 0011 §2.7 S1), while that entry's checkpoint omits the seal. "Needs" is meant as in V2 and H4 c:
    counted without that administrator, the entry falls below its threshold; so that administrator is one of the
    entry's epoch state. This is H4 c, computed by the client with the seals it holds. **The ancestor clause** covers
    a vote the client already cast above the entry that the seal leaves out (`Z` above `X`, approved while `X` held
    the provisional head). It never gives progress by itself: under R1 the client votes only at its head, which
    retreats to the parent of the left-out ancestor, so the main case (that ancestor as `E`) frees the vote there
    first. The clause matters once the entry that folds the seal in at that height holds the provisional head and the
    client's head reaches `Z`'s height on that branch: there `Z` does not block a move, so the client need not wait
    for that entry to be final (test W27 e).
  - b. **Not the provisional head.** The provisional head (2.7) is neither `E` nor a descendant of `E`.
  - c. **Not justified.** The client holds no certificate (2.5) that justifies `E` or a descendant of `E`. A justified
    entry stays acceptable to every witness that knows it (H3), so the relief ends when such a certificate arrives.

  **How the client learns the seal.** When a complete entry at its head height that it approved satisfies b and c,
  the client asks member nodes for the seal of each administrator that the entry (or the ancestor of a) needs and
  whose verified seal it does not hold yet, by the seal query of ADR 0022 §2.7 path 6 (a request by `account_id`,
  answered with the seal the node keeps, pending or held for the witnesses, or "none"). Every honest witness that
  leaves the entry out keeps that seal (2.9, "Seal keeping") and so does every node that received it, so an
  administrator who is not a contact of the sealed account still learns it. The rules of this query:
  - **What counts.** An answer counts for a only when it carries that account's seal bytes and they pass S1 of ADR 0011
    §2.7 (exact size, canonical form, then both signatures under the keys the log pinned for that account). **Every
    other answer leads to the next member node**: "none", seal bytes that fail S1 at any step, a "yes", an error code,
    an empty answer, or a connection that closes. So a gateway that answers with seal bytes that do not verify costs
    the client one request, not the relief. An answer byte-identical to one that already failed S1 in the same round
    is dropped without signature work.
  - **One round per needed administrator.** The client asks its gateway node first, then the other member nodes of the
    governance log it holds, in random order (a finite list that a gateway's answer never lowers, as for the read-back
    of ADR 0022 §2.7 path 6). **It asks each member node at most once per needed administrator and per change of its
    provisional head** (or per start of the client), and the round ends at the first answer that passes S1. The client
    need not wait for an earlier answer before it asks the next member node, so a node that never answers holds the
    round back no more than one that answers "none". **A member node that has a request for that administrator still
    unanswered is not asked again**, in this round or a later one, until it answers or the connection closes; so the
    client has at most needed administrators x member nodes requests outstanding, whatever the rate at which its
    provisional head changes. No rule here reads a clock (P6): the spec gives no timer value,
    which is why a timeout that releases votes (ADR 0011 §2.7, "Alternatives rejected") and rounds with timeouts
    (section 5) were rejected.
  - **When every member node has been asked** without an answer that passes S1, the client asks nothing more for that
    administrator until its provisional head changes or it starts again, while b and c still hold. Without a verified
    seal condition a does not hold and R3 applies, so an empty round frees no vote. The client still takes the seal by
    every other path meanwhile: the pending seals its gateway hands it with the governance updates (ADR 0022 §2.7
    path 6, step 3), which an honest gateway receives by the relay of 2.9 once any honest witness keeps the seal, and a
    contact's seal. A gateway that withholds the seal while the client's provisional head does not change can equally
    hold back the head messages, which is the eclipse of R-W6; the client's next start opens a new round at every
    member node.
  - **Cost.** Worst case, with condition b holding and no member node answering with a valid seal (stale or held-back
    heads, R-W6, or no seal anywhere): the client sends, per change of its provisional head or per start, at most
    **needed administrators x member nodes** requests of 32 bytes (ADR 0022 §2.7 path 6, read-back), and receives at
    most as many answers of at most 3 412 bytes (ADR 0022 §2.1), each costing at most the two signature verifications
    of S1. The factors and their sources: the needed administrators are at most the administrators of the entry's
    epoch state ("needs" as in V2 and H4 c, condition a); the member nodes are those of the governance log the client
    holds (ADR 0022 §2.7 path 6, read-back). The provisional head changes only on a head message (P8). 2.16 bounds head
    messages (one verification per new counter, per-link coalescing, and the per-connection request rate of spec §4.5),
    but it does not fix how fast a witness may sign new counters, so the head changes a client sees are limited only by
    those delivery bounds. Two bounds hold for the query instead. A concurrency bound: the rule above caps the client's
    requests in flight at needed administrators x member nodes. A rate bound at each node asked: the node serves the
    client's requests at the rate its per-connection bucket allows (ADR 0014 §2.1). A dishonest witness that flips the
    client's provisional head therefore cannot raise the number of requests in flight; it can only make the client ask a
    node again once that node has answered, at the rate that node's bucket allows. The spec gives neither count a
    number; both are read from the log the client holds. Once the client holds a verified seal of an administrator it
    never asks for that seal again (a seal is absorbing, ADR 0022 §2.2). At each node asked a request costs one lookup
    and is charged to the per-connection bucket (ADR 0022 §2.7 path 6, "Second use of the seal query").

  Before it signs the moved approval, the client hands the seal to its
  gateway node (anyone may, ADR 0011 §2.7 S1), which keeps and relays it (2.9). **Where the freed vote goes:** without user action only to a checkpoint that S4
  proposes or approves and that lists the seal (a checkpoint adds no authority, and listing the seal is what the seal
  asks); every other move needs its user's approval, also a new version of `E`'s operation. R2 never applies across
  the relief: the seal says that the key behind `E`'s approval was retired or stolen, so consent given while that key
  counted does not carry over. The client shows `E` as left out for a seal, not as complete, also in the split display
  of R3. **Safety argument:**
  - Safety of finality does not rest on R3. P1 and P2 hold under A-W whatever the administrators sign (an equivocating
    administrator can complete any number of siblings); R3 is a liveness rule that keeps honest administrators from
    completing a sibling against an entry the witnesses can still finalize. A relieved move is a move: the consequence
    bullet of ADR 0011 §2.7 already lists moves among the causes of two complete siblings, and the witnesses decide.
  - Condition a is H4 c, so the relief frees votes only from entries that no honest witness holding the seal votes
    for. If the seal reached the witnesses only after `E` was justified (the client did not know it, c), `E` stays
    acceptable (H3) and becomes final, and the moved approval completes at most a sibling of a final entry, refused
    (L4): a dead sibling, not a conflict. An honest witness that knows `E` is justified never votes for that sibling
    (H3, H4), and two conflicting points justified in one epoch still need more than `m(n)` dishonest witnesses (P1,
    J8).
  - Nobody manufactures condition a cheaply. It needs a seal that verifies under the pinned keys of the administrator
    that `E` needs, which only a holder of that key can sign, and the seal retires that administrator for good once a
    checkpoint lists it (ADR 0011 §2.7 S3). It frees nothing in an entry that does not need the sealed administrator (test W6 f's
    `R`). A thief that seals the key it stole gains only the S4 checkpoint, which removes that key; every other use of
    the freed vote needs the user's consent again.
  - Condition b alone would not do: a witness with a stale or no head counts for stay (L2), so a fresh complete entry
    loses to stay until the witnesses head for it, and a network attacker can hold head messages back from a client
    (R-W6); every complete entry could then free votes, which ends R3. Condition b keeps the client from moving while
    the witnesses still head for `E`. Condition a does not depend on what the client is shown of the heads, and a seal
    that the client holds before the witnesses reaches them by the relay of 2.9.

  Test W27 asserts both examples and the refusals.
- O1 to O5 decide only where no witness's head lies (L3). Below the last final entry nothing needs deciding: there is one
  spine.
- The closing state's own-record rule (R4; pending Q3(c)) is unchanged. A vote that the closing state casts at a height
  where the seed holder voted a dummy is decided by the witnesses like any conflict.
- Tests 14, 16 and 17 of ADR 0011 §2.7 hold as written when no witness has voted at that height (no witness
  information). With witnesses, the first complete sibling they see wins (section 6, tests W14 and W15).

### 2.12 Few member nodes (requirement 5)

| Witnesses `n` | Quorum `q` (Q-W1, decided: `floor(2n / 3) + 1`) | Margin `m` (dishonest witnesses tolerated for safety) | Witnesses that may be offline or withholding while finality still progresses | With one thief-hosted witness |
|---|---|---|---|---|
| 1 | 1 | 0 | 0 | If it is the only witness, the network has no honest witness: outside A-W (see below) |
| 2 | 2 | 1 | 0 | Safe. If it withholds, nothing becomes final again, its own expulsion included (Q-W2, accepted); its expulsion reaches the gate only if the honest witness is the senior one (tie by seniority, P8); otherwise it stays a member at the gate too |
| 3 | 3 | 2 | 0 | Safe. If it withholds, nothing becomes final again, its own expulsion included (Q-W2, accepted); its expulsion reaches the gate at once from the two honest witnesses' heads (P8), unless one of them is offline (then 1 against 2: it waits for that witness); it keeps a governance-only channel (G1′) |
| 4 | 3 | 1 | 1 | Safe and live; its expulsion becomes final without its vote |
| 5 | 4 | 2 | 1 | Safe and live |
| 7 | 5 | 2 | 2 | Safe and live |

**The cost of Q-W1 (c), in two cases.** An honest witness that is offline: for `n` up to 3 finality waits until it
returns, so joins (G3), the `pnet` key switch (K2) and pruning wait (accepted by the producer, 2026-10-25). **A
thief-hosted witness that withholds while fewer than `q(n)` honest witnesses remain** (one such witness while `n` is at
most 3; two at `n` from 4 to 6): finality stops for good, its own expulsion included, because that expulsion is
finalized by the counted set before it (WS5). Joins, the key switch, witness grants and pruning stop for good in that
network, and the expelled thief keeps the current `pnet` key (outer layer; the gate refuses it at once, G1). That
second case was not part of the cost accepted with Q-W1; it is accepted by the decision on Q-W2 (option (A), producer,
2026-10-25): the network stays safe but stops growing, and its exit is a new network. The administration screen warns
while the network has fewer than four witnesses.
In both cases removals act at the gate as soon as the expelling entry is the provisional head (P8): at once while the
online honest witnesses outnumber the dishonest and offline ones, by seniority at a tie, and otherwise when the offline
witnesses return (2.10, G1). An honest witness offline at `n` up to 3 no longer limits the provisional head to one entry
per offline period: head messages need no epoch.
The rejected option (a), more than half, would read `q = 2`, margin 0, in the row `n = 3`: one thief-hosted witness
could make two siblings final in a race (D1). Section 10 records every option.

- **Expelling a witness.** The expulsion is finalized by the counted set before it, the expelled witness included
  (WS5, J2). With G1′ an honest expelled witness votes; a withholding one blocks only while the others are fewer than
  `q(n)`. Administrators who plan to remove a witness can grant witness status to another node first, while the witness
  to be removed still votes, so that the others stay at least `q(n)`; this does not help once that witness withholds.

- **The thief's own nodes alone never make a head final** while they are at most `m(n)`, which is below `q(n)` (P3). A
  thief comes to hold a quorum of witnesses only by acting first as the sole administrator (granting its nodes witness
  status and finalizing those grants, or expelling honest witnesses; the honest witnesses vote for such entries, because
  they do not judge content). That is the residual R1 of ADR 0023 (R-W3).
- **One witness** (the creator's node alone, the state of every new network): it decides by first sight. While it is
  offline nothing becomes final, and the provisional head follows O1 to O5 (no witness information, R-W4).
- **Choosing witnesses.** Administrators decide which nodes are witnesses (WS2, WS3): always-on nodes as witnesses,
  laptops as members without witness status, so that finality does not wait for a node that sleeps. The administration
  screen shows the witness set, the quorum, and how many witnesses may be offline (UX card, section 9).

### 2.13 Witness-set inflation by a stolen key (requirement 3)

- **Two administrators or more.** A stolen key alone meets no majority, so its admissions (threshold 1) can be listed
  only with kind `0x01`: members without witness status, however many. A grant (WS3) needs the majority. **The thief
  cannot reach a witness majority through admissions.** With colluding administrators that make a majority, the
  majority assumption of spec §4.6 is broken (ADR 0023 §2.5).
- **One administrator.** The sole administrator's approval is the majority, so its admissions can carry witness status.
  A seed holder's nodes become witnesses only when an entry that lists them is final, and they vote only on links whose
  target is above that entry (WS5, J2): never at heights where the honest history is already final, and never for the
  entry that admits them. Growing the witness set takes the seed holder two final steps, which the honest witnesses vote
  for because they do not judge content; that is acting first, as with any other operation (ADR 0023 R1), and it cannot
  rewrite final history (P2).
- **Detection.** An admission or a grant approved by the account's own key that none of its devices recorded is a
  key-exposure signal, as R4 of ADR 0011 §2.7 already says for spine approvals (client requirement, section 9).
- **The voters of each height** are fixed by the last final entry at or below the link's source (WS5, J2).
  **Admissions count as voters only once a final entry lists them with kind `0x03`, or a final grant names them.**

### 2.14 One administrator; the same key behind two operations (requirements 4 and 7)

One administrator, the user's replacement "replace `A` by `A′`" (`R_u`) and the seed holder's "replace `A` by `T`"
(`R_t`), both approved by `A` alone:

| Situation | Outcome at every node, in both arrival orders |
|---|---|
| `R_u` reaches the witnesses first and becomes final | `R_u` stands for good. `R_t` is a sibling of a final entry and is refused before signature work, however long the seed holder makes its branch |
| `R_t` wins the witness weights or the quorum first | `R_t` stands: the seed holder acted first (ADR 0023 R1, unchanged) |
| The witnesses split | 2.8: the side with more latest heads (then by seniority) is chosen and finalized |
| No witness online when both are published | The provisional head follows O1 to O5 (no witness information): the seed holder wins provisionally, as without witnesses. The first witness to come back receives both in one batch and heads and votes by H4 (batch rule). The handover counts as done only when the client shows it final |
| `A`'s seal reached the witnesses before `R_u` was justified | `R_u` gets no honest vote (2.9); governance freezes. Pending Q3(b) changes what clients approve, not what witnesses vote |
| No witness ever online | The order decides; the seed holder wins once it extends its branch (ADR 0011 §2.7, test 19) |

**The same key behind two operations** (requirement 7, any number of administrators): the same table, with "the first
one the witnesses saw" in place of `R_u` and `R_t`. A final entry wins against a conflicting operation signed by the same
key, in both arrival orders.

**A key that was once decisive** (the creator's key at the first heights, or any key that alone met a threshold): a
sibling that its holder signs at a height whose entry is final is refused before signature work, at every node and
however tall its branch. G1-a is closed for every height that was final before the theft, under A-W.

### 2.15 Pruning (requirement 9)

Once an entry `F` is final (the node holds its certificate):

- **Height vote records** at heights up to `F`'s height are dropped. From then on, an approval of a spine message at
  such a height is refused after the height lookup, **before any signature verification**. The bound of ADR 0011 §2.7
  (2 approvals per round x 65 536 rounds per administrator per height, relayed network-wide) applies only above the last
  final entry.
- **Kept competitors** and their subtrees at heights up to `F`'s height, and the **incomplete spine messages** there,
  are dropped. A spine entry whose parent is below `F`'s height, or whose parent is final while the entry is not the
  final child, is refused before signature work.
- **Votes.** A node keeps only votes with a target epoch of at least `e*` (H5), plus the certificates of the highest
  justified point, of the last finalized point and of every finalized point at which the witness set changed (a new node
  needs them to rebuild the counted sets), plus at most one evidence pair per witness. The votes kept at `e*` are the
  latest advance proof (2.16). Votes below `e*` are refused before verification.
- **Side entries of closed epochs.** The listed ones stay: they are the log. Unlisted ones were void already (V6).
- **What sync ships instead**, in this order: first every entry a certificate can name, that is the spine from genesis
  with its listed side entries and the part above the last final entry (entries, kept competitors, height vote
  records, votes with target epoch at least `e*`); then the certificates above, in ascending order of the point each
  certifies (2.16); then the latest head of each witness of `W(F)` with the evidence pairs and the floor head (H10 b);
  the open epoch's side entries and every seal kept under 2.9 ("Seal keeping"), held for the witnesses included.
- Administrators' clients drop their per-height vote record (R4) at heights up to the last final entry.

### 2.16 Bounds and verification cost

- **Votes accepted:** target epochs `e*` and `e* + 1` only (the open window); `e*` advances only when `q(n)` witnesses
  have voted, so a dishonest minority cannot open epochs. Per witness and target epoch, at most two votes (the second is
  evidence; a third is dropped unverified). A node that is behind learns the justified and finalized points it missed
  from certificates (J7), and the epochs it missed from an advance proof (next bullet).
- **Advance proofs (catch-up during a split).** Valid votes from `q(n)` distinct witnesses of `W(F)` that share one
  target epoch `e` above the node's `e*` raise its `e*` to `e`, even when `e` is far above its window and nothing was
  justified meanwhile. A node checks a proof only when its epoch is above its `e*`; each vote passes steps 1, 2, 4 (against
  `W(F)`), 5 and 6 of 2.4 (its entries need not be held: only the epoch counts here); at most `q(n)` verifications. Every node keeps the votes at its `e*` (2.15), which are its latest advance
  proof, relays them to a peer that is behind, and sync ships them. One dishonest witness cannot block the catch-up: the
  proof is made of the honest witnesses' votes and reaches the node from any honest peer (a node whose peers are all
  dishonest is eclipsed, R-W6). A dishonest minority cannot forge one: it needs `q(n)` votes at one epoch.
- **Head messages:** one kept per witness (plus one evidence pair); a counter not above the held one is dropped
  unverified from the latest-head path; one verification per new counter.
- **Floor heads, refusals and answers:** one floor head kept per witness; an intent head (from any path) whose intended
  target epoch is not above the held floor and that is not byte-identical to it is dropped unverified; one verification
  per new floor head; refusals and answers are accepted only for a request outstanding at the receiver, one per
  answering witness and request. Relayed copies are bounded by per-link coalescing (2.4): at most one
  unsent head per witness on each link, sent after votes, entries and certificates, so a witness that signs heads with
  rising counters as fast as it can never displaces votes; W-9 disconnects a peer that relays a failing signature.
- **H10 traffic:** acknowledgement requests travel over authenticated member connections, at most one intent per
  witness per target epoch (an intent is fixed once signed), with a retransmission of the same intent; a request whose
  target epoch is not above the receiver's floor and is not the identical intent costs one refusal and no state; wait
  requests are answered only for the requester's own floor. They are queued with votes, before heads (2.4).
- **Certificates:** a certificate is checked only when it would justify or finalize a point above what the node knows;
  otherwise it is dropped before verification. Each of its votes passes the cheap steps of 2.4 first, and the
  certificate costs at most `q(n)` verifications per link, `n` the size of the counted set of that link (J2, J4); a
  finality certificate has two links (J7), so at most `2 q(n)` with `n` the larger of the two sets; a justified point
  has one link. Every set has at most `MAX_WITNESSES` witnesses (WS4), which bounds both (witness cap, below).
- **Votes kept:** target epochs `e*` and `e* + 1`, so at most four per witness (about 2 KiB), however long a split lasts.
- **Verification:** at most one `verify_strict` per (witness, target epoch, content), and at most two per (witness,
  target epoch). Everything else is refused by the cheap steps of 2.4.
- **Certificates:** `q(n)` votes per link, `n` the size of the counted set of that link; two links for a finality
  certificate (J7), one for a justified point. One is kept per change of the witness set, plus the last finalized and
  the highest justified points.
- **Witness cap, `MAX_WITNESSES`.** No state holds more than `MAX_WITNESSES` witnesses (WS4), so every counted set has
  `n ≤ MAX_WITNESSES`. The cap comes from the largest object that grows with `n` and must travel whole in one message,
  a finality certificate (the batches that grow with `n` travel in several messages, "Batches" below): `q(n)` votes
  per link and two links (J4, J7), each vote at most 515 bytes with its signature (2.4: 451 signed bytes at a 255-byte
  `network_id`, plus 64). Its two links may be counted over two sets (J2), each at most the cap, so it carries at most
  `2 q(MAX_WITNESSES)` votes, and it must fit one control-plane message (spec §4.3): `2 q(MAX_WITNESSES) × 515 +
  CERTIFICATE_FRAMING_BYTES ≤ 65 536`, where `CERTIFICATE_FRAMING_BYTES` is every byte of the certificate message
  besides its votes (the certificate's canonical shape, PS-562, and the control-plane envelope, PS-563).
  - **Derivation.** `q(n) = floor(2n / 3) + 1` rises at two of every three steps: for every `k ≥ 0`, `q(3k) = q(3k +
    1) = 2k + 1` and `q(3k + 2) = 2k + 2`. So the largest `n` with an odd quorum `2k + 1` is `3k + 1` (`≡ 1 (mod 3)`),
    and an even quorum `2k + 2` has the one `n = 3k + 2` (`≡ 2 (mod 3)`). With no framing at all the largest `n` is
    94: `q(94) = 63`, 126 votes, 64 890 bytes, 646 bytes left; `n = 95` gives `q = 64`, 128 votes and 65 920 bytes,
    above the cap.
  - **Value: `MAX_WITNESSES = 64`.** `q(64) = 43`, at most 86 votes and 44 290 bytes of votes per finality
    certificate, so `CERTIFICATE_FRAMING_BYTES` may be at most 21 246 bytes. Decided 2026-11-07 (security-lead pick
    SL-PS1042-PICK, applied by the producer): a round value below the largest (94), so that the cap does not depend on
    the encoding still to be fixed (about a third of the message is left for it), and low because lowering a cap later
    makes existing states invalid while raising it is a versioned relaxation. PS-563 fixes it as a named constant with
    a compile-time check of the inequality above against the framing constant of the certificate encoding.
  - **Verification cost.** At most `2 q(MAX_WITNESSES)` = 86 `verify_strict` per finality certificate and
    `q(MAX_WITNESSES)` = 43 per certificate of a justified point and per advance proof. A certificate is refused
    before any signature work when the number of distinct voters on one of its links differs from `q(n)` (fewer or
    more) or one voter appears twice on a link. At decode, before any state is read, a certificate with more than two
    links or more than `q(MAX_WITNESSES)` = 43 votes on a link is refused, so a certificate whose `n` the node cannot
    compute yet (the link's target or `C(T)` not held, or `C(T)` not final) costs no more; such a certificate is
    neither verified nor kept. Sync therefore ships every entry a certificate names (the spine, the entries above the
    last final entry and the kept competitors) before any certificate, and the certificates in ascending order of the
    point each certifies (height, then epoch), so the set changes come in the order they happened (2.15); the node
    takes each certificate after the earlier ones of the same sync, so every certificate of a sync has its `n` when it
    arrives, including a finalizing link whose target lies above the last final entry and a highest justified point on
    a kept competitor. A certificate relayed ahead of what the node holds is dropped, and the node then syncs from the
    relaying peer, as for an entry a vote names (2.4, step 7), under the request rate of spec §4.5; that sync ships
    the missing entries and certificates in the order above, the dropped certificate with them. So the bound holds for
    a forged certificate too, without a store of pending certificates. The sending side matches it: a node that ships
    or relays a certificate puts exactly `q(n)` votes of distinct voters on each link, any valid ones it holds, never
    every vote it holds for that link. Votes kept stay at most four per witness: 256 votes, 131 840 bytes (about 129
    KiB) at the cap; the witness mesh of W-12 is at most 63 links per witness.
  - **Batches.** The connect exchange and sync carry objects whose total grows with `n`: per witness the latest head,
    the evidence pair and the floor head, four heads of at most 480 bytes (2.4: 416 signed bytes plus 64), 1 920
    bytes, so 122 880 bytes at the cap, which fits one message only up to 34 witnesses (W-10); and the votes at `e*`
    and `e* + 1`, up to 131 840 bytes. They never travel as one message: every head, vote and certificate travels
    whole, in its own message or in a message of whole objects of at most 64 KiB (spec §4.3), never split across
    messages, and the receiver checks each object on its own (2.4 and this section), so one refused object costs no
    other. Tested at `MAX_WITNESSES` with every evidence pair present (W17).
  - **Cost.** A network at the cap admits no further witness, by `0x03` (WS2) or by a grant (WS3), until a witness is
    expelled; members without witness status are not capped by this rule.
- **Spine:** the bounds of ADR 0011 §2.7 stand, with "the order" meaning 2.7 here; nothing is kept below the last final
  entry except the log (2.15).
- Every vote, certificate and approval travels under the 64 KiB control-plane cap and the per-connection request rate
  (spec §4.3, §4.5).

### 2.17 Changes to ADR 0011 §2.7

ADR 0011 §2.7 points to this ADR for each of these (its "Amended by ADR 0024" block):

1. "Canonical head" is the provisional head of 2.7; the order O1 to O5 decides only where no witness's head lies.
2. V7: the gate takes additions at finality and removals at once (G1, G2); join delivery at finality (G3); key rotations
   K1 to K4.
3. "Final" means final under 2.5 (finality witnessed by member nodes).
4. S5 is narrowed through the witnesses (2.9).
5. New: checkpoint item kind `0x03`, the spine operation *grant witness status*, and the V2 checks "at least one
   witness" and "at most `MAX_WITNESSES` witnesses" (WS2 to WS4, 2.16). No link crosses a set change that is not
   final, and none spans one (J2); justification and finality are monotone (P7).
6. Bounds and pruning: 2.15 and 2.16. The height vote record is kept only above the last final entry.
7. Tests: 1 f is made concrete (W1); 14, 16 and 17 hold when no witness has voted; the PS-552 parts of 19 are W3 and W4.
8. Finding G1 is resolved by this design (Proposed; quorum decided, Q-W1).
9. "Requirements on PS-552": answered item by item in section 11.
10. Which seals a node keeps and when it drops one (V3, S1, the seal bound and the side-entry bound): 2.9, "Seal
    keeping".
11. S4's refusal covers a seal of an administrator of the checkpoint's epoch state (the epoch-state test decides): a
    seal held for the witnesses is no reason to refuse a checkpoint whose parent is the client's head (under R1 the only
    ones the client approves), and a checkpoint on an older parent where that account is an administrator is still
    refused (2.9, test W6 f).
12. R3, R4 and S4's "no proposal is open at its head" do not count a complete entry left out for a seal the client
    holds, while it is not the provisional head and the client knows no justification of it; the freed vote moves
    without user action only to S4's checkpoint, and R2 never applies across the relief (2.11, test W27).

### 2.18 Custom-construction checklist

Constructions touched, and whether they match the spec: the witness vote (new signed object of the node key; matches
ADR 0001 [A19]); justification and finality (new; the spec's sentence on conflicting operations is corrected in section
7); the counted set (new); witness status (new checkpoint item kind and spine operation; spec text in section 7); the
provisional head with its head messages (a second signed object of the node key; replaces the role of O1 to O5 of ADR 0011 §2.7); the witnesses' seal rule (narrows S5); the gate and
key rules (amend V7 and the timing of spec §4.6, joining step 3, and of key rotations; spec text in section 7);
pruning. The governance log stays marked for external review (spec §4.6).

| Item | Result |
|---|---|
| DoS cost paid before rejection | A vote is refused, before any signature work, for: wrong length (both length bytes checked before decoding, at most 515 bytes with the signature), a rebuild mismatch, another `network_id`, a non-canonical `PeerId`, a target epoch outside the open window (outside an advance proof), an unknown or inconsistent source or target, a voter outside the set in force at the target's parent, a duplicate, a third vote for one target epoch. A grant or a `0x03` listing that would pass `MAX_WITNESSES` is refused before signature work (WS3, WS4), and a certificate is refused before signature work when a link's distinct voters differ from `q(n)`, and at decode with more than `q(MAX_WITNESSES)` votes on a link, so it costs at most `2 q(MAX_WITNESSES)` verifications and fits one control-plane message (2.16). Then one `verify_strict`, at most twice per (witness, target epoch). Epochs open only with `q(n)` voters, so a dishonest minority cannot raise the window; an advance proof is checked only above the node's `e*` and costs at most `q(n)` verifications. After finality, approvals, siblings and incomplete messages at final heights are refused before verification (2.15). Head messages: counter check before verification, one per new counter; floor heads, refusals and answers: the floor check (intended target epoch above the held floor, or byte-identical) and the outstanding-request check before verification, one verification per new floor head; relayed copies coalesced to one unsent head per witness on each link, sent after votes (2.4). A peer that relays a failing signature is disconnected (W-9). Votes and heads travel only between members on the gated control plane, under the request rate of spec §4.5. The seal query of the relief from R3 (2.11): the client asks each member node at most once per needed administrator and per change of its provisional head or per start, never while an earlier request for that administrator is unanswered at that node (at most needed administrators x member nodes in flight, whatever the head-change rate), falls back on every answer that fails S1, and drops a byte-identical failed answer without signature work; each node asked pays one lookup in the per-connection bucket (ADR 0022 §2.7 path 6) |
| Bypass paths | Votes travel only on the network's own control plane, behind `pnet` and the membership gate on every transport (ADR 0003 §3.3: TCP with `pnet`, QUIC when the policy turns it on; `/p2p-circuit` only when the relay and the peer are members; every other transport denied). The witness cap has no side door: it is a check on the state after every spine entry (WS4), so `0x03` listings, grants, both in one entry and additions over several entries all meet it. A bridge cannot carry a vote into another network (`network_id` is signed, and the voter must be in that network's counted set). Clients are not members and cannot vote; a gateway serves certificates to clients, which verify them before showing "final". Outbound side: the node's own votes pass the same validator before they are stored and sent, there is no local fast path, and no administration action signs or selects a vote (2.2). The ownership attestation of ADR 0023 §2.6 is signed by the same key under another domain and can never be read as a vote |
| Revocation and expiry timing | An expelled witness is closed by the gate as soon as the expulsion is on the provisional head, except for a governance-only connection until the expulsion is final (G1′), and leaves the counted set from the first counted set after the expulsion is final (WS5); a withholding thief-hosted witness can keep its expulsion from becoming final where fewer than `q(n)` others remain (Q-W2). A seal acts at each witness on receipt (2.9). A new `pnet` key is used from finality (K2). Certificates never expire. No vote carries a time and no rule reads a clock (P6) |
| Bootstrap and stale-state recovery | A new member receives the spine from genesis and the part above the last final entry with the kept competitors, then the certificates of every witness-set change, of the last finalized and of the highest justified points in ascending order of their points, so every entry a certificate names is held before it (2.15, 2.16), then the latest heads; it validates from genesis, rebuilds the counted sets and computes the same final entries (J6) and, from the heads, the same provisional head and gate set as its peers (2.4, L2 structural). A node that is behind refuses votes on entries it lacks and catches up by sync: certificates for the points it missed, an advance proof for the epochs it missed (2.16), even during a split and with a dishonest witness present; a node that held a losing branch switches when a certificate arrives (L4). A witness restarts by H6 and H9 (heads pulled and re-signed); a restored witness by H6, H7 and H9; every new member connection exchanges latest heads, so a node that missed the gossip converges at its next connection. The connect exchange and sync travel in messages of whole objects of at most 64 KiB (2.16, "Batches"), so a new or stale node converges at `MAX_WITNESSES` witnesses with every evidence pair present; a certificate relayed ahead of what a node holds makes it sync from the relaying peer (2.16). Conflicting certificates (A-W broken): J8 |
| Secrets reaching env, disk or logs | The witness key stays on the node's disk (PS-103) and never appears in a vote, a log, an error or a metric. Votes, certificates and evidence are public to the network's members. Logs name entry ids, heights, epochs and witnesses' `PeerId`s, never key bytes. Join bundles and `pnet` keys travel E2EE as before, and only to nodes allowed by G3 and K1 |
| Canonical form of every hashed or signed input | Fixed field lengths and two length bytes, one encoding, rebuilt and compared; `network_id` 1 to 255 bytes with its length byte; canonical Ed25519 `PeerId` (ADR 0003 §3.3 rule 6); heights and the previous id checked against the held entries; deterministic Ed25519 with `verify_strict`, so no second valid signature and no small-order key; entry ids over rebuilt signed messages only (ADR 0011 §2.7); kind `0x03` items in the checkpoint's (kind, key) order and one kind per admission; the grant list strictly ascending; seniority taken from the log only |

## 3. Per-actor threat table

"Before" is ADR 0011 §2.7 without witnesses. "After" is with this ADR, under A-W unless the row says otherwise.

| Actor | Before | After | Still cannot (after) |
|---|---|---|---|
| Seed holder of a key that was decisive at an old height (the creator) | Rewrites history from that height: a sibling and a taller branch (G1-a) | Nothing below the last final entry; acts as that administrator wherever it still is one (R1) | Make a sibling of a final entry canonical or final; reach it with any branch length |
| Seed holder of the sole current administrator | Wins every conflict: out-extends (O1), grinds O5 | Wins only an operation that reaches the witnesses first (R1); wins provisionally while no witness is online (R-W4) | Undo a handover that is final; win by extending its branch later |
| Seed holder of a sealed sole administrator (G1-b) | Signs entries that omit the seal (S5), adds an administrator, admits `N` again, rewrites history | Before the seal reaches the witnesses: a race. Afterwards: nothing | Make an entry that needs the sealed key the provisional head or final once the witnesses hold the seal; break the freeze |
| Seed holder of one of several administrators | Chooses which of two honest-approved operations stands (R11), for any `n` once someone moves | Chooses only where no witness has voted yet, or where it controls the witness plurality | Change a final entry; give its admissions witness status alone (WS2) |
| Malicious administrator that equivocates | Two complete siblings; the order picks | The witnesses pick the first they saw; finality | Make both final |
| Honest administrator that moved its vote (R3) | Its earlier approval can complete a conflicting pair that a seed holder steers | The witnesses decide; a later sibling completed by its stale approval loses. A vote that moved past an entry left out for a seal (2.11) un-freezes governance; the earlier approval completes nothing that an honest witness holding the seal votes for | — |
| Thief-hosted witness, at most `m(n)` of them | No role in governance (relay only) | One vote and one head each; double votes are proven (evidence, no effect on finality); two heads with one counter count for none in the provisional head while that counter is its greatest; breaks exact ties only if senior; can withhold, which stops finality for good, its own expulsion included, while fewer than `q(n)` honest witnesses remain (any such witness while `n` is at most 3; Q-W2) | Finalize alone (P3); make two siblings final (P1); stay connected beyond the governance-only channel once its expulsion is the provisional head (G1, G1′, P8; at `n = 2` only if the honest witness is senior) |
| Honest witness being expelled | — | Keeps a governance-only connection and votes until its expulsion is final (G1′) | Receive a new key or data (K1) |
| Dishonest witnesses beyond the margin | — | Can make two conflicting entries final in a race; every node detects it (J8); the violators are proven (P1); governance freezes; new network (R-W1) | Hide it |
| Node admitted with a stolen key (threshold 1) | A member | A member without witness status where the network has two administrators or more; in a one-administrator network, a witness only after an entry listing it is final, never voting below it (2.13) | Vote for the entry that admitted it; vote at final heights |
| Host that reads a node's disk (node key stolen) | Controls that node (threat model §2.8) | A dishonest witness, counted in A-W | Derive any other witness key; get a witness from a seed |
| Remote owner of an honest witness node (a seed holder before the reclaim) | Administers the node (ADR 0023) | The same administration, which has no vote action; can starve its connections (R-W10) | Make the node vote, choose, delay a vote, or export the key |
| Network attacker controlling delivery | Changes the order in which entries arrive | Makes some honest witnesses see its sibling first; delays epochs (R-W6) | Make two entries final under A-W; make a node accept a vote outside the counted set |
| Non-member, relay, bridge, client | — | Nothing: votes are network-bound and need a counted witness | Vote, or replay a vote into another network |
| New or restored member | Validates the log from genesis | Validates it and the certificates; receives keys only at finality (G3); a restored witness votes above every epoch it finds (H6) and above any intent an honest witness returns to it (H10); with the dishonest witnesses exactly at the margin an undeclared restore race can stay open (R-W12) | Be handed a key by an admission that can still lose |
| User of a sole administrator, handing over | Loses every conflict to the seed holder | Wins if the handover is final first; the client shows "waiting for witnesses" until then | Win by acting second (R1) |

## 4. Residual risks

| # | Residual | Mitigation |
|---|---|---|
| R-W1 | Dishonest witnesses beyond the margin `m(n)` of one counted set can make two conflicting entries final in a race | Detected by every node that sees both certificates (J8); the violators are proven by their votes; governance freezes at the last common final entry; the exit is a new network. The margin follows from the decided quorum (Q-W1): 1 for `n` = 2 and 4, 2 for `n` = 3, 5 and 7 |
| R-W2 | Liveness: finality needs `q(n)` honest witnesses online; with the decided quorum every witness is needed for `n` up to 3 (cost accepted, Q-W1): a three-witness network with one witness away gets no finality while it is away (no joins, no key switch, no pruning; removals still act at the gate). With H10 each vote also needs `q(n) − 1` other witnesses reachable at the moment it is signed, which turns "`q(n)` votes over time" into "`q(n)` witnesses reachable at once": no cost with always-on witnesses, about none added for `n` up to 3 (Q-W1 already needs all of them), and a lasting cost under churn for `n` from 4 up. Measured (2.7, model v3.1, runs three times longer than usual so latency is not counted; the metric is the share of runs that reach any finality beyond genesis): about 12 % fewer when each node is offline about a tenth of the time, about 25 % fewer at a third (model v3 before the one-intent-per-epoch fix: 14 % and 40 %) | Option (1) of Q-W3: always-on guidance for witnesses and a warning on churning witnesses (W-6); W-S evaluates store-and-forward signed acknowledgements (option (2)); the provisional head keeps working on head messages (removals act as soon as the online honest witnesses outnumber the dishonest and offline ones, P8); the screen shows who is missing |
| R-W3 | Acting first (ADR 0023 R1 unchanged): the holder of the sole administrator key whose operation reaches the witnesses first wins, including granting its own nodes witness status or expelling honest witnesses | Hand over first (ADR 0023 section 3); at least two administrators on separate accounts; the key-exposure signal on unrecorded approvals (2.13) |
| R-W4 | No witness online when conflicting entries appear: O1 to O5 decide provisionally until a witness votes, and that witness then receives both in one batch | The client treats an operation as done only when it is final; administrators keep a witness online |
| R-W5 | An exact tie is broken by seniority: the senior witness's host decides; within one granting entry the `PeerId` order can be ground by whoever generated the key | The genesis node is unique and first; a tie needs an exact split |
| R-W6 | A scheduler that controls delivery can delay convergence indefinitely (no message-only protocol avoids this) | Gossip over every member connection; the spike measures convergence under adversarial delivery |
| R-W7 | Votes and head messages show members which witnesses are online and when | Members already see each other's connections; spec §4.8 row (section 7) |
| R-W8 | Between an expulsion on the provisional head and its finality, the expelled node still knows the current `pnet` key (outer layer, rendezvous records) | The gate refuses it at once (G1′ keeps only governance); the window is two epochs of votes while the quorum votes, and does not close in the case of R-W11 |
| R-W9 | A seal that reaches the witnesses after an entry that needed the sealed key was justified does not undo it | By design (P2); hand over first, seal second (ADR 0023 section 3) |
| R-W10 | A node's remote owner can starve its witness of connections through connection limits; with H10 that also stops its votes (acknowledgements need links to `q(n) − 1` witnesses) | Liveness only; W-12 makes the node keep its witness links and refuse limits that leave no room for them; the reclaim of ADR 0023 ends it |
| R-W11 | A thief-hosted witness that withholds while fewer than `q(n)` honest witnesses remain stops finality for good, its own expulsion included (any such witness while `n` is at most 3): no join, key switch, witness grant or pruning in that network again, and the expelled thief keeps the current `pnet` key | Accepted (Q-W2, option (A), section 10). The administration screen warns while the network has fewer than four witnesses that one dishonest witness can stop finality for good. The gate refuses it as soon as its expulsion is the provisional head (with two honest witnesses online at `n = 3`; at `n = 2` only if the honest one is senior), but it keeps the governance-only channel and its head weight for good and sees all later governance data (G1′); administrators keep at least four witnesses (2.12); the exit is a new network |
| R-W12 | **Restore race, what stays open** (Q-W3, option D, H10). A restore race is a vote that reached no honest node, followed by a restore of an older backup. (i) **An undeclared restore with the dishonest witnesses exactly at the margin (`b = m(n)`) can stay undetected**: the dishonest witnesses and the honest ones that missed the lost intent supply the acknowledgements; for example `n = 4` with one thief, `n = 5` with two. (ii) **For any restore, declared or detected, nothing closes it where no honest witness need hold the lost intent (`b ≥ q(n) − 1`)**: a one-witness set (`n = 1`), `n = 2` with one thief, `n = 3` with two dishonest witnesses. In both cases the restored witness can sign a conflicting vote, A-W breaks, and two conflicting entries can be final; every node detects it (J8) and the exit is a new network | Operator guide (W-11): never restore a witness's data directory from a backup; after a loss of state, expel the node and admit it again with a new key; a restored backup must be declared with the host command (then H10 c closes case (i)). Measured (2.7, model v3.1, 2 000 runs with frequent restores and floor attacks): 25 margin breaches without H10, none with it, no conflict (model v3 had one, `n = 3` with two dishonest witnesses, case (ii)); in the long churn runs, 3 breaches with H10 against 13 without, all case (ii) (two in a one-witness set, one at `n = 2` with a thief). H9 re-signs a reused head counter at once. **Closer: PS-1087 (slice M3, Gate PS-046; security-lead ruling SL-RULE-SLOTS Q1-C, user delegated 2026-11-08).** Case (i) is fixable for a restore of the data directory alone: a monotonic witness counter kept outside the data directory (the OS keystore through `pigeon-platform`) is checked at start, and a data directory behind the counter is treated as a declared restore, so H10 c applies the strong wait. A restore of the whole host (a snapshot that rolls back the keystore and the data directory together) leaves the counter and the data directory in step, so it is not detected and stays under the W-11 operator rule. Case (ii) is quorum arithmetic (`b ≥ q(n) − 1`) and no fix can exist: PS-1087 re-runs the PS-561 model on the final code at Gate M3, records the numbers in 2.7, and the warning of R-W11 stays |

## 5. Alternatives rejected

- **A quorum of more than half with no margin** (the wording of option B in ADR 0011 §2.7): D1. One thief-hosted
  witness can make two siblings final when `n` is odd. Option (a) of Q-W1, rejected.
- **"Never attest two siblings at one height" with no later round:** D2. Any split freezes finality for good.
- **Local finality (option C of ADR 0011 §2.7):** the choice would depend on arrival order, and the network would split
  into groups with different member sets.
- **Seal acknowledgements counted in validity** (a seal "witnessed" by a quorum voids the sealed key's approvals in
  validity): validity would depend on votes and change after the fact. The witnesses' refusal (2.9) gives the same
  effect through the fork choice, and validity stays a function of ancestors and checkpoints.
- **Counting witnesses per owner account:** node ownership is not in the log (ADR 0023 section 9), and a thief creates
  accounts.
- **A separate witness key registered at admission:** adds a binding statement and a key to revoke separately; the
  per-network key already authenticates the node and is pinned by its admission.
- **Rounds with timeouts (Tendermint, PBFT view change):** need a timer value, which the spec does not give and the log
  avoids; FFG with epochs paced by messages needs none.
- **Witnesses that judge content** (refusing entries that expel or grant many nodes): needs a value; a thief that acts
  first stays under any cap over time.
- **Only administrators' nodes as witnesses:** ties the witnesses to the administrator set that G1 must escape, and
  shrinks the counted set.
- **Discounting an equivocating witness in justification:** finality would be lost when evidence arrives later (H8).
- **The first version's counted set** (the base taken from the finalized points the node knows, with a no-spanning
  rule): not monotone; a late vote can finalize a newer base, raise the quorum of an already counted link and take
  finality back after the node acted on it (review r1, reproduced by the checker of 2.5).
- **Votes that name a finalized base, counted over the base's set, with or without Casper's rear-set quorum:** unsafe
  against honest witnesses with a stale view (directed cases of 2.5). With J2's crossing rule added, a named base would
  add nothing (every valid base gives the set in force at the target), so votes name none.
- **Not counting a witness for its own expulsion** (or any rule that discounts the nodes an entry removes): with two
  witnesses `{H, N}`, `X` (expels `N`) is final by `H` alone and `Y` (expels `H`) by `N` alone, with no rule broken;
  with three, the margin of an expelling entry drops to zero. Kept out of Q-W2's options for that reason.
- **Unanimity of the witnesses** (option (d) of Q-W1): one offline or withholding witness stops finality for good.

## 6. Required tests and mutation controls (PS-563, witness finality card; W-1 of the PS-042 split)

Each scenario runs on several simulated nodes and witnesses, with entries, votes and seals delivered in both orders (in
every drawn permutation for the property tests). It asserts the same final entries, the same provisional head and the
same gate set on every node. The quorum function is a parameter of the test harness; every test runs with the decided
quorum `floor(2n / 3) + 1` (Q-W1), and W7 also with option (a) as its negative control.

- **W1. Exploit A with witnesses (ADR 0011 test 1 f, concrete).** One administrator `A`; witnesses: `A`'s node
  (genesis), `H2`, `H3` and the thief-hosted `N` (`n = 4`, `q = 3`). `X` expels `N`; `N` withholds; `X` becomes final
  with the three honest witnesses. The seed holder signs a sibling of `X` with `A`'s key and extends it by 1 000 entries:
  refused before signature work (counting verifier: zero verifications) at every node; the provisional head, the final
  entries and the gate set do not change; `N` stays outside the gate. Variant `n = 3` (`A`'s node, `H2`, `N`): `N`
  withholds from before a routine entry `Y` until after `X` (expels `N`, child of `Y`), `X` never becomes final (R-W11
  asserted, Q-W2 (A)), `X` is the provisional head from the two honest head messages, the gate excludes `N`,
  and the seed holder's sibling gets no honest vote and never becomes the provisional head.
- **W2. Exploit B with witnesses.** `A`, `B`, `C`; `A` and `C` expel `N` at `X`, final; `A` sealed later; `B`'s sibling
  of `X`, with any checkpoint: refused (sibling of a final entry) and, before finality, never the provisional head.
- **W3. One administrator, replacement against replacement** (ADR 0023 §2.7, R1): `R_u` reaches at least `q(n)`
  witnesses first: `R_u` final and `R_t` refused, both arrival orders at every non-witness node; `R_t` first: `R_t`
  final (the residual asserted); no witness online when both appear: O1 to O5 decide provisionally (asserted), then the
  first witness back heads and votes by H4 (batch rule).
- **W4. A key that was once decisive.** A history in which `A` alone met the threshold at heights 1 to 10, all final,
  and later three administrators; the seed holder of `A` signs a sibling at height 3 and a branch longer than the spine:
  refused before signature work everywhere.
- **W5. G1-b.** Sole administrator sealed without handover; the seal held by the honest witnesses; the seed holder's
  entries that omit the seal: no honest vote, never the provisional head (stay wins), never final; the freeze holds.
  The same entry final before the seal arrived: it stays. A witness whose intent for such an entry was acknowledged
  before the seal reached it, but not yet signed, lets the intent lapse (H10 a).
- **W6. Seal against replacement, and against an honest entry that needs the sealed key.** One administrator `A`;
  witnesses `A`'s node, `H2`, `H3`, `H4` (`n = 4`, `q = 3`); cases a to c also with `H4` replaced by a thief-hosted
  witness that keeps heading and voting for the seed holder's entry.
  - a. Seal witnessed first: the replacement that needs `A` gets no honest vote.
  - b. Replacement justified first: the seal changes no vote (H3, H4 c), the replacement becomes final, and every node
    drops the seal once the replacement is final (2.9, "Seal keeping": `A` leaves the keeping set).
  - c. **The provisional head already follows the replacement**. The seed holder's replacement `R_t`
    (replace `A` by `T`, approved with `A`'s key, checkpoint without the seal) holds the latest heads of three of the
    four witnesses, so it is the provisional head at every node, and it is not justified, when `A`'s seal reaches one
    member node. Expected: **the seal wins and the witnesses keep filtering.** Every node keeps the seal although `A`
    is not an administrator after the provisional head, verifies it once (counting verifier: one verification per node,
    no drop before verification) and relays it; each honest witness that receives it leaves `R_t` out of its head (H4
    c), lets an unsigned intent for `R_t` lapse (H10 a) and re-signs its head at stay at `R_t`'s parent (H9); `R_t`
    loses the provisional head to stay at every node and never becomes final. The filtering holds after restarts,
    after a sync from a peer that still heads for `R_t`, against `R_t` sent again and against entries the seed holder
    signs above `R_t`: no honest witness votes for `R_t` or anything above it, and the seal stays kept at every node.
    Both orders of the seal against the last head message for `R_t`. **Read-back** (ADR 0022 §2.7 path 6):
    while `R_t` holds the provisional head, `A`'s seal is held for the witnesses only at every node, and the read-back
    answer (by `A`'s `account_id`) of any member node carries it. The honest witnesses' re-signed heads are held back
    from every member node the client may read back from until the client has its first read-back answer, so that node
    still heads for `R_t` when it answers, and the assertions that follow are on that first read-back: `A`'s client counts the
    answer as read back, with no hand-over after it, and shows the network "delivered", not "frozen" (the administrator
    set after `R_t` holds `T`); it shows "frozen" once `R_t` loses the provisional head. The same run with `R_t`
    justified before the seal arrives ends as b, and the client shows "lost" once `R_t` is final.
  - d. The closing state's replacement under the S4 exemption (pending Q3(b)): final if it is justified before the
    witnesses hold the seal, and otherwise not.
  - e. **An honest entry that needs the sealed key** (ADR 0011 §2.7 tests 1 a and 2 a with witnesses; ADR 0022 §2.8,
    R19). Exploit A's `X` (expels `N`, approved by `A` alone) and Exploit B's `X` (administrators `A`, `B`, `C`; `X`
    approved by `A` and `C`): with `A`'s seal reaching the witnesses before `X` is justified, timed by the owner and by
    the seed holder, `X` gets no honest vote, loses the provisional head and `N` is back in the gate set; with the seal
    after `X` is justified, `X` becomes final and `N` stays outside the gate. No exemption is added to make ADR 0011
    tests 1 a and 2 a pass with witnesses.
  - f. **S4 on the replaced-administrator branch** (ADR 0011 §2.7 S4). Administrators `A`, `B`, `C`;
    witnesses `H1` to `H4` (`n = 4`, `q = 3`). `B` and `C` replace `A` by `A′` at height `h` (`R`, approved by `B` and
    `C`, checkpoint without `A`'s seal; `R` does not need `A`'s approval, so H4 c never applies to it). `R` holds the
    provisional head and is not justified when `A`'s seal reaches the member nodes and `B`'s client (as a contact of
    `A`, ADR 0022 §2.7). Expected: every node keeps the seal, held for the witnesses (`A` is an administrator after
    `F`), and lists it nowhere; `B`'s client proposes no checkpoint for it and approves at `R` `C`'s operation, whose
    checkpoint omits it (no checkpoint above `R` can list it, V5); the operation completes with `B` and `C` and becomes
    final after `R`; every node drops the seal once `R` is final (`A` leaves the keeping set). Both orders of the seal
    against the last head message for `R`: with the seal first it is pending until `R` holds the provisional head (`B`'s
    client proposes no checkpoint at `h`: `R` is complete there, R3), and held for the witnesses after. The same with
    two administrators `A` and `B` and the handover `R` (replace `A` by `A′`, approved by `A` and `B`) justified before
    the seal reaches the witnesses: `B`'s client approves above `R` before `R` is final. **The S4 check of `B`'s client,
    by epoch state** (a unit test of the check, apart from R1): a checkpoint whose parent is `R`'s parent (`A` an
    administrator after it) and that omits `A`'s seal is refused; one whose parent is `R` or above it is not refused for
    `A`'s seal.
- **W7. A thief-hosted witness in a race.** `n = 3`, one thief-hosted witness that votes for both siblings: with the
  chosen quorum, no two conflicting entries are final in any delivery permutation (property test). Negative control:
  with option (a), the same permutations produce two final siblings (the test fails as expected).
- **W8. Accountable safety (property test).** Random dishonest behaviour by at most `m(n)` witnesses, random delivery,
  witness-set changes at final entries: never two conflicting final entries. With `m(n) + 1` dishonest witnesses, every
  counterexample found carries at least `2q − n` proven violators of H1 or H2 in one counted set, and every node applies
  J8. Finality is monotone: for every vote set and every subset of it, the points finalized from the subset are
  finalized from the full set (P7). The directed cases of 2.5 (stale view by one and by two set changes, the review's
  late-vote case) run as fixed tests.
- **W9. Splits.** `n = 4` honest, split 2 to 2: the epochs advance, the witnesses converge by weights and seniority, and
  the chosen sibling becomes final; no honest witness breaks H1 or H2 (checked against its own store). `n = 2`, split 1
  to 1: seniority, then finality. The test asserts no H1 or H2 break and the final result, not the literal "never two
  siblings" form (a witness that has not learned of a justification may move, P5). **Catch-up:** `n = 4`, `a` and `b`
  honest, `c` dishonest and voting off target every epoch (epochs advance, nothing is justified), `d` honest and back
  three epochs behind: `d` catches up from an advance proof, and the next epochs justify and finalize with `a`, `b`
  and `d`.
- **W10. Witness-set inflation.** Two administrators: a stolen key admits 50 nodes with threshold 1: listed only as
  `0x01`; the counted set does not change; a `0x03` listing without the majority is invalid. One administrator: the seed
  holder's `0x03` nodes count only on links whose target is above the final entry that lists them. **Cap:** with
  `MAX_WITNESSES − 1` = 63 witnesses, an entry that lists one `0x03` admission is valid, and so is one with a grant of
  one, and the state after it holds `MAX_WITNESSES` (boundary case); with `MAX_WITNESSES − 1` witnesses, a grant of
  two, as a spine operation on its own, is refused at its first approval with zero verifications (counting verifier;
  grant-alone case); with `MAX_WITNESSES` witnesses, an entry that lists one `0x03` admission is invalid, and with
  `MAX_WITNESSES − 1` an entry that lists one `0x03` admission and a grant of one is invalid, both refused with zero
  verifications; a finality certificate at the cap, `2 q(MAX_WITNESSES)` votes of 515 bytes with a 255-byte
  `network_id`, fits one control-plane message with its framing; at `n = MAX_WITNESSES`, a node that holds valid votes
  from all 64 witnesses on both links ships `q(n)` = 43 per link, and the receiver accepts the certificate (full-vote
  case); a link with `q(n) − 1` or `q(n) + 1` distinct voters, or one voter twice, is refused with zero verifications;
  a link with `q(MAX_WITNESSES) + 1` = 44 votes is refused at decode before any store lookup (counting store; decode
  case); a certificate whose `C(T)` the node does not hold costs zero verifications, is not kept, and is accepted when
  sync brings it after the certificates of the set changes; a bootstrapping node that first receives, by relay, the
  certificate of a point above two set changes it does not hold yet drops it, syncs from the relaying peer and, after
  that one sync with certificates in ascending order, holds the same final entries and counted sets as its peers
  (bootstrap case); a new node whose last finality certificate has a finalizing link that targets an entry above `F`,
  and whose highest justified point lies on a kept competitor, holds after one sync the same final entries,
  provisional head and gate set as its peers (above-`F` case).
- **W11. Counted set and no spanning.** A branch's own `0x03` admissions, grants and expulsions above `F` neither vote
  nor are removed from the count until final; a link that crosses a set change that is not final is not counted (J2,
  J3).
- **W12. Gate, joins and keys on a reorganisation.** The provisional head moves from a branch `R` (which expels `H` and
  rotates) to a sibling: `H` is admitted again at the re-check; `R`'s key is never used and is wiped when the sibling is
  final; no key reaches a node that is a member only of the losing branch; an admission is outside the gate and
  receives no join bundle until final; a key switch happens only at finality.
- **W13. Pruning.** After `F` is final: approvals at heights up to `F`'s height, siblings of final entries and votes
  below `e*` are refused with zero verifications (counting verifier); a node bootstrapped from the shipped certificates
  computes the same final entries and counted sets.
- **W14. Progress rule with witnesses** (ADR 0011 test 14 with witnesses): `Q1` completes first and the witnesses vote
  for it; `A` later completes `Q2` with `C`'s earlier approval: `Q2` loses the provisional head and is refused once `Q1`
  is final; a client refuses to approve at heights up to the last final entry.
- **W15. Batch arrival.** A witness that receives two unvoted siblings in one batch takes the one with more latest
  heads, then seniority, then the batch order; never O4 or O5 (negative control: choosing by O5, with O5 favouring the
  thief's sibling, makes this test fail).
- **W16. Key lifecycle.** A witness restored from a backup older than its last vote never breaks H1 or H2 (H6), and
  raises the H7 alert when it sees its own unrecorded vote; a reclaim changes neither the witness set nor the node's
  votes; no administration action of the node can trigger, block, choose or export a vote (API surface test).
- **W17. Bounds and cost.** Votes from a non-witness, on unknown entries, outside the epoch window, or a third vote for
  one target epoch: zero verifications; a second different vote: one verification, kept as evidence; dishonest-only
  votes at `e* + 1` cannot open the next epoch; at most four votes kept per witness through a long split; an advance
  proof above `e*` costs at most `q(n)` verifications, one at or below `e*` is dropped unverified. **Head flood:** one
  witness signs heads far above the per-link rate (rising counters, alternating entries): honest votes and heads are
  still delivered, and each link's head backlog stays at most one per witness plus evidence pairs (2.4, per-link
  coalescing). **Batches at the cap:** `MAX_WITNESSES` witnesses, each with its latest head, an evidence pair and a
  floor head (122 880 bytes of heads), and four votes each (131 840 bytes): the connect exchange and sync send only
  messages of whole objects of at most 64 KiB, and a new node and a stale node end with the same latest heads, floor
  heads, evidence pairs, votes and provisional head as their peers (2.16).
- **W18. Canonical form.** A wrong `network_id` length, a non-canonical `PeerId`, trailing bytes, heights or a previous
  id that do not match the held entries, a small-order key or `R`, a non-canonical `S`: refused. Domain tests in
  `crates/proto/src/signing_domains.rs` ([A19]) cover the new domain.
- **W19. Few member nodes.** `n` from 1 to 4 with zero or one thief-hosted witness, as in the table of 2.12: safety in
  every case; liveness exactly as the table states; the thief's nodes alone never finalize.
- **W20. The same key behind two operations** (requirement 7), both arrival orders, any number of administrators.
- **W21. Quiet witnesses.** No vote is sent while the head is final; epochs advance only with `q(n)` voters.
- **W22. Expelling one witness** at `n` = 2, 3 and 4. An honest expelled witness votes over its governance-only
  connection and the expulsion becomes final. A thief-hosted one that withholds: final at `n = 4`; never final at `n` =
  2 and 3 (R-W11 asserted, Q-W2 (A)); the screen shows the warning while there are fewer than four witnesses. In every case the expelled node gets no new key and nothing but governance
  messages.
- **W23. A seal does not freeze finality.** Two administrators `A` and `B`; the last final entry was approved by both;
  `A`'s seal reaches the witnesses; `B`'s checkpoint that lists the seal is voted final. An entry that needs `A` and was
  justified before the seal arrived becomes final; one that was not yet justified gets no honest vote. When `B` had
  approved that entry, `B`'s vote moves by the relief of 2.11 and the checkpoint is still voted final (W27 b).
- **W24. Crossing a set change.** A link whose target is above a set-changing entry that is not final, or whose source
  is below a final one and target above it, does not count; the entries above it are voted only once it is final, and a
  laggard's vote counts over the set in force at its target.
- **W25. Provisional-head liveness without the quorum.** `n = 3` `{G, H2, N}`, `N` withholds from before a routine
  entry `Y`; `X` (expels `N`) child of `Y`: `X` becomes the provisional head and the gate closes `N` (governance-only
  channel left). `n = 3` honest with `H3` offline: two removals in a row both reach the provisional head and the gate.
  `n = 3` with `N` withholding and `H3` offline: the removal waits (1 against 2) and acts when `H3` returns. `n = 2`:
  the removal acts if the honest witness is senior and not otherwise (asserted). Head counters: a lower or equal
  counter is dropped unverified; two heads with one counter count for none. **Restart and late join:** a node that
  restarts with its store, restores an old snapshot, or joins after the heads were sent computes the same provisional
  head and gate set as its peers after one exchange; an old honest head replayed by a dishonest peer is dropped by a node
  that holds a newer one and replaced at the next exchange by one that does not. **Structural stay**:
  `n = 5`, `Y` final by votes that target `Y`, all honest witnesses head for `X` (expels `N`, child of `Y`) before some
  node learns that `Y` is final, `H4` offline: at every node, also one that learned the finality after the heads, `X`
  is the provisional head (heads in `Y`'s subtree count there, whatever their arrival time).
- **W26. Restore race** (H10). A witness's vote reaches only a dishonest node, then its data directory is restored from
  an older backup. Cases: the witness signs an ordinary head between the vote and the crash (the intent floor still
  refuses the restored witness's different intent); the honest holders are offline while the restored witness's counter
  climbs past the lost one (it cannot collect its acknowledgements without them while `b < m(n)`); the same epochs with
  another target (refused: the digest differs); detection at any time from an own head, an own vote or a refusal, and no
  detection from a refusal of its own older request in flight; a declared restore at `b = m(n)` (`n = 4` with one
  thief) closed by the strong wait; an undeclared one there left open, and `n` = 1, 2 and 3 at `b ≥ q(n) − 1` left open
  (R-W12 asserted). **Floor attacks:** a member that sends a bare or forged floor (target epoch `2^63`) for every witness
  in the connect exchange or in sync: rejected, no floor moves, finality continues; a dishonest witness that refuses
  with a forged floor head: rejected, no detection; a dishonest witness that replays a genuine old intent head of the
  requester in a refusal or an answer: below its own floor, no detection; an acknowledger that crashes right after
  acknowledging keeps the floor it stored before sending. Bound: an ordinary restart never waits; a silent dishonest witness holds back only restored
  witnesses. Head flood during the restore: votes, acknowledgements and answers still delivered.

- **W27. A vote moves past a complete entry left out for a seal** (relief of 2.11, ADR 0011 §2.7 R3).
  Witnesses `H1` to `H4` (`n = 4`, `q = 3`); every case in both orders of the seal against the last approval and
  against the last head message, at every node.
  - a. **A thief's entry co-approved.** Administrators `A`, `B`, `C`. The seed holder of `A` proposes `X` at height `h`
    (parent `P`, checkpoint without `A`'s seal); `C`'s user approves it, so `X` is complete with `A` and `C`; `X` is not
    justified when `A`'s seal, signed by the owner, reaches the witnesses and the clients of `B` and `C`. Expected:
    the honest witnesses leave `X` out (H4 c), `X` loses the provisional head to stay at `P`; `C`'s client relieves `X`,
    hands the seal to its gateway and moves, without user action and in a higher round, to the checkpoint that S4
    proposes at `P` and that lists the seal; `B`'s client approves it without user action; it completes with `B` and
    `C` (more than half of two after the checkpoint) and becomes final, and `X` is then refused as a sibling of a final
    entry. `C`'s client does not approve a new version of `X`'s operation without its user (R2 does not apply across
    the relief); when its user approves one, it lists the seal and needs `B`. The same with `X` an honest entry
    approved by `A` and `C` (W6 e's Exploit B), the seal timed by the owner and by the seed holder. The same with `C`
    not a contact of `A`: `C`'s client learns the seal only from the seal query to member nodes (2.11), first from a
    gateway that answers "none", then from another member node, and moves as above. The same when the gateway answers
    with seal bytes that fail S1 (a corrupted ML-DSA signature, or a non-canonical encoding), and when the gateway
    never answers: `C`'s client asks another member node without waiting and moves as above. And the
    bounds of the query round (2.11): with no member node keeping a valid seal of `A`, `C`'s client asks each member
    node at most once per change of its provisional head or per start, asks nothing more once every one has been asked
    until its provisional head changes or it starts again, moves no vote meanwhile, and moves as above once its gateway
    hands it the seal with the governance updates; and with a dishonest witness flipping `C`'s provisional head
    between answers, no member node ever holds more than one unanswered request of `C`'s client for `A`.
  - b. **A handover approved by both, seal first.** Administrators `A` and `B`; the handover `R` (replace `A` by `A′`)
    approved by `A` and `B` is not justified when `A`'s seal reaches the witnesses and `B`'s client: `R` loses to stay;
    `B`'s client relieves `R` and moves without user action to S4's checkpoint listing the seal; it completes with `B`
    alone and becomes final; `B`'s user adds `A′` at the next height (W23).
  - c. **The move stays refused (R3 holds)** when: the client holds no seal while `X` loses to stay because the
    witnesses' heads are stale or held back from that client (condition b alone); the client holds the seal while `X`
    is still the provisional head (the witnesses have not received the seal); the client holds a certificate that
    justifies `X` (then `X` becomes final); the held seal is of an administrator that `X` does not need (`X` approved by
    `B` and `C`, seal of `A`; W6 f's `R`); the seal fails verification under the pinned keys of `A`. And the freed vote
    goes nowhere without its user but to S4's checkpoint: a different operation `W` at `h`, proposed by `A`'s seed
    holder with `A`'s seal listed (so it needs `B` and `C`), is not approved by `C`'s client without its user.
  - d. **Justification the client does not know.** The seal reaches `C`'s client and `H1`, while `H2` to `H4`
    justify `X` (`q = 3`) before it reaches them and `C`'s client lacks the certificate: `C` moves, the checkpoint completes with `B` and `C`;
    `X` becomes final, the checkpoint is refused as a sibling of a final entry, no two conflicting entries are justified
    in one epoch or final, and `C`'s client then votes above `X`.
  - e. **A vote already cast above the left-out entry** (the ancestor clause of condition a). As a, but while `X` held
    the provisional head, `B` and `C` approved `Z` at `h + 1` above `X` (`Z` does not need `A`), so `Z` is complete;
    then the seal arrives and the witnesses leave out `X` and `Z`. `C`'s client moves at `h` by the main case (no move
    at `h + 1` while its head is at `P`); once the checkpoint at `h` holds the provisional head and is not yet final,
    `C`'s client approves at `h + 1` above it an operation its user approves, and `Z` does not block it.

**Mutation controls** (run on a private copy, never on the shared tree, `mutation-controls.md`): use a quorum of more
than half (W7 fails); let an honest witness vote without the surround check (W8 finds two final entries with honest
witnesses only); drop J2's crossing rule (W8's directed stale-view cases and W24 fail); count a link over the set of the last
final entry the node knows instead of the set in force at the target's parent (W8's monotonicity test fails); apply the seal rule to the source or to final
entries (W23 fails); refuse advance proofs (W9's catch-up fails); close the governance-only connection of an expelled
witness (W22's honest case fails); compute L2 from latest votes instead of head messages (W25 fails); leave heads out of sync and of the exchange on
connect (W25's restart and late-join cases fail); place heads by arrival time instead of structurally (W25's structural
case fails); accept a head whose counter is not above the held one (W25's replay case fails); do not re-sign the head
after a start (W16 and W25 restart fail); queue heads without per-link coalescing (W17's head-flood case fails); sign a vote without the acknowledged intent, read
the floor from the latest head instead of the stored intent floor, or acknowledge by epochs without the vote digest
(W26's head-change and same-epochs cases break H1 or H2); accept a floor as bare values (W26's inflated-floor case stops
finality); accept a refusal whose floor head does not verify (W26's forged-refusal case stalls honest witnesses); detect
a restore from an own object the store does not hold instead of one beyond it (W26's replay case stalls honest
witnesses); send the acknowledgement before storing the floor head (W26's acknowledger-crash case breaks H1 or H2); wait for only `q(n) − 1` answers after a declared restore
(W26's declared case at the margin breaks H1 or H2); let a branch's own `0x03` admissions vote before
they are final (W10 or W11 fails); put O1 before the witness weights (W1, W3 or W4 fails); let a witness vote for an
entry that needs a key whose seal it holds (W5 fails); drop a seal whose account is not an administrator after the
provisional head instead of applying the keeping set of 2.9 (W6 c fails: `R_t` becomes final); answer the read-back
with pending seals only (W6 c's read-back case fails: the first read-back returns "none" and a hand-over follows); apply R3 without the relief of 2.11 (W27 a and b fail: nothing at `h` becomes final); relieve on condition b alone (W27 c's stale-head case moves); drop condition b (W27 c's case of the seal held while `X` is still the provisional head moves); leave out the seal query (W27 a's case of `C` not a contact of `A` freezes); fall back to another member node only on "none" (W27 a's case of the gateway answering with seal bytes that fail S1 freezes); wait for each answer before asking the next member node (W27 a's case of the silent gateway freezes); ask a member node again within one round (W27 a's round-bound case counts more requests than member nodes per head change); ask a member node again while its earlier request for that administrator is unanswered (W27 a's flipping-head case finds two unanswered requests at one node); drop condition c (W27 c's justified case moves); drop the ancestor clause of condition a (W27 e fails: `C`'s client refuses at `h + 1` until the checkpoint is final); count a held seal for condition a without verifying it under the pinned keys (W27 c's case of the seal that fails verification moves); let the freed vote move without user action to any entry, not only S4's checkpoint that lists the seal (W27 c's case of `W` fails: `C`'s client approves it alone); relieve an entry that does not need the sealed administrator (W27 c's W6 f case moves); let R2 approve a version of the relieved entry's operation without the user (W27 a fails: `C`'s client approves it alone); let S4 refuse a checkpoint for any seal the client holds, also one held for the witnesses (W6 f fails: `B`'s client approves nothing above `R`); drop the S4 refusal (W6 f's epoch-state check fails: the checkpoint at `R`'s parent that omits `A`'s seal is approved); remove the stay candidate from the provisional head (W5 fails);
let the gate admit additions before finality (W12 fails); switch to a rotation's key before finality (W12 fails);
verify approvals at final heights (W13's counting verifier fails); let a witness choose by O5 at a batch (W15 fails);
drop the epoch floor of H6 (W16 fails); accept `0x03` with the admission threshold only (W10 fails); drop the V2 cap
check of WS4 and keep only the list check of WS3 (W10's `0x03` cap cases fail); drop the list check of WS3 and keep
the V2 check (W10's grant-alone case counts approval verifications); refuse at `MAX_WITNESSES` instead of above it,
`≥` for `>` (W10's boundary case fails); verify a link whose distinct voters differ from `q(n)` (W10's voter-count
cases count verifications); drop the decode cap of `q(MAX_WITNESSES)` votes per link (W10's decode case counts a store
lookup); send the connect exchange or sync as one message (W17's batches case: the message passes 64 KiB and is
refused, and the new node does not converge); ship every held vote on a link (W10's full-vote case at `MAX_WITNESSES`
is refused at decode); ship sync certificates in descending order (W10's bootstrap case drops them and does not
converge after one sync); ship the certificates before the part above the last final entry (W10's above-`F` case: the
certificates are dropped and the gate set differs).

## 7. Spec text for PS-545

PS-545 applies these changes to `docs/architecture/v1-design.md`; this card does not edit the spec.

1. §4.6, "Default policy", replace the sentence "requiring a majority prevents two conflicting operations from being
   accepted at the same time." with:

   > - A majority does not by itself prevent two conflicting operations: an administrator who approves twice, an
   >   administrator who moves a vote, or a stolen administrator key can make two conflicting operations each reach
   >   their threshold. Which one stands is decided by the member nodes with witness status: an operation is **final**
   >   once a quorum of the witnesses has voted for it in two consecutive rounds (ADR 0011 §2.7, ADR 0024), and a final
   >   operation is never replaced, whoever holds an administrator key. The witness quorum is more than two thirds
   >   of the witnesses (`floor(2n / 3) + 1`, ADR 0024 Q-W1).

2. §4.6, "Of a private network", after "Administrators are always owners of nodes of that network.", add:

   > **Witnesses.** The creator's node, and every node whose admission, or a later grant, was approved by the majority
   > that changes administrators, holds witness status. Witnesses vote for the governance head they saw first, with their
   > per-network key, which no seed derives (ADR 0024). Nodes admitted with a lower threshold are members without
   > witness status.

3. §4.6, "Joining a private network", step 3: "The node receives its certificate, the `pnet` key and the governance log,
   E2EE-encrypted to its owner's identity" becomes "Once its admission is final (ADR 0024), the node receives its
   certificate, the `pnet` key and the governance log, E2EE-encrypted to its owner's identity".
4. §4.6, "Expelling a node", append: "The gate closes the expelled node's connections as soon as the expulsion is the
   provisional head, except a governance-only connection of an expelled witness until the expulsion is final; the nodes
   use the new key once the rotation is final (ADR 0024 §2.10)."
5. §4.6, last bullet: "This governance log is a custom construction (libsignal signatures over canonical records)"
   becomes "This governance log, with its witnessed finality, is a custom construction (libsignal signatures over
   canonical records; witness votes signed with the nodes' per-network keys)".
6. §4.8, new row: "Member node of a private network | Which witnesses are online and when, from their votes and head messages (ADR 0024
   R-W7) | Any key".
7. §7.3, new attack tests: a history rewrite by a key that was once decisive, refused once the entry is final; a witness
   that votes for both siblings, unable to make both final under the chosen quorum; a seed holder's entry that needs a
   sealed key, never final once the witnesses hold the seal; a stolen key's threshold-1 admissions, never witnesses in a
   network with two administrators or more.

## 8. Changes for PS-550 (ADR 0022) and for ADR 0023

Both lists are applied in their own ADRs; this ADR edits neither.

**ADR 0022 (applied; ADR 0022 section 11 names where each item is):**

1. §2.8 item 3, as rewritten on ADR 0011 §2.7: add that finality between conflicting quorum-signed entries is witnessed
   by member nodes (ADR 0024), and that "final under PS-552" is final under ADR 0024 §2.5.
2. ADR 0011 consequence 6 (the one-administrator row "seal without handover", R4, the share analysis): the freeze binds
   the seed holder of the sole administrator **once the seal has reached the witnesses** (ADR 0024 §2.9); before that, an
   entry that the witnesses justify stands. "Hand over first" remains the protection.
3. The S4 exemption for the closing state's own replacement (pending Q3(b)): it helps only while the replacement is
   justified before the seal reaches the witnesses; witnesses have no exemption (ADR 0024 §2.9).
4. §2.10, governance cells: "Revocation and expiry timing" gains "a seal acts at each witness on receipt; an entry that
   needs the sealed key and omits the seal gets no vote from a witness that holds it"; "Bypass paths" gains that member
   nodes relay seals to their member peers.
5. Section 3, row "Member node of a private network": member nodes with witness status vote for finality (ADR 0024);
   member nodes still never author governance entries.
6. The withdrawn member-node appender and its node-key domain (ADR 0011 consequence 2) are not the witness vote: the
   vote has its own domain, `pigeon.governance-witness.v1`, and authors no entry.
7. The delivery path of F2 (PS-528) also hands the seal to the witnesses, which relay it to each other (ADR 0024 §2.9).

**ADR 0023 (applied; each item names its anchors):**

1. §2.7: "member nodes attest the first valid sibling they see at a height, never attest two siblings at one height"
   becomes "member nodes vote for the first acceptable sibling they receive; once a node knows that one sibling is
   justified it never votes for another; before that it changes sides only in a later epoch and only by counting head messages,
   never by O4 or O5 (ADR 0024 §2.6, §2.8)". **Applied:** ADR 0023 §2.7, "Decision: every conflicting
   quorum-signed pair…", bullet "Once an entry is final"; §2.7 F4 table, row "PS-552"; §2.7 F4 table, row "Tests" (the
   witness that knows one sibling is justified).
2. R1, section 3, the 2.5 table and the "Single-administrator network" row of section 4: "the first one attested wins if
   PS-552 witnessed finality gives it" becomes "the one that becomes final first wins (ADR 0024 §2.14); while no witness
   is online, the seed holder wins provisionally". **Applied:** ADR 0023 section 3, R1; section 5, row R1; §2.5
   table, row "One: A only"; section 4, row "Single-administrator network"; and, with the same wording, section 1
   ("Result in one paragraph"), §2.5 item 2, §2.7 "Decision" bullet "Where no witness has voted yet" and the §2.7 F4
   table, row "Tests".
3. R11: "until PS-552 witnesses a head" becomes "until an entry is final (ADR 0024)"; and the seed holder's choice exists
   only where no witness has voted yet, or where it controls the witness plurality. **Applied:** ADR 0023
   section 5, row R11; and §2.5 table, row "Three or more"; §2.5 item 2; §2.7 "Decision" bullet "Where no witness has
   voted yet"; section 8, "Remains".
4. §2.4 item 2: rotations go to member nodes and are used at finality (ADR 0024 K1, K2); join bundles are delivered at
   finality (G3). **Applied:** ADR 0023 §2.4 item 2 (K1, K2, G3) and §2.4 item 1 (the join bundle once the
   admission is final); §2.4 item 4 adds that a rotation never takes effect where finality stopped for good (K2, Q-W2).
5. Section 3, mitigation 1: the handover is done when the client shows it final. **Applied:** ADR 0023 section
   3, mitigation 1 (last sentence); section 4, row "Single-administrator network".
6. §2.7 table, third row ("a seal witnessed first still beats a replacement that is not final yet"): "not justified
   yet" (ADR 0024 §2.9). **Applied:** ADR 0023 §2.7, table "Order / Result", third row
   ("A seal of A is pending…"), last sentence; and the §2.7 F4 table, row "PS-550" ("justify the replacement
   before the seal reaches them", pending Q3(b)).

**ADR 0003 §3.3 (the membership gate; criterion W-8 of PS-563):** a governance-only connection class for a witness
that an entry on the provisional head expels, until the expulsion is final or its branch loses (ADR 0024 G1′): the gate
admits the connection, every behaviour but the governance protocol (votes, head messages, entries, seals, certificates,
advance proofs, evidence) refuses streams on it, and the re-check of rule 8
moves it to fully closed at finality.

## 9. Spike, cards and PS-042 criteria

PS-042 is split as below. Each label is a card of `planning/tasks.yaml` or a criterion of one (the board keeps status
and points):

| # | Card or criterion | Owner | Reviewer | Points | Depends on |
|---|---|---|---|---|---|
| W-S | PS-561. **Spike: witness finality model.** Covers H10 (acknowledged intent, signed floor heads, detection from verified own objects, the strong wait) and its residual; floor attacks (bare, forged and replayed floors); W-12 links; **evaluates option (2) of Q-W3, store-and-forward signed acknowledgements, against option (1) and reports the share of runs with finality and the finality latency under churn for both**. Inputs: the counting checker and the delivery models whose rules, adversary, metrics and pseudocode are in Appendix A (the scripts themselves were throwaway session files and are not artifacts; the spike rebuilds them from Appendix A). The model also covers per-link rate and head coalescing, eclipse, the real connect exchange, and the restore rule chosen in Q-W3. An exhaustive bounded model (TLA+ with TLC or Apalache, or a deterministic Rust model checker, in `spikes/`) of: J1 to J8 with witness-set changes (P1 with at most `m(n)` dishonest witnesses, accountable safety with `m(n) + 1`, P7); P8 and gate-set convergence across nodes under every delivery order, loss, duplication, restarts with the store kept or restored, and `F` advancing; head distribution (relay, sync, exchange on connect, rising counters, evidence pairs, replay by a dishonest witness); the seal rule H4 c with a justified source (a seal never freezes finality, W23); the seal-keeping rule of 2.9 with the case of W6 c: an unjustified replacement of `A` already holds most witness heads when `A`'s seal arrives, and the seal wins and the witnesses keep filtering, under every delivery order of the seal against the head messages and votes, with restarts; and a removal of `A` justified but not final that a later-epoch justified point overtakes, where the kept seal must still filter (Appendix A v3.1 generates seal-needing entries but states no seal-drop condition, so the rebuild models seal keeping as 2.9 states it); H5 pacing (`e*` never decreases, votes only above own target epochs), H6, H7 and H9 restore floors; advance proofs and G1′; epochs to finality under adversarial delivery for `n` from 1 to 7; storage per witness. Bounds: trees of up to 5 entries, 3 set changes, `n` up to 5, 6 epochs, 3 restarts. A counterexample amends this ADR before PS-563 builds it | security-lead | technical-director | 8 | — |
| W-R | PS-562. Independent security review of ADR 0024 before Accepted | security-lead (another agent) | technical-director | 3 | W-S |
| W-1 | PS-563. **PS-042 split: witnessed finality (ADR 0024).** The vote (domain registered in `NODE_KEY_SIGNING_DOMAINS` and ADR 0001 [A4] under [A19], bytes, known-answer vectors, `verify_strict`), J1 to J8 (J2 set-change rule), H1 to H10 (advance proofs; acknowledged intent, signed floor heads stored apart from the latest head, detection from verified own objects, the strong restore wait), W-12 links, L1 to L4, WS1 to WS6 (kind `0x03`, the grant operation with `MAX_WITNESS_GRANTS_PER_OPERATION` and its compile-time check, at least one witness, at most `MAX_WITNESSES` witnesses with its compile-time check, the certificate voter-count and decode checks, the sync order and the W10 cap cases, 2.16), the gate and key rules G1 to G3 and K1 to K4 as the governance side of PS-044, pruning, bounds; head messages (H9, L2, second domain; storage, relay, sync and exchange on connect, rising counters, evidence pairs), tests W1 to W26 and the mutation controls of section 6, reported, the per-link head coalescing of 2.4 | node-engineer | security-lead | 8 (with W-8, W-9, W-10 and W-12) | PS-042 (spine part), W-S, W-R, PS-1042 |
| W-2 | PS-042 criteria 5 and 6 recast: "S5 as narrowed by PS-552" reads ADR 0024 §2.9; ADR 0011 tests 14, 16 and 17 run with no witness vote; test 1 f is W1 | node-engineer | security-lead | 0 (text) | — |
| W-3 | PS-044 criteria: rotation keys to the nodes of `M` (K1), switch at finality (K2), wipe of losing keys (K3), join bundles at finality (G3) | node-engineer | security-lead | +1 on PS-044 | W-1 |
| W-4 | PS-040 criterion: no administration action or UI-overridable value touches the witness role or the node key (2.2); restore behaviour H6; a host command that declares a restored backup before the node starts (H10 c) | node-engineer | security-lead | +1 on PS-040 | — |
| W-12 | Criterion of PS-563. Witness links (H10 a): every witness keeps a member connection (direct or relayed circuit) to every other witness of `W(F)`; the connection limits of spec §4.5 that the owner can lower (PS-128) are refused at validation when they leave no room for these links; test that a witness with only non-witness peers still collects acknowledgements after the rule restores its links | node-engineer | security-lead | inside W-1 | W-1 |
| W-13 | PS-564. Witness links at scale: the full witness mesh of W-12 needs `n − 1` links per witness against the connection limits of spec §4.5 (PS-128) at large `n` (at most `MAX_WITNESSES`, 2.16); decide the bound or a relayed alternative | network-engineer | security-lead | 1 | W-12 |
| W-11 | PS-565. Node guide (`docs/guide/node.md`): never restore a witness's data directory from a backup; after a loss of state, expel the node and admit it again with a new key; if a backup was restored anyway, declare it with the host command before starting (R-W12) | node-engineer | security-lead | 1 | W-4 |
| W-5 | PS-566. Client and SDK: show "waiting for witnesses" and "final" from a verified certificate; the handover flow waits for finality; the key-exposure signal for admissions and grants approved by the own key that no device recorded (2.13); the witness choice when approving an admission (`0x03` or `0x01`) and the grant operation | sdk-engineer | security-lead | 3 | W-1 |
| W-6 | PS-567. UX: the administration screen's witness set, quorum and how many may be offline; "waiting for witnesses" states; the H8 evidence view; the warning while the witness set has fewer than four nodes (Q-W2: one dishonest witness can stop finality for good; the exit is a new network); the always-on guidance for witnesses and a warning on a witness that is often offline (Q-W3 option (1): every vote needs `q(n) − 1` other witnesses reachable at once) | ux-designer | security-lead | 3 | — |
| W-7 | PS-568. Threat model §2.6: what witnessed finality does and does not do (R-W1, R-W3, R-W4, R-W11) | security-lead | technical-director | 1 | this ADR reviewed |
| W-9 | Criterion of PS-563. Relay hygiene: a member peer that relays a vote, head message, certificate or advance proof whose signature fails `verify_strict` is disconnected and its prefix charged (honest relays verify before relaying), so forged batches cost the sender its connection; test with a counting verifier | node-engineer | security-lead | inside W-1 | W-1 |
| W-10 | Criterion of PS-563. Connect exchange size: a head message is at most 480 bytes with its signature (about 0.47 KiB); per witness the exchange carries the latest head, the floor head and possibly an evidence pair, about 1.9 KiB, so it reaches 64 KiB near 34 witnesses with pairs and near 68 with the two heads only; chunk it or send a digest of counters first; the rule is in 2.16 ("Batches": whole objects, messages of at most 64 KiB; 122 880 bytes of heads at `MAX_WITNESSES`), tested in W17 | node-engineer | security-lead | inside W-1 | W-1 |
| W-8 | Criterion of PS-563. Membership gate criterion (ADR 0003 §3.3): the governance-only connection class of G1′, with its negative control (a non-governance stream on it is refused) | node-engineer | security-lead | inside W-1 | W-1 |

No other spike is needed: the vote uses Ed25519 `verify_strict` as ADR 0010 §2.3.5 already does, and the domain rules of
[A19] already have tests.

## 10. Questions

| # | Question | Options and recommendation |
|---|---|---|
| Q-W1 (**decided** 2026-10-25 by the producer: option (c), under the user's standing rule "security first, no later rework") | The witness quorum `q(n)` for a counted set of `n` witnesses. The spec gives no value; it decides how many dishonest witnesses the finality survives (margin `m = 2q − n − 1`) and how many witnesses may be offline while finality still progresses (`n − q`) | (a) **More than half**, `floor(n / 2) + 1`: margin 0 for odd `n`, 1 for even `n`; one thief-hosted witness can make two siblings final when `n` is odd (D1). Offline tolerated: 0, 0, 1, 1, 2, 2, 3 for `n` = 1 to 7. (b) **Byzantine-standard size for `f = floor((n − 1) / 3)`**, `ceil((n + f + 1) / 2)`: margins 0, 1, 0, 1, 2, 1, 2 for `n` = 1 to 7 (still 0 for `n` = 3, the setting of Exploit A); offline tolerated 0, 0, 1, 1, 1, 2, 2. (c) **More than two thirds**, `floor(2n / 3) + 1` (**chosen**): margins 0, 1, 2, 1, 2, 3, 2 for `n` = 1 to 7, so one thief-hosted witness can never make two siblings final for any `n` from 2 up, and the margin grows with `n`; offline tolerated 0, 0, 0, 1, 1, 1, 2 (every witness needed up to `n` = 3; administrators choose always-on witnesses, 2.12). (d) **All witnesses**, `n`: margin `n − 1`, no offline witness tolerated; one withholding witness stops finality for good. Reason for (c): security before liveness, and it is the only one of (a) to (c) that survives one thief-hosted witness at every size; its liveness cost falls on joins, key switches and pruning, not on removals, which act at once (2.10). **Decision:** (c). The cost (every witness online for finality while `n` is at most 3) is accepted; removals do not need the quorum: they act at the gate as soon as the expelling entry is the provisional head, which follows head messages (P8): at once while the online honest witnesses outnumber the dishonest and offline ones, by seniority at a tie, otherwise when offline witnesses return (review r2) |

| Q-W2 (**decided** 2026-10-25 by the producer: option (A), "no safety change, security first"; review r1 finding 1) | A thief-hosted witness that withholds, while fewer than `q(n)` honest witnesses remain (any such witness while `n` is at most 3), stops finality for good, including its own expulsion: no join, key switch, witness grant or pruning in that network again, and the expelled thief keeps the current `pnet` key (R-W11). The accepted cost of Q-W1 covered an offline witness that comes back, not this. No rule that keeps the margin of Q-W1 avoids it: finalizing an expulsion at `n = 3` without the expelled witness is a quorum of 2 of 3, margin 0 (D1), and discounting removed witnesses is unsound (section 5) | (A) **Accept** (recommended): keep `floor(2n / 3) + 1` everywhere; honest expelled witnesses vote over G1′; the gate refuses an expelled thief at once and the provisional head follows the honest witnesses; the screen warns while the network has fewer than four witnesses that one dishonest witness can stop finality for good; the exit is a new network. Safety and the margin stay intact; the loss is liveness and the outer `pnet` layer in that network. (B) **Accept, plus a settled state for keys and joins only**: the key switch (K2) and join delivery (G3) act on an entry on the provisional head that carries the latest votes of more than half of `W(F)` (equivocators counted for none), so the expelled thief loses the `pnet` key and the network can still admit members; finality, witness grants and pruning stay stopped, and the network cannot grow its witness set out of the trap; those two effects then rely on fewer than half of the witnesses being dishonest, a weaker assumption than A-W, and the design gains a second state to build and test. (C) **More than half while `n` is at most 3** (`q(3) = 2`): finality survives one withholding witness at `n = 3` (not at `n = 2`), but one thief-hosted witness can then make two siblings final in a race at `n = 3` (D1). Reason for (A): security first; it is the only option that changes no safety property, and the trap needs a dishonest witness in a network of three witnesses or fewer, against which administrators have a direct mitigation (a fourth witness) **Decision: (A).** Cost, in plain words: in a network with three witnesses or fewer, one witness whose host is dishonest can, by staying silent, stop finality for good. After that the network can no longer admit new members, change the network key, grant witness status or prune its log; the expelled node is shut out by every node as soon as its expulsion is the provisional head (at once with two honest witnesses online at `n = 3`; at `n = 2` only if the honest witness is the senior one, otherwise it stays a member), but it keeps knowing the network key, so it can still read the sealed rendezvous records (the addresses of the members), and it keeps its governance-only channel and its head weight for good, seeing every later governance message (G1′). The network stays safe (nothing conflicting becomes final, the gate keeps the node out), and its exit is a new network. The administration screen warns while the network has fewer than four witnesses |

| Q-W3 (**decided** 2026-10-25 by the producer: option (D); review r3 finding 1) | The restore race (R-W12): a witness signs a vote that reaches only a dishonest witness, then its data directory is restored from an older backup and it signs a conflicting vote. One race uses up one unit of the margin; with a thief-hosted witness at the margin (`n` = 2 or 4), two races, or a one-witness counted set, A-W breaks and two conflicting entries can be final (J8 detects; exit: a new network). No rule closes it in a one-witness counted set, because nobody else holds the forgotten vote; with `n = 2` and a thief none closes it either | (A) **Accept** and give operators the guide: never restore a witness's data directory from a backup; after a loss of state, expel the node and admit it again with a new key. Measured (r4 model, 2 000 runs with frequent restores): 19 margin breaches, no conflict. (B) **Skip one epoch after every start** (first vote at `e* + 2`): 9 breaches, does not close it; with `n` up to 3 an epoch cannot open without that witness, so a restarted witness never votes again. (C) **Acknowledged intent, strict restart**: before signing a vote the witness puts its intended source and target epochs in a head message and waits until `q(n) − 1` other witnesses hold it (one more round trip per vote, no new value); after every start it votes only once `min(q(n), n − 1)` other witnesses have answered with what they hold of its latest head, above the intended epochs found. By quorum intersection this closes the race while the dishonest witnesses stay within the margin for `n` from 4 up (one dishonest witness at `n = 3`, none at `n = 2`, never at `n = 1`). Measured: 1 breach and 1 conflict in 2 000 runs, both in a one-witness counted set. Cost: for `n` up to 6 every restart waits for all other witnesses, so one offline or silent witness blocks a restarted one. (D) **Acknowledged intent always, strict restart only after a declared restore** (recommended): as (C), but the wait after a start applies only when the operator declares a restore with a host command (the guide's restore procedure) or the node sees a newer head of its own on the network (H7). Same safety as (C) for declared or detected restores and no wait on ordinary restarts; an undeclared and undetected restore stays as (A). Measured (r4 model): 1 breach in a one-witness counted set. (Corrected after review r5: the acknowledgement makes every vote need `q(n) − 1` other witnesses reachable at once, a lasting finality cost under churn, not only latency; see the decision below and R-W2.) Reason for (D): it closes the race wherever a rule can, and turns the rest into an operator rule **Decision: (D)**, written as H10: acknowledged intent always, with a stored intent floor per witness, so a restored witness learns it is behind from refusals at any time (detected, not only declared); after review r4 the producer chose the strong wait after a declared or detected restore (`min(q(n), n − 1)` answers), accepting that a silent dishonest witness can hold a restored witness back (H10 e). (The figures above are from the r4 model, whose finality counts were lowered by a model fault fixed in v3; 2.7 has the v3 figures.) Residual, plainly: with the dishonest witnesses exactly at the margin, an undeclared restore can stay undetected; this always includes a one-witness counted set and `n = 2` with a thief, where no rule closes it, and there an undeclared, undetected restore race means a new network (R-W12). Operator guide: never restore a witness's data from a backup; expel and re-admit with a new key (W-11). **Cost re-decided after review r5 (producer): option (1)** for the written design: the lasting finality cost of acknowledged intents under churn is accepted for now (model v3.1, long runs, share of runs with any finality: about 12 % fewer at a tenth of the time offline, about 25 % fewer at a third; v3 had 14 % and 40 %; about none added for `n` up to 3, where Q-W1 already needs every witness, and a three-witness network with one witness away gets no finality while it is away, removals still acting at the gate), with always-on guidance for witnesses and a warning on churning witnesses (W-6). The ADR stays Proposed until W-S passes; W-S evaluates option (2), store-and-forward signed acknowledgements (an acknowledgement as a node-key object of its own domain, relayed and stored by members, counted the same way, with no need for the witnesses to be reachable at once), and reports its figures beside option (1) |

Pending decisions of the user that this ADR depends on, marked where they apply: ADR 0023 Q3(a) (the user's copy of `A`
signs a replacement in every network where `A` administers; tests 18 and 19 of ADR 0011), Q3(b) (the S4 exemption;
2.9, 2.14, W6), Q3(c) (the closing state counts only its own local votes; 2.11).

## 11. Compliance with the card

**Card criteria:**

1. Witnessed finality design, keys no seed derives, a key that was ever decisive cannot rewrite history, G1 closed
   including the sealed sole administrator, key lifecycle, attestation format and domain, what a witness signs, quorum,
   churn, offline nodes, bounds, per-actor threat table: 2.1 to 2.16, 2.14 (once-decisive key), 2.9 (G1-b), 2.2, 2.4, 2.5,
   2.12, 2.16, section 3; quorum: Q-W1, decided as `floor(2n / 3) + 1`.
2. Spec §4.6 sentence corrected and spec and ADR 0022 changes listed: sections 7 and 8; spike and PS-042 criteria and
   points: section 9; required tests with Exploits A and B and the once-decisive key: W1, W2, W4; no invented value:
   the quorum was asked as Q-W1 and decided by the producer.
3. Requirements handed over by the PS-542 review: V7 and reorganisations (2.10); O1 after finality (2.7, 2.11);
   inflation by threshold-1 admissions (2.13); `n = 1` replacement against replacement (2.14); few member nodes (2.12);
   the clock-free progress rule (2.11, P6); S5 narrowed (2.9); first valid sibling, never two once it knows one is
   justified, never by O4 or O5 (2.6, 2.8, D2); a final head not displaced by a seal or a later replacement (P2, 2.9,
   2.14).
4. The nine requirements of ADR 0011 §2.7 (table below), ADR 0023 §2.7 and F4 (table below), and the split with no
   majority (2.8).

**ADR 0011 §2.7, "Requirements on PS-552":**

| Item | Answer |
|---|---|
| 1. Spine provisional state; gate on a reorganisation; key rotation on a losing branch | 2.10: G1, G2 (re-check against the new members), K1 to K3 (which key, when the other is wiped, no key to a node that is a member only on the losing branch), G3 |
| 2. O1 below finality | 2.7 (L1, L3, L4) and 2.11: a witnessed entry wins against a taller unwitnessed branch; O1 to O5 decide only where no witness's head lies |
| 3. Witness-set inflation | 2.13 and WS2, WS5: voters fixed by the last final entry; admissions vote only once a final entry lists them with `0x03` (which needs the majority) or a final grant names them |
| 4. `n = 1`, replacement against replacement | 2.14: the first one final wins in both arrival orders; without witnesses the seed holder wins |
| 5. Few member nodes | 2.12; the thief's own nodes alone never make a head final (P3) |
| 6. Progress rule against finality | 2.11 and 2.6 (H4), 2.8: moves only above the last final entry; first acceptable sibling; never two once it knows one is justified; never by O4 or O5; a later sibling completed by a moved or stale vote loses in both arrival orders; a vote moves past a complete entry left out for a seal (2.11 relief, W27) |
| 7. Same key, two operations | 2.14 |
| 8. Seals and the S4 caveat | 2.9: S5 narrowed through the witnesses; a seal witnessed first beats a replacement that is not yet justified (the point after which a quorum is committed); final entries and the source stay acceptable, so a seal never freezes finality (W23), also where an honest administrator approved an entry the seal leaves out (2.11 relief, W27); the exemption pending Q3(b) |
| 9. Pruning | 2.15: what is dropped below the last final entry, what sync ships, and approvals at final heights refused before any verification |

**ADR 0023 §2.7, row "PS-552" of the F4 table:** a witnessed head wins against a conflicting operation signed by the
same key, both arrival orders (2.14, W20); first valid sibling, never two (refined by D2), never by O4 or O5 (2.6, W15);
the witness quorum in a one-administrator network and with few member nodes (2.12, 2.14, Q-W1 decided); the thief's member
nodes alone cannot make a head final (P3, W19); a witnessed seal narrows S5 (2.9; the exemption pending Q3(b)). Tests
of that row for PS-552: W3, W9 (a witness never breaks H1 or H2), W14 (the move test), W20.

## 12. References

(Appendix A, after section 13, holds the rules of the checkers named in sections 2.5, 2.7 and 9.)

- V. Buterin, V. Griffith, "Casper the Friendly Finality Gadget", 2017: https://arxiv.org/abs/1710.09437 (justification,
  finality, the two slashing conditions, accountable safety, plausible liveness)
- V. Buterin et al., "Combining GHOST and Casper" (Gasper), 2020: https://arxiv.org/abs/2003.03052 (checkpoints as
  (block, epoch) pairs; fork choice from the justified checkpoint with latest messages)
- M. Fischer, N. Lynch, M. Paterson, "Impossibility of Distributed Consensus with One Faulty Process", JACM 1985:
  https://doi.org/10.1145/3149.214121
- RFC 8032, Edwards-Curve Digital Signature Algorithm (Ed25519, deterministic signatures):
  https://www.rfc-editor.org/rfc/rfc8032
- `ed25519-dalek` `VerifyingKey::verify_strict`: https://docs.rs/ed25519-dalek/latest/ed25519_dalek/struct.VerifyingKey.html

## 13. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-25 | PS-552 | First version, Proposed. Witness votes over (entry, epoch) points with the node's per-network key; justification and finality (FFG); counted set fixed by the last final entry; witness status at the change-administrators threshold; provisional head by latest votes with stay; seals narrow S5 through the witnesses; gate, join and key rules on reorganisations; pruning; threat table; checklist; tests W1 to W21 with mutation controls; spec text for PS-545; changes for PS-550 and ADR 0023. Q-W1 (quorum) asked as needs-decision |
| 2026-10-25 | PS-552 (producer decision on Q-W1) | Quorum decided: option (c), `q(n) = floor(2n / 3) + 1`; the cost (every witness online for finality while `n` is at most 3) accepted, removals still act at once; status line, 2.1, 2.8, 2.12, 2.17, R-W1, R-W2, section 5, section 6, section 7 spec text, section 9 dependencies, section 10 and section 11 updated |
| 2026-10-25 | PS-552 (rework r1 after the technical-director review TD-PS552: 3 HIGH, 1 MEDIUM, 2 LOW, 1 INFO) | 1: governance-only connection for an expelled witness until its expulsion is final (G1′); a withholding thief-hosted witness while fewer than `q(n)` honest witnesses remain stops finality for good, its expulsion included: stated in 2.10, 2.12, R-W8, R-W11, the threat table, and put to the producer as Q-W2; W1 rewritten (`n = 4`, and the `n = 3` freeze), W22. 2: the seal rule applies only above the source; final entries and the source always acceptable (H3, H4 c, 2.9), W23. 3: J2 counts a link over the set in force at its target's parent, only once the last set change below the target is final and at or below the source; justification and finality monotone (P7); first counted-set rule and named-base variants rejected with an executable check (2.5, section 5), W8, W24, spike scope. 4: advance proofs for catch-up during a split (H5, H6, 2.16), W9, W17. 5: "once it knows" in D2, P5, 2.8, sections 8 and 11. 6: ADR 0011 test 1 f and the option B row point to the decided quorum. INFO: 2.14 row |
| 2026-10-25 | PS-552 (producer decision on Q-W2) | Option (A) decided: the finality freeze by a withholding thief-hosted witness while fewer than `q(n)` honest witnesses remain is accepted; the administration screen warns under four witnesses; the exit is a new network. Status line, result paragraph, 2.10, 2.12, R-W11, W1, W22 and section 10 updated |
| 2026-10-25 | PS-552 (rework r2 after the technical-director re-review TD-PS552R: 1 HIGH, 3 LOW) | 1: the provisional head counts head messages (a second node-key object, own domain, per-witness counter, no epoch, never in justification): L2, H4, H9, P8; removals act at the gate whenever the online honest witnesses outnumber the dishonest and offline ones, by seniority at a tie (`n = 2`: only if the honest witness is senior); restated in 2.10, 2.12, R-W2, R-W11, the threat table and section 10; W1, W25 and a mutation control; checker run (40 000 cases plus directed). 2: seal rows say justified (2.9, 2.14, R-W9). 3: the G1′ cost in the freeze (channel and weight kept for good). 4: W11 and W-1 references. Card W-9 (relay hygiene). ADR 0011 option B row |
| 2026-10-25 | PS-552 (rework r3 after the technical-director re-review TD-PS552R2: 1 HIGH, 2 MEDIUM, 3 LOW, 1 INFO) | 1: heads stored, relayed, synced and exchanged on every new member connection, pulled at start, counters must rise (replay dropped), evidence pairs shipped; H9 re-signs after a start; W25 restart, late-join and replay cases; mutation controls. 2: L2 placement structural (no head or head at or below the start: stay; conflicting: nowhere). 3: W-S scope widened (P8 and gate convergence, head distribution, H4 c, H5/H6/H7/H9) and re-estimated at 5 points at r3 (8 since r7, section 9); the r2 head checker declared not evidence. 4: stale vote wording replaced by heads (H4, H8, 2.7, 2.8, 2.11, 2.17, threat table, W15, R-W7, section 7, D2, section 8, ADR 0011 pointer). 5: H7 covers heads. 6: `verify_strict` before any fetch (votes and heads), so W-9 applies. INFO: J3 kept as a note; H4 defined from L3. Delivery model (2.7): three faults found and fixed (H5 `e*` monotone and votes above own target epochs; evidence pairs in the exchange; H7 re-sign on own-counter evidence); R-W12 (restored witnesses) |
| 2026-10-25 | PS-552 (rework r4 after the technical-director re-review TD-PS552R3: 2 MEDIUM, 5 LOW) | 1: the restore race restated as not bounded by the margin (2.2, 2.7, R-W12, threat table) and put to the producer and the user as Q-W3 with measured options (needs decision). 2: per-link head coalescing (2.4, 2.16), W17 head-flood case, mutation control. 3: L2 placement below the start. 4: the connect exchange carries evidence pairs; the pair kept is the one at the greatest counter. 5: H4 references. 6: the G1′ protocol list includes head messages, seals and evidence. 7: checker rules in Appendix A. INFO: W24 before W25; counter burn by a stolen key; W-10 (exchange size); ADR 0011 S4 caveat says justified. Delivery model r4 (per-link rate, coalescing, flood, eclipse, real exchange, separate metrics) |
| 2026-10-25 | PS-552 (rework r5, producer decision on Q-W3) | Option (D) written as H10: the vote intent is acknowledged by `q(n) − 1` other witnesses before the vote is signed; refusals, the start sync and the host command detect a restore; the wait after a detected or declared restore is bounded to `q(n) − 1` answers, so no dishonest witness holds an honest restart back where the honest witnesses alone reach the quorum. Residual restated (R-W12: dishonest witnesses exactly at the margin, always including a one-witness set and `n = 2` with a thief); operator guide W-11; host command in W-4; head format gains the intent epochs; W26, mutation controls, Appendix A and W-S updated; model re-run |
| 2026-10-25 | PS-552 (rework r6 after the technical-director re-review TD-PS552R4: 1 HIGH, 2 MEDIUM, 3 LOW; producer re-decision on the wait) | 1: H10 rewritten: whole-vote intent (digest in the head), intent floors stored apart from the latest head, never lowered, exchanged, synced and returned in refusals and answers, acknowledgement by floor, detection at any time, no spurious detection from own in-flight requests; head size 162 to 416 bytes. 2: the strong wait (`min(q(n), n − 1)` answers) after a declared or detected restore, with its cost and its bound against A-W liveness (H10 e); R-W12 restated (undeclared restores at `b = m(n)`; any restore at `b ≥ q(n) − 1`). 3: the acknowledgement links as a liveness condition (2.1, R-W2, R-W10) and card W-12. 4: evidence from model v3, which implements the text; Appendix A.2 and A.3 are the model as run; the finality cost under churn measured and stated. 5: W-10 arithmetic. 6: restore race defined; H10 c spurious detection; R-W12 wording for `n` = 1, 2, 3 |
| 2026-10-25 | PS-552 (rework r7 after the technical-director re-review TD-PS552R5: 1 HIGH, 1 MEDIUM, 5 LOW; producer decision on the Q-W3 cost) | 1: the intent floor travels only as the signed floor head that set it (verified before it raises anything; stored apart from the latest head; in the exchange, sync, refusals and answers); detection only from verified objects of its own beyond its own greatest counter, vote epoch or floor; refusals and answers only from witnesses answering an outstanding request; W26 floor-attack cases and four mutation controls; the model adversary forges, inflates and replays floors (v3.1, re-run). 2: option (1) of Q-W3 for the written design with the lasting cost stated (R-W2, section 10, status line), always-on guidance and warning (W-6), the ADR stays Proposed until W-S passes, W-S evaluates option (2). LOW: the acknowledger stores the floor head before acknowledging and pulls floor heads at start; the acknowledgement checks the source epoch; the H10 d inequality; W-S and W-1 say strong wait and list floors and W-12; R-W2 long-run figures and metric. INFO: one intent per target epoch (H5 counts intents); W-13 (mesh at scale); W-S re-estimated at 8 points |
| 2026-10-25 | PS-552 (fix-before-QA list of the technical director's approval, TD-PS552R6) | 1: floor intake separate from the latest-head counter filter (2.4), with its bounds in 2.16 and the 2.18 DoS row. 2: H10 a re-checks acceptability (H4 c, not a sibling of a final entry) and work before signing, otherwise the intent lapses unsigned; 2.9 and W5 aligned. 3: the R-W2 row has three cells. 4: the long-run margin breaches (3 with H10 against 13, all R-W12 (ii)) reported in 2.7 and R-W12 |
| 2026-11-01 | PS-570 (security lead SL-PS570) | Seal keeping stated once in 2.9: a node keeps a seal while its account is an administrator after the last final entry or after any entry on the path from it to the provisional head, and never drops it because the provisional head already follows an entry that removes the account (before: dropped by V3 when not an administrator after the provisional head, so an unjustified replacement that held the witness heads shed the seal that must beat it); kept seals split into pending and held for the witnesses; H4 c, the 2.9 relay rule, 2.15 sync and 2.17 item 10 point to it; W6 split into a to e (c: the replacement already holds most witness heads when the seal arrives, the seal wins and the witnesses keep filtering; e: ADR 0011 tests 1 a and 2 a with witnesses); one mutation control; the W-S row lists the W6 c case and seal keeping; ADR 0011 §2.7 V3, S1, the bounds and the amendment block point to 2.9 |
| 2026-11-01 | PS-853 (security lead SL-PS853) | 2.9 "Pending and held for the witnesses": both are kept seals, dropped only when the account leaves `K`, and the read-back of ADR 0022 §2.7 path 6 (by `account_id`, one seal or "none") is answered with either and counts both, because the client cannot see which one a node holds. W6 c gains the read-back case (the honest witnesses' re-signed heads held back from every member node the client may read back from until its first read-back answer, so the node asked still heads for `R_t`: its answer carries `A`'s seal held for the witnesses; the client counts it, shows "delivered", not "frozen", then "frozen" once `R_t` loses the provisional head; "lost" in the run that ends as b). One mutation control: a read-back answered with pending seals only fails that case (the first read-back returns "none" and a hand-over follows); fix-before-Done list of TD-PS853R: that failure stated exactly, the held-back heads cover every node the client may ask |
| 2026-11-01 | PS-854 (security lead SL-PS854) | 2.17 item 11 and test W6 f: ADR 0011 §2.7 S4's refusal covers a pending seal, a seal of an administrator of the checkpoint's epoch state; a seal held for the witnesses is no reason to refuse a checkpoint whose parent is the client's head (under R1 the only ones it approves), while a checkpoint on an older parent where that account is an administrator is still refused (the epoch-state test decides; fix-before-Done of TD-PS854R) (2.9). W6 f: `B` and `C` replace `A` without needing `A`'s approval, `R` holds the provisional head unjustified when `A`'s seal arrives; `B`'s client approves above `R`, every node keeps the seal held for the witnesses until `R` is final; the two-administrator handover justified first; the S4 check by epoch state. Two mutation controls (S4 refusing for a held seal; S4 dropped). Section 2.9 is unchanged |
| 2026-11-01 | PS-856 (security lead SL-PS856; finding of SL-PS854, HIGH liveness) | 2.11: relief from ADR 0011 §2.7 R3: a complete entry left out for a seal the client holds (H4 c at the client: it or an ancestor above the known justified point needs that administrator and omits the seal), that is not the provisional head and that the client knows no justification of, does not count for R3, R4 or S4's open proposal; the client learns the seal by the seal query of ADR 0022 §2.7 path 6; the freed vote moves without user action only to S4's checkpoint (a third automatic move of R3); R2 never across the relief; safety argument (finality does not rest on R3; condition a is H4 c; the seal needs the key and retires it; condition b alone rejected, stale heads count for stay). Before: R3 forbade the move once the entry met its threshold, so a seal that beat a co-approved entry froze governance (`{A, B, C}` with `X` approved by `A` and `C`; `{A, B}` handover), against the W23 claim. 2.9 two-administrator bullet, W23, 2.17 item 12, threat table, section 11 rows 6 and 8 point to it; test W27 and seven mutation controls added; fix-before-Done of TD-PS856R: the ancestor clause of condition a kept and explained (it frees a vote cast above the left-out entry, used once the head reaches that height on the folding branch; W27 e), W27 c case `W` (no automatic move but to S4's checkpoint), three more mutation controls (ancestor clause dropped, seal unverified, freed vote to any entry), and a moved-vote sibling wins at the witnesses that hold the seal (2.8 split while the seal spreads) |
| 2026-11-01 | PS-861 (security lead SL-PS861; SL-PS860 follow-up 1, LOW liveness) | 2.11 "How the client learns the seal": the seal query of the relief from R3 falls back to the next member node on every answer that does not pass S1 ("none", seal bytes that fail S1 at any step, "yes", an error code, an empty answer, a closed connection), not only on "none", so a gateway that answers with seal bytes that do not verify no longer stalls the relief; one round per needed administrator, gateway first, then the members of the held log in random order, each member node asked at most once per needed administrator and per change of the client's provisional head (or per start), ending at the first answer that passes S1; a member node with an unanswered request for that administrator not asked again until it answers or the connection closes, so a concurrency bound of needed administrators x member nodes requests in flight whatever the head-change rate (2.16 bounds head delivery, by one verification per counter, per-link coalescing and the rate of spec §4.5, but not how fast a witness signs new counters), and a rate bound at each node asked by its per-connection bucket (ADR 0014 §2.1); no wait for an earlier answer and no timer (P6); a byte-identical failed answer dropped without signature work; once every member node has been asked, nothing more until the provisional head changes or the client starts, the seal still taken from the gateway's pending seals (ADR 0022 §2.7 path 6 step 3) and from contacts, a withholding gateway being the eclipse of R-W6; the cost sentence states the worst case, needed administrators x member nodes per change of the provisional head or per start, with the source of each factor (V2 and H4 c, the held log, P8), the in-flight cap as a concurrency bound and each node's per-connection bucket as the rate bound, and no new number. Fix-before-Done of TD-PS861: the 2.16 wording (heads are bounded in delivery, not in signing rate) and the concurrency and rate bounds stated apart. Before: one query per needed administrator and head change, which contradicted the fallback after "none", and no fallback on an answer that fails S1. Test W27 a gains the S1-failure, silent-gateway, round-bound and flipping-head cases; four mutation controls added; 2.18 DoS row names the query bound. ADR 0022 §2.7 path 6 "Second use of the seal query" closes its open point in the same card |
| 2026-11-01 | PS-571 (security lead SL-PS571) | Section 8 only: the six ADR 0023 items marked applied, each with its ADR 0023 anchor (item 6 already applied by PS-852); the stale-text alignments made in ADR 0023 beyond the six items listed (canonical head, standing against side entries against finality, witness status of members and of threshold-1 admissions, the provisional state before finality); no rule of this ADR changes |
| 2026-11-07 | PS-1027 (technical-director TD-PS1027) | Body rewritten as the decision in force; no rule added, dropped or changed in meaning; headings, section numbers, numbered items and labels cited elsewhere, the vote and head formats, the 2.12 table, the residual table, section 7 spec text, section 10 and Appendix A unchanged; contradictions CX1, CX2 and CX3 listed on the card with both texts (rows below); history in git 79d8b74 |
| 2026-11-07 | PS-1027 (technical-director TD-PS1027, summary) | Status block: the rework history (the review r1 rework, the re-decisions after reviews r4 and r5) cut; the decisions on Q-W1, Q-W2, Q-W3 and the Q-W3 cost reduced to what was decided, with pointers to section 10, H10, R-W2, R-W11 and R-W12, which state them in full; History line added; history in git 79d8b74 |
| 2026-11-07 | PS-1027 (technical-director TD-PS1027, summary) | Provenance tags dropped: "review r2", "review r3" and "review r5" in 2.4 and 2.7, "r1" in 2.5, "rewritten after reviews r4 and r5" and "after review r4" in H10, "review r2 case" in W25, "card PS-570", "PS-853", "PS-854", "PS-856" and "PS-861" in 2.9, 2.11, 2.17 items 10 to 12, W6 c, W6 f and W27, "review rN" in the section 9 rows W-9, W-10, W-12 and W-13; this log keeps them; history in git 79d8b74 |
| 2026-11-07 | PS-1027 (technical-director TD-PS1027, summary) | Superseded and applied text: 2.7, "H10 a now keeps one intent per target epoch" stated as the reason the model found; W-S, the note that the r2 provisional-head checker is not evidence cut (no such checker is an input); 2.17 lead-in points to the "Amended by ADR 0024" block of ADR 0011 §2.7 instead of a card amendment; section 8, both lists marked applied (ADR 0022 section 11 names where items 1 to 7 are applied; the ADR 0023 items keep their anchors, card ids cut), and the paragraph on the stale-text alignments PS-571 made in ADR 0023 beyond items 1 to 6 cut (the PS-571 row above keeps it); history in git 79d8b74 |
| 2026-11-07 | PS-1027 (technical-director TD-PS1027, producer standing rule: on host card and points the board and `planning/tasks.yaml` win) | Host cards: the witness parts that the PS-042 split moves to PS-563 (W-1; the vote and head domains, the kind values, `MAX_WITNESS_GRANTS_PER_OPERATION`, WS1, the build after the spike) name PS-563, as PS-561 and PS-563 do; section 9 names the card of each label (W-S PS-561, W-R PS-562, W-1 PS-563, W-13 PS-564, W-11 PS-565, W-5 PS-566, W-6 PS-567, W-7 PS-568) or the card it is a criterion of (W-8, W-9, W-10 and W-12 of PS-563, counted inside W-1's 8 points; W-2, W-3 and W-4 of PS-042, PS-044 and PS-040); W-8 is node-engineer's, as PS-563, also in the section 8 ADR 0003 paragraph; W-S 8 points; the delivery path of seals is ADR 0022 §2.7 (PS-550 Done) |
| 2026-11-07 | PS-1027 (security lead SL-PS1027-RULE, CX1) | 2.16 counts a certificate per link, as J7 defines it: `q(n)` votes and at most `q(n)` verifications per link, `n` the size of the counted set of that link (J2, J4); a finality certificate has two links, so at most `2 q(n)` with `n` the larger set; a justified point has one; J7 unchanged (before: `q(n)` votes and at most `q(n)` verifications per certificate, half the J7 count) |
| 2026-11-07 | PS-1027 (security lead SL-PS1027-RULE, CX3) | J4 source justification against J7 self-verified certificates and the bootstrap row after 2.15 pruning: no edit here; routed to the independent review W-R (PS-562), with the certificate canonical shape |
| 2026-11-07 | PS-1027 (producer ruling CX2) | Section 7 changes are applied by PS-545 (criterion added in tasks.yaml) |
| 2026-11-07 | PS-1042 (security lead SL-PS1042; finding F1 MEDIUM of SL-PS1027-RULE; review TD-PS1042-REV) | Witness cap: `MAX_WITNESSES = 64`, derived in 2.16 from the 64 KiB control-plane message (spec §4.3), the `2 q(n)` votes of a finality certificate (J4, J7) and 515 bytes per vote (2.4), with `CERTIFICATE_FRAMING_BYTES` at most 21 246 bytes (no framing: 94 at most); WS4 gains the V2 check "at most `MAX_WITNESSES` witnesses", which covers `0x03` listings and grants; WS3 refuses a list that would pass it; verification at most 86 `verify_strict` per finality certificate, a certificate link whose distinct voters differ from `q(n)` refused before signature work, more than `q(MAX_WITNESSES)` votes on a link refused at decode, a certificate whose `n` cannot be computed yet neither verified nor kept, a sender ships exactly `q(n)` per link (LOW of SL-PS1042-PICK); sync ships every entry a certificate names (the spine, the part above the last final entry, kept competitors) before any certificate and the certificates in ascending order of their point (2.15), and a dropped relayed certificate makes the node sync from the relaying peer (MEDIUM and LOW of TD-PS1042-REV); batches: the connect exchange and sync carry every head, vote and certificate whole, in messages of at most 64 KiB, since the heads alone reach 122 880 bytes at the cap (MEDIUM of SL-PS1042-PICK); the 2.16 derivation states `q(3k) = q(3k + 1) = 2k + 1`, `q(3k + 2) = 2k + 2`; 2.17 item 5, 2.18 DoS, bypass and bootstrap rows, W10 cap, boundary, grant-alone, full-vote, certificate, bootstrap and above-`F` cases, W17 batches case, nine mutation controls, the W-1, W-10 and W-13 rows (W-1 depends on PS-1042). Before: no cap, so a certificate passed 64 KiB above 94 witnesses and finality sync stopped for new and stale nodes |
| 2026-11-07 | PS-1046 (technical-director TD-PS1046; TD-PS1044 follow-up) | Section 1, Context: ADR 0011 §2.7 makes every quorum-signed spine entry stand against every side entry as a matter of validity (S5) only and points here for finality: an entry is final only under this ADR's §2.5, and a seal of an administrator that reaches the witnesses before an entry is justified beats that entry when it needs that administrator's approval and omits its seal (this ADR's §2.9) (before: "final against every side entry (admissions and seals)"). No rule, value or wire text changed |
| 2026-11-08 | PS-1092 (technical-director TD-PS1092; security-lead SL-RULE-SLOTS Q1-C, user delegated 2026-11-08: safest, security-lead pick; TD-PS1041-fix follow-up) | Section 4, R-W12 names its closer PS-1087 (slice M3, Gate PS-046): the counter outside the data directory ends case (i) for a restore of the data directory alone (a whole-host restore stays under the W-11 operator rule), the model re-run at Gate M3 bounds case (ii). Section 6 heading names the witness finality card PS-563 (W-1 of the PS-042 split, as section 9 does) instead of PS-042. No rule, value or test changes |

## Appendix A. The checkers behind sections 2.5, 2.7 and 9

The scripts were throwaway session files (Python 3, standard library); they are not artifacts. This appendix keeps
what the spike W-S needs to rebuild them.

**A.1 Counting checker (2.5).** Random spine trees of 3 to 6 entries; a witness pool of 3 to 7; each entry adds or
removes one witness with probability 0.6; quorum `floor(2n / 3) + 1`. Dishonest set `D` with `|D ∩ W(e)| ≤ m(|W(e)|)`
for every entry `e`. Candidate links: 2 to 4 chains of points from the genesis point along random branches, epochs
mostly consecutive. Honest witnesses vote a protocol-like subset with rising target epochs and no surround (H1, H2);
dishonest witnesses vote every candidate link. Computation, a least fixpoint:

```text
justified = {genesis point}; finalized = {genesis point}
repeat until nothing changes:
  for each link (s -> t) with voters V:
    if s in justified and C(t) is an ancestor-or-equal of s.entry and C(t) is final:   # J2
      if |V ∩ W(C(t))| >= q(|W(C(t))|): add t to justified                              # J4
        if t.epoch == s.epoch + 1: add s to finalized                                   # J5
final entries = entries of finalized points and their ancestors
```

Checks: no two final entries on different branches; finalized points from any subset of the votes are finalized from
the full set (P7). Variants used as negative controls: votes that name the voter's finalized base, counted over the
base's set, with and without Casper's rear-set quorum (unsafe on the directed stale-view cases of 2.5); the first
version's base-and-no-spanning rule (non-monotone on the review's late-vote case); a quorum of more than half (unsafe,
D1).

**A.2 Delivery model (2.7), v3.1.** Seed 552; 2 000 runs per configuration; each run 80 to 200 steps (three times as
many for the latency check) plus a final phase. Members: `n` witnesses (2 to 7) plus 0 to 2 other members; dishonest
witnesses within the initial margin. Links: every witness linked to every other witness (W-12), other members to 2
random nodes; a witness granted later is linked to all witnesses. Each link has an outgoing queue sent at 4 messages
per step, with loss 0.15, delay 1 to 3 steps, duplication 0.05; heads coalesced per witness and sent after the other
messages. Per step: an administrator publishes an entry on its provisional head with probability 0.12 (a fifth of them
siblings of non-final entries; expulsions 0.2, grants 0.1, seal-needing 0.15); every node takes a snapshot with
probability 0.05; a node goes offline with probability 0.02 times the churn factor (1, 0.25 or 0) for 5 to 40 steps and
restarts with its store or, with probability 0.4, its latest snapshot; a restore is declared with probability 0.5; an
honest node with a dishonest peer is eclipsed with probability 0.01 for 5 to 30 steps; a link reconnects (connect
exchange) with probability 0.1; one node runs a catch-up sync with probability 0.05. Honest witnesses follow H3 to H10
as written: H5 with `e*` monotone and votes above their own target epochs; H6 and H9 floors at start; H10 intents fixed (one per target epoch, kept if unfinished)
once signed (source point, target epoch, target entry; the vote digest of the text is modeled by the target
entry, which with the fixed source point fixes the vote), acknowledgement requests sent to every witness of `W(F)` and
re-sent every 5 steps until `q(n) − 1` acknowledgements by floor arrive (the request carries the signed intent head;
the acknowledger checks target and source epochs and stores the floor head first); refusals and answers carrying the
signed floor head; every head checked against a registry of the heads really signed (a stand-in for `verify_strict`),
floor heads kept apart from latest heads, never lowered; detection only from an own head above the own greatest
counter, an own vote above the own greatest vote epoch or at a voted epoch with other bytes, or an own intent head above
the own floor; the strong wait collecting answers (floor heads) from `min(q(n), n − 1)` other witnesses, requests
re-sent every 5 steps. Dishonest witnesses: random votes; heads with a reused or new counter; replays of captured honest
heads; forged heads of other witnesses with inflated intents; bare inflated floors in the connect exchange; an optional
flood of 12 heads per step; to an acknowledgement request: acknowledge (0.6), refuse with a forged floor head (0.2), or
refuse with a replayed old intent head of the requester (0.2); answer a wait request with a replayed old head or not at
all, half and half; no relaying. Configurations: `none` (H10 off), `H10` (as written), `H10b` (wait for `q(n) − 1`
answers, for comparison), mutations `nonsticky` (floor read from the latest head), `bare_floor` (floors accepted as
bare values), `forged_ok` (refusals accepted without verification), `detect_not_held` (detection from an own object the
store does not hold) and `no_coalesce`. A final phase of
60 steps without loss, every node online, a connect exchange on every link, catch-up syncs every 10 steps and 20 quiet
steps at the end. Metrics, each separate: conflict (P1); margin breach in the counted sets of final entries with the
dishonest alone within the margin, and how many are due to restored witnesses; P7 at nodes not restored; convergence of
provisional head and gate set among honest nodes connected by honest paths; P8 where the honest witnesses of `W(F)`
agree on a head and outnumber the dishonest; runs with finality; head backlog per link; restored witnesses still waiting
at the end, and runs where those waits left fewer than `q(n)` honest witnesses active.

**A.3 Directed check of the review r4 trace.** `n = 5`, `q = 4`, witnesses `w`, `H1`, `H2`, `H3` honest, `T` dishonest.
`w`'s intent (6, 7, target `X`) is acknowledged by `H1`, `H2`, `T`; the vote reaches `T` only; `w` signs an ordinary head
that reaches everyone; `w` is restored and asks for (6, 7, target `X2`). With intent floors: `H1` and `H2` refuse with
(6, 7, `X`), `w` has two acknowledgements of the three it needs, and learns its floor (also with `H1` offline). With the
floor read from the latest head: three or four acknowledgements, and `w` signs a conflicting vote at epoch 7.

Provisional head and witness head, as computed:

```text
provisional_head(node):                                  # L1 to L3
  start = last final entry F if F descends from the highest justified point's entry, else that entry
  for each witness w of W(F) without head evidence at its greatest counter:
    h = latest head of w; place(w) = start if h is none, unknown, or start or an ancestor of start
                                    = h if h descends from start, else nowhere
  B = start
  loop: candidates = stay (witnesses placed at B) and each child c (witnesses placed in c's subtree)
        if every weight is 0: descend by O1 to O5, or stop without children
        else take the heaviest; at a tie, the one whose most senior supporter is more senior; stop on stay

witness_head(node):                                      # H4
  descend from the start over acceptable children (H4 c);
  if its own latest head lies under one child: the heavier child, its own at a tie
  else: the first acceptable child it received
vote target = witness head cut back to the first set-changing entry above F that is not final, the start entry
              included (H4 d)
intent = (source point, target epoch, target entry) fixed once signed; vote only after q(n) - 1 acknowledgements by floor
on acknowledgement request carrying w's signed intent head h = (s, t, g): drop unless h verifies;
  ack iff (t > floor(w).t and s >= floor(w).s) or (s, t, g) == floor(w); store h as floor head first, then ack;
  else refuse with the signed floor head of w
```
