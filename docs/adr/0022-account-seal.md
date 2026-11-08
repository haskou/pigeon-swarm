<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0022 — Account seal: a permanent, absorbing retirement of an account, with no successor

- Status: **Proposed** (2026-10-24). Reviewer: technical-director; it moves to Accepted only after a fresh independent
  re-review on card PS-528. The user decided questions Q1 to Q7 on 2026-10-24 (section 10): the seal ships in v1,
  whole. No code for the seal exists yet; the directory protocol (PS-353), the record stores (PS-309) and the intro
  queue (PS-499) that it extends are built. Items that depend on the user's pending decision on ADR 0023 Q3 carry the
  labels "pending Q3(a)", "pending Q3(b)" and "pending Q3(c)", defined once in section 10.1, which also lists every
  place that carries one.
- History: the decision log of section 12; the text before this rewrite is in git 79d8b74.
- Date: 2026-10-24 (rework 2026-10-25)
- Author: SL-PS526 (security-lead), rework SL-PS550 and SL-PS572 · Reviewer: technical-director (cards PS-526, PS-550,
  PS-572)
- Spec: `docs/architecture/v1-design.md` §1 (row "Seed exposure: a guidance screen, not a migration"), §3.1 (identity
  records, "a revocation always wins"), §3.2 (devices, the password-or-presence gate of linking and revoking), §3.5
  (recovery), §3.6.4 and §3.6.5 (`HandleEntry`, the withdrawal tombstone), §4.4 (swarms), §4.5 (directory, mailboxes,
  intro queue), §4.6 (administration and governance), §4.7 (propagation, bridge nodes, revocations with priority), §4.8
  (what each actor learns), §7.3 (attacks that must fail)
- Inputs: ADR 0011 §2.1 (one domain per record, canonical rebuild), §2.6 (identity records, version rule, the join per
  key, contacts learning tombstones, decrypt-then-bind and CB1); ADR 0012 AG1 to AG9, §2.2 rows V5 and V14, §2.8 (dual
  signatures), PQ-17 (the successor statement, PS-276); ADR 0014 §2.2 to §2.10 (the `/pigeon/directory/0` protocol,
  writers, order of checks, floors, storage), O6 and O7; ADR 0019 §2.10 and F4 (history access); ADR 0021 §2.7 and
  §2.13 (intro queue, separate connections); ADR 0006 §2.4 (the MLS binding certificate); ADR 0011 §2.7 (governance
  log: spine, epochs, side entries, seal rules S1 to S5, the order and the progress rule, PS-542) and its "Consequences
  for ADR 0022 §2.8"; ADR 0023 §2.5 and §2.7 (administrator replacement; the requirements on PS-550, its table row
  "PS-550") and its question Q3; ADR 0024 (governance finality witnessed by member nodes, PS-552; §2.9 the seal rule,
  section 8 the changes for this ADR); the independent review PS-528 (findings F1 to F14, section 11.1); the threat model
  `docs/security/threat-model.md` §2.6 (a thief who holds the seed); the guidance screen of PS-230
  (`design/client/flows/seed-exposure/NOTES.md`); the criteria of PS-525 (node reclaim and administrator replacement),
  PS-464 (contacts keep the newest `DeviceList` and a revoked-key set), PS-042 (governance log), PS-040 (node claim),
  PS-032 (swarms) and PS-036 (bridges).
- Custom construction: **yes**. It is a new identity-signed record with a new verifier rule at every node and client,
  and a governance side entry (the seal itself, folded into the spine by a checkpoint, ADR 0011 §2.7 S1 to S5; no
  wrapper and no entry kind of its own). It needs the independent review that the other identity constructions had
  before it moves to Accepted (card PS-528; the findings of its earlier rounds and where they apply are sections 11.1
  and 11.2).
- Seal keeping: ADR 0024 §2.9 ("Seal keeping") states once that a seal that reaches the witnesses before an entry is
  justified beats it even when the provisional head already follows a replacement of the sealed administrator. 2.7
  path 6 (step 2 and the table row "The seal reaches the witnesses"), 2.8 items 1 and 2, "Why no mechanism closes ways
  2 and 3", R17 and R19 rely on that rule and point to it.

## 1. Context

The user decided on 2026-10-24 that v1 does not move an account when its recovery seed may be exposed (spec §1, row
"Seed exposure"; card PS-230). The reason is sound: every step of a move is signed with the old account's identity key,
and the thief derives the same key from the seed. The thief can sign a competing move to an account of its own, and a
contact has no way to tell the two apart. The guidance screen SE-01 therefore tells the user to start a new account,
verify each contact in person, and reclaim owned nodes and network administration (PS-525).

What the guidance screen cannot do is stop the old account. Whoever holds the seed keeps using it: they can sign a
`DeviceList` that lists their own device, publish bundles, start sessions with every contact and keep administrative
roles (threat model §2.6). Revoking devices does not help, because the next list is signed with the same seed.

The user asked for a design of an **account seal**: a record signed with the account key that retires the account
permanently and names no successor, with an absorbing rule in the spirit of "a revocation always wins" (spec §3.1).
Every client and node that has seen the seal refuses every later record of that `AccountId`, whatever its version, so
the holder of the seed cannot revive the account. The closest existing precedent is the `HandleEntry` withdrawal
tombstone (spec §3.6.4), which is not absorbing: a higher `version` can follow it.

This ADR answers six questions (the card's criteria): the record and its rule, and why it differs from the rejected
move (2.1 to 2.3); who may issue it, how it propagates and what nodes check (2.4 to 2.7); the abuse analysis (3); the
effect on owned nodes and network administration (2.8); what happens to the old account on the device after the user
starts a new one at CA-03 (2.9); and the cost, as proposed cards, with a recommendation on v1 (6).

**Result in one paragraph.** The seal is sound as far as it reaches. Because it can only end an account and carries no
other content, it does not matter who signs it: the owner and the thief can both seal, and neither can produce
anything that beats a seal. That is exactly the property the rejected move lacked. Its limit is reach: a client or a
node that has never received the seal keeps trusting the account, and nothing can change that for a verifier that is
never told. The seal is also irreversible, and a vandal who holds the seed can use it to end an account that is
already compromised. The independent review PS-528 found the record, the absorbing rule, the node checks and the
propagation bound sound; the design answers its findings (sections 11.1 and 11.2): the seal enters governance only as
a side entry under ADR 0011 §2.7 and ADR 0024, with no position, so it can never displace a spine entry, nor invalidate
one whose checkpoint does not list it (2.8); path 6 of 2.7 delivers it to the governance of every network where the
account is an administrator, and counts a network as frozen only on the read-back of 2.7 path 6; a seal-only first
message goes to every active device of every contact, whatever the sealing device believes about its own standing
(2.4); a device that receives its own account's seal re-publishes it before it stops (2.6); and the refusal claims for
Exploits A and B say only what the witness rule allows (2.8, R19).
In governance the seal binds a seed holder only once it has reached the network's witnesses; an entry
they justified before stands, and an entry that needs the sealed key and is not yet justified when the seal reaches
them dies, whoever signed it, the owner's own expulsion of a thief's node included (2.8, R19): the log cannot tell the
owner's entries from the seed holder's. The cost is about 69 points over twenty-four new cards and criteria on five
existing ones, plus the review; the general governance fork choice it exposed is designed (ADR 0011 §2.7, ADR 0024) and
built by PS-042; several cards touch code that is already Done (section 6).

## 2. Decision (proposed)

### 2.1 The record: `AccountSeal`

**Signed bytes.**

```text
domain || account_id (32)
domain = "pigeon.account-seal.v1"   (22 bytes, ASCII, no NUL, no length prefix)
```

**Signatures.** Dual, as for `IdentityDoc`, `DeviceList` and `Profile` (ADR 0012 §2.8): an `XEdDSA` signature by the
identity key over `domain || account_id`, and an ML-DSA-65 signature by the account's post-quantum identity key over the
same bytes with the domain as the FIPS 204 context. Verifiers require both and refuse a non-canonical `XEdDSA` scalar
(`s >= L`, ADR 0011 §2.6).

**Wire form** (`pigeon.identity.v1` records travel as protobuf; the signatures never cover the protobuf bytes):

```proto
message AccountSeal {
  bytes account_id = 1;            // exactly 32
  bytes classical_signature = 2;   // exactly 64, XEdDSA
  bytes pq_signature = 3;          // exactly 3309, ML-DSA-65
}
```

Every field has an exact length, so an encoded seal has exactly one size: 3 412 bytes (34 + 66 + 3 312). A receiver
refuses any other size before decoding, decodes, refuses unless the values re-encode to exactly the received bytes
(ADR 0011 §2.6, record check list, steps 1 to 3), rebuilds `domain || account_id` from the decoded value and verifies both signatures over
the rebuilt bytes, never over received bytes.

**Which keys verify.** The keys of a verified `IdentityDoc` of that account (the one the verifier holds or pins), or the
account's own `AccountKeys` on the owner's device. Never a key carried by the seal: the seal carries none. This is the
`DeviceList` rule of ADR 0011 §2.6 ("Which keys verify"); a PQ key other than the one pinned for the account is refused
(ADR 0012 §2.8).

**What the record deliberately does not carry, and why.**

| Not carried | Why |
|---|---|
| A successor, a pointer, a contact address, a hash of another account | The seal must not be a move. Anything that points somewhere can be signed by the thief to point elsewhere (2.3). |
| Free text, a reason code | A thief would use any free field as a channel ("my new account is …"). A reason code is set by whoever signs, so it would mislead, not inform. |
| A time (`sealed_at`) | No verifier may use a time chosen by the signer for a security decision (threat model; spec §3.6.5 bounds `published_at` only because entries expire). A time would invite judging earlier messages after the fact, which a thief could exploit by back-dating; and a displayed date the thief chose misleads. The seal acts from the moment each verifier receives it (2.2). |
| A `version` | A seal is not ordered against anything: it wins over every version of every record of the account. ADR 0011 §2.1 binds `account_id` and `version` to records that have an order; the seal binds `account_id` only, which is all its meaning needs. |
| A network id | Retirement is of the account, in every network (2.7). |
| The public keys | Verified under the keys the verifier already holds; carrying the 1 952-byte PQ key would only allow a node to store seals of accounts it does not hold, which is a storage-exhaustion path (2.5). |

**Registry.** `pigeon.account-seal.v1` is a new identity-key signing domain: a row in ADR 0011 §2.2 and in the ADR
0001 §2.3 [A4] table, a line in `IDENTITY_KEY_SIGNING_DOMAINS`, and a row under V5 in ADR 0012 §2.2. It is prefix-free
against every registered string (the nearest, `pigeon.account-id.v1`, differs at byte 16, `s` against `i`), and its
first byte is `p`, as the identity-key rule of spec §3.6.4 requires. The existing registry tests cover it once the
string is listed.

**Format ratchet (AG6) and floors (AG3) do not apply backwards to a seal.** A later `pigeon.account-seal.v2` may make a
verifier refuse *new* `v1` seals, but a seal a verifier already holds stays in force forever: refusing it would revive
the account. A retired seal domain stays registered (AG2).

**A seal is verified under the post-quantum key of its own label**. The ML-DSA-65 identity key is derived
under the label `identity-pq.v1` (ADR 0012 §2.8). A later label (`identity-pq.v2`, with a new `IdentityDoc` format)
gives the account another post-quantum key, and owners who already deleted their keys (2.9) cannot sign again. So a
`pigeon.account-seal.v1` seal is always verified under the `identity-pq.v1` key of the account, never under a key of a
later label. Every node and client that holds a seal also keeps the `IdentityDoc` it verified the seal under (the frozen
`IdentityDoc` of 2.5; the contact record of 2.6), and serves the two together, so a peer can verify the pair even after
the account published an `IdentityDoc` of a later format elsewhere. ADR 0012 §2.2 V5 gains this note (cards PS-529 and
PS-546).

**A floor for `v1` seals is raised only if `v1` becomes forgeable** (both `XEdDSA` and ML-DSA-65 broken for this use,
the AG3 trigger), never for format hygiene. The reason is that a raise strands seals: a verifier that has not received
a `v1` seal before the raise refuses it afterwards, so the account stays open at that verifier until someone signs a
`v2` seal, which needs the account key; an owner who already deleted the key (2.9) cannot, and only the seed holder
can. The seal bytes the owner kept do not help. The ADR that would raise the floor must weigh exactly this.

### 2.2 The absorbing rule

The state of an account at a verifier is either *open* (its records, under the version rule and the per-key join of ADR
0011 §2.6) or *sealed*. The join of the two is *sealed*: sealed ⊔ anything = sealed. This is a semilattice, as the
`DeviceList` merge is (ADR 0011 §2.6, merge list, point 3), so the result does not depend on the order in which records and seals
arrive, and it never moves back.

**Rule.** From the commit of the first valid seal of an `AccountId` that reaches a verifier, that verifier refuses every
record, bundle, prekey batch, intro reservation, node administration action, message and session of that
`AccountId`, **whatever its version and whatever its signatures**. **Governance is the one exception**: the validity
of a private network's governance log must not depend on what each node holds, so a seal acts there only as a side
entry under ADR 0011 §2.7 and ADR 0024 §2.9 (2.8): at once on the open epoch's admissions, through the witnesses on
entries not yet justified, and through the checkpoint that lists it. A second valid seal of the same account (ML-DSA and
XEdDSA signatures are randomized, so two seals of one account differ in bytes) changes nothing and costs no signature
work (2.5 step 4).

**Not retroactive.** A verifier does not judge what it accepted before the commit: it has no trusted time to do so (the
seal carries none, on purpose). Messages already shown stay shown; the conversation is marked closed from that point.

**What "the account is sealed" does not mean.** It does not prove who sealed it. It proves that someone who holds the
account's identity key wanted the account ended. If the owner did it, that is their decision; if a thief did it, the
seed was stolen and the account was already compromised. In both cases the right conclusion for every other party is
the same: do not trust this account any more. This is why the signer does not matter (2.3).

### 2.3 Why this is not the rejected move

The move was rejected because its **content depends on who signs it**. "My account moves to X" signed by the owner and
"my account moves to Y" signed by the thief are both valid under the same key; contacts receive two conflicting
statements of equal authority and cannot choose. Whichever arrives first, or the one a contact happens to believe, wins.
And a retired account could be brought back by the thief with ordinary records signed by the same key.

The seal has **no content that depends on the signer**. Its only meaning is "this account is over". Both the owner and
the thief can sign it, and both signatures mean the same thing. There is nothing to conflict with: two seals are
equivalent, and a seal against any other record is decided by the absorbing rule, not by authority or order. The thief
cannot produce a record that beats a seal, and cannot use a seal to redirect anyone, because it points nowhere. The
only thing a thief can do with a seal is end the account, which is what the owner whose seed is exposed wants anyway
(3, "a thief who seals first").

**Correction of the spec §1 row (proposed text, for the card that amends the spec).** The current row says that "the
thief can send the same notice to contacts and revive a retired account". With a seal that wording is wrong for a
sealed account. Proposed replacement of its first two sentences:

> A move signed only with the old account cannot be stronger than the stolen seed: the thief can sign a competing move
> to an account of its own, and contacts cannot tell which is real. So v1 does not move an account. A **seal** (ADR
> 0022) is different: it names no successor and only ends the account, so whoever signs it, owner or thief, achieves
> the same thing, and no later record of a sealed account is accepted by a client or node that has seen the seal,
> whatever its version. It does not reach clients and nodes that never receive it.

If the user decides against the seal, the existing wording stays, and "revive a retired account" should still be
narrowed to "keep using the old account", because without a seal nothing is retired.

### 2.4 Who may issue it, and the confirmation

**Who.** Any holder of the account's identity key: every device of the account, a revoked device that kept its keys,
and anyone who enters the seed. The design cannot prevent a thief from sealing and does not try (3).

**Where the gate sits.** In the `pigeon-core` / `pigeon-sdk` operation that signs the seal, not only in the client UI,
like the gates of linking and revoking (spec §3.2): the operation takes the result of the password check or the
presence confirmation, with the same presence rule as linking (presence replaces the password only where the hardware
key itself enforces it, otherwise the password is asked). No front end (client, CLI, Node.js binding) can skip it.

**An explicit acknowledgement, in addition.** Revocation can be repaired (link the device again); a seal cannot. The
operation therefore also takes an acknowledgement value that the caller constructs only from an explicit,
non-secret confirmation that the action is permanent (in the UI a separate confirming step whose wording belongs to the
UX card; in the CLI and the SDK an explicit argument, never a default). The acknowledgement is not a secret and not an
authenticator; it is a guard against a mistaken or scripted call. The password or presence remains the authenticator.

**Governance entries in flight** (2.8, R19). A seal that reaches a network's witnesses before a
spine entry that needs the account's key is justified kills that entry, also when the user approved it (ADR 0024 §2.6
H4 c, §2.9). So before it signs, `seal_account` computes, from the governance log each network's client already syncs
and from the device's own local record of approvals (ADR 0011 §2.7 R4), every spine entry that this account approved,
that needs its approval (counted without it, the entry falls below its threshold) and that is not final; and it signs
only if that set is empty or the caller passes an acknowledgement that names each such entry and its network (in the
UI: "the expulsion of node N in network P will be cancelled, and nothing can expel N afterwards" where the account is
the network's only administrator). The closing checklist puts the seal after those entries are final (2.9 item 5). The
operation does not simply refuse while such an entry exists, because a withholding witness can keep an entry from ever
becoming final (ADR 0024 R-W11), and the seal must still reach the directory and the contacts. `seal_from_seed` has no
local record and no synced log; its screen says that a seal cancels every governance entry of the account that is not
yet final (card PS-538).

**Operation shapes (for the SDK card).**

1. `seal_account(account, gate, acknowledgement)` on an unlocked profile that holds the account's keys. It works even
   when the device's own key is revoked in the account's `DeviceList` (a thief may have revoked the owner's devices; the
   identity key is still on the device), and even when the account is in the closing state of 2.9.
2. `seal_from_seed(seed, acknowledgement)` on a device that holds no profile **of that account** (a device with other
   profiles may run it, on connections of its own, never shared with those profiles' requests, ADR 0021 §2.13). The
   user enters the 64-character seed in a secret field (spec §3.4 invariant 7):
   1. **Sign and wipe before any network I/O.** `pigeon-crypto` derives the identity key pair, the post-quantum key
      pair and the account-state key (ADR 0019, spec §4.4: the account state is encrypted with a key derived from the
      seed), signs the seal, and wipes the seed and both private signing keys before the client opens any connection.
      What remains is public (the seal bytes, the `AccountId`, both public keys) plus the account-state key, a secret
      type that cannot sign anything and is wiped as soon as the account state has been read (step 3).
   2. **Compare.** The client fetches the account's `IdentityDoc` from a node and checks that its two public keys are
      the derived ones; on a mismatch it publishes nothing and says so.
   3. **Find the networks.** It reads the account state from the swarm with the account-state key and takes from it
      the gateways of the account's private networks, the networks where the account is an administrator and the
      addresses of its owned nodes (paths 2 and 6 of 2.7; the account-state schema must carry these three lists, a
      criterion for PS-540). A profile-less device has no other way into a private
      network (spec §4.2: a client sees only the networks of the node it connects to). Where the account state names no
      gateway, the client asks the user for a node address of that network (a link or a QR code) and shows the network
      as "not reached" until one is given.
   4. **Publish and keep only public bytes.** It publishes by paths 1, 2 and 6 of 2.7 (path 4 is what the nodes then do between themselves) and keeps the public seal
      bytes and the `AccountId` in the device's local storage, so that a retry or a later re-publication never needs the
      exposed seed again; the user can remove them. Nothing secret is stored.

   The seed never leaves `pigeon-crypto` (the `Seed` type has no general accessor, ADR 0001 §2.5). The seed is the
   authority here, so no password exists or is asked. This serves the case "all my devices are lost, and my paper seed
   may have been copied".

**After the seal, on the sealing device.** The core keeps the account in the sealed state and allows exactly these
operations, nothing else. Anything outside the list is refused by the core, not only hidden by the UI, and a test per
refused operation kind shows it:

1. **Publish the stored seal bytes** (2.7 paths 1, 2 and 6; path 4 is the nodes' own replication of what they
   receive): to directory nodes, owned nodes and the member nodes of every private network where the account is an
   administrator. No new signature: the seal is signed
   once, and a second `seal_account` call returns the stored seal.
2. **Send a seal notice on an existing session** to a contact (2.7 path 3): a frame that carries only the seal, encrypted
   on the session, written with the mailbox write proof of the grant that contact gave the account (ADR 0021). The
   ratchet step and the write proof are the only key operations; no identity-key signature.
3. **Send a seal-only first message** to every active device of every contact (2.7 path 3), **always, in addition to
   item 2**. The active devices are those of the contact's `DeviceList` the sealing device holds
   (PS-464). The send does not depend on what the sealing device believes about its own standing, because it cannot
   know which `DeviceList` of its own account a contact holds: a thief can revoke the owner's devices only inside the
   records it embeds in its first messages to contacts (ADR 0011 §2.6, spec §4.5), which nodes never see, so the list
   the sealing device joins from the nodes still shows its own key active while every contact has already deleted its
   sessions with it, and the notices of item 2 then arrive as undecryptable frames and are dropped. It is a new session
   started from a fresh bundle of the contact's device, whose first message carries **only the stored
   seal bytes**: no records, no other payload and **no CB1 binding**, so the device key signs nothing. It is written
   with the write proof of the contact's grant, or through the intro fallback (ADR 0021 §2.7) when there is none. The
   libsignal state started for it is dropped after the send: it is never stored as a session, never sends again and is
   never bound. This is the **seal-only exception** to ADR 0011 §2.6, merge list, point 6.5 (a message is accepted only from the active
   holder of its id), to CB1 rule I1 (every session-starting message carries a binding) and to CB1 rule I2 (a standby
   or revoked device sends nothing): the sealing device may be active, standby or revoked in whichever `DeviceList` a
   contact holds (a thief may have revoked it, which deletes the contacts' sessions with it, so item 2 alone would not
   arrive), and the receiver applies the seal in every one of these cases, because an unbound first message
   from an active holder is refused at decrypt-then-bind exactly like one from a revoked device, and the seal is still
   taken from it (2.6). The receiver's side and the bypass analysis are in 2.6 ("Seal found
   in any decrypted frame"). Its frame form (a payload type of the versioned envelope, spec §8 seam 1) is fixed by the
   envelope card PS-313 with PS-538 and PS-540.

   **Cost and privacy of sending it always.** Per seal, one bundle fetch and one served one-time prekey per active
   device of every contact (where a device's pool is empty, the session starts without one, as libsignal allows), one
   mailbox write or intro blob per device, and a duplicate of the item 2 notice where a session still works (the second
   copy costs the receiver a lookup, 2.6). For a user with 200 contacts of two devices each that is 400 fetches and 400
   writes once. The privacy cost: every bundle fetch tells the serving node that the requesting address looks up that
   account (spec §4.8), and here the fetches for the whole contact list leave one address within a short time, next to
   the publication of the seal. In k-copies mode they spread over the nodes responsible for each contact; in
   full-replication mode one node can see the whole list. The old account's contact list is then linkable to that
   address and moment. This is accepted for three reasons: the account is ended and its contact list was already
   exposed to the seed holder (who can read the account state and history, R10); the fetches go on the connections of
   the old account, never shared with the new account (2.9); and without them a thief that revoked the owner's devices
   only inside first-message records keeps every contact unaware of the seal. The receivers learn
   nothing new: each already holds the sealed account as a contact.

   **When it is done.** The seal-only first message to one contact device is done once the node accepted its mailbox
   write or its intro blob; the device records that per contact device and never sends it again, also at a later start
   (2.6), so the one-time prekeys of contacts are not drained by restarts. A send that was not accepted is retried at
   the next start. **Every own device that receives the seal sends it too** (2.6), each once per contact
   device, so the cost above is multiplied by the number of the old account's devices that run; each such message
   costs the contact one served one-time prekey (or none, from an empty pool) and a lookup for the duplicate seal.

   **The intro fallback is throttled: order, pace, retry and notice**. Only a send that falls back to the intro
   queue takes tickets; a contact device whose grant works is written with `Put`, takes none and is not slowed by what
   follows. A source prefix gets at most 120 tickets in its first hour at one custodian node (burst 20, then one per 36
   s) and holds at most a prefix share of unconfirmed intro blobs there (ADR 0021 §2.7, "Many first messages from one
   requester", with the formulas). The table is that paragraph's table applied to the sending device, for a contact
   list in which **every** device needs the fallback (the worst case; a user whose contacts mostly kept their grants
   needs far fewer tickets), all on one custodian node, one sending device, one source prefix, defaults:

   | Contact devices | Told in hour 1 (share free / 1 GiB node, nothing confirmed) | What the user sees for the rest |
   |---|---|---|
   | 20 | 20 / 20 | Nothing waits: "Contacts told directly: 20 of 20" within the burst. |
   | 100 | 100 / 64 | The count rises 20 at once, then one per 36 s: "n of 100 told, the rest waiting", for 48 min. On a 1 GiB node whose recipients are offline it stops at 64 until a recipient confirms (each confirm frees one place). |
   | 500 | 120 / 64 | "120 of 500 told, 380 waiting" at one hour (436 waiting on the 1 GiB node); all 500 need 4 h 48 min through tickets alone, and the line stays on screen for as long. |

   The behaviour, whatever the size. None of it raises a limit: every retry takes a ticket from the same buckets, and a
   refusal costs the node one ordinary request that charges nothing.

   1. **Order.** Per custodian node, and the nodes are independent. First every send by `Put` (no ticket). Then the
      fallback sends by the most recent message exchanged with the contact in either direction (the contact record,
      PS-464) first, contacts never written to last, ties by `AccountId` bytes: the contacts the user talks to are the
      ones an impersonator can most plausibly reach. The bundle is fetched just before the `ReserveIntro` it serves, not
      ahead, so the one-time prekey and the 30 s ticket are not left to age. A fallback send never reserves ahead of its
      `PutIntro`.
   2. **Pace.** One reservation at a time per node. The client does not know the node's setting (an operator may differ
      from the defaults) and a refusal is one `DENIED` for every reason (ADR 0021 §2.7), so it does not guess a rate: it
      reacts. A target that is refused goes to the back of that node's queue and is not tried again for 36 s,
      doubling after each further refusal of that target up to 30 min. Three refusals in a row at a node, for different
      targets, pause the node for 36 s, doubling per consecutive pause up to 300 s; any ticket spent resets both.
      A `PutIntro` that answers "full" (the share, ADR 0021 Q11) pauses the node for 5 min, doubling up to 30 min,
      because a place frees only when a recipient reads and confirms. The cap of 300 s keeps the idle bucket below its
      burst (8 tickets), so a pause loses no tickets; with an always-refusing node, once the pauses have reached the
      cap, the sender makes about 36 reservation requests an hour. These numbers are the defaults of validated client settings for the sending card S4g
      (**decided by the user, 2026-10-25**); they are not node limits.
   3. **Retry.** The queue is not stored: it is every active device of every contact (the `DeviceList` the sealing
      device holds, refreshed at each start) without a done record (2.6), so it survives a restart. It runs while the
      app runs, not only at the next start, and again at every start, until each device is told, or the contact's device
      leaves the active list, or the user chose "delete now" in the deletion of 2.9 (decided below). A slow node never makes the client
      give up on a device and never makes it send more than once: the done record is written only when the node
      accepted the write (above).
   4. **No escape from the limiter.** The client does not change its source address, relay, proxy or `PeerId` to get
      more tickets: the limiter is per source prefix, a new `PeerId` gains nothing, and a prefix change would be
      the stranger-spam the limiter exists to stop. The old account's fetches and reservations stay on its own
      connections (2.9, ADR 0021 §2.13). Own devices that run the same send (2.6) behind the **same** source prefix
      share one bucket and do not see each other's done records, so each spends tickets on the same contact devices:
      with `D` such devices in lockstep the distinct contact devices told in an hour can fall to `120 / D`. This is
      accepted: the cost is time, not safety (the contacts also learn by paths 1, 2 and 6 and by the notice of item
      2), and removing it needs own-device sync (Phase 2).
   5. **Notice.** One line in the closing checklist (2.9, item 6) and on the sealed-account screen of the user's own
      devices: "Contacts told directly: x of n", with the count waiting while it is above zero. It names no cause (the
      client cannot tell a full bucket from a device the node does not serve), promises no time, shows no per-contact
      state, offers no "send faster" control, and says that contacts also learn from the seal in the networks the next
      time their app checks the account and that the sending goes on while the app is open. It is a line of an existing
      screen, not a new one; its words belong to the screen design card (`design-before-code.md`).

   **Decided: the deletion of 2.9 waits for this queue, and the user may delete now** (user decision, 2026-10-25: "(a) as
   the default, plus (c)"). The deletion of 2.9 removes the keys, sessions and grants these sends need (a libsignal
   session start uses the sender's identity key; the S4e card confirms which keys). With the table above, a list of 100
   fallback devices takes up to 48 min and 500 devices 4 h 48 min, so a user can reach "seal confirmed, every network
   folded" before the queue drains. The rule, the screen and the reasons are in 2.9, "Deletion and the seal-only queue".

   **Options for the throttle itself, none taken (a user decision: Q7 and Q11 are the user's values).** Keep the
   limits (the text above; the seal reaches contacts by the other paths during the wait). Raise the prefix burst or
   rate for everybody: an attacker from one prefix gets that factor more tickets at every target (spam against a bot or
   a user, and the fill of its prefix share, go that much faster); the floor of at least 60 prefixes to fill a budget
   (ADR 0021 §4) does not move, because the share is a separate value. Let the operator of a node raise it (already allowed, a validated setting): the client cannot rely on it
   and an operator that lowers it lowers it for the seal too. Give a seal-only blob an exempt ticket class: rejected,
   because the node cannot recognise the blob (it is opaque and no signature is verified), so the class would be open
   to every stranger as a free write path of 16 KiB each. Make the limiter answer refusals differently (a "retry
   after"): rejected, it would tell a prober which targets a node serves (ADR 0021 §2.7, same answer shape). Spread
   the fallback over several custodian nodes of a contact device where it has more than one: already the effect of
   per-node buckets, and the queue above treats nodes independently.
4. **Delete the key material** as described in 2.9.

Refused after the seal: every other identity-key or PQ-key signature (records, bundles, prekeys, handle entries,
governance and administration actions, MLS binding certificates), every device-key signature (the seal-only first
message carries none), every message other than a seal notice or a seal-only first message, every mailbox read and
every receive. The core builds items 2 and 3 only from the stored seal bytes; no caller can put another payload in
them. A device that sealed with `seal_from_seed` holds no sessions and no grants, so it can do only item 1; contacts
then learn the seal by paths 1, 4 and 5 of 2.7. A device of the account that **receives** its own account's seal does
items 1 to 3 at once, without user action, before it stops (2.6).

**One governance signature after a seal this device did not sign, pending Q3(b).** A device in the closing state
(2.9) that holds a seal of the old account `A` signed by someone else (a seed holder that sealed first) may still
approve its own replacement of `A`, in a network where that seal is not yet listed by a checkpoint, if the user
confirms Q3(b): this is the S4 exemption of 2.8 item 3, and without it a seed holder that seals first stops the
handover. **After a seal that this device signed itself, the core refuses every governance signature**, the
replacement included: the checklist puts the handover before the seal (2.9), and path 6 brings the device's own seal
to the witnesses first, so a replacement signed after it would get no honest vote anyway (ADR 0024 §2.9). The device
knows which seal it signed: `seal_account` stores the seal it returns (item 1). The exception is gated as in 2.4, and
it helps only while the replacement is justified before the seal reaches the witnesses. Until the user confirms Q3(b),
the core refuses it like every other governance action.

### 2.5 Node-side checks

The seal travels on `/pigeon/directory/0` as a fourth record kind, `RECORD_KIND_ACCOUNT_SEAL = 4`, in a
`PublishRecordRequest`. `RecordKind` is a closed list whose new values are additive (ADR 0014 §2.2); `ErrorCode` gets
`ERROR_CODE_SEALED = 11` (append-only, ADR 0014 §2.2, amendment PS-353), and `FetchRecordResponse` gets a field
`bytes seal = 2` (below). These are additive inside `/pigeon/directory/0` under ADR 0012 AG2 and V10; a reader that
predates them refuses the unknown field (canonical-form rule), which is a refusal, not an acceptance.

**Order of checks for a published seal** (the ADR 0014 §2.5 order: cheap before expensive, the same on every node):

1. **Size.** Exactly 3 412 encoded bytes for the `record` field; anything else is `INVALID` before decoding.
2. **Decode and canonical re-encode**; exact field lengths.
3. **Account known.** The node holds an `IdentityDoc` for `account_id`; otherwise `UNKNOWN_ACCOUNT`. A node never
   stores a seal of an account it does not hold. Without this rule anyone could mint accounts and seals for free and
   fill a node's disk (each costs one key generation), and the seal would have no keys to be verified under. **One
   exception: the node's owner account.** The claim pins the owner's `IdentityDoc` keys (both, classical and
   post-quantum) in the ownership store (2.8, PS-040), so a seal whose `account_id` is the owner's is verified under
   the pinned keys (steps 4 and 5 against the ownership store) and kept in the ownership store even when the
   directory store does not hold the account. That is at most one seal per node, so it opens no storage path.
   **The owner exception answers like an unknown account**. If the node answered "applied" to its owner's
   seal while answering `UNKNOWN_ACCOUNT` to everyone else's, anyone could publish a public seal to a node and learn
   whether that node is owned by the sealed account, and so find the nodes, and their addresses, of an account that
   the new account later reclaims (an old-to-new link). So when the directory store does not hold the account, the
   answer is `UNKNOWN_ACCOUNT` for the owner's seal too, sent before any owner-specific work; the node then checks the
   owner pin, verifies the seal (steps 4 and 5 against the ownership store) and stores it **after** the answer, off the
   request path, with at most one such verification queued per connection (a further copy on the same connection is
   dropped until it is done), inside the per-connection bucket of ADR 0014 §2.1; once a valid seal is stored, the
   ownership store's "already sealed" check makes every later copy cost a lookup. The answer, its bytes and its timing
   are the same for an owned and a foreign account; a test compares them. The sealing client therefore cannot count an
   owned node as confirmed by this answer (2.7 path 2).
4. **Already sealed.** If the node holds a seal for the account: identical bytes are answered as applied, different
   bytes are answered as applied too, **with no signature work**. A sealed account can be sealed only once; replays and
   other seals of it cost a lookup.
5. **Signatures**, under the stored `IdentityDoc`'s keys: `XEdDSA` first (with the `s < L` check), ML-DSA-65 only if
   that passed (ADR 0014 §2.5 step 5). A failure is `INVALID` and stores nothing. A forged seal therefore costs one
   `XEdDSA` verification, the same as a forged `DeviceList`. Residual (low, the same as the stale-list residual of ADR
   0014 §2.4 "Cost"): a peer that holds a genuine seal (it is public) of an account this node has not sealed yet can
   corrupt its ML-DSA signature and make the node spend one `XEdDSA` and one ML-DSA-65 verification per request until
   a valid copy arrives; it is bounded by the per-connection bucket of ADR 0014 §2.1 and needs no new knob.
6. **Store, in one `IMMEDIATE` transaction on the directory database** (`directory.db`) that re-reads the sealed state
   and the stored `IdentityDoc`'s keys (the race A guard of ADR 0014 §2.5), and in the same transaction applies the
   directory purge below and records a pending intro purge for the account.
7. **Answer.** A `PublishRecordResponse` with `version = 0` (the empty encoding), for a new seal and for an already
   sealed account alike. A seal has no version; the client reads the response to a seal as "applied" and never reads
   its `version`, and a test pins both the encoding and that the client ignores the field for kind 4.

**Every other write for a sealed account is refused first.** For `IdentityDoc`, `DeviceList`, `Profile`, device bundle
and prekey batch of the account, the node checks the sealed state right after step 2 of ADR 0014 §2.5 (decode and
canonical form), before admission, floors and signatures, and answers `SEALED` on `/pigeon/directory/0`. A sealed
account therefore costs the node less than an open one: no signature is ever verified for it again.

**Intro requests are refused with `DENIED`, not `SEALED`.** `ReserveIntro` and `PutIntro` whose **target** is a device of
the account (the `account_id` and `device_id` the request names) are checked at the same point, after decode and
canonical form and before the limiter, the ticket lookup and any other work. They travel on the mailbox protocol
(`crates/proto/proto/mailbox_v1.proto`, ADR 0021 §2.12), whose `ErrorCode` has no `SEALED` value, and ADR 0021 §2.7
("Permission", item 1) requires one answer shape for every reason a ticket is not issued (the limiter, not a
custodian, unknown device or account, revoked key), so that the custodian reveals no more than the one-time prekey
answer. A sealed target is one more reason in that list: the answer is `ERROR_CODE_DENIED`, the same shape as the
others, for `ReserveIntro` and for `PutIntro` alike. No mailbox error code is added; card S3c extends the comment of
`ERROR_CODE_DENIED` in `mailbox_v1.proto` to name the sealed target. The stranger learns that the account is closed
from the directory (`FetchRecord` serves the seal), never from the intro queue. The sealed check is also in the guard
of every `IMMEDIATE` write transaction of the directory database for the account (a write decided outside the lock
must not commit after a concurrent seal: the race pattern of ADR 0014 §2.5 path 1 item 2 and path 2 item 1), with a
test for each store.

**The intro store is a separate file** (`crates/node/src/intro/store.rs` opens its own path; the directory stores live
in `directory.db`), so no transaction spans the seal and the intro queues. The intro paths therefore key their refusal
on the sealed state read from the directory store: `ReserveIntro` checks it before issuing a ticket, and `PutIntro`
checks it again inside its own write transaction, after the ticket check and before the insert. The intro purge (below)
runs after the sealing commit, is idempotent, and is re-run at start-up for every pending intro purge row. A `PutIntro`
that read the open state just before the seal committed could still insert one blob after the purge. To close that
race without waiting for the next run, `PutIntro` **re-reads the sealed state after its own commit**; if the account is
now sealed, it deletes the blob it just inserted (idempotent with the purge) and answers `DENIED`. Every interleaving is
then covered: if the purge runs after the `PutIntro` commit, the purge deletes the blob; if the seal committed before
the re-read, the re-read deletes it. Only a crash between the `PutIntro` commit and its re-read can leave a blob behind;
the purge that any later refused intro request of the account triggers removes it, and in any case it expires with
every unread intro blob after 30 days (ADR 0021 §2.7, "Expiry"). Such a blob is bounded by the tickets issued before
the seal, and the sealed device never reads it.

**A first `IdentityDoc` of a sealed account.** A node that holds the seal refuses it as above. A node that has never
held the account cannot know; that is the residual of 4 (R5), bounded by replication (2.7).

**The purge.** In the sealing transaction (directory database) the node deletes the account's `DeviceList`, its join
and the floor rows of its device keys, its `Profile`, every device bundle and one-time prekey pool, and writes a
pending intro purge row. After that transaction commits, the node deletes every intro queue of the account's devices
(ADR 0021 §2.7) from the intro store and then deletes the pending row; a crash in between leaves the row, and the
start-up run finishes the purge. It keeps exactly two things: the latest `IdentityDoc` bytes, frozen (never updated
again), and the seal bytes. The `IdentityDoc` is kept so that the seal can be verified by any peer this node replicates it to (2.7); a
seal reaches a node only with its account's `IdentityDoc` or when the node already holds it (2.7 path 4). This is deletion by the account's own signed decision,
not deletion to make room, so the rule of spec §4.5 ("nothing is ever deleted silently") is not touched. The floors
are no longer needed: every write of the account is refused before any floor is read.

**Storage per `AccountId`.** After the purge an account costs one `IdentityDoc` (at most about 23 KB, ADR 0014 §2.8;
5 414 bytes with one network id, ADR 0011 §2.6 "Size") and one seal (3 412 bytes): less than the open account
(below 1 MiB at the caps). A sealed account still counts against `max_identities` and the per-network quota, because it
is still stored. No new configuration value is needed.

**How long the seal is kept.** As long as the node keeps anything of the account, and **past an owner's removal of the
account**: removing a sealed account keeps the `IdentityDoc` and the seal as a tombstone, unless the node owner
explicitly purges tombstones, which the administration UI must state reopens that node to a re-introduction of the
account by a seed holder (R7). This is the same reasoning as "a floor lives as long as the account on the node" (ADR
0014 §2.9): a dropped seal is a revival hole.

**Fetch answers.** `FetchRecord` of any kind for a sealed account answers a `FetchRecordResponse` whose `seal` field
holds the seal bytes; for `RECORD_KIND_IDENTITY_DOC` its `record` field also holds the frozen `IdentityDoc`, so that a
client that never held the account can verify the seal; for the other kinds `record` is empty. `FetchBundle` for a
sealed account answers `SEALED` (the bundle response cap of 4 352 bytes does not hold a seal); the client then fetches
the `IdentityDoc` to get the proof. The response cap of 65 536 bytes holds an `IdentityDoc` and a seal together; card
S2 pins it with a compile-time assertion that the largest `IdentityDoc` (ADR 0014 §2.8), the seal and the response's
protobuf framing add up to at most 65 536 bytes.

**A `SEALED` answer is never a proof.** A client never treats an account as sealed because of an error code or an empty
answer: a lying node could otherwise end any account for that client. The client acts only on seal bytes that verify
under the account's keys (2.6). A `SEALED` code without a verifiable seal is handled as a node that refused to serve:
the client asks another node.

**Handle entries.** A `HandleEntry` is verified with the key it carries and lives at index keys that usually sit on
other nodes than the account's records (spec §3.6.4), so handle-index nodes are not made seal-aware in general. A node
that does hold both a seal and handle entries of the account (always the case in full-replication mode, spec §4.4)
drops those entries and refuses new ones for that account, by the `account_id` computed from the entry before any
signature. Elsewhere a handle of a sealed account can still be published by a seed holder; it resolves to an account
that every seal-aware client refuses (2.6).

**Mailboxes.** A node cannot apply the seal to mailboxes: by design a mailbox key and id name no device or account
(ADR 0021 §2.1, spec §4.5). The effect on mailboxes comes from contacts (2.6: they stop writing and rotate their write
keys) and from the owner's client (it stops reading).

**Why a node does not refuse mailbox writes by the sender in the envelope header.** In v1 the envelope header names
the sender's account and device in clear (spec §4.8, correction PS-477), so a node could in principle refuse a `Put`
whose header names a sealed account. It does not, for three reasons. The header is not authenticated to the node (the
write is authorized by the mailbox write proof, not by a sender signature), so a seed holder would simply name another
sender and the refusal would protect nothing. The header disappears with the adapted sealed sender of milestone M4 (card PS-1081; spec
§1, decision-log row of 2026-11-08), so the rule would have no future. And the node that holds a mailbox usually holds no row of the sender's account
in k-copies mode, so it would not know the seal anyway. The defence is at the receiver, which refuses the message
(2.6), and in the write-key rotation of the block (2.6 step 4).

**Logs.** The node logs a seal event without the `AccountId` at info level or above (ADR 0014 §2.10 log rule).

### 2.6 Client-side rules

**State.** The contact record (PS-464: the newest `DeviceList` and the revoked-key set) gains a sealed state holding the
seal bytes (3 412 bytes), stored in SQLCipher. It never goes back to open. Deleting a sealed contact keeps the seal in a
tombstone record, so that re-adding the account from a handle, a link or a QR shows it as closed without a fetch. The
same state exists for the user's own accounts.

**Which seals a client keeps (storage bound).** A client keeps a seal only for an account it has local state for: a
contact, a contact tombstone (a deleted sealed contact, above), a pending message request, one of the user's own
accounts, or an account it is looking up right now (a handle, link or QR resolution, or a fetch it started). Any other
seal is dropped **before** its signatures are verified, by a lookup of its `account_id` in those sets. So the stored
seals are bounded by the contacts, tombstones, requests and own accounts the client already has (each seal adds 3 412
bytes plus the `account_id`), never by what a remote party sends; minting accounts and seals does not grow the store.
A pending request is the only set a stranger can grow, and each request already holds a first message of at least
16 KiB (spec §4.5), so its seal adds at most about a fifth to what the request costs, and the seal replaces the
request when the request is closed. Tombstones grow only by the user's own deletions of sealed contacts.

**How long the seal of a closed request is kept.** The seal that closed a message request stays in place of the request
entry (a closed-request tombstone, 3 412 bytes plus the `account_id`, instead of a first message of at least 16 KiB),
so that the same sealed account cannot open a new request on this client. It is kept exactly as long as the request
entry would have been kept, and deleted with it: when the user deletes the request from the list, or when the request
list's retention rule removes the entry. That rule is not a seal decision and no value for it exists in the spec yet;
the card that builds the request list fixes it (follow-up in section 6, S4c). So closed-request seals never outnumber
the request entries the client keeps, which the intro limiter and the intro budget already bound at their source (ADR
0021 §2.7). After a closed-request seal is deleted, a new request from the same sealed account is shown again as a
request and is closed again by the `DeviceList` fetch at accept or reply (R6).

**Accepting a seal.** From any path (a fetch answer, a seal notice in a session, a relay, the first-message records
path), for an account in the sets above, the client verifies the seal under the keys of the account's verified
`IdentityDoc` it holds; for an account it is looking up but does not hold yet, under the `IdentityDoc` delivered with
it, verified by the ADR 0011 §2.6 receiver rules. Then, **in one SQLCipher transaction**, the client:

1. stores the seal and marks the account sealed;
2. deletes every libsignal session under every device address of the account (`device_address(account, key)`, ADR 0011
   §2.6 decision S2) and every pending unbound first message of it;
3. drops the outgoing copies queued for the account's devices;
4. marks the account blocked, which rotates the user's mailbox write key away from it as a block does (spec §4.5, ADR
   0021): the seed holder holds the account-wide grants the sealed account received, and must lose them.

At start-up the client deletes any session of a sealed account it still finds (a crash between the seal and the
deletion leaves nothing usable), as for revoked keys (ADR 0011 §2.6, merge list, point 6.5).

**Seal found in any decrypted frame** (the receiver side of the seal-only exception of 2.4 item 3). A client
that decrypts a frame and finds in it a seal notice or a seal-only first message applies the seal by the rule above,
**whatever happens to the rest of the frame**: on a held session, and also on a session-starting message whose CB1
binding is missing or does not verify, whose device id has no active holder, or whose holder is standby or revoked in
the held list (the cases that ADR 0011 §2.6, merge list, point 6.5 and the decrypt-then-bind steps 3 to 5 refuse). Exactly this, and
nothing else, is taken from such a frame:

1. Only the 3 412 seal bytes are copied out of the borrowed, untrusted plaintext (ADR 0011 §2.6, the plaintext release
   rule), and only when the frame's payload type is a seal notice or a seal-only first message.
2. The seal passes the local-state filter of "Which seals a client keeps" by its `account_id` before any signature, and
   is verified **only under the keys of an `IdentityDoc` the client already holds** for that account, never under
   records carried by the same frame.
3. If it verifies, the client commits the transaction of "Accepting a seal". That transaction is the only store change a
   refused frame can cause: the libsignal state opened on a copy is dropped, no one-time prekey is spent, no message is
   shown or acknowledged, no record of the frame is adopted. If it does not verify, the frame is refused as before.

**Bypass analysis of the seal-only exception.** *Authority:* a seal is self-authenticating and absorbing; whoever
delivers it, and by whatever channel, the receiver checks it under keys it already holds, and its only possible effect
is to end an account that the holder of its key has ended. Relaying a public seal is intended (2.3), so a channel that
carries it adds no authority. *Other content:* the exception admits no other payload in either direction: the sending
core builds seal-only first messages only from the stored seal bytes (2.4), and the receiver takes nothing else from a
frame that fails binding; an ordinary first message without a valid binding is refused exactly as before. *No device
signature:* the seal-only first message carries no CB1 binding, so a revoked device signs nothing with its device key,
and CB1 I2 still holds for every frame that carries a binding. *DoS:* the receiver has already paid the decryption; a
seal for an account without local state is dropped by a lookup; a seal of an already sealed account costs a lookup; a
forged or corrupted seal for a held account costs one `XEdDSA` verification (and one ML-DSA-65 only if `XEdDSA`
passed), and frames reach the client only through mailbox writes that carry a valid write proof or intro blobs within
the intro limiter and budget (ADR 0021), which bound the rate. *Other transports and relays:* a seal reaching the client
by a fetch, a relay or a bridge goes through the same acceptance rule. *Outbound side:* the sealing device's core sends
nothing but the seal on this path, drops the started state after the send and never binds it. *Privacy:* each bundle
fetch for a seal-only first message tells the serving node what any session start tells it (spec §4.8: the requester's
address looks up that account); because the message goes to every device of every contact, the
fetches together expose the old account's contact list to the serving nodes at the moment of the seal, a cost stated and
accepted in 2.4 item 3. *Trigger:* none on the sending side; the sender cannot see which of its own `DeviceList`s a
contact holds, so a condition on its own standing would let a thief that revokes only inside first-message records
choose who learns the seal. *Residual:* a contact to which no bundle can be fetched (none served, or the contact has no
active device in the list the sealing device holds) and whose session with the sealing device is gone learns the seal
only by path 4 of 2.7, at its next fetch of the account's records (R1).

**Refusals after the commit.** Every message claiming the sealed account is refused before it is shown: on an existing
session there is none left; a session-starting message is refused at decrypt-then-bind (spec §4.5) by a lookup of the
claimed `AccountId` in the sealed set, **before** the embedded records are verified, so the thief's first message with
fresh, validly signed records is refused for no signature work. Sending to the account is refused by the core.
Every record of the account from any path is refused before its signatures are checked.

**A batch of messages.** When the client fetches a batch from a mailbox and one of its messages is a seal notice, it
applies the seal before it hands out any other message of that account in the batch. A message of a sealed account
read later from the mailbox is refused even if it was stored before the seal: there is no trusted time to say otherwise.
This also refuses a last "my new account is …" message from the owner sent before sealing; that is intended, because
the thief can send the same message (2.3).

**Every answer counts.** A fetch that asks several nodes passes every answer on (ADR 0011 §2.6, merge list, point 6.1); one answer
with a valid seal seals the account, whatever the others say.

**Strangers.** A session-starting message from an account the user does not hold is verified from its embedded records
with no node lookup (spec §4.5, the user's privacy decision for first messages). The receiver cannot know of a seal it
never received, so such a message can appear as a message request. Before the user accepts it or replies, the client
already fetches the sender's `DeviceList` once (CB1, spec §4.5); that fetch returns the seal if the node holds it, and
the request is then closed. A fetch at receive time would add a privacy cost the user rejected, so it is not proposed
(question Q7).

**The user's own account.** A device that receives a valid seal of its own account (from another of the user's
devices, or from a thief), by any path, commits the same transaction for its own sessions and keeps the seal bytes.
**Before it stops, it re-publishes the seal at once, without user action**: by paths 1, 2 and 6 of 2.7 to
every network its account's `IdentityDoc` lists, to its owned nodes and to the governance of every private network
where the account is an administrator, and to its contacts by the seal notices of 2.4 item 2 and the seal-only first
messages of 2.4 item 3, the latter to every active device of every contact, as for the sealing device
and under the same order, pace and retry (2.4 item 3). These are exactly
the operations allowed after a seal (2.4), and they need no new signature. Without this rule a seed holder could deliver
a seal only to the owner's devices (a session-starting message from its own listed device, the intro queue, or its own
node answering the owner's fetch): the owner's devices would stop, nobody else would learn it, and the thief would keep
the account toward everyone, which before the seal needed a public revocation that contacts see. Then the device stops
all other operations of the account (2.4) and shows a full-screen notice: the account was closed with its key, and **if
the user did not close it, someone else holds the recovery seed**; it links to the guidance screen SE-01. This turns a
thief's seal into a detection. The re-publication is resumed at start-up until each path is done (confirmation as in
2.7; a seal-only first message counts as done per contact device once its write was accepted, and is never sent again,
2.4 item 3). Its key deletion waits for its own seal-only queue by default, and the notice offers "delete now"
(2.9, "Deletion and the seal-only queue"). A device in the closing state that did not sign the seal itself keeps, in addition, only the replacement
signature of 2.4 (pending Q3(b)).

**Order of path 6 and the closing state's replacement**. Path 6 brings the seal to the
witnesses, and the witnesses have no exemption (ADR 0024 §2.9): a replacement of `A` that is not justified when the
seal reaches them gets no honest vote. A seed holder that seals and delivers the seal only to the owner's devices
therefore uses this rule to stop the handover, if the device runs path 6 first. So, **pending Q3(b)**: in a network
where `A` is the only administrator and the closing state's handover is not yet final, a closing-state device that
receives a seal it did not sign first signs and delivers its replacement of `A` (2.4), runs path 6 for that network
only once the replacement is justified (the device sees the witnesses' votes in the log it syncs) or when the user
chooses on the checklist to deliver the seal now and accept the freeze. For the same window it also holds the paths
that would bring the seal to that network's member nodes by another door, because a member node offers every seal it
stores to its governance intake (2.7 path 6 step 2): path 1 to the nodes of that network's swarm (when the account's
`IdentityDoc` lists it) and path 2 to owned nodes that are members of it. It runs every other path, path 1 and path 2
toward every other network and node, and path 6 for every other network, at once. A bridge copy (path 5) can still
bring the seal into that network's swarm from another network, and nothing on this device can stop that; the hold
narrows the window, it does not close it. Until then the seed holder keeps S5 in that network, which it held anyway before it
sealed, and it can still deliver its own seal to the witnesses itself; the exemption helps only against a seal that the
seed holder does not publish. Without Q3(b), or after a seal this device signed, path 6 runs first everywhere, because
the device signs no replacement after the seal (2.4).

**Restore and link**. A device restored from the seed, and a newly linked device, check their own
records first and refuse to activate a sealed account. They re-publish the seal they found by paths 1, 2 and 6, as
any device that receives its own account's seal: both hold the seed (linking transfers it, spec §3.2) and read the
account state with the seed-derived key (as `seal_from_seed` does, 2.4) to find the networks, the networks where the
account is an administrator and the owned nodes. Neither holds sessions with
contacts, so neither sends seal notices; contacts learn the seal from the other paths (card PS-537).

**Own records on every connection** (spec §4.7 step 1). When a device compares its own records with a node's,
it reads the `seal` field of the `FetchRecordResponse` (2.5) as well as the versions: a seal there is accepted by the
rule above. Otherwise a seal that reached only the nodes would stay unseen by the owner's running devices until some
other fetch.

**What contacts see.** The safety number does not change (the identity key is the same). In each conversation with the
account, one system notice says that the account was closed by someone who holds its key, that its messages are no
longer accepted, and that any account claiming to be the same person must be verified in person before it is trusted.
The notice never suggests a replacement account. The wording belongs to the UX card.

### 2.7 Propagation

**Priority.** A seal is the highest-priority publication of spec §4.7 step 3: the sealing client publishes it before
anything else, and the UI shows it in red until it is confirmed ("closed in 2 of 3 networks").

**Paths, in order.**

1. **To every swarm key of the account, in every network of its `IdentityDoc`.** The account's rows sit at different
   DHT positions (ADR 0014 §2.3: one key each for `IdentityDoc`, `DeviceList` and `Profile`, one per device id for the
   bundle and its pool), and every node that stores a `DeviceList`, `Profile`, bundle or prekey pool also stores the
   `IdentityDoc` (ADR 0014 §2.4 refuses those writes without it), so each of them can verify a seal. In full-replication
   mode one node per network suffices. In k-copies mode the sealing client first fetches the account's `DeviceList` from
   each network and joins it with the one it holds, then sends the seal, with the frozen `IdentityDoc`, to the nodes
   responsible for each of: the `IdentityDoc` key, the `DeviceList` key, the `Profile` key, the bundle key of every
   device id in that join (active or revoked), and every intro custodian it knows (the nodes its own devices published
   prekey batches to, ADR 0021 §2.7). **It counts a network confirmed only by a read-back**: after a node
   answered "applied" for every key, the client fetches the account's `IdentityDoc` from a responsible node of the
   `IdentityDoc` key chosen at random **other than the node whose "applied" answer it counted for that key** (the
   client publishes to every responsible node, so such a node exists whenever the key has two or more), and counts the
   network confirmed only when that answer carries a seal that verifies. Where the key has only one responsible node
   (a one-node network), that node's "applied" answer confirms the network (in full-replication mode the read-back
   asks any other node of the network, where one exists): no second node exists to ask, and that
   node is the whole network. One lying node that answers "applied" and stores nothing therefore cannot make the
   client report a network with two or more nodes as closed, and so cannot make the closing state delete the keys
   early (2.9). The client also re-publishes
   the stored seal by this path at each later start while it keeps the seal bytes (2.9), on a connection of its own
   (spec §4.7 step 1; ADR 0021 §2.13).
   Rows at keys the client cannot see (a device id a seed holder published only to some nodes, a custodian of another
   device) are reached by the swarm invariant of path 4.
2. **To every node the account owns** (2.8), directly, by the node addresses the account state holds. The node
   verifies the seal under the owner keys pinned at the claim and keeps it in its ownership store (2.5 step 3). A node
   that does not hold the account in its directory store answers `UNKNOWN_ACCOUNT` (the owner exception answers like
   an unknown account, 2.5 step 3), so an owned node is never counted as confirmed: the closing checklist shows it as
   "seal sent; reclaim from the host" (ADR 0023 §2.1), and the reclaim, not the seal, is what installs the new owner.
3. **To every contact, inside the end-to-end encrypted sessions**, as a seal notice: a session frame that carries only
   the seal bytes. It waits in the contact's delivery mailbox (no time-based expiry, spec §4.5) until the contact reads
   it, so it reaches contacts that are offline today. A seed holder cannot remove it: only the mailbox's reader confirms
   blobs. If the write key was rotated away, the notice goes through the intro queue's fallback (ADR 0021 §2.7). In
   addition, and always, a seal-only first message goes to each active device of every contact, and the contact applies
   the seal it finds in any decrypted frame (2.6): the sealing device cannot tell whether a contact still holds its
   session, because a thief can revoke the owner's devices inside first-message records that no node sees (2.4 item 3).
   These
   are items 2 and 3 of the operations allowed after a seal (2.4). The notice is a payload type of the versioned message
   envelope (spec §8 seam 1, PS-313). Seal notices travel on connections separate from any request of another account
   the device holds (2.9).
4. **Replication and the swarm invariant** (spec §4.4). A seal reaches a node only together with its account's
   `IdentityDoc`, or when the node already holds that `IdentityDoc` (then the seal body alone is sent). **Requirement on S8a (card PS-821; ADR 0014 O7): any node that stores any row of an account (`IdentityDoc`,
   `DeviceList`, `Profile`, bundle, prekey pool, intro queue) holds the account's seal if one exists anywhere in the
   swarm it can reach.** Reconciliation is per key in ADR 0014 O7; for seals it crosses keys, but only along the fixed
   pattern below, so that one seal costs a bounded number of messages and never a fan-out from every holder to every
   key. A "send only if mine is newer" rule must not drop a seal, because a seal is newer than every version.

   - **Announcement before body.** A node offers a seal by a 32-byte announcement: the `account_id`. The receiver
     answers "want" only if it stores a row of that account and no seal of it, and "not needed" otherwise; nothing more
     is sent then. On "want" the sender sends the seal bytes (3 412). The receiver already holds the account's
     `IdentityDoc` (every row needs it, ADR 0014 §2.4) and verifies the seal under it (2.5); a node that newly becomes
     responsible for the `IdentityDoc` key receives the frozen `IdentityDoc` with the seal, as the replication of that
     key sends it anyway. A receiver asks one announcer at a time for the body and stops at the first valid seal.
   - **Who announces to whom, once, when a node first stores a seal.** (a) **Within a key:** for each key of the account
     the node is responsible for, to the other responsible nodes of that key (the ordinary re-replication of spec §4.4).
     (b) **Up:** to the responsible nodes of the account's `IdentityDoc` key. (c) **Down, from two positions only:** a
     node responsible for the `IdentityDoc` key announces to the responsible nodes of the `DeviceList` and `Profile`
     keys; a node responsible for the `DeviceList` key announces to the responsible nodes of the bundle key of every
     device id in **its own join** (active or revoked). The purge (2.5) deletes the join, so the sealing transaction
     first copies those device ids into a pending-announcement row, which is deleted when the announcements are done; a
     row left by a crash is finished at start-up, like the pending intro purge. No other node announces across keys, and no node computes the
     bundle key of a device id that is not in its own join: bundle-key nodes always hold the join that authorized their
     bundles (ADR 0014 §2.4), so the device ids that matter are the ones some join holds.
   - **Pull, for rows the pattern cannot see.** A bundle key whose device id is in no `DeviceList`-key node's join (a seed
     holder published that list only to the bundle-key node), a `DeviceList` or `Profile` copy held outside the
     responsible set, and a custodian's prekey pool and intro queues (never replicated, ADR 0021 §2.7) are covered by a
     pull: every node that stores a row of an account at a key other than the `IdentityDoc` key, custodians included,
     asks the responsible nodes of the account's `IdentityDoc` key for a seal on its **first write of the account** and
     again at the reconciliation cadence that PS-904 fixes (the spec has no value for it yet; the producer must set it before PS-904 goes Ready), batched per neighbourhood. A pull entry is the same 32 bytes;
     the answer is the seal or "none". **The nodes responsible for the `IdentityDoc` key pull too**: each
     asks another responsible node of the same key at the same cadence, so a node of that key that lost its rows
     without a membership change (a backup restore, an explicit tombstone purge, R7) gets the seal back, instead of
     answering "none" to every pull for ever. **Every pull asks one node chosen at random, per period, among the
     responsible nodes of the `IdentityDoc` key** (other than itself), so one node of that key that lost the seal, or
     withholds it, cannot answer every pull. This is a steady cost of every held account, sealed or not: at most one
     32-byte entry per held account per cadence period, bounded by the accounts the node stores (its quota). An archive
     node (spec §4.4) gets seals by the same mechanism that gives it every other object.
   - **Membership changes.** When the responsible set of one key changes, the seal moves with the account's rows at that
     key as part of the ordinary re-replication of that key (spec §4.4): it is offered only to the nodes newly
     responsible for that key, never to the other keys of the account, and no other announcement trigger exists (the
     pulls above run at their cadence regardless). After the purge the
     rows at every key of a sealed account are only the frozen `IdentityDoc` and the seal, so a sealed account
     re-replicates fewer bytes than the open account it replaced. In full-replication mode the seal is one object of the
     inventory reconciliation of spec §4.4, fetched once by each node that lacks it.

   **Per-seal message bound.** With `k` copies per key (default 8, spec §4.4), `D` device ids in the joins (1 to 127, ADR
   0014 §2.2), `B ≤ D` of them with a stored bundle, and `C` custodians:

   | When | Announcements (32 bytes each) | Seal bodies (3 412 bytes each) | DHT lookups |
   |---|---|---|---|
   | First storage, over the whole swarm | (a) `(3 + B)·k·(k − 1)` + (b) `((3 + B)·k + C)·k` + (c) `(2 + D)·k²`, so at most `3·(3 + D)·k² + C·k` | at most one per node that stores a row and did not get the seal from the client: `(3 + B)·k + C` | at most `(3 + B)·k + C + (2 + D)·k` |
   | Each change of one key's responsible set | at most `k − 1` per newly responsible node | one per newly responsible node | none beyond the re-replication |
   | Full-replication mode (`N` nodes, below `1.25·T`, default 20) | inside the inventory reconciliation | at most `N − 1` | none |

   Only nodes that store a row hold the seal and announce; responsible nodes of a bundle key with no bundle answer "not
   needed" and stay silent. Numbers: with `k = 8` and `D = B = 3`, a seal costs at most 1 152 announcements plus 8 per
   custodian (about 37 KB), 48 bodies plus one per custodian (about 164 KB) and 88 lookups plus one per custodian, once.
   At the maximum `D = B = 127`: at most 24 960 announcements plus 8 per custodian (about 0.8 MB) and 1 040 bodies plus
   one per custodian (about 3.5 MB), once.

   **An attacker who mints and seals accounts** pays per account an admission (the registration switch, `max_identities`
   and the per-network quota, which a sealed account keeps counting against, 2.5), an `IdentityDoc`, a `DeviceList` and a
   seal publication, about 13 KB at `D = 3`, for about 200 KB of swarm traffic once. At small `D`, or when the bundles
   exist, that is the same order as the `k`-fold replication that the rows it published already cost (`(3 + B)·k`
   copies). **For a large `D` with `B = 0` it is not the same order**: the down announcements (c) go to the responsible
   nodes of the bundle key of every device id in a `DeviceList`-key node's join, whether or not a bundle exists there
   (the receiver only answers "not needed"), so one `DeviceList` of `D` entries costs `(2 + D)·k` lookups and
   `(2 + D)·k²` announcements whatever `B` is. At `D = 127` that is about 1 030 lookups and about 8 300 announcements
   (about 265 KB) from one 127-entry `DeviceList`, against the `3·k = 24` row copies that an attacker with no bundles
   stored. Seal bodies still need stored bundles (at most one per node that stores a row), each a signed write that the
   per-account caps bound (ADR 0014 §2.8). The cost is an amplification, bounded and paid once per admitted account: a
   node announces only when it first stores a seal, so the total is at most the admitted accounts times the bound of
   the table above, and the admission, the quota and the `DeviceList` cap limit the accounts and `D`. Churn adds nothing
   beyond the ordinary re-replication of the remaining rows. Announcements, "want" answers and pulls are charged to the
   per-connection bucket of ADR 0014 §2.1 (criterion of S8a, section 6), and S8a may cut the term to one designated
   down-announcer per target key, or to a pull for bundle keys only.

   PS-821 (S8a) implements this pattern (or one with an equal or lower bound, stated as a formula) and ships two tests: the
   invariant (a node at a bundle key and a custodian that never received the seal from the client hold it after
   reconciliation) and the bound (one seal in a swarm with `k = 8` and `D = 3` sends at most `3·(3 + D)·k² + C·k`
   announcements and at most one body per node that stores a row; a change of one key's responsible set sends nothing
   at any other key of the account).
5. **Bridge nodes** (spec §4.7 step 2). A bridge that holds a seal copies it, with the frozen `IdentityDoc`, to every
   other network of the bridge in which it holds any record of the account, with priority. A private network that
   disabled its bridges gets no copy (question Q4: this ADR keeps the network's policy). Bridges never send seals as
   governance messages into another network: governance delivery is path 6, inside each network. A member node of a
   network that stores a bridged copy in its own directory store offers it to its own network's governance intake, like
   any seal it stores (path 6 step 2).
6. **To the governance of every private network where the account is an administrator** (ADR 0011 §2.7 S1
   and S4; ADR 0024 §2.9). A seal enters governance only as a side entry, the seal bytes themselves: there is no
   wrapper, no appender and no governance entry to write (2.8). Delivery has four steps, none of which needs a user
   action after the sealing confirmation:
   1. **The sealing client hands the seal to a member node of each such network**: its gateway node there (usually
      an owned member node, which path 2 reaches anyway), on the network's gated control plane; when the gateway does
      not answer, another member node by the route of the read-back below. The list of networks
      comes from the account state (2.4, `seal_from_seed` step 3). A device that received its own account's seal does
      the same (2.6).
   2. **Member nodes relay it.** A member node checks it by ADR 0011 §2.7 S1 (size, canonical form, the account is one
      whose seal a node keeps under ADR 0024 §2.9 ("Seal keeping") and has no seal kept yet, then both signatures under
      the keys the log pinned for that account), keeps it (pending or held for the witnesses, ADR 0024 §2.9), and relays
      a newly verified kept seal to its member peers, at most one per account (ADR 0024 §2.9). So it reaches the
      witnesses and every member node by the gossip that carries votes. **A member node also offers to that intake every
      seal it stores by another path** (its directory store, path 1; a bridge copy, path 5; its ownership store, path
      2) whose account is one whose seal a node keeps in that network (ADR 0024 §2.9, "Seal keeping"; defence in
      depth). The intake is the same S1
      check, cheapest first, so it adds one lookup per stored seal and opens no new authority (a relayed public seal adds
      none, 2.3). It does not replace path 6: an account's `IdentityDoc` need not list the private networks it
      administers, and the client never counts this intake as delivery. The node offers a stored seal when it stores
      it, and again when the log adds that account as an administrator (a seal stored earlier was dropped by S1 then);
      a seal whose signatures failed S1 is not offered again. Card S6 (PS-042) builds it; ADR 0011 §2.7
      ("Custom-construction checklist", bypass row) names it.
   3. **Administrators' clients fold it in without user action.** An administrator's client receives pending seals from
      its gateway node with the governance updates it already receives there (the proposals it is asked to approve, and
      the sync before every vote, ADR 0011 §2.7 R4). Only pending seals, because only they can be listed: a checkpoint
      lists only seals of administrators of its epoch's state (ADR 0011 §2.7 V5), and a seal held for the witnesses is
      of an account that is not one after the provisional head (ADR 0024 §2.9). On a valid pending seal it lists the
      seal in its open proposal by a new version (R2), or, when no proposal is open at its head, proposes a checkpoint
      operation and approves it automatically (S4). The threshold is counted after the checkpoint, so in a network of
      `A` (sealed) and `B`, `B` alone folds the seal in. The seal is folded when a spine entry that lists it (checkpoint
      item kind `0x02`) is final under ADR 0024 §2.5.
   4. **When no administrator other than sealed ones remains**, nothing folds it: the seal stays pending at every member
      node for ever (held for the witnesses instead only while the provisional head follows a replacement of the account
      that is not justified, ADR 0024 §2.9 and test W6 c), the provisional administrator set is empty, and governance is
      frozen (2.8).

   **Read-back from a second member node**. The client asks a member node **other than the node it
   handed the seal to**, chosen at random among the members of the governance log it already holds (a witness of the
   counted set where one other than that node exists, ADR 0024 §2.3), for the seal it keeps of the account (a 32-byte
   request by `account_id`; the answer is that seal, 3 412 bytes, or "none"), **pending or held for the witnesses** (ADR
   0024 §2.9, "Seal keeping"), and counts the answer only when it carries the account's seal bytes and they verify under
   the account's keys. Keying the request by the account bounds the answer to one seal whatever the size of the keeping
   set, which grows while finality stalls (ADR 0024 §2.9, "Cost and bounds"). Sent by the sealing client or by a device
   of the sealed account, the request tells the node nothing the hand-over of the seal does not; the same request sent
   by another administrator's client under the relief from R3 tells it more ("Second use of the seal query", below).
   **Both kinds count**, because the client cannot tell which one a node holds and
   both mean that the network keeps the seal: whether a kept seal is pending or held depends only on the node's
   provisional head, which moves on head messages alone (ADR 0024 P8) and which the client cannot verify; both are
   dropped only when the account leaves the keeping set (ADR 0024 §2.9), both are relayed as a newly verified kept seal,
   and a witness applies H4 c and H10 a to both. A held seal is therefore the same evidence of delivery as a pending
   one, never a seal that a node drops where a pending one would stay. Counting only pending seals would see none at
   every member node whose provisional head follows a replacement of the account that is not justified (ADR 0024 test W6
   c), although that node keeps the seal: each such read-back would fail and cost a hand-over of 3 412 bytes and a
   further read-back, at each node asked and at each start, for as long as the node asked still heads for the
   replacement; while every member node heads for it, every read-back fails, until it loses the provisional head at some
   node or becomes final ("lost" or "no longer an administrator", below). A "yes", an error code or an empty answer
   never counts. **When the answer carries no seal, the client hands the seal to that node on the same authenticated
   connection** (its S1 intake) and reads back from another member node chosen the same way, so a gateway that answers
   "held" and withholds the seal cannot keep it from the network: every read-back node becomes a second entry point. The
   member list comes from the log the client holds, which a gateway's answer never lowers (an older prefix served by a
   gateway does not replace a newer state the client already has). Where that log shows that the network has no member
   node other than the one the client handed the seal to, that node's answer is the read-back: it is the whole network.
   **A network with no other member node counts only on a governance log the device held before the seal, never on one a
   gateway served afterwards** (before it sealed, or before it received the seal): a device with no such log (one that
   sealed with `seal_from_seed`, a restored or a newly linked device, 2.6) gets its member list from the gateway, which
   can serve a genuine but old prefix (at genesis the creator's node is the only member), so it reads back from a member
   node whose address comes from the account state or from the user, and until it can, the network stays at most
   "delivered". Every other place in this ADR that names this exception refers to this sentence. The connection is
   authenticated to the chosen node's `PeerId`, so a gateway that only relays it cannot answer in its place. **How the
   client reaches that node** (an address from the account state, from the log or from the user by a link or a QR code;
   or a circuit relayed by its gateway) is fixed by card PS-540; until the client can reach one, the network stays
   "delivered, not read back", which is not done.

   **Second use of the seal query: the relief from R3** (ADR 0024 §2.11). The same
   request, by `account_id` and with the same answer, is also sent by the client of another administrator, one that
   never held or handed over the seal. Its trigger is a complete entry that this client approved at its head height and
   that is neither the provisional head nor justified to its knowledge: the client asks for the seal of each
   administrator that the entry needs, to learn whether the relief frees its vote, counts only an answer that passes S1
   (canonical form, then both signatures under the pinned keys), asks the next member node on every other answer (also
   seal bytes that fail S1), asks each member node at most once per needed administrator and per change of its
   provisional head, and hands the seal to its gateway node before it signs the moved approval. The trigger, the
   conditions and where the freed vote may go are stated only in ADR 0024 §2.11. A member node answers the request from
   any asker on the authenticated connection; nothing in this path restricts it to the sealed account's devices.

   - **Cost and DoS bound.** At the node asked, each request costs what a read-back costs: one lookup by `account_id`
     and an answer of at most one seal (3 412 bytes), charged to the per-connection bucket of ADR 0014 §2.1, so a client
     that asks often, honest or not, costs a node no more than any other request on that connection. The hand-over
     before the moved approval is an S1 intake (step 2), dropped by a lookup before any signature work where the gateway
     already keeps the seal. On the client, ADR 0024 §2.11 ("How the client learns the seal") runs one
     round per needed administrator: its gateway node first, then the other member nodes of the governance log it holds
     (a finite list, never lowered by a gateway's answer, as for the read-back), each asked at most once per needed
     administrator and per change of the client's provisional head (or per start of the client), ending at the first
     answer that passes S1. Every answer that does not pass S1 leads to the next member node: "none", seal bytes that
     fail S1 at any step, a "yes", an error code, an empty answer or a closed connection, so a gateway that answers with
     seal bytes that do not verify costs the client one request, not the relief. The client need not wait for an earlier
     answer before it asks the next node (no timer, ADR 0024 P6), never asks a node again while its earlier request for
     that administrator is unanswered there, and once every member node has been asked it asks nothing more until its
     provisional head changes or it starts again. The client's worst case, with condition b holding and no member node
     answering with a valid seal (stale or held-back heads, ADR 0024 R-W6), is therefore needed administrators x member
     nodes requests per change of its provisional head or per start: the needed administrators are at most those of the
     entry's epoch state, and the member nodes are those of the log it holds. Its provisional head changes only on a
     head message (ADR 0024 P8); ADR 0024 §2.16 bounds the delivery of head messages (one verification per new counter,
     per-link coalescing, the per-connection rate of spec §4.5) but not how fast a witness signs new counters. So two
     bounds hold: a concurrency bound, at most needed administrators x member nodes requests in flight, and a rate bound
     at each node asked, its per-connection bucket (ADR 0014 §2.1). The spec gives neither count a number; ADR 0024
     §2.11 states the bounds and their sources.
   - **What the query reveals.** The accounts asked are administrators of an epoch state in the log that every member
     node holds, and the seal is a public record (its bytes are `account_id` and two signatures, 2.1, and it carries no
     key, 2.1, "The public keys" row; re-publishing it needs no secret, 2.9), so the answer gives the asker nothing
     secret and the request gives the node no authority. A seal or "none" tells the asker only whether that node keeps a
     seal of that account, which is state of the network's members: for an account outside the keeping set (ADR 0024
     §2.9, "Seal keeping"), computed from the log, the answer is always "none". To an asker that holds the log, as an
     administrator's client does, the answer adds nothing about who administers the network; to any other asker that can
     reach a member node, the second use exposes nothing that the read-back above does not already expose. A node that
     answers "none" while it keeps the seal, or answers with bytes that fail S1, only delays the relief; it cannot fake
     one, because the client counts only a seal that verifies under the pinned keys, and the fallback to the next member
     node is the remedy. What the node asked learns is that the peer on that connection is probably the client of an
     administrator that approved an entry needing that account (approvals are signed and public in the log) and holds no
     verified copy of the seal yet. The only new fact is the link between that connection and an administrator account.
     The gateway already holds that link (the check before voting, ADR 0011 §2.7 R4); each fallback after an answer that
     fails S1 extends it to one more member node, so in the worst case to every member node of the log the client holds,
     once per needed administrator and per change of its provisional head (the same set as the cost bound above), as the
     read-back above already does for a device of the sealed account. How far a node can tie the connection to a network
     address depends on the route of card PS-540 (an address from the account state, the log or the user, or a circuit
     relayed by the gateway), which has to serve this use as well as the read-back (follow-up recorded on card PS-860).

   **Confirmation.** The closing checklist (2.9) shows, per network:

   - "not reached": no member node answered; the client asks for a node address.
   - "delivered": a member node answered that it keeps the seal, pending or held for the witnesses (ADR 0024 §2.9;
     both count, for the reason given at the read-back above), and none of the states below holds yet; it reads
     "delivered, not read back" until the read-back above succeeds. Not done.
   - "folded": a final spine entry lists the seal (S3). Done.
   - "frozen": the provisional administrator set after the provisional head, with every pending seal applied, is empty,
     **and** the read-back above succeeded. Done. Only pending seals are applied because a seal held for the witnesses
     changes nothing in that set: its account is not an administrator after the provisional head (ADR 0024 §2.9). While
     the provisional head follows a replacement of the account that is not justified (ADR 0024 test W6 c), that set
     holds the replacement's new administrator, so the network shows "delivered", also after a successful read-back,
     until the replacement loses the provisional head ("frozen") or becomes final ("no longer an administrator" or
     "lost", below). In a network where the account is the only administrator the client
     holds its own seal, so the administrator set looks empty at once; without the read-back that would count a
     network as frozen whose witnesses never received the seal, and the seed holder would keep S5 there for good while
     the user believes it is frozen and the keys are deleted. So "frozen" is never shown before the read-back.
   - "no longer an administrator": a final spine entry removed the account, and either the device's own local record
     of approvals (ADR 0011 §2.7 R4) holds `A`'s approval of it, or the entry met its threshold without `A`'s approval
     (the other administrators removed or replaced `A` by their majority). The checklist names the entry and, where it
     replaced `A` by the user's new account `A′`, says so. Done.
   - "lost": a final spine entry removed the account, the entry needed `A`'s approval (counted without it, it falls
     below its threshold) and the device's local record does not hold that approval: someone else signed as `A`, for
     example a seed holder's "replace `A` by `T`" in a network where `A` was the only administrator.
     It shows which entry did it, says that the network is now administered by someone else, and links to the
     guidance screen SE-01; the keys are of no further use there, so it does not hold back the deletion, but it is never
     shown as done. The record is this device's only, so an approval the user gave as `A` on another of the old
     account's devices also shows as "lost"; this fails safe, and the copy says "approved as your old account, but not
     on this device" rather than asserting theft.

   The client computes "folded", "frozen", "no longer an administrator" and "lost" itself from the governance log and
   the finality certificates it syncs, never from a gateway's answer, and reads "delivered" and "frozen" back as above,
   so one lying or crashed gateway cannot make a network look done. **The client re-delivers at each start until the
   network shows "folded", "no longer an administrator" or "lost"**, also while it shows "frozen" and after the deletion
   of 2.9, as long as it keeps the seal bytes and reaches a member node of the network. Each start hands the seal to
   the gateway **and to one member node chosen at random from the log the client holds** (a witness where possible),
   over a connection authenticated to that node's `PeerId`: about two 3 412-byte messages per network per start, which
   a node that already holds the seal drops by a lookup (S1). The random member is what reaches the witnesses when the
   gateway crashed or answers but withholds the seal; re-delivery to the gateway alone would not.

   **What the seed holder can still do until then**, step by step, in one network (ADR 0011 §2.7 S2, S3, S5; ADR 0024
   §2.9):

   | Until | The seed holder, signing as `A`, can still |
   |---|---|
   | The seal reaches the first member node of the network | Everything `A` could do before: approve admissions (threshold 1 by default, spec §4.6) and approve spine entries, which count |
   | The seal reaches a node | At that node, `A`'s approvals of the open epoch's admissions count for nothing (S2): an admission that falls below its threshold without `A` is void there, whichever arrived first. Spine entries that need `A` and omit the seal are still valid (S5) |
   | The seal reaches the witnesses | A witness that holds it does not vote for an entry above its source that needs `A` and omits the seal (ADR 0024 §2.9). Such an entry loses the provisional head and never becomes final, whoever signed it: an honest entry approved with `A`'s key before the seal (an expulsion of the seed holder's node) dies too (R19). An entry that the witnesses justified before stands and becomes final (ADR 0024 P2). This holds also when the provisional head already follows an unjustified replacement of `A`: every node keeps `A`'s seal (ADR 0024 §2.9, "Seal keeping", test W6 c) |
   | A final spine entry lists the seal | Nothing: `A` is not an administrator from that entry on (S3) |

   **Residual (R17).** The window between the seal and its arrival at the witnesses of a network. An entry the witnesses
   justify in that window stands, including the admissions that a final checkpoint lists; in a network with remaining
   administrators they review those admissions and expel by the majority rule (ADR 0023 R4); in a network frozen at zero
   administrators the nodes so admitted stay members for good, because nothing can expel them. The window is shortest
   when path 6 runs first: the seal has the highest priority (above) and the sealing client delivers it to governance in
   the same step as path 1. In a network where the account is the only administrator, handing over first (2.8) avoids
   the window altogether. The other side of the same rule, honest entries that the seal kills, is R19.

**Offline contacts.** Path 3 reaches them when they next read their mailbox; path 4 reaches them on their next fetch of
any record of the account (CB1 replies, verification, adding a contact).

**The residual (R1): a client or a node that never receives the seal keeps trusting the account.** This is inherent:
no verifier can refuse a seal it was never given, exactly as for revocations (ADR 0014 §2.4, ADR 0011 §2.6, merge list, point 6.8).
It covers: a contact the user never had a session with that only ever talks to the seed holder; a contact whose client
never fetches the account's records and whose mailbox notice was never written (the sealing device had no session with
it); networks the user's `IdentityDoc` did not list (a seed holder can introduce the account into a new network,
where nobody holds a seal); nodes that lost their database (the trust-on-first-use gap of ADR 0012 AG6, ADR 0014
§2.9). The seal narrows the thief's reach to these; it does not remove it.

### 2.8 Owned nodes and network administration (criterion 4; PS-525, ADR 0023)

**Owned nodes** (spec §4.6, "Of the node"). Administration actions are signed by the owner's identity. A node that
holds a valid seal of its owner account refuses every administration action signed by that account from the commit of
the seal, logs (without the `AccountId`) that the node has no usable owner, and keeps running with its last
configuration. Ownership is a single node's local decision, so local knowledge of the seal is enough here; no other
node needs to agree. **The claim pins the owner's `IdentityDoc`** (both identity public keys, classical and
post-quantum, PS-040) in the ownership store, because the directory store of the node may not hold the owner's account
(it may serve other networks, or not be responsible for the owner's keys in k-copies mode). The node learns the seal by
path 2 of 2.7, by any publish on the directory protocol (2.5 step 3, the owner exception), or from its own directory
store when it holds the account; it verifies the seal under the pinned keys and keeps it in the ownership store, which
no tombstone purge touches. **The refusal reads both stores**: an administration action of the owner is
refused when the ownership store holds the owner's seal **or** the directory store's sealed set holds the owner's
account, because the two are separate files and a crash between the sealing commit of the directory store and the copy
into the ownership store must not leave the owner usable; the start-up run copies such a seal into the ownership store.
The new owner is installed by the host reclaim of ADR 0023 (a local command prints a single-use code that the new
account redeems), which needs nothing from the old key.

Effect: the seal removes a seed holder's remote control of the user's nodes **before** the user can reach the host,
which PS-525 alone cannot do. A thief who seals leaves the node without a remote owner until the host reclaims it: a
denial of remote administration, never control.

**Network administrators** (spec §4.6, "Of a private network"). Governance validity must be a function of the log alone:
"an operation is valid only if it meets the policy in force at its position in the chain". If each node applied the
seal from its own knowledge to the operations it validates, nodes that have and have not seen it would disagree on which
operations are valid, and the network would split. The governance log is designed in ADR 0011 §2.7 (spine, epochs,
side entries, the seal rules S1 to S5, the order O1 to O5 and the progress rule) and its finality in ADR 0024 (votes of
member nodes with witness status). This subsection states what a seal does there; where it and those two documents
differ, they apply.

**Withdrawn from the first version** (ADR 0011 §2.7, "Consequences for ADR 0022 §2.8"). The first version's
*administrator sealed* chain entry is withdrawn whole: the operation kind, the wrapper (signed bytes
`"pigeon.governance-op.v1" || kind || network_id || previous_entry_hash || seal`), the appender and its node-key
domain, the tip-only append, the re-append, the four sibling rules and the paragraph "What these rules do not claim". Its three claims "no older position", "the sealed administrator cannot outrun it" and
"sibling seals: the one with the lower entry hash stays" were false: an eligible appender undid the last operation that
needed the sealed vote (Exploits A and B below), and the entry hash over randomized signatures could be ground for
free. History in git 79d8b74.

**The rules now** (ADR 0011 §2.7 S1 to S5; ADR 0024 §2.9):

1. **A seal is a side entry** (S1). It is the `AccountSeal` record of 2.1, 3 412 canonical bytes, with no wrapper, no
   position and no appender. Anyone may hand it to a member node (relaying a public record adds no authority, 2.3);
   path 6 of 2.7 is how it gets there. The node drops it before any signature work if the account is not one whose
   seal a node keeps (ADR 0024 §2.9, "Seal keeping") or already has a seal kept; otherwise it verifies both signatures
   under the two keys the log pinned when it added that administrator and keeps it, pending or held for
   the witnesses (ADR 0024 §2.9), at most one per account. Which kept seal it drops, and when, is ADR 0024 §2.9 alone.
   Member nodes relay seals; they never author a governance entry.
2. **It acts in four steps**, at each holder from the moment it receives the seal, with no time and no position (S2,
   S3, S5; ADR 0024 §2.9):
   - At every node that holds it, the sealed key's approvals of the open epoch's admissions count for nothing; an
     admission that falls below its threshold without them is void, in either order of arrival (S2).
   - At every witness that holds it, an entry above the witness's source that needs the sealed key (counted without
     it, the entry falls below its threshold) and omits the seal gets no vote (ADR 0024 §2.6 H4 c and §2.9). Such an
     entry loses the provisional head and does not become final, **whoever signed it**: the witnesses cannot tell an
     approval the owner gave before sealing from one a seed holder gave, so an honest entry that needs the sealed key
     and is not yet justified dies too (R19), and a node it expelled is back in the membership gate set once the entry
     loses the provisional head (ADR 0024 §2.10 G1, G2). An entry the witnesses justified before the seal
     reached them stands: a seal never stops what a quorum has already justified, and never freezes the spine above a
     final entry.
   - Until a spine entry lists it, the sealed key's approval still counts in a spine entry whose checkpoint omits it
     (S5): spine validity never depends on what a node merely holds. S5 is narrowed only through the witnesses (the
     step above), never by node-local validity.
   - From the spine entry whose checkpoint lists it (item kind `0x02`, keyed by the sealed `account_id`), the sealed
     administrator is not an administrator (S3); its approvals count for nothing in that entry and in every later one.
3. **It is folded in without spending a vote** (S4). A proposer lists every valid pending seal it holds (only a
   pending seal can be listed: ADR 0011 §2.7 V5, ADR 0024 §2.9; a seal held for the witnesses cannot); an
   administrator's client refuses to approve a checkpoint that omits a pending seal it holds, a seal of an administrator
   of that checkpoint's epoch state (the epoch-state test decides), so a seal held for the witnesses is no reason to
   refuse a checkpoint whose parent is the client's head (under R1 the only ones it approves), while one on an older
   parent where that account is an administrator is still refused (ADR 0011 §2.7 S4; ADR 0024 §2.9, test W6 f); when
   no proposal is open at
   its head it proposes a checkpoint and approves it automatically, and that automatic approval moves to any operation
   its user approves at that height (ADR 0011 §2.7 R3). The threshold is counted after the checkpoint. **One exemption,
   pending Q3(b):** the closing state's own replacement of its own account may omit that account's seal, because
   retiring the account is what the seal says (ADR 0023 §2.7); otherwise a seed holder that seals first stops the
   handover while it keeps S5 for itself. The exemption changes only what an administrator's client approves; **the
   witness rule has no exemption**, because a witness cannot tell the user's replacement of `A` from the seed holder's
   (both need `A` and omit `A`'s seal). So the exemption helps only while the replacement is justified before the seal
   reaches the witnesses (ADR 0024 §2.9).
4. **Finality is witnessed** (ADR 0024). Between conflicting quorum-signed spine entries (an equivocation, a moved vote
   under ADR 0011 §2.7 R3, or one key held by two parties), the witnesses decide; "final" means final under ADR 0024
   §2.5, and a sibling of a final entry is refused before signature work, however tall its branch. **A seal never
   freezes witnessed finality where an honest administrator can still act** (ADR 0024 test W23): in a network of `A`
   and `B` whose last final entry both approved, `B` alone folds `A`'s seal in with a checkpoint and the witnesses vote
   it final.
5. **The one exception to the majority rule** is the seal side entry: it changes the administrator set with no
   approval, because its authority is the seal (the administrator's own retirement, signed with its key). A checkpoint
   that lists it is an ordinary majority operation. PS-042 criteria 1 ("an operation without quorum is rejected") and 2
   ("strict majority for admin changes") name this one exception, with a test that a no-quorum operation of any other
   kind is still rejected (ADR 0011 §2.7 test 12).
6. **Zero administrators** (ADR 0011 §2.7, "Zero administrators"). When the open epoch's seal set holds every
   administrator, the provisional administrator set is empty: no admission can be valid and no spine entry that lists
   those seals can meet a threshold. The seals stay pending for ever and governance is frozen; members keep working
   (the membership gate keeps the current members). **The freeze binds the seed holder of a sealed key too, once the
   seal has reached the witnesses** (ADR 0024 §2.9, G1-b): its entries that omit the seal get no honest vote. Before
   that it is a race: an entry that the witnesses justify first stands (R17). A seal is never refused because of the
   size of the administrator set it leaves, zero included.
7. **The closing state in governance.** In a network where the old account `A` is the only administrator, its closing
   state (2.9) signs the handover "replace `A` by `A′`" (ADR 0023 §2.5), which the user accepted with option 1 (question
   Q2). In every other network where `A` is an administrator it signs that replacement too (**pending Q3(a)**; until the
   user confirms, only the one-administrator handover is settled). When it votes, it counts only the votes in its own
   local record, ignores every gateway-visible approval by its key that it did not make, and chooses its round as one
   more than the highest round in that record (ADR 0011 §2.7 R4; **pending Q3(c)**); otherwise a seed holder that
   approves a dummy proposal as `A` at every new height stops the closing state from ever voting for its own
   replacement. A vote that the closing state casts at a height where the seed holder voted (pending Q3(c)) is decided
   by the witnesses like any conflict (ADR 0024 §2.11).

**Exploit A and Exploit B: what is refused now, and what is not** (ADR 0011 §2.7,
required tests 1 and 2; ADR 0024 §2.6 H4 c, §2.9):

- **Exploit A** (one administrator, seal without handover, question Q6). Administrator `A` expels the thief's node `N`
  with spine entry `X`, which needs `A` only; then `A`'s owner seals `A`. Under the first version, with no
  administrator left, `N` was a valid appender: it wrapped the public seal at the position before its own expulsion;
  counted without `A`, `X` had no approval left and lost; between the two seal branches the lower entry hash decided,
  and the seed holder ground it. Result on every node: `X` undone, and `N` a member of a network that could never expel
  it. **Refused now, in every order of arrival: displacement.** A seal has no position and no appender, so `N` cannot
  place it beside `X`; a seal never invalidates a spine entry whose checkpoint does not list it (S5, ADR 0011 §2.7
  V2), so `X` stays a valid spine entry at every node; once `X` is final no sibling of it is ever a candidate (ADR 0024
  §2.14); re-signing every approval or minting more seals changes no entry id and no state, because no rule reads a
  signature. **Not refused: a seal that reaches the witnesses before `X` is justified.** `X` needs `A` and omits `A`'s
  seal, so a witness that holds the seal gives it no vote (H4 c); `X` loses the provisional head to its parent, never
  becomes final, and `N` is back in the membership gate set (ADR 0024 §2.10 G1, G2); with zero administrators left,
  nothing can expel `N` again, so `N` is a member of the frozen network for good, which is the outcome of the original
  exploit. It happens in three ways. (1) **The owner seals too early**: right after approving `X`, before `X` is
  justified. Closed by the client: `seal_account` names `X` and asks for an acknowledgement while `X` is not final
  (2.4, "Governance entries in flight"), and the checklist puts the seal after it (2.9 item 5). (2) **The seed holder
  times a seal**: it receives `X` by gossip (or `N` gives it), signs a seal of `A` and floods the witnesses inside the
  window before `X` is justified (a vote needs the acknowledged intent round of ADR 0024 H10, a seal needs one hop).
  (3) **`N` is a witness and withholds** in a network of at most three witnesses: `X` is never justified (ADR 0024
  R-W11), `X` keeps `N` out of the gate set only as the provisional head (P8), and the seed holder can seal at any later
  time to turn `N` into a full member again. Ways 2 and 3 are R19. **After `X` is justified** the seal changes nothing:
  `X` becomes final, the provisional administrator set becomes empty and `N` stays expelled. What the seed holder of
  `A` keeps besides is ADR 0011 §2.7 G1-b: it can sign spine entries that omit the seal (S5), which get no honest vote
  once the seal has reached the witnesses (ADR 0024 §2.9), and a sibling of `X`, which is refused once `X` is final
  (ADR 0024 test W1).
- **Exploit B** (administrators `A`, `B`, `C`; `B` malicious). `A` and `C` expel `N` at `X`; later `A` is sealed. Under
  the first version, `B` wrapped `A`'s seal beside `X`; counted without `A`, `X` had one approval of three and lost, so
  one administrator undid a majority decision. **Refused now, in every order of arrival: displacement.** `B` can only
  hand the seal to nodes; `X` stays a valid spine entry; `B`'s own spine sibling of `X` with a checkpoint that lists the
  seal has one approval of two and is invalid; `B` alone cannot re-admit `N`, or another node of `N`'s owner, because a
  re-admission needs a majority of the eligible administrators (ADR 0011 §2.7 V4). **After `X` is justified**, `X`
  becomes final, `N` stays expelled and the administrator set is `{B, C}` from the checkpoint that lists the seal.
  **Not refused: a seal that reaches the witnesses before `X` is justified**, whether `A`'s owner sealed right after
  approving `X` (closed by the client as in Exploit A, way 1) or `A`'s seed holder timed it (R19): `X`, counted without
  `A`, has one approval of three, so it gets no honest vote and dies; the expulsion must be proposed again with the
  seal listed, under the administrators `{B, C}`, where it needs both, and `B` blocks it; `N` stays a member.

**Why no mechanism closes ways 2 and 3** (decided by the producer on PS-572: no mechanism; the user may reverse it). The witnesses would have to
keep `X` and still refuse a seed holder's entry `E` that needs `A` and omits the seal, and nothing in the log tells
the two apart: both carry a valid approval by `A`'s key and no time (ADR 0011 §2.7 G1; the seal carries no time, 2.1).
A rule by order (a witness keeps an entry it received or headed for before the seal) keeps the seed holder's `E` just
as well, and widens the window in which a seed holder that races the owner's seal wins (R17). A rule by content (a seal
never cancels a pure expulsion) lets a seed holder that sealed, or that sees the owner's seal coming, expel the honest
witnesses with `A`'s key and leave the counted set to its own nodes, which reopens G1-b (ADR 0024 §2.9). Against
these, way 2 adds little to what the seed holder of a decisive key already has: in a one-administrator network it can
already race `X` with a sibling or its own replacement of `A` before `X` is justified (ADR 0024 §2.14, ADR 0023 R1),
and in Exploit B `A`'s seed holder and `B` together already hold the majority that re-admits `N` (V4). **Way 3 is a
real gain for the seed holder**: when `X` is never justified because `N` withholds, a sibling of `X` or a replacement of
`A` loses to the honest witnesses' heads, which keep the first child they received (ADR 0024 §2.6 H4), and an
admission of `N` never becomes final (G1), so the seal is its only tool to undo `X`. It acts inside a network that has
already lost finality for good (ADR 0024 R-W11, accepted with Q-W2, whose exit is a new network) and turns `N` from a
node refused at the gate, which keeps a governance-only channel (G1′), into a full member. The conclusion stands,
because no rule closes way 3 without the symmetric or G1-b costs above, and R19 rates it. The
protection is the order of the closing checklist (hand over first, then expel with the new account, then seal; the
seal step stays disabled until the handover is final, 2.9 steps 2 and 5: a seal of `A` after the handover is final is
dropped, ADR 0024 §2.9, "Seal keeping") and a witness set of at least four nodes (ADR 0024 §2.12). The residual is R19.

PS-042 ships both as required tests, in both orders of arrival and with grinding (ADR 0011 §2.7 tests 1 and 2, with the
mutation controls listed there), and, for the witness side, with the seal reaching the witnesses before `X` is
justified, timed by the owner and by the seed holder, asserting that `X` loses and `N` is in the gate set, and after
`X` is justified, asserting that `X` is final (section 11.2; the card that builds the witness side, PS-563, runs them
with witnesses); the other witness tests are ADR 0024's (W1, W23). ADR 0011 §2.7 tests 1 a and 2 a ("before or after
`X` arrives: `X` stays canonical") hold as written only without witnesses and say so, with the outcome when the seal
reaches the witnesses before `X` is justified, so that nobody adds an exemption to make them pass with witnesses; the
test with witnesses is ADR 0024 test W6 e.

**Who gains weight when an administrator is sealed.** Sealing lowers the share of whoever holds the sealed seeds and
raises the share of every other party. For a holder of the seeds of `k` of `n` administrators who seals `s` of **its
own** `k`: it holds `k - s` of `n - s`, and `(k - s) / (n - s) < k / n` whenever `k < n`, so sealing never raises
that holder's share. But when the sealed administrator is not one of that holder's (an honest administrator whose seed
was exposed to someone else, sealed by its owner), the holder's `k` of `n` becomes `k` of `n - 1`: **sealing an honest,
exposed administrator raises the share of every other compromised or malicious administrator.** The two-administrator
row below ("the owner seals A while B is the compromised one") is one instance. That is why the sealing screen shows
the remaining administrators and what share each gets before the user confirms. The shares change at the checkpoint
that lists the seal (S3); before it, the sealed key still counts as item 2 says.

**The one- and two-administrator cases.**

| Administrators | Without a seal (ADR 0023 alone) | With a seal |
|---|---|---|
| Three or more | The others replace the old account by the majority rule (more than half of all administrators, the old account counted; the closing state's own approval counts too, pending Q3(a)); a seed holder's vote counts until then | Once a checkpoint lists the seal (any remaining administrator's client folds it in, path 6 of 2.7), the old account is out of the set; the others need a majority of the smaller set to add the new account, which must own a node of the network (spec §4.6, ADR 0023 §2.6) |
| Two (A exposed, B honest) | With the user's closing-state copy of A, A (user) and B are two of two and replace A by A′ (ADR 0023 §2.5; pending Q3(a)). Until the user confirms Q3(a), or once the user no longer holds A's key, B alone is not more than half of two, and A's seed holder and B block each other | **Resolved.** B alone folds the seal in with a checkpoint (more than half of one after the checkpoint), is then the only administrator and alone adds the new account. A seed holder who seals A gives the same result |
| Two (the owner seals A while B is the compromised one) | — | B gets sole control. The seal removed the vote that could block B. The sealing screen must show the remaining administrators and say that they get full control |
| One (A only) | Nobody else can act. The user and the seed holder hold the same single vote: the replacement that becomes final first wins (ADR 0024 §2.14; ADR 0023 R1) | **Hand over first, then seal:** while A is still an administrator, A signs "replace A by A′" (more than half of one is A alone; the new account must first own a node of the network, for example by reclaiming A's node from the host, ADR 0023 §2.1), then A seals, leaving the new account as the only administrator. The handover counts as done only when the client shows it final (ADR 0024 §2.14); a seal of A that reaches the witnesses before the replacement is justified freezes the network instead (ADR 0024 §2.9; the S4 exemption, pending Q3(b), does not change what witnesses vote). **Seal without handover:** the provisional administrator set becomes empty; governance is frozen for good (no admission, expulsion, key rotation or policy change); existing members keep working, and the only way forward is a new network. The freeze binds the seed holder once the seal has reached the witnesses; an entry they justified before stands (R17). A frozen network is safer than one a seed holder can administer, so this is accepted (question Q6). The sealing operation then requires an acknowledgement that names the freeze of each such network, in addition to the one of 2.4 |

The deadlock of the row "Two (A exposed, B honest)" (A cannot be replaced without the seed holder's agreement) holds
only when the user no longer signs as A (ADR 0023 §2.5); the user's signing as A outside a one-administrator network is
pending Q3(a).

**What the seal cannot fix in the one-administrator case.** A seed holder can act first: add an account of its own as a
second administrator, or sign its own replacement of A, before the owner hands over; whichever entry the witnesses
justify first stands (ADR 0024 §2.14; ADR 0023 R1), and while no witness is online the seed holder wins provisionally.
If the seed holder already added its account, sealing A hands it the network. This race exists with or without the seal;
the seal adds only that the owner must look at the administrator list before sealing, which the screen shows.

**Absolute thresholds** (spec §4.6, "configurable threshold (default 1) to admit a new node"). A threshold above the
size of the remaining set blocks admission until the remaining administrators lower it by a policy change, which their
majority can do. PS-042 must state that the threshold is never applied as unreachable silently.

### 2.9 The old account on this device after CA-03 (criterion 5)

PS-230 hands off from the guidance screen SE-01 to the create-account sequence at CA-03, and its notes leave open what
happens to the old account on the device. The seal makes the question concrete: the device holds the only copy of the
old key that the user certainly controls, and the key is needed to seal and, in a one-administrator network, to hand
over (2.8). The old key is **not** needed to reclaim a node (ADR 0023 uses a host code) or to re-publish a seal (public
bytes).

**Option 1 — a closing state, then deletion (decided by the user, question Q2).** The device keeps one active account,
the new one. The old account moves into a *closing* state and is not usable: no mailbox reads, no sending, no receiving,
no record publication.

**What the closing state keeps**. On entering the closing state the client deletes the old account's 64-character
seed, in the transaction that creates the state. It keeps, locked in SQLCipher under the existing wrap, the identity
private key and the post-quantum private key (the seal and the governance operations below need no other key), and,
until the history archive is built, the history-access key of ADR 0019 that building it needs; that key is deleted as
soon as the archive is built or declined. For the sends after the seal (2.4 items 2 and 3) it also keeps the old
account's libsignal sessions, the write grants the account received (their keys sign the `Put` proofs) and the
device's registration id and device id, which are not secret: a seal-only session start takes the identity private key
and these two ids, and no device-key signature (2.4 item 3). The rest of the old account's state stays only as far as
it exists when the state is entered, and nothing new is created ("Deletion and the seal-only queue", below); the
deletion removes all of it. A seed kept on the device after this point would serve no operation and would only be one
more copy of the secret the user was told is exposed.

**Operations of the closing state**, each gated as in 2.4, nothing else:

1. the seal (2.4) and the re-publication of the stored seal (2.7, all paths, path 6 included);
2. the handover "replace `A` by `A′`" in every network where the old account `A` is the only administrator (2.8 item 7);
3. the same replacement in every other network where `A` is an administrator (**pending Q3(a)**; 2.8 item 7);
4. for the replacements of items 2 and 3 only, the S4 exemption for `A`'s own seal, also after a seal of `A` that this
   device did not sign (a seed holder's), never after one it signed itself (**pending Q3(b)**; 2.4, 2.8 item 3), and
   the rule that it counts only the votes in its own local record (**pending Q3(c)**; 2.8 item 7).

**The closing checklist** (Security and recovery; order of ADR 0023 section 3):

1. prepare everything that does not alert a seed holder: the new account, its contact verifications, the list of
   networks and nodes;
2. in every network where `A` is the only administrator, reclaim one of `A`'s nodes from the host (ADR 0023 §2.1) and
   hand over at once, back to back; the step shows done only when the client shows the replacement final (ADR 0024
   §2.14), or the user declines it and accepts that the network freezes (question Q6);
3. reclaim every other owned node from its host (ADR 0023 §2.1);
4. replace `A` in the other networks where it is an administrator (pending Q3(a)), and warn the administrators of every
   network with a join request that the reclaim dropped (ADR 0023 §2.4 item 1);
5. seal, with the acknowledgements of 2.4 and 2.8. **The step is disabled while a spine entry that this account
   approved (its local record, ADR 0011 §2.7 R4) and that needs its key is not final in some network** (an expulsion,
   the handover of step 2, a replacement of step 4), and the copy says "seal after these are final" and lists them:
   a seal that reaches the witnesses first kills them (2.8, R19). An explicit "seal now" choice
   stays available, because a withholding witness can keep an entry from ever becoming final (ADR 0024 R-W11); it
   names each entry that will be cancelled, and where the account is the network's only administrator says that the
   cancelled expulsion can never be made again, and it is the acknowledgement of 2.4 ("Governance entries in flight");
6. per listed network, the seal's state: confirmed by a read-back (2.7 path 1) or pending; per owned node, "seal sent;
   reclaim from the host" (2.7 path 2); per network where `A` is an administrator: not reached, delivered, folded,
   frozen (only after the read-back from a second member node; a network with no other member node counts only on a
   governance log the device held before the seal, never on one a gateway served afterwards, 2.7 path 6), no longer an
   administrator, or lost (2.7 path 6).

**Deletion.** When the seal is confirmed in every listed network (2.7 path 1), shows folded, frozen, "no longer an
administrator" or lost in every network where `A` was an administrator, each computed by the client from the
governance log and finality certificates it syncs (2.7 path 6), never from a gateway's answer, with "frozen" counted
only after the read-back from a member node other than the one the seal was handed to (or without it where a network
with no other member node counts only on a governance log the device held before the seal, never on one a gateway
served afterwards, 2.7 path 6), and the handover steps are done or declined, **and the seal-only queue of 2.4 item 3 has drained** (every active
contact device told, or no longer active; below), the client
deletes the old account's remaining keys, sessions, mailbox keys and write grants in one
transaction (wiped as secret types are, ADR 0001 §2.5; the deletion test is bound to the actual stored rows and field
types, not to a marker trait), keeps the seal bytes and the old `AccountId` (to re-publish at each start, 2.7 paths 1 and 6,
and to recognise the account), and, as the user chooses, keeps a read-only local archive of the old account's history or
deletes it (kept by default with a delete choice: question Q3 of this ADR, decided). The archive holds decrypted messages
only, under the profile's SQLCipher key: no key, session, grant or seed of the old account stays with it, and nothing in
it can sign, send or receive. A user who decides not to seal ends the closing state with the same deletion, after a
confirmation that says the old account then stays usable by whoever has the seed and can only be sealed later from the
paper seed (`seal_from_seed`).

**Deletion and the seal-only queue** (user decision, 2026-10-25, PS-580: "(a) as the default, plus (c)").

- **Default: the deletion waits until the queue has drained.** The closing checklist (item 6) shows the line "Contacts
  told directly: x of n" of 2.4 item 3, and the deletion step stays pending while any active contact device is not
  told. There is no time limit: a device the node never accepts (a target refused for ever, a node gone) keeps the
  queue open, which is why the choice below exists.
- **The user may delete now.** The delete-anyway screen of PS-573 (the confirmed choice already defined for a network
  that stays "delivered", 11.2 follow-up c) also names "x contacts not yet told", with the count at that moment, and
  says that those contacts learn of the seal only by the other paths (2.7 paths 1, 2, 3 by notice and 6) and may keep
  accepting messages from the account until they do. After the confirmation the deletion above runs at once and the
  queue stops; the done records and the seal bytes stay (the seal is still re-published at each start, 2.7).
- **What stays on the device while the deletion waits, and for how long.** What the closing state keeps today (the
  identity private key, the post-quantum private key and, until the archive is built or declined, the history-access
  key of ADR 0019; the seed was deleted on entering the state) plus the write grants the account received, because
  the sends by `Put` need them and the deletion removes them (2.4 item 3). Mailbox keys, sessions and the rest stay
  only as far as they exist when the state is entered; nothing new is created. They stay for the time of the queue
  and no longer: about 48 min for 100 fallback devices and 4 h 48 min for 500 at the defaults (ADR 0021 §2.7 table),
  more for a longer list or a slower node, and until the user deletes now. These times count app-open time, because
  the queue runs only while the app runs (2.4 item 3, rule 3): there is no limit on how long the keys stay, and
  "delete now" stays offered on the checklist for the whole wait.
- **Why this is accepted.** After this device's own seal the keys serve no operation but the ones the closing state
  lists (re-publishing the stored seal and these sends; the core refuses every governance signature, 2.4), so a
  holder of the unlocked device gains nothing the seal does not already give away; the seed holder, who is the threat,
  can do all of it from the seed anyway (R10); the user gate of 2.4 still guards each operation; and the alternative
  leaves contacts that rotated their write key away, or whose revocation exists only in a thief's first-message
  records, unaware of the seal, which is the exposure 2.4 item 3 exists to remove. The cost is hours, not a state
  that lasts: the user can always end it.
- **A device that receives its own account's seal** (2.6) also sends the seal-only messages and has no closing
  checklist. The same rule applies to it (producer decision within the user's decision, PS-580 review follow-up b):
  by default the deletion of its keys waits for its own seal-only queue, and the full-screen notice of 2.6 shows the
  line "Contacts told directly: x of n" and offers "delete now" with the confirmation that names "x contacts not yet
  told". Neither 2.6 nor this section said otherwise before.
- Cards: S4g (the line and the pending state), PS-573 (the screen names the count), the card that builds the closing state
  (2.9: the deletion condition). The producer adds the criteria; this ADR does not edit the task file.

- For: the seal can wait for the handover in one-administrator networks; one active account in the UI, so the user
  never keeps using the exposed account by mistake; no account switcher.
- Cost: one more state in the store and the SDK, the checklist screen, and the deletion path.
- Security cost: the old signing keys, and the sessions and received write grants that the sends after the seal need,
  stay on the device until the deletion (after the checklist and, by default, the seal-only queue) (longer where the
  replacements of pending Q3(a) are needed). Someone who unlocks the device could seal the old account (already compromised) or sign
  a replacement as it, with the password or presence; a seed holder can do both anyway. The seed itself is deleted on
  entering the closing state.

**Option 2 — a single account per device.** CA-03 replaces the old account: the seal, if any, must be signed before
CA-03 (or later only from the paper seed with `seal_from_seed`), and the old key is deleted at CA-03. Simplest. But the
one-administrator handover needs the new account to exist and own a node first, which is impossible before CA-03, so
the user must choose at the worst moment between freezing the network and not sealing; or keep the exposed paper seed to
seal later, which is the secret the user was told is no longer safe.

**Option 3 — several accounts per device.** Both accounts fully usable side by side, with an account switcher (spec
§3.6.8 mentions choosing among local identities, without a design). For the exposure path this is the wrong tool: it
keeps the exposed account usable, which is the opposite of the guidance, and it is a large feature (per-account stores,
unlock, notifications, network membership, connections kept apart). If multi-account is wanted for other reasons, it is
its own design, and even there a closing or sealed account must not be usable.

**Decision: Option 1** (question Q2). Order in the flow: SE-01, then CA-03 onward for the new account, then the closing
checklist. Seal as early as possible, except where a one-administrator handover is pending; nodes do not need to wait
(sealing before the host reclaim only leaves the node without a remote owner for a while). The seal and every request
of the new account go on separate connections (the ADR 0021 §2.13 rule, applied to two accounts), so no node is told by
a shared connection that the new account belongs to the sealed one. The same IP address and timing still link them
(not protected in v1, spec §4.8; R8).

### 2.10 Custom-construction checklist

| Item | Answer |
|---|---|
| DoS cost paid before rejection | Fixed-size refusal before decoding; canonical decode; account-known lookup; an already sealed account answers with no signature work; a forged seal costs one `XEdDSA` verification; a genuine seal with a corrupted ML-DSA signature costs one dual verification per request until a valid copy arrives, inside the per-connection bucket (ADR 0014 §2.1; the stale-list residual, 2.5 step 5). Every write for a sealed account, and every intro request that targets one of its devices, is refused after decode, before any signature (2.5). A governance read-back (2.7 path 6) costs a member node one lookup by `account_id` and an answer of at most one seal, 3 412 bytes, whatever the size of the keeping set, and the request is charged to the per-connection bucket of ADR 0014 §2.1. The same request is also sent by other administrators' clients under the relief from R3 (ADR 0024 §2.11), at the same per-node cost and in the same bucket, with one more hand-over of the seal to the gateway before the moved approval, dropped by a lookup where the seal is kept; the client-side bound (each member node asked at most once per needed administrator and per change of the client's provisional head or per start, never while an earlier request is unanswered there, a fallback on every answer that fails S1) is in ADR 0024 §2.11 and 2.7 path 6, "Second use of the seal query". On the client, a seal of an account without local state is dropped by a lookup before any signature, and a sealed sender's first message is refused by a lookup before its records are verified (2.6). A seal found in a frame that fails binding (the seal-only exception) costs the lookup, then at most one dual verification, after a decryption already paid, inside the mailbox write proof and intro limiter that bound the frames (2.6). A seal on the governance plane is dropped before any signature unless its account is an administrator without a held seal (ADR 0011 §2.7 S1); at most one per administrator; a member node's offer of a seal it stores by another path to that intake costs the same lookup first (2.7 path 6 step 2). Sending seal-only first messages to every contact device costs the sealing device one bundle fetch and one write per contact device, once per seal, and each receiver a lookup for the duplicate (2.4 item 3); path 6 re-delivery costs about two messages per network per start (the gateway and one random member node), dropped by a lookup where the seal is held. The owner exception verifies after an answer identical to `UNKNOWN_ACCOUNT`, one queued verification per connection (2.5 step 3). Storage of a sealed account is smaller than of an open one; a node stores no seal of an account it does not hold (the owner seal is one per node); a client's seals are bounded by its local state (2.6). **Propagation cost, bounded per seal** (2.7 path 4): a 32-byte announcement before any body, a body only to a node that stores a row and lacks the seal, cross-key announcements only up to the `IdentityDoc` key and down from the `IdentityDoc` and `DeviceList` keys; at most `3·(3 + D)·k² + C·k` announcements and `(3 + B)·k + C` bodies of 3 412 bytes once per seal (with `k = 8`, `D = 3`: at most 1 152 announcements, about 37 KB, and 48 bodies, about 164 KB), and on a change of one key's responsible set at most `k − 1` announcements and one body per newly responsible node, at that key only. Minting and sealing accounts costs the swarm the same order as replicating the rows the attacker published when the bundles exist; with a large `DeviceList` and no bundles the down announcements are an amplification of `(2 + D)·k` lookups and `(2 + D)·k²` announcements (about 1 030 and 8 300 at `D = 127`), bounded once per admitted account and inside the admission and quota limits (2.7). |
| Bypass paths | Directory writes: every kind refused (2.5). Other DHT positions in k-copies mode: the client publishes to every swarm key it can see and PS-821 (S8a) must keep the invariant that any node holding any row holds the seal, by bounded announcements and a pull for rows no join shows (2.7 paths 1 and 4). Intro queue (mailbox protocol): `ReserveIntro`/`PutIntro` targeting the account refused at the node with `DENIED`, the one answer shape of ADR 0021 §2.7, keyed on the sealed state across the two store files, `PutIntro` re-reading it after its commit, purge re-run at start-up (2.5). First-message records inside E2EE: refused at decrypt-then-bind by the client (2.6). Existing sessions: deleted. Mailboxes: not linkable by a node by design, covered by contacts' block and write-key rotation; the clear sender header is not a refusal key (2.5). Handle entries: co-located nodes only, otherwise resolved by the client (2.5). Governance: only as a side entry (ADR 0011 §2.7 S1), with no position, so it can never displace or invalidate a spine entry; it reaches the governance of each network by path 6 of 2.7 (the sealing client to a member node, member nodes relay seals to their member peers and so to the witnesses, administrators' clients fold it in under S4 without user action); member nodes never author an entry; bridges never carry it into another network's governance; conflicting quorum-signed entries are decided by witnessed finality (ADR 0024) (2.8). Revoked sealing device: the seal-only first message, sent to every active device of every contact with no trigger (a thief can revoke the owner's devices only inside first-message records that nodes never see), and the receiver's rule for a seal found in any decrypted frame (2.4 item 3, 2.6, with its bypass analysis). A seal delivered only to the owner's devices: they re-publish it before they stop (2.6). Node ownership: local refusal under the keys pinned at the claim (2.8). **MLS (Phase 6 communities, Phase 8 small groups):** `pigeon.mls-binding.v1` certificates are signed with the identity key (ADR 0006 §2.4), so a seed holder can sign new binding certificates for the sealed account and join or stay in groups; members must refuse a certificate of a sealed account and remove its leaves (spec §8 seam, section 7). Relays and bridges: they carry seals like records (2.7). Outbound side: the sealing device's core allows only the four operations of 2.4 (and, pending Q3(b), the closing state's own replacement), builds seal notices only from the stored seal bytes, and refuses the rest. Error-code path: a `SEALED` code is never a proof (2.5). |
| Revocation and expiry timing | No expiry, ever. In force at each verifier from the commit of the first valid seal it receives, in any order of arrival; not retroactive; no trusted time is used (2.2). Governance: a seal acts at each node on receipt on the open epoch's admissions (S2); at each witness on receipt, an entry that needs the sealed key and omits the seal gets no vote from a witness that holds it (ADR 0024 §2.9), while an entry justified before stands; the sealed key's approval still counts in a spine entry whose checkpoint omits the seal (S5); from the spine entry that lists it, the administrator is removed (S3) (2.8 item 2, R17). The same moment cuts both ways: an entry that needs the sealed key and is not justified when the seal reaches the witnesses dies whoever approved it, the owner's own expulsion of a thief's node included; the owner's client names such entries before it seals, a seed holder's timed seal is a residual (2.4, 2.8, R19). A seal arriving before justification wins also when the provisional head already follows a replacement of the sealed administrator: every node keeps the seal (ADR 0024 §2.9, "Seal keeping", test W6 c). A floor for `v1` seals is raised only if `v1` becomes forgeable (2.1). |
| Bootstrap and stale-state recovery | A new node gets the `IdentityDoc` and the seal together by replication; reconciliation announces a seal within each key, up to the `IdentityDoc` key and down from the `IdentityDoc` and `DeviceList` keys, and every node holding a row elsewhere, custodians included, pulls it on its first write of the account and at the PS-904 cadence (2.7). A crash before the down announcements are done is finished at start-up from the pending-announcement row (2.7). A node that lost its database accepts the first record it sees until a seal reaches it again (AG6 gap, R7). A crash between the sealing commit and the intro purge is finished at start-up (2.5). A client that lost its store re-learns from any fetch or notice; a device restored from the seed, or newly linked, checks for a seal before activating the account and re-publishes it (2.6); every connection's own-record compare reads the seal field (spec §4.7 step 1, 2.6). Nodes of the `IdentityDoc` key that lost rows without a membership change pull from another node of that key, a random one per period (2.7 path 4, R7). A governance node that joins or restarts gets the kept seals (pending and held for the witnesses, ADR 0024 §2.9 "Seal keeping" and §2.15) with the open epoch's side set by sync (ADR 0011 §2.7 checklist); the sealing client and every own device that received the seal re-deliver it at each start until the network shows folded, no longer an administrator or lost, also while it shows frozen; "frozen" and "delivered" count only after a read-back from a member node other than the one the seal was handed to (a network with no other member node counts only on a governance log the device held before the seal, never on one a gateway served afterwards (2.7 path 6)), so a crashed or lying gateway leaves the network not done (2.7 path 6); a member node offers every seal it stores by another path to its governance intake (2.7 path 6 step 2). An owner's removal of a sealed account keeps a tombstone (2.5); the ownership store keeps the owner's seal (2.8). |
| Secrets reaching env, disk or logs | No new secret type. The seal is public. The closing state deletes the old seed on entry and keeps, in SQLCipher under the existing wrap until deletion, the two signing keys, the history-access key until the archive is built or declined, and, for the sends after the seal, the old account's sessions and received write grants, with the rest of its state as it was on entry and nothing new (2.9); the history archive keeps no key (2.9); `seal_from_seed` keeps the seed inside `pigeon-crypto`, signs and wipes the seed and the signing keys before any network I/O, wipes the account-state key once the account state is read, and stores only public bytes (2.4); the acknowledgement value is not a secret. Nodes log no `AccountId` at info or above. Nothing about the new account goes on a connection with the old one (2.9). |
| Canonical form of every hashed or signed input | Signed bytes `domain || account_id`, rebuilt from the decoded value; exact field lengths and one encoded size; canonical protobuf re-encode; `XEdDSA` `s < L`; `account_id` is verified against the `IdentityDoc` whose identity key hashes to it (ADR 0001 §2.9); in governance the seal travels as its own canonical bytes and is listed in a checkpoint by the sealed `account_id` (item kind `0x02`, items strictly ascending), inside a spine message whose `network_id` carries a one-byte length (ADR 0011 §2.7); no governance id or order is computed over seal bytes or signatures; the publish answer for a seal has one encoding (`version = 0`, 2.5 step 7). |

## 3. Abuse analysis (criterion 3)

**A seed holder seals first.** The thief ends the account before the owner does. The owner's devices learn it on their
next fetch or from the seal notice and show "if you did not close it, someone else holds your recovery seed" (2.6),
which is a detection the owner did not have before. The thief gains a permanent end of an account that was already
compromised; before the seal it already had a repeatable version of the same harm (revoking all the owner's devices,
threat model §2.6), so the harm is made permanent, not new. In governance the thief loses its own votes once the seal reaches the
witnesses and from the checkpoint that lists it (2.8 item 2); in a network where the account is the only administrator
and no handover was justified first, a thief's seal freezes governance (2.8; the S4 exemption, pending Q3(b), does not
change what witnesses vote). The thief
can use the moment as a pretext ("I had to close my account, here is my new one"); the seal names no successor, so the
thief's new account is a stranger to every client, and the contact notice tells contacts to verify any replacement in
person (R11).

**A seed holder sealed without the owner knowing.** Same as above, discovered later: until the owner's device receives
the seal, it keeps operating and contacts that have the seal refuse its messages. The owner cannot undo it. The owner
follows SE-01 (a new account), which the guidance already asks of anyone whose seed is exposed.

**A seed holder delivers a seal only to the owner's devices**. Meant to stop the owner's devices while
contacts keep trusting the account. Refused: a device that accepts its own account's seal re-publishes it to every
listed network, to its owned nodes, to governance and to its contacts before it stops (2.6), so the seal becomes as
public as if the owner had sealed.

**A seed holder revokes the owner's devices, then the owner seals**. The contacts that learned the
revocation deleted their sessions with the owner's device, so a notice on those sessions would not arrive. The sealing
device sends a seal-only first message to every device of every contact (2.4 item 3), and they apply a valid seal
found in any frame they decrypt, whatever its binding (2.6). The stealthiest form: the thief
puts the revoking `DeviceList` only inside the records of its first messages to contacts and never publishes it to
nodes, so the owner's devices, which compare their records with the nodes' (spec §4.7 step 1), see nothing, and the
sealing device's own view says its key is active. This is why the seal-only first message has no trigger and goes to
every contact device.

**A seed holder times a seal to keep its node in a network**. The owner expels the thief's node
with an entry that needs the owner's key; before the witnesses justify it, the seed holder delivers a seal of the
account to them; the expulsion gets no honest vote and dies, and in a network left with no administrator the node stays
a member for good. Not refused (2.8, Exploits A and B; R19): the log cannot tell the owner's approval from the seed
holder's. Hand over first and expel with the new account.

**A seed holder who does not seal.** The silent thief, who reads history and impersonates the owner quietly, is not
affected until the owner seals. The seal is the owner's tool against this thief.

**An unlocked-device grabber (no seed knowledge).** Cannot seal without the password or presence (2.4), as for
revoking.

**A mistaken seal.** Irreversible, with no recovery, even with the seed. Mitigations: the gate and the explicit
acknowledgement in the core operation (2.4), and the closing checklist that puts the seal after the steps that need the
old key (2.9). Residual R2.

**A lost seed.** (a) The paper is lost, devices remain, nobody else has it: no seal is needed. (b) The paper may have
been found by someone: seal from a device. (c) All devices lost, the paper is held: `seal_from_seed`. (d) All devices
and the paper lost: nobody the owner controls can seal; if someone found the paper, they keep the account toward
everyone (R12). The seal needs the key, by construction.

**Replay.** Replaying a seal does nothing new (idempotent, no signature work). Replaying any older record after a seal
is refused whatever its version. A seal cannot be moved to another account (`account_id` is signed) or read as another
record (its own prefix-free domain). Replaying a seal into another network's swarm or governance log is its intended
effect: retirement is global.

**Conflicting records.** Seal against any record, in any order: sealed. Seal against seal: equivalent. Seal against a
concurrent governance operation of the sealed administrator: a seal takes no height, so it never competes with a spine
entry; an admission that needs the sealed vote is void in the epoch where the seal is held (S2); a spine entry that needs
the sealed vote and omits the seal stays valid (S5) but gets no vote from a witness that holds the seal, so it stands
only if the witnesses justified it before the seal reached them (2.8 item 2). The fork `T → Q1` against `T → E → Q2` of
the first version cannot arise: the seal `E` takes no height; two complete siblings at one height need an
equivocation, a moved vote or a stolen key, and witnessed finality decides them (ADR 0024). A seal handed to nodes by a
node or an administrator that wants to undo an expulsion: it cannot displace or invalidate the expulsion, in any order;
but if it reaches the witnesses before the expulsion is justified and the expulsion needs the sealed key, the expulsion
gets no honest vote and dies, the expelled node is back in the gate set, and in a network left with no administrator
nothing can expel it again (Exploits A and B, 2.8; R19). The owner's own early seal is caught by the client (2.4,
"Governance entries in flight"); a seed holder's timed seal is not, because the log cannot tell the owner's approval
from the seed holder's. Seal
against a concurrent write on a node: the sealed state is
re-read inside the write transaction of the directory database; the intro store re-checks it inside `PutIntro` and
after its commit, and is purged again at start-up (2.5).

**A seal flood from minted accounts.** An attacker that mints accounts and seals each one pays an admission per
account (registration switch, `max_identities`, per-network quota; a sealed account keeps counting), and each seal
costs the swarm a bounded number of messages once (2.7 path 4: at most `3·(3 + D)·k² + C·k` announcements of 32 bytes
and one 3 412-byte body per node that stores a row). That is the same order as replicating the rows the attacker
published when the bundles exist, but not for a large `DeviceList` without bundles: the down announcements cost
`(2 + D)·k` lookups and `(2 + D)·k²` announcements whatever `B` is, about 1 030 lookups and 8 300 announcements at
`D = 127` from one `DeviceList`, an amplification bounded once per admitted account (2.7 path 4). Membership changes move a
seal only with its own key's rows. A client drops seals of accounts it has no state for
before any signature (2.6).

**A lying or withholding node.** Cannot forge a seal (dual signature). Cannot make a client believe a seal with an error
code (2.5). Can refuse to store or serve a seal (withholding): the client asks other nodes and the seal travels by the
other paths (2.7).

**A quantum adversary able to forge `XEdDSA`.** Cannot forge a seal without also forging ML-DSA-65 (dual signature),
**at a verifier that already holds or pins the account's post-quantum key**. The `AccountId` commits to the
classical identity key only (ADR 0001 §2.9; ADR 0012 Q3), so such an adversary can forge an `IdentityDoc` with a
post-quantum key of its own and a matching seal, and present the pair to a verifier that never held the account: a node
that never stored it (which then refuses the genuine records), or a client resolving a handle or a link. The account
is then shown closed at that verifier. This is the trust-on-first-use gap of ADR 0012 §2.8 for post-quantum keys,
not a property of the seal; threat model §2.6 states it (card PS-546).

**Per-actor before and after.** "Before" is v1 with the guidance screen only; "after" is with the seal, once the actor
has received it unless the row says otherwise.

| Actor | Before (guidance screen only) | After (seal) |
|---|---|---|
| Owner, seed exposed | Starts a new account; the old one stays alive in the thief's hands for good | Starts a new account, seals the old one (at any time while a device or the paper holds the key); the old account is dead wherever the seal arrives |
| Owner, seed not exposed, retiring | Can only go silent; the account stays usable by any future finder of the seed | Can end the account for good |
| Seed holder (thief) | Keeps the account: new devices, bundles, sessions, messages, history, administrative roles, without any visible change | Can still read the old history (seed-derived, ADR 0019) and still use the account toward verifiers that never received the seal (R1); refused by every client and node that has it, in every record, message and node administration path, and in governance once the seal reaches the witnesses and from the checkpoint that lists it (2.8, R17); can seal first (permanent end of an already compromised account) |
| Contact that received the seal | Keeps trusting the old account; a "new account" is a stranger it must verify | Refuses every message and record of the old account; sees one notice; must still verify the new account in person |
| Contact that never received it | Keeps trusting the old account | Unchanged (R1) |
| Stranger contacted by the seed holder | Sees a message request from the account | The same until it accepts or replies, when the CB1 fetch returns the seal (if the node holds it) |
| Node that holds the seal | Accepts the thief's signed records and bundles | Refuses every write of the account before any signature; serves the seal on every fetch; stores less |
| Node that never held the account | Accepts a first `IdentityDoc` from the thief if it allows new identities | Unchanged until replication or a bridge brings the seal (R5) |
| Node that lost its database | Accepts the first record it sees (AG6 gap) | Unchanged until the seal reaches it again (R7) |
| Bridge node | Copies the thief's newer records to its other networks | Copies the seal, with priority; copies nothing else of the account |
| Owned node (owner sealed) | Takes administration actions from the thief until the host reclaims it (PS-525) | Refuses them from the seal's commit; no remote owner until the host reclaim |
| Other administrators (two-administrator network) | Blocked by the thief's vote (more than half of two), unless the user still signs as A (pending Q3(a)) | The remaining administrator's client folds the seal in alone with a checkpoint, without user action, and then decides alone (2.8, 2.7 path 6) |
| Single-administrator network | Thief and owner race; nobody else can act; the replacement that becomes final first wins (ADR 0024 §2.14) | Owner hands over (done when shown final) then seals; or seals and freezes governance, which binds the seed holder once the seal has reached the witnesses; the race remains (R17); an entry of the owner that needs the key and is not justified when a seal reaches the witnesses dies, an expulsion of the thief's node included (R19) |
| Unlocked-device grabber | Can revoke devices with the password or presence | Can also seal with the password or presence and the acknowledgement |
| Lying node | Can withhold records | Can withhold the seal; cannot fake one |
| Node at another DHT position of the account (k-copies mode) | Accepts the thief's `DeviceList`, bundles and prekeys and serves them to strangers | Receives the seal from the sealing client (every swarm key) or by the S8a invariant (PS-821), then refuses and purges as any sealed node (2.7) |
| MLS group member (Phase 6, Phase 8) | Accepts new binding certificates the thief signs with the identity key | Refuses certificates of the sealed account and removes its leaves, once the seam is implemented (section 7) |
| Member node of a private network | Cannot change the administrator set | Relays a seal it verified to its member peers; with witness status, votes for finality (ADR 0024) and gives no vote to an entry that needs the sealed key and omits the seal; never authors a governance entry and cannot use a seal to displace or invalidate a spine entry (2.8) |
| Swarm readers, wire observers | See the account's public records | See a seal (the account is closed) and, at publication, the IP and time of the sealing device |

## 4. Residual risks

Severity is the security lead's rating of what remains with the design as proposed.

| # | Residual | Severity | Mitigation in this design |
|---|---|---|---|
| R1 | A client or node that never receives the seal keeps trusting the account | HIGH (inherent; it is the reason the seal is not a full defence) | Six propagation paths with priority, a read-back confirmation, re-publication by every own device that receives the seal (2.6, 2.7); copy that claims no more (2.6). **Closed as far as reachable by PS-821, PS-036 and PS-910 (the F20 e2e; Gate M2, PS-038); pinned by the F19 and F20 e2e** (security-lead ruling SL-RULE-SLOTS Q1, user delegated 2026-11-08). What remains is a verifier cut off from every propagation path, outside the attacker reach this ADR states |
| R2 | A mistaken seal cannot be undone | MEDIUM | Gate plus acknowledgement in the core operation; checklist order (2.4, 2.9) |
| R3 | A seed holder can end the account permanently | LOW (the account is already compromised; the harm already existed as a repeatable revocation) | Detection notice on the owner's devices (2.6) |
| R4 | Sealing the only administrator freezes the network's governance; a seed holder can win the handover race (the replacement the witnesses justify first stands, ADR 0024 §2.14) | MEDIUM | Hand over first, done when shown final, then seal; administrator list on the sealing screen (2.8, 2.9) |
| R5 | Networks the owner's `IdentityDoc` never listed, and nodes that never held the account, never get the seal | MEDIUM | Bridges and replication where they reach; nothing else can |
| R6 | A stranger can see a message request from a sealed account before accepting it | LOW | The CB1 fetch before a reply; question Q7 |
| R7 | A node that lost its database, or whose owner purged tombstones, can be re-seeded with the account | LOW | Every node that holds a row pulls the seal at the cadence, nodes of the `IdentityDoc` key from another node of that key, a random one per period (2.7 path 4); the purge is explicit and warns |
| R8 | The sealing device's IP and timing link the old account to the new one | LOW to MEDIUM | Separate connections (2.9); IP and timing are not protected in v1 (spec §4.8) |
| R9 | Software that predates the seal fails open (it trusts a sealed account) | HIGH if the seal ships after v1; none at v1 launch if it ships in v1 | Section 5 |
| R10 | The seal does not stop the seed holder from reading the old history, or from impersonating the owner under a new account | Inherent (not a property the seal claims) | The guidance and the notices say so |
| R11 | A seed holder can use a seal as a pretext for its own "new account" | LOW | The seal names no successor; the contact notice asks for in-person verification |
| R12 | With every device and the paper lost, nobody the owner controls can seal | Inherent | None; same as "without devices and without the seed, the account is unrecoverable" (spec §3.5) |
| R13 | A spine entry approved with the sealed key that the witnesses justified before the seal reached them stands (S5; ADR 0024 §2.9), even if it was signed after the seal existed: no trusted time separates the owner's last honest approval from a seed holder's | MEDIUM in a network where the sealed key alone meets the threshold (one administrator: the seed holder's admissions, grants or replacement of `A` justified in the window stand, and a frozen network keeps them for good); LOW where a quorum of other administrators is still needed (raised by PS-572: the earlier LOW relied on that quorum, which does not exist with one administrator) | Path 6 delivers the seal to the witnesses with the highest priority; admissions approved with the sealed key are void wherever the seal is held in their epoch (S2); hand over first (2.7, 2.8 item 2, 2.9) |
| R14 | Sealing an honest administrator whose seed was exposed raises the share of every other compromised administrator | MEDIUM in two-administrator networks, LOW otherwise | The sealing screen shows the remaining administrators and their resulting share (2.8) |
| R15 | A peer with a genuine seal can make a node spend one dual verification per request by corrupting the ML-DSA signature, until a valid copy arrives | LOW | Per-connection bucket (ADR 0014 §2.1); same as the ADR 0014 stale-list residual |
| R16 | Withdrawn (PS-550). The fork `T → Q1` against `T → E → Q2` cannot arise: a seal takes no height (ADR 0011 §2.7). Conflicting quorum-signed entries are decided by witnessed finality (ADR 0024) | — | — |
| R17 | Between a seal and its arrival at the witnesses of a network, an entry they justify stands, admissions included; in a network frozen at zero administrators the nodes so admitted stay members for good | MEDIUM in a one-administrator network sealed without handover, LOW otherwise | Path 6 first, with the highest priority; hand over first; with remaining administrators, review and expel by the majority rule (ADR 0023 R4) (2.7 path 6) |
| R18 | The sealing client cannot confirm that an owned node stored the owner's seal (its answer equals `UNKNOWN_ACCOUNT`, 2.5 step 3) | LOW (the seal only removes remote control earlier; the host reclaim installs the new owner) | Re-publication at each start; the checklist shows "seal sent; reclaim from the host" (2.7 path 2, 2.9) |
| R19 | The other side of R13 and R17: an entry that needs the sealed key and is not yet justified when the seal reaches the witnesses dies, whoever approved it (ADR 0024 §2.6 H4 c). A seed holder can time a seal to kill the owner's expulsion of its node; with a thief-hosted witness that withholds in a network of at most three witnesses (ADR 0024 R-W11) the expulsion is never justified and the seed holder can do it at any later time, turning the node from excluded at the gate into a full member. Inherent: the log cannot tell the owner's approval from the seed holder's (2.8, "Why no mechanism closes ways 2 and 3") | MEDIUM in a one-administrator network (the node stays a member of the frozen network for good) and where the sealed key's removal leaves the re-proposal to a set in which one malicious administrator blocks it (three administrators); LOW otherwise | The owner's own early seal is caught: `seal_account` names every entry in flight that needs the key and asks for an acknowledgement, and the checklist seals only after they are final (2.4, 2.9 item 5); hand over first and expel with the new account (a seal of a key whose removal is final is dropped, ADR 0024 §2.9, "Seal keeping"); at least four witnesses (ADR 0024 §2.12); tests on PS-042 and PS-563 assert the outcome so that no exemption is added (2.8) |

**Timing note for R13, R17 and R19 (and card S12b).** A seal acts in governance through the witnesses, at the moment it
reaches them, and the log has no time to tell which approvals by the sealed key came first. So the moment decides in
both directions. An entry the witnesses justified before the seal stands, whoever signed it (R13, R17): the seed
holder's admissions, grants or replacement of `A` in a network where `A`'s key alone meets the threshold. An entry
that needs `A`'s vote and is not justified when the seal reaches them dies, whoever signed it (R19): an admission that A
approved is void wherever the seal is held in its epoch (S2), and a spine entry that A approved, that needs A's vote and
omits the seal gets no honest vote (ADR 0024 §2.9), so an expulsion of the thief's node that needed A's vote must be
proposed again, with the seal listed, under `n - 1` administrators, where a second compromised administrator can block
it, and where `n - 1` is zero nothing can propose it. A seed holder of A can choose the moment; the owner cannot,
except by sealing only after its own entries are final (2.4, 2.9). This is the price of a seal that binds the seed
holder, and the sealing screen already shows the remaining administrators and their shares (2.8, R14). S12b records
it in the threat model §2.6.

## 5. Does it matter that the seal ships in v1?

The argument for v1: honoring the seal is a protocol rule; clients and nodes that ship without it would trust the thief
forever. Judged point by point:

- **Correct: a verifier without the rule fails open.** Most later security features fail closed on old software (an old
  reader cannot verify a new signature format and refuses it). A seal is a denial: software that does not know it
  simply keeps the account alive. Old nodes would also refuse to store a seal (an unknown record kind is `INVALID`),
  so they would keep serving the thief's records.
- **Correct, and stronger than stated: governance.** The validity of a governance log is a function every node of a
  network must compute identically (2.8). Adding a new side-entry kind and checkpoint item kind after networks exist
  changes that function; nodes that do and do not know it disagree on which later operations are valid, and the
  network splits until all nodes upgrade. Putting the seal side entry and checkpoint item kind `0x02` (ADR 0011 §2.7)
  into PS-042 from its first version avoids a governance format change later. PS-042 is in the backlog, so this is
  cheapest now.
- **Overstated: "forever".** A later release can raise floors (ADR 0012 AG3, V10): a new protocol id that carries
  seals, a client `min_protocol_version` that refuses nodes without it, and the update channels of ADR 0020. Old
  clients stay exposed **until they update**, not forever; but some never update, and in a peer-to-peer network with
  no server there is no way to force it.
- **Also true: the first-message path bypasses nodes.** A session-starting message carries the sender's records inside
  the encryption (spec §4.5), so even with every node upgraded, a client that does not know seals accepts a sealed
  sender's first message. Only client software can close that path.
- **Timing.** The directory protocol and the node record stores are Done (PS-309, PS-353), but the changes are additive
  in their wire (2.5). Linking, revoking, propagation, swarm reconciliation, governance, node claim and the client
  screens were all in the backlog at the decision, so the seal could be designed into them rather than retrofitted.

**Conclusion.** The argument holds in substance. If the seal is wanted at all, the verifier side (node and client
rules, propagation, the governance side entry) costs the least and protects the most when it is in the first release that
users install. Shipping only the verifier side in v1 and the issuing operation later would not be a shortcut that
needs redoing, but it gives v1 users with an exposed seed nothing, and the issuing side is a small part of the cost, so
this ADR does not recommend splitting.

## 6. Implementation cost and v1 fit (criterion 6)

Cards, as proposed and now on the board (PS-529 to PS-548; each S label below names its card in the routing table of
section 11.1). Points use the board's scale; each card ships its negative tests and, where it adds a rule, a
negative control that proves the rule fires. Cards are 2 or 3 points and split at crate boundaries (the card-size rule
of the studio); inside `pigeon-node` they split by module, so each stays inside the file-size budget. Owners and
reviewers follow the role table of `.studio/producer.md`: `crates/store` belongs to crypto-engineer, e2e user flows to
sdk-engineer, `docs/flows.yaml` and its checker to qa-engineer, spec amendments to technical-director, and
security-lead reviews all crypto-engineer work and governance.

| # | Card | Owner | Reviewer | Points | Crates / paths | Depends on |
|---|---|---|---|---|---|---|
| S1 | `AccountSeal` record: layout, domain registration (ADR 0001 [A4] row, ADR 0011 §2.2 row, ADR 0012 V5 note, `IDENTITY_KEY_SIGNING_DOMAINS`), sign from `AccountKeys` and from `Seed`, verify under a verified `IdentityDoc`, canonical rebuild, `s < L`, frozen vector checked against an independent oracle, negative tests (wrong account, wrong keys, each signature corrupted, non-canonical encodings, every size off by one) | crypto-engineer | security-lead | 3 | `pigeon-proto` (the message only), `pigeon-crypto` | — |
| S2 | Directory wire for seals: `RECORD_KIND_ACCOUNT_SEAL`, `ERROR_CODE_SEALED`, the `seal` field of `FetchRecordResponse`, the seal's `PublishRecordResponse` (`version = 0`), caps, the compile-time assertion that the largest `IdentityDoc` plus the seal plus framing fits 65 536 bytes, codec and client calls; ADR 0014 amendment | network-engineer | security-lead | 2 | `pigeon-proto`, `pigeon-net`, `docs/adr/0014-*` | S1 |
| S3a | Node, publish path: seal store, order of checks 1 to 7 (2.5), the sealing transaction with the directory purge, the pending intro purge row and the pending-announcement row (2.7 path 4), frozen `IdentityDoc`, tombstone on removal, fetch answers; ADR 0014 amendment (2.4, 2.5, 2.9, 2.10) | node-engineer | security-lead | 3 | `pigeon-node` (directory), `docs/adr/0014-*` | S2 |
| S3b | Node, absorbing checks: the sealed check after decode on every other directory write path (`IdentityDoc`, `DeviceList`, `Profile`, bundle, prekey batch) and in the guard of every `IMMEDIATE` write transaction, a race test per store, co-located handle entries | node-engineer | security-lead | 3 | `pigeon-node` (records) | S3a |
| S3c | Node, intro queue: `ReserveIntro`/`PutIntro` refused with `ERROR_CODE_DENIED` (no new code, the one answer shape of ADR 0021 §2.7) when the target is a device of a sealed account, keyed on the sealed state, re-checked inside the `PutIntro` transaction and re-read after its commit (the blob deleted if sealed); a test that a sealed target and an unknown target give byte-identical answers; idempotent intro purge after the sealing commit, re-run at start-up and on a refused intro request; crash test between the commit and the purge; the `ERROR_CODE_DENIED` comment names the sealed target; a note that a sealed refusal may be faster than `t_dec + t_rl` (ADR 0021 §2.7 timing table) because it does no limiter work, which is harmless because the seal is public; ADR 0021 amendment | node-engineer | security-lead | 2 | `pigeon-node` (intro), `crates/proto/proto/mailbox_v1.proto` (comment only), `docs/adr/0021-*` | S3a |
| S4a | Store: sealed state and seal bytes in the contact store, the contact tombstone, the closed-request tombstone (2.6), the user's own accounts' sealed state, the local-state lookup that bounds which seals are kept (2.6) | crypto-engineer | security-lead | 2 | `pigeon-store` | S1, PS-464 (Done) |
| S4b | Core verifier: seal acceptance (local-state filter before any signature, verification under the held or delivered `IdentityDoc`, proof only, never an error code), the sealed lookup at decrypt-then-bind before record verification, refusal of every record path and of sending, the batch rule | sdk-engineer | security-lead | 3 | `pigeon-core` | S4a, S2, PS-481 (decrypt-then-bind with CB1) |
| S4c | SDK effect: the one-transaction effect (sessions per device address, pending unbound first messages, queued copies, block with write-key rotation), every answer counts, start-up cleanup, own-account detection event, the CB1 `DeviceList` fetch closes a request on a seal, the closed-request tombstone deleted with the request entry (its retention value comes from the request-list card; none exists in the spec yet) | sdk-engineer | security-lead | 3 | `pigeon-sdk` | S4b, PS-484 (session store, after PS-483), PS-504 (block rotates the write key), PS-491 (CB1 fetch before the first reply) |
| S4d | Restore and link refuse a sealed account: a device restored from the seed (the PS-026 path) and a newly linked device fetch the account's records first and, on a valid seal, refuse to activate the account and raise the detection event (2.6); tests for both, with the seal arriving before and after the restore starts | sdk-engineer | security-lead | 2 | `pigeon-sdk` | S4b, S2, PS-026 (recover with the seed) |
| S5a | Core issuing: `seal_account` and `seal_from_seed` with the gate and the acknowledgement (and the freeze acknowledgement of 2.8), the list of operations allowed after a seal (2.4) and the closing-state restrictions (2.9), each refusal tested | sdk-engineer | security-lead | 3 | `pigeon-core` | S1, S4b, PS-025 (the gate) |
| S5c | Store: the closing state and the deletion transaction of the old account (2.9), with the deletion test bound to the actual stored rows and field types; the history archive holds no key | crypto-engineer | security-lead | 2 | `pigeon-store` | S5a |
| S5b | SDK publication: the seal to every swarm key in every network (2.7 path 1) and to owned nodes, confirmation per network, seal notices on existing sessions and through the intro fallback, separate connections, the closing checklist state | sdk-engineer | security-lead | 3 | `pigeon-sdk` | S5a, S5c, S2, S4c, PS-313 (envelope type for the seal notice, spec §8 seam 1), PS-503 (intro fallback) |
| S5d | CLI exposes the seal: a `seal` command over `seal_account` with an explicit acknowledgement argument that has no default, the password asked as for revoking; a `seal-from-seed` command over `seal_from_seed` that reads the seed only with the hidden input of PS-408 and refuses a non-terminal input as PS-431 does; flag rows in the CLI guide | sdk-engineer | security-lead | 2 | `crates/cli`, `docs/guide/cli.md` | S5b (so S5d also waits for M2, through PS-313), PS-408, PS-431 |
| S4e | Seal-only path, crypto: a seal-only session-starting encryption from a verified `RemoteDevice` with no CB1 binding (the I1, I2 and I4 exception of ADR 0011 §2.6), whose plaintext must be a seal-only frame, on a copy of an empty record that is dropped after the send and never stored, bound or reused; usable by an active, a standby and a revoked own device; tests: an active, a standby and a revoked own device can encrypt it, any other plaintext refused, no device-key signature produced, the record store unchanged afterwards | crypto-engineer | security-lead | 2 | `pigeon-crypto` | S1, PS-481 |
| S4f | Seal-only path, core: build the seal-only frame and the seal notice from the stored seal bytes only (2.4 items 2 and 3); on receive, parse a seal notice or seal-only frame from the borrowed untrusted plaintext and hand out only the 3 412 seal bytes, whatever the binding result (2.6); tests: on a held session, on a first message with a missing, invalid or revoked-holder binding, and on an unbound first message from an active holder; any other payload in a seal-only frame refused, nothing else of the frame released | sdk-engineer | security-lead | 2 | `pigeon-core` | S4b, S4e, PS-313 |
| S4g | Seal-only path, SDK: a seal-only first message to every active device of every contact in the `DeviceList` the device holds, always, in addition to the notice on an existing session, with no condition on the device's own standing, and the bundle fetch for each on the old account's connections; on receive, the local-state filter, verification only under a held `IdentityDoc`, the acceptance transaction as the only store change of a refused frame, no prekey spent; tests: a revoked and a standby sender reach a contact that deleted its session; a sender whose revocation exists only inside first-message records (never published to nodes) still reaches every contact; a forged seal in an unbound frame costs one verification and stores nothing; the order, pace, retry and notice of 2.4 item 3 under the real `IntroLimiter` at the defaults: 500 devices on one node end the first hour at no more than 120 told, a refusing node gets about 36 reservation requests an hour, the pending queue survives a restart, a `DENIED` target does not stall the node, a "full" answer pauses the node, no source address or `PeerId` change | sdk-engineer | security-lead | 2 | `pigeon-sdk` | S4c, S4f, S5b |
| S5f | Governance delivery and re-publication: path 6 of 2.7 (the seal to a member node of every network where the account administers, another member node when the gateway does not answer); the read-back from a member node other than the one the seal was handed to, chosen at random from the log the client holds, preferably a witness, over a connection authenticated to that node's `PeerId`, asking by `account_id` for the one seal the node keeps of the account and counting it pending or held for the witnesses (ADR 0024 §2.9); per-network states not reached, delivered, folded, frozen (only after the read-back; a network with no other member node counts only on a governance log the device held before the seal, never on one a gateway served afterwards (2.7 path 6)), no longer an administrator, lost; re-delivery at each start, also while frozen; the re-publication by a device that receives its own account's seal (2.6), with the order of path 6 and the closing state's replacement (pending Q3(b)); the own-record compare reading the seal field (F14); tests: an own seal received by a session only reaches the directory nodes, the governance and the contacts; a two-administrator network folds the seal with no user action; a gateway that echoes the seal without relaying it, and one that crashes after accepting it, leave the network "delivered", not done, and the seal is re-delivered at the next start; a one-administrator network is shown frozen only after the read-back; a seed holder's final replacement of `A` shows "lost"; in the setting of ADR 0024 test W6 c (the provisional head follows the seed holder's replacement `R_t` of `A`, not justified), with the honest witnesses' re-signed heads held back from every member node the client may read back from until its first read-back answer, that first read-back, at a node that still heads for `R_t` and holds `A`'s seal for the witnesses only, counts: it succeeds with no hand-over after it, the network shows "delivered", not "frozen", while `R_t` holds the provisional head, "frozen" once `R_t` loses it, and "lost" if `R_t` becomes final; negative control: with a read-back answered with pending seals only, the first read-back returns "none" and a hand-over follows | sdk-engineer | security-lead | 3 | `pigeon-sdk` | S5b, PS-042, PS-563 |
| S6 | Governance, the seal side entry (2.8, on ADR 0011 §2.7 and ADR 0024): S1 intake (cheap checks before any signature, keys pinned at administrator add, one seal per account, kept and dropped by ADR 0024 §2.9 "Seal keeping"), S2 voiding of the open epoch's admissions, S3 removal at the listing checkpoint, S4 folding by administrators' clients without user action (the exemption pending Q3(b)), S5, checkpoint item kind `0x02`, the relay of newly verified kept seals (pending or held for the witnesses, ADR 0024 §2.9) to member peers (at most one per account), the read-back answer of 2.7 path 6 (by `account_id`: the seal kept of that account or "none") carrying a seal held for the witnesses as well as a pending one, the witnesses' refusal for entries that need a held seal's key (ADR 0024 §2.9), the zero-administrator state, the one majority exception named in criteria 1 and 2, thresholds never silently unreachable; ADR 0011 §2.7 tests 1 to 7 and 12 and ADR 0024 tests W1, W6 c (with its read-back case) and W23 | node-engineer | security-lead | +3 inside PS-042 | `pigeon-node` | S1, PS-542 (Done), PS-552 (Done) |
| S6a | Governance fork choice, design. **Done**: card PS-542 (ADR 0011 §2.7: spine, epochs, side entries, the order and the progress rule) and card PS-552 (ADR 0024: witnessed finality) | security-lead | technical-director | 3 (spent) | `docs/adr/0011-*`, `docs/adr/0024-*` | — |
| S6b | Governance fork choice, implementation (needed by PS-042 with or without the seal): the required tests and mutation controls of ADR 0011 §2.7 (tests 1 to 19) and of ADR 0024 section 6, as criteria on PS-042; the first version's tests (`T → Q1` against `T → E → Q2`, `E` against `Q` at one position) are withdrawn with the rules they tested | node-engineer | security-lead (code) | +2 inside PS-042 (the witness finality adds its own estimate, ADR 0024) | `pigeon-node` | S6a |
| S7 | Node ownership: the claim pins the owner's `IdentityDoc` keys; the owner seal verified under them and kept in the ownership store; the owner exception of 2.5 step 3; refusal of administration actions of a sealed owner | node-engineer | security-lead (see below) | +2 inside PS-040 | `pigeon-node` | S3a |
| S8a | Swarm invariant (2.7 path 4): any node that stores any row of an account holds its seal; 32-byte announcement before the body; announcements within a key, up to the `IdentityDoc` key, down from the `IdentityDoc` and `DeviceList` keys only; pull on first write and at the reconciliation cadence; on a membership change, offer only to the nodes newly responsible for that key; tests for the invariant and for the **per-seal bound** (at most `3·(3 + D)·k² + C·k` announcements and one body per node that stores a row for one seal; nothing at other keys on a change of one key's responsible set); ADR 0014 O7 amendment; the added criteria listed after this table | network-engineer | security-lead | 5 (card PS-821) | `pigeon-node`, `docs/adr/0014-*` | S3a, S3c, PS-032, PS-904, PS-1033 |
| S8b | Bridges copy seals with the frozen `IdentityDoc`, with priority (2.7 path 5) | sdk-engineer | security-lead (see below) | +1 inside PS-036 | `pigeon-node`, `pigeon-sdk` | S3a |
| S5e | Node.js binding: `seal_account` with the gate and the acknowledgement; `seal_from_seed` is **not** exposed in the binding, because a seed passed as a JavaScript string cannot be wiped (a bot whose seed is exposed is sealed from the CLI, S5d) | sdk-engineer | security-lead | +1 inside PS-055 | `crates/sdk-node` | S5b |
| S13 | MLS seam (spec §8): ADR 0006 §2.4 gains the seventh check (the certificate's account is not sealed at the checking member; a member that learns a seal of a member account proposes the removal of its leaves), written while PS-187 resolves B1 to B10; design only in v1 | security-lead | technical-director | +1 inside PS-187 | `docs/adr/0006-*` | this ADR Accepted |
| S9 | Screens (desktop and mobile): the sealing confirmation with the administrator list, each remaining administrator's resulting share and the acknowledgement (including the freeze of a network where the account is the only administrator), the closing checklist after CA-03, "your account was closed" (detection), the contact notice, `seal_from_seed`, the SE-01 update and the PS-230 notes line (they currently say no retire step exists) | ux-designer | security-lead | 3 | `design/client/` | user's choice in Q2 |
| S10 | Client implementation of S9 | client-engineer | security-lead (see below) | 3 | `apps/client` | S5b, S5c, S9 |
| S11a | End-to-end flow (F29 if Q5 is accepted), driven by the CLI: seal an account; nodes and contacts refuse its records and messages afterwards, in both arrival orders; a seed holder cannot revive it; a restore from the seed refuses it; a node at a bundle key in k-copies mode refuses after reconciliation; the two-administrator case | sdk-engineer | security-lead | 3 | `e2e/` | S11b, S5d, S3b, S3c, S4d, S6, S7, S8a, S8b |
| S11b | Flow registry for the seal flow: the `docs/flows.yaml` entry and header ("F01-F28"), the built-in id list of `tools/flows/check_flows.py` and its fixtures under `tools/flows/fixtures/` | qa-engineer | technical-director | 1 | `docs/flows.yaml`, `tools/flows/` | S12a |
| S12a | Spec amendments of section 7 (§0, §1, §3.1, §3.2, §3.5, §3.6.4, §3.6.5, §4.4 to §4.8, §7.2, §7.3, §8) and the decision-log row | technical-director | security-lead | 2 | `docs/architecture/v1-design.md` | this ADR Accepted |
| S12b | Threat model §2.6 (what a seal does and does not do) and the ADR amendments of section 7 not made by another card (ADR 0012 §2.2 V14, ADR 0019 F4, and the ADR 0011 §2.6 seal-only exception added by PS-550); in the threat model, the R13 note below: a seed holder who times a seal cancels an honest administrator's concurrent approval of an operation in flight | security-lead | technical-director | 2 | `docs/security/`, `docs/adr/0011-*`, `docs/adr/0012-*`, `docs/adr/0019-*` | this ADR Accepted |

**The independent review adds criteria** to several of these cards (seal-only first messages, re-publication by a device
that receives its own seal, governance delivery, read-back confirmation, the owner exception's answer, the pull of the
`IdentityDoc`-key nodes, the closing state's kept keys, `seal_from_seed` order); they are listed per card in section
11.1, and the producer adds them to `planning/tasks.yaml`. Points change only where section 11.1 says so.

**Review of seal criteria on host cards whose board reviewer is not security-lead.** PS-040 (S7), PS-036 (S8b) and
the client card S10 would have code-reviewer as their reviewer. The board
accepts one reviewer role per card. For PS-040, PS-036 and S10 the producer sets security-lead as the board reviewer
when it adds the seal criteria, and runs the code review first and passes its findings to security-lead, who decides
once on the merged list (`.studio/producer.md`, the loop, step 3). That loop applies to every new code card of this
table whose reviewer is security-lead, not only to the host cards: code-reviewer reviews first and security-lead decides
once on the merged list. S8a is its own card, PS-821, with security-lead as its board reviewer. **No card is verified by its own owner:**
S11b is a 1-point registry card owned by qa-engineer, so under the merged review-and-QA rule for 1-point cards its
reviewer (technical-director) runs its QA commands and the producer records the verification; S11a, the e2e flow, is
owned by sdk-engineer and verified by qa-engineer. Changes to `planning/tasks.yaml` (the criteria added to PS-036,
PS-040, PS-042, PS-055 and PS-187, the card PS-821, and the reviewer changes) are the producer's, outside the points.

**Added criteria and notes from the third technical-director review (2026-10-24).**

- **S8a, added criteria (PS-821).** (1) A body timeout per announcer: when the first announcer withholds the body, the
  receiver asks the next announcer, and then pulls; a test where the first announcer withholds the body and the seal
  still arrives. (2) A cap on the outstanding "want" answers per peer. (3) Announcements, "want" answers and pulls are
  charged to the per-connection bucket of ADR 0014 §2.1. (4) One designated down-announcer per target key (or a pull
  only for bundle keys), to cut the `(2 + D)·k²` term (2.7 path 4). (5) The bound test counts lookups and "want"
  replies as well as announcements and bodies. (6) The pull asks one node of the `IdentityDoc` key, chosen at random per
  period, skips accounts it already holds sealed, and also runs at start-up; nodes of the `IdentityDoc` key pull from
  another node of that key (PS-528 F11, 2.7 path 4). (7) The pending-announcement row covers every announcement kind
  (within a key, up, down), not only the down announcements.
- **Reconciliation cadence.** The cadence of the pull and of the reconciliation has no value in the spec yet; the
  producer must obtain one before PS-904 goes Ready.
- **S6a and S6b.** S6a is the design card (security-lead, reviewer technical-director; done as PS-542 and PS-552)
  and S6b is a criterion on PS-042 (node-engineer; code reviewer security-lead).
- **S12b and R13.** The timing note under the residual table (section 4).
- **Process.** Code review first and one decision by security-lead on the merged list applies to every new code card
  with security-lead as reviewer. S5d also waits for M2, because it depends on S5b, which waits for PS-313.

**Total, re-counted.**

| Group | Cards | Points |
|---|---|---|
| New cards | S1 3, S2 2, S3a 3, S3b 3, S3c 2, S4a 2, S4b 3, S4c 3, S4d 2, S4e 2, S4f 2, S4g 2, S5a 3, S5b 3, S5c 2, S5d 2, S5f 3, S8a 5, S9 3, S10 3, S11a 3, S11b 1, S12a 2, S12b 2 (24 cards) | 61 |
| Criteria on existing cards | S6 +3 (PS-042), S7 +2 (PS-040), S8b +1 (PS-036), S5e +1 (PS-055), S13 +1 (PS-187) (5 cards) | 8 |
| **Seal, total** | | **69** |
| Independent security review of the construction before Accepted (pattern of PS-490) | security-lead or an external reviewer | about 3 |
| General fork choice (PS-042 needs it with or without the seal): S6a design (done as PS-542 and PS-552, outside this count), S6b criterion +2 inside PS-042; the witness finality's own build estimate is ADR 0024's | criterion | 2 |
| **All of it** | | **about 74** |

The new work falls in M1 (S1 to S5d, which change crates whose identity, directory and
session cards are Done or in M1; S5b and S5d wait for PS-313 in M2), M2 (S8a, S8b), M3 (S6, S6a, S6b, S7), M4 (S9, S10, S5e) and M6
(S13 on PS-187), with the e2e flow at the end. The PS-550 rework adds S4e, S4f and S4g (the seal-only path, one card per crate: `pigeon-crypto`,
`pigeon-core`, `pigeon-sdk`) and S5f (3 points after PS-572 added the read-back and the per-network states; 9 points in all with S4e to S4g) for the findings F2, F3 and F4 of the independent review.

**Decided by the user (Q1): include the seal in v1, whole** (verifier, issuer, governance, screens). Reasons: section 5 (old
software fails open; a later governance side-entry kind splits networks; the backlog is where the hooks are cheapest); the seal is
the only v1 tool that ends a stolen account for anyone; and splitting it saves little (the issuing side, S5a to S5e,
S9 and S10, is about 17 of the 69 points, 20 with S5f). The cost is real: about 69 points plus a review, a new e2e flow, a
larger v1 success criterion, and permanent complexity in every record path of nodes and clients.

If the user decides against it for v1: the spec §1 wording is narrowed (2.3), the guidance screen stays as designed,
and when a seal comes later it needs a new directory protocol id with a raised client floor and a governance-log format
version, with R9 for every client that does not update.

## 7. Spec and ADR changes needed (not made by this card)

- **Spec §1:** the seed-exposure row reworded (2.3).
- **§3.1:** a fourth identity record, `AccountSeal`, with the absorbing rule next to "a revocation always wins".
- **§3.2:** sealing requires the password or user presence, enforced in the core/SDK operation, plus the
  acknowledgement; `seal_from_seed`.
- **§3.5:** a bullet: a seal ends an account permanently; it is not a rotation and names no successor.
- **§3.6.4 / §3.6.5:** handle entries of a sealed account are dropped by nodes that hold the seal; elsewhere they resolve
  to a closed account.
- **§4.5 (directory):** the seal record kind, the `SEALED` code, the order of checks, the purge and what is kept.
- **§4.5 (first messages and decrypt-then-bind):** the seal-only first message (no binding, only the seal, sent to
  every active device of every contact) and the receiver's rule that a valid seal found in any decrypted frame is applied whatever the binding result, with nothing
  else of that frame used (2.4 item 3, 2.6); card S12a.
- **§4.4:** the swarm invariant: any node that stores any row of an account holds the account's seal, with the
  bounded propagation pattern and its per-seal message bound (2.7 path 4).
- **§4.6:** a sealed owner's node refuses administration actions, and the claim pins the owner's `IdentityDoc` keys;
  the seal as a governance side entry folded in by a checkpoint (ADR 0011 §2.7 S1 to S5), its delivery to member nodes
  and administrators' clients (2.7 path 6), the witnesses' refusal for entries that need the sealed key (ADR 0024
  §2.9), and the zero-administrator state; and an **explicit exception** in the default policy: "more than half of the
  administrators to change administrators" does not apply to the seal side entry, whose authority is the seal (2.8
  item 5). The sentence "requiring a majority prevents two conflicting operations" is corrected by PS-545 with ADR 0011
  §2.7 and ADR 0024, not by this ADR.
- **§4.7:** seals propagate with the highest priority, to every swarm key of the account, through bridges and
  reconciliation.
- **§4.8:** rows for the seal (swarm readers and nodes see that an account is closed; the sealing device's IP and time).
- **§7.2:** a new flow (number per Q5). **§7.3:** attacks that must fail: any record, bundle, batch or intro write for a
  sealed account; a message from a sealed account; a seal for another account or under other keys; a `SEALED` answer
  without a seal taken as proof; a revival in either order of arrival; a governance operation by a sealed
  administrator after the checkpoint that lists its seal; a seal used to displace or invalidate a quorum-signed spine
  entry (Exploits A and B, 2.8); an entry that needs the sealed key and omits the seal made final after the seal reached
  the witnesses; a seal notice from a revoked sealing device that does not arrive, also when the revocation exists only
  inside first-message records; a seal delivered only to the owner's devices that stays unpublished; a network shown
  frozen or delivered on the word of one gateway.
- **§0:** the v1 success criterion names the new flow if it is in v1.
- **§8:** if the seal flow takes F29, the sentence "New flows of the later phases are numbered from F29" becomes
  "from F30", and the Phase 1 row says F01-F29. A **new seam**: MLS binding certificates of a sealed account
  (`pigeon.mls-binding.v1` is signed with the identity key, ADR 0006 §2.4, so a seed holder can sign new ones for
  communities in Phase 6 and small groups in Phase 8) are refused by every member, and a member that learns a seal
  commits the removal of the account's leaves; design only in v1.
- **Flow registry and checker (card S11b):** the `docs/flows.yaml` header ("One entry per flow F01-F28", "id F01..F28")
  and the built-in F01-F28 id list that `tools/flows/check_flows.py` uses with `--no-spec`, with its fixtures under
  `tools/flows/fixtures/`.
- **`planning/tasks.yaml` (the producer):** PS-042 criteria 1 ("an operation without quorum is rejected") and 2
  ("strict majority for admin changes") name the seal side-entry exception, and PS-042 criteria 5 and 6 are rewritten
  on ADR 0011 §2.7 and ADR 0024 (S6, S6b; the first version's `T → Q1` against `T → E → Q2` test is withdrawn); the
  PS-550 criteria of section 11.1 go to their cards, and S4e, S4f, S4g and S5f are new cards; PS-040 gains the owner pin and the
  owner seal; the card PS-821 the swarm invariant and the per-seal bound (S8a); PS-036 the bridge copy; PS-055 `seal_account` in the
  Node.js binding; PS-187 the MLS seventh check; and PS-040 and PS-036 get security-lead as their board reviewer
  (section 6, S5e to S13).
- **ADR 0021 (card S3c):** §2.7 "Permission", item 1 adds a sealed target to the reasons that give no ticket, with the
  same answer shape, and item 2 says that `PutIntro` for a sealed target is refused with `ERROR_CODE_DENIED`, checked
  inside its transaction and re-read after its commit; §2.7 and the purge rules gain the intro purge of a sealed
  account (outside the sealing transaction, idempotent, re-run at start-up); §2.12 names no new mailbox error code; the
  block on seal (2.6). `crates/proto/proto/mailbox_v1.proto` changes only the comment of `ERROR_CODE_DENIED`.
- **ADR 0011 §2.6 (card S12b): the seal-only exception.** The merge list, point 6.5 (a message is accepted only from the active holder of
  its id) gains the exception that a seal found in the frame is still applied (2.6); the CB1 rule "every
  session-starting message carries a binding" (I1) and I2 (a standby or revoked device sends nothing) gain the
  seal-only first message, which carries no binding and only the stored seal (2.4 item 3); I4 gains the seal-only
  encryption that needs no binding guard (card S4e); the decrypt-then-bind steps 3 to 6 and the plaintext release rule
  gain the one permitted use of an unbound or refused frame: copying out the seal bytes and committing the seal
  transaction, with no other store change.
- **ADR 0001 [A4], ADR 0011 §2.2 and ADR 0012 §2.2 V5 (card S1); ADR 0012 §2.2 V14 for the seal as a governance side entry and ADR
  0019 F4 (card S12b)** (the history-synchronisation ADR decides whether nodes may delete a sealed account's history
  objects, if they can link them to it); **ADR 0014 (card S2 for 2.2 and the caps; card S3a for 2.4, 2.5, 2.9 and 2.10;
  card S8a for O7: reconciliation across keys for seals with the bounded pattern of 2.7 path 4)**; **ADR 0006 §2.4 (card S13)** (a
  seventh check on every credential: the certificate's account is not sealed at the checking member; a member that
  learns a seal of a member account proposes the removal of its leaves); **threat model §2.6 (card S12b)**; and the
  PS-230 notes, the "no retire step" line (card S9).

## 8. Consequences

- **What gets better.** An owner whose seed is exposed, or who retires an account, can end it for every client and
  node the seal reaches; a seed holder's seal becomes a detection on the owner's devices; two-administrator networks
  are no longer deadlocked by an exposed administrator; a sealed account costs nodes less storage and no signature work
  (2.5, 2.6, 2.8, section 3).
- **What gets harder.** Every record path of nodes and clients gains a sealed-state check and a race test; the governance
  log gains its only no-quorum administrator change, as a side entry folded in by a checkpoint, and the witnesses
  refuse entries that need a sealed key (2.8; ADR 0011 §2.7, ADR 0024); the client gains seal-only first messages, the
  re-publication of its own seal and a governance delivery path (2.4, 2.6, 2.7); the swarm gains a cross-key invariant with a bounded announcement
  pattern and a steady pull of 32 bytes per held account per cadence period (2.7); the client gains a closing state
  (2.9). The total is about 69 points plus the review, plus the fork choice criterion of about 2 (section 6).
- **What remains.** A verifier that never receives the seal keeps trusting the account (R1), a mistaken seal is final
  (R2), sealing the only administrator freezes a network (R4), sealing an honest administrator raises other
  administrators' share (R14), governance entries the witnesses justify before the seal reaches them stand (R17), and
  entries that need the sealed key and are not yet justified die whoever approved them, so a seed holder can time a
  seal to keep its node in a network (R19); the full list is section 4.
- **What must change elsewhere.** The spec (including §4.5 for the seal-only exception), seven ADRs (ADR 0011 for §2.2
  and the §2.6 seal-only exception), the threat model, the flow registry, the comment of one mailbox
  error code, five existing cards and the card PS-821 (section 7).

## 9. Alternatives rejected

- **A move, or a successor statement signed by the old key.** Rejected by the user for the reason in 2.3; PQ-17 stays
  conditional and needs a key the seed does not hold (PS-276).
- **Sealing by the highest `DeviceList` version (an empty list at `u64::MAX`).** Uses the version rule as a seal: a
  revoked-everything list at the last version cannot be followed. Rejected: it does not stop `IdentityDoc`, `Profile`,
  handle entries or governance; contacts join lists rather than replace them, so it would need the same new rule anyway;
  and it overloads a record with a meaning its readers do not know.
- **A seal per network.** Retirement is of the account; a per-network seal leaves the account alive elsewhere and needs
  one signature per network.
- **Self-contained seals carrying the public keys**, so that any node can store one. Rejected in 2.1: it lets anyone
  fill nodes with seals of fresh accounts.
- **Applying a seal to governance from each node's local knowledge.** Splits the network (2.8).
- **An *administrator sealed* entry on the governance chain, wrapped with a position and signed by an appender, with
  sibling rules and a lower-entry-hash tie-break** (the first version of 2.8). An eligible appender undid the last
  operation that needed the sealed vote (PS-528 F1, Exploits A and B), and the tie-break was grindable. Replaced by the
  side entry of ADR 0011 §2.7.
- **A member node as the appender when no administrator remains.** It made the expelled node of Exploit A an eligible
  author, and adds nothing: a seal is self-authenticating and absorbing.
- **Seal notices only on existing sessions and bound first messages.** They never reach contacts that deleted their
  sessions with a revoked sealing device (PS-528 F3); replaced by the seal-only first message (2.4 item 3).
- **Letting a device that receives its own seal stop silently.** A seal delivered only to the owner's devices would
  silence the owner invisibly (PS-528 F4); replaced by the re-publication rule (2.6).
- **Refusing a governance entry that would leave no administrator.** Keeps a seed holder in control of a one-administrator
  network; a frozen network is safer (2.8, Q6).
- **Trusting a node's `SEALED` answer.** Lets any node end any account for its clients (2.5).
- **A time in the seal**, to judge earlier messages. No trusted time exists, and a back-dated seal would discredit the
  owner's real messages (2.1).

## 10. Questions for the user

These are recommendations; the user decides each one. The last column records the technical director's view as stated
on the board in the second review of this card (2026-10-24), with its conditions; it is a view, not an endorsement of
the decision, which stays with the user.

| # | Question | Recommendation | Technical director's view (second review) |
|---|---|---|---|
| Q1 | Does the seal ship in v1? | Yes, whole (section 6) | Yes, whole, provided the bounded propagation (2.7 path 4) and the narrowed fork claim with the general fork-choice rule (2.8 item 3) are fixed, and the independent review of the construction is done before Accepted |
| Q2 | The old account on the device after CA-03 | Option 1, a closing state, then deletion (2.9) | Option 1 |
| Q3 | When the closing state ends, keep a read-only local archive of the old account's history? | Keep by default, with a delete choice: the seed holder can already read that history from the swarm, so keeping it locally costs no confidentiality | Agreed, on condition that the archive keeps no key of the old account (2.9) |
| Q4 | Do seals cross bridges of a network that disabled bridging? | No: keep the network's policy; the sealing client publishes to every listed network itself | Keep each network's bridge policy |
| Q5 | Flow number of the seal flow and whether it joins the v1 success criterion (spec §0, §8 numbers later-phase flows from F29) | F29, in the v1 criterion, if Q1 is yes | F29, with later-phase flows numbered from F30 (section 7) |
| Q6 | Sealing the only administrator of a network freezes its governance for good | Accept it; offer the handover first | Accept, with an acknowledgement on the sealing screen that names the freeze (2.8, S9) |
| Q7 | Check a stranger's first message against the nodes for a seal before showing it (a fetch at receive time, the privacy cost the user rejected for first messages) | No; check at accept or reply, as CB1 already fetches | No; check at accept or reply through the CB1 `DeviceList` fetch |

**User decision (2026-10-24).** The user accepted all seven recommendations: the seal ships in v1, whole (Q1); option 1, a closing state then deletion (Q2); a read-only archive kept by default with a delete choice and no key of the old account (Q3); each network's bridge policy is kept (Q4); the seal flow is F29 and joins the v1 success criterion, later-phase flows start at F30 (Q5); sealing the only administrator freezes the network, with the handover offered first and an acknowledgement that names the freeze (Q6); no check at receive time, the seal is checked at accept or reply (Q7). The status stays Proposed until the independent review (card PS-528); the implementation cards are PS-529 to PS-548.

**After the PS-550 rework (2026-10-25).** All seven decisions stand. The technical director's view of Q1 refers to the
fork claim of the first version's 2.8 item 3, which ADR 0011 §2.7 replaced (2.8). Q6: the freeze binds a seed holder
of the sealed key once the seal has reached the network's witnesses; before that, an entry they justify stands (2.8,
R17). Q2: what the closing state keeps and may sign is narrowed or widened only as 2.9 says, the widenings pending
ADR 0023 Q3 (section 10.1).

### 10.1 Items pending the user's decision on ADR 0023 Q3

ADR 0023 (section 10, question Q3) asks the user whether the closing state may do more than option 1 of question Q2 of
this ADR allows (the seal, the handover in one-administrator networks, re-publishing the seal). It has three parts. In
this ADR the three labels mean exactly the following, and nothing else:

- **pending Q3(a)**: the closing state also signs "replace `A` by `A′`" in every network where `A` is an administrator,
  not only where `A` is the only one (ADR 0023 §2.5 item 2).
- **pending Q3(b)**: the closing state's own replacement of `A` is exempt from ADR 0011 §2.7 S4 for `A`'s own seal (ADR
  0023 §2.7), so the closing state may approve it while a seal of `A` that **someone else** signed (a seed holder that
  sealed first) is pending; after a seal that the closing state's device signed itself it signs nothing (2.4). It
  helps only while the replacement is justified before the seal reaches the witnesses, and witnesses have no exemption
  (ADR 0024 §2.9).
- **pending Q3(c)**: the closing state counts only the votes in its own local record and ignores gateway-visible
  approvals by its key that it did not make (ADR 0011 §2.7 R4; ADR 0023 §2.7).

A sentence or table row that carries one of these labels applies only if the user confirms that part. Until then only
the one-administrator handover of option 1 is settled. Without (a), the two-administrator row of 2.8 stays deadlocked
without a seal. Without (b), a seal of `A` that is pending before the handover makes an honest administrator's client
refuse to approve a replacement that omits it. Without (c), a seed holder that approves a dummy proposal as `A` at
every height stops the closing state from voting. This ADR's own question Q3 (the history archive) is decided and is
never written with a part letter.

**Every place in this ADR that carries a label** (a complete list, by section):

- **pending Q3(a)**: 2.8 item 7; 2.8, table "The one- and two-administrator cases", rows "Three or more" and "Two (A
  exposed, B honest)", and the paragraph after the table; 2.9, "Operations of the closing state" item 3, "The closing
  checklist" item 4 and the "Security cost" bullet of option 1; section 3, per-actor row "Other administrators
  (two-administrator network)".
- **pending Q3(b)**: 2.4, "One governance signature after a seal this device did not sign"; 2.6, "The user's own account" (last sentence of its
  re-publication part) and "Order of path 6 and the closing state's replacement"; 2.8 item 3; 2.8, table row "One (A
  only)"; 2.9, "Operations of the closing state" item 4; 2.10, row "Bypass paths" (outbound side); section 3, "A seed
  holder seals first"; section 6, cards S6 and S5f; section 11.2, row L1.
- **pending Q3(c)**: 2.8 item 7 (two sentences); 2.9, "Operations of the closing state" item 4.
- The status block, this section and the PS-550 and PS-572 rows of section 12 name the labels without applying them.


## 11. Compliance with the card

1. Record, absorbing rule, difference from the move, §1 wording: 2.1, 2.2, 2.3.
2. Who issues and the confirmation in the core/SDK operation: 2.4; propagation with priority, bridges, offline contacts,
   residual: 2.7; node-side checks (canonical form, caps, storage per `AccountId`): 2.5; checklist: 2.10.
3. Abuse analysis and per-actor before and after table: 3; residuals: 4.
4. Owned nodes and network administration, the one- and two-administrator cases: 2.8.
5. The old account on the device after CA-03, three options and a recommendation: 2.9.
6. Proposed cards and the v1 recommendation: 5, 6; consequences: 8; questions for the user: 10.

**The independent review and its re-review** (findings F1 to F14, then N1 to N3, L1 to L3 and I1 to I4): each finding
is applied where sections 11.1 and 11.2 say. The requirements of ADR 0023 §2.7 (row "PS-550") are applied in 2.8 items
3 and 7, the two-administrator row of 2.8 and 2.9, each marked as section 10.1 says. The changes ADR 0024 section 8
lists for this ADR: item 1 in 2.8 item 4; item 2 in 2.8 item 6, the one-administrator row and R4; item 3 in 2.8 item
3; item 4 in the 2.10 rows "Revocation and expiry timing" and "Bypass paths"; item 5 in the section 3 row "Member node
of a private network"; item 6 in 2.8 ("Withdrawn from the first version": the appender's node-key domain is withdrawn;
the witness vote is ADR 0024's, under its own domain `pigeon.governance-witness.v1`, and authors no entry); item 7 in
2.7 path 6. N3 (Exploits A and B with witnesses): no mechanism, decided by the producer on PS-572
(the user may reverse it).

### 11.1 Findings of the independent review PS-528 and where they go

Cards are the board's (section 6 maps each S label to its card: S1 PS-529, S2 PS-530, S3a PS-531, S3b PS-532, S3c
PS-533, S4a PS-534, S4b PS-535, S4c PS-536, S4d PS-537, S5a PS-538, S5c PS-539, S5b PS-540, S5d PS-541, S6a PS-542, S9
PS-543, S10 PS-544, S12a PS-545, S12b PS-546, S11b PS-547, S11a PS-548, S8a PS-821, S4e PS-574, S4f PS-575, S4g
PS-576, S5f PS-577; S6 and S6b are criteria on PS-042, S7 on PS-040, S8b on PS-036, S5e on PS-055, S13 on PS-187). The
producer adds the criteria to `planning/tasks.yaml`.

| Finding | Severity | Applied in this ADR | Criterion and card |
|---|---|---|---|
| F1 governance fork rules | HIGH | 2.8, 2.10, section 3, R13, R16, R17, section 9 | PS-042: S6 and S6b as rewritten (ADR 0011 §2.7 tests 1 to 7 and 12, ADR 0024 W1 and W23); PS-545: spec §4.6 and §7.3 as in section 7; PS-546: the timing note of R13 |
| F2 governance delivery | MEDIUM | 2.7 path 6, 2.8 items 1 to 3, 2.9 checklist, R17 | S5f (new); PS-042: member nodes relay verified kept seals (pending or held for the witnesses, ADR 0024 §2.9; PS-853), administrators' clients fold them in without user action (S4); PS-540: the account state carries the networks, the networks where the account administers and the owned nodes; PS-543: per-network states not reached, delivered, folded, frozen |
| F3 notices from a revoked sealing device | MEDIUM | 2.4 item 3, 2.6 "Seal found in any decrypted frame", section 3 | S4e, S4f, S4g (new, one per crate); S12b (PS-546): the ADR 0011 §2.6 amendment; PS-545: spec §4.5; PS-535 and PS-536: acceptance from any decrypted frame, no other store change; PS-538: the seal-only exception in the post-seal operations; PS-540: which contacts get a seal-only first message; PS-313: the frame form |
| F4 targeted seal silences the owner | MEDIUM | 2.6 "The user's own account", 2.4, section 3 | S5f (new); PS-536: re-publish before stop, resumed at start-up; PS-537: restore and link re-publish the seal they found |
| F5 `seal_from_seed` reach and key lifetime | LOW | 2.4 operation 2 | PS-538: sign and wipe before any network I/O, compare, keep public bytes, a device with other profiles on separate connections; PS-540: gateways from the account state or a node address from the user; PS-541: the CLI command follows the same order; PS-543: the "not reached" state and the address prompt |
| F6 owner-exception probe | LOW | 2.5 step 3, 2.7 path 2, R18 | PS-040 (S7) and PS-531: the owner seal answered as `UNKNOWN_ACCOUNT`, verified after the answer, one queued per connection; an equal-answer test (bytes and timing) |
| F7 confirmation by one lying node | LOW | 2.7 path 1, 2.9 deletion | PS-540: read-back from another responsible node, re-publication at each start; PS-539: the deletion waits for the read-back confirmations |
| F8 quantum forger and the PQ trust-on-first-use gap | LOW | section 3 | PS-546: threat model §2.6 qualifies the claim |
| F9 a later post-quantum label | LOW | 2.1 | PS-529: verify a `v1` seal under the `identity-pq.v1` key; PS-546: ADR 0012 V5 note; PS-531 and PS-534: keep the `IdentityDoc` the seal was verified under |
| F10 the closing state keeps the seed | LOW | 2.9 "What the closing state keeps" | PS-539: delete the seed on entering the closing state, the history-access key once the archive is built; PS-538: no closing-state operation needs the seed |
| F11 an `IdentityDoc`-key node that lost rows | LOW | 2.7 path 4, R7, S8a criterion 6 | PS-821 (S8a): nodes of the `IdentityDoc` key pull from another node of that key; every pull asks a random responsible node per period |
| F12 length of `network_id` in the wrapper | INFO | resolved by ADR 0011 §2.7 (the wrapper is withdrawn; every governance message carries the length byte) | PS-042 |
| F13 both administrator keys pinned at administrator add | INFO | resolved by ADR 0011 §2.7 (approvals and seals verify only under the pinned keys) | PS-042 |
| F14 two stores; the own-record compare | INFO | 2.8 "Owned nodes", 2.6 "Own records on every connection" | PS-040 (S7): the refusal reads the ownership store and the directory sealed set, start-up copy; S5f: the spec §4.7 step 1 compare reads the `seal` field |

### 11.2 Findings of the re-review of PS-528 (after PS-550) and where they go

The re-review (SL-PS528R) found the PS-550 revision sound in its record, rules and bypass analyses and left three
MEDIUM, three LOW and four INFO findings. The producer adds the criteria to `planning/tasks.yaml`; the exact criterion
texts and the texts of the new cards S4e, S4f, S4g and S5f are on the board (card PS-572).

| Finding | Severity | Applied in this ADR | Criterion and card |
|---|---|---|---|
| N1 frozen without evidence of delivery | MEDIUM | 2.7 path 6 (read-back from a member node other than the one handed the seal, "frozen" only after it (a network with no other member node counts only on a governance log the device held before the seal, never on one a gateway served afterwards (2.7 path 6)), re-delivery also while frozen, the intake of seals stored by other paths), 2.9 item 6 and "Deletion", 2.10 | S5f (new): read-back, states, re-delivery, the gateway tests; PS-540: how the client reaches a second member node and learns its address (I4); PS-539: the deletion waits for "frozen" read back; PS-543: "frozen" shown only after the read-back, "delivered" and "not reached" not done, the "lost" state; PS-042 (S6): a member node offers every seal it stores by another path to its governance intake |
| N2 seal-only first message only on a condition the thief controls | MEDIUM | 2.4 item 3 (always, every contact device; cost and privacy), 2.6, 2.7 path 3, section 3, 2.10 | S4g (new): no trigger, the revocation-only-in-first-message test; PS-538: post-seal item 3 has no condition; PS-536: the own-seal re-publication sends it to every contact device; PS-545: spec §4.5 says every contact device; PS-546: the ADR 0011 §2.6 I1 exception covers an active sender |
| N3 refusal of Exploits A and B overstated | MEDIUM | 2.4 "Governance entries in flight", 2.8 item 2, Exploits A and B, "Why no mechanism closes ways 2 and 3", 2.9 item 5, 2.10, section 3, R13 (raised), R19 (new), timing note | PS-538: `seal_account` computes the entries in flight and takes the acknowledgement that names them; PS-543: the seal step disabled while such an entry is not final, with a "seal now" choice that names the cancelled entries; PS-042: Exploit A and B tests also assert, with no witness information, the outcome ADR 0011 states; PS-563: the same tests with witnesses, the seal reaching them before `X` is justified (owner-timed and seed-holder-timed: `X` loses, `N` in the gate set) and after (`X` final); PS-546: R19 in the threat model §2.6 |
| L1 own-seal re-publication against the Q3(b) exemption | LOW | 2.6 "Order of path 6 and the closing state's replacement" (pending Q3(b)) | PS-538: the core allows the replacement before path 6 for that network, pending Q3(b); S5f: path 6 for that network waits for the justification or the user's choice |
| L2 "no longer an administrator" also after a seed holder's replacement | LOW | 2.7 path 6 ("lost"), 2.9 item 6 | S5f and PS-540: the state is computed from the entry and the local record of approvals; PS-543: the "lost" state with a link to SE-01 |
| L3 restore and link re-publish by path 1 only | LOW | 2.6 "Restore and link" (paths 1, 2 and 6; the account state read with the seed-derived key) | PS-537 |
| I1 stale criteria on existing cards | INFO | none (planning) | PS-540 criterion 3 ("more than one responsible node"), PS-042 criterion 8 ("the governance wrapper's network_id"), PS-536 criterion 3 (the own-record compare, which this ADR gives to S5f): replacement texts on the board |
| I2 S4e, S4f, S4g, S5f are proposals, not cards | INFO | section 6 (S5f now 3 points) | Card texts on the board for the producer |
| I3 PS-570 open | INFO | status block, 2.7 path 6 table, 2.10 | PS-570 (Done: ADR 0024 §2.9 states seal keeping once; the status block, the 2.7 path 6 table and 2.10 cite it and no longer call it open) |
| I4 the client's route to a second member node | INFO | 2.7 path 6 ("How the client reaches that node") | PS-540 |

**Follow-ups outside this ADR** (this card does not edit ADR 0011 or ADR 0024). (a) ADR 0011 §2.7 required tests 1 a
and 2 a say that "before or after `X` arrives: `X` stays canonical" holds as written only without witnesses, and state
the outcome of 2.8 with witnesses, so that nobody adds an exemption to make them pass; the test with witnesses is
ADR 0024 section 6, test W6 e. (b) The custom-construction checklist of ADR 0011 §2.7 (bypass row) names the intake of seals that a member
node stores by another path (2.7 path 6 step 2). (c) A network that stays "delivered" keeps the deletion of 2.9 waiting for ever,
although after the device's own seal the keys serve no operation: card PS-573 defines a confirmed delete-anyway choice.

## 12. Amendments

| Date | Card | Change |
|---|---|---|
| 2026-10-24 | PS-526 (rework, before Accepted) | Technical-director review findings applied: the seal reaches every swarm key and the swarm invariant (2.7 paths 1 and 4); the position-bound governance wrapper, the fork rule and the majority exception, and the corrected share claim (2.8); the client storage bound (2.6); the operations allowed after a seal (2.4); the owner pin at the claim (2.5 step 3, 2.8); the intro store purge outside the sealing transaction (2.5); the MLS bypass (2.10, section 7); cards split and dependencies added, about 49 points (section 6); section 7 completed; Consequences added as section 8 (later sections renumbered); seal-floor rule (2.1); the seal's publish answer (2.5 step 7); the corrupted-signature residual (2.5 step 5, R15); why the clear sender header is not a refusal key (2.5); the compile-time size check (2.5, S2) |
| 2026-10-24 | PS-526 (second rework, before Accepted) | Second technical-director review applied: the swarm propagation of a seal is a bounded pattern (32-byte announcement before the body; announcements within a key, up to the `IdentityDoc` key and down from the `IdentityDoc` and `DeviceList` keys only; pull on first write and at the cadence; offer on a membership change only to nodes newly responsible for that key), with a per-seal message bound in 2.7 path 4, 2.10 and card S8a; device ids are 1 to 127; intro refusals for a sealed target answer `DENIED` on the mailbox protocol (ADR 0021 §2.7), with `PutIntro` re-reading the sealed state after its commit (2.5, S3c, section 7); the fork claim narrowed, "quorum-signed" defined, the sealed administrator unable to outrun its own entry, and the `T → Q1` against `T → E → Q2` fork deferred to a general PS-042 fork-choice rule with a required test (2.8, S6b, R16); closed-request seals kept as long as the request entry (2.6); card owners and reviewers aligned with the studio role table, S11 and S12 split, restore and link refusal (S4d), CLI and Node.js exposure (S5d, S5e), MLS seventh check on PS-187 (S13); re-counted at about 58 points plus a review and the fork choice; section 10 records the technical director's view as of this review |
| 2026-10-24 | PS-526 (third technical-director review, before QA) | Fork choice: tip-only governs where a node appends, and the choice between sibling branches is made by the fork rules independent of arrival order, with the `E` against `Q` test in S6b (2.8 item 3, section 3, section 6); seal flood: the down announcements cost `(2 + D)·k` lookups and `(2 + D)·k²` announcements whatever `B` is, an amplification bounded once per admitted account (2.7 path 4, section 3, checklist); S8a criteria, cadence without a spec value, S6b split into S6a and S6b (about 64 points in all), the timing note for R13, process notes (section 6) |
| 2026-10-25 | PS-550 (rework after the independent review PS-528: 1 HIGH, 3 MEDIUM, 7 LOW, 3 INFO; on ADR 0011 §2.7, ADR 0023 §2.7 and ADR 0024) | F1: 2.8 rewritten: the seal is a governance side entry folded in by a checkpoint (S1 to S5), the *administrator sealed* entry, its wrapper, appender, tip-only append, re-append and four fork rules withdrawn, the three false claims ("no older position", the sealed-vote rule, the lower-entry-hash tie-break) withdrawn by name, Exploits A and B stated with their refusal, witnessed finality and test W23, the ADR 0023 §2.7 requirements (S4 exemption, closing-state local votes, replacement in every network, two-administrator row) marked pending Q3(a), (b) and (c), defined once in section 10.1; 2.10, section 3, R13 and the timing note rewritten, R16 withdrawn, R17 and R18 added. F2: 2.7 path 6 (governance delivery without user action, confirmation, what the seed holder can still do). F3: the seal-only first message (2.4 item 3) and a seal applied from any decrypted frame, with the bypass analysis (2.6). F4: a device that receives its own seal re-publishes it before it stops (2.6). F5 to F14 applied where they are design (2.1, 2.4, 2.5 step 3, 2.6, 2.7, 2.8, 2.9, section 3) and routed in section 11.1. Cards S6, S6a, S6b rewritten; S4e and S5f proposed (S4e split in rework r1); about 62 points plus the review. User decisions Q1 to Q7 recorded as decided (2.9, section 6, section 10) |
| 2026-10-25 | PS-550 (rework r1 after the technical-director review TD-PS550: 1 MEDIUM, 4 LOW, 1 INFO; producer decisions) | 1: the closing state may sign its own replacement after a seal only if this device did not sign that seal (a seed holder's); after its own seal it signs nothing (2.4, 2.6, 2.9 item 4, the Q3(b) definition in 10.1). 2: the path 1 read-back asks a random responsible node other than the one whose answer it counted; a one-node network is confirmed by its node; full replication asks any other node (2.7). 3: "no longer an administrator" is computed by the client from the synced log, never from a gateway's answer (2.7 path 6, 2.9 deletion). 4: sections 7 and 8 name the ADR 0011 §2.6 amendment (merge list, point 6.5, I1, I2, I4, decrypt-then-bind) and the spec §4.5 change for the seal-only exception (cards S12b, S12a). 5: S4e split into S4e (`pigeon-crypto`), S4f (`pigeon-core`) and S4g (`pigeon-sdk`); about 66 points, about 71 in all. 6: F14 own-record compare goes to S5f. Follow-ups outside this card: PS-570 (a seal against the provisional head), PS-571 (ADR 0023 items of ADR 0024 section 8) |
| 2026-10-25 | PS-572 (rework after the re-review of PS-528: 3 MEDIUM, 3 LOW, 4 INFO) | N1: "frozen" and "delivered" count only after a read-back from a member node other than the one the seal was handed to, preferably a witness (without it only where a network with no other member node counts only on a governance log the device held before the seal, never on one a gateway served afterwards (2.7 path 6)); re-delivery at each start also while frozen; the "lost" state; a member node offers seals it stores by other paths to its governance intake (2.7 path 6, 2.9, 2.10). N2: the seal-only first message goes to every active device of every contact, always, with its cost and privacy trade-off (2.4 item 3, 2.6, 2.7 path 3, section 3). N3: the refusal of Exploits A and B is limited to displacement; a seal that reaches the witnesses before an entry that needs the sealed key is justified kills it, the owner's expulsion included; `seal_account` names entries in flight and the checklist seals after they are final; no mechanism, with the reasons; R13 raised, R19 added, timing note rewritten (2.4, 2.8, 2.9, 2.10, section 3, section 4). L1: order of path 6 and the closing state's replacement (pending Q3(b)); L2: "lost"; L3: restore and link re-publish by paths 1, 2, 4 and 6 (2.6, 2.7). I1 to I4 routed (section 11.2); PS-570 named as an open dependency. S5f 3 points: about 67 points, about 72 in all |
| 2026-10-25 | PS-572 (fix-before-QA list of the technical director's approval, TD-PS572: 6 LOW, 3 INFO; N3 decided by the producer on PS-572: no mechanism, the user may reverse it) | 1: a read-back node that answers without the seal receives it on the same connection, and each start re-delivers to the gateway and to a random member node (2.7 path 6). 2: a device with no log held before the seal never applies the one-member exception (2.7 path 6). 3: the L1 hold also holds paths 1 and 2 toward that network, with its limit (2.6). 4: way 3 is a real gain for the seed holder, conclusion unchanged (2.8). 5: S4e and S4f rows name the I1 exception and the active sender (section 6). 6: a seal-only first message is done per contact device once accepted, never re-sent; every own device that receives the seal sends it too (2.4 item 3, 2.6). INFO: issuing side about 17 points; the intake trigger; "lost" from this device's record only; follow-up PS-573 (section 11.2) |
| 2026-10-25 | PS-572 (QA reject BUG-014) | The limit of the one-member exception (a network with no other member node counts only on a governance log the device held before the seal, never on one a gateway served afterwards) is stated in 2.7 path 6 and repeated with the same words in 2.9 checklist item 6 and "Deletion", 2.10, section 6 (S5f), section 11.2 (N1) and the PS-572 row; the N3 conclusion reads "decided by the producer on PS-572: no mechanism; the user may reverse it" (2.8, section 11, section 12) |
| 2026-10-25 | PS-580 (SL-PS580) | 2.4 item 3, 2.6, section 6 (S4g): the seal-only first message through the intro fallback is throttled by ADR 0021 Q7 (100 per hour, burst 20 per source prefix) and Q11 (prefix share); table for 20, 100 and 500 contact devices (120 told in the first hour at most; 500 take 4 h 48 min), and the sender's order (grant sends first, then by recency), pace (reacts to refusals, no guessed rate, no address change), retry (while the app runs and at each start, never given up), duplicate cost of own devices behind one prefix, and the user notice (one line, no cause, no promise). Options for the limits listed with their risk; none taken, no limit changed. Open point for the producer: the deletion of 2.9 does not wait for this queue (options a, b, c). No rule of the node, the record or the wire changes |
| 2026-10-25 | PS-580 (SL-PS580, user decision relayed by the producer) | **Decisions recorded.** User, 2026-10-25: (1) the deletion of 2.9 waits until the seal-only queue has drained, and the PS-573 delete-anyway screen names "x contacts not yet told" and lets the user delete now ("(a) as the default, plus (c)"); 2.9 "Deletion" gains the condition and a new block "Deletion and the seal-only queue" (what stays on the device and for how long, why it is accepted); the open point in 2.4 item 3 is marked decided. (2) The client pause and backoff numbers of 2.4 item 3 (36 s per refused target doubling to 30 min; 3 refusals in a row pause the node 36 s doubling to 300 s; a "full" answer pauses 5 min doubling to 30 min) are the defaults of validated client settings for S4g. No node limit changes. The producer adds the row to the spec §1 decision table and the S4g and deletion criteria to `planning/tasks.yaml` |
| 2026-10-25 | PS-580 (fix before QA, TD-R580) | 2.9 "Deletion and the seal-only queue": the times count app-open time, there is no limit, and "delete now" stays offered for the whole wait; a device that receives its own account's seal follows the same rule (its key deletion waits for its own queue by default; the full-screen notice offers "delete now"); one sentence in 2.6. No other rule changes |
| 2026-11-01 | PS-852 (security lead SL-PS852) | Seal drops point to ADR 0024 §2.9 ("Seal keeping", stated once by PS-570) instead of restating "administrator after the provisional head" or V3: 2.7 path 6 step 2 (the S1 intake: the account is one whose seal a node keeps, kept seals pending or held for the witnesses, a newly verified kept seal relayed, at most one per account; the offer condition for seals stored by other paths; the re-offer when the log adds the account is unchanged, ADR 0024 §2.9 cites it), 2.8 item 1 (same S1 restatement), "Why no mechanism closes ways 2 and 3" (the seal step stays disabled until the handover is final, so the seal is dropped under §2.9), R19 mitigation, the bootstrap row of 2.10 (sync ships every kept seal) and the S6 row of section 6; the status block marks the PS-570 dependency resolved. No rule changes |
| 2026-11-01 | PS-853 (security lead SL-PS853) | The read-back of 2.7 path 6 asks a member node by `account_id` for the seal it keeps of the account (answer: that seal or "none", so one seal at most, whatever the size of the keeping set) and counts one held for the witnesses as well as a pending one (ADR 0024 §2.9), with the reason in the text: the client cannot tell which kind a node holds (it depends on the node's provisional head, which moves on head messages alone), both are dropped only when the account leaves the keeping set, both are relayed and both make a witness apply H4 c; so no seal is shown delivered that a node may drop where a pending one would stay, and the client no longer re-delivers without end in the case of ADR 0024 test W6 c. The 2.10 DoS row states the read-back's cost. "delivered" covers a kept seal of either kind and also holds after a successful read-back while no done state holds ("delivered, not read back" before it); "frozen" keeps "every pending seal applied" (a held seal's account is not in the set after the provisional head) and states the W6 c outcome. "Pending" kept, with the reason added in place: path 6 steps 3 and 4 and 2.8 item 3 (only a pending seal can be listed, ADR 0011 §2.7 V5; the zero-administrator seal is held only while an unjustified replacement holds the provisional head); 2.8 item 6 unchanged (a seal set that holds every administrator holds pending seals by definition); 2.9 checklist item 6 "confirmed by a read-back (2.7 path 1) or pending" and the pending deletion step of 2.9 unchanged (another sense: the directory read-back and a step not yet done). Aligned: S5f (the count, and a test of the W6 c read-back outcome with a negative control), S6 (the relay of newly verified kept seals, the read-back answer by `account_id` carries a held seal, test W6 c), the F2 row of 11.1. The "what the seed holder can still do" row of 2.7 and the revocation row of 2.10 no longer call the W6 c case the open card PS-570. Not changed here (outside this card): the client's refusal of a checkpoint that omits "a valid seal it holds" (2.8 item 3, ADR 0011 §2.7 S4) also covers a held seal that the checkpoint cannot list; follow-up for ADR 0011 S4 (card PS-854). Fix-before-Done list of TD-PS853R: the cost of a pending-only read-back stated exactly (each failed read-back costs a hand-over and a further read-back while the node asked heads for the replacement); the S5f test's held-back heads cover every node the client may ask, and its negative control is the first read-back returning "none"; the 2.10 DoS row charges the read-back request to the per-connection bucket of ADR 0014 §2.1; the read-back paragraph and steps 3 and 4 rewrapped |
| 2026-11-01 | PS-854 (security lead SL-PS854) | 2.8 item 3: the client's S4 refusal points to ADR 0011 §2.7 S4 as amended: it covers a pending seal, a seal of an administrator of the checkpoint's epoch state; a seal held for the witnesses is no reason to refuse a checkpoint whose parent is the client's head (under R1 the only ones it approves), while a checkpoint on an older parent where that account is an administrator is still refused (the epoch-state test decides; fix-before-Done of TD-PS854R) (ADR 0024 §2.9, test W6 f). Before, "omits a valid seal it holds" also covered a held seal that no checkpoint on that branch can list, so an honest administrator could approve nothing above a replacement of the sealed account that was not yet final. No security property changes: the refusal still covers every checkpoint whose state has the sealed account as an administrator, the only place where an omitted seal leaves its key a vote (S5); the reason is in the ADR 0011 row of card PS-854 |
| 2026-11-01 | PS-860 (security lead SL-PS860; TD-PS856R INFO 4) | 2.7 path 6: the read-back sentence that the request "tells the node nothing the hand-over of the seal does not" is scoped to the sealing client and the sealed account's devices, because the relief from R3 (ADR 0024 §2.11, card PS-856) sends the same seal query from another administrator's client; a new paragraph "Second use of the seal query" points to ADR 0024 §2.11 for the trigger, the conditions and the freed vote, and states the cost and DoS bound of that use (per node: one lookup by `account_id`, at most one 3 412-byte seal, the per-connection bucket of ADR 0014 §2.1, the extra hand-over to the gateway dropped by a lookup; per client: one query per needed administrator and head change plus the fallback after "none" over the member nodes of the held log, whose per-node limit ADR 0024 §2.11 does not yet state, nor a fallback on an answer that fails S1, open point) and what it reveals (no oracle beyond the log; a lying "none" only delays; the new link between the asking connection and an administrator account, already held by the gateway, extended by each fallback; the route of PS-540 must serve this use). The 2.10 DoS row names the second use. No rule changes |
| 2026-11-01 | PS-861 (security lead SL-PS861; SL-PS860 follow-up 1, LOW liveness; TD-PS860 INFO) | 2.7 path 6, "Second use of the seal query": the open point is closed, because ADR 0024 §2.11 now states the rule (card PS-861): the client falls back to the next member node on every answer that does not pass S1 ("none", seal bytes that fail S1 at any step, "yes", an error code, an empty answer, a closed connection), not only on "none"; each member node is asked at most once per needed administrator and per change of the client's provisional head (or per start), and never while its earlier request for that administrator is unanswered (a concurrency bound of needed administrators x member nodes in flight, whatever the head-change rate, since ADR 0024 §2.16 bounds head delivery but not how fast a witness signs new counters; the rate at each node asked is bounded by its per-connection bucket, ADR 0014 §2.1), gateway first, ending at the first answer that passes S1, with no timer (ADR 0024 P6) and nothing more asked once every member node has been asked until the provisional head changes; the worst case is needed administrators x member nodes requests per change of the provisional head or per start, with the source of each factor (epoch state, the held log, ADR 0024 P8), the in-flight cap as a concurrency bound and each node's per-connection bucket as the rate bound, and no new number. Fix-before-Done of TD-PS861: the ADR 0024 §2.16 wording, the two bounds stated apart, and the path 6 lines reflowed. The intro sentence, the "Cost and DoS bound" bullet, the "What the query reveals" bullet (fallback on an answer that fails S1; the link reaches at most every member node of the held log per head change) and the 2.10 DoS row follow. TD-PS860 INFO: "the seal is a public record" cited 2.3 (why the seal is not the rejected move); it now cites 2.1 (signed bytes and wire form; "The public keys" row) and 2.9 (re-publishing a seal needs no secret, public bytes) |
| 2026-11-07 | PS-1025 (technical-director TD-PS1025) | Body rewritten as the decision in force; no rule added, dropped or changed in meaning; section numbers, numbered items, bold labels cited elsewhere, user decisions, the verbatim tables and the code blocks unchanged; contradictions K1 to K6 listed on the card with both texts (rows below) |
| 2026-11-07 | PS-1025 (technical-director TD-PS1025, summary) | Status block: the card history (reworks PS-550 and PS-572, the review verdicts, the PS-570 dependency) cut; the rule it pointed to kept as the "Seal keeping" line; History line added; history in git 79d8b74 |
| 2026-11-07 | PS-1025 (technical-director TD-PS1025, summary) | Section 1 "Result in one paragraph": the narrative of the review rounds replaced by what the design does about their findings (sections 11.1 and 11.2 keep the map); history in git 79d8b74 |
| 2026-11-07 | PS-1025 (technical-director TD-PS1025, summary) | Provenance tags dropped in 2.1, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, section 3 and the S4g, S5f and S6 rows ("PS-528 Fn", "PS-528 re-review Xn", "Revised after PS-528 F5", "PS-580", "card PS-853", "card PS-856; pointer added by PS-860", "card PS-861", "PS-860, PS-861", "rewritten by PS-550"); sections 11.1 and 11.2 keep the finding-to-section map; history in git 79d8b74 |
| 2026-11-07 | PS-1025 (technical-director TD-PS1025, summary) | Superseded rationale cut: 2.7 path 4, the comparison with the offer pattern of an earlier revision; 2.8 "Withdrawn from the first version" cut to one paragraph that names what is withdrawn and the three false claims; section 6, the earlier point count and its growth, the earlier two-owner S6b; history in git 79d8b74 |
| 2026-11-07 | PS-1025 (technical-director TD-PS1025, summary) | Applied consequences cut: 2.7 path 6 step 2 and 11.2 follow-up (b) (ADR 0011 §2.7, Accepted, bypass row names the intake); section 7, the spec §1 "Account seal" row (exists) and the ADR 0023 numbering line; section 11, the PS-550 and PS-572 lists cut to the ADR 0024 section 8 map, the ADR 0023 row "PS-550" map and the N3 decision; 2.8, the paragraph after the one- and two-administrator table cut to the rule it states (pending Q3(a), the label kept); history in git 79d8b74 |
| 2026-11-07 | PS-1025 (producer ruling on the card, K1) | Section 6 milestone placement (S1 to S5d in M1; S5b and S5d wait for PS-313 in M2) left unchanged: the placement is ruled by PS-546 (spec §1 row "M2 scope and placement", user decision 2026-11-01) |
| 2026-11-07 | PS-1025 (producer ruling on the card, K2) | S8a is its own card, PS-821 (5 points, owner network-engineer, reviewer security-lead; spec §1 row "Card splits of the backlog audit", user decision 2026-10-30), not criteria inside PS-032: 2.7 path 4, the 2.10 rows "Bypass paths" and "Bootstrap and stale-state recovery", the section 3 per-actor table, section 6 (S8a row, review paragraph, added criteria, total re-counted from `planning/tasks.yaml`: 24 new cards 61 points, criteria on 5 existing cards 8, seal 69, all of it about 74), sections 1, 7 and 8, 11.1 (card map, F11); the reconciliation cadence is the criterion of PS-904 |
| 2026-11-07 | PS-1025 (producer ruling on the card, K3) | S4e, S4f, S4g and S5f are cards PS-574 to PS-577: "proposed by PS-550" dropped from their section 6 rows and the total, 11.1 maps each label to its card |
| 2026-11-07 | PS-1025 (producer ruling on the card, K4) | Section 5, Timing: the parts it lists were in the backlog at the decision (device linking is built since) |
| 2026-11-07 | PS-1025 (producer ruling on the card, S6a) | Section 6 row S6a: 3 points (spent), as PS-542 in `planning/tasks.yaml` (standing rule: on points the board and the spec win over ADR text) |
| 2026-11-07 | PS-1025 (producer ruling on the card, K5) | 2.8 and 11.2 follow-up (a): ADR 0011 §2.7 tests 1 a and 2 a (Accepted) hold as written only without witnesses and state the outcome with witnesses, stated in place; ADR 0024 test W6 e stays a pointer (ADR 0024 is Proposed); the sentence that routed (a) and (b) to PS-570 dropped (PS-570 Done) |
| 2026-11-07 | PS-1025 (SL-RULE-PS1025, K6) | 2.9 "What the closing state keeps", the 2.10 Secrets row and the Option 1 security cost aligned with the user decision of 2026-10-25 (PS-580; 2.9 "Deletion and the seal-only queue", 2.4 item 3): besides the identity and post-quantum private keys and the history-access key, the closing state keeps until the deletion the old account's sessions, its received write grants and the registration id and device id that the sends after the seal (2.4 items 2 and 3) need, with the rest of its state as it was on entry and nothing new. No rule changed: the narrower text predated that decision. Deleting at entry what no allowed operation needs is a LOW finding routed to a follow-up |
| 2026-11-07 | PS-1053 (technical-director TD-PS1053; TD-PS1034 follow-up) | Every citation of a numbered point of ADR 0011 §2.6 names its list (merge list, record check list). The rule "a message is accepted only from the active holder of its id" is merge list point 6.5, not point 5 (the cap): 2.4 item 3, 2.6, 7 and 12 now cite 6.5. No rule, value or wire text changes |
| 2026-11-08 | PS-1093 (technical-director TD-PS1093; SL-PS1093-REV fix before Done 2) | 11.2 I3 records PS-570 as Done (ADR 0024 §2.9 states the seal keeping). No rule change |
| 2026-11-08 | PS-1092 (technical-director TD-PS1092; security-lead SL-RULE-SLOTS Q1, user delegated 2026-11-08: safest, security-lead pick) | Section 4, R1 (a client or node that never receives the seal) names its ends: PS-821, PS-036 and PS-910 (the F20 e2e), all already under Gate M2 (PS-038), pinned by the F19 and F20 e2e; the remainder is a verifier cut off from every propagation path, outside the attacker reach this ADR states. No rule, value or test changes |
| 2026-11-08 | PS-1099 (technical-director TD-PS1099; SL-PS1092-REV FU1) | 2.5, why a node does not refuse a `Put` for a sealed account: the header disappears with the adapted sealed sender of milestone M4 (card PS-1081; spec §1, decision-log row of 2026-11-08), not Phase 2. Placement only; no rule, value or test change |
