<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0025 — The temporary bundle of device linking: layout, signature, invitation code, wire and provisioning

- Status: **Accepted** (2026-10-28). The security-lead review SL-R3 of the design approved it on 2026-10-25, and the
  user decided LV1, LV2, LV8, LV10 and LV11 the same day (section 7). Each later amendment was approved by its own
  security-lead review. Custom construction: **yes** (a new signed object of a temporary identity, a new hash over it, a
  node-side gate that opens a temporary intro queue, a close proof and a confirm proof, the layout of the provisioning
  payload and the step-3 reply that carries the key the existing device lists, the overflow batch and its count record,
  the record of offered keys and the recovery's unconfirmed-listing mark).
- Spec: [`v1-design.md`](../architecture/v1-design.md) §3.8 holds every value and rule below (also §3.1, §3.2 steps 1
  to 4 and the text-code parser, §3.4, §4.3, §4.5, §4.8, flow F06)
- **Amends spec §3.11.5 (ADR 0011 §2.6)** (the CB1 bypass bullet: the provisioning is no longer an exemption but goes to a verified
  linking target, 2.8.1; and the scope of its linking bullet, A1) and, by sentence, spec §4.5.4, §4.5.5, §4.5.8 and
  §4.5.12 and ADR 0021 §2.11, ADR 0013 row 16 and spec §4.9.4 and §4.9.9 (section 8). **Closes ADR 0014 O3** (how the existing device
  downloads the temporary bundle).
- Related: spec §3.13.10 [A5], §3.13.3, §3.13.7; ADR 0011 §2.1 to §2.6; spec §3.12.2, §3.12.6; ADR 0013 rows 9, 13, 14, 16;
  spec §4.9.4 to §4.9.7; spec §4.5.3 to §4.5.8 and §4.5.12; ADR 0022 and spec §3.7.5 (a sealed account is never
  activated); ADR 0026 (private networks); ADR 0027 (own-device notice)
- Primitives: only `XEdDSA` (libsignal `calculate_signature` and `verify_signature`), SHA-256, a libsignal PQXDH
  session (X25519 and ML-KEM-1024) and libsignal key generation. Nothing new is derived with HKDF and no primitive is
  introduced. Crockford base32 is an encoding, not a primitive. The pinned versions are those of `Cargo.lock`.
- Non-goals: the user interface of F06; the `DeviceList` merge mechanics of step 4 (spec §3.10.4, spec §4.9.4);
  own-device sync (Phase 2); how a gateway forwards a request to another node (ADR 0014 O1); a linking path through a
  private network's gate (2.14).
- Amended 2026-11-13 by PS-1190: standard form; values moved to the spec; history left to git.
- Amended 2026-11-15 by PS-1180: the real `AccountId` commits to an ML-DSA-87 key (ADR 0012 §2.4), so the identifier of the temporary identity, which has no post-quantum key, is its own type with the v1 formula (2.3, "The temporary id"); the Kyber prekey is ML-KEM-1024 (ADR 0012 §2.6). No wire value of the bundle changes.
- Amended 2026-11-15 by PS-1260: 2.6.1 step 10 (a stored-account refusal is defence in depth under the `AccountId` v2) and 2.8.4 (the reply envelope of a temporary identity carries the fixed all-zero claim, A1 reads key and device only); the spec §3.11.1 sizes in 2.8.2 follow ML-DSA-87; 2.8.4 adds a wire rule (the fixed claim marker and its refusal, spec §3.8.9 A2) and no layout or length changes.
- Amended 2026-11-14 by PS-1098: 2.8.4, "Recovery from the seed": the give-up also serves a confirmed or linked profile stuck beyond the re-sign window.
- Amended 2026-11-14 by PS-1097: 2.8.4, "Recovery from the seed": a recovery whose kept publication was signed for a node that never returns moves it to another node 24 hours after the first refusal.

Layout: sections 1 to 8 are Nygard's context (1), decision (2 and 7), rejected alternatives (5) and consequences (3, 4,
6, 8). The numbers 2.1 to 2.14, the labels E1 to E9 and E7a, N0 to N9, A1 to A9, D0 to D8, B1 to B4, C1 to C5, T1 to
T24, R1 to R18 and LV1 to LV15 are cited from the spec, other ADRs, the threat model and the code, and stay stable.
The threat table (3), the residuals (4), the abuse cases of 2.9 and 2.10 and the checklist (6, cited by item number) are
audit records the security lead checks one by one; they sit outside the page budget (SL-REV-PS1190 D5, extending
SL-REV-PS1186 D3).

## 1. Context

A new device has no account, no key the account knows and no profile. To receive the seed it needs a channel to an
existing device that the user can check with their own eyes, built from nothing but a QR code, a public node and a
check code. Spec §3.2 fixes the user steps: the new device shows a code that names a node, a temporary id, the
fingerprint of a bundle and a nonce; the existing device fetches the bundle, checks it, asks the user behind a password
or presence gate and sends the seed as a normal libsignal message; both compare the account number; the existing
device lists the new key in `DeviceList` v+1. What the steps leave open is the construction:

- what the bundle is and which key signs it (2.1 to 2.3), and how a node accepts it and opens a temporary intro queue
  for it without trusting the publisher (2.5, 2.6);
- the invitation code, its parser and the check codes (2.4);
- how the existing device authenticates what it fetched (2.7);
- the provisioning and the reply: a message that carries the seed and a channel back, authenticated to the device whose
  check code the user confirmed, without a `DeviceList` entry for that device yet (2.8);
- what the node and everyone else learns (2.11), and which network the code names (2.14).

Fixed elsewhere: the temporary intro queue, its limiter and the linking reserve (spec §4.5.8); the order "the
existing device publishes `DeviceList` v+1 first" (spec §4.9.4); the encrypting exit of the seed (spec §3.13.3); the
rule that every signed or hashed byte string has one canonical encoding (spec §3.13.7). The provisioning was once an
exemption from the first-message binding CB1 (spec §3.11.4): it needed no channel back. The step-3 reply needs one,
because the key that enters `DeviceList` v+1 gets full device authority (2.8.1, 2.8.4).

Every blob names its sender's account to the node that stores it: the clear envelope header and a libsignal
`PreKeySignalMessage` carry the sender identity key (spec §4.8; the adapted sealed sender of milestone M4, card PS-1081,
removes the header). This is the main privacy cost of linking (2.11, R7).

## 2. Decision

Values and rules: spec §3.8. This section says what was decided and why.

### 2.1 The values of one linking (spec §3.8.1)

The new device makes a temporary identity key pair, a temporary device key pair, a registration id, a signed and a
Kyber prekey and a 16-byte nonce for one invitation. They live in memory only and are wiped when the invitation ends.

- **Why the nonce is OS only.** ADR 0013 row 16 allowed a hedge with `HK` "if the new device's profile is unlocked". The
  profile is made only by linking, so `HK` never exists at that moment, and hedging the nonce alone with another
  profile's key would add nothing: a broken generator would already have broken the temporary key pairs.
- **Why a constant device id.** The temporary identity has no `DeviceList`; the id only names the queue, the libsignal
  address and the responder of CB1. A field that may hold only one value is a second encoding waiting to happen.
- **One type, one signer.** `TemporaryIdentity` is the only type that can sign `pigeon.linking-bundle.v1`. The account
  identity has no function that signs it, so an existing device can never sign a linking bundle under the account key
  (the bundle would name the temporary id of the account's own identity key, which is never its `AccountId` (2.3) but would still tie that key to a public temporary queue). Zeroize-on-drop is proven against the field types, not by a hand-written
  marker on the outer type, so a new secret field cannot be forgotten. The temporary session record is memory only on
  both devices, so a restart of the app ends the invitation.
- **Residual (R9).** libsignal's own prekey and session records, and its copies of decrypted plaintext around
  `message_decrypt`, are not wiped by libsignal (ADR 0001 §3). Process hardening (spec §3.4 invariant 4) is
  the backstop, as for every session.

### 2.2 `LinkingBundle` version 1 (spec §3.8.2)

A fixed layout of exactly 1 881 bytes: one encoding, no protobuf inside the signed bytes, the bundle travels as one
opaque `bytes` field. It reuses the field set of the spec §4.9.6 device bundle, so the canonical checks apply
unchanged.

- **No `account_id` field.** Every reader derives it from the identity key, so there is no "claimed versus derived"
  comparison to get wrong (2.3).
- **No nonce inside the bundle.** The bundle is public at the node and to every fetcher; a nonce in it could no longer
  prove that a provisioning comes from someone who saw the code (N4, T11).
- **No coefficient check on the Kyber key.** It gets its type byte and length, the posture of the device bundle of spec §4.9.6;
  a malformed key makes the existing device's encapsulation fail or produce a provisioning nobody can open, which harms
  only the publisher's own invitation.

### 2.3 What is signed, and by which key (spec §3.8.2)

- **The temporary id.** The temporary identity is classical only and lives for minutes. Its identifier, the "temporary id" of this ADR, is `SHA-256("pigeon.account-id.v1" || identity_public_key)`, the 53-byte v1 formula, in its own type that has no conversion into an `AccountId` and no trait in common with it (spec §3.13.7). The real `AccountId` is `SHA-256("pigeon.account-id.v2" || identity_public_key || 0x87 || pq_key_hash)` and commits to a post-quantum key that a temporary identity does not have, so the two kinds of id are in different hash domains and one is never the other. Where this ADR says `AccountId` it means the real account.
- **The identity key, not the device key.** spec §4.5.8 requires the bundle to be signed under the key whose hash is
  the temporary id: the temporary id commits to that key and to nothing else, so only that key can tie the
  device key and the prekeys to the id the code names. The domain is of the identity-key kind because that key also
  signs the two libsignal prekey messages.
- **No signature by the temporary device key.** A publisher that puts in a device key it does not hold binds a queue
  nobody can read, under a temporary id only it can sign for. Nobody else is harmed, so a proof of possession at publish
  time buys nothing; possession is proven at every `ReadIntro`, `CloseLinking` and confirm.
- **No ML-DSA signature.** Spec §3.12.6 dual-signs long-lived public records against a future forger. A linking bundle
  is useful for at most 120 s plus the grace, and the temporary identity has no post-quantum key. The confidentiality of
  the provisioning is post-quantum through PQXDH (the ML-KEM-1024 prekey of the bundle), which is the property that matters
  after the fact (T15).

### 2.4 Fingerprint, invitation code and check code (spec §3.8.3)

- **Fingerprint.** Given the derived temporary-id check it is redundant against a forger without the temporary identity
  key, by design: it is the spec's commitment, it makes the existing device's first check a cheap byte comparison, and
  it stops a node from serving any other bundle the same key might have signed.
- **Code and parser.** The payload layout follows spec §3.2 step 1. One parser serves the QR and the text, a fixed
  maximum is checked first, and the base32 decode refuses a wrong padding length or a non-zero padding bit, so one
  payload has one text form up to case and separators. A refusal never echoes the input.
- **Two numbers, two meanings.** The check code (steps 1 and 2) is derived from the temporary account, which both
  devices read from the same bundle whatever was provisioned: it says only that both read the same bundle. The account
  number (step 3) is the same function applied to the provisioned account, so it catches a new device that accepted
  another account's provisioning (T12, R6). It is never the contact safety number of ADR 0012.

### 2.5 The wire, on `/pigeon/mailbox/1` (spec §3.8.4)

- **Why this protocol and not `/pigeon/directory/0`.** The temporary bundle is not a directory record: it has no version
  floor, is never replicated, lives for minutes and exists only to open the temporary intro queue, which is part of the
  mailbox protocol's intro service (spec §4.5.11). A directory kind would add a record kind with none of the
  directory's rules.
- **`CloseLinking`** exists because spec §3.2 says the code is withdrawn together with the QR, and because the cap of 2
  live bundles per prefix would otherwise block a quick retry for up to 3 minutes.
- **The cap comes from the first byte.** Protobuf would otherwise skip a leading unknown field and parse a confirm of
  about 131 000 empty names under the overall cap, and a `oneof` keeps the last body, so a short put followed by a
  confirm body would pass the cap of a put. Both are refused before protobuf runs.
- **Answers** reuse the existing codes; `DENIED` is one answer for every authenticity failure, an unknown or expired
  account and a refused close or fetch, as elsewhere on this protocol.
- **Connection class** N for everything that names an account, so the existing device's fetch, `ReserveIntro` and
  `PutIntro` never share a connection with its own-mailbox requests (spec §4.5.12).

### 2.6 The node (spec §3.8.5)

#### 2.6.1 `PublishLinkingBundle`: order of checks

Cheap before expensive, counters and lookups before any signature (spec §4.9.5: no signature work for what a counter
refuses), the same order on every node. The token is spent at step 6 whatever the later steps answer, so a stream of
bundles with bad signatures costs the sender its allowance. A peer without the temporary identity key fails at the first
verification (the bundle signature covers the other two); a peer with its own fresh key can force all three; either way
one token of its own prefix pays.

- **Step 10 refuses a stored account** so that a real account's intro queue is not bound at publish time: `queue_owner`
  prefers the binding over the custodian. Under the `AccountId` v2 it is defence in depth and cannot fire for any
  bundle, signed or not (step 10 runs before the signatures of step 12): a temporary id is `SHA-256("pigeon.account-id.v1" || key)` and a real `AccountId` is
  a hash under `pigeon.account-id.v2` over two keys (2.3), so no key, the account's own identity key included, makes
  one equal to the other short of a SHA-256 collision between the two hash domains; and 2.1 forbids by type that the
  account's identity key signs a linking bundle. The step stays so that no later change of either formula can bind a
  real account's intro queue. The refusal is publish-time only; an `IdentityDoc` that arrives later does not drop the
  binding, which dies with the invitation within 180 s.
- **Byte-identical retries** are answered as applied and never extend a lifetime, so a retry is not a way to hold a slot.

#### 2.6.2 The witness `VerifiedLinkingBundle`

The obligation that `IntroService::open_linking_queue` trusts its caller to have verified the bundle becomes a type: no
code path can bind a temporary queue without a verified bundle. The witness is staged so that the node runs the retry,
lookup and cap checks on the canonical bundle before it pays for three signatures; the existing device runs the three
stages in a row. The same witness gives the existing device the identity key, the registration id and the prekeys for
its verified linking target (2.8.1).

#### 2.6.3 Lifetime and deletion

All times run on the node's clock from the commit; no client value extends them. Why the grace is what it is: LV1
(section 7).

#### 2.6.4 `FetchLinkingBundle`

The bundle is public to whoever knows the temporary id, and a fetch changes nothing. The node does not count
fetches and does not make them single-use, because a racing observer could then lock the user's own device out.

#### 2.6.5 `CloseLinking`

A close is never needed for safety (expiry deletes everything). It frees the prefix's slot and the reserve early and
makes "withdrawn together with the QR" true at the node. The new device does not close when the QR display ends at 120 s,
because a provisioning may still be in flight during the grace. There is no stand-in-key verification for an unknown
account: whoever knows a temporary id can already learn whether it is live with a fetch, so equal work would
hide nothing.

#### 2.6.6 Limits

The cap of 2 live bundles per prefix is the user's decision of 2026-10-24 (ADR 0021 Q10); the publish rate and the
per-node cap are LV2 and LV7 (section 7). **A full bucket map refuses a new prefix** and never evicts the oldest
bucket, because eviction let an attacker that rotates prefixes reset a victim's limit; the cost is the lockout of new
prefixes counted in T4 and R2.

#### 2.6.7 What the node stores

Everything about an invitation is in memory except the blobs of its temporary queue; the node never sees the nonce, the
seed or a grant in clear.

#### 2.6.8 `ConfirmLinkingIntro`

The new device deletes the blobs it processed so that a read capped at 64 blobs or 1 MiB can page past them (2.8.3).
The confirm is a deletion under the temporary device key, not an answer to a writer.

- **The name is `SHA-256(blob)`, not the store's row id.** Row ids are one counter over every queue, and their gaps would
  tell the reader how many intro blobs others wrote. The plain digest needs no storage, is the same on every read and
  after a restart, and tells the reader nothing it does not already hold.
- **A bad proof costs the same as a good one.** Verifying against the service's stand-in key when no binding exists
  makes a closed, expired or foreign queue cost the same signature check as a bound queue with a bad proof.
- **The oldest window is enough.** A device names only blobs a read returned, and a read returns the oldest blobs up to
  the caps; later writes come after them and deletes only remove, so every named blob still stored is inside that window
  and the confirm never reads or hashes more than a read returns.

### 2.7 The existing device: fetch, authentication and refusals (spec §3.8.6)

The order E1 to E9 runs before anything is shown as "ready to send". The address in the code is a hint: the final
`/p2p` peer id authenticates the node, which stops a network attacker from answering in its place. E5 compares the
**derived** temporary id with the code's, which is the spec's rule that the temporary id in the code must be the v1 hash of
the key of the bundle that was fetched and checked.

What an attacker can change in the code (the node address, the fingerprint, the account id, or all together), the check that
catches it and the result are T7 to T10 (section 3); the check code of E8 is what stops a complete code of its own.

The put retry of E9 raises the cost of a queue-full observer from filling the queue once to refilling it after every
confirm, inside the ticket limits of spec §4.5.8; it does not close R2. The count of nine is enforced because the
deadline alone could stretch the attempts; nine is an upper bound, since at the default limiter about 5 puts happen
before `ReserveIntro` is refused.

### 2.8 Provisioning (spec §3.8.7 to §3.8.11)

#### 2.8.1 The message

- **A verified linking target replaces the CB1 exemption (amends spec §3.11.5).** CB1 rule I1 binds only a session
  started from a verified remote device, which normally comes from a verified `DeviceList`; the temporary device has
  none. The provisioning used to be the one exemption (no frame, no session record, no send), but the step-3 reply needs
  an authenticated channel back to the existing device, and the account identity alone would only say "a seed holder",
  not "the device whose check code the user confirmed" (alternative 15). The target is therefore built only from the
  `VerifiedLinkingBundle` of E5, by `pigeon-crypto`, and no other path may build a target without a `DeviceList`.
  The refused reply (kind `0x02`) carries no key and no grant, so it runs no R3 fetch and a refusal never depends on
  the network.
- **No one-time prekey.** Without one a first message can be replayed, but the new device accepts at most one
  provisioning and the signed prekey lives only for the minutes of the invitation, so the forward-secrecy argument for
  a one-time key does not apply.
- **Always the 256 KiB bucket (LV8, section 7; T17).** It needs a new unpad on the receiving side, used only for the
  provisioning, because the normal one refuses a 258 048-byte plaintext whose payload would fit a smaller bucket.
- **The secret exit.** The seed and the private write keys are written straight into one `SecretPayload` whose only
  exits encrypt, so they never pass through a `Vec<u8>` of the padding or frame functions.

#### 2.8.2 Payload layout

One encoding: exact length, strictly ascending entries, no trailing byte. The existing device's own grants are always in
the message, because the new device needs one of them to send the step-3 reply; the room proof (64 networks at most, both
records at their caps, the largest trailer) shows they always fit, and holds only because the plan carries just the
grants of networks the `IdentityDoc` lists (the new device refuses any other, and the store deletes a received grant only when a list revokes its sender device key). The
rest of the grants is the overflow (2.8.6).

**The accepted correspondents.** After the grant entries the payload carries the accounts the existing device accepted (ADR
0021 section 2.5): `u16 correspondent_count || correspondent_count x AccountId (32)`, strictly ascending by the 32 bytes,
none of them the sender's own account, and then the trailer of spec §3.8.13. The version byte does not change (the layout
is replaced in place, and a reader of another layout fails on the exact length). The new device stores the set in the
activation transaction with the grants (2.8.5), so a device that was linked answers the same accounts as the device that
linked it. The reader checks the count against the bound `MAX_CARRIED_CORRESPONDENTS = (258 048 − 5 − 73 − 87 − 2) / 32 =
8 058` and then against the bytes left before it slices or allocates, so a junk blob costs a few comparisons and no hash or
curve work; entries are account ids, not keys, so no entry needs a curve check, and a set that breaks a rule refuses the
whole provisioning (N3). The existing device reads the set from its own profile inside the send: the accounts it holds a
contact of that are accepted correspondents, without its own account; a stranger who is only a contact is never carried,
and a damaged record is left out and counted, not copied. A contact this device verified or marked changed (spec section
3.2) is not carried either: its state belongs to the pinned keys, which the provisioning does not carry; it is counted in
the receipt like a damaged record. The room is shared in this order: the own grants, the trailer,
the set (the longest ascending prefix that fits), then the other grants. A missing grant heals by itself (the correspondent's
first message is answered with a grant, spec §3.8.11); a missing correspondent heals only by a new acceptance on the new
device, so the set goes first. The set is a snapshot at E9 like the grants (R16), and the overflow batches do not carry it.

**The fit, derived.** The room is 258 048 − 5 (padding header) − 73 (frame) − the two records − 87. With an
`IdentityDoc` of 7 372 bytes (one 8-byte network id) and a `DeviceList` of 4 810 (two devices), the typical records of
spec §3.11.1, 245 701 bytes remain before the trailer: about 625 entries at the longest network id (a 393-byte entry) and
about 1 445 at a 32-byte network id (170 bytes), as spec §4.5.5 says. With the largest trailer of spec §3.8.13 and the
same records about 163 000 bytes remain for grants (about 415 entries at the longest network id). The own grants always fit: an `IdentityDoc` lists at most 64 networks (spec §3.10.3), so they
take at most 64 x 393 = 25 152 bytes; with both records at their caps (the frame without its payload is then about
69.0 KiB, spec §3.11.1) about 187 000 bytes remain for entries and trailer together, and the largest trailer
(82 497 bytes, spec §3.8.13, "Size") leaves room for them. The set takes 2 bytes of count and 32 bytes per account from the same room: in the worst case
above, about 187 293 − 82 497 − 25 152 = 79 644 bytes remain, so about 2 480 accounts fit; with the typical records
and no trailer, about 7 600 do. An account above that count is not carried and its next message is a
message request on the new device (residual, availability only, fails closed; counted in the receipt of the existing device; closing card PS-1210, M4).
A batch has 84 bytes more room than the provisioning (its header is 3 bytes, not 87).

#### 2.8.3 The new device, from publication to acceptance

- **N0 publishes before it shows the code**, so every code names a bundle the node holds.
- **N4 is what a node cannot produce.** The temporary bundle is public at the node, so without the nonce the node
  itself could provision the new device with an account of its own (T11).
- **N5 binds the seed to the sender, in two halves.** libsignal authenticated the sender's identity key in PQXDH, and the
  header names an account (the identity key and the `pq_key_hash` claim, `claimed_account`) for which N2 verified an
  `IdentityDoc` carrying both keys. The seed must derive that identity key and, with its post-quantum key, that
  account (`AccountId` v2); either half alone would leave the other key free.
- **N6 decides over everything read.** A single round could show one honest blob and miss the observer's; two accounts
  anywhere in what was read refuse everything. A blob that fails N1 to N5 is dropped silently, so junk can neither end
  the invitation nor enter the decision.
- **Why the full-answer rule has a byte test.** A count-only rule has an escape: above a 1 GiB quota the per-queue cap
  is above 1 MiB (R2), and an observer that writes its own valid provisioning and then 3 blobs of 256 KiB (from one
  prefix this needs a quota of 4 GiB or more, because a prefix holds a quarter of a queue; from several prefixes, above
  1 GiB) gets a 4-blob answer of exactly 1 MiB that a count-only rule calls not full. N6 would accept the observer's
  account, N7 would close the invitation and delete the user's provisioning behind it unread, and only the
  account-number comparison of step 3 would catch it (R6). A byte-truncated answer always holds more than 768 KiB,
  because the node stops at the byte cap only when the next blob (at most 256 KiB) does not fit.
- **Why the confirm.** A read does not remove blobs, so a capped answer would repeat the same oldest blobs and a
  provisioning behind them would stay unread for the whole invitation. Confirming what was processed, the dropped blobs
  included, pages past them and releases the writers' share of the intro budget. The reader names every blob itself and
  never trusts a name the node sent, so a node cannot make it skip, deduplicate or confirm a blob by lying.
- **Why the put retry is bounded by a count.** See 2.7; the deadline counts from `created_at_ms`, which the new device
  chooses within the E6 window, and from a clock that can step back.
- **The deferred sender-`IdentityDoc` check.** The original sender's `IdentityDoc` is not in the provisioning. The
  existing device ran the check when it first accepted the grant; the new device runs it again before its first write
  with that grant, when it fetches the sender's records anyway.
- **N8** applies the sealed-account rule of spec §3.7.5 before activation: a sealed account is never activated.

#### 2.8.4 Step 3: the reply on the provisioning session, and step 4

The reply is one `SignalMessage` on the temporary session: the only party that can produce one the existing device
accepts is the holder of the temporary identity whose check code the user confirmed at E8, which is also the device that
received the seed.

**Why a correspondent cannot get its key listed:** A1 to A6 (T19, checklist item 8).

**The claim of the reply envelope.** The envelope of ADR 0011 §2.6 carries a 32-byte `pq_key_hash` claim next to the
identity key and the device id. A temporary identity has no post-quantum key, so its reply writes one fixed all-zero
marker, `TEMPORARY_SENDER_CLAIM` (`crates/core/src/envelope.rs`), and never another value: an ignored field would give
one reply 2^256 encodings. A1 reads only the identity key and the device id, never the claim, so a blob that names the
pending temporary key always reaches the linking handler and never falls through to the normal inbox, which could start
a session with the temporary identity. The linking handler checks the claim after the reply decrypted on the pending
session (A2); any claim other than the marker is refused with `LinkingError::ReplyClaimNotTemporary`, which wipes the
pending state and ends the linking. A blob that does not decrypt is dropped as before. The claim sits outside the
ciphertext, so the mailbox node that holds the genuine reply can rewrite the 32 bytes, A2 still decrypts, and the linking
ends; so can any party that can alter the blob in transit and still deliver it. This is availability only, the same as
withholding the reply (R18): the user starts the linking again, and no key, grant or account changes. No account has the zero claim (it would be the `pq_key_hash` of a PQ key whose hash is
32 zero bytes, a SHA-256 preimage), so the normal inbox needs no special case for the marker: the account that
`claimed_account` names from the temporary key and the zero claim belongs to no verified device, and the account
compare or the bind fails closed (`the_temporary_sender_claim_is_32_zero_bytes_and_names_no_real_account`,
`crates/core/src/envelope/tests.rs`). The tests of the handler and of the sender: T-T1
`existing::accept::tests::a_reply_whose_header_claims_a_pq_key_hash_is_taken_by_the_linking_handler_and_refused`
(`crates/sdk/src/linking/existing_side/existing/accept/tests.rs`: A1 takes the blob, the refusal is typed, the linking ends) and T-T2
`the_reply_of_a_temporary_identity_carries_the_zero_claim` (`crates/sdk/tests/it/linking_new_device/reply_and_wait.rs`).

**A1 without a pending state:** a lost reply is availability only (R18).

**A9 and the failure rule.** The list is signed by the account and kept in the profile before it leaves, so a node
that refuses it, or lies about its answer, can still hold validly signed bytes and pass them on, and every contact or
node that joins it holds K as active from then on: a join never drops an addition, only a tombstone does. Discarding
the kept list would make another list at the kept version a fork that every holder of the first reports (spec §4.9.9); publishing the kept bytes unchanged would list K again, whose grants A9 dropped. So the next gated list revokes
K above `max(kept, held, fetched)`. **A publication of its own that revokes K at once is not part of v1**: it would
need a signature without a gate outside the pending state (spec §3.2 asks for the password or presence before any
`DeviceList` is signed) or a new prompt of its own; it would follow a publication that has just failed, so it needs a
persistent retry job, which is a new denial-of-service surface; and it burns a kept version. What it would buy is
availability only: K's holder is the device whose check code the user confirmed, which holds the seed anyway (T18), or
nobody after the LV12 wipe, so a lingering K exposes no message and gives no authority. The scope is one fact (a
publish request left the device), never the error variant, because a variant can hide a request that reached a node. A
crash that leaves K recorded makes the next list revoke a device that was linked: fail closed, the user links again
(R12).

**Accepted costs.** Publish success is not read back: a node that answers "applied" and keeps nothing makes the existing
device hold grants and an overflow for a key no node lists (R11, R14). It is accepted because the new device's own
verified wait (2.8.5) is the end-to-end check and a read-back would show only that one node served the bytes once. The
request timeout does not count suspend: the `tokio` timer need not count it, so a request in flight across a suspend can
end after LV10 and its answer is taken as it comes. The property that counts, no request starting after LV10, holds.

**Recovery from the seed.** The recovery is A9 applied to a new profile. A node
that holds the `IdentityDoc` and not the `DeviceList` is behind or withholds it (spec §4.9.4 writes the `DeviceList`
second), and starting from an empty list would pick device id 1 and list a device the real list does not know, so the
recovery refuses it before it creates anything. Unlike K in A9, K′ has exactly one holder, the new profile. A recovery
that removed its profile after a refusal would drop the kept list and K′ together: no later list of the account knows
K′ or the kept version, K′ is listed without a holder, the next recovery can sign a list at that same version (an
equal-version fork whose additions a contact that holds the lost list does not take), and where another device took K′'s
id in between, K′ may be the larger key and hold that id at those holders, which makes the real device a standby key that
revokes itself and links again. **So the profile is kept until a verified served list settles K′.** Removing it on the
kept tombstone alone would lose both K′ and the kept version while a node may still serve an earlier kept list that
lists K′. Keeping a profile costs nothing in security (it is a SQLCipher profile like any recovered one); a key listed
without a holder is what the rule avoids. The unconfirmed mark is a change of the own-records store layout, reviewed by
the security lead. R17 covers a profile lost outside the app before its listing was confirmed. A confirmed or linked profile whose publication is stuck beyond the re-sign window (a
restored backup of a key that went on) is the same case from the other side: it has its holder, and no signature of it
can answer the node, so keeping it is a dead end. The give-up therefore also serves it, under the same gate, after the
kept publication was sent again at its node and met the beyond-window answer again, and removes it only through the
same revoking list and a verified served list that shows the key revoked (spec §3.8.9, recovery, point 5; spec §4.9.9). A recovered profile whose kept publication was signed for a node that never returns is not a dead end either:
its batch is signed for that node only, so another node refuses it with nothing sent, and from 24 hours after the first
refusal a resume at another node signs a fresh batch for it, after a list that node serves names K′ as the active holder
of its id (spec §3.8.9, recovery, point 2 case 4; spec §4.9.9, exit O1).

#### 2.8.5 The new device after the reply

The 12-minute wait is LV12 (section 7). The new device holds the account's secrets in memory only until it is
activated: it creates no file, directory or database row before activation, and the
draft that holds its keys (the profile, the root key, the device key and the mailbox keys of the reply, behind the
ports of the linking crate) is erased on every exit. The draft's mailbox vault names `pigeon-store` types but opens no
database. This holds for the new device only: the existing device does write its store while it links (the offered
records and the grants it hands over). A wiped device starts again only when the user asks, so no publish token is
spent and no code is shown with nobody at the screen.

**The device's own records (decision of the security lead under SL-DELEG-ASKS, card PS-1214; no earlier ADR fixed it).**
The activation transaction also writes the `IdentityDoc` of the provisioning frame (N2) and the exact bytes of the
`DeviceList` that listed the device, beside the grants (spec §3.8.10). The bytes are the ones the device already holds
and verified (N2, and the wait of this section), so nothing is signed, nothing is fetched and no second signature of a
version exists. They are verified again as the profile's own records before any write, by the rules that read them back
(`IdentityDoc` for the account of the seed, `DeviceList` under its keys), and the list the bytes verify to must be the
very list that the wait verified and the activation observes, and list the device's key as the active holder of its id,
so the bytes kept are the bytes of the observed list and never another list of the same version. The store takes the
observation of that list (ADR 0027 §2.6) as its proof. Without them a linked device holds no own records, `Profile::published_records` is `None`, and every send and
every grant-only message of the device stops with `OwnRecordsNotPublished`; with them the device sends from its first
moment, as a device that created the account does. The baseline of ADR 0027 §2.6 is unchanged.

#### 2.8.6 The grants that did not fit: the overflow batches

The provisioning carries the existing device's own grants and as many others as fit; the rest is the overflow. The
decision answers four questions: the body of a batch, which session seals it (the temporary session is one-shot, and
the new device's bundle exists only after `DeviceList` v+1), where the existing device writes (the reply carries a grant
and no node address), and the order, acknowledgement and failure behaviour on both devices. The options B1 to B4 (the
session) and C1 to C5 (the address) are alternatives 17 to 23 in section 5.

**B3: the first ordinary own-device session, from the new device's published bundle.** Nothing new: the session, CB1,
the first-message frame and decrypt-then-bind are the existing ones, and the send and accept rules of spec §4.5.5
hold. The costs are operational: the existing device keeps the overflow in memory until the bundle appears (bounded by
LV13) and the bundle fetch spends one one-time prekey of the new device.

**C4: the new device's intro queue at the node that serves its bundle.** It keeps the user decision of 2026-10-24 whole
(no mailbox is ever tied to an account): the queue is named by the account by design (ADR 0021 §1.3, §2.7) and no
correspondent's blob passes through it. The custodian learns only a coarse count of the grants beyond the provisioning
(R15), and the node cannot tell a batch from a first message, so there is no new wire, request or node rule. A bundle
served with a one-time prekey comes from a custodian; one served without it names none, and until the swarm cards (ADR
0014 O1) no D5 candidate may be one (R14). Every cost is an availability cost bounded by spec §4.5.8 and healed by the
intro fallback (R14: tickets, no replication, a shared queue; spec §3.8.11, D6: pacing and the byte sub-cap); a waiting
batch takes only the existing device's quarter, so strangers are not shut out.

- **Batch.** No counter fields: the total is in the provisioning, and a field the reader does not need is a second
  encoding waiting to happen. Padding follows the rule of PS-477 Q2 (LV14): every batch but the last fills the largest
  plaintext anyway, and always padding to 256 KiB would hide only the size of the last batch while being a second named
  exception to Q2 and needing its own unpad path (R15 states what the sizes tell).
- **D4** seals everything first and wipes each plaintext once sealed, so private write keys are in clear in memory only
  until then. **D6** paces one blob at a time because the existing device's prefix may hold one blob of 256 KiB in that
  queue. **D7** never seals a blob twice, so a copy stored twice decrypts only once.
- **D1a watches the list** so a revoked device receives nothing more, and the custodian refuses a `PutIntro` for a key
  that is no longer active as well.
- **No end-to-end acknowledgement.** The new device detects a loss itself by counting against the total the provisioning
  announced; an acknowledgement would need a new own-device payload and a send on the bound session after R3, and after
  its deadline the existing device could not act on it anyway.
- **Only the initiator's batches count** (`linking.overflow.v1`): only a holder of the initiator's key could inflate the
  count, and that device already holds the seed and the account (T18).

### 2.9 Replay

| What is replayed | Where | Outcome |
|---|---|---|
| A captured bundle, at the same node while live | step 9 | answered as applied; no new slot, no longer life |
| A captured bundle, later | step 4 | refused once `created_at_ms` is more than `W` (300 s) old |
| A captured bundle, within `W` after its close or expiry | steps 4 to 13 | accepted again, charged to the replayer's prefix; it opens an empty queue that only the temporary device key can read, and that key is gone (R3) |
| A captured bundle, at another node | that node | the same; the existing device uses only the node of the code |
| A provisioning, into the same queue | N6 | ignored (same account) |
| A provisioning, to another invitation | N1 | does not decrypt (another temporary identity) |
| A `ReadIntro` or `CloseLinking` proof | the node | node-bound, one-time nonce, purpose checked (spec §4.5.4) |
| An old code (a photo of an old QR) | node, E6, new device | the node no longer serves the bundle after 120 s; E6 refuses a stale one; the new device has wiped the identity |

**What "single-use" means (spec §3.2: the code "works once").** The fetch is not single-use (2.6.4). The invitation is
used once because the new device accepts at most one account's provisioning and then closes the invitation (N6, N7), the
existing device provisions a temporary id at most once (E7), and the node deletes the bundle, the binding and
the queue at the close or at expiry.

### 2.10 Squatting and exhaustion

- **A chosen temporary id cannot be squatted.** A temporary queue is bound only by a bundle signed under a key whose hash
  is that id: choosing the id of a victim needs a SHA-256 preimage. A real `AccountId` is in another hash domain (2.3), so
  a temporary id is never a victim's real id; the refusal of a stored account at step 10 stays as written. A live temporary id cannot be taken over.
- **The per-prefix cap is per prefix.** An attacker fills only its own prefix's 2 slots, unless it shares the user's
  prefix (a carrier-grade NAT, the same LAN or reverse proxy, spec §4.9.7). It cannot fill another prefix's slots.
- **The global cap** (16 by default) takes at least 8 prefixes at once to fill. A prefix may publish 10 bundles an hour
  and each lives at most 180 s, so one prefix keeps on average 0.5 slots: holding all 16 for good takes about 32 prefixes
  publishing at their limit. The user's new device then gets `QUOTA_EXCEEDED` and uses another node.
- **The temporary queue and the reserve** keep the spec §4.5.8 residuals, bounded as R2 and R8 state them.
- **The cap alone does not protect the reserve (R8, closed by the earmark of PS-601).** Four prefixes that each publish
  their own invitations and write their 1 MiB share into the temporary queues they opened (a prefix holds at most
  256 KiB of one queue, so each spreads its share over 4 of their 8 queues) hold a default reserve of 4 MiB while the
  global cap still admits other invitations; the user's invitation would then be accepted, the user would confirm and type
  the password, and the provisioning would fail at `PutIntro` with "full". Every live invitation therefore earmarks
  256 KiB of the reserve at publish, and a queue counts for the larger of its stored bytes and 256 KiB, so an
  invitation the node admitted always finds its room. The four prefixes can still fill everything that is not earmarked,
  and then the node refuses the user's next invitation at publish (T20): the user learns it before any password and
  tries another node. The earmark is memory only and goes with the invitation.

### 2.11 What each actor learns

The node of the code and the custodian of the new device's intro queue: spec §4.8, R7 and R15 (a wrong node that relays
the provisioning learns the same as the node of the code, T8). The node of the code also sees the existing device's
id, and holds both ids (the temporary id and the real `AccountId`), so the check code and the account number are not secret from it (R6); it never learns
the nonce or the permanent device key (inside the reply). Network observers are the rows of §4.8. The rows §4.8 lacks:

| Actor | Learns | Does not learn |
|---|---|---|
| The node that stores the existing device's mailbox (step-3 reply) | that the temporary identity wrote to that mailbox (header), when, and from which address | the reply's content |
| Someone who sees the code | the node address, the temporary id, the fingerprint, the nonce; can fetch the bundle, write into the queue within the limiter, and send a provisioning of an account it holds (caught by N6 or at step 3) | the seed; the queue's contents (needs the temporary device key); a way to close it; the real account |
| Existing device | the temporary identity and its keys | nothing secret of the new device |
| New device | the account (by design, after the gate) | |

### 2.12 Strings for the registry

The four strings, their kind and their length are in spec §3.8.12. Rationale: each is of the right key kind (the bundle
domain is of the identity-key kind because that key signs libsignal prekey messages; the close and confirm proofs are
made by the device key), prefix-free, outside the libsignal and protobuf contexts, and checked against the registry by
tests. No HKDF info is registered, because nothing is derived.

### 2.13 What other work depends on

**F-R2a:** under option (a) of 2.14 the new device has no `pnet` key and no membership certificate, so a private-only
account cannot finish linking without hints. ADR 0026 (Accepted) closes it with the trailer, E7a, N3 and N9 (spec §3.8.6
to §3.8.9 and §3.8.13). Still open: the byte value of the public network id (card PS-605). Code state: the trailer, E7a, N3 and N9
are built by card PS-608; until then a private-only account cannot link a device.

### 2.14 Which network, and which address (decided: option (a), LV11)

The new device has no account, so it holds no `pnet` key and no membership certificate: the gate of a private network
refuses it (spec §4.2.3). Out of the box it knows only the public network's bootstrap nodes. A browser reaches a
node only over WebRTC-direct (ADR 0005 W5), a native client dials QUIC (spec §1, "Network"), and flow F24 runs F06 on
the web. The code carries one address.

**Option (a): linking runs only through nodes of the public network.** For: the code layout stays as it is, no private
gate changes, every new device can do it. Against: the metadata of 2.11 goes to a public node's operator even for an
account that chose private networks only; the existing device must be able to reach the public network; every public
node that serves linking must offer WebRTC-direct for F24.

**Option (b): a network and transport selector in the code.** For: an account kept off the public network can link
through a node of its own network. Against: the new device still cannot pass a private gate, so (b) needs a new admission
rule at private gates for a linking-only connection, a new design that no ADR has, with its own review; the code layout
changes (a new prefix such as `psw2`, spec §3.12.2 V16); more parser surface.

**Decision: option (a), confirmed by the user on 2026-10-25 (LV11).** Option (b) cannot work without the private-gate
design and may come later as `psw2`. The caveats are R7 (metadata goes to a public node) and the private networks, which
are reached through the hints of ADR 0026. The bundle, the fingerprint, the wire, the node's checks and lifetime, E3 to
E9, the provisioning and the reply do not depend on the choice; only the code layout and E2 would change under (b).

The private-network handler refuses a linking request (spec §3.8.5, §3.8.12) because the client endpoint admits any
`PeerId`, so the membership gate does not stop it before the handler.

## 3. Threat table

| # | Attacker | Attack | Defence | Result |
|---|---|---|---|---|
| T1 | Anyone, no key | **Squatting**: publish a bundle for a chosen id (a victim's temporary id; a real `AccountId` is in another hash domain, 2.3) to bind its queue to a key it chooses | temporary id derived from the signed key (2.3); three signatures (step 12); stored-account and live-id refusal (step 10) | needs a SHA-256 preimage or the victim's identity key; refused |
| T2 | Anyone with the bundle bytes | Publish a victim's live bundle again, at the same node | step 9 | applied, nothing changes |
| T3 | Same | Publish it at another node | — | opens a queue only the victim's temporary device key reads; the cost is on the attacker's prefix |
| T4 | Many prefixes | Fill the per-node cap so that the user cannot publish | per-prefix cap 2, publish rate, cap derived from the reserve | needs at least 8 prefixes at once, about 32 to hold it; the user picks another node (R2). The rate map (ND5) is held at its cap with 512 distinct /56 prefixes at the default `--max-incoming-connections`, about 1.4 requests a second in total with invalid bundles; the lock lasts up to burst / per hour after the flood (30 minutes at the defaults, 1 hour at most), and its cost scales with `--max-incoming-connections` |
| T5 | Anyone | **Replay** of an old bundle, provisioning, read or close proof, or step-3 reply | 2.9, A4 | refused, ignored or harmless (R3) |
| T6 | A user behind the same NAT or proxy | Uses the shared prefix's 2 slots | per-prefix cap | the user cannot publish at that node while they last (R4) |
| T7 | Network attacker | Answers in the node's place, or alters the bundle in transit | E2: authenticated `PeerId`; encrypted channel; E4 | refused |
| T8 | Whoever edits the code | **Wrong-node QR**: the code names another node, temporary id and fingerprint kept | E2, E4; provisioning encrypted to the temporary identity | denial of service; that node learns the existing device's address and, if it relays the provisioning, the real account and that it adds a device (2.11, R5); no secret |
| T9 | Whoever edits the code | **Fingerprint substitution**: a fingerprint of its own bundle, with or without its own temporary id | E4, E5; the 80-bit check code at E8 | refused, or a visible check-code mismatch; matching 80 bits needs about 2^80 work in 2 minutes |
| T10 | Node of the code | Serves another bundle or a stale one | E4, E5, E6 | refused |
| T11 | Node of the code | Writes a provisioning of an account it holds into the queue (the bundle is public to it) | N4: it never sees the nonce | refused |
| T12 | Someone who sees the code | Writes a provisioning of an account it holds, with the nonce | N5 binds the seed to the sender; N6 refuses everything when two accounts were read; otherwise step 3 shows the observer's account number on the new device, which differs from the account number on the user's device and from the step-2 check code (tests: `an_observer_with_the_nonce_alone_is_accepted_and_the_new_device_shows_its_account_number`, `when_the_users_provisioning_lands_after_the_decision_the_two_account_numbers_differ`, spec §3.8.9) | the user refuses at step 3 (R6); never gets the user's seed |
| T13 | Someone who sees the code | Fills the temporary queue within the limiter | spec §4.5.8 caps, per-(prefix, queue) sub-cap and share | linking is delayed; the user starts again (R2) |
| T14 | Someone who sends the user a code of its own | Social engineering: the user pastes it and confirms a check code the attacker dictates | spec §3.2 warning never to paste a code someone sent; required confirmation on the paste path; password or presence gate | not closable by cryptography; stated in the spec and the threat model §2.10 (R1) |
| T15 | A future quantum adversary that records traffic | Decrypts the provisioning later | PQXDH with the ML-KEM-1024 prekey of the bundle | confidential; the classical signatures only matter during the minutes of the invitation |
| T16 | Someone who later reads the new device's memory or disk | Recovers the temporary identity and decrypts a recorded provisioning | temporary keys and the temporary session in memory only, wiped at the end; blob deleted at close or expiry | requires a live compromise during the minutes of linking, which yields the seed anyway; libsignal's own copies are a residual (R9) |
| T17 | Node of the code | Learns the account's contact count from the provisioning size | fixed 256 KiB (LV8, confirmed by the user) | not learned. The node does learn the account itself (2.11, R7) |
| T18 | Existing device or any seed holder | — | out of scope: it holds the account (spec §4.9.4, ADR 0011 §2.6.3) | — |
| T19 | A correspondent that holds a write grant to the existing device's mailbox | Stores a fake step-3 reply naming the temporary identity, to get its own key listed in `DeviceList` v+1 | A1 to A6: only while linking is pending, only a `SignalMessage` that decrypts on the temporary state, once, after both confirmations | refused; the key that enters `DeviceList` v+1 comes only from the temporary identity's holder |
| T20 | Anyone | Fills the linking reserve with its own queues while invitations are still admitted | per-prefix share; the earmark of R8 (PS-601): an admitted invitation always finds its 256 KiB, and the node refuses a new invitation at publish when the reserve has no 256 KiB free; the user retries at another node | the user's next invitation is refused at publish (`QUOTA_EXCEEDED`, before any password) while the attackers hold the reserve (R8) |
| T21 | The custodian of the new device's intro queue, or a node on the path to it | Drops, refuses or never serves the batches | D5 to D7: other candidate nodes and networks until LV13; the count of `linking.overflow.v1` on the new device | the new device lacks those grants, says so, and reaches those correspondents through the intro path; nothing secret leaks (R14) |
| T22 | Anyone who knows the account and the new device id (a ticket is enough to write into an intro queue), or a correspondent | Stores a fake batch to plant a grant, for instance one for another mailbox id under a (sender, network), so that store rule 2 later refuses the true grant; or fills the queue to delay the true batches | acceptance of spec §3.8.11: decrypt-then-bind, the sender an active device of the account's own `DeviceList`, CB1; the intro limiter and caps of spec §4.5.8 | a fake batch is dropped, since only a seed holder can send an accepted batch (T18); a full queue delays the batches until LV13 (R14) |
| T23 | A node that stores the new device's mailbox | Ties that mailbox to the account from batches written into it, and from then on reads the account's contact graph from the clear sender headers of every correspondent's blob into it | option C4: no batch is ever written into a mailbox of the new device (D5), so no node sees the account write into one | prevented; the custodian of the intro queue learns only the coarse count (R15) |
| T24 | A node that serves a stale `DeviceList` or the bundle of a key that is no longer active | Makes the existing device send the overflow to a device the account no longer lists | D1: the bundle verifies only under the active holder of the held list joined with the fetched one; D1a fetches the list at every interval and D8 ends the delivery when the key is no longer active; the custodian refuses `PutIntro` for a key that is no longer active (spec §4.5.8); the node deletes the bundle of a key that is no longer active (spec §4.9.6) | refused |

## 4. Residual risks

| # | Residual | Mitigation |
|---|---|---|
| R1 | A user who pastes a code someone else sent and confirms the check code that person dictates gives that person the account (T14) | Spec §3.2: warning on the paste path, required confirmation, password or presence gate; the account-number comparison of step 3 does not take the seed back. **Bound in M1:** the seed leaves this device only after the user confirmed the pasted code on the paste path, by a typed yes to the check code shown or by typing the check code, and after the password or presence gate; any other answer refuses and reads no password; one confirmation gives one account to one new device. **What stays:** a user who follows a dictation from the person who sent the code gives that person the account; the attacker's cost is that user's cooperation, and no step of the protocol can tell a dictated answer from the user's own. **Pins:** `e8_a_pasted_code_is_confirmed_by_the_users_yes_to_the_shown_check_code` and `e8_a_pasted_code_is_confirmed_by_typing_the_check_code` (`crates/sdk/src/linking/offer/tests.rs`); `every_other_check_code_answer_refuses_and_reads_no_password` (`crates/cli/src/commands/tests/linking/answers.rs`); `the_three_warnings_are_word_for_word_the_holder_texts` (`crates/cli/src/commands/tests/linking/screens.rs`). **Closed by** card PS-1065 (M4: the F06 screens of the client, the paste warning and its confirmation among them), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R2 | Linking denial of service at one node by many prefixes (T4) or by a code observer filling the queue (T13). **Queue-full residual (PS-700; bound reworked by PS-820, SL-PS820 F1 and F2), signed by the user on 2026-11-07 (the security-lead pick of review SL-ASK-1101, option a):** a code observer can stop the provisioning from being stored. `admit` (`crates/node/src/intro/ledger.rs`) refuses a blob when stored bytes plus its size are more than the queue cap, `max(budget / 64, 1 MiB)` with a budget of quota / 16, and when the writing prefix would hold more than a quarter of the queue (`--intro-prefix-queue-divisor`, 4 by default) in bytes or in blobs; a prefix also holds at most `budget / 64` over all queues. At the default 1 GiB quota and at the smallest budget (16 MiB, quota 256 MiB) the queue cap is 1 MiB and a prefix's quarter is 256 KiB, which is the size of the provisioning. **Same prefix as the existing device, same queue (F1, LOW, the queue path):** an observer behind the same source prefix (one household or office address, a carrier NAT, one IPv6 /56) needs **one ticket** and one blob of at least `MIN_INTRO_BLOB_BYTES` (4 KiB + 1 today, 16 KiB after PS-033; the test writes 16 KiB): the prefix then has less than 256 KiB of its quarter left, and the provisioning is refused as full until the reader confirms the junk (PS-828 retries). Before PS-820 the same effect took 4 tickets from one prefix. At a quota of `Q` GiB the quarter is `Q x 256 KiB`, and the observer needs `Q` tickets (`Q - 1` blobs of 256 KiB plus one more; inside the burst of 5 up to a quota of 5 GiB). **Same prefix, any other queue (F1, LOW, the share path):** a linking write also checks the node-wide share of its prefix (`PrefixShareFull`, `budget / 64`, 256 KiB at the smallest budget, 1 MiB at the default). Unconfirmed junk from the existing device's prefix in **any** queue of the node, a neighbour's harmless first message included, counts against that share. The temporary queue's confirm cannot free blobs of other queues, so the retry of PS-828 does not heal this path: it lasts until the readers of those queues confirm or the blobs expire (up to 30 days), and the only mitigation is another node. Cost: **one ticket** at the smallest budget (a share of 256 KiB, and any one blob of the prefix leaves less than the provisioning needs; no attacker is needed); about **4 tickets over 4 queues** at the default quota (the share must pass 768 KiB and a queue holds only 256 KiB of one prefix: three blobs of 256 KiB plus one more); one blob anywhere after a restart (F2). **Another prefix:** one prefix can no longer fill the queue. Stored bytes must pass the cap minus 256 KiB and one prefix holds at most a quarter of the cap, so three prefixes hold at most `3C/4`, which does not pass `C - 256 KiB` for `C` of 1 MiB or more: the observer needs **4 prefixes** at every quota, each with about one ticket per 256 KiB of its quarter (4 tickets at the default), seconds of work from 4 addresses. The per-target limit of 200 an hour has no burst of its own: about 40 prefixes at a burst of 5 drain it and the existing device then gets no ticket. Filling the answer with 64 blobs, which takes 13 prefixes (64 tickets at a burst of 5) and 16 KiB blobs, is the cost of pinning the reader to the first page, which N6 closes with the confirm (PS-827, PS-828); it is not the cost of this residual. **After a restart (F2, INFO):** the blobs the node restores count as one unknown-source share `U`, and with `U` of 768 KiB or more the share of every prefix, the existing device's too, is 256 KiB for as long as `U` lasts, up to 30 days (spec §4.5.8, "After a restart"); the provisioning still fits because an allowance never falls below one largest blob, but another unconfirmed blob of the same prefix in any queue of the node makes `PutIntro` refuse it as full (the share path of F1). A restart also gives a prefix up to 256 KiB more in one queue (its sub-cap plus 256 KiB per restart, and the blob sub-cap again, ADR 0021 section 4), so after 3 restarts one prefix can hold a 1 MiB queue of strangers; the temporary queue of an open invitation does not survive a restart (its rows are deleted when the node starts), so this does not reach an open invitation. The effect is availability only: a refused `PutIntro` stores nothing, and the integrity controls are N4, N5, step 3 and R6. Same class as R8, which closed the same failure for the reserve after the password; this one is a failure after the password through the queue cap. The bounds are pinned by `the_r2_bound_a_prefix_holds_a_quarter_of_the_queue_so_one_observer_blob_blocks_the_prefix` (`crates/sdk/tests/it/linking_invitation.rs`, real node, default quota; F1), `one_prefix_cannot_fill_an_intro_queue_but_four_prefixes_do` and `after_a_restart_a_prefix_is_held_to_one_largest_blob_and_without_one_it_holds_its_share` (`crates/node/tests/integration/intro_storage.rs`; the four prefixes and F2), `the_sub_cap_counts_a_linking_queue_too` (`crates/node/src/intro/ledger_subcap_tests.rs`), for the share path, `the_share_counts_across_the_linking_reserve_and_the_stranger_slice` (`crates/node/tests/integration/intro_storage.rs`), and, for the restart rows, `at_the_default_divisor_one_prefix_fills_one_queue_in_three_restarts` (`crates/node/src/intro/ledger_restart_tests.rs`) and `the_intro_blobs_survive_a_restart_and_the_temporary_queues_do_not` (`crates/node/tests/integration/intro_node.rs`) | The new device uses another node; the user starts again. The existing device retries `PutIntro` once the reader has confirmed and freed the bytes (built in PS-828, E9 of spec §3.8.6); it raises the cost, it does not close the residual, since a finite queue can always be filled and the node cannot tell the existing device from an observer. The retry heals the queue path only: junk of the same prefix in other queues (the share path) is not freed by the confirm of the temporary queue, and lasts until expiry unless the user uses another node. Same class for the rate map: at its cap a new source prefix gets `QUOTA_EXCEEDED` until a bucket is full again (T4) |
| R3 | A closed or expired bundle can be published again by anyone holding its bytes until `created_at_ms + W`; it opens an empty queue whose key is wiped | Harmless by construction; the cost is on the publisher's prefix. **Bound:** the replay is a publish of the replayer's own source prefix: at most 2 live bundles per prefix (R4) and the linking publish rate, a burst of 5 then 10 an hour per prefix; the queue it opens is empty and its key is wiped, so nothing of the closed linking is reachable. **Pins:** `a_republished_bundle_after_a_close_has_an_empty_queue_and_costs_the_replayer` (`crates/node/tests/integration/linking/lifecycle.rs`), `a_prefix_publishes_a_burst_of_five_and_the_sixth_is_refused` (`crates/node/src/linking/rate_tests.rs`), `the_defaults_are_ten_per_hour_with_a_burst_of_five` (`crates/node/tests/integration/linking/limits.rs`). **Closed by** card PS-1088 (M5: the distributed DoS run measures the linking limits per source against the node-guide host rules and opens a fix card for a bound worse than this row), before Gate M5 (PS-065), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R4 | Users behind one address share 2 live invitations per node (T6) | The new device uses another node. LOW, availability. **Bound:** a third invitation from the prefix is refused as full until a live one is closed or expires (`W`); a close frees the place at once. **Pins:** `a_prefix_holds_two_live_bundles_and_refuses_a_third` (`crates/node/src/linking/tests.rs`), `a_close_frees_the_prefix_slot_so_the_third_bundle_is_taken` (`crates/node/tests/integration/linking/lifecycle.rs`). **Closed by** card PS-1088 (M5, as R3), before Gate M5 (PS-065). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R5 | An edited code makes the existing device connect to a node of the editor's choice, which learns its address and, if it relays, what R7 says (T8) | The dial is authenticated and carries nothing secret; spec §3.2 warning. **Bound in M1:** the existing device connects only to the node that the code names by its peer id, and refuses a connection that reports another peer id or a code that names another node than the one reached, so the editor learns the address and the timing of one dial and receives no secret. **Pins:** `a_code_that_names_another_node_than_the_one_reached_is_refused` (`crates/sdk/tests/it/linking_provisioning.rs`), `a_connection_that_reports_another_peer_id_is_refused_by_the_sdk_itself` (`crates/sdk/tests/it/linking_invitation.rs`). **Closed by** card PS-1065 (M4: the F06 screens carry the warning of spec §3.2), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R6 | A code observer can race a provisioning of its own account; if the real one is not yet in the queue when the new device decides, the new device shows the observer's account number at step 3 (T12). Honest node: the user's own send then fails (the invitation is closed) and the user's device shows no number. Late put or a colluding node of the code: the user's device shows its own account number, the new device the observer's, and they differ | N6 catches it whenever both were read; step 3 catches it otherwise, before activation, when the user compares the two account numbers (spec §3.8.9); nothing of the user's account leaks. **Bound in M1:** one account per invitation: N6 decides over every blob read in every round and two accounts accept nothing, so an observer gets at most the one decision of an invitation it raced, and it needs the code (the nonce, LV4), an account it holds and an intro ticket, inside the 120 s invitation and the LV1 grace. The new device activates only after the user typed yes to the step-3 question, which asks to compare all four groups with the number on the existing device; a refused number wipes everything the new device received and lists nothing on the existing device. Nothing of the user's account reaches the observer: the user's provisioning is sealed to the temporary identity, whose private key only the new device holds, and after N7 the invitation is closed at the node. **What stays:** a user who confirms a number that the existing device does not show, or that differs, uses a device of the observer's account. This is permanent by construction (the observer holds every value of the code, so only the human comparison tells the two accounts apart), the class of R1. **Pins:** `n6_blobs_of_two_accounts_that_pass_n1_to_n5_end_the_invitation_and_accept_nothing` and `n6_two_accounts_read_in_two_rounds_end_the_invitation_and_accept_nothing` (`crates/sdk/src/linking/receive/tests.rs`); `an_observer_with_the_nonce_alone_is_accepted_and_the_new_device_shows_its_account_number`, `after_an_observer_was_accepted_the_users_send_is_refused_and_leaves_no_pending_linking` and `when_the_users_provisioning_lands_after_the_decision_the_two_account_numbers_differ` (`crates/sdk/tests/it/linking_new_device/observer.rs`); `a_refused_account_number_on_the_new_device_wipes_what_it_received` and `a_refused_account_number_on_the_existing_device_lists_nothing` (`crates/cli/tests/notices/linking/numbers.rs`); `both_account_number_questions_are_the_holder_texts` (`crates/cli/src/commands/tests/linking/screens.rs`). **Closed by** (for the product screens; the residual itself is permanent) card PS-1065 (M4: the step-3 screens of both devices, and the existing-device screen after a send that failed behind N7, which tells the user to answer "numbers differ"), before Gate M4 (PS-057). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R7 | **The node of the code learns that account X adds a device**, when, and the addresses of both devices: the provisioning's clear envelope header and `PreKeySignalMessage` name the account (2.11); so does a relaying wrong node (T8) | Not protected in v1 (spec §4.8, until the adapted sealed sender of milestone M4, card PS-1081); under 2.14 option (a) this node is a public node; the spec §4.8 row states it. **Bound:** the node learns the sender's identity key and device id from the clear envelope header, the two addresses and the time; it reads no content. **Pins:** `the_header_is_67_bytes_at_fixed_offsets` and `an_envelope_survives_encoding` (`crates/core/src/envelope/tests.rs`, the clear header the node reads). **Closed by** card PS-1081 (M4: the adapted sealed sender removes the clear header), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R8 | Four prefixes that fill everything of the linking reserve that is not earmarked make the node refuse the next invitation at publish (`QUOTA_EXCEEDED`, 2.10, T20). Closed part: an invitation the node admitted can no longer fail at `PutIntro` for the reserve after the password, because every live invitation holds 256 KiB of it (PS-601). The count of four assumes a node whose strangers' queues hold nothing from before its last start: with `U` of 768 KiB or more restored (spec §4.5.8, "After a restart") a prefix's share is 256 KiB for up to 30 days, so filling a default 4 MiB reserve takes 16 prefixes instead of 4 | The user starts again at another node, before any password; the per-prefix share, the publish rate and the 2-bundle prefix cap bound the attackers. **Pins:** `the_linking_reserve_fills_after_four_prefixes_and_then_refuses` (`crates/node/tests/integration/intro_storage.rs`), `four_prefixes_filling_their_share_cannot_take_the_earmark_of_an_admitted_invitation` (`crates/node/src/intro/earmark_tests.rs`), `a_refused_invitation_holds_no_earmark` (`crates/node/tests/integration/linking/limits.rs`). **Closed by** card PS-1085 (M2.1: the limiters count a source by its /48, /32 and 6to4 group, so the four prefixes must be four allocations), before Gate M2 (PS-038), and card PS-1088 (M5, as R3), before Gate M5 (PS-065); both gates depend on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R9 | libsignal's prekey and session records and its copies of decrypted plaintext are not wiped (ADR 0001 §3) for the temporary identity and the temporary session | Memory only, short-lived; process hardening (spec §3.4 invariant 4). **Bound:** the copies live in the process memory of this device until the allocator reuses them; core dumps are off before the first secret is drawn. **Pins:** `a_running_cli_has_core_dumps_disabled` (`crates/cli/tests/it/process_guards.rs`), `the_generator_check_runs_after_core_dumps_are_disabled` (`crates/cli/tests/generator_check.rs`), `a_cancel_in_the_wait_wipes_every_item_and_the_node_keeps_the_registration` (`crates/sdk/tests/it/linking_new_device/memory_draft.rs`, every copy of our own is wiped). **Closed by** card PS-080 (M2: secret buffers in locked memory and out of dumps through one platform port), before Gate M2 (PS-038), and by the row of card PS-916 (M5) that re-reads libsignal for wiping at its pin, before Gate M5 (PS-065); both gates depend on them. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R10 | Orphan class U mailbox registrations after a wipe (no expiry for contact mailboxes; garbage collection is ADR 0021 O3) | Unlinkable and unused (2.8.5); ADR 0021 O3. **Bound:** each orphan holds one mailbox slot of the node (ADR 0021 section 4, "Mailbox slots") and no blob of anyone else. **Pins:** `a_cancel_in_the_wait_wipes_every_item_and_the_node_keeps_the_registration` (`crates/sdk/tests/it/linking_new_device/memory_draft.rs`), `a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed` (`crates/node/src/registration/tests.rs`). **Closed by** card PS-1077 (M2.7: idle blob-less slots are released by the rule of O3), before Gate M2 (PS-038), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R11 | A key listed without a holder after a new-device restart or crash in the wait | The user revokes it from the device list (2.8.5). **Bound:** the private key of the listed key was only on the new device, which wiped it, so the key gives nobody any authority; under another device's id it can make that key standby at most (spec §3.10.4 point 4). **Pins:** `a_cancel_after_the_listing_leaves_the_key_listed_without_a_holder` (`crates/sdk/tests/it/linking_new_device/memory_draft.rs`), `a_key_the_kept_list_revoked_is_no_holder_even_when_the_given_list_lists_it_active` (`crates/sdk/src/profile/devices/own_records/tests/holder.rs`). **Closed by** card PS-729 (M4: the device list marks a linking that did not finish and offers its gated removal), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R12 | After an A9 publication that ended without K listed, the list v+1 that lists the offered key K may still be held and served by a node: an answer lost after the node stored it, a fetch from a node that does not have it yet, a node that lies about its answer, or bytes that a refusing node keeps and passes on (every sent list is validly signed). Then (a) **K is listed while the existing device dropped the reply's grants**: a new device that sees the list before LV12 activates (2.8.5) with no grant for its mailboxes on the existing device and no overflow (D0 never starts); (b) **K is without a holder after LV12** when the new device did not see the list in time and wiped. K stays listed at every node that took v+1 until a list that revokes it is published | The A9 failure rule (2.8.4, spec §3.8.9): the next own list is signed above `max(kept, held, fetched)` and revokes K, so every contact and node that joined v+1 learns the tombstone; a new device that activated under K is revoked by it and the user links again, and one still waiting wipes at once (2.8.5). Until that list, which comes with the user's next change of the device list, case (b) is the case of R11, and a lingering K can shadow, as standby, another device key under the same id (spec §3.10.4 point 4), for instance one that another device of the account lists without knowing K. K is in the profile's record of offered keys from the keep before the first request until the A8 grants are stored, so a restart does not lose it; a crash between the answer "applied" and the storing of the grants leaves K recorded, and the next own list revokes a device that was linked (fail closed: the user links it again). A publication of its own that revokes K as soon as A9 fails is not part of v1 (2.8.4, decision of card PS-727: it would need a signature without a gate or a new prompt, a persistent retry job and a kept version, for availability only); instead the client offers the gated action "remove the unfinished device" and marks K in the device list as a linking that did not finish (card PS-729). **Bound in M1:** K is the one key the existing device offered for this linking, made on the new device that passed step 3, and its private key never left that device: in case (a) it is a device of the user without the reply's grants, in case (b) a key nobody holds once LV12 wiped it. So no key outside the user's own devices gains any authority, and a lingering K that holds an id over another key makes that key standby, valid for nothing (availability, spec §3.10.4 point 4). K is recorded as offered before the first request and the record survives a restart; every own list this device signs after the failure revokes every recorded offered key, above `max(kept, held, fetched)`, and a list that would leave one active is refused; a new device that still waits wipes at the first verified list that revokes K. At the failure the CLI tells the user that the next list revokes K and names `revoke-device` and `publish-device-list`, both gated. **What stays:** K is listed at the nodes that took v+1 until the user signs the next own list; M1 publishes no revocation on its own (decision of card PS-727), so that time is the user's. **Pins:** `after_any_ending_of_the_publication_that_may_have_reached_a_node_the_next_linking_revokes_the_offered_key`, `the_next_list_is_signed_above_the_highest_of_the_kept_held_and_fetched_versions` and `a_kill_in_the_middle_of_the_publish_leaves_the_offered_key_recorded_for_the_next_start` (`crates/sdk/src/linking/existing/step_four/tests/offered.rs`); `a_lost_answer_where_the_node_stored_the_list_is_ended_by_the_next_linking_revoking_the_offered_key` (`crates/sdk/tests/it/linking_existing_device.rs`, real node); `a_new_list_that_leaves_an_earlier_offered_key_active_is_refused_and_the_kept_list_stays` (`crates/sdk/src/profile/devices/own_records/tests/offered.rs`); `reconcile_after_a_linking_that_did_not_settle_revokes_the_offered_key_and_raises_nothing` (`crates/sdk/src/identity/tests/observation.rs`); `a_verified_newer_list_that_revokes_the_key_wipes_before_the_deadline` (`crates/sdk/tests/it/linking_new_device/reply_and_wait.rs`); `every_existing_device_end_after_the_send_says_the_seed_was_sent` (`crates/cli/src/commands/tests/linking/refusals.rs`, the `ListingUnsettled` line). **Closed by** card PS-729 (M4: the gated "remove the unfinished device" prompt and the device-list mark of K), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R13 | **Any transport error at the A9 publication ends the linking, fail closed**: a request that fails on the wire, an answer that does not come, or the timeout at LV10 is never followed by a second publish request, even with time left before LV10 and even when the request never reached a node; any refusal other than a `STALE` or a `CONFLICT` that a verified served list explains ends it too. One transient network fault costs the user a new linking | The result is read from one fetch of the `DeviceList` (A9): K listed there means the linking succeeded; anything else, a failed fetch included, drops the reply's grants and the user starts a new linking behind a new gate (E8), whose list revokes K (A9 failure rule, R12). **Pins:** `an_answer_lost_when_the_node_stored_nothing_drops_the_grants_without_a_second_request`, `a_list_that_cannot_be_fetched_after_an_unknown_outcome_drops_the_grants`, `a_publication_the_node_refuses_drops_the_grants_and_ends_the_linking` and `a_publish_is_not_retried_once_the_deadline_has_passed` (`crates/sdk/src/linking/existing/step_four/tests.rs`); `linking_fails_at_publish_the_user_links_again_and_the_second_linking_has_a_fresh_version_and_the_first_key_stays_revoked` (`crates/sdk/src/linking/existing/step_four/tests/offered.rs`). **Closed by** card PS-729 (M4: after a failed publish the client offers the gated removal of the unfinished device), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R14 | Overflow grants that do not reach the new device: the deadline LV13 passes; the existing device restarts; A9 lists the key without storing the reply's grants; the custodian leaves before the new device reads (an intro queue is not replicated); the bundle came without a one-time prekey from a node that is no custodian and, until the swarm cards (ADR 0014 O1), no candidate of D5 is one (D1); the intro limiter (at most 7 tickets within LV13) or a queue kept full, by strangers or by a confirm that comes late, stops the batches; or the account has more grants than about 7 batches hold (2.8.6, option C4, T21, T22) | Never silent: the existing device reports the numbers, and the new device counts against `total_grant_count` and says so. Each missing grant heals through the intro path of spec §4.5.8 and the grant-only answer of spec §4.5.5, at the cost of one intro write per correspondent device under the intro limiter. **Pins:** `grants_that_do_not_fit_go_to_the_overflow_and_the_total_counts_them_all` (`crates/sdk/src/linking/provisioning/tests.rs`), `a_waiting_device_counts_the_grants_its_provisioning_carried` (`crates/sdk/src/linking/new_device/tests/linked.rs`), `the_send_says_what_was_not_carried_and_never_that_grants_follow` (`crates/cli/src/commands/tests/linking/screens.rs`). **Closed by** card PS-1210 (M4: the overflow batches carry the correspondents that did not fit or were accepted after E9), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R15 | The custodian of the new device's intro queue sees the existing device's source prefix write blobs into that queue right after `DeviceList` v+1. The queue is named by the account by design (spec §4.5.8), so no mailbox is tied to the account and no correspondent's blob shows the account's contacts; what is learned is the number of blobs and the bucket of the last one (Q2, LV14), a coarse count of the grants beyond the provisioning, for an account that has that many. When the custodian is also a node where the existing device reads its own mailbox, that node sees an account-named request and the class U reads from one address, the gateway residual of spec §4.8 that every intro write to a fixed custodian has (spec §4.5.12, Q3) | Not protected in v1; stated in the spec §4.8 table. **Bound:** the custodian learns a count of blobs and the padding bucket of each, no content and no correspondent. **Pins:** `a_session_start_goes_in_the_smallest_bucket_that_holds_it_above_the_floor` and `an_intro_ratchet_message_is_never_below_the_16_kib_bucket` (`crates/core/src/padding/tests.rs`). **Closed by** card PS-1089 (M4: class N writes go through a relay hop, so the custodian sees the relay address and not the existing device's prefix), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R16 | Grants that the existing device receives after the snapshot at E9 (a correspondent accepted, or a grant rotated, before that correspondent sees `DeviceList` v+1) reach the new device only if D3 finds them as a higher version of an overflow entry | spec §4.5.7 ("In flight") and §2.7 (the intro fallback) give the new device the grant at its first write; own-device sync (Phase 2) closes it |
| R17 | A recovery profile that is lost before its listing was confirmed (2.8.4, recovery from the seed; spec §3.8.9): the app data is deleted or the device is lost outside the app, or the user recovers again elsewhere and never finishes the first profile. The kept `DeviceList` that lists its key K′ may be held and served by a node (the reasons of R12), and K′ then has no holder. A later own list at the kept version, from another device of the account, is an equal-version fork: a contact that holds the lost list takes only its tombstones until a higher version reaches it (spec §3.10.4 point 6). Where another device holds K′'s id, K′ can make it a standby key at those holders (point 4) | Availability only: K′'s private key was only in the lost profile, which also holds the seed under SQLCipher, so K′ gives no authority the seed does not (T18). Wherever a node serves K′, the device list shows it and the user revokes it behind the gate of spec §3.2, as in R11; a new recovery that fetches a list naming K′ takes another id (the lowest free id); every later own list that is signed after a fetch that serves the lost list is above the lost version. While the profile exists, the next start finishes the listing or revokes K′ (spec §3.8.9, recovery, point 2); between a failed `activate` and that start, K′ may hold the id over the real device at the holders of a kept list (point 4), availability only, as in R12. **Bound in M1:** whoever holds K′ holds the profile and so the seed, and without the profile nobody holds K′; a K′ that holds an id over another device makes that device standby, valid for nothing (availability). While the profile exists it is kept until a verified served list settles K′: the next start or `recover --finish` lists it again above the kept version, or, when another key took its id, revokes it above the kept version and only then removes the profile; `recover --give-up` removes it only after the node serves the list that revokes K′. Every own list another device signs after a fetch that serves the lost list is above the lost version; a new recovery that fetches a list naming K′'s id takes another id; a contact that holds the lost list learns the tombstones of an equal-version fork, so no revocation is lost and only the fork's additions wait for a higher version. **What stays:** once the profile is lost outside the app, K′ stays listed at the holders of the kept list until another device of the account revokes it behind the gate (`revoke-device`, as in R11); M1 shows no prompt for it. **Pins:** `a_lost_answer_to_the_list_keeps_the_profile_because_the_node_may_hold_it` (`crates/sdk/tests/it/recovery.rs`); `a_list_the_node_never_stored_is_listed_again_above_the_kept_version`, `a_next_start_whose_id_another_key_took_revokes_the_key_above_the_kept_version_and_only_then_removes_the_profile` and `giving_up_revokes_the_key_through_a_list_and_removes_the_profile_after_the_node_serves_it` (`crates/sdk/tests/it/recovery/finish.rs`); `a_recovery_from_a_stale_node_takes_the_free_id_of_the_list_it_serves` (`crates/sdk/src/recovery/tests/stale_node.rs`; its control: a list that names the id leaves the next one); `the_base_floor_is_the_highest_of_the_kept_held_and_fetched_lists` (`crates/sdk/src/profile/devices/own_records/tests/offered.rs`); `an_equal_version_fork_that_revokes_a_key_is_learned_by_a_contact` (`crates/crypto/tests/it/contact_stale_lists.rs`). **Closed by** card PS-729 (M4: the finish-recovery or give-up screen for an unconfirmed recovery profile), before Gate M4 (PS-057), which depends on it. Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |
| R18 | A reply that arrives after the pending-linking state ended (the LV10 timeout, a restart of the app, a cancel) is not the linking handler's (A1): it goes to the normal handler, where a `SignalMessage` from the temporary identity has no session and is skipped, and a `PreKeySignalMessage` is an ordinary session start of an unknown account. The linking does not finish | Availability only: the new device wipes at LV12 (2.8.5) and the user links again. The blob is treated as one from any unknown account, which anyone can make with a fresh key; where this device provisioned that temporary identity and the provisioning reached it, its holder also holds the seed, so the normal path gives it nothing new. No rule drops such a blob by the E7 memory, which a restart clears too (PS-732). **Pins:** `a_reply_after_a_restart_is_dropped_and_accepts_nothing` and `the_pending_linking_ends_at_the_timeout_and_a_late_reply_is_dropped` (`crates/sdk/src/linking/existing/accept/tests.rs`), `a_reply_after_the_cutoff_is_not_sent_and_wipes_everything` (`crates/sdk/src/linking/new_device/tests.rs`). **Closed by** card PS-729 (M4, as R13), before Gate M4 (PS-057). Signed 2026-11-22 by the security lead under the user's delegation of 2026-11-12 |

## 5. Rejected alternatives

1. **The temporary bundle as a directory record on `/pigeon/directory/0`.** It has none of a record's properties
   (floors, replication, admission), and the queue it opens lives in the mailbox protocol (2.5).
2. **Signing the bundle with the temporary device key.** The temporary id commits to the identity key only; spec §4.5.8
   asks for the identity key.
3. **Two signatures (identity and device key).** A device-key proof of possession harms nobody when absent (2.3).
4. **A protobuf bundle** like `DeviceBundle`. Several encodings, a canonical re-encoding check and a rebuild layer for
   no gain; the bundle travels as one opaque field.
5. **The nonce inside the bundle** (D1). It would be public at the node, which could then provision the new device
   with its own account (T11).
6. **An `account_id` in the publish request**, checked against the derived one. One more input to validate; the derived
   value is the only one that counts.
7. **A shorter, truncated fingerprint or account id in the code.** The spec fixes the payload; a QR and a pasted text
   carry 336 bytes without trouble.
8. **Expiry only, no `CloseLinking`.** The cap of 2 per prefix would block a quick retry for up to 3 minutes, and the
   code would not be withdrawn at the node as the spec says.
9. **An ML-DSA signature on the bundle.** Lifetime of minutes; no post-quantum key on a temporary identity; the
   confidentiality that lasts is already post-quantum (2.3).
10. **Padding to the smallest bucket that holds the provisioning** (the Q2 rule). Leaks a coarse contact count to the
    node (T17); the user confirmed the exception (LV8).
11. **A new provisioning envelope instead of the first-message frame.** A second parser and a second decryption path;
    the frame already gives the new device the sender's verified records and the CB1 binding.
12. **The temporary device key as the new device's permanent key.** It is drawn before any profile exists, so it cannot
    follow ADR 0013 row 9; it is kept apart and wiped; the permanent key reaches the existing device on the
    authenticated step-3 reply (2.8.4).
13. **A single-use fetch.** A code observer who fetches first would lock the user's own device out (2.6.4).
14. **A node-side list of closed temporary ids to stop R3.** State with its own bound for an outcome that is already
    harmless.
15. **Keeping the old ADR 0011 exemption** (provisioning without CB1, no session, no send) and sending the step-3 answer
    on a new session from the new device. The new device's key is in no `DeviceList` yet, so that first message could
    not pass CB1 either and would need a second exemption; and its only authenticator would be the account identity,
    which says "a seed holder", not "the device whose check code the user confirmed". The reply on the provisioning
    session (2.8.4) is bound to that device.
16. **Accepting the step-3 reply from any session, or by a field inside a normal message.** Any correspondent that holds
    a write grant could then get a key listed (T19).

17. **B1. More messages on the temporary session.** Breaks the one-message rule of the reviewed construction (A4
    deletes the record at the first reply), keeps the temporary session's keys alive longer, and the temporary queue
    cannot carry a large overflow (R8).
18. **B2. A second one-shot linking session.** A second way to build a session target without a `DeviceList`, which ADR
    0011 §2.6 allows exactly once; a new construction with its own review.
19. **B4. The new device asks.** The primitives of B3 plus a request payload, a `DeviceList` fetch (R3) before the
    existing device may send and the routing of an own-device request; no gain over B3.
20. **C1. A node address in the reply.** Changes the reviewed reply layout and its strict parse (A3); the address goes
    stale while the grant stays valid.
21. **C2. A record that names the nodes of a device's mailboxes.** Undoes ADR 0021: a mailbox appears in no record.
22. **C3. `Put` into the new device's mailbox through the network's gateway** (T23). It ties the mailbox to the account
    for its whole life: the envelope header names the sender in clear until the adapted sealed sender of milestone M4
    (card PS-1081), so every node that stores the mailbox reads that account X wrote session-starting blobs into it
    right after `DeviceList` v+1 and then gets the contact graph of X. That breaks the user decision of 2026-10-24 that a
    node cannot link a mailbox to an account (ADR 0021 §1.1) for every newly linked device with an overflow.
23. **C5. A mailbox of the new device registered only for the overflow.** The reply layout changes (A3), store rule 2 of
    spec §4.5.5 (one grant per sender and network) needs an exception, and the extra mailbox is still tied to the
    account by its nodes and stays as an orphan (R10): more change and more loss than C4 for the same privacy.

## 6. Custom-construction checklist for the security lead

The audit record of this construction, in the order a reviewer should check it. Items 12 and 13 are cited by code.

1. Every byte string that is hashed or signed has one encoding: fixed layout, exact lengths, canonical keys before
   hashing, canonical scalars, canonical multiaddr, canonical base32, canonical padding at a fixed size, ordered grant
   entries, the exact reply layout (spec §3.8.2, §3.8.3, §3.8.7, §3.8.9).
2. Domains and the hash prefix are new, prefix-free, of the right key kind, and outside the libsignal and protobuf
   contexts (spec §3.8.2, §3.8.12).
3. The temporary id is derived, never received, at the node and at the existing device (spec §3.8.2, E5), by its own v1 formula (2.3).
4. The node binds a temporary queue only through `VerifiedLinkingBundle` (2.6.2); the existing device builds a session
   target without a `DeviceList` only from it (2.8.1, spec §3.11.5).
5. Counters and lookups precede signatures; a token is spent before signature work (2.6.1).
6. The nonce never reaches the node and is checked in constant time (N4).
7. The seed is bound to the sender: it derives the authenticated identity key and, with its post-quantum key, the claimed
   account that N2 verified (both halves of N5), and at most one account is accepted over every blob read (N6).
8. The key that enters `DeviceList` v+1 comes only from a `SignalMessage` on the pending temporary session, once, after
   both confirmations (A1 to A9).
9. The seed, the grants and the reply never leave `SecretPayload` in clear on the sending side, and are read without
   copies on the receiving side (2.8.1, 2.8.2, 2.8.4).
10. Temporary values and the temporary session live in memory only and are wiped; zeroize is proven against field types
    (2.1).
11. Lifetimes are measured on the node's clock; no client value extends them (2.6.3, step 9).
12. **Node tests:** the list is on card PS-594 (real crypto, no mocks, a planted-bug control for the bundle verification).
13. **SDK tests:** the list is on card PS-024 (A1 to A9, N6 over two accounts in two rounds, the unpad refusing every
    size but 258 048).
14. No hand-rolled primitive: `XEdDSA`, SHA-256 and the libsignal session only.
15. **Overflow batches (2.8.6).** No new primitive and no new session path: an ordinary session start from a bundle
    verified under `DeviceList` v+1 (I1 to I4), CB1 and the first-message frame, written into the new device's intro
    queue with the requests of spec §4.5.8 as they are (option C4: no mailbox of the new device is ever written, so
    none is tied to the account). The batch layout has one encoding. The new device accepts a batch only from an active
    device of its own account's verified `DeviceList`, after decrypt-then-bind. Private write keys are in clear only
    inside `SecretPayload`, until each batch is sealed (D4). The provisioning always carries the existing device's own
    grants, and only grants of the networks its `IdentityDoc` lists. Only batches from the initiator count, by a checked
    addition, and a list fetched at every interval stops the delivery to a revoked key (D1a).

## 7. Values and decisions

The values are in spec §3.8.12 (LV1 to LV15, with the status of each). The rows marked "user" were decided by the user
on the date given (relayed by the producer); **derived** rows follow from a spec rule or an existing decision and need
no separate decision. Why each value is what it is:

- **LV1 (60 s, user 2026-10-25).** Covers a scan in the last seconds, the check-code comparison, the password and a
  256 KiB upload; every extra second lengthens the window in which a code observer can write into the queue and a slot of
  the reserve stays taken. The alternative was 120 s.
- **LV2 (10 per hour, burst 5, user 2026-10-25).** The shape and numbers of the user's intro limiter (ADR 0021 Q1); a
  person links a device a few times a year; burst 5 allows retries; it keeps the global cap from being held by few
  prefixes (2.10).
- **LV3 (1 024 bytes), LV4 (16-byte nonce), LV5 (1 881 and 1 905), LV6 (1 to 255).** The largest canonical code is 542
  characters, so 1 024 leaves room for grouping spaces, line breaks and 2-byte NBSPs; the nonce is unguessable by anyone
  who did not see the code and keeps the code short; a fixed layout needs no separate cap; one length byte holds DNS names
  and relayed addresses.
- **LV7 (reserve over 256 KiB).** Derived from the user's reserve (Q10), with no new knob; every live invitation
  earmarks 256 KiB of it (R8).
- **LV8 (always 256 KiB, user 2026-10-25).** Hides the account's grant count from the node; the reserve is already
  sized for it. An exception to the user's rule PS-477 Q2.
- **LV9 (`W` = 300 s).** Reuse of the user's replay window (ADR 0021 Q2, spec §4.5); no new number.
- **LV10 (10 minutes, user 2026-10-25).** The account-number comparison of step 3 is a human step on two screens; the
  state is memory only and a restart ends it anyway; shorter makes a careful user start again, longer keeps an unused
  temporary session alive.
- **LV11 (option (a), user 2026-10-25).** Option (b) needs a private-gate admission design that does not exist; (a)
  changes nothing else (2.14).
- **LV12 (12 minutes, user 2026-10-28).** LV10 plus 2 minutes for a publication in flight; a shorter wait wipes a device
  the existing device then still lists; a longer one adds nothing. The 2-minute margin and the 10 s interval are proposed
  values because the spec has no client request timeout; revisit when it exists.
- **LV13 (17 minutes).** Derived from LV1 and LV12. The 2-minute margin and the 10 s interval are LV12's proposed
  values, revisited with it; the pacing of two fetch intervals between batches (D6) and `PUT_RETRY_INTERVAL` are tied to
  the same interval.
- **LV14.** Derived from the user's rule PS-477 Q2 (2.8.6).
- **LV15 (3, producer 2026-10-29).** Each confirmed `STALE` means another device of the account published in between;
  three in a row is an account that changes faster than a person links or recovers. Each round costs one signature, one
  kept record, one publish request and one fetch with verification, so the bound also caps the work a node can cause
  with `STALE` answers; in A9 the LV10 deadline bounds the rounds as well. One value, because the two loops publish the
  same record against the same node rule. The code holds two constants with this value; one shared constant is a code
  follow-up.

## 8. Elsewhere

This ADR amends spec §3.11.5 (the CB1 bypass bullet and the scope of its linking bullet), and by sentence spec §3.9.2 (the bundle domain row), spec §3.12.2 (V5, V6, V10, V16), spec §4.5.4 (the fourth challenge purpose), §2.5 and §2.11
(grants that do not fit the provisioning go through the new device's intro queue, never by `Put` into its mailbox),
§2.7 and §2.13, ADR 0013 row 16 (the nonce is OS only, the temporary device key follows row 9), ADR 0014 O3 (closed), spec §4.9.4
and §4.9.9, spec §3.2 and §4.8, and the threat model §2.10 and §2.11. Each of those documents states the applied text.
