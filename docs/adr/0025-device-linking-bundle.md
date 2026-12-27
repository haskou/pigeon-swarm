<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0025 — The temporary bundle of device linking: layout, signature, invitation code, wire and provisioning

- Status: **Accepted.** Custom construction: **yes** (a new signed object of a temporary identity, a new hash over it, a
  node-side gate that opens a temporary intro queue, a close proof and a confirm proof, the layout of the provisioning
  payload and the step-3 reply that carries the key the existing device lists, the overflow batch and its count record,
  the record of offered keys and the recovery's unconfirmed-listing mark).
- Spec: this page. Every value and rule of the linking, its user steps and the state tables of the devices are in
  sections 9 to 11 and Appendix A. What it builds on: the seed and the account (ADR 0001 section 2.1.1, ADR 0011), the
  invariants on secrets (ADR 0001 section 2.7.2), the transport (ADR 0003, ADR 0009), the mailboxes and the intro queue
  (ADR 0021), what each actor learns (threat model section 2) and flow F06 (`e2e/README.md`).
- **Amends ADR 0011 section 2.6** (the CB1 bypass bullet: the provisioning is no longer an exemption but goes to a verified
  linking target, 2.8.1; and the scope of its linking bullet, A1) and, by sentence, ADR 0011 section 2.2, ADR 0012 section
  10.2, ADR 0021 sections 2.4.1, 2.5.1, 2.7.1, 2.11 and 2.13.1, ADR 0013 row 16, ADR 0014 sections 2.4 and 2.9, and threat
  model sections 2, 2.10 and 2.11 (section 8 says what each amendment is). **Closes ADR 0014 O3** (how the existing device
  downloads the temporary bundle).
- Related: ADR 0001 sections 2.3.1 [A5], 2.5.1 and 2.9.1; ADR 0011 sections 2.1 to 2.6; ADR 0012 section 10.2, ADR 0012 section 10.6; ADR 0013 rows 9, 13, 14, 16;
  ADR 0014 section 2.4 to section 2.7; ADR 0021 sections 2.3.1 to 2.7.1 and 2.13.1; ADR 0022 (account seal; its rule that a sealed account is never activated is not built yet, N8); ADR 0026 (private networks); ADR 0027 (own-device notice)
- Primitives: only `XEdDSA` (libsignal `calculate_signature` and `verify_signature`), SHA-256, a libsignal PQXDH
  session (X25519 and ML-KEM-1024) and libsignal key generation. Nothing new is derived with HKDF and no primitive is
  introduced. Crockford base32 is an encoding, not a primitive. The pinned versions are those of `Cargo.lock`.
- Non-goals: the user interface of F06; the `DeviceList` merge mechanics of step 4 (ADR 0011, ADR 0014 section 2.4);
  a copy of a text for the account's other devices (no copy of a text goes from one own device to another: a text that
  one device sent reaches the others as an entry of the history objects of ADR 0035, milestone M2.10, not built yet);
  how a gateway forwards a request to another node (ADR 0014 O1); a linking path through a
  private network's gate (2.14).

Layout: sections 1 to 8 are Nygard's context (1), decision (2 and 7), rejected alternatives (5) and consequences (3, 4,
6, 8); section 12 points at each consequence. Sections 9 to 11 and Appendix A hold the values and rules (9), the user steps of the devices (10), the decision rows (11) and the state tables (Appendix A). The numbers 2.1 to 2.14, the labels E1 to E9 and E7a, N0 to N9, A1 to A9, D0 to D8 and D1a (the delivery steps of section 9.11), the rows D1 to D22, G1 to G14, P1 to P5 and W1 to W11 of Appendix A (cited as "row D17" and so on), B1 to B4, C1 to C5, T1 to
T24, R1 to R19 and LV1 to LV15 are cited from the spec, other ADRs, the threat model and the code.
The threat table (3), the residuals (4), the abuse cases of 2.9 and 2.10 and the checklist (6, cited by item number) are
audit records that a reviewer checks one by one.

## 1. Context

A new device has no account, no key the account knows and no profile. To receive the seed it needs a channel to an
existing device that the user can check with their own eyes, built from nothing but a QR code, a public node and a
check code. Section 10 fixes the user steps: the new device shows a code that names a node, a temporary id, the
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

Fixed elsewhere: the temporary intro queue, its limiter and the linking reserve (ADR 0021 section 2.7.1); the order "the
existing device publishes `DeviceList` v+1 first" (ADR 0014 section 2.4); the encrypting exit of the seed (ADR 0001 section 2.5.1); the
rule that every signed or hashed byte string has one canonical encoding (ADR 0001 section 2.9.1). The provisioning was once an
exemption from the first-message binding CB1 (ADR 0011 section 2.6.3): it needed no channel back. The step-3 reply needs one,
because the key that enters `DeviceList` v+1 gets full device authority (2.8.1, 2.8.4).

Every blob names its sender's account to the node that stores it: the clear envelope header and a libsignal
`PreKeySignalMessage` carry the sender identity key (threat model section 2; the adapted sealed sender, not built yet,
removes the header: its design is planned for milestone M2.4 and its build for milestone M2.8, before Gate M2). This is the main privacy cost of linking (2.11, R7).

## 2. Decision

Values and rules: section 9. This section says what was decided and why.

### 2.1 The values of one linking (section 9.1)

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
  `message_decrypt`, are not wiped by libsignal (ADR 0001 §3). Process hardening (ADR 0001 section 2.7.2 invariant 4) is
  the backstop, as for every session.

### 2.2 `LinkingBundle` version 1 (section 9.2)

A fixed layout of exactly 1 881 bytes: one encoding, no protobuf inside the signed bytes, the bundle travels as one
opaque `bytes` field. It reuses the field set of the ADR 0014 section 2.6 device bundle, so the canonical checks apply
unchanged.

- **No `account_id` field.** Every reader derives it from the identity key, so there is no "claimed versus derived"
  comparison to get wrong (2.3).
- **No nonce inside the bundle.** The bundle is public at the node and to every fetcher; a nonce in it could no longer
  prove that a provisioning comes from someone who saw the code (N4, T11).
- **No coefficient check on the Kyber key.** It gets its type byte and length, the posture of the device bundle of ADR 0014 section 2.6;
  a malformed key makes the existing device's encapsulation fail or produce a provisioning nobody can open, which harms
  only the publisher's own invitation.

### 2.3 What is signed, and by which key

- **The temporary id.** The temporary identity is classical only and lives for minutes. Its identifier, the "temporary id" of this ADR, is `SHA-256("pigeon.account-id.v1" || identity_public_key)`, the 53-byte v1 formula, in its own type that has no conversion into an `AccountId` and no trait in common with it (ADR 0001 section 2.9.1). The real `AccountId` is `SHA-256("pigeon.account-id.v2" || identity_public_key || 0x87 || pq_key_hash)` and commits to a post-quantum key that a temporary identity does not have, so the two kinds of id are in different hash domains and one is never the other. Where this ADR says `AccountId` it means the real account.
- **The identity key, not the device key.** ADR 0021 section 2.7.1 requires the bundle to be signed under the key whose hash is
  the temporary id: the temporary id commits to that key and to nothing else, so only that key can tie the
  device key and the prekeys to the id the code names. The domain is of the identity-key kind because that key also
  signs the two libsignal prekey messages.
- **No signature by the temporary device key.** A publisher that puts in a device key it does not hold binds a queue
  nobody can read, under a temporary id only it can sign for. Nobody else is harmed, so a proof of possession at publish
  time buys nothing; possession is proven at every `ReadIntro`, `CloseLinking` and confirm.
- **No ML-DSA signature.** ADR 0012 section 10.6 dual-signs long-lived public records against a future forger. A linking bundle
  is useful for at most 120 s plus the grace, and the temporary identity has no post-quantum key. The confidentiality of
  the provisioning is post-quantum through PQXDH (the ML-KEM-1024 prekey of the bundle), which is the property that matters
  after the fact (T15).

### 2.4 Fingerprint, invitation code and check code (section 9.3)

- **Fingerprint.** Given the derived temporary-id check it is redundant against a forger without the temporary identity
  key, by design: it is the spec's commitment, it makes the existing device's first check a cheap byte comparison, and
  it stops a node from serving any other bundle the same key might have signed. It is the only check that tells two
  bundles of one identity key apart, so the check code is made from it.
- **Code and parser.** The payload layout follows section 10 step 1. One parser serves the QR and the text, a fixed
  maximum is checked first, and the base32 decode refuses a wrong padding length or a non-zero padding bit, so one
  payload has one text form up to case and separators. A refusal never echoes the input.
- **Two numbers, two meanings.** The check code (steps 1 and 2) is derived from the bundle, which is the same
  whatever was provisioned: it says only that both read the same bundle. The account
  number (step 3) is the same function applied to the provisioned account, so it catches a new device that accepted
  another account's provisioning (T12, R6). It is never the contact safety number of ADR 0012.

### 2.5 The wire, on `/pigeon/mailbox/1` (section 9.4)

- **Why this protocol and not `/pigeon/directory/0`.** The temporary bundle is not a directory record: it has no version
  floor, is never replicated, lives for minutes and exists only to open the temporary intro queue, which is part of the
  mailbox protocol's intro service (ADR 0021 section 2.12.1). A directory kind would add a record kind with none of the
  directory's rules.
- **`CloseLinking`** exists because section 10 says the code is withdrawn together with the QR, and because the cap of 2
  live bundles per prefix would otherwise block a quick retry for up to 3 minutes.
- **The cap comes from the first byte.** Protobuf would otherwise skip a leading unknown field and parse a confirm of
  about 131 000 empty names under the overall cap, and a `oneof` keeps the last body, so a short put followed by a
  confirm body would pass the cap of a put. Both are refused before protobuf runs.
- **Answers** reuse the existing codes; `DENIED` is one answer for every authenticity failure, an unknown or expired
  account and a refused close or fetch, as elsewhere on this protocol.
- **Connection class** N for everything that names an account, so the existing device's fetch, `ReserveIntro` and
  `PutIntro` never share a connection with its own-mailbox requests (ADR 0021 section 2.13.1).

### 2.6 The node (section 9.5)

#### 2.6.1 `PublishLinkingBundle`: order of checks

Cheap before expensive, counters and lookups before any signature (ADR 0014 section 2.5: no signature work for what a counter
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

The cap of 2 live bundles per prefix is ADR 0021 Q10; the publish rate and the
per-node cap are LV2 and LV7 (section 7). **A full bucket map refuses a new prefix** and never evicts the oldest
bucket, because eviction let an attacker that rotates prefixes reset a victim's limit; the cost is the lockout of new
prefixes counted in T4 and R2.

**Levels of the source (decided on 2026-12-18).** The publish rate of LV2 (burst 5, 10 an hour) is kept for a native IPv6 source at its base prefix and at its `/48` with those values and at its `/32` with `min(4 x burst, 20)` = 20 at once and `min(4 x rate, 60)` = 40 an hour (ADR 0021 section 2.0, "IPv6 levels"); every level is checked before any is charged, and a refused publish takes a token at no level. Each table holds at most as many entries as the base table (the incoming connection total), and a full table of any level refuses a new key and never evicts, as the base table does. An IPv4 or folded source has the base level alone.

**Live bundles and the reserve per level of the source (decided on 2026-12-18).** The cap of 2 live bundles is kept for a native IPv6 source at its base prefix and at its `/48`, and at its `/32` it is `min(8, floor(global cap / 2))`, never below 2: 8 at the default global cap of 16 (ADR 0021 section 2.0, "IPv6 levels"). A source holds at most its share of the linking reserve (ADR 0021 section 2.7.1: 1 MiB at the base prefix and the `/48`) and a `/32` at most half of the reserve. Every level is checked before any is charged, a refused publish charges none, and an expiry or a close gives back every level. The tables are in memory only and start empty, so a restart gives every level its whole allowance (a live bundle and the linking blobs are not restored). Every table holds at most one entry per live bundle (with a base prefix of `/48` or finer the `/48` and `/32` tables hold no more entries than the base table), and the global cap refuses a new key of any level like a new base prefix.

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

### 2.7 The existing device: fetch, authentication and refusals (section 9.6)

The order E1 to E9 runs before anything is shown as "ready to send". The address in the code is a hint: the final
`/p2p` peer id authenticates the node, which stops a network attacker from answering in its place. E5 compares the
**derived** temporary id with the code's, which is the spec's rule that the temporary id in the code must be the v1 hash of
the key of the bundle that was fetched and checked.

What an attacker can change in the code (the node address, the fingerprint, the account id, or all together), the check that
catches it and the result are T7 to T10 (section 3); the check code of E8 is what stops a complete code of its own.

The put retry of E9 raises the cost of a queue-full observer from filling the queue once to refilling it after every
confirm, inside the ticket limits of ADR 0021 section 2.7.1; it does not close R2. The count of nine is enforced because the
deadline alone could stretch the attempts; nine is an upper bound, since at the default limiter about 5 puts happen
before `ReserveIntro` is refused.

### 2.8 Provisioning (sections 9.7 to 9.11)

#### 2.8.1 The message

- **A verified linking target replaces the CB1 exemption (amends ADR 0011).** CB1 rule I1 binds only a session
  started from a verified remote device, which normally comes from a verified `DeviceList`; the temporary device has
  none. The step-3 reply needs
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
  exits encrypt, so they never pass through a `Vec<u8>` of the padding or frame functions. The account writes its own seed
  (`Account::provision_seed_into`); the seed sits in a **slot of 64 bytes at the end of the 258 048-byte plaintext, outside the
  frame and its payload**, so no reader of the frame or of the payload holds a seed byte and `pigeon-crypto` alone reads the
  slot (2.8.3, N5). The frame and the padding header fit before the slot (`MAX_PROVISIONING_FRAME_BYTES` = 258 048 − 5 − 64 = 257 979).

#### 2.8.2 Payload layout

One encoding: exact length, strictly ascending entries, no trailing byte. The existing device's own grants are always in
the message, because the new device needs one of them to send the step-3 reply; the room proof (64 networks at most, both
records at their caps, the largest trailer) shows they always fit, and holds only because the plan carries just the
grants of networks the `IdentityDoc` lists (the new device refuses any other, and the store deletes a received grant only when a list revokes its sender device key). The
rest of the grants is the overflow (2.8.6). The plan is made from the public fields of the grants (sender, network id and
the entry length 64 + 75 + the network id length + the node length: 64 for the sender, and 75 for the fixed part of the
grant record, which is its longest form of 585 bytes less a 255-byte network id and a 255-byte node), so a received
grant stays a sealed row of the store and the writer opens it only at its own append and drops it before the next: one received write key is alive at a time, however many grants the account holds.

**The accepted root counter (not built yet).** The history synchronisation adds one 8-byte field after the nonce: the
`accepted` counter of the existing device, so a linked device takes the first account-state root it accepts from the
device that links it and never trusts one on first sight ([ADR 0035](0035-history-synchronisation.md) R1). Its layout,
its bound and its rules are in section 9.7, "The accepted root counter".

**The accepted correspondents.** After the grant entries the payload carries the accounts the existing device accepted (ADR
0021 section 2.5): `u16 correspondent_count || correspondent_count x AccountId (32)`, strictly ascending by the 32 bytes,
none of them the sender's own account; no byte follows the set (`PayloadError::TrailingBytes`, `crates/core/src/linking/payload/correspondents.rs`). The version byte is `0x01`; a reader of another layout fails on the exact length. Each later layout change moves the version byte (ADR 0026 section 4.2). The new device stores the set in the
activation transaction with the grants (2.8.5), so a device that was linked answers the same accounts as the device that
linked it. The reader checks the count against the bound `MAX_CARRIED_CORRESPONDENTS = (258 048 − 5 − 73 − 87 − 2) / 32 =
8 058` and then against the bytes left before it slices or allocates, so a junk blob costs a few comparisons and no hash or
curve work; entries are account ids, not keys, so no entry needs a curve check, and a set that breaks a rule refuses the
whole provisioning (N3). The existing device reads the set from its own profile inside the send: the accounts it holds a
contact of that are accepted correspondents, without its own account; a stranger who is only a contact is never carried,
and a damaged record is left out and counted, not copied. A contact this device verified or marked changed (section 10) is not carried either: its state belongs to the pinned keys, which the provisioning does not carry; it is counted in
the receipt like a damaged record. The room is shared in this order: the own grants,
the set (the longest ascending prefix that fits), then the other grants. A missing grant heals by itself (the correspondent's
first message is answered with a grant, section 9.11); a missing correspondent heals only by a new acceptance on the new
device, so the set goes first. The set is a snapshot at E9 like the grants (R16), and the overflow batches do not carry it.

**The fit, derived.** The room is 258 048 − 5 (padding header) − 73 (frame) − the two records − 87 (the 23 bytes of the payload header and the 64-byte seed slot at the end of the plaintext). With an
`IdentityDoc` of 7 374 bytes (one 8-byte network id) and a `DeviceList` of 4 816 (two devices), the typical records of
ADR 0011, 245 693 bytes remain before the trailer: about 378 entries at the longest network id and node (64 + 75 +
255 + 255 = a 649-byte entry) and about 1 045 at a 32-byte network id and a 64-byte node (a 235-byte entry; 64 bytes is
a node of an IPv6 address, QUIC and an Ed25519 peer id), as ADR 0021 section 2.5.1 says. With the largest trailer of the
hints (ADR 0026, not built yet; 82 497 bytes) and the same records about 163 000 bytes remain for grants (about 251
entries at the longest network id and node). The own grants always fit: an `IdentityDoc` lists at most 64 networks (ADR
0011), so they take at most 64 x 649 = 41 536 bytes; with both records at their caps (the frame without its payload is
then about 71.0 KiB, ADR 0011) about 185 000 bytes remain for entries and trailer together, and the largest trailer
(82 497 bytes) leaves room for them. The set takes 2 bytes of count and 32 bytes per account from the same room: in the
worst case above, about 185 245 − 82 497 − 41 536 = 61 212 bytes remain, so about 1 912 accounts fit; with the typical
records and no trailer, about 7 600 do. An account above that count is not carried and its next message is a
message request on the new device (residual, availability only, fails closed; counted in the receipt of the existing device; closed by the work that R14 and R16 of section 4 name).
A batch has 84 bytes more room than the provisioning (its header is 3 bytes, not 87). The figures that subtract the trailer are the budget of the hints of ADR 0026, which are not built yet; without a trailer the room is larger.

#### 2.8.3 The new device, from publication to acceptance

- **N0 publishes before it shows the code**, so every code names a bundle the node holds.
- **N4 is what a node cannot produce.** The temporary bundle is public at the node, so without the nonce the node
  itself could provision the new device with an account of its own (T11).
- **N5 binds the seed to the sender, in two halves.** libsignal authenticated the sender's identity key in PQXDH, and the
  header names an account (the identity key and the `pq_key_hash` claim, `claimed_account`) for which N2 verified an
  `IdentityDoc` carrying both keys. The seed must derive that identity key and, with its post-quantum key, that
  account (`AccountId` v2); either half alone would leave the other key free. `pigeon-crypto` checks both inside
  `BoundProvisioning::take_seed`, which reads the seed slot strictly (no case folding, no separator), compares the seed's
  account with the account of the bound initiator and wipes the 64 bytes whatever the answer, so the seed is the sender's
  or it never leaves the crate and no caller can skip the check; the payload reader of `pigeon-core` holds no seed byte.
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
- **N8** will apply the sealed-account rule of the account seal design (ADR 0022; the rule is not published yet) before activation: a sealed account is never activated. Not built yet; the work is planned for milestone M2.9.

#### 2.8.4 Step 3: the reply on the provisioning session, and step 4

The reply is one `SignalMessage` on the temporary session: the only party that can produce one the existing device
accepts is the holder of the temporary identity whose check code the user confirmed at E8, which is also the device that
received the seed.

**Why a correspondent cannot get its key listed:** A1 to A6 (T19, checklist item 8).

**Which reply passes R3.** The reply of kind `0x01` hands over a key and grants, so it is sealed only after rule R3 of ADR
0011 section 2.6.5 decided on every answer of the node rotation of the new device against the `DeviceList` the
provisioning carried (section 9.7: `BoundProvisioning::decide_reply`, then `seal_confirmed_reply` with the confirmation
it returns). A node that serves a fork of that list blocks the reply even when another node serves the carried list; the
reply stays unsent and is tried again until `REPLY_DEADLINE`. The reply of kind `0x02` carries nothing, so it takes no
list and no R3: `seal_refused_reply` accepts only its fixed padded body.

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
`the_reply_of_a_temporary_identity_carries_the_zero_claim` (`crates/libp2p-client/tests/it/linking_new_device/reply_and_wait.rs`).

**A1 without a pending state:** a lost reply is availability only (R18).

**One open of a profile at a time (A1).** A profile keeps exactly one linking state (rule A1), and that state lives in memory in the `Profile` object that opened the database. A second `Profile` on the same database, in this process or in another one (the desktop client and `pigeon receive` on one profile), would hold a second, empty linking state, so a message meant for the temporary identity of a linking in progress would reach the normal handler there. The lock closes that door at the file: while one handle holds it, no other open of the profile succeeds. The lock is `crates/platform/src/profile_lock.rs`; its mechanics are in ADR 0008 section 2.10.

**A9 and the failure rule.** The list is signed by the account and kept in the profile before it leaves, so a node
that refuses it, or lies about its answer, can still hold validly signed bytes and pass them on, and every contact or
node that joins it holds K as active from then on: a join never drops an addition, only a tombstone does. Discarding
the kept list would make another list at the kept version a fork that every holder of the first reports (ADR 0014 section 2.9); publishing the kept bytes unchanged would list K again, whose grants A9 dropped. So the next gated list revokes
K above `max(kept, held, fetched)`. **A publication of its own that revokes K at once is not part of v1**: it would
need a signature without a gate outside the pending state (section 10 asks for the password or presence before any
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
that holds the `IdentityDoc` and not the `DeviceList` is behind or withholds it (ADR 0014 section 2.4 writes the `DeviceList`
second), and starting from an empty list would pick device id 1 and list a device the real list does not know, so the
recovery refuses it before it creates anything. Unlike K in A9, K′ has exactly one holder, the new profile. A recovery
that removed its profile after a refusal would drop the kept list and K′ together: no later list of the account knows
K′ or the kept version, K′ is listed without a holder, the next recovery can sign a list at that same version (an
equal-version fork whose additions a contact that holds the lost list does not take), and where another device took K′'s
id in between, K′ may be the larger key and hold that id at those holders, which makes the real device a standby key that
revokes itself and links again. **So the profile is kept until a verified served list settles K′.** Removing it on the
kept tombstone alone would lose both K′ and the kept version while a node may still serve an earlier kept list that
lists K′. Keeping a profile costs nothing in security (it is a SQLCipher profile like any recovered one); a key listed
without a holder is what the rule avoids. The unconfirmed mark is a change of the own-records store layout (section 2.8.7). R17 covers a profile lost outside the app before its listing was confirmed. A confirmed or linked profile whose publication is stuck beyond the re-sign window (a
restored backup of a key that went on) is the same case from the other side: it has its holder, and no signature of it
can answer the node, so keeping it is a dead end. The give-up therefore also serves it, under the same gate, after the
kept publication was sent again at its node and met the beyond-window answer again, and removes it only through the
same revoking list and a verified served list that shows the key revoked (section 9.9, recovery, point 5; ADR 0014 section 2.9). A recovered profile whose kept publication was signed for a node that never returns is not a dead end either:
its batch is signed for that node only, so another node refuses it with nothing sent, and from 24 hours after the first
refusal a resume at another node signs a fresh batch for it, after a list that node serves names K′ as the active holder
of its id (section 9.9, recovery, point 2 case 4; ADR 0014 section 2.9, exit O1).

A recovery can also end before the first keep, by a power loss or a killed process, with the profile complete on disk. Then
no node lists K′ and nobody can reach the device, so that profile must not open as an account either: **every ordinary
open of a profile that a recovery made (`recovery.made.v1`) and that kept no `DeviceList` is refused with the same error
as an unconfirmed one** (`ProfileError::ListingUnconfirmed`). Only the recovery opens it. The finishing removes it when a
verified served list does not list K′, and a resume of it is refused before any request, since no list it sent can
confirm it. A first device and a linked device also keep no list for a while; they carry no recovery mark and open as
before. A profile whose listing is confirmed and whose bundle and one-time prekeys are not published does open, and
`Profile::restore_standing` tells it from a complete one, so that a client goes on with the resume. Tests
(`crates/sdk/src/recovery/tests/unfinished.rs`):
`a_recovered_profile_that_kept_no_list_is_refused_by_every_ordinary_open`,
`finishing_a_recovered_profile_that_kept_no_list_removes_it`,
`a_resume_of_a_profile_that_kept_no_list_sends_nothing`,
`a_first_device_and_a_linked_device_without_own_records_still_open` and
`a_listed_profile_without_published_keys_says_so_and_a_complete_one_does_not`.

One case waits for another device: a copy of the profile files taken between the creation and the first keep, put back
after a node listed K′. The copy says that no list was kept while the served list holds K′, so the open, the resume, the
finishing and the giving up all refuse, and the files stay (test
`a_recovery_leftover_whose_key_the_node_lists_is_kept`). It fails closed, and the copy holds no user data. The user
recovers on another path and revokes K′ from there or from any other device of the account; once a node serves a list
that revokes K′, the deletion of section 9.9, recovery, point 6 removes the copy.

#### 2.8.5 The new device after the reply

The 12-minute wait is LV12 (section 7), counted on the suspend-counting monotonic clock of the process: `SuspendCountingClock::process()` returns the one clock of the process (its origin is made once and `start` is private), so the deadline of the wait, those of the existing device (LV10, LV13) and every other reader are taken on one origin and a deadline taken on one reader is comparable with another. The new device holds the account's secrets in memory only until it is
activated: it creates no file, directory or database row before activation, and the
draft that holds its keys (the profile, the root key, the device key and the mailbox keys of the reply, behind the
ports of the linking crate) is erased on every exit. The one exception on disk is an activation that did not finish: the
files it could not remove are recorded and cleared by the same wipe (section 9.10, R19). The draft's mailbox vault names `pigeon-store` types but opens no
database. This holds for the new device only: the existing device does write its store while it links (the offered
records and the grants it hands over). A wiped device starts again only when the user asks, so no publish token is
spent and no code is shown with nobody at the screen.

**The device's own records.**
The activation transaction also writes the `IdentityDoc` of the provisioning frame (N2) and the exact bytes of the
`DeviceList` that listed the device, beside the grants (section 9.10). The bytes are the ones the device already holds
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
session) and C1 to C5 (the address) are alternatives 17 to 23 in section 5. What is built and what is not is stated at the head of section 9.11.

**B3: the first ordinary own-device session, from the new device's published bundle.** Nothing new: the session, CB1,
the first-message frame and decrypt-then-bind are the existing ones, and the send and accept rules of ADR 0021 section 2.5.1
hold. The costs are operational: the existing device keeps the overflow in memory until the bundle appears (bounded by
LV13) and the bundle fetch spends one one-time prekey of the new device.

The overflow the existing device keeps until the bundle appears is a list of sealed rows (sender and network id), not of
opened keys: a received grant is opened when its batch is sealed (the batches are not built yet, section 9.11), one at a time like the
grants of the provisioning (2.8.2).

**C4: the new device's intro queue at the node that serves its bundle.** It keeps whole the rule that no mailbox is ever tied to an account (ADR 0021 §1.1): the queue is named by the account by design (ADR 0021 §1.3, §2.7) and no
correspondent's blob passes through it. The custodian learns only a coarse count of the grants beyond the provisioning
(R15), and the node cannot tell a batch from a first message, so there is no new wire, request or node rule. A bundle
served with a one-time prekey comes from a custodian; one served without it names none, and until the swarm work (ADR
0014 O1) no D5 candidate may be one (R14). Every cost is an availability cost bounded by ADR 0021 section 2.7.1 and healed by the
intro fallback (R14: tickets, no replication, a shared queue; section 9.11, D6: pacing and the byte sub-cap); a waiting
batch takes only the existing device's quarter, so strangers are not shut out.

- **Batch.** No counter fields: the total is in the provisioning, and a field the reader does not need is a second
  encoding waiting to happen. Padding follows the first-message overflow rule (LV14, ADR 0011): every batch but the last fills the largest
  plaintext anyway, and always padding to 256 KiB would hide only the size of the last batch while being a second named
  exception to ADR 0011 Q2 and needing its own unpad path (R15 states what the sizes tell).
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

#### 2.8.7 Module notes: the own records and the offered keys of `crates/store`

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/store/src/offered_keys.rs`.**

The device keys this device offered in a `DeviceList` that it published (or
tried to publish) and whose linking is not settled yet (section
9.9, A9 "The record of K").

One record, `own.offered_keys.v1`, all integers big endian:

```text
format (1)  = 1
count (2)   0..=MAX_OFFERED_KEYS
count * key (33)   strictly ascending byte order, each a canonical device key
```

The value is canonical: `load` refuses anything `OfferedKeys`' encoder
would not have written (format byte, count over the cap, a key that is not a
canonical device authentication key, keys out of order or repeated, missing
or trailing bytes), so one set has one encoding. A key is public data.

**Replacing is a compare-and-swap**, as for the own records: `replace`
writes only if the stored value is still exactly `expected`.

**Module notes: `crates/store/src/own_records.rs`.**

The records the profile published about itself: the exact signed
`IdentityDoc` and `DeviceList` bytes (ADR 0011 section 2.6, ADR 0014 section 2.4).

**Why the bytes are kept.** `XEdDSA` and ML-DSA signatures are randomized,
so signing a record again at the same version yields different bytes, and
every receiver that holds the first copy reports the second as an
equivocation (a fork of the account). The profile therefore stores the
bytes it published, before the first request leaves, and hands those exact
bytes out afterwards; it never signs a version twice. A newer version
replaces them through `replace`.

The store keeps the bytes and the two versions; it verifies no signature.
The caller derives the versions from the **verified** bytes and verifies
the bytes it reads back, so an edited record is caught where the keys are
known. Both records are public data.

One record, `own.records.v1`, holds the two so they are written together
or not at all. Layout, all integers big endian:

```text
format (1)                = 1 (listing confirmed) or 2 (listing unconfirmed)
identity_doc_version (8)
device_list_version (8)
identity_doc_len (4)      1..=MAX_SIGNED_RECORD_BYTES
device_list_len (4)       1..=MAX_SIGNED_RECORD_BYTES
identity_doc bytes, device_list bytes
```

The value is canonical: `load` refuses anything `OwnRecords`' encoder
would not have written (format byte, lengths, trailing bytes), checking
every length against the cap before it reads with it.

**The unconfirmed mark** (section 2.8.4, the recovery paragraph,
point 1). A recovery from the seed makes a profile whose
`DeviceList` may have reached a node without the device knowing. The mark
says so: it is set in the very write that first stores the list, so it is
stored with the list and read with it, and a kill of the application at any
point leaves both or neither. The format byte carries it, one value for
each state (`1` confirmed, `2` unconfirmed), and any other value is local
corruption: nothing is rewritten over it. `replace` sets the mark only
as the first write of the records (`expected` is `None`); it clears it only
with the very same bytes, so the mark never moves with a version.

**Replacing is a compare-and-swap**, as for contacts (`crate::contacts`):
`replace` writes only if the stored value is still exactly `expected`, in
one statement, and refuses on its own a new value whose versions go down or
whose bytes differ at an equal version (which would be a fork).

#### 2.8.8 Module notes: the linking bundle and the linking session of `crates/crypto`

Each note holds the reasoning that the module doc of the named file points to. Where section 9 holds the same rule, section 9 is the home and wins; the bundle offset table is kept only in section 9.2. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/crypto/src/identity_records/linking_bundle.rs`.**

The temporary bundle of device linking (ADR 0025): the secret
`temporary::TemporaryIdentity` of one invitation, the signed `bundle::LinkingBundle` it
publishes, the witness `verified::VerifiedLinkingBundle` that a node and an existing
device get only after every check passed, the close proof, and the
`target::VerifiedLinkingTarget` a provisioning session starts from.

**One type, one signer** (ADR 0025 §2.1). `temporary::TemporaryIdentity` is the only
type that can sign the domain `pigeon.linking-bundle.v1`. The account
identity (`Seed::identity()`, `IdentityPrivateKey`) has no function that
signs it, so an existing device can never sign a linking bundle under the
account key, which would put the account's own identity key into a public bundle and tie the invitation to the account (its temporary id would be the v1 hash of that key, §2.3). A `TemporaryIdentity` is
never built from a seed.

**The verifier, in the order of ADR 0025 §2.6.1** (the cheap checks first,
nothing hashed before the canonical-form check):

1. `bundle::LinkingBundle::parse`: exactly 1 881 bytes (before any field is read),
   version `0x01`, the type bytes `0x05` of the three curve keys and `0x0A`
   of the Kyber key, the registration id in `1..=0x3FFC` (steps 2 and 3);
2. `bundle::LinkingBundle::check_keys`: the three curve keys in canonical form
   (ADR 0001 §2.9), then the temporary id `SHA-256("pigeon.account-id.v1" ||
   identity key)` derived from the checked key, never received (steps 7 and
   8). The result, `verified::CanonicalLinkingBundle`, gives the node the temporary id
   for its lookups and caps **before** any signature is verified (steps 9 to
   11) and is not a witness of anything;
3. `verified::CanonicalLinkingBundle::verify`: the three `XEdDSA` signatures under
   the identity key, each with a canonical scalar (`s < L`): the bundle
   signature over `pigeon.linking-bundle.v1 || account_id || bundle[0..1817]`
   rebuilt from the parsed fields, then the signed prekey, then the Kyber
   prekey (step 12).

`verified::VerifiedLinkingBundle::verify` runs the three steps for a caller that has
nothing to do in between (the existing device, after
`verified::VerifiedLinkingBundle::verify_for_code` compares the code's fingerprint
and account). A `VerifiedLinkingBundle` is built only inside `verified.rs`.

**The proofs of the temporary queue.** The temporary device key signs the
read proof (`crate::intro_read_proof`), the close proof
(`close_proof::LinkingCloseProof`, §2.6.5) and the confirm
(`confirm_proof::LinkingConfirmProof`, §2.6.8, over the bytes
`pigeon-proto` builds), each only through a method of
`temporary::TemporaryIdentity`.

**Custom construction** (flagged for security review, ADR 0025 §6): the
bundle layout and signature scope, the fingerprint, the close proof and the
confirm proof.
Primitives: libsignal `XEdDSA`, SHA-256 and libsignal's prekey generation;
nothing is hand-rolled.

**Module notes: `crates/crypto/src/identity_records/linking_bundle/bundle.rs`.**

The fixed layout of `LinkingBundle` version 1 (ADR 0025 §2.2), its
structural checks, and the bytes that are signed (§2.3).

Every integer is big-endian and the bundle is exactly 1 881 bytes, so one
bundle has one byte encoding. There is no `account_id` field: every reader
derives it from `identity_public_key`. The offsets, lengths and rules of the
fields are the table of section 9.2.

**Module notes: `crates/crypto/src/identity_records/linking_bundle/close_proof.rs`.**

The proof that withdraws a linking invitation, `CloseLinking` (ADR 0025
§2.6.5).

The new device proves possession of the temporary device authentication key
with an `XEdDSA` signature over a node-bound message:

```text
pigeon.linking-close.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || nonce (32)
```

`node_peer_id` is the peer id the authenticated connection proved, never a
value from a message; `nonce` is the nonce of a `LINKING_CLOSE` challenge
the node issued to this peer. Which challenge entry is live, its subject
(the intro queue key of the temporary account) and its single use are the
node's checks; this module is the signature. The domain differs from
`pigeon.intro-read.v1` at byte 7, so a read proof is never a close proof.

**Module notes: `crates/crypto/src/identity_records/linking_bundle/confirm_proof.rs`.**

The proof of a `ConfirmLinkingIntro` (ADR 0025 §2.6.8, and §2.8.3 "The
confirm"): the new device deletes named blobs of its temporary intro queue
at one node.

The temporary device authentication key signs, with `XEdDSA`, the domain
and the fields that `pigeon_proto::mailbox_v1::node_bound_confirm_fields` builds:

```text
pigeon.linking-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || n names (32 each)
```

The layout and its canonical form belong to `pigeon-proto` (the known
answer of the bytes is tested there); the node rebuilds the same bytes and
verifies with the device key of the verified bundle it stored
(`DeviceAuthPublicKey::verify`), so this module is only the signer. The
queue key is not a caller's value: the temporary identity derives the key
of its own queue, (temporary account, device 1), so this key can confirm no
other queue. The domain differs from `pigeon.linking-close.v1` and
`pigeon.intro-read.v1` at bytes 16 and 7 (from 0), so neither is a confirm.

**Module notes: `crates/crypto/src/identity_records/linking_bundle/temporary.rs`.**

The secret values of one device-linking invitation (ADR 0025 §2.1) and the
signer of the linking bundle (§2.3).

The new device makes a `TemporaryIdentity` per invitation. It lives in
memory only and is wiped when the invitation ends. It is the **only** type
that can sign the domain `pigeon.linking-bundle.v1`: the account identity
has no function that does, and a `TemporaryIdentity` is never built from a
seed.

It holds, each in a wiped locked block: the identity private key (a scalar
drawn by the OS generator through the aborting draw path, ADR 0013 row 14),
the temporary device authentication key (row 9, OS only; its own type
`TemporaryDeviceAuthKey`, never a `DeviceAuthKey`), the private halves
of the signed prekey and the Kyber prekey (rows 13 and 14; no one-time
prekey) as the prekey set of device `LINKING_DEVICE_ID`,
and the 16-byte linking nonce (row 16, OS only, no domain). The registration
id and the public halves are public data. The identity key and the prekey
set are held in the types a first message is opened with, so the
provisioning open (`session::linking`, ADR 0025 §2.8.1) borrows them and
never copies a secret out.

Besides the bundle, the temporary device key signs exactly three proofs of
the temporary intro queue (ADR 0025 §2.1): the read proof,
the close proof and the confirm, each through its own method here.

No `Clone`, `Debug`, `Display`, `Serialize`, bytes getter, wrap or store.
The libsignal `PrivateKey` and `KeyPair` values that exist for the length of
one call during generation and signing are `Copy` and cannot be wiped (ADR
0001 \[A1\], \[A15\]); the same residual as every other key of this crate.

**Module notes: `crates/crypto/src/identity_records/linking_bundle/temporary_device_key.rs`.**

The temporary device authentication key of a linking invitation (ADR 0025
section 2.1, ADR 0013 rows 9 and 16).

The new device makes this key before it has a profile, so there is no
client hedge key `HK` to hedge with: the 32 bytes come from the operating
system generator alone, through the crate's aborting draw path. It is never
a device's key, so it is its own type:
- no conversion into `DeviceAuthKey`: no `From` or `Into`, and no field
  path, because the field of each type is private to its own file and
  neither file names the other's constructor;
- no sealing: `local_protection::device_key_wrap` seals only a
  `DeviceAuthKey`, and this type has no bytes getter;
- one holder: the `TemporaryIdentity` of the invitation keeps it in a
  private field, and only this module's parent (`linking_bundle`) can draw
  one.

It signs the three proofs of the temporary intro queue (read, close and
confirm, ADR 0025 section 2.1) and gives its public half
to the linking bundle. No `Clone`, `Debug`, `Display`, `Serialize`,
`Default` or `PartialEq`; wiped on drop.

**Module notes: `crates/crypto/src/session/linking.rs`.**

The provisioning of device linking on the session layer (ADR 0025 §2.8,
amending ADR 0011 §2.6).

The provisioning is a session-starting message from an existing device to
the temporary identity of a linking invitation, bound with CB1 like every
first message. The temporary device has no `DeviceList`, so its side of the
binding comes from the verified linking bundle instead:

- **Existing device (initiator, state `0x02`):**
  `ProvisioningSession::start` takes a `VerifiedLinkingTarget` and nothing
  else (no `PublicBundle`, no account id), so the session can only be
  started to a bundle whose three signature checks passed. CB1 rules I1 to
  I4 run through `ProvisioningSession::bind` and
  `PendingProvisioning::seal`, which seals the one
  `ProvisioningPlaintext` of the full 256 KiB size and nothing else. The
  session sends exactly that one message and accepts exactly one
  `SignalMessage` back (`ProvisioningSession::open_reply`), never a
  `PreKeySignalMessage`. It has no store, export or plain `encrypt`: it lives
  in memory, inside the pending-linking state, and is wiped with it.
- **New device (responder, state `0x01`):** `UnboundProvisioning::open`
  decrypts with the temporary identity, device key and prekeys on copies
  (decrypt-then-bind), refuses any plaintext that is not
  exactly the 256 KiB padded size and in canonical padding (the unpad floor
  of ADR 0025 §2.8.1, value LV8), and lends the frame for verification only.
  `UnboundProvisioning::bind` verifies CB1 with the responder fields
  (temporary id, device 1, temporary device key) and releases a
  `BoundProvisioning`, which sends exactly one reply: the confirmed reply only
  after R3 on every answer of the rotation (`decide_reply`, then
  `seal_confirmed_reply` with the confirmation), the refused reply from its
  fixed padded body alone (`seal_refused_reply`, `REFUSED_REPLY_BODY`).

The padding header written and read here is the layout of
`pigeon-core`'s `padding` module (one version byte, the payload length as a
big-endian `u32`, the payload, zero bytes). It is repeated here because the
padded plaintext must be built inside one `SecretPayload` (ADR 0025 §2.8.1,
"Secret exit"): core's `pad` returns a `Vec<u8>`, which the seed and the
private write keys must never pass through. Nothing cryptographic is new:
the message is libsignal's, the binding is CB1's and the buffer is the
existing `SecretPayload`.

**Module notes: `crates/crypto/src/session/linking/refused.rs` and `crates/crypto/src/identity_records/device_list/answers.rs`.**

`refused.rs` holds `REFUSED_REPLY_BODY` (`0x01 0x02`, the one definition, which the writer of `pigeon-sdk` writes and a
test pins equal to the reader of `pigeon-core`) and the check of the padded plaintext of the refused reply: padding
version `0x02`, length 2, any 11 fresh bytes, the body, zeros to 1 024 bytes. The plain ratchet padding layout of
`pigeon-core` is repeated for the reason above. `BoundProvisioning::seal_refused_reply` runs that check before it
promotes the session or encrypts, so the one seal without R3 cannot carry a key or a grant. The check reads the
`SecretPayload` through a crate-private view that never leaves `pigeon-crypto`.

`answers.rs` reads every answer of one rotation against the held list for `SendReadyConfirmation::decide_answers`
(ADR 0011 section 2.6.5, R3): each distinct answer is decoded, then read oldest version first, newer lists through
`VerifiedDeviceList::verify` against the list reached so far and the others through `learn_from_stale`, so one
signature check at most is spent per answer. Two verified lists of one version at or above the held list's with different bytes (the held bytes
included) are a fork; a list of the held version whose signatures do not verify is junk, not a fork.

`listing.rs` (`decide_listing`) reads the same answers for the waiting new device (section 9.10): `absorb` is the one reading, and the newest answer costs one more signature check, because the bytes the activation keeps are that answer's own verified list, not the join.

**Module notes: `crates/crypto-base/src/work_count.rs`.**

Exact operation counts of the constant-work checks, for tests only
(constant-work properties are proved by counts, not by wall-clock ratios;
ADR 0021 sections 2.3, 2.5, 2.14 and ADR 0025 section 2.6.1).
`pigeon-crypto` re-exports the reading half (`work_count::take`, `reset`,
`WorkCounts`, `NO_WORK`) and keeps the record hooks crate-private.

Compiled only with the `test-support` feature of `pigeon-crypto-base`, which
only `pigeon-crypto/test-support` enables and a product build never
enables: `tools/dev/product-artifact-check.sh` lists this module in
`PAC_MARKERS` and fails a product build whose artifacts carry its symbols.
The record hooks are `#[inline(never)]` so their mangled path
(`10work_count`) survives in every artifact that contains them.

**What is counted, and where.**

- `classical_signature_checks`: one per `XEdDSA` signature handed to
  libsignal, after the canonical-scalar refusal (`s < L`), so a signature
  refused before the check is not counted. Sites: `CurvePublicKey::verify_xeddsa`
  (mailbox key, write key, the three checks of
  `CanonicalLinkingBundle::verify`), `dual_signature::dual_verify`,
  `DeviceAuthPublicKey::verify` and the signed-prekey check of the device
  bundle.
- `post_quantum_signature_checks`: one per ML-DSA-87 signature handed to
  `identity_pq::verify` by `dual_verify`, after the classical one passed.
- `canonical_key_checks`: one per curve public key that reaches the
  libsignal decode in `CurvePublicKey::from_serialized`, after the length and
  type-byte refusals. It is the one canonical-form check behind every
  `from_serialized` of the identity, device, mailbox and write keys, and
  behind the key checks of bundles and linking bundles.
- `hashed_bytes`: the bytes fed to SHA-256 (`BlobDigest::of`, the mailbox
  id, the account id, the intro queue key, the device address, the linking
  fingerprint, the device fingerprint, the profile image reference and the
  prekey batch digest), plus the SHA-512 rounds of the safety number
  (`SafetyNumber::between`, ADR 0001 section 2.11), plus the bytes fed to
  BLAKE3 for a large object (`object_blocks`: the object root, each block, and
  64 bytes for each join; ADR 0009 section 2.1).

The counts cover Pigeon's own verifiers and hash sites only. The checks that
libsignal makes inside session setup and message decryption (its own
signature and key re-checks), and every HKDF and HMAC-SHA-256 computation,
are not counted.

**Invariants.**

- The counts belong to the calling thread. Work that runs on another thread
  (a multi-thread runtime, `spawn_blocking`) is not seen: a test that counts
  must run the step under test on its own thread.
- Counting never changes a result or an error: every hook is a statement
  placed before the work it counts, with no value flowing back.
- Counts saturate instead of overflowing.

#### 2.8.9 Module notes: the new-device machine of `crates/new-device`

Order of checks and stage mechanics that the module docs of the named files anchor here. What sections 2.8.3 to 2.8.5 already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/new-device/src/machine.rs`.**

`Machine` is one state machine over a published invitation:

```text
Inviting --poll--> Accepted --send_reply--> Waiting --wait--> Linked
    \                  \                        \
     `-----------------`------------------------`--> wiped (Over)
```

- **Inviting.** `Machine::poll` reads the temporary queue, runs N1 to N6 and confirms the blobs it judged (section 2.8.3). The first accepted provisioning withdraws the invitation at the node (N7: no other blob can arrive then) and starts the clock of the wait (`accepted_at`).
- **Accepted.** The provisioning is held in memory. `Machine::accepted` lends it for the account number to show, and `Machine::confirm_account_number` records the local user's confirmation. Only then does `Machine::send_reply` act: it fetches the `DeviceList` (R3), makes the keys of the new device, registers its mailboxes and sends the one reply. If the user says the numbers differ, `Machine::numbers_differ` sends the reply of kind "refused" once and wipes (`refusal.rs`, below).
- **Waiting.** `Machine::wait` fetches the `DeviceList` every `LISTING_FETCH_INTERVAL`, from every node of the rotation once, and decides on all the answers together (section 9.10), until the list lists this device as active (`WaitEnd::Linked`) or the wait is wiped.

**The wait is a hard cap** of `NEW_DEVICE_WAIT` on the suspend-counting monotonic clock, counted from the acceptance. Nothing moves it: not a fetch that is slow, not a listing that arrives after it.

**What wipes.** A verified higher list that lists the device's key as revoked, the user's cancel, the deadline, a reply that would go later than `REPLY_DEADLINE` after the acceptance, and a failed R3 each wipe everything the device received and made: the seed, the grants, the temporary session and, through `NewDeviceDraft::erase`, the profile, the root key, the device key and the mailbox keys. The linking then reads `LinkingState::Over`; a new invitation is made only when the user asks for one.

**Memory only.** Nothing in the machine touches the disk: the profile and the keys are behind the drafter port and live in memory until the caller activates the device from `Linked`. A restart of the app drops the machine, which is the end of the wait. The machine holds the provisioning, the draft, the invitation and the rounds only as the opaque values `P`, `D`, `I` and `A` of the ports of the crate, so it can read no seed and no key.

**Module notes: `crates/new-device/src/machine/reply_step.rs`.**

`Machine::send_reply` is the one place where the new device leaves the memory-only phase toward the network with something of its own, so its order is the rule:

0. A cancel by the user wipes everything before anything else, and again before the put.
1. The hard cap and the reply cut-off are checked first: a reply that would go later than `REPLY_DEADLINE` after the acceptance is not sent, and the linking is wiped.
2. Without the local confirmation of the account number nothing happens: no key, no request (`LinkingError::NotConfirmed`). The invitation was already withdrawn at the acceptance (N7, in `poll`).
3. R3 (ADR 0011 section 2.6, section 9.7 here): every node of the rotation is asked once for the `DeviceList` (one call of `DeviceListSource::fetch_every_answer`, which `pigeon-directory` runs) and `pigeon-crypto` decides on all the answers (`ProvisioningPort::decide_reply`). If the sending device is no longer the active holder the linking is wiped; if nothing confirms (a fork, no answer, only older lists, a rotation cut short by the cancel or the cut-off) the call returns `LinkingError::DeviceListUnavailable` with the linking kept for a retry, or wipes when the cancel or a cut-off came first. It comes before anything is made or registered, so a refusal leaves no mailbox at the node (R10).
4. The keys of the device are made from the seed (through the `SeedDraft` port) and its mailboxes are registered at its own node; a `Register` that gets no answer is sent again, unchanged, until the reply deadline (`register_retry.rs`, ADR 0021 section 2.3).
5. The reply is sealed on the temporary session, which then ends, and put in the mailbox of the existing device with the grant the provisioning carried for it. The cut-off and the cancel are checked a last time inside `ReplyContext::put_reply`, after the connection to the node is open and right before the `Put` (a dial may take up to the transport's operation timeout, 30 s), and the timestamp of the `Put` is read there.

**Module notes: `crates/new-device/src/machine/reply_step/register_retry.rs`.**

The resend is the rule of ADR 0021 section 2.3 ("A `Register` that gets no answer"), on the schedule of the `RetryDelays` it is given (production: `RetrySchedule::PRODUCTION` of `pigeon-sdk`). The record is signed once by the registrar; the retry never holds a mailbox or a key.

The retry stays inside the reply: nothing is sent, and no wait starts, when the user cancelled, the hard cap passed or the next send would go later than `REPLY_DEADLINE` after the acceptance. A cancel wakes the wait. With the production schedule one mailbox waits at most three times (60, 120 and 240 seconds) in one reply, so it sends a version at most four times.

**Module notes: `crates/new-device/src/machine/refusal.rs`.**

The reply of kind "refused" (section 9.9, "When the new device sends it"). The order of `Machine::numbers_differ` is the rule:

1. A cancel, the hard cap and the reply cut-off (`REPLY_DEADLINE`) are checked first: after any of them nothing is sealed, dialled or sent, only the wipe runs.
2. The two bytes `01 02` are sealed on the temporary session (padded by the normal rule, built in a `SecretPayload`).
3. The one `Put` goes to the mailbox of the existing device with the grant the provisioning carried for it (section 2.8.2). The connection to the node is opened first, which may take up to the transport's operation timeout (30 s), so the cut-off and the cancel are checked again after the dial, inside `ReplyContext::put_reply`, right before the `Put` and with no await between that check and the call that starts it. A `Put` that starts in time runs up to the same timeout.
4. The wipe runs whatever 1 to 3 did. It is not a step the `Put` can skip: the outcome of 1 to 3 is a value, and the wipe comes after it in the caller. The wipe waits for the `Put`, which is bounded by the transport's operation timeout for the dial and again for the request (30 s each), so the seed stays in memory for at most about a minute longer on a node that never answers. A refused reply that is lost only costs the existing device its own LV10 timeout (availability, R18).

No `DeviceList` is fetched: R3 guards a reply that hands over keys, this one carries none, and a fetch would make the wipe depend on the network. `BoundProvisioning::seal_refused_reply` takes no list and accepts only the fixed padded refused body (section 9.7).

### 2.9 Replay

| What is replayed | Where | Outcome |
|---|---|---|
| A captured bundle, at the same node while live | step 9 | answered as applied; no new slot, no longer life |
| A captured bundle, later | step 4 | refused once `created_at_ms` is more than `W` (300 s) old |
| A captured bundle, within `W` after its close or expiry | steps 4 to 13 | accepted again, charged to the replayer's prefix; it opens an empty queue that only the temporary device key can read, and that key is gone (R3) |
| A captured bundle, at another node | that node | the same; the existing device uses only the node of the code |
| A provisioning, into the same queue | N6 | ignored (same account) |
| A provisioning, to another invitation | N1 | does not decrypt (another temporary identity) |
| A `ReadIntro` or `CloseLinking` proof | the node | node-bound, one-time nonce, purpose checked (ADR 0021 section 2.4.1) |
| An old code (a photo of an old QR) | node, E6, new device | the node no longer serves the bundle after 120 s; E6 refuses a stale one; the new device has wiped the identity |

**What "single-use" means (section 10: the code "works once").** The fetch is not single-use (2.6.4). The invitation is
used once because the new device accepts at most one account's provisioning and then closes the invitation (N6, N7), the
existing device provisions a temporary id at most once (E7), and the node deletes the bundle, the binding and
the queue at the close or at expiry.

### 2.10 Squatting and exhaustion

- **A chosen temporary id cannot be squatted.** A temporary queue is bound only by a bundle signed under a key whose hash
  is that id: choosing the id of a victim needs a SHA-256 preimage. A real `AccountId` is in another hash domain (2.3), so
  a temporary id is never a victim's real id; the refusal of a stored account at step 10 stays as written. A live temporary id cannot be taken over.
- **The per-prefix cap is per prefix.** An attacker fills only its own prefix's 2 slots, unless it shares the user's
  prefix (a carrier-grade NAT, the same LAN or reverse proxy, ADR 0014 section 2.7). It cannot fill another prefix's slots.
- **The global cap** (16 by default) takes at least 8 prefixes at once to fill. A prefix may publish 10 bundles an hour
  and each lives at most 180 s, so one prefix keeps on average 0.5 slots: holding all 16 for good takes about 32 prefixes
  publishing at their limit. The user's new device then gets `QUOTA_EXCEEDED` and uses another node.
- **The temporary queue and the reserve** keep the ADR 0021 section 2.7.1 residuals, bounded as R2 and R8 state them.
- **The cap alone does not protect the reserve (R8, closed by the earmark of the reserve).** Four prefixes that each publish
  their own invitations and write their 1 MiB share into the temporary queues they opened (a prefix holds at most
  256 KiB of one queue, so each spreads its share over 4 of their 8 queues) hold a default reserve of 4 MiB while the
  global cap still admits other invitations; the user's invitation would then be accepted, the user would confirm and type
  the password, and the provisioning would fail at `PutIntro` with "full". Every live invitation therefore earmarks
  256 KiB of the reserve at publish, and a queue counts for the larger of its stored bytes and 256 KiB, so an
  invitation the node admitted always finds its room. The four prefixes can still fill everything that is not earmarked,
  and then the node refuses the user's next invitation at publish (T20): the user learns it before any password and
  tries another node. The earmark is memory only and goes with the invitation.

### 2.11 What each actor learns

The node of the code and the custodian of the new device's intro queue: threat model section 2, R7 and R15 (a wrong node that relays
the provisioning learns the same as the node of the code, T8). The node of the code also sees the existing device's
id, and holds both ids (the temporary id and the real `AccountId`), so the check code and the account number are not secret from it (R6); it never learns
the nonce or the permanent device key (inside the reply). Network observers are the rows of threat model section 2. The rows that section lacks:

| Actor | Learns | Does not learn |
|---|---|---|
| The node that stores the existing device's mailbox (step-3 reply) | that the temporary identity wrote to that mailbox (header), when, and from which address | the reply's content |
| Someone who sees the code | the node address, the temporary id, the fingerprint, the nonce; can fetch the bundle, write into the queue within the limiter, and send a provisioning of an account it holds (caught by N6 or at step 3) | the seed; the queue's contents (needs the temporary device key); a way to close it; the real account |
| Existing device | the temporary identity and its keys | nothing secret of the new device |
| New device | the account (by design, after the gate) | |

### 2.12 Strings for the registry

The four strings, their kind and their length are in [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4). Rationale: each is of the right key kind (the bundle
domain is of the identity-key kind because that key signs libsignal prekey messages; the close and confirm proofs are
made by the device key), prefix-free, outside the libsignal and protobuf contexts, and checked against the registry by
tests. No HKDF info is registered, because nothing is derived.

### 2.13 What other work depends on

**F-R2a:** under option (a) of 2.14 the new device has no `pnet` key and no membership certificate, so a private-only
account cannot finish linking without hints. ADR 0026 (Accepted) closes it with the trailer, E7a, N3 and N9 (section 9.6
to section 9.9 and ADR 0026 section 4). Still open: the byte value of the public network id. Code state: the trailer, E7a, N3 and N9 are not built yet, so a
private-only account cannot link a device.

### 2.14 Which network, and which address (decided: option (a), LV11)

The new device has no account, so it holds no `pnet` key and no membership certificate: the gate of a private network
refuses it (not built yet). Out of the box it knows only the public network's bootstrap nodes. A browser reaches a
node only over WebRTC-direct (ADR 0005 W5), a native client dials QUIC ("Network"), and flow F24 runs F06 on
the web. The code carries one address.

**Option (a): linking runs only through nodes of the public network.** For: the code layout stays as it is, no private
gate changes, every new device can do it. Against: the metadata of 2.11 goes to a public node's operator even for an
account that chose private networks only; the existing device must be able to reach the public network; every public
node that serves linking must offer WebRTC-direct for F24.

**Option (b): a network and transport selector in the code.** For: an account kept off the public network can link
through a node of its own network. Against: the new device still cannot pass a private gate, so (b) needs a new admission
rule at private gates for a linking-only connection, a new design that no ADR has, with its own review; the code layout
changes (a new prefix such as `psw2`, ADR 0012 section 10.2 V16); more parser surface.

**Decision: option (a), decided on 2026-10-25 (LV11).** Option (b) cannot work without the private-gate
design and may come later as `psw2`. The caveats are R7 (metadata goes to a public node) and the private networks, which
are reached through the hints of ADR 0026. The bundle, the fingerprint, the wire, the node's checks and lifetime, E3 to
E9, the provisioning and the reply do not depend on the choice; only the code layout and E2 would change under (b).

The private-network handler refuses a linking request (section 9.5, section 9.12) because the client endpoint admits any
`PeerId`, so the membership gate does not stop it before the handler.

### 2.15 Module notes: `crates/sdk`

Reasoning that the module docs of `crates/sdk` anchor here; what the sections above already state stays there. Where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**`crates/sdk/src/linking/new_device_side/new_device.rs` (the new device's linking).**

Stages: `Inviting` (`poll` reads the temporary queue, runs N1 to N6 and confirms the blobs it judged; the first
accepted provisioning withdraws the invitation at the node, N7, so no other blob can arrive, and starts the clock of
the wait), `Accepted` (the provisioning is held in memory; `account_number` is the number to show and
`confirm_account_number` records the local confirmation; only then `send_reply` asks every node of the rotation for the `DeviceList` and decides R3 on all the answers, makes
the keys of the new device, registers its mailboxes and sends the one reply; if the numbers differ, `numbers_differ`
sends the reply of kind "refused" once and wipes), `Waiting` (`wait` fetches the `DeviceList` every
`LISTING_FETCH_INTERVAL` from every node of the rotation once, deciding on all the answers together, until the list lists this device as active or the wait is wiped).
The wait is counted from the acceptance on the suspend-counting monotonic clock and nothing moves it: not a slow
fetch, not a listing that arrives after the cap. After a wipe the linking reads `LinkingState::Over`; a new invitation
is made only when the user asks for one. A restart of the app drops the value, which is the end of the wait.

**`crates/sdk/src/own_list/mod.rs` (the one publication of the own list).**

The callers of `publish_own_device_list` are the linking on the existing device, the listing of the recovery, the
rounds of the recovery that finish or give up, the reconcile, and the revocation of a device and of the own key. A
round runs in one order, written once: (1) the base of the next list is built from the list this device kept and every
verified list seen so far (`Profile::next_list_base`); the floor exists nowhere else, so a list is never signed again
at a version that may have reached a node; (2) the operation decides: settle (sign nothing) or sign one change; (3) a
removed device signs nothing, and at most `MAX_LISTING_ATTEMPTS` lists are signed in one publication whatever refusals
come between and whatever the operation becomes on the way; (4) sign, keep the exact bytes in the profile (the
unsettled offered keys and the rotation mark are written in the same transaction), and only then read the deadline of
the linking window and send; (5) an answer that asks for a merge (`STALE`, `CONFLICT`) is believed only as far as a
verified list that a node serves shows it (`proof`); (6) a revocation or a reconcile whose request got no answer is
read from one fetch of the served list (`endings::learn_kept_result`): it signs and sends nothing again, and ends with
the list taken when the served list shows what the call wanted (for a revocation, the key revoked and every device and tombstone of the list this call signed held) at or above the version signed. `publish_noting_the_keep` is the same publication with
one more fact in its error, whether a keep of the call returned `Ok`, set in the engine right after the keep. The
operations are a closed set that carries the witness of its own gate by type, so one signer cannot collapse the gates
of the operations into one.

**`crates/sdk/src/linking/existing_side/existing/step_four/listing.rs` (the listing).**

The remaining time is read from the monotonic clock before every publish request. The key that the list offers is
recorded in the same transaction as the kept list (`Profile::keep_offered_records`), so it is on disk before the first
request is handed to the transport. No variant of `StepFourError` adds the offered key to the next list or removes it:
the record of the key is the fact "a request may have left the device" and survives a kill at any point. The next list
is built from `Profile::next_list_base`, above `max(kept, held, fetched)`, with every offered key revoked.

**`crates/sdk/src/new_device_draft.rs` (the in-memory draft).**

Why this code is in `crates/sdk/src/new_device_draft` and not under `linking`: the sdk linking files are held by the disk scan of `linking::wire::source_tests`, and the draft's activation writes the store. The state machine of the new device's linking is in `pigeon-new-device`, which has no store or platform edge (`[direction]` of `metadata_check.py`) and a clippy ban on the file system (ADR 0004 section 12). The draft holds, in memory only and behind one lock, everything the device makes before it is active: the root key (hedged with the account's seed, ADR 0013 row 3), the database key, the permanent device authentication key (hedged with the new `HK`, ADR 0013 row 9), the registration id and the keys of the mailboxes it registers for the reply. Erasing the draft drops every item (each is a zeroizing type), and a dropped draft erases itself. The mailbox keys are kept sealed under the in-memory root key, as the store keeps them, so the vault can hand out an owned mailbox on every `load` without copying a secret. The vault, the draft and the drafter share the one lock, so a clone of the vault that outlives the draft finds nothing in it and refuses every call (`KeyFileError::NoProfile`).

**`crates/sdk/src/new_device_draft/publish.rs` (the tail of an activation).**

The one entry is `publish_new_device_keys`, over the `Linked` of the wait and the `Profile` that the activation returned. It is never `DeviceIdentity::publish`: that call signs the first `IdentityDoc` and `DeviceList` of an account, and a version 1 first record signed by a linked device would fork the account. The order:

1. Nothing leaves before the profile is the device the linking listed (`PublishKeysError::NotTheLinkedProfile`).
2. The listing comes first: the device fetches the account's `DeviceList` from the node it will publish to and verifies it under the keys of the provisioning's `IdentityDoc`. The list must be at least as new as the one that listed the device and must still list its key as the active holder of its id. A device revoked after the wait ended publishes nothing (`PublishKeysError::DeviceNotListed`); the node's own refusal (`DeviceNotActive`) is only the backstop. Nothing of the profile is changed either: no prekey id is claimed, no key kept.
3. The bundle and the batch are signed and written to the profile with the peer id of the node (`profile::pending_publication`); then the private prekeys are sealed and kept; only then the first request leaves. A published bundle therefore never lacks its private keys.
4. The bundle, then the batch, are sent; then the record is deleted (`profile::pending_publication::send_publication`, the one sender the recovery uses too).

A stop in the middle is retried by the same call or, after a restart that dropped the `Linked`, by `resume_new_device_keys` with the seed. Known gap until milestone M4, which closes it before Gate M4: after a restart the only public way to `resume_new_device_keys` is the exit of a stuck publication, which asks for the typed seed. A linked device whose bundle or one-time prekeys did not reach the node therefore opens and starts a session, but nothing sends them again, the node does not serve its intro queue, and its prekeys are neither refilled nor rotated. Until then the user revokes the device from another device of the account and links again. A profile that holds the record and the private prekeys sends the same signed bytes again, which the node answers as applied (`Identical`): signatures are randomized, so a bundle signed again at version 1 would be `STALE`. A resend that a node answers `STALE` after a purge is signed again above the floor the node reports, once per message and only inside the window of `profile::pending_publication::exits` (section 2.6 rule (b) of ADR 0014); a floor beyond the window is `PublishKeysError::Profile` with `ProfileError::PublicationNodeFault` and the cause `BeyondWindow`, which the exit of a stuck publication (`recovery::RecoveryCandidate::give_up_stuck_publication`) proves again before it gives the key up. A record without private prekeys was never sent and is replaced. A profile that holds private prekeys and no record has published (`PublishKeysError::AlreadyPublished`). A record made for another node than the one asked is refused (`PublishKeysError::PendingForAnotherNode`): its batch is signed for the first node only (ADR 0014 section 2.6), so the retry goes to that node, and the error names its address and peer id, kept in the record, and the time from which another node is served. At or after 24 hours from the first such refusal, the call at the other node, whose list step 2 verified, signs a fresh batch for it after a second check of its list and sends the kept bundle bytes (exit O1 of `profile::pending_publication::exits`). The seed is only borrowed (`Linked` lends it), so the bundle is built with the same pieces that `pigeon_core::recovery::recovery_bundle`, `draw_one_time_prekeys` and `sign_drawn_one_time_prekeys` use, without an `Account`.

**`crates/sdk/src/new_device_draft/carried.rs` (the carried grants).**

The carrier is the provisioning that passed N1 to N6, which is the "linking checks" carrier of ADR 0021 section 2.5 (an own device, authenticated by the seed and the CB1 binding), so no session rule is asked again. Two things are. The network of every grant must be one the `IdentityDoc` of the provisioning lists: N2 refused a foreign network when the provisioning was read, and it is asked again before anything is written, because the activation is the single entry that writes the grants and must not rely on a caller having built its facts from a checked provisioning; one grant that fails refuses the whole set, as N2 refuses the whole provisioning. The store rules 1 to 5 of ADR 0021 section 2.5 decide each grant under the record name `grant.v1.<sender device address>.<network id>` (`pigeon_store::received_grants::store_in`). All grants are written in one transaction of the staging database, so they reach the disk with the rest of the profile at the rename, or not at all.

The accepted correspondents of the provisioning (section 2.8.2) are written in the same transaction, beside the grants, by `pigeon_store::correspondents::add_carried_in`; this module is its one caller. The set passed N3 (canonical, never the sender's own account) and the seed binds it to the account, so no further rule is asked here. Nothing answers an intro fallback before the activation commits, because no profile exists before it. The fan-out records of the new device (section 9.10) are written in the same transaction, one per carried correspondent, by `pigeon_store::grant_fanout::add_pending_in`; this module is its one caller. They are what the new device resumes its one grant-only message to each correspondent device from, after a restart (ADR 0021 section 2.5.1). The two records of the activation (the listing version and, when the provisioning announced more grants than it carried, the overflow count of section 2.8.6) are written in the same transaction, before the grants: a refusal of either leaves neither.

**`crates/sdk/src/new_device_draft/publish/resume.rs` (the retry after a restart).**

The process that activated the device is gone, so there is no `Linked` to call `publish_new_device_keys` with, but the profile, its private prekeys and the record of the publication in progress are on disk. The one caller is the exit of a stuck publication, which opens the profile with the password and the typed seed (a seed of another account is refused) and passes the same seed here; an ordinary start opens the profile with the password alone and does not call it. What `Linked` stated is read again: the keys of the account come from the `IdentityDoc` of the node, verified for the account the seed derives and pinned to the post-quantum identity key the seed derives (ADR 0012 section 2.8), as `begin_recovery` does; the device id and key are the profile's own; the version floor of the list that listed the device is the one the activation stored in the profile (`linking.listed.v1`), so the bound of `publish_new_device_keys` holds after a restart too: a node that serves an older list than the one that listed the device is refused (`PublishKeysError::ListingBehind`), even when that older list still lists the key. A profile with no such record was not activated by a linking and is refused (`PublishKeysError::NotTheLinkedProfile`). The seed is also checked against the account the profile is bound to before anything leaves (`PublishKeysError::SeedNotTheProfileAccount`): the profile signs the bundle with its device key, and that key must never sign for an account whose list did not list it.

**`crates/sdk/src/new_device_draft/kept_records.rs` (the own records kept at the activation).**

Section 2.8.5 ("The device's own records") states what is kept; the order of the check is: `verify` runs before the activation reads or writes anything, by the rules that `Profile::published_records` applies when it reads the records back. The `IdentityDoc` must verify for the account of the seed; the `DeviceList` must verify under that document's keys (`VerifiedOwnList`, the form the readers of the records use); and the list the bytes verify to must be the list the wait verified and the activation observes (`LinkedFacts::activation_list`, which carries the version that listed the device) and list the key of the draft as active at the device id of the linking. So the bytes kept are the bytes of the list that was observed, never another list of the same version. The versions stored are the verified ones, never numbers the caller passed. `store` then writes them in the staging database, after the baseline of the observed set and with the observation of the activation list as its proof, so the staging database stays the unit of atomicity. A device never signs a record of its account again for a version somebody else signed (`profile::own_records`), so it keeps the bytes the linking verified: no signature is made and nothing is fetched, and the first send of the linked device (the first message and the grant-only message both carry the sender's own signed records) needs no node lookup for its own records. Without the kept records `Profile::published_records` is `None` and every send stops with `SdkError::OwnRecordsNotPublished`.

## 3. Threat table

| # | Attacker | Attack | Defence | Result |
|---|---|---|---|---|
| T1 | Anyone, no key | **Squatting**: publish a bundle for a chosen id (a victim's temporary id; a real `AccountId` is in another hash domain, 2.3) to bind its queue to a key it chooses | temporary id derived from the signed key (2.3); three signatures (step 12); stored-account and live-id refusal (step 10) | needs a SHA-256 preimage or the victim's identity key; refused |
| T2 | Anyone with the bundle bytes | Publish a victim's live bundle again, at the same node | step 9 | applied, nothing changes |
| T3 | Same | Publish it at another node | — | opens a queue only the victim's temporary device key reads; the cost is on the attacker's prefix |
| T4 | Many prefixes | Fill the per-node cap so that the user cannot publish | per-prefix cap 2, publish rate, cap derived from the reserve | needs at least 8 prefixes at once, about 32 to hold it; the user picks another node (R2). The rate map (the tracked buckets of section 9.5, "Limits") is held at its cap with 512 distinct /56 prefixes at the default `--max-incoming-connections`, about 1.4 requests a second in total with invalid bundles; the lock lasts up to burst / per hour after the flood (30 minutes at the defaults, 1 hour at most), and its cost scales with `--max-incoming-connections` |
| T5 | Anyone | **Replay** of an old bundle, provisioning, read or close proof, or step-3 reply | 2.9, A4 | refused, ignored or harmless (R3) |
| T6 | A user behind the same NAT or proxy | Uses the shared prefix's 2 slots | per-prefix cap | the user cannot publish at that node while they last (R4) |
| T7 | Network attacker | Answers in the node's place, or alters the bundle in transit | E2: authenticated `PeerId`; encrypted channel; E4 | refused |
| T8 | Whoever edits the code | **Wrong-node QR**: the code names another node, temporary id and fingerprint kept | E2, E4; provisioning encrypted to the temporary identity | denial of service; that node learns the existing device's address and, if it relays the provisioning, the real account and that it adds a device (2.11, R5); no secret |
| T9 | Whoever edits the code | **Fingerprint substitution**: a fingerprint of its own bundle, with or without its own temporary id | E4, E5; the 80-bit check code at E8 | refused, or a visible check-code mismatch; matching 80 bits needs, in 2 minutes, about 2^80 classical work, or about 2^40 calls of Grover's algorithm one after the other, each with a SHA-256 of the fingerprint; a bundle signed with the derived key of the same temporary identity also shows another check code (quantum attacker) |
| T10 | Node of the code | Serves another bundle or a stale one | E4, E5, E6 | refused |
| T11 | Node of the code | Writes a provisioning of an account it holds into the queue (the bundle is public to it) | N4: it never sees the nonce | refused |
| T12 | Someone who sees the code | Writes a provisioning of an account it holds, with the nonce | N5 binds the seed to the sender; N6 refuses everything when two accounts were read; otherwise step 3 shows the observer's account number on the new device, which differs from the account number on the user's device and from the step-2 check code (tests: `an_observer_with_the_nonce_alone_is_accepted_and_the_new_device_shows_its_account_number`, `when_the_users_provisioning_lands_after_the_decision_the_two_account_numbers_differ`, section 9.9) | the user refuses at step 3 (R6); never gets the user's seed |
| T13 | Someone who sees the code | Fills the temporary queue within the limiter | ADR 0021 section 2.7.1 caps, per-(prefix, queue) sub-cap and share | linking is delayed; the user starts again (R2) |
| T14 | Someone who sends the user a code of its own | Social engineering: the user pastes it and confirms a check code the attacker dictates | section 10 warning never to paste a code someone sent; required confirmation on the paste path; password or presence gate | not closable by cryptography; stated in section 10 and in threat model section 2.10 (R1) |
| T15 | A future quantum adversary that records traffic | Decrypts the provisioning later | PQXDH with the ML-KEM-1024 prekey of the bundle | confidential; the classical signatures only matter during the minutes of the invitation |
| T16 | Someone who later reads the new device's memory or disk | Recovers the temporary identity and decrypts a recorded provisioning | temporary keys and the temporary session in memory only, wiped at the end; blob deleted at close or expiry | requires a live compromise during the minutes of linking, which yields the seed anyway; libsignal's own copies are a residual (R9) |
| T17 | Node of the code | Learns the account's contact count from the provisioning size | fixed 256 KiB (LV8) | not learned. The node does learn the account itself (2.11, R7) |
| T18 | Existing device or any seed holder | — | out of scope: it holds the account (ADR 0014 section 2.4, ADR 0011 §2.6.3) | — |
| T19 | A correspondent that holds a write grant to the existing device's mailbox | Stores a fake step-3 reply naming the temporary identity, to get its own key listed in `DeviceList` v+1 | A1 to A6: only while linking is pending, only a `SignalMessage` that decrypts on the temporary state, once, after both confirmations | refused; the key that enters `DeviceList` v+1 comes only from the temporary identity's holder |
| T20 | Anyone | Fills the linking reserve with its own queues while invitations are still admitted | per-prefix share; the earmark of R8: an admitted invitation always finds its 256 KiB, and the node refuses a new invitation at publish when the reserve has no 256 KiB free; the user retries at another node | the user's next invitation is refused at publish (`QUOTA_EXCEEDED`, before any password) while the attackers hold the reserve (R8) |
| T21 | The custodian of the new device's intro queue, or a node on the path to it | Drops, refuses or never serves the batches | D5 to D7: other candidate nodes and networks until LV13; the count of `linking.overflow.v1` on the new device | the new device lacks those grants, says so, and reaches those correspondents through the intro path; nothing secret leaks (R14) |
| T22 | Anyone who knows the account and the new device id (a ticket is enough to write into an intro queue), or a correspondent | Stores a fake batch to plant a grant, for instance one for another mailbox id under a (sender, network), so that store rule 2 later refuses the true grant; or fills the queue to delay the true batches | acceptance of section 9.11: decrypt-then-bind, the sender an active device of the account's own `DeviceList`, CB1; the intro limiter and caps of ADR 0021 section 2.7.1 | a fake batch is dropped, since only a seed holder can send an accepted batch (T18); a full queue delays the batches until LV13 (R14) |
| T23 | A node that stores the new device's mailbox | Ties that mailbox to the account from batches written into it, and from then on reads the account's contact graph from the clear sender headers of every correspondent's blob into it | option C4: no batch is ever written into a mailbox of the new device (D5), so no node sees the account write into one | prevented; the custodian of the intro queue learns only the coarse count (R15) |
| T24 | A node that serves a stale `DeviceList` or the bundle of a key that is no longer active | Makes the existing device send the overflow to a device the account no longer lists | D1: the bundle verifies only under the active holder of the held list joined with the fetched one; D1a fetches the list at every interval and D8 ends the delivery when the key is no longer active; the custodian refuses `PutIntro` for a key that is no longer active (ADR 0021 section 2.7.1); the node deletes the bundle of a key that is no longer active (ADR 0014 section 2.6) | refused |

## 4. Residual risks

| # | Residual | Mitigation |
|---|---|---|
| R1 | A user who pastes a code someone else sent and confirms the check code that person dictates gives that person the account (T14) | Section 10: warning on the paste path, required confirmation, password or presence gate; the account-number comparison of step 3 does not take the seed back. **Bound in M1:** the seed leaves this device only after the user confirmed the pasted code on the paste path, by a typed yes to the check code shown or by typing the check code, and after the password or presence gate; any other answer refuses and reads no password; one confirmation gives one account to one new device. **What stays:** a user who follows a dictation from the person who sent the code gives that person the account; the attacker's cost is that user's cooperation, and no step of the protocol can tell a dictated answer from the user's own. **Pins:** `e8_a_pasted_code_is_confirmed_by_the_users_yes_to_the_shown_check_code` and `e8_a_pasted_code_is_confirmed_by_typing_the_check_code` (`crates/sdk/src/linking/existing_side/offer/tests.rs`); `every_other_check_code_answer_refuses_and_reads_no_password` (`crates/cli/src/commands/tests/linking/answers.rs`); `the_three_warnings_are_word_for_word_the_holder_texts` (`crates/cli/src/commands/tests/linking/screens.rs`). **Closed in** milestone M4 (the design and the build of the F06 screens of the client, the paste warning and its confirmation among them), before Gate M4, which depends on it. Accepted on 2026-11-22 |
| R2 | Linking denial of service at one node by many prefixes (T4) or by a code observer filling the queue (T13). **Queue-full residual, accepted on 2026-11-07:** a code observer can stop the provisioning from being stored. `admit` (`crates/node/src/intro/ledger.rs`) refuses a blob when stored bytes plus its size are more than the queue cap, `max(budget / 64, 1 MiB)` with a budget of quota / 16, and when the writing prefix would hold more than a quarter of the queue (`--intro-prefix-queue-divisor`, 4 by default) in bytes or in blobs; a prefix also holds at most `budget / 64` over all queues. At the default 1 GiB quota and at the smallest budget (16 MiB, quota 256 MiB) the queue cap is 1 MiB and a prefix's quarter is 256 KiB, which is the size of the provisioning. **Same prefix as the existing device, same queue (LOW, the queue path):** an observer behind the same source prefix (one household or office address, a carrier NAT, one IPv6 /56) needs **one ticket** and one blob of at least `MIN_INTRO_BLOB_BYTES` (4 KiB + 1; the test writes 16 KiB): the prefix then has less than 256 KiB of its quarter left, and the provisioning is refused as full until the reader confirms the junk (the existing device retries, E9 of section 9.6). At a quota of `Q` GiB the quarter is `Q x 256 KiB`, and the observer needs `Q` tickets (`Q - 1` blobs of 256 KiB plus one more; inside the burst of 5 up to a quota of 5 GiB). **Same prefix, any other queue (LOW, the share path):** a linking write also checks the node-wide share of its prefix (`PrefixShareFull`, `budget / 64`, 256 KiB at the smallest budget, 1 MiB at the default). Unconfirmed junk from the existing device's prefix in **any** queue of the node, a neighbour's harmless first message included, counts against that share. The temporary queue's confirm cannot free blobs of other queues, so the retry of the existing device does not heal this path: it lasts until the readers of those queues confirm or the blobs expire (up to 30 days), and the only mitigation is another node. Cost: **one ticket** at the smallest budget (a share of 256 KiB, and any one blob of the prefix leaves less than the provisioning needs; no attacker is needed); about **4 tickets over 4 queues** at the default quota (the share must pass 768 KiB and a queue holds only 256 KiB of one prefix: three blobs of 256 KiB plus one more); one blob anywhere after a restart (see "After a restart"). **Another prefix:** one prefix cannot fill the queue. Stored bytes must pass the cap minus 256 KiB and one prefix holds at most a quarter of the cap, so three prefixes hold at most `3C/4`, which does not pass `C - 256 KiB` for `C` of 1 MiB or more: the observer needs **4 prefixes** at every quota, each with about one ticket per 256 KiB of its quarter (4 tickets at the default), seconds of work from 4 addresses. The per-target limit of 200 an hour has no burst of its own: about 40 prefixes at a burst of 5 drain it and the existing device then gets no ticket. Filling the answer with 64 blobs, which takes 13 prefixes (64 tickets at a burst of 5) and 16 KiB blobs, is the cost of pinning the reader to the first page, which N6 closes with the confirm; it is not the cost of this residual. **After a restart (INFO):** the blobs the node restores count as one unknown-source share `U`, and with `U` of 768 KiB or more the share of every prefix, the existing device's too, is 256 KiB for as long as `U` lasts, up to 30 days (ADR 0021 section 2.7.1, "After a restart"); the provisioning still fits because an allowance never falls below one largest blob, but another unconfirmed blob of the same prefix in any queue of the node makes `PutIntro` refuse it as full (the share path). A restart also gives a prefix up to 256 KiB more in one queue (its sub-cap plus 256 KiB per restart, and the blob sub-cap again, ADR 0021 section 4), so after 3 restarts one prefix can hold a 1 MiB queue of strangers; the temporary queue of an open invitation does not survive a restart (its rows are deleted when the node starts), so this does not reach an open invitation. The effect is availability only: a refused `PutIntro` stores nothing, and the integrity controls are N4, N5, step 3 and R6. Same class as R8, which closed the same failure for the reserve after the password; this one is a failure after the password through the queue cap. The bounds are pinned by `the_r2_bound_a_prefix_holds_a_quarter_of_the_queue_so_one_observer_blob_blocks_the_prefix` (`crates/libp2p-client/tests/it/linking_invitation.rs`, real node, default quota; the queue path), `one_prefix_cannot_fill_an_intro_queue_but_four_prefixes_do` and `after_a_restart_a_prefix_is_held_to_one_largest_blob_and_without_one_it_holds_its_share` (`crates/node/tests/integration/intro_storage.rs`; the four prefixes and the restart), `the_sub_cap_counts_a_linking_queue_too` (`crates/node/src/intro/ledger_subcap_tests.rs`), for the share path, `the_share_counts_across_the_linking_reserve_and_the_stranger_slice` (`crates/node/tests/integration/intro_storage.rs`), and, for the restart rows, `at_the_default_divisor_one_prefix_fills_one_queue_in_three_restarts` (`crates/node/src/intro/ledger_restart_tests.rs`) and `the_intro_blobs_survive_a_restart_and_the_temporary_queues_do_not` (`crates/node/tests/integration/intro_node.rs`) | The new device uses another node; the user starts again. The existing device retries `PutIntro` once the reader has confirmed and freed the bytes (built, E9 of section 9.6); it raises the cost, it does not close the residual, since a finite queue can always be filled and the node cannot tell the existing device from an observer. The retry heals the queue path only: junk of the same prefix in other queues (the share path) is not freed by the confirm of the temporary queue, and lasts until expiry unless the user uses another node. Same class for the rate map: at its cap a new source prefix gets `QUOTA_EXCEEDED` until a bucket is full again (T4). R2 is permanent; the source-group limits work, before Gate M2, only raises its cost. |
| R3 | A closed or expired bundle can be published again by anyone holding its bytes until `created_at_ms + W`; it opens an empty queue whose key is wiped | Harmless by construction; the cost is on the publisher's prefix. **Bound:** the replay is a publish of the replayer's own source prefix: at most 2 live bundles per prefix (R4) and the linking publish rate, a burst of 5 then 10 an hour per prefix; the queue it opens is empty and its key is wiped, so nothing of the closed linking is reachable. **Pins:** `a_republished_bundle_after_a_close_has_an_empty_queue_and_costs_the_replayer` (`crates/node/tests/integration/linking/lifecycle.rs`), `a_prefix_publishes_a_burst_of_five_and_the_sixth_is_refused` (`crates/node/src/linking/rate_tests.rs`), `the_defaults_are_ten_per_hour_with_a_burst_of_five` (`crates/node/tests/integration/linking/limits.rs`). **Closed in** milestone M5 (the distributed DoS run measures the linking limits per source against the node-guide host rules and opens a fix for a bound worse than this row), before Gate M5, which depends on it. Accepted on 2026-11-22 |
| R4 | Users behind one address share 2 live invitations per node (T6) | The new device uses another node. LOW, availability. **Bound:** a third invitation from the prefix is refused as full until a live one is closed or expires (`W`); a close frees the place at once. **Pins:** `a_prefix_holds_two_live_bundles_and_refuses_a_third` (`crates/node/src/linking/tests.rs`), `a_close_frees_the_prefix_slot_so_the_third_bundle_is_taken` (`crates/node/tests/integration/linking/lifecycle.rs`). **Closed in** milestone M5 (as R3), before Gate M5. Accepted on 2026-11-22 |
| R5 | An edited code makes the existing device connect to a node of the editor's choice, which learns its address and, if it relays, what R7 says (T8) | The dial is authenticated and carries nothing secret; section 10 warning. **Bound in M1:** the existing device connects only to the node that the code names by its peer id, and refuses a connection that reports another peer id or a code that names another node than the one reached, so the editor learns the address and the timing of one dial and receives no secret. **Pins:** `a_code_that_names_another_node_than_the_one_reached_is_refused` (`crates/libp2p-client/tests/it/linking_provisioning.rs`), `a_connection_that_reports_another_peer_id_is_refused_by_the_sdk_itself` (`crates/libp2p-client/tests/it/linking_invitation.rs`). **Closed in** milestone M4 (the design and the build of the F06 screens that carry the warning of section 10), before Gate M4, which depends on it. Accepted on 2026-11-22 |
| R6 | A code observer can race a provisioning of its own account; if the real one is not yet in the queue when the new device decides, the new device shows the observer's account number at step 3 (T12). Honest node: the user's own send then fails (the invitation is closed) and the user's device shows no number. Late put or a colluding node of the code: the user's device shows its own account number, the new device the observer's, and they differ | N6 catches it whenever both were read; step 3 catches it otherwise, before activation, when the user compares the two account numbers (section 9.9); nothing of the user's account leaks. **Bound in M1:** one account per invitation: N6 decides over every blob read in every round and two accounts accept nothing, so an observer gets at most the one decision of an invitation it raced, and it needs the code (the nonce, LV4), an account it holds and an intro ticket, inside the 120 s invitation and the LV1 grace. The new device activates only after the user typed yes to the step-3 question, which asks to compare all four groups with the number on the existing device; a refused number wipes everything the new device received and lists nothing on the existing device. Nothing of the user's account reaches the observer: the user's provisioning is sealed to the temporary identity, whose private key only the new device holds, and after N7 the invitation is closed at the node. **What stays:** a user who confirms a number that the existing device does not show, or that differs, uses a device of the observer's account. This is permanent by construction (the observer holds every value of the code, so only the human comparison tells the two accounts apart), the class of R1. **Pins:** `n6_blobs_of_two_accounts_that_pass_n1_to_n5_end_the_invitation_and_accept_nothing` and `n6_two_accounts_read_in_two_rounds_end_the_invitation_and_accept_nothing` (`crates/sdk/src/linking/new_device_side/receive/tests.rs`); `an_observer_with_the_nonce_alone_is_accepted_and_the_new_device_shows_its_account_number`, `after_an_observer_was_accepted_the_users_send_is_refused_and_leaves_no_pending_linking` and `when_the_users_provisioning_lands_after_the_decision_the_two_account_numbers_differ` (`crates/libp2p-client/tests/it/linking_new_device/observer.rs`); `a_refused_account_number_on_the_new_device_wipes_what_it_received` and `a_refused_account_number_on_the_existing_device_lists_nothing` (`crates/cli/tests/notices/linking/numbers.rs`); `both_account_number_questions_are_the_holder_texts` (`crates/cli/src/commands/tests/linking/screens.rs`); `n4_a_provisioning_with_another_nonce_than_the_invitation_is_refused` (`crates/sdk/src/linking/new_device_side/receive/tests.rs`); `every_other_answer_on_the_new_device_refuses_once_and_never_confirms` and `every_other_answer_on_the_existing_device_ends_the_linking` (`crates/cli/src/commands/tests/linking/answers.rs`). **Closed in milestone M4** (for the product screens; the residual itself is permanent; the design and the build of the step-3 screens of both devices, and the existing-device screen after a send that failed behind N7, which tells the user to answer "numbers differ"), before Gate M4. Accepted on 2026-11-22; re-checked on 2026-12-03 |
| R7 | **The node of the code learns that account X adds a device**, when, and the addresses of both devices: the provisioning's clear envelope header and `PreKeySignalMessage` name the account (2.11); so does a relaying wrong node (T8) | Not protected today (threat model section 2, until the adapted sealed sender is built); under 2.14 option (a) this node is a public node; the threat model section 2 row states it. **Bound:** the node learns the sender's identity key and device id from the clear envelope header, the two addresses and the time; it reads no content. **Pins:** `the_header_is_67_bytes_at_fixed_offsets` and `an_envelope_survives_encoding` (`crates/core/src/envelope/tests.rs`, the clear header the node reads). **Closed in** milestone M2.4 (the design of the adapted sealed sender) and milestone M2.8 (the build, after which no `Put` header names a clear account or device), before Gate M2 (M2.11); the web client gets it in M4. Accepted on 2026-11-22 |
| R8 | Four prefixes that fill everything of the linking reserve that is not earmarked make the node refuse the next invitation at publish (`QUOTA_EXCEEDED`, 2.10, T20). Closed part: an invitation the node admitted cannot fail at `PutIntro` for the reserve after the password, because every live invitation holds 256 KiB of it. The count of four assumes a node whose strangers' queues hold nothing from before its last start: with `U` of 768 KiB or more restored (ADR 0021 section 2.7.1, "After a restart") a prefix's share is 256 KiB for up to 30 days, so filling a default 4 MiB reserve takes 16 prefixes instead of 4 | The user starts again at another node, before any password; the per-prefix share, the publish rate and the 2-bundle prefix cap bound the attackers. **Pins:** `the_linking_reserve_fills_after_four_prefixes_and_then_refuses` (`crates/node/tests/integration/intro_storage.rs`), `four_prefixes_filling_their_share_cannot_take_the_earmark_of_an_admitted_invitation` (`crates/node/src/intro/earmark_tests.rs`), `a_refused_invitation_holds_no_earmark` (`crates/node/tests/integration/linking/limits.rs`). **Closed in** milestone M2.1 (the limiters count a source by its /48, /32 and 6to4 group, so the four prefixes must be four allocations), before Gate M2, and in milestone M5 (as R3), before Gate M5; both gates depend on them. Accepted on 2026-11-22. **Restated, built 2026-12-18 (the text above stays as signed):** each `/48` holds 1 MiB and each `/32` at most half of the reserve, so filling the default 4 MiB reserve takes at least **4 distinct `/48`s in at least 2 distinct `/32`s**, and with `U` of 768 KiB or more restored at least **16 `/48`s in at least 2 `/32`s** (4 `/32`s once `U` is 3 MiB or more, because the `/32` share of the budget falls to 1 MiB); computed from the defaults, not measured on a node. Pins: `the_linking_reserve_fills_after_four_sites_in_two_allocations_and_not_before` (`crates/node/tests/integration/intro_storage.rs`, `crates/node/src/intro/ledger_tests.rs`), and the pin above, `the_linking_reserve_fills_after_four_prefixes_and_then_refuses`, stays green |
| R9 | libsignal's prekey and session records and its copies of decrypted plaintext are not wiped (ADR 0001 §3) for the temporary identity and the temporary session | Memory only, short-lived; process hardening (ADR 0001 section 2.7.2 invariant 4). **Bound:** the copies live in the process memory of this device until the allocator reuses them; core dumps are off before the first secret is drawn. **Pins:** `a_running_cli_has_core_dumps_disabled` (`crates/cli/tests/it/process_guards.rs`), `the_generator_check_runs_after_core_dumps_are_disabled` (`crates/cli/tests/generator_check.rs`), `a_cancel_in_the_wait_wipes_every_item_and_the_node_keeps_the_registration` (`crates/libp2p-client/tests/it/linking_new_device/memory_draft.rs`, every copy of our own is wiped). The temporary identity key and the other fixed-length blocks of our own sit in locked memory through one platform port ([ADR 0001 section 2.7.1](0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) rule 11); the port does not reach libsignal's copies. **Closed in** milestone M5 (libsignal is read again for wiping at its pin), before Gate M5; that gate depends on it. Accepted on 2026-11-22 |
| R10 | Orphan class U mailbox registrations after a wipe (no expiry for contact mailboxes; garbage collection is ADR 0021 O3) | Unlinkable and unused (2.8.5); ADR 0021 O3. **Bound:** each orphan holds one mailbox slot of the node (ADR 0021 section 4, "Mailbox slots") and no blob of anyone else. **Pins:** `a_cancel_in_the_wait_wipes_every_item_and_the_node_keeps_the_registration` (`crates/libp2p-client/tests/it/linking_new_device/memory_draft.rs`), `a_new_mailbox_over_the_quota_is_refused_and_nothing_is_removed` (`crates/node/src/registration/tests.rs`). **Closed in** milestone M2.7 (idle blob-less slots are released by the rule of O3), before Gate M2, which depends on it. Accepted on 2026-11-22 |
| R11 | A key listed without a holder after a new-device restart or crash in the wait | The user revokes it from the device list (2.8.5). **Bound:** the private key of the listed key was only on the new device, which wiped it, so the key gives nobody any authority; under another device's id it can make that key standby at most (ADR 0011 point 4). **Pins:** `a_cancel_after_the_listing_leaves_the_key_listed_without_a_holder` (`crates/libp2p-client/tests/it/linking_new_device/memory_draft.rs`), `a_key_the_kept_list_revoked_is_no_holder_even_when_the_given_list_lists_it_active` (`crates/sdk/src/profile/devices/own_records/tests/holder.rs`). **Closed in** milestone M4 (the design and the build of the device-list mark of a linking that did not finish and its gated removal), before Gate M4, which depends on it. Accepted on 2026-11-22 |
| R12 | After an A9 publication that ended without K listed, the list v+1 that lists the offered key K may still be held and served by a node: an answer lost after the node stored it, a fetch from a node that does not have it yet, a node that lies about its answer, or bytes that a refusing node keeps and passes on (every sent list is validly signed). Then (a) **K is listed while the existing device dropped the reply's grants**: a new device that sees the list before LV12 activates (2.8.5) with no grant for its mailboxes on the existing device and no overflow (D0 never starts); (b) **K is without a holder after LV12** when the new device did not see the list in time and wiped. K stays listed at every node that took v+1 until a list that revokes it is published | The A9 failure rule (2.8.4, section 9.9): the next own list is signed above `max(kept, held, fetched)` and revokes K, so every contact and node that joined v+1 learns the tombstone; a new device that activated under K is revoked by it and the user links again, and one still waiting wipes at once (2.8.5). Until that list, which comes with the user's next change of the device list, case (b) is the case of R11, and a lingering K can shadow, as standby, another device key under the same id (ADR 0011 point 4), for instance one that another device of the account lists without knowing K. K is in the profile's record of offered keys from the keep before the first request until the A8 grants are stored, so a restart does not lose it; a crash between the answer "applied" and the storing of the grants leaves K recorded, and the next own list revokes a device that was linked (fail closed: the user links it again). A publication of its own that revokes K as soon as A9 fails is not part of v1 (2.8.4: it would need a signature without a gate or a new prompt, a persistent retry job and a kept version, for availability only); instead the client offers the gated action "remove the unfinished device" and marks K in the device list as a linking that did not finish (the closer of this row). **Bound in M1:** K is the one key the existing device offered for this linking, made on the new device that passed step 3, and its private key never left that device: in case (a) it is a device of the user without the reply's grants, in case (b) a key nobody holds once LV12 wiped it. So no key outside the user's own devices gains any authority, and a lingering K that holds an id over another key makes that key standby, valid for nothing (availability, ADR 0011 point 4). K is recorded as offered before the first request and the record survives a restart; every own list this device signs after the failure revokes every recorded offered key, above `max(kept, held, fetched)`, and a list that would leave one active is refused; until this device has signed and kept such a list `send_linking` refuses a new linking (`SendError::OwnProfileUnreadable` with `OwnRecordInvalid`), because the provisioning would hand out the list that lists K as active; a new device that still waits wipes at the first verified list that revokes K. At the failure the CLI tells the user that the next list revokes K and names `revoke-device` and `publish-device-list`, both gated. When another device revoked K first, the gated reconcile and a revocation still sign and keep such a list. A served list alone ends nothing. Until then the messages that hand out the own records are refused as well. When a full list dropped K below its floor (ADR 0011 point 7.2), K counts as revoked by `DeviceSet::revokes` with the `added_at` the kept list gives it: the base of the next list needs no tombstone for it, the kept list is not refused for leaving it out, and the record ends with that keep. A key that the join does not hold and that no floor of the join covers is refused as local corruption, never treated as revoked. **What stays:** K is listed at the nodes that took v+1 until the user signs the next own list; M1 publishes no revocation on its own (2.8.4), so that time is the user's. **Pins:** `after_any_ending_of_the_publication_that_may_have_reached_a_node_the_next_linking_revokes_the_offered_key`, `the_next_list_is_signed_above_the_highest_of_the_kept_held_and_fetched_versions` and `a_kill_in_the_middle_of_the_publish_leaves_the_offered_key_recorded_for_the_next_start` (`crates/sdk/src/linking/existing_side/existing/step_four/tests/offered.rs`); `a_lost_answer_where_the_node_stored_the_list_bars_the_next_linking_until_a_list_revokes_the_offered_key` (`crates/libp2p-client/tests/it/linking_existing_device.rs`, real node); `a_new_list_that_leaves_an_earlier_offered_key_active_is_refused_and_the_kept_list_stays` (`crates/sdk/src/profile/devices/own_records/tests/offered.rs`); `reconcile_after_a_linking_that_did_not_settle_revokes_the_offered_key_and_raises_nothing` (`crates/sdk/src/identity/tests/observation.rs`); `a_verified_newer_list_that_revokes_the_key_wipes_before_the_deadline` (`crates/libp2p-client/tests/it/linking_new_device/reply_and_wait.rs`); `every_existing_device_end_after_the_send_says_the_seed_was_sent` (`crates/cli/src/commands/tests/linking/refusals.rs`, the `ListingUnsettled` line); `a_gated_reconcile_signs_the_join_when_another_device_revoked_the_offered_key`, `revoking_the_offered_key_again_signs_the_join_and_raises_no_notice_of_its_own`, `a_served_list_that_does_not_verify_changes_nothing`, `a_fetch_without_the_gate_never_clears_the_offered_key`, `the_gated_reconcile_revokes_the_offered_key_a_served_list_leaves_listed` and `a_stop_after_the_keep_leaves_the_key_settled_and_the_next_reconcile_publishes` (`crates/sdk/src/own_list/tests/offered_elsewhere.rs`); `a_key_another_device_revoked_is_settled_by_the_gated_reconcile_and_the_next_linking_works` (`crates/libp2p-client/tests/it/linking_existing_device.rs`, real node); `a_key_a_full_list_dropped_below_its_floor_does_not_stop_the_gated_reconcile` and `a_key_a_full_list_dropped_below_its_floor_does_not_stop_a_revocation` (`crates/sdk/src/own_list/tests/offered_elsewhere.rs`); `a_lost_answer_of_a_revocation_is_not_taken_from_a_list_that_leaves_the_offered_key_active`, `revoking_the_offered_key_a_full_list_dropped_below_its_floor_clears_it`, `revoking_a_device_a_full_list_dropped_below_its_floor_signs_nothing`, `a_lost_answer_is_taken_from_a_served_list_that_dropped_the_target_below_its_floor` and `a_signed_list_that_drops_the_offered_key_by_the_floor_settles_it`, `a_stale_round_signs_the_revocation_again_when_the_served_list_leaves_the_offered_key_active`, `a_lost_answer_of_a_later_round_is_not_taken_from_a_list_that_leaves_the_offered_key_active`, `a_recovery_key_a_full_list_dropped_below_its_floor_ends_as_revoked` and `a_served_full_list_shows_the_recovery_key_revoked_only_by_a_floor_that_covers_it` (the same file); `a_later_round_of_a_linking_over_a_list_that_puts_this_device_on_standby_signs_nothing` (`crates/sdk/src/own_list/tests/refusals.rs`); `a_list_that_puts_the_existing_device_on_standby_ends_step_four_before_anything_is_signed` (`crates/libp2p-client/tests/it/linking_existing_device.rs`, real node); `an_offered_key_the_floor_dropped_is_revoked_without_a_tombstone`, `a_floor_that_does_not_cover_the_offered_key_leaves_it_to_its_tombstone`, `a_key_no_list_holds_is_not_revoked_by_the_floor` and `a_kept_list_that_dropped_the_key_below_its_floor_settles_it` (`crates/core/src/own_list/offered/tests/floor.rs`). **Closed in** milestone M4 (the design and the build of the gated "remove the unfinished device" prompt and the device-list mark of K), before Gate M4, which depends on it. Accepted on 2026-11-22; the texts on the refused linking and on a key that another device revoked accepted on 2026-12-03 |
| R13 | **Any transport error at the A9 publication ends the linking, fail closed**: a request that fails on the wire, an answer that does not come, or the timeout at LV10 is never followed by a second publish request, even with time left before LV10 and even when the request never reached a node; any refusal other than a `STALE` or a `CONFLICT` that a verified served list explains ends it too. One transient network fault costs the user a new linking | The result is read from one fetch of the `DeviceList` (A9): K listed there means the linking succeeded; anything else, a failed fetch included, drops the reply's grants and the user first has this device sign a list that revokes K (a revocation or the gated reconcile; A9 failure rule, R12; both sign it even when a node already serves a list in which another device revoked K) and then starts a new linking behind a new gate (E8). **Pins:** `an_answer_lost_when_the_node_stored_nothing_drops_the_grants_without_a_second_request`, `a_list_that_cannot_be_fetched_after_an_unknown_outcome_drops_the_grants`, `a_publication_the_node_refuses_drops_the_grants_and_ends_the_linking` and `a_publish_is_not_retried_once_the_deadline_has_passed` (`crates/sdk/src/linking/existing_side/existing/step_four/tests.rs`); `linking_fails_at_publish_the_user_links_again_and_the_second_linking_has_a_fresh_version_and_the_first_key_stays_revoked` (`crates/sdk/src/linking/existing_side/existing/step_four/tests/offered.rs`). **Closed in** milestone M4 (the design and the build of the gated removal of the unfinished device that the client offers after a failed publish), before Gate M4, which depends on it. Accepted on 2026-11-22; the texts on the list before a new linking and on a key that another device revoked accepted on 2026-12-03 |
| R14 | Overflow grants that do not reach the new device: the deadline LV13 passes; the existing device restarts; A9 lists the key without storing the reply's grants; the custodian leaves before the new device reads (an intro queue is not replicated); the bundle came without a one-time prekey from a node that is no custodian and, until the swarm work (ADR 0014 O1), no candidate of D5 is one (D1); the intro limiter (at most 7 tickets within LV13) or a queue kept full, by strangers or by a confirm that comes late, stops the batches; or the account has more grants than about 7 batches hold (2.8.6, option C4, T21, T22) | Never silent: the existing device reports the numbers, and the new device counts against `total_grant_count` and says so. Each missing grant heals through the intro path of ADR 0021 section 2.7.1 and the grant-only answer of ADR 0021 section 2.5.1, at the cost of one intro write per correspondent device under the intro limiter. **Pins:** `grants_that_do_not_fit_go_to_the_overflow_and_the_total_counts_them_all` (`crates/sdk/src/linking/wire/provisioning/tests.rs`), `a_waiting_device_counts_the_grants_its_provisioning_carried` (`crates/sdk/src/linking/new_device_side/new_device/tests/linked.rs`), `the_send_says_what_was_not_carried_and_never_that_grants_follow` (`crates/cli/src/commands/tests/linking/screens.rs`). **Closed in** milestone M2.8 (the overflow batches carry the correspondents that did not fit or were accepted after E9), before Gate M2. Accepted on 2026-11-22 |
| R15 | The custodian of the new device's intro queue sees the existing device's source prefix write blobs into that queue right after `DeviceList` v+1. The queue is named by the account by design (ADR 0021 section 2.7.1), so no mailbox is tied to the account and no correspondent's blob shows the account's contacts; what is learned is the number of blobs and the bucket of the last one (ADR 0011 Q2, LV14), a coarse count of the grants beyond the provisioning, for an account that has that many. When the custodian is also a node where the existing device reads its own mailbox, that node sees an account-named request and the class U reads from one address, the gateway residual of threat model section 2 that every intro write to a fixed custodian has (ADR 0021 section 2.13.1, Q3) | Not protected in v1; stated in the threat model section 2 table. **Bound:** the custodian learns a count of blobs and the padding bucket of each, no content and no correspondent. **Pins:** `a_session_start_goes_in_the_smallest_bucket_that_holds_it_above_the_floor` and `an_intro_ratchet_message_is_never_below_the_16_kib_bucket` (`crates/core/src/padding/tests.rs`). **Closed in** milestone M2.8 (class N writes go through a relay hop, so the custodian sees the relay address and not the existing device's prefix), before Gate M2. Accepted on 2026-11-22 |
| R16 | Grants that the existing device receives after the snapshot at E9 (a correspondent accepted, or a grant rotated, before that correspondent sees `DeviceList` v+1) reach the new device only if D3 (not built yet) finds them as a higher version of an overflow entry; in M1 only the first-write fallback of the Bound applies | ADR 0021 section 2.6.1 ("In flight") and ADR 0021 §2.7 (the intro fallback) give the new device the grant at its first write: the grant half heals by design at first write (pins 1 and 2), and the closer of this row closes the correspondent half. **Bound in M1:** the provisioning carries the grants and the accepted correspondents the existing device holds at E9 and nothing later, and the batches of 2.8.6 are not built yet, so a correspondent accepted after E9 is no correspondent of the new device and a grant received after E9 is not carried; what the new device lacks it asks for at its first write: it writes through the intro queue and the correspondent's device answers with a grant-only message. Availability only; no key, grant or account changes hands. **Pins:** `a_device_that_gave_no_grant_gets_the_message_in_its_intro_queue_and_reads_it` (`crates/libp2p-client/tests/it/send.rs`), `an_accepted_correspondents_intro_message_gets_one_grant_only_answer_that_heals_its_next_put` (`crates/libp2p-client/tests/it/intro_answer.rs`), `the_send_from_a_profile_carries_the_grants_the_account_received` (`crates/libp2p-client/tests/it/linking_from_profile.rs`). **Closed in** milestone M2.8 (the overflow batches carry the correspondents accepted after E9), before Gate M2. Accepted on 2026-11-23 |
| R17 | A recovery profile that is lost before its listing was confirmed (2.8.4, recovery from the seed; section 9.9): the app data is deleted or the device is lost outside the app, or the user recovers again elsewhere and never finishes the first profile. The kept `DeviceList` that lists its key K′ may be held and served by a node (the reasons of R12), and K′ then has no holder. A later own list at the kept version, from another device of the account, is an equal-version fork: a contact that holds the lost list takes only its tombstones until a higher version reaches it (ADR 0011 point 6). Where another device holds K′'s id, K′ can make it a standby key at those holders (point 4) | Availability only: K′'s private key was only in the lost profile, which also holds the seed under SQLCipher, so K′ gives no authority the seed does not (T18). Wherever a node serves K′, the device list shows it and the user revokes it behind the gate of section 10, as in R11; a new recovery that fetches a list naming K′ takes another id (the lowest free id); every later own list that is signed after a fetch that serves the lost list is above the lost version. While the profile exists, the next start finishes the listing or revokes K′ (section 9.9, recovery, point 2); between a failed `activate` and that start, K′ may hold the id over the real device at the holders of a kept list (point 4), availability only, as in R12. **Bound in M1:** whoever holds K′ holds the profile and so the seed, and without the profile nobody holds K′; a K′ that holds an id over another device makes that device standby, valid for nothing (availability). While the profile exists it is kept until a verified served list settles K′: the next start or `recover --finish` lists it again above the kept version, or, when another key took its id, revokes it above the kept version and only then removes the profile; `recover --give-up` removes it only after the node serves the list that revokes K′. Every own list another device signs after a fetch that serves the lost list is above the lost version; a new recovery that fetches a list naming K′'s id takes another id; a contact that holds the lost list learns the tombstones of an equal-version fork, so no revocation is lost and only the fork's additions wait for a higher version. **What stays:** once the profile is lost outside the app, K′ stays listed at the holders of the kept list until another device of the account revokes it behind the gate (`revoke-device`, as in R11); M1 shows no prompt for it. **Pins:** `a_lost_answer_to_the_list_keeps_the_profile_because_the_node_may_hold_it` (`crates/libp2p-client/tests/it/recovery.rs`); `a_list_the_node_never_stored_is_listed_again_above_the_kept_version`, `a_next_start_whose_id_another_key_took_revokes_the_key_above_the_kept_version_and_only_then_removes_the_profile`, `giving_up_revokes_the_key_through_a_list_and_removes_the_profile_after_the_node_serves_it`, `a_giving_up_whose_publication_fails_keeps_the_profile_until_a_served_list_revokes_the_key` (the order: a kept list alone never removes the profile) (`crates/libp2p-client/tests/it/recovery/finish.rs`); `a_recovery_from_a_stale_node_takes_the_free_id_of_the_list_it_serves` (`crates/sdk/src/recovery/tests/stale_node.rs`; its control: a list that names the id leaves the next one); `the_base_floor_is_the_highest_of_the_kept_held_and_fetched_lists` (`crates/sdk/src/profile/devices/own_records/tests/offered.rs`); `an_equal_version_fork_that_revokes_a_key_is_learned_by_a_contact` (`crates/crypto/tests/it/contact_stale_lists.rs`). **Closed in** milestone M4 (the design and the build of the finish-recovery or give-up screen for an unconfirmed recovery profile), before Gate M4, which depends on it. Accepted on 2026-11-22; re-checked on 2026-12-03 |
| R18 | A reply that arrives after the pending-linking state ended (the LV10 timeout, a restart of the app, a cancel) is not the linking handler's (A1): it goes to the normal handler, where a `SignalMessage` from the temporary identity has no session and is skipped, and a `PreKeySignalMessage` is an ordinary session start of an unknown account. The linking does not finish | Availability only: the new device wipes at LV12 (2.8.5) and the user links again. The blob is treated as one from any unknown account, which anyone can make with a fresh key; where this device provisioned that temporary identity and the provisioning reached it, its holder also holds the seed, so the normal path gives it nothing new. No rule drops such a blob by the E7 memory, which a restart clears too. **Pins:** `a_reply_after_a_restart_is_dropped_and_accepts_nothing` and `the_pending_linking_ends_at_the_timeout_and_a_late_reply_is_dropped` (`crates/sdk/src/linking/existing_side/existing/accept/tests.rs`), `a_reply_after_the_cutoff_is_not_sent_and_wipes_everything` (`crates/sdk/src/linking/new_device_side/new_device/tests.rs`). **Closed in** milestone M4 (as R13), before Gate M4. Accepted on 2026-11-22 |
| R19 | **Files of an activation that did not finish stay on disk after the draft is wiped** (2.8.5, section 9.10). When a step of the activation fails and the removal of what it made fails too (`ActivationError::Leftover`), or a crash or power loss falls between the key file (step 3) and the synced rename (step 4), the key file and the staging database stay at the profile path; when the sync of step 4 fails after the rename, the database and its key file stay. Together they hold the whole profile: the seed, the root key, the device key K, the mailbox keys and the account binding, under the password (and, on keystore tier T1 of ADR 0008, the factor). The wipe of section 9.10 used to erase the draft in memory only, so after a cancel, LV12 or a revoking list these files stayed at rest, and only the next activation or profile creation at that path removed them | **Closed.** The drafter records the database path of every activation that returned `Leftover`, under the profile lock of that path, and the next activation that passes step 1 at the path forgets it. Every exit that erases the draft (LV12, a revoking list, a cancel, the drop of the draft after a refused activation, a new draft, the drop of the drafter) clears each recorded path after the memory wipe, under its profile lock and by the *Clearing order* of ADR 0008 section 2.10, so a path that now holds a database, a key file whose database moved away or a lock another handle holds is never cleared. A path that could not be cleared stays recorded and is reported by class only (`NotRemoved`, `NotChecked`), never with a path or a byte of a file in a log; the CLI tells the user in one line, and for `NotChecked` it names no file to remove; for `NotRemoved` it names the files by `LeftoverFiles::file_names`, the list of `KeyFiles::incomplete_creation_file_names` that the clearing removes by (`the_incomplete_creation_file_names_are_the_files_the_clearing_removes`, `crates/store/tests/it/key_files/incomplete_creation.rs`). `erase` of the draft ports may remove these files and call the key store, so both ports document it as blocking and every wipe of the new-device machine erases the draft, then ends the session, through `erase_then_end_session`, off the runtime worker, and a draft that was erased clears nothing again when it drops (the path stays recorded for the next exit). The directory the CLI names is the parent of the canonical database path, the base of the file names. A failed sync after the rename (`WrittenUnsynced`) is the profile of a listed device: the wipe removes nothing there and the caller opens it with `Profile::open_or_create_as_device_in`. After a crash between step 3 and step 4 no wipe runs: an open that never creates (`OpenExisting`, `OpenUnconfirmed`) reports `ProfileError::IncompleteCreation` before any key file is read and removes nothing, and the next activation, and the next open that may create (`OpenOrCreate`, `CreateNew`), at the path clear it before any key is read (ADR 0008 section 2.10, *Clearing order*); a failed removal is `Leftover`, never `Ok`. **Bound in M1:** an attacker gains anything only with a copy of the files and the password: the root key is wrapped under Argon2id of the password at the profile's cost, never below the floor of ADR 0002 section 2.3.1, and on keystore tier T1 also under the factor of the OS credential store (ADR 0008 §2.3); the database is SQLCipher under a key that the root key seals. The files are owner-only and leave the device by no path of ours. A key file beside its staging database is never opened as a profile (an open that cannot create removes nothing and refuses it), so no process acts under K on any network from these files. This is the cost of the same attacker against a profile that activated. What is left: after a crash between step 3 and step 4 no wipe runs, so the files stay until the next activation, or the next open that may create, at the path clears them, and an open that never creates refuses them (`ProfileError::IncompleteCreation`). **Pins:** `a_file_failure_in_the_first_clear_is_still_leftover`, `the_leftovers_of_an_earlier_attempt_are_replaced` (`crates/sdk/src/new_device_draft/tests/activation_listing.rs`), `an_activation_whose_directory_sync_fails_is_written_unsynced_and_erases_the_draft` (`crates/sdk/src/new_device_draft/tests/activation_failure_order.rs`), `a_t1_promotion_whose_sync_fails_after_the_rename_is_written_unsynced_and_keeps_the_profile` (`crates/sdk/src/new_device_draft/tests/staged_creation.rs`), the tests of `crates/sdk/src/new_device_draft/tests/leftovers.rs` (`erasing_the_draft_after_a_leftover_removes_its_files`, `dropping_the_draft_after_a_leftover_removes_its_files`, `a_new_draft_after_a_leftover_removes_the_files_of_the_first`, `dropping_the_drafter_and_its_draft_after_a_leftover_removes_its_files`, `wipe_after_a_leftover_removes_its_files_and_reports_nothing`, `a_t1_leftover_is_cleared_and_its_attempt_list_cleaned_up`, `a_wipe_whose_removal_fails_still_erases_the_draft`, `a_wipe_whose_removal_fails_reports_not_removed_with_no_path_in_its_text`, `a_wipe_at_a_path_another_handle_locks_reports_not_checked_and_removes_nothing`, `an_unreadable_name_reports_not_checked_and_removes_nothing`, `a_wipe_beside_a_key_file_whose_database_moved_away_keeps_every_file`, `a_wipe_at_a_path_that_holds_a_database_keeps_every_file`, `a_retry_that_activates_at_the_path_leaves_nothing_for_the_wipe`, `a_retry_at_another_path_keeps_the_first_path_recorded`), `erase_hands_the_worker_over_on_a_multi_thread_runtime` (`crates/new-device/src/draft/tests.rs`), `a_second_task_keeps_running_while_the_wipe_erases_the_draft` (`crates/libp2p-client/tests/it/linking_new_device/wipe_off_the_worker.rs`), `the_draft_is_erased_and_then_the_session_ends`, `the_session_ends_when_there_is_no_draft_to_erase` (`crates/new-device/src/draft/tests.rs`), `a_draft_that_was_erased_clears_nothing_when_it_drops`, `a_symlinked_database_path_names_the_files_beside_its_target`, `a_not_removed_path_whose_names_cannot_be_built_is_reported_not_checked` (`crates/sdk/src/new_device_draft/tests/leftovers.rs`), `an_existing_open_refuses_an_incomplete_creation_and_removes_nothing`, `an_unconfirmed_open_refuses_an_incomplete_creation_and_removes_nothing`, `the_refusal_comes_before_the_key_file_is_read`, `an_existing_open_beside_a_database_moved_away_reports_as_before` (`crates/sdk/src/profile/tests/incomplete_creation.rs`), `a_creation_clears_an_incomplete_creation_and_creates` (`crates/sdk/src/profile/tests/key_protection/incomplete_creation.rs`), and the lines of the command: `the_not_removed_line_names_the_directory_and_the_files_of_the_list`, `the_not_removed_line_names_exactly_the_listed_files`, `the_not_checked_line_names_no_file_to_remove`, `a_path_with_a_newline_stays_one_line`, `a_written_profile_is_never_told_to_revoke_the_device` (`crates/cli/src/commands/tests/linking/refusals.rs`). Accepted on 2026-11-26 |

## 5. Rejected alternatives

1. **The temporary bundle as a directory record on `/pigeon/directory/0`.** It has none of a record's properties
   (floors, replication, admission), and the queue it opens lives in the mailbox protocol (2.5).
2. **Signing the bundle with the temporary device key.** The temporary id commits to the identity key only; ADR 0021 section 2.7.1
   asks for the identity key.
3. **Two signatures (identity and device key).** A device-key proof of possession harms nobody when absent (2.3).
4. **A protobuf bundle** like `DeviceBundle`. Several encodings, a canonical re-encoding check and a rebuild layer for
   no gain; the bundle travels as one opaque field.
5. **The nonce inside the bundle.** It would be public at the node, which could then provision the new device
   with its own account (T11).
6. **An `account_id` in the publish request**, checked against the derived one. One more input to validate; the derived
   value is the only one that counts.
7. **A shorter, truncated fingerprint or account id in the code.** The spec fixes the payload; a QR and a pasted text
   carry 336 bytes without trouble.
8. **Expiry only, no `CloseLinking`.** The cap of 2 per prefix would block a quick retry for up to 3 minutes, and the
   code would not be withdrawn at the node as the spec says.
9. **An ML-DSA signature on the bundle.** Lifetime of minutes; no post-quantum key on a temporary identity; the
   confidentiality that lasts is already post-quantum (2.3).
10. **Padding to the smallest bucket that holds the provisioning** (the rule of ADR 0011 Q2). Leaks a coarse contact count to the
    node (T17); the exception is LV8.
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
    for its whole life: the envelope header names the sender in clear until the adapted sealed sender is built (milestone M2.8),
    so every node that stores the mailbox reads that account X wrote session-starting blobs into it
    right after `DeviceList` v+1 and then gets the contact graph of X. That breaks the rule that a
    node cannot link a mailbox to an account (ADR 0021 §1.1) for every newly linked device with an overflow.
23. **C5. A mailbox of the new device registered only for the overflow.** The reply layout changes (A3), store rule 2 of
    ADR 0021 section 2.5.1 (one grant per sender and network) needs an exception, and the extra mailbox is still tied to the
    account by its nodes and stays as an orphan (R10): more change and more loss than C4 for the same privacy.

## 6. Custom-construction review checklist

The audit record of this construction, in the order a reviewer should check it. Items 12 and 13 are cited by code.

1. Every byte string that is hashed or signed has one encoding: fixed layout, exact lengths, canonical keys before
   hashing, canonical scalars, canonical multiaddr, canonical base32, canonical padding at a fixed size, ordered grant
   entries, the exact reply layout (section 9.2, section 9.3, section 9.7, section 9.9).
2. Domains and the hash prefix are new, prefix-free, of the right key kind, and outside the libsignal and protobuf
   contexts (section 9.2, section 9.12).
3. The temporary id is derived, never received, at the node and at the existing device (section 9.2, E5), by its own v1 formula (2.3).
4. The node binds a temporary queue only through `VerifiedLinkingBundle` (2.6.2); the existing device builds a session
   target without a `DeviceList` only from it (2.8.1, ADR 0011).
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
12. **Node tests:** real crypto, no mocks, a planted-bug control for the bundle verification.
13. **SDK tests:** A1 to A9, N6 over two accounts in two rounds, the unpad refusing every
    size but 258 048.
14. No hand-rolled primitive: `XEdDSA`, SHA-256 and the libsignal session only.
15. **Overflow batches (2.8.6).** No new primitive and no new session path: an ordinary session start from a bundle
    verified under `DeviceList` v+1 (I1 to I4), CB1 and the first-message frame, written into the new device's intro
    queue with the requests of ADR 0021 section 2.7.1 as they are (option C4: no mailbox of the new device is ever written, so
    none is tied to the account). The batch layout has one encoding. The new device accepts a batch only from an active
    device of its own account's verified `DeviceList`, after decrypt-then-bind. Private write keys are in clear only
    inside `SecretPayload`, until each batch is sealed (D4). The provisioning always carries the existing device's own
    grants, and only grants of the networks its `IdentityDoc` lists. Only batches from the initiator count, by a checked
    addition, and a list fetched at every interval stops the delivery to a revoked key (D1a).

## 7. Values and decisions

The values are in section 9.12 (LV1 to LV15, with the status of each). The rows with a date were decided on that date;
**derived** rows follow from a spec rule or an existing decision and need no separate decision. Why each value is what it is:

- **LV1 (60 s, decided 2026-10-25).** Covers a scan in the last seconds, the check-code comparison, the password and a
  256 KiB upload; every extra second lengthens the window in which a code observer can write into the queue and a slot of
  the reserve stays taken. The alternative was 120 s.
- **LV2 (10 per hour, burst 5, decided 2026-10-25).** The shape and numbers of the intro limiter (ADR 0021 Q1); a
  person links a device a few times a year; burst 5 allows retries; it keeps the global cap from being held by few
  prefixes (2.10).
- **LV3 (1 024 bytes), LV4 (16-byte nonce), LV5 (1 881 and 1 905), LV6 (1 to 255).** The largest canonical code is 542
  characters, so 1 024 leaves room for grouping spaces, line breaks and 2-byte NBSPs; the nonce is unguessable by anyone
  who did not see the code and keeps the code short; a fixed layout needs no separate cap; one length byte holds DNS names
  and relayed addresses.
- **LV7 (reserve over 256 KiB).** Derived from the linking reserve (ADR 0021 Q10), with no new knob; every live invitation
  earmarks 256 KiB of it (R8).
- **LV8 (always 256 KiB, decided 2026-10-25).** Hides the account's grant count from the node; the reserve is already
  sized for it. An exception to the first-message overflow rule (ADR 0011).
- **LV9 (`W` = 300 s).** Reuse of the replay window (ADR 0021 Q2, ADR 0021 section 2.0); no new number.
- **LV10 (10 minutes, decided 2026-10-25).** The account-number comparison of step 3 is a human step on two screens; the
  state is memory only and a restart ends it anyway; shorter makes a careful user start again, longer keeps an unused
  temporary session alive.
- **LV11 (option (a), decided 2026-10-25).** Option (b) needs a private-gate admission design that does not exist; (a)
  changes nothing else (2.14).
- **LV12 (12 minutes, decided 2026-10-28).** LV10 plus 2 minutes for a publication in flight; a shorter wait wipes a device
  the existing device then still lists; a longer one adds nothing. The 2-minute margin and the 10 s interval are proposed
  values because the spec has no client request timeout.
- **LV13 (17 minutes).** Derived from LV1 and LV12. The 2-minute margin and the 10 s interval are LV12's proposed
  values; the pacing of two fetch intervals between batches (D6) and `PUT_RETRY_INTERVAL` are tied to
  the same interval.
- **LV14.** Derived from the first-message overflow rule (ADR 0011) (2.8.6).
- **LV15 (3, decided 2026-10-29).** Each confirmed `STALE` means another device of the account published in between;
  three in a row is an account that changes faster than a person links or recovers. Each round costs one signature, one
  kept record, one publish request and one fetch with verification, so the bound also caps the work a node can cause
  with `STALE` answers; in A9 the LV10 deadline bounds the rounds as well. One value, because the two loops publish the
  same record against the same node rule (one constant, `MAX_LISTING_ATTEMPTS`, section 9.12). The bound is carried by
the type: one `ListingGrant`, made by the act of the person that opens the operation, holds that many `ListingUnit`s,
and each signature of an own list spends one.

## 8. Elsewhere

This ADR amends ADR 0011 section 2.6 (the CB1 bypass bullet and the scope of its linking bullet), and by sentence ADR 0011 section 2.2 (the bundle domain row), ADR 0012 section 10.2 (V5, V6, V10, V16), ADR 0021 section 2.4.1 (the fourth challenge purpose), sections 2.5 and 2.11
(grants that do not fit the provisioning go through the new device's intro queue, never by `Put` into its mailbox),
sections 2.7 and 2.13, ADR 0013 row 16 (the nonce is OS only, the temporary device key follows row 9), ADR 0014 O3 (closed), ADR 0014 sections 2.4
and 2.9, and threat model sections 2, 2.10 and 2.11; the header lists the same documents. Each of those documents states the applied text.

## 9. Values and rules of the linking

This section holds every value and rule of the linking construction. Section 10 keeps the user-facing steps; the reasons, the threat table, the residual risks and the rejected designs are in sections 1 to 8. The construction is custom (a signed object of a temporary identity, a new node gate, a close and a confirm proof, the provisioning and reply layouts, the overflow batch and its count record, the record of offered keys and the recovery's unconfirmed-listing mark); its checklist is section 6. Values of other components are cited with their section, never copied.

### 9.1 The values of one linking

The **new device** makes every value below for one invitation. They live in memory only (never on disk, in SQLCipher or in a log) and are wiped when the invitation ends (close, expiry, refusal, end of step 3). A restart of the app ends the invitation; the user starts again.

| Value | Length | Made by | Randomness (ADR 0013) |
|---|---|---|---|
| Temporary identity key pair | 32 + 33 | libsignal `IdentityKeyPair` generation | row 14 (OS, aborting generator) |
| Temporary device authentication key pair | 32 + 33 | `TemporaryDeviceAuthKey::generate` (its own type, never a `DeviceAuthKey`: no conversion, no sealing) | row 9, **OS only** (no profile of the account exists on a device before it is linked) |
| Registration id | `u32` in `1..=0x3FFC` | `RegistrationId::generate` | row 13 |
| Signed prekey and Kyber prekey (ids, key pairs, signatures by the temporary identity); no one-time prekey | as libsignal | `generate_static_prekeys_with_registration_id` | rows 13 and 14 |
| Linking nonce | 16 | OS generator, aborting draw path (`random::fill`) | row 16, **OS only**; no HKDF domain |
| Temporary id | 32 | `LinkingTemporaryId::of(temporary identity public key)` (its own type, never an `AccountId`, 2.3) | derived |
| Temporary device id | 1 | the constant `LINKING_DEVICE_ID = 1` | none |

- The intro queue key of the temporary identity is `SHA-256("pigeon.intro-queue-key.v1" || account_id || 0x01)`. A request that names a temporary account with another device id finds no binding (`DENIED`).
- **One type, one signer.** `pigeon-crypto` holds the values in one secret type, `TemporaryIdentity` (zeroized on drop; no `Clone`, `Debug`, `Display`, `Serialize`, wrap, store or bytes getter; `trybuild` tests). It is the only type that can sign `pigeon.linking-bundle.v1`; the account identity (`Seed::identity()`, `IdentityPrivateKey`) has no function that signs it, and `TemporaryIdentity` is never built from a seed. Its zeroize-on-drop is proven by a compile-time test bound to the types of its fields (each must implement `ZeroizeOnDrop`, as the CB1 secret types of ADR 0011 section 2.6.3), never by a hand-written marker on the outer type. The temporary device key also signs the read proof, the close proof (section 9.5) and the confirm (`sign_linking_confirm`, over the bytes of section 9.5 for the queue key it derives itself, and nothing else); the node verifies them through `DeviceAuthPublicKey`.
- The **temporary session record** (section 9.7) is a secret type under the same rules on both devices, memory only, never in the session store, SQLCipher or a log.

### 9.2 The bundle and what is signed

`LinkingBundle` version 1 is a fixed layout, every integer big-endian, **exactly 1 881 bytes**; any other length is refused before a field is read.

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `version` | `0x01` |
| 1 | 33 | `identity_public_key` | temporary identity, `0x05 || 32`, canonical (ADR 0001 section 2.9.1) |
| 34 | 33 | `device_auth_public_key` | temporary device key, `0x05 || 32`, canonical |
| 67 | 4 | `registration_id` | `1..=0x3FFC` |
| 71 | 4 | `signed_prekey_id` | any `u32` |
| 75 | 33 | `signed_prekey` | `0x05 || 32`, canonical |
| 108 | 64 | `signed_prekey_signature` | `XEdDSA` by the temporary identity over the 33 `signed_prekey` bytes, `s < L` |
| 172 | 4 | `kyber_prekey_id` | any `u32` |
| 176 | 1 569 | `kyber_prekey` | type byte `0x0A` (ML-KEM-1024; `0x08` is refused) and length; nothing else is checked |
| 1 745 | 64 | `kyber_prekey_signature` | `XEdDSA` by the temporary identity over the 1 569 `kyber_prekey` bytes, `s < L` |
| 1 809 | 8 | `created_at_ms` | milliseconds since the Unix epoch on the new device's clock |
| 1 817 | 64 | `bundle_signature` | `XEdDSA` by the temporary identity over the signed bytes below, `s < L` |

- There is no `account_id`, device id, one-time prekey, nonce or version counter field. One bundle has exactly one byte encoding (every field has a fixed place and the `XEdDSA` scalars are canonical). The bytes that travel are the signed bytes (offsets 0 to 1 816) plus the signature; the verifier still rebuilds the signed message from the parsed fields (ADR 0011).
- The Kyber key gets no check beyond its type byte and length (the posture of the device bundle of ADR 0014 section 2.6 and of `bundle_wire`); a malformed key harms only the publisher's own invitation. The field set is the device bundle's without account, device id and version and with `created_at_ms`, so `curve_key` and `bundle_wire::kyber_public_key` apply unchanged.
- **Signed bytes:** `pigeon.linking-bundle.v1 || account_id (32) || bundle[0 .. 1817]`, 24 + 32 + 1 817 = **1 873 bytes**, `XEdDSA` by the temporary identity key. The domain is 24 ASCII bytes, no NUL, no length prefix, an **identity-key** signing domain (ADR 0001 section 2.3.1 [A5]); it starts with `p` (never a libsignal key-type byte, ADR 0011 (b)) and `pig` (never a protobuf message, (c)), and no registered string starts with `pigeon.l`, so it is prefix-free (section 9.12).
- The `account_id` field of the signed bytes is the **temporary id** (not an `AccountId`, ADR 0001 section 2.9.1), **derived, never received**: `SHA-256("pigeon.account-id.v1" || identity_public_key)` computed by the verifier from the canonical key at offset 1, after the canonical check. No request carries it for a publish.
- The temporary identity signs, in total, its signed prekey, its Kyber prekey (libsignal's messages) and this domain. There is no device-key signature and no ML-DSA signature on the bundle.

### 9.3 Fingerprint, invitation code, check code, account number

- **Fingerprint:** `SHA-256("pigeon.linking-fingerprint.v1" || bundle (1 881))`; the prefix is 29 ASCII bytes over a fixed-length input.
- **Binary payload of the code** (after the version prefix), in the order of section 10 step 1:

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `len(node_address)` | `1..=255` |
| 1 | n | `node_address` | binary multiaddr (`multiaddr` crate), canonical (it re-encodes to exactly these bytes); its **last** component is `/p2p/<peer id>` and that peer id parses |
| 1 + n | 32 | `temporary_account_id` | |
| 33 + n | 32 | `fingerprint` | |
| 65 + n | 16 | `linking_nonce` | |

Total `81 + n` bytes, at most 336. The final `/p2p` peer id authenticates the node; the rest of the address is a hint.
- **Text form, also the QR content:** `psw1` followed by the Crockford base32 of the payload (big-endian bit string, 5 bits per symbol, alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, the last symbol padded with zero bits, no check symbol; the one symbol codec is `pigeon_proto::crockford`, which the public invitation text of networks.md section 4.3.1 item 2 shares). The writer emits upper case (so a QR uses the alphanumeric mode) and may group symbols with spaces. One parser serves the QR and the text, in the core/SDK linking code:
  1. Refuse a raw input longer than **1 024 bytes** before looking at it (LV3).
  2. Drop space, tab, CR, LF and NBSP (U+00A0) only; any other character outside the alphabet is refused, `I`, `L`, `O` and `U` included (no folding). The prefix characters are in the alphabet.
  3. The first four kept characters must be `psw1`, in either case.
  4. Decode the rest in either case. With `s` symbols the decoded length is `floor(5s / 8)`; refuse when `s != ceil(8 * floor(5s / 8) / 5)` or when a padding bit is not zero. One payload has one text form, up to case and separators.
  5. Check the decoded fields: the length byte in `1..=255`, total length exactly `81 + n`, the canonical multiaddr with a final `/p2p` peer id.
  6. A refusal says only "this is not a valid linking code" and never echoes the input or a part of it.
- **Check code** (section 10 step 1): the first 10 bytes of the fingerprint of the bundle, in Crockford base32 (16 characters, 4 groups of 4). The new device computes it from the bundle the node accepted; the existing device computes it from the bundle it fetched and verified (E4, E5), never from the code text. It covers every byte of the bundle, so equal check codes say that both devices read the same bundle, also against an attacker that holds the private key of the temporary identity.
- **Account number** (section 10 step 3): the same function applied to the **provisioned** account. The existing device shows it for its own account; the new device shows it for the `AccountId` that the provisioning's sender names (its identity key and its `pq_key_hash` claim, N2), which N5 bound to the seed. It is never the check code and never the contact safety number (ADR 0012). The SDK names it `account_number` (`NewDeviceLinking::account_number`, `PendingLinking::account_number`).

### 9.4 The wire, on `/pigeon/mailbox/1`

Additive messages in package `pigeon.mailbox.v1` (ADR 0012 section 10.2 V10; a reader that does not know them refuses them as non-canonical; node and client ship together). New `ChallengePurpose` value `CHALLENGE_PURPOSE_LINKING_CLOSE = 4` (subject: the intro queue key of (temporary account, 1); issued by `ChallengeRequest`, redeemed only by `CloseLinking`).

| Message | Fields |
|---|---|
| `PublishLinkingBundleRequest` / `Response` | `bytes bundle = 1` (exactly 1 881) / empty |
| `FetchLinkingBundleRequest` / `Response` | `bytes account_id = 1` (exactly 32) / `bytes bundle = 1` (exactly 1 881, as published) |
| `CloseLinkingRequest` / `Response` | `account_id = 1` (32), `auth_proof = 2` (64, `XEdDSA` by the temporary device key over `pigeon.linking-close.v1`), `challenge_nonce = 3` (32, a `LINKING_CLOSE` challenge) / empty |
| `ReadIntroResponse` | `repeated bytes blobs = 1` (unchanged: oldest first, at most 64 blobs and 1 MiB) and `repeated bytes names = 2`: one per blob, in order, `SHA-256(blob)`, exactly 32 bytes |
| `ConfirmLinkingIntroRequest` / `Response` | `account_id = 1` (32), `names = 2` (1 to 64 names of 32 bytes, strictly ascending), `auth_proof = 3` (64, over `pigeon.linking-confirm.v1`), `challenge_nonce = 4` (32, an `INTRO_READ` challenge of the temporary queue) / empty |

`MailboxRequest.body`: `publish_linking_bundle = 8`, `fetch_linking_bundle = 9`, `close_linking = 10`, `confirm_linking_intro = 11`. `MailboxResponse.body`: 10, 11, 12, 13 in the same order.

- **Caps** (with `FIELD_OVERHEAD` of `crates/proto/src/mailbox_v1/limits.rs`, 12 bytes per field and per envelope), pinned by compile-time checks: `PublishLinkingBundleRequest` 1 881 + 2 x 12 = **1 905**; `FetchLinkingBundleRequest` 32 + 2 x 12 = **56**; `FetchLinkingBundleResponse` **1 905**; `CloseLinkingRequest` 32 + 64 + 32 + 4 x 12 = **176**; `ConfirmLinkingIntroRequest` 32 + 64 x (32 + 12) + 64 + 32 + 4 x 12 = **2 992**; the empty responses fit `MAX_SMALL_RESPONSE_BYTES`; `ReadIntroResponse` with names at most 1 MiB + 64 x (12 + 32 + 12) + 2 x 12 = **1 052 184**, within `MAX_RESPONSE_BYTES` (1 MiB + 4 096). `MAX_REQUEST_BYTES` and `MAX_RESPONSE_BYTES` do not change.
- **Cap enforced from the first byte.** The canonical envelope holds only its body, so its first byte is the tag of a body field (1 to 13, wire type 2); the `pigeon-proto` decoder takes the cap of that variant from it and refuses the excess, and any other first byte, before protobuf runs (a one-byte tag of another field as not canonical, any other byte as malformed). Also before protobuf runs, the body must be the one field of the envelope: its length varint is minimal and ends exactly at the end of the request; bytes after it are not canonical, a body cut short is malformed (a `oneof` keeps the last body, so a short put followed by a confirm body would otherwise pass the cap of a put). The `pigeon-net` stream read takes the cap of field 11 from the first byte as well (`MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES`, `TIGHT_REQUEST_CAPS` in `crates/net/src/mailbox_v1/caps.rs`), so a confirm stream is never read up to `MAX_REQUEST_BYTES`.
- **Answers** reuse the existing codes: `INVALID` for a size, structure or key-form failure; `DENIED` for every authenticity failure, an unknown or expired temporary account, a refused close and a refused fetch; `QUOTA_EXCEEDED` for the publish rate and the live caps (they concern only the requester's own prefix or the node's capacity: the new device picks another node); `TimestampRefusedResponse` with the node's time for a `created_at_ms` outside the window, so the new device can sign again with a corrected time.
- **Connection class** (ADR 0021 section 2.13.1): the three requests, the `LINKING_CLOSE` challenge and `ConfirmLinkingIntro` are class N (they name an account). The existing device's fetch, `ReserveIntro` and `PutIntro` never share a connection with its own-mailbox requests. The new device has no account yet, so nothing it sends is class U.

### 9.5 The node

**Publish: order of checks.** Cheap before expensive, counters and lookups before any signature, the same order on every node. The first refusal of this order is the answer.

1. **Size:** a request above 1 905 bytes is refused while it is read, before decoding (`INVALID`).
2. **Decode** with the canonical re-encoding check; `bundle` exactly 1 881 bytes (`INVALID`).
3. **Structure:** `version` `0x01`; type bytes `0x05` of the three curve keys and `0x0A` (ML-KEM-1024) of the Kyber key; `registration_id` in `1..=0x3FFC` (`INVALID`).
4. **Time:** `created_at_ms` within `W` = 300 s of the node's clock in either direction (ADR 0021 section 2.0, ADR 0021 Q2); otherwise `TimestampRefusedResponse` with the node's time.
5. **Requester:** the connection has an IP source prefix (ADR 0014 section 2.7); one without is refused (`DENIED`, fail closed).
6. **Publish rate** of the prefix (LV2): a token bucket per source prefix; an empty bucket is `QUOTA_EXCEEDED`; otherwise one token is **spent here**, whatever the later steps answer.
7. **Key forms:** the three curve keys canonical (ADR 0001 section 2.9.1, point decompression) (`INVALID`).
8. **Derive** `account_id` from the key checked in step 7 (section 9.2).
9. **Byte-identical retry:** a live bundle for this `account_id` with exactly these 1 881 bytes is answered as applied and nothing changes (no count, no expiry, no second binding; the bytes equal a bundle that was verified when it was stored); a retry never extends a lifetime.
10. **Lookups:** a live bundle for this `account_id` with other bytes, or a stored `IdentityDoc` for this `account_id` (a real account), is `DENIED`. The refusal is publish-time only: an `IdentityDoc` that arrives later does not drop the binding, which keeps answering for the temporary queue key until expiry (at most 180 s); the custodian wins only for an account stored when the bundle was published.
11. **Caps** (read only): the prefix holds fewer than **2** live temporary bundles at this node, the node holds fewer than the global cap (LV7), and the linking reserve has **256 KiB free** of stored bytes and of the earmarks of the other live invitations; otherwise `QUOTA_EXCEEDED`.
12. **Signatures**, all with canonical scalars (`s < L`), under `identity_public_key`: first `bundle_signature` over the 1 873 rebuilt bytes, then `signed_prekey_signature`, then `kyber_prekey_signature`. Any failure is `DENIED`.
13. **Commit under the intro state lock:** steps 9 to 11 are checked again, then the bundle is stored, the prefix's live count goes up, `earmark_linking_queue(&verified)` holds 256 KiB of the linking reserve for the queue (a refusal takes the entry back whole and answers `QUOTA_EXCEEDED`) and `open_linking_queue(&verified)` binds the queue. The answer is `PublishLinkingBundleResponse`.

A refused publish costs the node at most three canonical-key checks (step 7) plus three `XEdDSA` verifications (step 12), paid with one token of the sender's prefix; steps 9 to 11 run before step 12, so a retry, a refusal by lookup and a refusal by cap cost no signature verification.

**The witness.** `pigeon-crypto` returns a `VerifiedLinkingBundle` only after steps 2, 3, 7, 8 and 12 passed on the same bytes. Its constructor and fields are private (the derived `account_id`, the identity key, the device key, the registration id, the signed and Kyber prekeys with ids, keys and signatures, `created_at_ms`, the 1 881 bytes). **`IntroService::open_linking_queue` takes a `&VerifiedLinkingBundle` and nothing else** (no raw account, device id or key); the temporary device id is `LINKING_DEVICE_ID` inside it. `verify` is staged in the order above: `LinkingBundle::parse` (steps 2, 3), `LinkingBundle::check_keys` (steps 7, 8; returns a `CanonicalLinkingBundle`, which is not a witness), `CanonicalLinkingBundle::verify` (step 12, the only constructor of the witness). The node calls the stages itself, so steps 9 to 11 run before the three signatures; the existing device calls `VerifiedLinkingBundle::verify`, which runs the three stages in a row (E5).

**Lifetime and deletion.** All times on the **node's** clock, from step 13 (`received_at`), never from `created_at_ms`:

| Window | From | To | What works |
|---|---|---|---|
| Invitation | `received_at` | `+ 120 s` | `FetchLinkingBundle` (section 10 step 1: expires after 2 minutes) |
| Delivery grace (LV1, 60 s) | `+ 120 s` | `+ 120 s + 60 s` | no fetch; `ReserveIntro`, `PutIntro`, `ReadIntro` and `CloseLinking` still work |

At the end of the grace, at a `CloseLinking` or at a node restart, the node deletes in one step the bundle, the binding of the temporary queue, every blob of that queue (`intro.db` with `secure_delete`) and the prefix's live count, and gives back every writer's per-prefix share of those blobs (ADR 0021 section 2.7.1). A restart deletes every linking row (`IntroStore::delete_all_linking`). Expiry is swept periodically and checked lazily on every linking and intro request.

**`FetchLinkingBundle`:** size 56, decode, `account_id` exactly 32 bytes (`INVALID`); a live bundle whose invitation window is open is answered with its 1 881 bytes unchanged, otherwise `DENIED`. No limit other than the per-connection request bucket (ADR 0014 section 2.1): the bundle is public to whoever knows the temporary id. The node neither counts fetches nor makes them single-use.

**`CloseLinking`.** Signed bytes, by the temporary device key (a device-auth-key domain), node-bound like the intro read proof: `pigeon.linking-close.v1 || u8 len(node_peer_id) || node_peer_id || account_id (32) || nonce (32)`. The domain is 23 ASCII bytes and prefix-free (section 9.12); `node_peer_id` is the peer id the authenticated connection proved, never a value from a message. Steps: size 176, decode, exact lengths (`INVALID`); the nonce is a challenge entry with purpose `LINKING_CLOSE`, subject `intro_queue_key(account_id, 1)`, the same authenticated `PeerId`, unexpired, and is consumed (`DENIED` otherwise); a live bundle for `account_id` whose device key verifies the proof with a canonical scalar (`DENIED` otherwise); delete as above; answer `CloseLinkingResponse`. There is no stand-in-key verification for an unknown account. A close is never needed for safety (expiry deletes everything); it frees the prefix's slot and the reserve early. The new device closes after it accepted a provisioning (N7) and on cancel, **not** when the QR display ends at 120 s; at the end of the read grace (180 s) it sends one best-effort `CloseLinking`: `DENIED` counts as done, any other failure is ignored.

**`ConfirmLinkingIntro`.** Signed bytes, by the temporary device key, node-bound: `pigeon.linking-confirm.v1 || u8 len(node_peer_id) || node_peer_id || queue_key (32) || nonce (32) || u8 n || name_1 (32) || ... || name_n (32)`, with `queue_key = intro_queue_key(account_id, 1)`, `1 <= n <= 64` (`MAX_GET_BLOBS`) and the names in strictly ascending byte order (the request carries them in that order; a request that breaks it is refused at decode). The domain is 25 ASCII bytes and prefix-free (section 9.12). The fields after the domain are built by `pigeon_proto::mailbox_v1::node_bound_confirm_fields` and never parsed back. A blob's name is `SHA-256(blob)`, not the row id of the node's store (those ids are one counter over every queue); two identical blobs of one queue share a name and a confirm of that name deletes both. Steps:

1. Size 2 992 (from the first byte), decode, exact lengths, 1 to 64 names strictly ascending (`INVALID`).
2. Expired invitations are closed first, so a confirm after the grace finds no binding even before the sweep.
3. The nonce is a challenge entry with purpose `INTRO_READ` (ADR 0021 section 2.4.1), subject `queue_key`, the same authenticated `PeerId`, unexpired; it is consumed whatever the rest answers (`DENIED` otherwise).
4. The owner, under the state lock: the temporary device key the queue is bound to. A device's own intro queue has no linking binding and is never confirmed here.
5. The proof is verified with the lock released, against the owner or, when there is no binding, against the service's stand-in key, so a closed, expired or foreign queue costs the same signature check as a bound queue with a bad proof; a canonical scalar is required (`DENIED`).
6. The owner again under the lock (`DENIED` if the invitation closed meanwhile), then the oldest window of the queue that `ReadIntro` would answer (64 blobs, 1 MiB); its names are hashed with the lock released, the owner is checked a third time, and the blobs of the window whose name the request lists are deleted and their writers' shares released (ADR 0021 section 2.7.1). The answer is `ConfirmLinkingIntroResponse`, whatever the number deleted. A name outside the window deletes nothing and is not an error.

A confirm stores nothing: it deletes rows and releases shares, and a refused confirm deletes nothing; its only other state change is the spent challenge.

**Limits.**

| Limit | Value |
|---|---|
| Live temporary bundles per source prefix per node | 2 (ADR 0021 Q10) |
| Publish rate per source prefix (LV2) | 10 per hour, burst 5; validated node settings `linking_publish_per_hour` (1 to 60) and `linking_publish_burst` (1 to 20, at most the hourly value), flags `--linking-publish-per-hour` and `--linking-publish-burst` |
| Live temporary bundles per node (LV7) | `floor(linking_reserve_bytes / 262 144)`: 16 at the default reserve of a 1 GiB quota, 4 at the reserve floor; derived, no knob |
| Earmark | every live invitation holds 256 KiB of the linking reserve from step 13 until the end of the grace, a `CloseLinking` or a restart; the node counts a queue as the larger of its stored bytes and 256 KiB; the reserve admits a write or a new invitation only while the sum of those holdings stays inside it |
| Blobs and bytes per temporary queue; writers | the per-queue caps, the intro limiter, the per-(prefix, queue) sub-cap and the per-prefix share of ADR 0021 section 2.7.1, unchanged |

The rate buckets and the per-prefix live counts are in memory only, keyed by prefix, never written to disk or logged, dropped at restart (ADR 0014 section 2.7, ADR 0021 section 2.7.1); a bucket exists only after it was spent and is dropped when full again. The tracked buckets are bounded by `--max-incoming-connections`; at the bound a new source prefix is refused with `QUOTA_EXCEEDED` after the full buckets were dropped (the oldest bucket is never evicted).

**What the node stores.** The bundle bytes, the derived `account_id`, the device key and `received_at`, the publishing prefix and the binding of the queue key to the device key, all in memory until the end of the lifetime above; the blobs of the temporary queue in `intro.db`, flagged linking, drawing on the linking reserve. It never stores the linking nonce (it never sees it), the seed or a grant in clear. An `AccountId`, a queue key or a prefix is never written to a log line at info level or above (ADR 0014 section 2.10, ADR 0021 section 2.1.1).

**Private-network nodes.** A node of a private network answers every linking request (`PublishLinkingBundle`, `FetchLinkingBundle`, `CloseLinking` and the `LINKING_CLOSE` challenge) `DENIED`, the same answer as a node without the service, with no state kept, no nonce issued and no publish token spent. The mode is an internal node setting, never a wire flag or a client choice (section 9.12, LV11). The setting exists in the node (`LinkingMode::Private`, `crates/node/src/linking/`); no node of a private network is built yet.

### 9.6 The existing device: fetch, authentication, refusals

In this order, before anything is shown as "ready to send":

- **E1. Parse** the code (section 9.3). A refusal stops the flow with the generic message.
- **E2. Dial** the node of the code. The transport's authenticated `PeerId` must equal the final `/p2p` peer id of the code, otherwise stop ("could not reach the node of this code"). The address is a hint: a device that cannot use its transport (a browser needs WebRTC-direct, ADR 0005 W5; a native client dials QUIC) may dial any other address it learns for the same peer id in the same network, under the same `PeerId` check. The connection is class N with a fresh `PeerId` (ADR 0021 section 2.13.1).
- **E3. Fetch** the bundle by `temporary_account_id`. `DENIED` means "the code has expired or is unknown".
- **E4. Fingerprint:** the response is exactly 1 881 bytes and `SHA-256("pigeon.linking-fingerprint.v1" || bytes)` equals the code's fingerprint; otherwise stop ("the node did not return the bundle of this code"). A wrong or malicious node can only return the genuine bytes or fail here.
- **E5. Verify** with `VerifiedLinkingBundle::verify` and compare the **derived** temporary id with the code's `temporary_account_id`; otherwise stop.
- **E6. Age** on the device's own clock: refuse when `created_at_ms` is more than `W` (300 s) in the future or older than `120 s + grace + W`. The node's invitation window is the real bound; this check covers a node that serves a stale bundle.
- **E7. Single use on the sender side:** refuse a temporary id this device already provisioned, kept in memory for `120 s + grace + W`.
- **E7a. The linking can finish.** Not built yet (ADR 0026): the check that a network of the account can be reached needs the trailer of client-endpoint hints. The one part of it that exists refuses a device on standby before any ticket is reserved (`Profile::refuse_linking_unless_active`, `crates/sdk/src/profile/devices/own_standing.rs`).
- **E8. Ask:** the check code is computed from the verified bundle (section 9.3); the device asks "Send your account to this device?", shows the check code and requires the user to confirm that the new device shows the same (required on the paste path, shown on the QR path, section 10); then the password or user-presence gate in the core/SDK operation.
- **E9. Send** (section 9.7): a session to (temporary id, device 1, temporary device key) built from the verified bundle, then `ReserveIntro(temporary_account_id, 1)` and `PutIntro` at the node of E2, on a class N connection. If `PutIntro` is answered `QUOTA_EXCEEDED`, E9 repeats it with the same sealed bytes and a new ticket from `ReserveIntro` every 20 seconds (`PUT_RETRY_INTERVAL`, two fetch intervals), while the next attempt still falls before the end of the delivery grace (180 seconds after the bundle was made, the bound of E6) and for at most `MAX_PUT_ATTEMPTS` puts, nine (`(120 + 60) / 20`). Nine is an upper bound: at the default limiter (a burst of 5 per prefix and target, 10 an hour, ADR 0021 section 2.7.1) about 5 puts happen before `ReserveIntro` is refused. The count is enforced, not implied by the deadline, which counts from `created_at_ms` (chosen by the new device within the E6 window) and from a clock that can step back. The device asks the profile for the removed-state refusal (ADR 0027 §2.4) before the loop and after every wait, before it reserves a new ticket. Any other refusal, a refused `ReserveIntro` and a transport error end the retry at once with that error. The temporary account is recorded as provisioned (E7) from the first ticket on. (Named constants, not operator settings.)

### 9.7 Provisioning: the message and the payload

- **The message.** The provisioning is a session-starting message of ADR 0011 section 2.6.5: a libsignal `PreKeySignalMessage` (PQXDH) to the temporary identity, from a session built from the verified bundle **without a one-time prekey** (libsignal accepts a bundle without one, ADR 0014 section 2.6). Its padded plaintext holds the first-message frame (version 1, the CB1 binding, the sender's `IdentityDoc` and `DeviceList`) with the provisioning payload as the frame's payload. The CB1 binding names the existing device as initiator and (temporary id, 1, temporary device key) as responder. The new device parses only the payload and receives the sender's verified records with it.
- **The verified linking target** (amends ADR 0011 section 2.6.3; CB1 rule I1 binds only a session started from a verified remote device, which normally comes from a verified `DeviceList`). `pigeon-crypto` builds a target without a `DeviceList` **only** from the `VerifiedLinkingBundle` of E5 (temporary id, device id 1, temporary device key, registration id, both prekeys; libsignal address `device_address(temporary id, temporary device key)`, device 1). No other path may build one.
  - *Existing device (initiator):* I1 to I4 with that target; the state is send-ready (`0x02`, started here from a verified bundle); it sends exactly one message on it (the provisioning) and accepts exactly one `SignalMessage` from it (the step-3 reply), never a `PreKeySignalMessage`; the record is held in memory only, inside the pending-linking state (section 9.9), never in the session store, and deleted when the linking ends.
  - *New device (responder):* decrypt-then-bind with the temporary identity, device key and prekeys as receiver; the bound state is `0x01`. It sends exactly one reply on the session, of one of the two kinds below. Memory only; wiped with the other temporary values.
    - **The confirmed reply (kind `0x01`): R3 on every answer.** Before its one send of the confirmed reply the new device runs rule R3 of ADR 0011 section 2.6.5 with the `DeviceList` the provisioning carried (N2) as the held list and no stored state. It asks every directory node of its rotation once for the `DeviceList` of the account of the seed, and `pigeon-directory` returns every answer whole as one `FetchedAnswers`: the served lists in the order asked, all fetched for one account (a list fetched for another account is refused when the set is made), with no literal, no way to remove an answer and no exit of the bytes. The caller may end the rotation early (a cancel or the reply cut-off); the set then records that not every node was asked, and such a set never confirms. `BoundProvisioning::decide_reply` decides on the whole set, in this order:
      1. The account of the set, the account's keys and the initiator are one account, and the carried bytes are the `DeviceList` bytes of the bound frame, before any signature. The carried bytes are then verified, and the initiator must be the active holder of its id in them (the list it was bound from).
      2. Every answer goes through the join or the stale step against the carried list. Identical bytes are verified once. An answer that fails its step (it does not decode or does not verify) teaches nothing and is skipped; only when every answer failed does the decision fail, with the error of the first answer.
      3. **Another holder:** the initiator's key is not the active holder of its id in the list that the answers leave, whichever answer taught it (a newer list, or a tombstone of an older or equal-version list). Nothing is made and the linking is wiped.
      4. **No confirmation:** two verified lists of one version at or above the carried list's with different bytes, the carried list included (a fork, in any answer and in any order; two lists of a version below the carried one say nothing about the current holder and are not compared), a rotation ended early, an empty set, or only answers older than the carried list. Nothing is made and the reply may be tried again until the reply cut-off.
      5. **Confirmed** otherwise, when at least one answer passed its step and is at the newest version that the answers and the carried list reach (the carried bytes themselves, or a newer list).

      A fork counts only between lists whose two signatures verified, so a node that serves junk cannot block the reply; a node that serves a real fork of the account blocks it, which fails closed. Only `Confirmed` carries the `SendReadyConfirmation`; `BoundProvisioning::seal_confirmed_reply` takes it by value and refuses one made for another device (`ProvisioningError::InitiatorNotActive`), and no other path seals a key or a grant.
    - **The refused reply (kind `0x02`) takes no list.** It carries no key and no grant, so it runs no R3 and fetches no `DeviceList`, and a refusal never depends on the network. Its body is fixed: exactly the two bytes `reply_version 0x01 || kind 0x02` (`REFUSED_REPLY_BODY` of `pigeon-crypto`, the one definition, which the writer of the SDK writes), no other field and no trailing byte. Its padded plaintext is the plain ratchet layout of section 9.9 at the smallest size: the padding version `0x02`, the payload length `0x00000002` (4 bytes, big-endian), the 11 fresh bytes, the body, then zeros up to exactly 1 024 bytes, so one refusal has one encoding up to the fresh bytes. `BoundProvisioning::seal_refused_reply` takes that padded plaintext and no `DeviceList`. Another padding version, length, body or size, or a nonzero byte after the body, is refused with `ProvisioningError::NotTheRefusedReply` before anything is encrypted, and the session is not promoted, so the one seal without R3 can never carry a key or a grant.
- **Padding: always the 256 KiB bucket (LV8).** The padded plaintext is exactly `PADDED_PLAINTEXT_BYTES[3]`, 258 048 bytes; with a floor equal to the largest size, the canonical-padding rule of `crates/core/src/padding.rs` yields exactly that size, so the encoding stays unique. This is a **named exception to the first-message overflow rule** (ADR 0011: a first-message frame goes in the smallest bucket that holds it, never below 16 KiB) (LV8); that rule governs every other first message. The new device needs an unpad with the floor equal to the largest size, used only for the provisioning, which refuses every other size (`unpad_session_start` refuses it as `NonMinimalSize`).
- **Secret exit** (ADR 0001 section 2.5.1, ADR 0021 section 2.5.1). The whole padded plaintext (padding header, frame, payload with the private write keys, zero padding, and the seed slot of 64 bytes at its end) is written into one `SecretPayload` of 258 048 bytes whose only exits encrypt (`seal_first_message` on the pending CB1 binding). The seed enters the slot through `Account::provision_seed_into` and the `pigeon-crypto` provisioning exit (`Seed::provision_into`), written once; the grants through `WriteGrant::append_to` and `ReceivedWriteGrant::append_to`. The padding functions (`padding::pad_session_start`, `padding::pad_ratchet`) and frame functions that return a `Vec<u8>` are not used for this message.
- It travels with `ReserveIntro` and `PutIntro` into the temporary queue (ADR 0021 section 2.7.1, "Linking a device") at the node of the code, under the intro limiter, drawing on the linking reserve. It is the grant carrier between own devices that ADR 0021 section 2.5.1 names; the send rule holds as written (state `0x02`; the recipient is the temporary identity that E4, E5 and E8 authenticated and the user approved behind the gate).

**Payload layout** (the frame's payload; `provisioning_version` `0x01`; every integer big-endian):

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `provisioning_version` | `0x01`; any other value is refused (`PayloadError::UnknownVersion`) |
| 1 | 16 | `linking_nonce` | the nonce of the code |
| 17 | 4 | `total_grant_count` | every grant the existing device holds at sending time, this message's included |
| 21 | 2 | `grant_count` | entries in this message, at most `total_grant_count` |
| 23 | ... | `grant_count` entries | below |
| after the entries | 2 | `correspondent_count` | the accepted correspondents of the existing device, at most `MAX_CARRIED_CORRESPONDENTS` (below) |
| after the count | 32 x `correspondent_count` | `correspondents` | `AccountId`s (ADR 0011), strictly ascending by their 32 bytes, none of them the sender's own account |

Each entry: `sender_account_id` (32, the account part of the sender's device address, ADR 0011); `sender_device_key_hash` (32, `SHA-256("pigeon.device-address.v1" || sender device key)`); `grant` (the write-grant record of ADR 0021 section 2.5.1, self-delimiting, read with `WriteGrant::parse_prefix`). After the last entry come the **accepted correspondents** (the two rows above); no byte follows them (`PayloadError::TrailingBytes`, `parse_payload` in `crates/core/src/linking/payload.rs` and `read` in `crates/core/src/linking/payload/correspondents.rs`). The payload is exactly `87 + sum of entry lengths + 2 + 32 x correspondent_count` bytes. The trailer of client-endpoint hints of ADR 0026 is not built yet; it is built as `provisioning_version` `0x02`, and the reader then refuses `0x01` (ADR 0026 §4.2).

- **One encoding.** No trailing byte (the zero run belongs to the padding layer). The entries are in strictly ascending byte order of `sender_account_id || sender_device_key_hash || network_id`, which also forbids two grants for one (sender, network).
- The existing device's **own** write grants (one per network: its own mailbox) are entries whose sender is itself; the others are the received grants of the account (ADR 0021 section 2.5.1, "Received grants are account-wide"). The new device stores each under the record name `grant.v1.<sender device address>.<network id>` by the store rules of ADR 0021 section 2.5.1.
- **The accepted correspondents** (ADR 0021 §2.5, section 2.8.2). The set is the accounts the existing device accepted: the ones it started a conversation with, replied to or added as a contact (ADR 0021 section 2.5.1). The new device stores it at activation (section 9.10), so that it answers an intro fallback and sends a grant to the same accounts as the device that linked it; without it the new device would treat every correspondent as a stranger. The existing device itself reads the set from its profile when it sends (the caller cannot name an account): exactly the accounts of which it holds a contact and that are accepted correspondents, sorted ascending, without its own account. A contact that is not a correspondent (a stranger whose first message made it a contact) is never carried; a contact record or a correspondent record that is damaged is not carried and is counted in the receipt, never copied. A contact this device verified or marked changed (section 10) is not carried: its state belongs to the pinned keys, which the provisioning does not carry; it is counted in the receipt. The set carries account ids only, no key, so the reader needs no curve check. The count is at most `MAX_CARRIED_CORRESPONDENTS = (258 048 − 5 − 73 − 87 − 2) / 32 = 8 058`, the number of entries that fit the bucket with two empty records, derived and not chosen.
- **Room:** 258 048 − 5 (padding header) − 73 (frame) − the two records − 87 − 2 (the correspondent count); the capacity figures are in section 2.8.2. The rest is shared in this order: the existing device's own grants (always in), the accepted correspondents (the longest prefix of their ascending order that fits), then the other grants. A grant that does not arrive heals by itself (the correspondent's first message is answered with a grant, section 9.11); a correspondent that does not arrive heals only when the user accepts it again on the new device, so the set goes before the received grants. The correspondents that did not fit are not carried by the overflow batches (their layout is unchanged); the receipt of the existing device counts them (`correspondents_not_carried`, never silent). The entries that do not fit are the **overflow** (section 9.11); `total_grant_count > grant_count` announces it.
- **Which entries the message takes.** The existing device's own grants (at most one per network) are always in the message, because the new device needs one of them to send the step-3 reply. The remaining room takes the longest prefix of the other grants in the canonical order; entries are written in the canonical order, so the layout and its reader do not change. The own grants always fit: the networks of an `IdentityDoc` are capped (ADR 0011), the room left by both records at their caps is in ADR 0011, "Size", and every own grant stays inside it (the derivation is in section 2.8.2).
- **Only the networks of the `IdentityDoc`.** The plan, `total_grant_count` and the overflow carry only grants whose network the `IdentityDoc` in the frame lists. The new device refuses a grant for any other network (N2), and the store deletes a received grant only when a list revokes its sender device key (ADR 0021 section 2.5.1), so grants for a network the account has left stay out; the bound of 64 own grants holds only with this rule.
- There is no history key (derived from the seed), no device id for the new device (the existing device chooses it when it signs `DeviceList` v+1, A9) and no address of the existing device (it is in the CB1 binding and the records of the frame).

**The accepted root counter (not built yet; built with the history synchronisation, milestone M2.10).** The payload gains one field, `accepted` (8 bytes, `u64` big-endian), right after `linking_nonce`, at offset 81: the highest counter of an account-state root that the existing device verified in full, its `accepted` value of [ADR 0035](0035-history-synchronisation.md) rule (d) item 2, read from its store inside the send. Every later field moves by 8 bytes (`total_grant_count` at 89, `grant_count` at 93, the entries from 95), the payload is exactly `95 + sum of entry lengths + 2 + 32 x correspondent_count` bytes, and the version byte moves with the build that adds the field (ADR 0026 section 4.2: each layout change moves it; the trailer of ADR 0026 then comes after the correspondents, as that ADR says).

- **Why.** The provisioning is authenticated end to end by the existing device (PQXDH from its verified bundle, the CB1 binding, the nonce of the code, N4 and N5), so the new device takes the account state it accepts first from a device of the account and not from the swarm: a linked device never trusts a root on first sight. First sight stays only for recovery from the seed (ADR 0035 R1).
- **Bound and canonical form.** Exactly 8 bytes, any value from 0 to `2^64 − 1`; 0 means that the existing device has accepted no root (an account with no root yet). There is no flag and no optional byte, so one value has one encoding. The room of the payload is 8 bytes smaller: the derived figures of section 2.8.2 lose 8 bytes each, and `MAX_CARRIED_CORRESPONDENTS = (258 048 − 5 − 73 − 95 − 2) / 32` stays 8 058.
- **The sender.** Only a confirmed device sends a provisioning: a device that is unconfirmed by ADR 0035 rule (d) item 13 (recovered from the seed, or a profile reported as restored, before its confirmation) refuses to start a linking with a typed error before anything is fetched or sent, so every linked device receives a counter that a confirmed device holds. A device recovered from the seed of an account that never wrote a root is confirmed too: an authenticated answer of no root counts as an answer at counter 0 (ADR 0035 rule (d) item 13), so it can link.
- **The new device.** At activation (section 9.10), in the same transaction, it stores `accepted` as the carried value and `allocated` equal to it (ADR 0035 rule (d) item 2) with an empty stored state, and it is confirmed. A root below `accepted` is then reported as `RootRolledBack`; its state is joined, which changes nothing for an older root of the lineage (ADR 0035 rule (d) item 4); a root at or above it is joined and raises `accepted`. A refused or wiped linking stores nothing.

### 9.8 The new device: from publication to acceptance

- **N0. Publish first.** The new device shows the QR or text code only after `PublishLinkingBundle` succeeded, so every code it shows names a bundle the node holds. A refusal (`QUOTA_EXCEEDED`, a private-network gate, a timestamp refusal after one corrected retry) makes it try another node before anything is shown.
- **Reading.** It reads its temporary queue with `ReadIntro` (purpose "intro read", proof by the temporary device key) until the end of the grace, polling while the code is shown. A `DENIED` answer to `ReadIntro` or to its challenge while the invitation should be live means the node lost the binding (a restart deletes every linking row): the device wipes the invitation, starts a new one with new values and says so.

For each blob read, in this order:

- **N1.** libsignal decrypts it as a `PreKeySignalMessage` to the temporary identity with the temporary prekeys, on copies (decrypt-then-bind, ADR 0011).
- **N2.** The plaintext is exactly 258 048 bytes and unpads canonically (section 9.7); the frame parses; the sender's `IdentityDoc` verifies for the account the header names (`claimed_account` of the message's identity key and its `pq_key_hash` claim, ADR 0001 section 2.9.1; the `IdentityDoc` carries both keys that hash to it); its `DeviceList` verifies and lists the sender device key as the active holder of the sender device id; CB1 verifies with the responder fields (temporary id, 1, temporary device key).
- **N3.** The payload parses strictly (section 9.7): version `0x01`, exact length, counts, entry order, every grant record and the accepted correspondents.
  - *The accepted correspondents* are read in this order, before any slice or allocation: `correspondent_count` against `MAX_CARRIED_CORRESPONDENTS`, then `32 x correspondent_count` against the bytes left; then each entry must be strictly above the one before it and must not be the `AccountId` of the frame's sender (the account the header names, N2); no byte follows. A set that breaks a rule refuses the whole provisioning like any other N3 failure: the blob is dropped, does not count and shows nothing. A junk blob costs one `u16` read, two comparisons and at most 16 116 comparisons of 32 bytes (2 per entry): no hash, no curve work, no allocation before the bound.
- **N4.** `linking_nonce` equals the nonce of this invitation (constant time).
- **N5.** `BoundProvisioning::take_seed` of `pigeon-crypto` reads the seed from the seed slot at the end of the plaintext (section 9.7; strictly, with `Seed::from_provisioning`: no case folding, no separator) and both halves hold: the public key of `Seed::identity()` equals the identity key of the `PreKeySignalMessage` (which libsignal authenticated in PQXDH), and the `AccountId` of the seed's two keys equals the claimed account that N2 verified the `IdentityDoc` for.

Then, over the blobs:

- **N6. At most one account, decided over everything read.** The device accepts a provisioning only at the end of a read round in which it processed **every** blob the queue returned, only after an answer that is not full (below), and only if, over **every** blob read since the invitation began, the blobs that passed N1 to N5 name exactly one `AccountId`. Two or more accounts: everything received is refused and wiped, the device tells the user that another device answered this code, and a new invitation is needed. Several blobs of the one account (a replay or a retry) count as one; the first is used. Blobs that fail N1 to N5 do not count and are dropped without an answer; nothing of them is shown, stored or logged.
- **Paging a capped answer.** `ReadIntro` ends an answer at `MAX_GET_BLOBS` (64) blobs or `MAX_GET_RESPONSE_BLOB_BYTES` (1 MiB), oldest first, with no "more" flag, and a read does not remove blobs.
  - **Full answer:** its blob count is `MAX_GET_BLOBS`, or its blob bytes are more than `MAX_GET_RESPONSE_BLOB_BYTES − MAX_BLOB_BYTES` (768 KiB; `MAX_BLOB_BYTES` is 256 KiB). The second test is exact for a truncation; an untruncated answer above 768 KiB is also called full and costs one more read.
  - **Accept and page:** N6 accepts only after an answer that is not full. After a full answer the device confirms the blobs it processed and reads again; paging stops at the end of the read grace (180 s), so no paging outlives the invitation.
  - **The confirm.** The device confirms every blob it processed in the round, the blobs dropped at N1 to N5 included, after judging them. It is a read-side deletion under the temporary device key (section 9.5), not an answer to the writer and not an acceptance; a blob that passed N1 to N5 is kept in memory as the N6 candidate (or wiped with the rest when a second account appears). Confirming also releases the writers' share of the intro budget (ADR 0021 section 2.7.1), so the caps cannot pin the reader to the first page.
  - **The reader** (`crates/sdk/src/linking/new_device_side/`) names every blob itself, `SHA-256` of the bytes it holds, and never uses a name the node sent: the adapter drops the names of a `ReadIntroResponse`, so a node cannot make the reader skip, deduplicate or confirm a blob by lying about a name. A blob whose name was handed to the checks is not handed out again; a blob that comes back (a failed confirm) is confirmed again, not judged again. It confirms only while the invitation stays open (an accepted or refused round closes it) and nothing after a cancel or a failed read; a failed confirm leaves what was judged, so the next round confirms the same names. One read per round, paced by the caller's poll interval.
  - **Queue-full residual:** a flood that fills the queue before the provisioning is stored makes `PutIntro` fail; availability only (R2). No junk blob ever ends the invitation or enters the one-account decision.
- **N7.** The device closes the invitation (section 9.5), so no later blob can arrive.
- **N8.** Before activation: refuse to activate a sealed account (the account seal of ADR 0022; not built yet, planned for milestone M2.9). Then step 3 and the reply (section 9.9). At step 3 the new device shows the **account number** (section 9.3) of the accepted provisioning, `CheckCode::of` the `AccountId` of the provisioning's sender (the account N5 bound to the seed), and never reads the temporary identity for it. It shows it only from the acceptance until the reply is sent or the linking ends; the user compares it with the account number on the existing device.
- **N9.** Not built yet (ADR 0026): reaching the account's private networks through the trailer of client-endpoint hints.

**Accept checks of ADR 0021 section 2.5.1 for the carried grants.** The grants arrive inside a provisioning that passed N1 to N6, which is the "linking checks" carrier of ADR 0021 section 2.5.1, not a correspondent's session.

| Check | At provisioning |
|---|---|
| Strict, canonical grant record | yes (N3, `WriteGrant::parse_prefix`) |
| Carried by an own device | yes: the provisioning itself (N2, N5) |
| Network in the **receiving** account's networks | yes: listed in the `IdentityDoc` of the frame (N2) |
| Network in the **sender's** verified `IdentityDoc` | **deferred**: the original sender's `IdentityDoc` is not on hand; the new device runs this check before its first write with that grant, when it fetches the sender's records to open a session, and drops the grant if it fails |
| Store rules 1 to 5 | yes, under `grant.v1.<sender device address>.<network id>`; the canonical order makes a duplicate (sender, network) impossible |

Nothing is written to the store before activation (N8, the confirmation of step 3 and the verified listing of section 9.10): until then the grants stay in the `Zeroizing` plaintext, and a refusal at step 3 wipes them with the rest.

### 9.9 Step 3: the reply, and step 4

The new device gives the existing device its **permanent** device authentication key, which the existing device lists in `DeviceList` v+1, and the grants of its own new mailboxes (ADR 0021 section 2.5.1). The key that enters `DeviceList` v+1 gets full device authority, so the channel is authenticated to the device whose check code the user confirmed, and to nothing else.

**The pending-linking state (existing device).** Created at E9. It holds, in memory only: the temporary session record, the temporary id and identity key, the send time and whether the local user confirmed the account number. At most one exists per device; a second linking while one is pending is refused ("finish or cancel the linking in progress"). It ends, and is wiped, at the first of: a reply applied (A9), a reply of kind refused or one that fails A3, A7 or A8, the local user's "the numbers differ" or cancel, the timeout of **10 minutes** after the provisioning was sent (LV10), or a restart of the app.

**The reply** (new device to existing device): the plaintext of **one `SignalMessage` on the temporary session**, padded by the plain ratchet rule (padding version 2, ADR 0011: the header that `padding::ratchet_header` writes, with its 11 fresh bytes, and the smallest bucket that holds it), built in a `SecretPayload`. Version 1, every integer big-endian:

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `reply_version` | `0x01` |
| 1 | 1 | `kind` | closed list: `0x01` confirmed, `0x02` refused |
| 2 | 33 | `permanent_device_auth_public_key` | kind `0x01` only; canonical (ADR 0001 section 2.9.1); not the temporary device key |
| 35 | 1 | `grant_count` | kind `0x01` only; 0 to the number of networks of the account's verified `IdentityDoc` |
| 36 | ... | `grants` | kind `0x01` only; write-grant records (ADR 0021 section 2.5.1) of the new device's own mailboxes, at most one per network, strictly ascending by `network_id` |

A reply of kind `0x02` is exactly 2 bytes; one of kind `0x01` is exactly `36 + sum of grant lengths`. No trailing byte.

**When the new device sends it.** Kind `0x01` only after the user confirmed the account number on the new device (section 10 step 3) and after the new device made its profile (root key hedged with the seed, ADR 0013 row 3), drew its permanent device key (row 9, hedged with the new `HK`), registered its mailboxes (ADR 0021 section 2.3.1, class U) and passed R3 on the temporary session. Kind `0x02` when the user says the account numbers differ; the new device then wipes everything it received. It sends the reply once, by `Put` into the existing device's mailbox of a network the new device reached (N9, not built yet: ADR 0026), with the grant whose sender is the existing device for that network (provisioned, section 9.7; ADR 0021 section 2.7.1, "Linking a device"), and then wipes the temporary session and every temporary value.

**The reply of kind `0x02` and what is dialled before the confirmation.** The refusal runs before the user confirmed anything and before N9 reached any network, so it uses no address from the unconfirmed provisioning: the caller names the one reply node (a node it already knows, never an address read from the provisioning, which an observer chose). Before the user confirmed the account number, the new device's only outbound request after the acceptance (N7 done) is that one `Put` of the reply of kind `0x02` (the two plaintext bytes `01 02`, padded and sealed on the provisioning session); it dials no node of its own, fetches no `DeviceList` and reads no directory. The requests of the invitation itself, at the node of the code, come before the acceptance.

**The value of step 3 on each side.** The new device shows the account number of the provisioning it accepted (`NewDeviceLinking::account_number`); the existing device shows the account number of its own account (`PendingLinking::account_number`), only while its linking is pending (`ExistingDevice::pending` returns none before the send, after the LV10 timeout and after a cancel). Neither reads the temporary identity. With the user's own provisioning the two are equal. A comparison of two numbers is a human step: a screen that shows only part of the 16 characters leaves room to grind the rest (80 bits), so the linking screen must require the comparison of all four groups (a requirement on the screen design; the CLI asks for all four groups, `crates/cli/src/commands/linking/screens.rs`).

**Acceptance on the existing device**, in order:

- **A1. Only while linking is pending.** A blob whose clear envelope header names the pending temporary identity key and device 1 goes to the linking handler; nothing else does, and the handler is never reached from any other session. A blob the handler takes never reaches the normal handler, also when the handler drops it at A2 (the normal handler could otherwise start a session with the temporary identity). Every reader of the own mailbox asks the linking state first. **Without a pending state** (none was created, or it ended in any way, the LV10 timeout and a restart included) no blob is the handler's: a blob that names a temporary identity, also one this device provisioned a moment ago, goes to the normal handler like any other blob, and the E7 memory is not asked. The normal handler gives such a blob nothing: a `SignalMessage` (the step-3 reply) needs a session with its sender and the temporary record never entered the session store, so it does not open and is skipped (logged without its content); a `PreKeySignalMessage` is a session start from an unknown account under the rules of ADR 0011 section 2.6.5 and can never reach the linking handler, take a device id, enter a `DeviceList` or store a grant under the own account. The ADR 0011 section 2.6.3 rule that the existing device never accepts a `PreKeySignalMessage` for that address covers the pending-linking temporary record and the normal inbox while the linking is pending; after the pending state ended the address is an ordinary unknown sender.
- **A2. Only a `SignalMessage` that decrypts on the pending temporary state,** opened on a copy of the record. A `PreKeySignalMessage` for that address is refused (it never creates a state). A blob that fails here is dropped and the wait goes on. **The header claim:** a temporary identity has no PQ key to claim, so its one reply writes the fixed claim of 32 zero bytes (`TEMPORARY_SENDER_CLAIM`, `crates/core/src/envelope.rs`) and A1 reads only the identity key and the device id, never the claim. After the reply decrypted here, any other claim ends the linking with `LinkingError::ReplyClaimNotTemporary` (the pending state is wiped). The claim is outside the ciphertext, so the node that holds the reply can rewrite it and end the linking: availability only, as withholding the reply is (section 2.8.4).
- **A3. Strict parse** after the canonical unpad. A message that decrypts on the state and fails here ends the linking (only the temporary identity's holder could have sent it): fail closed.
- **A4. Exactly once.** The first message that passes A2 ends the wait: the temporary record is deleted, so a replay or a second message cannot decrypt.
- **A5. Kind `0x02`:** the linking is cancelled, the state wiped, the user told.
- **A6. Both confirmations.** A reply of kind `0x01` is held in memory until the local user has also confirmed the account number on this device (section 10 step 3; the number is that of `PendingLinking::account_number`, own account, not the step-2 check code). "The numbers differ", cancel or the timeout wipe it, and nothing is signed.
- **A7. The key:** canonical; different from the temporary device key; absent from the account's join (neither active, standby nor revoked: a new device has a fresh key, and a revoked key could not be listed again anyway, ADR 0014 section 2.4). Otherwise the linking ends.
- **A8. The grants are checked, not yet stored:** each canonical, for a network of the account's verified `IdentityDoc`, at most one per network; otherwise the linking ends. They stay in the `Zeroizing` plaintext until A9.
- **A9. Step 4.** The device takes the lowest **free** device id in the account's join: an id that no active and no standby key holds (ADR 0011, points 2 and 4; an id whose holders are all revoked may be reused). It signs `DeviceList` v+1 that lists the permanent key under it (the gate of E8 authorised this linking; no second prompt inside the same pending state, and a new linking needs a new gate) and publishes it first (ADR 0014 section 2.4). **Only after the publication succeeded** it stores the grants of A8 under the store rules of ADR 0021 section 2.5.1 with the sender address (own `AccountId`, `SHA-256("pigeon.device-address.v1" || permanent key)`); a failed publication ends the linking and drops them. Then it wipes the pending state and hands the grants that did not fit the provisioning to the overflow delivery (section 9.11), outside the pending state and under its own deadline (LV13). No `DeviceList` publish request starts after the LV10 deadline and none is retried after it; the remaining time is read from the suspend-counting monotonic clock before every request, and a request is bounded by a `tokio` timeout of that remaining time (the runtime's clock need not count suspend, so a request in flight across a suspend can end after LV10 and its answer is taken as it comes). If a publish request was sent and no answer arrived by the deadline, the existing device fetches the `DeviceList` to learn the result before it drops the A8 grants. A `STALE` answer raises the version only to that of the verified list the node serves (ADR 0014 section 2.9). A `CONFLICT` answer makes the device fetch the served list, merge it and publish v+1 (ADR 0014 section 5, follow-up F6), so it also raises the version only to that of a verified served list; a `CONFLICT` the served list does not explain ends the linking and is not retried (`StepFourError::DeviceListConflict`). A9 signs at most LV15 lists in all. An answer "applied" ends A9 with K listed without a read-back (the new device's own verified wait, section 9.10, is the end-to-end check).

**The A9 failure rule.** Every `DeviceList` v+1 that A9 sent may have reached a node, whatever came back: no answer, a transport error, the timeout, a refusal (`STALE`, `CONFLICT` or any other code) or a fetch that does not list the key. The list is signed by the account and kept in the profile before it leaves, so anyone who holds its bytes can publish it later, and every contact or node that joins it holds the offered key K as active from then on (a join never drops an addition, ADR 0011 point 3; only a tombstone removes K). So when A9 ends without K listed after at least one publish request left the device, the next `DeviceList` this device signs, whatever it is for:

1. is signed above `max(kept, held, fetched)`: the versions of the last list A9 kept in the profile and sent, of the list this device holds, and of the verified list it fetches before it signs, over the join of those lists;
2. revokes K, under the device id the kept list gave it (ADR 0011, points 1 to 3: K is never valid again, under any id).

It neither discards the kept list (another list at the kept version would be a fork, ADR 0014 section 2.9) nor publishes the kept bytes again unchanged. The tombstone rides on the next list that an action of the user signs behind its own gate (a revocation, the gated reconcile, section 10; a new linking is refused until one of them has signed and kept it): the rule adds no signature without a gate. This also holds when another device of the account has revoked K and a node serves that list: the gated reconcile, or a revocation whose target the served list already shows revoked, then signs the join with no change of its own besides the recorded keys. It does not settle and it does not take the served list over. A revocation whose target the served list already shows revoked signs nothing only when nothing is left to sign: no offered key is recorded, the served list holds the devices of the join, and the kept list is the served one or older. Otherwise it signs the join. A publication of its own that revokes K as soon as A9 fails is **not** part of v1; instead the client offers "remove the unfinished device", the device list marks K as a linking that did not finish, and the confirmation of the gated action that carries the tombstone names the extra revocation (not built yet).

- **Scope.** One fact decides, never the error variant: whether at least one A9 publish request left the device (a flag set when the first request is handed to the transport). Inside: an unknown outcome (no answer, transport error, timeout, a fetch afterwards that fails or does not list K); a refusal (`CONFLICT` or any other code); a `STALE` whose fetch, verification or merge then fails or that the served list does not confirm (`StaleNotConfirmed`); a signing or profile error in round 2 or 3 after a `STALE`; `DeadlineOver` after a `STALE`; `VersionFloorNotReached`. Outside: no request sent (`DeadlineOver` before the first request, a signing or profile error in round 1); success; `StepFourError::GrantsNotStored` (the key is listed and the device is linked). After `STALE` rounds every list sent names K and the kept list is the last of them.
- **The record of K.** The offered keys are a set in the profile, so the rule survives a restart of the existing device. K is added in the same compare-and-swap that keeps the list (`keep_published_records`), before the first request leaves, and removed in the same transaction that stores the A8 grants, so "listed and grants stored" and "K recorded" never hold together. On `GrantsNotStored` the entry is removed on its own. A crash between "applied" and that transaction, or a failed removal, leaves K recorded and the next own list revokes a device that was linked: fail closed, the user links again. An entry is removed once this device signs and keeps a list that revokes K, in the transaction of that keep. No list that a node serves removes it, not even one that revokes K. A crash between the keep and the first request also leaves K recorded; its later tombstone names a key no list listed, which is harmless (ADR 0011 point 6). Each key is read back through the canonical check of a device key (ADR 0001 section 2.9.1); an entry that fails it is local corruption and stops the signing of the next list.

**Recovery needs a `DeviceList` and takes its device id from the join** (ADR 0001 section 2.5.2, flow F08; A9 applied to recovery). The recovery refuses an account whose node serves its `IdentityDoc` but no `DeviceList` (`RecoveryError::DeviceListMissing`), before it creates anything; the user tries another node. The device id is the lowest free id in the join of the lists the recovery fetched, joined with the kept list when a profile of this recovery exists, never the id of an empty list. How many nodes of the `DeviceList` swarm the recovery asks, the quorum and the timeout are not fixed.

**The recovery from the seed after a publication that may have reached a node.** The recovery makes a new profile, signs `DeviceList` v+1 that lists that profile's own permanent key K′ under the lowest free id, keeps the list in the profile and publishes it with the `STALE` rounds of LV15. K′ has exactly one holder, the new profile. The rule: **the recovery profile is kept until a verified list settles K′.**

1. *Scope.* As in A9, one fact decides: whether at least one `DeviceList` publish request of the recovery left the device (a flag set when the first request is handed to the transport). Before it (the profile cannot be made, no room for the publication, the connection fails, the first list cannot be signed or kept) the profile is removed. From it on, **every** failure keeps the profile. The kept list and K′ are then in the profile by construction (`keep_published_records` stores each list before the request that carries it). In the same compare-and-swap as the first keep, the profile records that its listing is **unconfirmed**: the mark lives in the own-records store record, is decoded strictly (one byte value for each state, anything else is local corruption), survives a restart and is cleared only when a verified list that a node serves lists K′ as the active holder of its id (the read-back `read_back`, or the fetch of point 2). While it is set, the profile does not open as a `DeviceIdentity`: no send, receive, linking or revocation; only the finishing operation of point 2 and the giving up of point 3 take it.
2. *The next start.* The client offers to finish the recovery. The SDK operation takes the result of a password check or a presence confirmation (section 10, enforced in the operation), so no list is signed without a gate. It fetches and verifies the list a node serves (a fetch that serves none, or a list that does not verify, is a failure of the operation), joins it to the kept list and decides, in this order:
   1. The verified **served** list revokes K′: the recovery is over; the profile is removed and the user recovers again.
   2. K′ is revoked only by the device's own kept list (a revoking list of case 3 or of point 3 whose publication did not settle: a refusal, three `STALE` answers, a lost answer): the device signs the join, which keeps the tombstone, above `max(kept, fetched)` and publishes it with the rounds of LV15. When a floor dropped K′ from that list (ADR 0011 point 7.2), the kept list holds no entry of K′ and revokes it by its floor, and the join with no entry of K′ is signed as it is; the `added_at` of K′ for that rule is read as ADR 0011 point 7.2 says (the lists of the call, the kept list, the observed set, and for an unconfirmed recovery the bound that the floor of the kept list gives). Only once a verified served list shows K′ revoked is the profile removed.
   3. Another key that is not revoked also carries K′'s id in the join: the device signs the join with K′ revoked, above `max(kept, fetched)`, and publishes it with the rounds of LV15. Once a verified served list shows K′ revoked, the profile is removed and the user recovers again (fresh key, lowest free id); from the next start on, a recovering device never shadows a device that holds the id. Between a failed `activate` and that start, K′ may hold the id over the real device at the holders of a kept list that lists it (ADR 0011 point 4): availability only, as R12.
   4. The served list lists K′ as the active holder of its id: the listing is confirmed, the mark is cleared and the recovery goes on with the bundle and the one-time prekeys. A publication an earlier attempt had started is finished with the exact signed bundle and batch the profile kept in `publication.pending.v1` before the first request left, never with a bundle signed again. The one answer that is signed again is `STALE` to a resend after a purge: the bundle is signed again at `max(own, reported) + 1` only when `reported <= own + 1 024` (`own` is the highest bundle version this device signed), once per message, with a new batch of new one-time keys, written with the counter `publication.signed.v1` before the request leaves (ADR 0014 section 2.6 rule (b), ADR 0014 §2.9.1, "Resend of a signed bundle and batch"). A publication kept for a node that never returns moves: a call at another node is refused with nothing sent until 24 hours after the first such refusal, and from then signs a fresh batch for that node after a list verified there in the same call; the one-time private keys of a replaced batch are kept 30 days after the replacing publication finishes, then wiped by the rules of ADR 0014 section 2.6.1 (row "Re-sign window and publication exits: values"; ADR 0014 section 2.9).
   5. Otherwise (K′ is the only key of its id in the join, not revoked, and the served list does not list it): the device signs the join above `max(kept, fetched)` and publishes it with the rounds of LV15, which lists K′ again (K′ has its holder, so listing it again is correct). A list at the kept version is never signed again (a fork) and the kept bytes are not published again unchanged.

   *The `STALE` rounds.* Each round of cases 2, 3 and 5 joins the verified list the node serves after `STALE` (ADR 0014 section 2.9) and applies cases 1 to 5 again to the new join before it signs: a round never lists K′ beside another key that is not revoked under its id, and once the join revokes K′ every later round revokes it. `OwnListChange::ListRecovering` of the one signer (`sign_own_list`, `pigeon_core::own_list`) adds the device's entry with `DeviceSet::add` and so signs only the first list of a run; a later listing round signs the key listed again under the id the kept list gave it with `OwnListChange::ListedAgain`, which accepts only a key that is active under exactly that id with no other key that is not revoked on it; the rounds of the finishing sign the join with `OwnListChange::Rejoin`, which adds nothing. Every failure of this operation keeps the profile and the mark, and the next start runs it again; nothing retries in the background. **Confirmation does not lower the kept version:** case 4 may confirm on a served list below the kept one, and the own records stay at the kept version (their compare-and-swap refuses a lower one), so every list this device signs later, for any action, is signed above the kept version as well as above the held and fetched ones.
3. *Giving up.* The SDK removes an unconfirmed profile in no other way than through a revoking list as in case 3: the gated operation signs the join above `max(kept, fetched)` with K′ revoked, publishes it with the rounds of LV15 and removes the profile only after a verified served list shows K′ revoked. A failure keeps the profile, and the next start is case 2.
4. *A contact that took a lost list.* K′ keeps its holder until a list revokes it. Every list that point 2 or 3 signs is above the kept version, so a contact that holds the kept list or an earlier one joins it (ADR 0011 point 4) and gets either K′ again or K′'s tombstone.
5. *A publication stuck beyond the re-sign window.* A confirmed or linked profile whose kept bundle (or batch) a node answers `STALE` with a floor more than the window (the row "Re-sign window and publication exits: values") above the highest number it signed has a holder that no signature of its own can answer. Its give-up is the operation of point 3 under the same gate and the typed seed, with these additions, in this order: the user's preview must be of this profile (account, device key and device id) and no family of data may hold more than it showed; a publication must be in progress and the listing confirmed; the kept publication is sent again at the node it was signed for, and only the beyond-window answer goes on (a node that takes it, or a floor inside the window, ends the call with nothing revoked, and any other fault is returned with its cause); the list that revokes K′ is signed and published as in point 3; the profile is removed only after a verified served list shows K′ revoked. A call whose answer was lost keeps the profile and the revocation it kept and signs nothing again; if that revoking list never reached a node, no served list shows it and the call keeps the profile and says so: another device of the account revokes the key (or the user recovers on another path and revokes it there), and the same call then removes the profile. The user then recovers again: a new profile, a fresh key (section 9.9 point 2 case 3). It is never taken by the refusal itself. The revocation holds for every copy of K′, including one that published after a backup.
6. *A device that was removed before its keys went out.* A recovery profile whose listing was confirmed and whose bundle and one-time prekeys are not known to be published can find K′ revoked in the list a node serves. The resume has nothing left to publish then, and points 2, 3 and 5 do not apply. The profile is deleted on proof and in no other way. The proof is one `DeviceList` that a node served, that verifies under the keys of the account, and that revokes K′ by its tombstone or by its floor (ADR 0011 section 2.6, merge list, point 7.2). A list that leaves K′ out with no floor above the `added_at` of K′, a list that shows another key beside K′ under its id, and an error of a node are no proof. No version is compared: a verified list that revokes a key counts whatever its version (merge list, point 6.8), the join of the kept list and the served one revokes K′ in either order, and no client lists a revoked key again. A list below the version this profile kept can be honest proof, when another device revoked K′ while this one was signing again after `STALE`. The operation signs and sends nothing. It needs the password and the typed seed, shows first what the profile holds, and removes the whole profile under the lock it took at the open. It is never automatic (ADR 0027 section 2.4). A node that hides the revocation or serves an old list can delay the deletion and can never cause one; any other node that serves the revoking list is enough. The user then recovers again on the same path with a fresh key.

   The resume tells the two causes apart: `RecoveryError::DeviceRemoved` when the list proves the removal, `RecoveryError::ListingNotConfirmed` when the node only does not show the device as the one holder of its id. A deletion is offered only after the first. A list that shows K′ beside another key is settled by removing K′ from another device of the account; the deletion then has its proof. A newer list signed by a device that never saw K′ can leave K′ out: the recovery goes on at a node that serves the list that names K′.

### 9.10 The new device after the reply

After it sent the reply of kind `0x01`, the new device waits for a verified `DeviceList` of the account with a version above the one the provisioning carried (N2) and the one the CB1 rule R3 verified before the reply (`SendReadyConfirmation::version`, the newest version the decision reached; the wait never starts below it, so a list of a stale branch below what R3 verified never links the device), that lists its permanent device authentication key as an active holder. The device id under that key becomes the device id of the new device.

- **Deadline: 12 minutes after the instant the new device accepted the provisioning (N6)** (LV12), on a monotonic clock that counts suspended time. No event moves it. A reply that would be sent later than 10 minutes after the acceptance is not sent (the existing device has ended the linking, LV10): the new device wipes at once.
- While it waits, it fetches the `DeviceList` every 10 seconds on a class N connection (ADR 0021 section 2.13.1), asking every reachable node of the network once at each fetch, and decides on all the answers together, never on the first one: `pigeon_core::held_record::judge` calls `pigeon_crypto::identity_records::device_list::decide_listing`, which reads the answers as rule R3 does (each verified fully: signature under the account identity of the seed, canonical form, the join rules of ADR 0014 section 2.4; an answer that fails teaches nothing). The joined list revoking the key ends the wait with the wipe whatever else a node served; the device links only when the newest answer lists the key as the active holder, no two verified lists of one version at or above the held list's differ (a fork) and the rotation was complete (a rotation that ended early links nothing, while a revocation still wipes); the activation keeps the signed bytes of that answer. A node that serves an older list that links the key therefore cannot link the device while another serves a newer list that revokes it. One network that serves such a list is enough; the device carries it to its other networks itself (not built yet).
- The wait ends early, with the wipe, when a verified list with a higher version lists the key as revoked, or when the user cancels. A higher list that does not name the key does not end the wait.
- **Success is activation:** only then does the device write its profile, the seed, its keys, the carried grants and the carried correspondents to its store, and publish its bundle (ADR 0014 section 2.4, linking order). Until activation nothing is on disk. The correspondents are written in the same transaction as the carried grants and the records of the linking (one record `correspondent.v1.<AccountId in hex>` with the value `0x02 0x04` each, way not known, the record ADR 0021 section 2.5.1 describes, written by the function that exists only for this carrier); a refused activation, a wipe or a store error leaves none of them. The activation also writes, in the same transaction, one fan-out record per carried correspondent, `linking.fanout.v1.<AccountId in hex>`, whose value is the format byte `1`, the 32-byte account, a 2-byte big-endian done count, then per done entry the 32-byte device key hash, a length byte and the network id of 1 to 255 bytes; the entries are strictly ascending by encoded bytes, the done count is at most 127 x 64 = 8 128 (device ids run from 1 to 127 and an `IdentityDoc` lists at most 64 networks, ADR 0011; derived) and the account bytes equal the name, else the record is refused whole and never overwritten; it holds no secret and is read strictly. Before activation there is no profile, so nothing answers an intro fallback before the set is stored.
- **The device's own records:** the activation also keeps, beside the grants and in the same transaction, the two records of its own account as the device that was linked holds them (ADR 0011 section 2.6, the records every send carries): the `IdentityDoc` of the provisioning frame (N2) and the exact signed bytes of the `DeviceList` that listed the device, as the node served them and as the wait verified them. Nothing is signed and nothing is fetched. Before anything is written the activation verifies both again as the own records of the account (the document for the account of the seed, the list under the document's keys) and refuses, with nothing written, unless the bytes verify to the very list that the wait verified and the activation observes (the kept bytes are the bytes of the observed list, never another list of the same version) and that list lists the device's key as the active holder of its id; the versions stored are the verified ones. The records are written after the baseline of the observed set, with the observation of that list as the store's proof, so no list is kept that was not observed. With them the new device can send from its first moment (a first message carries them, ADR 0021 section 2.0) and signs any later list of the account above that version; without them every send of the new device would stop with `OwnRecordsNotPublished`.
- **The wipe** (deadline, revocation, cancel) removes everything received and made since N1: the seed, the carried grants and correspondents, the profile and its root key, the permanent device key and the keys of the mailboxes it registered. The device says that linking did not finish on the other device and offers to start again; a new invitation, with new values, starts only when the user asks, never by itself (no publish token is spent and no code is shown with nobody at the screen). A restart ends the wait. The mailboxes it registered stay at their class U nodes (R10); if the existing device then applies the reply, `DeviceList` v+1 lists a key no device holds and the user removes it (R11). The wipe also clears, after the memory wipe and under the profile lock of the path, the key file and the staging database of an activation that returned `Leftover` (R19), by the *Clearing order* of ADR 0008 section 2.10; a path it could not clear or could not check is reported by class, and the command tells the user.
- **Own-device notice** (ADR 0027): A9, the failure rule and the recovery pass their intended change to the keep (ADR 0027 §2.3); the new device takes the `DeviceList` of the provisioning frame as its first observed set and observes the activation list (ADR 0027 §2.6).

### 9.11 The grants that did not fit: the overflow batches

**Built and not built yet.** Built: the batch layout and its strict reader, the kind rule of `0x0D` and the one-entry sibling batch (`crates/core/src/payload/grant_batch.rs`, `crates/sdk/src/profile/sibling_grant_send.rs`), the overflow the existing device holds (`LinkedDevice::take_overflow`) and the record `linking.overflow.v1` that the activation writes (`crates/sdk/src/profile/activation_records.rs`). Not built yet: the delivery by the existing device, D0 to D8, and the acceptance, the count of received batches and the notices of the new device. The rules of those two parts state the design they are built to.

**What is given.** At E9 the existing device splits every grant the account holds into the entries the provisioning carries (section 9.7) and the **overflow**: the rest, in the canonical entry order (`sender_account_id || sender_device_key_hash || network_id`, strictly ascending), a snapshot taken at E9. It waits in the pending-linking state and, after an A9 that published `DeviceList` v+1 and stored the reply's grants, leaves it as the ordered list `LinkedDevice::take_overflow()` returns: each item is a sender device address and a write-grant record, held in a secret type that has no `Serialize`, `Debug`, `Clone` or `Display` and wipes the private write key on drop. The overflow changes nothing in the provisioning layout, the reply, A1 to A8 or the publication of `DeviceList` v+1.

**The path:** the batches are the payload of the first-message frame of ordinary own-device session-starting messages, sealed on the first ordinary session the existing device starts from the new device's published bundle (option B3 of section 2.8.6), and written into the **intro queue** of (own `AccountId`, new device id) at the custodian that served the bundle, with `ReserveIntro` and `PutIntro` as they are (option C4). No batch is ever written into a mailbox of the new device or with a write grant, so no mailbox is tied to the account.

**The batch** (version 1, every integer big-endian):

| Offset | Bytes | Field | Rule |
|---|---|---|---|
| 0 | 1 | `batch_version` | `0x01`; any other value is refused |
| 1 | 2 | `grant_count` | entries in this message, at least 1 |
| 3 | ... | `grant_count` entries | the entry encoding of section 9.7: `sender_account_id (32) || sender_device_key_hash (32) || write-grant record`, the record read with `WriteGrant::parse_prefix` |

- **One encoding.** The payload is exactly `3 + sum of entry lengths` bytes (no trailing byte); the entries are strictly ascending in the order of section 9.7, which forbids two entries for one (sender, network) in one message. An empty batch is never sent and is refused.
- **Consecutive ranges.** The writer fills the first batch with the longest prefix of the overflow that fits, the next batch with the longest prefix of the rest, and so on. The reader checks the order inside a message only; across messages a repeated (sender, network) meets the store rules of ADR 0021 section 2.5.1 (rule 4 ignores the same grant, rule 2 refuses another mailbox id).
- **No counter fields.** A batch carries no total, index or batch count; the total is in the provisioning (`total_grant_count`).
- **Room:** `258 048 − 5` (padding header) `− 73` (frame) `−` the two records `− 3`, 84 bytes more than the room of the provisioning (section 9.7).
- **Padding (LV14):** the first-message overflow rule, as for every first message other than the provisioning: the smallest padding bucket that holds the frame, never below 16 KiB (ADR 0011), which also meets the minimum size of an intro blob (ADR 0021 section 2.7.1). The reader uses the normal session-start unpad.
- **Secret exit:** as for the provisioning (section 9.7): each padded plaintext is built in one `SecretPayload`, the grants written with `WriteGrant::append_to` or `ReceivedWriteGrant::append_to`, and leaves it only by the session's encrypting exit.
- **Kind:** in v1 a payload a device receives from a device of its own account is a grant batch and nothing else (no copy of a text goes from one own device to another: a text that one device sent reaches the others as an entry of the history objects of ADR 0035, milestone M2.10, not built yet). The grant batch is the body of the envelope entry of kind `0x0D` (`PayloadKind::OwnGrantBatch` of the versioned payload envelope, `crates/proto/src/payload_envelope.rs`, ADR 0012 row V21), with this layout unchanged. **The kind rule**, checked in the core inbox before anything is committed, on both receive paths (intro queue and mailbox): a message whose claimed account is the opening account is refused unless its payload is exactly one envelope entry, of kind `0x0D`; a message from any other account that carries a `0x0D` entry is refused. A refused message stores nothing. The entry is built only inside the `SecretPayload` writer, and the strict reader refuses the whole batch for any deviation from the table above, with a typed error that carries no byte. A sibling grant (ADR 0021 section 2.6.1) is a batch of one entry: the own `AccountId`, the hash of the sending device key and the write-grant record. The send side keeps the same rule: a device seals no text and no grant-only message for a device of its own account (the send path refuses the own account before any request, so no bundle is fetched and no one-time prekey is spent), and its one payload to a sibling is this one-entry batch, which the sealer builds from the device's own `AccountId` and key, never from entries a caller hands it. It is at most 652 bytes, 658 inside the envelope, so a session start that carries it with the records of one 8-byte network id and two devices fits the 16 KiB bucket with at least 386 bytes to spare (13 307 − 12 263 − 658, ADR 0011); larger records take a larger bucket by the padding rule above.

**The existing device: delivery.**

- **D0. Start** when A9 returns the linked device (`DeviceList` v+1 published and the reply's grants stored); an empty overflow starts nothing. It takes the overflow (`LinkedDevice::take_overflow()`), the new device's id and permanent key and the deadline LV13, and holds them in memory only. One delivery exists per linked device and it does not block a new linking. If A9 ends with the key listed and the grants not stored (`StepFourError::GrantsNotStored`), A9 returns no linked device: the overflow is dropped and counts as not delivered.
- **D1. Wait for the bundle.** Every 10 seconds the existing device asks a directory node of one of the account's networks, on a class N connection (ADR 0021 section 2.13.1), a different node at each fetch when more than one is reachable, for the bundle of (own `AccountId`, new device id). A bundle is used only when it verifies under the key that the account's `DeviceList` (the held list joined with the fetched one) lists as the active holder of that id (ADR 0014 section 2.6). An answer without a bundle continues the wait. The node that served the verified bundle, and its network, become the first candidate of D5: a bundle served with a one-time prekey comes from a custodian of the new device's pool (ADR 0014 section 2.6 rule 1), which is where its intro queue is (ADR 0021 section 2.7.1). A bundle served without one may come from a replica node that is no custodian; until the swarm work (ADR 0014 O1) no other candidate of D5 may be one either, so the batches can be lost (R14).
- **D1a. Watch the list.** At every fetch interval from D1 until the delivery ends, the device also fetches the account's `DeviceList` on a class N connection, verifies it fully and joins it with the held list. A joined list in which the new key is no longer the active holder of its id ends the delivery at D8 before the next request. The custodian also refuses a `PutIntro` once the device's active key is no longer the one that made it a custodian (ADR 0021 section 2.7.1, step 2).
- **D2. Session.** From the verified bundle, an ordinary session start: I1 to I4 of ADR 0011 section 2.6.3, provenance `0x02`, a record in the session store like any other. No new session path.
- **D3. Fresh versions.** For each entry, the device reads the grant its store holds for that (sender, network) and uses it when its registration version is higher than the snapshot's (a rotation that reached this device after E9). An entry the store no longer holds, because a list revoked its sender device key after E9 and the store deleted that key's grants (ADR 0021 section 2.5.1), is not sent: a revoked device's write grant never travels on to a new device, and the new device's `received` then stays below `expected` (the notice of "What the user sees" below).
- **D4. Seal everything first.** The batches are made and sealed in order on the session (I3: on a copy, committed after the check), all of them before the first write. Each plaintext is wiped once sealed, and the overflow list after the last batch is sealed. The delivery keeps the sealed blobs (ciphertext) for the writes.
- **D5. Where.** The intro queue of (own `AccountId`, new device id) at the candidate node, on a class N connection: first the node that served the verified bundle (D1), then the other directory nodes of that network that the device asked in D1 or step four, then those of the account's other networks in the byte order of `network_id`. `ReserveIntro` gives the same answer for "no ticket" whatever the reason (ADR 0021 section 2.7.1, step 1), so a refusal moves to the next candidate; when every candidate refused, the round starts again after one fetch interval.
- **D6. Order and pacing.** One blob at a time, in batch order: `ReserveIntro`, then `PutIntro` of that blob on the same connection within the ticket's life. The next blob only after the node stored the previous one and after two fetch intervals (20 seconds), in which the new device (which reads every fetch interval while it expects grants) has read and confirmed it: the existing device's source prefix may hold one blob of 256 KiB in that queue (the per-(prefix, queue) sub-cap of ADR 0021 section 2.7.1, from the validation floor up to a 1 GiB quota at the default divisor; at the floor its share over all queues is one such blob too, and the share also counts the existing device's other unconfirmed intro blobs at that node), so a write sooner would be refused as full and spend its ticket. All blobs go to the node that stored the first while it stores them; a later candidate only after a refusal.
- **D7. Answers and retries.** Every retry sends the same sealed bytes under a new ticket; a blob is never sealed twice, so the new device never receives one batch as two different messages and a copy stored twice, or at two nodes, decrypts only once (libsignal refuses a message key it has already used).

  | Answer | What the existing device does |
  |---|---|
  | `ReserveIntro` issues a ticket | `PutIntro` of the blob on the same connection |
  | `ReserveIntro` refused (the limiter, a node that is not a custodian, a key no longer active) | the next candidate of D5 with the same blob |
  | `PutIntro` stored | the next batch, after the pacing of D6 |
  | `PutIntro` refused as full (the queue, the source prefix's part of it, its share or the intro budget) | the same node, the same blob, a new ticket, after two fetch intervals |
  | Any other refusal of `PutIntro` (for instance a ticket that expired) | a new ticket at the same node at once, once; then the next candidate of D5 with the same blob |
  | A transport error or no answer | the next candidate; the same node again after one fetch interval |

- **D8. End.** The delivery ends, and wipes everything it holds, at the first of: the last blob stored (success); the deadline LV13; a joined `DeviceList` in which the new key is no longer the active holder of its id (D1a); the local user's cancel; a restart of the app. No request starts after the deadline; one already in flight may finish. Success tells the local user that linking finished. Any other end with batches left tells the user, with the number of grants delivered and not delivered, that the new device did not receive every contact's write permission and will ask those contacts the first time it writes to them; the SDK reports the same outcome as an event. Nothing about a delivery is silent on the existing device, except after a restart, where the new device's count carries the information.

The custodian's "stored" answer to a `PutIntro` is the only acknowledgement the existing device acts on; v1 has no end-to-end acknowledgement from the new device for a batch (encrypted acknowledgements, designed but not built yet, will be the general mechanism; their design is not published yet).

**The new device.**

- **Reading.** While the record `linking.overflow.v1` (below) exists and less than LV13 has passed since activation, the new device reads its intro queue at every node to which it published a prekey batch (its custodians, ADR 0021 section 2.7.1) every 10 seconds, with `ReadIntro` on a class N connection; after that, at its normal intro reads. It confirms a blob only after the store transaction for that blob committed, or after it dropped the blob. A blob read again whose message key libsignal has already used is dropped and confirmed; its grants were stored with it or, if the crash fell between the session commit and the store transaction, are missing and heal as below ("A missing or late batch").
- **Acceptance.** A batch arrives as a session-starting message in the intro queue from a device of the account's own `AccountId`; it is never shown as a message request. The new device opens it with decrypt-then-bind (ADR 0011): the frame's `IdentityDoc` verifies and is the account's own; the frame's `DeviceList` verifies and is observed (ADR 0027 section 10: it may refuse a key and never admits one); the list the new device holds (v+1 or later, never joined with the attached one, ADR 0011 point 4) lists the sender's device key as the active holder of the sender's device id, and the observed set does not hold that key revoked; CB1 verifies with this device as responder. Then the payload parses strictly. A message that fails any check is dropped, logged without content, and does not count. Anyone can write into an intro queue with a ticket (ADR 0021 section 2.7.1), so these checks, not the queue, admit a batch (T22). The new device sends nothing on that session for the batch, so it needs no R3 fetch for it. The accept checks of ADR 0021 section 2.5.1 are those of section 9.8, with the second carrier ADR 0021 section 2.5.1 names (a bound session with a device the account's verified `DeviceList` lists as active); the grants of one batch and the count update are written in one store transaction.
- **Counting.** At activation, when the provisioning's `total_grant_count` is larger than its `grant_count`, the new device writes, in the activation transaction, the store record `linking.overflow.v1` (no secret): `format (1) = 1 || initiator (32) || expected (4, BE) || received (4, BE)`, exactly **41 bytes**, where `initiator` is the sender device key hash (section 9.7) of the device that sent the provisioning, `expected = total_grant_count − grant_count` and `received = 0`. Only a batch whose sender device key hash equals `initiator` counts; an accepted batch from another active own device has its grants stored and changes no count. A counted batch sets `received` to `received + grant_count`, a checked addition in `u64`; when the sum reaches or passes `expected` the record is removed in that same transaction, otherwise the sum is written back. The record is read strictly: any other length or format byte is refused whole and shown as "incomplete", never read as complete. A batch that arrives when no record exists still has its grants stored and changes no count. Each batch is counted once, because libsignal opens each sealed message once and the writer seals each batch once (D4, D7).
- **A missing or late batch.** The new device works normally while the record exists. For a correspondent it holds no grant from, it writes through the intro path ADR 0021 section 2.7.1 gives a device without a valid grant ("A contact that lost its grant": a ticket under the intro limiter, padded to at least 16 KiB), and that correspondent's device answers with a grant-only message (ADR 0021 section 2.5.1): a missing grant costs one intro write and one grant-only answer per correspondent device and heals itself, because the new device is an active device of an accepted correspondent. A late batch is accepted whenever it arrives.
- **What the user sees.** While the record exists and less than LV13 has passed since activation, the device shows, and the SDK reports, that write permissions are still arriving from the other device, with `received` of `expected`. After that time, and at any start of the app while the record exists, it says that some contacts' write permissions did not arrive and that Pigeon asks each of those contacts the first time the user writes to them. The user may dismiss the notice, which removes the record; nothing else depends on it.

### 9.12 Registry, network rule and values

**Strings for the registry.** The four strings of the linking are rows of the one registry table, [ADR 0001 section 2.3.1](0001-seed-and-identity-derivation.md#231-the-registry-of-every-pigeon-string-tag-a4): `pigeon.linking-bundle.v1` (the bundle, section 9.2), `pigeon.linking-fingerprint.v1` (the fingerprint of the code, section 9.3), `pigeon.linking-close.v1` (the close proof, section 9.5) and `pigeon.linking-confirm.v1` (the confirm of the temporary queue, section 9.5). The lines of `IDENTITY_KEY_SIGNING_DOMAINS`, the hash-prefix list and `DEVICE_AUTH_SIGNING_DOMAINS` in `crates/proto/src/signing_domains/registry.rs` are checked against that table by tests; no HKDF info is registered.

The four are prefix-free against each other and against every registered string (no registered string starts with `pigeon.l`; `pigeon.linking-close.v1` differs from `pigeon.linking-bundle.v1` at byte 15 and `pigeon.linking-confirm.v1` from `pigeon.linking-close.v1` at byte 16, counting from 0, and both from `pigeon.intro-read.v1` at byte 7), follow `pigeon.<purpose>.v<N>` and start with `p`.

**Network and address of the code (LV11, option (a)).** In v1 linking runs only through nodes of the **public network**: the new device publishes at a public node and writes that node's address; the existing device dials it in the public network, also when the account lists only private networks, under the address-hint rule of E2. The new device has no `pnet` key and no membership certificate, so a private network's gate would refuse it; private networks are reached through the client-endpoint hints of the provisioning (ADR 0026, not built yet), which carry no credential. The membership gate applies to node-to-node connections only (the client endpoint admits any `PeerId`, ADR 0026 §1.2, ADR 0018 §1 and O8), so a private-network node refuses linking requests in its handler (section 9.5). An existing device that cannot reach the public network says "this device cannot reach the node of the code".

**Values.** Status: *decided* = decided on the date given; *derived* = follows from a spec rule or an earlier decision.

| # | Value | Status |
|---|---|---|
| LV1 | Delivery grace after the 120 s invitation: **60 s** | decided 2026-10-25 |
| LV2 | Publish rate of temporary bundles per source prefix: **10 per hour, burst 5**; settings ranges 1 to 60 and 1 to 20 | decided 2026-10-25 |
| LV3 | Largest raw text-code input, checked first: **1 024 bytes** (the largest canonical code is 542 characters, 336 bytes of base32 plus `psw1`) | derived |
| LV4 | Linking nonce: **16 bytes** | derived |
| LV5 | Bundle: exactly **1 881 bytes**; publish request cap **1 905** | derived |
| LV6 | Node address in the code: **1 to 255 bytes**, binary multiaddr ending in `/p2p/<peer id>` | derived |
| LV7 | Live temporary bundles per node: `floor(linking reserve / 256 KiB)` (16 by default, 4 at the reserve floor) | derived (ADR 0021 Q10) |
| LV8 | Provisioning padding: **always the 256 KiB bucket** (exception to the first-message overflow rule) | decided 2026-10-25 |
| LV9 | Clock window for `created_at_ms`: `W` = **300 s** | derived (ADR 0021 Q2, ADR 0021 section 2.0) |
| LV10 | Pending-linking timeout on the existing device: **10 minutes** after the provisioning is sent | decided 2026-10-25 |
| LV11 | Network and address of the code: option (a), public network only | decided 2026-10-25 |
| LV12 | Wait of the new device for `DeviceList` v+1: **12 minutes** after accepting the provisioning, hard cap, suspend-counting monotonic clock; fetch every 10 s. The 2-minute margin over LV10 and the 10 s interval are proposed values: the spec has no client request timeout | decided 2026-10-28 (margin and interval proposed) |
| LV13 | Overflow delivery deadline on the existing device: **17 minutes** after the provisioning is sent (E9), on the suspend-counting monotonic clock; bundle fetch every 10 s. 17 = 3 + 12 + 2: N6 comes at most 180 s after E9, activation at most 12 minutes after N6, and the 2-minute margin lets the new device's bundle reach the nodes the existing device asks. The same bound counted from activation is the new device's display bound | derived from LV1 and LV12 (margin and interval proposed, as LV12; the D6 pacing and `PUT_RETRY_INTERVAL` are tied to the interval) |
| LV14 | Padding of a batch message: the first-message overflow rule (smallest bucket that holds the frame, never below 16 KiB) | derived |
| LV15 | `DeviceList` versions signed per own publication (`MAX_LISTING_ATTEMPTS`, `crates/crypto/src/identity_records/listing_grant.rs`, counted in the `ListingGrant` of the act): **3**, one value for A9, the recovery's listing and rounds, the reconcile and the revocations: the first list and at most two after a `STALE` that a verified served list confirms (ADR 0014 section 2.9); then the step ends (`StepFourError::VersionFloorNotReached`, `RecoveryError::VersionFloorNotReached`). | decided 2026-10-29 |

Not open (already decided): the 2-minute invitation (section 10), 2 live bundles per prefix per node (ADR 0021 Q10), the linking reserve (Q10), the intro limiter (Q1, Q7), the 30-second challenge lifetime (ADR 0021 section 2.0).

## 10. Devices: the user steps

- Each device has a `device_id`, a `registration_id`, a signed prekey, a Kyber prekey of ML-KEM-1024 (FIPS 203; PQXDH; key type `0x0A`) and one-time prekeys. All of it is published in the swarms of each network of the identity, under the swarm keys of ADR 0014 section 2.3 (not built yet; the work is planned for milestone M2.5b). **The one-time prekeys are the exception to replication (ADR 0014 section 2.6):** each is held by exactly one node, never replicated, and deleted when it is handed out; a device that publishes to several nodes publishes a different set to each, and draws every id at random. 1:1 sessions use the Triple Ratchet (Double Ratchet plus SPQR).
- Each device also has its own authentication key (libsignal `KeyPair`, XEdDSA signature), included in the `DeviceList`. It signs the device bundle and the session binding CB1 (ADR 0011 section 2.6.3); it is **not** the mailbox key, which is a separate random key per mailbox that appears in no record (ADR 0021 section 2.0, ADR 0021).
- **Linking a device** (no custom primitive: `XEdDSA`, SHA-256 and a libsignal session only; the construction is custom, section 9). Order, as decided on 2026-10-23: scan, check, confirm with the password or user presence, send, compare the account numbers, both confirm.
  1. The new device generates a temporary identity and its bundle, and shows a QR with {node address, temporary identifier, bundle fingerprint, nonce}. The temporary identity is classical only and lives for the minutes of the invitation; its identifier is the v1 hash of its identity key, in its own type that is never an `AccountId` (ADR 0001 section 2.1.1, ADR 0001 section 2.9.1). It expires after 2 minutes and is single-use. Single use means that the new device accepts one account's provisioning and then withdraws the code at the node, and that the existing device provisions a code at most once; fetching the bundle is not limited (section 9.5, section 9.6 E7, section 9.8 N7; the reason is section 2.9). The temporary device id is 1; the nonce is in the code and inside the encrypted provisioning only, never in the bundle. In v1 linking runs only through nodes of the public network (section 9.12, LV11); a node of a private network answers every linking request `DENIED` in its handler, with no state kept (the client endpoint of a private network has no gate that stops it, section 9.5 "Private-network nodes"). *Not built yet (ADR 0026):* the existing device will put into the provisioning the client-endpoint addresses of a few nodes of each of the account's private networks, so the new device can reach them; no network key or certificate is carried, because a client never holds them. **A text invitation code** with the same payload replaces the QR when there is no camera, or the camera is not allowed: it holds no secret, works once and for 2 minutes, and is withdrawn together with the QR. It is not the same protection as the QR, so both devices also show a **check code**: the first 10 bytes of the bundle fingerprint in Crockford base32 (16 characters in 4 groups of 4, 80 bits), with the same function and format as the account number and the username suffix (its 10-byte value, the first 10 bytes of the `AccountId`, is built, ADR 0030 section 1; its written form is not built yet). The new device computes it from its own bundle.
  2. The existing device scans the QR (or reads the pasted text code), downloads the bundle and checks that the fingerprint matches the one in the QR. It computes the check code **from the bundle it fetched and checked, never from the pasted text**, and refuses to continue if the temporary identifier in the code is not the v1 hash of the identity key of that bundle (ADR 0001 section 2.9.1); there is no continue-anyway action. It then asks **"Send your account to this device?"**, shows the check code and asks the user whether the new device shows the same code. That confirmation is required on the paste path and shown on the QR path. **Before anything is sent it requires the password or user presence**: the password is checked locally, cleared after use, and nothing is remembered; presence may replace the password only where the hardware key itself enforces it (ADR 0002 section 2.1.1), otherwise the password is asked; a wrong password or an unavailable key store sends nothing. The gate sits in the core/SDK operation that sends the provisioning, not only in the client UI: that operation takes the result of the password check or the presence confirmation, so no other front end (CLI, binding) can skip it. Only then it opens a standard libsignal session and sends the provisioning (seed and nonce) as a normal libsignal message. The seed is transferred because the identity and the history key (not built yet) are derived from it; the new device recovers the account state from the swarms.
  3. The new device shows the **account number** of the account whose provisioning it accepted, and the existing device shows the account number of its own account (section 9.3: the first 10 bytes of the `AccountId` in Crockford base32, 16 characters in 4 groups of 4, 80 bits; the function of the step-1 check code, applied to the account and not to the bundle; the `AccountId` commits to the ML-DSA-87 key, so the number covers it). This is the "account numbers" comparison of the order above; it is not the step-1 check code, which both devices derive from the bundle whatever was provisioned, and not the 60-digit safety number of a contact (section 10, Verification). The user confirms that the two account numbers match on both devices before activating the new one. The seed was already sent at step 2, so this comparison proves that the new device holds the right account; it is **not a take-back**. If the numbers differ, the new device is not activated and deletes everything it received, but the seed cannot be recalled: only a new account stops someone who has it (ADR 0001 section 2.5.2). The new device answers on the provisioning session with its permanent device key; the existing device lists that key in `DeviceList` v+1 only after both users confirmed (section 9.9).
  4. The new device publishes its prekeys and the existing one signs the `DeviceList` v+1. The node accepts a device's bundle only after a `DeviceList` that lists its authentication key is stored, so on the wire the existing device publishes the `DeviceList` v+1 first and the new device then publishes its bundle (ADR 0014 section 2.4, "Linking order"). The new device waits for a `DeviceList` that lists its key until 12 minutes after it accepted the provisioning (the existing device's 10 minutes plus 2 minutes for the publication to arrive), on a clock that counts suspended time; if none does, or one lists the key as revoked, it deletes everything it received and made, and the user starts a new linking (section 9.10, LV12). *Not built yet (section 9.11):* when the account holds more write grants than the provisioning holds (the provisioning always carries the existing device's own grants), the existing device sends the rest after step 4: it fetches the new device's bundle, verifies it under `DeviceList` v+1, starts an ordinary session from it and writes the grants, in one or more messages, into the new device's intro queue at the node that served that bundle, until 17 minutes after it sent the provisioning; it never writes them into a mailbox of the new device, so no node can tie that mailbox to the account. The new device reads its intro queues while it expects grants, counts what arrives from the existing device against the total the provisioning announced and says when grants are missing; it reaches each such contact through the first-message path, whose answer carries the grant (section 9.11).

  The text-code parser is one parser for both forms. It checks a fixed maximum size on the raw input before anything else (1 024 bytes, section 9.3), skips only space, tab, CR, LF and NBSP, accepts either case, refuses the Crockford look-alikes `I`, `L` and `O` instead of folding them, and accepts one canonical encoding only: a version prefix (`psw1`) and exact field lengths, checked on the decoded fields. A refusal never echoes the input. The existing device warns that a code someone sent must never be pasted.

  **The first history request of a new device (not built yet; built in milestone M2.10).** A new device, linked (steps 1 to 4) or recovered from the seed (ADR 0001 section 2.5.2), publishes the `DeviceList` that lists its key to the directory first. A node takes the new key from the holders of the `DeviceList` key ([ADR 0035 section 2.7.4](0035-history-synchronisation.md#274-the-devicelist-source-and-freshness)), up to one challenge lifetime later at a node that is not one of them (ADR 0035 R9); until then the node refuses the device, which retries. A list offered to a history node never adds a key, so a seed holder's new key is served only where the account's devices fetch their lists, and the own-device notice fires (ADR 0019 section 2.10, "Who a node serves").
- **After a link (decision of 2026-10-24):** the other devices of the account are notified that a device was linked. The linking screens say plainly that the seed is never to be given to anyone, and explain the consequence of linking: the new device receives the seed, which is the whole account, and only a new account takes that back (step 3). The check code stays optional on the QR path (step 2 shows it there and requires it only on the paste path); the user is not made to type or pick the whole code. How the notice reaches the other devices is decided by ADR 0027 (Accepted 2026-11-14), with no own-device sync and no new wire format: every device compares each verified `DeviceList` of its own account with the set of devices it has already seen, and a key added or a device revoked that no gated operation of this device made raises a persistent notice, as does the removal of this device. The notice is an event of the core/SDK, is shown again at every unlock until the user answers it, cannot be dismissed without an answer, and links to the seed-exposure guidance (ADR 0001, decision row "Seed exposure").
- **Revoking a device:** it requires the password or user presence before anything is signed (decision of 2026-10-23; the same rule as linking step 2, and like it enforced in the core/SDK operation that signs the `DeviceList`, not only in the client UI). Then a `DeviceList` v+1 is signed and propagated with priority (not built yet); after an unfinished linking or recovery listing the next own list is signed above the kept version and revokes the offered key (section 9.9, the A9 failure rule; LV15). A revocation whose target the served list already shows revoked signs only what section 9.9 ("The A9 failure rule") says it signs. **An own-device revocation rotates the mailbox write keys of the remaining devices (ADR 0021 section 2.6.1):** every remaining device, the one that signed the `DeviceList` included, always makes a new write key for each of its own mailboxes, registers version + 1 and sends the grant-only messages to its accepted correspondents, as when a contact is blocked, after a random delay or at its next app open, never before; the registration goes on a class U connection, never on one that carries `DeviceList` traffic and, when two nodes are reachable, to another node (ADR 0021 section 2.13.1), so the publish time does not link a mailbox to the account. The grant-only messages are class N like the `DeviceList` traffic, carry the clear sender header and leave with the registration, so the delay does not hide that link from a node that holds both (accepted until the adapted sealed sender is built: its design is planned for milestone M2.4 and its build for milestone M2.8, before Gate M2; ADR 0021 Q14). This does not remove the revoked device's reads of its own mailbox, and it keeps the write grants it received from contacts until each contact rotates (ADR 0021 section 2.0, "Mailbox key linkage"). A revoked key never becomes active again (ADR 0011 section 2.6): an unlocked revoked device that holds the seed would have to add a new key to the `DeviceList`, which the account's other devices are told about (the own-device change notice).

  **History after a revoke (decided on 2026-11-03; not built yet).** Revoking a device does not cut its access to the history: it keeps the seed, so it can still derive the history key (ADR 0019 section 2.3, rules 5 and 6). There are no history epoch keys and no automatic wipe: a seed holder can sign valid lists, so an automatic wipe order would let a thief destroy the owner's history (ADR 0027 section 2.4, "The removed device"). The remaining devices show a notice of the revoke, and the history on the nodes is deleted only after the user confirms it; nothing deletes it without that confirmation. A node serves, stores and deletes history only for a device that is active in the list it holds (ADR 0019 section 2.10, "Who a node serves"), so after the revoke an honest node that holds the revoking list refuses the revoked key; the revoking device offers that list to every holder of the account's history, and the daily client audit offers it again for 7 days (ADR 0035 section 2.7.4 item 6); the limits of that rule and what a dishonest revoked device keeps are in [threat model section 2.6, "History after a revoke"](../security/threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed).

  **A revocation that no node confirmed.** The revoking list is kept before it leaves (D14), so after the keep the key is revoked on this device whatever the answer. One fact decides, never the error variant: whether a keep of the call returned. (1) A request with no answer is followed by one fetch of the served list; when it shows the key revoked (a tombstone or a floor, ADR 0011 point 7.2) and holds every device and tombstone of the list this call signed, at or above the version this device signed, the revocation is done, and nothing is signed or sent again. (2) Otherwise the result says that the list is kept and that no node confirmed it, and the front end names the finishing operation. (3) The next list that a gated action of this device signs carries every tombstone of the kept list, in that one list: it is signed over the join of the kept, held and fetched lists, above `max(kept, held, fetched)` (section 9.9). (4) The finishing operation is reconcile behind the gate of this section: it refuses an unconfirmed, standby or removed device before any request, fetches the served list, refuses a device that this list puts on standby or removes before it signs, and, when the join differs from the served list, when an offered key is recorded (section 9.9), or when the kept list is newer than the served one or has its version and other bytes, signs the join with no change of its own above `max(kept, held, fetched)` and publishes it with the rounds of LV15; otherwise it signs nothing. Nothing is signed without the gate (section 2.8.4). The kept list itself, already signed, is sent again to each network that has not shown it, by the own-list check of that network and by no timer of its own (next paragraph). A holder that has not taken a list that revokes the key accepts the revoked device until (1), (3), (4) or that sending reaches a node; the user is told at the failure. A removed device does none of this for its own key (ADR 0027 §2.4): another device of the account revokes it, or, when none is active, a device recovered from the seed does.

  **A revocation in every network of the account.** A node of one network holds the list of that network alone, so a revocation reaches a network only by a connection there. The call asks every network of the account (the networks of its `IdentityDoc`, and the public one) once for the list it serves, in ascending order of the network id, signs one list above all of them, and sends it once to each network that answered. When no network answers, nothing is signed.

  - **Which networks these are.** Another device of the account may have joined one, so the newest `IdentityDoc` is read first, at a node of the public network, and verified under the own keys. A newer one that lists every kept network takes the place of the kept one, as it was served. When each copy lacks a network of the other, or the two have one version and other bytes, the revocation signs the next version with all of them, keeps it and publishes it; a device on standby only names them. An older one that names no network the kept one lacks, a damaged one and a foreign one change nothing, and no served document removes a network. The own-list check in the public network and the join of a network use the same rule; the check signs nothing. When only a signature joins the two, the check keeps its document and the networks that the served one adds enter the record below, when this device knows any revocation. They can enter again at a later check, until a join or a revocation signs the joined document. When no document is read, the revocation goes on in the networks known here and the result says that the networks of the account could not be checked. **Residual:** one public node that withholds the newer document hides its networks until the device asks another node. *Closes it:* milestone M2.6b, which reads own records from several nodes.
  - **The record.** `own.revocation_unreached.v1`, inside SQLCipher, holds the ids of the networks that have not shown the newest revocation: a format byte 1, a count of 1 to 65, and per network one length byte and the id, strictly ascending, with no byte after the last. Any other form is corruption and is never written over; every network then counts as waiting, so the own-list check still sends the list where it is missing. It is written in the transaction that commits the observed revocation, with every network of the account, so a stop after the keep loses none, and a device that learns the revocation of another device writes it as well. A network that a newer `IdentityDoc` adds enters in the transaction that keeps that document, when this device knows any revocation: also one that every network known before has shown, because nobody asked the new one. A network that this device joins itself enters at the join only while another one waits: the member file that the join makes says every known revocation. Nothing proves that the owner of the node added that file and not an older one, so the own-list check of the network decides.
  - **What takes a network out.** Its node took the list that this device keeps at that moment, or its node serves a list that verifies and holds every tombstone and the floor of that list and every revocation this device observed. Both are decided in the transaction that takes it out, so an answer to an older list takes out nothing. Time, a number of tries and an answer that does not verify take out nothing. A second revocation puts every network back.
  - **An older list in a network that does not wait.** The list of a network can go back: its owner added a member file from before the revocation, removed the account and added it again with an old file, or put back an old copy of the folder of the network. The own-list check sees it: a served list that verifies and does not say every revocation this device knows puts its network into the record, also when no network waits. That is the rule that ends the wait, read the other way, and one function holds it. The states of one network, as this device sees it:

    | State | Event | Next state | What is sent |
    |---|---|---|---|
    | does not wait | a revocation is observed; a newer `IdentityDoc` adds the network and a revocation is known; this device joins it while another network waits | waits | nothing at that moment |
    | does not wait | a check: the served list verifies and lacks a revocation that this device knows | waits | the kept list, once, when it has a revocation that the served one lacks |
    | does not wait | a check: the served list says every known revocation, does not verify, or the node holds none | does not wait | nothing |
    | waits | a check: the served list lacks a revocation of the kept one, does not verify, or the node holds none | waits, until the node took the list | the kept list, once |
    | waits | a check: the served list says every revocation of the kept one and lacks another one that this device knows | waits, for the password | nothing |
    | waits | the node took the list kept at that moment, or serves a list that says every known revocation | does not wait | nothing more |
    | either | this device learns that it was removed | the record is deleted, and no check puts a network back | nothing |

    A newer served list that lacks the revocation, and another list of the same version, are no exception: the node refuses the kept list with `STALE` or `CONFLICT`, and the network waits for the password. A node that takes the list and goes on serving the old one gets it once in each check. **Residual:** such a node learns that the asker is an active device of the account, because nobody else sends the kept list. The bound is one send for each check. *Closes it:* milestone M2.8 (the relay hop hides the address).
  - **When it is sent again.** At the own-list check of that network (ADR 0027, open point O1), over the same connection, when the list served lacks a tombstone or the node holds none. The bytes are those of the kept list. A device that was removed, that is on standby or whose listing is unconfirmed sends nothing, and a list with an unsettled offered key is not sent. A network whose use ended on this device (ADR 0021 section 2.6.2, "The end of the use of a network") keeps its place in the record: no inbox there runs the check, so only the gated reconcile over a connection of that network ends its wait, until the network is used again.
  - **When the password is needed.** The kept list has an unsettled offered key, it does not hold a revocation that this device learned, or the node refused it with `STALE` or `CONFLICT`: only the gated reconcile over a connection of that network ends the wait. The last reason is held in memory, so after a restart the network shows as waiting until its next check. A holder of the seed can sign a list with so many keys that it cannot be joined with the kept list (`MAX_DEVICE_ENTRIES`). When that list also revokes keys that the kept list does not hold, every network of the account stays named, also one whose node took the kept list, and no command of this device ends that. The record then names too many networks, never too few, and the remedy against a holder of the seed is a new account.
  - **This device revokes its own key.** It sends the list once in each network that answered, inside that call, and then nothing more; its record is deleted. The result names the networks not reached. Another device of the account learns the list and its own record does the rest. With no other active device, a device recovered from the seed can tell the public network only: it cannot prove the account in a private network yet (ADR 0039 section 3).
  - **What the user is told.** Read from the record, so also after a restart: the networks that do not know the revocation yet, and that the revoked device can still read there who is in the network, and contacts there can still send it messages. No text says that a device is removed everywhere while the record names a network. The wait has no end in time: a network whose nodes are down or refuse the list stays in the record and is shown. A node that says that it took the list and goes on serving an older one ends the wait only until the next check that asks it. A node that shows this device the new list and others the old one is not noticed.
- **Prekey refresh (decision of 2026-10-24):** a device rotates its signed and Kyber prekeys and refills its one-time prekeys when the app opens and then once every 24 hours while it stays open. Nothing runs while the app is closed, which may last for long periods. The rotation period and the grace period are 30 days each, and the refill sends one batch of the room under the cap of held keys at each of these times, with no threshold (ADR 0014 sections 2.6.1 and 8); the rows of the own static prekey pair are P1 to P5 of [Appendix A, "Transitions of the own static prekey pair"](#transitions-of-the-own-static-prekey-pair).
- **Verification:** libsignal `Fingerprint` (numeric + QR). A contact is pinned by its `AccountId`, which commits to both identity keys (ADR 0001 section 2.1.1, ADR 0001 section 2.9.1), and by its verified identity key set, which is never replaced (ADR 0012 PQ-13), so its identity cannot change silently. A record of the pinned `AccountId` cannot carry another PQ key: its keys would not hash to the account, and the verifier refuses it at the `AccountId` step, before any signature work (ADR 0011). The safety number's stable identifier of each side is its `AccountId` (ADR 0001 section 2.11.1), so the 60 digits cover the ML-DSA-87 key as well: a substituted PQ key shows as another number, at no cost to the user. They do not show a quantum attacker who impersonates a listed device, because the classical keys stay the same (ADR 0012 section 10.6, "Not given"). **Identity-change signal.** A record that names the pinned `AccountId`, carries the **pinned classical identity key**, carries another PQ key and has a valid `XEdDSA` signature under that classical key is proof that the pinned classical key signed conflicting PQ key material, that is, that this classical key is broken (a key leak or a quantum attacker), so every session it authenticated is suspect (ADR 0012 F5). The record stays refused; the contact is marked changed until the user reconfirms; sending to a verified contact so marked is blocked with a typed error, and an unverified one shows a warning, but only when the account was an accepted correspondent before the mark; nothing is re-pinned. **An account that was not accepted before the mark is not accepted while it is marked**, verified or not: the answer to its message request, a first send to it and an add of it as a contact, by card or by username, are refused with one typed error (`SdkError::ChangedIdentityNotAccepted`) before anything is sealed, and its request waits. The user compares the safety number, which can be read for an account that is not accepted yet, reconfirms it, and then does the same again (ADR 0021 section 2.5, "Who becomes an accepted correspondent"). The block stays, because an alert-only mode would keep a conversation open that a key known to be broken authenticates (decision of 2026-11-07). A new account of the same person is a new, unverified contact; a verified state never moves to it. The proof of a conflict rests on the classical signature alone: the ML-DSA signature of such a record is not checked, because its key is the one in question.

## 11. Decision rows

The decisions this ADR holds.

| Topic | Decision |
|---|---|
| Linking asks before it sends | After scanning (or pasting) and checking the bundle, the existing device asks "Send your account to this device?" and requires the password or user presence before step 2 sends the provisioning; presence replaces the password only where the hardware key enforces it, otherwise the password is asked. Order: scan, check, confirm, send, compare the account numbers, both confirm. Because the seed is already sent when the numbers are compared, the comparison proves the right account and is not a take-back (section 10, ADR 0001 section 2.5.2) |
| Revoking a device asks first | Revocation requires the password or user presence before the `DeviceList` v+1 is signed, with the same presence rule as linking (section 10) |
| Text invitation code and check code | A text code with the QR's payload may replace the QR when no camera is available: no secret, one use, 2 minutes, withdrawn with the QR. Both devices show a 16-character check code (first 10 bytes of the bundle fingerprint, Crockford base32, 80 bits), computed by the existing device from the bundle it fetched, never from the pasted text; the user confirms it before Send (required on the paste path, shown on the QR path). The parser has a fixed maximum size and one canonical encoding (section 10) |
| Revoked devices, linking notices and prekey refresh | (1) A revoked device keeps reading its own mailbox (ADR 0021 section 2.6.1): a mailbox key is random, per device, and held only by the device that reads (ADR 0021 section 2.0), so the other devices cannot name or remove the revoked device's mailbox, and a node-side means would break the unlinkability of mailboxes (ADR 0021 §1.1). A node still does not refuse a revoked device's reads. Every revocation of one of the account's own devices instead always rotates the mailbox write key of every remaining device (one registration per mailbox and one grant-only message per grantee, as when a contact is blocked), after a random delay or at the next app open, with the registration on a class U connection and, when two nodes are reachable, on another node than the account-named `DeviceList` traffic, so that the `DeviceList` publish time does not link the mailboxes to the account (section 10, ADR 0021 section 2.0). **Residual:** the grant-only messages are class N intro writes (never `Put`s, ADR 0021 section 2.16) with the clear sender header and leave with the registration, so a node that holds both pairs the mailbox with the account and device by timing whatever the delay; accepted until the adapted sealed sender is built (milestone M2.8, before Gate M2; see the row "Rotation after an own-device revoke" below). The revoked device keeps reading its own mailbox and keeps the write grants of contacts until each contact rotates; a stolen unlocked device that holds the seed is stopped only by a new account (ADR 0001 section 2.5.2). (2) After a link the other devices are notified, the screens state plainly that the seed is never to be given to anyone and explain the consequence of linking; the check code stays optional on the QR path, and the user is not made to type or pick the whole code (section 10, step 2). (3) The check of the prekeys runs when the app opens and then once every 24 hours while it stays open (section 10, ADR 0021 section 2.0); the app may stay closed for long periods, and nothing runs then |
| Rotation after an own-device revoke: delay, own-device grants, clear header, own-list re-check | (1) The delay before a remaining device rotates is a uniform draw over 1 h to 48 h per mailbox from the hedged generator, a validated client setting holding the pair of bounds (ADR 0021 section 2.6.1). (2) The remaining own devices get each new write key as a grant over the ordinary own-device session, written into the sibling's intro queue; a sibling that is `DENIED` asks through the owner's intro queue and gets the grant back through its own queue (ADR 0021 section 2.5.1, ADR 0021 section 2.6.1; a custom construction). (3) The link that the clear sender header of the grant-only messages gives a node between a new registration and the account is accepted until the adapted sealed sender is built (design in milestone M2.4, build in milestone M2.8, before Gate M2; the web client in M4), on the condition that the seam check of the sealed-sender work confirms that the header can be replaced without a wire rewrite; the sealed-sender work re-checks jitter on the grant fan-out. (4) While unlocked, a device re-checks its own `DeviceList` at a uniform random interval of 15 to 45 minutes per network, each check on its own short-lived class N connection to a randomly picked node; any other fetch of the own list resets the timer; it is a validated client setting with a fixed protocol floor of 5 minutes; nothing runs while locked, the fetch at unlock covers it (ADR 0027 O1) |
| Recovery refuses an `IdentityDoc` without a `DeviceList` and takes the device id from the join | F08 recovery refuses an account whose node serves its `IdentityDoc` but no `DeviceList` and the user tries another node; the device id is the lowest free id in the join of the lists fetched, never the id of an empty list (section 9.9, A9 applied to recovery; ADR 0001 section 2.5.2). Not decided here: how many nodes of the `DeviceList` swarm are asked, the quorum and the timeout |

## 12. Consequences

This section adds no rule and no claim; it points at the text that holds each one.

- What the design leaves open, with what is said about each: [section 4, residual risks](#4-residual-risks).
- What each actor learns: section 2.11. The threats and their answers: section 3.
- What other work depends on this design: section 2.13.
- The values and rules: sections 9 to 11 and Appendix A.

## Appendix A. Device and grant states

Every change of the state of a device or of a write grant is one row of the tables below. Code implements a row and nothing outside the tables; a change that needs a state or a transition the tables lack changes the tables first. The rows add no value and no rule: each names the section or ADR that decides it, and where a row and its anchor read differently the anchor holds and the row is corrected. Each rule lives in one function.

**States of a device.** The state of a device authentication key K of an account, as a device D that holds lists of that account sees it. The **held list** is the `DeviceList` D holds: for the own account, the list of the own records (section 9.10); for a contact, the joined list (ADR 0011 point 4). The account seal (ADR 0022, not built yet) ends every state of every device of the account and is not repeated here. The temporary identity of a linking (section 10 step 1) is never a device of the account.

| State | Meaning | Held in |
|---|---|---|
| `absent` | No verified `DeviceList` that D took or observed names K, or a floor dropped K (D22). | nothing |
| `waiting` | The permanent key of a new device, from its reply of kind `0x01` (section 9.9) until its activation; nothing is on disk except, after a refused activation, the files it could not remove, until the wipe clears them (R19). | the new device's memory |
| `offered` | K was listed by a `DeviceList` that A9 sent, and A9 ended without K listed (the A9 failure rule, section 9.9). | the offered-key set of the existing device's profile |
| `unconfirmed` | The own key K′ of a recovery profile, from its first publish request until a served list settles it; the profile does not open as a `DeviceIdentity` (section 9.9, recovery point 1). | the unconfirmed mark of the own records |
| `active` | K is the largest key of its id that is not revoked in the held list (ADR 0011 point 4) and, for the own account, the observed set does not hold K as revoked (ADR 0027 §2.1). | computed on every read |
| `standby` | K is not revoked and a larger key that is not revoked holds its id; it is valid for nothing (ADR 0011 point 4). | computed on every read |
| `pinned` | Contacts only: a live key of the joined list that the newest list omits or lists under another id; it holds no id (ADR 0011 points 3 and 5). | the contact record (store format 6) |
| `revoked` | A verified `DeviceList` of any version revoked K, by a tombstone or implied by a floor (K omitted, its `added_at` below the floor, ADR 0011 point 7.2); K is never valid again, under any id (ADR 0011 points 1 and 6.8). | the held list, the own observed set, the contact's revoked set, the node's join |
| `removed` | D's own key is revoked in its own observed set: D signs nothing and sends nothing for the account except the seal, and keeps its data (ADR 0027 §2.4). | the own observed set |

The observed set has two states only, `listed` and `revoked` (ADR 0027 §2.1). It never admits a key, so `active` and `standby` are always read from the held list.

The states are exclusive, with one sub-state: for D's own key, `removed` is `revoked` as D itself sees it (ADR 0027 §2.4). Every commit that revokes D's own key in its observed set, D14 when D removes itself and D15, is also the commit of D16, so D's own key is never `revoked` without being `removed`, and W1 draws nothing for it (W11). The one exception is the key K′ of a recovery profile (D11): that profile never opens as a `DeviceIdentity` and is removed once a verified served list shows K′ revoked.

**States of a write grant.** A **received grant** is the write key of another device's mailbox that D holds, named by (sender device address, network) (ADR 0021 section 2.5.1). An **own write key** is the key D grants, one per own mailbox, that is one per network (ADR 0021 section 2.1.1).

| State | Meaning | Held in |
|---|---|---|
| Received `none` | D holds no grant for the pair. | nothing |
| Received `held` | A grant parsed from one received message, kept for that receive only while its confirmation runs (a receive-side R3 for a correspondent, a served own list for a sibling, ADR 0021 section 2.5.1); never on disk. | memory |
| Received `kept` | Stored in SQLCipher at one registration version, under store rules 1 to 5 (ADR 0021 section 2.5.1). | the received-grant store |
| Received `superseded` | Kept, but a node holds a higher registration of that mailbox, so a `Put` signed with it is `DENIED` there; D learns it only from that answer (ADR 0021 section 2.6.1, "In flight"). | the received-grant store, unchanged |
| Received `dropped` | A received copy that failed a check: nothing is stored or logged, and the stored state of the pair does not change. | nothing |
| Received `deleted` | Removed, with every grant its sender key gave, in the transaction that commits a list that revokes that key (ADR 0011 point 6.5). | nothing |
| Own key `current` | The write key of the highest registration version a node accepted; its grants go out by the rules of ADR 0021 section 2.5.1. | the own mailboxes |
| Own key `pending` | A pending mark: the newly revoked keys and one deadline per mailbox, drawn uniform over 1 h to 48 h (Q12), stored with the time it was written (ADR 0021 section 2.6.1). | the rotation mark |
| Own key `rotating` | The deadline passed while the app was open: the round is sealed with the keys pending at its deadline, a new write key is made and registration version + 1 is signed and submitted (ADR 0021 section 2.6.1). | the rotation mark, the own mailboxes |
| Own key `retrying` | That registration was not accepted: no connection, no answer or any answer but an acceptance. It is sent again on the schedule of ADR 0021 section 2.3.1 with the newest version; only a `DENIED` makes a further version, at most one in each attempt (ADR 0021 §2.3 and §4, "Rotation race"). | as `rotating` |

No grant has a lifetime: the spec gives a write grant no expiry. What expires is an intro blob that carries one (30 days, ADR 0021 section 2.7.1); its grant then never arrives.

**Transitions of a device.**

| Row | From → to | Trigger | Checks, in order | Decided by |
|---|---|---|---|---|
| D1 | `absent` → `active` (own key, account creation) | the user creates the account | the first `DeviceList` lists this device's own key; the creation writes the baseline of the observed set | ADR 0011 section 2.6; F01 (`e2e/README.md`); ADR 0027 section 10 (intended changes); ADR 0027 §2.6 |
| D2 | `absent` → `waiting` (new device) | the user confirmed the account number on the new device, which sends the reply of kind `0x01` | the profile is made, the permanent key drawn (hedged), the mailboxes registered and R3 passed on the temporary session; the reply is sent once, by `Put` | section 9.9 ("When the new device sends it") |
| D3 | `waiting` → `active` (activation) | a verified `DeviceList` a node serves, above the versions of N2 and of R3, lists the permanent key as the active holder of an id | a fetch every 10 s on class N, before the 12-minute deadline (LV12, on a clock that counts suspend); full verification and the join rules; before anything is written the own records verify again as the very list the wait verified and observed; the profile, seed, keys, carried grants (G8), correspondents and fan-out records in one transaction | section 9.10 |
| D4 | `waiting` → `absent` (wipe) | LV12 passes, a verified higher list lists the key as revoked, the user cancels, the app restarts, or the caller drops the draft after a refused activation | everything received and made since N1 is wiped, and the files of an activation that did not finish at the paths it recorded (R19); a new invitation starts only when the user asks | section 9.10 ("The wipe") |
| D5 | `absent` → `active` (A9 on the existing device) | a reply of kind `0x01` passed A1 to A8 and both users confirmed | the lowest free id of the join; `DeviceList` v+1 signed behind the E8 gate and published first, no request after LV10; the A8 grants stored only after the publication succeeded (G8) | section 9.9 (A1 to A9) |
| D6 | `absent` → `offered` | A9 ends without K listed after at least one of its publish requests left the device | K is added in the keep compare-and-swap, before the first request leaves; one fact decides (the request flag), never the error variant | section 9.9 ("The A9 failure rule", "The record of K") |
| D7 | `offered` → `active` | A9 applied and the A8 grants stored | the entry of K is removed in the transaction that stores the grants | section 9.9 ("The record of K") |
| D8 | `offered` → `revoked` | the next `DeviceList` any gated action of this device signs | signed above `max(kept, held, fetched)` over their join, revoking K under the id the kept list gave it; the entry goes once a kept list revokes K | section 9.9 (the failure rule, points 1 and 2) |
| D9 | `absent` → `unconfirmed` | the first `DeviceList` publish request of a recovery left the device | the mark is set in the compare-and-swap of the first keep; before that request every failure removes the profile | section 9.9 (recovery point 1) |
| D10 | `unconfirmed` → `active` | a verified served list lists K′ as the active holder of its id (the read-back, or case 4 of the finishing) | the finishing takes the result of a password check or a presence confirmation; the mark is cleared; the kept version does not go down | section 9.9 (recovery point 2, case 4) |
| D11 | `unconfirmed` → `revoked` | a verified served list revokes K′ (case 1), or a gated finishing or give-up signs a list that revokes it (cases 2 and 3, point 3) | the profile is removed only after a verified served list shows K′ revoked | section 9.9 (recovery points 2 and 3) |
| D12 | `active` → `standby` | a list D takes gives K's id to a larger key that is not revoked (two devices linked concurrently under one id) | computed when the set is read; for the own key, the observation raises `ThisDeviceDisplaced` | ADR 0011 point 4; ADR 0027 §2.4 |
| D13 | `standby` → `active` | every larger key of the id is revoked | computed when the set is read | ADR 0011 point 4 |
| D14 | own `active` or `standby` → `revoked`, signed by D | the user revokes a device | the password-or-presence gate in the core/SDK operation; a standby device revokes only its own key; a removed device signs nothing; signed above `max(kept, held, fetched)`; the keep compare-and-swap commits in one transaction the observed revocation, the rotation mark (W1) and the delete of the key's sessions and grants (G11); after the keep, a request with no answer is settled by one fetch, and a list that no node confirmed is finished by the next gated list or by the gated reconcile (section 10, 'A revocation that no node confirmed') | section 10 ("Revoking a device"); ADR 0011 point 4; ADR 0027 section 10 (intended changes); ADR 0027 §2.3 and §2.8 point 1 |
| D15 | own `absent`, `active` or `standby` → `revoked`, learned by D | any verified own `DeviceList`, of any version, on any path: a served list, an attached list, a re-check; a list whose floor implies the revocation (K omitted, its `added_at` below the floor, ADR 0011 point 7.2) counts like one that carries the tombstone | the observation step (canonical decode, the stale rule, the signatures); a key the observed set lacks that arrives revoked enters `revoked` at once (`DeviceAddedAndRemoved`); on D's own key it is also D16; in its transaction the notice, the rotation mark (W1) and the delete of the key's sessions and grants (G11); from that commit nothing is sent to K and a message from K is refused | ADR 0011 point 6; ADR 0021 section 2.6.1 ("When the rotation runs"); ADR 0027 §2.2, §2.4 (`DeviceAddedAndRemoved`) and §2.8 |
| D16 | own key `active` or `standby` → `removed` | the commit of D14 or D15 that revokes D's own key: `ThisDeviceRemoved`, or a revocation of the own key that was this device's intended change | none; from that commit every send and every signature needs a send permit, which the removed state withholds; no rotation (W11), no wipe | ADR 0027 §2.4 and §2.8 point 4; ADR 0021 section 2.6.1 ("Rules of the pending mark") |
| D17 | sibling `absent` → `active` or `standby` (D adopts a served own list) | a list a node served on a learning exit: the re-check (ADR 0027 section 8, O1), the fetch of a send to a sibling, or the one receive-side fetch of a profile open, made when a sibling message names an id the held list gives no holder (after it, the message is opened once more) | in order: confirmed own records and no offered key; the own key not revoked in the observed set; the served list is a list of the own account (the held and the served list have one account id); the served version above the held one; the served floor at or above the held floor (ADR 0011 point 7.5); the held list joined with the served one under the floors (ADR 0011 point 7.3) is the served one (a join refused at the cap, ADR 0011 point 5, means the served list is no superset: it is not adopted, and its observation still commits); the served list lists the own key as the active holder of its listing id; both signatures; a compare-and-swap in the transaction of the observation; the `IdentityDoc` is not replaced. A key under an id that a larger key that is not revoked holds arrives `standby` (ADR 0011 point 4). Any other list teaches only through D15 | ADR 0011 point 4 ("An owner device adopts and never joins"); ADR 0027 §2.2 step 4 |
| D18 | contact `absent` → `active` or `standby` | the first verified list of a contact, or a newer one | a newer list is joined, never taken in place of the held one: `known ⊔ received` at the received version; a key under an id that a larger key that is not revoked holds arrives `standby` (ADR 0011 point 4) | ADR 0011 point 4 ("Contacts join and never replace") |
| D19 | contact `absent`, `active`, `standby` or `pinned` → `revoked` | any verified list of the contact that revokes K, by a tombstone or by its floor (K omitted, its `added_at` below the floor, ADR 0011 point 7.2): a newer list (the join), a list at or below the held version (the stale step), or the cap fallback | every answer of a fetch is passed on; a key the held list lacks arrives as a tombstone alone (the join per key, point 3; the new tombstones of a stale list while the held list has room under the cap, point 6.2); the stale step verifies signatures only when it finds a new tombstone; in the transaction that stores the list, K's sessions, its grants (G11) and its queued copies go, and one contact-device notice is raised; from that commit nothing is sent to K and a message labelled with K is refused | ADR 0011 points 3, 6.1 to 6.6 and 6.8 |
| D20 | contact `active` → `pinned`, and `pinned` → `active` | a reload whose newest list omits a joined active key, or lists it under another id; a newer list the join takes that lists the key live at or below the pinned id | a pin counts for the cap and the room; the stale step and the cap fallback never lift a pin | ADR 0011 points 3 and 5 |
| D21 | at a node: `absent` or listed → `revoked` | the first signed `DeviceList` that revokes K, by a tombstone or by its floor (ADR 0011 point 7.2), reaches the node, whatever its version and whatever it lists | from that commit the node takes no bundle or prekey batch from K, purges the intro queue of K's device and refuses its intro reads; it does not refuse K's mailbox reads | ADR 0011 section 2.6; ADR 0014 section 2.4; ADR 0014 section 2.6; ADR 0021 section 2.6.1 (the table, and "A node does not refuse a revoked device's reads") |
| D22 | `revoked` → `absent` (forgotten) | a commit that raises the held floor above K's `added_at` (a join, a stale step, a cap fallback, an adoption or a keep of a compacted list, ADR 0011 point 7); at a node, for a tombstone of the served list, the commit that accepts a list whose floor is above K's `added_at` (a lesson keeps it, ADR 0014 section 2.4) | in that commit K is dropped from the held list, the own observed set and the fixed anchor T, the contact's revoked set and pairs, the node's join and, at a node, K's floor rows; K is never active again except as a new listing with an `added_at` at or above the floor (ADR 0011 point 7.8) | ADR 0011 point 7.7; ADR 0014 section 2.10; ADR 0027 §2.10 |

Answering an own-device notice (`mine` or `not mine`) changes no state of any device: it is local, signs nothing and sends nothing (ADR 0027 §2.4).

**Transitions of a grant.**

| Row | From → to | Trigger | Checks, in order | Decided by |
|---|---|---|---|---|
| G1 | received `none` or `kept` → `kept` (a correspondent, send-ready) | a message that passed decrypt-then-bind on a `0x02` record carries a grant | the sender is another account; it is the active holder of its id in the held list; its verified `IdentityDoc` lists the network; D has a mailbox there; then G10 | ADR 0021 section 2.5.1 ("Rules for sending and accepting a grant", second bullet) |
| G2 | received `none` or `kept` → `held` (a correspondent, record `0x01`) | a message opened on a `0x01` record carries a grant | locally, in this order: another account; an accepted correspondent; its verified `IdentityDoc` lists the network; D has a mailbox there. A stranger's grant causes no fetch | ADR 0021 section 2.5.1 (second bullet) |
| G3 | received `held` → `kept` | the receive-side R3: one `DeviceList` fetch of the sender account on the directory connection of the inbox (class N), at most once per device address per profile open (a fetch that fails counts) | the served list confirmed the record by R3 (the byte became `0x02` in the transaction of the list update, and the joined list names the sender key as the active holder of its id); then G10. With the record already at `0x02` at its turn: no fetch and no try spent, the checks of G1 on the contact held now; then G10 | ADR 0021 section 2.5.1; ADR 0011 section 2.6.3 R3; ADR 0021 §2.13 |
| G4 | received `held` → `dropped` | any other end of G3: D has no directory connection, whatever the record is at; a check of G1 failed on a record at `0x02`; on a record at `0x01` the fetch of this address was already spent in this open, failed or did not confirm; no stored record | only what the answer taught is stored; nothing is logged | ADR 0021 section 2.5.1 |
| G5 | received `none` or `kept` → `held` (a sibling's own grant) | a message of an own device, on a bound record (`0x01` or `0x02`), carries a one-entry `0x0D` batch | the kind rule of the core inbox passed (on both receive paths); the entry names the sending device (the own `AccountId` and the hash of the bound sender key); the own `IdentityDoc` lists its network; D has a mailbox there | ADR 0021 section 2.5.1 ("Received grants are account-wide"); section 9.11 ("Kind") |
| G6 | received `held` → `kept` (a sibling's own grant) | a `DeviceList` a node served in this open was observed, or else the one learning fetch of the open was observed and verified | in the transaction that stores it, the sender key is the active holder of its id in the held own list and is not revoked in the observed set; then G10; no own-device record is promoted | ADR 0021 section 2.5.1; ADR 0011 point 4 |
| G7 | received `held` → `dropped` (a sibling's own grant) | no list was served after the one fetch, or the holder check of G6 fails | nothing is stored | ADR 0021 section 2.5.1 |
| G8 | received `none` → `kept` (the linking carriers) | the provisioning, on the new device at activation (D3); the A8 grants of the reply, on the existing device after A9 (D5) | new device: in the activation transaction, with the correspondents and the fan-out records; existing device: only after the publication of v+1 succeeded, in the transaction that removes K from the offered set (D7); then G10 | section 9.9 (A9); section 9.10; ADR 0021 section 2.5.1 (carrier 1) |
| G9 | received `none` or `kept` → `kept` (an overflow batch) | Not built yet: an own-device batch read from the intro queue after a linking | decrypt-then-bind: the own records verify, the attached list is observed, the sender key is the active holder of its id in the held own list and not revoked in the observed set, CB1 verifies; a strict parse; the grants of one batch and the count update in one transaction; then G10 | section 9.11 ("Acceptance", "Counting") |
| G10 | received `none` or `kept` → `kept` (the store) | G1, G3, G6, G8 or G9 reaches the store | rule 1, no grant held: stored; rule 2, another mailbox id: refused; rule 3, a lower version: ignored; rule 4, the same version: ignored with the same key, refused with another; rule 5, a higher version: replaces by compare-and-swap; a held record that is not exactly what the module writes is refused whole | ADR 0021 section 2.5.1 ("What the store enforces for a received grant") |
| G11 | received `kept` or `superseded` → `deleted` | a commit that revokes the sender key (D14, D15, D19), or the sweep of the keys the stored lists hold revoked: at the open for the own account, before the first use of a received grant of the account for a contact | in the transaction that stores the list; the one delete the store offers | ADR 0011 point 6.5; ADR 0021 section 2.5.1 ("No delete and no recovery in v1") |
| G12 | received `kept` → `superseded` | D's `Put` into the mailbox is answered `DENIED`, because a node holds a higher registration of it (the owner rotated, W8) | D cannot see the higher registration and learns it only from that answer; the stored grant is not changed; the message goes on as G13 says | ADR 0021 section 2.5.2; ADR 0021 section 2.6.1 ("In flight") |
| G13 | received `superseded` → `kept` at the higher version | the new grant arrives, in a message or a grant-only message (G1 to G6) | G10 rule 5; until then the message waits in the outbox, D reads its mailbox and retries, and with no new grant by its next read it writes through the intro path | ADR 0021 section 2.6.1 ("In flight"); ADR 0021 section 2.7.1 ("A contact that lost its grant") |
| G14 | received `superseded`, at a sibling: the fallback | Not built yet: a sibling's `Put` into the rotated mailbox is `DENIED` | it asks through the rotating device's intro queue and gets the grant back through its own | ADR 0021 section 2.6.1 ("Fallback"); deferred in v1: the deferral sentence is in ADR 0021 section 2.6.1 ("Fallback") |
| W1 | own key `current` → `pending` | a commit that newly revokes another own key in the observed set: the observation step (D15) or the keep compare-and-swap of a list D signed (D8, D14); a revocation a floor implies counts like a tombstone (ADR 0011 point 7.2) | in that transaction; D's own key is not revoked; only keys outside the rotated-for set count, so a replayed list or one whose revoked keys are all rotated for draws nothing (the comparison is on keys, never on versions); one deadline per mailbox from the hedged generator, uniform over the validated setting (Q12), by rejection sampling | ADR 0021 section 2.6.1 ("When the rotation runs", "Rules of the pending mark"); ADR 0027 §2.8 points 1, 2 and 4; ADR 0013 |
| W2 | own key `pending` → `pending` | a further revocation; a clock that reads earlier than the time the deadline was written | a revocation learned before the deadline joins the mark with no new draw, one learned after it starts a second round with its own draw; a clock set back clamps the deadline to now plus the maximum of the setting | ADR 0021 section 2.6.1 ("Rules of the pending mark") |
| W3 | own key `pending` → `rotating` | the app is open and the deadline has passed: at the open, or while it stays open | never before the deadline; D's own key is not revoked in the observed set; the round is sealed with the keys pending at its deadline | ADR 0021 section 2.6.1 ("When the rotation runs", first bullet) |
| W4 | own key `current` → `rotating` (blocking) | Not built yet: the user blocks a contact, a grantee leaked the key, or the user resets the mailbox | at once, with no delay | ADR 0021 section 2.6.1 (table, rows 1 and 2) |
| W5 | own key `rotating` → `current` at version + 1 | a node accepted registration version + 1 | a new write key; version + 1 signed once; submitted to the class U nodes of D on a class U connection that never fetched or published a `DeviceList`, through another node than the one that served the list when two are reachable; a restart resumes without signing a second version | ADR 0021 section 2.6.1; ADR 0021 section 2.3.1; ADR 0021 section 2.13.1; ADR 0021 §2.13 |
| W6 | own key `rotating` → `retrying` | the `Register` is not accepted: no connection, no answer, `QUOTA_EXCEEDED`, any other answer, or a second `DENIED` | `QUOTA_EXCEEDED`: sent again later with the newest version, so versions made meanwhile coalesce into one commit (the 60 s retry of ADR 0021 §4); no answer: the same signed bytes of that version again after 60 s (a newer local version made meanwhile is sent instead, signed once), the wait doubling up to 16 min (ADR 0021 §2.3); a further version only after a `DENIED`, at most one in each attempt | ADR 0021 section 2.3.1 (`QUOTA_EXCEEDED` on `Register`: "retry later, never rotate"); ADR 0021 §2.3 and §4 ("Rotation race") |
| W7 | own key `retrying` → `current` at version + 1 | a node accepted the version | as W5 | as W5 and W6 |
| W8 | the round of the own key (no further change of state) | a node accepted version + 1 | the keys of the round move to the rotated-for set; the fan-out records tell the devices, for the correspondents that ADR 0021 section 2.15 names: one grant-only message per active device of each, as its verified `DeviceList` stands then (never a revoked key), on a bound and send-ready session that meets the session floor (ADR 0012 section 10.5); who is still to be told was written in the transaction that made the new key, and is tried again after 60 s, the wait doubling up to 16 min, while the app stays open, and at the next open (ADR 0021 section 2.15) | ADR 0021 section 2.6.1 ("The mark is cleared when a node accepted version + 1"); ADR 0021 section 2.5.1 (way 2); ADR 0021 section 2.15 |
| W9 | own key, the sibling step (no change of state) | the fan-out, for the record of the own account, after version + 1 was accepted | to each sibling the verified own list lists as active: the one-entry `0x0D` batch the sealer builds from the own account and key, on an own-device session `0x02` started from the sibling's verified bundle that meets the session floor (ADR 0012 section 10.5), into the sibling's intro queue (`ReserveIntro`, `PutIntro`), never into its mailbox; at most one blob per sibling and network in each run; a sibling that no node took it for is asked for again on the schedule of ADR 0021 section 2.15 | ADR 0021 section 2.6.1 ("The account's own remaining devices", Q13); section 9.11 ("Kind") |
| W10 | own key `current`: a grant leaves (no change of state) | every message D seals on a session; a grant-only message at the acceptance of a correspondent, in the fan-out (ADR 0021 section 2.15), and in answer to an accepted correspondent's message from the intro queue | the peer is another account, refused before any request (no bundle fetched, no one-time prekey spent); the session is `0x02` (R4) and meets the session floor (ADR 0012 section 10.5); the recipient device is the active holder of its id in the peer's held list; the peer is an accepted correspondent; its verified `IdentityDoc` lists the network; D has a mailbox there; a refused grant-only message seals nothing | ADR 0021 section 2.5.1 (ways 1 and 2, first rule bullet); ADR 0011 section 2.6.3 R4; section 9.11 ("Kind", send side) |
| W11 | own key of a removed device (no change of state) | any trigger of W1, W3 or W4 | a device in `removed` draws no mark, rotates nothing and sends nothing (D16) | ADR 0021 section 2.6.1 ("Rules of the pending mark"); ADR 0027 §2.8 point 4 |

### Transitions of the own static prekey pair

The own signed and Kyber prekey pair is `single` (the current pair only) or `retired` (a retired pair is held beside the current one), and a retired pair is unstamped or stamped. R is 30 days and G is 30 days (section 10, "Prekey refresh"; ADR 0014 §2.6.1). Rows P1 to P4 run in the static step of the receiver, at an open and then once every 24 hours while the receiver runs, after both reads were tried or, when no round ended for one hour, before the reads of a call, and in both cases before the one-time refill, on the class N connection of the intro node of that network and never at another node; row P5 needs no node: it is checked in the receive rounds and when an inbox is opened, also with no directory connection and on a removed device; in one round the order is P5, P1, then P2 to P4; a step before the reads comes before the P5 of its round. A clock that gives no time, is earlier than the time it is compared with (for less than G, in P1 and P4), or makes a sum overflow gives no P1, P4 or P5.

| Row | From → to | Trigger | Checks, in order | Decided by |
|---|---|---|---|---|
| P1 | `single` → `retired`, unstamped | the static step, no retired pair held | the publication is `Published` (not `Fresh` or `Interrupted`); the own key is not removed (D16); the current signed prekey is at least R old (or its creation time was later than the clock for G, ADR 0014 section 2.6.1); the signed counter has a successor; then the seed is opened, the pair rotated, the bundle signed at the counter + 1, and the sealed set (compare-and-swap), the record `prekeys.rotation.v1` and the raised counter written in one transaction before any request leaves | ADR 0014 §2.6.1 |
| P2 | `retired` → `retired` (no change) | each step while a retired pair is held | the record is read strictly with no seed opened (a retired pair with no record, or a record of any other shape, sends and writes nothing); the kept bytes go unchanged to the intro node of the step; an answer that does not confirm (a refusal, `STALE`, a timeout, an answer that does not parse, another version) changes nothing and signs nothing | ADR 0014 §2.6.1 |
| P3 | `retired`, unstamped → stamped | the first `PublishBundle` answer on that connection whose version is the kept bundle's | the pair is stamped with the wall clock of that answer; a later confirmation never moves the stamp | ADR 0014 §2.6.1 |
| P4 | `retired`, unstamped → stamped (silent bound) | a step at or after the rotation time + 30 days (or with a rotation time that was later than the clock for G) that sent the kept bytes and got no confirmation; or, on a removed device, the first look of the late rule after the removal | the pair is stamped with the time of that step; a step that was cut while the kept bytes were on their way counts as one that timed out and is settled in the next round that hands out no message; a step that sent nothing, or whose connection could not be opened, (a dial that ends with no answer counts as sent) stamps nothing, so a pair whose new bundle reached no node has no time limit until a step has a connection | ADR 0014 §2.6.1 |
| P5 | `retired`, stamped → `single` | every own network was read to the end by a round that began at or after the stamp + G; or, from the stamp + G + 30 days, an attempt (the start of the messenger, the opening of an inbox or a receive round) that comes 24 hours or more after the first one that found the pair late | the pair and its seen base keys are wiped in one transaction before P1 and before any send of the round; the record is not sent again; P1 may follow in the same round, so rotations are at least G apart | ADR 0014 §2.6.1 |

### Known gaps and copies

The map of the code (which function holds which row) is not copied into this appendix: the rows above state the rules, and the code is the map. The rows that are not built yet say what is open; the rows with one implementation name it:

- **D9 to D11**: one implementation; `decide` reads "own key revoked" from the served list (`Standing::Revoked`), not from the observed set: it is not a call of `ObservedSet::is_revoked` (W11) and must not become a second check of the same kind.
- **D12 and D13, G12 and G13**: one implementation each. D12 and D13 are read by `Profile::own_key_standing` (`crates/sdk/src/profile/devices/own_standing.rs`), which asks D16 first (`Profile::own_device_is_removed`) and reads `active` or `standby` from the join with `DeviceSet::status`. G12 and G13 are the `DENIED` to intro-queue path of ADR 0021 section 2.6.1 ("In flight"), which the route and the fan-out both call.
- **G9**: not built yet: the acceptance of an overflow batch and its delivery.
- **G14**: not built yet: the fallback of a sibling.
- **W4**: not built yet: the rotation on a block.
- **W11**: one implementation: `ObservedSet::is_revoked` (`crates/crypto/src/identity_records/device_list/observation/observed_set.rs`), the one predicate of "this key is revoked in the observed set". The own-key checks of W1, W3 and D16 and the revoked checks of D14, D15 and D17 are calls of it.
- **E7a and N9** (sections 9.6 and 9.8, trailer of client-endpoint hints): not built yet.
