<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0027 — The own-device notice: a change of the account's `DeviceList` that this device did not make

- Status: **Proposed** (card PS-798, owner security-lead, reviewer technical-director). Custom construction: **no**.
  The design adds no wire format, no signed or hashed input and no cryptographic step: it is a local state machine
  over `DeviceList`s that are already verified by the rules of ADR 0011 §2.6 and ADR 0014 §2.4. Its store records and
  the paths that feed it are security-relevant, so their code is reviewed by the security lead (section 7).
- Closes: the open sentence of spec §3.2, "After a link": "How the notice reaches the other devices is not yet designed
  (own-device sync is Phase 2, §8); it needs a design before the linking cards that send it."
- Reason (rule 1): user decision 2026-10-30 (SL-ASK-1030 Q4, option A).
- Coordinates with: card PS-797 (in flight: ADR 0021 §2.6 amendment, every own-device revoke rotates the mailbox write
  keys of every remaining device). Cited by card only; this ADR does not depend on its final wording (section 2.8).
- Date: 2026-10-30

## 1. Context

Every device of an account holds the seed, and the seed gives the identity key, which is the only authority over the
account's `DeviceList` (spec §3.1; ADR 0014 §2.4, "What authorization does not give"). Whoever holds the seed can list
a device key of their own, revoke the owner's devices and read the whole history, with no visible change of identity
for contacts (threat model §2.6). Phishing a user into linking an attacker's device, or into handing over the seed, is
a known takeover path (threat model §2.10). Nothing in the design prevents a seed holder from changing the list. What
the design can do is make sure the owner's own devices **notice** every change they did not make, and tell the user
what it means: if they did not do it, someone else holds the seed, and only a new account stops them (spec §3.5; the
seed-exposure guidance screen SE-01 of card PS-230, spec §1 row "Seed exposure: a guidance screen, not a migration").

Facts this design starts from:

1. **The `DeviceList` names no signer.** Its signed layout is `domain || account_id || version || count || entries`
   (ADR 0011 §2.6 table). It is signed with the identity key, which every device shares. No field says which device
   signed it, and a field added there would be signed by the same shared key, so any seed holder could write any value
   into it.
2. **A device re-signs changes it did not make.** The reconcile operation (`DeviceIdentity::reconcile_device_list`,
   card PS-593; ADR 0014 §5 F6) joins every received list with the served one and the kept one and publishes the
   join as v+1. The linking step A9 and the recovery sign the join of the fetched list and their own entry (ADR 0025
   §2.8.4). So "this device signed the list" does not mean "this device made the change".
3. **A list keeps every key it ever listed.** Each entry is a key with its device id and the flag listed or revoked,
   and a revoked key stays in the list for good, up to 1 024 entries over the account's life (ADR 0011 §2.6, "Caps"
   and point 5). A device that was offline across many versions therefore sees, in the newest list, every key that
   was added or revoked in between, including a key that was added and later revoked.
4. **Lists reach a device on many paths**: a fetch, the answers of a publication (`STALE` with `current`), reconcile,
   the linking and recovery fetches, and a list below the held version, whose revocations are still learned (ADR 0011
   §2.6 point 6).
5. **Own-device sync does not exist in v1** (Phase 2, spec §8). A notice cannot depend on a message from the device
   that made the change; an attacker would never send it anyway.

## 2. Decision

### 2.1 What is compared: the observed set

Each device profile keeps, in its SQLCipher database, the **observed set** of its own account: for every device
authentication key that any verified `DeviceList` of the account has ever shown to this device, the key, the smallest
device id any such list gave it and one state, `listed` or `revoked`. A key's state only moves from absent to listed,
from absent to revoked, or from listed to revoked (revoked wins, as in the merge of ADR 0011 §2.6 point 3). **Below
the 1 024-entry cap** the set is a join-semilattice and its updates commute: the order in which lists arrive changes
neither the end state nor the set of keys that raised a notice. **At the cap** this no longer holds: which keys the set
holds depends on the order in which they arrived. What still holds in every order is weaker and is what section 2.6
guarantees: a revocation of a held key is always applied and raised, and every key the set cannot hold is covered by
the single `ObservationFull` record.

The observed set is the "last list this device holds" of the card, generalised to the join of everything seen. It is
**used for notices only**. It never feeds a signature, an authorisation, a session or a `DeviceList` this device
publishes; those keep using the held `VerifiedDeviceList` and `Profile::next_list_base` exactly as today. Because it
never authorises anything, the observed set may hold what the held list refuses to take, for example the addition of
an equal-version fork, without becoming a way to revive a key or list one.

The observed set has at most 1 024 entries, the lifetime cap of the `DeviceList` (ADR 0011 §2.6, "Caps"); section 2.6
says what happens at the cap. No new value is introduced.

### 2.2 When the comparison runs: one observation step for every path

Every verified `DeviceList` of the own account that reaches the device, on any path of point 4 above, passes through
one function, the **observation step**, before or in the same SQLCipher transaction as any update of the held list.
There is no second writer of the observed set except the keep of section 2.3. The step, in order:

1. **Bounds and form first.** The list already passed the size cap of 64 KiB and the canonical decode (key forms,
   account, strictly ascending keys) of ADR 0011 §2.6 and the format ratchet of ADR 0014 §2.9. A list that fails any
   of them teaches nothing.
2. **Cheap evidence test, before any signature.** The **evidence** of a list is the set of its entries that would
   change the observed set: a key the set lacks (listed or revoked), or a key the set holds as listed that the list
   marks revoked. Device-id differences alone are not evidence. If the evidence is empty, the step ends and **no
   signature is verified**: a replay, an identical copy, an older list already learned and a list this device signed
   itself all cost a decode and map lookups. At the cap, the evidence also excludes keys the set cannot hold when the
   list's version is not above the version stored in the `ObservationFull` record (section 2.6), so a replay of such a
   list is free too. The test is a `pigeon-crypto` helper next to `DeviceSet`, sharing its lookups with the stale
   step's `new_tombstones` (`identity_records/device_list/learn.rs`), so nodes, contacts and the own device run one
   code for "what in this list is new".
3. **Signatures.** Otherwise both signatures are verified under the account keys (the seed's `AccountKeys` or the
   verified `IdentityDoc`, ADR 0011 §2.6 "Which keys verify"), `XEdDSA` first and ML-DSA-65 only if it passed, for any
   version, the stale and the equal-version-fork cases included. If the list already went through `verify` or the
   stale step on the same path, their result is reused and nothing is verified twice. A failure teaches nothing.
4. **Classify and commit.** Each evidence entry is classified (section 2.4), the observed set is joined with the list,
   and the resulting notices are written, in the same transaction as the update of the held list that the same list
   causes (when it causes one). Events are emitted only after the commit (section 2.5).

Paths that must call the step: the fetch at every connect of spec §4.7 step 1 and at every unlock; every answer of a
fetch that asks several nodes (each answer separately, ADR 0011 §2.6 point 6.1); the `current` of a `STALE`; every
list passed to or fetched by reconcile, **before** reconcile signs; the linking fetches (R3 of ADR 0025 §2.8.1, the
wait of §2.8.5) and the recovery fetches; and any later path that receives an own-account list (a relay, a bridge, a
contact who hands one back).

**A path that skips the step does not compile.** The observation step's pure part is a `pigeon-crypto` function that
returns an `ObservedTransition` (the new observed set, the notices to write, the keys newly revoked); the type has
private fields and no other constructor. Every `pigeon-store` function that writes the own account's held list, the
observed set or the notices takes an `ObservedTransition`, never a bare list or set (`pigeon-store` depends on
`pigeon-crypto`, ADR 0004, so the type crosses no forbidden edge). A trybuild compile-fail test proves that building an
`ObservedTransition` outside `pigeon-crypto`, or calling those writers with a `VerifiedDeviceList`, does not compile
(card C2).

### 2.3 "Signed by this device": the intended change of a gated operation

There is no signer field and none is added (alternative 5.1). A change counts as **made by this device** when, and
only when, it is the intended change of an operation the user performed on this device behind the gate of spec §3.2
(password or user presence, enforced in the core/SDK operation):

| Operation (where it is fixed) | Intended change |
|---|---|
| Account creation, first `DeviceList` (spec §3.5, F01) | this device's own key, listed |
| Linking step A9 on the existing device (ADR 0025 §2.8.4) | the permanent key of the reply, listed |
| Activation of the new device (ADR 0025 §2.8.5; it keeps no list, so this is the exempt change of its observation of the activation list, section 2.6) | the new device's own permanent key, listed |
| The failure rule after an A9 that did not settle (ADR 0025 §2.8.4, amendment PS-714) | the offered key K, revoked |
| Revoking a device (spec §3.2) | each key the user chose, revoked |
| A standby device revoking its own key (ADR 0011 §2.6 point 4) | this device's own key, revoked |
| Recovery from the seed, its listing and its finish or give-up (ADR 0025 §2.8.4, amendment PS-727) | the profile's own key K′, listed or revoked as that operation decides |
| Reconcile (card PS-593) | **nothing** |

The intended changes of one operation combine: a list that one gated action signs carries the union of every row that
applies, for example a revocation the user chose together with the failure-rule tombstone of an offered key K, or a
new linking together with that tombstone. The exempt change is that union, and nothing else.

The operation passes its intended change to the **keep** (`keep_published_records`, the compare-and-swap that stores
the signed bytes before the first request leaves, card PS-478). In that same compare-and-swap the observed set is
joined with the kept list through the same `pigeon-crypto` observation function (so the keep also yields an
`ObservedTransition`, section 2.2), the intended change is exempt from notices, and the keys the kept list newly
revokes start the write-key rotation of card PS-797 (section 2.8). Any other difference between the kept list
and the observed set, for example a change that reconcile took from a received list that skipped the observation step,
is classified and raises a notice like any received evidence: an error on the outbound side yields a notice too many,
never a silent change.

Recording at the keep, before the request leaves, makes the rule hold whatever happens to the publication: when a
node later serves this device's own list, or a sibling merges it into a later version, its changes are already in the
observed set and are no evidence. A crash before the keep sent nothing; a crash after it left the observed set
updated together with the kept bytes.

### 2.4 The notices

A notice is a record in the profile's SQLCipher database. Kinds, decided by the observation step from each evidence
entry (own key = this device's device authentication key):

| Kind | Raised when | Meaning shown to the user (wording belongs to the UX card) |
|---|---|---|
| `DeviceAdded` | a key the observed set lacks arrives listed, and it is not this device's own intended change | a device was added to the account |
| `DeviceAddedAndRemoved` | a key the observed set lacks arrives revoked | a device was added and removed while this device did not see it |
| `SiblingRemoved` | a key other than the own key moves from listed to revoked | another device of the account was removed |
| `ThisDeviceRemoved` | the own key moves to revoked, and that is not this device's own intended change | this device was removed from the account |
| `ThisDeviceDisplaced` | a key that is not revoked arrives under the own key's device id and is larger in byte order, so this device becomes a standby key (ADR 0011 §2.6 point 4) at whoever holds that list | another device took this device's place |
| `ObservationFull` | the observed set is at its 1 024-entry cap and a list whose version is above the one this record stores carries a key the set cannot hold (section 2.6) | more changes than can be listed |

`ThisDeviceDisplaced` is raised together with the `DeviceAdded` of the same key. Every kind except `ObservationFull`
names the key: its device id and a short fingerprint computed only from the validated canonical device key (ADR 0001
§2.9). A record holds: a local notice id, a **change id** shared by every notice of one commit, the kind, the key and
its device id, the version of the list that carried it, the local time it was raised (display only, never used for a
decision) and an answer state (`pending`, `mine`, `not mine`). There is at most **one** `ObservationFull` record: it
stores the highest list version that raised it, and a list with a higher version and a key the set cannot hold sets it
back to `pending` with that version and a new change id instead of adding a record. Every field is decoded strictly on
read (one byte value per kind and per state); a record that fails is local corruption and is reported as for an own record that does not
verify (`SdkError::OwnRecordInvalid`), never skipped.

**Bound.** Each key can cause at most two notices (its addition and its removal) plus the own-key kinds, the
observed set holds at most 1 024 keys, and `ObservationFull` is one record, so the store is bounded without a new
value. A notice is never deleted by the
code; answered notices stay as the history that Security and recovery may show.

**Not silently dismissable.** A pending notice has no expiry, no timeout, no swipe-away and no "dismiss" or "dismiss
all" operation. It leaves the pending state only through one explicit answer for one change id, `mine` ("I did this
on another of my devices") or `not mine`. `not mine` opens the seed-exposure guidance SE-01 (new account, spec §3.5).
The text of every notice says, as the seal notice does (ADR 0022 §2.6), that **if the user did not make this change,
someone else holds the recovery seed**, and it links to SE-01 whatever the answer. The answer is local: it is never
sent, and it changes nothing in the account (no signature, no revocation, no network request).

**Shown at the next unlock.** At every unlock, before the main view and before any network request, the SDK reports
every pending notice from the store (no network needed, so a notice raised just before a crash or a lock is shown),
and then runs the fetch of section 2.2, which may raise more.

**The removed device.** From the commit of `ThisDeviceRemoved`, or of a revocation of its own key that was its own
intended change, the device is in the **removed** state, whatever the answer: it signs nothing with its device key and
sends nothing for the account, except what ADR 0022 §2.4 allows a revoked holder of the seed (the account seal). CB1
rule I2 already refuses a session start from a standby or revoked device and contacts refuse its other messages (ADR
0011 §2.6, CB1 and point 6.5); this ADR extends the refusal to every send, so nothing leaves for nobody. It does **not**
wipe its data by itself: an automatic wipe would give every seed thief a remote wipe of the owner's history and
evidence (alternative 5.5). It offers the guidance SE-01, deleting this device's profile, and linking again from a
remaining device (a normal linking with a new key; a revoked key is never valid again, ADR 0011 §2.6 point 1). The
same holds for `ThisDeviceDisplaced` while the displacing key is not revoked, where the existing standby path applies
(the device revokes its own key behind the gate and links again).

### 2.5 Where the code lives, and the event every front end gets

**Layering (ADR 0004).** `pigeon-store` depends on `pigeon-crypto`, `pigeon-proto` and `pigeon-platform`, never on
`pigeon-core`, so every type the store persists or takes lives in `pigeon-crypto`, next to `DeviceSet` and the stale
step (`identity_records::device_list`):

- the observed set and its canonical encoding;
- the notice kind enum (`OwnDeviceNoticeKind`, the six kinds of 2.4) and the answer state, each with its one-byte
  encoding and strict decoding;
- the evidence test of 2.2 step 2, sharing its lookups with `new_tombstones`;
- the pure observation function (no I/O): it takes the observed set, a list whose signatures are verified, the own key
  and the exempt change, and returns the `ObservedTransition` of 2.2.

`pigeon-store` persists the observed set and the notice records and takes an `ObservedTransition` in every writer.
`pigeon-core` has no part in it; the SDK runs the step on every path, verifies signatures through the existing
`VerifiedDeviceList` calls, commits through the store, and then:

- emits `OwnDeviceListNotice { change_id, notices }` on its event stream after each commit that raised notices;
- emits `PendingOwnDeviceListNotices { notices }` at every unlock while any notice is pending;
- offers `pending_own_device_list_notices()` (a query) and `answer_own_device_list_change(change_id, answer)` (the only
  way out of `pending`; `answer` is `Mine` or `NotMine`).

No configuration turns the events off. The CLI prints every pending notice at unlock and before the output of every
command until it is answered, and has a command to answer one change. The Node.js binding exposes the same events and
calls, so a bot receives them; whether a bot answers programmatically is its operator's choice. The UI screen comes
after the design of the ux-designer (spec §6; `.studio/guides/design-before-code.md`; a sensitive screen, reviewed by
the security lead).

### 2.6 Bootstrap, catch-up and stale state

- **Account creation.** The first list is kept with the own key as its intended change; the observed set starts as
  that list, with no notice.
- **A newly linked device.** Its observed set starts as the `DeviceList` carried in the provisioning frame (ADR 0025
  §2.8.2, verified at N2), which came over the session with the device whose check code the user confirmed. The
  activation list of ADR 0025 §2.8.5 is then observed with the new device's own key as the exempt change, so a change
  made by anyone else between the provisioning and the activation raises a notice on the new device too. Nothing is
  written before activation (ADR 0025 §2.8.5), so the observed set and its notices are written at activation.
- **Recovery from the seed.** There is no earlier knowledge: the observed set starts as the first verified list the
  recovery fetches, joined with the recovery's own listing, and raises no notice (residual R3). The device list
  screen shows that set, as it shows the current set at any time.
- **A device that was offline across many versions.** One fetch of the newest list brings every key added or revoked
  in between (fact 3), so the step raises every notice it missed in one change, `DeviceAddedAndRemoved` included. No
  intermediate list is needed and none is stored by nodes.
- **Rollback and replay of an older list.** The observed set only grows. An older list can only bring a revocation or
  a key the set lacks, which is real evidence signed with the account's key and is raised once; a list already
  learned is no evidence and costs no signature. The held list keeps its own rules (ADR 0011 §2.6 points 4 and 6).
- **Equal-version forks and lists refused as `CONFLICT`.** Their evidence is verified and observed like any other
  (section 2.2 step 3), including additions that the held list does not take: contacts that joined such a list encrypt
  to its keys, so the owner must hear of them.
- **A local database restored to an older copy.** That needs the database key (threat model §2.2). The observed set
  goes back with it, so the next fetch raises the changes again: notices too many, never too few.
- **At the cap.** When the observed set holds 1 024 keys, a revocation of a held key is still applied and raised; a
  key it cannot hold is not stored and is covered by the single `ObservationFull` record (2.4). **Dedupe per list
  version:** a key the set cannot hold is evidence only in a list whose version is above the version that record
  stores. Such a list costs one dual verification and sets the record back to `pending` at its version; a replay of
  it, or of any list at or below that version whose only news is keys the set cannot hold, is no evidence, costs no
  signature and raises nothing. A seed holder who mints ever higher versions makes the device verify one list per
  fetch it makes, bounded like the stale residual of ADR 0011 §2.6 point 6.7, and adds no record. Which keys the set
  holds at the cap depends on arrival order (2.1); every order applies and raises each revocation of a held key and
  raises `ObservationFull`. That state needs a seed holder who listed over a thousand keys, and the notice says the
  seed is exposed like every other.

### 2.7 Timing

A notice exists from the commit of the first verified list carrying the evidence to reach this device, whatever its
version and in whatever order the lists arrive (the client form of "refused throughout", ADR 0011 §2.6 point 6.8). It
lasts until the user answers it. No device can notice a list it was never given: the window between a change and its
notice is the time until the device next connects, unlocks, re-checks (O1, decided) or receives the list on another path (residual R2).

### 2.8 Interaction with card PS-797 (write-key rotation on revoke)

Card PS-797 (in flight, ADR 0021 §2.6 amendment) makes every remaining device rotate the write keys of its own
mailboxes after an own-device revoke, after a random delay or at the next app open, on the separate connections of ADR
0021 §2.13. The binding points for this ADR, whatever the final wording of PS-797:

1. **Two triggers, one rule.** The rotation starts in the transaction of every commit that newly revokes another key
   in the observed set, through either writer: (a) the observation step, for a revocation learned from a received
   list, and (b) the keep compare-and-swap of 2.3, for a revocation this device signs itself (a revoke the user chose,
   the failure-rule tombstone of an offered key). Without (b) the signing device would
   never rotate, because its own revocation reaches the observed set at the keep and is no evidence when its list
   comes back. Both writers take the keys newly revoked from the `ObservedTransition` (2.2), so a crash cannot leave
   a revocation recorded without its rotation start, or the other way round.
2. **Idempotent, once per commit.** Each such commit writes or joins PS-797's pending mark once, with exactly the keys
   it newly revoked that the device has not already rotated for (PS-797 persists the rotated-for keys; a revocation
   learned before its deadline joins it and draws no new delay). A commit that revokes nothing new, a replay, and
   the received copy of a list this device already kept start nothing. A revocation of the own key draws no mark
   (point 4).
3. The rotation is **never gated by the notice or its answer**. A pending, unread or ignored notice does not delay it.
4. A device whose own key is revoked (the removed state) does not rotate: it is not a remaining device.
5. The notice and its answer cause no network traffic, so they add nothing a node could use to tie the rotation to the
   `DeviceList` publication.

### 2.9 What this ADR does not change

No wire format, no signing domain, no node rule, no flow of spec §7.2, and no value. The held list, the merge, the
stale step and reconcile keep their rules. The linking and recovery operations only pass their intended change to the
keep they already perform.

## 3. Threats and how the design meets them

| # | Threat | Answer |
|---|---|---|
| T1 | A seed holder links a device of their own, through any device or none | Every owner device that next sees a list with that key raises `DeviceAdded` (2.4), on any path (2.2) |
| T2 | A seed holder revokes some or all of the owner's devices | `SiblingRemoved` on the others, `ThisDeviceRemoved` on each revoked one, from the local held list, without needing a remaining device; the removed device keeps its data and offers SE-01 (2.4) |
| T3 | A seed holder adds and later revokes a key to hide it | The list keeps the revoked entry for good; `DeviceAddedAndRemoved` (2.4, 2.6) |
| T4 | A seed holder lists a key under this device's id to make it standby | `ThisDeviceDisplaced` (2.4) |
| T5 | A seed holder publishes an equal-version fork or a list that loses to the held one, so contacts hold a key the owner never takes | The evidence test sees the fork's additions; signatures verified; notice raised (2.2, 2.6) |
| T6 | Notice flood or signature-cost denial of service by replaying lists | No signature without evidence; once observed, a replay is free, at the cap too (dedupe per list version, 2.6); a forged list costs one `XEdDSA` check that fails before ML-DSA; notices bounded by the 1 024-entry cap and one `ObservationFull` record (2.2, 2.4) |
| T7 | A path that updates the held list without observing (a relay, a later transport, reconcile) | One observation step; every store writer takes an `ObservedTransition` that only the `pigeon-crypto` observation function makes, proven by a trybuild compile-fail test (2.2, card C2) |
| T8 | An outbound path that absorbs other devices' changes as this device's own | Only the intended change of a gated operation is exempt; everything else in a kept list raises a notice (2.3) |
| T9 | A UI or bot that drops the notice | Core/SDK events, re-emitted at every unlock, no off switch, no dismiss (2.4, 2.5) |
| T10 | A seed holder hides the newer list from the owner (eclipse of every node the device reaches) | Not met: residual R2 |

## 4. Residual risks

- **R1. Detection, not prevention.** The seed holder acts first; the notice only tells the owner, whose remedy is a new
  account (spec §3.5) and, if they choose, the account seal (ADR 0022).
- **R2. Lag and withholding.** A device notices a change only when a list carrying it reaches the device: at the next
  connect or unlock, or on another path. A device that stays unlocked and connected without reconnecting, or never
  comes online, notices late or never, and an attacker who controls every node the device reaches can withhold the
  list. While the app is unlocked a periodic re-check narrows the lag (user decision 2026-10-30, O1: every 15 to 45 minutes per
  network, uniform, spec §4.7 step 5); it does not remove withholding by an attacker who controls every node the device
  reaches. The fetch at
  connect asks a node of each network (spec §4.7 step 1), and ADR 0014 O7 reconciliation narrows withholding further.
- **R3. Recovery baseline.** A recovered device takes the list it first fetches as its baseline, so a key a thief
  added before the recovery raises no notice there. The existing devices raised it when it happened, and the device
  list screen shows every listed device.
- **R4. Benign notices.** Every link and revoke made from one device raises a notice on each other device. That is the
  spec's "the other devices of the account are notified that a device was linked" (§3.2), and it is what makes the
  malicious case visible; the answer `mine` closes it.
- **R5. Local control of an unlocked device.** Malware running as the user, or a person holding the unlocked device,
  can answer notices. Such an attacker already holds the seed (threat model §2.3).
- **R6. Cap.** Beyond 1 024 observed keys, individual keys are not listed and which keys are held depends on arrival
  order; the single `ObservationFull` record says so and is raised again by each higher list version that brings a key
  the set cannot hold.

## 5. Alternatives rejected

1. **A signer field, or a device-key co-signature, in the `DeviceList`.** A field under the shared identity
   signature can be written by any seed holder. A co-signature by a device key would prove only which listed key
   co-signed, and the attacker co-signs with their own new key, so "not this device" gives the same answer as the
   local rule. Merges re-signed by reconcile have no single author. It needs a new signing-domain version, the format
   ratchet of ADR 0014 §2.9 and a custom construction, for no gain in detection.
2. **A sync message from the device that made the change.** Needs own-device sync (Phase 2, spec §8), and an attacker
   would not send it: its absence is undetectable.
3. **A notice on any newer version.** Every reconcile merge raises one (noise that trains users to ignore it), and
   revocations learned from older lists raise none.
4. **Comparing the received list with the held one.** The held list refuses fork additions and stale additions, so a
   key that contacts hold would never be noticed, and reconcile would absorb received changes into the next own list.
5. **Wiping a removed device automatically.** Gives every seed thief a remote wipe of the owner's history and evidence.
6. **Revoking unknown keys automatically.** An unattended signature without the gate of spec §3.2, an arms race the
   seed holder always wins, and a new denial-of-service surface; the attacker lists a new key at once.
7. **A notice pushed by nodes.** A new protocol that teaches nodes which mailboxes and devices belong together.
8. **A dismissable or expiring notice, or one shown only by the UI client.** Defeats the detection; the CLI and bots
   would miss it.

## 6. Consequences

- The profile gains two store records, the observed set and the notices, in SQLCipher, with strict decoding. That is a
  store layout change, reviewed by the security lead. Their types live in `pigeon-crypto`, which the store may use
  (2.5); `pigeon-core` is not involved.
- Every own-account list path goes through one observation step, and the keep takes the intended change of its
  operation. The linking (A9), the revoke, the recovery and reconcile pass it; reconcile passes nothing.
- The SDK gains two events, one query and one answer call; the CLI and the Node.js binding expose them; the UI follows
  a ux-designer design.
- Spec §3.2 "After a link" points here, and a decision row records this ADR.
- Threat model §2.6 is not contradicted; it can name the notice as the detection of the seed holder's actions there
  (follow-up of card C2).

## 7. Code cards (proposed for the producer; criteria are the minimum)

- **C1. Observation domain and store records** (crypto-engineer, reviewer security-lead, 3 points). `pigeon-crypto`
  (`identity_records::device_list`): the observed set, `OwnDeviceNoticeKind` and the answer state with their one-byte
  encodings, the evidence test of 2.2 step 2 as a helper that shares its lookups with `new_tombstones`, and the pure
  observation function returning `ObservedTransition` (private fields, no other constructor; it carries the keys newly
  revoked). `pigeon-store`: the observed set and the notice records, strict decode, the 1 024-entry cap, the single
  `ObservationFull` record with its stored version; every writer takes an `ObservedTransition`. Tests: `a_key_another_device_added_raises_device_added`,
  `a_key_this_device_added_through_its_gated_operation_raises_nothing`,
  `a_sibling_revoked_by_another_device_raises_sibling_removed`, `the_own_key_revoked_raises_this_device_removed`,
  `a_larger_key_under_the_own_device_id_raises_this_device_displaced`,
  `a_key_added_and_revoked_while_offline_raises_device_added_and_removed`,
  `a_replayed_or_already_observed_list_raises_nothing_and_verifies_no_signature`,
  `an_equal_version_fork_addition_is_observed_and_raised`, a proptest **below the cap** that every arrival order gives
  the same observed set and the same set of raised keys,
  `at_the_cap_every_arrival_order_raises_each_revocation_of_a_held_key_and_observation_full`,
  `at_the_cap_a_replayed_list_with_an_unheld_key_verifies_no_signature_and_raises_nothing`,
  `at_the_cap_a_higher_version_with_an_unheld_key_re_raises_the_one_observation_full_record`,
  `the_intended_changes_of_one_operation_combine_and_nothing_else_is_exempt`, and a strict-decode refusal per field. Mutation control: the
  evidence test skips revoked entries (a test must fail).
- **C2. SDK wiring and events** (sdk-engineer, reviewer security-lead, 3 points; depends on C1). Every own-account
  list path of 2.2 calls the observation step; the keep takes the combined intended change (table of 2.3) in its
  compare-and-swap and goes through the same observation function; a trybuild compile-fail test
  (`crates/store/tests/ui/`, or the crate that owns the writers) proves that building an `ObservedTransition` outside
  `pigeon-crypto`, and calling a held-list, observed-set or notice writer with a `VerifiedDeviceList`, do not compile; activation seeds the observed set from the
  provisioning frame (2.6); the events, query and answer call of 2.5, with the replay at unlock before any network
  request; the removed state of 2.4 (no signature, no send except the seal; no wipe); the PS-797 rotation trigger in
  the same transaction through both triggers of 2.8, once per commit. Tests:
  `a_revocation_learned_by_the_observation_step_starts_the_rotation_in_the_same_transaction`,
  `a_revocation_this_device_keeps_starts_the_rotation_in_the_keep_transaction`,
  `a_replayed_or_own_kept_revocation_starts_no_second_rotation` (one mark per commit, keys already rotated for
  draw none), `a_revocation_of_the_own_key_draws_no_mark`; a fetch, a `STALE` current, a reconcile input and a stale list each raise the
  notice; reconcile that re-signs another device's change raises it once and never absorbs it; a crash after the
  commit still reports the notice at the next unlock; the answer is the only way out of pending and sends nothing;
  a removed device sends nothing and keeps its data. Mutation controls: (1) reconcile keeps without observing first
  (a test must fail); (2) the keep stops starting the rotation (a test must fail); (3) `ObservedTransition` gains a
  public constructor or a writer takes a bare `VerifiedDeviceList` (the trybuild compile-fail test must fail).
- **C3. CLI and Node.js binding** (sdk-engineer, reviewer code-reviewer, 2 points; depends on C2). The CLI prints
  pending notices at unlock and before every command's output and answers one change; the binding exposes the events
  and calls; a test per front end that a notice raised in the core reaches it.
- **C4. Notice screen design** (ux-designer, reviewed by the security lead and client-engineer, 2 points; depends on
  this ADR). FigCraft design of the notice at unlock, the answer, the link to SE-01 and the removed state; user
  approval before C5 is Ready.
- **C5. Notice screen** (client-engineer, reviewer code-reviewer, 2 points; depends on C2 and C4).

## 8. Open points

- **O1. Decided (user, 2026-10-30; recommended by an independent security lead).** While the app is unlocked, the device
  re-checks the own `DeviceList` at a uniform random interval of 15 to 45 minutes, drawn per network. Each check uses its
  own short-lived class N connection to a randomly picked node of the network (ADR 0021 §2.13), so no long-lived
  connection and no fixed node ties the checks together. Any other fetch of the own list resets the timer. The interval is a validated
  client setting with a fixed protocol floor of 5 minutes. Nothing runs while the device is locked: the fetch at unlock
  covers that gap (R2). Spec §4.7 step 5 records it; a client card implements it and is proposed by the producer.

## 9. References

Spec §3.1, §3.2, §3.5, §4.7, §8; ADR 0001 §2.9; ADR 0011 §2.6; ADR 0014 §2.4, §2.9, §5; ADR 0021 §2.6, §2.13 (and card
PS-797); ADR 0022 §2.4, §2.6; ADR 0025 §2.8.2 to §2.8.5; threat model §2.2, §2.3, §2.6, §2.10.
