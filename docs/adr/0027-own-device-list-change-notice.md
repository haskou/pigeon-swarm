<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0027 — The own-device notice: a change of the account's `DeviceList` that this device did not make

- Status: **Accepted**. Residuals R1 to R6 are in section 4, each with the date it was accepted.
  Custom construction: **no**.
  The design adds no wire format, no signed or hashed input and no cryptographic step: it is a local state machine
  over `DeviceList`s that are already verified by the rules of ADR 0011 and ADR 0014 section 2.4. Its store records and
  the paths that feed it are security-relevant, so their code gets a security review (section 7).
- Closes: the open sentence of the device steps (ADR 0025 section 10), "After a link": how the notice reaches the other devices
  (no message between own devices carries it, and no copy of a text goes from one own device to another: a text that one
  device sent reaches the others as an entry of the history objects of ADR 0035, milestone M2.10, not built yet).
- Coordinates with: the write-key rotation of ADR 0021 section 2.6.1 (built: every own-device revoke rotates the mailbox write
  keys of every remaining device). Section 2.8 gives the binding points for this ADR.
- Values: the limits and stored forms of this ADR are in section 10.

## 1. Context

Every device of an account holds the seed, and the seed gives the identity key, which is the only authority over the
account's `DeviceList` (ADR 0001 section 2.1.1; ADR 0014 section 2.4, "What authorization does not give"). Whoever holds the seed can list
a device key of their own, revoke the owner's devices and read the whole history, with no visible change of identity
for contacts (threat model §2.6). Phishing a user into linking an attacker's device, or into handing over the seed, is
a known takeover path (threat model §2.10). Nothing in the design prevents a seed holder from changing the list. What
the design can do is make sure the owner's own devices **notice** every change they did not make, and tell the user
what it means: if they did not do it, someone else holds the seed, and only a new account stops them (ADR 0001 section 2.5.2; the
seed-exposure guidance screen SE-01, ADR 0001 decision row "Seed exposure: a guidance screen, not a migration").

Facts this design starts from:

1. **The `DeviceList` names no signer.** Its signed layout is `domain || account_id || version || count || entries`
   (ADR 0011 section 2.2). It is signed with the identity key, which every device shares. No field says which device
   signed it, and a field added there would be signed by the same shared key, so any seed holder could write any value
   into it.
2. **A device re-signs changes it did not make.** The reconcile operation (`DeviceIdentity::reconcile_device_list`,
   ADR 0014 §5 F6) joins every received list with the served one and the kept one and publishes the
   join as v+1. The linking step A9 and the recovery sign the join of the fetched list and their own entry (ADR 0025 section 9.9). So "this device signed the list" does not mean "this device made the change".
3. **A list keeps every key it ever listed.** Each entry is a key with its device id and the flag listed or revoked,
   and a revoked key stays in the list for good, up to 1 024 entries over the account's life (ADR 0011 and the merge list, point 5). A device that was offline across many versions therefore sees, in the newest list, every key that
   was added or revoked in between, including a key that was added and later revoked.
4. **Lists reach a device on many paths**: a fetch, the answers of a publication (`STALE` with `current`), reconcile,
   the linking and recovery fetches, and a list below the held version, whose revocations are still learned (ADR 0011 point 6).
5. **No message between own devices tells of a change.** A device sends a sibling only grant batches (ADR 0025 section
   9.11, "Kind"), and no copy of a text goes from one own device to another: a text that one device sent reaches the
   others as an entry of the history objects of ADR 0035, milestone M2.10, not built yet. A notice cannot depend on a message from the device
   that made the change; an attacker would never send it anyway.

## 2. Decision

### 2.1 What is compared: the observed set

Each device profile keeps, in its SQLCipher database, the **observed set** of its own account: for every device
authentication key that any verified `DeviceList` of the account has ever shown to this device, the key, the smallest
device id any such list gave it, one state, `listed` or `revoked`, and a **displacement mark**, set once the key has
raised `ThisDeviceDisplaced` (2.4). For the own key the mark is a set of device ids, one per id under which rule (b)
of 2.4 has raised; for every other key it is one flag. A key's state only moves from absent to listed, from absent to
revoked, or from listed to revoked (revoked wins, as in the merge of ADR 0011 point 3); its id only moves down (a
lower id for a held key is evidence, 2.2 step 2, and the join keeps the smaller id); its mark only moves from unset to
set, and the own key's id set only grows. **Below
the 1 024-entry cap** the set, ids and marks included, is a join-semilattice and its updates commute: the order in
which lists arrive changes neither the end state (its canonical bytes) nor, for any key, which of the facts
"entered", "removed" and "displaced" raised a notice (for the own key, "displaced" per device id). The kinds that carry those facts may differ by order: a key seen
listed and then revoked raises `DeviceAdded` and then `SiblingRemoved`, the other order `DeviceAddedAndRemoved`.
**At the cap** this no longer holds: which keys the set
holds depends on the order in which they arrived. What still holds in every order is weaker and is what section 2.6
guarantees: a revocation of a held key is always applied and raised, and every key the set cannot hold is covered by
the single `ObservationFull` record.

The observed set is the join of every list this device has seen (under a floor, of everything seen at or above the floor, 2.10). It is
**used for notices only**. It never feeds a signature, an authorisation, a session or a `DeviceList` this device
publishes; those keep using the held `VerifiedDeviceList` and `Profile::next_list_base` exactly as today. Because it
never authorises anything, the observed set may hold what the held list refuses to take, for example the addition of
an equal-version fork, without becoming a way to revive a key or list one. The one other use is **deny-only**: an owner
device refuses an own sibling key that the observed set holds as `revoked`, on receive and on send, as ADR 0011
point 6.8 requires from the commit of the first verified list that revokes it. The observed set may refuse a key in
that check; it never admits a key, lists one or signs one, and the holder of an own message still comes from the held
list alone. The held list itself learns only by adoption of a served newer list
that contains it (ADR 0011 point 4).

**The stored ids decide nothing.** Displacement is judged on each list alone against the fixed anchor of 2.4 (the
listing id and the baseline tombstone set), never on the ids of the observed set. The smallest id kept per key is
shown on the device list screen and written into the notices; no rule of this ADR reads it. Lower-id evidence (2.2
step 2) is kept, and its cost, bounded in section 10, buys exactly that: the set shows the id under which a holder that took the
smallest id places each key.

The size of the observed set is bounded in section 10; section 2.6
says what happens at the cap. No new value is introduced.

### 2.2 When the comparison runs: one observation step for every path

Every verified `DeviceList` of the own account that reaches the device, on any path of point 4 above, passes through
one function, the **observation step**, before or in the same SQLCipher transaction as any update of the held list.
There is no second writer of the observed set except the keep of section 2.3. The step, in order:

1. **Bounds and form first.** The list already passed the size cap of 65 520 bytes (`MAX_RECORD_BYTES`) and the canonical decode (key forms,
   account, strictly ascending keys) of ADR 0011 and the format ratchet of ADR 0014 section 2.9. A list that fails any
   of them teaches nothing.
2. **Cheap evidence test, before any signature.** The **evidence** of a list is the set of its entries that would
   change the observed set or raise a notice: a key the set lacks (listed or revoked); a key the set holds as listed
   that the list marks revoked, or that the list omits with an `added_at` below its floor (an implied revocation,
   2.10); a floor or a `compacted_count` above the ones the set holds (2.10); a key the set holds, listed or revoked, under a larger device id than the list gives
   it (a **lower id**); and a **displacing entry** of section 2.4 that its mark has not raised yet: (a) a key larger in
   byte order than the own key, not revoked in the list, not in the baseline tombstone set T, under the own key's
   listing id, while that key's mark is unset; (b) the own key under another id, while that id is not in the own key's
   mark set; (c) when the list lists the own key as not revoked, each key of T that the list does not revoke (absent,
   or present and not revoked), while that key's mark is unset. A higher id for a held key is not evidence, unless it
   is a displacing entry. Rule (c) costs one lookup per key of T (at most 1 024) and no signature. If the evidence is empty, the step ends and **no
   signature is verified**: a replay, an identical copy, an older list already learned and a list this device signed
   itself all cost a decode and map lookups. At the cap, the evidence also excludes keys the set cannot hold when the
   list's version is not above the version stored in the `ObservationFull` record (section 2.6), so a replay of such a
   list is free too. The test is a `pigeon-crypto` helper next to `DeviceSet`, sharing its lookups with the stale
   step's `new_tombstones` (`crates/crypto/src/identity_records/device_join/stale.rs`, which the client's stale step in
   `identity_records/device_list/learn.rs` calls), so nodes, contacts and the own device run one code for "what in
   this list is new". The shared lookup reports a lower id as an outcome of its own, which `new_tombstones` treats
   like a key it already has, so the stale step, the node's join and contacts keep their rules (2.9). A revocation of
   a key held as listed is always reported as a revocation, whatever its id; the lower-id outcome applies only when
   the entry's state brings nothing new, so no tombstone is ever lost to it.
   **Cost of a lower id.** The bounds are in section 10. Once observed, such a list
   is free to replay, and a forged one costs one `XEdDSA` check that fails, as for any forged evidence (T6).
3. **Signatures.** Otherwise both signatures are verified under the account keys (the seed's `AccountKeys` or the
   verified `IdentityDoc`, ADR 0011), `XEdDSA` first and ML-DSA-87 only if it passed, for any
   version, the stale and the equal-version-fork cases included. A failure teaches nothing. A received list is
   observed from its bytes before the path verifies it: `verify` joins with the held list and, at
   the cap, drops the additions this step must see, so a list with evidence may be verified twice, once here and once
   by the path, both bounded by the evidence test. A list a gated operation keeps is joined through its verified form
   and verified once. So is a list a node serves on a learning exit (the re-check, the fetch of a send to a sibling, the
   fetch a refused sibling message triggers), which may replace the kept list: it is verified on its own first, with no held
   list, so nothing is joined or dropped, and then observed through that verified form
   (`ObservedTransition::observe_verified`). It costs its signature check even with no evidence, and a list that does not
   verify costs that check and no read of a stored record.
4. **Classify and commit.** Each evidence entry is classified (section 2.4; a displacing entry against the own key's
   listing id and the baseline tombstone set, on this list alone, never on the joined set), the observed set is joined with the list,
   and the resulting notices are written, in the same transaction as the update of the held list that the same list
   causes (when it causes one). Events are emitted only after the commit (section 2.5).

Paths that must call the step: the fetch at every connect (not built yet; planned for milestone M2.9) and at every unlock; every answer of a
fetch that asks several nodes (each answer separately, ADR 0011 point 6.1); the `current` of a `STALE`; every
list passed to or fetched by reconcile, **before** reconcile signs; the linking fetches (R3 of ADR 0025 section 9.7, the
wait of ADR 0025 section 2.8.5) and the recovery fetches; and any later path that receives an own-account list (a relay, a bridge, a
contact who hands one back).

**How the fetch paths are held to the step.** An own-account list fetched from a directory node never reaches a
verifier as plain bytes. `DirectoryClient::fetch_device_list` returns a `ServedDeviceList` whose bytes are a private
field, and `fetch_record` takes a `FetchKind` that has no `DeviceList`. The bytes leave only by a closed set of exits,
each naming whose list it is: `observe` runs this step on a list of the profile's own account and returns the
`ObservedOwnList` the path then verifies; `of_contact` is refused for the own account; `for_new_device` (the wait of a
new device before its activation, which has no anchor to observe into) and `for_recovery` (before any profile exists)
are open only for the account the accepted provisioning or the seed names; `is` compares and lets no bytes out. Every
exit that names an account refuses a list fetched for another one. The raw `FetchRecord` route through
`DirectoryNode::request` needs a `ViaClient`, which only `DirectoryClient` makes. Compile-fail tests
(`crates/sdk/tests/ui/fail`) prove that a fetch of the list through `fetch_record`, a read of the served bytes without
an exit, and an `ObservedOwnList` or `ViaClient` made by hand do not compile, so no reading of the source holds this
rule. Inside the confirmation of a recovery's listing the served list is observed after the recovery baseline is
written; a behaviour test holds that order (a served list with evidence raises its notice).
The resume of a recovery whose listing was confirmed earlier observes the list its lookup fetched as soon as the profile
is open and before it decides anything: the anchor exists then, so a removal is learned also when the resume refuses,
and a later resume at a node with an older list publishes nothing.
Inside `observe` the
order is: the account and the keys it is given must be the profile's own, then the step runs on the served bytes,
and only then is a list fetched for another account refused. A list of the own account so raises its notice on every
path that receives it, whatever account the fetch named; bytes of another account teach the step nothing.

**A path that skips the step does not compile.** The observation step's pure part is a `pigeon-crypto` function that
returns an `ObservedTransition` (the new observed set, the notices to write, the keys newly revoked); the type has
private fields and no other constructor. Every `pigeon-store` function that writes the own account's held list or the
observed set, or adds a notice, takes an `ObservedTransition`, never a bare list or set (`pigeon-store` depends on
`pigeon-crypto`, ADR 0004, so the type crosses no forbidden edge). The one other writer of the notices record is the
answer call of 2.4: it takes a change id and an answer, can only move the notices of that change from `pending` to
`mine` or `not mine`, and can neither add a notice nor touch the observed set or the held list. A trybuild
compile-fail test proves that building an `ObservedTransition` outside `pigeon-crypto`, or calling those writers with a
`VerifiedDeviceList`, does not compile (C2).

### 2.3 "Signed by this device": the intended change of a gated operation

There is no signer field and none is added (alternative 5.1). A change counts as **made by this device** when, and
only when, it is the intended change of an operation the user performed on this device behind the gate of ADR 0025 section 10
(password or user presence, enforced in the core/SDK operation).
The rows (operation, intended change) are in section 10, "Intended changes"; the intended changes of one operation combine, and reconcile passes **nothing**.

The operation passes its intended change to the **keep** (`keep_published_records`, the compare-and-swap that stores
the signed bytes before the first request leaves). In that same compare-and-swap the observed set is
joined with the kept list through the same `pigeon-crypto` observation function (so the keep also yields an
`ObservedTransition`, section 2.2), the intended change is exempt from notices, and the keys the kept list newly
revokes start the write-key rotation of ADR 0021 section 2.6.1 (section 2.8). Any other difference between the kept list
and the observed set, for example a change that reconcile took from a received list that skipped the observation step,
is classified and raises a notice like any received evidence: an error on the outbound side yields a notice too many,
never a silent change.

Recording at the keep, before the request leaves, makes the rule hold whatever happens to the publication: when a
node later serves this device's own list, or a sibling merges it into a later version, its changes are already in the
observed set and are no evidence. A crash before the keep sent nothing; a crash after it left the observed set
updated together with the kept bytes.

**How the exempt change is minted.** The exempt change is minted by the signature of the list it belongs to. `IntendedChange` is private to `pigeon-crypto`; the one maker of an exemption outside it is
`RecordSigner::own_device_list`, which signs the list and returns an `IntendedDeviceList` (bytes, list and
intended change, private fields) after checking that the list makes the change (a listed key listed, each revoked key
revoked). It takes a `ListingUnit` by value (ADR 0028 section 2.2 rule 2), so each signature spends one unit of the
grant of a gated act; `RecordSigner::device_list_with_intent` and `RecordSigner::device_list` are `pub(crate)` in `pigeon-crypto`. The keep observes the carrier's own list
(`ObservedTransition::observe_kept`), so an exemption cannot move to another list; `observe_received` and
`observe_verified` take no intended change (trybuild compile-fail tests in `crates/crypto/tests/ui/fail`). The A9
builder records the new key and the failure-rule tombstones; the join signer of reconcile and the recovery rounds
records only the failure-rule tombstones, never a change of the join; the keep refuses a carrier that records
anything else. `ObservedTransition::observe_kept` is called by `Profile::observe_kept` after that check; a carrier
exists only as the result of a signature that spent a unit, and the compiler holds no more than that about who calls it.
The revocation keep signs through `own_device_list` as well: a revocation the user confirmed records
each key the user chose as revoked, beside the failure-rule tombstones of the same list and never a tombstone of the
join, and a device that removes itself (a standby device included) records its own key as revoked. The keep
(`SignedKeep::Revoking`) exempts only the key of its `RevocationWitness`, which only the spend of the user authorization
makes, so the owner's own revocation raises no own-device notice, a removal another device made in the same list
still raises its notice, and the removal of this device raises no `ThisDeviceRemoved` and draws no rotation mark.

### 2.4 The notices

A notice is a record in the profile's SQLCipher database. Kinds, decided by the observation step from each evidence
entry. Own key = this device's device authentication key. Its **listing id** L = the device id this profile was
listed under, which no gated operation of 2.3 changes. The **baseline tombstone set** T = the keys larger in byte
order than the own key that the profile's baseline revokes (2.6). L and T are fixed once, when the profile's first
observed set is written (2.6), are stored with it, and are inputs of the step; they are replaced only together with
the own key, by a new profile.

| Kind | Raised when | Meaning shown to the user (wording belongs to the UX design) |
|---|---|---|
| `DeviceAdded` | a key the observed set lacks arrives listed, and it is not this device's own intended change | a device was added to the account |
| `DeviceAddedAndRemoved` | a key the observed set lacks arrives revoked; in aggregate form (a count n, no key), a list whose `compacted_count` shows n keys added and removed that this device never observed, or a floor that dropped keys whose notices were still pending (2.10) | a device was added and removed while this device did not see it (n devices, in aggregate form) |
| `SiblingRemoved` | a key other than the own key moves from listed to revoked | another device of the account was removed |
| `ThisDeviceRemoved` | the own key moves to revoked, and that is not this device's own intended change | this device was removed from the account |
| `ThisDeviceDisplaced` | a verified list carries a displacing entry that its mark has not raised yet: (a) a key larger in byte order than the own key, not revoked in that list and not in T, under the listing id L; (b) the own key under a device id d other than L (the notice names the own key and d); (c) the list lists the own key as not revoked and does not revoke a key of T, which is absent from it or present and not revoked (the notice names that key, under its id in the list, or under its id in the observed set when the list lacks it; that id is display only, read from the observed set and so order dependent, and is not part of the raised facts). Each can make this device a standby key (ADR 0011 point 4) at whoever joins that list. (a) and (c) are raised at most once per key, (b) at most once per id d, whatever the state of the own key. A notice of rule (b) at id d means that any larger key at id d, now or later, may take this device's place at a holder that joined that list | another device took this device's place |
| `ObservationFull` | the observed set is at its 1 024-entry cap and a list whose version is above the one this record stores carries a key the set cannot hold (section 2.6) | more changes than can be listed |

**Why a fixed anchor and not the joined set.** The observed set takes a lower id from every verified list, stale
lists and forks included, while a holder takes ids only from the lists it joins (ADR 0011 points 4 and 6: a stale
list gives no id). The joined set can therefore show the own key under a lower id than a holder does and hide a
displacement there. A displacement at any holder needs, in some list that holder joined, a listed key larger than the
own key under the own key's id at that holder; that id is the listing id unless some list gave the own key another
id, which is case (b). At the cap, a displacing key the set cannot hold is covered by `ObservationFull` (2.6); the own
key is always held, so case (b) is always raised, and T holds only keys the observed set holds (2.6), so case (c) is
always raised.

**Why the baseline tombstone set.** Rule (a) alone raises a false notice on the
ordinary relink. Linking step A9 takes the lowest free device id, and an id whose holders are all revoked is free
(ADR 0025 section 9.9, A9; ADR 0011 point 2), so a new device K often gets the id L of a revoked old key K_old. When
K_old is larger than K, any list from before that revocation, served by a lagging node or replayed, lists K_old not
revoked under L, and rule (a) would tell the user that another device took this device's place. Suppressing (a) when
the observed set holds K_old as revoked is not sound and not order-independent: a seed holder who kept K_old's private
key could list K_old again in a newer list that drops its tombstone. T is the fixed form of that suppression: it is
read once, from the baseline, never from the current observed set, and rule (c) catches the list that drops a
tombstone of T.

**Soundness (every displacement that a list reaching this device can cause is raised), whatever T contains.** Let a
holder H (a contact, a node, a sibling) place this device's key K as standby. Then H holds K not revoked under some id
d and a key X larger than K, not revoked, under d (ADR 0011 point 4). H took K, and K's id, only from lists that
it joined (a stale list gives tombstones only, ADR 0011 point 6.2; a holder at the cap adds nothing, point 5).
- If one of those lists gives K an id other than L, rule (b) raises on it.
- Otherwise d = L. X is not revoked at H, so no list that H took in revokes X, and some list Λ1 that H joined gives X
  the id L. If X is not in T, Λ1 carries X larger than K, not revoked, under L, and rule (a) raises on Λ1. If X is in
  T, take any list Λ2 from which H took K: it lists K as not revoked and does not revoke X, so rule (c) raises on Λ2.
Every list that H joined can reach this device on the paths of 2.2; one that never does is withholding (R2). The
argument uses no property of T, so the choice of T in 2.6 can only add or remove notices on honest lists, never hide a
displacement.

**No false notice from rules (a) and (c) on the honest flows.** (Rule (b) has one rare benign case, below and R4.)
A key of T raises (c) only on a list that lists K and lacks its tombstone.
Every honest list that lists K descends from the list that first listed K (the A9 join, or the recovery's own
listing): honest signers join and never drop an entry (ADR 0011 point 3), and a key revoked in the baseline is
revoked in that first list (2.6 says which revocations the baseline takes for this reason). So the old key K_old of a
relink, revoked before the linking and larger than K, is in T (a smaller one never meets rule (a)): a list from before
its revocation lists no K and raises nothing for K_old (no rule fires and it is no evidence for that key), and every
honest list that lists K revokes K_old. Only a list that lists K
and drops the tombstone raises (c), and no honest signer makes one.

**Order independence.** L and T are fixed before the first observation and never read from the observed set. Rules
(a), (b) and (c) are judged on each list alone; the marks only stop a second notice for a key (or, for (b), an id)
that has raised. For every key, and for the own key for every id, whether a displacement is raised is therefore true
in every arrival order as soon as one list of the multiset satisfies the rule, and the marks are a union, so 2.1
holds with T as well.

**One mark per id for rule (b).** No gated operation of 2.3 moves the own key to another id, but an honest path can
still list it under two: after a `STALE` answer, A9 signs again over the merged join and may take another free id,
and every list it sent may have reached a node ("A9 when the publication fails", point 2 of ADR 0025 section 9.9: the
tombstone "also covers an earlier `STALE` round that listed K under another id"). A (b) notice can therefore be
benign and answered `mine`, so it cannot be made unanswerable by `mine`; with one mark for the own key, a later list
that moves the own key under a third id and puts a larger key there would then be silent. The mark is a set of ids
instead: each id other than L raises once, at most 126.

`ThisDeviceDisplaced` of case (a) is raised together with the `DeviceAdded` of the same key when that key is new to
the observed set, and alone when the set already holds it. Every kind except `ObservationFull`
names the key: its device id and its short device fingerprint (ADR 0001 section 2.10.1: all 16 symbols, never a prefix),
computed only from the validated canonical device key (canonical input: ADR 0001 section 2.9.1). The fields of a record, and
its strict decoding, are in section 10. There is at most **one** `ObservationFull` record: it
stores the highest list version that raised it, and a list with a higher version and a key the set cannot hold sets it
back to `pending` with that version and a new change id instead of adding a record.

**Bound.** Each key other than the own key can cause at most three notices: its entry (`DeviceAdded`, or
`DeviceAddedAndRemoved`, which is entry and removal in one), one `ThisDeviceDisplaced` (its mark, rule (a) or (c))
and its removal (`SiblingRemoved` or `ThisDeviceRemoved`). The own key can cause one `ThisDeviceDisplaced` of rule
(b) per device id other than L, instead of one. The number is in section 10. A notice is never deleted by the
code; answered notices stay as the history that Security and recovery may show. Under a floor (2.10 point 2) the
answered notices of a dropped key are deleted and its pending ones fold into the pending aggregate.

**Not silently dismissable.** A pending notice has no expiry, no timeout, no swipe-away and no "dismiss" or "dismiss
all" operation. It leaves the pending state only through one explicit answer for one change id, `mine` ("I did this
on another of my devices") or `not mine`. `not mine` opens the seed-exposure guidance SE-01 (new account, ADR 0001 section 2.5.2).
The text of every notice says, as the notice of a sealed own account does (not built yet; ADR 0022 section 2.6, planned for milestone M2.9), that **if the user did not make this change,
someone else holds the recovery seed**, and it links to SE-01 whatever the answer. The answer is local: it is never
sent, and it changes nothing in the account (no signature, no revocation, no network request).

**Shown at the next unlock.** At every unlock, before the main view and before any network request, the SDK reports
every pending notice from the store (no network needed, so a notice raised just before a crash or a lock is shown),
and then runs the fetch of section 2.2, which may raise more.

**The removed device.** From the commit of `ThisDeviceRemoved`, or of a revocation of its own key that was its own
intended change, the device is in the **removed** state, whatever the answer: it signs nothing with its device key and
sends nothing for the account, except the account seal and what the seal design allows after it (not built yet; ADR 0022 section 2.4 gives the reason; planned for milestone M2.9). CB1
rule I2 already refuses a session start from a standby or revoked device and contacts refuse its other messages (ADR 0011 section 2.6.3 and the merge list, point 6.5); this ADR extends the refusal to every send, so nothing leaves for nobody. A revocation of its own key that this device kept and that no node confirmed stays unpublished: the removed device sends neither the kept bytes nor a list signed again, and the user revokes the key from another device of the account, or, when none is active, from a device recovered from the seed (ADR 0025 section 10, 'A revocation that no node confirmed'). The key adds no authority beyond the seed: its only holder is this profile, sealed with the seed. It does **not**
wipe its data by itself: an automatic wipe would give every seed thief a remote wipe of the owner's history and
evidence (alternative 5.5). It offers the guidance SE-01, deleting this device's profile behind the password
confirmation (`Handle::delete_this_device_profile`: the password is checked with the profile open, and a wrong one
deletes nothing), and linking again from a
remaining device (a normal linking with a new key; a revoked key is never valid again, ADR 0011 point 1). The
same holds for `ThisDeviceDisplaced` while the displacing key is not revoked, where the existing standby path applies
(the device revokes its own key behind the gate and links again).
A recovery whose keys are not known to be published starts no session in the app, so its profile is deleted by the
recovery itself, behind the password and the typed seed and only on a verified list that revokes its key (ADR 0025
section 9.9, recovery, point 6).

**What the refusal reads.** The removed state is a yes or no, and it gives out no key, so it reads the observed set and the
anchor for their layout and checks no key for canonical form (`RawObservation`, section 10.2). The layout keeps every rule
of both records and every relation between them but that one, and any fault refuses the send. The own key is compared by its
canonical bytes. A removal therefore refuses every send also when the key of another device
in the set is damaged, and a set whose only fault is such a key stops no send; only a writer that holds the database key can
make one, and that writer could as well store the state it wants.

**In the desktop client.** The commit of a removal locks the app: the read that finds it waits for no node, the
session closes, nothing is wiped, and the notice is the first screen after the next unlock. Waiting for the answer would
leave the account open for whoever holds a device that the owner removed because it was lost. The unlock of a removed
device starts no session with a node. It shows its pending notices and then a screen that says the device was removed.
That screen is read from the observed set and not from the notice, so it stays after the answer. At every unlock the
client reads the notices before it asks for a node or reaches one; an account that no node confirmed yet has no session,
and its notices are read once it opens. The person may decide later, which answers nothing: the notice stays pending and
is first again at the next unlock. A change that comes while the app is open, or that waits when the setup or a repeated
send opens the account, puts a line at the top of the window that stays until the change is answered. The notice links
to SE-01, which says that only a new account with a new seed protects the person, that the old account goes on, how to
make a new one, what is lost, and how to tell the contacts. Linking again is not built in the client.

**How every send is held to the refusal.** Every port method that sends for the account, or signs with the device key,
takes a `SendPermit` by value: the registration of a mailbox (`register`), a put (`put`, through a `PutPermit` that
holds it), the linking intro calls `reserve_linking_intro` and `put_linking_intro`, the intro calls `send_intro` and
`read_own_intro` (the read signs its proof with the device key), and every publication of the directory client. The read
and the confirm of the own mailbox are signed with the mailbox key and take no permit by value; the receiver asks the
same refusal before each of them, so a removed device reads and confirms nothing there. The only way to hold a
`SendPermit` is the `Ok` of the removed-state refusal (`Profile::refuse_sending_when_removed`; a vault that is not a
profile has no observed set and grants it by default; a shared vault grants it only after its inner vault did). The
permit has a private field and no `Clone`, `Copy` or `Default`, so one refusal covers one send and a removal observed
later is seen by the next send. The put of a new device before its activation takes a `PreActivationPermit`, made only
from its accepted provisioning: the device has no account state yet to be removed from. The calls of a linking that run
under its temporary identity (`publish_linking_bundle`, `close_linking` and `confirm_linking_intro`) send nothing for
the account and take no permit. Compile-fail tests prove that a send without a permit, a permit made by hand or spent
twice, and a pre-activation permit on an account send do not compile, so no reading of the source holds this rule. The
device signing key is reachable only inside `pigeon-sdk`: `Profile::signer` is crate-private, and a compile-fail probe
(`crates/libp2p-client/tests/ui/fail/profile_signer_is_crate_private.rs`) proves that code outside the crate cannot name
it. The sole exception is `Profile::device_key_for_test` behind the `test-support` feature of `pigeon-sdk`, which only a
`[dev-dependencies]` entry may enable (rule `sdk-test-support`, the self edge of ADR 0004 section 9, and the marker
`device_key_for_test` of `tools/dev/product-artifact-check.sh`).

A username record is signed with the identity keys of the account, not with the device key; its signature asks the same
refusal first. A removed device withdraws no username either.

### 2.5 Where the code lives, and the event every front end gets

**Layering (ADR 0004).** `pigeon-store` depends on `pigeon-crypto`, `pigeon-proto` and `pigeon-platform`, and on
`pigeon-core` only for the verdict tokens of ADR 0028 section 2.6, which the notice does not use. So every type the store
persists or takes for the notice lives in `pigeon-crypto`, next to `DeviceSet` and the client's
stale step (`identity_records::device_list`; the shared tombstone rule itself is in
`identity_records::device_join::stale`):

- the observed set and its canonical encoding;
- the notice kind enum (`OwnDeviceNoticeKind`, the six kinds of 2.4) and the answer state, each with its one-byte
  encoding and strict decoding;
- the evidence test of 2.2 step 2, sharing its lookups with `new_tombstones`
  (`crates/crypto/src/identity_records/device_join/stale.rs`);
- the pure observation function (no I/O): it takes the observed set, a list whose signatures are verified, the own key
  with its listing id and the baseline tombstone set (2.4, in one input type) and the exempt change, and returns the
  `ObservedTransition` of 2.2.

`pigeon-store` persists three records, the observed set, the fixed anchor (`own.observation_anchor.v1`, written once
with the first observed set, 2.6) and the notices, and takes an `ObservedTransition` in every writer of
the held list and the observed set and in every writer that adds a notice; the answer call is the one other writer
(2.2).
`pigeon-core` has no part in the notice records or the observation step; the SDK runs the step on every path, verifies signatures through the existing
`VerifiedDeviceList` calls, commits through the store, and then:

- emits `OwnDeviceListNotice { change_id, notices }` on its event stream after each commit that raised notices;
- emits `PendingOwnDeviceListNotices { notices }` first on its event stream while any notice is pending. The stream is made
  when it is taken, and the pending event is read from the store at that moment: a commit before it needs no event of its
  own, because the read has it, and a raise queues an event only for a stream that was taken. The owned handle of ADR 0028
  section 2.9 takes none: it lists the stored notices and takes a wake that carries no payload (a front end that never takes the stream has
  no queue). A notices record that does not decode makes the stream an error, never an empty stream;
- offers `pending_own_device_notices()` (a query) and `answer_own_device_list_change(change_id, answer)` (the only
  way out of `pending`; `answer` is `Mine` or `NotMine`).

No configuration turns the events off. The CLI prints every pending notice at unlock and before the output of every
command until it is answered, and has a command to answer one change. The Node.js binding will expose the same events and
calls, so a bot receives them (not built yet; planned for milestone M4); whether a bot answers programmatically is its
operator's choice. The desktop client shows each notice until it is answered (2.4, "In the desktop client"); the full
screen, with the history of the answered notices, is planned for milestone M4. It is a sensitive screen and gets a
security review.

### 2.6 Bootstrap, catch-up and stale state

- **Account creation.** The first list is kept with the own key as its intended change; the observed set starts as
  that list, with no notice. It is signed by `RecordSigner::first_device_list`, which spends the `CreationWitness` of the
  confirmed seed (ADR 0001 section 2.5), so no other path signs a first list.
  The two creation tokens gate different steps: the `CreationWitness` gates the signature of the first list, and the
  `AccountCreation` (made only by the first publication, `DeviceIdentity::publish`) gates `keep_created_records_with`, the keep that starts
  the observed set without a notice; neither replaces the other.
- **A newly linked device.** Its observed set starts as the `DeviceList` carried in the provisioning frame (ADR 0025 section 9.7, verified at N2), which came over the session with the device whose check code the user confirmed. The
  activation list of ADR 0025 section 9.10 is then observed with the new device's own key as the exempt change, so a change
  made by anyone else between the provisioning and the activation raises a notice on the new device too. Nothing is
  written before activation (ADR 0025 section 9.10), so the observed set and its notices are written at activation.
- **Recovery from the seed.** There is no earlier knowledge: the observed set starts as the first verified list the
  recovery fetches, joined with the recovery's own listing, and raises no notice (residual R3). The device list
  screen shows that set, as it shows the current set at any time.
- **The listing id L and the baseline tombstone set T (2.4), fixed once per profile.** They are written in the
  transaction that writes the profile's first observed set (for a linked device, the activation transaction, which
  also observes the activation list with them), never later, and the observation function takes them from the store,
  never from the current observed set:
  - *Account creation:* L is the own key's id in the first list; T is empty.
  - *A newly linked device:* L is the device id under which the activation list lists the new key as the active holder
    (ADR 0025 section 9.10, "the device id under that key becomes the device id of the new device"). T is the union of the
    keys larger than the own key that the provisioning list revokes (under any id) and the keys larger than the own
    key that the activation list revokes under L, kept only where the observed set holds the key after the activation
    observation. A key of the activation list that the set cannot hold (only near the cap, from an activation list
    that a seed holder forged to drop entries) is covered by `ObservationFull` like any key the set cannot hold, and is
    not in T, so the stored T always matches the stored set.
  - *Recovery from the seed:* L is the id of the recovery's own listing (ADR 0025 section 9.9, recovery,
    the lowest free id): L is the id under which the last list the recovery kept lists K′; an earlier round with
    another id raises (b) like A9; T is the keys larger than the own key that the recovery's baseline (the fetched join with
    that listing, signed by the recovery itself) revokes.
  - *Why these lists.* T must hold only keys that every honest list listing the own key revokes (2.4). The recovery's
    baseline is itself the first list that lists the own key. For a linked device, A9 signs over the existing
    device's join, which includes the list it provisioned (its held list only grows by joins, ADR 0011 point 3),
    so a tombstone of the provisioning list is in the A9 join; and a key under L in the A9 join is revoked there,
    because L was free (ADR 0025 section 9.9, A9). The two windows of a linking: a key under L revoked between the
    provisioning and A9 (the user revokes the old device during the linking) is in T by the activation part; a key
    under another id revoked between A9 and the activation is not in T, so the A9 list, served late, raises nothing.
    The one remaining case is a key that the activation list revokes under L but the A9 join did not hold under L:
    another list put it under L after A9 (a concurrent linking that took the same id, or a seed holder), which is a
    real collision at every holder that joined both lists, so the (c) notice it can raise on the A9 list is true. A
    `STALE` round of A9 gives the same effect: a list signed before A9 learned that a key under L was revoked lists K
    under another id and does not revoke that key; served late it raises (c), and (b) for its id, until the
    revocation reaches the holder. If
    the premise on A9 ever failed, the effect is a notice too many: the soundness argument of 2.4 uses no property
    of T.
  - *Stored form.* The stored forms of L and T are in section 10 ("Fixed anchor").
    A new pair (key, L) with its T comes only
    with a new key, that is, a new profile (a standby or removed device links again, 2.4).
- **A baseline under a floor.** A baseline list that carries a floor (a provisioning list, an activation list, the first list a recovery fetches) starts the observed set with that floor and its `compacted_count` and raises no aggregate notice: the device had no earlier knowledge to compare with (residual R3 for a recovery).
- **Displacement marks at a baseline.** A baseline (a newly linked device, a recovery) sets no displacement mark. A
  displacing entry already present in the baseline list is raised at the next observation of a list that carries it:
  one verification, bounded by the mark, a notice too many and never too few. The baseline raises no rule (c) by
  construction: the recovery's baseline and the activation list revoke the keys of T they define. An activation list
  that lists the new key and does not revoke a key of the provisioning part of T dropped a tombstone, which no honest
  signer does, and raises (c) at activation like any later list.
- **A device that was offline across many versions.** One fetch of the newest list brings every key added or revoked
  in between (fact 3), so the step raises every notice it missed in one change, `DeviceAddedAndRemoved` included. No
  intermediate list is needed and none is stored by nodes.
- **Rollback and replay of an older list.** The observed set only grows. An older list can only bring a revocation, a
  key the set lacks, a lower id or a displacing entry, which is real evidence signed with the account's key and is
  observed once (a lower id raises nothing unless it is also a displacing entry); a list already
  learned is no evidence and costs no signature. A list from before the revocation of a key of T, which shows that key
  not revoked under L and does not list the own key, is no evidence for that key: rule (a) skips T, and it raises
  nothing (the relink case of 2.4). The held list keeps its own rules (ADR 0011 points 4 and 6).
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
  fetch it makes, bounded like the stale residual of ADR 0011 point 6.7, and adds no record. Which keys the set
  holds at the cap depends on arrival order (2.1); every order applies and raises each revocation of a held key and
  raises `ObservationFull`. That state needs a seed holder who listed over a thousand keys, and the notice says the
  seed is exposed like every other.

### 2.7 Timing

A notice exists from the commit of the first verified list carrying the evidence to reach this device, whatever its
version and in whatever order the lists arrive (the client form of "refused throughout", ADR 0011 point 6.8). It
lasts until the user answers it. No device can notice a list it was never given: the window between a change and its
notice is the time until the device next connects, unlocks, re-checks (O1) or receives the list on another path (residual R2).

### 2.8 Interaction with the write-key rotation on revoke

The write-key rotation (built, ADR 0021 section 2.6.1) makes every remaining device rotate the write keys of its own
mailboxes after an own-device revoke, after a random delay or at the next app open, on the separate connections of ADR 0021 section 2.13.1. The binding points for this ADR:

1. **Two triggers, one rule.** The rotation starts in the transaction of every commit that newly revokes another key
   in the observed set, through either writer: (a) the observation step, for a revocation learned from a received
   list, and (b) the keep compare-and-swap of 2.3, for a revocation this device signs itself (a revoke the user chose,
   the failure-rule tombstone of an offered key). Without (b) the signing device would
   never rotate, because its own revocation reaches the observed set at the keep and is no evidence when its list
   comes back. Both writers take the keys newly revoked from the `ObservedTransition` (2.2), so a crash cannot leave
   a revocation recorded without its rotation start, or the other way round.
2. **Idempotent, once per commit.** Each such commit writes or joins the rotation's pending mark once, with exactly the keys
   it newly revoked that the device has not already rotated for (the rotation persists the rotated-for keys; a revocation
   learned before its deadline joins it and draws no new delay). A commit that revokes nothing new, a replay, and
   the received copy of a list this device already kept start nothing. A revocation of the own key draws no mark
   (point 4).
3. The rotation is **never gated by the notice or its answer**. A pending, unread or ignored notice does not delay it.
4. A device whose own key is revoked (the removed state) does not rotate: it is not a remaining device.
5. The notice and its answer cause no network traffic, so they add nothing a node could use to tie the rotation to the
   `DeviceList` publication.

### 2.9 What this ADR does not change

No wire format, no signing domain, no node rule, no flow of `e2e/README.md`, and no value. The held list, the merge, the
stale step and reconcile keep their rules (the lower-id outcome of the shared lookup, 2.2 step 2, is "already known"
to `new_tombstones`). The linking and recovery operations only pass their intended change to the
keep they already perform.

### 2.10 Tombstone compaction: the observed set, the anchor and the notices under a floor

A `DeviceList` may carry a signed checkpoint floor (ADR 0011 point 7): it stops carrying the tombstones of the keys
first listed below its floor, and its floor still revokes them. The observation step keeps every guarantee of 2.1 to
2.6 under a floor:

1. **An implied revocation is evidence like a tombstone.** The step reads the revoked set of a list through the one
   function of the code (`DeviceSet::revokes`): a key the observed set holds as `listed` that the list omits, with
   an `added_at` below the list's floor, moves to `revoked` and raises `SiblingRemoved`, or `ThisDeviceRemoved` for the
   own key (row D16 of ADR 0025 Appendix A), with the deletes and the rotation mark of rows D15, G11 and W1. Its signatures are
   verified when it is evidence (2.2 step 2), as for any other.
2. **The observed set keeps its floor.** It stores the `added_at` of each key, the highest floor and the highest
   `compacted_count` it observed. The commit that raises the floor drops every key but the own key that the set holds as
   `revoked` with an `added_at` below it (the own key stays: it holds the removed state of row D16 of ADR 0025 Appendix A,
   and the anchor names it), removes those keys from the baseline tombstone set T of the anchor (2.4, 2.6) in the same
   transaction, deletes the answered notices (`mine`, `not mine`) of those keys and folds their pending notices, those
   the same commit raises included, into the one pending aggregate `DeviceAddedAndRemoved` of point 4 (its n grows by
   one per such key, and the records leave, so the pending count has a bound across floors). So every notice that names a key names a key
   the set holds, and the bound of 2.4 holds by construction (row D22 of ADR 0025 Appendix A). So the 1 024-entry cap of 2.1
   holds per floor.
3. **The anchor reads the floor.** For rule (a) of 2.4, a key whose `added_at` is below the floor the set holds is
   revoked, as a key of T is, so an old list that lists a compacted key raises no displacement. For rule (c), a key
   of T that a list omits with an `added_at` (from the observed set) below that list's floor counts as revoked in that
   list, so a compaction never raises a false (c). A compacted key that a seed holder lists again with a new
   `added_at` at or above the floor is a key the set lacks: it raises `DeviceAdded`, and (a) when it sits under L.
4. **The aggregate notice keeps the bound of T3 and R1.** A list whose `compacted_count` is above the count the set
   holds plus the number of keys the set holds, in any state, that the list's floor drops removed keys this device
   never observed (each held key the floor drops raises its own notice, 2.10 point 1, or was raised already). It
   raises one `DeviceAddedAndRemoved` in aggregate form: the number n of such keys, no key and no device id. At most
   one aggregate notice is pending at a time; a new n adds to the pending one and replaces an answered one, and a key
   whose pending notices a floor folds (point 2) adds one to n too, so n also counts devices this device saw whose
   notices were not answered before a floor dropped them; n saturates at `u32::MAX` (it is shown, never decided on). A
   device that held every dropped tombstone (its own compaction, or one it observed in full) and had answered their
   notices raises nothing.
5. **What it does not give.** Two compactions on two forks each count only their own drops, so a `compacted_count` is a
   lower bound on a fork: hiding keys that way needs the seed and stays under R1 and R2. A key added on a fork that the
   compacting device never saw, below the floor, arrives revoked and raises `DeviceAddedAndRemoved` for it (fail
   closed; that device links again).
6. **The own holder reads the floor.** The observed set drops a revoked key below its floor but keeps the floor, and
   it holds the own key after its floor dropped the other keys (point 2). `ObservedSet::revokes(key, added_at)` is its
   one query, with the rule of `DeviceSet::revokes`: the set holds the key as `revoked`, or does not hold it and its
   floor covers `added_at`, the `added_at` of the list that names the key (the kept list or a list a node serves). The
   holder of a device id of the own account, the grants sent to a sibling and the rows of the own devices ask it, and
   the kept list's own `DeviceSet::revokes`, so a key that a floor revoked is no holder and its row is `revoked`
   while the kept list still lists it as active (adoption is blocked) and when a node serves an old list that lists
   it; a key listed at or above the floor is still a holder. The set only denies: a `false` never admits a key.
   `ObservedSet::added_at` gives the `added_at` of the own key after this device signed a list that dropped it, for
   the failure rule of ADR 0025 section 9.9 and the read of a stuck exit (ADR 0014 section 2.13).

## 3. Threats and how the design meets them

| # | Threat | Answer |
|---|---|---|
| T1 | A seed holder links a device of their own, through any device or none | Every owner device that next sees a list with that key raises `DeviceAdded` (2.4), on any path (2.2) |
| T2 | A seed holder revokes some or all of the owner's devices | `SiblingRemoved` on the others, `ThisDeviceRemoved` on each revoked one, from the local held list, without needing a remaining device; the removed device keeps its data and offers SE-01 (2.4) |
| T3 | A seed holder adds and later revokes a key to hide it | The list keeps the revoked entry until a floor drops it, and then counts it in `compacted_count`; `DeviceAddedAndRemoved`, in aggregate form after a compaction (2.4, 2.6, 2.10) |
| T4 | A seed holder lists a key under this device's id, moves a held key onto it, moves this device's key onto another id, or lists this device again with a revoked old key revived (its tombstone dropped), to make it standby | `ThisDeviceDisplaced`, judged on each list alone against the fixed anchor (listing id L and baseline tombstone set T) and raised once per key, and once per id for the own key, so a stale list or fork that lowers the own key's id in the observed set hides nothing, and a list from before a revocation of the relinked device's old key raises nothing (2.2 step 2, 2.4, 2.6) |
| T5 | A seed holder publishes an equal-version fork or a list that loses to the held one, so contacts hold a key the owner never takes | The evidence test sees the fork's additions; signatures verified; notice raised (2.2, 2.6) |
| T6 | Notice flood or signature-cost denial of service by replaying lists | No signature without evidence; once observed, a replay is free, at the cap too (dedupe per list version, 2.6); a forged list costs one `XEdDSA` check that fails before ML-DSA; a lower id costs at most one verification per id step, ids only go down (2.2 step 2); a displacing entry costs at most one verification per key, and per id for the own key; rule (c) costs at most 1 024 lookups and no signature before it is evidence; notices bounded (2.4, section 10) |
| T7 | A path that updates the held list without observing (a relay, a later transport, reconcile) | One observation step; every store writer takes an `ObservedTransition` that only the `pigeon-crypto` observation function makes, proven by a trybuild compile-fail test (2.2, C2) |
| T8 | An outbound path that absorbs other devices' changes as this device's own | Only the intended change of a gated operation is exempt; everything else in a kept list raises a notice (2.3) |
| T9 | A UI or bot that drops the notice | Core/SDK events, re-emitted at every unlock, no off switch, no dismiss (2.4, 2.5). Built for the CLI and for the desktop client, which shows each notice until it is answered (the full screen is planned for milestone M4); the bot half rests on the Node.js binding, which is not built yet (milestone M4) |
| T10 | A seed holder hides the newer list from the owner (eclipse of every node the device reaches) | Not met: residual R2 |

## 4. Residual risks

- **R1. Detection, not prevention.** The seed holder acts first; the notice only tells the owner, whose remedy is a new
  account (ADR 0001 section 2.5.2) and, if they choose, the account seal (not built yet, ADR 0022; planned for milestone M2.9).
  Bound: every key another device lists raises `DeviceAdded` on each device that observes the list, also when it was
  added and revoked while this device was offline (`DeviceAddedAndRemoved`, in aggregate form when a floor dropped its
  tombstone before this device saw it, 2.10), and a notice stays pending until it is answered (under a floor, as one
  count of the pending aggregate, 2.10 point 2).
  Pins: `a_key_another_device_added_raises_device_added` and `a_key_added_and_revoked_while_offline_raises_device_added_and_removed`
  (`crates/crypto/src/identity_records/device_list/observation/tests.rs`),
  `a_key_another_device_added_raises_device_added_and_an_event_after_the_commit`
  (`crates/sdk/src/profile/devices/own_observation/tests.rs`).
  Built: the desktop client shows each notice until it is answered (2.4, "In the desktop client").
  Open until milestone M4, before Gate M4: the full screen with the history of the answered notices (C5), and the events
  for bots (C3). What stays after it is the
  limit of detection: the seed holder acts first, and the remedy is the user's (ADR 0001 section 2.5.2; the seed-exposure guidance is built in the desktop client).
  Accepted: 2026-11-14.
- **R2. Lag and withholding.** A device notices a change only when a list carrying it reaches the device: at the next
  connect or unlock, or on another path. A device that stays unlocked and connected without reconnecting, or never
  comes online, notices late or never, and an attacker who controls every node the device reaches can withhold the
  list. While the app is unlocked a periodic re-check narrows the lag (O1: every 15 to 45 minutes per
  network, uniform, section 10). The first of them runs at the unlock, so sessions shorter than the interval notice a
  change too, when the node answers and serves the newer list; it does not remove withholding by an attacker who
  controls every node the device reaches. The fetch at
  connect asks a node of each network (not built yet; planned for milestone M2.9), and ADR 0014 O7 reconciliation narrows withholding further.
  Pins: `a_removed_device_observes_the_list_that_removed_it_and_then_signs_and_publishes_nothing` and
  `a_list_the_node_serves_is_observed_when_reconcile_fetches_it` (`crates/sdk/src/identity/tests/observation.rs`);
  `a_check_that_ran_is_scheduled_again_from_now` and `another_fetch_of_the_own_list_resets_the_timer_of_its_network_only`
  (`crates/sdk/src/own_recheck/tests.rs`, the O1 re-check);
  `the_first_check_of_every_network_is_due_at_the_start` (`crates/sdk/src/own_recheck/tests/first_check.rs`) and
  `a_first_check_that_failed_is_tried_again_after_the_stated_wait` (`crates/sdk/src/own_recheck/driver/tests/first_check.rs`).
  Closed for withholding in milestone M2.6b (a fetch asks several nodes and folds every answer, so the attacker must
  control every node of the swarm the device asks, not one), before Gate M2, which depends on it; what stays
  after it is an attacker who controls every node the device reaches. The lag is narrowed by O1 and built: the SDK holds the schedule, the check and the driver (`OwnListRecheck`), and the cli `receive` command, the only long-running command, drives it for its whole run on the clock of the profile, for the network of `--network` only (the cli knows no nodes of another network, so a change there is noticed at the next command on it). Every later binary that keeps a profile unlocked (the client) carries the same criterion.
  Accepted: 2026-11-14. Withholding is accepted as inherent; the lag is narrowed, not closed.
- **R3. Recovery baseline.** A recovered device takes the list it first fetches as its baseline, so a key a thief
  added before the recovery raises no notice there. The existing devices raised it when it happened, and the device
  list screen shows every listed device.
  Bound: the recovered device takes as its baseline the list it fetched and verified, and raises nothing for it; every
  existing device raised the thief's key when it was listed.
  Pins: `a_recovery_writes_its_anchor_and_observed_set_from_the_kept_list_and_joins_no_rotation`
  (`crates/sdk/src/profile/devices/own_observation/tests/rotation.rs`), `a_key_another_device_added_raises_device_added`
  (`crates/crypto/src/identity_records/device_list/observation/tests.rs`).
  Closed in milestone M2.6b (the recovery fetches the list from its swarm and joins every answer), before Gate M2, which depends on it; what stays after it is a recovery that has no earlier list of its own.
  Accepted: 2026-11-14.
- **R4. Benign notices.** Every link and revoke made from one device raises a notice on each other device. That is the
  rule of ADR 0025 section 10, "the other devices of the account are notified that a device was linked", and it is what makes the
  malicious case visible; the answer `mine` closes it. One rare `ThisDeviceDisplaced` of rule (b) is benign too: a
  linking or a recovery whose A9 or listing signed again after a `STALE` answer and took another free id can leave a
  list that names the new device under its first id (2.4, "One mark per id for rule (b)"), which raises (b) and, when
  the same round freed L, (c) (2.6); the notice is shown and answered like any other, and its mark is per id, so a
  later move to another id still raises. The mark is once per id: after an answered (b) at id d, an already-known
  larger key later placed at d raises nothing (a new key raises `DeviceAdded`); it is the same once-per-key rule as
  for (a) and (c).
  Bound: a key this device added through its gated operation raises nothing here, and one answer moves every notice
  of the change out of pending once.
  Pins: `a_key_this_device_added_through_its_gated_operation_raises_nothing`
  (`crates/crypto/src/identity_records/device_list/observation/tests.rs`), `an_answered_change_is_not_reported_again_at_the_next_unlock`
  (`crates/sdk/src/profile/devices/own_observation/tests/answers.rs`), `answering_a_change_moves_all_its_notices_out_of_pending_once`
  (`crates/store/tests/it/own_records/own_device_notices/commits.rs`).
  Built: the desktop client and the CLI take the answer `mine`. Open until milestone M4, before Gate M4: the full screen
  with the history of the answered notices.
  Accepted: 2026-11-14.
- **R5. Local control of an unlocked device.** Malware running as the user, or a person holding the unlocked device,
  can answer notices. Such an attacker already holds the seed (threat model §2.3).
  Bound: whoever answers holds the unlocked profile and so the seed (threat model §2.3); an answer by anyone at the
  device removes the notice, as the pin shows.
  Pins: `an_answered_change_is_not_reported_again_at_the_next_unlock`
  (`crates/sdk/src/profile/devices/own_observation/tests/answers.rs`).
  Built: the desktop client asks for the answer (2.4, "In the desktop client"). Open until milestone M4, before Gate M4:
  the full screen, whose history shows a change that was answered; what stays after it is an
  attacker who already holds the seed.
  Accepted: 2026-11-14.
- **R6. Cap.** Beyond 1 024 observed keys, individual keys are not listed and which keys are held depends on arrival
  order; the single `ObservationFull` record says so and is raised again by each higher list version that brings a key
  the set cannot hold.
  Pins: `a_forged_activation_list_near_the_cap_raises_observation_full_and_keeps_only_held_tombstones`
  (`crates/crypto/src/identity_records/device_list/observation/cap_tests.rs`), `an_observation_full_version_on_a_set_below_the_cap_is_refused`
  (`crates/crypto/src/identity_records/device_list/observation/codec_tests.rs`).
  Built: the desktop client shows `ObservationFull` as a notice of its own. Open until milestone M4, before Gate M4: the
  full screen with the history of the answered notices; the cap itself is the
  bound of 2.4.
  Accepted: 2026-11-14.

## 5. Alternatives rejected

1. **A signer field, or a device-key co-signature, in the `DeviceList`.** A field under the shared identity
   signature can be written by any seed holder. A co-signature by a device key would prove only which listed key
   co-signed, and the attacker co-signs with their own new key, so "not this device" gives the same answer as the
   local rule. Merges re-signed by reconcile have no single author. It needs a new signing-domain version, the format
   ratchet of ADR 0014 section 2.9 and a custom construction, for no gain in detection.
2. **A sync message from the device that made the change.** Needs a new kind of message between own devices (no copy of a text
   goes from one own device to another: a text that one device sent reaches the others as an entry of the history objects
   of ADR 0035, milestone M2.10, not built yet), and an attacker would not send it: its absence is undetectable.
3. **A notice on any newer version.** Every reconcile merge raises one (noise that trains users to ignore it), and
   revocations learned from older lists raise none.
4. **Comparing the received list with the held one.** The held list refuses fork additions and stale additions, so a
   key that contacts hold would never be noticed, and reconcile would absorb received changes into the next own list.
5. **Wiping a removed device automatically.** Gives every seed thief a remote wipe of the owner's history and evidence.
6. **Revoking unknown keys automatically.** An unattended signature without the gate of ADR 0025 section 10, an arms race the
   seed holder always wins, and a new denial-of-service surface; the attacker lists a new key at once.
7. **A notice pushed by nodes.** A new protocol that teaches nodes which mailboxes and devices belong together.
8. **A dismissable or expiring notice, or one shown only by the UI client.** Defeats the detection; the CLI and bots
   would miss it.

## 6. Consequences

- The profile gains three store records, the observed set, the fixed anchor (`own.observation_anchor.v1`: the own key,
  its listing id L and the baseline tombstone set T, 2.4 and 2.6) and the notices, in SQLCipher, with strict decoding.
  That is a store layout change and gets a security review. Their types live in `pigeon-crypto`, which the store may use
  (2.5); `pigeon-core` is not involved.
- Every own-account list path goes through one observation step, and the keep takes the intended change of its
  operation. The linking (A9), the revoke, the recovery and reconcile pass it; reconcile passes nothing.
- The SDK gains two events, one query and one answer call; the CLI exposes them, and the desktop client shows each notice
  until it is answered. The Node.js binding and the full notice screen, with the history of the answered notices, follow
  (not built yet; planned for milestone M4).
- ADR 0025 section 10 "After a link" points here, and a decision row records this ADR.
- Threat model §2.6 is not contradicted; it can name the notice as the detection of the seed holder's actions there
  (follow-up of C2).

## 7. Work items (the criteria are the minimum)

- **C1. Observation domain and store records** (security review). `pigeon-crypto`
  (`identity_records::device_list`): the observed set, `OwnDeviceNoticeKind` and the answer state with their one-byte
  encodings, the evidence test of 2.2 step 2 (lower ids and displacing entries included) as a helper that shares its
  lookups with `new_tombstones`, and the pure observation function returning `ObservedTransition` (private fields, no
  other constructor; it takes the own key with its listing id L and the baseline tombstone set T, in one input type
  that only the baseline constructors of 2.6 and the strict store decode make; it carries the keys newly revoked); the
  evidence test has the rule (c) branch (map lookups, before any signature) and skips keys of T in rule (a); the own
  key's mark is a set of device ids (rule (b), one per id). `pigeon-store`: the
  observed set (displacement marks included, the own key's id set too, in its canonical stored form), L and T in the
  stored form of 2.6, and the notice records, strict decode, the
  1 024-entry cap, the single `ObservationFull` record with its stored version, the bound of section 10, and the
  check of one answer state per change in linear time (a map from change id to state); every writer of the observed
  set and every writer that adds a notice takes an `ObservedTransition`, and the answer call only moves `pending` to
  `mine` or `not mine`. Tests: `a_key_another_device_added_raises_device_added`,
  `a_key_this_device_added_through_its_gated_operation_raises_nothing`,
  `a_sibling_revoked_by_another_device_raises_sibling_removed`, `the_own_key_revoked_raises_this_device_removed`,
  `a_larger_key_under_the_own_device_id_raises_this_device_displaced`,
  `a_held_key_moved_under_the_own_device_id_raises_this_device_displaced`,
  `the_own_key_moved_under_a_larger_held_key_id_raises_this_device_displaced`,
  `the_own_key_under_an_unheld_id_raises_this_device_displaced`,
  `the_own_key_under_a_higher_id_raises_this_device_displaced`,
  `a_second_other_id_for_the_own_key_raises_again` (one notice per id; the same id again raises nothing),
  `an_older_list_with_a_larger_revoked_key_under_the_own_id_raises_no_false_notice` (relink: K_old larger than K,
  revoked under L in the baseline, served not revoked by a list from before its revocation; no notice and no
  signature verified),
  `a_list_that_lists_this_device_and_revives_a_baseline_tombstoned_key_raises_displaced_once` (the attacker list that
  lists K with K_old not revoked; a replay raises nothing and verifies no signature),
  `a_list_that_lists_this_device_and_omits_a_baseline_tombstoned_key_raises_displaced_once`,
  `a_revocation_between_provisioning_and_linking_under_the_listing_id_is_in_the_baseline_tombstones` (window 1 of 2.6),
  `a_revocation_between_linking_and_activation_under_another_id_raises_no_notice_on_the_linking_list` (window 2),
  `the_baseline_tombstone_set_holds_only_revoked_keys_larger_than_the_own_key` (each constructor of 2.6),
  `a_stale_list_that_lowers_the_own_id_does_not_hide_a_later_displacement`,
  `a_replayed_displacing_or_id_lowering_list_verifies_no_signature_and_raises_nothing`,
  `a_lower_id_for_a_held_key_is_verified_once_and_joined`,
  `a_baseline_sets_no_displacement_mark_and_the_next_displacing_list_raises_it`,
  `a_stale_tombstone_that_also_lowers_the_id_is_still_learned` (in the stale step's tests, so `new_tombstones` stays
  proven unchanged),
  `a_key_added_and_revoked_while_offline_raises_device_added_and_removed`,
  `a_replayed_or_already_observed_list_raises_nothing_and_verifies_no_signature`,
  `an_equal_version_fork_addition_is_observed_and_raised`, a proptest **below the cap**, with device ids that vary per
  list (the own key's included) and versions at, below and above one another, that every arrival order gives the same
  observed-set bytes (ids and marks included, the own key's id set too) and, per key, the same raised facts (entered,
  removed, displaced, and for the own key the displaced ids; 2.1; the id shown in a (c) notice for a key absent from
  the list is display only and is not compared), with lists drawn so that every rule (a), (b) and
  (c) fires in some runs and with a non-empty T,
  `at_the_cap_every_arrival_order_raises_each_revocation_of_a_held_key_and_observation_full`,
  `at_the_cap_a_replayed_list_with_an_unheld_key_verifies_no_signature_and_raises_nothing`,
  `at_the_cap_a_higher_version_with_an_unheld_key_re_raises_the_one_observation_full_record`,
  `the_intended_changes_of_one_operation_raise_nothing_and_nothing_else_is_exempt`, the store holding the bound of notices and no
  more, and a strict-decode refusal per field (the own key's id set and the stored L and T included: L outside 1 to
  127, a T key not larger than the own key, not ascending, not canonical, or not held as revoked).
- **C2. SDK wiring and events** (security review; depends on C1). Every own-account
  list path of 2.2 calls the observation step, with the format ratchet of ADR 0014 section 2.9 applied before it and the own
  key's listing id and the baseline tombstone set taken from the profile; the keep takes the combined intended change (section 10, "Intended changes") in its
  compare-and-swap and goes through the same observation function; the exempt change is reachable only from the gated
  operations of 2.3 (the keep and the activation observation), through a witness type that only those operations
  make, so a received path cannot pass one; the rotation trigger drops the own key, which `newly_revoked` carries
  (2.8 points 2 and 4); a trybuild compile-fail test
  (`crates/sdk/tests/ui/fail/` and `crates/crypto/tests/ui/fail/`, the crates that own the writers) proves that building an `ObservedTransition` outside
  `pigeon-crypto`, calling a held-list, observed-set or notice writer with a `VerifiedDeviceList`, and building the
  exempt witness outside the gated operations, do not compile; activation seeds the observed set from the
  provisioning frame and writes L and T (2.6) in the activation transaction, and recovery and account creation write
  them with their first observed set; the events, query and answer call of 2.5, with the replay at unlock before any network
  request; the removed state of 2.4 (no signature, no send except the seal; no wipe); the write-key rotation trigger in
  the same transaction through both triggers of 2.8, once per commit. Tests:
  `a_revocation_learned_by_the_observation_step_starts_the_rotation_in_the_same_transaction`,
  `a_revocation_this_device_keeps_starts_the_rotation_in_the_keep_transaction`,
  `a_replayed_or_own_kept_revocation_starts_no_second_rotation` (one mark per commit, keys already rotated for
  draw none), `a_revocation_of_the_own_key_draws_no_mark`,
  `a_relinked_device_takes_the_old_key_tombstone_into_its_baseline_and_a_late_pre_revocation_list_raises_nothing`
  (end to end through activation), `the_listing_id_and_baseline_tombstones_survive_a_restart_unchanged`; a fetch, a `STALE` current, a reconcile input and a stale list each raise the
  notice; reconcile that re-signs another device's change raises it once and never absorbs it; a crash after the
  commit still reports the notice at the next unlock; the answer is the only way out of pending and sends nothing;
  a removed device sends nothing and keeps its data.
- **C3. CLI and Node.js binding** (depends on C2). The CLI prints
  pending notices at unlock and before every command's output and answers one change (built); the binding exposes the
  events and calls (not built yet; planned for milestone M4); a test per front end that a notice raised in the core
  reaches it.
- **C4. Notice screen design** (security review; depends on
  this ADR). Design of the notice at unlock, the answer, the link to SE-01 and the removed state; the design is
  final before C5 starts (a draft design exists and is not final yet; planned for milestone M4).
- **C5. Notice screen** (depends on C2 and C4). The desktop client shows each notice until it is answered (built); the
  full screen is not built yet (planned for milestone M4).

## 8. Open points

- **O1. Decided 2026-10-30.** While the app is unlocked, the device re-checks the own `DeviceList` at a uniform random
  interval, drawn per network (the values are in section 10, "Re-check while unlocked"). Nothing runs while the device
  is locked: the first check of each network runs when the re-check starts, at the unlock, and covers that gap when a
  node answers (R2). It runs once per network and open profile, however often the re-check is started. After a check
  that failed the next one is 5 minutes later, until one worked; then the interval is drawn. In the command-line client
  only `receive` runs it, after the rotations that are due; its other commands fetch no own list for this purpose.
  The SDK holds `RecheckSchedule`, `check_own_device_list` and the
  driver (`OwnListRecheck::run`) on draws from the hedged generator, and the cli `receive` command drives it for its whole run,
  on the clock of the profile, for the network of `--network` only. Every later binary that keeps a profile unlocked
  (the client) carries the same criterion.

## 9. References

ADR 0001 section 2.1.1, ADR 0001 section 2.5.2, section 8 (O1); section 10 of this page; ADR 0025 section 10; ADR 0001 section 2.9.1, ADR 0001 section 2.10.1; ADR 0011 §2.6; ADR 0014 section 2.4, ADR 0014 section 2.9, ADR 0014 §5; ADR 0021 section 2.6.1 and ADR 0021 section 2.13.1 (the write-key rotation); ADR 0022 §2.4, §2.6 (not built yet); ADR 0025 sections 9.7 to 9.10; threat model §2.2, §2.3, §2.6, §2.10.

## 10. Values and stored forms of the notice

The limits and stored forms of the own-device notice. The rules that raise a notice, and the reasons, are in sections 2 to 4; the values below are not repeated there. The cap of the observed set follows the `DeviceList` cap, which [ADR 0032](0032-device-auth-pq-signature.md) lowers with the per-device ML-DSA-87 key (milestone M2.6a, not built).

- **Observed set (section 2.1).** For every device authentication key that any verified `DeviceList` of the account has ever shown to the device: the key, the smallest device id any such list gave it, one state, `listed` or `revoked`, and a **displacement mark**. The mark is defined in section 2.1. The set has at most 1 024 entries, the cap of the `DeviceList` (ADR 0011), and keeps the highest floor it observed: a commit that raises it drops every key but the own key that the set holds as revoked with an `added_at` below it (section 2.10, point 2), so the cap holds per floor, not over the life of the account.
- **Cost of a lower id (section 2.2 step 2).** Device ids run from 1 to 127 (ADR 0011) and a held key's id only moves down, so lists that lower ids can make the device verify at most 126 lists per held key, about 129 000 over the life of the set and not per fetch; a displacing entry of rule (a) or (c) costs at most one verification per key (its mark), and one of rule (b) at most one per device id of the own key, 126 in all.
- **Fixed anchor (section 2.6).** The store record `own.observation_anchor.v1` holds the own key, its listing id L and the baseline tombstone set T. L is one byte, 1 to 127. T is a count and the keys in canonical form (ADR 0001 section 2.9.1), strictly ascending, each larger than the own key and each held by the observed set as revoked, at most 1 024; a key the observed set drops under a floor leaves T in the same transaction (section 2.10). The observed set and the anchor are read together, from one read of the store. Every field is decoded strictly on read, but for the canonical form of the keys in a read that gives out none of them (section 2.4, "What the refusal reads"); a record that fails, or a T that does not match the observed set, is local corruption (`SdkError::OwnRecordInvalid`), never skipped or rebuilt.
- **Notice record (section 2.4).** A local notice id, a **change id** shared by every notice of one commit, the kind, the key and its device id, the version of the list that carried it, the local time it was raised (display only, never used for a decision) and an answer state (`pending`, `mine`, `not mine`). Every field is decoded strictly on read (one byte value per kind and per state); a record that fails is local corruption and is reported as for an own record that does not verify (`SdkError::OwnRecordInvalid`), never skipped.
- **Bound on notices (section 2.4).** Each key other than the own key can cause at most three notices: its entry, one `ThisDeviceDisplaced` and its removal. The own key can cause one `ThisDeviceDisplaced` of rule (b) per device id other than L, at most 126 (ids run from 1 to 127, ADR 0011), instead of one, so 125 more. The observed set holds at most 1 024 keys and `ObservationFull` is one record, so the store holds at most 3 × 1 024 + 125 + 1 = 3 198 notices of keys the observed set holds, a bound derived from existing values. **Under a floor** (keeping the pending notices would leave the count unbounded across floors): in the commit that drops keys, the answered notices of a dropped key are deleted and its pending ones, those the same commit raises included, fold into the pending aggregate (section 2.10, point 2), so every keyed notice names a key the observed set holds. **The aggregate notice** (section 2.10, point 4) adds one record: at most one is pending at a time. So the store holds at most 3 199 notices by construction, and `OwnDeviceNoticesFull`, which would refuse every later observation, is unreachable. No other notice is deleted or folded by the code.
- **Intended changes (section 2.3).** A change counts as made by this device only when it is the intended change of an operation the user performed on this device behind the gate of ADR 0025 section 10:

| Operation (where it is fixed) | Intended change |
|---|---|
| Account creation, first `DeviceList` (ADR 0011 section 2.6, F01) | this device's own key, listed |
| Linking step A9 on the existing device (ADR 0025 section 9.9) | the permanent key of the reply, listed |
| Activation of the new device (ADR 0025 section 9.10; it keeps no list, so this is the exempt change of its observation of the activation list, section 2.6) | the new device's own permanent key, listed |
| The failure rule after an A9 that did not settle (ADR 0025 section 9.9) | the offered key K, revoked |
| Revoking a device (ADR 0025 section 10) | each key the user chose, revoked |
| A standby device revoking its own key (ADR 0011 point 4) | this device's own key, revoked |
| Recovery from the seed, its listing and its finish or give-up (ADR 0025 section 9.9) | the profile's own key K′, listed or revoked as that operation decides |
| Reconcile, behind the gate of ADR 0025 section 10 | **nothing** |

The intended changes of one operation combine: a list that one gated action signs carries the union of every row that applies, for example a revocation the user chose together with the failure-rule tombstone of an offered key K, or a new linking together with that tombstone. The exempt change is that union, and nothing else.
- **Re-check while unlocked (section 8, O1).** The device re-fetches its own `DeviceList` at a uniform random interval of 15 to 45 minutes, drawn per network, so that a key added or a sibling revoked by someone else reaches it without a reconnect. Each check uses its own short-lived class N connection to a randomly picked node of the network, never the node that keeps the own mailbox while another node is given (ADR 0021 section 2.13.1), so no long-lived connection and no fixed node ties the checks together. Any other fetch of the own list resets the timer. The interval is a validated client setting with a fixed protocol floor of 5 minutes.
- **First check and its waits (section 8, O1).** The first check of a network is due at the start of the re-check, once in one open of the profile; the checks that are due together run side by side, one for each network and at most 64 (`MAX_NETWORKS`) at once, the others at the next tick. So a silent node holds no check that is due with it; a check that falls due meanwhile, or is over the 64, starts up to 90 s later (a dial and two requests of 30 s each, in the public network, where the check reads the own `IdentityDoc` before the list) than the tick of 10 s would start it. Nothing about it is stored: a stored time would let a clock that is set forward and back silence the check. Two values, validated beside the interval (`RecheckSettings::with_waits`):
  - **After a failure: 5 minutes**, until one check of that network worked in this open; from then on the interval, after a failure too. The setting is at least the floor of 5 minutes and at most the lower bound of the interval. Reason: a node that refuses is asked no faster than any setting could ask it (at most 12 connections an hour per network), and a device that was offline at the unlock learns of a change well before the interval.
  - **Wait of a send: 10 s**, counted from the start of the check, so all sends of one open together wait once. A message, an acceptance, a resend, a publication, withdrawal or rename of a username, a renewal of it that is due, and a publication of the own profile wait for the first check of their network before they take their permit (the own profile belongs to no network, so it waits for the one of each network), so a removal that the check finds refuses that same send; it goes at once when the check worked, failed, had nothing to check or was stopped (a re-check stopped and started again in one open holds no send), and when none was started. The setting is above zero and at most 10 s. Reason: a dial and two fetches fit in it, and a silent node must not stop messages. Receiving, confirming, acknowledgements, registration, rotations and local reads do not wait; a command given behind a waiting send waits with it, as behind any send. The time a device is suspended inside the wait is not counted.
  - A profile that published no records, one whose recovery is not finished and a removed device open no connection for it, and their sends do not wait.

### 10.1 Module notes: the notice records and the adoption verdict (`crates/store`, `crates/core`)

Layouts and store-level mechanics that the module doc of the named file anchors here. What the sections above already state stays there. These notes are the module docs as of 2026-11-29; where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/core/src/own_list/adoption.rs`.**

Whether the held own list adopts a served own list: the verdict of row D17
of the state table (ADR 0025 Appendix A; ADR 0011 merge list, points 4, 5 and 7.5; section 2.2 step 4 of this ADR).

`decide` is the one place of this rule. It is pure: it reads two lists
that already verified and the key and listing id of this device, and it
returns a typed `AdoptionVerdict`. It stores nothing, reads no clock and
pays no signature; the caller loads the held list, verifies it once and
replaces the held list when the verdict is `AdoptionVerdict::Adopt`.

The checks of the row run in a fixed order, cheap and most general first,
and the verdict names the first that refuses:

1. the lists are of one account (`KeepReason::OtherAccount`);
2. the served version is above the held one (`KeepReason::NotNewer`);
3. the served floor is at or above the held one
   (`KeepReason::FloorBelowHeld`, ADR 0011 point 7.5);
4. the held list joined with the served one is the served one
   (`KeepReason::NotSuperset`, `KeepReason::MergeRefusedAtTheCap`);
5. the served list lists this device's key as the active holder of its
   listing id (`KeepReason::ThisDeviceRevoked`,
   `KeepReason::ThisDeviceNotActiveHolder`).

What is not a fact of the two lists is not decided here: the records and
their listing are held and confirmed, no offered key is unsettled, this
key is not revoked in the observed set, and the compare-and-swap that
replaces the held list (row D17 of the state table, checks that need the
store).

**Module notes: `crates/store/src/own_device_notices.rs`.**

The own-device notice records (sections 2.1, 2.4 and 6): the
observed set of the profile's own account and the notices raised when a
verified own `DeviceList` showed a change this device did not make.

**Every writer of the observed set and of new notices takes an
`ObservedTransition`**, which only the observation step of `pigeon-crypto`
makes (section 2.2): there is no function here that takes a bare
list or a bare set. `commit_in` writes a transition as a compare-and-swap
on `ObservedTransition::previous`, in the caller's `Transaction`, so the
set, its notices and the held-list update the same list causes are stored
together or not at all. There is no commit in a transaction of its own: the
SDK commits every transition with its rotation join in one transaction
(`commit_transition`, section 2.8, point 1), so the deletes of the
revoked rows cannot be left out. `answer` is the one other write: it moves the
notices of one change out of `pending`, and can neither add a notice nor
touch the observed set (the only way out of `pending`, section 2.4, but for the
fold below).
Under a floor, `commit_in` keeps every keyed notice on a key the observed
set holds (section 2.10 point 2): in the commit that drops keys,
the answered notices (`mine`, `not mine`) of a dropped key are deleted and
its pending ones fold into the one pending aggregate `DeviceAddedAndRemoved`
(its count grows by one per such key), the notices this commit raises
included. So the bound of 3 199 holds by construction.

Three records, all public data (keys and ids every verified list shows):

- `own.observed_set.v1`: the canonical bytes of
  `ObservedSet::to_bytes` (`pigeon-crypto`, at most 1 024 keys, the
  displacement marks and the own key's id set included). Absent while
  nothing was observed; never stored empty.
- `own.observation_anchor.v1`: the canonical bytes of
  `OwnDeviceAnchor::to_bytes` (`pigeon-crypto`: the own key, its listing
  id L and the baseline tombstone set T, section 2.6). Written
  in the transaction that writes the first observed set (a baseline
  transition), and changed only by the commit that drops keys of T under a
  floor (section 2.10 point 2); present exactly when the observed
  set is.
- `own.device_list_notices.v1`, all integers big endian:

```text
format (1)            = 0x02
next_notice_id (8)
next_change_id (8)
count (4)             0..=3 199 (3 × 1 024 + 125 + 1 + 1, the bound of sections 2.4 and 2.10);
                      0 only once a deletion emptied it (next_notice_id above 1), so the ids go on
count × notice, in strictly ascending notice id order:
  notice_id (8)       1..next_notice_id
  change_id (8)       1..next_change_id; shared by every notice of one commit
  kind (1)            OwnDeviceNoticeKind byte, 0x01..=0x06
  list_version (8)    the version of the list that carried it
  raised_at (8)       local time, Unix seconds: display only, never a decision
  answer (1)          NoticeAnswerState byte: 0x01 pending, 0x02 mine, 0x03 not mine
  subject (1)         0x00: nothing (ObservationFull)
                      0x01: device_id (1), device key (33) follow
                      0x02: removed count (4), 1 or more, follows (the aggregate DeviceAddedAndRemoved)
```

Every field is decoded strictly; besides, at most one `ObservationFull`
record and at most one aggregate record exist, the notices of one change
share one answer state, the
`ObservationFull` record's version is attached to the observed set it
belongs to (a set below the cap with such a record is refused), and the
anchor is decoded against the observed set (every key of T held as
revoked, the own key held, the marks consistent with it). A record that
fails is local corruption: `OwnDeviceError::ObservedSetMalformed` (for the
set and the anchor) or `OwnDeviceError::OwnDeviceNoticesMalformed`, which
the SDK reports as an own record that does not verify
(`SdkError::OwnRecordInvalid`, sections 2.4 and 2.6), never
skipped, and nothing is written over it. The single `ObservationFull` record is never duplicated: a
higher list version sets it back to `pending` with that version and a new
change id. Nor is the single aggregate record: a new count adds to it while
it is pending and replaces it once it was answered, each time with the new
list version and change id, so at most one aggregate is pending.

The notes of `crates/store/src/rotation_mark.rs`, `crates/core/src/rotation/rounds.rs` and `crates/store/src/rotation_mark/record.rs` (the rotation schedule and the layout of the record `own.rotation_mark.v1`) are in [ADR 0021 section 2.6.3](0021-mailbox-write-permission.md#263-module-notes-the-rotation-schedule).

### 10.2 Module notes: the device-list observation of `crates/crypto`

Each note holds the longer account of the module that the short doc of the named file points to. These notes are the module docs as of 2026-11-30; where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/crypto/src/identity_records/device_list/observation.rs`.**

The own-device notice (ADR 0027): how this device notices a change of its
own account's `DeviceList` that it did not make.

The `DeviceList` names no signer, every device holds the seed, and
reconcile re-signs changes it did not make, so "this device signed it"
means nothing. Instead each profile keeps the **observed set**
(`observed_set::ObservedSet`): every device key any verified own list has
shown it, with its state. Every own list that reaches the device, on any
path, goes through one **observation step**
(`transition::ObservedTransition::observe_received`): a cheap evidence
test before any signature, both signatures only when the list would change
the set or raise a notice, then each change is classified into a notice
(`notice::OwnDeviceNoticeKind`) unless it is the **intended change** of a
gated operation on this device, which only the signature of the list it
belongs to mints (`intended::IntendedDeviceList`). Whether a
list displaces this device is judged on that list alone against the fixed
anchor of the profile (`anchor::OwnDeviceAnchor`: the own key, its
listing id and the baseline tombstone set), which the baseline
constructors fix with the first observed set.

The observed set is used for notices only: it never feeds a signature, an
authorisation, a session or a list this device publishes. This module has
no I/O; `pigeon-store` persists the set and the notices, and every one of
its writers takes the `transition::ObservedTransition` that only this
module makes.

**Module notes: `crates/crypto/src/identity_records/device_list/observation/anchor.rs`.**

The fixed anchor of ADR 0027 sections 2.4 and 2.6: this device's own key,
its **listing id** L and the **baseline tombstone set** T, the input of
every observation step after the profile's baseline.

L and T are fixed once, when the profile's first observed set is written,
and are never read from the current observed set: displacement is judged
on each list alone against them, which keeps the step order independent
and lets a stale list that lowers the own key's id in the set hide nothing
(section 2.4, "Why a fixed anchor and not the joined set"). An
`OwnDeviceAnchor` is made only by the baseline constructors of
`super::transition::ObservedTransition` (account creation, recovery,
activation of a linked device) and by the strict decode of its stored
form, `OwnDeviceAnchor::from_bytes`. That decode takes the observed set
that was read with it and gives the own key and the keys of T as the set
holds them: each was checked when the set was read, so none is checked
twice, and a key that the set does not hold refuses the anchor.

The stored form, all integers big endian:

```text
format (1)        = 0x01
own key (33)      canonical device key (ADR 0001 section 2.9)
listing id (1)    1..=127
count (2)         0..=1024
count × device key (33), canonical, strictly ascending, each larger than
                  the own key and held by the observed set as revoked
```

Public data: keys and an id that every verified list of the account shows.

**Module notes: `crates/crypto/src/identity_records/device_list/observation/evidence.rs`.**

The evidence test of ADR 0027 section 2.2 step 2: which entries of a list
would change the observed set or raise a notice. It runs before any
signature and costs map lookups only, so a list with no evidence (a
replay, an identical copy, an older list already learned, a list this
device signed itself) costs a decode and those lookups and nothing else.
A list served on a learning exit is verified before it (section 2.2 step 3).
It shares its lookups with the stale step's `new_tombstones`
(`HeldStates`, `identity_records::device_join::stale`).

Displacing entries (section 2.4) are judged on this list alone against the
fixed anchor (listing id L, baseline tombstone set T), never against the
ids of the observed set:

- (a) a key larger than the own key, not revoked, not in T, under L;
- (b) the own key under an id other than L;
- (c) when the list lists the own key as not revoked, each key of T that
  the list does not revoke (absent, or present and not revoked).

Each counts only while its mark is unset: (a) and (c) once per key, (b)
once per id.

**Module notes: `crates/crypto/src/identity_records/device_list/observation/intended.rs`.**

The intended change of a gated operation (ADR 0027 section 2.3): what an
operation the user performed on this device, behind the gate of ADR 0025 section 10,
meant to change in the `DeviceList`. That change, and nothing else, raises
no notice. There is no signer field in the list (alternative 5.1): this is
the only meaning of "made by this device".

| Operation | Intended change |
|---|---|
| Account creation, first `DeviceList` | this device's own key, listed |
| Linking step A9 on the existing device | the permanent key of the reply, listed |
| Activation of the new device | its own permanent key, listed |
| The failure rule after an A9 that did not settle | the offered key, revoked |
| Revoking a device | each key the user chose, revoked |
| A standby device revoking its own key | its own key, revoked |
| Recovery from the seed, its listing, finish or give-up | the profile's own key, listed or revoked |
| Reconcile, and every received list | **nothing** |

**Who can make one.**

`IntendedChange` is not public: nothing outside this crate can build or
name one. Outside it, an intended change exists only inside an
`IntendedDeviceList`, and the one function that makes an
`IntendedDeviceList` is `RecordSigner::own_device_list` (through the
crate-private `device_list_with_intent`): the
change is minted **by the signature** of the list it describes, in the
same call. Signing an own `DeviceList` is the gated act itself (it spends a
`ListingUnit` that only a password confirmation or a typed seed makes), so
a path that only receives a list has no way to obtain an exemption, and an
exemption minted for one list cannot be applied to another:
`ObservedTransition::observe_kept` observes the very list the carrier
holds. The received path (`ObservedTransition::observe_received`) and the
join of an already verified list (`ObservedTransition::observe_verified`)
take no intended change at all.

The account creation baseline takes no intended change (it raises nothing
by construction), and the activation of a linked device builds its own
inside this crate (`ObservedTransition::activation`).

**Module notes: `crates/crypto/src/identity_records/device_list/observation/observed_set.rs`.**

The observed set of ADR 0027 section 2.1 and its canonical encoding.

For every device key that any verified own `DeviceList` has shown this
device: the key, the smallest device id any such list gave it, one state,
listed or revoked, the smallest `added_at` any such list gave it, and a
displacement mark, set once the key raised `ThisDeviceDisplaced` (rules (a)
and (c) of ADR 0027 section 2.4). For the own key the mark is a set of
device ids, one per id under which rule (b) raised, kept apart from the
entries. The set also keeps the highest floor and the highest
`compacted_count` it observed (ADR 0027 section 2.10 point 2). A state only
moves from absent to listed, from absent to revoked or from listed to
revoked; an id only moves down; a mark only moves from unset to set and the
id set only grows; the floor and the count only go up. The set shrinks
only by its floor: the step that raises the floor drops every key but the
own key that the set holds as revoked with an `added_at` below it (row D22
of ADR 0025 Appendix A; the own key stays, the anchor names it), so the set
holds at most `MAX_DEVICE_ENTRIES` keys per floor (the cap of the
`DeviceList`, ADR 0011 section 2.6). It is used for
notices only: it never feeds a signature, an authorisation, a session or a
list this device publishes, and no rule reads its ids (section 2.1, "The
stored ids decide nothing").

The stored form, all integers big endian:

```text
format (1)        = 0x02
account_id (32)
floor (8)         0 exactly when compacted_count is 0
compacted_count (4)
count (2)         1..=1024
count × (device key (33), device id (1), state (1): 0x01 listed, 0x02 revoked,
         mark (1): 0x00 unset, 0x01 set, added_at (8): 1 or more)
                  in strictly ascending key order
own_id_count (1)  0..=127
own_id_count × device id (1), 1..=127, strictly ascending: the own key's mark
```

`ObservedSet::from_bytes` refuses anything `ObservedSet::to_bytes`
would not have written. The checks that need the own key (its own entry
carries no mark, every marked key is larger than it, the listing id is not
in the id set, no other revoked key below the floor) are made with the
anchor that names it
(`OwnDeviceAnchor::from_bytes`). The version stored in the single
`ObservationFull` notice (ADR 0027 section 2.6) is not part of these bytes:
the notice record is its one home, and the reader passes it in.

**Module notes: `crates/crypto/src/identity_records/device_list/observation/raw.rs`.**

The layout of the observed set and of the anchor, in one place for every
reader. `RawObservation::from_rows` reads the two records together and
applies every rule of `ObservedSet::from_bytes` and
`OwnDeviceAnchor::from_bytes` but one: it does not check a key for canonical
form, which is a curve operation for each of up to 1 024 keys. The typed
reads go through the same step first, so no rule stands in two places.

It answers questions and hands out no key it did not check: whether the own
device is removed (`is_revoked`), whether a key the caller holds is revoked,
and which revoked keys match the key hashes of stored rows (`revoked_in`),
each checked before it is returned. It has no getter of a key, no bytes out
and no `Debug`. A read that hands out keys, writes the set or classifies a
list uses the typed records.

**Module notes: `crates/crypto/src/identity_records/device_list/observation/transition.rs`.**

The observation step (ADR 0027 section 2.2): its pure part, from an
observed set and a list to the `ObservedTransition` the store commits.

In order: the list is decoded and its keys and account checked (step 1;
the caller applies the format ratchet of ADR 0014 section 2.9 first); the
evidence test runs (step 2) and, if the list carries no evidence, the step
ends **without verifying any signature**; otherwise both signatures are
verified, `XEdDSA` first and ML-DSA-87 only if it passed, for any version
(step 3); then the evidence is classified against the fixed anchor and the
set joined with the list (step 4, `step`).

The first observed set of a profile comes from a **baseline constructor**
(ADR 0027 section 2.6), which raises no notice of its own (the activation
of a linked device raises those of its activation list) and fixes the
anchor written with that set. They and the strict store decode are the
only makers of an `OwnDeviceAnchor`:

| Profile | Observed set | L | T |
|---|---|---|---|
| Account creation | the first list | the own key's id in it | empty |
| Recovery from the seed | the recovery's baseline (the fetched join with its own listing) | the own key's id in it | the keys larger than the own key it revokes |
| A newly linked device | the provisioning list, then the activation list observed with the own key as the exempt change | the own key's id in the activation list | the keys larger than the own key the provisioning list revokes (any id), with those the activation list revokes under L, kept only where the set holds them after the activation |

T holds only keys that every honest list listing the own key revokes
(section 2.6, "Why these lists"); the soundness argument of section 2.4
uses no property of T, so these rules decide only which honest lists raise
no notice.

## 11. Decision rows

The decisions that this ADR holds.

| Topic | Decision |
|---|---|
| Own-device notice of `DeviceList` changes | Every device of an account notices each change of its own account's `DeviceList` that it did not make: a key added, a device revoked, and this device removed or displaced. "Made by this device" is the intended change of a gated operation on this device (link, revoke, recovery), recorded locally when the list is kept, never a field of the list. The notice is persistent, re-shown at every unlock, has no dismiss without an answer, is a core/SDK event that the CLI receives (bots will, once the Node.js binding is built, planned for milestone M4), and links to the seed-exposure guidance. A notice names the key by its device id and its short device fingerprint, and every Devices row, the own "This device" row included, shows the fingerprint of its key, so the user finds the device a notice names by reading its own row: the first 10 bytes (80 bits) of the SHA-256 of the label `pigeon.device-fingerprint.v1` followed by the 33-byte device key, computed only from the validated canonical key and shown as 16 Crockford base32 characters in groups of four, like the full handle suffix (ADR 0001 section 2.10.1), always all 16 on every surface and never the shortest-unique-prefix rule of the handle suffix. No wire format, no own-device sync (ADR 0025 section 10, "After a link") |
| Own-device notice after revoke and relink | A device fixes, at activation, the keys larger than its own key that its baseline revokes (the provisioning list, plus the activation list under its own id; for recovery, its own join; none at creation). A list that lists this device's key as not revoked and does not revoke a key of that set (absent or unrevoked) raises the displaced notice; rule (a) of section 2.4 skips keys of that set. This removes the false notice that a reused device id would raise, without the residual of suppressing rule (a) by the observed set (rejected in section 2.4, "Why the baseline tombstone set") or judging displacement against the joined set instead of the fixed anchor (rejected in section 2.4, "Why a fixed anchor and not the joined set"). |
