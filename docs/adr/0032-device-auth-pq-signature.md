<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0032 — Device authentication: a per-device ML-DSA-87 key, listed in the `DeviceList`, gives the post-quantum half of every device proof

- Status: **Accepted** on 2026-12-10. Decided on 2026-12-04: the per-device key of section 2 (option 3 of section 5) and
  the entry cap of 640 (section 6). Decided on 2026-12-10: the proof form of a read of a temporary linking queue
  (section 4.4) and the open values V2 and V3 (section 9.1); V1 is answered by the history synchronisation design.
  Custom construction: **yes**. The hybrid device proof of section 4 extends the session binding CB1, the device bundle,
  the one-time prekey batch and the intro-queue proofs with a second signature by a new per-device key. It adds no
  primitive: ML-DSA-87 through `ml-dsa` `=0.1.1` (ADR 0012 section 10.7) and `XEdDSA` through libsignal, both as they
  are used today.
- Date: 2026-12-10
- Amended 2026-12-10: section 4.3 adds the two-stage verifier, and [ADR 0035](0035-history-synchronisation.md) uses it for
  the node side of the history synchronisation. No value changes.
- Spec: the device authentication key is section 3.2 of the design, the first message and CB1 are [ADR 0011 sections
  2.6.2 to 2.6.5](0011-identity-signing-domains.md#262-the-senders-records-in-the-first-message), the dual signatures
  are [ADR 0012 section 10.6](0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2). This ADR decides
  what the code of milestones M2.6a, M2.6b and M2.10 builds; nothing here is built, and no value of another ADR or of
  the threat model changes with it (the edits that the build makes are listed in section 9.2; the texts they change
  point here).
- Closes: residual R3 of ADR 0012 section 8 (session authentication is classical; finding S3-1 of the post-quantum
  review) and the device-key part of residual R17. What stays open is in section 8.
- Related: ADR 0001 sections 2.3.1 and 2.9.1 (the string registry, the `AccountId` commitment), ADR 0009 section 2.7
  (the mailbox blob exception), ADR 0013 (randomness), ADR 0014 sections 2.6 and 2.8 (bundle, prekey batch, caps), ADR
  0021 sections 2.7 and 2.14 (intro read and confirm, equal work), ADR 0022 (the seal-only first message and the keys a
  seal deletes), ADR 0025 sections 9.5, 9.9 and 10 (linking, devices), ADR 0027 (the own-device notice), [threat model
  section 2.12](../security/threat-model.md#212-an-attacker-with-a-quantum-computer-open-residuals).

## Context

Libsignal sessions authenticate by the account identity key, and Pigeon adds one more signature to a session start:
the CB1 binding, an `XEdDSA` signature by the **device authentication key** over 190 bytes that name both devices and
the PQXDH base key (ADR 0011 section 2.6.3). The device bundle, the one-time prekey batch and the intro-queue read and
confirm are signed by the same key. All of these are classical. An active attacker with a quantum computer derives a
listed device's private authentication key from its public key and then opens a session as that device, serves a
forged bundle for it or reads its intro queue; the safety number does not show it, because it covers the same
classical keys (ADR 0012 R3 and R17, threat model section 2.12, "Active impersonation of a device session"). The dual
signatures of the records stop that attacker from adding a device, so it can claim only a device that the contact's
verified `DeviceList` already lists.

The goal of CB1 is "impersonating another device needs a visible, signed `DeviceList` change" (ADR 0011 section
2.6.3). Under a quantum forger of `XEdDSA` that goal is lost for every device whose key is on the wire. This ADR keeps
it, in the standard way: the signature of a device proof becomes a pair, the classical one and an ML-DSA-87 one, and
both are required (ADR 0012 AG7). The question it answers is which ML-DSA key signs. The account identity key is the
same on every device, so a pair made with it tells devices apart no better than the classical identity key does; the
answer is a key of the device itself.

## 1. The decision

1. **A device has a post-quantum authentication key.** Each device draws, at random, an ML-DSA-87 key `DevicePqKey`
   once, beside its device authentication key (section 2). It is never derived from the seed, the identity key or the
   `XEdDSA` scalar. It does not rotate in place: a new key is a new device authentication key and a new `DeviceList`
   entry.
2. **The `DeviceList` lists its hash.** Every `DeviceEntry` gains one 32-byte field, `device_pq_key_hash`, the hash of
   the device's ML-DSA-87 public key under its own label (section 2.2). The entry is under the dual identity signature
   of the list, so the contact, the node and the sibling devices learn the key of a device from the same signed record
   that names its authentication key (section 3).
3. **Seven device proofs carry two signatures** (section 4): the device bundle, CB1, the intro read, the intro confirm,
   the one-time prekey batch, the history request and the network access proof. Each carries the `XEdDSA` signature of the device authentication
   key and an ML-DSA-87 signature of the device PQ key over the same bytes, with the ML-DSA-87 public key (2 592
   bytes) beside them. A verifier requires both, in a fixed order, and checks the public key against the hash of the
   signer's entry.
4. **Each device proof gets a new domain**, as ADR 0012 section 10.1 requires of a changed definition before the
   public release. The signed bytes, apart from the domain, are those of today. The read of a temporary linking queue
   keeps the proof of the temporary identity (section 4.4): classical under `pigeon.intro-read.v1` until the hybrid
   temporary identity of milestone M2.6b is built.
5. **The caps follow the limits-file rule** (section 6): the `DeviceEntry` is 86 bytes, a `DeviceList` holds at most
   640 entries (lowered from 1 024), and the seven messages grow by at most 7 243 bytes each.
6. **A first message with its records always uses the 64 KiB bucket or the 256 KiB bucket** (section 6.3). No bucket
   is added and no record is fetched from a node.

| Message | New domain (FIPS 204 context and `XEdDSA` prefix) | Signed bytes | Verified by | Built in |
|---|---|---|---|---|
| Device bundle | `pigeon.device-bundle.v2` | ADR 0014 section 2.6.1 layout, the domain replaced | the node on publish, the sender on fetch | M2.6a |
| CB1 binding | `pigeon.session-binding.v2` | the 190 bytes of ADR 0011 section 2.6.3 (S1, S2), the domain replaced | the responder, before it binds | M2.6a |
| Intro read | `pigeon.intro-read.v2` | ADR 0021 section 2.7 layout, the domain replaced | the custodian node | M2.6b |
| Intro confirm | `pigeon.intro-confirm.v2` | ADR 0021 section 2.7 layout, the domain replaced | the custodian node | M2.6b |
| One-time prekey batch | `pigeon.prekey-batch.v2` | ADR 0014 section 2.6.1 rule 3 layout, the domain replaced | the node on publish | M2.6b |
| Network access | `pigeon.network-access.v2` | [ADR 0039 section 2.1](0039-account-proof-on-a-private-connection.md#21-the-proof) layout, the domain replaced; `.v1` is built with the classical signature alone | the node of a connection | M2.6b |
| History request | fixed by the history synchronisation design | not designed yet (section 9.1, row V1) | the node that serves the history | M2.10 |

The `DeviceList` itself keeps its identity-key signatures and moves from `pigeon.device-list.v2` to
`pigeon.device-list.v3`, because its signed layout gains the hash (section 3.1).

## 2. The key

### 2.1 Drawing, lifetime and the one signer

- **A random draw.** ξ, the 32-byte FIPS 204 seed, is one hedged draw: `random::hedged` with a fresh `R` from the
  aborting OS path, `S` = the client hedge key `HK`, `X` empty, domain `pigeon.random.device-pq-key.v1` and the
  context of row 9 of ADR 0013 (`u64` BE process start time in milliseconds, then the `u64` BE per-domain counter). It
  is **never computed from the seed, the identity key or the `XEdDSA` scalar**: none of the three is an input of the
  draw (`HK` is derived from the root key, a value of this device alone), so another `R` gives another ξ and no holder
  of the seed can recompute it. The two keys of one device are made by one call, `DeviceKeys::generate_hedged`, beside
  the `XEdDSA` key, so no path creates one without the other. The call takes the root key, never an `Option`: a
  profile is unlocked whenever a device key is made (account creation, linking activation, recovery), so there is no
  OS-only form and no test constructor outside the `test-support` feature.
- **ξ stays in `DevicePqKey` while the profile is unlocked.** The type holds the 32 bytes in a locked `Secret` block
  (as `IdentityPqKey` does) and the public key computed once at construction. The expanded ML-DSA key is built from ξ
  for one signing call and dropped at its end. ξ has no getter, no `Debug`, no `Display`, no `Clone` and no
  `Serialize`; it is read only by the signing function of its module and by the sealing function of section 2.3.
- **One signer, one verifier.** The signing randomness `rnd` is the one-shot draw of row 21 of ADR 0013 (the same code
  path as `IdentityPqKey::sign`: the build shares the ML-DSA wrapper and does not copy it). A device PQ key signs only
  the seven domains of section 4, given as a closed enumeration, never a free byte string. One function verifies a
  device proof and every carrier calls it (section 4.3); no carrier checks a signature on its own.
- **Residual of the dependency.** `ml-dsa` 0.1.1 leaves some stack intermediates unwiped (ADR 0012 R8). The device key
  has the same residual as the identity key and no other.

### 2.2 The hash

```text
device_pq_key_hash = SHA-256( "pigeon.device-pq-key-hash.v1" || 0x87 || ml_dsa_87_public_key )
                     input 28 + 1 + 2 592 = 2 621 bytes, output 32
```

The label has its own string, not the label of `pq_key_hash` (`pigeon.identity-pq-key-hash.v1`, ADR 0001 section
2.9.1): one purpose per string, and the hash of one public key under the two labels differs, so a device hash is never
mistaken for an `AccountId` input. `0x87` is the key kind byte `K_MLDSA87`. The input is 42 SHA-256 blocks with
padding, as for `pq_key_hash`. Every 2 592-byte string is one ML-DSA-87 public key and two keys are equal exactly when
their bytes are, so the hash has one input per key. The hash is computed in one function, once per verified entry, and
cached by the caller.

### 2.3 The sealed record

The private half is stored only sealed under the root key, as the device authentication key is (ADR 0013 section 3.9,
`crates/crypto/src/local_protection/device_key_wrap.rs`):

```text
record = version (1) || nonce (12) || AES-256-GCM(root key, nonce, aad, ξ (32)) || tag (16)       61 bytes
aad    = "pigeon.store.device-pq-key.v1" (29) || version (1) || u32 BE registration_id
         || device_auth_public_key (33)                                                    67 bytes
nonce = hedged, row 42 of ADR 0013 (section 9.2; as rows 23 and 28): S = HK, X = ξ,
         domain pigeon.random.device-pq-key-nonce.v1, context = u16 BE len(aad) || aad
```

The public half of the paired `XEdDSA` key is in the AAD, so a record opens only for the device authentication key it
was made with: a swap of the two sealed records of two profiles, or a restore that mixes the two keys of one device,
fails at the tag, before any signature. The opener therefore needs the device authentication key opened first, to
supply that public key. The registration id is in the AAD as in the device-key record. The format version is checked
first, on the one cleartext byte, under the window of ADR 0012 AG3 and AG4 (`[1, 1]`). The only reader that returns
the type is `DevicePqKey::open_sealed`, which decrypts straight into the key block of its own file, as
`DeviceAuthKey::open_sealed` does. The new strings and rows of the registry are in section 9.2.

### 2.4 The paired signer

A `DeviceSigner` holds both keys and is built only from a `DeviceKeys` pair that was opened together. Before it signs
a publication it compares the hash of its own PQ key with the `device_pq_key_hash` of its own entry in the held own
list; a mismatch refuses to sign (fail closed, availability only). The sender never signs a message whose PQ key its
own list does not name.

## 3. The `DeviceList` entry and its rules

### 3.1 The field

`DeviceEntry` gains `bytes device_pq_key_hash` (field 5, exactly 32 bytes) and the signed layout of the list gains it
after `added_at` of each entry:

```text
pigeon.device-list.v3 || account_id (32) || u64 version || u64 floor || u32 compacted_count || u16 count
|| count x (auth_public_key (33) || u8 device_id || u8 state || u64 added_at || device_pq_key_hash (32)) || extras
```

An entry is 75 bytes in the signed layout (43 before) and 86 encoded bytes at most (52 before, section 6.1). The list
is replaced in place under the new label: until the public release no old form is read and no list of the old layout
exists (ADR 0012 section 10.1, pre-release amendment); `pigeon.device-list.v2` stays registered, retired. The
record's `format` field, which selects the domain (ADR 0011, "Fields and caps"; ADR 0012 AG1), becomes **3** for the
`DeviceList`: a list of any other format, 2 included, is refused right after decode, before any other check. The
`IdentityDoc` and the `Profile` keep format 2.

### 3.2 The rules

1. **One hash per entry, exactly 32 bytes, immutable.** Revoked entries keep theirs. A writer copies the hash with the
   entry, as it copies `added_at`, and never changes it; the own-list planner has no operation that edits it. A new PQ
   key is a new device authentication key and a new entry.
2. **No two entries of one list share a hash.** Verification refuses a list that does, at the step that refuses a key
   listed twice (ADR 0011 merge list point 1), before any signature. The own-list planner refuses to add an entry
   whose hash is already listed, so an honest owner never signs a list that this rule refuses.
3. **A device PQ key never equals the identity PQ key.** Verification refuses an entry whose hash equals
   `device_pq_key_hash` of the identity ML-DSA-87 key of the same list's `IdentityDoc`, before any signature. This
   keeps the seed-derived identity key out of every device-signing path (section 5); it is a check of the
   implementation invariant, not a defence against a seed holder, who can list any key it holds. A message that
   carries a PQ key equal to the identity key needs no check of its own: step 3 of section 4.3 cannot match it,
   because no entry carries that hash.
4. **A hash conflict under one key joins to revoked.** The join below describes it; it is neither a new state nor a new
   transition (section 3.4). Two keys that carry one hash in two lists are not a conflict (section 3.3).
5. **The merge stays a join-semilattice.** Proved in section 3.3.
6. **A changed hash raises an own-device notice** (section 3.5).

### 3.3 The join, and why it stays a join-semilattice

The join of ADR 0011 merge list point 3 is per key: the entries of one key join to (the smaller device id, revoked in
either), and the floor rules of point 7.3 apply on top. This ADR adds one component, the hash. Write an entry state as
(id, hash, revoked) and the state of a key in a set of lists as the join of its entries.

- **Same key, hashes `h1` and `h2`.** The hash component joins as the smaller of the two in byte order, and the key is
  revoked if the hashes differ:

  ```text
  join( (i1, h1, r1), (i2, h2, r2) ) = ( min(i1, i2), min(h1, h2), r1 or r2 or h1 != h2 )
  ```

  Commutative and idempotent are immediate. For associativity, the hash of any bracketing of three entries is the
  minimum of the three, and the flag is `r1 or r2 or r3` or the flag of the two hash joins:

  ```text
  (a, b), c :  (ha != hb) or (min(ha, hb) != hc)
  a, (b, c) :  (hb != hc) or (ha != min(hb, hc))
  ```

  Both equal "the three hashes are not all equal". If all three are equal, every term is false. If not, then either
  two named in the first term differ (`ha != hb` in the first bracketing, `hb != hc` in the second), or they are equal
  to a common `h` and the third differs from `h`, so the minimum of the pair is `h` and the second term is true. So
  the state of a key after any number of joins is a function of the multiset of entries joined: the least id, the
  least hash, and revoked if any entry was revoked or the hashes are not all equal. The join is therefore associative;
  with point 3's product of minimum and logical or, it is one more commutative, idempotent minimum and one monotone
  predicate. The proptest of section 7 runs the three cases (all equal, exactly two equal, all different) in every
  order.
- **Two keys, one hash, in two lists.** No rule joins across keys: the state of each key is a function of that key's
  own entries, which the first bullet proves. Rule 2 refuses a list with two entries of one hash, so inside one list
  it never arises. Across lists a hash shared by two keys marks neither: the holder of the other authentication key
  cannot sign with the ξ of that hash, so the shared hash gives it nothing. A rule across keys would have to read
  every hash ever seen under every key, and the state keeps one hash per key; without that unbounded history such a
  rule is not associative, so the join has none.
- **A floor drops a tombstone and its hash together** (point 7.3): a dropped key is absent, and a later listing of the
  same key is a new listing with the rules above applied afresh, as for any dropped key (point 7.8).
- **Only a verified list reaches the join**, and a verified list has no two entries with one hash (rule 2) and no
  entry equal to the identity PQ key (rule 3). A conflict therefore needs two dual-signed lists of one account that
  disagree, which only a holder of the seed can sign (ADR 0014 section 2.4, "What authorization does not give"). An
  honest device never produces one: its hash is drawn once and never changes.

The revoked flag of a conflict is monotone like every revocation: once set, no later join clears it (point 1: a
revoked key is never valid again, under any id). The contact reads the state of the merged set as before (point 4); a
key that rule 4 revoked is no holder of its id, and no session is started to it.

### 3.4 State rows

No state and no transition is added. A key that a hash conflict revokes moves `absent`, `active` or `standby` to
`revoked` by the same join that any other revocation by a verified list uses, so rows D15 (own key and siblings), D19
(contact) and D21 (node) of ADR 0025 Appendix A widen their trigger by one clause, "or by a hash conflict of that key
(ADR 0032 section 3.3)", and nothing else. **At a node** a list that carries a held key under another hash is refused
as `CONFLICT`, as a list that lists a revoked key live is (ADR 0014 section 2.4): it lists live a key that its join
with the node's join holds revoked. The node keeps its served list, learns the revocation as a lesson (state `0x03` of
the stored join) and purges the bundle, the pool and the intro queue of that key in the same transaction, as for any
revocation it learns; it never serves the list. An owner device adopts a served list only when the held list joined
with it is the served list (ADR 0011 merge list point 4, row D17), so a conflict is never adopted.

**Stored forms.** Every stored form of a join keeps the hash of each entry, so rule 4 holds across a restart: the
node's stored join (ADR 0014 section 2.4) takes the hash after `added_at` of each entry under the next format value,
`0x03`, and a stored join of format `0x02` is then corruption, never read; the contact record (ADR 0011 merge list
point 5) keeps the hash with each allowed pair and each pinned pair under the next store format, 7, so a pinned key
that a newer list relists under another hash joins to revoked after a restart too; the own observed set keeps it as
section 3.5 says.

### 3.5 The notice (ADR 0027)

The observed set of ADR 0027 section 2.1 keeps, per key, the key, the smallest id, one state and the displacement
mark; it gains the key's `device_pq_key_hash`, joined as in section 3.3, so a key shown with a second hash by any
verified list of the account becomes `revoked` in the set. The existing kinds of ADR 0027 section 2.4 then raise by
the existing rule, with no new kind: `SiblingRemoved` when another device's key moves from listed to revoked,
`ThisDeviceRemoved` when the own key does, `DeviceAddedAndRemoved` when a key the set lacked arrives already in
conflict. A changed hash is never an intended change of a gated operation (ADR 0027 section 10, table of intended
changes), so the notice is always raised and stays pending until answered. The own device that sees its own key
revoked stops signing (row D16). The notice record needs no new field: it names the key, its id and the version of the
list; the wording of the cause belongs to the client design.

## 4. The signed messages

### 4.1 The construction

For each message of the table in section 1, with `M = domain || fields` exactly as built today (the domain replaced,
the fields untouched):

```text
classical = XEdDSA( device authentication key, M )                                   64 bytes
pq        = ML-DSA-87.Sign( ξ of the device PQ key, M, context = domain, hedged )     4 627 bytes
carried   = device_pq_public_key (2 592) and pq beside classical
```

- The domain is ASCII, at most 255 bytes, the FIPS 204 context string (ADR 0012 section 10.6, "Signing"). The
  deterministic `Signer::sign` of the crate, with an empty context, is never used.
- The fields already name the account, the device id and the device authentication key, so the context binding of ADR
  0011 section 2.2 holds for both signatures. The CB1 statement stays 190 bytes (the label keeps its length).
  ML-DSA-87 signs a digest that includes the hash of the public key (FIPS 204 `tr`), so a signature is bound to its
  key beside the entry hash of the verifier; no field of `M` is added for the PQ key.
- `pigeon.device-bundle.v2`, `pigeon.prekey-batch.v2`, `pigeon.session-binding.v2`, `pigeon.intro-read.v2` and
  `pigeon.intro-confirm.v2` are device-key domains, registered and prefix-free against every other domain of every key
  (ADR 0001 section 2.3.1). Four of their `.v1` strings stay registered, retired; `pigeon.intro-read.v1` keeps one
  signer, the temporary device key of a linking invitation on its temporary queue (section 4.4), until the linking work
  of milestone M2.6b changes that proof, and no device authentication key of a `DeviceList` entry signs it again. The
  new labels differ from their `.v1` neighbours at the last byte (section 9.2).
- A new wire field pair `device_pq_public_key` and `device_pq_signature` is the last pair of each message (the next
  free field numbers of its protobuf message). The first-message frame carries them in a new frame version (section
  4.2).

### 4.2 The first-message frame

Frame version `0x02` (version `0x01` is removed, ADR 0011 "The first-message frame"). Every field before the two
records has a fixed length, so a frame has one encoding:

```text
version 0x02 (1) || classical binding (64) || pq binding (4 627) || device_pq_public_key (2 592)
|| u32 BE len || IdentityDoc || u32 BE len || DeviceList || payload
```

The receiver checks every length against the record cap and the plaintext before it decodes anything, refuses trailing
bytes, verifies both records by the record check list, and then calls the one verifier (section 4.3) for the binding.
The responder discards both binding signatures right after it verified them (ADR 0011 section 2.6.3, "What it does not
give"): the transferable proof of contact is now 4 691 bytes, kept nowhere.

The seal-only first message of ADR 0022 section 2.6 carries no binding and no device PQ key: its sender has deleted
its device keys (section 9.2, the ADR 0022 row). It is not a frame of version `0x02`; its form is the seal design's,
which counts the `DeviceList` it carries with the entry sizes of section 3.1 (75 bytes per listed entry, 77 per
revoked one).

### 4.3 The one verifier, in order

```text
verify_device_proof( holder: the entry of the active key of the device id in a verified list, M, domain, proof ) -> bool
 1. exact lengths: public key 2 592, ML-DSA signature 4 627, XEdDSA signature 64          (before any decode)
 2. the message's own checks that need no signature: caps, decode, canonical keys, the holder lookup
 3. SHA-256("pigeon.device-pq-key-hash.v1" || 0x87 || public key) equals the holder's device_pq_key_hash
 4. XEdDSA by the holder's device authentication key over M        (runs whatever step 3 answered)
 5. ML-DSA-87 by the public key over M with context = domain      (only if steps 3 and 4 both passed)
```

A signature that fails, a missing second signature, a PQ key whose hash is not the holder's, and a malformed field are
each a refusal with the error the carrier already uses; none is told apart to the sender beyond that. There is no
classical-only and no PQ-only path (ADR 0012 AG7, section 10.6 "a record with one signature, or a malformed second
one, is refused"). Cheap checks come first: a forger that cannot produce an `XEdDSA` signature costs a node steps 1 to
4 (about 18 us for the signature and the hash), never the ML-DSA verification of step 5. Steps 3 and 4 both run on
every proof that passed steps 1 and 2, so the work of a refusal does not depend on which of the two failed (section 4.4
relies on it). `RemoteDevice` (the active holder of an id) carries the hash, so CB1 `bind` and the node's holder lookup
read it from the verified list and nowhere else.

**The two-stage form (not built yet; built with the history synchronisation, milestone M2.10).** A carrier that must
check the signatures before it holds the list, because the list costs it a fetch (the history request of
[ADR 0035 section 2.7.3](0035-history-synchronisation.md#273-order-of-checks)), runs the same checks in two typed
stages; every other carrier keeps the one call above.

```text
stage 1: verify_carried( M, domain, carried device authentication key, proof ) -> CarriedProof, or the carrier's refusal
 1. exact lengths, as step 1 above
 2. XEdDSA by the carried device authentication key over M
 3. ML-DSA-87 by the carried public key over M with context = domain      (only if step 2 passed)
 4. SHA-256("pigeon.device-pq-key-hash.v1" || 0x87 || carried public key), kept inside the result
stage 2: bind_to_holder( CarriedProof, holder: the entry of the active key of the device id in a verified list ) -> bool
 5. the carried device authentication key equals the holder's key
 6. the hash kept by stage 1 equals the holder's device_pq_key_hash
```

`CarriedProof` has private fields and only stage 1 makes it; the holder of stage 2 is the `RemoteDevice` that only the
verified-list code makes, so no holder is ever built from carried bytes, and a carrier cannot authorise on stage 1
alone, because only stage 2 answers. Together the two stages are the checks of steps 1 to 5 above: no classical-only
or PQ-only path, and a forged `XEdDSA` signature never costs the ML-DSA verification. A refusal of either stage is the
carrier's one refusal. The work of stage 1 does not depend on the list; a carrier that fetches the list between the
stages states what that time shows (ADR 0035 residual R15).

Stage 2 has one more holder type, for the client's history cut only
([ADR 0035 rule (d) item 14](0035-history-synchronisation.md#24-rule-d-root-rollback-and-merge)): the entry of a
revoked key in a verified list, made only by the verified-list code as `RemoteDevice` is, and a distinct type, so no
path that authorises (a node, CB1) can take it. It proves that the revoked key signed; it never authorises, and stage
2 with it gives a result of its own type, which no authorising path takes.

### 4.4 The two forms of `ReadIntro`, and the equal work of the intro paths

One request, `ReadIntro`, reads two kinds of queue (ADR 0021 section 2.7.1): a custodian queue, owned by the active
device key of an entry in the node's join, and the temporary queue of a linking invitation, owned by the temporary
identity whose bundle is bound to the queue (ADR 0025 section 9.5). The temporary identity has no `DeviceList` entry
and no device PQ key, so the two reads have two proof forms. Rules:

1. **The node picks the form from the owner of the queue in its own state, never from the request.** A custodian key
   in the join: the dual proof of section 4.3 under `pigeon.intro-read.v2`. A linking binding: the proof of the
   temporary identity as ADR 0025 states it, checked against the keys of the verified bundle bound to the queue, never
   against a key carried in the request. Today that is the classical proof by the temporary device key under
   `pigeon.intro-read.v1`; once the hybrid temporary identity of milestone M2.6b is built (threat model section 2.12,
   "Linking temporary identity"), it carries both halves and the linking work fixes its domain and shape. A request
   whose shape does not match the owner is refused with the same `DENIED` as a bad proof. So no request reaches a
   custodian queue with a classical proof, and a quantum forger of a listed device's `XEdDSA` key gains nothing from
   the `.v1` form: no node checks a `.v1` proof against a key of a `DeviceList` entry.
2. **The shape of a request is read at decode, before the owner.** Classical: both fields of the PQ pair empty. Dual:
   both of their exact lengths (2 592 and 4 627 bytes). A request with one field of the pair and not the other is
   refused at decode with `INVALID`, before the owner is read, so that answer does not depend on the owner.
3. **For a sender without an `XEdDSA` forgery, the work of a refusal depends on the shape of the request alone.** A
   read of a queue with no owner key (ADR 0021 section 2.7.1, "A queue with no owner key"), or a read whose shape does
   not match the queue's owner, is verified against the stand-in of that shape: for the dual shape the stand-in key of
   that section and a stand-in hash of 32 zero bytes, for which finding a public key is a SHA-256 preimage search; for
   the classical shape the stand-in key alone. A dual request costs steps 1 to 4 of section 4.3 whatever the owner
   (step 3 does not stop step 4), and a classical one costs the one `XEdDSA` check of today. So a read that carries a
   device's real PQ key, which is public in its bundle, costs a custodian and a node that is not one the same work,
   and the equal work of ADR 0021 section 2.14 (`crates/node/tests/integration/constant_work.rs`) holds for each of
   the two shapes. A forger that passes step 4 at a custodian also pays step 5 (about 31 us), which a stand-in never
   reaches, so such a forger can tell a custodian by time; that is accepted, because custodianship is public through
   `FetchBundle` (`NOT_FOUND`, ADR 0021 section 2.7.1), and running step 5 on refusals would cost every forger's
   request 31 us more.
4. **The intro confirm** has one form: `ConfirmIntro` names a custodian queue only, and a temporary queue is
   confirmed by `ConfirmLinkingIntro` (the linking work of milestone M2.6b gives it both halves). A queue without a
   custodian key is verified against the same stand-in entry, with the dual shape.

## 5. Comparison of the options

All four options below make the second signature an ML-DSA-87 one, and all four stop the attacker of residual R3 who
is not a seed holder: an active attacker with a quantum computer derives every classical key that appears on the wire
(the device authentication key, the identity key) and cannot derive an ML-DSA secret from a public key. They differ in
what each leaves to an attacker that also holds the seed (a revoked sibling, a leaked backup of the seed) and in what
each costs.

| Option | Second signature | Bytes added per message | Stops | Leaves |
|---|---|---|---|---|
| 0. Identity key | the identity ML-DSA-87 key signs the same bytes | 4 639 (the public key is in the `IdentityDoc`) | R3 for an attacker without the seed | a quantum attacker that holds the seed signs as any device, with no `DeviceList` change; the identity key, which is derived from the seed and cannot rotate, enters every device-signing path |
| 1. Three signatures | `XEdDSA` of the device, ML-DSA-87 of the device, and ML-DSA-87 of the identity key | 11 882 | the same as option 3, and nothing that option 3 lacks | the identity co-signature is one every seed holder can make, so it adds no separation; it costs 4 639 bytes and one more verification per message, and puts the identity key into the device-signing path again |
| 2. Identity certificate | the identity key signs (dual) a certificate for the device key pair; the messages carry it | 11 958 (certificate 4 715 and the per-device pair 7 243) | the same as option 3 | a second record of "who is a device" beside the `DeviceList`, with its own revocation channel, outside the merge, the caps and the own-device notice of ADR 0027 |
| 3. Per-device key (chosen) | ML-DSA-87 by a key of the device itself; its hash is a field of its `DeviceList` entry | 7 243 | R3 for an attacker without the seed; impersonating another device needs a signed, visible `DeviceList` change also for a quantum attacker that holds the seed (S3-1 closed) | ADR 0027 R1 and R2 (below); the other classical parts of section 8 |

- **Why not option 0.** It is the smallest and it stops the attacker of R3. It does not keep the goal of ADR 0011
  section 2.6.3 against an attacker that holds the seed and has a quantum computer: such an attacker derives the
  classical key of any listed device from its public key and holds the one identity ML-DSA key that every device
  shares, so it signs a complete proof for any device and changes no `DeviceList`. Option 3 asks it for a key it
  cannot derive, so it must list a device of its own, which the notice of section 3.5 and ADR 0027 report. The
  identity ML-DSA key is also the one key of the account that no revocation can replace (a new key is a new
  `AccountId`, ADR 0012 section 10.4); option 3 leaves it out of every signing path that runs per device and per
  message. A leaked device PQ key is replaced by a revoke and a link.
- **Why not three signatures.** It repeats option 0's exposure and adds one more verification, 31 us, for a signature
  that every seed holder can produce.
- **Why not a certificate.** The `DeviceList` is already the dual-signed record of which device keys belong to the
  account; a certificate would be a second one that needs its own revocation. The hash in the entry is 32 bytes where
  the certificate is 4 715.
- **What each stops of the abuse of the first message.** Under option 3 a first message carries the sender's records
  and one PQ key, whose hash the verified list names; an attacker who forges the classical half cannot supply a key
  that matches.

## 6. Sizes and caps

The rule of each limits file is "content plus `FIELD_OVERHEAD` per field", with `FIELD_OVERHEAD` = 12 in
`crates/proto/src/directory/limits.rs` and `crates/proto/src/mailbox_v1/limits.rs`, and no round ceiling above the
derived value. The six numbers below are therefore exact bounds. Let `P` = 2 592 (public key), `S` = 4 627 (signature)
and `A` = 2 x 12 (two fields): **`P + S + A` = 7 243 bytes**, added to every message that carries a device proof.

### 6.1 Per-message caps

| Message | Content and framing today | Derivation of the new cap | New cap (bytes) |
|---|---|---|---|
| `DeviceBundle` | content 1 913 + 15 x 12 = 2 093 (cap 4 096, a round ceiling) | content 1 913 + 2 592 + 4 627 = 9 132; 17 fields x 12 = 204; 9 132 + 204; the round ceiling is removed | **9 336** |
| `FetchBundleResponse` | 4 352 (4 096 + one prekey and framing 256) | 9 336 + one one-time prekey 43 + envelope framing 16 | **9 395** |
| `ReadIntroRequest` | 32 + 64 + 32 + 5 x 12 = 188 | 188 + 7 243 | **7 431** |
| `ConfirmIntroRequest` | 32 + 64 x (32 + 12) + 64 + 32 + 5 x 12 = 3 004 | 3 004 + signature 4 639 = 7 643, plus key 2 604 (2 592 + 12) | **10 247** |
| `PublishPrekeysRequest` | (32 + 12) + 2 x 12 + 100 x 43 + (64 + 12) = 4 444 (cap 8 192) | 4 444 + 7 243 | **11 687** |
| History request | not designed | + 7 243 on whatever cap that design derives (section 9.1, row V1) | **+7 243** |
| `DeviceEntry` | 4 x 2 + 33 + 1 + 10 = 52 | 52 + hash field 2 + 32 | **86** |

Every cap fits its envelope: 9 336 + 16 and 11 687 + 16 are below the 65 536-byte control-plane message cap
(`MAX_DIRECTORY_MESSAGE_BYTES`, ADR 0009 section 2.7), and the compile-time check `MAX_DEVICE_BUNDLE_BYTES +
ENVELOPE_FRAMING_BYTES <= MAX_FETCH_BUNDLE_RESPONSE_BYTES` holds (9 352 <= 9 395). The two intro requests ride on the
mailbox protocol, whose largest request is a `Put` of a blob (`MAX_REQUEST_BYTES`), so neither raises it. The linking
messages (`pigeon.linking-close.v1`, `pigeon.linking-confirm.v1`) are not changed (section 8).

### 6.2 The `DeviceList` cap: 640 entries

The fixed part of a `DeviceList` by the rule of `crates/proto/src/identity_records/limits.rs`: header 32 + 24 = 56,
checkpoint 24, extras 4 664 (`format` 12, capabilities 172, extensions 4 480), signatures 64 + 4 627 + 24 = 4 715; the
fixed part is **9 459 bytes**. With 86-byte entries:

```text
largest N with 9 459 + 86 x N <= 65 520 (MAX_RECORD_BYTES):  N = floor(56 061 / 86) = 651
 651 entries: 9 459 + 55 986 = 65 445   (75 bytes to spare)
 652 entries: 9 459 + 56 072 = 65 531   (over by 11)
 640 entries: 9 459 + 55 040 = 64 499   (1 021 bytes to spare)
```

651 is the largest value whose list fits the record cap by the file's own rule. **`MAX_DEVICE_ENTRIES` becomes 640**
(it is 1 024 today, giving 62 707 bytes at 52 per entry); 640 leaves 1 021 bytes of the record cap unused and is about
five times the 127 device ids that can be active at once. The values that equal the entry cap follow it: the revoked
set of a contact (`MAX_REVOKED_KEYS`, 1 024 today), the observed set of ADR 0027 section 10, and the notice bound
derived from it (3 x 640 + 125 + 1 + 1 = 2 047 instead of 3 199). No value of the observed set other than the cap
changes. The build changes the constants and nothing here does.

### 6.3 The first-message frame

The frame of section 4.2 with no payload is 7 292 bytes of fixed fields and lengths (1 + 64 + 4 627 + 2 592 + 4 + 4)
plus the two records. With an `IdentityDoc` of 7 374 bytes (one 8-byte network id) and a `DeviceList` of 4 734 bytes
plus 75 per listed entry (77 per revoked one; 41 and 43 before the hash):

| Entries | Frame without payload | Bucket (smallest that holds it, never below 16 KiB) | Payload room |
|---|---|---|---|
| 2 listed (a user with two devices) | **19 550** bytes (12 263 before) | 64 KiB: 62 459 bytes of plaintext room (61 KiB padded, less the 5-byte header) | 42 909 |
| 1 listed (the smallest frame) | 19 475 | 64 KiB | 42 984 |
| 127 listed and 435 revoked (562 entries) | 62 420 | 64 KiB | 39 |
| 127 listed and 436 revoked (563 entries) | 62 497 | **256 KiB** (258 043 bytes of room) | about 195 546 |
| 559 entries, all revoked | 62 443 | 64 KiB | 16 |
| 560 entries, all revoked | 62 520 | **256 KiB** | about 195 523 |
| 640 entries (127 listed) | 68 426 | 256 KiB | about 189 617 |
| the limits-file bounds (identity doc 29 172, list 64 499) | 100 963 | 256 KiB | about 157 080 |

- **A first message with records is never in the 16 KiB bucket.** Its smallest frame (19 475 bytes) is above the 13
  307 bytes of room of that bucket, so the 64 KiB bucket is the floor of a record-carrying first message: a first
  message that was 16 KiB (ADR 0011 section 2.6.5, 12 263 bytes of frame at two devices) is now four times the bytes.
- **The frame passes the 64 KiB bucket at 563 entries** when the most that can be listed are listed (127), and at 560
  entries when every entry is revoked. From there the frame goes in the 256 KiB bucket by the overflow rule of ADR
  0011 section 2.6.5 ("the smallest bucket of the ladder that holds it"), which `padding::pad_session_start` already
  applies with the frame as its payload. That blob is above the 64 KiB control-plane cap and is carried by the
  exception of ADR 0009 section 2.7 (`MAX_BLOB_BYTES`, the largest padding bucket of ADR 0021), as every 256 KiB first
  message is today; the exception closes when blobs above 64 KiB move to the data plane. A first message in the 64 KiB
  bucket is a blob of about 64 KiB, which the mailbox protocol carries too: ADR 0021 section 2.12 already puts every
  first message above the 16 KiB bucket on the mailbox protocol and not on the directory protocol.
- **No new bucket, and no record fetched from a node.** The receiver verifies the records and the PQ key from the
  message, with no node lookup (ADR 0011 section 2.6.2, decision B); the records and the PQ key stay inside the
  encryption, so a node learns from a first message what it learned before (ADR 0011 section 2.6.2, table).
- The largest frame the limits allow, 100 963 bytes, is below the 258 043 bytes of room of the 256 KiB bucket, so a
  frame alone is never refused as oversized.
- AG8 cost of a first message: one more ML-DSA-87 signing (177 us) at the initiator, one more verification (31 us) and
  one hash of 2 621 bytes at the responder, after the PQXDH decapsulation and the record checks that it already pays
  (ADR 0012 section 3.4 gives the timings).

### 6.4 The directory worst case per account

By the rule of ADR 0014 section 2.8.1, with every structural cap at its maximum: the three records at the limits-file
bounds (`IdentityDoc` 29 172, `Profile` 47 539, `DeviceList` at 640 entries 64 499; **141 210**), 127 bundles (one per
device id that an active key holds) at 9 336 = 1 185 672, 127 pools of 100 one-time prekeys of 37 bytes = 469 900, and
one floor row of about 80 bytes per entry of the join, 640 x 80 = 51 200.

```text
141 210 + 1 185 672 + 469 900 + 51 200 = 1 847 982 bytes, about 1.76 MiB
```

The per-account worst case of that section moves from "below 1 MiB" to **below 2 MiB**. The stored join of ADR 0014
section 2.4 keeps the hash of each entry too, under its next format `0x03` (section 3.4; the built format `0x02`
carries no hash), and is counted by the `DeviceList` term. No per-identity
space limit exists yet and none is added here.

## 7. Review checklist of a custom construction

- **DoS cost before rejection.** A forged message costs a node the length and decode checks, the holder lookup (a read
  of the node's join, which the `XEdDSA` check needs today), one SHA-256 of 2 621 bytes (about 42 blocks), and one
  `XEdDSA` verification (about 18 us); the ML-DSA-87 verification (31 us) runs only after the classical one passed, so
  a forger that cannot forge `XEdDSA` never causes it. A quantum attacker that can forge `XEdDSA` can cause one
  ML-DSA-87 verification per request; every such request is bounded by what the node already bounds: the verification
  limit and its wait queue (ADR 0014 section 2.5.2), the intro ticket and rate limits (ADR 0021 section 2.7.1), the
  per-account floors. A request grows by 7 243 bytes, within the existing 64 KiB message cap. At the responder of CB1
  the extra work comes after the decryption and the record checks it already paid (ADR 0011 section 2.6.3, "DoS cost
  before rejection"). LOW, accepted. In the two-stage form of section 4.3 a sender with keys of its own passes stage 1
  and costs both signatures and the hash before stage 2 compares them with the holder; its bound is the challenge it
  must redeem first and the fetch limits of [ADR 0035 §2.7.3 and residual R13](0035-history-synchronisation.md#273-order-of-checks).
- **Bypass paths.** Every carrier of a device proof calls the one function of section 4.3. A `PreKeySignalMessage` goes
  through `bind` and so through it (ADR 0011 "Decrypt-then-bind", step 5); a bundle goes through the node's publish
  check and the sender's fetch check; the intro proofs and the batch go through the node's checks of ADR 0021 section
  2.7 and ADR 0014 section 2.5. The linking provisioning is not an exemption: the existing device signs a CB1 binding as
  the initiator with a PQ key that its own `DeviceList` lists, and the frame carries it. The new device answers with a
  `SignalMessage` that carries no binding (ADR 0025 section 9.9); the temporary key of a linking invitation has no
  `DeviceList` and no PQ key (section 8), and its read of the temporary queue is the temporary identity's form of
  section 4.4 (classical until milestone M2.6b), which the node never accepts on a custodian queue. The seal-only first
  message carries no device proof (section 4.2).
- **Strip and downgrade.** A message with one signature, or with a malformed second one, is refused; the new labels mean
  that no `.v1` verifier exists for a key of a `DeviceList` entry (no old path, ADR 0012 section 10.1), and the one
  `.v1` proof still read, the temporary key's read of its temporary queue until milestone M2.6b, is chosen by the
  queue's owner in the node's state and never by the request (section 4.4). A quantum forger of `XEdDSA` gains nothing
  by signing a `.v1` message. Mix-and-match of the two halves of two honest messages is impossible: both halves sign the
  same `M`.
- **Key substitution.** The PQ key is bound by the hash in a dual-signed entry, so an attacker that serves its own key
  must forge the list; ML-DSA-87 also binds the signature to the key (`tr`). A key that the same attacker lists in its
  own account gives it nothing: the signed bytes name the signer's account, device id and device authentication key,
  so the signature of another account's device does not verify under the entry of this one. Cross-account sharing of
  one public key is not refused (accounts do not see each other) and is harmless for that reason.
- **Revocation and expiry timing.** As CB1: no expiry; the key a proof names is judged by the held list at every bind
  and every node check; a revoked key's bundle, pool and intro queue are purged by the node (rows D15, D19 and D21 of
  ADR 0025 Appendix A), and a hash conflict revokes (section 3). Nothing in a proof outlives the entry.
- **Bootstrap and stale state.** A responder that has never seen the account verifies from the frame; a replayed first
  message changes nothing (ADR 0011 "Replay and delivery order"); a crash before the commit leaves nothing. The device
  PQ key is in the sealed record from creation, so a restart finds it; a restored older profile holds the same key (it
  is per device) and signs with fresh hedged randomness. Every stored join keeps the hash of each entry (section 3.4,
  "Stored forms"), so a restarted node, contact or owner device still joins a second hash of a held key to revoked.
- **Secrets.** ξ is the only new secret. It is drawn hedged (section 2.1), sealed at rest under the root key with the
  AAD of section 2.3, held in a zeroizing block while the profile is unlocked, expanded for one call, never logged,
  never in a message, and has no getter, no `Debug`, no `Display`, no `Clone` and no `Serialize`. The public key is
  not secret; the signatures are not secret but are never logged or stored by the responder of CB1. R8 of ADR 0012
  (stack residue of `ml-dsa`) applies as for the identity key. The sealed record is deleted in every transaction that
  deletes the sealed device authentication key, today the closing transaction of an account seal and the store of a
  seal of the own account (ADR 0022, "What stays until deletion"; section 9.2). The record opens with the root key and
  the device's public authentication key, which every list names, so keeping it after the device key is gone would
  leave a key that no allowed operation needs.
- **Canonical form of every signed input.** The signed bytes are rebuilt from authenticated values and never parsed.
  The hash is over exact-length bytes, 2 592 for the key behind a fixed prefix and kind byte; the key, the hash and
  the signatures have one length each, checked before any decode; the entry has one encoding (rule 1, the protobuf
  rebuild of the record check list); the frame has fixed-length fields only before its two length-prefixed records.
- **Randomness.** ξ is row 41 and the sealing nonce row 42 of ADR 0013 (section 9.2); the signing randomness is row 21.
  A repeated random input `R` (a virtual machine resumed twice, residual R4 of ADR 0013) does not repeat ξ across two
  profiles: two profiles have different root keys, so different `HK` and different ξ. Only a cloned profile repeats a
  draw, and a clone shares its device keys, so it lists one entry. An honest owner never signs a list that rule 2
  refuses (the planner check of rule 2).
- **Key-use separation.** The device PQ key signs the seven domains of section 4 only. The identity key never signs a
  device domain and the device PQ key never signs an identity domain; every domain is prefix-free against all others
  of all keys (registry test `no_two_signing_domains_are_prefix_related`). The identity ML-DSA key is never a device
  PQ key (rule 3).
- **Metadata.** The 2 592-byte public key identifies a device across its bundle fetches, prekey batches and intro
  requests; each of those messages already names the account and the device id, so a node learns nothing it did not.
  Inside the first message only the responder sees it.
- **How each rule is held** (mechanism first):

  | Rule | Held by |
  |---|---|
  | ξ never leaves its type; no `Debug`, `Display`, `Clone`, `Serialize`, getter | private field and type design; compile-fail probes `tests/ui/fail/device_pq_key_*.rs`, as `identity_pq_key_*` |
  | ξ is wiped on drop | a test bound to the real type of the secret field (as `the_pq_key_secret_field_zeroizes_on_drop`); a hand-written `ZeroizeOnDrop` marker is not evidence |
  | the pair types hold both secrets and leak neither | `DeviceKeys` and `DeviceSigner` have no `Debug`, `Display`, `Clone` or `Serialize`: one compile-fail probe per trait and type |
  | one drawing constructor, a root key required | visibility: `generate_hedged` takes `&RootKey`; the test constructor exists only under `test-support` (the existing locks) |
  | ξ read only by signing and sealing | visibility (`pub(in crate::local_protection)` for the seal read); no seed read exists, so no pinned seed-reader row is added |
  | both signatures required, in order | one verifier function (section 4.3) taking a proof type that cannot be built with one half; a negative test per part |
  | the read proof form follows the queue owner, never the request | the node's intro read path (section 4.4); a negative test per mismatched shape and owner, and the equal-work test of ADR 0021 section 2.14 for both shapes |
  | the device PQ key signs only device domains | a closed enumeration of the seven domains as the signer's argument |
  | one hash function, one label | one function; the registry test `the_spec_registry_matches_the_code` holds the string |

  This ADR adds no guard, no source scan and no clippy ban: each rule is a type or visibility rule, a compile-fail
  probe or a test of the existing registry check.
- **Tests and vectors.** Each part has a negative control that is refused: PQ signature stripped; PQ key of another
  entry; PQ key with a hash that is not the entry's; valid PQ signature with an invalid classical one and the reverse;
  PQ key equal to the identity key; two entries with one hash in one list; one key with two hashes (revoked and
  noticed); two keys with one hash in two lists (neither revoked by it); a list that carries a held key under another
  hash, refused as `CONFLICT` at a node with the key revoked and purged; a pinned key that a newer list relists under
  another hash after a restart of the contact, revoked; a read whose shape the queue's owner does not take (a classical
  read of a custodian queue; a dual read of a temporary queue while its proof is classical), refused; a read with one
  field of the PQ pair, refused at decode whatever the owner; a `DeviceList` of format 2, refused; the proptest of the
  join over all three cases of section 3.3, with three lists, in every order. Frozen vectors with an independent oracle
  (OpenSSL, as `identity_pq` has) for each domain: the hash, the sealed record, the 190-byte statement and one dual
  signature per message (AG9).

## 8. Which attacker it stops and what stays open (threat model section 2.12)

| Threat model item | Today | After this ADR is built |
|---|---|---|
| Active impersonation of a device session | open (R3): an attacker with a quantum computer opens a session, serves a bundle or reads the intro queue as a listed device | **stopped** for that attacker without the seed, and for one with the seed that does not add a device: it holds no ML-DSA secret of the device, so CB1, the bundle and the proofs fail at step 5 of section 4.3 |
| Mailbox and intro-queue proofs (R17) | open for the intro read and confirm | the intro read and confirm of a custodian queue are **closed**, and so are the batch and the bundle (the read of a temporary linking queue stays classical until milestone M2.6b, below); the mailbox registration, read, confirm and the `Put` proof (keys `MK`, `WK`) stay classical until the work of milestone M2.5a |
| First sight of an account | closed by the `AccountId` commitment | unchanged |
| False identity conflict | open, availability only | unchanged |

What stays open, each with its closer where it has one:

- **ADR 0027 R1 and R2.** A seed holder still lists a device of its own with its own PQ key and acts first; the notice
  reports it and the remedy is a new account. A device can learn late or never. Unchanged; section 3.5 adds the
  changed-hash case to the detection.
- **Libsignal's own handshake and ratchet authentication stay classical** (ADR 0012 R3, PQ-16): the identity-key
  signatures of the prekeys inside the bundle are classical, and the device bundle's PQ signature covers them, so an
  attacker cannot serve a bundle with prekeys of its own. Content keys are PQXDH and SPQR.
- **Messages are not signed by the device** except at the session start (ADR 0011 "What a device id proves"); the
  device id of a received message is a claim, as before.
- **The linking temporary identity** (`pigeon.linking-close.v1`, `pigeon.linking-confirm.v1`, the read of the
  invitation's temporary intro queue) has no `DeviceList` entry and so no device PQ key. It lives for the minutes of
  one linking. Its closer is the linking work of milestone M2.6b, before Gate M2 (threat model section 2.12, "Linking
  temporary identity"): the temporary identity gets an ML-DSA-87 half, and the close, confirm and temporary intro-read
  proofs carry both signatures, checked against the keys of the verified bundle bound to the queue (section 4.4).
- **The device PQ key of a compromised unlocked device** is exposed with the device, like its `XEdDSA` key; it is
  replaced by a revoke and a link. No claim is made against a device that holds its keys in memory under an attacker.
- **The history request** is classical until its own design fixes its domain (section 9.1, row V1).

## 9. Open values, follow-on edits and build order

### 9.1 Open values and their answers

| Id | Value | Where it is needed | State |
|---|---|---|---|
| V1 | The domain, the signed bytes and the node binding of the history request | section 1, 6.1 | **Owned by the history synchronisation design**, ADR 0035 rule (e) (designed in milestone M2.0c, built in milestone M2.10). This ADR fixes the rule it follows: both signatures by the construction of section 4.1, the PQ key's hash checked against the active entry, one verifier (section 4.3), +7 243 bytes per request |
| V2 | Whether the defaults of the intro budget change now that a record-carrying first message is 64 KiB (ADR 0021 section 2.7.1) | ADR 0021 byte budgets | **Decided on 2026-12-10: no default changes** (below) |
| V3 | The grant-only message that a write-key rotation sends to every device of every accepted correspondent starts a session and carries the records: 64 KiB instead of 16 KiB (ADR 0021 section 2.6.1 cost) | rotation cost, ADR 0021 | **Decided on 2026-12-10: accepted as it is** (below) |

**V2, the intro budget: every default and floor of ADR 0021 section 2.7.1 stays** (the budget of one sixteenth of
the network quota, the queue cap `max(budget / 64, 1 MiB)`, the divisor `d` = 4, the source-prefix share of 1/64, the
validation floors of 16 MiB and 1 MiB). At a 1 GiB quota a queue then holds 16 record-carrying first messages instead
of 64, one source prefix 4 of them in one queue instead of 16, and 16 over all queues of the node instead of 64.
Reasons:

- The budgets are in bytes and an attacker already chooses its blob size up to 256 KiB, so it fills a queue or its
  share with as few tickets today as after this change: its cost per stored byte, and the bytes it can hold, do not
  change. Only honest capacity counted in first messages falls.
- Raising the caps four times to keep the old counts would raise the admitted worst case of a node by the same
  factor, which the defaults of ADR 0021 section 2.14.2 size to a 2 GiB host.
- The loss is availability only and bounded: a device that reads and confirms frees its queue and the writers'
  shares; a full queue answers its explicit "full" error and the sender retries later, as for any full queue. Only a
  session start through the intro queue takes 64 KiB; any other intro message keeps the 16 KiB floor. An operator who
  expects many strangers raises the quota or the intro budget, both validated settings.

**V3, the rotation cost: accepted as it is.** A grant-only message that starts a session is a frame of version `0x02`
in the 64 KiB bucket (the smallest frame, 19 475 bytes, plus a grant of at most 585 bytes, fits its 62 459 bytes of
room); on a two-way session it stays 4 KiB. Reasons: a rotation runs only after a revoke of one of the account's own
devices (ADR 0021 section 2.6.1), an action of the account that no other party can trigger; the 64 KiB messages go
only to the devices of accepted correspondents that have no send-ready session with the rotating device, at most 127
active devices per correspondent, once per network and rotation. Not taken: a session start without the records for
a correspondent that already holds them; it would be a second frame form, and the receiver would need a lookup before
the decrypt-then-bind step (ADR 0011 section 2.6.2, decision B).

The build of milestone M2.6a changes the frame with these answers; the history request waits for V1.

### 9.2 Edits that the build makes (none is made here)

| Document | Edit |
|---|---|
| ADR 0001 section 2.3.1 | new rows: `pigeon.device-pq-key-hash.v1` (28, hash prefix), `pigeon.random.device-pq-key.v1` (30, HKDF info), `pigeon.random.device-pq-key-nonce.v1` (36, HKDF info), `pigeon.store.device-pq-key.v1` (29, AEAD associated data); six new signing domains (`pigeon.device-list.v3`, `pigeon.device-bundle.v2`, `pigeon.prekey-batch.v2`, `pigeon.session-binding.v2`, `pigeon.intro-read.v2`, `pigeon.intro-confirm.v2`) with five old strings marked retired (`pigeon.device-list.v2`, `pigeon.device-bundle.v1`, `pigeon.prekey-batch.v1`, `pigeon.session-binding.v1`, `pigeon.intro-confirm.v1`) and `pigeon.intro-read.v1` kept for the temporary device key of a linking invitation only, until the linking work of milestone M2.6b changes that proof (section 4.4); closest pairs: each new `.v2` or `.v3` differs from its old neighbour at its last byte (bytes 20, 22, 21, 24, 19 and 22, in the order of the list), and `pigeon.device-pq-key-hash.v1` from `pigeon.device-list.v2` at byte 14 |
| ADR 0011 | the `DeviceList` row of section 2.2 and "Fields and caps" (entry 86 bytes, cap 640, fixed part 9 459, bound 64 499; the `DeviceList` `format` 3, section 3.1); merge list points 1, 3, 5 (the pairs keep the hash, store format 7, section 3.4), 6.2, 6.3 and 6.6 (hash, conflict, counts, the 640-entry cap), 7.1 (the hash among the entry fields) and 7.7 (the node's stored join under format `0x03` and the contact store format 7, section 3.4); "The records in the first message" (frame version 0x02, sizes of section 6.3, the seal-only form of section 4.2); CB1 "What it does not give" (post-quantum authentication) |
| ADR 0012 | R3 and R17 closers; section 10.2 rows V5 (`DeviceList` format 3), V6 (the device-key domains and their second signature) and V15 (frame version 2, floor and newest 2), and rows for the key and the hash; section 2.8, the bullets "Device authentication keys stay `XEdDSA`" and "What it does not give"; section 10.6, "Which records" and "Not given", and its sizes |
| ADR 0013 | rows 41 (ξ, hedged, as row 9) and 42 (the nonce of the sealed device PQ key); row 21 names both PQ keys; the shared context helper covers ten domains; the row numbers are reserved in the inventory of [ADR 0013 section 3.3](0013-randomness.md#33-inventory-every-random-value-with-a-security-role) |
| ADR 0014 | section 2.6.1 (bundle fields, domains, the batch), section 2.8.1 (the caps of section 6.1; per account below 2 MiB), section 2.4 (the stored join keeps the hash per entry under format `0x03`; a list that carries a held key under another hash is `CONFLICT` and teaches the revocation, section 3.4; the 640-entry cap of the join and of its stale step) |
| ADR 0021 | section 2.7 (the two proofs and the domains), section 2.7.1 (the two forms of `ReadIntro` and the stand-in entry of section 4.4; the counts of V2 at the unchanged defaults), section 2.14 (the equal work for each request shape, section 4.4), section 2.12.1 (the wire caps: `ReadIntroRequest` 7 431 and `ConfirmIntroRequest` 10 247 bytes, section 6.1) and the "at most 3 004 bytes (section 2.12.1)" statement of section 2.7.1 item 3 (10 247), the first-message sizes and the 16 KiB statements of sections 2.0, 2.6.1 (the cost of V3) and 2.7.1 |
| ADR 0022 | "What stays until deletion": the closing transaction, and the store of a seal of the own account, delete the sealed device PQ key record with the device key (section 7, "Secrets"); section 2.6: the seal-only first message is not a frame of version `0x02` and counts its `DeviceList` with the entries of section 3.1 (section 4.2) |
| ADR 0025 | section 9.9 reply: `permanent_device_pq_key_hash` (32 bytes) after the device key, reply version 2; A9, account creation and recovery list the hash; Appendix A rows D15, D19 and D21; section 10 |
| ADR 0027 | sections 2.1 and 10: the observed set keeps the hash and its cap is the list cap (640) |
| `docs/security/threat-model.md` | section 2.12 items "Active impersonation of a device session" and "Mailbox and intro-queue proofs" |
| code | `limits.rs` of the three files above (`MAX_DEVICE_ENTRIES` 640, the caps of section 6.1, the compile-time assertions), `identity.proto`, `directory.proto`, `mailbox_v1.proto`, the signing-domain registry, `crates/crypto` (`DevicePqKey`, `DeviceKeys`, the verifier, the sealed record), vectors `docs/adr/vectors/0032-*.json` |

### 9.3 Build order

Milestone M2.6a: the key, the entry field and its rules, the bundle and CB1 with the frame. Milestone M2.6b: the intro
read and confirm and the one-time prekey batch. Milestone M2.10: the history request. All before Gate M2 (ADR 0012
R3). The entry cap changes with the first of them, so a list of the new layout never exceeds the record cap.

## Consequences

- **A client** draws and seals one more key per device, signs each of seven messages twice (177 us more per signature)
  and keeps the PQ public key of every device it sends a first message from (inside the frame only). A first message
  is at least 64 KiB: a conversation start costs four times the bytes it did, once per session. Linking carries 32
  bytes more in the reply (section 9.2). A device that loses its sealed PQ key record is a lost device: it is replaced
  by a revoke and a link.
- **A node** verifies one more signature on every bundle, batch, intro read and intro confirm (31 us on top of 18 us),
  keeps 32 bytes more per join entry and up to 1.76 MiB per account instead of under 1 MiB, and serves a bundle of up
  to 9 336 bytes. An intro queue holds fewer first messages (V2).
- **The protocol** gets one more required field in each of seven messages and one in the list; every old fixture and
  vector is regenerated; nothing reads an old form.
- **A contact or a custodian** learns nothing new from a signature: the public key travels with it and is already
  bound to the account and the device id.
- **The threat model** reduces its two open items of section 2.12 as shown in section 8 once the build lands, and
  moves the rest to the review of the classical parts.

## Alternatives rejected

- **Options 0, 1 and 2** (section 5).
- **The PQ public key inside the `DeviceList` entry instead of its hash.** 2 592 more bytes per entry would put 640
  entries at 1.7 MB, far over the 65 520-byte record cap; the cap would have to drop to about 20 entries. The hash
  keeps the entry at 86 bytes and the key travels where it is used.
- **The PQ key fetched from a node when needed.** A first message would depend on a lookup, which ADR 0011 section
  2.6.2 rejected (decision B), and the node learns which accounts talk.
- **A cache of the public key at the node** so that a request carries only its hash. It makes the node stateful per
  device and saves 2 592 bytes per intro request; the cap of section 6.1 would still have to cover the first request.
  Not taken; it can be added later as a pure optimisation, with no change of what is signed.
- **A new bucket between 16 KiB and 64 KiB.** The smallest frame is 19 475 bytes, so a bucket of 32 KiB would hold a
  two-device first message and save about half its bytes; it would add a padding value that every reader, the node
  budgets and the traffic analysis of ADR 0021 section 2.0 would have to carry, and the ladder's rule "never below 16
  KiB, the smallest that holds it" already decides. Not taken.
- **The same domain strings with the layout changed in place.** It keeps the registry smaller and breaks ADR 0012 AG1:
  the `XEdDSA` signature itself would not tell the two definitions apart. The retired strings stay registered in
  either case, one row each.
- **A PQ key per device derived from the seed and the device id.** Every device holds the seed, so every device could
  derive every other device's PQ key: no separation, the failure of option 0 again.
- **A key that rotates in place** with a new hash in the same entry. It would make the hash mutable and give the join
  a case for which it has no order; a rotation is a new device.

## Sources

- Code read for the values: `crates/crypto/src/identity_pq.rs` (the wrapper, `OneShotBlock`, the lengths 2 592 and 4
  627), `crates/crypto/src/device_auth.rs` and `local_protection/device_key_wrap.rs` (the model of the device key and
  its sealed record), `crates/proto/src/identity_records/limits.rs`, `crates/proto/src/directory/limits.rs`,
  `crates/proto/src/mailbox_v1/limits.rs` (the rule of each cap: content plus `FIELD_OVERHEAD`, 12, per field),
  `crates/proto/src/session_binding.rs` (the 190 bytes), `crates/proto/src/signing_domains.rs` (the registry lists),
  `crates/core/src/padding.rs` (`PADDED_PLAINTEXT_BYTES`: 1 024, 13 312, 62 464, 258 048).
- The arithmetic of sections 6.1 to 6.4 is the formulas written there; each figure reproduces with integer arithmetic
  from the constants of those files (for example `9 459 + 86 x 651 = 65 445` and `19 400 + 75 x 2 = 19 550` for a
  frame with two listed devices).
- ADR 0011 sections 2.6.2 to 2.6.5 (first message, CB1, merge list, frame and sizes), ADR 0012 sections 2.8, 3.4
  (timings of ML-DSA-87: sign 177 us, verify 31 us), 8 (R3, R8, R17), 10.1 (the pre-release amendment, AG1 to AG9),
  10.6 and 10.7, ADR 0013 section 3.3 (rows 3, 9, 21, 23, 28), ADR 0014 sections 2.4, 2.6.1 and 2.8.1, ADR 0021
  sections 2.0, 2.6.1, 2.7 and 2.12, ADR 0025 section 9.9 and Appendix A, ADR 0027 sections 2.1, 2.4 and 10, ADR 0009
  section 2.7, the threat model section 2.12.
- FIPS 204 (ML-DSA, the context string and `tr`, the sizes of table 2); the ML-DSA-87 known-answer vectors and the
  cross-check against OpenSSL of ADR 0012 section 10.7 condition 8, which the vectors of this construction repeat.
