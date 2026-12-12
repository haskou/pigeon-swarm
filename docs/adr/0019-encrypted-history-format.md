<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# ADR 0019 — Encrypted history format: cipher, subkeys under `HistoryKey`, header and chunks

- Status: **Accepted** (2026-12-10; proposed 2026-10-24).
- **Custom construction** (threat model section 3; a custom construction is always flagged for review): it composes
  standard parts (HKDF-SHA256, AES-256-GCM,
  the STREAM chunking of Hoang, Reyhanitabar, Rogaway and Vizár, the hedged derivation of ADR 0013) in a layout of
  Pigeon's own. The review checklist is section 5; its review against the built code on 2026-12-05 found no failed
  item and is recorded there. Format version 1 is built in `crates/crypto/src/history` (header,
  seal, open, the padded-plaintext type and the vector tests). No code outside `crates/crypto` calls it, no history
  object is uploaded, and the synchronisation is not built yet (section 7, F4). The padding scheme is decided (section
  2.11); the padding function that applies it is not built yet, so no history object can be made in a product build.
  The local chat history of the SDK (ADR 0028 section 2.10) is a different thing: it lives in the profile database and
  does not use this format.
- Date: 2026-10-24
- Amended 2026-12-10: sections 2.3 (rules 5 and 6), 2.10, 4 and 8 follow the decision of 2026-11-03 on history access
  after a revoke (threat model section 2.6, "History after a revoke"): no epoch keys, no automatic wipe, and a node that
  serves, stores and deletes a history object only for an active device of the account's `DeviceList`.
- Amended 2026-12-10: section 2.11 decides the padding scheme, the bucket values and the maximum history object size
  (O1, O2); sections 1, 2.7, 2.10, 2.12, 4, 5 and 7 follow it.
- This ADR fixes: (1) the cipher, the labels of the subkeys derived from `pigeon.history.v1` and the block format, with
  a test vector; (2) the history object header, which carries a key version and a cipher id (ADR 0012 PQ-6).
- Rules this note relies on: the history key and the seed (ADR 0001 sections 2.1.1 and 2.4.1); the seed reaches a new
  device (ADR 0025 section 10 step 2); invariants 3 and 5 on secrets (ADR 0001 section 2.7.2); recovery from the seed
  (ADR 0001 section 2.5.2); padding buckets (ADR 0021 section 2.0); what each actor can learn
  ([threat model section 2](../security/threat-model.md#2-attacker-classes))
- Inputs: ADR 0001 section 2.4.1 (the `HistoryKey` root and vector 1) and section 2.3.1 (the registry of `pigeon.` strings); ADR 0004
  (only `crates/crypto` holds cryptographic libraries); ADR 0002 section 2.7.1, the wrap (AES-256-GCM through
  libsignal's `signal_crypto`); ADR 0012 section 10.1 (AG1 to AG9), section 10.2 (rows V1 and V13), section 10.3 (Q1); ADR 0012 §2.9, PQ-6; ADR 0013 §3.2, §3.3,
  §3.8; the version-floor pattern of `crates/crypto/src/local_protection/database_key.rs` and `format.rs`
- Normative vector file: `docs/adr/vectors/0019-history-v1.json` (section 3)
- Where the values are: **the values of sections 2 and 3 are in this ADR and in its vector file, and there is no
  design section that holds them.** Other documents cite them and do not define them. These entries repeat a part of
  them: the two registry rows of sections 2.3 and 2.4 (ADR 0001 section 2.3.1), inventory row 22 (ADR 0013 section
  3.3) and row V13 (ADR 0012 section 10.2). Format version 1 is implemented in `crates/crypto/src/history`.
- Non-goals: the history synchronisation protocol (where objects live in the DHT, how a device lists them, deletion,
  the payload schema).

## 1. Context

ADR 0001 section 2.4.1 derives `HistoryKey = HKDF-SHA256(salt = none, IKM = the 64 ASCII seed bytes, info = "pigeon.history.v1",
L = 32)` and calls it a **root**: "the cipher, the object format and any sub-keys are fixed by the later history-format
ADR (derive sub-keys from `HistoryKey` with HKDF-Expand and new infos). Until then it must not be used directly as an
AEAD key". Account state and history are to be stored in the swarms, encrypted with a key derived from the seed (not built yet; the
design of the synchronisation is [ADR 0035](0035-history-synchronisation.md), accepted, and the build is milestone M2.10),
and recovery ([ADR 0001 section 2.5.2](0001-seed-and-identity-derivation.md#252-recovery)) reads them on a new device from
the seed alone. ADR 0012 section 10.2 row V13 and item PQ-6 (ADR 0012 section 4) require the object header to name a
key version and a cipher id inside the authenticated bytes, with floors, a frozen vector and a downgrade test.

Properties the format must have:

1. **Only the account decrypts.** Every device of the account holds the seed (ADR 0025 section 10 step 2), so every device can
   read and write; no node can (ADR 0001 section 2.7.2 invariant 5).
2. **Recovery from the seed alone.** No random value that is not stored in the object itself may be needed to read
   it: a new device has the seed and the objects, nothing else.
3. **Many objects for life under one root.** An account writes history objects for years; the nonce scheme must not
   run into a birthday bound.
4. **Large objects.** Truncation, reordering, splicing between objects and extension must be detected.
5. **Agility.** A new cipher or a new history key (`pigeon.history.v2`) is introduced by re-encryption with the same
   seed and without a new account (ADR 0012 section 10.4; ADR 0012 §2.9).
6. **Canonical bytes.** One plaintext, under one object id, has exactly one encoding; anything else is refused before
   any key derivation or AEAD work (a rule of the project).
7. **No exact length on the wire.** A swarm node sees the length of what it stores; every history object's plaintext is
   padded before sealing (section 2.11), so the length a node sees is a padded one: one of five object sizes (section
   2.11, decided 2026-12-10). No object leaves the device before the padding function is built.

## 2. Decision

### 2.1 Summary

```
HistoryKey_k   = HKDF-SHA256(salt = none, IKM = seed (64 ASCII bytes), info = root label of key version k, 32)
                 key version 1: root label "pigeon.history.v1"  (ADR 0001 section 2.4.1)
object_id      = 32 bytes, fresh per encryption, hedged (ADR 0013 §3.2; section 2.4)
header         = format_version (1) ‖ cipher_id (1) ‖ key_version (1) ‖ object_id (32)          35 bytes
object_key     = HKDF-Expand(PRK = HistoryKey_k, info = "pigeon.history.object-key.v1" ‖ 0x00 ‖ header, 32)
chunk i        = AES-256-GCM(object_key, nonce_i, AAD = header, plaintext[65536·i .. 65536·(i+1)])
nonce_i        = 0x00 × 7 ‖ u32 BE i ‖ final_flag            final_flag = 0x01 on the last chunk, 0x00 before it
object         = header ‖ chunk 0 ‖ chunk 1 ‖ … ‖ chunk n-1        (each chunk = ciphertext ‖ 16-byte tag)
```

Format version 1, cipher id 1, key version 1. The whole header is the AEAD additional data of every chunk and is
also inside the HKDF `info` of the object key.

### 2.2 Cipher

**Cipher id 1 = AES-256-GCM** (NIST SP 800-38D; 96-bit nonce, 128-bit tag), through libsignal's own implementation
`signal_crypto::Aes256GcmEncryption` / `Aes256GcmDecryption` at the pinned commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d`
(tag `v0.105.4`, ADR 0001 section 2.8.1), the same implementation `crates/crypto/src/local_protection/seal.rs` already uses for
the root-key and database-key wraps (ADR 0002 section 2.7.1). Cipher id 1 names the whole suite, not only the block
cipher: AES-256-GCM, the object key of section 2.3, the nonce of section 2.4 and the 65 536-byte chunk of section 2.6.
A change to any of them is a new cipher id (ADR 0012 section 10.1 AG2).

Why AES-256-GCM:

- It is already in the crate, through libsignal, so no new cryptographic dependency enters the graph (ADR 0004; the project allows only libsignal, OpenMLS or crates fixed by an ADR). ADR 0012 F13 and its inventory row "History and
  account state in swarms" already assume it.
- A 256-bit key leaves about 128 bits against Grover (ADR 0012 §2.9); no post-quantum change is needed.
- `signal_crypto` is built on RustCrypto `aes` 0.9.3 and `ghash` 0.6.0 (read in `rust/crypto/src/aes_gcm.rs` at
  `b2a5c30`), which run in constant time without AES-NI too (fixsliced software AES), so the web build is covered.
- Its counter is 32-bit (`Aes256Ctr32`, starting at 2 for the first data block); a chunk of 65 536 bytes is 4 096
  blocks, far below a wrap.

Implementation note read in the source: `Aes256GcmDecryption::decrypt` writes the plaintext into the buffer **before**
`verify_tag` runs, so a chunk's bytes must not be used or copied out until its tag verified (the same rule as
`open_block_into` in `seal.rs`).

### 2.3 Key schedule and subkey labels

**Per purpose, per object; no epochs.** `HistoryKey_k` is never an AEAD key. Each purpose under it has its own HKDF
label, and the content purpose derives one key per object from the header:

| Level | Value | Derivation | Label (HKDF `info` prefix) | Bytes |
|---|---|---|---|---|
| Root | `HistoryKey_k` | HKDF-SHA256 over the seed, no salt (ADR 0001 section 2.4.1) | `pigeon.history.v1` for key version 1 | 17 |
| Purpose "object content" | `object_key` (one per object) | `HKDF-Expand(PRK = HistoryKey_k, info = label ‖ 0x00 ‖ header, L = 32)` | `pigeon.history.object-key.v1` | 28 |

Rules:

1. **Expand only.** `HistoryKey_k` is a uniformly random 32-byte HKDF output, so it is used directly as the PRK of
   HKDF-Expand (RFC 5869 §3.3: "the extract part may be skipped" when the input is already a strong key). In the
   `hkdf` 0.13 crate this is `Hkdf::<Sha256>::from_prk(history_key)`; in OpenSSL it is `mode:EXPAND_ONLY`.
2. **The `info` is `label ‖ 0x00 ‖ header`** (the 35 header bytes of section 2.5; 64 bytes in all). The label never
   contains `0x00` and the header has a fixed length, so one `info` has one parse (the convention of ADR 0013 §3.2).
   Putting the header in the `info` binds the key to the cipher id and the key version as well as to the object id:
   the same object key is never used under two ciphers or two key versions.
3. **A new purpose under `HistoryKey_k` gets a new label** `pigeon.history.<purpose>.v<N>` with the same shape
   (`HKDF-Expand(HistoryKey_k, label ‖ 0x00 ‖ fixed-length context)`), registered in ADR 0001 section 2.3.1 and in this
   table by addendum. The expected next one is the locator of objects in the DHT key space, which belongs to the
   history synchronisation work (F4); this ADR does not fix it.
4. **Key versions.** A key version is a `u8` mapped to a root label by this table, never computed from the number:

   | Key version | Root label | State |
   |---|---|---|
   | 0 | — | reserved, never valid (below every floor) |
   | 1 | `pigeon.history.v1` | current |

   Rotation (ADR 0012 section 10.2 V1 and V13) is a new row (`2` = `pigeon.history.v2`, the **same seed**), introduced by an ADR
   that says why. Writers then write the new version, a background rewrite re-encrypts every live object (a new
   object id each, section 2.4), readers keep both roots, and the floor rises when the window of section 2.9 closes.
   There is nothing to store: every `HistoryKey_k` is re-derived from the seed.
5. **No per-epoch keys.** Every epoch key would be derivable from the seed by every device, by design (property 2), so
   epochs would give no forward secrecy and no exclusion of a revoked device; they would only add state. The per-object
   key already gives key separation between objects. Confirmed by the decision of 2026-11-03 on history access after a
   revoke
   ([threat model section 2.6, "History after a revoke"](../security/threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed)),
   which replaced an earlier design with history epoch keys and an automatic wipe.
6. **Revocation does not rotate the history key.** A revoked device kept the seed (ADR 0025 section 10 step 3: "the seed
   cannot be recalled") and can derive `pigeon.history.v2` as well as v1. Only a new account (a new seed) cuts it off.
   This is a property of ADR 0001 section 2.5.2, stated in section 2.10, and it is the residual that the threat model
   records in
   [section 2.6, "History after a revoke"](../security/threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed).
   Confirmed by the same decision of 2026-11-03: what a revoke changes is whom an honest node serves (section 2.10, "Who
   a node serves"), not the key.

### 2.4 The object id and the nonces

**One random value per object, nonces derived.** The only random input of an encryption is the 32-byte `object_id`.
It is drawn fresh for **every** encryption (a rewrite of the same content, a re-encryption under a new key version,
a retry: always a new id) and is never the logical name of the content. The chunk nonces are derived from the chunk
index (section 2.6), which is unique inside one object, and the object key is unique per object id, so no
(key, nonce) pair is ever used twice as long as object ids do not repeat.

**How the object id is made** (row 22 of the inventory of ADR 0013 section 3.3; ADR 0013 §3.3). It is hedged per
ADR 0013 §3.2, bound to the plaintext as an AEAD nonce is (ADR 0013 goal G2):

```
R        = 32 fresh bytes from the OS generator (the aborting draw path of ADR 0013 §3.6; an all-zero R aborts)
S        = HK, the client hedge key (ADR 0013 §3.2), 32 bytes
X        = u32 BE len(plaintext) ‖ plaintext              (the variable-length form ADR 0013 §3.2 allows)
domain   = "pigeon.random.history-object-id.v1"            (34 bytes)
context  = format_version ‖ cipher_id ‖ key_version ‖ u64 BE process start time (ms) ‖ u64 BE process counter
object_id = HKDF-Expand(HKDF-Extract(salt = R, IKM = S ‖ X), domain ‖ 0x00 ‖ context, 32)
```

`X` is the **whole plaintext** (the padded plaintext of section 2.11), so the object id cannot be computed until the
writer holds all of it, and the id is in the header, which is the AAD and the key `info` of chunk 0. **Cipher id 1
therefore has no streaming writer**: a writer buffers the full padded plaintext (up to the product cap, O1) before it
seals the first chunk. Streaming applies to the reader only (section 2.7 step 10). A streaming writer needs a new
cipher id with another object-id construction (for example a random id that is not bound to the plaintext, with the
nonce-misuse trade-off that ADR 0013 G2 discusses); this ADR does not provide one.

Writing history needs the seed, which lives in `SQLCipher`, so a profile is always unlocked and `HK` always exists
when an object is written: there is no "OS only" fallback for this row. The process start time and counter are the
ones of ADR 0013 row 10 (read through the `pigeon_platform::clock` port).

Why each part:

- **Uniform R:** the object id is a uniform 256-bit value, independent of everything else.
- **Constant or broken R:** two encryptions get the same object id only if they have the same `HK` (same device and
  profile), the same counter and start time **and** the same plaintext and versions. Then they produce the same object
  byte for byte, which reveals only that it was written twice; there is no keystream reuse and no GHASH key leak.
  Different devices have different `HK`, so even under a shared broken generator their ids collide only with
  negligible probability (a collision of two HKDF outputs under different secrets).
- **Bound on objects per key version.** Object ids are 256-bit values; the probability that any two of `q` objects
  share one is below `q² / 2^257`, under 2^-128 for `q = 2^64` objects. No account comes near that, so no counter or
  rotation is kept for it. Per object key, the number of GCM invocations is the number of chunks, at most 65 536
  (section 2.7), against the 2^32 limit of NIST SP 800-38D §8.3; and every nonce under one key is distinct by
  construction (SP 800-38D §8.2.1, deterministic construction), not by chance.
- **Why not random 96-bit nonces under one long-lived key:** that is the 2^32-invocation birthday bound of
  SP 800-38D §8.3 counted over every chunk the account ever writes, with no separation between objects (section 6).
- **Re-seed of a lost object.** A device that restores a lost history object re-encrypts it under a new object id,
  never re-uploads it under the old one ([ADR 0033](0033-swarm-placement-capacity-and-loss.md) section 2.6, rule (e)).

### 2.5 Header layout (format version 1)

| Offset | Length | Field | Values | Role |
|---|---|---|---|---|
| 0 | 1 | `format_version` | `1`; `0` reserved | Layout of the header and of the chunk sequence. Read first: it chooses the parser |
| 1 | 1 | `cipher_id` | `1` = section 2.2 suite; `0` reserved | AEAD, object-key derivation, nonce and chunk size |
| 2 | 1 | `key_version` | `1` = `pigeon.history.v1`; `0` reserved | Which `HistoryKey_k` is the PRK (section 2.3 rule 4) |
| 3 | 32 | `object_id` | any | Fresh per encryption (section 2.4) |

**Every header byte is authenticated twice**: all 35 bytes are the AES-GCM additional data of every chunk, and all 35
bytes are in the HKDF `info` of the object key (section 2.3 rule 2). This satisfies ADR 0012 section 10.1 AG1 (the version is
inside the bytes its own authenticator covers) and PQ-6 item 1 (key version and cipher id inside the AAD). Changing
any header bit gives a different object key **and** a different AAD; the vector run checked all 280 single-bit flips
of vector A's header and every one fails the tag check, both with the key re-derived from the edited header and with
the original key and the edited AAD (section 3, `negative`).

The values `format_version`, `cipher_id` and `key_version` are also **read before** any key derivation to refuse what
the reader does not accept (section 2.7). That early read is only a parser selector; the security decision is the
authentication above (AG1).

No other field: the plaintext length is implied by the object length (section 2.6), and the kind of payload
(history segment, account state) is **inside** the plaintext, defined by the payload schema of the synchronisation work, so a node cannot read it (section 2.10). There is no reserved byte: a change is a new format version (AG2).

### 2.6 Chunk format

STREAM (Hoang, Reyhanitabar, Rogaway, Vizár, CRYPTO 2015), in the layout of RustCrypto `aead` 0.5.2
`stream::StreamBE32` and of Tink's AES-GCM-HKDF streaming AEAD (7-byte prefix ‖ u32 BE counter ‖ last-segment byte),
with a per-object key and a zero prefix, as age does with its per-file payload key:

- The plaintext is cut into chunks of exactly **65 536 bytes**; the last chunk holds the rest, 1 to 65 536 bytes.
  An empty plaintext is one chunk of 0 bytes. So `n = max(1, ceil(len / 65536))` chunks.
- Chunk `i` (from 0) is sealed with `nonce_i = 0x00 × 7 ‖ u32 BE i ‖ final_flag`, where `final_flag` is `0x01` for
  chunk `n - 1` and `0x00` for every other chunk, and with the 35-byte header as AAD. Its stored form is the
  ciphertext followed by the 16-byte tag (65 552 bytes for a full chunk).
- **Canonical form.** Only the encoding above is valid. In particular a plaintext whose length is a non-zero multiple
  of 65 536 ends with a **full** final chunk, never with a full non-final chunk followed by an empty final one (age's
  rule: the final chunk "MUST NOT be empty unless the whole payload is empty"). The reader refuses that second form as
  malformed before any key derivation, although its tags would verify (vector E).

What it protects against, each with a vector in section 3:

| Attack on the stored bytes | Why it fails |
|---|---|
| Truncation at a chunk boundary (drop the last chunk) | The new last chunk was sealed with `final_flag = 0x00`; the reader opens it with `0x01`, the tag fails |
| Extension (append a chunk) | The former last chunk was sealed with `0x01`; it is now opened as non-final, the tag fails. Vectors: C followed by a copy of its final chunk, D followed by a copy of its final chunk (section 3) |
| Reordering, dropping or repeating a middle chunk | The index is in the nonce |
| Splicing chunks or a body from another object | Another object has another object key (another `object_id` in the HKDF `info`) |
| Editing the header (version, cipher, key version, object id) | Refused by the version checks, or a different key and AAD (section 2.5) |
| Any byte of a ciphertext or a tag | GCM tag |

Why 65 536 bytes: the per-chunk overhead is 16 bytes (0.024 %), a streaming reader needs one chunk of buffer, age uses
the same size, and the counter stays far from a wrap (section 2.2). The size is part of cipher id 1.

### 2.7 Reading: order of checks and size limits

The reader takes the object bytes, the account's `Seed` (to derive `HistoryKey_k`), a **plaintext cap** and, when the
object was reached through a reference, the **expected object id**. In this order, and nothing after a refusal:

1. Empty input: `Malformed`.
2. Byte 0, `format_version`: below `MIN_FORMAT_VERSION` → `FormatVersionBelowFloor`; above `FORMAT_VERSION` →
   `FormatVersionUnknown`. Checked on the first byte alone, before the length, as `WrappedDatabaseKey::from_bytes`
   does, so an object of another version gets the version error whatever its length.
3. Fewer than 35 bytes: `Malformed`.
4. `cipher_id` below `MIN_CIPHER_ID` → `CipherBelowFloor`; above `CIPHER_ID` → `CipherUnknown`.
5. `key_version` below `MIN_KEY_VERSION` → `KeyVersionBelowFloor`; above `KEY_VERSION` → `KeyVersionUnknown`.
6. If an expected object id was given and differs (compared on public bytes; it is not secret): `ObjectIdMismatch`.
7. Body length `B = len − 35`. With `F = 65 552`: `B < 16` → `Malformed`; `B mod F` in `1..=15` → `Malformed`;
   `B mod F = 16` with `B > F` (an empty final chunk after a full one) → `Malformed`. Otherwise the chunk lengths
   follow from `B` alone (all `F` but the last, which is `B mod F`, or `F` when `B mod F = 0`).
8. Plaintext length `B − 16·n` above the caller's cap, or above the format ceiling of `2^32 − 1` bytes →
   `TooLarge`.
9. Only now: derive `HistoryKey_k` and `object_key`, then open the chunks in order. Any failed tag →
   `AuthenticationFailed` (one error for every chunk and every cause; it carries no index, no byte and nothing
   secret).
10. The plaintext is returned **only after every chunk, the final one included, verified**. On any failure the
    partial plaintext buffer is wiped (`Zeroizing`) before the error leaves. A later streaming reader may hand out
    chunks earlier only if its type says they are unconfirmed until the end, and only after an ADR addendum.

Size limits:

- **Format ceiling: `2^32 − 1` plaintext bytes** (so at most 65 536 chunks; the `u32` length in the hedged `X` of
  section 2.4 sets it). It is a property of the format, not a product limit.
- **Product cap: a validated configuration value** passed by the caller on every read and write, at most the format
  ceiling; there is no default inside `crates/crypto` (a rule of the project: configurable values live in validated files). Its
  value for history objects is decided in section 2.11 (O1, decided 2026-12-10): 1 048 285 bytes of padded plaintext,
  so `max_object_len` is 1 048 576 bytes (1 MiB). The object size that a transport
  may accept before reading the body follows from it:
  `max_object_len(cap) = 35 + cap + 16 · max(1, ceil(cap / 65536))`, checked by the transport before it downloads or
  allocates (a rule of the project: "everything that arrives from the network is validated with size limits before it is processed"). The cap applies to the **padded** plaintext (section 2.11).

Errors are one typed `thiserror` enum in `crates/crypto` (the names above), with no secret data and no echo of input
bytes.

### 2.8 Writing

1. Take only a **padded** plaintext (section 2.11) and refuse one above the caller's cap or the format ceiling
   (`TooLarge`).
2. Draw the object id (section 2.4), with `FORMAT_VERSION`, `CIPHER_ID` and `KEY_VERSION` as written (always the
   newest, AG4).
3. Build the header, derive `object_key`, seal the chunks of section 2.6.
4. **Write check:** open the object just written with the same reader before it leaves the device, as the wraps do
   (ADR 0002 section 2.5.1 step 5). A fault while sealing would otherwise lose history silently.

The whole padded plaintext is needed before step 2 (section 2.4), so the writer is not streaming.

Secret types (ADR 0001 section 2.7.2 invariant 3, ADR 0001 section 2.7.1): `HistoryKey` already is one, a crate-private
wrapper of the root `HistoryRoot` of `crates/crypto-primitives/src/seed.rs`, which has no byte exit and only makes object
keys. `object_key` is a new secret type, zeroized on drop, with no `Debug`, `Display`, `Clone`, `Serialize` or bytes getter:
the `ObjectKey` of the key adapter, which the primitive layer builds straight from the HKDF output. Both keys are held in
locked memory, out of core dumps on Linux: each is a `Secret<[u8; 32]>` (`crates/crypto-base/src/secret.rs`) over the
locked-allocation port of ADR 0001 section 2.7.1 rule 11. Plaintext buffers inside the crate are `Zeroizing` heap
blocks, not locked (the variable-length buffers of that rule).

### 2.9 Floors, coexistence window and downgrade (AG1 to AG9)

| Rule | How this format meets it |
|---|---|
| AG1 version inside the authenticated bytes | All three version bytes are in the AAD and in the HKDF `info` (section 2.5) |
| AG2 a definition never changes | Format version, cipher id and key version are tables in this ADR; a change is a new value; `0` is reserved in each and never assigned |
| AG3 every verifier has a floor | `MIN_FORMAT_VERSION = 1`, `MIN_CIPHER_ID = 1`, `MIN_KEY_VERSION = 1`, constants next to the newest values with a compile-time `MIN ≤ NEWEST` assertion, as in `database_key.rs`. Raising one is a decision-log row and a release note |
| AG4 writers write the newest, readers read the window | Writers use `FORMAT_VERSION = 1`, `CIPHER_ID = 1`, `KEY_VERSION = 1`; readers accept `[MIN, NEWEST]` of each |
| AG5 negotiation never unauthenticated | No negotiation: only the account writes and reads its own objects |
| AG6 format ratchet | No per-account ratchet: during a window objects of both versions are legitimately live until the rewrite reaches them, so "refuse v1 once v2 was seen" would refuse genuine objects. Downgrade is covered instead by the floor, by references that name the object id (step 6 of 2.7: a node cannot answer a reference with an older object) and by the synchronisation work's ratchet on its root object (O3). ADR 0012 section 10.3 classes V13 as "data at rest", which has no ratchet |
| AG7 hybrid before replacement | Not applicable: symmetric only |
| AG8 cost budgeted | Overhead per object: 35 + 16 · n bytes (51 bytes for an object of up to 64 KiB). CPU: one HKDF-Expand (one HMAC-SHA256 call over 65 bytes), one HMAC pass over the plaintext for the hedged object id, then AES-256-GCM |
| AG9 frozen vector and downgrade test | Section 3 (frozen vectors A to E) and the tests of F1 below |

**Coexistence window:** ADR 0012 section 10.3 (Q1, decided on 2026-10-23) lists history among the **local formats: readable for
24 months**. History objects sit on nodes, but only the account writes and reads them and the rewrite is local to the
account, so ADR 0012 section 10.3 classes them with data at rest; the window is 24 months from the release that starts
writing the new version.

**A version retired because it is broken is the exception.** If a cipher id, a key version or a format version is
retired because it is broken (a practical attack, a compromised key derivation), the floor of that field rises **in the
same release** that stops writing it, and the 24-month window does **not** apply: the 24 months exist so that a sound
version can be rewritten at leisure, not to keep reading under a broken one. Objects still at the retired value are then
refused with the `…BelowFloor` error; the release note says so, and the rewrite of the live objects happens before the
floor rises only when the fix can ship that way (a device that still holds the plaintext locally rewrites them; this ADR
makes no promise to recover objects that exist only under the broken value). Raising a floor stays a decision-log row
(AG3).

**Downgrade tests the implementation must have** (PQ-6 item 2 and the PQ-5 pattern):

1. The frozen vectors A to D open to their plaintexts, and the writer reproduces them byte for byte with the object id
   and plaintext of the vector (a test-only entry that takes the object id).
2. Format version, cipher id and key version below the floor (`0`) each give their own `…BelowFloor` error, and above
   the newest (`2`) their own `…Unknown` error, **before any key derivation** (prove it with a counter or a planted
   panic in the KDF entry under `#[cfg(test)]`).
3. A flipped bit in the key version or the cipher id: through the public reader it is refused as above (step 2); with
   the version checks bypassed by a `#[cfg(test)]` entry, every single-bit flip of the 35 header bytes fails the AEAD
   (280 flips), both with the key from the edited header and with the original key and the edited AAD.
4. Negative control: a planted floor of `0` (or a planted `NEWEST = 2`) makes test 2 fail.
5. Every case of `negative` in the vector file gives the listed error (the two extension cases included), and vector E is
   refused as `Malformed` although its tags verify.
6. The writer has no entry that takes unpadded bytes (section 2.11). Two compiler facts prove it: the `trybuild`
   compile-fail cases `tests/ui/fail/padded_plaintext_*.rs` (no constructor, trait impl or literal from outside), and
   the type itself, which holds a `core::convert::Infallible` field in every build except `cfg(test)`, so no value of it
   exists in a product build whatever code or cargo feature is added. A positive probe in `padded.rs`
   (`match padded.never {}`, compiled in every non-test build) stops compiling if the field becomes inhabited. No test
   reads source text; only the manifest rule that `test-support` forwards only to `pigeon-crypto-base/test-support`,
   whose gated items the `PAC_SYNC_DIRS` scan of `tools/dev/product-artifact-check.sh` reads, and to
   `pigeon-keys/work-count`, which gates only the two counting calls of the key adapter, stays in
   `tests/it/history_padded.rs` (with the check that the feature gates nothing else) until a check derives it from the
   manifest tags (not built yet).

### 2.10 Who can decrypt, and what a swarm node sees

**Who can decrypt and write:** whoever holds the seed. That is every device of the account (each received the seed when
it was linked, ADR 0025 section 10 step 2), **including a revoked device**, which keeps its copy; and anyone who has the
written seed. Nothing else: the object key depends on `HistoryKey_k`, which depends only on the seed. A node never holds
a key (ADR 0001 section 2.7.2 invariant 5). Revoking a device does not cut its ability to decrypt history, and no key
rotation can (section 2.3 rule 6); only a new account does (ADR 0001 section 2.5.2). Integrity holds against everyone
without the seed: a node cannot forge, edit, truncate or splice an object; a holder of the seed can of course write
valid objects.

**Who a node serves (decided 2026-11-03; not built yet).** A node serves, stores and deletes a history object only for a
request authenticated by a device authentication key that is active in the `DeviceList` of the account that the node
holds
([threat model section 2.6, "History after a revoke"](../security/threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed)).
The rule decides whom an honest node answers; it gives no key and takes none away. It holds only at an honest node that
holds the list that revokes a key (the window of threat model section 2.6), and a holder of the seed can sign a new list
that lists a key of its own and so be an active device again, which the account's other devices see as an own-device
notice (ADR 0027 section 2.4). A new device, linked or recovered from the seed, publishes its list to the directory
first; a node takes the new key from the holders of the `DeviceList` key
([ADR 0035 section 2.7.4](0035-history-synchronisation.md#274-the-devicelist-source-and-freshness)), up to one
challenge lifetime later at a node that is not one of them (ADR 0035 R9), and refuses the device until then (ADR 0025
section 10). A list offered to a history node is taken for its revocations only and never adds a key, so a node takes
a new key only where the devices fetch lists: a list given to a history node only cannot serve a seed holder's new key
with no own-device notice. The wire form, how a node gets the current list and what a node that holds no list does
(it fails closed) are ADR 0035 section 2.7. No node stores a history object before that work is built (milestone
M2.10).

**What a swarm node sees** (metadata), from the format itself:

| Visible | Notes |
|---|---|
| `format_version`, `cipher_id`, `key_version` | The same for every account on one release; a key version above 1 says the account has been through a rotation |
| `object_id` | 32 random bytes; it identifies the stored blob but links it to nothing else |
| The **padded** object length | `padded_plaintext_len = len − 35 − 16·n`. Every plaintext is padded inside itself before sealing (section 2.11), so the node learns which of five object sizes (4, 16, 64 or 256 KiB, or 1 MiB) an object has, not the exact payload length; a payload above 1 MiB is split, so the node also learns into how many objects (section 2.11, O2, decided 2026-12-10). No object is sent to a node before the padding function is built |
| Everything the transport and the storage protocol show | The DHT key (locator) under which the object is stored, when it was written and read, the IP and `PeerId` of the writer and the readers, and the account the object belongs to: the format carries no account byte, but every read, write and delete is authenticated by a device key of the account's `DeviceList` ("Who a node serves" above), so the serving node learns the account. The wire form is decided by the synchronisation work (F4), not here |

**Not visible:** the plaintext, the kind of payload (it is inside the plaintext), any key and the seed. The format
carries no account-specific byte (two objects of the same account share nothing in their headers except the version
bytes everyone shares), so a copy of an object alone does not name its account; the node that serves it learns the
account from the access rule (row above).

### 2.11 Padding (a rule of the format and its scheme)

**Rule.** The plaintext of **every** history object is padded **inside the plaintext** before it is sealed, so the node
sees a padded size and not the exact one (threat model section 2). Padding is part of the plaintext, not of the container: the
header, the chunking, the nonces, the tags and every vector in section 3 are unchanged, and the wire format does not
change. This is a rule, not a recommendation:

1. The writer of section 2.8 accepts only an already padded plaintext. In `crates/crypto` that is a type with no
   constructor from raw bytes outside the padding function, and the type is uninhabited in every build except
   `cfg(test)` (it holds a `core::convert::Infallible` field; section 2.9 test 6), so the compiler proves there is no
   value and no other way in. The padding function of the scheme below replaces that field by the real gate; the
   uninhabited gate stays until the padding function itself is built. The vectors of section 3 seal fixed byte strings
   and test the container only; their plaintexts are the "padded plaintext" of those tests and are not in the padded
   form below. No byte of `docs/adr/vectors/0019-history-v1.json` changes.
2. The padding must be **canonical and removable**: one logical payload has one padded form, the reader checks the
   padding bytes and the length field before it hands anything out, and refuses anything else as malformed. The padded
   form is fixed below; the payload inside it (its kind tag and fields) is the payload schema of the history
   synchronisation ADR (ADR 0035).
3. The cap of section 2.7 and `max_object_len` count the padded size.
4. The hedged object id of section 2.4 is computed over the padded plaintext.

**Options weighed.** Each option is applied to one write: the payload that the synchronisation hands to the format at
once (a history segment or an account-state update), split into several objects when it exceeds the largest object.
Assumptions, tagged as in [ADR 0033](0033-swarm-placement-capacity-and-loss.md) ([S] source, [D] derived, [M] measured
by a model script, [V] verified):

- Messages enter the history one by one, when every recipient device confirmed them
  ([ADR 0021 section 2.0](0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)) [S]; one
  message carries at most 258 048 bytes (`MAX_PLAINTEXT_BYTES`, `crates/crypto/src/session.rs`) [S]. The account state
  shares the format (section 2.5) [S].
- No history is written yet (section 2.10), so no size can be measured. The averages use two stated models, not
  measurements: **model A**, the payload of one write is log-uniform from 256 bytes to 1 MiB (every doubling equally
  likely); **model B**, the same from 256 bytes to 4 MiB (a backlog or a recovery rewrite).
- An object costs `35 + P + 16·n` bytes for a padded plaintext of `P` bytes in `n` chunks (sections 2.6, 2.7) [S]; the
  padded form below adds a 4-byte length field [D].
- A node in full mode holds every object of a write and learns its account (section 2.10, "Who a node serves"), so what
  it can tell apart is the **stored form of a write**: the list of object lengths it is stored as, the number of
  objects included [D]. A node counts each copy it holds against its quota: `k = 8` copies by default, every node of
  the network in full mode, up to 20 (`N ≤ 1.25 T`, `T = 16`) (ADR 0033 section 1) [S].
- A control-plane message holds at most 64 KiB, and the mailbox blob exception does not cover history objects
  ([ADR 0009 section 2.7](0009-data-plane.md#27-the-control-plane-message-cap-and-the-mailbox-blob-exception-built))
  [S]; the data plane carries history (ADR 0009 section 1) [S] and its block size is not decided yet (ADR 0033, O3) [S].

Worst case: the largest ratio of stored bytes to payload over every write of at least 1 KiB [D]. Average: stored bytes
over payload bytes, summed over the model, which is also the quota a write uses over its payload [M]. Forms: how many
stored forms of a write occur over the model [M]. [M] numbers come from a model script over 200 000 log-spaced payload
sizes per model, each padded by the option's rule; the script is outside the public tree.

| Option | Worst case | Average A / B | Forms A / B | Largest object; quota at `k = 8` | Control plane (64 KiB) or data plane | Chunks and `max_object_len` |
|---|---|---|---|---|---|---|
| Mailbox buckets of ADR 0021 section 2.0 as object sizes: 4, 16, 64, 256 KiB; a larger write split into 256 KiB objects | 4.05× | +32 % / +11 % | 17 / 65 | 256 KiB; 2 MiB | 4 and 16 KiB fit; 64 and 256 KiB data plane | 1 to 4 chunks; 262 144 |
| Geometric list of its own, ratio 2: nine sizes from 4 KiB to 1 MiB | 4.00× | +39 % / +15 % | 10 / 37 | 1 MiB; 8 MiB | 4 to 32 KiB fit; 64 KiB and up data plane | 1 to 16 chunks; 1 048 576 |
| Geometric, ratio 8: 4, 32, 256 KiB, 2 MiB | 8.11× | +237 % / +83 % | 4 / 9 | 2 MiB; 16 MiB | 4 and 32 KiB fit | up to 32 chunks; 2 097 152 |
| Padmé (Ristenpart et al.) on the padded plaintext, capped at 1 MiB | 1.11× | +1.2 % / +0.5 % | 263 / 954 | about 1 MiB; 8 MiB | below about 64 KiB fit | 1 to 16 chunks; about 1 MiB |
| Fixed object size 4 KiB, payload split across objects | 4.00× | +3 % / +2 % | 260 / 1 038 | 4 KiB; 32 KiB, but 256 objects per MiB | all fit | 1 chunk; 4 096 |
| Fixed object size 64 KiB, payload split across objects | 64× | +38 % / +11 % | 17 / 65 | 64 KiB; 512 KiB | none fit | 1 chunk; 65 536 |
| **Picked: geometric, ratio 4, five sizes 4, 16, 64, 256 KiB and 1 MiB** (the mailbox buckets plus one) | 4.05× | +85 % / +32 % | 6 / 21 | 1 MiB; 8 MiB (20 MiB in full mode) | 4 and 16 KiB fit; 64 KiB and up data plane | 1 to 16 chunks; 1 048 576 |

What the table shows [D]: Padmé has the smallest overhead and the most forms (its padded size keeps the top bits of
the length); a fixed object size has one object length, but the number of objects of a write shows its size to the
object size, so a small fixed size gives the most forms of all and a large one costs 64 times the payload of a 1 KiB
write. Among bucket lists the ratio sets both sides: ratio 2 halves the worst case above the first bucket (2× against
4×; below it the 4 KiB floor sets 4× for both) and nearly doubles the forms; ratio 8 has the fewest forms and fails
the overhead bound below; a first bucket of 16 KiB instead of 4 KiB stores a 1 KiB write at 16 times its size. Splitting at 256 KiB (the mailbox list alone) costs less storage but shows every
write between 256 KiB and 1 MiB as a count of 256 KiB objects (17 forms on model A against 6).

**Decided 2026-12-10 (O1, O2).**

*Rule of the pick:* the fewest stored forms within the overhead bound, with one canonical padded form and a cap that
counts the padded size. *Overhead bound:* a write of 1 KiB or more stores at most about 4 times its payload (the ratio
the mailbox buckets of ADR 0021 already accept for messages), and on both models the stored bytes are at most twice
the payload bytes. The maximum object size is set first by its own reasons (below), and the rule then picks the scheme
under it.

*Scheme and bucket values.* Five buckets in steps of 4, given as the length of the stored object (header, chunks and
tags included), as ADR 0021 section 2.0 counts the stored mailbox blob:

| Bucket (object length) | Padded plaintext `P` | Chunks `n` | Largest payload `P − 4` |
|---|---|---|---|
| 4 KiB = 4 096 | 4 045 | 1 | 4 041 |
| 16 KiB = 16 384 | 16 333 | 1 | 16 329 |
| 64 KiB = 65 536 | 65 485 | 1 | 65 481 |
| 256 KiB = 262 144 | 262 045 | 4 | 262 041 |
| 1 MiB = 1 048 576 | 1 048 285 | 16 | 1 048 281 |

`P = bucket − 35 − 16·n` with `n = max(1, ceil(P / 65536))` (sections 2.6 and 2.7) [D].

*Padded form* (part of format version 1):

```
padded = u32 BE L ‖ payload (L bytes) ‖ 0x00 × (P − 4 − L)
P      = the padded plaintext of the smallest bucket with 4 + L ≤ P
```

1. **One padded form per payload.** The bucket is the smallest one that holds the payload; a payload in a larger
   bucket than it needs is malformed. The padding bytes are zero.
2. **Read checks, all before the payload is handed out.** The padding function's read entry checks that the object
   length is one of the five bucket lengths before it calls the reader of section 2.7, so a wrong length costs no key
   derivation. After the reader returned the plaintext (whose length is then the `P` of that bucket): `L ≤ P − 4`;
   `4 + L` is above the `P` of the next smaller bucket (no lower bound for 4 KiB); every padding byte is `0x00`. Any
   failure is `Malformed`, and the plaintext buffer is wiped as in section 2.7 step 10.
3. **A payload above 1 048 281 bytes** is split by the payload schema into full 1 MiB objects and one last object in
   its own bucket; each object is padded on its own. How the parts are joined is the payload schema's ([ADR 0035](0035-history-synchronisation.md) rule (c) item 7).
4. **Not a configuration value.** The bucket list and the padded form are part of format version 1: every device must
   read what any device of the account wrote, and a change is a new format version (AG2), so byte 0 tells a reader
   which padding to check.
5. **No compression is part of this format.** A payload schema that compresses must state what the bucket of a
   compressed write reveals, because messages that others chose can share a write with the account's own text; schema
   version 1 of [ADR 0035](0035-history-synchronisation.md) does not compress (rule (c) item 8).

*Maximum plaintext of one history object (O1):* the product cap of section 2.7 for history objects is **1 048 285 bytes
of padded plaintext**, so `max_object_len(1 048 285) = 35 + 1 048 285 + 16 · 16 = 1 048 576` bytes (1 MiB) [D]. It stays
a validated configuration value passed on every read and write (section 2.7); the validation accepts only this value,
for the reason of item 4. Reasons:

- **Memory of the reads of section 2.7.** A reader holds the object and its whole plaintext until the final tag
  verified (step 10), about 2 MiB per object at this cap; a writer holds the padded plaintext, the object and the
  plaintext of the write check (section 2.8), about 3 MiB [D]. That stays small on a phone and in a web tab that reads
  from several replicas at once.
- **Cost of a bad answer.** A node can answer a read with any bytes of a valid length; the reader downloads up to
  `max_object_len` before a failed tag shows it. The cap bounds that waste to 1 MiB per answer [D].
- **Quota.** One object costs at most 1 MiB per copy: 8 MiB at the default `k = 8`, at most 20 MiB in full mode [D].
- **Content.** One object holds four messages of the largest size (4 × 258 048 = 1 032 192 bytes) with 16 089 bytes
  left for their entries; a 256 KiB cap leaves 3 993 bytes beside one such message and splits every larger write [D].
- **Not larger.** A 4 MiB cap would show fewer split steps of large writes (7 forms on model B against 21) but
  multiplies each bound above by four. History grows by single messages [S, above]; writes far above 1 MiB are a
  backlog or a recovery rewrite, where the number and timing of the objects show the volume whatever the cap.

*Quota, control plane and data plane.* A node counts the object length, which is the bucket value, against its quota
for each copy it holds; a write costs the sum of its buckets times the copies held (ADR 0033, ADR 0021 section 2.0).
Every valid object has one of the five lengths, so a transport or a node can refuse any other length from the declared
length, before it reads the body; the synchronisation work builds that check (F4). Objects of the 4 and 16 KiB
buckets fit one control-plane message of 64 KiB with their framing; objects of 64 KiB and above do not, and travel on
the data plane (ADR 0009). Which transport carries which bucket is the synchronisation design's (F4).

*What a node still sees* (the sentence for the claim row "Swarm node storing encrypted history" of the threat model,
section 2.1): "A node learns which of five sizes an object has (4, 16, 64 or 256 KiB, or 1 MiB, ADR 0019 §2.11) and,
for a payload above 1 MiB, into how many objects it was split, never the exact payload length; the number, sizes and
times of an account's objects still show how much history it writes."

**Sending stays blocked until the padding function is built.** F1 (the `history` module, built) builds the format and
does not upload. The padding function belongs in `crates/crypto/src/history/padded.rs`, applies the padded form above
and is the only code that may build a `PaddedPlaintext`; until it exists the type is uninhabited in every product build
(rule 1), so no history object can be made, and F4 and any later work that stores a history object on a node send
nothing. A sender that cannot pad must not send.

### 2.12 Module notes: the history of `crates/crypto`

Each note holds the longer text of the module doc of the named file; the module doc keeps the purpose, the invariants and the anchor, and points here. These notes are the module docs as of 2026-11-30; where a note and the code or its module doc differ, the code and the numbered rules of this ADR apply.

**Module notes: `crates/crypto/src/history.rs`.**

The header of an encrypted history object (ADR 0019 sections 2.5, 2.7 and 2.9).

```text
offset  length  field            values
0       1       format_version   1 (0 reserved)
1       1       cipher_id        1 = AES-256-GCM, 64 KiB STREAM chunks (0 reserved)
2       1       key_version      1 = pigeon.history.v1 (0 reserved)
3       32      object_id        any, fresh per encryption
```

`HistoryHeader` is the only way to hold these 35 bytes. It has private
fields and no `Default`, and its two constructors (`HistoryHeader::parse`
and `HistoryHeader::from_parts`) run the floor and the newest-value checks
of ADR 0019 section 2.9, so a value that exists has passed them. Whatever
derives a key from the header (`crates/crypto/src/history/keys.rs`, which calls
`HistoryRoot::object_key` of the primitive layer with the 35 canonical bytes of the header) must take
a `&HistoryHeader`, which makes it impossible to reach a key derivation with
an unparsed or refused header (ADR 0019 section 2.7 step 9, ADR 0012 AG3 and
AG4). This module itself derives nothing and names no hash, KDF or AEAD.

The three version bytes are read here only to refuse what this build does not
accept; the security decision is the authentication of the same bytes in the
AAD and in the HKDF `info` (ADR 0019 section 2.5, ADR 0012 AG1).

**Module notes: `crates/crypto/src/history/open.rs`.**

Reading a history object (ADR 0019 section 2.7).

The order of the checks is the security property: everything that can be
decided from the bytes alone is decided first, and no key is derived until
all of it passed.

1. empty input: `Malformed`; 2. the format version on byte 0 alone; 3. fewer
   than 35 bytes: `Malformed`; 4. the cipher id; 5. the key version (steps 1
   to 5 are `HistoryHeader::parse`);
6. the expected object id, if the caller has one;
7. the body length against the canonical chunk layout, on the **full** object
   length (`parse` ignores the bytes after the header);
8. the plaintext length against the caller's cap and the format ceiling;
9. only now: derive the keys and open the chunks in order, one
   `AuthenticationFailed` for every chunk and every cause;
10. the plaintext is returned only after every chunk, the final one included,
    verified. `Aes256GcmDecryption::decrypt` writes the plaintext before the
    tag is checked, so the buffer is a `Zeroizing` one that is wiped before
    any error leaves.

**Module notes: `crates/crypto/src/history/padded.rs`.**

The padded plaintext, the only thing the history writer accepts (ADR 0019
section 2.11 rule 1).

Padding is a rule of the format: every history object is padded inside its
plaintext before it is sealed, so a swarm node sees a padded size and not the
exact one. `PaddedPlaintext` makes the rule a type. Its buffer is private
to this module, it has no `Default`, no `From` or `Into` from bytes, strings
or vectors, no `Deserialize`, and no `Debug`, `Display`, `Clone` or
`Serialize`; so no code outside this module can build one.

**Outside `cfg(test)` the type is uninhabited.** It holds a
`core::convert::Infallible` field, so no value of it exists in a product
build, whatever code is written in this module or in a cargo feature: the
compiler refuses to build the missing field. A test build holds `()` there
instead, which is what lets `for_test_vector` build one. The padding
function replaces the uninhabited field by the real gate (ADR 0019 section 2.11 rule 1).

**There is no production constructor yet, and that is intended.** The padding
scheme and its bucket values are decided (ADR 0019 section 2.11, O2, decided
2026-12-10); the padding function that applies them is not built yet. It belongs in
this module and is the only code that may call a private constructor.
Until then the writer is unreachable from product code, which is what ADR
0019 asks: "a sender that cannot pad must not send". The vector tests build
one through a `#[cfg(test)]` constructor that does not exist in any other
build and is not behind a cargo feature.

## 3. Test vectors (normative; frozen, AG9)

The full vectors, the per-chunk nonces and tags, and the negative cases are in
`docs/adr/vectors/0019-history-v1.json`. Test values only: the seed is vector 1 of ADR 0001 section 2.4.1, `HK` and `R` are fixed
byte sequences; none of them is an account.

Common values:

```
seed          abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01      (ADR 0001 section 2.4.1 vector 1)
HistoryKey_1  aa22ce32687fc7846426caa362686885b3d85254d696a7e674522069b2b1c637      (= ADR 0001 section 2.4.1 vector 1 "history OKM")
```

Object id of vector A, by the hedged derivation of section 2.4:

```
HK            404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f      (bytes 0x40..0x5f, test value)
R             606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f      (bytes 0x60..0x7f, test value)
start, count  1792800000000 ms, 0
IKM           HK ‖ 0000002b ‖ "Pigeon Swarm history object, test vector A."
info          706967656f6e2e72616e646f6d2e686973746f72792d6f626a6563742d69642e7631 00 010101
              000001a16b350800 0000000000000000
object_id     5920ed66601f6fc92ca47786fd634d60d1cc4faa23447255733ddac183665f6b
```

**Vector A** (one short final chunk): plaintext = the 43 ASCII bytes `Pigeon Swarm history object, test vector A.`

```
header        010101 5920ed66601f6fc92ca47786fd634d60d1cc4faa23447255733ddac183665f6b
object_key    1f80ac13f642bfa0d42d8bae4f4de086d38c901f671b5d878d4f239add4672f5
nonce_0       000000000000000000000001
object (94)   0101015920ed66601f6fc92ca47786fd634d60d1cc4faa23447255733ddac183665f6b
              48cfc0c26b15e80d9209b41a7bbf9fcd989d6dc06a8751aa0692e897eee3623aa20f4f9bae25e8b076ca18
              93950a27d99cc1a40ff01559b070aa2c                                       (tag)
```

**Vector B** (empty plaintext; object id = bytes `0x00..0x1f`):

```
header        010101 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
object_key    87e439bddfc040ff54fdbcc5634dd7f295228b056196dabd0651fd243d5aa93b
object (51)   010101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
              32b4ef0796af111be245dbadf25fbc3a                                       (tag of the empty final chunk)
```

**Vector C** (65 536 bytes, byte `i` = `i mod 251`: exactly one full chunk, which is final; object id `0x20..0x3f`):
object key `23176a2f830ce10220f4bc13889c6e38d31ea54c801a88277ccba9c7a3480b67`, nonce `000000000000000000000001`, tag
`4994cdeba8b195adce074d819a0c0706`, 65 587 bytes, SHA-256 of the object
`751d16136fc46b1b7d7bf694938e9676651c95ee91917fac84d8f724d9e143be`.

**Vector D** (131 172 bytes, same pattern: two full chunks and a final chunk of 100 bytes; object id `0x80..0x9f`):
object key `4b3d4000fa81512e9fe943f025da6ebe9784905b7750ae0545aa9f061bbd66fa`; nonces `…0000 00`, `…0001 00`,
`…0002 01`; tags `d08aecd30eea1e6153f2ee3360e887c0`, `b5bea8a40b727e090fef05759f373aaa`,
`83a8c6dff10a608108e5cd6ff2dc4e97`; 131 255 bytes, SHA-256 of the object
`6d8275446fc337fd660e1f3d105a0981584c57f0c369d6b5a485888c72492521`.

**Vector E** (non-canonical, must be refused): the plaintext and object id of C sealed as a full chunk with
`final_flag = 0x00` and an empty final chunk with index 1; 65 603 bytes, SHA-256
`cdc714beedf6b2567c9f67e4eebfd411ff7485206d14af3f62cfc7b586b82875`. Both tags verify; the reader must answer
`Malformed` at step 7 of section 2.7.

**Extension vectors** (must be refused as `AuthenticationFailed`, section 2.6): C followed by a copy of its own final
chunk (131 139 bytes, SHA-256 `7329d8d124bc79ef202346154f6adc97799dfbe265c412e0214c26d14c23fb04`) and D followed by a
copy of its own final chunk (131 371 bytes, SHA-256 `a601171a7934e0c95ab1449c79e9bfb9473244a330e546027fa89f3174361d67`).
In C the former final chunk is read as chunk 0 with `final_flag = 0x00`, so its tag fails; in D the first two chunks
verify and the 232-byte chunk read as final chunk 2 fails.

**How the vectors were computed** (section 10 has the command):

- Generator: a throwaway Rust program on the product stack, `hkdf` 0.13.0, `sha2` 0.11.1 and `signal-crypto` at
  libsignal `b2a5c30` (`Aes256GcmEncryption`), built through `./dev` with a `CARGO_TARGET_DIR` under the container's `/tmp`.
  It also implements the reader of section 2.7 and checks every negative case of the vector file (the two extension cases included), two more bit-flip
  variants of the version bytes, the 280 header flips, and that vector E's tags do verify.
- Independent oracle: Python 3 standard library HKDF (RFC 5869, checked on RFC 5869 A.1) **and** host OpenSSL 3.6.3
  `openssl kdf … HKDF` (`EXTRACT_AND_EXPAND` for `HistoryKey_1` and the object id, `EXPAND_ONLY` for each object key);
  AES-256-GCM from OpenSSL `enc -aes-256-ecb` (the hash key `H` and `E(K, J0)`) and `enc -aes-256-ctr` (the keystream
  from `J0 + 1`) with GHASH written in the oracle (SP 800-38D §6.3), checked on the NIST CAVP vector that `seal.rs`
  uses. No libsignal, RustCrypto or `hkdf` code in the oracle. It compares the history key, the hedged object id, and
  the header, object key, length and SHA-256 of A to D, the full bytes of A and B; and for the two extension objects
  their length and SHA-256 and, with the oracle's own tag check, the first chunk that fails (chunk 0 for C, chunk 2
  for D).

HKDF cross-check with OpenSSL alone (host, no other tool):

```sh
# HistoryKey_1 (expect aa22ce32…c637)
openssl kdf -keylen 32 -kdfopt digest:SHA256 \
  -kdfopt key:abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01 \
  -kdfopt info:pigeon.history.v1 HKDF
# object_key of vector A (expect 1f80ac13…72f5)
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt mode:EXPAND_ONLY \
  -kdfopt hexkey:aa22ce32687fc7846426caa362686885b3d85254d696a7e674522069b2b1c637 \
  -kdfopt hexinfo:706967656f6e2e686973746f72792e6f626a6563742d6b65792e7631000101015920ed66601f6fc92ca47786fd634d60d1cc4faa23447255733ddac183665f6b \
  HKDF
```

## 4. Consequences

- `HistoryKey` has one direct use, as the PRK of the object-key derivation (`HistoryRoot::object_key` in `crates/crypto-primitives/src/seed.rs`, called from `crates/crypto/src/history/keys.rs`).
- Two new `pigeon.` strings are registered (ADR 0001 section 2.3.1, kind "HKDF info"):
  `pigeon.history.object-key.v1` (28 bytes, HKDF-Expand of `HistoryKey`) and `pigeon.random.history-object-id.v1`
  (34 bytes, hedged derivation).
- One new random value joins ADR 0013's inventory (row 22, ADR 0013 section 3.3).
- The synchronisation work inherits three duties: locators, references that carry the object id, and a rollback ratchet
  for unreferenced root objects (O3, F4). It pads every object by the scheme of section 2.11 (O1 and O2, decided
  2026-12-10) and checks the five object lengths. Padding stays a blocking rule: no history object is sent to a node
  before the padding function is built (section 2.11).
- A node stores one of five object sizes per object; a write costs at most about 4 times its payload when it is at
  least 1 KiB, and a 4 KiB object when it is smaller, times the copies held (section 2.11).
- Cipher id 1 has no streaming writer (section 2.4): a writer holds the whole padded plaintext in memory, bounded by the
  product cap.
- Recovery reads history with nothing but the seed: every value needed is either derived from it or stored in the
  object.
- A revoked device keeps the ability to decrypt and write valid history objects until the account is replaced (section
  2.10); this is the existing limitation of ADR 0025 section 10 step 3 and ADR 0001 section 2.5.2, not a new one. An
  honest node that holds the revoking list refuses the revoked key; to be served again, the holder must sign a new list
  that lists a key of its own, which the other devices see. The threat model says it as a residual in
  [section 2.6, "History after a revoke"](../security/threat-model.md#26-a-revoked-device-and-a-thief-who-holds-the-seed).

## 5. Review checklist of the custom construction

1. Expand-only HKDF with `HistoryKey_k` as PRK (RFC 5869 §3.3), `info = label ‖ 0x00 ‖ 35-byte header`: unique parse,
   binding of cipher id and key version into the key.
2. Uniqueness of (object key, nonce): object id fresh per encryption and hedged (section 2.4); nonce = zero prefix,
   chunk index and final flag; at most 65 536 chunks per key.
3. STREAM final flag and the canonical form (no empty final chunk after a full one), refused before any KDF.
4. Header as AAD of every chunk in addition to the KDF binding (PQ-6), and the 280-flip test.
5. Check order before any secret work (section 2.7) and one opaque `AuthenticationFailed`.
6. No release of unverified plaintext; zeroizing buffers; `signal_crypto` decrypts before its tag check (section 2.2).
7. The hedged object id with `X` = the whole plaintext and a counter in `context`: behaviour under a constant `R`.
8. Metadata of section 2.10 (padded size only), the padding rule of section 2.11 and the block on sending until the
   padding function of its scheme is built, and that a revoked device keeps access (no rotation can change it).
9. The decision not to ratchet versions per account (section 2.9, AG6) and to rely on referenced object ids.

**Review record (2026-12-05).** Every item was checked against `crates/crypto/src/history` (format version 1), its
unit tests, `crates/crypto/tests/it/history_header.rs`, `crates/crypto/tests/it/history_padded.rs`, the compile-fail
cases `crates/crypto/tests/ui/fail/padded_plaintext_*.rs` and the vector file. No item fails.

The checklist was walked again on 2026-12-10 on the padding scheme of section 2.11 and the access rule of section 2.10,
with no finding.

| Item | Result | Evidence |
|---|---|---|
| 1 | Pass | `crates/crypto-primitives/src/seed.rs`, `HistoryRoot::object_key`: `Hkdf::<Sha256>::from_prk(HistoryKey_k)` and `expand_multi_info` over the label, `0x00` and the 35 header bytes (called by `ObjectKey::expand` in `keys.rs`); the label holds no `0x00` and the header has a fixed length, so the 64-byte `info` has one parse. `ObjectKey::derive` takes a `&HistoryHeader` only (`pq6_tests.rs`, `the_object_key_entry_takes_a_parsed_header_only`). The root label comes from the table in `keys.rs`, `root_label`, never from the number. The object keys of vectors A to D equal the oracle values (`vector_tests.rs`, `the_object_keys_of_vectors_a_to_d_are_the_ones_of_the_file`) |
| 2 | Pass | `seal.rs`, `seal_hedged`: one `object_id::fresh` per call, and the only public writer is `seal_object` (the entry that takes an object id exists under `cfg(test)` only). `chunks.rs`, `chunk_nonce`: seven zero bytes, the `u32` BE index, the final flag. `chunks.rs`, `check_plaintext_len` keeps the plaintext at most `2^32 − 1` bytes for the writer and the reader, so at most 65 536 chunks per key. Tests: `seal_tests.rs`, `the_same_plaintext_sealed_twice_gives_two_different_objects`; `chunks.rs`, `the_nonce_is_seven_zero_bytes_the_big_endian_index_and_the_final_flag` |
| 3 | Pass | `chunks.rs`, `BodyLayout::from_body_len` refuses the three shapes of section 2.7 step 7; `a_body_length_is_accepted_exactly_when_some_plaintext_seals_to_it` compares every body length up to two full chunks plus 40 bytes with the set the writer can produce. `vector_tests.rs`, `vector_e_is_malformed_before_any_key_derivation_although_its_tags_verify` (the derivation counter does not move). Truncation and extension: `the_extension_objects_of_the_file_fail_authentication` and the `negative` cases run by `tests/it/history_header.rs` |
| 4 | Pass | `seal.rs`, `seal_chunks` and `open.rs`, `open_chunks` pass the 35 header bytes as the AAD of every chunk. `pq6_tests.rs`, `every_header_bit_flip_fails_the_aead_in_all_560_runs` (280 flips, each with the re-derived key and with the original key, after an unedited control that opens); `tests/it/history_header.rs`, `the_280_header_flips_are_refused_by_the_public_reader` |
| 5 | Pass | `open.rs`, `check_before_any_key` runs steps 1 to 8 (`HistoryHeader::parse`, the expected object id, `BodyLayout`, the cap) before `Seed::history_key`. `pq6_tests.rs`, `no_key_is_derived_for_any_object_refused_before_step_nine`, with its positive control `the_derivation_counter_counts_a_successful_open_and_a_failed_tag`. Every failed tag gives `AuthenticationFailed`; no variant of `error.rs` carries an input byte (`tests/it/history_header.rs`, `the_errors_name_the_problem_and_carry_no_input_byte`) |
| 6 | Pass | `open.rs`, `open_chunks`: one `Zeroizing` buffer, reserved once to the exact plaintext length (no reallocation leaves a copy), decrypted in place, returned only after the final chunk's `verify_tag`; any error drops and wipes it. `seal.rs`, `seal_chunks` builds the cipher before a chunk is copied in, into a buffer reserved to the exact object length; the write check reads back into a `Zeroizing` buffer. Both keys hold a `Secret` (a box of `Zeroizing`), bound to the field types by `keys.rs`, `field_type_bindings`; neither has `Debug`, `Display`, `Clone` or `Serialize`. The object key's bytes leave the type only through `ObjectKey::expose`, which is `pub(super)` and feeds the AEAD; the type cannot be named outside the `history` module, so the privacy rule of the compiler, not a `trybuild` case, is what keeps it inside (F1) |
| 7 | Pass | `object_id.rs`, `fresh` calls `random::hedged_pieces` with `X` = the length-prefixed whole padded plaintext and the 19-byte `context` (three version bytes, the process start time, the counter); `R` comes from `draw_nonzero_r`, which aborts on an all-zero value. `seal_tests.rs`, `under_a_constant_r_the_object_id_follows_the_plaintext_the_key_and_the_context` and `two_seals_under_a_planted_constant_r_still_get_distinct_ids_from_the_counter`; the oracle value of vector A in `vector_tests.rs`, `the_object_id_of_vector_a_is_the_hedged_derivation_of_the_file` |
| 8 | Pass | `padded.rs`: `PaddedPlaintext` holds an `Infallible` field outside `cfg(test)`, checked by the probe `match padded.never {}` and by the compile-fail cases, so `seal_object` cannot be called in a product build and no history object can be made or sent. No crate outside `crates/crypto` calls the module (the chat history of ADR 0028 section 2.10 is another store). The node sees the header and the padded length only (section 2.10). A revoked device keeps access: every key version derives from the seed alone (`keys.rs`, `root_label`), the residual of threat model section 2.6 |
| 9 | Pass | `open.rs`, `open_object` takes the expected object id and refuses another one with `ObjectIdMismatch` before any key (step 6). The floors are `VersionWindow` constants in `history.rs`; a floor of `0` or above the newest value does not compile (`tests/ui/fail/version_window_floor_zero.rs`, `version_window_floor_above_newest.rs`). There is no per-account ratchet; the ratchet of root objects belongs to the synchronisation design (O3, F4) |

Checks that apply to every custom construction: every refusal that the bytes and the caller's inputs decide costs no
key derivation, and the plaintext buffer is allocated only after the cap check, at most the size of the object already
held; there is no other entry (no transport, relay or outbound path calls the module yet, and the writer has no value to
seal); no secret reaches an error, a log, the environment or the disk; every hashed or keyed input has one encoding (the
fixed 35-byte header, the length-prefixed `X`, the fixed 19-byte `context`).

## 6. Alternatives rejected

| Alternative | Why not |
|---|---|
| One long-lived AEAD key per key version, a random 96-bit nonce per chunk | SP 800-38D §8.3 caps random-nonce invocations at 2^32 per key, counted over every chunk an account writes for life; no key separation between objects; a header change would not change the key |
| XChaCha20-Poly1305 with random 192-bit nonces | Needs `chacha20poly1305`, which no ADR fixes for Pigeon (it is in the lockfile only through other crates); the crate already has AES-256-GCM through libsignal, and ADR 0012 F13 assumes it |
| AES-256-GCM-SIV | Not fixed by an ADR for Pigeon use; two passes per chunk; the per-object key plus the hedged, plaintext-bound object id already gives the misuse behaviour ADR 0013 G2 asks for, at object granularity |
| Per-epoch keys (time-based subkeys) | Every epoch key is derivable from the seed by every device (property 2): no forward secrecy, no exclusion, more state (section 2.3 rule 5) |
| A deterministic object id (a logical name, a hash of the content) | A rewrite of the same logical object with other content would reuse key and nonces (catastrophic for GCM); a content hash would also let a node confirm a guessed plaintext |
| Single-shot AEAD, no chunks | Needs the whole object in memory to verify anything and closes the door on a streaming reader without a format change; chunks cost 16 bytes per 64 KiB |
| A random 7-byte nonce prefix in the header (Tink) | Redundant with a per-object key; age does without; 7 more bytes per object |
| A cleartext payload-kind byte in the header | Tells every node whether an object is history or account state; the kind goes inside the plaintext |
| A per-account format ratchet on key version | Would refuse genuine objects that the background rewrite has not reached yet (section 2.9) |
| A key-committing construction | No party without the seed can choose keys; the object key is already bound to the header; nothing to partition |

## 7. Open points and follow-ups

Open points (O1 and O2 are decided in section 2.11; O3 is closed by reference to [ADR 0035](0035-history-synchronisation.md); O4 is answered):

- **O1. Product cap on the plaintext of one history object.** Decided 2026-12-10 (section 2.11): 1 048 285 bytes of
  padded plaintext, so `max_object_len` is 1 048 576 bytes. The format takes it as a required, validated configuration
  value (section 2.7). It does not change this format.
- **O2. Padding scheme and bucket values for history objects.** Decided 2026-12-10 (section 2.11): five object sizes,
  4, 16, 64 and 256 KiB and 1 MiB, and the padded form `u32 BE length ‖ payload ‖ zero bytes` in the smallest bucket
  that holds the payload. Padding itself is a rule (section 2.11): every plaintext is padded inside itself, so the wire
  format does not change. No history object is sent to a node before the padding function is built.
- **O3. Rollback of unreferenced objects.** Closed by reference: an object reached by a reference is pinned by its object
  id (step 6 of section 2.7); a root object found by a locator is not, and a node can serve an older genuine one. [ADR
  0035](0035-history-synchronisation.md) rule (d) puts a monotonic counter inside the root's plaintext, ratchets it per
  device, says which of two roots with one counter is in force, and bounds the trust-on-first-use gap of a device with no
  earlier state (as ADR 0012 section 10.1 AG6 asks).
- **O4. Where the values of this format live.** Answered: in this ADR. The values of sections 2 and 3 stay here, with
  their section numbers, and no design section copies them. The values of ADR 0035 are not built yet, so they stay in the
  design text of the unbuilt parts; they move into a Values section of ADR 0035 when milestone M2.10 builds them.

Follow-up work:

| # | Title | State |
|---|---|---|
| F1 | `crates/crypto` `history` module: format v1 of this ADR, seal and open, typed errors, the vector file as a test, the PQ-6 and downgrade tests of section 2.9, negative controls, `trybuild` for the padded-plaintext-only writer entry (section 2.11); no `trybuild` case for the object-key secret type, `ObjectKey` is `pub(super)`, so no `trybuild` case can name it; its only field is `Secret<[u8; 32]>` (`crates/crypto-base/src/secret.rs`: `Box<Zeroizing<_>>`, no `Debug`, `Display`, `Serialize` or `Clone`), so a derive cannot compile; its `ZeroizeOnDrop` impl is a marker, and a hand-written formatting impl inside the module is held by review; no upload | Done: `crates/crypto/src/history` |
| F2 | Register `pigeon.history.object-key.v1` and `pigeon.random.history-object-id.v1` in ADR 0001 section 2.3.1 and in the registry of `crates/proto/src/signing_domains.rs`; add ADR 0013 row 22 and point ADR 0012 section 10.2 row V13 at this ADR | Done: ADR 0001 section 2.3.1, ADR 0013 row 22, `crates/proto/src/signing_domains.rs` |
| F4 | History synchronisation design: locators under a new `pigeon.history.<purpose>.v1` label, references carrying object ids, payload schema with a kind tag, the padding of section 2.11 on every object it writes and the check of the five object lengths (O2, decided 2026-12-10), root rollback ratchet (O3), the product cap of section 2.11 as its configuration value (O1, decided 2026-12-10), write authorisation at nodes, deletion | Written, both parts, in [ADR 0035](0035-history-synchronisation.md) (Accepted on 2026-12-10; build in milestone M2.10). Part A, the object level: locators, references, the payload schema, the root counter, rewrite and loss ([sections 2.1 to 2.6](0035-history-synchronisation.md#2-decision)). Part B, the node side: the authorisation of list, read, write and delete, the `DeviceList` source, stored proofs, the wire and its protocol, deletion and the seal paths ([section 2.7](0035-history-synchronisation.md#27-rules-e-f-and-h-the-node-side)) |

## 8. What other documents hold of this ADR

The two registry rows `pigeon.history.object-key.v1` and `pigeon.random.history-object-id.v1`
in ADR 0001 section 2.3.1, row 22 in ADR 0013 section 3.3 and row V13 in ADR 0012 section 10.2. The row "Swarm node
storing encrypted history" of the threat model claim table
([section 2.1](../security/threat-model.md#21-network-and-node-attackers)) restates section 2.10.

## 9. Sources

- RFC 5869, HKDF, §2.2, §2.3, §3.3: https://www.rfc-editor.org/rfc/rfc5869
- NIST SP 800-38D, GCM, §6.3, §7.1, §8.2.1, §8.3: https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf
- V. T. Hoang, R. Reyhanitabar, P. Rogaway, D. Vizár, "Online Authenticated-Encryption and its Nonce-Reuse
  Misuse-Resistance", CRYPTO 2015 (STREAM): https://eprint.iacr.org/2015/189
- age v1 specification, payload (per-file payload key by HKDF, 64 KiB STREAM chunks, last-chunk flag, non-empty final
  chunk rule): https://github.com/C2SP/C2SP/blob/main/age.md
- Tink AES-GCM-HKDF streaming AEAD (`IV_i := NoncePrefix ‖ i ‖ b`): https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming
- RustCrypto `aead` 0.5.2 `src/stream.rs`, `StreamBE32::aead_nonce` (prefix ‖ u32 BE position ‖ last-block byte),
  read in the cargo registry volume: https://docs.rs/aead/0.5.2/aead/stream/struct.StreamBE32.html
- libsignal `rust/crypto/src/aes_gcm.rs` at `b2a5c30f3245c1bcad04b27b1e752a38321c793d`, read in the cargo git
  volume: https://github.com/signalapp/libsignal/blob/b2a5c30f3245c1bcad04b27b1e752a38321c793d/rust/crypto/src/aes_gcm.rs

## 10. Reproduce

Versions: libsignal `v0.105.4` (commit `b2a5c30f3245c1bcad04b27b1e752a38321c793d`, `signal-crypto` 0.1.0), `hkdf`
0.13.0, `sha2` 0.11.1, Rust 1.99.1 in the `./dev` image, OpenSSL 3.6.3 and Python 3 on the host.

The programs are kept outside the public tree (never imported by any product crate): `main.rs` generator, `build.sh` container side,
`make_json.py`, `oracle.py`, `reproduce.sh`. A maintainer who has them runs, from the repository root, with an output directory of its own outside the repository:

```sh
sh <vector programs>/reproduce.sh "$PWD" <your output dir>
```

It runs the generator through `./dev` with a `CARGO_TARGET_DIR` under the container's `/tmp` and
`--offline` (it writes to no shared volume and to nothing in the repository), rebuilds the vector file in the output
directory and compares it byte for byte with `docs/adr/vectors/0019-history-v1.json`, then runs the oracle. Expected
output: the generator's last line `done=ok`, "vector file: identical", "oracle: 60 PASS, ALL PASS". Cold build
(`signal-crypto` with `libsignal-core` and their RustCrypto dependencies; the container's `/tmp` is fresh on every
run, so every run is cold).
